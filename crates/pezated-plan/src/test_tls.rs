// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Tests only: a test CA and a local HTTPS server on 127.0.0.1 that
//! plays a Chat Completions endpoint, as the notifier's webhook tests do.
//! The client reaches it only through `ChatSource::for_test` (the test CA
//! and address list of the shared HTTPS client, both `#[cfg(test)]`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::ssl::{SslAcceptor, SslMethod};
use openssl::x509::extension::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
};
use openssl::x509::{X509Builder, X509NameBuilder, X509};

/// The endpoint's host in every test: a name under `.invalid`, which
/// never resolves (RFC 6761), so nothing can reach a real server.
pub(crate) const HOST: &str = "api.example.invalid";

fn new_key() -> PKey<Private> {
    let g = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    PKey::from_ec_key(EcKey::generate(&g).unwrap()).unwrap()
}

fn cert(
    cn: &str,
    key: &PKey<Private>,
    issuer: Option<(&X509, &PKey<Private>)>,
    dns: Option<&str>,
) -> X509 {
    let mut n = X509NameBuilder::new().unwrap();
    n.append_entry_by_text("CN", cn).unwrap();
    let name = n.build();
    let mut b = X509Builder::new().unwrap();
    b.set_version(2).unwrap();
    static SERIAL: AtomicUsize = AtomicUsize::new(1);
    let serial = BigNum::from_u32(SERIAL.fetch_add(1, Ordering::Relaxed) as u32).unwrap();
    b.set_serial_number(&serial.to_asn1_integer().unwrap())
        .unwrap();
    b.set_subject_name(&name).unwrap();
    match issuer {
        Some((ca, _)) => b.set_issuer_name(ca.subject_name()).unwrap(),
        None => b.set_issuer_name(&name).unwrap(),
    }
    b.set_pubkey(key).unwrap();
    // From a day ago: the wall clock can step back a little between
    // making the certificate and checking it.
    let day_ago = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        - 86_400;
    b.set_not_before(&Asn1Time::from_unix(i64::try_from(day_ago).unwrap()).unwrap())
        .unwrap();
    b.set_not_after(&Asn1Time::days_from_now(2).unwrap())
        .unwrap();
    match dns {
        None => {
            b.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
                .unwrap();
            b.append_extension(
                KeyUsage::new()
                    .critical()
                    .key_cert_sign()
                    .crl_sign()
                    .build()
                    .unwrap(),
            )
            .unwrap();
        }
        Some(d) => {
            b.append_extension(BasicConstraints::new().build().unwrap())
                .unwrap();
            b.append_extension(
                KeyUsage::new()
                    .critical()
                    .digital_signature()
                    .build()
                    .unwrap(),
            )
            .unwrap();
            b.append_extension(ExtendedKeyUsage::new().server_auth().build().unwrap())
                .unwrap();
            let san = SubjectAlternativeName::new()
                .dns(d)
                .build(&b.x509v3_context(issuer.map(|(c, _)| &**c), None))
                .unwrap();
            b.append_extension(san).unwrap();
        }
    }
    let signer = issuer.map_or(key, |(_, k)| k);
    b.sign(signer, MessageDigest::sha256()).unwrap();
    b.build()
}

/// A test CA and its key.
pub(crate) struct Ca {
    pub(crate) cert: X509,
    key: PKey<Private>,
}

impl Ca {
    pub(crate) fn new() -> Ca {
        let key = new_key();
        let cert = cert("pezate test CA", &key, None, None);
        Ca { cert, key }
    }

    /// A server certificate for `dns`, and its key.
    pub(crate) fn leaf(&self, dns: &str) -> (X509, PKey<Private>) {
        let key = new_key();
        let c = cert(dns, &key, Some((&self.cert, &self.key)), Some(dns));
        (c, key)
    }
}

/// What the server does with each connection, in order; the last one
/// is repeated.
#[derive(Clone, Debug)]
pub(crate) enum Act {
    /// Read the request, then write these bytes (head and body) and close.
    Reply(Vec<u8>),
    /// Accept TCP and say nothing (no TLS) for this long.
    Silent(Duration),
    /// Read the whole request, then say nothing for this long.
    Hang(Duration),
}

/// A 200 answer with `body` and its `Content-Length`.
pub(crate) fn ok(body: &[u8]) -> Act {
    reply("HTTP/1.1 200 OK", &[], body)
}

/// An answer with the status line `status`, the extra head lines
/// `fields` and `body` with its `Content-Length`.
pub(crate) fn reply(status: &str, fields: &[&str], body: &[u8]) -> Act {
    let mut out = format!("{status}\r\nContent-Length: {}\r\n", body.len());
    for f in fields {
        out.push_str(f);
        out.push_str("\r\n");
    }
    out.push_str("Connection: close\r\n\r\n");
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(body);
    Act::Reply(bytes)
}

/// An answer written as given, head and body.
pub(crate) fn raw(bytes: &[u8]) -> Act {
    Act::Reply(bytes.to_vec())
}

/// A request as the server received it.
#[derive(Debug, Clone)]
pub(crate) struct Got {
    /// The head, without the final empty line.
    pub(crate) head: String,
    /// The body.
    pub(crate) body: Vec<u8>,
}

impl Got {
    /// The value of the head field `name` (as written).
    pub(crate) fn header(&self, name: &str) -> Option<String> {
        self.head.lines().find_map(|l| {
            let (k, v) = l.split_once(": ")?;
            (k == name).then(|| v.to_string())
        })
    }
}

/// The local server.
pub(crate) struct Server {
    pub(crate) addr: SocketAddr,
    stop: Arc<AtomicBool>,
    conns: Arc<AtomicUsize>,
    got: Arc<Mutex<Vec<Got>>>,
    handle: Option<std::thread::JoinHandle<()>>,
}

fn read_request(s: &mut impl Read) -> Option<Got> {
    let mut buf = Vec::new();
    let mut b = [0u8; 4096];
    let end = loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p;
        }
        let k = s.read(&mut b).ok()?;
        if k == 0 {
            return None;
        }
        buf.extend_from_slice(&b[..k]);
    };
    let head = String::from_utf8(buf[..end].to_vec()).ok()?;
    let mut body = buf[end + 4..].to_vec();
    let len: usize = head
        .lines()
        .find_map(|l| l.strip_prefix("Content-Length: "))?
        .parse()
        .ok()?;
    while body.len() < len {
        let k = s.read(&mut b).ok()?;
        if k == 0 {
            return None;
        }
        body.extend_from_slice(&b[..k]);
    }
    Some(Got { head, body })
}

impl Server {
    /// A server with a certificate for `dns` from `ca`, acting `acts`.
    pub(crate) fn start(ca: &Ca, dns: &str, acts: Vec<Act>) -> Server {
        assert!(!acts.is_empty());
        let chain = ca.leaf(dns);
        let mut ab = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
        ab.set_certificate(&chain.0).unwrap();
        ab.set_private_key(&chain.1).unwrap();
        ab.check_private_key().unwrap();
        let acceptor = Arc::new(ab.build());
        let listener = bind_loopback();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let conns = Arc::new(AtomicUsize::new(0));
        let got = Arc::new(Mutex::new(Vec::new()));
        let (st, cn, gt) = (stop.clone(), conns.clone(), got.clone());
        let handle = std::thread::spawn(move || loop {
            // Read the flag before trying: once it is set, the backlog is
            // drained until empty, so every connection the client made
            // before `finish` is counted, however late this thread runs.
            let stopping = st.load(Ordering::SeqCst);
            let Ok((tcp, _)) = listener.accept() else {
                if stopping {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
                continue;
            };
            let n = cn.fetch_add(1, Ordering::SeqCst);
            tcp.set_nonblocking(false).unwrap();
            let act = acts[n.min(acts.len() - 1)].clone();
            let (acc, gt) = (acceptor.clone(), gt.clone());
            std::thread::spawn(move || serve(&acc, tcp, act, &gt));
        });
        Server {
            addr,
            stop,
            conns,
            got,
            handle: Some(handle),
        }
    }

    /// Stop accepting; the requests received and the connections made.
    /// Call it after the client is done: a loopback connect is in the
    /// listen backlog by the time it returns, and the accept thread
    /// drains the backlog before it exits, so the count does not depend
    /// on how soon that thread was scheduled. (A request is recorded
    /// before the server answers it, so `got` holds every request the
    /// client had an answer to.)
    pub(crate) fn finish(mut self) -> (Vec<Got>, usize) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            h.join().unwrap();
        }
        let got = self.got.lock().unwrap().clone();
        (got, self.conns.load(Ordering::SeqCst))
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn serve(acc: &SslAcceptor, tcp: TcpStream, act: Act, got: &Mutex<Vec<Got>>) {
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
    let (bytes, hang) = match act {
        Act::Silent(d) => {
            std::thread::sleep(d);
            return;
        }
        Act::Reply(b) => (b, None),
        Act::Hang(d) => (Vec::new(), Some(d)),
    };
    let Ok(mut tls) = acc.accept(tcp) else {
        return;
    };
    let Some(req) = read_request(&mut tls) else {
        return;
    };
    got.lock().unwrap().push(req);
    if let Some(d) = hang {
        std::thread::sleep(d);
        return;
    }
    let _ = tls.write_all(&bytes).and_then(|()| tls.flush());
    let _ = tls.shutdown();
}

/// The ports [`closed_port`] has handed out in this process. A
/// [`Server`] never listens on one: the tests run in parallel, and a port
/// that was bound and closed is free for the next bind, so without this a
/// later server could get it and a test meant to meet a refusal would
/// talk to another test's server (and that server would count a
/// connection it was not sent).
static CLOSED: Mutex<Vec<u16>> = Mutex::new(Vec::new());

/// A loopback listener on a port [`closed_port`] has not handed out.
fn bind_loopback() -> TcpListener {
    // Held until a good port is found, so the same port is not offered
    // again at once.
    let mut refused = Vec::new();
    loop {
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = l.local_addr().unwrap().port();
        if !CLOSED.lock().unwrap().contains(&port) {
            return l;
        }
        refused.push(l);
    }
}

/// A local port that refuses connections: bound, then closed, and never
/// taken by a [`Server`] of this process afterwards.
pub(crate) fn closed_port() -> SocketAddr {
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let a = l.local_addr().unwrap();
    // Recorded while still bound, so no server can take it in between.
    CLOSED.lock().unwrap().push(a.port());
    drop(l);
    a
}

/// A Chat Completions answer body with `content` and, when given, the
/// usage counts.
pub(crate) fn answer(content: &str, usage: Option<(u64, u64)>) -> Vec<u8> {
    let mut v = serde_json::json!({
        "id": "test-id",
        "object": "chat.completion",
        "choices": [{
            "index": 0,
            "message": {"role": "assistant", "content": content},
            "finish_reason": "stop",
        }],
    });
    if let Some((i, o)) = usage {
        v["usage"] = serde_json::json!({"prompt_tokens": i, "completion_tokens": o});
    }
    serde_json::to_vec(&v).unwrap()
}

/// Standard base64 (RFC 4648 section 4) of `b`, to look for an encoded
/// key in the outputs.
pub(crate) fn base64(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in b.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                out.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[test]
fn base64_matches_the_rfc_examples() {
    // RFC 4648 section 10.
    for (i, o) in [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
    ] {
        assert_eq!(base64(i.as_bytes()), o);
    }
}

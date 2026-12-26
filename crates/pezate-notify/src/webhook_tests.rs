// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The webhook against a local HTTPS receiver on 127.0.0.1, with a test CA
//! and server certificates made here. No network beyond loopback.
//!
//! The receiver is on loopback, which the address check always refuses,
//! so the channel is made with [`Webhook::for_test`]: it trusts the test
//! CA besides the system store and connects to the given address without
//! the check. That constructor only exists in tests (`#[cfg(test)]`); no
//! setting reaches it. The check itself is tested on given lists.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::sign::Signer;
use openssl::ssl::{SslAcceptor, SslMethod};
use openssl::x509::extension::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
};
use openssl::x509::{X509Builder, X509NameBuilder, X509};
use pezate_config::webhook::{parse_key, parse_url, Host, Webhook as Destination};
use pezate_config::NotifyFormat;
use pezate_plan_model::notify::Notification;
use serde_json::json;

use crate::channel::{Channel, Journal};
use crate::config::WebhookSettings;
use crate::event_kind;
use crate::run::run_channels;
use crate::tests::{done, verify, Env, NOW};
use crate::webhook::{
    check_resolved, parse_status, request, resolve, signature, Webhook, USER_AGENT,
};

const KEY_HEX: &str = "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b";
const URL: &[u8] = b"https://localhost/hook/secret-path?x=1";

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
    // Valid from a day ago, not from now: `now` here is the wall clock in
    // whole seconds, and the client checks it again a moment later. The
    // wall clock can step back (a time sync; seen on WSL2 under load), and
    // then the client sees "certificate is not yet valid" and the test
    // gets `webhook_tls_failed` instead of what it is about.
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

/// A CA and its key.
struct Ca {
    cert: X509,
    key: PKey<Private>,
}

impl Ca {
    fn new(cn: &str) -> Ca {
        let key = new_key();
        let cert = cert(cn, &key, None, None);
        Ca { cert, key }
    }

    /// A server certificate for `dns`, and its key.
    fn leaf(&self, dns: &str) -> (X509, PKey<Private>) {
        let key = new_key();
        let c = cert(dns, &key, Some((&self.cert, &self.key)), Some(dns));
        (c, key)
    }
}

/// What the receiver does with a connection.
#[derive(Clone, Copy)]
enum Act {
    /// Read the request, answer with this head.
    Reply(&'static str),
    /// Read the request, wait this long, then answer 200.
    SlowReply(Duration),
    /// Accept TCP and say nothing (no TLS).
    Silent(Duration),
    /// Finish TLS, then read nothing for this long.
    Deaf(Duration),
    /// Read the request, then send a 200 head one byte per this long.
    Drip(Duration),
}

/// A request as received.
#[derive(Debug, Clone)]
struct Got {
    head: String,
    body: Vec<u8>,
}

impl Got {
    fn header(&self, name: &str) -> Option<String> {
        self.head.lines().find_map(|l| {
            let (k, v) = l.split_once(": ")?;
            (k == name).then(|| v.to_string())
        })
    }
}

/// A local HTTPS receiver on 127.0.0.1.
struct Server {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    conns: Arc<AtomicUsize>,
    got: Arc<Mutex<Vec<Got>>>,
    handle: Option<std::thread::JoinHandle<()>>,
}

fn read_request(s: &mut impl Read) -> Option<Got> {
    let mut buf = Vec::new();
    let mut b = [0u8; 1024];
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
    fn start(chain: (X509, PKey<Private>), act: Act) -> Server {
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
        let handle = std::thread::spawn(move || {
            while !st.load(Ordering::Relaxed) {
                let Ok((tcp, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                };
                cn.fetch_add(1, Ordering::Relaxed);
                tcp.set_nonblocking(false).unwrap();
                let (acc, gt) = (acceptor.clone(), gt.clone());
                std::thread::spawn(move || serve(&acc, tcp, act, &gt));
            }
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
    fn finish(mut self) -> (Vec<Got>, usize) {
        // Give the connection threads time to record what they read.
        std::thread::sleep(Duration::from_millis(50));
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            h.join().unwrap();
        }
        let got = self.got.lock().unwrap().clone();
        (got, self.conns.load(Ordering::Relaxed))
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn serve(acc: &SslAcceptor, tcp: TcpStream, act: Act, got: &Mutex<Vec<Got>>) {
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
    if let Act::Silent(d) = act {
        std::thread::sleep(d);
        return;
    }
    let Ok(mut tls) = acc.accept(tcp) else {
        return;
    };
    if let Act::Deaf(d) = act {
        std::thread::sleep(d);
        return;
    }
    let Some(req) = read_request(&mut tls) else {
        return;
    };
    got.lock().unwrap().push(req);
    if let Act::Drip(d) = act {
        for b in b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n" {
            std::thread::sleep(d);
            if tls.write_all(&[*b]).and_then(|()| tls.flush()).is_err() {
                return;
            }
        }
        let _ = tls.shutdown();
        return;
    }
    let head = match act {
        Act::Reply(h) => h,
        Act::SlowReply(d) => {
            std::thread::sleep(d);
            "HTTP/1.1 200 OK"
        }
        Act::Silent(_) | Act::Deaf(_) | Act::Drip(_) => return,
    };
    let _ = tls
        .write_all(format!("{head}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes());
    let _ = tls.shutdown();
}

fn settings(format: NotifyFormat, timeout_sec: u32, retries: u32) -> WebhookSettings {
    let url = parse_url(URL, &[Host::Name("localhost".to_string())], false).unwrap();
    let key = parse_key(KEY_HEX.as_bytes()).unwrap();
    WebhookSettings {
        webhook: Destination { url, key },
        allow_private: false,
        timeout_sec,
        retries,
        format,
        include: Vec::new(),
    }
}

fn hook(ca: &Ca, addr: SocketAddr, timeout_sec: u32, retries: u32) -> Webhook {
    Webhook::for_test(
        settings(NotifyFormat::Pezate, timeout_sec, retries),
        &ca.cert,
        vec![addr],
    )
    .unwrap()
}

fn key_bytes() -> Vec<u8> {
    parse_key(KEY_HEX.as_bytes()).unwrap().bytes().to_vec()
}

fn hmac_hex(data: &[u8]) -> String {
    let k = PKey::hmac(&key_bytes()).unwrap();
    let mut s = Signer::new(MessageDigest::sha256(), &k).unwrap();
    s.update(data).unwrap();
    crate::webhook::hex(&s.sign_to_vec().unwrap())
}

/// The ports [`closed_port`] has handed out in this process. A
/// [`Server`] never listens on one: the tests run in parallel, and a port
/// that was bound and closed is free for the next bind, so without this a
/// later server could get it and a test meant to meet a refusal would
/// reach another test's server (and that server would count a connection
/// it was not sent).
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

/// An address nothing listens on: bound, then closed, and never taken by
/// a [`Server`] of this process afterwards.
fn closed_port() -> SocketAddr {
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let a = l.local_addr().unwrap();
    // Recorded while still bound, so no server can take it in between.
    CLOSED.lock().unwrap().push(a.port());
    drop(l);
    a
}

#[test]
fn a_signed_post_is_delivered_on_2xx() {
    let ca = Ca::new("pezate test CA");
    let srv = Server::start(ca.leaf("localhost"), Act::Reply("HTTP/1.1 204 No Content"));
    let mut w = hook(&ca, srv.addr, 5, 3);
    let n = done(1);
    let d = w.deliver(&n).unwrap();
    let (got, conns) = srv.finish();
    assert_eq!((got.len(), conns), (1, 1));
    let g = &got[0];
    // The body is the canonical payload.
    assert_eq!(g.body, n.encode().unwrap());
    // The head: the request line and exactly these headers, in order.
    let lines: Vec<&str> = g.head.lines().collect();
    assert_eq!(lines[0], "POST /hook/secret-path?x=1 HTTP/1.1");
    let names: Vec<&str> = lines[1..]
        .iter()
        .map(|l| l.split_once(": ").unwrap().0)
        .collect();
    assert_eq!(
        names,
        [
            "Host",
            "Content-Type",
            "Content-Length",
            "User-Agent",
            "X-Pezate-Timestamp",
            "X-Pezate-Delivery",
            "X-Pezate-Signature",
            "Connection"
        ]
    );
    assert_eq!(g.header("Host").unwrap(), "localhost");
    assert_eq!(g.header("Content-Type").unwrap(), "application/json");
    assert_eq!(
        g.header("Content-Length").unwrap(),
        g.body.len().to_string()
    );
    assert_eq!(
        g.header("User-Agent").unwrap(),
        format!("pezate-notify/{}", env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(g.header("X-Pezate-Delivery").unwrap(), "1");
    assert_eq!(g.header("Connection").unwrap(), "close");
    // The signature verifies with the key over "<timestamp>.<body>".
    let ts = g.header("X-Pezate-Timestamp").unwrap();
    let t: u64 = ts.parse().unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(now.abs_diff(t) < 60);
    let mut signed = format!("{ts}.").into_bytes();
    signed.extend_from_slice(&g.body);
    assert_eq!(
        g.header("X-Pezate-Signature").unwrap(),
        format!("v1={}", hmac_hex(&signed))
    );
    // What is logged.
    let h = d.http.unwrap();
    assert_eq!((h.target_host.as_str(), h.http_status), ("localhost", 204));
    assert_eq!(
        h.body_sha256,
        crate::webhook::hex(&openssl::sha::sha256(&g.body))
    );
}

#[test]
fn a_run_logs_the_delivery_without_the_path_or_the_key() {
    let ca = Ca::new("pezate test CA");
    let srv = Server::start(ca.leaf("localhost"), Act::Reply("HTTP/1.1 200 OK"));
    let e = Env::new("hookrun");
    e.spool(&done(1));
    let mut j = Journal::new(Vec::new(), false);
    let mut w = hook(&ca, srv.addr, 5, 3);
    let r = run_channels(&e.s, NOW, &mut [&mut j, &mut w]).unwrap();
    assert_eq!((r.sent.clone(), r.failed, r.pending), (vec![1], 0, 0));
    let sent = e.of(event_kind::NOTIFY_SENT);
    assert_eq!(sent.len(), 2);
    let s = &sent[1];
    assert_eq!(s["channel"], "webhook");
    assert_eq!(s["target_host"], "localhost");
    assert_eq!(
        (s["id"].clone(), s["attempt"].clone()),
        (json!(1), json!(1))
    );
    assert_eq!(s["http_status"], 200);
    assert!(s["ms"].is_u64());
    let body = done(1).encode().unwrap();
    assert_eq!(
        s["body_sha256"],
        crate::webhook::hex(&openssl::sha::sha256(&body))
    );
    let log = std::fs::read_to_string(&e.s.audit_log).unwrap();
    assert!(
        !log.contains("secret-path") && !log.contains("0b0b0b"),
        "{log}"
    );
    srv.finish();
    verify(&e);
}

#[test]
fn a_500_is_tried_again_on_a_later_run_and_given_up_after_the_last() {
    let ca = Ca::new("pezate test CA");
    let e = Env::new("hook500");
    e.spool(&done(1));

    // Run 1: 500, kept for 10 s later.
    let srv = Server::start(ca.leaf("localhost"), Act::Reply("HTTP/1.1 500 Oops"));
    let mut j = Journal::new(Vec::new(), false);
    let r = run_channels(&e.s, NOW, &mut [&mut j, &mut hook(&ca, srv.addr, 5, 2)]).unwrap();
    assert_eq!((r.sent.clone(), r.failed, r.pending), (vec![1], 1, 1));
    assert_eq!(srv.finish().1, 1);
    assert_eq!(
        e.of(event_kind::NOTIFY_FAILED),
        vec![
            json!({"id": 1, "kind": "done", "channel": "webhook", "code": "webhook_http_500",
                    "attempt": 1, "next_attempt": "2026-11-24T03:00:10Z"})
        ]
    );
    let p = &e.cursor().pending;
    assert_eq!((p.len(), p[0].attempt, p[0].payload.id), (1, 1, 1));

    // Run 2, 5 s later: not yet; nothing is attempted.
    let srv = Server::start(ca.leaf("localhost"), Act::Reply("HTTP/1.1 200 OK"));
    let mut j = Journal::new(Vec::new(), false);
    let r = run_channels(&e.s, NOW + 5, &mut [&mut j, &mut hook(&ca, srv.addr, 5, 2)]).unwrap();
    assert_eq!((r.failed, r.pending), (0, 1));
    assert_eq!(srv.finish().1, 0);

    // Run 3, 10 s later: 500 again; attempt 2, next after 60 s.
    let srv = Server::start(ca.leaf("localhost"), Act::Reply("HTTP/1.1 500 Oops"));
    let mut j = Journal::new(Vec::new(), false);
    let r = run_channels(
        &e.s,
        NOW + 10,
        &mut [&mut j, &mut hook(&ca, srv.addr, 5, 2)],
    )
    .unwrap();
    assert_eq!((r.failed, r.pending), (1, 1));
    srv.finish();
    assert_eq!(
        e.of(event_kind::NOTIFY_FAILED)[1]["next_attempt"],
        "2026-11-24T03:01:10Z"
    );

    // Run 4: 200 on attempt 3; the journal did not deliver it again.
    let srv = Server::start(ca.leaf("localhost"), Act::Reply("HTTP/1.1 200 OK"));
    let mut j = Journal::new(Vec::new(), false);
    let r = run_channels(
        &e.s,
        NOW + 70,
        &mut [&mut j, &mut hook(&ca, srv.addr, 5, 2)],
    )
    .unwrap();
    assert_eq!((r.sent.len(), r.failed, r.pending), (0, 0, 0));
    assert!(j.into_inner().is_empty());
    let (got, _) = srv.finish();
    assert_eq!(got[0].header("X-Pezate-Delivery").unwrap(), "1");
    let sent = e.of(event_kind::NOTIFY_SENT);
    let last = sent.last().unwrap();
    assert_eq!(
        (last["channel"].clone(), last["attempt"].clone()),
        (json!("webhook"), json!(3))
    );
    assert!(e.cursor().pending.is_empty());
    assert!(e.of(event_kind::NOTIFY_GAVE_UP).is_empty());

    // With no retries left, the failure is given up at once.
    e.spool(&done(2));
    let srv = Server::start(ca.leaf("localhost"), Act::Reply("HTTP/1.1 503 Busy"));
    let mut j = Journal::new(Vec::new(), false);
    run_channels(
        &e.s,
        NOW + 80,
        &mut [&mut j, &mut hook(&ca, srv.addr, 5, 0)],
    )
    .unwrap();
    srv.finish();
    assert_eq!(
        e.of(event_kind::NOTIFY_GAVE_UP),
        vec![json!({"id": 2, "kind": "done", "channel": "webhook",
                    "code": "webhook_http_503", "attempts": 1})]
    );
    assert_eq!(
        e.of(event_kind::NOTIFY_FAILED).last().unwrap()["next_attempt"],
        json!(null)
    );
    assert!(e.cursor().pending.is_empty());
    verify(&e);
}

#[test]
fn after_a_failure_the_rest_of_the_run_is_deferred() {
    let ca = Ca::new("pezate test CA");
    let e = Env::new("hookdefer");
    e.spool(&done(1));
    e.spool(&crate::tests::note(
        2,
        pezate_plan_model::notify::Kind::Done,
        "pp-2",
    ));
    let mut j = Journal::new(Vec::new(), false);
    let r = run_channels(
        &e.s,
        NOW,
        &mut [&mut j, &mut hook(&ca, closed_port(), 2, 3)],
    )
    .unwrap();
    assert_eq!((r.sent.len(), r.failed, r.pending), (2, 1, 2));
    assert_eq!(
        e.of(event_kind::NOTIFY_FAILED)[0]["code"],
        "webhook_connect_failed"
    );
    assert_eq!(
        e.of(event_kind::NOTIFY_DEFERRED),
        vec![json!({"channel": "webhook", "count": 1, "code": "webhook_connect_failed"})]
    );
    let p = e.cursor().pending;
    assert_eq!(
        p.iter()
            .map(|p| (p.payload.id, p.attempt))
            .collect::<Vec<_>>(),
        vec![(1, 1), (2, 0)]
    );
    // Without the webhook configured, the kept deliveries are given up.
    let mut j = Journal::new(Vec::new(), false);
    run_channels(&e.s, NOW + 20, &mut [&mut j]).unwrap();
    let gave: Vec<_> = e
        .of(event_kind::NOTIFY_GAVE_UP)
        .iter()
        .map(|v| v["code"].clone())
        .collect();
    assert_eq!(gave, vec![json!("channel_off"), json!("channel_off")]);
    assert!(e.cursor().pending.is_empty());
    verify(&e);
}

#[test]
fn a_redirect_is_not_followed() {
    let ca = Ca::new("pezate test CA");
    let srv = Server::start(
        ca.leaf("localhost"),
        Act::Reply("HTTP/1.1 302 Found\r\nLocation: https://localhost/elsewhere"),
    );
    let mut w = hook(&ca, srv.addr, 5, 3);
    assert_eq!(w.deliver(&done(1)).unwrap_err(), "webhook_http_302");
    let (got, conns) = srv.finish();
    assert_eq!((got.len(), conns), (1, 1));
}

#[test]
fn a_slow_server_times_out() {
    let ca = Ca::new("pezate test CA");
    // Answers too late.
    let srv = Server::start(ca.leaf("localhost"), Act::SlowReply(Duration::from_secs(4)));
    let mut w = hook(&ca, srv.addr, 1, 3);
    let t = Instant::now();
    assert_eq!(w.deliver(&done(1)).unwrap_err(), "webhook_timeout");
    assert!(
        t.elapsed() < Duration::from_millis(2500),
        "{:?}",
        t.elapsed()
    );
    drop(srv);
    // Never starts TLS.
    let srv = Server::start(ca.leaf("localhost"), Act::Silent(Duration::from_secs(4)));
    let mut w = hook(&ca, srv.addr, 1, 3);
    let t = Instant::now();
    assert_eq!(w.deliver(&done(1)).unwrap_err(), "webhook_timeout");
    assert!(
        t.elapsed() < Duration::from_millis(2500),
        "{:?}",
        t.elapsed()
    );
}

#[test]
fn a_wrong_host_name_fails_tls() {
    let ca = Ca::new("pezate test CA");
    let srv = Server::start(ca.leaf("other.example"), Act::Reply("HTTP/1.1 200 OK"));
    let mut w = hook(&ca, srv.addr, 5, 3);
    assert_eq!(w.deliver(&done(1)).unwrap_err(), "webhook_tls_failed");
    let (got, conns) = srv.finish();
    assert_eq!((got.len(), conns), (0, 1));
}

#[test]
fn an_untrusted_certificate_fails_tls() {
    let trusted = Ca::new("pezate test CA");
    let other = Ca::new("someone else's CA");
    let srv = Server::start(other.leaf("localhost"), Act::Reply("HTTP/1.1 200 OK"));
    let mut w = hook(&trusted, srv.addr, 5, 3);
    assert_eq!(w.deliver(&done(1)).unwrap_err(), "webhook_tls_failed");
    // A self-signed server certificate is refused as well.
    let k = new_key();
    let selfsigned = cert("localhost", &k, None, None);
    let srv2 = Server::start((selfsigned, k), Act::Reply("HTTP/1.1 200 OK"));
    let mut w = hook(&trusted, srv2.addr, 5, 3);
    assert_eq!(w.deliver(&done(1)).unwrap_err(), "webhook_tls_failed");
    assert_eq!(srv.finish().0.len(), 0);
    assert_eq!(srv2.finish().0.len(), 0);
}

#[test]
fn a_refused_connection_fails() {
    let ca = Ca::new("pezate test CA");
    let mut w = hook(&ca, closed_port(), 2, 3);
    assert_eq!(w.deliver(&done(1)).unwrap_err(), "webhook_connect_failed");
}

#[test]
fn the_proxy_variables_are_ignored() {
    // A proxy on a closed port: if it were used, the delivery would fail.
    let proxy = format!("http://{}", closed_port());
    for v in ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"] {
        std::env::set_var(v, &proxy);
    }
    let ca = Ca::new("pezate test CA");
    let srv = Server::start(ca.leaf("localhost"), Act::Reply("HTTP/1.1 200 OK"));
    let mut w = hook(&ca, srv.addr, 5, 3);
    let ok = w.deliver(&done(1));
    for v in ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"] {
        std::env::remove_var(v);
    }
    assert!(ok.is_ok(), "{ok:?}");
    // The request came straight to the receiver, in origin form (a proxy
    // would get CONNECT or an absolute URL).
    let (got, _) = srv.finish();
    assert!(got[0].head.starts_with("POST /hook/"), "{}", got[0].head);
    // And the source has no proxy handling at all.
    let src = include_str!("webhook.rs").to_ascii_lowercase();
    assert!(!src.contains("env::var"));
}

#[test]
fn a_mixed_list_of_addresses_is_refused_whole() {
    let a = |s: &str| -> SocketAddr { SocketAddr::new(s.parse::<IpAddr>().unwrap(), 443) };
    let public = a("93.184.216.34");
    let public6 = a("2606:2800:220:1:248:1893:25c8:1946");
    assert_eq!(check_resolved(&[public, public6], false), Ok(()));
    for bad in [
        "127.0.0.1",
        "169.254.169.254",
        "::1",
        "::ffff:127.0.0.1",
        "fe80::1",
        "0.0.0.0",
        "224.0.0.1",
    ] {
        assert_eq!(
            check_resolved(&[public, a(bad)], true),
            Err("webhook_address_refused"),
            "{bad}"
        );
        assert_eq!(
            check_resolved(&[a(bad), public], true),
            Err("webhook_address_refused"),
            "{bad}"
        );
    }
    // Private addresses only with allow_private.
    let private = a("10.1.2.3");
    assert_eq!(
        check_resolved(&[public, private], false),
        Err("webhook_address_refused")
    );
    assert_eq!(check_resolved(&[public, private], true), Ok(()));
    assert_eq!(check_resolved(&[], true), Err("webhook_resolve_failed"));
    // A literal is not resolved.
    let deadline = Instant::now() + Duration::from_secs(1);
    assert_eq!(
        resolve(&Host::V4(Ipv4Addr::new(10, 1, 2, 3)), deadline).unwrap(),
        vec![private]
    );
}

#[test]
fn the_status_line_is_all_that_is_read() {
    for (text, want) in [
        (&b"HTTP/1.1 200 OK\r\n"[..], Some(200)),
        (b"HTTP/1.0 204\r\n", Some(204)),
        (b"HTTP/1.1 302 Found\r\nLocation: x\r\n", Some(302)),
        (b"HTTP/1.1 500 \n", Some(500)),
        (b"HTTP/2 200\r\n", None),
        (b"HTTP/1.1 2000 OK\r\n", None),
        (b"HTTP/1.1 099 x\r\n", None),
        (b"HTTP/1.1 600 x\r\n", None),
        (b"HTTP/1.1 20a\r\n", None),
        (b"HTTP/1.1 200 OK", None),
        (b"http/1.1 200 OK\r\n", None),
        (b"", None),
    ] {
        assert_eq!(
            parse_status(text),
            want,
            "{}",
            String::from_utf8_lossy(text)
        );
    }
}

#[test]
fn the_signature_and_the_request_bytes() {
    // Computed independently: HMAC-SHA256, key 32 bytes of 0x0b, over
    // "1795489200.{\"a\":1}".
    let key = key_bytes();
    assert_eq!(
        signature(&key, 1_795_489_200, br#"{"a":1}"#).unwrap(),
        "v1=a42eef6253288486713d853cea8f1bb4ce715a691148f52b8f18ece3e2596883"
    );
    let url = parse_url(URL, &[Host::Name("localhost".to_string())], false).unwrap();
    let k = parse_key(KEY_HEX.as_bytes()).unwrap();
    let req = request(&url, br#"{"a":1}"#, 1_795_489_200, 7, &k).unwrap();
    assert_eq!(
        String::from_utf8(req).unwrap(),
        format!(
            "POST /hook/secret-path?x=1 HTTP/1.1\r\nHost: localhost\r\n\
             Content-Type: application/json\r\nContent-Length: 7\r\n\
             User-Agent: {USER_AGENT}\r\nX-Pezate-Timestamp: 1795489200\r\n\
             X-Pezate-Delivery: 7\r\n\
             X-Pezate-Signature: v1=a42eef6253288486713d853cea8f1bb4ce715a691148f52b8f18ece3e2596883\r\n\
             Connection: close\r\n\r\n{{\"a\":1}}"
        )
    );
    assert_eq!(
        USER_AGENT,
        concat!("pezate-notify/", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn the_slack_body_through_the_channel() {
    let ca = Ca::new("pezate test CA");
    let w = Webhook::for_test(
        settings(NotifyFormat::Slack, 5, 0),
        &ca.cert,
        vec![closed_port()],
    )
    .unwrap();
    let mut n: Notification = done(1);
    n.codes = vec!["healthcheck_ok".to_string()];
    let body = w.body(&n).unwrap();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        v,
        json!({"mrkdwn": false,
               "text": "pezate info: Plan pp-1 was applied and checked. State: done. Codes: healthcheck_ok."})
    );
}

/// A done payload whose codes end with check marks: the Slack text counts
/// them and points to `pezate status`; the pezate body carries the same
/// codes as they are (the receiver counts them), in the canonical bytes.
/// The same number as the journal line.
#[test]
fn the_warnings_of_a_done_payload_in_both_formats() {
    let ca = Ca::new("pezate test CA");
    let mut n: Notification = done(1);
    n.codes = vec![
        "healthcheck_ok".to_string(),
        "unit_masked".to_string(),
        "unit_can_be_triggered".to_string(),
    ];
    let body = |format| {
        let w = Webhook::for_test(settings(format, 5, 0), &ca.cert, vec![closed_port()]).unwrap();
        w.body(&n).unwrap()
    };
    let slack: serde_json::Value = serde_json::from_slice(&body(NotifyFormat::Slack)).unwrap();
    assert_eq!(
        slack,
        json!({"mrkdwn": false, "text": "pezate info: Plan pp-1 was applied and checked. State: done. \
            Codes: healthcheck_ok. Warnings: 2 (unit_masked, unit_can_be_triggered). \
            See: pezate status pp-1."})
    );
    let generic = body(NotifyFormat::Pezate);
    assert_eq!(generic, n.encode().unwrap());
    let v: serde_json::Value = serde_json::from_slice(&generic).unwrap();
    assert_eq!(
        v["codes"],
        json!(["healthcheck_ok", "unit_masked", "unit_can_be_triggered"])
    );
    assert_eq!(crate::slack::warnings(&n).len(), 2);
    assert!(crate::channel::journal_line(&n, "journal", true)
        .ends_with(" channel=journal warnings=2 see=\"pezate status pp-1\""));
}

/// The generic body carries `audit_overdue` as is, in the canonical bytes.
#[test]
fn the_generic_body_of_audit_overdue() {
    use pezate_plan_model::notify::Kind;
    let ca = Ca::new("pezate test CA");
    let w = Webhook::for_test(
        settings(NotifyFormat::Pezate, 5, 0),
        &ca.cert,
        vec![closed_port()],
    )
    .unwrap();
    let mut n = crate::tests::note(4, Kind::AuditOverdue, "pp-4");
    n.codes = vec!["audit_overdue".to_string()];
    let body = w.body(&n).unwrap();
    assert_eq!(body, n.encode().unwrap());
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["kind"], "audit_overdue");
    assert_eq!(v["severity"], "warning");
    assert_eq!(v["state"], "pending");
}

/// The pezate body carries `included` only for the lists `[notify]
/// include` names in the notifier's own settings; Slack lists them too.
#[test]
fn the_included_lists_in_the_body() {
    use pezate_config::NotifyInclude;
    use pezate_plan_model::notify::Included;
    let ca = Ca::new("pezate test CA");
    let mut n: Notification = done(1);
    n.included = Included::build(
        Some(&["openssl".to_string()]),
        Some(&["CVE-2026-0001".to_string()]),
    );
    let body = |format, include: Vec<NotifyInclude>| {
        let mut s = settings(format, 5, 0);
        s.include = include;
        let w = Webhook::for_test(s, &ca.cert, vec![closed_port()]).unwrap();
        String::from_utf8(w.body(&n).unwrap()).unwrap()
    };
    let both = body(
        NotifyFormat::Pezate,
        vec![NotifyInclude::Packages, NotifyInclude::Cves],
    );
    assert_eq!(both.as_bytes(), n.encode().unwrap());
    assert!(both.contains(r#""items":["openssl"]"#), "{both}");
    let cves = body(NotifyFormat::Pezate, vec![NotifyInclude::Cves]);
    assert!(cves.contains(r#""packages":null"#), "{cves}");
    assert!(
        cves.contains(r#""cves_claimed":{"invalid":0,"items":["CVE-2026-0001"]"#),
        "{cves}"
    );
    // Not configured here: left out entirely, the codes-only bytes.
    let none = body(NotifyFormat::Pezate, Vec::new());
    assert_eq!(none.as_bytes(), done(1).encode().unwrap());
    let slack = body(NotifyFormat::Slack, vec![NotifyInclude::Packages]);
    let v: serde_json::Value = serde_json::from_str(&slack).unwrap();
    assert_eq!(
        v["text"],
        "pezate info: Plan pp-1 was applied and checked. State: done.\nPackages: openssl."
    );
}

/// The notifier's code for every error of the shared client, pinned: the
/// codes are in the log and the audit trail, so a change to the client
/// (such as its separate connect deadline) must not change them.
#[test]
fn the_client_failure_codes_are_pinned() {
    use crate::https::Error as E;
    let table = [
        (E::TlsSetup, "webhook_tls_setup"),
        (E::Resolve, "webhook_resolve_failed"),
        (E::AddressRefused, "webhook_address_refused"),
        (E::Connect, "webhook_connect_failed"),
        (E::Tls, "webhook_tls_failed"),
        (E::Timeout, "webhook_timeout"),
        (E::ConnectTimeout, "webhook_timeout"),
        (E::BadResponse, "webhook_bad_response"),
        (E::HeadTooLarge, "webhook_bad_response"),
        (E::TooLarge, "webhook_bad_response"),
        (E::TransferEncoding, "webhook_bad_response"),
        (E::ContentEncoding, "webhook_bad_response"),
        (E::Sink, "webhook_bad_response"),
    ];
    for (e, want) in table {
        assert_eq!(crate::webhook::code(e), want, "{e:?}");
    }
}

mod split {
    //! `Client::fetch_split` against the local receiver: each stage is
    //! held to its own deadline, and a failure says its stage.

    use super::*;
    use crate::https::{Caps, Client, Deadlines, Error, Failure, Origin, Stage};

    const CAPS: Caps = Caps {
        max_head: 8192,
        max_body: 1024,
    };

    fn client(ca: &Ca, addr: SocketAddr) -> Client {
        Client::for_test(&ca.cert, vec![addr]).unwrap()
    }

    fn origin() -> Origin {
        Origin::public(Host::Name("localhost".to_string()))
    }

    fn req() -> Vec<u8> {
        b"POST /x HTTP/1.0\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}".to_vec()
    }

    fn by(connect: u64, send: u64, answer: u64) -> Deadlines {
        let now = Instant::now();
        Deadlines {
            connect_by: now + Duration::from_millis(connect),
            send_by: now + Duration::from_millis(send),
            answer_by: now + Duration::from_millis(answer),
        }
    }

    fn split(c: &Client, req: &[u8], d: Deadlines) -> Result<u16, Failure> {
        let mut sink = Vec::new();
        c.fetch_split(&origin(), req, d, CAPS, &mut sink)
            .map(|f| f.head.status)
    }

    fn assert_quick(t: Instant) {
        assert!(
            t.elapsed() < Duration::from_millis(2500),
            "{:?}",
            t.elapsed()
        );
    }

    #[test]
    fn an_answer_in_time_is_returned() {
        let ca = Ca::new("pezate test CA");
        let srv = Server::start(ca.leaf("localhost"), Act::Reply("HTTP/1.1 200 OK"));
        let c = client(&ca, srv.addr);
        assert_eq!(split(&c, &req(), by(5000, 5000, 5000)), Ok(200));
        let (got, _) = srv.finish();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].body, b"{}");
    }

    #[test]
    fn no_handshake_by_the_connect_deadline_is_a_connect_timeout() {
        let ca = Ca::new("pezate test CA");
        let srv = Server::start(ca.leaf("localhost"), Act::Silent(Duration::from_secs(4)));
        let c = client(&ca, srv.addr);
        let t = Instant::now();
        let f = split(&c, &req(), by(300, 10_000, 10_000)).unwrap_err();
        assert_quick(t);
        assert_eq!(
            f,
            Failure {
                error: Error::ConnectTimeout,
                stage: Stage::Connect
            }
        );
        assert!(f.may_retry());
        // The one-deadline exchange: the same stall comes after the TCP
        // connection was made, so it is a plain timeout.
        let t = Instant::now();
        let mut sink = Vec::new();
        let d = Instant::now() + Duration::from_millis(300);
        assert_eq!(
            c.fetch(&origin(), &req(), d, CAPS, &mut sink).unwrap_err(),
            Error::Timeout
        );
        assert_quick(t);
    }

    #[test]
    fn a_passed_connect_deadline_is_a_connect_timeout() {
        let ca = Ca::new("pezate test CA");
        let srv = Server::start(ca.leaf("localhost"), Act::Reply("HTTP/1.1 200 OK"));
        let c = client(&ca, srv.addr);
        let now = Instant::now();
        let d = Deadlines {
            connect_by: now,
            send_by: now + Duration::from_secs(5),
            answer_by: now + Duration::from_secs(5),
        };
        let f = split(&c, &req(), d).unwrap_err();
        assert_eq!((f.error, f.stage), (Error::ConnectTimeout, Stage::Connect));
        // The one-deadline exchange: a deadline that passed before the
        // TCP connection was made is a connect timeout too.
        let mut sink = Vec::new();
        assert_eq!(
            c.fetch(&origin(), &req(), now, CAPS, &mut sink)
                .unwrap_err(),
            Error::ConnectTimeout
        );
        assert!(sink.is_empty());
    }

    #[test]
    fn a_refused_connection_fails_in_the_connect_stage() {
        let ca = Ca::new("pezate test CA");
        let c = client(&ca, closed_port());
        let f = split(&c, &req(), by(2000, 2000, 2000)).unwrap_err();
        assert_eq!((f.error, f.stage), (Error::Connect, Stage::Connect));
        assert!(f.may_retry());
    }

    #[test]
    fn an_untrusted_certificate_fails_in_the_connect_stage() {
        let ca = Ca::new("pezate test CA");
        let other = Ca::new("other CA");
        let srv = Server::start(other.leaf("localhost"), Act::Reply("HTTP/1.1 200 OK"));
        let c = client(&ca, srv.addr);
        let f = split(&c, &req(), by(2000, 2000, 2000)).unwrap_err();
        assert_eq!((f.error, f.stage), (Error::Tls, Stage::Connect));
    }

    #[test]
    fn a_request_not_taken_by_the_send_deadline_is_not_retried() {
        let ca = Ca::new("pezate test CA");
        let srv = Server::start(ca.leaf("localhost"), Act::Deaf(Duration::from_secs(4)));
        let c = client(&ca, srv.addr);
        // Far more than the socket buffers of both ends hold, so the
        // writes stall while the receiver reads nothing.
        let mut big = req();
        big.resize(32 * 1024 * 1024, b' ');
        let t = Instant::now();
        let f = split(&c, &big, by(5000, 500, 10_000)).unwrap_err();
        assert_quick(t);
        assert_eq!(
            f,
            Failure {
                error: Error::Timeout,
                stage: Stage::Send
            }
        );
        assert!(!f.may_retry());
    }

    #[test]
    fn no_answer_by_the_answer_deadline_is_after_sending() {
        let ca = Ca::new("pezate test CA");
        let srv = Server::start(ca.leaf("localhost"), Act::SlowReply(Duration::from_secs(4)));
        let c = client(&ca, srv.addr);
        let t = Instant::now();
        let f = split(&c, &req(), by(5000, 5000, 500)).unwrap_err();
        assert_quick(t);
        assert_eq!(
            f,
            Failure {
                error: Error::Timeout,
                stage: Stage::Answer
            }
        );
        assert!(!f.may_retry());
        // The receiver had the whole request.
        let (got, _) = srv.finish();
        assert_eq!(got.len(), 1);
    }

    #[test]
    fn an_answer_sent_one_byte_at_a_time_is_cut_at_the_answer_deadline() {
        let ca = Ca::new("pezate test CA");
        // About 60 bytes at 100 ms each: some 6 s in all, each byte well
        // inside any socket timeout, so only the deadline can stop it.
        let srv = Server::start(ca.leaf("localhost"), Act::Drip(Duration::from_millis(100)));
        let c = client(&ca, srv.addr);
        let t = Instant::now();
        let f = split(&c, &req(), by(5000, 5000, 800)).unwrap_err();
        assert_quick(t);
        assert!(
            t.elapsed() >= Duration::from_millis(700),
            "{:?}",
            t.elapsed()
        );
        assert_eq!((f.error, f.stage), (Error::Timeout, Stage::Answer));
        assert!(!f.may_retry());
    }

    #[test]
    fn deadlines_in_reverse_order_end_and_do_not_hang() {
        let ca = Ca::new("pezate test CA");
        // A stall in the connect stage ends at connect_by, the latest.
        let srv = Server::start(ca.leaf("localhost"), Act::Silent(Duration::from_secs(4)));
        let c = client(&ca, srv.addr);
        let t = Instant::now();
        let f = split(&c, &req(), by(400, 200, 100)).unwrap_err();
        assert_quick(t);
        assert_eq!((f.error, f.stage), (Error::ConnectTimeout, Stage::Connect));
        drop(srv);
        // A stall in the answer stage ends at answer_by (passed or not
        // by the time the stage starts), well before connect_by.
        let srv = Server::start(ca.leaf("localhost"), Act::SlowReply(Duration::from_secs(4)));
        let c = client(&ca, srv.addr);
        let t = Instant::now();
        let f = split(&c, &req(), by(3000, 2000, 300)).unwrap_err();
        assert_quick(t);
        assert_eq!((f.error, f.stage), (Error::Timeout, Stage::Answer));
        drop(srv);
        // A fast server with every deadline already passed: the call
        // returns at once with a connect-stage failure.
        let srv = Server::start(ca.leaf("localhost"), Act::Reply("HTTP/1.1 200 OK"));
        let c = client(&ca, srv.addr);
        let now = Instant::now();
        let d = Deadlines {
            connect_by: now,
            send_by: now,
            answer_by: now,
        };
        let t = Instant::now();
        let f = split(&c, &req(), d).unwrap_err();
        assert_quick(t);
        assert_eq!((f.error, f.stage), (Error::ConnectTimeout, Stage::Connect));
    }

    #[test]
    fn a_bad_answer_is_after_sending() {
        let ca = Ca::new("pezate test CA");
        let srv = Server::start(ca.leaf("localhost"), Act::Reply("HTTP/9 200 OK"));
        let c = client(&ca, srv.addr);
        let f = split(&c, &req(), by(5000, 5000, 5000)).unwrap_err();
        assert_eq!((f.error, f.stage), (Error::BadResponse, Stage::Answer));
        assert!(!f.may_retry());
    }
}

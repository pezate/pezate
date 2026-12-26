// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The fetcher against a local HTTPS server on 127.0.0.1, with a test CA
//! and server certificate made here. No network beyond loopback, and no
//! real source is ever reached.
//!
//! The server is on loopback, which the address check always refuses, so
//! the client is made with `Client::for_test`: it trusts the test CA
//! besides the system store and connects to the given address without
//! the check. That constructor only exists in tests (`#[cfg(test)]`). The
//! check itself is tested with the real client.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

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
use serde_json::Value;

use crate::event_kind;
use crate::fetch::{self, Outcome, Settings};
use crate::https::{self, Client};
use crate::record::Record;
use crate::sources::{self, Source, USER_AGENT};
use crate::state::{self, State};

/// A directory removed at the end of the test.
pub(crate) struct Dir(pub(crate) PathBuf);

impl Dir {
    pub(crate) fn new(tag: &str) -> Dir {
        static N: AtomicUsize = AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!(
            "pezate-fetch-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
        Dir(p)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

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
    // gets `fetch_tls_failed` instead of what it is about.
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

    fn leaf(&self, dns: &str) -> (X509, PKey<Private>) {
        let key = new_key();
        let c = cert(dns, &key, Some((&self.cert, &self.key)), Some(dns));
        (c, key)
    }
}

/// What the server does with a connection.
#[derive(Clone)]
pub(crate) enum Act {
    /// Read the request head, send these bytes, close with TLS
    /// close_notify.
    Send(Vec<u8>),
    /// The same, but cut the TCP connection without close_notify.
    Cut(Vec<u8>),
    /// Read the request head, wait, then answer.
    Slow(Duration),
    /// Answer with the route of the request's path
    /// ([`Server::route`]), or a 404 when it has none.
    Route,
}

/// A local HTTPS server on 127.0.0.1 that records request heads.
pub(crate) struct Server {
    pub(crate) addr: SocketAddr,
    stop: Arc<AtomicBool>,
    conns: Arc<AtomicUsize>,
    heads: Arc<Mutex<Vec<String>>>,
    acts: Arc<Mutex<Vec<Act>>>,
    routes: Arc<Mutex<BTreeMap<String, Act>>>,
}

fn read_head(s: &mut impl Read) -> Option<String> {
    let mut buf = Vec::new();
    let mut b = [0u8; 1024];
    loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            return String::from_utf8(buf[..p].to_vec()).ok();
        }
        let k = s.read(&mut b).ok()?;
        if k == 0 {
            return None;
        }
        buf.extend_from_slice(&b[..k]);
    }
}

impl Server {
    /// A server that answers the n-th connection with `acts[n]` (the last
    /// one again after that).
    pub(crate) fn start(ca: &Ca, acts: Vec<Act>) -> Server {
        let chain = ca.leaf("localhost");
        let mut ab = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
        ab.set_certificate(&chain.0).unwrap();
        ab.set_private_key(&chain.1).unwrap();
        let acceptor = Arc::new(ab.build());
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let conns = Arc::new(AtomicUsize::new(0));
        let heads = Arc::new(Mutex::new(Vec::new()));
        let acts = Arc::new(Mutex::new(acts));
        let routes = Arc::new(Mutex::new(BTreeMap::new()));
        let (st, cn, hd, ac) = (stop.clone(), conns.clone(), heads.clone(), acts.clone());
        let rt = routes.clone();
        std::thread::spawn(move || {
            while !st.load(Ordering::Relaxed) {
                let Ok((tcp, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                };
                let n = cn.fetch_add(1, Ordering::Relaxed);
                tcp.set_nonblocking(false).unwrap();
                let act = {
                    let a = ac.lock().unwrap();
                    a.get(n).or(a.last()).cloned().unwrap()
                };
                let (acc, hd, rt) = (acceptor.clone(), hd.clone(), rt.clone());
                std::thread::spawn(move || serve(&acc, tcp, &act, &hd, &rt));
            }
        });
        Server {
            addr,
            stop,
            conns,
            heads,
            acts,
            routes,
        }
    }

    /// A server that answers every request by its path ([`Act::Route`]).
    pub(crate) fn routed(ca: &Ca) -> Server {
        Server::start(ca, vec![Act::Route])
    }

    /// Answer requests for `path` with `act` from now on.
    pub(crate) fn route(&self, path: &str, act: Act) {
        self.routes.lock().unwrap().insert(path.to_string(), act);
    }

    /// Forget the route of `path` (it answers 404).
    pub(crate) fn unroute(&self, path: &str) {
        self.routes.lock().unwrap().remove(path);
    }

    /// The paths requested so far, in order.
    pub(crate) fn paths(&self) -> Vec<String> {
        self.heads()
            .iter()
            .map(|h| h.split(' ').nth(1).unwrap_or("").to_string())
            .collect()
    }

    pub(crate) fn heads(&self) -> Vec<String> {
        std::thread::sleep(Duration::from_millis(30));
        self.heads.lock().unwrap().clone()
    }

    pub(crate) fn conns(&self) -> usize {
        self.conns.load(Ordering::Relaxed)
    }

    fn set(&self, acts: Vec<Act>) {
        *self.acts.lock().unwrap() = acts;
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn serve(
    acc: &SslAcceptor,
    tcp: TcpStream,
    act: &Act,
    heads: &Mutex<Vec<String>>,
    routes: &Mutex<BTreeMap<String, Act>>,
) {
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
    let raw = tcp.try_clone().unwrap();
    let Ok(mut tls) = acc.accept(tcp) else {
        return;
    };
    let Some(head) = read_head(&mut tls) else {
        return;
    };
    let path = head.split(' ').nth(1).unwrap_or("").to_string();
    heads.lock().unwrap().push(head);
    let routed;
    let act = match act {
        Act::Route => {
            routed = routes
                .lock()
                .unwrap()
                .get(&path)
                .cloned()
                .unwrap_or_else(|| reply("HTTP/1.0 404 Not Found\r\nContent-Length: 0"));
            &routed
        }
        other => other,
    };
    match act {
        Act::Send(b) => {
            let _ = tls.write_all(b);
            let _ = tls.shutdown();
        }
        Act::Cut(b) => {
            let _ = tls.write_all(b);
            let _ = tls.flush();
            let _ = raw.shutdown(std::net::Shutdown::Both);
        }
        Act::Slow(d) => {
            std::thread::sleep(*d);
            let _ = tls.write_all(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\n{}");
            let _ = tls.shutdown();
        }
        Act::Route => {}
    }
}

pub(crate) fn ok(body: &[u8], extra: &str) -> Act {
    let mut b = format!(
        "HTTP/1.0 200 OK\r\nContent-Length: {}\r\n{extra}\r\n",
        body.len()
    )
    .into_bytes();
    b.extend_from_slice(body);
    Act::Send(b)
}

pub(crate) fn reply(head: &str) -> Act {
    Act::Send(format!("{head}\r\n\r\n").into_bytes())
}

/// The test source: the real file names and interval, a loopback host
/// and a small cap.
const TEST_SOURCE: Source = Source {
    name: sources::UBUNTU_USN.name,
    host: "localhost",
    path: "/usn-db/database.json",
    file: sources::UBUNTU_USN.file,
    record: sources::UBUNTU_USN.record,
    max_bytes: 1024,
    min_interval: 3600,
    wait_when_unknown: false,
    osv: None,
    gzip: false,
    keep_newest: false,
    first_spread: 0,
};

/// [`TEST_SOURCE`] with the interval and the waiting of the real Ubuntu
/// notice database ([`sources::UBUNTU_USN`]).
const USN_DB_SOURCE: Source = Source {
    min_interval: sources::UBUNTU_USN.min_interval,
    wait_when_unknown: sources::UBUNTU_USN.wait_when_unknown,
    ..TEST_SOURCE
};

pub(crate) const T0: u64 = 1_795_489_200;

pub(crate) fn uid() -> u32 {
    fs::metadata("/proc/self").unwrap().uid()
}

struct Env {
    _dir: Dir,
    input: PathBuf,
    state: PathBuf,
    events: Vec<(String, Value)>,
    src: Source,
}

impl Env {
    fn new() -> Env {
        let d = Dir::new("run");
        let input = d.0.join("input");
        let state = d.0.join("fetch");
        for p in [&input, &state] {
            fs::create_dir(p).unwrap();
            fs::set_permissions(p, fs::Permissions::from_mode(0o700)).unwrap();
        }
        Env {
            _dir: d,
            input,
            state,
            events: Vec::new(),
            src: TEST_SOURCE,
        }
    }

    fn settings(&self, timeout: u64) -> Settings {
        Settings {
            input_dir: self.input.clone(),
            state_dir: self.state.clone(),
            machine_id: self.state.join("no-machine-id"),
            jitter_max_secs: 0,
            timeout: Duration::from_secs(timeout),
            uid: uid(),
            upstream_old_secs: 72 * 3600,
            sources_off: Vec::new(),
        }
    }

    fn run_with(&mut self, client: &Client, now: u64, timeout: u64) -> Vec<Outcome> {
        self.events.clear();
        let mut events = Vec::new();
        let s = self.settings(timeout);
        let out = fetch::run(
            &s,
            client,
            std::slice::from_ref(&self.src),
            &|| now,
            &mut |_| panic!("no delay with jitter 0"),
            &mut |e, v| {
                events.push((e.to_string(), v));
                Ok(())
            },
        )
        .unwrap();
        self.events = events;
        out
    }

    fn run(&mut self, srv: &Server, ca: &Ca, now: u64) -> Vec<Outcome> {
        let client = Client::for_test(&ca.cert, vec![srv.addr]).unwrap();
        self.run_with(&client, now, 5)
    }

    fn kinds(&self) -> Vec<&str> {
        self.events.iter().map(|(e, _)| e.as_str()).collect()
    }

    fn event(&self, kind: &str) -> &Value {
        &self.events.iter().find(|(e, _)| e == kind).unwrap().1
    }

    fn names(&self) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(&self.input)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        v.sort();
        v
    }

    fn data(&self) -> Vec<u8> {
        fs::read(self.input.join(TEST_SOURCE.file)).unwrap()
    }

    fn state(&self) -> State {
        state::read(&self.state, uid()).unwrap().unwrap()
    }
}

fn failed(out: &[Outcome]) -> &str {
    match out {
        [Outcome::Failed { code, .. }] => code,
        other => panic!("{other:?}"),
    }
}

const BODY: &[u8] = br#"{"USN-9999-1": {"id": "USN-9999-1"}}"#;

fn files() -> Vec<String> {
    let mut v = vec![TEST_SOURCE.file.to_string(), TEST_SOURCE.record.to_string()];
    v.sort();
    v
}

#[test]
fn a_fetch_writes_the_file_and_its_record_atomically() {
    let ca = Ca::new();
    let srv = Server::start(&ca, vec![ok(BODY, "ETag: \"v1\"\r\n")]);
    let mut e = Env::new();
    let out = e.run(&srv, &ca, T0);
    let sha = pezate_plan_model::hash_bytes(BODY);
    assert_eq!(
        out,
        vec![Outcome::Written {
            source: "ubuntu-usn",
            bytes: BODY.len() as u64,
            sha256: sha.clone()
        }]
    );
    assert_eq!(e.data(), BODY);
    // No temporary file is left; the file and the record are private.
    assert_eq!(e.names(), files());
    for f in files() {
        let m = fs::metadata(e.input.join(f)).unwrap();
        assert_eq!(m.mode() & 0o777, 0o600);
    }
    let rec: Record =
        serde_json::from_slice(&fs::read(e.input.join(TEST_SOURCE.record)).unwrap()).unwrap();
    assert_eq!(rec.schema, "pezate-fetch-record/1");
    assert_eq!(rec.source, "ubuntu-usn");
    assert_eq!(rec.url, "https://localhost/usn-db/database.json");
    assert_eq!(rec.file, "ubuntu-usn.json");
    assert_eq!(rec.fetched, "2026-11-24T03:00:00Z");
    assert_eq!(rec.bytes, BODY.len() as u64);
    assert_eq!(rec.sha256, sha);
    assert_eq!(
        e.kinds(),
        vec![event_kind::FETCH_STARTED, event_kind::FETCH_WRITTEN]
    );
    let w = e.event(event_kind::FETCH_WRITTEN);
    assert_eq!(w["sha256"], sha.as_str());
    assert_eq!(w["bytes"], BODY.len());
    assert_eq!(w["source"], "ubuntu-usn");
    // The request: HTTP/1.0, fixed headers, nothing about the host.
    let heads = srv.heads();
    assert_eq!(
        heads[0],
        format!(
            "GET /usn-db/database.json HTTP/1.0\r\nHost: localhost\r\n\
             User-Agent: {USER_AGENT}\r\nAccept-Encoding: identity\r\n\
             Connection: close"
        )
    );
    assert_eq!(
        USER_AGENT,
        concat!(
            "pezate-fetch/",
            env!("CARGO_PKG_VERSION"),
            " (+https://github.com/pezate/pezate)"
        )
    );
    let st = e.state();
    let s = &st.sources["ubuntu-usn"];
    assert_eq!(s.etag.as_deref(), Some("\"v1\""));
    assert_eq!(
        (s.last_attempt, s.last_success, s.failures),
        (Some(T0), Some(T0), 0)
    );
}

/// The rename of the fetched file is made durable: a fetch that writes
/// it syncs the input directory once (`fetch_one` does so right after
/// the rename, before it writes the record).
#[test]
fn the_directory_is_synced_after_the_rename() {
    let ca = Ca::new();
    let srv = Server::start(&ca, vec![ok(BODY, "")]);
    let mut e = Env::new();
    fetch::SYNCED_DIRS.with(|d| d.borrow_mut().clear());
    let out = e.run(&srv, &ca, T0);
    assert!(
        matches!(out.as_slice(), [Outcome::Written { .. }]),
        "{out:?}"
    );
    let synced = fetch::SYNCED_DIRS.with(|d| d.borrow().clone());
    assert_eq!(synced, vec![e.input.clone()]);
    assert_eq!(e.names(), files());
}

#[test]
fn not_modified_writes_nothing() {
    let ca = Ca::new();
    let srv = Server::start(
        &ca,
        vec![
            ok(
                BODY,
                "ETag: \"v1\"\r\nLast-Modified: Mon, 23 Nov 2026 10:00:00 GMT\r\n",
            ),
            reply("HTTP/1.0 304 Not Modified"),
        ],
    );
    let mut e = Env::new();
    e.run(&srv, &ca, T0);
    let rec_before = fs::read(e.input.join(TEST_SOURCE.record)).unwrap();
    let ino = fs::metadata(e.input.join(TEST_SOURCE.file)).unwrap().ino();
    let out = e.run(&srv, &ca, T0 + 3600);
    assert_eq!(
        out,
        vec![Outcome::NotModified {
            source: "ubuntu-usn"
        }]
    );
    assert_eq!(
        e.kinds(),
        vec![event_kind::FETCH_STARTED, event_kind::FETCH_NOT_MODIFIED]
    );
    // The same file (not even replaced) and the same record.
    assert_eq!(e.data(), BODY);
    assert_eq!(
        fs::metadata(e.input.join(TEST_SOURCE.file)).unwrap().ino(),
        ino
    );
    assert_eq!(
        fs::read(e.input.join(TEST_SOURCE.record)).unwrap(),
        rec_before
    );
    assert_eq!(e.names(), files());
    let heads = srv.heads();
    assert!(
        heads[1].contains("\r\nIf-None-Match: \"v1\"\r\n"),
        "{}",
        heads[1]
    );
    assert!(
        heads[1].contains("\r\nIf-Modified-Since: Mon, 23 Nov 2026 10:00:00 GMT\r\n"),
        "{}",
        heads[1]
    );
    assert_eq!(
        e.state().sources["ubuntu-usn"].last_success,
        Some(T0 + 3600)
    );
}

/// The `Last-Modified` time of a source of one file older than the
/// setting is reported as `upstream_old`, on a 200 and on a 304 (from the
/// time kept in the state file), and is not a failure.
#[test]
fn an_old_last_modified_is_reported_as_upstream_old() {
    let ca = Ca::new();
    // 2026-11-16T10:00Z, 185 hours before T0 (2026-11-24T03:00Z).
    let lm = "Mon, 16 Nov 2026 10:00:00 GMT";
    let srv = Server::start(
        &ca,
        vec![
            ok(BODY, &format!("ETag: \"v1\"\r\nLast-Modified: {lm}\r\n")),
            reply("HTTP/1.0 304 Not Modified"),
        ],
    );
    let mut e = Env::new();
    let out = e.run(&srv, &ca, T0);
    assert!(
        matches!(
            out[..],
            [
                Outcome::UpstreamOld {
                    source: "ubuntu-usn",
                    age_hours: 185
                },
                Outcome::Written { .. }
            ]
        ),
        "{out:?}"
    );
    assert_eq!(fetch::exit_status(&out), 0);
    assert_eq!(
        e.kinds(),
        vec![
            event_kind::FETCH_STARTED,
            event_kind::FETCH_UPSTREAM_OLD,
            event_kind::FETCH_WRITTEN
        ]
    );
    let w = e.event(event_kind::FETCH_UPSTREAM_OLD);
    assert_eq!(w["source"], "ubuntu-usn");
    assert_eq!(w["last_modified"], lm);
    assert_eq!(
        (w["age_hours"].as_u64(), w["limit_hours"].as_u64()),
        (Some(185), Some(72))
    );
    assert_eq!(e.data(), BODY);
    assert_eq!(e.state().sources["ubuntu-usn"].failures, 0);
    // A 304 an hour later: the time kept in the state file is used.
    let out = e.run(&srv, &ca, T0 + 3600);
    assert_eq!(
        out,
        vec![
            Outcome::UpstreamOld {
                source: "ubuntu-usn",
                age_hours: 186
            },
            Outcome::NotModified {
                source: "ubuntu-usn"
            }
        ]
    );
    assert_eq!(fetch::exit_status(&out), 0);
}

/// A recent `Last-Modified`, none at all, or a failed attempt reports no
/// `upstream_old` for a source of one file.
#[test]
fn a_recent_or_missing_last_modified_is_not_reported() {
    let ca = Ca::new();
    let srv = Server::start(
        &ca,
        vec![ok(BODY, "Last-Modified: Mon, 23 Nov 2026 10:00:00 GMT\r\n")],
    );
    let mut e = Env::new();
    let out = e.run(&srv, &ca, T0);
    assert!(matches!(out[..], [Outcome::Written { .. }]), "{out:?}");
    assert!(!e.kinds().contains(&event_kind::FETCH_UPSTREAM_OLD));
    for (head, now) in [
        // No Last-Modified.
        (String::new(), T0 + 2 * 3600),
        // Not an IMF-fixdate.
        (
            "Last-Modified: Monday, 16-Nov-26 10:00:00 GMT\r\n".to_string(),
            T0 + 4 * 3600,
        ),
    ] {
        srv.set(vec![ok(BODY, &head)]);
        let out = e.run(&srv, &ca, now);
        assert!(matches!(out[..], [Outcome::Written { .. }]), "{out:?}");
        assert!(!e.kinds().contains(&event_kind::FETCH_UPSTREAM_OLD));
    }
    // A failed attempt: only the failure.
    srv.set(vec![reply("HTTP/1.0 503 Service Unavailable")]);
    let out = e.run(&srv, &ca, T0 + 6 * 3600);
    assert_eq!(failed(&out), "fetch_http_503");
    assert!(!e.kinds().contains(&event_kind::FETCH_UPSTREAM_OLD));
}

#[test]
fn without_the_file_the_request_is_not_conditional() {
    let ca = Ca::new();
    let srv = Server::start(&ca, vec![ok(BODY, "ETag: \"v1\"\r\n")]);
    let mut e = Env::new();
    e.run(&srv, &ca, T0);
    fs::remove_file(e.input.join(TEST_SOURCE.file)).unwrap();
    e.run(&srv, &ca, T0 + 3600);
    assert!(!srv.heads()[1].contains("If-None-Match"));
    // A 304 to an unconditional request is a failure, not "current".
    srv.set(vec![reply("HTTP/1.0 304 Not Modified")]);
    fs::remove_file(e.input.join(TEST_SOURCE.file)).unwrap();
    let out = e.run(&srv, &ca, T0 + 7200);
    assert_eq!(failed(&out), "fetch_http_304");
}

#[test]
fn a_redirect_is_not_followed() {
    let ca = Ca::new();
    let srv = Server::start(
        &ca,
        vec![reply(
            "HTTP/1.0 302 Found\r\nLocation: https://localhost/elsewhere\r\nContent-Length: 0",
        )],
    );
    let mut e = Env::new();
    let out = e.run(&srv, &ca, T0);
    assert_eq!(failed(&out), "fetch_http_302");
    assert_eq!(srv.heads().len(), 1);
    assert_eq!(srv.conns(), 1);
    assert!(e.names().is_empty());
    assert_eq!(
        e.kinds(),
        vec![event_kind::FETCH_STARTED, event_kind::FETCH_FAILED]
    );
    assert_eq!(e.event(event_kind::FETCH_FAILED)["code"], "fetch_http_302");
}

#[test]
fn an_oversized_body_is_refused_and_leaves_nothing() {
    let ca = Ca::new();
    let big = vec![b'x'; 2000];
    let mut e = Env::new();
    // Stated too large: refused before reading.
    let srv = Server::start(&ca, vec![ok(&big, "")]);
    assert_eq!(failed(&e.run(&srv, &ca, T0)), "fetch_too_large");
    assert!(e.names().is_empty());
    // No length, and more than the cap before the end.
    let mut raw = b"HTTP/1.0 200 OK\r\n\r\n".to_vec();
    raw.extend_from_slice(&big);
    srv.set(vec![Act::Send(raw)]);
    let mut e = Env::new();
    assert_eq!(failed(&e.run(&srv, &ca, T0)), "fetch_too_large");
    assert!(e.names().is_empty());
    // A head over 16 KiB.
    let long = format!("HTTP/1.0 200 OK\r\nX-Pad: {}", "a".repeat(17 * 1024));
    srv.set(vec![reply(&long)]);
    let mut e = Env::new();
    assert_eq!(failed(&e.run(&srv, &ca, T0)), "fetch_head_too_large");
    assert!(e.names().is_empty());
}

#[test]
fn an_old_file_is_kept_when_a_fetch_fails() {
    let ca = Ca::new();
    let srv = Server::start(&ca, vec![ok(BODY, "")]);
    let mut e = Env::new();
    e.run(&srv, &ca, T0);
    let rec = fs::read(e.input.join(TEST_SOURCE.record)).unwrap();
    // Cut short: the stated length is not reached.
    let mut raw = b"HTTP/1.0 200 OK\r\nContent-Length: 500\r\n\r\n".to_vec();
    raw.extend_from_slice(b"partial");
    srv.set(vec![Act::Cut(raw)]);
    let out = e.run(&srv, &ca, T0 + 3600);
    assert_eq!(failed(&out), "fetch_bad_response");
    assert_eq!(e.data(), BODY);
    assert_eq!(fs::read(e.input.join(TEST_SOURCE.record)).unwrap(), rec);
    assert_eq!(e.names(), files());
}

#[test]
fn a_body_without_a_length_needs_the_tls_close() {
    let ca = Ca::new();
    let mut raw = b"HTTP/1.0 200 OK\r\n\r\n".to_vec();
    raw.extend_from_slice(BODY);
    let srv = Server::start(&ca, vec![Act::Send(raw.clone())]);
    let mut e = Env::new();
    let out = e.run(&srv, &ca, T0);
    assert!(matches!(out[..], [Outcome::Written { .. }]), "{out:?}");
    assert_eq!(e.data(), BODY);
    // The same bytes, but the connection is cut without close_notify.
    srv.set(vec![Act::Cut(raw)]);
    let mut e = Env::new();
    assert_eq!(failed(&e.run(&srv, &ca, T0)), "fetch_bad_response");
    assert!(e.names().is_empty());
}

#[test]
fn the_time_limit_holds() {
    let ca = Ca::new();
    let srv = Server::start(&ca, vec![Act::Slow(Duration::from_secs(5))]);
    let mut e = Env::new();
    let client = Client::for_test(&ca.cert, vec![srv.addr]).unwrap();
    let t = Instant::now();
    let out = e.run_with(&client, T0, 1);
    assert_eq!(failed(&out), "fetch_timeout");
    assert!(
        t.elapsed() < Duration::from_millis(2500),
        "{:?}",
        t.elapsed()
    );
    assert!(e.names().is_empty());
    // The server was reached and stalled after the request: the same
    // `fetch_timeout`, but not an unreachable source, so the ordinary
    // failure status 2, never `EXIT_SOURCES_UNREACHABLE`.
    assert!(
        matches!(
            out[..],
            [Outcome::Failed {
                local: false,
                unreachable: false,
                ..
            }]
        ),
        "{out:?}"
    );
    assert_eq!(fetch::exit_status(&out), 2);
}

/// The time limit ran out before a connection was made (here it has
/// already passed when the connect starts): the code is `fetch_timeout`,
/// as for a stall after the connection, but the source could not be
/// reached, so the run ends with `EXIT_SOURCES_UNREACHABLE`.
#[test]
fn a_connect_timeout_is_an_unreachable_source() {
    let ca = Ca::new();
    let srv = Server::start(&ca, vec![Act::Route]);
    let mut e = Env::new();
    let client = Client::for_test(&ca.cert, vec![srv.addr]).unwrap();
    let out = e.run_with(&client, T0, 0);
    assert_eq!(failed(&out), "fetch_timeout");
    assert!(
        matches!(
            out[..],
            [Outcome::Failed {
                local: false,
                unreachable: true,
                ..
            }]
        ),
        "{out:?}"
    );
    assert_eq!(fetch::exit_status(&out), fetch::EXIT_SOURCES_UNREACHABLE);
    assert_eq!(
        e.state().sources[TEST_SOURCE.name].last_failure.as_deref(),
        Some("fetch_timeout")
    );
    assert!(e.names().is_empty());
}

/// A connection refused (a local port nothing listens on) is an
/// unreachable source: `fetch_connect_failed` and
/// `EXIT_SOURCES_UNREACHABLE`.
#[test]
fn a_refused_connection_is_an_unreachable_source() {
    let ca = Ca::new();
    let closed = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };
    let mut e = Env::new();
    let client = Client::for_test(&ca.cert, vec![closed]).unwrap();
    let out = e.run_with(&client, T0, 5);
    assert_eq!(failed(&out), "fetch_connect_failed");
    assert!(
        matches!(
            out[..],
            [Outcome::Failed {
                local: false,
                unreachable: true,
                ..
            }]
        ),
        "{out:?}"
    );
    assert_eq!(fetch::exit_status(&out), fetch::EXIT_SOURCES_UNREACHABLE);
}

#[test]
fn a_refused_address_is_refused() {
    // The real client, without the test bypass: "localhost" resolves (from
    // /etc/hosts) to loopback, which is never allowed.
    let client = Client::new().unwrap();
    let mut e = Env::new();
    let out = e.run_with(&client, T0, 5);
    assert_eq!(failed(&out), "fetch_address_refused");
    assert!(e.names().is_empty());
    // The code is kept in the state, with the count.
    let s = &e.state().sources["ubuntu-usn"];
    assert_eq!(
        (s.failures, s.last_failure.as_deref()),
        (1, Some("fetch_address_refused"))
    );
    // Private addresses are refused too, and one bad address refuses all.
    let a = |s: &str| SocketAddr::new(s.parse().unwrap(), 443);
    let public = a("93.184.216.34");
    assert_eq!(https::check_resolved(&[public], false), Ok(()));
    for bad in [
        "10.1.2.3",
        "192.168.0.1",
        "127.0.0.1",
        "169.254.169.254",
        "::1",
        "fd00::1",
    ] {
        assert_eq!(
            https::check_resolved(&[public, a(bad)], false),
            Err(https::Error::AddressRefused),
            "{bad}"
        );
    }
}

/// Every run records its start and how many sources were due, so that a
/// run with none due (it fetched nothing) can be told from one that
/// fetched.
#[test]
fn each_run_records_its_start_and_how_many_sources_were_due() {
    let ca = Ca::new();
    let srv = Server::start(&ca, vec![ok(BODY, "")]);
    let mut e = Env::new();
    e.run(&srv, &ca, T0);
    assert_eq!(
        e.state().last_run,
        Some(state::LastRun {
            started: T0,
            due: 1,
            ..Default::default()
        })
    );
    // Within the hour: nothing due, nothing fetched, and that is recorded.
    let out = e.run(&srv, &ca, T0 + 60);
    assert_eq!(
        out,
        vec![Outcome::Skipped {
            source: "ubuntu-usn"
        }]
    );
    assert_eq!(srv.conns(), 1);
    assert_eq!(
        e.state().last_run,
        Some(state::LastRun {
            started: T0 + 60,
            due: 0,
            ..Default::default()
        })
    );
    // The source's own row is as the first run left it.
    assert_eq!(e.state().sources["ubuntu-usn"].last_attempt, Some(T0));
    assert_eq!(e.state().sources["ubuntu-usn"].last_success, Some(T0));
}

#[test]
fn the_interval_and_the_backoff_are_honoured() {
    let ca = Ca::new();
    let srv = Server::start(&ca, vec![ok(BODY, "")]);
    let mut e = Env::new();
    e.run(&srv, &ca, T0);
    // Within the hour: skipped, no connection.
    let out = e.run(&srv, &ca, T0 + 3599);
    assert_eq!(
        out,
        vec![Outcome::Skipped {
            source: "ubuntu-usn"
        }]
    );
    assert_eq!(srv.conns(), 1);
    let s = e.event(event_kind::FETCH_SKIPPED_INTERVAL);
    assert_eq!(s["reason"], "interval");
    assert_eq!(s["next"], "2026-11-24T04:00:00Z");
    // A 503 with Retry-After longer than the backoff: honoured.
    srv.set(vec![reply(
        "HTTP/1.0 503 Busy\r\nRetry-After: 10800\r\nContent-Length: 0",
    )]);
    let t1 = T0 + 3600;
    assert_eq!(failed(&e.run(&srv, &ca, t1)), "fetch_http_503");
    assert_eq!(e.state().sources["ubuntu-usn"].not_before, Some(t1 + 10800));
    assert_eq!(
        e.state().sources["ubuntu-usn"].last_failure.as_deref(),
        Some("fetch_http_503")
    );
    e.run(&srv, &ca, t1 + 10799);
    assert_eq!(
        e.event(event_kind::FETCH_SKIPPED_INTERVAL)["reason"],
        "backoff"
    );
    assert_eq!(srv.conns(), 2);
    // Nothing due, but the source is still failing: the run records it
    // as skipped while failing, with its last failure code, so it is
    // not told as having nothing due.
    assert_eq!(
        e.state().last_run,
        Some(state::LastRun {
            started: t1 + 10799,
            due: 0,
            failing: 1,
            failing_code: Some("fetch_http_503".into()),
        })
    );
    // A 429 with an HTTP date; then failures in a row double the wait.
    srv.set(vec![reply(
        "HTTP/1.0 429 Too Many\r\nRetry-After: Tue, 24 Nov 2026 08:00:00 GMT\r\nContent-Length: 0",
    )]);
    let t2 = t1 + 10800; // 2026-11-24T07:00:00Z
    assert_eq!(failed(&e.run(&srv, &ca, t2)), "fetch_http_429");
    let st = e.state();
    // Two failures: backoff 2 h, more than the 1 h of Retry-After.
    assert_eq!(st.sources["ubuntu-usn"].failures, 2);
    assert_eq!(
        st.sources["ubuntu-usn"].last_failure.as_deref(),
        Some("fetch_http_429")
    );
    assert_eq!(st.sources["ubuntu-usn"].not_before, Some(t2 + 7200));
    assert_eq!(fetch::backoff(3600, 1), 3600);
    assert_eq!(fetch::backoff(3600, 3), 4 * 3600);
    assert_eq!(fetch::backoff(3600, 30), fetch::MAX_BACKOFF);
    // A huge Retry-After is cut to a day.
    srv.set(vec![reply(
        "HTTP/1.0 503 Busy\r\nRetry-After: 999999999\r\nContent-Length: 0",
    )]);
    let t3 = t2 + 7200;
    e.run(&srv, &ca, t3);
    assert_eq!(
        e.state().sources["ubuntu-usn"].not_before,
        Some(t3 + fetch::MAX_RETRY_AFTER)
    );
    // A success clears the backoff.
    srv.set(vec![ok(BODY, "")]);
    let t4 = t3 + fetch::MAX_RETRY_AFTER;
    assert!(matches!(
        e.run(&srv, &ca, t4)[..],
        [Outcome::Written { .. }]
    ));
    let s = &e.state().sources["ubuntu-usn"];
    assert_eq!((s.failures, s.not_before), (0, None));
    // ... and the last failure.
    assert_eq!(s.last_failure, None);
}

/// The Ubuntu notice database is fetched at most once a day: a run
/// within 24 hours of the last attempt makes no request, whichever
/// process runs it (each run here reads the state file anew, as a new
/// process does); the next is a conditional request, and its 304 is a
/// success that writes nothing. A state file that cannot be used, or a
/// clock gone back, does not let a request through: the run waits and
/// the day starts again then.
#[test]
fn the_usn_database_waits_a_day() {
    assert_eq!(sources::USN_DB_MIN_INTERVAL_SECS, 86_400);
    let ca = Ca::new();
    let srv = Server::start(
        &ca,
        vec![ok(
            BODY,
            "ETag: \"v1\"\r\nLast-Modified: Mon, 23 Nov 2026 10:00:00 GMT\r\n",
        )],
    );
    let mut e = Env::new();
    e.src = USN_DB_SOURCE;
    assert!(matches!(
        e.run(&srv, &ca, T0)[..],
        [Outcome::Written { .. }]
    ));
    // Within the day: skipped, no connection.
    for t in [T0 + 3600, T0 + 86_399] {
        assert_eq!(
            e.run(&srv, &ca, t),
            vec![Outcome::Skipped {
                source: "ubuntu-usn"
            }]
        );
        assert_eq!(
            e.event(event_kind::FETCH_SKIPPED_INTERVAL)["reason"],
            "interval"
        );
    }
    assert_eq!(srv.conns(), 1);
    // A day later: conditional, and a 304 changes nothing.
    srv.set(vec![reply("HTTP/1.0 304 Not Modified")]);
    let t1 = T0 + 86_400;
    assert_eq!(
        e.run(&srv, &ca, t1),
        vec![Outcome::NotModified {
            source: "ubuntu-usn"
        }]
    );
    let heads = srv.heads();
    assert!(
        heads[1].contains("\r\nIf-None-Match: \"v1\"\r\n"),
        "{}",
        heads[1]
    );
    assert!(
        heads[1].contains("\r\nIf-Modified-Since: Mon, 23 Nov 2026 10:00:00 GMT\r\n"),
        "{}",
        heads[1]
    );
    assert_eq!(e.data(), BODY);
    let s = &e.state().sources["ubuntu-usn"];
    assert_eq!((s.last_attempt, s.last_success), (Some(t1), Some(t1)));
    // The state file cannot be used: no request, the day starts now.
    let p = e.state.join(state::STATE_FILE);
    fs::write(&p, b"not json").unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    let t2 = t1 + 86_400;
    assert_eq!(
        e.run(&srv, &ca, t2),
        vec![Outcome::Skipped {
            source: "ubuntu-usn"
        }]
    );
    let skip = e.event(event_kind::FETCH_SKIPPED_INTERVAL);
    assert_eq!(skip["reason"], "state_reset");
    assert_eq!(skip["next"], crate::time::format_time(t2 + 86_400));
    assert_eq!(e.state().sources["ubuntu-usn"].last_attempt, Some(t2));
    e.run(&srv, &ca, t2 + 86_399);
    assert_eq!(
        e.event(event_kind::FETCH_SKIPPED_INTERVAL)["reason"],
        "interval"
    );
    assert_eq!(srv.conns(), 2);
    // The clock goes back: no request, the day starts at the new time.
    let t3 = t2 - 3600;
    assert_eq!(
        e.run(&srv, &ca, t3),
        vec![Outcome::Skipped {
            source: "ubuntu-usn"
        }]
    );
    assert_eq!(
        e.event(event_kind::FETCH_SKIPPED_INTERVAL)["reason"],
        "clock_back"
    );
    assert_eq!(e.state().sources["ubuntu-usn"].last_attempt, Some(t3));
    e.run(&srv, &ca, t3 + 86_399);
    assert_eq!(srv.conns(), 2);
    // A day after that, it is fetched again (unconditionally: the reset
    // state file lost the validators).
    srv.set(vec![ok(BODY, "")]);
    assert!(matches!(
        e.run(&srv, &ca, t3 + 86_400)[..],
        [Outcome::Written { .. }]
    ));
    assert_eq!(srv.conns(), 3);
    // A source without the flag is not held by a reset state file.
    let mut e = Env::new();
    fs::write(e.state.join(state::STATE_FILE), b"not json").unwrap();
    fs::set_permissions(
        e.state.join(state::STATE_FILE),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    srv.set(vec![ok(BODY, "")]);
    assert!(matches!(
        e.run(&srv, &ca, T0)[..],
        [Outcome::Written { .. }]
    ));
}

/// With `usn-db` on, a run with the database due has the host's delay
/// before its first request, like every run with a source due.
#[test]
fn a_usn_database_run_has_the_hosts_delay() {
    let ca = Ca::new();
    let srv = Server::start(&ca, vec![ok(BODY, "")]);
    let e = Env::new();
    let machine_id = e.state.join("machine-id");
    fs::write(&machine_id, "0123456789abcdef0123456789abcdef\n").unwrap();
    let mut s = e.settings(5);
    s.machine_id = machine_id.clone();
    s.jitter_max_secs = 600;
    let want = crate::jitter::delay_secs(&machine_id, 600);
    let client = Client::for_test(&ca.cert, vec![srv.addr]).unwrap();
    let mut slept = Vec::new();
    let mut events = Vec::new();
    fetch::run(
        &s,
        &client,
        &[USN_DB_SOURCE],
        &|| T0,
        &mut |d| slept.push(d),
        &mut |k, v| {
            events.push((k, v));
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(slept, vec![Duration::from_secs(want)]);
    assert_eq!(events[0].1["delay_secs"], want);
}

#[test]
fn every_failure_code_is_a_known_one() {
    use https::Error as E;
    for e in [
        E::TlsSetup,
        E::Resolve,
        E::AddressRefused,
        E::Connect,
        E::Tls,
        E::Timeout,
        E::ConnectTimeout,
        E::BadResponse,
        E::HeadTooLarge,
        E::TooLarge,
        E::TransferEncoding,
        E::ContentEncoding,
        E::Sink,
    ] {
        assert!(state::is_fetch_failure(fetch::code(e)), "{e:?}");
    }
    assert_eq!(fetch::code(E::Resolve), "fetch_resolve_failed");
    for c in [
        "fetch_bad_source",
        "fetch_empty_body",
        "fetch_record_failed",
        "fetch_index_invalid",
        "fetch_index_shrunk",
        "fetch_dir_missing",
        "fetch_dir_refused",
        "fetch_manifest_failed",
        crate::osv::TOO_MANY_OVERSIZED,
        crate::osv::READ_BUDGET,
        crate::osv::INDEX_ROLLBACK,
        "fetch_http_404",
        "fetch_http_304",
    ] {
        assert!(state::is_fetch_failure(c), "{c}");
    }
}

/// The code of every error of the shared client, pinned: the codes are
/// in the state file and the log, so a change to the client (such as its
/// separate connect deadline) must not change them.
#[test]
fn the_client_failure_codes_are_pinned() {
    use https::Error as E;
    let table = [
        (E::TlsSetup, "fetch_tls_setup"),
        (E::Resolve, "fetch_resolve_failed"),
        (E::AddressRefused, "fetch_address_refused"),
        (E::Connect, "fetch_connect_failed"),
        (E::Tls, "fetch_tls_failed"),
        (E::Timeout, "fetch_timeout"),
        (E::ConnectTimeout, "fetch_timeout"),
        (E::BadResponse, "fetch_bad_response"),
        (E::HeadTooLarge, "fetch_head_too_large"),
        (E::TooLarge, "fetch_too_large"),
        (E::TransferEncoding, "fetch_transfer_encoding"),
        (E::ContentEncoding, "fetch_content_encoding"),
        (E::Sink, "fetch_write_failed"),
    ];
    for (e, want) in table {
        assert_eq!(fetch::code(e), want, "{e:?}");
        let f = fetch::Fail::client(e);
        assert_eq!(f.code, want, "{e:?}");
        assert_eq!(f.local, e == E::Sink, "{e:?}");
    }
}

#[test]
fn the_last_failure_round_trips_and_is_checked() {
    let e = Env::new();
    let mut st = State::default();
    st.sources.insert(
        "ubuntu-usn".to_string(),
        state::SourceState {
            last_attempt: Some(T0),
            failures: 2,
            last_failure: Some("fetch_resolve_failed".to_string()),
            not_before: Some(T0 + 7200),
            ..Default::default()
        },
    );
    state::write(&e.state, &st).unwrap();
    let text = fs::read_to_string(e.state.join(state::STATE_FILE)).unwrap();
    assert!(
        text.contains(r#""failures":2,"last_failure":"fetch_resolve_failed","#),
        "{text}"
    );
    assert_eq!(state::read(&e.state, uid()).unwrap(), Some(st.clone()));
    // Never text a server could have sent, and never without failures.
    let row = st.sources.get_mut("ubuntu-usn").unwrap();
    row.last_failure = Some("Temporary failure in name resolution".to_string());
    assert_eq!(state::write(&e.state, &st), Err("state_bad_failure"));
    let row = st.sources.get_mut("ubuntu-usn").unwrap();
    row.last_failure = Some("fetch_resolve_failed".to_string());
    row.failures = 0;
    assert_eq!(state::write(&e.state, &st), Err("state_bad_failure"));
}

#[test]
fn a_clock_set_back_does_not_hold_a_source_for_long() {
    let st = state::SourceState {
        last_attempt: Some(T0 + 10 * 86_400),
        not_before: Some(T0 + 10 * 86_400),
        ..Default::default()
    };
    assert_eq!(fetch::due(&st, 3600, T0), Ok(()));
}

#[test]
fn the_proxy_variables_are_ignored() {
    let closed = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let proxy = format!("http://{}", closed.local_addr().unwrap());
    drop(closed);
    for v in ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"] {
        std::env::set_var(v, &proxy);
    }
    let ca = Ca::new();
    let srv = Server::start(&ca, vec![ok(BODY, "")]);
    let mut e = Env::new();
    let out = e.run(&srv, &ca, T0);
    for v in ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"] {
        std::env::remove_var(v);
    }
    assert!(matches!(out[..], [Outcome::Written { .. }]), "{out:?}");
    // Straight to the server, in origin form (a proxy would get CONNECT).
    assert!(srv.heads()[0].starts_with("GET /usn-db/"));
    // And the library reads no environment at all.
    for src in [
        include_str!("../../pezate-notify/src/https.rs"),
        include_str!("fetch.rs"),
        include_str!("sources.rs"),
        include_str!("state.rs"),
        include_str!("record.rs"),
        include_str!("jitter.rs"),
        include_str!("osv.rs"),
        include_str!("index.rs"),
        include_str!("manifest.rs"),
    ] {
        assert!(!src.contains("env::var"));
    }
}

#[test]
fn chunked_and_compressed_answers_are_refused() {
    let ca = Ca::new();
    let srv = Server::start(
        &ca,
        vec![Act::Send(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
                .to_vec(),
        )],
    );
    let mut e = Env::new();
    assert_eq!(failed(&e.run(&srv, &ca, T0)), "fetch_transfer_encoding");
    assert!(e.names().is_empty());
    srv.set(vec![ok(b"\x1f\x8b\x08", "Content-Encoding: gzip\r\n")]);
    let mut e = Env::new();
    assert_eq!(failed(&e.run(&srv, &ca, T0)), "fetch_content_encoding");
    assert!(e.names().is_empty());
    // Two different lengths, and a folded header line.
    srv.set(vec![reply(
        "HTTP/1.0 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\n{}",
    )]);
    let mut e = Env::new();
    assert_eq!(failed(&e.run(&srv, &ca, T0)), "fetch_bad_response");
    srv.set(vec![reply(
        "HTTP/1.0 200 OK\r\nX-A: 1\r\n folded\r\nContent-Length: 0",
    )]);
    let mut e = Env::new();
    assert_eq!(failed(&e.run(&srv, &ca, T0)), "fetch_bad_response");
    // An empty body is not a database.
    srv.set(vec![ok(b"", "")]);
    let mut e = Env::new();
    assert_eq!(failed(&e.run(&srv, &ca, T0)), "fetch_empty_body");
    assert!(e.names().is_empty());
}

#[test]
fn a_bad_state_file_is_reset_and_logged() {
    let ca = Ca::new();
    let srv = Server::start(&ca, vec![ok(BODY, "")]);
    let mut e = Env::new();
    let p = e.state.join(state::STATE_FILE);
    fs::write(
        &p,
        b"{\"schema\":\"pezate-fetch-state/1\",\"sources\":{},\"x\":1}",
    )
    .unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    let out = e.run(&srv, &ca, T0);
    assert!(matches!(out[..], [Outcome::Written { .. }]));
    assert_eq!(e.kinds()[0], event_kind::FETCH_STATE_RESET);
    assert_eq!(
        e.event(event_kind::FETCH_STATE_RESET)["code"],
        "state_invalid"
    );
    // A validator that would add a line is never stored or sent.
    assert!(!state::is_validator(b"\"a\"\r\nX-Evil: 1"));
    let mut st = State::default();
    st.sources.insert(
        "ubuntu-usn".to_string(),
        state::SourceState {
            etag: Some("a\nb".to_string()),
            ..Default::default()
        },
    );
    assert_eq!(state::write(&e.state, &st), Err("state_bad_validator"));
    // A group-writable state file is refused.
    fs::set_permissions(&p, fs::Permissions::from_mode(0o620)).unwrap();
    assert_eq!(state::read(&e.state, uid()), Err("state_writable"));
}

#[test]
fn a_refused_directory_stops_the_run() {
    let ca = Ca::new();
    let srv = Server::start(&ca, vec![ok(BODY, "")]);
    let e = Env::new();
    fs::set_permissions(&e.input, fs::Permissions::from_mode(0o777)).unwrap();
    let client = Client::for_test(&ca.cert, vec![srv.addr]).unwrap();
    let r = fetch::run(
        &e.settings(5),
        &client,
        &[TEST_SOURCE],
        &|| T0,
        &mut |_| {},
        &mut |_, _| Ok(()),
    );
    assert!(r.unwrap_err().contains("dir_writable"));
    assert_eq!(srv.conns(), 0);
}

#[test]
fn usn_db_off_only_leaves_the_usn_source_out() {
    use pezated_collect::collect::UsnDb;
    assert_eq!(sources::enabled(UsnDb::On), sources::SOURCES[..3].to_vec());
    assert_eq!(
        sources::enabled(UsnDb::Off),
        vec![sources::UBUNTU_OSV, sources::CRATES_IO_OSV]
    );
}

/// With no setting the Ubuntu notice database (usn.ubuntu.com) is not
/// fetched: the default list is the OSV source alone.
#[test]
fn the_default_fetch_list_has_no_usn_source() {
    use pezated_collect::collect::UsnDb;
    assert_eq!(UsnDb::default(), UsnDb::Off);
    let list = sources::enabled(UsnDb::default());
    assert!(
        list.iter()
            .all(|s| s.name() != "ubuntu-usn" && s.host != "usn.ubuntu.com"),
        "{list:?}"
    );
    assert_eq!(list, vec![sources::UBUNTU_OSV, sources::CRATES_IO_OSV]);
}

#[test]
fn the_source_table() {
    // The Ubuntu notice database, the one the collector reads now, with its
    // file name, and a cap no larger than the collector accepts.
    assert_eq!(sources::SOURCES.len(), 4);
    let s = &sources::SOURCES[0];
    assert_eq!(s.name(), pezate_plan_model::feed::UBUNTU_USN);
    assert_eq!(s.file(), pezated_collect::collect::USN_INPUT);
    assert!(s.max_bytes() <= pezated_collect::strict::Limits::USN.max_bytes as u64);
    // At most once a day, and waited out when the last attempt is not
    // known.
    assert_eq!(s.min_interval(), 86_400);
    assert_eq!(s.min_interval(), sources::USN_DB_MIN_INTERVAL_SECS);
    assert!(s.wait_when_unknown);
    assert!(s.osv().is_none());
    // Ubuntu's OSV records on osv.dev: one fixed host and path prefix.
    let s = &sources::SOURCES[1];
    assert_eq!(s, &sources::UBUNTU_OSV);
    assert_eq!(s.name(), "ubuntu-osv");
    assert_eq!(
        s.url(),
        "https://storage.googleapis.com/osv-vulnerabilities/Ubuntu/modified_id.csv"
    );
    assert_eq!(s.file(), "ubuntu-osv.manifest.json");
    assert_eq!(s.record(), "ubuntu-osv.fetch.json");
    assert_eq!(s.max_bytes(), 16 * 1024 * 1024);
    assert_eq!(s.min_interval(), 3600);
    let o = s.osv().unwrap();
    assert_eq!(o.prefix, "/osv-vulnerabilities/Ubuntu/");
    assert!(s.path.starts_with(o.prefix));
    assert_eq!(o.dir, "ubuntu-osv");
    assert_eq!(o.max_file_bytes, 8 * 1024 * 1024);
    assert_eq!(o.max_file_bytes, crate::manifest::MAX_FILE_BYTES);
    // The read budget, the same as the collector's.
    assert_eq!(o.read_budget, 512 * 1024 * 1024);
    assert_eq!(o.read_budget, pezated_collect::osv::MAX_READ_BYTES);
    // The names the collector reads (pezated_collect::osv).
    {
        use pezated_collect::osv;
        assert_eq!(
            (s.name(), s.file(), s.record(), o.dir),
            (
                osv::OSV_SOURCE,
                osv::OSV_MANIFEST,
                osv::OSV_RECORD,
                osv::OSV_DIR
            )
        );
        assert!(o.max_file_bytes <= osv::LIMITS.max_bytes as u64);
    }
    // The first fill: one at a time, at least 0.2 s apart, at most 1,000
    // records a run, one run every 5 minutes.
    assert_eq!(o.max_files_per_run, 1000);
    assert_eq!(o.checkpoint_every, 50);
    assert_eq!(o.pace, Duration::from_millis(200));
    assert_eq!(o.file_timeout, Duration::from_secs(60));
    assert_eq!(o.run_budget, Duration::from_secs(270));
    assert_eq!(o.fill_interval, 300);
    // A whole run at the pace fits in its budget, and the budget in the
    // interval with room for the index and the manifest.
    assert!(o.pace * o.max_files_per_run as u32 <= o.run_budget);
    assert!(o.run_budget + Duration::from_secs(30) <= Duration::from_secs(o.fill_interval));
    // 8,500 records: at least 9 runs, 5 minutes apart, by the pace alone
    // (a real first fill usually takes 2 to 3 hours, about 2.5 hours
    // in our tests).
    let runs = 8500usize.div_ceil(o.max_files_per_run) as u64;
    assert_eq!(runs * o.fill_interval, 45 * 60);
    assert_eq!((o.shrink_max_ids, o.shrink_max_percent), (50, 1));
    // The crates.io OSV records, on the same host under their own prefix
    // (more in tests_crates.rs).
    let s = &sources::SOURCES[2];
    assert_eq!(s, &sources::CRATES_IO_OSV);
    assert_eq!(s.host, "storage.googleapis.com");
    assert_eq!(s.osv().unwrap().prefix, "/osv-vulnerabilities/crates.io/");
    // The Debian tracker last (more in tests_debian.rs).
    assert_eq!(sources::SOURCES[3], sources::DEBIAN_TRACKER);
    // Only three hosts in the table, and the OSV sources' prefixes do not
    // overlap.
    let mut hosts: Vec<&str> = sources::SOURCES.iter().map(|s| s.host).collect();
    hosts.sort_unstable();
    hosts.dedup();
    assert_eq!(
        hosts,
        [
            "security-tracker.debian.org",
            "storage.googleapis.com",
            "usn.ubuntu.com"
        ]
    );
    let prefixes: Vec<&str> = sources::SOURCES
        .iter()
        .filter_map(|s| s.osv().map(|o| o.prefix))
        .collect();
    for (i, a) in prefixes.iter().enumerate() {
        for b in &prefixes[i + 1..] {
            assert!(!a.starts_with(b) && !b.starts_with(a), "{a} {b}");
        }
    }
    // Names, files, records and directories are each the source's own.
    let mut names: Vec<&str> = sources::SOURCES
        .iter()
        .flat_map(|s| [s.name, s.file, s.record])
        .chain(
            sources::SOURCES
                .iter()
                .filter_map(|s| s.osv().map(|o| o.dir)),
        )
        .collect();
    let n = names.len();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), n - 2); // a source's name is its directory
    for s in sources::SOURCES {
        assert!(s.url().starts_with("https://"));
        assert!(matches!(
            pezate_config::webhook::Host::parse(s.host),
            Ok(pezate_config::webhook::Host::Name(_))
        ));
        assert!(s.path.starts_with('/') && s.path.bytes().all(|c| c.is_ascii_graphic()));
        assert!(!s.record.starts_with('.') && s.record != s.file);
    }
}

#[test]
fn the_body_is_never_parsed() {
    // The fetcher's own code names no parser of the fetched data: the body
    // goes from the socket to the file through the hash and nothing else.
    // The OSV index is the one exception, read by the small grammar of
    // index.rs and nothing else.
    for src in [include_str!("fetch.rs"), include_str!("osv.rs")] {
        for word in [
            "pezated_collect::usn",
            "pezated_collect::strict",
            "from_slice",
            "from_str",
            "from_reader",
        ] {
            assert!(!src.contains(word), "{word}");
        }
    }
    let src = include_str!("index.rs");
    assert!(!src.contains("serde"));
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::ssl::{SslAcceptor, SslMethod};
use openssl::x509::extension::{BasicConstraints, KeyUsage, SubjectAlternativeName};
use openssl::x509::{X509Builder, X509NameBuilder, X509};
use pezate_healthcheck::{HttpCheck, Tls, EXIT_FAIL, EXIT_PASS, EXIT_SETUP};

use crate::https::{self, Wire, MAX_TLS_READ};
use crate::launch::{run, Setup};

const DAY: i64 = 86_400;

fn now() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}

fn new_key() -> PKey<Private> {
    let g = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    PKey::from_ec_key(EcKey::generate(&g).unwrap()).unwrap()
}

/// A certificate for `key`, valid from `from` to `to` (Unix seconds),
/// self-signed or signed by `issuer`; a CA when `dns` is `None`.
fn cert(
    key: &PKey<Private>,
    issuer: Option<(&X509, &PKey<Private>)>,
    dns: Option<&str>,
    from: i64,
    to: i64,
) -> X509 {
    static SERIAL: AtomicU32 = AtomicU32::new(1);
    let serial = SERIAL.fetch_add(1, Ordering::Relaxed);
    // Each CA its own name: a store finds an issuer by name.
    let cn = dns.map_or_else(|| format!("test ca {serial}"), str::to_string);
    let mut n = X509NameBuilder::new().unwrap();
    n.append_entry_by_text("CN", &cn).unwrap();
    let name = n.build();
    let mut b = X509Builder::new().unwrap();
    b.set_version(2).unwrap();
    let serial = BigNum::from_u32(serial).unwrap();
    b.set_serial_number(&serial.to_asn1_integer().unwrap())
        .unwrap();
    b.set_subject_name(&name).unwrap();
    match issuer {
        Some((ca, _)) => b.set_issuer_name(ca.subject_name()).unwrap(),
        None => b.set_issuer_name(&name).unwrap(),
    }
    b.set_pubkey(key).unwrap();
    b.set_not_before(&Asn1Time::from_unix(from).unwrap())
        .unwrap();
    b.set_not_after(&Asn1Time::from_unix(to).unwrap()).unwrap();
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
            let san = SubjectAlternativeName::new()
                .dns(d)
                .build(&b.x509v3_context(issuer.map(|i| &**i.0), None))
                .unwrap();
            b.append_extension(san).unwrap();
        }
    }
    let signer = issuer.map_or(key, |i| i.1);
    b.sign(signer, MessageDigest::sha256()).unwrap();
    b.build()
}

/// Valid from a day ago, not from now: the wall clock can step back (a
/// time sync; seen on WSL2 under load), and a certificate valid only from
/// `now` would then be "not yet valid" for the client a moment later.
fn valid() -> (i64, i64) {
    (now() - DAY, now() + 2 * DAY)
}

struct Ca {
    cert: X509,
    key: PKey<Private>,
}

impl Ca {
    fn new() -> Ca {
        let key = new_key();
        let (from, to) = valid();
        Ca {
            cert: cert(&key, None, None, from, to),
            key,
        }
    }

    fn leaf(&self, dns: &str, from: i64, to: i64) -> (X509, PKey<Private>) {
        let key = new_key();
        (
            cert(&key, Some((&self.cert, &self.key)), Some(dns), from, to),
            key,
        )
    }

    fn pem(&self) -> Vec<u8> {
        self.cert.to_pem().unwrap()
    }
}

fn spki(c: &X509) -> [u8; 32] {
    openssl::sha::sha256(&c.public_key().unwrap().public_key_to_der().unwrap())
}

/// A TLS server for one connection with `cert`: reads the request head,
/// answers `answer` (or, with `None`, nothing until the client leaves) and
/// returns the bytes of the request it got (empty when the handshake or
/// the request did not happen).
fn serve_tls(
    cert: &X509,
    key: &PKey<Private>,
    answer: Option<&'static [u8]>,
) -> (u16, JoinHandle<Vec<u8>>) {
    let mut ab = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
    ab.set_certificate(cert).unwrap();
    ab.set_private_key(key).unwrap();
    let acceptor = ab.build();
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = l.local_addr().unwrap().port();
    let t = std::thread::spawn(move || {
        let (tcp, _) = l.accept().unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let Ok(mut s) = acceptor.accept(tcp) else {
            return Vec::new();
        };
        let mut req = Vec::new();
        let mut buf = [0u8; 1024];
        while !req.ends_with(b"\r\n\r\n") {
            match s.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => req.extend_from_slice(&buf[..n]),
            }
        }
        match answer {
            Some(a) => {
                let _ = s.write_all(a);
                let _ = s.shutdown();
            }
            None => {
                // Hold the connection until the client gives up.
                let _ = s.read(&mut buf);
            }
        }
        req
    });
    (port, t)
}

fn check(port: u16, tls: Tls) -> HttpCheck {
    HttpCheck {
        host: "127.0.0.1".parse().unwrap(),
        port,
        path: "/health".into(),
        expect_status: 200,
        tls: Some(tls),
    }
}

fn name(server_name: &str, ca: Option<&str>) -> Tls {
    Tls::Name {
        server_name: server_name.into(),
        ca_file: ca.map(Into::into),
    }
}

const OK: &[u8] = b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n";
const T: Duration = Duration::from_secs(10);

/// Run one check against a server for `leaf`, with `tls` and the CA PEM
/// `ca`; the result and what the server got.
fn try_once(
    leaf: &(X509, PKey<Private>),
    tls: Tls,
    ca: Option<&[u8]>,
) -> (Result<u16, &'static str>, Vec<u8>) {
    let (port, t) = serve_tls(&leaf.0, &leaf.1, Some(OK));
    let v = https::verifier(&tls, ca).unwrap();
    let r = https::status(&check(port, tls), &v, T);
    (r, t.join().unwrap())
}

#[test]
fn name_with_ca_file_passes_and_sends_the_name() {
    let ca = Ca::new();
    let (from, to) = valid();
    let leaf = ca.leaf("app.test", from, to);
    let (port, t) = serve_tls(&leaf.0, &leaf.1, Some(OK));
    let tls = name("app.test", Some("/etc/pezate/healthcheck.d/ca.pem"));
    let v = https::verifier(&tls, Some(&ca.pem())).unwrap();
    assert_eq!(https::status(&check(port, tls), &v, T), Ok(200));
    let req = String::from_utf8(t.join().unwrap()).unwrap();
    assert!(req.starts_with("GET /health HTTP/1.0\r\n"), "{req}");
    assert!(
        req.contains(&format!("\r\nHost: app.test:{port}\r\n")),
        "{req}"
    );
}

#[test]
fn certificate_failures_have_their_own_codes() {
    let ca = Ca::new();
    let (from, to) = valid();
    let ca_file = Some("/etc/pezate/healthcheck.d/ca.pem");
    // The name is checked.
    let leaf = ca.leaf("app.test", from, to);
    let (r, got) = try_once(&leaf, name("other.test", ca_file), Some(&ca.pem()));
    assert_eq!(r, Err("tls_name_mismatch"));
    assert!(got.is_empty());
    // The validity period is checked: expired, and not yet valid.
    let expired = ca.leaf("app.test", now() - 3 * DAY, now() - DAY);
    let (r, got) = try_once(&expired, name("app.test", ca_file), Some(&ca.pem()));
    assert_eq!(r, Err("tls_cert_expired"));
    assert!(got.is_empty());
    let early = ca.leaf("app.test", now() + DAY, now() + 3 * DAY);
    let (r, _) = try_once(&early, name("app.test", ca_file), Some(&ca.pem()));
    assert_eq!(r, Err("tls_cert_expired"));
    // The chain: a CA file of another CA, and the system's store, which
    // does not hold the test CA.
    let other = Ca::new();
    let (r, got) = try_once(&leaf, name("app.test", ca_file), Some(&other.pem()));
    assert_eq!(r, Err("tls_chain_untrusted"));
    assert!(got.is_empty());
    let (r, _) = try_once(&leaf, name("app.test", None), None);
    assert_eq!(r, Err("tls_chain_untrusted"));
    // A self-signed certificate in name mode.
    let key = new_key();
    let selfsigned = (cert(&key, None, Some("app.test"), from, to), key);
    let (r, _) = try_once(&selfsigned, name("app.test", None), None);
    assert_eq!(r, Err("tls_chain_untrusted"));
}

#[test]
fn a_ca_file_replaces_the_system_store() {
    // Another CA in the file next to the right one is fine; the file
    // without the right one is not, even though the leaf is valid.
    let ca = Ca::new();
    let other = Ca::new();
    let (from, to) = valid();
    let leaf = ca.leaf("app.test", from, to);
    let mut both = other.pem();
    both.extend_from_slice(&ca.pem());
    let (r, _) = try_once(
        &leaf,
        name("app.test", Some("/etc/pezate/healthcheck.d/ca.pem")),
        Some(&both),
    );
    assert_eq!(r, Ok(200));
    // Not PEM, or no certificate: a setup error.
    let tls = name("app.test", Some("/etc/pezate/healthcheck.d/ca.pem"));
    assert_eq!(
        https::verifier(&tls, Some(b"not pem")).unwrap_err(),
        "bad_ca_file"
    );
    assert_eq!(https::verifier(&tls, Some(b"")).unwrap_err(), "bad_ca_file");
    // The file and the profile must agree.
    assert_eq!(https::verifier(&tls, None).unwrap_err(), "tls_setup_failed");
    assert_eq!(
        https::verifier(&name("app.test", None), Some(&ca.pem())).unwrap_err(),
        "tls_setup_failed"
    );
}

#[test]
fn pins_check_the_key_only() {
    let key = new_key();
    let (from, to) = valid();
    // Self-signed, for a name the profile does not have.
    let leaf = (cert(&key, None, Some("whatever.test"), from, to), key);
    let good = spki(&leaf.0);
    let other = [7u8; 32];
    // The second pin of two.
    let (r, got) = try_once(&leaf, Tls::Pins(vec![other, good]), None);
    assert_eq!(r, Ok(200));
    let req = String::from_utf8(got).unwrap();
    assert!(req.contains("\r\nHost: 127.0.0.1:"), "{req}");
    // Neither the chain nor the validity is checked: expired is fine.
    let key = new_key();
    let expired = (
        cert(&key, None, Some("x.test"), now() - 3 * DAY, now() - DAY),
        key,
    );
    let (r, _) = try_once(&expired, Tls::Pins(vec![spki(&expired.0)]), None);
    assert_eq!(r, Ok(200));
    // A leaf from a CA: the leaf's key is what is pinned, not the CA's.
    let ca = Ca::new();
    let issued = ca.leaf("app.test", from, to);
    let (r, _) = try_once(&issued, Tls::Pins(vec![spki(&issued.0)]), None);
    assert_eq!(r, Ok(200));
    let (r, got) = try_once(&issued, Tls::Pins(vec![spki(&ca.cert)]), None);
    assert_eq!(r, Err("tls_pin_mismatch"));
    assert!(got.is_empty());
}

#[test]
fn a_bad_pin_sends_no_request() {
    let key = new_key();
    let (from, to) = valid();
    let leaf = (cert(&key, None, Some("app.test"), from, to), key);
    let mut wrong = spki(&leaf.0);
    wrong[31] ^= 1;
    let (r, got) = try_once(&leaf, Tls::Pins(vec![wrong]), None);
    assert_eq!(r, Err("tls_pin_mismatch"));
    assert!(got.is_empty(), "the server got {got:?}");
}

#[test]
fn not_tls_is_a_handshake_failure() {
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = l.local_addr().unwrap().port();
    let t = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let _ = s.write_all(b"HTTP/1.0 200 OK\r\n\r\n");
    });
    let tls = Tls::Pins(vec![[1u8; 32]]);
    let v = https::verifier(&tls, None).unwrap();
    assert_eq!(
        https::status(&check(port, tls), &v, T),
        Err("tls_handshake_failed")
    );
    t.join().unwrap();
}

#[test]
fn the_deadline_covers_the_handshake() {
    // Accepts the connection and never answers the ClientHello.
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = l.local_addr().unwrap().port();
    let t = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut buf = [0u8; 4096];
        while matches!(s.read(&mut buf), Ok(n) if n > 0) {}
    });
    let tls = name("app.test", None);
    let v = https::verifier(&tls, None).unwrap();
    let start = Instant::now();
    assert_eq!(
        https::status(&check(port, tls), &v, Duration::from_millis(300)),
        Err("no_answer")
    );
    assert!(start.elapsed() < Duration::from_secs(2));
    t.join().unwrap();
}

#[test]
fn the_deadline_covers_the_answer() {
    // The handshake completes; the request is never answered.
    let key = new_key();
    let (from, to) = valid();
    let leaf = (cert(&key, None, Some("app.test"), from, to), key);
    let (port, t) = serve_tls(&leaf.0, &leaf.1, None);
    let tls = Tls::Pins(vec![spki(&leaf.0)]);
    let v = https::verifier(&tls, None).unwrap();
    let start = Instant::now();
    assert_eq!(
        https::status(&check(port, tls), &v, Duration::from_millis(500)),
        Err("no_answer")
    );
    assert!(start.elapsed() < Duration::from_secs(2));
    assert!(!t.join().unwrap().is_empty());
}

#[test]
fn the_socket_reads_at_most_the_limit() {
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = l.local_addr().unwrap();
    let t = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let junk = vec![b'x'; 64 * 1024];
        for _ in 0..4 {
            if s.write_all(&junk).is_err() {
                break;
            }
        }
    });
    let mut w = Wire {
        tcp: TcpStream::connect(addr).unwrap(),
        end: Instant::now() + T,
        read: 0,
    };
    let mut buf = vec![0u8; 16 * 1024];
    let mut total = 0;
    let err = loop {
        match w.read(&mut buf) {
            Ok(0) => panic!("ended after {total}"),
            Ok(n) => total += n,
            Err(e) => break e,
        }
    };
    assert_eq!(total, MAX_TLS_READ);
    assert_eq!(err.to_string(), "tls_read_limit");
    drop(w);
    t.join().unwrap();
}

/// A temporary directory, removed with its contents on drop, also when
/// the test panics.
struct TmpDir(std::path::PathBuf);

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl std::ops::Deref for TmpDir {
    type Target = std::path::Path;
    fn deref(&self) -> &std::path::Path {
        &self.0
    }
}

impl AsRef<std::path::Path> for TmpDir {
    fn as_ref(&self) -> &std::path::Path {
        &self.0
    }
}

fn tmp(tag: &str) -> TmpDir {
    let d = std::env::temp_dir().join(format!("pezate-hcs-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
    TmpDir(d)
}

fn me() -> u32 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self").unwrap().uid()
}

fn put(p: &Path, text: &[u8], mode: u32) {
    std::fs::write(p, text).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn the_launcher_runs_https_profiles() {
    let d = tmp("run");
    let ca = Ca::new();
    let (from, to) = valid();
    let leaf = ca.leaf("app.test", from, to);
    let ca_path = d.join("ca.pem");
    put(&ca_path, &ca.pem(), 0o644);
    let setup = Setup {
        dir: d.to_path_buf(),
        owner: me(),
        unit_net: Some("1".into()),
        euid: me().max(1),
        timeout: T,
    };
    let profile = |port: u16, tls: &str| {
        format!("net = true\nhttp = {{ port = {port}, path = \"/health\", expect_status = 200, tls = {{ {tls} }} }}\n")
    };
    // `d` stands for PROFILE_DIR: the CA file is read below it.
    let with_ca =
        "server_name = \"app.test\", ca_file = \"/etc/pezate/healthcheck.d/ca.pem\"".to_string();
    // Passes with the CA file.
    let (port, t) = serve_tls(&leaf.0, &leaf.1, Some(OK));
    put(
        &d.join("web.toml"),
        profile(port, &with_ca).as_bytes(),
        0o644,
    );
    assert_eq!(run(&setup, "web"), EXIT_PASS);
    t.join().unwrap();
    // A wrong pin is a failed check.
    let (port, t) = serve_tls(&leaf.0, &leaf.1, Some(OK));
    let pin = format!("spki_sha256 = [\"{}\"]", "0".repeat(64));
    put(&d.join("web.toml"), profile(port, &pin).as_bytes(), 0o644);
    assert_eq!(run(&setup, "web"), EXIT_FAIL);
    assert!(t.join().unwrap().is_empty());
    // A CA file others can write, or that is not PEM, is a setup error,
    // before any connection.
    put(&d.join("web.toml"), profile(1, &with_ca).as_bytes(), 0o644);
    std::fs::set_permissions(&ca_path, std::fs::Permissions::from_mode(0o666)).unwrap();
    assert_eq!(run(&setup, "web"), EXIT_SETUP);
    // One the throw-away user could not read, too (must be 0644).
    std::fs::set_permissions(&ca_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(run(&setup, "web"), EXIT_SETUP);
    put(&ca_path, b"not pem", 0o644);
    assert_eq!(run(&setup, "web"), EXIT_SETUP);
    std::fs::remove_file(&ca_path).unwrap();
    assert_eq!(run(&setup, "web"), EXIT_SETUP);
    // No way to turn verification off.
    put(
        &d.join("web.toml"),
        profile(1, "server_name = \"app.test\", verify = false").as_bytes(),
        0o644,
    );
    assert_eq!(run(&setup, "web"), EXIT_SETUP);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_bad_pin_fails_inside_the_handshake() {
    // The verify callback refuses the key, before the check after the
    // handshake is reached.
    let key = new_key();
    let (from, to) = valid();
    let leaf = (cert(&key, None, Some("app.test"), from, to), key);
    let (port, t) = serve_tls(&leaf.0, &leaf.1, Some(OK));
    let https::Verifier::Pins { context, .. } =
        https::verifier(&Tls::Pins(vec![[9u8; 32]]), None).unwrap()
    else {
        panic!("not pins");
    };
    let wire = Wire {
        tcp: TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap(),
        end: Instant::now() + T,
        read: 0,
    };
    let ssl = openssl::ssl::Ssl::new(&context).unwrap();
    let Err(openssl::ssl::HandshakeError::Failure(m)) = ssl.connect(wire) else {
        panic!("the handshake did not fail");
    };
    assert_eq!(
        https::verify_error(m.ssl().verify_result().as_raw(), true),
        "tls_pin_mismatch"
    );
    assert!(t.join().unwrap().is_empty());
}

#[test]
fn pin_mode_has_no_expiry_or_chain_codes() {
    // Pin mode does not check them, so they are never its reason.
    for r in [9, 10, 18, 19, 20, 21, 62] {
        assert_eq!(https::verify_error(r, true), "tls_handshake_failed", "{r}");
    }
    assert_eq!(https::verify_error(0, true), "tls_handshake_failed");
    assert_eq!(https::verify_error(50, true), "tls_pin_mismatch");
    assert_eq!(https::verify_error(10, false), "tls_cert_expired");
    assert_eq!(https::verify_error(62, false), "tls_name_mismatch");
    assert_eq!(https::verify_error(20, false), "tls_chain_untrusted");
}

#[test]
fn pin_mode_reports_another_failure_as_a_handshake_failure() {
    // An expired, self-signed but pinned server certificate (the callback
    // accepts it; the expiry stays in the result), then a handshake that
    // fails for another reason: the server (TLS 1.2, so the failure is
    // inside the handshake) wants a client certificate.
    let key = new_key();
    let leaf = cert(&key, None, Some("x.test"), now() - 3 * DAY, now() - DAY);
    let mut ab = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
    ab.set_certificate(&leaf).unwrap();
    ab.set_private_key(&key).unwrap();
    ab.set_max_proto_version(Some(openssl::ssl::SslVersion::TLS1_2))
        .unwrap();
    ab.set_verify(
        openssl::ssl::SslVerifyMode::PEER | openssl::ssl::SslVerifyMode::FAIL_IF_NO_PEER_CERT,
    );
    let acceptor = ab.build();
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = l.local_addr().unwrap().port();
    let t = std::thread::spawn(move || {
        let (tcp, _) = l.accept().unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        acceptor.accept(tcp).is_ok()
    });
    let tls = Tls::Pins(vec![spki(&leaf)]);
    let v = https::verifier(&tls, None).unwrap();
    assert_eq!(
        https::status(&check(port, tls), &v, T),
        Err("tls_handshake_failed")
    );
    assert!(!t.join().unwrap());
}

/// How long the server and the relay of [`the_read_limit_ends_a_large_handshake`]
/// wait on a quiet socket: longer than the check's own deadline [`T`], so
/// that the check, not a test tool, decides when a connection is too slow.
/// With a wait shorter than `T`, a pause of the machine under load past it
/// after the handshake had the server or the relay give up and close, and
/// the check then saw the end of the connection before any status line
/// (`no_answer`, the server not answering). Each tool still ends as soon
/// as the other side closes, so a passing run takes no longer.
const TOOL_PATIENCE: Duration = Duration::from_secs(60);

/// A TLS 1.2 server for one connection with `leaf` and `extra` more copies
/// of `filler` in its chain, answering [`OK`]; whether it answered.
fn serve_tls12_chain(
    leaf: &X509,
    key: &PKey<Private>,
    filler: &X509,
    extra: usize,
) -> (u16, JoinHandle<bool>) {
    let mut ab = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
    ab.set_certificate(leaf).unwrap();
    ab.set_private_key(key).unwrap();
    // TLS 1.2: the certificate chain travels in plaintext records.
    ab.set_max_proto_version(Some(openssl::ssl::SslVersion::TLS1_2))
        .unwrap();
    for _ in 0..extra {
        ab.add_extra_chain_cert(filler.clone()).unwrap();
    }
    let acceptor = ab.build();
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = l.local_addr().unwrap().port();
    let t = std::thread::spawn(move || {
        let (tcp, _) = l.accept().unwrap();
        tcp.set_read_timeout(Some(TOOL_PATIENCE)).unwrap();
        let Ok(mut s) = acceptor.accept(tcp) else {
            return false;
        };
        let mut buf = [0u8; 1024];
        let mut req = Vec::new();
        while !req.ends_with(b"\r\n\r\n") {
            match s.read(&mut buf) {
                Ok(0) | Err(_) => return false,
                Ok(n) => req.extend_from_slice(&buf[..n]),
            }
        }
        let _ = s.write_all(OK);
        let _ = s.shutdown();
        true
    });
    (port, t)
}

/// A loopback relay for one connection to `server`. With `split`, every
/// plaintext handshake record (content type 22) from the server, before
/// its ChangeCipherSpec (type 20), is sent on as records of one byte each:
/// a record header (type, version, length; RFC 5246 section 6.2.1) is 5
/// bytes, so the same handshake takes about six times the bytes on the
/// wire, and a handshake message may span records (section 6.2.1). The
/// client's bytes are passed on unchanged.
fn relay(server: u16, split: bool) -> (u16, JoinHandle<()>) {
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = l.local_addr().unwrap().port();
    let t = std::thread::spawn(move || {
        let (client, _) = l.accept().unwrap();
        let up = TcpStream::connect((Ipv4Addr::LOCALHOST, server)).unwrap();
        for s in [&client, &up] {
            s.set_read_timeout(Some(TOOL_PATIENCE)).unwrap();
        }
        let (mut c_in, mut up_out) = (client.try_clone().unwrap(), up.try_clone().unwrap());
        let to_server = std::thread::spawn(move || {
            let _ = std::io::copy(&mut c_in, &mut up_out);
            let _ = up_out.shutdown(std::net::Shutdown::Write);
        });
        let (mut up_in, mut c_out) = (up, client);
        let mut plaintext = true;
        loop {
            let mut head = [0u8; 5];
            if up_in.read_exact(&mut head).is_err() {
                break;
            }
            let len = usize::from(u16::from_be_bytes([head[3], head[4]]));
            let mut body = vec![0u8; len];
            if up_in.read_exact(&mut body).is_err() {
                break;
            }
            let mut out = Vec::new();
            if split && plaintext && head[0] == 22 {
                for b in &body {
                    out.extend_from_slice(&[head[0], head[1], head[2], 0, 1, *b]);
                }
            } else {
                out.extend_from_slice(&head);
                out.extend_from_slice(&body);
            }
            if head[0] == 20 {
                plaintext = false;
            }
            if c_out.write_all(&out).is_err() {
                break;
            }
        }
        let _ = c_out.shutdown(std::net::Shutdown::Both);
        to_server.join().unwrap();
    });
    (port, t)
}

#[test]
fn the_read_limit_ends_a_large_handshake() {
    // A chain of about 40 KiB: below OpenSSL's own limit on the
    // certificate list (100 KiB) and below MAX_TLS_READ as sent, above
    // MAX_TLS_READ when every byte of it comes in its own record.
    let key = new_key();
    let (from, to) = valid();
    let leaf = cert(&key, None, Some("app.test"), from, to);
    let filler = Ca::new().cert;
    let extra = 40 * 1024 / filler.to_der().unwrap().len();
    let chain = extra * filler.to_der().unwrap().len();
    assert!(chain * 6 > MAX_TLS_READ * 3 / 2 && chain < MAX_TLS_READ / 2);
    let run = |extra: usize, split: bool| {
        let (server, s) = serve_tls12_chain(&leaf, &key, &filler, extra);
        let (port, r) = relay(server, split);
        let tls = Tls::Pins(vec![spki(&leaf)]);
        let v = https::verifier(&tls, None).unwrap();
        let result = https::status(&check(port, tls), &v, T);
        r.join().unwrap();
        (result, s.join().unwrap())
    };
    // The relay's records of one byte are a valid handshake.
    assert_eq!(run(1, true), (Ok(200), true));
    // The large chain, through the relay as it is: passes.
    assert_eq!(run(extra, false), (Ok(200), true));
    // The large chain in records of one byte: the socket stops at
    // MAX_TLS_READ, inside the handshake, before any request.
    assert_eq!(run(extra, true), (Err("tls_handshake_failed"), false));
}

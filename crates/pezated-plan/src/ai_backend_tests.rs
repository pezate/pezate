// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The Chat Completions backend against the local test server
//! ([`crate::test_tls`]). The expected codes and decisions come from the
//! rules in the module documentation, not from another client's tests.
//! No real network: the endpoint is a name under `.invalid`, and the
//! client connects only to the test server's loopback address.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use super::*;
use crate::test_tls::{self, closed_port, ok, raw, reply, Act, Ca, Server, HOST};

/// A made-up key, never a real one.
const KEY: &str = "pz-test-KEY-4f1d0c9e-made-up";
const NOW: i64 = 1_795_489_200; // 2026-11-24T03:00:00Z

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
    let d = std::env::temp_dir().join(format!("pezated-plan-chat-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
    TmpDir(d)
}

/// A credentials directory holding `key` as the key file, 0600.
pub(crate) fn creds(dir: &std::path::Path, key: &str) -> PathBuf {
    let c = dir.join("creds");
    std::fs::create_dir_all(&c).unwrap();
    let f = c.join(crate::ai_key::CREDENTIAL_NAME);
    std::fs::write(&f, key).unwrap();
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
    c
}

fn uid() -> u32 {
    std::fs::metadata("/proc/self").unwrap().uid()
}

fn ai(retries: u32) -> pezate_config::Ai {
    let text = format!(
        "[ai]\nmodel = \"test-model\"\nendpoint = \"https://{HOST}/v1\"\nretries = {retries}\n"
    );
    pezate_config::parse(text.as_bytes()).unwrap().ai
}

fn request() -> Request {
    Request {
        model: "test-model".into(),
        system: crate::system_prompt(false).into(),
        user: "facts".into(),
        max_output_tokens: crate::MAX_OUTPUT_TOKENS,
    }
}

struct Rig {
    dir: TmpDir,
}

impl Rig {
    fn new(tag: &str) -> Rig {
        Rig { dir: tmp(tag) }
    }

    fn calls(&self) -> PathBuf {
        self.dir.join("ai-calls.json")
    }

    /// The backend for the test server at `addrs`, trusting `ca`, with
    /// the generous [`CONNECT`] and [`ROUND_TRIP`].
    fn backend(
        &self,
        ca: &Ca,
        addrs: Vec<std::net::SocketAddr>,
        retries: u32,
        run_total: Duration,
    ) -> ChatCompletions {
        self.backend_with_connect(ca, addrs, retries, run_total, CONNECT)
    }

    /// [`Rig::backend`] with the connect stage's limit `connect`, for a
    /// test about that limit.
    fn backend_with_connect(
        &self,
        ca: &Ca,
        addrs: Vec<std::net::SocketAddr>,
        retries: u32,
        run_total: Duration,
        connect: Duration,
    ) -> ChatCompletions {
        let wiring = TestWiring {
            tls: Some((ca.cert.clone(), addrs)),
            calls: self.calls(),
            clock: NOW,
            connect,
            round_trip: ROUND_TRIP,
            run_total,
            waits: [Duration::ZERO; 3],
        };
        let a = ai(retries);
        let endpoint = pezate_config::ai::check(&a).unwrap();
        ChatSource::for_test(Some(creds(&self.dir, KEY).into_os_string()), wiring)
            .build(&a, endpoint.as_ref(), Instant::now(), uid())
            .unwrap()
    }

    fn calls_count(&self) -> usize {
        let Ok(b) = std::fs::read(self.calls()) else {
            return 0;
        };
        let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
        v["calls"].as_array().unwrap().len()
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn long() -> Duration {
    Duration::from_secs(600)
}

/// The connect stage's limit where a test is not about it. A loaded
/// machine (a build, a booting VM) can stall the handshake with the test
/// server for well over a second; a short limit then turns the expected
/// result into `ai_connect_timeout`, which is retried, and the tries and
/// connections are off by one.
const CONNECT: Duration = Duration::from_secs(30);

/// The round trip's limit where a test is not about it, as [`CONNECT`].
const ROUND_TRIP: Duration = Duration::from_secs(30);

#[test]
fn transport_codes_and_which_are_retried() {
    use https::Error as E;
    let f = |error, stage| Failure { error, stage };
    // (failure, code, retried): the retry rules of the module, with a retry
    // only before any request byte was written.
    let table = [
        (f(E::Resolve, Stage::Connect), AI_RESOLVE_FAILED, true),
        (f(E::Connect, Stage::Connect), AI_CONNECT_FAILED, true),
        (
            f(E::ConnectTimeout, Stage::Connect),
            AI_CONNECT_TIMEOUT,
            true,
        ),
        (
            f(E::AddressRefused, Stage::Connect),
            AI_ADDRESS_REFUSED,
            false,
        ),
        (f(E::Tls, Stage::Connect), AI_TLS_FAILED, false),
        (f(E::TlsSetup, Stage::Connect), AI_TLS_SETUP, false),
        (f(E::Connect, Stage::Send), AI_SEND_FAILED, false),
        (f(E::Timeout, Stage::Send), AI_TIMEOUT, false),
        (f(E::Timeout, Stage::Answer), AI_TIMEOUT_AFTER_SEND, false),
        (f(E::BadResponse, Stage::Answer), AI_BAD_RESPONSE, false),
        (f(E::Sink, Stage::Answer), AI_BAD_RESPONSE, false),
        (f(E::HeadTooLarge, Stage::Answer), AI_HEAD_TOO_LARGE, false),
        (f(E::TooLarge, Stage::Answer), AI_BODY_TOO_LARGE, false),
        (
            f(E::TransferEncoding, Stage::Answer),
            AI_CHUNKED_REFUSED,
            false,
        ),
        (
            f(E::ContentEncoding, Stage::Answer),
            AI_CONTENT_ENCODING,
            false,
        ),
    ];
    for (failure, code, retried) in table {
        assert_eq!(transport_code(failure), code, "{failure:?}");
        assert_eq!(may_retry(failure), retried, "{failure:?}");
        assert!(pezate_plan_model::plan_status::is_result(code), "{code}");
    }
    // A cause that may pass is still not retried after the request
    // started to go out.
    assert!(!may_retry(f(E::Resolve, Stage::Send)));
    assert!(!may_retry(f(E::ConnectTimeout, Stage::Answer)));
    for (status, code) in [
        (301, AI_REDIRECT_REFUSED),
        (308, AI_REDIRECT_REFUSED),
        (401, AI_UNAUTHORIZED),
        (403, AI_UNAUTHORIZED),
        (429, AI_RATE_LIMITED),
        (500, AI_SERVER_ERROR),
        (503, AI_SERVER_ERROR),
        (400, AI_HTTP_STATUS),
        (404, AI_HTTP_STATUS),
        (204, AI_HTTP_STATUS),
    ] {
        assert_eq!(status_code(status), code, "{status}");
    }
}

#[test]
fn worst_case_counts_when_usage_is_missing() {
    let a = |i, o, missing| chat::ChatAnswer {
        text: String::new(),
        input_tokens: i,
        output_tokens: o,
        usage_missing: missing,
    };
    assert_eq!(worst_case(&a(10, 20, false), 5000), (10, 20));
    assert_eq!(
        worst_case(&a(0, 0, true), 5000),
        (5000, u64::from(chat::MAX_TOKENS))
    );
    assert_eq!(
        worst_case(&a(9000, 0, true), 5000),
        (9000, u64::from(chat::MAX_TOKENS))
    );
    assert_eq!(worst_case(&a(0, u64::MAX, true), 1), (1, u64::MAX));
}

#[test]
fn a_good_answer_and_the_request_as_received() {
    let rig = Rig::new("good");
    let ca = Ca::new();
    let srv = Server::start(&ca, HOST, vec![ok(&test_tls::answer("{}", Some((7, 9))))]);
    let mut b = rig.backend(&ca, vec![srv.addr], 0, long());
    let req = request();
    let resp = b.complete(&req).unwrap();
    assert_eq!(resp.text, "{}");
    assert_eq!((resp.input_tokens, resp.output_tokens), (7, 9));
    let call = b.last_call().unwrap();
    assert_eq!(call.tries, 1);
    assert_eq!(call.http_status, Some(200));
    assert_eq!(call.finish_reason, Some("stop"));
    assert!(!call.usage_missing);
    let (got, conns) = srv.finish();
    assert_eq!(conns, 1);
    let g = &got[0];
    assert_eq!(
        g.head.lines().next().unwrap(),
        "POST /v1/chat/completions HTTP/1.0"
    );
    assert_eq!(g.header("Host").as_deref(), Some(HOST));
    assert_eq!(g.header("Authorization"), Some(format!("Bearer {KEY}")));
    assert!(!g.head.to_ascii_lowercase().contains("accept-encoding"));
    assert_eq!(
        g.body,
        chat::request_body(SystemPrompt::fixed(false), &req).unwrap()
    );
    assert_eq!(rig.calls_count(), 1);
}

#[test]
fn usage_missing_charges_the_worst_case_and_sums_saturating() {
    let rig = Rig::new("usage");
    let ca = Ca::new();
    let srv = Server::start(
        &ca,
        HOST,
        vec![
            ok(&test_tls::answer("{}", None)),
            ok(&test_tls::answer("{}", Some((u64::MAX - 1, u64::MAX - 1)))),
        ],
    );
    let mut b = rig.backend(&ca, vec![srv.addr], 0, long());
    let req = request();
    let body_len = chat::request_body(SystemPrompt::fixed(false), &req)
        .unwrap()
        .len() as u64;
    let r = b.complete(&req).unwrap();
    assert_eq!(
        (r.input_tokens, r.output_tokens),
        (body_len, u64::from(chat::MAX_TOKENS))
    );
    assert!(b.last_call().unwrap().usage_missing);
    let r = b.complete(&req).unwrap();
    assert_eq!(r.input_tokens, u64::MAX - 1);
    let c = b.last_call().unwrap();
    assert_eq!(
        (c.run_input_tokens, c.run_output_tokens),
        (u64::MAX, u64::MAX)
    );
    srv.finish();
}

#[test]
fn statuses_are_never_retried_and_their_bodies_never_read() {
    let ca = Ca::new();
    for (status, code) in [
        ("HTTP/1.1 401 Unauthorized", AI_UNAUTHORIZED),
        ("HTTP/1.1 403 Forbidden", AI_UNAUTHORIZED),
        ("HTTP/1.1 429 Too Many Requests", AI_RATE_LIMITED),
        ("HTTP/1.1 503 Service Unavailable", AI_SERVER_ERROR),
        ("HTTP/1.1 302 Found", AI_REDIRECT_REFUSED),
        ("HTTP/1.1 400 Bad Request", AI_HTTP_STATUS),
    ] {
        let rig = Rig::new("status");
        let srv = Server::start(
            &ca,
            HOST,
            vec![reply(
                status,
                &["Retry-After: 0", "Location: https://other.invalid/"],
                format!("provider text echoing {KEY}").as_bytes(),
            )],
        );
        let mut b = rig.backend(&ca, vec![srv.addr], 3, long());
        let e = b.complete(&request()).unwrap_err();
        assert_eq!(e.code, code, "{status}");
        let call = b.last_call().unwrap();
        assert_eq!(call.tries, 1, "{status}");
        assert_eq!(call.body_bytes, 0);
        assert_eq!(
            call.http_status,
            Some(status[9..12].parse::<u16>().unwrap())
        );
        assert!(b.take_events().is_empty());
        let (_, conns) = srv.finish();
        assert_eq!(conns, 1, "{status}");
        assert_eq!(rig.calls_count(), 1);
    }
}

#[test]
fn the_transport_caps_the_answer_and_refuses_encodings() {
    let ca = Ca::new();
    let big = chat::MAX_ANSWER_BODY + 1;
    let mut unbounded = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec();
    unbounded.extend(std::iter::repeat_n(b' ', big + 10));
    let body = test_tls::answer("{}", Some((1, 1)));
    for (act, code) in [
        (
            reply("HTTP/1.1 200 OK", &["Content-Encoding: identity"], &body),
            AI_CONTENT_ENCODING,
        ),
        (
            reply("HTTP/1.1 200 OK", &["Content-Encoding: gzip"], &body),
            AI_CONTENT_ENCODING,
        ),
        (
            raw(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n"),
            AI_CHUNKED_REFUSED,
        ),
        (
            raw(format!("HTTP/1.1 200 OK\r\nContent-Length: {big}\r\n\r\n").as_bytes()),
            AI_BODY_TOO_LARGE,
        ),
        (raw(&unbounded), AI_BODY_TOO_LARGE),
        (
            raw(format!("HTTP/1.1 200 OK\r\nX: {}\r\n\r\n", "a".repeat(MAX_HEAD)).as_bytes()),
            AI_HEAD_TOO_LARGE,
        ),
        (raw(b"not http\r\n\r\n"), AI_BAD_RESPONSE),
    ] {
        let rig = Rig::new("caps");
        let srv = Server::start(&ca, HOST, vec![act]);
        let mut b = rig.backend(&ca, vec![srv.addr], 3, long());
        assert_eq!(b.complete(&request()).unwrap_err().code, code);
        assert_eq!(b.last_call().unwrap().tries, 1);
        let (_, conns) = srv.finish();
        assert_eq!(conns, 1, "{code}");
    }
}

#[test]
fn a_bad_envelope_is_its_code() {
    let ca = Ca::new();
    for (body, code) in [
        (&br#"{"choices":[]}"#[..], chat::AI_CHOICES_MISSING),
        (
            br#"{"choices":[{"message":{"content":"x"},"finish_reason":"length"}]}"#,
            chat::AI_ANSWER_TRUNCATED,
        ),
        (br#"{"a":1,"a":2}"#, chat::AI_RESPONSE_DUPLICATE_KEY),
    ] {
        let rig = Rig::new("env");
        let srv = Server::start(&ca, HOST, vec![ok(body)]);
        let mut b = rig.backend(&ca, vec![srv.addr], 3, long());
        assert_eq!(b.complete(&request()).unwrap_err().code, code);
        assert_eq!(b.last_call().unwrap().http_status, Some(200));
        srv.finish();
    }
}

#[test]
fn a_failed_connect_is_retried_within_the_setting() {
    let rig = Rig::new("connect");
    let ca = Ca::new();
    let mut b = rig.backend(&ca, vec![closed_port()], 2, long());
    let e = b.complete(&request()).unwrap_err();
    assert_eq!(e.code, AI_CONNECT_FAILED);
    assert_eq!(b.last_call().unwrap().tries, 3);
    let ev = b.take_events();
    assert_eq!(
        ev,
        vec![
            BackendEvent::TransportRetry {
                attempt: 1,
                try_no: 1,
                code: AI_CONNECT_FAILED,
                wait_sec: 0
            },
            BackendEvent::TransportRetry {
                attempt: 1,
                try_no: 2,
                code: AI_CONNECT_FAILED,
                wait_sec: 0
            },
        ]
    );
    // Every exchange started was counted.
    assert_eq!(rig.calls_count(), 3);
}

#[test]
fn a_silent_server_is_a_connect_timeout_and_retried() {
    let rig = Rig::new("silent");
    let ca = Ca::new();
    // Silent for far longer than the connect limit, so a slow machine
    // still meets the limit and never the server's close.
    let srv = Server::start(&ca, HOST, vec![Act::Silent(Duration::from_secs(60))]);
    let mut b =
        rig.backend_with_connect(&ca, vec![srv.addr], 1, long(), Duration::from_millis(500));
    assert_eq!(b.complete(&request()).unwrap_err().code, AI_CONNECT_TIMEOUT);
    assert_eq!(b.last_call().unwrap().tries, 2);
    let (_, conns) = srv.finish();
    assert_eq!(conns, 2);
}

#[test]
fn a_tls_failure_is_not_retried() {
    let rig = Rig::new("tls");
    let ca = Ca::new();
    // The certificate names another host.
    let srv = Server::start(&ca, "other.example.invalid", vec![ok(b"{}")]);
    let mut b = rig.backend(&ca, vec![srv.addr], 3, long());
    assert_eq!(b.complete(&request()).unwrap_err().code, AI_TLS_FAILED);
    assert_eq!(b.last_call().unwrap().tries, 1);
    let (got, conns) = srv.finish();
    assert_eq!(conns, 1);
    // Nothing, the key least of all, was sent to it.
    assert!(got.is_empty());
}

#[test]
fn the_run_limit_counts_retries() {
    let rig = Rig::new("runlimit");
    let ca = Ca::new();
    let mut b = rig.backend(&ca, vec![closed_port()], 3, long());
    // 1 + 3 retries.
    assert_eq!(b.complete(&request()).unwrap_err().code, AI_CONNECT_FAILED);
    assert_eq!(b.last_call().unwrap().tries, 4);
    b.take_events();
    // Two more, then the limit of 6 for the run.
    let e = b.complete(&request()).unwrap_err();
    assert_eq!(e.code, ai_budget::AI_BUDGET_RUN);
    assert_eq!(b.last_call().unwrap().tries, 2);
    let ev = b.take_events();
    assert_eq!(
        ev.last(),
        Some(&BackendEvent::BudgetExceeded {
            scope: "run",
            used: 6,
            limit: 6,
            window_reopens_at: None
        })
    );
    assert_eq!(rig.calls_count(), 6);
    // And it stays reached.
    assert_eq!(
        b.complete(&request()).unwrap_err().code,
        ai_budget::AI_BUDGET_RUN
    );
    assert_eq!(b.last_call().unwrap().tries, 0);
}

#[test]
fn the_day_limit_stops_before_any_connection() {
    let rig = Rig::new("daylimit");
    let ca = Ca::new();
    let times: Vec<String> = (0..48)
        .map(|i| crate::run::format_time(NOW - 60 * i))
        .collect();
    let f = rig.calls();
    std::fs::write(
        &f,
        serde_json::to_vec(&serde_json::json!({"schema": "pezate-ai-calls/1", "calls": times}))
            .unwrap(),
    )
    .unwrap();
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
    let srv = Server::start(&ca, HOST, vec![ok(b"{}")]);
    let mut b = rig.backend(&ca, vec![srv.addr], 3, long());
    assert_eq!(
        b.complete(&request()).unwrap_err().code,
        ai_budget::AI_BUDGET_DAY
    );
    assert_eq!(b.last_call().unwrap().tries, 0);
    assert_eq!(
        b.take_events(),
        vec![BackendEvent::BudgetExceeded {
            scope: "day",
            used: 48,
            limit: 48,
            window_reopens_at: Some(NOW - 60 * 47 + ai_budget::WINDOW_SECS),
        }]
    );
    let (_, conns) = srv.finish();
    assert_eq!(conns, 0);
}

#[test]
fn no_call_starts_when_one_exchange_no_longer_fits() {
    let rig = Rig::new("deadline");
    let ca = Ca::new();
    let srv = Server::start(&ca, HOST, vec![ok(b"{}")]);
    // Less than connect + round trip (30 s each).
    let mut b = rig.backend(&ca, vec![srv.addr], 3, Duration::from_secs(5));
    assert_eq!(b.complete(&request()).unwrap_err().code, AI_RUN_DEADLINE);
    assert_eq!(b.last_call().unwrap().tries, 0);
    let (_, conns) = srv.finish();
    assert_eq!(conns, 0);
    assert_eq!(rig.calls_count(), 0);
}

#[test]
fn a_request_the_body_rules_refuse_is_not_sent() {
    let rig = Rig::new("body");
    let ca = Ca::new();
    let srv = Server::start(&ca, HOST, vec![ok(b"{}")]);
    let mut b = rig.backend(&ca, vec![srv.addr], 3, long());
    let mut req = request();
    req.system = "another system text".into();
    assert_eq!(
        b.complete(&req).unwrap_err().code,
        chat::AI_REQUEST_SYSTEM_MISMATCH
    );
    let (_, conns) = srv.finish();
    assert_eq!(conns, 0);
    assert_eq!(rig.calls_count(), 0);
}

#[test]
fn setup_codes_in_order() {
    let rig = Rig::new("setup");
    let ca = Ca::new();
    let wiring = || TestWiring {
        tls: Some((ca.cert.clone(), vec![closed_port()])),
        calls: rig.calls(),
        clock: NOW,
        connect: Duration::from_millis(100),
        round_trip: Duration::from_secs(1),
        run_total: long(),
        waits: [Duration::ZERO; 3],
    };
    let a = ai(0);
    let ep = pezate_config::ai::check(&a).unwrap();
    let c = Some(creds(&rig.dir, KEY).into_os_string());
    let build = |a: &pezate_config::Ai, ep: Option<&pezate_config::ai::Endpoint>, c| {
        ChatSource::for_test(c, wiring())
            .build(a, ep, Instant::now(), uid())
            .map(|_| ())
            .unwrap_err()
    };
    assert_eq!(build(&a, None, c.clone()), AI_ENDPOINT_MISSING);
    // A TLS variable in the environment comes first of all: before the
    // endpoint, the model name and the key.
    let mut no_model_tls = a.clone();
    no_model_tls.model = String::new();
    for name in ["SSL_CERT_FILE", "OPENSSL_CONF", "SSLKEYLOGFILE", "SSL_X"] {
        let e = ChatSource::for_test(None, wiring())
            .with_env_names(["PATH", name])
            .build(&no_model_tls, None, Instant::now(), uid())
            .map(|_| ())
            .unwrap_err();
        assert_eq!(e, AI_TLS_ENV_SET, "{name}");
    }
    let mut no_model = a.clone();
    no_model.model = String::new();
    assert_eq!(
        build(&no_model, ep.as_ref(), c.clone()),
        chat::AI_MODEL_MISSING
    );
    assert_eq!(build(&a, ep.as_ref(), None), "ai_key_missing");
    let bad = rig.dir.join("bad");
    std::fs::create_dir_all(&bad).unwrap();
    std::fs::write(bad.join(crate::ai_key::CREDENTIAL_NAME), "a b").unwrap();
    std::fs::set_permissions(
        bad.join(crate::ai_key::CREDENTIAL_NAME),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    assert_eq!(
        build(&a, ep.as_ref(), Some(bad.into_os_string())),
        "ai_key_bad_char"
    );
}

#[test]
fn debug_never_shows_the_key() {
    let rig = Rig::new("debug");
    let ca = Ca::new();
    let b = rig.backend(&ca, vec![closed_port()], 0, long());
    let shown = format!("{b:?} {b:#?}");
    assert!(!shown.contains(KEY), "{shown}");
    assert!(shown.contains("ApiKey(<redacted>)"), "{shown}");
    let w = request_bytes(HOST, "/v1/chat/completions", KEY.as_bytes(), b"{}").unwrap();
    let shown = format!("{w:?}");
    assert!(!shown.contains(KEY), "{shown}");
    let s = ChatSource::system(Some(creds(&rig.dir, KEY).into_os_string()), ["PATH"]);
    let shown = format!("{s:?}");
    assert!(!shown.contains("creds"), "{shown}");
}

/// A `localhost` endpoint passes the configuration check (a DNS name),
/// and is stopped by the address check when it resolves to loopback:
/// with the production client, nothing is connected to.
#[test]
fn a_loopback_name_is_refused_at_the_address_check() {
    let rig = Rig::new("localhost");
    let text = "[ai]\nmodel = \"test-model\"\nendpoint = \"https://localhost/v1\"\nretries = 3\n";
    let a = pezate_config::parse(text.as_bytes()).unwrap().ai;
    let ep = pezate_config::ai::check(&a).unwrap();
    // The system's client; the file of calls in the test directory.
    let wiring = TestWiring {
        tls: None,
        calls: rig.calls(),
        clock: NOW,
        connect: CONNECT_TIMEOUT,
        round_trip: Duration::from_secs(30),
        run_total: long(),
        waits: [Duration::ZERO; 3],
    };
    let mut b = ChatSource::for_test(Some(creds(&rig.dir, KEY).into_os_string()), wiring)
        .build(&a, ep.as_ref(), Instant::now(), uid())
        .unwrap();
    let e = b.complete(&request()).unwrap_err();
    // A host without a localhost entry cannot resolve it at all, which is
    // refused too; neither reaches a server.
    assert!(
        e.code == AI_ADDRESS_REFUSED
            || e.code == AI_RESOLVE_FAILED
            || e.code == AI_RESOLVER_NOT_STUB,
        "{e}"
    );
    if e.code == AI_ADDRESS_REFUSED {
        // Refused at once: not retried.
        assert_eq!(b.last_call().unwrap().tries, 1);
    }
}

/// Made as the binary makes it, the backend counts its calls in the one
/// fixed file by the system's clock; nothing given to the run changes
/// either (the run refuses a given time or file, see `run_chat_tests`).
#[test]
fn the_system_source_counts_in_the_fixed_file_by_the_wall_clock() {
    let rig = Rig::new("system");
    let a = ai(0);
    let ep = pezate_config::ai::check(&a).unwrap();
    let b = ChatSource::system(
        Some(creds(&rig.dir, KEY).into_os_string()),
        ["PATH", "LANG", "CREDENTIALS_DIRECTORY"],
    )
    .build(&a, ep.as_ref(), Instant::now(), uid())
    .unwrap();
    let (budget, clock) = b.budget_and_clock();
    assert_eq!(budget.path(), std::path::Path::new(ai_budget::CALLS_FILE));
    assert_eq!(clock, Clock::Wall);
    let wall = Clock::Wall.now().unwrap();
    let sys = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    assert!((wall - sys).abs() <= 2, "{wall} {sys}");
}

/// The server reads the whole request and never answers: the answer
/// deadline passes after the request went out. Not retried (the provider
/// may be doing the work), counted as one call, and charged as the worst
/// case.
#[test]
fn a_server_that_hangs_after_the_request_is_a_timeout_after_send() {
    let rig = Rig::new("hang");
    let ca = Ca::new();
    // The deadlines run from the start of the try, so the answer's is
    // connect + round trip away. A connect limit with room for a loaded
    // machine, and a hang far past both.
    let srv = Server::start(&ca, HOST, vec![Act::Hang(Duration::from_secs(60))]);
    let wiring = TestWiring {
        tls: Some((ca.cert.clone(), vec![srv.addr])),
        calls: rig.calls(),
        clock: NOW,
        connect: Duration::from_secs(5),
        round_trip: Duration::from_millis(800),
        run_total: long(),
        waits: [Duration::ZERO; 3],
    };
    let a = ai(3);
    let ep = pezate_config::ai::check(&a).unwrap();
    let mut b = ChatSource::for_test(Some(creds(&rig.dir, KEY).into_os_string()), wiring)
        .build(&a, ep.as_ref(), Instant::now(), uid())
        .unwrap();
    let req = request();
    assert_eq!(b.complete(&req).unwrap_err().code, AI_TIMEOUT_AFTER_SEND);
    let call = b.last_call().unwrap();
    assert_eq!(call.tries, 1);
    assert_eq!(call.http_status, None);
    let body_len = chat::request_body(SystemPrompt::fixed(false), &req)
        .unwrap()
        .len() as u64;
    assert_eq!(
        (call.run_input_tokens, call.run_output_tokens),
        (body_len, u64::from(chat::MAX_TOKENS))
    );
    assert!(b.take_events().is_empty());
    let (got, conns) = srv.finish();
    assert_eq!(conns, 1);
    // The whole request had arrived.
    assert_eq!(got.len(), 1);
    assert_eq!(rig.calls_count(), 1);
}

/// A refusal is its status's code even when it carries a
/// `Content-Encoding`: the status is looked at first. (An encoding other
/// than `identity` is refused by the shared client while it reads the
/// head, before any status is looked at: `ai_content_encoding`.)
#[test]
fn a_refusal_with_a_content_encoding_is_its_status() {
    let ca = Ca::new();
    for (status, code) in [
        ("HTTP/1.1 401 Unauthorized", AI_UNAUTHORIZED),
        ("HTTP/1.1 503 Service Unavailable", AI_SERVER_ERROR),
    ] {
        let rig = Rig::new("status-enc");
        let srv = Server::start(
            &ca,
            HOST,
            vec![reply(status, &["Content-Encoding: identity"], b"{}")],
        );
        let mut b = rig.backend(&ca, vec![srv.addr], 3, long());
        assert_eq!(b.complete(&request()).unwrap_err().code, code, "{status}");
        let call = b.last_call().unwrap();
        assert_eq!(call.tries, 1);
        // Charged as the worst case: the provider may have counted it.
        assert_eq!(call.run_output_tokens, u64::from(chat::MAX_TOKENS));
        srv.finish();
    }
}

/// The binary's source refuses as soon as the process environment names
/// a TLS variable, before the key is read or a client made; only the
/// names are given to it, so no value can reach a message.
#[test]
fn the_system_source_refuses_a_tls_variable_in_the_environment() {
    let rig = Rig::new("system-tls");
    let a = ai(0);
    let ep = pezate_config::ai::check(&a).unwrap();
    for name in [
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "OPENSSL_CONF",
        "OPENSSL_MODULES",
        "OPENSSL_ENGINES",
        "SSLKEYLOGFILE",
        "OPENSSL_CONF_INCLUDE",
    ] {
        // No credentials directory: the key would be ai_key_missing.
        let e = ChatSource::system(None, ["HOME", name, "PATH"])
            .build(&a, ep.as_ref(), Instant::now(), uid())
            .map(|_| ())
            .unwrap_err();
        assert_eq!(e, AI_TLS_ENV_SET, "{name}");
    }
    // Not a TLS variable: the next check speaks.
    let e = ChatSource::system(None, ["MY_SSL_CERT_FILE", "ssl_cert_file"])
        .build(&a, ep.as_ref(), Instant::now(), uid())
        .map(|_| ())
        .unwrap_err();
    assert_eq!(e, "ai_key_missing");
    assert!(names_tls_variable([std::ffi::OsString::from(
        "SSL_CERT_DIR"
    )]));
    assert!(!names_tls_variable(Vec::<std::ffi::OsString>::new()));
    let _ = rig;
}

/// A lookup that fails for good on a host whose resolver configuration
/// does not name systemd-resolved's stub has its own code: the unit lets
/// the planner reach that one name server only. Written from
/// resolv.conf(5) and systemd-resolved.service(8).
#[test]
fn a_host_without_the_resolved_stub_has_its_own_code() {
    let stub =
        b"# managed by systemd-resolved\nnameserver 127.0.0.53\noptions edns0 trust-ad\nsearch .\n";
    assert!(names_resolved_stub(stub));
    assert_eq!(resolve_failure_code(Some(stub)), AI_RESOLVE_FAILED);
    // Tabs, a CR, other servers beside it.
    assert!(names_resolved_stub(b"nameserver\t127.0.0.53\r\n"));
    assert!(names_resolved_stub(
        b"nameserver 192.0.2.53\nnameserver 127.0.0.53\n"
    ));
    for other in [
        b"nameserver 192.0.2.53\n".as_slice(),
        b"nameserver 127.0.0.1\n",
        b"nameserver 127.0.0.54\n",
        b"nameserver 127.0.0.530\n",
        b"# nameserver 127.0.0.53\n",
        b"; nameserver 127.0.0.53\n",
        b"search 127.0.0.53\n",
        b"",
    ] {
        assert!(!names_resolved_stub(other), "{other:?}");
        assert_eq!(resolve_failure_code(Some(other)), AI_RESOLVER_NOT_STUB);
    }
    // Unreadable: no claim about why.
    assert_eq!(resolve_failure_code(None), AI_RESOLVE_FAILED);
    assert!(pezate_plan_model::plan_status::is_result(
        AI_RESOLVER_NOT_STUB
    ));
}

/// The body the audit log hashes is the body the backend sends: one
/// function makes both.
#[test]
fn the_logged_body_is_the_sent_body() {
    let req = request();
    let body = request_body_for(&req).unwrap();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["max_tokens"], chat::MAX_TOKENS);
    assert_eq!(v["stream"], false);
    assert_eq!(v["messages"][0]["content"], req.system.as_str());
    assert_eq!(v["messages"][1]["content"], req.user.as_str());
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The Debian Security Tracker source against the local HTTPS server of
//! [`crate::tests`]: synthetic bodies only, never the real tracker.
//!
//! The gzip files are built here byte by byte from RFC 1952 (header,
//! trailer and CRC-32 as its section 8 describes) around deflate stored
//! blocks (RFC 1951 section 3.2.4).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use pezate_config::webhook::Host;
use pezated_collect::collect::UsnDb;
use pezated_collect::{debian, fetch_files, os_support};
use serde_json::{json, Value};

use crate::event_kind;
use crate::fetch::{self, Outcome, Settings};
use crate::https::{self, Caps, Client, Coding, Origin};
use crate::sources::{self, DebianTracker, HostOs, Source};
use crate::state::{self, State};
use crate::tests::{ok, reply, uid, Act, Ca, Dir, Server, T0};

/// CRC-32 as RFC 1952 section 8 gives it (reflected, 0xedb88320).
fn crc32(data: &[u8]) -> u32 {
    let mut c = 0xffff_ffffu32;
    for b in data {
        c ^= u32::from(*b);
        for _ in 0..8 {
            c = if c & 1 == 1 {
                (c >> 1) ^ 0xedb8_8320
            } else {
                c >> 1
            };
        }
    }
    c ^ 0xffff_ffff
}

/// One gzip member of `data` in deflate stored blocks.
fn gz(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
    let chunks: Vec<&[u8]> = if data.is_empty() {
        vec![&[]]
    } else {
        data.chunks(65_535).collect()
    };
    for (i, c) in chunks.iter().enumerate() {
        out.push(u8::from(i + 1 == chunks.len()));
        let len = u16::try_from(c.len()).unwrap();
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(c);
    }
    out.extend_from_slice(&crc32(data).to_le_bytes());
    out.extend_from_slice(&u32::try_from(data.len()).unwrap().to_le_bytes());
    out
}

/// A synthetic tracker file: one made-up package, one made-up CVE.
fn tracker(fixed: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({"pezate-demo-tool": {"CVE-2099-0001": {
        "description": "synthetic", "scope": "local",
        "releases": {"bookworm": {"status": "resolved",
            "repositories": {"bookworm": "1.0-1"},
            "fixed_version": fixed, "urgency": "medium"}}}}}))
    .unwrap()
}

const LM_OLD: &str = "Mon, 23 Nov 2026 01:00:00 GMT";
const LM: &str = "Tue, 24 Nov 2026 01:00:00 GMT";
const LM_NEW: &str = "Tue, 24 Nov 2026 02:00:00 GMT";

/// The real source on the test server: its file names, cap, interval and
/// gzip and newest-copy rules; no first spread unless a test sets it.
fn src() -> Source {
    Source {
        host: "localhost",
        first_spread: 0,
        ..sources::DEBIAN_TRACKER
    }
}

struct Env {
    _dir: Dir,
    input: PathBuf,
    state: PathBuf,
    machine_id: PathBuf,
    events: Vec<(String, Value)>,
}

impl Env {
    fn new() -> Env {
        let d = Dir::new("debian");
        let input = d.0.join("input");
        let state = d.0.join("fetch");
        for p in [&input, &state] {
            fs::create_dir(p).unwrap();
            fs::set_permissions(p, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let machine_id = d.0.join("machine-id");
        Env {
            _dir: d,
            input,
            state,
            machine_id,
            events: Vec::new(),
        }
    }

    fn run_list(
        &mut self,
        srv: &Server,
        ca: &Ca,
        list: &[Source],
        off: Vec<&'static str>,
        now: u64,
    ) -> Vec<Outcome> {
        let s = Settings {
            input_dir: self.input.clone(),
            state_dir: self.state.clone(),
            machine_id: self.machine_id.clone(),
            jitter_max_secs: 0,
            timeout: Duration::from_secs(5),
            uid: uid(),
            upstream_old_secs: 72 * 3600,
            sources_off: off,
        };
        let client = Client::for_test(&ca.cert, vec![srv.addr]).unwrap();
        let mut events = Vec::new();
        let out = fetch::run(
            &s,
            &client,
            list,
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
        self.run_list(srv, ca, &[src()], Vec::new(), now)
    }

    fn kinds(&self) -> Vec<&str> {
        self.events.iter().map(|(e, _)| e.as_str()).collect()
    }

    fn event(&self, kind: &str) -> &Value {
        &self.events.iter().find(|(e, _)| e == kind).unwrap().1
    }

    fn data(&self) -> Option<Vec<u8>> {
        fs::read(self.input.join(debian::INPUT)).ok()
    }

    fn state(&self) -> State {
        state::read(&self.state, uid()).unwrap().unwrap()
    }

    fn row(&self) -> state::SourceState {
        self.state().sources.get("debian-tracker").cloned().unwrap()
    }
}

fn failed(out: &[Outcome]) -> &str {
    match out {
        [Outcome::Failed { code, .. }] => code,
        other => panic!("{other:?}"),
    }
}

fn gz_ok(body: &[u8], extra: &str) -> Act {
    ok(body, &format!("Last-Modified: {LM}\r\n{extra}"))
}

#[test]
fn the_source_is_chosen_by_the_os_release_id() {
    let ubuntu_on = sources::enabled(UsnDb::On);
    let ubuntu_off = sources::enabled(UsnDb::Off);
    // Ubuntu, and any other ID, as before: never the Debian tracker.
    for os in [HostOs::Ubuntu, HostOs::Other] {
        for debian in [DebianTracker::On, DebianTracker::Off] {
            let s = sources::for_host(os, UsnDb::On, debian, 3600);
            assert_eq!(s.sources, ubuntu_on);
            assert!(s.off.is_empty());
            let s = sources::for_host(os, UsnDb::Off, debian, 3600);
            assert_eq!(s.sources, ubuntu_off);
        }
    }
    assert_eq!(
        ubuntu_on,
        vec![
            sources::UBUNTU_USN,
            sources::UBUNTU_OSV,
            sources::CRATES_IO_OSV
        ]
    );
    assert_eq!(
        ubuntu_off,
        vec![sources::UBUNTU_OSV, sources::CRATES_IO_OSV]
    );
    // Debian: the tracker and the crates.io records, never an Ubuntu
    // source, whatever usn-db says.
    for usn in [UsnDb::On, UsnDb::Off] {
        let s = sources::for_host(HostOs::Debian, usn, DebianTracker::On, 6 * 3600);
        assert_eq!(
            s.sources,
            vec![sources::DEBIAN_TRACKER, sources::CRATES_IO_OSV]
        );
        assert!(s.off.is_empty());
        let s = sources::for_host(HostOs::Debian, usn, DebianTracker::Off, 6 * 3600);
        assert_eq!(s.sources, vec![sources::CRATES_IO_OSV]);
        assert_eq!(s.off, vec!["debian-tracker"]);
    }
    // The ID exactly: no ID_LIKE, no other case, no derivative.
    assert_eq!(HostOs::of_id(Some("debian")), HostOs::Debian);
    assert_eq!(HostOs::of_id(Some("ubuntu")), HostOs::Ubuntu);
    for id in [
        Some("Debian"),
        Some("raspbian"),
        Some("debian "),
        Some(""),
        None,
    ] {
        assert_eq!(HostOs::of_id(id), HostOs::Other, "{id:?}");
    }
    let like = os_support::parse_os_release(b"ID=raspbian\nID_LIKE=debian\n").unwrap();
    assert_eq!(HostOs::of_id(like.id.as_deref()), HostOs::Other);
    let like = os_support::parse_os_release(b"ID=linuxmint\nID_LIKE=\"ubuntu debian\"\n").unwrap();
    assert_eq!(HostOs::of_id(like.id.as_deref()), HostOs::Other);
    let deb =
        os_support::parse_os_release(b"ID=debian\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\n")
            .unwrap();
    assert_eq!(HostOs::of_id(deb.id.as_deref()), HostOs::Debian);
}

#[test]
fn the_debian_source_row() {
    let s = &sources::DEBIAN_TRACKER;
    assert_eq!(s, sources::SOURCES.last().unwrap());
    assert_eq!(s.name(), "debian-tracker");
    assert_eq!(
        s.url(),
        "https://security-tracker.debian.org/tracker/data/json"
    );
    // The names and the cap the collector reads.
    assert_eq!(s.file(), "debian-tracker.json.gz");
    assert_eq!(s.file(), debian::INPUT);
    assert_eq!(s.record(), debian::RECORD);
    assert_eq!(s.max_bytes(), 48 * 1024 * 1024);
    assert_eq!(s.max_bytes(), debian::GZ_LIMITS.max_input);
    assert_eq!(s.min_interval(), 6 * 3600);
    assert_eq!(s.first_spread, 6 * 3600);
    assert!(s.gzip() && s.keep_newest && s.osv().is_none());
    // Only this source asks for gzip.
    for other in &sources::SOURCES[..3] {
        assert!(!other.gzip() && !other.keep_newest && other.first_spread == 0);
    }
    assert_eq!(sources::DEBIAN_TRACKER_TITLE, "Debian Security Tracker");
}

#[test]
fn gzip_is_asked_for_this_source_only() {
    let st = state::SourceState::default();
    let head = String::from_utf8(fetch::request(&src(), &st, false)).unwrap();
    assert!(head.contains("\r\nAccept-Encoding: gzip\r\n"), "{head}");
    assert!(!head.contains("identity"), "{head}");
    assert!(head.contains(&format!("\r\nUser-Agent: {}\r\n", sources::USER_AGENT)));
    for other in &sources::SOURCES[..3] {
        let head = String::from_utf8(fetch::request(other, &st, false)).unwrap();
        assert!(head.contains("\r\nAccept-Encoding: identity\r\n"), "{head}");
        assert!(!head.contains("gzip"), "{head}");
    }
    assert_eq!(fetch::coding(&src()), Coding::Gzip);
    assert_eq!(Coding::default(), Coding::Identity);
}

/// The notifier's calls (`Client::fetch`) take identity only: a gzip
/// answer is refused there, while the same answer is taken by a gzip
/// call.
#[test]
fn the_notifier_keeps_identity() {
    let ca = Ca::new();
    let body = gz(b"{}");
    let srv = Server::start(&ca, vec![ok(&body, "Content-Encoding: gzip\r\n")]);
    let client = Client::for_test(&ca.cert, vec![srv.addr]).unwrap();
    let origin = Origin::public(Host::parse("localhost").unwrap());
    let caps = Caps {
        max_head: 4096,
        max_body: 4096,
    };
    let deadline = || Instant::now() + Duration::from_secs(5);
    let mut sink = Vec::new();
    let got = client.fetch(
        &origin,
        b"GET / HTTP/1.0\r\n\r\n",
        deadline(),
        caps,
        &mut sink,
    );
    assert_eq!(got.unwrap_err(), https::Error::ContentEncoding);
    let mut sink = Vec::new();
    let got = client
        .fetch_coded(
            &origin,
            b"GET / HTTP/1.0\r\n\r\n",
            deadline(),
            caps,
            Coding::Gzip,
            &mut sink,
        )
        .unwrap();
    assert_eq!(got.body_bytes, body.len() as u64);
    assert_eq!(sink, body);
    // The notifier's source never names the gzip coding.
    let webhook = include_str!("../../pezate-notify/src/webhook.rs");
    assert!(!webhook.contains("Coding::Gzip") && !webhook.contains("fetch_coded"));
}

/// The content codings of a 200, for a gzip call: none (with a gzip
/// body), one `gzip` in any case; and refused with `fetch_not_gzip`:
/// `gzip` twice (one field or two), `br`, `x-gzip`, `identity` with a
/// gzip body, and no coding with a body that is not gzip. Nothing is
/// written when refused.
#[test]
fn only_one_gzip_coding_is_taken() {
    let body = gz(&tracker("1.0-1+deb12u1"));
    let ca = Ca::new();
    for (extra, taken) in [
        ("", true),
        ("Content-Encoding: gzip\r\n", true),
        ("Content-Encoding: GZip\r\n", true),
        ("Content-Encoding: gzip, gzip\r\n", false),
        (
            "Content-Encoding: gzip\r\nContent-Encoding: gzip\r\n",
            false,
        ),
        ("Content-Encoding: br\r\n", false),
        ("Content-Encoding: x-gzip\r\n", false),
        ("Content-Encoding: identity\r\n", false),
        ("Content-Encoding: gzip, br\r\n", false),
    ] {
        let srv = Server::start(&ca, vec![gz_ok(&body, extra)]);
        let mut e = Env::new();
        let out = e.run(&srv, &ca, T0);
        if taken {
            assert!(
                matches!(out[..], [Outcome::Written { .. }]),
                "{extra:?} {out:?}"
            );
            assert_eq!(e.data().unwrap(), body, "{extra:?}");
        } else {
            assert_eq!(failed(&out), "fetch_not_gzip", "{extra:?}");
            assert!(e.data().is_none(), "{extra:?}");
            assert_eq!(e.row().last_failure.as_deref(), Some("fetch_not_gzip"));
            assert_eq!(e.row().failures, 1);
        }
    }
    // A body that is not gzip, with or without the coding.
    for extra in ["", "Content-Encoding: gzip\r\n"] {
        for bad in [&b"{\"a\": 1}"[..], b"\x1f", b"\x8b\x1f\x08"] {
            let srv = Server::start(&ca, vec![gz_ok(bad, extra)]);
            let mut e = Env::new();
            assert_eq!(failed(&e.run(&srv, &ca, T0)), "fetch_not_gzip", "{bad:?}");
            assert!(e.data().is_none());
            let names: Vec<_> = fs::read_dir(&e.input).unwrap().collect();
            assert!(names.is_empty());
        }
    }
    assert!(state::is_fetch_failure(fetch::NOT_GZIP));
    assert!(state::is_fetch_failure(fetch::LAST_MODIFIED_MISSING));
}

/// The body is stored as it came, compressed; the record's SHA-256 is of
/// the compressed bytes, and the state keeps the `Last-Modified`. The
/// collector's own Debian reader then reads the file, with that hash and
/// that date.
#[test]
fn the_file_is_kept_compressed_and_the_collector_reads_it() {
    let body = gz(&tracker("1.0-1+deb12u1"));
    let ca = Ca::new();
    let srv = Server::start(&ca, vec![gz_ok(&body, "Content-Encoding: gzip\r\n")]);
    let mut e = Env::new();
    let out = e.run(&srv, &ca, T0);
    let sha = pezate_plan_model::hash_bytes(&body);
    assert_eq!(
        out,
        vec![Outcome::Written {
            source: "debian-tracker",
            bytes: body.len() as u64,
            sha256: sha.clone(),
        }]
    );
    assert_eq!(e.data().unwrap(), body);
    let mode = fs::metadata(e.input.join(debian::INPUT))
        .unwrap()
        .permissions();
    assert_eq!(mode.mode() & 0o777, 0o600);
    let rec = fetch_files::read_record(&e.input, debian::RECORD, uid())
        .unwrap()
        .unwrap();
    assert_eq!(rec.sha256, sha);
    assert_eq!(rec.file, debian::INPUT);
    assert_eq!(rec.source, "debian-tracker");
    assert_eq!(rec.bytes, body.len() as u64);
    assert_eq!(e.row().last_modified.as_deref(), Some(LM));
    assert_eq!(e.event(event_kind::FETCH_WRITTEN)["sha256"], sha);
    // The collector, as on a bookworm host.
    let st = fetch_files::read_state(&e.state, uid());
    let published = debian::published(&st).unwrap();
    assert_eq!(published, "2026-11-24");
    let r = debian::read(&e.input, uid(), "bookworm", &published).unwrap();
    assert_eq!(r.sha256, rec.sha256);
    assert_eq!(r.bytes, body.len() as u64);
    assert_eq!(r.feed.records.len(), 1);
    assert_eq!(r.feed.records[0].package, "pezate-demo-tool");
    assert_eq!(r.feed.records[0].fixed, "1.0-1+deb12u1");
    // The next request is conditional on that date, and a 304 keeps all.
    srv_conditional(&ca, &mut e, &body);
}

fn srv_conditional(ca: &Ca, e: &mut Env, body: &[u8]) {
    let srv = Server::start(ca, vec![reply("HTTP/1.0 304 Not Modified")]);
    let out = e.run(&srv, ca, T0 + 6 * 3600);
    assert_eq!(
        out,
        vec![Outcome::NotModified {
            source: "debian-tracker"
        }]
    );
    let head = &srv.heads()[0];
    assert!(
        head.contains(&format!("\r\nIf-Modified-Since: {LM}")),
        "{head}"
    );
    assert!(head.contains("\r\nAccept-Encoding: gzip"), "{head}");
    assert_eq!(e.data().unwrap(), body);
}

/// A 200 older than the file held is dropped and logged
/// (`fetch_older_copy`), the file and its `Last-Modified` stay, and it
/// is not a failure. A newer one replaces it; one with no
/// `Last-Modified` fails and leaves the file.
#[test]
fn an_older_copy_never_replaces_the_file() {
    let first = gz(&tracker("1.0-1+deb12u1"));
    let older = gz(&tracker("1.0-1+deb12u0"));
    let newer = gz(&tracker("1.0-1+deb12u2"));
    let ca = Ca::new();
    let mut e = Env::new();
    let srv = Server::start(&ca, vec![gz_ok(&first, "")]);
    e.run(&srv, &ca, T0);
    let rec = fs::read(e.input.join(debian::RECORD)).unwrap();
    let at = T0 + 6 * 3600;
    let srv = Server::start(
        &ca,
        vec![ok(&older, &format!("Last-Modified: {LM_OLD}\r\n"))],
    );
    let out = e.run(&srv, &ca, at);
    assert_eq!(
        out,
        vec![Outcome::OlderCopy {
            source: "debian-tracker"
        }]
    );
    assert_eq!(fetch::exit_status(&out), 0);
    assert_eq!(e.data().unwrap(), first);
    assert_eq!(fs::read(e.input.join(debian::RECORD)).unwrap(), rec);
    let v = e.event(event_kind::FETCH_OLDER_COPY);
    assert_eq!(
        v,
        &json!({"source": "debian-tracker", "last_modified": LM_OLD, "kept_last_modified": LM})
    );
    assert!(!e.kinds().contains(&event_kind::FETCH_FAILED));
    let row = e.row();
    assert_eq!(row.last_modified.as_deref(), Some(LM));
    assert_eq!((row.failures, row.last_success), (0, Some(at)));
    // No temporary file is left.
    let mut names: Vec<String> = fs::read_dir(&e.input)
        .unwrap()
        .map(|d| d.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    names.sort();
    assert_eq!(names, [debian::RECORD, debian::INPUT]);
    // No Last-Modified: a failure; the file stays.
    let at = at + 6 * 3600;
    let srv = Server::start(&ca, vec![ok(&newer, "")]);
    assert_eq!(failed(&e.run(&srv, &ca, at)), "fetch_last_modified_missing");
    assert_eq!(e.data().unwrap(), first);
    let srv = Server::start(&ca, vec![ok(&newer, "Last-Modified: yesterday\r\n")]);
    assert_eq!(
        failed(&e.run(&srv, &ca, at + 24 * 3600)),
        "fetch_last_modified_missing"
    );
    // A newer one replaces it.
    let at = at + 3 * 24 * 3600;
    let srv = Server::start(
        &ca,
        vec![ok(&newer, &format!("Last-Modified: {LM_NEW}\r\n"))],
    );
    // (Its date is more than 72 hours before `at`: `upstream_old` too.)
    let out = e.run(&srv, &ca, at);
    assert!(
        out.iter().any(|o| matches!(o, Outcome::Written { .. })),
        "{out:?}"
    );
    assert_eq!(e.data().unwrap(), newer);
    assert_eq!(e.row().last_modified.as_deref(), Some(LM_NEW));
}

/// The cap is 48 MiB of the compressed body: a longer one is not
/// written, fails with `fetch_too_large` and backs off.
#[test]
fn the_cap_is_48_mib() {
    let ca = Ca::new();
    let srv = Server::start(
        &ca,
        vec![Act::Send(
            [
                format!(
                    "HTTP/1.0 200 OK\r\nContent-Length: {}\r\nLast-Modified: {LM}\r\n\r\n",
                    48 * 1024 * 1024 + 1
                )
                .as_bytes(),
                &[0x1f, 0x8b],
            ]
            .concat(),
        )],
    );
    let mut e = Env::new();
    assert_eq!(failed(&e.run(&srv, &ca, T0)), "fetch_too_large");
    assert!(e.data().is_none());
    let row = e.row();
    assert_eq!(row.failures, 1);
    assert_eq!(row.not_before, Some(T0 + 6 * 3600));
}

/// 429 and 5xx back off as for every source: the interval doubled, or a
/// longer `Retry-After`.
#[test]
fn a_429_backs_off_with_retry_after() {
    let ca = Ca::new();
    let srv = Server::start(
        &ca,
        vec![reply(
            "HTTP/1.0 429 Too Many Requests\r\nRetry-After: 36000\r\nContent-Length: 0",
        )],
    );
    let mut e = Env::new();
    assert_eq!(failed(&e.run(&srv, &ca, T0)), "fetch_http_429");
    assert_eq!(e.row().not_before, Some(T0 + 36_000));
    let srv = Server::start(&ca, vec![reply("HTTP/1.0 503 Busy\r\nContent-Length: 0")]);
    let at = T0 + 36_000;
    assert_eq!(failed(&e.run(&srv, &ca, at)), "fetch_http_503");
    assert_eq!(e.row().not_before, Some(at + 12 * 3600));
}

/// The interval: 6 hours by default, the setting in minutes, never under
/// 1 hour. Any run, the timer's or one a person starts (`pezate check`
/// starts the same unit), keeps it since the last attempt.
#[test]
fn the_interval_has_a_floor_of_an_hour() {
    assert_eq!(sources::debian_interval(None), (6 * 3600, false));
    assert_eq!(sources::debian_interval(Some(0)), (3600, true));
    assert_eq!(sources::debian_interval(Some(59)), (3600, true));
    assert_eq!(sources::debian_interval(Some(60)), (3600, false));
    assert_eq!(sources::debian_interval(Some(90)), (5400, false));
    assert_eq!(
        sources::debian_interval(Some(10_080)),
        (7 * 24 * 3600, false)
    );
    let s = sources::for_host(HostOs::Debian, UsnDb::Off, DebianTracker::On, 60);
    assert_eq!(s.sources[0].min_interval(), 3600);
    // A second run within the hour makes no request.
    let ca = Ca::new();
    let srv = Server::start(&ca, vec![gz_ok(&gz(b"{}"), "")]);
    let mut e = Env::new();
    let one_hour = Source {
        min_interval: 3600,
        ..src()
    };
    e.run_list(&srv, &ca, std::slice::from_ref(&one_hour), Vec::new(), T0);
    assert_eq!(srv.conns(), 1);
    let out = e.run_list(
        &srv,
        &ca,
        std::slice::from_ref(&one_hour),
        Vec::new(),
        T0 + 3599,
    );
    assert_eq!(
        out,
        vec![Outcome::Skipped {
            source: "debian-tracker"
        }]
    );
    assert_eq!(
        e.event(event_kind::FETCH_SKIPPED_INTERVAL)["reason"],
        "interval"
    );
    assert_eq!(srv.conns(), 1);
    e.run_list(&srv, &ca, &[one_hour], Vec::new(), T0 + 3600);
    assert_eq!(srv.conns(), 2);
}

/// A host's first attempt waits a delay fixed per host, 0 to 6 hours,
/// kept in the state file; no request before it.
#[test]
fn the_first_attempt_is_spread_over_six_hours() {
    let ca = Ca::new();
    let srv = Server::start(&ca, vec![gz_ok(&gz(b"{}"), "")]);
    let mut e = Env::new();
    fs::write(&e.machine_id, "0123456789abcdef0123456789abcdef\n").unwrap();
    let d = crate::jitter::delay_secs(&e.machine_id, 6 * 3600);
    assert!(d > 0 && d <= 6 * 3600);
    let spread = Source {
        first_spread: 6 * 3600,
        ..src()
    };
    let out = e.run_list(&srv, &ca, std::slice::from_ref(&spread), Vec::new(), T0);
    assert_eq!(
        out,
        vec![Outcome::Skipped {
            source: "debian-tracker"
        }]
    );
    let v = e.event(event_kind::FETCH_SKIPPED_INTERVAL);
    assert_eq!(v["reason"], "first_spread");
    assert_eq!(e.row().not_before, Some(T0 + d));
    assert_eq!(e.row().last_attempt, None);
    // Not before it, and still told as the spread.
    let out = e.run_list(
        &srv,
        &ca,
        std::slice::from_ref(&spread),
        Vec::new(),
        T0 + d - 1,
    );
    assert!(matches!(out[..], [Outcome::Skipped { .. }]));
    assert_eq!(
        e.event(event_kind::FETCH_SKIPPED_INTERVAL)["reason"],
        "first_spread"
    );
    assert_eq!(srv.conns(), 0);
    let out = e.run_list(&srv, &ca, std::slice::from_ref(&spread), Vec::new(), T0 + d);
    assert!(matches!(out[..], [Outcome::Written { .. }]), "{out:?}");
    assert_eq!(srv.conns(), 1);
    // Never spread again once attempted.
    let out = e.run_list(&srv, &ca, &[spread], Vec::new(), T0 + d + 6 * 3600);
    assert!(matches!(out[..], [Outcome::Written { .. }]), "{out:?}");
}

/// Root's switch: with `debian-tracker off` the source is not requested,
/// each run logs `fetch_source_off` and the state row says `off`; on
/// again, the mark goes and the row reads as before.
#[test]
fn a_source_turned_off_is_never_requested() {
    let ca = Ca::new();
    let srv = Server::start(&ca, vec![gz_ok(&gz(b"{}"), "")]);
    let mut e = Env::new();
    let sel = sources::for_host(HostOs::Debian, UsnDb::Off, DebianTracker::Off, 6 * 3600);
    let list: Vec<Source> = sel
        .sources
        .iter()
        .filter(|s| s.name() != "crates-io-osv")
        .cloned()
        .collect();
    assert!(list.is_empty());
    let out = e.run_list(&srv, &ca, &list, sel.off.clone(), T0);
    assert!(out.is_empty());
    assert_eq!(srv.conns(), 0);
    assert_eq!(
        e.kinds(),
        [event_kind::FETCH_STARTED, event_kind::FETCH_SOURCE_OFF]
    );
    assert_eq!(
        e.event(event_kind::FETCH_SOURCE_OFF),
        &json!({"source": "debian-tracker"})
    );
    assert!(e.row().off);
    let text = fs::read_to_string(e.state.join("fetch-state.json")).unwrap();
    assert!(text.contains(r#""off":true"#), "{text}");
    // On again: the mark goes, and the file has no `off` key.
    e.run_list(&srv, &ca, &[src()], Vec::new(), T0 + 60);
    assert!(!e.row().off);
    let text = fs::read_to_string(e.state.join("fetch-state.json")).unwrap();
    assert!(!text.contains("off"), "{text}");
    assert_eq!(srv.conns(), 1);
    // A mark the file kept from elsewhere is cleared by the next run.
    let mut st = e.state();
    st.sources.get_mut("debian-tracker").unwrap().off = true;
    state::write(&e.state, &st).unwrap();
    e.run_list(&srv, &ca, &[src()], Vec::new(), T0 + 120);
    assert!(!e.row().off);
    assert_eq!(srv.conns(), 1);
}

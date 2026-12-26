// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The OSV source against the local HTTPS server of [`crate::tests`],
//! which answers by path. The index and records are the synthetic
//! fixtures in `tests/fixtures/ubuntu-osv/` or made here; no real data
//! and no network beyond loopback.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::time::Duration;

use serde_json::Value;

use crate::event_kind;
use crate::fetch::{self, exit_status, Outcome, Settings};
use crate::https::Client;
use crate::manifest::{self, Manifest};
use crate::record::Record;
use crate::sources::{Osv, Source};
use crate::state::{self, SourceState};
use crate::tests::{ok, reply, uid, Act, Ca, Dir, Server, T0};

const INDEX: &str = "/osv-vulnerabilities/Ubuntu/modified_id.csv";
const CSV: &[u8] = include_bytes!("../tests/fixtures/ubuntu-osv/modified_id.csv");
const FIXTURES: &[(&str, &[u8])] = &[
    (
        "USN-9001-1",
        include_bytes!("../tests/fixtures/ubuntu-osv/USN-9001-1.json"),
    ),
    (
        "USN-9001-2",
        include_bytes!("../tests/fixtures/ubuntu-osv/USN-9001-2.json"),
    ),
    (
        "USN-9002-1",
        include_bytes!("../tests/fixtures/ubuntu-osv/USN-9002-1.json"),
    ),
    (
        "USN-9003-1",
        include_bytes!("../tests/fixtures/ubuntu-osv/USN-9003-1.json"),
    ),
];
/// The fixture IDs, oldest first (the order they are fetched in).
const OLDEST_FIRST: [&str; 4] = ["USN-9001-2", "USN-9001-1", "USN-9002-1", "USN-9003-1"];

/// Small numbers, so that a few fixtures cover several runs.
const OSV: Osv = Osv {
    prefix: "/osv-vulnerabilities/Ubuntu/",
    dir: "ubuntu-osv",
    max_file_bytes: 2048,
    read_budget: 1024 * 1024,
    max_files_per_run: 2,
    checkpoint_every: 1,
    pace: Duration::from_millis(200),
    file_timeout: Duration::from_secs(5),
    run_budget: Duration::from_secs(60),
    fill_interval: 600,
    shrink_max_ids: 1,
    shrink_max_percent: 50,
};

const SRC: Source = Source {
    name: "ubuntu-osv",
    host: "localhost",
    path: INDEX,
    file: "ubuntu-osv.manifest.json",
    record: "ubuntu-osv.fetch.json",
    max_bytes: 4096,
    min_interval: 3600,
    wait_when_unknown: false,
    osv: Some(OSV),
    gzip: false,
    keep_newest: false,
    first_spread: 0,
};

fn path(id: &str) -> String {
    format!("/osv-vulnerabilities/Ubuntu/{id}.json")
}

fn body(id: &str) -> &'static [u8] {
    FIXTURES.iter().find(|(i, _)| *i == id).unwrap().1
}

fn index(lines: &[(&str, &str)]) -> Vec<u8> {
    let mut s = String::new();
    for (t, id) in lines {
        s.push_str(&format!("{t},{id}\n"));
    }
    s.into_bytes()
}

/// The fixture index with ETag `"v1"` and every fixture record.
fn serve_fixtures(srv: &Server) {
    srv.route(INDEX, ok(CSV, "ETag: \"v1\"\r\n"));
    for (id, b) in FIXTURES {
        srv.route(&path(id), ok(b, ""));
    }
}

struct Env {
    _dir: Dir,
    input: PathBuf,
    state: PathBuf,
    src: Source,
    upstream_old_secs: u64,
    events: Vec<(String, Value)>,
    sleeps: Vec<Duration>,
    jitter_max_secs: u64,
}

impl Env {
    fn new() -> Env {
        let d = Dir::new("osv");
        let input = d.0.join("input");
        let state = d.0.join("fetch");
        for p in [&input, &state, &input.join("ubuntu-osv")] {
            fs::create_dir(p).unwrap();
            fs::set_permissions(p, fs::Permissions::from_mode(0o700)).unwrap();
        }
        Env {
            _dir: d,
            input,
            state,
            src: SRC,
            upstream_old_secs: 72 * 3600,
            events: Vec::new(),
            sleeps: Vec::new(),
            jitter_max_secs: 0,
        }
    }

    fn dir(&self) -> PathBuf {
        self.input.join("ubuntu-osv")
    }

    fn settings(&self) -> Settings {
        Settings {
            input_dir: self.input.clone(),
            state_dir: self.state.clone(),
            machine_id: self.state.join("no-machine-id"),
            jitter_max_secs: self.jitter_max_secs,
            timeout: Duration::from_secs(5),
            uid: uid(),
            upstream_old_secs: self.upstream_old_secs,
            sources_off: Vec::new(),
        }
    }

    fn run_sleep(
        &mut self,
        srv: &Server,
        ca: &Ca,
        now: u64,
        sleep: &mut dyn FnMut(Duration),
    ) -> Vec<Outcome> {
        let client = Client::for_test(&ca.cert, vec![srv.addr]).unwrap();
        let mut events = Vec::new();
        let out = fetch::run(
            &self.settings(),
            &client,
            std::slice::from_ref(&self.src),
            &|| now,
            sleep,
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
        let mut sleeps = Vec::new();
        let out = self.run_sleep(srv, ca, now, &mut |d| sleeps.push(d));
        self.sleeps = sleeps;
        out
    }

    fn kinds(&self) -> Vec<&str> {
        self.events.iter().map(|(e, _)| e.as_str()).collect()
    }

    fn event(&self, kind: &str) -> &Value {
        &self.events.iter().find(|(e, _)| e == kind).unwrap().1
    }

    fn manifest(&self) -> Manifest {
        manifest::read(&self.input, SRC.file, uid())
            .unwrap()
            .unwrap()
            .0
    }

    fn manifest_bytes(&self) -> Vec<u8> {
        fs::read(self.input.join(SRC.file)).unwrap()
    }

    fn record(&self) -> Record {
        serde_json::from_slice(&fs::read(self.input.join(SRC.record)).unwrap()).unwrap()
    }

    /// The names in the source's directory, sorted.
    fn files(&self) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(self.dir())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        v.sort();
        v
    }

    fn st(&self) -> SourceState {
        state::read(&self.state, uid()).unwrap().unwrap().sources["ubuntu-osv"].clone()
    }

    /// The manifest, its record and every file listed agree.
    fn assert_consistent(&self) {
        let m = self.manifest();
        let rec = self.record();
        assert_eq!(rec.file, SRC.file);
        assert_eq!(
            rec.sha256,
            pezate_plan_model::hash_bytes(&self.manifest_bytes())
        );
        for (id, e) in &m.files {
            let b = fs::read(self.dir().join(format!("{id}.json"))).unwrap();
            assert_eq!(pezate_plan_model::hash_bytes(&b), e.sha256, "{id}");
            assert_eq!(b.len() as u64, e.bytes);
            let mode = fs::metadata(self.dir().join(format!("{id}.json")))
                .unwrap()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert!(self.files().iter().all(|f| !f.starts_with('.')));
    }
}

fn updated(out: &[Outcome]) -> (u64, u64, u64, bool) {
    match out {
        [Outcome::Updated {
            files,
            deleted,
            remaining,
            complete,
            ..
        }] => (*files, *deleted, *remaining, *complete),
        other => panic!("{other:?}"),
    }
}

fn failed(out: &[Outcome]) -> (&str, bool) {
    match out {
        [Outcome::Failed { code, local, .. }] => (code, *local),
        other => panic!("{other:?}"),
    }
}

/// Fill a new environment from the fixtures (two runs) and return the
/// time of the last run.
fn filled(srv: &Server, ca: &Ca) -> (Env, u64) {
    let mut e = Env::new();
    serve_fixtures(srv);
    assert_eq!(updated(&e.run(srv, ca, T0)), (2, 0, 2, false));
    assert_eq!(updated(&e.run(srv, ca, T0 + 600)), (2, 0, 0, true));
    (e, T0 + 600)
}

#[test]
fn the_first_fill_takes_several_runs_and_exits_3_until_complete() {
    let ca = Ca::new();
    let srv = Server::routed(&ca);
    serve_fixtures(&srv);
    let mut e = Env::new();
    let out = e.run(&srv, &ca, T0);
    assert_eq!(updated(&out), (2, 0, 2, false));
    assert_eq!(exit_status(&out), 3);
    // The index, then the two oldest records, one by one, 0.2 s apart;
    // never an UBUNTU-CVE-* or LSN-* record.
    assert_eq!(
        srv.paths(),
        [
            INDEX.to_string(),
            path(OLDEST_FIRST[0]),
            path(OLDEST_FIRST[1])
        ]
    );
    assert_eq!(e.sleeps, [Duration::from_millis(200); 2]);
    let heads = srv.heads();
    assert!(!heads[0].contains("If-None-Match"));
    assert!(heads[1].starts_with("GET /osv-vulnerabilities/Ubuntu/USN-9001-2.json HTTP/1.0\r\n"));
    assert!(heads[1].contains("\r\nUser-Agent: pezate-fetch/"));
    let m = e.manifest();
    assert!(!m.complete);
    assert_eq!(
        m.files.keys().collect::<Vec<_>>(),
        ["USN-9001-1", "USN-9001-2"]
    );
    // The manifest says how many records the index lists.
    assert_eq!(m.index_ids, Some(4));
    assert_eq!(m.index_left, Some(2));
    assert_eq!(m.fill_progress(), Some((2, 4)));
    assert_eq!(m.files["USN-9001-1"].modified, "2026-11-19T06:00:00Z");
    assert_eq!(
        m.index_modified.as_deref(),
        Some("2026-11-23T10:00:00.123456Z")
    );
    assert_eq!(m.upstream_old_secs, 72 * 3600);
    e.assert_consistent();
    assert_eq!(e.files(), ["USN-9001-1.json", "USN-9001-2.json"]);
    let w = e.event(event_kind::FETCH_FILES_WRITTEN);
    assert_eq!(
        (w["files"].as_u64(), w["remaining"].as_u64()),
        (Some(2), Some(2))
    );
    assert_eq!(
        (w["index_ids"].as_u64(), w["other_ids"].as_u64()),
        (Some(4), Some(2))
    );
    assert_eq!(w["complete"], false);
    assert_eq!(e.st().etag.as_deref(), Some("\"v1\""));

    // A restart before the fill interval has passed waits for it (the
    // rest of the 10 minutes here), with no delay of its own, then goes
    // on.
    let out = e.run(&srv, &ca, T0 + 200);
    assert_eq!(e.sleeps[0], Duration::from_secs(400));
    assert_eq!(e.event(event_kind::FETCH_STARTED)["delay_secs"], 400);
    assert_eq!(updated(&out), (2, 0, 0, true));
    assert_eq!(exit_status(&out), 0);
    let paths = srv.paths();
    assert_eq!(
        paths[3..],
        [
            INDEX.to_string(),
            path(OLDEST_FIRST[2]),
            path(OLDEST_FIRST[3])
        ]
    );
    // An incomplete manifest is never answered by a 304.
    assert!(!srv.heads()[3].contains("If-None-Match"));
    let m = e.manifest();
    assert!(m.complete);
    assert_eq!(m.files.len(), 4);
    assert!(m.gone.is_empty());
    e.assert_consistent();
    // Complete: back to the hourly interval.
    assert!(matches!(
        e.run(&srv, &ca, T0 + 1200)[..],
        [Outcome::Skipped { .. }]
    ));
    assert_eq!(srv.paths().len(), 6);
}

#[test]
fn only_the_first_run_of_a_fill_has_the_hosts_delay() {
    let ca = Ca::new();
    let srv = Server::routed(&ca);
    serve_fixtures(&srv);
    let mut e = Env::new();
    e.jitter_max_secs = 600;
    let id = e.settings().machine_id;
    fs::write(&id, "0123456789abcdef0123456789abcdef\n").unwrap();
    let delay = crate::jitter::delay_secs(&id, 600);
    assert!(delay > 0);
    // The first run of the fill: the host's own delay.
    assert_eq!(updated(&e.run(&srv, &ca, T0)), (2, 0, 2, false));
    assert_eq!(e.sleeps[0], Duration::from_secs(delay));
    // The next run, restarted 100 s later: it waits for the fill
    // interval since the last attempt only, so it stays staggered by the
    // first run's delay.
    assert_eq!(updated(&e.run(&srv, &ca, T0 + 100)), (2, 0, 0, true));
    assert_eq!(e.sleeps[0], Duration::from_secs(500));
    assert_eq!(e.sleeps[1..], [Duration::from_millis(200); 2]);
    // Complete: a later run is skipped, not waited for.
    assert!(matches!(
        e.run(&srv, &ca, T0 + 700)[..],
        [Outcome::Skipped { .. }]
    ));
    assert!(e.sleeps.is_empty());
}

/// An env whose fill runs are 300 s apart and take one record each, on a
/// host whose delay is longer than that interval (so a run's delay shows
/// apart from its wait), after the first run of the fill at `T0`. Also
/// gives the delay.
fn fill_started(srv: &Server, ca: &Ca) -> (Env, u64) {
    let mut e = Env::new();
    e.jitter_max_secs = 600;
    e.src = Source {
        osv: Some(Osv {
            fill_interval: 300,
            max_files_per_run: 1,
            ..OSV
        }),
        ..SRC
    };
    let id = e.settings().machine_id;
    let delay = (0u32..)
        .find_map(|i| {
            fs::write(&id, format!("{i:032x}\n")).unwrap();
            Some(crate::jitter::delay_secs(&id, 600)).filter(|d| *d > 300)
        })
        .unwrap();
    assert_eq!(updated(&e.run(srv, ca, T0)), (1, 0, 3, false));
    assert_eq!(e.sleeps[0], Duration::from_secs(delay));
    (e, delay)
}

#[test]
fn the_later_runs_of_a_fill_have_no_hosts_delay() {
    let ca = Ca::new();
    let srv = Server::routed(&ca);
    serve_fixtures(&srv);
    let (mut e, _) = fill_started(&srv, &ca);
    // Each run starts after the interval: no delay, only the pace.
    for (at, left) in [(T0 + 400, 2), (T0 + 800, 1)] {
        assert_eq!(updated(&e.run(&srv, &ca, at)), (1, 0, left, false));
        assert_eq!(e.event(event_kind::FETCH_STARTED)["delay_secs"], 0);
        assert!(e.sleeps.iter().all(|d| *d < Duration::from_secs(1)));
    }
    // Restarted early: the rest of the interval, still no delay.
    assert_eq!(updated(&e.run(&srv, &ca, T0 + 900)), (1, 0, 0, true));
    assert_eq!(e.sleeps[0], Duration::from_secs(200));
    assert_eq!(e.event(event_kind::FETCH_STARTED)["delay_secs"], 200);
}

#[test]
fn a_fill_has_the_hosts_delay_again_after_a_pause_reset_clock_step_or_failure() {
    let ca = Ca::new();
    let srv = Server::routed(&ca);
    serve_fixtures(&srv);
    // Last attempt more than an hour ago (the host was off).
    let (mut e, delay) = fill_started(&srv, &ca);
    e.run(&srv, &ca, T0 + fetch::FILL_PAUSE_SECS + 1);
    assert_eq!(e.event(event_kind::FETCH_STARTED)["delay_secs"], delay);
    // The state file could not be used.
    let (mut e, delay) = fill_started(&srv, &ca);
    fs::write(e.state.join(state::STATE_FILE), b"not json").unwrap();
    e.run(&srv, &ca, T0 + 400);
    assert_eq!(e.event(event_kind::FETCH_STARTED)["delay_secs"], delay);
    // The clock went back before the last attempt.
    let (mut e, delay) = fill_started(&srv, &ca);
    e.run(&srv, &ca, T0 - 100);
    assert_eq!(e.event(event_kind::FETCH_STARTED)["delay_secs"], delay);
    // The run after a failed one.
    let (mut e, delay) = fill_started(&srv, &ca);
    srv.route(
        &path(OLDEST_FIRST[1]),
        reply("HTTP/1.0 503 Busy\r\nContent-Length: 0"),
    );
    assert_eq!(failed(&e.run(&srv, &ca, T0 + 400)).0, "fetch_http_503");
    serve_fixtures(&srv);
    let out = e.run(&srv, &ca, T0 + 400 + fetch::FILL_PAUSE_SECS);
    assert_eq!(updated(&out), (1, 0, 2, false));
    assert_eq!(e.event(event_kind::FETCH_STARTED)["delay_secs"], delay);
}

/// A run of the fill, then a new process 30 s later (a restart, the
/// timer or a person): no request is sent before the fill interval has
/// passed since the previous run started, as kept in the state file.
#[test]
fn a_new_process_keeps_the_fill_interval() {
    let ca = Ca::new();
    let srv = Server::routed(&ca);
    serve_fixtures(&srv);
    let mut e = Env::new();
    e.src = Source {
        osv: Some(Osv {
            fill_interval: 300,
            max_files_per_run: 1,
            ..OSV
        }),
        ..SRC
    };
    assert_eq!(updated(&e.run(&srv, &ca, T0)), (1, 0, 3, false));
    assert_eq!(e.st().last_attempt, Some(T0));
    let n = srv.paths().len();
    // 30 s later: the first thing is a wait of 270 s, before any request.
    let mut first: Option<(Duration, usize)> = None;
    let out = e.run_sleep(&srv, &ca, T0 + 30, &mut |d| {
        first.get_or_insert((d, srv.paths().len()));
    });
    assert_eq!(first, Some((Duration::from_secs(270), n)));
    assert_eq!(updated(&out), (1, 0, 2, false));
    assert_eq!(e.event(event_kind::FETCH_STARTED)["delay_secs"], 270);

    // The state file cannot be used: when the last run started is not
    // known, the run waits a whole interval.
    fs::write(e.state.join(crate::state::STATE_FILE), b"not json").unwrap();
    let n = srv.paths().len();
    let mut first: Option<(Duration, usize)> = None;
    e.run_sleep(&srv, &ca, T0 + 1000, &mut |d| {
        first.get_or_insert((d, srv.paths().len()));
    });
    assert_eq!(first, Some((Duration::from_secs(300), n)));
    assert!(e.kinds().contains(&event_kind::FETCH_STATE_RESET));

    // The clock went back before the last start: a whole interval too.
    assert_eq!(e.st().last_attempt, Some(T0 + 1000));
    let n = srv.paths().len();
    let mut first: Option<(Duration, usize)> = None;
    e.run_sleep(&srv, &ca, T0 + 900, &mut |d| {
        first.get_or_insert((d, srv.paths().len()));
    });
    assert_eq!(first, Some((Duration::from_secs(300), n)));
}

#[test]
fn a_304_ends_the_run_with_nothing_to_do() {
    let ca = Ca::new();
    let srv = Server::routed(&ca);
    let (mut e, t) = filled(&srv, &ca);
    let before = (
        e.manifest_bytes(),
        fs::read(e.input.join(SRC.record)).unwrap(),
    );
    srv.route(INDEX, reply("HTTP/1.0 304 Not Modified"));
    let n = srv.paths().len();
    let out = e.run(&srv, &ca, t + 3600);
    assert_eq!(
        out,
        [Outcome::NotModified {
            source: "ubuntu-osv"
        }]
    );
    assert_eq!(exit_status(&out), 0);
    assert_eq!(srv.paths()[n..], [INDEX.to_string()]);
    assert!(srv.heads()[n].contains("\r\nIf-None-Match: \"v1\"\r\n"));
    assert!(e.sleeps.is_empty());
    assert_eq!(
        (
            e.manifest_bytes(),
            fs::read(e.input.join(SRC.record)).unwrap()
        ),
        before
    );
    assert_eq!(
        e.kinds(),
        [event_kind::FETCH_STARTED, event_kind::FETCH_NOT_MODIFIED]
    );
}

#[test]
fn only_changed_and_new_records_are_fetched() {
    let ca = Ca::new();
    let srv = Server::routed(&ca);
    let (mut e, t) = filled(&srv, &ca);
    let new_body = br#"{"id":"USN-9002-1","synthetic":"changed"}"#;
    srv.route(&path("USN-9002-1"), ok(new_body, ""));
    srv.route(&path("USN-9004-1"), ok(br#"{"id":"USN-9004-1"}"#, ""));
    srv.route(
        INDEX,
        ok(
            &index(&[
                ("2026-11-24T01:00:00Z", "USN-9004-1"),
                ("2026-11-24T00:00:00Z", "USN-9002-1"),
                ("2026-11-23T10:00:00.123456Z", "USN-9003-1"),
                ("2026-11-19T06:00:00Z", "USN-9001-1"),
                ("2026-11-18T05:00:00Z", "USN-9001-2"),
            ]),
            "ETag: \"v2\"\r\n",
        ),
    );
    let n = srv.paths().len();
    let out = e.run(&srv, &ca, t + 3600);
    assert_eq!(updated(&out), (2, 0, 0, true));
    assert!(srv.heads()[n].contains("If-None-Match: \"v1\""));
    assert_eq!(
        srv.paths()[n..],
        [INDEX.to_string(), path("USN-9002-1"), path("USN-9004-1")]
    );
    let m = e.manifest();
    assert_eq!(m.files.len(), 5);
    assert_eq!(m.files["USN-9002-1"].modified, "2026-11-24T00:00:00Z");
    assert_eq!(
        m.files["USN-9002-1"].sha256,
        pezate_plan_model::hash_bytes(new_body)
    );
    assert_eq!(m.index_modified.as_deref(), Some("2026-11-24T01:00:00Z"));
    e.assert_consistent();
    assert_eq!(e.st().etag.as_deref(), Some("\"v2\""));
}

#[test]
fn a_malformed_index_line_fails_the_run_and_changes_nothing() {
    let ca = Ca::new();
    let srv = Server::routed(&ca);
    // On a first run: nothing is written at all.
    srv.route(
        INDEX,
        ok(
            b"2026-11-23T10:00:00Z,USN-9003-1\n2026-11-22T10:00:00Z;USN-9002-1\n",
            "",
        ),
    );
    let mut e = Env::new();
    let out = e.run(&srv, &ca, T0);
    assert_eq!(failed(&out), ("fetch_index_invalid", false));
    assert_eq!(exit_status(&out), 2);
    assert_eq!(srv.paths(), [INDEX]);
    assert!(e.files().is_empty());
    assert!(!e.input.join(SRC.file).exists());
    assert_eq!(e.st().last_failure.as_deref(), Some("fetch_index_invalid"));
    // After a fill: the manifest, the record and the files stay.
    let (mut e, t) = filled(&srv, &ca);
    let before = (e.manifest_bytes(), e.files());
    for bad in [
        &b"2026-11-23T10:00:00Z,USN-9003-1\r\n"[..],
        b"2026-11-23T10:00:00Z,USN-9003-1/../../x\n",
        b"2026-11-22T10:00:00Z,USN-9003-1\n2026-11-23T10:00:00Z,USN-9002-1\n",
        b"2026-11-23T10:00:00Z,USN-9003-1\n2026-11-22T10:00:00Z,USN-9003-1\n",
    ] {
        srv.route(INDEX, ok(bad, ""));
        let n = srv.paths().len();
        let out = e.run(&srv, &ca, t + 3600);
        assert_eq!(failed(&out).0, "fetch_index_invalid");
        assert_eq!(srv.paths().len(), n + 1);
        assert_eq!((e.manifest_bytes(), e.files()), before);
        e.assert_consistent();
        // Clear the backoff for the next case.
        fs::remove_file(e.state.join(state::STATE_FILE)).unwrap();
    }
}

#[test]
fn the_shrink_guard_deletes_nothing_when_too_many_ids_go() {
    let ca = Ca::new();
    let srv = Server::routed(&ca);
    let (mut e, t) = filled(&srv, &ca);
    let before = (e.manifest_bytes(), e.files());
    // Two of four go: more than the test's cap of one.
    srv.route(
        INDEX,
        ok(
            &index(&[
                ("2026-11-23T10:00:00.123456Z", "USN-9003-1"),
                ("2026-11-21T08:00:00Z", "USN-9002-1"),
            ]),
            "ETag: \"v2\"\r\n",
        ),
    );
    let out = e.run(&srv, &ca, t + 3600);
    assert_eq!(failed(&out), ("fetch_index_shrunk", false));
    assert_eq!((e.manifest_bytes(), e.files()), before);
    // One goes: dropped from the manifest, then its file removed.
    srv.route(
        INDEX,
        ok(
            &index(&[
                ("2026-11-23T10:00:00.123456Z", "USN-9003-1"),
                ("2026-11-21T08:00:00Z", "USN-9002-1"),
                ("2026-11-19T06:00:00Z", "USN-9001-1"),
            ]),
            "ETag: \"v3\"\r\n",
        ),
    );
    let out = e.run(&srv, &ca, t + 3 * 3600);
    assert_eq!(updated(&out), (0, 1, 0, true));
    assert_eq!(
        e.files(),
        ["USN-9001-1.json", "USN-9002-1.json", "USN-9003-1.json"]
    );
    assert!(!e.manifest().files.contains_key("USN-9001-2"));
    e.assert_consistent();
}

#[test]
fn a_404_marks_the_id_gone_and_counts_against_the_guard() {
    let ca = Ca::new();
    let srv = Server::routed(&ca);
    let (mut e, t) = filled(&srv, &ca);
    let mut lines = vec![
        ("2026-11-24T01:00:00Z", "USN-9005-1"),
        ("2026-11-23T10:00:00.123456Z", "USN-9003-1"),
        ("2026-11-21T08:00:00Z", "USN-9002-1"),
        ("2026-11-19T06:00:00Z", "USN-9001-1"),
        ("2026-11-18T05:00:00Z", "USN-9001-2"),
    ];
    // A new ID whose record is not there.
    srv.route(INDEX, ok(&index(&lines), "ETag: \"v2\"\r\n"));
    let out = e.run(&srv, &ca, t + 3600);
    assert_eq!(updated(&out), (0, 0, 0, true));
    let m = e.manifest();
    assert_eq!(m.gone["USN-9005-1"], "2026-11-24T01:00:00Z");
    assert_eq!(m.files.len(), 4);
    e.assert_consistent();
    // Not asked again while the index keeps its time ...
    srv.route(INDEX, ok(&index(&lines), "ETag: \"v3\"\r\n"));
    let n = srv.paths().len();
    assert_eq!(updated(&e.run(&srv, &ca, t + 2 * 3600)), (0, 0, 0, true));
    assert_eq!(srv.paths()[n..], [INDEX]);
    // ... asked again when it changes, and kept when it is there.
    lines[0].0 = "2026-11-24T02:00:00Z";
    srv.route(INDEX, ok(&index(&lines), "ETag: \"v4\"\r\n"));
    srv.route(&path("USN-9005-1"), ok(br#"{"id":"USN-9005-1"}"#, ""));
    assert_eq!(updated(&e.run(&srv, &ca, t + 3 * 3600)), (1, 0, 0, true));
    assert!(e.manifest().gone.is_empty());
    assert_eq!(e.manifest().files.len(), 5);
    // A held record that answers 404 is dropped, and its file removed.
    lines[3].0 = "2026-11-24T03:00:00Z";
    lines.sort_by(|a, b| b.0.cmp(a.0));
    srv.route(INDEX, ok(&index(&lines), "ETag: \"v5\"\r\n"));
    srv.unroute(&path("USN-9001-1"));
    assert_eq!(updated(&e.run(&srv, &ca, t + 4 * 3600)), (0, 1, 0, true));
    assert!(!e.files().contains(&"USN-9001-1.json".to_string()));
    assert_eq!(e.manifest().gone["USN-9001-1"], "2026-11-24T03:00:00Z");
    e.assert_consistent();
    // Two 404s in one run: more than the cap, nothing deleted.
    let before = e.files();
    for l in &mut lines {
        if l.1 == "USN-9002-1" || l.1 == "USN-9003-1" {
            l.0 = "2026-11-24T04:00:00Z";
        }
    }
    lines.sort_by(|a, b| b.0.cmp(a.0));
    srv.route(INDEX, ok(&index(&lines), "ETag: \"v6\"\r\n"));
    srv.unroute(&path("USN-9002-1"));
    srv.unroute(&path("USN-9003-1"));
    let out = e.run(&srv, &ca, t + 5 * 3600);
    assert_eq!(failed(&out), ("fetch_index_shrunk", false));
    assert_eq!(e.files(), before);
    let m = e.manifest();
    assert!(!m.complete);
    assert!(m.files.contains_key("USN-9002-1") && m.files.contains_key("USN-9003-1"));
    e.assert_consistent();
}

#[test]
fn a_429_stops_the_fast_fill_and_backs_off() {
    let ca = Ca::new();
    let srv = Server::routed(&ca);
    serve_fixtures(&srv);
    srv.route(
        &path("USN-9001-1"),
        reply("HTTP/1.0 429 Too Many\r\nRetry-After: 7200\r\nContent-Length: 0"),
    );
    let mut e = Env::new();
    let out = e.run(&srv, &ca, T0);
    assert_eq!(failed(&out), ("fetch_http_429", false));
    assert_eq!(exit_status(&out), 2);
    assert_eq!(
        e.kinds(),
        [
            event_kind::FETCH_STARTED,
            event_kind::FETCH_FILES_WRITTEN,
            event_kind::FETCH_FAILED
        ]
    );
    // What was written stays listed; the manifest is not complete.
    let m = e.manifest();
    assert!(!m.complete);
    assert_eq!(m.files.keys().collect::<Vec<_>>(), ["USN-9001-2"]);
    e.assert_consistent();
    let st = e.st();
    assert_eq!(st.failures, 1);
    assert_eq!(st.last_failure.as_deref(), Some("fetch_http_429"));
    assert_eq!(st.not_before, Some(T0 + 7200));
    // No fast restart while backing off.
    assert!(matches!(
        e.run(&srv, &ca, T0 + 600)[..],
        [Outcome::Skipped { .. }]
    ));
    assert_eq!(srv.paths().len(), 3);
    // After the wait it goes on where it stopped.
    srv.route(&path("USN-9001-1"), ok(body("USN-9001-1"), ""));
    assert_eq!(updated(&e.run(&srv, &ca, T0 + 7200)), (2, 0, 1, false));
    assert_eq!(
        srv.paths()[3..],
        [INDEX.to_string(), path("USN-9001-1"), path("USN-9002-1")]
    );
    // A 5xx stops it as well.
    srv.route(
        &path("USN-9003-1"),
        reply("HTTP/1.0 503 Busy\r\nContent-Length: 0"),
    );
    let out = e.run(&srv, &ca, T0 + 7800);
    assert_eq!(failed(&out).0, "fetch_http_503");
    assert_eq!(exit_status(&out), 2);
}

#[test]
fn a_missing_or_refused_directory_fails_the_source_on_this_host() {
    let ca = Ca::new();
    let srv = Server::routed(&ca);
    serve_fixtures(&srv);
    let mut e = Env::new();
    fs::remove_dir(e.dir()).unwrap();
    let out = e.run(&srv, &ca, T0);
    assert_eq!(failed(&out), ("fetch_dir_missing", true));
    assert_eq!(exit_status(&out), 1);
    assert_eq!(srv.conns(), 0);
    // Never made by the fetcher.
    assert!(!e.dir().exists());
    assert!(!e.input.join(SRC.file).exists());
    // Writable by the group, or a link: refused.
    fs::create_dir(e.dir()).unwrap();
    fs::set_permissions(e.dir(), fs::Permissions::from_mode(0o770)).unwrap();
    let out = e.run(&srv, &ca, T0 + 86_400);
    assert_eq!(failed(&out), ("fetch_dir_refused", true));
    fs::remove_dir(e.dir()).unwrap();
    let elsewhere = e.input.join("elsewhere");
    fs::create_dir(&elsewhere).unwrap();
    fs::set_permissions(&elsewhere, fs::Permissions::from_mode(0o700)).unwrap();
    std::os::unix::fs::symlink(&elsewhere, e.dir()).unwrap();
    let out = e.run(&srv, &ca, T0 + 2 * 86_400);
    assert_eq!(failed(&out), ("fetch_dir_refused", true));
    assert_eq!(srv.conns(), 0);
}

#[test]
fn the_size_caps_hold() {
    let ca = Ca::new();
    let srv = Server::routed(&ca);
    // An index over the source's cap.
    let mut big = String::new();
    while big.len() <= SRC.max_bytes as usize {
        big.push_str("2026-11-23T10:00:00Z,LSN-0001-1\n");
    }
    srv.route(INDEX, ok(big.as_bytes(), ""));
    let mut e = Env::new();
    assert_eq!(failed(&e.run(&srv, &ca, T0)), ("fetch_too_large", false));
    assert!(!e.input.join(SRC.file).exists());
    // A record over the cap of one record is not a failure (see
    // a_record_over_the_cap_is_skipped_and_the_fetch_goes_on).
    serve_fixtures(&srv);
    srv.route(&path("USN-9001-1"), ok(&[b'x'; 2049], ""));
    let mut e = Env::new();
    assert_eq!(updated(&e.run(&srv, &ca, T0)), (1, 0, 2, false));
    assert_eq!(e.files(), ["USN-9001-2.json"]);
    assert!(e.manifest().oversized.contains_key("USN-9001-1"));
    e.assert_consistent();
    // An empty record is not one.
    srv.route(&path("USN-9001-1"), ok(b"", ""));
    let mut e = Env::new();
    assert_eq!(failed(&e.run(&srv, &ca, T0)), ("fetch_empty_body", false));
    assert_eq!(e.files(), ["USN-9001-2.json"]);
}

#[test]
fn a_crash_in_the_middle_leaves_an_incomplete_manifest_and_heals() {
    let ca = Ca::new();
    let srv = Server::routed(&ca);
    serve_fixtures(&srv);
    let mut e = Env::new();
    e.src.osv = Some(Osv {
        checkpoint_every: 2,
        max_files_per_run: 4,
        ..OSV
    });
    // The process dies before the fourth record: three are on disk, the
    // manifest was last written after the second.
    let mut calls = 0;
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        e.run_sleep(&srv, &ca, T0, &mut |_| {
            calls += 1;
            if calls == 4 {
                panic!("simulated crash");
            }
        })
    }));
    assert!(crashed.is_err());
    let m = e.manifest();
    assert!(!m.complete);
    assert_eq!(
        m.files.keys().collect::<Vec<_>>(),
        ["USN-9001-1", "USN-9001-2"]
    );
    assert_eq!(
        e.files(),
        ["USN-9001-1.json", "USN-9001-2.json", "USN-9002-1.json"]
    );
    // No record yet: nothing vouches for the manifest.
    assert!(!e.input.join(SRC.record).exists());
    // The next run asks for the whole index again and finishes.
    let n = srv.paths().len();
    let out = e.run(&srv, &ca, T0 + 600);
    assert_eq!(updated(&out), (2, 0, 0, true));
    assert!(!srv.heads()[n].contains("If-None-Match"));
    assert_eq!(
        srv.paths()[n..],
        [INDEX.to_string(), path("USN-9002-1"), path("USN-9003-1")]
    );
    e.assert_consistent();

    // A crash during an update: the manifest says incomplete before the
    // first record is replaced, and the record no longer matches it.
    let new_body = br#"{"id":"USN-9001-1","synthetic":"changed"}"#;
    srv.route(&path("USN-9001-1"), ok(new_body, ""));
    srv.route(
        INDEX,
        ok(
            &index(&[
                ("2026-11-24T00:00:00Z", "USN-9001-1"),
                ("2026-11-23T10:00:00.123456Z", "USN-9003-1"),
                ("2026-11-21T08:00:00Z", "USN-9002-1"),
                ("2026-11-18T05:00:00Z", "USN-9001-2"),
            ]),
            "ETag: \"v2\"\r\n",
        ),
    );
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        e.run_sleep(&srv, &ca, T0 + 4200, &mut |_| panic!("simulated crash"))
    }));
    assert!(crashed.is_err());
    assert!(!e.manifest().complete);
    assert_ne!(
        e.record().sha256,
        pezate_plan_model::hash_bytes(&e.manifest_bytes())
    );
    assert_eq!(
        fs::read(e.dir().join("USN-9001-1.json")).unwrap(),
        body("USN-9001-1")
    );
    assert_eq!(updated(&e.run(&srv, &ca, T0 + 4800)), (1, 0, 0, true));
    assert_eq!(
        e.manifest().files["USN-9001-1"].sha256,
        pezate_plan_model::hash_bytes(new_body)
    );
    e.assert_consistent();
}

#[test]
fn a_missing_record_file_or_a_bad_manifest_is_fetched_again() {
    let ca = Ca::new();
    let srv = Server::routed(&ca);
    let (mut e, t) = filled(&srv, &ca);
    // A file listed but gone: the index is asked without condition and
    // only that record fetched.
    fs::remove_file(e.dir().join("USN-9002-1.json")).unwrap();
    let n = srv.paths().len();
    assert_eq!(updated(&e.run(&srv, &ca, t + 3600)), (1, 0, 0, true));
    assert!(!srv.heads()[n].contains("If-None-Match"));
    assert_eq!(srv.paths()[n..], [INDEX.to_string(), path("USN-9002-1")]);
    e.assert_consistent();
    // A manifest that cannot be used: logged, and the fill starts over.
    let p = e.input.join(SRC.file);
    fs::write(&p, b"{\"schema\":\"other\"}\n").unwrap();
    let out = e.run(&srv, &ca, t + 2 * 3600);
    assert_eq!(updated(&out), (2, 0, 2, false));
    assert_eq!(
        e.event(event_kind::FETCH_MANIFEST_RESET)["code"],
        "manifest_invalid"
    );
    assert_eq!(e.kinds()[1], event_kind::FETCH_MANIFEST_RESET);
}

#[test]
fn an_index_that_stopped_moving_is_reported_as_upstream_old() {
    let ca = Ca::new();
    let srv = Server::routed(&ca);
    let (mut e, t) = filled(&srv, &ca);
    srv.route(INDEX, reply("HTTP/1.0 304 Not Modified"));
    // The newest time is 2026-11-23T10:00Z, 17 hours before T0: fine ...
    let t = t + 3600;
    assert_eq!(
        e.run(&srv, &ca, t),
        [Outcome::NotModified {
            source: "ubuntu-osv"
        }]
    );
    assert!(!e.kinds().contains(&event_kind::FETCH_UPSTREAM_OLD));
    // ... and 113 hours four days later: reported, on a 304 too, but not
    // a failure.
    let t = T0 + 96 * 3600;
    let out = e.run(&srv, &ca, t);
    assert_eq!(
        out,
        [
            Outcome::UpstreamOld {
                source: "ubuntu-osv",
                age_hours: 113
            },
            Outcome::NotModified {
                source: "ubuntu-osv"
            }
        ]
    );
    assert_eq!(exit_status(&out), 0);
    let w = e.event(event_kind::FETCH_UPSTREAM_OLD);
    assert_eq!(w["index_modified"], "2026-11-23T10:00:00.123456Z");
    assert_eq!(
        (w["age_hours"].as_u64(), w["limit_hours"].as_u64()),
        (Some(113), Some(72))
    );
    // A longer setting: not reported, and the manifest keeps the setting.
    e.upstream_old_secs = 168 * 3600;
    let out = e.run(&srv, &ca, t + 3600);
    assert_eq!(
        out,
        [Outcome::NotModified {
            source: "ubuntu-osv"
        }]
    );
    assert_eq!(e.manifest().upstream_old_secs, 168 * 3600);
    e.assert_consistent();
    // On a 200 as well.
    e.upstream_old_secs = 24 * 3600;
    serve_fixtures(&srv);
    let out = e.run(&srv, &ca, t + 7200);
    assert!(
        matches!(out[0], Outcome::UpstreamOld { age_hours: 115, .. }),
        "{out:?}"
    );
    assert!(matches!(out[1], Outcome::Updated { complete: true, .. }));
}

#[test]
fn the_exit_status() {
    let up = |remaining, complete| Outcome::Updated {
        source: "ubuntu-osv",
        files: 1,
        deleted: 0,
        remaining,
        complete,
        sha256: String::new(),
    };
    let fail = |local| Outcome::Failed {
        source: "ubuntu-usn",
        code: "fetch_resolve_failed".to_string(),
        local,
        unreachable: !local,
    };
    let skip = Outcome::Skipped {
        source: "ubuntu-usn",
    };
    assert_eq!(exit_status(&[]), 0);
    assert_eq!(exit_status(&[skip.clone(), up(0, true)]), 0);
    assert_eq!(exit_status(&[skip.clone(), up(5, false)]), 3);
    // Never 3 with a failure anywhere in the run. A name that did not
    // resolve is an unreachable source, so the status is
    // EXIT_SOURCES_UNREACHABLE; any other failure is 2.
    assert_eq!(
        exit_status(&[fail(false), up(5, false)]),
        fetch::EXIT_SOURCES_UNREACHABLE
    );
    let bad = Outcome::Failed {
        source: "ubuntu-usn",
        code: "fetch_http_429".to_string(),
        local: false,
        unreachable: false,
    };
    assert_eq!(exit_status(&[bad, up(5, false)]), 2);
    assert_eq!(exit_status(&[up(5, false), fail(true)]), 1);
    assert_eq!(exit_status(&[fail(false), fail(true)]), 1);
    let old = Outcome::UpstreamOld {
        source: "ubuntu-osv",
        age_hours: 100,
    };
    assert_eq!(exit_status(&[old]), 0);
    let _ = Act::Route;
}

/// The failure the run reports for an error `e` of the shared client, as
/// [`fetch::run`] makes it from a [`fetch::Fail`].
fn client_failure(e: crate::https::Error) -> Outcome {
    let f = fetch::Fail::client(e);
    Outcome::Failed {
        source: "ubuntu-usn",
        code: f.code,
        local: f.local,
        unreachable: f.unreachable,
    }
}

/// [`fetch::EXIT_SOURCES_UNREACHABLE`]: only when every failure is of a
/// source that could not be reached and none is on this host. Precedence
/// 1 > 2 > EXIT_SOURCES_UNREACHABLE > 3 > 0.
#[test]
fn the_exit_status_of_unreachable_sources() {
    use crate::https::Error as E;
    const UNREACHABLE: u8 = fetch::EXIT_SOURCES_UNREACHABLE;
    let more = Outcome::Updated {
        source: "ubuntu-osv",
        files: 1,
        deleted: 0,
        remaining: 5,
        complete: false,
        sha256: String::new(),
    };
    let resolve = client_failure(E::Resolve);
    let connect = client_failure(E::Connect);
    let connect_timeout = client_failure(E::ConnectTimeout);
    let timeout = client_failure(E::Timeout);
    let tls = client_failure(E::Tls);
    let tls_setup = client_failure(E::TlsSetup);
    let refused = client_failure(E::AddressRefused);
    let local = client_failure(E::Sink);
    // All unreachable: EXIT_SOURCES_UNREACHABLE.
    for o in [&resolve, &connect, &connect_timeout] {
        assert_eq!(exit_status(std::slice::from_ref(o)), UNREACHABLE, "{o:?}");
    }
    assert_eq!(
        exit_status(&[resolve.clone(), connect.clone(), connect_timeout.clone()]),
        UNREACHABLE
    );
    // A time limit after the connection was made has the same public
    // code as a connect timeout, but is the ordinary failure 2, alone
    // and with unreachable sources.
    assert!(matches!(&timeout, Outcome::Failed { code, .. } if code == "fetch_timeout"));
    assert!(matches!(&connect_timeout, Outcome::Failed { code, .. } if code == "fetch_timeout"));
    assert_eq!(exit_status(std::slice::from_ref(&timeout)), 2);
    assert_eq!(exit_status(&[resolve.clone(), timeout.clone()]), 2);
    assert_eq!(exit_status(&[connect_timeout.clone(), timeout.clone()]), 2);
    assert_eq!(exit_status(&[more.clone(), timeout.clone()]), 2);
    // Unreachable plus a TLS failure: 2.
    assert_eq!(exit_status(&[resolve.clone(), tls.clone()]), 2);
    assert_eq!(
        exit_status(&[tls_setup.clone(), connect_timeout.clone()]),
        2
    );
    // Unreachable plus a refused address: 2.
    assert_eq!(exit_status(&[connect.clone(), refused.clone()]), 2);
    assert_eq!(exit_status(&[refused]), 2);
    // Unreachable plus a failure on this host: 1.
    assert_eq!(exit_status(&[connect_timeout.clone(), local.clone()]), 1);
    // A host failure marked unreachable (never made) is still 1.
    let odd = Outcome::Failed {
        source: "ubuntu-usn",
        code: "fetch_timeout".to_string(),
        local: true,
        unreachable: true,
    };
    assert_eq!(exit_status(&[odd]), 1);
    // Unreachable plus more to fetch: EXIT_SOURCES_UNREACHABLE.
    assert_eq!(exit_status(&[more.clone(), resolve.clone()]), UNREACHABLE);
    // TLS only: 2.
    assert_eq!(exit_status(&[tls]), 2);
    assert_eq!(exit_status(&[tls_setup]), 2);
}

/// Only a name that did not resolve, a connection not made and a time
/// limit before the connection are unreachable; the public codes stay as
/// they were (`fetch_timeout` for both time limits).
#[test]
fn unreachable_is_only_resolve_connect_and_connect_timeout() {
    use crate::https::Error as E;
    let all = [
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
    ];
    for e in all {
        let want = matches!(e, E::Resolve | E::Connect | E::ConnectTimeout);
        assert_eq!(fetch::is_unreachable(e), want, "{e:?}");
        assert_eq!(fetch::Fail::client(e).unreachable, want, "{e:?}");
    }
    assert_eq!(fetch::code(E::Timeout), "fetch_timeout");
    assert_eq!(fetch::code(E::ConnectTimeout), "fetch_timeout");
    for f in [
        fetch::Fail::local("fetch_write_failed"),
        fetch::Fail::remote("fetch_empty_body"),
    ] {
        assert!(!f.unreachable, "{}", f.code);
    }
}

/// [`fetch::EXIT_SOURCES_UNREACHABLE`] has no meaning in any convention a
/// reader of the unit's exit status may know (systemd.exec(5), "PROCESS
/// EXIT CODES": the C library's 0 and 1, the LSB's 2 to 7, the BSD
/// sysexits.h 64 to 78, systemd's 200 and up; bash(1): 126, 127 and 128
/// plus a signal number up to 64; 101, a Rust panic), is none of the
/// fetcher's other statuses, and leaves the unit failed: like 2, it is
/// neither in the unit's `SuccessExitStatus=` (only 3) nor in
/// `RestartForceExitStatus=` (only 3), so systemd's failed-unit count,
/// which the executor reads, is the same as with 2.
#[test]
fn the_unreachable_exit_value_overlaps_no_convention() {
    let v = fetch::EXIT_SOURCES_UNREACHABLE;
    assert_eq!(v, 193);
    for (name, range) in [
        ("C library and LSB", 0..=7),
        ("sysexits.h", 64..=78),
        ("Rust panic", 101..=101),
        ("shell not executable or not found", 126..=127),
        ("shell 128 plus a signal number", 129..=192),
        ("systemd", 200..=255),
    ] {
        assert!(!range.contains(&v), "{name}");
    }
    let run = |code: &str, local, unreachable| Outcome::Failed {
        source: "ubuntu-usn",
        code: code.to_string(),
        local,
        unreachable,
    };
    let more = Outcome::Updated {
        source: "ubuntu-osv",
        files: 1,
        deleted: 0,
        remaining: 5,
        complete: false,
        sha256: String::new(),
    };
    let others = [
        exit_status(&[]),
        exit_status(&[run("fetch_write_failed", true, false)]),
        exit_status(&[run("fetch_http_429", false, false)]),
        exit_status(&[more]),
    ];
    assert_eq!(others, [0, 1, 2, 3]);
    assert!(!others.contains(&v));
    let unit = include_str!("../../../packaging/systemd/pezate-fetch.service");
    let values = |key: &str| -> Vec<String> {
        unit.lines()
            .filter_map(|l| l.strip_prefix(key))
            .flat_map(|v| v.split_whitespace().map(str::to_string).collect::<Vec<_>>())
            .collect()
    };
    let unreachable = v.to_string();
    for key in [
        "SuccessExitStatus=",
        "RestartForceExitStatus=",
        "RestartPreventExitStatus=",
    ] {
        let got = values(key);
        assert!(!got.contains(&unreachable), "{key}");
    }
    assert_eq!(values("SuccessExitStatus="), ["3"]);
    assert_eq!(values("RestartForceExitStatus="), ["3"]);
    // The unit's own comment names the value.
    assert!(unit.contains(&format!("exits with {v},")), "unit comment");
}

/// The time the fixture index gives `id`.
fn fixture_time(id: &str) -> &'static str {
    match id {
        "USN-9003-1" => "2026-11-23T10:00:00.123456Z",
        "USN-9002-1" => "2026-11-21T08:00:00Z",
        "USN-9001-1" => "2026-11-19T06:00:00Z",
        _ => "2026-11-18T05:00:00Z",
    }
}

/// The fixture index with the times of `changed` replaced.
fn index_with(changed: &[(&str, &str)]) -> Vec<u8> {
    let mut lines: Vec<(&str, &str)> = ["USN-9003-1", "USN-9002-1", "USN-9001-1", "USN-9001-2"]
        .iter()
        .map(|id| {
            let t = changed
                .iter()
                .find(|(i, _)| i == id)
                .map_or_else(|| fixture_time(id), |(_, t)| *t);
            (t, *id)
        })
        .collect();
    // Newest first, as the grammar wants (the times compare as text).
    lines.sort_by(|a, b| b.0.cmp(a.0));
    index(&lines)
}

#[test]
fn a_record_over_the_cap_is_skipped_and_the_fetch_goes_on() {
    let ca = Ca::new();
    let srv = Server::routed(&ca);
    serve_fixtures(&srv);
    let big = [b'x'; 2049];
    srv.route(&path("USN-9001-1"), ok(&big, ""));
    let mut e = Env::new();
    // The first run: the oldest record is fetched, the next is over the
    // cap and skipped; the fill goes on as usual.
    let out = e.run(&srv, &ca, T0);
    assert_eq!(updated(&out), (1, 0, 2, false));
    assert_eq!(exit_status(&out), 3);
    assert_eq!(
        srv.paths(),
        [INDEX.to_string(), path("USN-9001-2"), path("USN-9001-1")]
    );
    let m = e.manifest();
    assert_eq!(m.schema, "pezate-fetch-manifest/2");
    assert_eq!(
        m.oversized.iter().collect::<Vec<_>>(),
        [(
            &"USN-9001-1".to_string(),
            &"2026-11-19T06:00:00Z".to_string()
        )]
    );
    assert!(!m.files.contains_key("USN-9001-1"));
    e.assert_consistent();
    assert!(!e.files().iter().any(|f| f.contains("USN-9001-1")));
    let o = e.event(event_kind::FETCH_RECORD_OVERSIZED);
    assert_eq!(
        o,
        &serde_json::json!({"source": "ubuntu-osv", "id": "USN-9001-1",
                            "modified": "2026-11-19T06:00:00Z", "max_bytes": 2048,
                            "kept_old": false})
    );
    let w = e.event(event_kind::FETCH_FILES_WRITTEN);
    assert_eq!(
        (w["oversized"].as_u64(), w["oversized_new"].as_u64()),
        (Some(1), Some(1))
    );
    assert_eq!(w["oversized_ids"], serde_json::json!(["USN-9001-1"]));

    // The second run ends the fill: the oversized record does not count
    // as left to fetch and is not asked again. Exit status 0, not 3.
    let n = srv.paths().len();
    let out = e.run(&srv, &ca, T0 + 600);
    assert_eq!(updated(&out), (2, 0, 0, true));
    assert_eq!(exit_status(&out), 0);
    assert_eq!(
        srv.paths()[n..],
        [INDEX.to_string(), path("USN-9002-1"), path("USN-9003-1")]
    );
    let m = e.manifest();
    assert!(m.complete);
    assert_eq!(m.files.len(), 3);
    assert_eq!(m.oversized.len(), 1);
    let w = e.event(event_kind::FETCH_FILES_WRITTEN);
    assert_eq!(
        (w["oversized"].as_u64(), w["oversized_new"].as_u64()),
        (Some(1), Some(0))
    );
    assert!(!e.kinds().contains(&event_kind::FETCH_RECORD_OVERSIZED));
    e.assert_consistent();

    // Nothing changed: only the index is asked, and the status is 0.
    let n = srv.paths().len();
    let out = e.run(&srv, &ca, T0 + 2 * 3600);
    assert_eq!(updated(&out), (0, 0, 0, true));
    assert_eq!(exit_status(&out), 0);
    assert_eq!(srv.paths()[n..], [INDEX.to_string()]);

    // The index gives another time and the record fits again: fetched,
    // and no longer oversized.
    srv.route(
        INDEX,
        ok(&index_with(&[("USN-9001-1", "2026-11-24T00:00:00Z")]), ""),
    );
    srv.route(&path("USN-9001-1"), ok(body("USN-9001-1"), ""));
    let n = srv.paths().len();
    assert_eq!(updated(&e.run(&srv, &ca, T0 + 3 * 3600)), (1, 0, 0, true));
    assert_eq!(srv.paths()[n..], [INDEX.to_string(), path("USN-9001-1")]);
    let m = e.manifest();
    assert!(m.oversized.is_empty());
    assert_eq!(m.files["USN-9001-1"].modified, "2026-11-24T00:00:00Z");
    e.assert_consistent();

    // A record fetched before grows over the cap: the old copy stays
    // listed with its old time (and on disk), the ID is oversized with
    // the new time, and the manifest is complete.
    let old = m.files["USN-9002-1"].clone();
    let old_bytes = fs::read(e.dir().join("USN-9002-1.json")).unwrap();
    let grown = [
        ("USN-9001-1", "2026-11-24T00:00:00Z"),
        ("USN-9002-1", "2026-11-25T00:00:00Z"),
    ];
    srv.route(INDEX, ok(&index_with(&grown), ""));
    srv.route(&path("USN-9002-1"), ok(&big, ""));
    let n = srv.paths().len();
    let out = e.run(&srv, &ca, T0 + 4 * 3600);
    assert_eq!(updated(&out), (0, 0, 0, true));
    assert_eq!(exit_status(&out), 0);
    assert_eq!(srv.paths()[n..], [INDEX.to_string(), path("USN-9002-1")]);
    let m = e.manifest();
    assert_eq!(m.files["USN-9002-1"], old);
    assert_eq!(m.oversized["USN-9002-1"], "2026-11-25T00:00:00Z");
    assert_eq!(
        fs::read(e.dir().join("USN-9002-1.json")).unwrap(),
        old_bytes
    );
    assert_eq!(
        e.event(event_kind::FETCH_RECORD_OVERSIZED)["kept_old"],
        true
    );
    e.assert_consistent();
    // Not asked again while the index keeps that time.
    let n = srv.paths().len();
    assert_eq!(updated(&e.run(&srv, &ca, T0 + 5 * 3600)), (0, 0, 0, true));
    assert_eq!(srv.paths()[n..], [INDEX.to_string()]);
    // The index goes back to the old copy's time: that copy is the newest
    // again, so the ID leaves `oversized` (it is not reported as old any
    // more) and nothing is asked. A line of another ID keeps the index's
    // newest time where it was.
    let mut back = b"2026-11-25T00:00:00Z,LSN-0100-1\n".to_vec();
    back.extend(index_with(&[("USN-9001-1", "2026-11-24T00:00:00Z")]));
    srv.route(INDEX, ok(&back, ""));
    let n = srv.paths().len();
    assert_eq!(updated(&e.run(&srv, &ca, T0 + 6 * 3600)), (0, 0, 0, true));
    assert_eq!(srv.paths()[n..], [INDEX.to_string()]);
    let m = e.manifest();
    assert!(m.oversized.is_empty());
    assert_eq!(m.files["USN-9002-1"], old);
    e.assert_consistent();
    // It grows again: oversized again, the old copy kept again.
    srv.route(INDEX, ok(&index_with(&grown), ""));
    assert_eq!(updated(&e.run(&srv, &ca, T0 + 7 * 3600)), (0, 0, 0, true));
    let m = e.manifest();
    assert_eq!(m.files["USN-9002-1"], old);
    assert_eq!(m.oversized["USN-9002-1"], "2026-11-25T00:00:00Z");
    // The old copy lost from disk cannot be kept: asked again, still
    // over the cap, and it leaves `files`.
    fs::remove_file(e.dir().join("USN-9002-1.json")).unwrap();
    let n = srv.paths().len();
    assert_eq!(updated(&e.run(&srv, &ca, T0 + 8 * 3600)), (0, 0, 0, true));
    assert_eq!(srv.paths()[n..], [INDEX.to_string(), path("USN-9002-1")]);
    let m = e.manifest();
    assert!(!m.files.contains_key("USN-9002-1"));
    assert!(m.oversized.contains_key("USN-9002-1"));
    assert_eq!(
        e.event(event_kind::FETCH_RECORD_OVERSIZED)["kept_old"],
        false
    );
    e.assert_consistent();
    // An ID the index drops leaves `oversized` too, without counting as
    // lost for the shrink guard.
    let lines: Vec<(&str, &str)> = vec![
        ("2026-11-25T00:00:00Z", "LSN-0100-1"),
        ("2026-11-24T00:00:00Z", "USN-9001-1"),
        ("2026-11-23T10:00:00.123456Z", "USN-9003-1"),
        ("2026-11-18T05:00:00Z", "USN-9001-2"),
    ];
    srv.route(INDEX, ok(&index(&lines), ""));
    assert_eq!(updated(&e.run(&srv, &ca, T0 + 9 * 3600)), (0, 0, 0, true));
    assert!(e.manifest().oversized.is_empty());

    // A record with an old copy grows over the cap, then answers 404 at
    // a newer time: it leaves `oversized` and `files`, is `gone` with
    // that time, and the old copy is removed from disk.
    let old = e.manifest().files["USN-9003-1"].clone();
    let lines: Vec<(&str, &str)> = vec![
        ("2026-11-26T00:00:00Z", "USN-9003-1"),
        ("2026-11-24T00:00:00Z", "USN-9001-1"),
        ("2026-11-18T05:00:00Z", "USN-9001-2"),
    ];
    srv.route(INDEX, ok(&index(&lines), ""));
    srv.route(&path("USN-9003-1"), ok(&big, ""));
    assert_eq!(updated(&e.run(&srv, &ca, T0 + 10 * 3600)), (0, 0, 0, true));
    let m = e.manifest();
    assert_eq!(m.files["USN-9003-1"], old);
    assert_eq!(m.oversized["USN-9003-1"], "2026-11-26T00:00:00Z");
    let lines: Vec<(&str, &str)> = vec![
        ("2026-11-27T00:00:00Z", "USN-9003-1"),
        ("2026-11-24T00:00:00Z", "USN-9001-1"),
        ("2026-11-18T05:00:00Z", "USN-9001-2"),
    ];
    srv.route(INDEX, ok(&index(&lines), ""));
    srv.route(&path("USN-9003-1"), reply("HTTP/1.0 404 Not Found"));
    let n = srv.paths().len();
    assert_eq!(updated(&e.run(&srv, &ca, T0 + 11 * 3600)), (0, 1, 0, true));
    assert_eq!(srv.paths()[n..], [INDEX.to_string(), path("USN-9003-1")]);
    let m = e.manifest();
    assert!(m.oversized.is_empty());
    assert!(!m.files.contains_key("USN-9003-1"));
    assert_eq!(m.gone["USN-9003-1"], "2026-11-27T00:00:00Z");
    assert!(!e.dir().join("USN-9003-1.json").exists());
    e.assert_consistent();
}

/// An old copy stays only when it is on disk as listed and older than
/// the index's time; otherwise it leaves `files` and its file is
/// removed, so that nothing unlisted is left in the directory.
#[test]
fn an_old_copy_that_cannot_be_kept_leaves_with_its_file() {
    let ca = Ca::new();
    let srv = Server::routed(&ca);
    let (mut e, t) = filled(&srv, &ca);
    let big = [b'x'; 2049];
    // On disk with another size: fetched again, over the cap, and the
    // file of the wrong size goes.
    fs::write(e.dir().join("USN-9002-1.json"), b"other").unwrap();
    srv.route(
        INDEX,
        ok(&index_with(&[("USN-9002-1", "2026-11-25T00:00:00Z")]), ""),
    );
    srv.route(&path("USN-9002-1"), ok(&big, ""));
    assert_eq!(updated(&e.run(&srv, &ca, t + 3600)), (0, 1, 0, true));
    let m = e.manifest();
    assert!(!m.files.contains_key("USN-9002-1"));
    assert!(m.oversized.contains_key("USN-9002-1"));
    assert!(!e.dir().join("USN-9002-1.json").exists());
    assert_eq!(
        e.event(event_kind::FETCH_RECORD_OVERSIZED)["kept_old"],
        false
    );
    e.assert_consistent();
    // The index gives a record an older time than its copy's, and the
    // record is over the cap: the copy is not older, so it is not kept
    // (the manifest could not say so), and its file goes.
    srv.route(
        INDEX,
        ok(
            &index_with(&[
                ("USN-9002-1", "2026-11-25T00:00:00Z"),
                ("USN-9001-1", "2026-11-18T00:00:00Z"),
            ]),
            "",
        ),
    );
    srv.route(&path("USN-9001-1"), ok(&big, ""));
    assert_eq!(updated(&e.run(&srv, &ca, t + 2 * 3600)), (0, 1, 0, true));
    let m = e.manifest();
    assert!(!m.files.contains_key("USN-9001-1"));
    assert_eq!(m.oversized["USN-9001-1"], "2026-11-18T00:00:00Z");
    assert!(!e.dir().join("USN-9001-1.json").exists());
    e.assert_consistent();
}

/// The total of the fixture records.
fn fixtures_bytes() -> u64 {
    FIXTURES.iter().map(|(_, b)| b.len() as u64).sum()
}

/// The read budget: a record that would put the copy over it is not
/// put in place, and the attempt fails with `fetch_read_budget`, exit
/// status 2 (never 3), keeping what was written.
#[test]
fn the_read_budget_stops_the_fetch_before_the_record_that_goes_over() {
    let ca = Ca::new();
    let srv = Server::routed(&ca);
    serve_fixtures(&srv);
    let mut e = Env::new();
    let all = fixtures_bytes();
    e.src.osv = Some(Osv {
        max_files_per_run: 4,
        read_budget: all - 1,
        ..OSV
    });
    let out = e.run(&srv, &ca, T0);
    assert_eq!(failed(&out), (crate::osv::READ_BUDGET, false));
    assert_eq!(exit_status(&out), 2);
    assert_eq!(e.st().last_failure.as_deref(), Some("fetch_read_budget"));
    // The audit line of the failure carries the code.
    assert_eq!(
        e.event(event_kind::FETCH_FAILED)["code"],
        crate::osv::READ_BUDGET
    );
    // The newest is the one that went over: requested, not kept.
    assert_eq!(srv.paths().last(), Some(&path("USN-9003-1")));
    let m = e.manifest();
    assert!(!m.complete);
    assert_eq!(m.files.len(), 3);
    assert!(!m.files.contains_key("USN-9003-1"));
    assert_eq!(e.files().len(), 3);
    e.assert_consistent();
    let w = e.event(event_kind::FETCH_FILES_WRITTEN);
    assert_eq!(
        (w["files"].as_u64(), w["complete"].as_bool()),
        (Some(3), Some(false))
    );
    // Exactly the budget is not over it.
    e.src.osv = Some(Osv {
        max_files_per_run: 4,
        read_budget: all,
        ..OSV
    });
    let out = e.run(&srv, &ca, T0 + 3600);
    assert_eq!(updated(&out), (1, 0, 0, true));
    assert_eq!(exit_status(&out), 0);
    e.assert_consistent();
    // A record replaced counts once: the new size, not both.
    let mut b = body("USN-9001-1").to_vec();
    b.push(b' ');
    srv.route(&path("USN-9001-1"), ok(&b, ""));
    srv.route(
        INDEX,
        ok(&index_with(&[("USN-9001-1", "2026-11-24T00:00:00Z")]), ""),
    );
    e.src.osv = Some(Osv {
        max_files_per_run: 4,
        read_budget: all + 1,
        ..OSV
    });
    let out = e.run(&srv, &ca, T0 + 2 * 3600);
    assert_eq!(updated(&out), (1, 0, 0, true));
    // A copy already over the budget (a smaller budget than when it was
    // written, say), with nothing to fetch: not complete, and a failure.
    e.src.osv = Some(Osv {
        max_files_per_run: 4,
        read_budget: all,
        ..OSV
    });
    let out = e.run(&srv, &ca, T0 + 3 * 3600);
    assert_eq!(failed(&out), (crate::osv::READ_BUDGET, false));
    assert_eq!(exit_status(&out), 2);
    assert!(!e.manifest().complete);
    assert_eq!(e.manifest().files.len(), 4);
}

#[test]
fn more_oversized_records_than_allowed_stop_the_fetch() {
    let ca = Ca::new();
    let srv = Server::routed(&ca);
    let ids: Vec<String> = (1..=crate::osv::MAX_OVERSIZED + 1)
        .map(|i| format!("USN-{i}-1"))
        .collect();
    let lines: Vec<(&str, &str)> = ids
        .iter()
        .map(|id| ("2026-11-23T10:00:00Z", id.as_str()))
        .collect();
    srv.route(INDEX, ok(&index(&lines), ""));
    let big = [b'x'; 2049];
    for id in &ids {
        srv.route(&path(id), ok(&big, ""));
    }
    let mut e = Env::new();
    e.src = Source {
        osv: Some(Osv {
            max_files_per_run: 100,
            shrink_max_ids: 100,
            ..OSV
        }),
        max_bytes: 8192,
        ..SRC
    };
    let out = e.run(&srv, &ca, T0);
    // A failure of the source (2), never 3.
    assert_eq!(failed(&out), (crate::osv::TOO_MANY_OVERSIZED, false));
    assert_eq!(exit_status(&out), 2);
    let m = e.manifest();
    assert_eq!(m.oversized.len(), crate::osv::MAX_OVERSIZED);
    assert!(!m.complete);
    assert_eq!(crate::osv::MAX_OVERSIZED, 64);
}

#[test]
fn a_manifest_of_the_first_schema_is_kept_and_written_as_the_second() {
    let ca = Ca::new();
    let srv = Server::routed(&ca);
    let (mut e, t) = filled(&srv, &ca);
    // As an older fetcher wrote it.
    let p = e.input.join(SRC.file);
    let text = String::from_utf8(e.manifest_bytes()).unwrap();
    let v1 = text
        .replace("pezate-fetch-manifest/2", "pezate-fetch-manifest/1")
        .replace(",\"oversized\":{}", "");
    assert_ne!(v1, text);
    fs::write(&p, &v1).unwrap();
    let before = e.manifest();
    assert_eq!(before.schema, "pezate-fetch-manifest/1");
    // A 304: nothing is fetched, but the manifest is written as /2.
    srv.route(INDEX, reply("HTTP/1.0 304 Not Modified"));
    let n = srv.paths().len();
    let out = e.run(&srv, &ca, t + 3600);
    assert_eq!(
        out,
        [Outcome::NotModified {
            source: "ubuntu-osv"
        }]
    );
    assert_eq!(srv.paths()[n..], [INDEX.to_string()]);
    assert!(!e.kinds().contains(&event_kind::FETCH_MANIFEST_RESET));
    let m = e.manifest();
    assert_eq!(m.schema, "pezate-fetch-manifest/2");
    assert_eq!(m.files, before.files);
    assert_eq!(e.manifest_bytes(), text.as_bytes());
    e.assert_consistent();
}

/// A 304 does not hide a copy over the read budget:
/// the attempt fails with `fetch_read_budget` (exit status 2, never 0)
/// and writes nothing; within the budget the same 304 is not modified.
#[test]
fn a_304_over_the_read_budget_is_a_failure() {
    let ca = Ca::new();
    let srv = Server::routed(&ca);
    let (mut e, t) = filled(&srv, &ca);
    assert!(e.manifest().complete);
    let before = e.manifest_bytes();
    srv.route(INDEX, reply("HTTP/1.0 304 Not Modified"));
    e.src.osv = Some(Osv {
        read_budget: fixtures_bytes() - 1,
        ..OSV
    });
    let n = srv.paths().len();
    let out = e.run(&srv, &ca, t + 3600);
    assert_eq!(failed(&out), (crate::osv::READ_BUDGET, false));
    assert_eq!(exit_status(&out), 2);
    // The request was conditional, and nothing else was asked.
    assert_eq!(srv.paths()[n..], [INDEX.to_string()]);
    assert!(srv
        .heads()
        .last()
        .unwrap()
        .contains("If-None-Match: \"v1\""));
    assert_eq!(
        e.event(event_kind::FETCH_FAILED)["code"],
        crate::osv::READ_BUDGET
    );
    assert_eq!(e.st().last_failure.as_deref(), Some("fetch_read_budget"));
    assert_eq!(e.manifest_bytes(), before);
    // Exactly the budget is within it.
    e.src.osv = Some(Osv {
        read_budget: fixtures_bytes(),
        ..OSV
    });
    let out = e.run(&srv, &ca, t + 24 * 3600);
    assert_eq!(
        out,
        [Outcome::NotModified {
            source: "ubuntu-osv"
        }]
    );
    assert_eq!(exit_status(&out), 0);
}

/// An old copy that left `files` (over the cap, of another size on
/// disk) is removed from disk even when a later record of the same
/// attempt fails: the manifest written at the end
/// does not list it, and no file is left that it does not list.
#[test]
fn an_old_copy_dropped_in_a_failed_attempt_leaves_with_its_file() {
    let ca = Ca::new();
    let srv = Server::routed(&ca);
    let (mut e, t) = filled(&srv, &ca);
    fs::write(e.dir().join("USN-9002-1.json"), b"other").unwrap();
    srv.route(
        INDEX,
        ok(
            &index_with(&[
                ("USN-9002-1", "2026-11-25T00:00:00Z"),
                ("USN-9003-1", "2026-11-26T00:00:00Z"),
            ]),
            "",
        ),
    );
    srv.route(&path("USN-9002-1"), ok(&[b'x'; 2049], ""));
    srv.route(
        &path("USN-9003-1"),
        reply("HTTP/1.0 429 Too Many\r\nRetry-After: 7200\r\nContent-Length: 0"),
    );
    let out = e.run(&srv, &ca, t + 3600);
    assert_eq!(failed(&out), ("fetch_http_429", false));
    assert_eq!(exit_status(&out), 2);
    // Both were asked for, oldest first.
    assert_eq!(
        srv.paths()[srv.paths().len() - 2..],
        [path("USN-9002-1"), path("USN-9003-1")]
    );
    let m = e.manifest();
    assert!(!m.complete);
    assert!(!m.files.contains_key("USN-9002-1"));
    assert!(m.oversized.contains_key("USN-9002-1"));
    assert!(m.files.contains_key("USN-9003-1"));
    assert!(!e.dir().join("USN-9002-1.json").exists());
    assert_eq!(e.event(event_kind::FETCH_FILES_WRITTEN)["deleted"], 1);
    e.assert_consistent();
    let listed: Vec<String> = m.files.keys().map(|id| format!("{id}.json")).collect();
    assert_eq!(e.files(), listed);
}

/// Files an attempt left behind without listing them (it stopped
/// between a file and the manifest) are removed at the start of the next
/// one, when its manifest is read: only `<ID>.json`
/// regular files; other names and links stay (temporary files are
/// removed too, in the test below).
#[test]
fn unlisted_records_are_removed_at_the_start_of_an_attempt() {
    let ca = Ca::new();
    let srv = Server::routed(&ca);
    let (mut e, t) = filled(&srv, &ca);
    let dir = e.dir();
    let put = |name: &str| {
        fs::write(dir.join(name), b"{}").unwrap();
        fs::set_permissions(dir.join(name), fs::Permissions::from_mode(0o600)).unwrap();
    };
    put("USN-1234-1.json");
    put("USN-1234-2.json");
    put("notes.json");
    put("USN-1234-1.json.bak");
    std::os::unix::fs::symlink("USN-9001-1.json", dir.join("USN-1236-1.json")).unwrap();
    fs::create_dir(dir.join("USN-1237-1.json")).unwrap();
    srv.route(INDEX, reply("HTTP/1.0 304 Not Modified"));
    let out = e.run(&srv, &ca, t + 3600);
    assert_eq!(
        out,
        [Outcome::NotModified {
            source: "ubuntu-osv"
        }]
    );
    let mut want: Vec<String> = [
        "USN-1234-1.json.bak",
        "USN-1236-1.json",
        "USN-1237-1.json",
        "notes.json",
    ]
    .iter()
    .map(|s| (*s).to_string())
    .chain(e.manifest().files.keys().map(|id| format!("{id}.json")))
    .collect();
    want.sort();
    assert_eq!(e.files(), want);
    // The link's target, a listed record, is still there and whole.
    fs::remove_file(dir.join("USN-1236-1.json")).unwrap();
    e.assert_consistent();
    // With an index read, the count is in `fetch_files_written`.
    put("USN-1234-3.json");
    serve_fixtures(&srv);
    srv.route(INDEX, ok(CSV, "ETag: \"v2\"\r\n"));
    let out = e.run(&srv, &ca, t + 2 * 3600);
    assert_eq!(updated(&out), (0, 0, 0, true));
    assert_eq!(e.event(event_kind::FETCH_FILES_WRITTEN)["swept"], 1);
    assert!(!dir.join("USN-1234-3.json").exists());
}

/// Temporary files of records (`.<ID>.json.tmp`) left by an attempt that
/// was killed while it wrote one are removed at the start of the next
/// attempt, whether its manifest was read or reset: only regular files
/// of the fetcher's with a record ID; other names and links stay.
#[test]
fn temporary_files_left_by_a_killed_attempt_are_removed() {
    let ca = Ca::new();
    let srv = Server::routed(&ca);
    let (mut e, t) = filled(&srv, &ca);
    let dir = e.dir();
    let put = |name: &str| {
        fs::write(dir.join(name), b"{\"id\":").unwrap();
        fs::set_permissions(dir.join(name), fs::Permissions::from_mode(0o600)).unwrap();
    };
    put(".USN-1235-1.json.tmp");
    put(".USN-9001-1.json.tmp");
    put(".notes.json.tmp");
    std::os::unix::fs::symlink("USN-9001-1.json", dir.join(".USN-1238-1.json.tmp")).unwrap();
    srv.route(INDEX, reply("HTTP/1.0 304 Not Modified"));
    let out = e.run(&srv, &ca, t + 3600);
    assert_eq!(
        out,
        [Outcome::NotModified {
            source: "ubuntu-osv"
        }]
    );
    let mut want: Vec<String> = [".USN-1238-1.json.tmp", ".notes.json.tmp"]
        .iter()
        .map(|s| (*s).to_string())
        .chain(e.manifest().files.keys().map(|id| format!("{id}.json")))
        .collect();
    want.sort();
    assert_eq!(e.files(), want);
    fs::remove_file(dir.join(".USN-1238-1.json.tmp")).unwrap();
    fs::remove_file(dir.join(".notes.json.tmp")).unwrap();
    e.assert_consistent();
    // A manifest that is reset (here, gone) still clears them, and the
    // count is in `fetch_files_written`; the records on disk stay.
    put(".USN-1235-1.json.tmp");
    fs::remove_file(e.input.join(SRC.file)).unwrap();
    serve_fixtures(&srv);
    let out = e.run(&srv, &ca, t + 2 * 3600);
    assert!(
        matches!(out.as_slice(), [Outcome::Updated { .. }]),
        "{out:?}"
    );
    assert_eq!(e.event(event_kind::FETCH_FILES_WRITTEN)["swept"], 1);
    assert!(!dir.join(".USN-1235-1.json.tmp").exists());
    assert!(e.files().iter().all(|f| !f.starts_with('.')));
}

/// The fixture index with every time moved back: its newest time is one
/// microsecond earlier than the fixture's.
fn older_index() -> Vec<u8> {
    index(&[
        ("2026-11-23T10:00:00.123455Z", "USN-9003-1"),
        ("2026-11-21T08:00:00Z", "USN-9002-1"),
        ("2026-11-19T06:00:00Z", "USN-9001-1"),
        ("2026-11-18T05:00:00Z", "USN-9001-2"),
    ])
}

#[test]
fn an_index_older_than_the_last_one_accepted_is_refused() {
    let ca = Ca::new();
    let srv = Server::routed(&ca);
    let (mut e, t) = filled(&srv, &ca);
    let held = Some("2026-11-23T10:00:00.123456Z");
    assert_eq!(e.manifest().index_modified.as_deref(), held);
    let record = fs::read(e.input.join(SRC.record)).unwrap();
    let before = (e.manifest_bytes(), e.files());
    srv.route(INDEX, ok(&older_index(), "ETag: \"v2\"\r\n"));
    let n = srv.paths().len();
    let out = e.run(&srv, &ca, t + 3600);
    assert_eq!(failed(&out), (crate::osv::INDEX_ROLLBACK, false));
    assert_eq!(crate::osv::INDEX_ROLLBACK, "fetch_index_rollback");
    assert_eq!(exit_status(&out), 2);
    // Only the index was asked for; the manifest, its time, its record
    // and the records stay as they were.
    assert_eq!(srv.paths()[n..], [INDEX.to_string()]);
    assert_eq!((e.manifest_bytes(), e.files()), before);
    assert_eq!(fs::read(e.input.join(SRC.record)).unwrap(), record);
    assert_eq!(e.manifest().index_modified.as_deref(), held);
    e.assert_consistent();
    let f = e.event(event_kind::FETCH_FAILED);
    assert_eq!(f["code"], "fetch_index_rollback");
    assert!(!e.kinds().contains(&event_kind::FETCH_FILES_WRITTEN));
    // The validators of the last index accepted are kept.
    assert_eq!(e.st().etag.as_deref(), Some("\"v1\""));
    assert_eq!(e.st().failures, 1);
    assert_eq!(e.st().last_failure.as_deref(), Some("fetch_index_rollback"));
}

#[test]
fn an_index_of_the_same_time_is_accepted() {
    let ca = Ca::new();
    let srv = Server::routed(&ca);
    let (mut e, t) = filled(&srv, &ca);
    let before = (e.manifest_bytes(), e.files());
    // The same index under another ETag: read, nothing to fetch.
    srv.route(INDEX, ok(CSV, "ETag: \"v2\"\r\n"));
    let n = srv.paths().len();
    let out = e.run(&srv, &ca, t + 3600);
    assert_eq!(updated(&out), (0, 0, 0, true));
    assert_eq!(srv.paths()[n..], [INDEX.to_string()]);
    assert_eq!((e.manifest_bytes(), e.files()), before);
    assert_eq!(
        e.manifest().index_modified.as_deref(),
        Some("2026-11-23T10:00:00.123456Z")
    );
    assert_eq!(e.st().etag.as_deref(), Some("\"v2\""));
    e.assert_consistent();
}

#[test]
fn a_newer_index_is_accepted_and_its_time_is_kept() {
    let ca = Ca::new();
    let srv = Server::routed(&ca);
    let (mut e, t) = filled(&srv, &ca);
    let new_body = br#"{"id":"USN-9003-1","synthetic":"changed"}"#;
    srv.route(&path("USN-9003-1"), ok(new_body, ""));
    srv.route(
        INDEX,
        ok(
            &index(&[
                ("2026-11-23T10:00:00.123457Z", "USN-9003-1"),
                ("2026-11-21T08:00:00Z", "USN-9002-1"),
                ("2026-11-19T06:00:00Z", "USN-9001-1"),
                ("2026-11-18T05:00:00Z", "USN-9001-2"),
            ]),
            "ETag: \"v2\"\r\n",
        ),
    );
    let out = e.run(&srv, &ca, t + 3600);
    assert_eq!(updated(&out), (1, 0, 0, true));
    let m = e.manifest();
    assert_eq!(
        m.index_modified.as_deref(),
        Some("2026-11-23T10:00:00.123457Z")
    );
    assert_eq!(
        m.files["USN-9003-1"].sha256,
        pezate_plan_model::hash_bytes(new_body)
    );
    e.assert_consistent();
    // The time is read from the manifest on disk by the next run: the
    // fixture index, older now than the one accepted, is refused.
    srv.route(INDEX, ok(CSV, "ETag: \"v3\"\r\n"));
    let before = (e.manifest_bytes(), e.files());
    let out = e.run(&srv, &ca, t + 2 * 3600);
    assert_eq!(failed(&out), ("fetch_index_rollback", false));
    assert_eq!((e.manifest_bytes(), e.files()), before);
}

#[test]
fn the_first_run_accepts_any_index_time() {
    let ca = Ca::new();
    let srv = Server::routed(&ca);
    serve_fixtures(&srv);
    srv.route(INDEX, ok(&older_index(), "ETag: \"v1\"\r\n"));
    // No manifest: the index is accepted and its time kept.
    let mut e = Env::new();
    let out = e.run(&srv, &ca, T0);
    assert_eq!(updated(&out), (2, 0, 2, false));
    assert_eq!(
        e.manifest().index_modified.as_deref(),
        Some("2026-11-23T10:00:00.123455Z")
    );
    e.assert_consistent();
    // A manifest that cannot be used is reset: no time is held, so the
    // index is accepted as on a first run.
    let mut e = Env::new();
    let p = e.input.join(SRC.file);
    fs::write(&p, b"not json").unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    let out = e.run(&srv, &ca, T0);
    assert_eq!(updated(&out), (2, 0, 2, false));
    assert_eq!(e.kinds()[1], event_kind::FETCH_MANIFEST_RESET);
    assert_eq!(
        e.manifest().index_modified.as_deref(),
        Some("2026-11-23T10:00:00.123455Z")
    );
}

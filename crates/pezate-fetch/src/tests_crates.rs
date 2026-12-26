// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The crates.io OSV source ([`sources::CRATES_IO_OSV`]) against the
//! local HTTPS server of [`crate::tests`], with the real source's paths,
//! names and caps but the host `localhost`. The index and the records
//! are synthetic and made here (written from the OSV schema's field
//! names only); no real data and no network beyond loopback.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::Duration;

use crate::fetch::{self, exit_status, Outcome, Settings};
use crate::https::Client;
use crate::index::{self, is_crates_io_id, is_record_id};
use crate::manifest::{self, Manifest};
use crate::sources::{self, Source};
use crate::tests::{ok, reply, uid, Ca, Dir, Server, T0};

const INDEX: &str = "/osv-vulnerabilities/crates.io/modified_id.csv";

/// The real source on the test server, with the caps of one record and
/// of the index made small enough to test, and its other numbers kept.
fn src() -> Source {
    let mut s = sources::CRATES_IO_OSV;
    s.host = "localhost";
    let mut o = s.osv.unwrap();
    o.max_file_bytes = 2048;
    o.max_files_per_run = 3;
    o.pace = Duration::from_millis(200);
    s.osv = Some(o);
    s.max_bytes = 4096;
    s
}

fn path(id: &str) -> String {
    format!("/osv-vulnerabilities/crates.io/{id}.json")
}

fn record(id: &str) -> Vec<u8> {
    format!(
        "{{\"schema_version\":\"1.7.0\",\"id\":\"{id}\",\"modified\":\"2026-11-20T00:00:00Z\",\
         \"affected\":[{{\"package\":{{\"ecosystem\":\"crates.io\",\"name\":\"example-crate\"}},\
         \"ranges\":[{{\"type\":\"SEMVER\",\"events\":[{{\"introduced\":\"0\"}},{{\"fixed\":\"1.2.3\"}}]}}]}}]}}\n"
    )
    .into_bytes()
}

/// Newest first, as the index is: two kept IDs of each form among
/// others that are never fetched.
const LINES: &[(&str, &str)] = &[
    ("2026-11-23T10:00:00Z", "RUSTSEC-2026-0002"),
    ("2026-11-23T09:00:00Z", "USN-9001-1"),
    ("2026-11-22T10:00:00Z", "GHSA-2345-6789-cfgh"),
    ("2026-11-22T09:00:00Z", "CVE-2026-0001"),
    ("2026-11-21T10:00:00Z", "RUSTSEC-2026-0001"),
    ("2026-11-21T09:00:00Z", "MAL-2026-01"),
    ("2026-11-20T10:00:00Z", "GHSA-jmpq-rvwx-2345"),
    ("2026-11-20T09:00:00Z", "PYSEC-2026-1"),
];
const KEPT: [&str; 4] = [
    "GHSA-2345-6789-cfgh",
    "GHSA-jmpq-rvwx-2345",
    "RUSTSEC-2026-0001",
    "RUSTSEC-2026-0002",
];

fn csv(lines: &[(&str, &str)]) -> Vec<u8> {
    let mut s = String::new();
    for (t, id) in lines {
        s.push_str(&format!("{t},{id}\n"));
    }
    s.into_bytes()
}

/// The index with ETag `"c1"`, and a record for every ID of it, kept or
/// not (so that a request for one that is not kept would succeed and
/// show).
fn serve(srv: &Server) {
    srv.route(INDEX, ok(&csv(LINES), "ETag: \"c1\"\r\n"));
    for (_, id) in LINES {
        srv.route(&path(id), ok(&record(id), ""));
    }
}

struct Env {
    _dir: Dir,
    input: PathBuf,
    state: PathBuf,
    src: Source,
}

impl Env {
    fn new() -> Env {
        let d = Dir::new("crates");
        let input = d.0.join("input");
        let state = d.0.join("fetch");
        for p in [&input, &state, &input.join("crates-io-osv")] {
            fs::create_dir(p).unwrap();
            fs::set_permissions(p, fs::Permissions::from_mode(0o700)).unwrap();
        }
        Env {
            _dir: d,
            input,
            state,
            src: src(),
        }
    }

    fn settings(&self) -> Settings {
        Settings {
            input_dir: self.input.clone(),
            state_dir: self.state.clone(),
            machine_id: self.state.join("no-machine-id"),
            jitter_max_secs: 0,
            timeout: Duration::from_secs(5),
            uid: uid(),
            upstream_old_secs: 72 * 3600,
            sources_off: Vec::new(),
        }
    }

    fn run(&self, srv: &Server, ca: &Ca, now: u64) -> Vec<Outcome> {
        let client = Client::for_test(&ca.cert, vec![srv.addr]).unwrap();
        fetch::run(
            &self.settings(),
            &client,
            std::slice::from_ref(&self.src),
            &|| now,
            &mut |_| {},
            &mut |_, _| Ok(()),
        )
        .unwrap()
    }

    fn manifest(&self) -> Manifest {
        manifest::read(&self.input, self.src.file, uid())
            .unwrap()
            .unwrap()
            .0
    }

    fn files(&self) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(self.input.join("crates-io-osv"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        v.sort();
        v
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

fn failed(out: &[Outcome]) -> &str {
    match out {
        [Outcome::Failed { code, .. }] => code,
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_crates_io_ids() {
    for good in [
        "RUSTSEC-2026-0001",
        "RUSTSEC-0000-0000",
        "GHSA-2345-6789-cfgh",
        "GHSA-jmpq-rvwx-2345",
        "MAL-2026-5001",
        "MAL-2026-8429",
        "MAL-2026-9999999",
        "MAL-0000-1",
    ] {
        assert!(is_crates_io_id(good), "{good}");
        assert!(is_record_id("crates-io-osv", good), "{good}");
        // Not an ID of the Ubuntu source.
        assert!(!is_record_id("ubuntu-osv", good), "{good}");
    }
    for bad in [
        "",
        "RUSTSEC-",
        "RUSTSEC-2026",
        "RUSTSEC-2026-",
        "RUSTSEC-26-0001",
        "RUSTSEC-2026-00001",
        "RUSTSEC-2026-001",
        "rustsec-2026-0001",
        "RUSTSEC-2026-0001 ",
        "RUSTSEC-2026-0001.json",
        "RUSTSEC-2026-0001/../x",
        "RUSTSEC-2026-0001-1",
        "GHSA-2345-6789",
        "GHSA-2345-6789-cfgh-2345",
        "GHSA-2345-6789-CFGH",
        "GHSA-2345-6789-abcd",
        "GHSA-0000-1111-2222",
        "GHSA-2345-6789-cfg",
        "GHSA-2345-6789-cfgh/",
        "USN-9001-1",
        "CVE-2026-0001",
        "MAL-2026-01",
        "MAL-2026-0",
        "MAL-2026-0000001",
        "MAL-2026-12345678",
        "MAL-2026-",
        "MAL-2026",
        "MAL-",
        "MAL-26-1",
        "MAL-20266-1",
        "MAL-2026-1a",
        "MAL-2026-a1",
        "MAL-abcd-1",
        "mal-2026-1",
        "MAL-2026-1/",
        "MAL-2026-1/../x",
        "MAL-2026-..",
        "MAL-../2026-1",
        "MAL-2026-1.json",
        "MAL-2026-1 ",
        "MAL-2026-1-1",
        "MAL-2026-\u{ff11}",
        "PYSEC-2026-1",
        "RUSTSEC-\u{ff12}026-0001",
    ] {
        assert!(!is_crates_io_id(bad), "{bad}");
        assert!(!is_record_id("crates-io-osv", bad), "{bad}");
    }
    // The Ubuntu source keeps its own form only.
    assert!(is_record_id("ubuntu-osv", "USN-9001-1"));
    assert!(!is_record_id("crates-io-osv", "USN-9001-1"));
}

#[test]
fn the_index_keeps_malicious_package_ids_of_the_form() {
    let keep = |id: &str| is_record_id(sources::CRATES_IO_OSV_NAME, id);
    let i = index::parse_ids(
        b"2026-11-23T10:00:00Z,MAL-2026-8429\n\
          2026-11-22T10:00:00Z,MAL-2026-08429\n\
          2026-11-21T10:00:00Z,MAL-2026-5001\n",
        &keep,
    )
    .unwrap();
    assert_eq!(
        i.ids.keys().collect::<Vec<_>>(),
        ["MAL-2026-5001", "MAL-2026-8429"]
    );
    assert_eq!(i.other, 1);
    // Not an ID of the Ubuntu source.
    assert!(!is_record_id("ubuntu-osv", "MAL-2026-5001"));
}

#[test]
fn the_index_keeps_only_crates_io_ids() {
    let keep = |id: &str| is_record_id(sources::CRATES_IO_OSV_NAME, id);
    let i = index::parse_ids(&csv(LINES), &keep).unwrap();
    assert_eq!(i.ids.keys().collect::<Vec<_>>(), KEPT);
    assert_eq!(i.other, 4);
    assert_eq!(
        i.newest.as_ref().map(|n| n.0.as_str()),
        Some("2026-11-23T10:00:00Z")
    );
    assert_eq!(i.ids["RUSTSEC-2026-0001"].modified, "2026-11-21T10:00:00Z");
    // The same grammar as the Ubuntu index: one bad line fails it all,
    // whatever its ID.
    for bad in [
        &b"2026-11-23T10:00:00Z,RUSTSEC-2026-0001/../../x\n"[..],
        b"2026-11-23T10:00:00Z,RUSTSEC-2026-0001\r\n",
        b"2026-11-22T10:00:00Z,RUSTSEC-2026-0001\n2026-11-23T10:00:00Z,RUSTSEC-2026-0002\n",
        b"2026-11-23T10:00:00Z,RUSTSEC-2026-0001\n2026-11-22T10:00:00Z,RUSTSEC-2026-0001\n",
        b"modified,id\n2026-11-23T10:00:00Z,RUSTSEC-2026-0001\n",
        b"",
    ] {
        assert_eq!(
            index::parse_ids(bad, &keep),
            Err(index::INVALID),
            "{}",
            String::from_utf8_lossy(bad)
        );
    }
    // The Ubuntu reading of the same index keeps its one USN ID.
    let u = index::parse(&csv(LINES)).unwrap();
    assert_eq!(u.ids.keys().collect::<Vec<_>>(), ["USN-9001-1"]);
}

#[test]
fn the_fill_asks_the_crates_io_paths_only() {
    let ca = Ca::new();
    let srv = Server::routed(&ca);
    serve(&srv);
    let e = Env::new();
    let out = e.run(&srv, &ca, T0);
    assert_eq!(updated(&out), (3, 0, 1, false));
    assert_eq!(exit_status(&out), 3);
    // The index, then the oldest kept records one by one; never an ID of
    // another form.
    assert_eq!(
        srv.paths(),
        [
            INDEX.to_string(),
            path("GHSA-jmpq-rvwx-2345"),
            path("RUSTSEC-2026-0001"),
            path("GHSA-2345-6789-cfgh"),
        ]
    );
    let heads = srv.heads();
    assert!(heads[0].starts_with("GET /osv-vulnerabilities/crates.io/modified_id.csv HTTP/1.0\r\n"));
    let m = e.manifest();
    assert_eq!(m.source, "crates-io-osv");
    assert_eq!(
        m.index_url,
        "https://localhost/osv-vulnerabilities/crates.io/modified_id.csv"
    );
    assert!(!m.complete);
    assert_eq!(m.index_ids, Some(4));
    // The second run, after the fill interval, ends the fill.
    let out = e.run(&srv, &ca, T0 + 300);
    assert_eq!(updated(&out), (1, 0, 0, true));
    assert_eq!(exit_status(&out), 0);
    assert_eq!(
        srv.paths()[4..],
        [INDEX.to_string(), path("RUSTSEC-2026-0002")]
    );
    let m = e.manifest();
    assert!(m.complete);
    assert_eq!(m.files.keys().collect::<Vec<_>>(), KEPT);
    let names: Vec<String> = KEPT.iter().map(|id| format!("{id}.json")).collect();
    assert_eq!(e.files(), names);
    for id in KEPT {
        let b = fs::read(e.input.join("crates-io-osv").join(format!("{id}.json"))).unwrap();
        assert_eq!(b, record(id));
        assert_eq!(m.files[id].sha256, pezate_plan_model::hash_bytes(&b));
    }
    // Complete: an hour later the index is asked by its ETag; a 304
    // changes nothing.
    srv.route(INDEX, reply("HTTP/1.0 304 Not Modified\r\nETag: \"c1\""));
    let out = e.run(&srv, &ca, T0 + 300 + 3600);
    assert!(matches!(out[..], [Outcome::NotModified { .. }]), "{out:?}");
    assert!(srv
        .heads()
        .last()
        .unwrap()
        .contains("\r\nIf-None-Match: \"c1\"\r\n"));
    assert_eq!(srv.paths().len(), 7);
}

#[test]
fn a_manifest_with_another_form_of_id_is_refused() {
    // The manifest's check knows the source's form: a USN ID in the
    // crates.io manifest, or a crates.io ID in the Ubuntu one, is bad.
    let mut m = Manifest::new(
        "crates-io-osv",
        "https://storage.googleapis.com/osv-vulnerabilities/crates.io/modified_id.csv",
        72 * 3600,
    );
    m.gone
        .insert("RUSTSEC-2026-0001".into(), "2026-11-21T10:00:00Z".into());
    assert_eq!(m.check(), Ok(()));
    m.gone
        .insert("USN-9001-1".into(), "2026-11-21T10:00:00Z".into());
    assert_eq!(m.check(), Err("manifest_bad_id"));
    let mut u = Manifest::new(
        "ubuntu-osv",
        "https://storage.googleapis.com/osv-vulnerabilities/Ubuntu/modified_id.csv",
        72 * 3600,
    );
    u.gone
        .insert("RUSTSEC-2026-0001".into(), "2026-11-21T10:00:00Z".into());
    assert_eq!(u.check(), Err("manifest_bad_id"));
}

#[test]
fn the_crates_io_caps_hold() {
    let ca = Ca::new();
    let srv = Server::routed(&ca);
    // An index over the source's cap fails the attempt.
    let mut big = String::new();
    while big.len() <= src().max_bytes as usize {
        big.push_str("2026-11-23T10:00:00Z,PYSEC-2026-1\n");
    }
    srv.route(INDEX, ok(big.as_bytes(), ""));
    let e = Env::new();
    assert_eq!(failed(&e.run(&srv, &ca, T0)), "fetch_too_large");
    assert!(!e.input.join(e.src.file).exists());
    // A record over the cap of one record is skipped as oversized and the
    // fetch goes on.
    serve(&srv);
    srv.route(&path("RUSTSEC-2026-0001"), ok(&[b'x'; 2049], ""));
    let e = Env::new();
    assert_eq!(updated(&e.run(&srv, &ca, T0)), (2, 0, 1, false));
    let m = e.manifest();
    assert!(m.oversized.contains_key("RUSTSEC-2026-0001"));
    assert!(!m.files.contains_key("RUSTSEC-2026-0001"));
    assert!(e.files().iter().all(|f| !f.starts_with('.')));
    // A 429 backs off as any other source, with its Retry-After.
    let e = Env::new();
    srv.route(
        INDEX,
        reply("HTTP/1.0 429 Too Many Requests\r\nRetry-After: 7200\r\nContent-Length: 0"),
    );
    let out = e.run(&srv, &ca, T0);
    assert_eq!(failed(&out), "fetch_http_429");
    assert_eq!(exit_status(&out), 2);
    let st = crate::state::read(&e.state, uid())
        .unwrap()
        .unwrap()
        .sources["crates-io-osv"]
        .clone();
    assert_eq!(st.not_before, Some(T0 + 7200));
    // Not tried again before then.
    let n = srv.paths().len();
    assert!(matches!(
        e.run(&srv, &ca, T0 + 3600)[..],
        [Outcome::Skipped { .. }]
    ));
    assert_eq!(srv.paths().len(), n);
}

#[test]
fn the_crates_io_source_row() {
    let s = &sources::CRATES_IO_OSV;
    assert_eq!(s.name(), "crates-io-osv");
    assert_eq!(
        s.url(),
        "https://storage.googleapis.com/osv-vulnerabilities/crates.io/modified_id.csv"
    );
    // The same host as the Ubuntu source: no new host.
    assert_eq!(s.host, sources::UBUNTU_OSV.host);
    let o = s.osv().unwrap();
    assert_eq!(o.prefix, "/osv-vulnerabilities/crates.io/");
    assert!(s.path.starts_with(o.prefix));
    // The names the collector reads (pezated_collect::lang_osv).
    {
        use pezated_collect::lang_osv;
        assert_eq!(
            (s.name(), s.file(), s.record(), o.dir),
            (
                lang_osv::CRATES_IO_SOURCE,
                lang_osv::CRATES_IO_MANIFEST,
                lang_osv::CRATES_IO_RECORD,
                lang_osv::CRATES_IO_DIR
            )
        );
        // Never more than the collector reads: one record and all.
        assert!(o.max_file_bytes <= lang_osv::LIMITS.max_bytes as u64);
        assert!(o.read_budget <= lang_osv::MAX_READ_BYTES);
        assert!(o.max_file_bytes <= crate::manifest::MAX_FILE_BYTES);
    }
    assert_eq!(o.max_file_bytes, 4 * 1024 * 1024);
    // The Ubuntu source's numbers, or smaller.
    let u = sources::UBUNTU_OSV.osv().unwrap();
    assert_eq!(s.max_bytes(), sources::UBUNTU_OSV.max_bytes());
    assert_eq!(s.min_interval(), sources::UBUNTU_OSV.min_interval());
    assert_eq!(s.wait_when_unknown, sources::UBUNTU_OSV.wait_when_unknown);
    assert_eq!(o.read_budget, u.read_budget);
    assert_eq!(o.pace, u.pace);
    assert_eq!(o.fill_interval, u.fill_interval);
    assert_eq!(o.checkpoint_every, u.checkpoint_every);
    assert_eq!(o.file_timeout, u.file_timeout);
    assert_eq!(
        (o.shrink_max_ids, o.shrink_max_percent),
        (u.shrink_max_ids, u.shrink_max_percent)
    );
    assert!(o.max_file_bytes <= u.max_file_bytes);
    assert!(o.max_files_per_run <= u.max_files_per_run);
    assert!(o.run_budget <= u.run_budget);
    assert_eq!(o.max_files_per_run, 500);
    assert_eq!(o.run_budget, Duration::from_secs(120));
    // A run at the pace fits its budget.
    assert!(o.pace * o.max_files_per_run as u32 <= o.run_budget);
}

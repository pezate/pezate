// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The OSV input (`ubuntu-osv`): the manifest read strictly, only the
//! files it lists opened and checked, the feed equal to the one of the
//! USN path, `upstream_old`, and the choice between the two inputs
//! (`pezated_collect::collect::run_at`). Synthetic data only.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use common::{fixture, me, plan_fixture, Dir};
use pezate_plan_model::collect_status::{CollectStatus, FirstFill, OSV_FALLBACK_REASONS, OSV_FEED};
use pezated_collect::collect::{
    exit_status, run_at, run_status, run_status_osv, HostRelease, Outcome, Ran, RunAt, StatusDirs,
    UsnDb, EXIT_FIRST_FILL,
};
use pezated_collect::fetch_files::{
    read_manifest, Manifest, ManifestEntry, Record, SourceState, State,
};
use pezated_collect::{event_kind, freshness, osv};
use serde_json::{json, Value};

type Events = Vec<(&'static str, Value)>;

const NOW: &str = "2026-11-24T04:00:00Z";
const FETCHED: &str = "2026-11-24T03:00:00Z";
const INDEX_NEW: &str = "2026-11-23T10:00:00.123456Z";
const INDEX_OLD: &str = "2026-11-20T06:48:15Z";
const IDS: &[&str] = &[
    "USN-9995-1",
    "USN-9996-1",
    "USN-9997-1",
    "USN-9998-1",
    "USN-9998-2",
    "USN-9999-1",
];

fn secs(t: &str) -> u64 {
    u64::try_from(pezated_collect::time::parse_time(t).unwrap()).unwrap()
}

fn private(path: &Path, bytes: &[u8]) {
    let _ = std::fs::remove_file(path);
    std::fs::write(path, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn osv_dir(d: &Dir) -> std::path::PathBuf {
    d.input().join("ubuntu-osv")
}

/// The fixture records as `(ID, bytes)`.
fn records() -> Vec<(String, Vec<u8>)> {
    IDS.iter()
        .map(|id| {
            let b = std::fs::read(fixture(&format!("ubuntu-osv/{id}.json"))).unwrap();
            ((*id).to_string(), b)
        })
        .collect()
}

/// What a good OSV fetch leaves: the records in `ubuntu-osv/`, a
/// manifest listing them, its record, and the fetcher's state with a
/// success for `ubuntu-osv` (and `ubuntu-usn`). Returns the manifest.
fn fetched_osv(d: &Dir, recs: &[(String, Vec<u8>)], complete: bool, index: &str) -> Manifest {
    let dir = osv_dir(d);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut m = Manifest::new(
        "ubuntu-osv",
        "https://storage.googleapis.com/osv-vulnerabilities/Ubuntu/modified_id.csv",
        72 * 3600,
    );
    m.index_modified = Some(index.to_string());
    m.complete = complete;
    for (id, bytes) in recs {
        private(&dir.join(format!("{id}.json")), bytes);
        m.files.insert(
            id.clone(),
            ManifestEntry {
                modified: "2026-11-20T06:48:15.123456Z".to_string(),
                bytes: bytes.len() as u64,
                sha256: pezate_plan_model::hash_bytes(bytes),
            },
        );
    }
    write_manifest(d, &m);
    state(d, Some(secs(FETCHED)), Some(secs(FETCHED)));
    m
}

/// Write `m` as the manifest and a record naming it.
fn write_manifest(d: &Dir, m: &Manifest) {
    let bytes = m.encode().unwrap();
    private(&d.input().join(osv::OSV_MANIFEST), &bytes);
    let rec = Record {
        schema: "pezate-fetch-record/1".to_string(),
        source: "ubuntu-osv".to_string(),
        url: m.index_url.clone(),
        file: osv::OSV_MANIFEST.to_string(),
        fetched: FETCHED.to_string(),
        bytes: bytes.len() as u64,
        sha256: pezate_plan_model::hash_bytes(&bytes),
    };
    private(&d.input().join(osv::OSV_RECORD), &rec.encode().unwrap());
}

/// The fetcher's state: `ubuntu-osv` as given, `ubuntu-usn` fresh.
fn state(d: &Dir, osv_attempt: Option<u64>, osv_success: Option<u64>) {
    let mut st = State::default();
    st.sources.insert(
        "ubuntu-osv".to_string(),
        SourceState {
            last_attempt: osv_attempt,
            last_success: osv_success,
            ..Default::default()
        },
    );
    st.sources.insert(
        "ubuntu-usn".to_string(),
        SourceState {
            last_attempt: Some(secs(FETCHED)),
            last_success: Some(secs(FETCHED)),
            failures: 2,
            last_failure: Some("fetch_timeout".to_string()),
            ..Default::default()
        },
    );
    private(&d.fetch().join("fetch-state.json"), &st.encode().unwrap());
}

/// The USN database fixture and its record, fresh.
fn fetched_usn(d: &Dir) {
    d.put("ubuntu-usn.json");
    d.fetch_record(FETCHED);
}

fn run(d: &Dir, now: &str) -> (Ran, Events) {
    run_with(d, now, UsnDb::On)
}

fn run_with(d: &Dir, now: &str, usn_db: UsnDb) -> (Ran, Events) {
    run_on(d, now, usn_db, &HostRelease::Known("noble"))
}

/// One run on a host of `release`.
fn run_on(d: &Dir, now: &str, usn_db: UsnDb, release: &HostRelease) -> (Ran, Events) {
    let (input, feeds, fetch) = (d.input(), d.feeds(), d.fetch());
    let mut events = Vec::new();
    let ran = run_at(
        &RunAt {
            input: &input,
            feed: &feeds,
            fetch_state: &fetch,
            uid: me(),
            now,
            usn_db,
            release,
        },
        &mut |k, v| {
            assert!(event_kind::is_known(k), "{k}");
            events.push((k, v));
            Ok(())
        },
    )
    .unwrap();
    (ran, events)
}

fn input_of(ran: &Ran) -> &'static str {
    match &ran.outcomes[..] {
        [Outcome::Written { input, .. }] => input,
        o => panic!("not written: {o:?}"),
    }
}

fn refused_code(ran: &Ran) -> &'static str {
    match &ran.outcomes[..] {
        [Outcome::Refused { code, .. }] => code,
        o => panic!("not refused: {o:?}"),
    }
}

/// The input a refusal is about, and its code.
fn refused(ran: &Ran) -> (&'static str, &'static str) {
    match &ran.outcomes[..] {
        [Outcome::Refused { input, code, .. }] => (input, code),
        o => panic!("not refused: {o:?}"),
    }
}

fn feed_records(path: &Path) -> Value {
    let v: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    v["records"].clone()
}

/// The records of `records` (a feed's) in `release`.
fn of_release(records: &Value, release: &str) -> Value {
    json!(records
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["release"] == release)
        .collect::<Vec<_>>())
}

fn event<'a>(events: &'a Events, kind: &str) -> Option<&'a Value> {
    events.iter().find(|(k, _)| *k == kind).map(|(_, v)| v)
}

#[test]
fn the_osv_feed_equals_the_usn_feed() {
    let d = Dir::new("osv-equal");
    let m = fetched_osv(&d, &records(), true, INDEX_NEW);
    let (ran, events) = run(&d, NOW);
    assert_eq!(input_of(&ran), "ubuntu-osv");
    assert_eq!(ran.upstream_old, None);
    // The records are those the USN path makes from the same notices,
    // for the host's release only (the fixture's jammy record is not).
    let feed = d.feeds().join("ubuntu-usn.json");
    let usn = feed_records(&plan_fixture("feeds/ubuntu-usn.json"));
    let noble = of_release(&usn, "noble");
    assert!(noble.as_array().unwrap().len() < usn.as_array().unwrap().len());
    assert_eq!(feed_records(&feed), noble);
    let v: Value = serde_json::from_slice(&std::fs::read(&feed).unwrap()).unwrap();
    let manifest_sha = pezate_plan_model::hash_bytes(&m.encode().unwrap());
    assert_eq!(v["source"], "ubuntu-usn");
    assert_eq!(v["input_sha256"], json!(manifest_sha));
    // No free text reaches the feed.
    let text = String::from_utf8(std::fs::read(&feed).unwrap()).unwrap();
    for bad in ["Synthetic", "SYSTEM", "example.invalid", "esm", "Debian"] {
        assert!(!text.contains(bad), "{bad}");
    }
    let read = event(&events, event_kind::SOURCE_READ).unwrap();
    assert_eq!(read["input"], "ubuntu-osv");
    assert_eq!(read["files"], 6);
    assert_eq!(read["records"], 6);
    assert_eq!(read["skipped_no_cve"], 1);
    assert_eq!(read["skipped_pro"], 1);
    assert_eq!(read["skipped_release"], 1);
    assert_eq!(read["skipped_bad"], 0);
    assert_eq!(read["release"], "noble");
    assert_eq!(read["skipped_other_release"], 0);
    assert_eq!(read["host_no_binaries"], 0);
    assert_eq!(
        event(&events, event_kind::FEED_WRITTEN).unwrap()["input"],
        "ubuntu-osv"
    );
    // The status: fresh as of the OSV fetch, with the OSV fetch row.
    let (status, input, fetch) = (d.status(), d.input(), d.fetch());
    let st = run_status(
        &StatusDirs {
            status: &status,
            input: &input,
            fetch_state: &fetch,
        },
        me(),
        NOW,
        &ran.outcomes,
        None,
        &mut |_, _| Ok(()),
    )
    .unwrap()
    .unwrap();
    let e = &st.sources[0];
    assert_eq!(e.source, "ubuntu-usn");
    assert_eq!(e.last_result, "written");
    assert_eq!(e.last_success.as_deref(), Some(FETCHED));
    assert_eq!(e.records, Some(6));
    assert_eq!(
        (e.fetch_failures, e.fetch_last_failure.as_deref()),
        (Some(0), None)
    );
}

#[test]
fn the_manifest_is_read_strictly() {
    let d = Dir::new("osv-manifest");
    let m = fetched_osv(&d, &records(), true, INDEX_NEW);
    let p = d.input().join(osv::OSV_MANIFEST);
    let good = std::fs::read(&p).unwrap();
    assert_eq!(
        read_manifest(&d.input(), osv::OSV_MANIFEST, me()).unwrap(),
        Some((m.clone(), good.clone()))
    );
    assert_eq!(read_manifest(&d.input(), "none.json", me()), Ok(None));
    assert_eq!(
        read_manifest(&d.input(), osv::OSV_MANIFEST, me() + 1),
        Err("manifest_wrong_owner")
    );
    let text = String::from_utf8(good.clone()).unwrap();
    let cases: Vec<(Vec<u8>, &str)> = vec![
        (
            text.replacen("{\"schema\"", "{\"x\":1,\"schema\"", 1)
                .into_bytes(),
            "manifest_invalid",
        ),
        (
            text.replacen("pezate-fetch-manifest/2", "pezate-fetch-manifest/3", 1)
                .into_bytes(),
            "manifest_bad_schema",
        ),
        // `oversized`: only in /2, only USN
        // IDs and times, at most 64, never in `gone`, and in `files` only
        // with another time (an older copy).
        (
            text.replacen("pezate-fetch-manifest/2", "pezate-fetch-manifest/1", 1)
                .replacen(
                    "\"oversized\":{}",
                    "\"oversized\":{\"USN-1-1\":\"2026-11-24T00:00:00Z\"}",
                    1,
                )
                .into_bytes(),
            "manifest_bad_schema",
        ),
        (
            text.replacen(
                "\"oversized\":{}",
                "\"oversized\":{\"LSN-1-1\":\"2026-11-24T00:00:00Z\"}",
                1,
            )
            .into_bytes(),
            "manifest_bad_id",
        ),
        (
            text.replacen(
                "\"oversized\":{}",
                "\"oversized\":{\"USN-1-1\":\"today\"}",
                1,
            )
            .into_bytes(),
            "manifest_bad_time",
        ),
        (
            text.replacen(
                "\"oversized\":{}",
                "\"oversized\":{\"USN-9995-1\":\"2026-11-20T06:48:15.123456Z\"}",
                1,
            )
            .into_bytes(),
            "manifest_oversized_not_newer",
        ),
        (
            text.replacen(
                "\"oversized\":{}",
                "\"oversized\":{\"USN-9995-1\":\"2026-11-20T06:48:15Z\"}",
                1,
            )
            .into_bytes(),
            "manifest_oversized_not_newer",
        ),
        (
            text.replacen(
                "\"oversized\":{}",
                &format!(
                    "\"oversized\":{{{}}}",
                    (1..=65)
                        .map(|i| format!("\"USN-{i}-1\":\"2026-11-24T00:00:00Z\""))
                        .collect::<Vec<_>>()
                        .join(",")
                ),
                1,
            )
            .into_bytes(),
            "manifest_too_many",
        ),
        // IDs other than USN-n-n, as file names or not.
        (
            text.replacen("\"USN-9995-1\"", "\"LSN-0001-1\"", 1)
                .into_bytes(),
            "manifest_bad_id",
        ),
        (
            text.replacen("\"USN-9995-1\"", "\"UBUNTU-CVE-2026-1234\"", 1)
                .into_bytes(),
            "manifest_bad_id",
        ),
        (
            text.replacen("\"USN-9995-1\"", "\"USN-9995-1/../../x\"", 1)
                .into_bytes(),
            "manifest_bad_id",
        ),
        (
            text.replacen("\"USN-9995-1\"", "\"USN-1234567-1\"", 1)
                .into_bytes(),
            "manifest_bad_id",
        ),
        (b"{}".to_vec(), "manifest_invalid"),
    ];
    for (bytes, code) in cases {
        private(&p, &bytes);
        assert_eq!(
            read_manifest(&d.input(), osv::OSV_MANIFEST, me()),
            Err(code)
        );
        // The collector does not use it; there is no USN input either.
        let (ran, events) = run(&d, NOW);
        assert_eq!(refused_code(&ran), freshness::FETCH_MANIFEST_UNUSABLE);
        assert_eq!(
            event(&events, event_kind::SOURCE_STALE).unwrap(),
            &json!({"source": "ubuntu-usn", "input": "ubuntu-osv",
                    "code": "fetch_manifest_unusable", "detail": code})
        );
    }
    private(&p, &good);
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o620)).unwrap();
    assert_eq!(
        read_manifest(&d.input(), osv::OSV_MANIFEST, me()),
        Err("manifest_writable")
    );
    std::fs::remove_file(&p).unwrap();
    let elsewhere = d.0.join("m.json");
    private(&elsewhere, &good);
    std::os::unix::fs::symlink(&elsewhere, &p).unwrap();
    assert_eq!(
        read_manifest(&d.input(), osv::OSV_MANIFEST, me()),
        Err("manifest_not_file")
    );
    // Too large: refused before it is parsed.
    std::fs::remove_file(&p).unwrap();
    let big = vec![b' '; (pezated_collect::fetch_files::MAX_MANIFEST_BYTES + 1) as usize];
    private(&p, &big);
    assert_eq!(
        read_manifest(&d.input(), osv::OSV_MANIFEST, me()),
        Err("manifest_too_large")
    );
    // Another source's manifest.
    let mut other = m;
    other.source = "debian-osv".to_string();
    write_manifest(&d, &other);
    let (ran, events) = run(&d, NOW);
    assert_eq!(refused_code(&ran), freshness::FETCH_MANIFEST_UNUSABLE);
    assert_eq!(
        event(&events, event_kind::SOURCE_STALE).unwrap()["detail"],
        "manifest_other_source"
    );
}

#[test]
fn a_file_that_does_not_match_keeps_the_last_feed() {
    let d = Dir::new("osv-mismatch");
    fetched_osv(&d, &records(), true, INDEX_NEW);
    run(&d, NOW);
    let feed = d.feeds().join("ubuntu-usn.json");
    let before = std::fs::read(&feed).unwrap();
    let file = osv_dir(&d).join("USN-9997-1.json");
    let good = std::fs::read(&file).unwrap();
    let mut changed = good.clone();
    changed[0] = b' ';
    type Spoil<'a> = Box<dyn Fn() + 'a>;
    let cases: Vec<(Spoil<'_>, &str)> = vec![
        (
            Box::new(|| std::fs::remove_file(&file).unwrap()),
            "osv_file_missing",
        ),
        (Box::new(|| private(&file, &changed)), "osv_file_sha256"),
        (Box::new(|| private(&file, &good[1..])), "osv_file_size"),
        (
            Box::new(|| {
                std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o622)).unwrap()
            }),
            "osv_file_writable",
        ),
        (
            Box::new(|| {
                std::fs::remove_file(&file).unwrap();
                let elsewhere = d.0.join("x.json");
                private(&elsewhere, &good);
                std::os::unix::fs::symlink(&elsewhere, &file).unwrap();
            }),
            "osv_file_not_file",
        ),
    ];
    for (spoil, detail) in cases {
        spoil();
        let (ran, events) = run(&d, NOW);
        assert_eq!(
            refused_code(&ran),
            freshness::FETCH_FILE_MISMATCH,
            "{detail}"
        );
        assert_eq!(
            event(&events, event_kind::SOURCE_STALE).unwrap(),
            &json!({"source": "ubuntu-usn", "input": "ubuntu-osv",
                    "code": "fetch_file_mismatch", "detail": detail, "id": "USN-9997-1"})
        );
        assert_eq!(std::fs::read(&feed).unwrap(), before, "{detail}");
        let _ = std::fs::remove_file(&file);
        private(&file, &good);
    }
    // The directory itself: a link, or writable by others.
    let dir = osv_dir(&d);
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
    let (ran, events) = run(&d, NOW);
    assert_eq!(refused_code(&ran), freshness::FETCH_FILE_MISMATCH);
    assert_eq!(
        event(&events, event_kind::SOURCE_STALE).unwrap()["detail"],
        "osv_dir_writable"
    );
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let moved = d.0.join("osv-elsewhere");
    std::fs::rename(&dir, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &dir).unwrap();
    let (ran, events) = run(&d, NOW);
    assert_eq!(refused_code(&ran), freshness::FETCH_FILE_MISMATCH);
    assert_eq!(
        event(&events, event_kind::SOURCE_STALE).unwrap()["detail"],
        "osv_dir_not_dir"
    );
    // A file in the directory that the manifest does not list is never
    // read.
    std::fs::remove_file(&dir).unwrap();
    std::fs::rename(&moved, &dir).unwrap();
    private(&dir.join("USN-1-1.json"), b"not json");
    assert_eq!(input_of(&run(&d, NOW).0), "ubuntu-osv");
}

#[test]
fn an_incomplete_manifest_is_not_used() {
    let d = Dir::new("osv-incomplete");
    fetched_osv(&d, &records(), false, INDEX_NEW);
    let (ran, events) = run(&d, NOW);
    assert_eq!(refused_code(&ran), freshness::FETCH_MANIFEST_INCOMPLETE);
    assert_eq!(
        event(&events, event_kind::SOURCE_STALE).unwrap(),
        &json!({"source": "ubuntu-usn", "input": "ubuntu-osv",
                "code": "fetch_manifest_incomplete", "detail": null})
    );
    // The refusal is the OSV input's, and says so.
    assert_eq!(refused(&ran), ("ubuntu-osv", "fetch_manifest_incomplete"));
    assert!(!d.feeds().join("ubuntu-usn.json").exists());
    // With the USN database there, it is used instead.
    fetched_usn(&d);
    let (ran, events) = run(&d, NOW);
    assert_eq!(input_of(&ran), "ubuntu-usn");
    assert_eq!(
        event(&events, event_kind::SOURCE_STALE).unwrap()["code"],
        "fetch_manifest_incomplete"
    );
    assert_eq!(
        std::fs::read(d.feeds().join("ubuntu-usn.json")).unwrap(),
        std::fs::read(plan_fixture("feeds/ubuntu-usn.json")).unwrap()
    );
}

#[test]
fn upstream_old_is_reported_and_prefers_the_usn_input() {
    let d = Dir::new("osv-upstream-old");
    fetched_osv(&d, &records(), true, INDEX_OLD);
    // No USN input: the OSV feed is written all the same.
    let (ran, events) = run(&d, NOW);
    assert_eq!(input_of(&ran), "ubuntu-osv");
    let old = ran.upstream_old.clone().unwrap();
    assert_eq!(old.index_modified, INDEX_OLD);
    assert_eq!((old.age_hours, old.limit_hours), (93, 72));
    assert_eq!(
        event(&events, event_kind::UPSTREAM_OLD).unwrap(),
        &json!({"source": "ubuntu-usn", "input": "ubuntu-osv",
                "index_modified": INDEX_OLD, "age_hours": 93, "limit_hours": 72})
    );
    // With the USN database there, it is used, and the warning stays.
    fetched_usn(&d);
    let (ran, events) = run(&d, NOW);
    assert_eq!(input_of(&ran), "ubuntu-usn");
    assert!(ran.upstream_old.is_some());
    assert!(event(&events, event_kind::UPSTREAM_OLD).is_some());
    // At the limit it is not old.
    fetched_osv(&d, &records(), true, "2026-11-21T04:00:00Z");
    let (ran, events) = run(&d, NOW);
    assert_eq!(ran.upstream_old, None);
    assert!(event(&events, event_kind::UPSTREAM_OLD).is_none());
    assert_eq!(input_of(&ran), "ubuntu-osv");
}

#[test]
fn the_usn_input_is_the_fallback() {
    let d = Dir::new("osv-fallback");
    fetched_usn(&d);
    // No OSV manifest at all: the USN input, nothing said about OSV.
    let (ran, events) = run(&d, NOW);
    assert_eq!(input_of(&ran), "ubuntu-usn");
    assert!(event(&events, event_kind::SOURCE_STALE).is_none());
    // OSV good and fresh: OSV.
    fetched_osv(&d, &records(), true, INDEX_NEW);
    assert_eq!(input_of(&run(&d, NOW).0), "ubuntu-osv");
    // OSV read well but the fetcher does not vouch for it: USN.
    state(&d, Some(secs(FETCHED)), None);
    let (ran, events) = run(&d, NOW);
    assert_eq!(input_of(&ran), "ubuntu-usn");
    assert_eq!(
        event(&events, event_kind::SOURCE_STALE).unwrap(),
        &json!({"source": "ubuntu-usn", "input": "ubuntu-osv",
                "code": "fetch_no_success", "detail": null})
    );
    // ... unless the USN input is refused too: then OSV, shown stale.
    d.put("bad-json.json");
    let (ran, events) = run(&d, NOW);
    assert_eq!(input_of(&ran), "ubuntu-osv");
    assert_eq!(
        event(&events, event_kind::SOURCE_REFUSED).unwrap()["code"],
        "bad_json"
    );
    // Neither usable: the database's code, as before, and its input.
    fetched_osv(&d, &records(), false, INDEX_NEW);
    assert_eq!(refused(&run(&d, NOW).0), ("ubuntu-usn", "bad_json"));
}

#[test]
fn the_usn_db_setting_is_on_or_off() {
    assert_eq!(UsnDb::default(), UsnDb::Off);
    assert_eq!(UsnDb::SETTING, "usn-db");
    assert_eq!(UsnDb::parse("on"), Some(UsnDb::On));
    assert_eq!(UsnDb::parse("off"), Some(UsnDb::Off));
    for bad in [
        "", "On", "OFF", " off", "off ", "0", "1", "no", "false", "of",
    ] {
        assert_eq!(UsnDb::parse(bad), None, "{bad:?}");
    }
    for v in [UsnDb::On, UsnDb::Off] {
        assert_eq!(UsnDb::parse(v.as_str()), Some(v));
    }
}

/// With the USN database off it is never opened, even when a good and
/// fresh copy is there: the feed is read from the OSV input alone,
/// nothing falls back, and a refusal names the OSV input.
#[test]
fn with_the_usn_db_off_only_the_osv_input_is_read() {
    let d = Dir::new("osv-usn-off");
    fetched_usn(&d);
    state(&d, Some(secs(FETCHED)), Some(secs(FETCHED)));
    let off = |d: &Dir| run_with(d, NOW, UsnDb::Off);
    let no_usn_read = |events: &Events| {
        assert!(
            !events
                .iter()
                .any(|(k, v)| *k == event_kind::SOURCE_READ && v.get("input").is_none()),
            "{events:?}"
        );
        assert!(fallback_event(events).is_none());
    };
    // No manifest at all: refused, nothing written, said in the log.
    let (ran, events) = off(&d);
    assert_eq!(refused(&ran), ("ubuntu-osv", "fetch_manifest_missing"));
    assert_eq!(ran.fallback, None);
    assert_eq!(
        events[0],
        (
            event_kind::COLLECT_STARTED,
            json!({"sources": ["ubuntu-usn"], "usn_db": "off", "release": "noble"})
        )
    );
    assert_eq!(
        event(&events, event_kind::SOURCE_STALE).unwrap(),
        &json!({"source": "ubuntu-usn", "input": "ubuntu-osv",
                "code": "fetch_manifest_missing", "detail": null})
    );
    no_usn_read(&events);
    assert!(!d.feeds().join("ubuntu-usn.json").exists());
    // The status shows the code, and the OSV fetch row (no failures),
    // not the USN one (two failures).
    let st = status_after(&d, &ran);
    let e = st.source("ubuntu-usn").unwrap();
    assert_eq!(e.last_result, "fetch_manifest_missing");
    assert_eq!(e.last_success, None);
    assert_eq!(
        (e.fetch_failures, e.fetch_last_failure.as_deref()),
        (Some(0), None)
    );
    assert_eq!(
        (e.osv_upstream_old.as_deref(), e.osv_fallback.as_deref()),
        (None, None)
    );
    // With the setting on, the same files give the USN feed; the event
    // has no usn_db then.
    let (ran, events) = run(&d, NOW);
    assert_eq!(input_of(&ran), "ubuntu-usn");
    assert_eq!(
        events[0].1,
        json!({"sources": ["ubuntu-usn"], "release": "noble"})
    );
    let usn_feed = std::fs::read(d.feeds().join("ubuntu-usn.json")).unwrap();
    // An incomplete manifest: refused with its code, the last feed kept.
    fetched_osv(&d, &records(), false, INDEX_NEW);
    let (ran, events) = off(&d);
    assert_eq!(refused(&ran), ("ubuntu-osv", "fetch_manifest_incomplete"));
    no_usn_read(&events);
    assert_eq!(
        std::fs::read(d.feeds().join("ubuntu-usn.json")).unwrap(),
        usn_feed
    );
    // A file that does not match: the same.
    fetched_osv(&d, &records(), true, INDEX_NEW);
    let file = osv_dir(&d).join("USN-9997-1.json");
    let good = std::fs::read(&file).unwrap();
    private(&file, &good[1..]);
    let (ran, events) = off(&d);
    assert_eq!(refused(&ran), ("ubuntu-osv", "fetch_file_mismatch"));
    no_usn_read(&events);
    assert_eq!(
        std::fs::read(d.feeds().join("ubuntu-usn.json")).unwrap(),
        usn_feed
    );
    private(&file, &good);
    // Good and fresh: the OSV feed.
    let (ran, events) = off(&d);
    assert_eq!(input_of(&ran), "ubuntu-osv");
    no_usn_read(&events);
    assert_eq!(
        feed_records(&d.feeds().join("ubuntu-usn.json")),
        of_release(
            &feed_records(&plan_fixture("feeds/ubuntu-usn.json")),
            "noble"
        )
    );
    // The fetcher does not vouch for it: still OSV (the USN database
    // is not a fallback), shown stale in the status.
    state(&d, Some(secs(FETCHED)), None);
    let (ran, events) = off(&d);
    assert_eq!(input_of(&ran), "ubuntu-osv");
    assert_eq!(ran.fallback, None);
    assert_eq!(
        event(&events, event_kind::SOURCE_STALE).unwrap()["code"],
        "fetch_no_success"
    );
    no_usn_read(&events);
    let st = status_after(&d, &ran);
    let e = st.source("ubuntu-usn").unwrap();
    assert_eq!(e.last_result, "fetch_no_success");
    assert_eq!(e.osv_fallback, None);
    // The index has stopped moving: still OSV, and upstream_old told.
    fetched_osv(&d, &records(), true, INDEX_OLD);
    let (ran, events) = off(&d);
    assert_eq!(input_of(&ran), "ubuntu-osv");
    assert!(ran.upstream_old.is_some());
    assert_eq!(ran.fallback, None);
    assert!(event(&events, event_kind::UPSTREAM_OLD).is_some());
    no_usn_read(&events);
    // A USN database that would be refused is not even opened.
    d.put("bad-json.json");
    let (ran, events) = off(&d);
    assert_eq!(input_of(&ran), "ubuntu-osv");
    assert!(event(&events, event_kind::SOURCE_REFUSED).is_none());
    // An unusable manifest: refused with its code.
    private(&d.input().join(osv::OSV_MANIFEST), b"{");
    let (ran, _) = off(&d);
    assert_eq!(refused(&ran), ("ubuntu-osv", "fetch_manifest_unusable"));
}

#[test]
fn the_status_tells_how_far_the_first_fill_has_got() {
    let d = Dir::new("osv-first-fill");
    // Two of five records the index lists are held, one is gone.
    let mut m = fetched_osv(&d, &records()[..2], false, INDEX_NEW);
    m.index_ids = Some(5);
    m.gone
        .insert("USN-1-1".to_string(), "2026-11-20T06:48:15Z".to_string());
    write_manifest(&d, &m);
    let (ran, _) = run_with(&d, NOW, UsnDb::Off);
    assert_eq!(refused(&ran), ("ubuntu-osv", "fetch_manifest_incomplete"));
    let fill = FirstFill {
        fetched: 3,
        listed: 5,
    };
    assert_eq!(ran.first_fill, Some(fill));
    let st = status_after(&d, &ran);
    let e = st.source("ubuntu-usn").unwrap();
    assert_eq!(e.last_success, None);
    assert_eq!(e.osv_first_fill, Some(fill));
    // The fetcher's own count of what is left wins over counting the
    // manifest's IDs (which may include IDs the index no longer lists).
    m.index_left = Some(1);
    write_manifest(&d, &m);
    let (ran, _) = run_with(&d, NOW, UsnDb::Off);
    assert_eq!(
        ran.first_fill,
        Some(FirstFill {
            fetched: 4,
            listed: 5
        })
    );
    // More left than listed, or left without listed: refused.
    let mut bad = m.clone();
    bad.index_left = Some(6);
    assert_eq!(bad.check(), Err("manifest_bad_entry"));
    bad.index_ids = None;
    bad.index_left = Some(0);
    assert_eq!(bad.check(), Err("manifest_bad_entry"));
    // An index count over the manifest's limit: refused.
    bad.index_left = None;
    bad.index_ids = Some(pezated_collect::fetch_files::MAX_MANIFEST_FILES as u64 + 1);
    assert_eq!(bad.check(), Err("manifest_too_many"));
    m.index_left = None;
    // A manifest from a fetcher that did not count the index: no
    // progress, as before.
    m.index_ids = None;
    write_manifest(&d, &m);
    let (ran, _) = run_with(&d, NOW, UsnDb::Off);
    assert_eq!(ran.first_fill, None);
    assert_eq!(status_after(&d, &ran).sources[0].osv_first_fill, None);
    // Once a feed has been written, an incomplete manifest is not a first
    // fill any more: the feed in use is a whole one.
    fetched_osv(&d, &records(), true, INDEX_NEW);
    let (ran, _) = run_with(&d, NOW, UsnDb::Off);
    assert_eq!(input_of(&ran), "ubuntu-osv");
    status_after(&d, &ran);
    let mut m = fetched_osv(&d, &records(), false, INDEX_NEW);
    m.index_ids = Some(9);
    write_manifest(&d, &m);
    let (ran, _) = run_with(&d, NOW, UsnDb::Off);
    assert!(ran.first_fill.is_some());
    let st = status_after(&d, &ran);
    assert!(st.sources[0].last_success.is_some());
    assert_eq!(st.sources[0].osv_first_fill, None);
}

/// The binary on `d` at [`NOW`], with the default `usn-db` (off: the
/// host runs on the OSV input alone).
fn collect_bin(d: &Dir) -> std::process::Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_pezated-collect"))
        .env_clear()
        .arg("--input-dir")
        .arg(d.input())
        .arg("--feed-dir")
        .arg(d.feeds())
        .arg("--status-dir")
        .arg(d.status())
        .arg("--fetch-state-dir")
        .arg(d.fetch())
        .arg("--audit-log")
        .arg(d.0.join("audit.jsonl"))
        .arg("--audit-genesis")
        .arg(d.0.join("genesis"))
        .arg("--os-release-root")
        .arg(common::noble_root(&d.0))
        .arg("--os-release-owner")
        .arg(me().to_string())
        .arg("--distro-info-dir")
        .arg(fixture("distro-info"))
        .args(["--now", NOW])
        .output()
        .unwrap()
}

/// While the first fill goes on and nothing else is wrong, the binary
/// exits with `EXIT_FIRST_FILL` (4), which the unit counts as a success;
/// a real refusal keeps 2, and so does an incomplete manifest once a feed
/// has been written (no first fill any more).
#[test]
fn a_first_fill_run_has_its_own_exit_status() {
    assert_eq!(EXIT_FIRST_FILL, 4);
    let d = Dir::new("osv-first-fill-exit");
    // No manifest at all: a refusal, 2.
    state(&d, Some(secs(FETCHED)), None);
    let out = collect_bin(&d);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    // The fill goes on.
    let mut m = fetched_osv(&d, &records()[..2], false, INDEX_NEW);
    m.index_ids = Some(5);
    write_manifest(&d, &m);
    let out = collect_bin(&d);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(i32::from(EXIT_FIRST_FILL)), "{err}");
    assert!(err.contains("refused: fetch_manifest_incomplete"), "{err}");
    // The same fill with no status file written (its directory gone):
    // nothing says it is a first fill, so 2, not 4. A status directory
    // that is a file cannot be written: 1.
    std::fs::remove_dir_all(d.status()).unwrap();
    let out = collect_bin(&d);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    std::fs::write(d.status(), b"").unwrap();
    let out = collect_bin(&d);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    std::fs::remove_file(d.status()).unwrap();
    std::fs::create_dir(d.status()).unwrap();
    let out = collect_bin(&d);
    assert_eq!(
        out.status.code(),
        Some(i32::from(EXIT_FIRST_FILL)),
        "{out:?}"
    );
    // A complete manifest with a record that does not match it: a real
    // refusal, 2.
    fetched_osv(&d, &records(), true, INDEX_NEW);
    private(&osv_dir(&d).join(format!("{}.json", records()[0].0)), b"{}");
    let out = collect_bin(&d);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(!err.contains("fetch_manifest_incomplete"), "{err}");
    // Whole: the feed is written, 0. Then an incomplete manifest again is
    // not a first fill: 2.
    fetched_osv(&d, &records(), true, INDEX_NEW);
    assert_eq!(collect_bin(&d).status.code(), Some(0));
    let mut m = fetched_osv(&d, &records(), false, INDEX_NEW);
    m.index_ids = Some(9);
    write_manifest(&d, &m);
    assert_eq!(collect_bin(&d).status.code(), Some(2));
}

/// `exit_status` keeps every status but a 2 whose only refusals are
/// sources in their first fill.
#[test]
fn exit_status_is_four_only_for_a_first_fill() {
    let d = Dir::new("osv-exit-status");
    let mut m = fetched_osv(&d, &records()[..2], false, INDEX_NEW);
    m.index_ids = Some(5);
    write_manifest(&d, &m);
    let (ran, _) = run_with(&d, NOW, UsnDb::Off);
    let mut st = status_after(&d, &ran);
    let fill = st.sources[0].osv_first_fill;
    assert!(fill.is_some());
    st.sources[0].osv_first_fill = None;
    let src = st.sources[0].source.clone();
    let refused = |code: &'static str| Outcome::Refused {
        source: "ubuntu-usn",
        input: "ubuntu-osv",
        code,
    };
    assert_eq!(src, "ubuntu-usn");
    let incomplete = [refused(freshness::FETCH_MANIFEST_INCOMPLETE)];
    // Not marked in the status file: 2.
    assert_eq!(exit_status(2, &incomplete, Some(&st)), 2);
    st.sources[0].osv_first_fill = fill;
    assert_eq!(exit_status(2, &incomplete, Some(&st)), EXIT_FIRST_FILL);
    // No status file written: 2.
    assert_eq!(exit_status(2, &incomplete, None), 2);
    // Another code: 2. A 1 or a 0 stays.
    assert_eq!(
        exit_status(2, &[refused("osv_release_empty")], Some(&st)),
        2
    );
    // The fill and a refusal of another kind at once, in either order:
    // 2. So is the fill beside a refusal of a source the status file does
    // not mark.
    let other = refused("osv_release_empty");
    let fill = refused(freshness::FETCH_MANIFEST_INCOMPLETE);
    assert_eq!(exit_status(2, &[fill.clone(), other.clone()], Some(&st)), 2);
    assert_eq!(exit_status(2, &[other, fill.clone()], Some(&st)), 2);
    let unmarked = Outcome::Refused {
        source: "not-a-source",
        input: "not-a-source",
        code: freshness::FETCH_MANIFEST_INCOMPLETE,
    };
    assert_eq!(exit_status(2, &[fill, unmarked], Some(&st)), 2);
    assert_eq!(exit_status(1, &incomplete, Some(&st)), 1);
    assert_eq!(exit_status(0, &[], Some(&st)), 0);
    let failed = Outcome::Failed {
        source: "ubuntu-usn",
        code: "write_failed",
    };
    assert_eq!(exit_status(2, &[failed], Some(&st)), 2);
}

/// The status file written after `ran`, with what it found of OSV.
fn status_after(d: &Dir, ran: &Ran) -> CollectStatus {
    let (status, input, fetch) = (d.status(), d.input(), d.fetch());
    run_status_osv(
        &StatusDirs {
            status: &status,
            input: &input,
            fetch_state: &fetch,
        },
        me(),
        NOW,
        &ran.outcomes,
        &ran.osv_note(),
        None,
        &mut |_, _| Ok(()),
    )
    .unwrap()
    .unwrap()
}

/// The two OSV keys of the status entry of `ubuntu-usn`, as written and
/// read back.
fn osv_keys(d: &Dir, ran: &Ran) -> (Option<String>, Option<String>) {
    let st = status_after(d, ran);
    let bytes = std::fs::read(d.status().join("collect-status.json")).unwrap();
    assert_eq!(CollectStatus::parse(&bytes).unwrap(), st);
    let e = st.source("ubuntu-usn").unwrap();
    (e.osv_upstream_old.clone(), e.osv_fallback.clone())
}

fn fallback_event(events: &Events) -> Option<&Value> {
    event(events, event_kind::OSV_FALLBACK_TO_USN)
}

fn fell_back(reason: &str) -> Value {
    json!({"source": "ubuntu-usn", "input": "ubuntu-osv", "used": "ubuntu-usn",
           "reason": reason})
}

/// A fallback from OSV to the USN database is logged and reaches the
/// status file with its reason, and so does an index that stopped
/// moving; neither when there is no OSV manifest, and neither is
/// carried to the next run.
#[test]
fn the_fallback_and_upstream_old_reach_the_status() {
    let d = Dir::new("osv-fallback-status");
    fetched_usn(&d);
    // No OSV manifest at all: nothing.
    let (ran, events) = run(&d, NOW);
    assert_eq!(input_of(&ran), "ubuntu-usn");
    assert_eq!(ran.fallback, None);
    assert!(fallback_event(&events).is_none());
    assert_eq!(osv_keys(&d, &ran), (None, None));
    let text = std::fs::read_to_string(d.status().join("collect-status.json")).unwrap();
    assert!(!text.contains("osv_"), "{text}");
    // OSV used: nothing.
    fetched_osv(&d, &records(), true, INDEX_NEW);
    let (ran, events) = run(&d, NOW);
    assert_eq!(input_of(&ran), "ubuntu-osv");
    assert_eq!(ran.fallback, None);
    assert!(fallback_event(&events).is_none());
    assert_eq!(osv_keys(&d, &ran), (None, None));
    // Not vouched for by the fetcher: USN, with the code.
    state(&d, Some(secs(FETCHED)), None);
    let (ran, events) = run(&d, NOW);
    assert_eq!(input_of(&ran), "ubuntu-usn");
    assert_eq!(ran.fallback, Some("fetch_no_success"));
    assert_eq!(
        fallback_event(&events),
        Some(&fell_back("fetch_no_success"))
    );
    // Logged after the database was read, before its feed is written.
    let at = |k: &str| events.iter().position(|(e, _)| *e == k).unwrap();
    assert!(at(event_kind::SOURCE_READ) < at(event_kind::OSV_FALLBACK_TO_USN));
    assert!(at(event_kind::OSV_FALLBACK_TO_USN) < at(event_kind::FEED_WRITTEN));
    assert_eq!(osv_keys(&d, &ran), (None, Some("fetch_no_success".into())));
    // An incomplete manifest.
    fetched_osv(&d, &records(), false, INDEX_NEW);
    let (ran, events) = run(&d, NOW);
    assert_eq!(
        fallback_event(&events),
        Some(&fell_back("fetch_manifest_incomplete"))
    );
    assert_eq!(
        osv_keys(&d, &ran),
        (None, Some("fetch_manifest_incomplete".into()))
    );
    // A file that does not match.
    fetched_osv(&d, &records(), true, INDEX_NEW);
    private(&osv_dir(&d).join("USN-9997-1.json"), b"{}");
    let (ran, events) = run(&d, NOW);
    assert_eq!(
        fallback_event(&events),
        Some(&fell_back("fetch_file_mismatch"))
    );
    assert_eq!(
        osv_keys(&d, &ran),
        (None, Some("fetch_file_mismatch".into()))
    );
    // A good input whose index stopped moving: USN, and the time (in
    // whole seconds).
    fetched_osv(&d, &records(), true, "2026-11-20T06:48:15.5Z");
    let (ran, events) = run(&d, NOW);
    assert_eq!(input_of(&ran), "ubuntu-usn");
    assert_eq!(fallback_event(&events), Some(&fell_back("upstream_old")));
    assert_eq!(
        osv_keys(&d, &ran),
        (
            Some("2026-11-20T06:48:15Z".into()),
            Some("upstream_old".into())
        )
    );
    // The next run, OSV used: neither is carried.
    fetched_osv(&d, &records(), true, INDEX_NEW);
    let (ran, _) = run(&d, NOW);
    assert_eq!(input_of(&ran), "ubuntu-osv");
    assert_eq!(osv_keys(&d, &ran), (None, None));
    // No USN database: OSV is used though it stopped; the time only.
    std::fs::remove_file(d.input().join("ubuntu-usn.json")).unwrap();
    fetched_osv(&d, &records(), true, INDEX_OLD);
    let (ran, events) = run(&d, NOW);
    assert_eq!(input_of(&ran), "ubuntu-osv");
    assert_eq!(ran.fallback, None);
    assert!(fallback_event(&events).is_none());
    assert_eq!(osv_keys(&d, &ran), (Some(INDEX_OLD.into()), None));
    // Neither usable: no fallback.
    fetched_osv(&d, &records(), false, INDEX_NEW);
    let (ran, events) = run(&d, NOW);
    assert_eq!(refused_code(&ran), "fetch_manifest_incomplete");
    assert_eq!(ran.fallback, None);
    assert!(fallback_event(&events).is_none());
    assert_eq!(osv_keys(&d, &ran), (None, None));
    // The status without the OSV note (as before) has neither.
    d.put("ubuntu-usn.json");
    let (ran, _) = run(&d, NOW);
    assert_eq!(ran.fallback, Some("fetch_manifest_incomplete"));
    let (status, input, fetch) = (d.status(), d.input(), d.fetch());
    let st = run_status(
        &StatusDirs {
            status: &status,
            input: &input,
            fetch_state: &fetch,
        },
        me(),
        NOW,
        &ran.outcomes,
        None,
        &mut |_, _| Ok(()),
    )
    .unwrap()
    .unwrap();
    assert_eq!(st.sources[0].osv_fallback, None);
}

/// Every reason the collector can give is one the status file accepts.
#[test]
fn every_fallback_reason_is_a_status_reason() {
    assert_eq!(OSV_FEED, pezate_plan_model::feed::UBUNTU_USN);
    for c in freshness::ALL {
        assert!(OSV_FALLBACK_REASONS.contains(c), "{c}");
    }
    for c in ["osv_too_large", "osv_too_many_bad", "upstream_old"] {
        assert!(OSV_FALLBACK_REASONS.contains(&c), "{c}");
    }
}

#[test]
fn a_few_bad_records_are_skipped_and_counted() {
    let d = Dir::new("osv-bad");
    let template =
        String::from_utf8(std::fs::read(fixture("ubuntu-osv/USN-9997-1.json")).unwrap()).unwrap();
    let mut recs: Vec<(String, Vec<u8>)> = (1..=100)
        .map(|n| {
            let id = format!("USN-{n}-1");
            (id.clone(), template.replace("USN-9997-1", &id).into_bytes())
        })
        .collect();
    // One with an unknown key: 1 in 100 is allowed.
    recs[4].1 = template
        .replace("USN-9997-1", "USN-5-1")
        .replacen('{', "{\"x\":1,", 1)
        .into_bytes();
    fetched_osv(&d, &recs, true, INDEX_NEW);
    let (ran, events) = run(&d, NOW);
    assert_eq!(input_of(&ran), "ubuntu-osv");
    let read = event(&events, event_kind::SOURCE_READ).unwrap();
    assert_eq!(read["skipped_bad"], 1);
    assert_eq!(read["bad"], json!([["USN-5-1", "unknown_key"]]));
    assert_eq!(read["records"], 99);
    // Two in 100 is more than 1%.
    recs[6].1 = b"[]".to_vec();
    fetched_osv(&d, &recs, true, INDEX_NEW);
    let (ran, events) = run(&d, NOW);
    assert_eq!(refused_code(&ran), "osv_too_many_bad");
    assert_eq!(
        event(&events, event_kind::SOURCE_REFUSED).unwrap()["bad"],
        json!([["USN-5-1", "unknown_key"], ["USN-7-1", "bad_type"]])
    );
    assert!(osv::too_many_bad(21, 100_000) && !osv::too_many_bad(20, 100_000));
}

fn parse(id: &str, v: Value) -> Result<osv::Parsed, &'static str> {
    osv::parse_record(id, &serde_json::to_vec(&v).unwrap(), "noble")
}

fn base() -> Value {
    serde_json::from_slice(&std::fs::read(fixture("ubuntu-osv/USN-9999-1.json")).unwrap()).unwrap()
}

#[test]
fn one_record_is_read_strictly() {
    let osv::Parsed::Notice {
        notice, pro, other, ..
    } = parse("USN-9999-1", base()).unwrap()
    else {
        panic!("withdrawn");
    };
    assert_eq!((pro, other), (0, 1));
    assert_eq!(notice.published, "2026-11-02");
    assert_eq!(notice.cves, ["CVE-2026-19001", "CVE-2026-19002"]);
    // Only the host's release is kept, though the record names two.
    assert_eq!(notice.releases.keys().collect::<Vec<_>>(), ["noble"]);
    let bytes = serde_json::to_vec(&base()).unwrap();
    let keys = |host| match osv::parse_record("USN-9999-1", &bytes, host).unwrap() {
        osv::Parsed::Notice { notice, .. } => notice.releases.into_keys().collect::<Vec<_>>(),
        other => panic!("{other:?}"),
    };
    assert_eq!(keys("jammy"), ["jammy"]);
    assert!(keys("focal").is_empty());
    type Change = fn(&mut Value);
    let bad: Vec<(Change, &str)> = vec![
        (|v| v["id"] = json!("USN-1-1"), "id_mismatch"),
        (|v| v["x"] = json!(1), "unknown_key"),
        (|v| v["published"] = json!("2026-11-02"), "bad_time"),
        (
            |v| {
                v.as_object_mut().unwrap().remove("published");
            },
            "missing_published",
        ),
        (|v| v["upstream"] = json!("CVE-2026-1"), "bad_type"),
        (|v| v["summary"] = json!(1), "bad_type"),
        (|v| v["affected"][0]["x"] = json!(1), "unknown_key"),
        (
            |v| v["affected"][0]["package"]["name"] = json!("Bad Name"),
            "bad_package",
        ),
        (
            |v| {
                v["affected"][0]["ecosystem_specific"]["binaries"][0]["binary_version"] =
                    json!("not a version!")
            },
            "bad_version",
        ),
        (
            |v| v["affected"][0]["ranges"][0]["events"][1] = json!({"fixed": "1:"}),
            "bad_version",
        ),
        (
            |v| {
                v["affected"][0]["ranges"][0]["events"][1] =
                    json!({"fixed": "1.0", "introduced": "0"})
            },
            "bad_event",
        ),
        (
            |v| {
                let b = json!({"binary_name": "libssl3", "binary_version": "3.0.15-1ubuntu0.2"});
                v["affected"][1]["ecosystem_specific"]["binaries"]
                    .as_array_mut()
                    .unwrap()
                    .push(b);
            },
            "conflicting_version",
        ),
    ];
    for (f, code) in bad {
        let mut v = base();
        f(&mut v);
        assert_eq!(parse("USN-9999-1", v), Err(code));
    }
    // Not an ID of the one form, even if the record says so.
    let mut v = base();
    v["id"] = json!("LSN-0001-1");
    assert_eq!(parse("LSN-0001-1", v), Err("bad_id"));
    // Structure: JSON, repeated keys, depth.
    assert_eq!(
        osv::parse_record("USN-9999-1", b"{", "noble"),
        Err("bad_json")
    );
    assert_eq!(
        osv::parse_record(
            "USN-9999-1",
            b"{\"id\":\"USN-9999-1\",\"id\":\"USN-9999-1\"}",
            "noble"
        ),
        Err("duplicate_key")
    );
    // `details` is dropped: depth 12 is read (and is not a string), 13
    // is too deep.
    let deep = |n| format!("{{\"details\":{}1{}}}", "[".repeat(n), "]".repeat(n));
    assert_eq!(
        osv::parse_record("USN-9999-1", deep(11).as_bytes(), "noble"),
        Err("bad_type")
    );
    assert_eq!(
        osv::parse_record("USN-9999-1", deep(12).as_bytes(), "noble"),
        Err("too_deep")
    );
    // Withdrawn, and Pro only.
    let mut v = base();
    v["withdrawn"] = json!("2026-11-21T00:00:00Z");
    assert_eq!(parse("USN-9999-1", v), Ok(osv::Parsed::Withdrawn));
    let mut v = base();
    for a in v["affected"].as_array_mut().unwrap() {
        a["package"]["ecosystem"] = json!("Ubuntu:Pro:16.04:LTS");
    }
    let osv::Parsed::Notice {
        notice, pro, other, ..
    } = parse("USN-9999-1", v).unwrap()
    else {
        panic!("withdrawn");
    };
    assert_eq!((pro, other, notice.releases.len()), (3, 0, 0));
    assert_eq!(osv::release_of("Ubuntu:24.04:LTS"), Some("noble"));
    assert_eq!(osv::release_of("Ubuntu:Pro:24.04:LTS"), None);
}

/// The fixture record `id` with `n` more CVEs in `upstream`.
fn with_cves(id: &str, n: usize) -> Vec<u8> {
    let mut v: Value =
        serde_json::from_slice(&std::fs::read(fixture(&format!("ubuntu-osv/{id}.json"))).unwrap())
            .unwrap();
    v["upstream"] = (0..n)
        .map(|c| json!(format!("CVE-2026-{}", 300_000 + c)))
        .collect();
    serde_json::to_vec(&v).unwrap()
}

#[test]
fn a_record_with_too_many_cves_is_skipped_not_bad() {
    // 1024 CVEs are accepted, 1025 skip the record.
    let parsed = osv::parse_record("USN-9997-1", &with_cves("USN-9997-1", 1023), "noble").unwrap();
    match parsed {
        osv::Parsed::Notice { notice, .. } => assert_eq!(notice.cves.len(), 1024),
        p => panic!("{p:?}"),
    }
    assert_eq!(
        osv::parse_record("USN-9997-1", &with_cves("USN-9997-1", 1024), "noble").unwrap(),
        osv::Parsed::TooManyCves {
            cves: 1025,
            kernel: false
        }
    );
    // The same record for the package `linux` is a kernel notice.
    let mut v: serde_json::Value = serde_json::from_slice(&with_cves("USN-9997-1", 1024)).unwrap();
    v["affected"][0]["package"]["name"] = json!("linux");
    assert_eq!(
        osv::parse_record("USN-9997-1", &serde_json::to_vec(&v).unwrap(), "noble").unwrap(),
        osv::Parsed::TooManyCves {
            cves: 1025,
            kernel: true
        }
    );
    // A run: the record alone is left out, the source is used.
    let d = Dir::new("osv-too-many-cves");
    let recs: Vec<(String, Vec<u8>)> = records()
        .into_iter()
        .map(|(id, b)| {
            let b = if id == "USN-9997-1" {
                with_cves(&id, 1024)
            } else {
                b
            };
            (id, b)
        })
        .collect();
    fetched_osv(&d, &recs, true, INDEX_NEW);
    let (ran, events) = run(&d, NOW);
    assert_eq!(input_of(&ran), "ubuntu-osv");
    let read = event(&events, event_kind::SOURCE_READ).unwrap();
    assert_eq!(read["skipped_bad"], 0);
    assert_eq!(read["records"], 5);
    assert_eq!(
        event(&events, event_kind::NOTICES_SKIPPED).unwrap(),
        &json!({"source": "ubuntu-usn", "input": "ubuntu-osv", "code": "too_many_cves",
                "count": 1, "kernel": 0, "max_cves": 1024,
                "notices": [{"id": "USN-9997-1", "cves": 1025}]})
    );
    let recs = feed_records(&d.feeds().join("ubuntu-usn.json"));
    assert!(recs
        .as_array()
        .unwrap()
        .iter()
        .all(|r| r["id"] != "USN-9997-1"));
    let st = status_after(&d, &ran);
    let li = st.sources[0].last_import.as_ref().unwrap();
    assert_eq!(
        (li.at.as_str(), li.skipped, li.skipped_code.as_deref()),
        (NOW, 1, Some("too_many_cves"))
    );
}

/// `n + 1` objects, one in the other.
fn nested(n: usize) -> Value {
    (0..n).fold(json!({}), |inner, _| json!({ "a": inner }))
}

/// The depth of the deepest object or array in `v`, the top level being 1.
fn depth(v: &Value) -> usize {
    match v {
        Value::Array(a) => 1 + a.iter().map(depth).max().unwrap_or(0),
        Value::Object(m) => 1 + m.values().map(depth).max().unwrap_or(0),
        _ => 0,
    }
}

fn is_notice(r: Result<osv::Parsed, &'static str>) -> bool {
    matches!(r, Ok(osv::Parsed::Notice { .. }))
}

#[test]
fn dropped_parts_are_read_without_the_kept_limits() {
    assert_eq!(osv::DISCARD.max_depth(), 12);
    assert_eq!(osv::DISCARD.max_string(), 1024 * 1024);
    assert_eq!(
        (osv::LIMITS.max_depth, osv::LIMITS.max_string),
        (8, 64 * 1024)
    );
    // The real shape: `affected[].database_specific.cves_map.cves[]
    // .severity[]` reaches depth 9 (top 1, affected 2, entry 3,
    // database_specific 4, cves_map 5, cves 6, entry 7, severity 8,
    // entry 9).
    let mut v = base();
    v["affected"][1]["database_specific"] = json!({
        "cves_map": {"cves": [{"id": "CVE-2026-19001",
                               "severity": [{"source": "x", "type": "x", "score": "x"}]}],
                     "ecosystem": "x"},
        "binaries": [{"binary_name": "x", "binary_version": "x"}]
    });
    assert_eq!(depth(&v), 9);
    let Ok(osv::Parsed::Notice { notice, .. }) = parse("USN-9999-1", v.clone()) else {
        panic!("refused");
    };
    // What was dropped changes nothing that is kept.
    let Ok(osv::Parsed::Notice { notice: plain, .. }) = parse("USN-9999-1", base()) else {
        panic!("refused");
    };
    assert_eq!(notice, plain);
    // The same depth 9 in a kept part is refused; 8 is read.
    let mut kept = base();
    kept["affected"][1]["ecosystem_specific"]["binaries"][0]["x"] = json!([[{}]]);
    assert_eq!(depth(&kept), 9);
    assert_eq!(parse("USN-9999-1", kept), Err("too_deep"));
    let mut kept = base();
    kept["affected"][1]["ecosystem_specific"]["binaries"][0]["x"] = json!([[1]]);
    assert!(is_notice(parse("USN-9999-1", kept)));
    let mut kept = base();
    kept["affected"][1]["ranges"][0]["events"][0] = json!({"introduced": [[1]]});
    assert_eq!(parse("USN-9999-1", kept), Err("too_deep"));
    // Inside a dropped part, depth is counted from the top level: 12 is
    // read, 13 is too deep (database_specific is at 4).
    for (at, n) in [
        (&["affected", "0", "database_specific"][..], 8),
        (
            &["affected", "0", "ranges", "0", "database_specific"][..],
            6,
        ),
        (&["affected", "0", "ecosystem_specific", "future"][..], 7),
        (&["database_specific"][..], 10),
    ] {
        for (extra, ok) in [(0, true), (1, false)] {
            let mut v = base();
            let mut slot = &mut v;
            for k in at {
                slot = match k.parse::<usize>() {
                    Ok(i) => &mut slot[i],
                    Err(_) => &mut slot[*k],
                };
            }
            *slot = nested(n + extra);
            assert_eq!(depth(&v), 12 + extra, "{at:?}");
            let got = parse("USN-9999-1", v);
            if ok {
                assert!(is_notice(got), "{at:?}");
            } else {
                assert_eq!(got, Err("too_deep"), "{at:?}");
            }
        }
    }
    // Strings: the kept part keeps 64 KiB; dropped parts allow 1 MiB.
    let mut v = base();
    v["details"] = json!("d".repeat(100 * 1024));
    assert!(is_notice(parse("USN-9999-1", v)));
    let mut v = base();
    v["details"] = json!("d".repeat(1024 * 1024));
    v["affected"][0]["database_specific"] = json!({"note": "n".repeat(1024 * 1024)});
    assert!(is_notice(parse("USN-9999-1", v)));
    let mut v = base();
    v["summary"] = json!("s".repeat(2 * 1024 * 1024));
    assert_eq!(parse("USN-9999-1", v), Err("string_too_long"));
    let mut v = base();
    v["affected"][0]["versions"] = json!(["v".repeat(1024 * 1024 + 1)]);
    assert_eq!(parse("USN-9999-1", v), Err("string_too_long"));
    let mut v = base();
    v["affected"][0]["package"]["purl"] = json!("p".repeat(64 * 1024 + 1));
    assert_eq!(parse("USN-9999-1", v), Err("string_too_long"));
    // The type of a dropped part is still checked.
    type Change = fn(&mut Value);
    let bad: Vec<Change> = vec![
        |v| v["details"] = json!([]),
        |v| v["references"] = json!({}),
        |v| v["database_specific"] = json!([]),
        |v| v["affected"][0]["database_specific"] = json!("x"),
        |v| v["affected"][0]["versions"] = json!({}),
        |v| v["affected"][0]["severity"] = json!(1),
        |v| v["affected"][0]["ranges"][0]["database_specific"] = json!([]),
    ];
    for f in bad {
        let mut v = base();
        f(&mut v);
        assert_eq!(parse("USN-9999-1", v), Err("bad_type"));
    }
    // A repeated key in a dropped part is refused, as anywhere.
    let mut v = base();
    v["affected"][0]["database_specific"] = json!({"q": 1});
    let text = String::from_utf8(serde_json::to_vec(&v).unwrap()).unwrap();
    let twice = text.replacen(r#""q":1"#, r#""q":1,"q":2"#, 1);
    assert_eq!(
        osv::parse_record("USN-9999-1", twice.as_bytes(), "noble"),
        Err("duplicate_key")
    );
    let twice = text.replacen(
        r#""database_specific":"#,
        r#""versions":[],"database_specific":"#,
        1,
    );
    assert_eq!(
        osv::parse_record("USN-9999-1", twice.as_bytes(), "noble"),
        Err("duplicate_key")
    );
}

#[test]
fn unknown_keys_behave_as_before() {
    type Change = fn(&mut Value);
    // Refused where the record's form is fixed.
    let bad: Vec<Change> = vec![
        |v| v["x"] = json!(1),
        |v| v["affected"][0]["x"] = json!(1),
        |v| v["affected"][0]["package"]["x"] = json!(1),
        |v| v["affected"][0]["ranges"][0]["x"] = json!(1),
        |v| v["affected"][0]["ranges"][0]["events"][0]["x"] = json!("1"),
    ];
    for f in bad {
        let mut v = base();
        f(&mut v);
        assert_eq!(parse("USN-9999-1", v), Err("unknown_key"));
    }
    // Not looked at inside the dropped parts and `ecosystem_specific`
    // (but `binaries`), which are still read.
    let good: Vec<Change> = vec![
        |v| v["database_specific"] = json!({"anything": [{"x": 1}]}),
        |v| v["affected"][0]["database_specific"] = json!({"anything": 1}),
        |v| v["affected"][0]["ecosystem_specific"]["future"] = json!({"x": [1]}),
        |v| v["affected"][0]["ranges"][0]["database_specific"] = json!({"x": 1}),
    ];
    let Ok(osv::Parsed::Notice { notice: plain, .. }) = parse("USN-9999-1", base()) else {
        panic!("refused");
    };
    for f in good {
        let mut v = base();
        f(&mut v);
        let Ok(osv::Parsed::Notice { notice, .. }) = parse("USN-9999-1", v) else {
            panic!("refused");
        };
        assert_eq!(notice, plain);
    }
}

/// Write `bytes` as the manifest, with a record naming them.
fn write_manifest_bytes(d: &Dir, url: &str, bytes: &[u8]) {
    private(&d.input().join(osv::OSV_MANIFEST), bytes);
    let rec = Record {
        schema: "pezate-fetch-record/1".to_string(),
        source: "ubuntu-osv".to_string(),
        url: url.to_string(),
        file: osv::OSV_MANIFEST.to_string(),
        fetched: FETCHED.to_string(),
        bytes: bytes.len() as u64,
        sha256: pezate_plan_model::hash_bytes(bytes),
    };
    private(&d.input().join(osv::OSV_RECORD), &rec.encode().unwrap());
}

#[test]
fn records_over_the_cap_are_reported_not_refused() {
    let d = Dir::new("osv-oversized");
    // USN-9997-1 was never fetched (over the cap); USN-9998-1 grew over
    // the cap after it was fetched, so its older copy is kept and used;
    // USN-9996-1 names too many CVEs.
    let recs: Vec<(String, Vec<u8>)> = records()
        .into_iter()
        .filter(|(id, _)| id != "USN-9997-1")
        .map(|(id, b)| {
            let b = if id == "USN-9996-1" {
                with_cves(&id, 2000)
            } else {
                b
            };
            (id, b)
        })
        .collect();
    let mut m = fetched_osv(&d, &recs, true, INDEX_NEW);
    m.oversized
        .insert("USN-9997-1".to_string(), "2026-11-21T00:00:00Z".to_string());
    m.oversized
        .insert("USN-9998-1".to_string(), "2026-11-22T00:00:00Z".to_string());
    write_manifest(&d, &m);
    let (ran, events) = run(&d, NOW);
    assert_eq!(input_of(&ran), "ubuntu-osv");
    let read = event(&events, event_kind::SOURCE_READ).unwrap();
    assert_eq!(read["skipped_too_large"], 2);
    assert_eq!(read["skipped_bad"], 0);
    let skipped: Vec<&Value> = events
        .iter()
        .filter(|(k, _)| *k == event_kind::NOTICES_SKIPPED)
        .map(|(_, v)| v)
        .collect();
    assert_eq!(skipped.len(), 2);
    assert_eq!(skipped[0]["code"], "too_many_cves");
    assert_eq!(
        skipped[1],
        &json!({"source": "ubuntu-usn", "input": "ubuntu-osv", "code": "record_too_large",
                "count": 2, "kept_old": 1, "max_bytes": 8 * 1024 * 1024,
                "notices": [{"id": "USN-9997-1", "kept_old": false},
                            {"id": "USN-9998-1", "kept_old": true}]})
    );
    // The older copy is in the feed; the one never fetched is not.
    let recs = feed_records(&d.feeds().join("ubuntu-usn.json"));
    let ids: Vec<&str> = recs
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    assert!(ids.contains(&"USN-9998-1"));
    assert!(!ids.contains(&"USN-9997-1") && !ids.contains(&"USN-9996-1"));
    // The journal line.
    let [Outcome::Written { too_large, .. }] = &ran.outcomes[..] else {
        panic!("{:?}", ran.outcomes);
    };
    let line = too_large.journal_text().unwrap();
    assert!(line.starts_with("2 notice(s) skipped: record_too_large (over 8388608 bytes"));
    assert!(line.contains("kernel fixes may be missing"));
    assert!(line.ends_with(": USN-9997-1, USN-9998-1 (older copy used)"));
    assert_eq!(osv::TooLarge::default().journal_text(), None);
    // The status: every skipped notice, under the code that warns first.
    let st = status_after(&d, &ran);
    let li = st.sources[0].last_import.as_ref().unwrap();
    assert_eq!(
        (li.at.as_str(), li.skipped, li.skipped_code.as_deref()),
        (NOW, 3, Some("record_too_large"))
    );
    // Every run says so again while they stay oversized.
    let (ran, events) = run(&d, "2026-11-24T05:00:00Z");
    assert_eq!(input_of(&ran), "ubuntu-osv");
    assert!(events
        .iter()
        .any(|(k, v)| *k == event_kind::NOTICES_SKIPPED && v["code"] == "record_too_large"));
}

#[test]
fn a_manifest_of_the_first_schema_is_read() {
    let d = Dir::new("osv-manifest-v1");
    let m = fetched_osv(&d, &records(), true, INDEX_NEW);
    let text = String::from_utf8(m.encode().unwrap()).unwrap();
    let v1 = text
        .replacen("pezate-fetch-manifest/2", "pezate-fetch-manifest/1", 1)
        .replacen(",\"oversized\":{}", "", 1);
    assert_ne!(v1, text);
    write_manifest_bytes(&d, &m.index_url, v1.as_bytes());
    let (back, _) = read_manifest(&d.input(), osv::OSV_MANIFEST, me())
        .unwrap()
        .unwrap();
    assert_eq!(back.schema, "pezate-fetch-manifest/1");
    assert!(back.oversized.is_empty());
    let (ran, events) = run(&d, NOW);
    assert_eq!(input_of(&ran), "ubuntu-osv");
    assert_eq!(
        event(&events, event_kind::SOURCE_READ).unwrap()["skipped_too_large"],
        0
    );
    assert!(!events
        .iter()
        .any(|(k, v)| *k == event_kind::NOTICES_SKIPPED && v["code"] == "record_too_large"));
}

/// A fixed-seed xorshift generator, so every run is the same.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// Every code [`osv::parse_record`] may give, but the `missing_<key>`
/// ones (checked by prefix).
const RECORD_CODES: &[&str] = &[
    "too_large",
    "not_utf8",
    "bad_json",
    "value_too_large",
    "too_deep",
    "duplicate_key",
    "string_too_long",
    "too_many_items",
    "bad_type",
    "unknown_key",
    "bad_id",
    "id_mismatch",
    "bad_time",
    "too_many_affected",
    "too_many_binaries",
    "bad_package",
    "bad_version",
    "bad_event",
    "conflicting_version",
];

fn known_end(r: &Result<osv::Parsed, &'static str>) -> bool {
    match r {
        Ok(_) => true,
        Err(c) => RECORD_CODES.contains(c) || c.starts_with("missing_"),
    }
}

/// A record of the real shape with large dropped parts of many small
/// containers: `n` arrays of `items` small objects in the top
/// `database_specific`, and as many in `affected[0].database_specific`.
fn big_dropped(n: usize, items: usize) -> Vec<u8> {
    let small = vec![json!({"s": "x", "t": [1]}); items];
    let mut many = serde_json::Map::new();
    for i in 0..n {
        many.insert(format!("k{i}"), Value::Array(small.clone()));
    }
    let mut v = base();
    v["database_specific"] = Value::Object(many.clone());
    v["affected"][0]["database_specific"] = Value::Object(many);
    serde_json::to_vec(&v).unwrap()
}

#[test]
fn mutated_records_end_with_a_known_code() {
    let seed = serde_json::to_vec(&base()).unwrap();
    let tokens: &[&[u8]] = &[
        b"{",
        b"}",
        b"[",
        b"]",
        b",",
        b":",
        b"\"",
        b"1",
        b"null",
        b"\\u0000",
        b"\xff",
        b"\"details\":",
        b"\"database_specific\":",
        b"\"versions\":",
        b"\"affected\":",
        b"\"binaries\":",
        b"{\"database_specific\":{}}",
        b"[[[[",
        b"]]]]",
    ];
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    let mut notices = 0;
    for _ in 0..5_000 {
        let mut input = seed.clone();
        for _ in 0..1 + rng.below(4) {
            let at = rng.below(input.len() + 1);
            match rng.below(3) {
                0 if at < input.len() => {
                    input.remove(at);
                }
                1 if at < input.len() => input[at] = rng.next() as u8,
                _ => {
                    let t = tokens[rng.below(tokens.len())];
                    input.splice(at..at, t.iter().copied());
                }
            }
        }
        let got = std::panic::catch_unwind(|| osv::parse_record("USN-9999-1", &input, "noble"));
        match got {
            Ok(r) => {
                assert!(known_end(&r), "{r:?} {:?}", String::from_utf8_lossy(&input));
                notices += usize::from(matches!(r, Ok(osv::Parsed::Notice { .. })));
            }
            Err(_) => panic!("panicked on {:?}", String::from_utf8_lossy(&input)),
        }
    }
    // Some mutations leave a good record (a changed letter in a dropped
    // string, say): the run went through both ends.
    assert!(notices > 0);

    // Near the cap of one record, all of it in dropped parts of many
    // small containers: read to the end without building a tree, and
    // accepted. Just over the cap: `too_large`.
    let max = osv::LIMITS.max_bytes;
    assert_eq!(max, 8 * 1024 * 1024);
    let one = big_dropped(1, 1000).len() - base_len();
    let n = (max - base_len() - 4096) / one;
    let near = big_dropped(n, 1000);
    assert!(
        near.len() <= max && near.len() > max - 2 * one,
        "{}",
        near.len()
    );
    let started = std::time::Instant::now();
    let r = osv::parse_record("USN-9999-1", &near, "noble");
    assert!(is_notice(r.clone()), "{r:?}");
    // Loose: only to catch a blow-up, not to time the reading.
    assert!(started.elapsed() < std::time::Duration::from_secs(60));
    let over = big_dropped(n + 3, 1000);
    assert!(over.len() > max);
    assert_eq!(
        osv::parse_record("USN-9999-1", &over, "noble"),
        Err("too_large")
    );
    // One dropped array over the cap of items: a known code too.
    let wide = big_dropped(1, osv::LIMITS.max_items + 1);
    assert_eq!(
        osv::parse_record("USN-9999-1", &wide, "noble"),
        Err("too_many_items")
    );
}

fn base_len() -> usize {
    serde_json::to_vec(&base()).unwrap().len()
}

#[test]
fn dropped_parts_are_checked_first_and_in_every_affected_entry() {
    // An `affected` entry of Ubuntu Pro, or of an ecosystem not in the
    // table, is skipped and counted, but its dropped parts are still
    // checked for type.
    for eco in ["Ubuntu:Pro:24.04:LTS", "Ubuntu:99.04"] {
        let mut v = base();
        v["affected"][0]["package"]["ecosystem"] = json!(eco);
        assert!(is_notice(parse("USN-9999-1", v.clone())), "{eco}");
        v["affected"][0]["versions"] = json!({});
        assert_eq!(parse("USN-9999-1", v), Err("bad_type"), "{eco}");
        let mut v = base();
        v["affected"][0]["package"]["ecosystem"] = json!(eco);
        v["affected"][0]["database_specific"] = json!([]);
        assert_eq!(parse("USN-9999-1", v), Err("bad_type"), "{eco}");
    }
    // A dropped part of the wrong type is found while reading, before an
    // unknown key or a bad ID would be.
    let mut v = base();
    v["x"] = json!(1);
    assert_eq!(parse("USN-9999-1", v.clone()), Err("unknown_key"));
    v["details"] = json!([]);
    assert_eq!(parse("USN-9999-1", v), Err("bad_type"));
    let mut v = base();
    v["id"] = json!("LSN-0001-1");
    assert_eq!(parse("LSN-0001-1", v.clone()), Err("bad_id"));
    v["summary"] = json!({});
    assert_eq!(parse("LSN-0001-1", v), Err("bad_type"));
}

/// The read budget: 512 MiB of records listed, the fetcher's too.
/// It is checked on the manifest, before any record is opened.
#[test]
fn the_read_budget_refuses_the_source() {
    assert_eq!(osv::MAX_READ_BYTES, 512 * 1024 * 1024);
    assert_eq!(
        osv::MAX_READ_BYTES,
        pezated_collect::fetch_files::MAX_MANIFEST_READ_BYTES
    );
    let d = Dir::new("osv-read-budget");
    let mut m = fetched_osv(&d, &[], true, INDEX_NEW);
    let cap = pezated_collect::fetch_files::MAX_MANIFEST_FILE_BYTES;
    let entry = |bytes| ManifestEntry {
        modified: INDEX_OLD.to_string(),
        bytes,
        sha256: pezate_plan_model::hash_bytes(b"not on disk"),
    };
    let n = osv::MAX_READ_BYTES / cap;
    for i in 0..n {
        m.files.insert(format!("USN-{}-1", 100 + i), entry(cap));
    }
    // Exactly the budget: read on, so the files (not there) are checked.
    write_manifest(&d, &m);
    let (ran, _) = run_with(&d, NOW, UsnDb::Off);
    assert_eq!(
        refused(&ran),
        (
            "ubuntu-osv",
            pezated_collect::freshness::FETCH_FILE_MISMATCH
        )
    );
    // One byte over: refused as a whole, a refusal of the data.
    m.files.insert("USN-99-1".to_string(), entry(1));
    write_manifest(&d, &m);
    let (ran, events) = run_with(&d, NOW, UsnDb::Off);
    assert_eq!(refused(&ran), ("ubuntu-osv", "osv_too_large"));
    assert_eq!(
        event(&events, event_kind::SOURCE_REFUSED).unwrap()["code"],
        "osv_too_large"
    );
}

/// A record of `id` with `cves` CVEs and `bins` binary packages in
/// noble.
fn wide_record(id: &str, cves: usize, bins: usize) -> Vec<u8> {
    let mut v = base();
    v["id"] = json!(id);
    v["upstream"] = json!((0..cves)
        .map(|i| format!("CVE-2026-{}", 100_000 + i))
        .collect::<Vec<_>>());
    v["aliases"] = json!([]);
    v["related"] = json!([]);
    let binaries: Vec<Value> = (0..bins)
        .map(|i| json!({"binary_name": format!("p{i}"), "binary_version": "1.0-1"}))
        .collect();
    let a = json!([{
        "package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "src",
                    "purl": "pkg:deb/ubuntu/src@1.0-1?arch=source"},
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.0-1"}]}],
        "ecosystem_specific": {"binaries": binaries}
    }]);
    v["affected"] = a;
    serde_json::to_vec(&v).unwrap()
}

/// The keep budget: what the records make in
/// the feed is counted as each is read, and the reading stops at the
/// first record that puts it over the feed's size; the records after it
/// are not even opened.
#[test]
fn the_keep_budget_stops_at_the_record_that_goes_over_the_feed_size() {
    let d = Dir::new("osv-keep-bytes");
    // 1,000 CVEs on each of 1,000 binaries: about 18 MB of feed each, from
    // well under 1 MB of record.
    let recs: Vec<(String, Vec<u8>)> = ["USN-1-1", "USN-2-1", "USN-3-1"]
        .iter()
        .map(|id| ((*id).to_string(), wide_record(id, 1000, 1000)))
        .collect();
    assert!(recs[0].1.len() < 1024 * 1024);
    fetched_osv(&d, &recs, true, INDEX_NEW);
    // The third is listed but not on disk: reading it would refuse the
    // source as fetch_file_mismatch.
    std::fs::remove_file(osv_dir(&d).join("USN-3-1.json")).unwrap();
    let e = osv::read(&d.input(), me(), "noble").unwrap_err();
    assert_eq!(
        (e.code, e.detail, e.id.as_deref()),
        ("too_large", Some("kept_bytes"), Some("USN-2-1"))
    );
    // A refusal of the data: exit status 2 when the USN input is off.
    let (ran, events) = run_with(&d, NOW, UsnDb::Off);
    assert_eq!(refused(&ran), ("ubuntu-osv", "too_large"));
    let r = event(&events, event_kind::SOURCE_REFUSED).unwrap();
    assert_eq!(
        (&r["code"], &r["detail"], &r["id"]),
        (&json!("too_large"), &json!("kept_bytes"), &json!("USN-2-1"))
    );
    // With it on, the USN database is used instead, and why is kept.
    fetched_usn(&d);
    let (ran, _) = run(&d, NOW);
    assert_eq!(input_of(&ran), "ubuntu-usn");
    assert_eq!(ran.fallback, Some("too_large"));
    // One such record alone fits.
    let d = Dir::new("osv-keep-one");
    fetched_osv(&d, &recs[..1], true, INDEX_NEW);
    let r = osv::read(&d.input(), me(), "noble").unwrap().unwrap();
    assert_eq!(r.kept.records, 1000);
    assert!(r.kept.bytes > 16 * 1024 * 1024);
}

#[test]
fn the_keep_budget_stops_at_the_record_that_goes_over_the_feed_records() {
    let d = Dir::new("osv-keep-records");
    // 4,000 binaries with one CVE each: 51 records make 204,000 feed
    // records (more than 200,000), in about 24 MB of feed (under 32 MiB).
    let recs: Vec<(String, Vec<u8>)> = (1..=51)
        .map(|i| {
            let id = format!("USN-{i}-1");
            let b = wide_record(&id, 1, 4000);
            (id, b)
        })
        .collect();
    fetched_osv(&d, &recs, true, INDEX_NEW);
    let e = osv::read(&d.input(), me(), "noble").unwrap_err();
    // The IDs are read in ID order: USN-1-1, USN-10-1, ..., USN-9-1.
    let mut ids: Vec<&String> = recs.iter().map(|(id, _)| id).collect();
    ids.sort();
    assert_eq!(
        (e.code, e.detail, e.id.as_ref()),
        ("too_many_feed_records", Some("kept_records"), Some(ids[50]))
    );
    let (ran, _) = run_with(&d, NOW, UsnDb::Off);
    assert_eq!(refused(&ran), ("ubuntu-osv", "too_many_feed_records"));
    // One fewer fits.
    let d = Dir::new("osv-keep-records-50");
    fetched_osv(&d, &recs[..50], true, INDEX_NEW);
    let r = osv::read(&d.input(), me(), "noble").unwrap().unwrap();
    assert_eq!(r.kept.records, 200_000);
}

/// What is counted is exactly the records part of the feed written, and
/// a notice that makes no feed record keeps no release.
#[test]
fn the_keep_budget_counts_the_feed_exactly() {
    let d = Dir::new("osv-keep-exact");
    let mut recs = records();
    fetched_osv(&d, &recs, true, INDEX_NEW);
    let r = osv::read(&d.input(), me(), "noble").unwrap().unwrap();
    let before = pezated_collect::usn::normalise(&r.notices, &r.sha256)
        .unwrap()
        .skipped_no_cve;
    // A notice with no CVE and one with no binary in a known release.
    let mut none = base();
    none["id"] = json!("USN-1-1");
    none["upstream"] = json!([]);
    none["aliases"] = json!([]);
    none["related"] = json!([]);
    recs.push(("USN-1-1".to_string(), serde_json::to_vec(&none).unwrap()));
    recs.push(("USN-2-1".to_string(), wide_record("USN-2-1", 3, 0)));
    fetched_osv(&d, &recs, true, INDEX_NEW);
    let r = osv::read(&d.input(), me(), "noble").unwrap().unwrap();
    let n = pezated_collect::usn::normalise(&r.notices, &r.sha256).unwrap();
    let all = n.feed.encode(pezate_pkgver::Format::Deb).unwrap().len();
    let mut empty = n.feed.clone();
    empty.records.clear();
    let empty = pezate_plan_model::canonical_of(&empty).unwrap().len();
    assert_eq!(r.kept.records, n.feed.records.len());
    // The whole feed, its head included: the budget
    // and the encoding meet the limit at the same size.
    assert_eq!(r.kept.bytes, all);
    assert_eq!(
        empty,
        pezate_plan_model::feed::empty_feed_bytes("ubuntu-usn", &r.sha256)
    );
    let kept = r.notices.iter().find(|x| x.id == "USN-1-1").unwrap();
    assert!(kept.releases.is_empty() && kept.cves.len() <= 1);
    // The one with no binary in the host's release is left out, and its
    // entry counted.
    assert!(r.notices.iter().all(|x| x.id != "USN-2-1"));
    let before_read = {
        let d = Dir::new("osv-keep-exact-before");
        fetched_osv(&d, &records(), true, INDEX_NEW);
        osv::read(&d.input(), me(), "noble").unwrap().unwrap()
    };
    assert_eq!(
        r.skipped_other_release,
        before_read.skipped_other_release + 1
    );
    assert_eq!(r.host_no_binaries, before_read.host_no_binaries + 1);
    // Counted as before: the one without a CVE is skipped.
    assert_eq!(n.skipped_no_cve, before + 1);
}

/// The host's release from os-release: a codename in the table is
/// known; one not in it, or none, is unknown; a reader's code stays.
#[test]
fn the_host_release_is_the_codename_in_the_table() {
    use pezated_collect::os_support::OsRelease;
    let os = |id: &str, c: Option<&str>| {
        Ok(OsRelease {
            id: Some(id.to_string()),
            codename: c.map(str::to_string),
            debian: None,
        })
    };
    assert_eq!(
        HostRelease::of(&os("ubuntu", Some("noble"))),
        HostRelease::Known("noble")
    );
    assert_eq!(
        HostRelease::of(&os("ubuntu", Some("jammy"))),
        HostRelease::Known("jammy")
    );
    // A Debian host is told by ID alone; its release by the apt index
    // table (os_support::OsRelease::debian), which this one is not in.
    assert_eq!(
        HostRelease::of(&os("debian", Some("bookworm"))),
        HostRelease::DebianUnknown(Some("bookworm".to_string()))
    );
    assert_eq!(
        HostRelease::of(&Ok(OsRelease {
            id: Some("debian".to_string()),
            codename: Some("trixie".to_string()),
            debian: Some("trixie"),
        })),
        HostRelease::Debian("trixie")
    );
    assert_eq!(
        HostRelease::of(&os("ubuntu", None)),
        HostRelease::Unknown(None)
    );
    assert_eq!(
        HostRelease::of(&Err("os_release_missing")),
        HostRelease::Unreadable("os_release_missing")
    );
    assert_eq!(
        HostRelease::of(&Err("os_release_malformed")),
        HostRelease::Unreadable("os_release_malformed")
    );
    // Every codename of the table is known as itself.
    for (_, r) in osv::RELEASES {
        assert_eq!(
            HostRelease::of(&os("ubuntu", Some(r))),
            HostRelease::Known(r)
        );
    }
}

/// An unknown codename refuses the run (exit status 2), an os-release
/// that cannot be used fails it (exit status 1):
/// either way nothing is read, the last feed stays, `release_refused`
/// is logged, and the status file says why (it is not quiet).
#[test]
fn an_unknown_or_unreadable_release_writes_no_feed() {
    let d = Dir::new("osv-release-unknown");
    fetched_osv(&d, &records(), true, INDEX_NEW);
    fetched_usn(&d);
    let (ran, _) = run(&d, NOW);
    assert_eq!(input_of(&ran), "ubuntu-osv");
    assert_eq!(status_after(&d, &ran).sources[0].last_result, "written");
    let feed = std::fs::read(d.feeds().join("ubuntu-usn.json")).unwrap();
    for usn_db in [UsnDb::On, UsnDb::Off] {
        let unknown = HostRelease::Unknown(Some("zesty".to_string()));
        let (ran, events) = run_on(&d, NOW, usn_db, &unknown);
        assert_eq!(refused(&ran), ("ubuntu-osv", "release_unknown"));
        assert_eq!(
            event(&events, event_kind::RELEASE_REFUSED).unwrap(),
            &json!({"source": "ubuntu-usn", "code": "release_unknown", "release": "zesty"})
        );
        assert!(event(&events, event_kind::SOURCE_READ).is_none());
        assert!(event(&events, event_kind::FEED_WRITTEN).is_none());
        assert!(event(&events, event_kind::COLLECT_STARTED).unwrap()["release"].is_null());
        assert_eq!(
            std::fs::read(d.feeds().join("ubuntu-usn.json")).unwrap(),
            feed
        );
        let st = status_after(&d, &ran);
        assert_eq!(st.sources[0].last_result, "release_unknown");
        assert_eq!(st.sources[0].records, Some(6));
        // No codename at all is unknown too.
        let (ran, events) = run_on(&d, NOW, usn_db, &HostRelease::Unknown(None));
        assert_eq!(refused(&ran), ("ubuntu-osv", "release_unknown"));
        assert!(event(&events, event_kind::RELEASE_REFUSED).unwrap()["release"].is_null());
        // Unreadable: a failure of the host.
        let (ran, events) = run_on(
            &d,
            NOW,
            usn_db,
            &HostRelease::Unreadable("os_release_missing"),
        );
        assert_eq!(
            ran.outcomes,
            [Outcome::Failed {
                source: "ubuntu-usn",
                code: "os_release_missing"
            }]
        );
        assert_eq!(
            event(&events, event_kind::RELEASE_REFUSED).unwrap(),
            &json!({"source": "ubuntu-usn", "code": "os_release_missing", "release": null})
        );
        assert!(event(&events, event_kind::SOURCE_READ).is_none());
        assert_eq!(
            std::fs::read(d.feeds().join("ubuntu-usn.json")).unwrap(),
            feed
        );
        let st = status_after(&d, &ran);
        assert_eq!(st.sources[0].last_result, "os_release_missing");
    }
}

/// An OSV record for `id` with one `affected` entry in `ecosystem`,
/// with `bins` binary packages.
fn record_in(id: &str, ecosystem: &str, bins: usize) -> Vec<u8> {
    let mut v = base();
    v["id"] = json!(id);
    let binaries: Vec<Value> = (0..bins)
        .map(|i| json!({"binary_name": format!("p{i}"), "binary_version": "1.0-1"}))
        .collect();
    v["affected"] = json!([{
        "package": {"ecosystem": ecosystem, "name": "src"},
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.0-1"}]}],
        "ecosystem_specific": {"binaries": binaries}
    }]);
    serde_json::to_vec(&v).unwrap()
}

/// No notice with a record for the host's release: the source is
/// refused as `osv_release_empty`, not
/// written as an empty feed that would read as "nothing to fix". With the
/// USN input off that is exit status 2 and the last feed stays; with it
/// on, the USN database is used and the reason shown.
#[test]
fn no_record_for_the_host_release_refuses_the_source() {
    let d = Dir::new("osv-release-empty");
    fetched_osv(&d, &records(), true, INDEX_NEW);
    let (ran, _) = run_with(&d, NOW, UsnDb::Off);
    assert_eq!(input_of(&ran), "ubuntu-osv");
    let feed = std::fs::read(d.feeds().join("ubuntu-usn.json")).unwrap();
    // Jammy only, and a noble entry with no binary package.
    let mut empty = record_in("USN-2-1", "Ubuntu:24.04:LTS", 0);
    let mut v: Value = serde_json::from_slice(&empty).unwrap();
    v["affected"].as_array_mut().unwrap().push(
        serde_json::from_slice::<Value>(&record_in("USN-2-1", "Ubuntu:22.04:LTS", 2)).unwrap()
            ["affected"][0]
            .clone(),
    );
    empty = serde_json::to_vec(&v).unwrap();
    let recs = vec![
        (
            "USN-1-1".to_string(),
            record_in("USN-1-1", "Ubuntu:22.04:LTS", 3),
        ),
        ("USN-2-1".to_string(), empty),
    ];
    fetched_osv(&d, &recs, true, INDEX_NEW);
    let e = osv::read(&d.input(), me(), "noble").unwrap_err();
    assert_eq!((e.code, e.detail), ("osv_release_empty", None));
    // The same files are good for a jammy host.
    let r = osv::read(&d.input(), me(), "jammy").unwrap().unwrap();
    assert_eq!(r.kept.records, 5);
    assert_eq!((r.skipped_other_release, r.host_no_binaries), (0, 0));
    let (ran, events) = run_with(&d, NOW, UsnDb::Off);
    assert_eq!(refused(&ran), ("ubuntu-osv", "osv_release_empty"));
    assert_eq!(
        event(&events, event_kind::SOURCE_REFUSED).unwrap()["code"],
        "osv_release_empty"
    );
    assert!(event(&events, event_kind::FEED_WRITTEN).is_none());
    assert_eq!(
        std::fs::read(d.feeds().join("ubuntu-usn.json")).unwrap(),
        feed
    );
    assert_eq!(
        status_after(&d, &ran).sources[0].last_result,
        "osv_release_empty"
    );
    // With the USN input on: the database instead, and why.
    fetched_usn(&d);
    let (ran, events) = run(&d, NOW);
    assert_eq!(input_of(&ran), "ubuntu-usn");
    assert_eq!(ran.fallback, Some("osv_release_empty"));
    assert_eq!(
        fallback_event(&events).unwrap()["reason"],
        "osv_release_empty"
    );
    assert!(OSV_FALLBACK_REASONS.contains(&"osv_release_empty"));
    assert_eq!(
        status_after(&d, &ran).sources[0].osv_fallback.as_deref(),
        Some("osv_release_empty")
    );
    // A manifest listing nothing at all is refused the same way.
    let d = Dir::new("osv-release-none");
    fetched_osv(&d, &[], true, INDEX_NEW);
    let e = osv::read(&d.input(), me(), "noble").unwrap_err();
    assert_eq!(e.code, "osv_release_empty");
    // So are notices for the host's release that make no feed record
    // (no CVE): nothing to match is not "nothing to fix".
    let d = Dir::new("osv-release-no-cve");
    let mut v: Value =
        serde_json::from_slice(&record_in("USN-3-1", "Ubuntu:24.04:LTS", 2)).unwrap();
    v["upstream"] = json!([]);
    v["aliases"] = json!([]);
    v["related"] = json!([]);
    fetched_osv(
        &d,
        &[("USN-3-1".to_string(), serde_json::to_vec(&v).unwrap())],
        true,
        INDEX_NEW,
    );
    assert_eq!(
        osv::read(&d.input(), me(), "noble").unwrap_err().code,
        "osv_release_empty"
    );
}

/// Notices of other releases are left out before the keep budget counts
/// them (still after the narrowing to the host's release): records
/// that would be far over the feed's size for jammy do not stop a noble
/// host, and the host's entries with no binary package are counted.
#[test]
fn other_releases_do_not_count_against_the_keep_budget() {
    let d = Dir::new("osv-release-budget");
    let mut recs: Vec<(String, Vec<u8>)> = ["USN-1-1", "USN-2-1", "USN-3-1"]
        .iter()
        .map(|id| {
            let mut v: Value = serde_json::from_slice(&wide_record(id, 1000, 1000)).unwrap();
            v["affected"][0]["package"]["ecosystem"] = json!("Ubuntu:22.04:LTS");
            ((*id).to_string(), serde_json::to_vec(&v).unwrap())
        })
        .collect();
    recs.push((
        "USN-4-1".to_string(),
        record_in("USN-4-1", "Ubuntu:24.04:LTS", 2),
    ));
    recs.push((
        "USN-5-1".to_string(),
        record_in("USN-5-1", "Ubuntu:24.04:LTS", 0),
    ));
    fetched_osv(&d, &recs, true, INDEX_NEW);
    let r = osv::read(&d.input(), me(), "noble").unwrap().unwrap();
    assert_eq!(r.kept.records, 2);
    assert_eq!(r.notices.len(), 1);
    assert_eq!(r.notices[0].id, "USN-4-1");
    assert_eq!(r.notices[0].releases.keys().collect::<Vec<_>>(), ["noble"]);
    assert_eq!((r.skipped_other_release, r.host_no_binaries), (4, 1));
    let (ran, events) = run_with(&d, NOW, UsnDb::Off);
    assert_eq!(input_of(&ran), "ubuntu-osv");
    let read = event(&events, event_kind::SOURCE_READ).unwrap();
    assert_eq!(
        (
            &read["release"],
            &read["skipped_other_release"],
            &read["host_no_binaries"]
        ),
        (&json!("noble"), &json!(4), &json!(1))
    );
    assert_eq!(read["records"], 2);
    // For a jammy host the same records are over the feed's size.
    let e = osv::read(&d.input(), me(), "jammy").unwrap_err();
    assert_eq!((e.code, e.id.as_deref()), ("too_large", Some("USN-2-1")));
}

/// Another release's entries are still checked: a
/// `conflicting_version` in jammy refuses the record on a noble host.
#[test]
fn other_releases_are_checked_but_not_kept() {
    let mut v = base();
    let jammy = v["affected"][0].clone();
    let mut conflict = jammy.clone();
    conflict["ecosystem_specific"]["binaries"][0]["binary_version"] = json!("3.0.2-0ubuntu1.100");
    v["affected"].as_array_mut().unwrap().push(conflict);
    assert_eq!(parse("USN-9999-1", v), Err("conflicting_version"));
    let mut v = base();
    v["affected"][0]["ecosystem_specific"]["binaries"][0]["binary_version"] =
        json!("not a version");
    assert_eq!(parse("USN-9999-1", v), Err("bad_version"));
}

/// The release changes between two runs (do-release-upgrade from jammy
/// to noble): the feed made on jammy holds jammy only, so
/// until the collector runs again the planner refuses the new release
/// (`no_feed_for_release`) rather than plan nothing; the next run writes
/// the noble feed. A codename the table does not know yet in between is
/// `release_unknown` in the status, never quiet, and keeps the last feed.
#[test]
fn the_feed_follows_a_release_upgrade() {
    let d = Dir::new("osv-release-upgrade");
    fetched_osv(&d, &records(), true, INDEX_NEW);
    let deb = pezate_pkgver::Format::Deb;
    let usn = feed_records(&plan_fixture("feeds/ubuntu-usn.json"));
    let planned = |release: &str| {
        let feeds = pezated_plan::feeds::read_dir(&d.feeds(), me(), deb).unwrap();
        pezated_plan::feeds::advisories(&feeds, release, deb).map_err(|e| e.code)
    };
    // On jammy.
    let (ran, _) = run_on(&d, NOW, UsnDb::Off, &HostRelease::Known("jammy"));
    assert_eq!(input_of(&ran), "ubuntu-osv");
    let feed = d.feeds().join("ubuntu-usn.json");
    assert_eq!(feed_records(&feed), of_release(&usn, "jammy"));
    assert!(planned("jammy").is_ok());
    let st = status_after(&d, &ran);
    assert_eq!(
        (st.sources[0].last_result.as_str(), st.sources[0].records),
        ("written", Some(1))
    );
    // Upgraded, before the collector runs: the planner refuses noble.
    assert_eq!(planned("noble").unwrap_err(), "no_feed_for_release");
    // A run while the codename is not in the table: refused, said so.
    let (ran, _) = run_on(
        &d,
        NOW,
        UsnDb::Off,
        &HostRelease::Unknown(Some("zesty".to_string())),
    );
    assert_eq!(refused(&ran), ("ubuntu-osv", "release_unknown"));
    assert_eq!(feed_records(&feed), of_release(&usn, "jammy"));
    let st = status_after(&d, &ran);
    assert_eq!(st.sources[0].last_result, "release_unknown");
    assert_eq!(planned("noble").unwrap_err(), "no_feed_for_release");
    // The next run on noble: the noble feed, and the planner reads it.
    let (ran, events) = run_on(&d, NOW, UsnDb::Off, &HostRelease::Known("noble"));
    assert_eq!(input_of(&ran), "ubuntu-osv");
    assert_eq!(
        event(&events, event_kind::COLLECT_STARTED).unwrap()["release"],
        "noble"
    );
    assert_eq!(feed_records(&feed), of_release(&usn, "noble"));
    assert!(planned("noble").is_ok());
    assert_eq!(planned("jammy").unwrap_err(), "no_feed_for_release");
    let st = status_after(&d, &ran);
    assert_eq!(
        (st.sources[0].last_result.as_str(), st.sources[0].records),
        ("written", Some(6))
    );
}

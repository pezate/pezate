// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The run's step that writes the scanner's OSV index from the fetcher's
//! crates.io source (`pezated_collect::collect::run_lang_osv`): only from
//! a complete manifest the fetcher vouches for, dated by the fetcher's
//! last success, never by the run; skipped quietly when the input is not
//! there; and never a change to the Ubuntu feed or the exit status.
//! Synthetic data only (records written from the OSV schema's field
//! names).

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use common::{fixture, me, Dir};
use pezate_plan_model::collect_status::{
    CollectStatus, LangOsvIndexStatus, COLLECT_STATUS_FILE, WRITTEN,
};
use pezated_collect::collect::{run_lang_osv, LangOsvAt, LangOsvIndex};
use pezated_collect::fetch_files::{
    read_state, Manifest, ManifestEntry, Record, SourceState, State,
};
use pezated_collect::{event_kind, freshness, lang_osv};
use serde_json::Value;

type Events = Vec<(&'static str, Value)>;

const NOW: &str = "2026-11-24T04:00:00Z";
/// The fetcher's last success of the crates.io source: ten days before
/// [`NOW`], so an index dated by it is stale for the scanner, and one
/// dated by the run would not be.
const CRATES_SUCCESS: &str = "2026-11-14T03:00:00Z";
const FETCHED: &str = "2026-11-24T03:00:00Z";
const CRATES_IDS: &[&str] = &["GHSA-2345-6789-cfgh", "RUSTSEC-2026-0001"];
const UBUNTU_IDS: &[&str] = &[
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

fn crates_record(id: &str, fixed: &str) -> Vec<u8> {
    format!(
        "{{\"schema_version\":\"1.7.0\",\"id\":\"{id}\",\"modified\":\"2026-11-10T00:00:00Z\",\
         \"affected\":[{{\"package\":{{\"ecosystem\":\"crates.io\",\"name\":\"example-crate\"}},\
         \"ranges\":[{{\"type\":\"SEMVER\",\"events\":[{{\"introduced\":\"0\"}},{{\"fixed\":\"{fixed}\"}}]}}]}}]}}\n"
    )
    .into_bytes()
}

fn crates_dir(d: &Dir) -> PathBuf {
    d.input().join(lang_osv::CRATES_IO_DIR)
}

/// The scanner's index directory, made as packaging makes it (owned by
/// the collector, not writable by group or others).
fn index_dir(d: &Dir) -> PathBuf {
    let p = d.0.join("scan-index");
    if !p.exists() {
        std::fs::create_dir(&p).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o750)).unwrap();
    }
    p
}

/// Set the fetcher's row of `source`, keeping the other rows.
fn state_row(d: &Dir, source: &str, last_success: Option<u64>) {
    let mut st: State = read_state(&d.fetch(), me())
        .ok()
        .flatten()
        .unwrap_or_default();
    st.sources.insert(
        source.to_string(),
        SourceState {
            last_attempt: last_success.or(Some(secs(FETCHED))),
            last_success,
            ..Default::default()
        },
    );
    private(&d.fetch().join("fetch-state.json"), &st.encode().unwrap());
}

/// Write `m` as the manifest `file` and the record `record` naming it.
fn write_manifest(d: &Dir, m: &Manifest, file: &str, record: &str) {
    let bytes = m.encode().unwrap();
    private(&d.input().join(file), &bytes);
    let rec = Record {
        schema: "pezate-fetch-record/1".to_string(),
        source: m.source.clone(),
        url: m.index_url.clone(),
        file: file.to_string(),
        fetched: FETCHED.to_string(),
        bytes: bytes.len() as u64,
        sha256: pezate_plan_model::hash_bytes(&bytes),
    };
    private(&d.input().join(record), &rec.encode().unwrap());
}

/// What a crates.io fetch leaves: the records in `crates-io-osv/`, a
/// manifest listing them (`complete` as given), its record, and the
/// fetcher's row for the source with `last_success`.
fn crates_fetched(d: &Dir, complete: bool, last_success: Option<&str>) -> Manifest {
    let dir = crates_dir(d);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut m = Manifest::new(
        lang_osv::CRATES_IO_SOURCE,
        "https://storage.googleapis.com/osv-vulnerabilities/crates.io/modified_id.csv",
        72 * 3600,
    );
    m.complete = complete;
    for (n, id) in CRATES_IDS.iter().enumerate() {
        let bytes = crates_record(id, &format!("1.{n}.0"));
        private(&dir.join(format!("{id}.json")), &bytes);
        m.files.insert(
            (*id).to_string(),
            ManifestEntry {
                modified: "2026-11-10T00:00:00Z".to_string(),
                bytes: bytes.len() as u64,
                sha256: pezate_plan_model::hash_bytes(&bytes),
            },
        );
    }
    write_manifest(
        d,
        &m,
        lang_osv::CRATES_IO_MANIFEST,
        lang_osv::CRATES_IO_RECORD,
    );
    state_row(d, lang_osv::CRATES_IO_SOURCE, last_success.map(secs));
    m
}

/// What a good Ubuntu OSV fetch leaves, as in `tests/osv.rs`.
fn ubuntu_fetched(d: &Dir) {
    let dir = d.input().join("ubuntu-osv");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut m = Manifest::new(
        "ubuntu-osv",
        "https://storage.googleapis.com/osv-vulnerabilities/Ubuntu/modified_id.csv",
        72 * 3600,
    );
    m.index_modified = Some("2026-11-23T10:00:00Z".to_string());
    m.complete = true;
    for id in UBUNTU_IDS {
        let bytes = std::fs::read(fixture(&format!("ubuntu-osv/{id}.json"))).unwrap();
        private(&dir.join(format!("{id}.json")), &bytes);
        m.files.insert(
            (*id).to_string(),
            ManifestEntry {
                modified: "2026-11-20T06:48:15Z".to_string(),
                bytes: bytes.len() as u64,
                sha256: pezate_plan_model::hash_bytes(&bytes),
            },
        );
    }
    write_manifest(d, &m, "ubuntu-osv.manifest.json", "ubuntu-osv.fetch.json");
    state_row(d, "ubuntu-osv", Some(secs(FETCHED)));
}

fn step(d: &Dir) -> (Option<LangOsvIndex>, Events) {
    let (input, fetch, index) = (d.input(), d.fetch(), index_dir(d));
    let mut events = Vec::new();
    let r = run_lang_osv(
        &LangOsvAt {
            input: &input,
            fetch_state: &fetch,
            index_dir: &index,
            uid: me(),
            now: NOW,
        },
        &mut |k, v| {
            assert!(event_kind::is_known(k), "{k}");
            events.push((k, v));
            Ok(())
        },
    )
    .unwrap();
    (r, events)
}

fn refused(r: &Option<LangOsvIndex>) -> &'static str {
    match r {
        Some(LangOsvIndex::Refused { code }) => code,
        other => panic!("{other:?}"),
    }
}

fn index_text(d: &Dir) -> String {
    std::fs::read_to_string(index_dir(d).join(lang_osv::INDEX_FILE)).unwrap()
}

/// The header's `generated_at`.
fn generated_at(text: &str) -> &str {
    let head = text.lines().next().unwrap();
    let f: Vec<&str> = head.split('\t').collect();
    assert_eq!(f[0], lang_osv::INDEX_FORMAT);
    f[1]
}

#[test]
fn the_index_is_dated_by_the_fetchers_last_success() {
    let d = Dir::new("lang-osv-dated");
    crates_fetched(&d, true, Some(CRATES_SUCCESS));
    let (r, events) = step(&d);
    assert!(
        matches!(r, Some(LangOsvIndex::Written { lines: 2, .. })),
        "{r:?}"
    );
    let text = index_text(&d);
    // The fetcher's last success, not the run's time.
    assert_eq!(generated_at(&text), CRATES_SUCCESS);
    assert_ne!(generated_at(&text), NOW);
    assert!(text.contains("RUSTSEC-2026-0001") && text.contains("GHSA-2345-6789-cfgh"));
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].0, event_kind::LANG_OSV_INDEX_WRITTEN);
    assert_eq!(events[0].1["generated_at"], CRATES_SUCCESS);
    assert_eq!(events[0].1["records"], 2);
    // A later success moves it; the index stays the scanner's mode.
    state_row(&d, lang_osv::CRATES_IO_SOURCE, Some(secs(FETCHED)));
    let (r, _) = step(&d);
    assert!(matches!(r, Some(LangOsvIndex::Written { .. })));
    assert_eq!(generated_at(&index_text(&d)), FETCHED);
    let mode = std::fs::metadata(index_dir(&d).join(lang_osv::INDEX_FILE))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, lang_osv::INDEX_MODE);
}

#[test]
fn an_absent_input_is_skipped_quietly() {
    let d = Dir::new("lang-osv-absent");
    // No directory and no manifest (a fresh install).
    let (r, events) = step(&d);
    assert_eq!(r, None);
    assert!(events.is_empty(), "{events:?}");
    // The directory but no manifest yet.
    std::fs::create_dir(crates_dir(&d)).unwrap();
    std::fs::set_permissions(crates_dir(&d), std::fs::Permissions::from_mode(0o700)).unwrap();
    let (r, events) = step(&d);
    assert_eq!(r, None);
    assert!(events.is_empty(), "{events:?}");
    // A manifest but the directory gone: quiet too (the fetcher fails on
    // its own host and says so).
    crates_fetched(&d, true, Some(FETCHED));
    std::fs::remove_dir_all(crates_dir(&d)).unwrap();
    let (r, events) = step(&d);
    assert_eq!(r, None);
    assert!(events.is_empty(), "{events:?}");
    assert!(!index_dir(&d).join(lang_osv::INDEX_FILE).exists());
}

#[test]
fn an_incomplete_manifest_gives_no_index_and_the_old_one_stays() {
    let d = Dir::new("lang-osv-incomplete");
    crates_fetched(&d, true, Some(CRATES_SUCCESS));
    assert!(matches!(step(&d).0, Some(LangOsvIndex::Written { .. })));
    let old = index_text(&d);
    // The next fetch stopped part way: the manifest says not complete.
    crates_fetched(&d, false, Some(FETCHED));
    let (r, events) = step(&d);
    assert_eq!(refused(&r), freshness::FETCH_MANIFEST_INCOMPLETE);
    assert_eq!(index_text(&d), old);
    assert_eq!(events.len(), 1);
    let (k, f) = &events[0];
    assert_eq!(*k, event_kind::LANG_OSV_INDEX_REFUSED);
    assert_eq!(f["code"], "fetch_manifest_incomplete");
    assert_eq!(f["input"], "crates-io-osv");
    assert_eq!(f["records"], Value::Null);
}

#[test]
fn the_fetchers_files_must_vouch_for_the_input() {
    let d = Dir::new("lang-osv-vouch");
    crates_fetched(&d, true, Some(CRATES_SUCCESS));
    assert!(matches!(step(&d).0, Some(LangOsvIndex::Written { .. })));
    let old = index_text(&d);
    // No success known for the source: nothing to date the index by.
    crates_fetched(&d, true, None);
    assert_eq!(refused(&step(&d).0), freshness::FETCH_NO_SUCCESS);
    // A record that does not name this manifest.
    crates_fetched(&d, true, Some(FETCHED));
    private(&d.input().join(lang_osv::CRATES_IO_RECORD), b"{}");
    assert_eq!(refused(&step(&d).0), freshness::FETCH_RECORD_UNUSABLE);
    // A file that does not match the manifest.
    crates_fetched(&d, true, Some(FETCHED));
    private(&crates_dir(&d).join("RUSTSEC-2026-0001.json"), b"{}");
    let (r, events) = step(&d);
    assert_eq!(refused(&r), freshness::FETCH_FILE_MISMATCH);
    assert_eq!(events[0].1["detail"], "osv_file_size");
    // A record file the manifest does not list.
    crates_fetched(&d, true, Some(FETCHED));
    private(
        &crates_dir(&d).join("RUSTSEC-2026-0099.json"),
        &crates_record("RUSTSEC-2026-0099", "9.0.0"),
    );
    let (r, events) = step(&d);
    assert_eq!(refused(&r), freshness::FETCH_FILE_MISMATCH);
    assert_eq!(events[0].1["detail"], "lang_osv_file_unlisted");
    std::fs::remove_file(crates_dir(&d).join("RUSTSEC-2026-0099.json")).unwrap();
    // A manifest of another source in its place.
    let mut m = crates_fetched(&d, true, Some(FETCHED));
    m.source = "ubuntu-osv".to_string();
    m.files.clear();
    write_manifest(
        &d,
        &m,
        lang_osv::CRATES_IO_MANIFEST,
        lang_osv::CRATES_IO_RECORD,
    );
    assert_eq!(refused(&step(&d).0), freshness::FETCH_MANIFEST_UNUSABLE);
    // Each time the old index stayed.
    assert_eq!(index_text(&d), old);
    // Whole again: written.
    crates_fetched(&d, true, Some(FETCHED));
    assert!(matches!(step(&d).0, Some(LangOsvIndex::Written { .. })));
}

/// The binary on `d` at [`NOW`], with the default `usn-db` (off).
fn collect_bin(d: &Dir, index: &Path) -> std::process::Output {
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
        .arg("--scan-index-dir")
        .arg(index)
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

fn audit_kinds(d: &Dir) -> Vec<String> {
    std::fs::read_to_string(d.0.join("audit.jsonl"))
        .unwrap()
        .lines()
        .map(|l| {
            let v: Value = serde_json::from_str(l).unwrap();
            v["event"].as_str().unwrap().to_string()
        })
        .collect()
}

/// The `lang_osv_index` of the status file the binary wrote.
fn lang_status(d: &Dir) -> Option<LangOsvIndexStatus> {
    let bytes = std::fs::read(d.status().join(COLLECT_STATUS_FILE)).unwrap();
    CollectStatus::parse(&bytes).unwrap().lang_osv_index
}

fn feed(d: &Dir) -> Vec<u8> {
    std::fs::read(d.feeds().join("ubuntu-usn.json")).unwrap()
}

/// Through the binary: with no crates.io input the Ubuntu feed is the
/// same and nothing is said; with one the index is written too; an
/// incomplete one, or an index directory that is missing, leaves the
/// Ubuntu feed and the exit status as they were.
#[test]
fn the_ubuntu_feed_and_the_exit_status_are_unchanged() {
    let d = Dir::new("lang-osv-bin");
    ubuntu_fetched(&d);
    let index = index_dir(&d);
    let out = collect_bin(&d, &index);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let alone = feed(&d);
    let kinds = audit_kinds(&d);
    assert!(
        kinds.iter().all(|k| !k.starts_with("lang_osv")),
        "{kinds:?}"
    );
    assert!(String::from_utf8_lossy(&out.stderr).is_empty(), "{out:?}");
    assert!(!index.join(lang_osv::INDEX_FILE).exists());
    // No input: the status file has no lang_osv_index at all.
    assert_eq!(lang_status(&d), None);
    let bytes = std::fs::read(d.status().join(COLLECT_STATUS_FILE)).unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains("lang_osv_index"));

    // With the crates.io input: the index too, the same feed, 0.
    crates_fetched(&d, true, Some(CRATES_SUCCESS));
    let out = collect_bin(&d, &index);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(feed(&d), alone);
    assert!(String::from_utf8_lossy(&out.stdout).contains("lang-osv index: 2 records written"));
    let text = std::fs::read_to_string(index.join(lang_osv::INDEX_FILE)).unwrap();
    assert_eq!(generated_at(&text), CRATES_SUCCESS);
    // Written: the run's time, the index's records and its generated_at.
    let written = LangOsvIndexStatus {
        last_attempt: NOW.to_string(),
        last_result: WRITTEN.to_string(),
        last_written: Some(NOW.to_string()),
        records: Some(2),
        generated_at: Some(CRATES_SUCCESS.to_string()),
        // The fetcher's row of crates-io-osv: no failure.
        fetch_failures: Some(0),
        fetch_last_failure: None,
    };
    assert_eq!(lang_status(&d), Some(written.clone()));
    assert_eq!(
        audit_kinds(&d)
            .iter()
            .filter(|k| *k == event_kind::LANG_OSV_INDEX_WRITTEN)
            .count(),
        1
    );

    // Incomplete: no index change, a line in the journal, the same feed, 0.
    crates_fetched(&d, false, Some(FETCHED));
    let out = collect_bin(&d, &index);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(feed(&d), alone);
    assert!(String::from_utf8_lossy(&out.stderr)
        .contains("lang-osv index: not written: fetch_manifest_incomplete"));
    assert_eq!(
        std::fs::read_to_string(index.join(lang_osv::INDEX_FILE)).unwrap(),
        text
    );
    // Refused: the code, and the index in place is still the one told.
    assert_eq!(
        lang_status(&d),
        Some(LangOsvIndexStatus {
            last_result: "fetch_manifest_incomplete".to_string(),
            ..written.clone()
        })
    );

    // The index directory missing: the write fails, logged; still 0.
    crates_fetched(&d, true, Some(FETCHED));
    let missing = d.0.join("no-scan-index");
    let out = collect_bin(&d, &missing);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(feed(&d), alone);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("lang-osv index: not written: dir_missing")
    );
    assert!(!missing.exists());
    let log = std::fs::read_to_string(d.0.join("audit.jsonl")).unwrap();
    let last: Value = log
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .rfind(|v| v["event"] == event_kind::LANG_OSV_INDEX_REFUSED)
        .unwrap();
    assert_eq!(last["data"]["code"], "dir_missing");
    assert_eq!(
        lang_status(&d),
        Some(LangOsvIndexStatus {
            last_result: "dir_missing".to_string(),
            ..written.clone()
        })
    );

    // The input gone again (no directory): skipped, and the entry is the
    // one of the previous file, as it was.
    std::fs::remove_dir_all(crates_dir(&d)).unwrap();
    let out = collect_bin(&d, &index);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(
        lang_status(&d),
        Some(LangOsvIndexStatus {
            last_result: "dir_missing".to_string(),
            ..written
        })
    );
}

/// A first refusal, with no index ever written: the code and nulls.
#[test]
fn a_first_refusal_is_in_the_status_with_nulls() {
    let d = Dir::new("lang-osv-bin-refused");
    ubuntu_fetched(&d);
    crates_fetched(&d, false, Some(FETCHED));
    let index = index_dir(&d);
    let out = collect_bin(&d, &index);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(
        lang_status(&d),
        Some(LangOsvIndexStatus {
            last_attempt: NOW.to_string(),
            last_result: "fetch_manifest_incomplete".to_string(),
            last_written: None,
            records: None,
            generated_at: None,
            fetch_failures: Some(0),
            fetch_last_failure: None,
        })
    );
}

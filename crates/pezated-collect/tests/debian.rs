// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The Debian security tracker's file: strict reading, the host's
//! release, the counts, and one run to the feed and the status file.
//! The gzip reader itself is tested in `tests/gzip.rs`.
//!
//! Every input here is synthetic: `pezate-demo-*` packages, `CVE-2099-*`
//! issues and made-up versions, in the key names and nesting of the
//! design notes; no data of the tracker is used. The gzip files are
//! built byte by byte from RFC 1952 and RFC 1951 (`common::gz`).

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::os::unix::fs::PermissionsExt;

use common::gz::{deflated, gz, gz_stored, header, trailer};
use common::{me, Dir};
use pezate_plan_model::collect_status::{CollectStatus, DebianCounts, COLLECT_STATUS_FILE};
use pezated_collect::collect::{run_at, run_status_osv, HostRelease, Outcome, RunAt, UsnDb};
use pezated_collect::debian::{self, GZ_LIMITS};
use pezated_collect::event_kind;
use pezated_collect::fetch_files::{Record, SourceState, State};
use pezated_collect::gzip;
use serde_json::{json, Value};

/// The synthetic tracker file.
fn tracker() -> Value {
    json!({
        "pezate-demo-alpha": {
            "CVE-2099-0001": {
                "description": "synthetic text, dropped", "scope": "local", "debianbug": 1,
                "releases": {
                    "bookworm": {"status": "resolved", "repositories": {"bookworm": "1.0-1"},
                                 "fixed_version": "1.0-1+deb12u1", "urgency": "medium"},
                    "trixie": {"status": "resolved", "repositories": {"trixie": "1.2-1"},
                               "fixed_version": "1.1-1", "urgency": "medium"},
                    "sid": {"status": "resolved", "repositories": {"sid": "1.2-1"},
                            "fixed_version": "1.1-1", "urgency": "medium"}}},
            "CVE-2099-0002": {"releases": {"bookworm": {
                "status": "resolved", "fixed_version": "0", "urgency": "unimportant"}}},
            "CVE-2099-0003": {"releases": {"bookworm": {
                "status": "open", "repositories": {"bookworm": "1.0-1"},
                "urgency": "not yet assigned", "nodsa": "synthetic note", "nodsa_reason": ""}}},
            "CVE-2099-0004": {"releases": {"bookworm": {
                "status": "open", "nodsa": "synthetic note", "nodsa_reason": "postponed"}}},
            "CVE-2099-0005": {"releases": {"bookworm": {
                "status": "open", "nodsa": "synthetic note", "nodsa_reason": "ignored"}}},
            "CVE-2099-0006": {"releases": {"bookworm": {"status": "undetermined"}}},
            "CVE-2099-0007": {"releases": {"bookworm": {"status": "open", "urgency": "low"}}},
            "TEMP-0000001-ABCDEF": {"releases": {"bookworm": {"status": "open"}}}
        },
        "pezate-demo-beta": {
            "CVE-2099-0010": {"releases": {
                "bookworm": {"status": "resolved", "fixed_version": "2:2.0-3+deb12u2"},
                "trixie": {"status": "open"}}}
        }
    })
}

fn bytes(v: &Value) -> Vec<u8> {
    serde_json::to_vec(v).unwrap()
}

fn read_mem(gz: &[u8], release: &str) -> Result<debian::Read, debian::Refused> {
    debian::read_gz(gz, gz.len() as u64, release, "2026-12-02")
}

fn code_of(gz: &[u8]) -> &'static str {
    read_mem(gz, "bookworm").unwrap_err().code
}

fn records(r: &debian::Read) -> Vec<(String, String, String, String)> {
    r.feed
        .records
        .iter()
        .map(|x| {
            assert_eq!(x.cves, std::slice::from_ref(&x.id));
            assert_eq!(x.published, "2026-12-02");
            (
                x.release.clone(),
                x.package.clone(),
                x.id.clone(),
                x.fixed.clone(),
            )
        })
        .collect()
}

fn row(r: &str, p: &str, id: &str, f: &str) -> (String, String, String, String) {
    (r.into(), p.into(), id.into(), f.into())
}

#[test]
fn only_the_host_release_fixed_versions_become_records() {
    let file = gz(&bytes(&tracker()));
    let r = read_mem(&file, "bookworm").unwrap();
    assert_eq!(
        records(&r),
        [
            row(
                "bookworm",
                "pezate-demo-alpha",
                "CVE-2099-0001",
                "1.0-1+deb12u1"
            ),
            row(
                "bookworm",
                "pezate-demo-beta",
                "CVE-2099-0010",
                "2:2.0-3+deb12u2"
            ),
        ]
    );
    assert_eq!(
        r.counts,
        DebianCounts {
            not_fixed: 1,
            not_affected: 1,
            no_dsa: 1,
            postponed: 1,
            ignored: 1,
            undetermined: 1,
            temp: 1,
            skipped_keys: 0,
            unreadable_fixed: 0,
        }
    );
    assert!(r.skipped_key_names.is_empty());
    assert_eq!(r.feed.source, "debian-tracker");
    assert_eq!(r.packages, 2);
    // The hash is of the compressed bytes, as the fetcher records it.
    assert_eq!(r.sha256, pezate_plan_model::hash_bytes(&file));
    assert_eq!(r.feed.input_sha256, r.sha256);
    assert_eq!(r.bytes, file.len() as u64);
    assert_eq!(r.json_bytes, bytes(&tracker()).len() as u64);

    let t = read_mem(&file, "trixie").unwrap();
    assert_eq!(
        records(&t),
        [row("trixie", "pezate-demo-alpha", "CVE-2099-0001", "1.1-1")]
    );
    assert_eq!(
        t.counts,
        DebianCounts {
            not_fixed: 1,
            temp: 1,
            ..Default::default()
        }
    );
}

/// The same data in stored blocks, and with a file name in the header
/// (FLG.FNAME), reads the same.
#[test]
fn stored_blocks_and_a_file_name_read_the_same() {
    let data = bytes(&tracker());
    let a = read_mem(&gz(&data), "bookworm").unwrap();
    let b = read_mem(&gz_stored(&data), "bookworm").unwrap();
    assert_eq!(a.feed.records, b.feed.records);
    let named = [
        header(0x08, b"tracker.json\0"),
        deflated(&data),
        trailer(&data),
    ]
    .concat();
    let c = read_mem(&named, "bookworm").unwrap();
    assert_eq!(a.feed.records, c.feed.records);
}

/// A gzip failure refuses the whole file with the reader's code, and
/// with no hash (the file was not read to a good end). Every code of
/// the reader is in `tests/gzip.rs`; these show that they reach the
/// refusal.
#[test]
fn a_gzip_failure_refuses_the_file() {
    let good = gz(&bytes(&tracker()));
    let n = good.len();
    let mut crc = good.clone();
    crc[n - 8] ^= 0x01;
    let spaces = gz(&vec![b' '; 2 * 1024 * 1024]);
    for (file, code) in [
        (crc, gzip::GZIP_CRC),
        ([good.clone(), vec![0]].concat(), gzip::GZIP_TRAILING),
        (good[..n / 2].to_vec(), gzip::GZIP_TRUNCATED),
        (b"{}".to_vec(), gzip::GZIP_HEADER),
        (spaces, gzip::GZIP_RATIO),
    ] {
        let r = read_mem(&file, "bookworm").unwrap_err();
        assert_eq!((r.code, r.sha256), (code, None));
    }
    // Under the ratio floor a high ratio is fine (whitespace around a
    // value).
    let small = [vec![b' '; 512 * 1024], b"{}".to_vec()].concat();
    assert!(read_mem(&gz(&small), "bookworm").is_ok());
}

/// The JSON is read strictly: each content refusal, and the whole file
/// refused for one bad package.
#[test]
fn the_json_is_read_strictly() {
    let cases: &[(&str, Value, &str)] = &[
        ("bad_type", json!([1]), "top level not an object"),
        (
            "bad_package",
            json!({"Pezate-Demo": {}}),
            "a package name not by the Debian rules",
        ),
        (
            debian::BAD_ISSUE,
            json!({"pezate-demo-x": {"CVE-99-1": {"releases": {}}}}),
            "a CVE- name that is not a CVE id",
        ),
        (
            debian::BAD_ISSUE,
            json!({"pezate-demo-x": {"TEMP-a/b": {"releases": {}}}}),
            "a TEMP- name not of its shape",
        ),
        (
            "bad_type",
            json!({"pezate-demo-x": {"CVE-2099-0001": {"releases": {
                "bookworm": {"status": "open", "next_point_update": "x"}}}}}),
            "next_point_update not a bool",
        ),
        (
            debian::BAD_STATUS,
            json!({"pezate-demo-x": {"CVE-2099-0001": {"releases": {
                "bookworm": {"status": "reopened", "extra": 1}}}}}),
            "a status not known, beside a skipped key",
        ),
        (
            "missing_releases",
            json!({"pezate-demo-x": {"CVE-2099-0001": {"scope": "local"}}}),
            "no releases",
        ),
        (
            "bad_release",
            json!({"pezate-demo-x": {"CVE-2099-0001": {"releases": {"Book Worm": {}}}}}),
            "a release name not a codename",
        ),
        (
            debian::BAD_STATUS,
            json!({"pezate-demo-x": {"CVE-2099-0001": {"releases": {
                "sid": {"status": "fixed"}}}}}),
            "a status not known, in another release too",
        ),
        (
            debian::BAD_NODSA_REASON,
            json!({"pezate-demo-x": {"CVE-2099-0001": {"releases": {
                "bookworm": {"status": "open", "nodsa": "x", "nodsa_reason": "later"}}}}}),
            "a nodsa_reason not known",
        ),
        (
            "bad_version",
            json!({"pezate-demo-x": {"CVE-2099-0001": {"releases": {
                "bookworm": {"status": "resolved", "fixed_version": "1.0 1"}}}}}),
            "a fixed version not by Debian Policy, over 1% of the fixed versions",
        ),
        (
            "bad_type",
            json!({"pezate-demo-x": {"CVE-2099-0001": {"releases": {
                "bookworm": {"status": "resolved", "fixed_version": 1}}}}}),
            "a fixed version that is not a string",
        ),
        (
            "missing_fixed_version",
            json!({"pezate-demo-x": {"CVE-2099-0001": {"releases": {
                "bookworm": {"status": "resolved"}}}}}),
            "resolved with no fixed version",
        ),
        (
            "bad_type",
            json!({"pezate-demo-x": {"CVE-2099-0001": {"description": 1, "releases": {}}}}),
            "a dropped value of another type",
        ),
        (
            "bad_type",
            json!({"pezate-demo-x": {"CVE-2099-0001": {"releases": {}, "debianbug": "1"}}}),
            "a bug number that is not a number",
        ),
    ];
    for (code, v, why) in cases {
        let mut doc = tracker();
        if let (Some(m), Some(add)) = (doc.as_object_mut(), v.as_object()) {
            m.extend(add.clone());
        } else {
            doc = v.clone();
        }
        let r = read_mem(&gz(&bytes(&doc)), "bookworm").unwrap_err();
        assert_eq!(r.code, *code, "{why}");
        // The file was read to its end: the refusal has its hash.
        assert!(r.sha256.is_some(), "{why}");
    }
    let dup = br#"{"pezate-demo-a": {}, "pezate-demo-a": {}}"#;
    assert_eq!(code_of(&gz(dup)), "duplicate_key");
    assert_eq!(code_of(&gz(b"{\"a\":")), "bad_json");
}

/// The tracker with keys the reader does not know at the three levels
/// below a package, and `next_point_update` (known) in releases.
fn tracker_with_extra_keys() -> Value {
    let mut doc = tracker();
    let alpha = doc["pezate-demo-alpha"].as_object_mut().unwrap();
    // Package level: members that are not issues.
    alpha.insert(
        "DSA-0000-1".into(),
        json!({"releases": {"bookworm": {"status": "resolved", "fixed_version": "9.9-9"}}}),
    );
    alpha.insert("notes".into(), json!("pezate-skipped-canary-1"));
    // Issue level.
    let i1 = alpha["CVE-2099-0001"].as_object_mut().unwrap();
    i1.insert("notes".into(), json!({"text": "pezate-skipped-canary-2"}));
    i1.insert("Bad Key!".into(), json!("pezate-skipped-canary-3"));
    // Release level: the real tracker's key, and an unknown one.
    let b1 = i1["releases"]["bookworm"].as_object_mut().unwrap();
    b1.insert("next_point_update".into(), json!(true));
    b1.insert("extra_field".into(), json!(["pezate-skipped-canary-4"]));
    doc["pezate-demo-beta"]["CVE-2099-0010"]["releases"]["bookworm"]
        .as_object_mut()
        .unwrap()
        .insert("next_point_update".into(), json!(false));
    doc
}

/// `next_point_update` (a bool) is accepted, and keys not known at the
/// package, issue and release levels are skipped and counted: the feed
/// and the other counts are those of the file without them, and no
/// skipped value reaches the feed.
#[test]
fn unknown_keys_are_skipped_and_counted() {
    let plain = read_mem(&gz(&bytes(&tracker())), "bookworm").unwrap();
    let doc = tracker_with_extra_keys();
    let r = read_mem(&gz(&bytes(&doc)), "bookworm").unwrap();
    assert_eq!(r.feed.records, plain.feed.records);
    assert_eq!(
        r.counts,
        DebianCounts {
            skipped_keys: 5,
            ..plain.counts
        }
    );
    // Named: only those of `^[a-z_]{1,32}$`; `DSA-0000-1` and
    // `Bad Key!` are counted, not named.
    assert_eq!(r.skipped_key_names, ["extra_field", "notes"]);
    let feed = serde_json::to_string(&r.feed).unwrap();
    assert!(!feed.contains("canary"), "{feed}");
    assert!(!feed.contains("9.9-9"), "{feed}");
    assert!(!feed.contains("next_point_update"), "{feed}");
    assert_eq!(
        serde_json::to_value(&r.feed.records).unwrap(),
        serde_json::to_value(&plain.feed.records).unwrap()
    );

    // Only `next_point_update`: nothing skipped at all.
    let mut only = tracker();
    only["pezate-demo-alpha"]["CVE-2099-0001"]["releases"]["bookworm"]
        .as_object_mut()
        .unwrap()
        .insert("next_point_update".into(), json!(true));
    let o = read_mem(&gz(&bytes(&only)), "bookworm").unwrap();
    assert_eq!(o.counts, plain.counts);
    assert_eq!(o.feed.records, plain.feed.records);
    assert!(o.skipped_key_names.is_empty());
}

/// The count of skipped keys reaches the run, the audit line and the
/// status file; the names reach the audit line only; no value reaches
/// any of them or the feed file.
#[test]
fn skipped_keys_reach_the_audit_and_the_status() {
    let d = Dir::new("debian-skipped");
    let file = gz(&bytes(&tracker_with_extra_keys()));
    fetched(&d, &file, Some(LAST_MODIFIED));
    let (ran, events) = run(&d, &HostRelease::Debian("bookworm"));
    let c = ran.debian.unwrap();
    assert_eq!(c.skipped_keys, 5);
    assert_eq!(events[1].0, "source_read");
    assert_eq!(events[1].1["skipped_keys"], 5);
    assert_eq!(
        events[1].1["skipped_key_names"],
        json!(["extra_field", "notes"])
    );
    for (_, v) in &events {
        let t = v.to_string();
        assert!(!t.contains("canary") && !t.contains("Bad Key"), "{t}");
    }
    let s = status(&d, &ran);
    let e = s.source("debian-tracker").unwrap();
    assert_eq!(e.debian_counts, Some(c));
    let on_disk = std::fs::read_to_string(d.status().join(COLLECT_STATUS_FILE)).unwrap();
    assert!(on_disk.contains("\"skipped_keys\": 5") || on_disk.contains("\"skipped_keys\":5"));
    assert!(!on_disk.contains("extra_field") && !on_disk.contains("canary"));
    for f in std::fs::read_dir(d.feeds()).unwrap() {
        let t = std::fs::read_to_string(f.unwrap().path()).unwrap();
        assert!(!t.contains("canary") && !t.contains("9.9-9"));
        assert!(!t.contains("next_point_update") && !t.contains("extra_field"));
    }

    // A file with none: the status has no `skipped_keys` at all.
    let d = Dir::new("debian-skipped-none");
    fetched(&d, &gz(&bytes(&tracker())), Some(LAST_MODIFIED));
    let (ran, events) = run(&d, &HostRelease::Debian("bookworm"));
    assert_eq!(events[1].1["skipped_keys"], 0);
    assert_eq!(events[1].1["skipped_key_names"], json!([]));
    assert_eq!(events[1].1["unreadable_fixed"], 0);
    status(&d, &ran);
    let on_disk = std::fs::read_to_string(d.status().join(COLLECT_STATUS_FILE)).unwrap();
    assert!(!on_disk.contains("skipped_keys"));
    assert!(!on_disk.contains("unreadable_fixed"));
}

/// A fixed version that does not parse by Debian Policy 5.6.12 and is
/// distinctive enough to be found anywhere it leaks: it ends in `-`, so
/// its Debian revision is empty.
const UNREADABLE: &str = "9pezatecanary-";

/// `n` `resolved` entries with a good fixed version, in `sid` only (so
/// they make no record for a bookworm or trixie host), spread over
/// packages of at most 500 issues.
fn filler(doc: &mut Value, n: usize) {
    let m = doc.as_object_mut().unwrap();
    for i in 0..n {
        let pkg = format!("pezate-demo-fill{}", i / 500);
        let issues = m.entry(pkg).or_insert_with(|| json!({}));
        issues.as_object_mut().unwrap().insert(
            format!("CVE-2099-{}", 100_000 + i),
            json!({"releases": {"sid": {"status": "resolved", "fixed_version": "1.0-1"}}}),
        );
    }
}

/// `n` `resolved` entries of the release `rel` whose fixed version does
/// not parse, in the package `pezate-demo-delta`.
fn unreadable(doc: &mut Value, n: usize, rel: &str) {
    let m = doc.as_object_mut().unwrap();
    let issues = m
        .entry("pezate-demo-delta")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .unwrap();
    for i in 0..n {
        issues.insert(
            format!("CVE-2099-{}", 200_000 + i),
            json!({"releases": {rel: {"status": "resolved", "fixed_version": UNREADABLE,
                                      "urgency": "medium"}}}),
        );
    }
}

/// One `resolved` entry whose fixed version ends in `-`: the file is
/// accepted, the entry is kept as not fixed (no record, never fixed,
/// never not affected), the count is 1, and the rest of the file reads
/// as without it.
#[test]
fn one_unreadable_fixed_version_is_read_as_not_fixed() {
    let mut base = tracker();
    filler(&mut base, 99);
    let plain = read_mem(&gz(&bytes(&base)), "bookworm").unwrap();
    assert_eq!(plain.counts.unreadable_fixed, 0);
    let mut doc = base.clone();
    unreadable(&mut doc, 1, "bookworm");
    // 1 of 104 resolved entries with a fixed version (4 + 99 + 1).
    let r = read_mem(&gz(&bytes(&doc)), "bookworm").unwrap();
    assert_eq!(r.feed.records, plain.feed.records);
    assert!(r
        .feed
        .records
        .iter()
        .all(|x| x.package != "pezate-demo-delta"));
    assert_eq!(
        r.counts,
        DebianCounts {
            not_fixed: plain.counts.not_fixed + 1,
            unreadable_fixed: 1,
            ..plain.counts
        }
    );
    assert_eq!(r.counts.not_affected, plain.counts.not_affected);
    assert_eq!(r.counts.open(), plain.counts.open() + 1);
    let feed = serde_json::to_string(&r.feed).unwrap();
    assert!(!feed.contains("canary"), "{feed}");
    assert!(!feed.contains("CVE-2099-200000"), "{feed}");

    // Another host release: counted for the whole file, but not in
    // that release's not fixed.
    let t_plain = read_mem(&gz(&bytes(&base)), "trixie").unwrap();
    let t = read_mem(&gz(&bytes(&doc)), "trixie").unwrap();
    assert_eq!(t.feed.records, t_plain.feed.records);
    assert_eq!(
        t.counts,
        DebianCounts {
            unreadable_fixed: 1,
            ..t_plain.counts
        }
    );
}

/// Over 64 fixed versions that do not parse refuse the whole file with
/// `bad_version`, however many good ones there are; 64 do not.
#[test]
fn over_64_unreadable_fixed_versions_refuse_the_file() {
    let mut doc = tracker();
    filler(&mut doc, 7_000);
    let mut ok = doc.clone();
    unreadable(&mut ok, 64, "sid");
    let r = read_mem(&gz(&bytes(&ok)), "bookworm").unwrap();
    assert_eq!(r.counts.unreadable_fixed, 64);
    unreadable(&mut doc, 65, "sid");
    let e = read_mem(&gz(&bytes(&doc)), "bookworm").unwrap_err();
    assert_eq!(e.code, "bad_version");
    assert_eq!(e.code, debian::BAD_VERSION);
    assert!(e.sha256.is_some());
}

/// Over 1% of the `resolved` entries with a fixed version (the
/// unreadable ones included) refuse the whole file with `bad_version`;
/// exactly 1% does not.
#[test]
fn over_one_percent_unreadable_fixed_versions_refuse_the_file() {
    // tracker() has 4 resolved entries with a fixed version other
    // than 0.
    let mut ok = tracker();
    filler(&mut ok, 194);
    unreadable(&mut ok, 2, "bookworm");
    // 2 of 200: 1%.
    let r = read_mem(&gz(&bytes(&ok)), "bookworm").unwrap();
    assert_eq!(r.counts.unreadable_fixed, 2);
    let mut over = tracker();
    filler(&mut over, 193);
    unreadable(&mut over, 2, "bookworm");
    // 2 of 199.
    let e = read_mem(&gz(&bytes(&over)), "bookworm").unwrap_err();
    assert_eq!(e.code, "bad_version");
    assert!(e.sha256.is_some());
    // One alone in a small file.
    let mut one = tracker();
    unreadable(&mut one, 1, "sid");
    assert_eq!(code_of(&gz(&bytes(&one))), "bad_version");
    // A bad package elsewhere still refuses with its own code.
    let mut both = over.clone();
    both.as_object_mut()
        .unwrap()
        .insert("Pezate-Demo".into(), json!({}));
    assert_eq!(code_of(&gz(&bytes(&both))), "bad_package");
}

/// The count of unreadable fixed versions reaches the run, the audit
/// line and the status file; the value, the package and the CVE reach
/// none of them nor the feed file.
#[test]
fn unreadable_fixed_reaches_the_audit_and_the_status_as_a_count() {
    let d = Dir::new("debian-unreadable");
    let mut doc = tracker();
    filler(&mut doc, 99);
    unreadable(&mut doc, 1, "bookworm");
    fetched(&d, &gz(&bytes(&doc)), Some(LAST_MODIFIED));
    let (ran, events) = run(&d, &HostRelease::Debian("bookworm"));
    let c = ran.debian.unwrap();
    assert_eq!((c.unreadable_fixed, c.not_fixed), (1, 2));
    assert_eq!(events[1].0, "source_read");
    assert_eq!(events[1].1["unreadable_fixed"], 1);
    for (_, v) in &events {
        let t = v.to_string();
        assert!(!t.contains("canary"), "{t}");
        assert!(!t.contains("pezate-demo-delta"), "{t}");
        assert!(!t.contains("CVE-2099-200000"), "{t}");
    }
    let s = status(&d, &ran);
    assert_eq!(s.source("debian-tracker").unwrap().debian_counts, Some(c));
    let on_disk = std::fs::read_to_string(d.status().join(COLLECT_STATUS_FILE)).unwrap();
    assert!(
        on_disk.contains("\"unreadable_fixed\": 1") || on_disk.contains("\"unreadable_fixed\":1"),
        "{on_disk}"
    );
    assert!(!on_disk.contains("canary") && !on_disk.contains("pezate-demo-delta"));
    for f in std::fs::read_dir(d.feeds()).unwrap() {
        let t = std::fs::read_to_string(f.unwrap().path()).unwrap();
        assert!(!t.contains("canary") && !t.contains("pezate-demo-delta"));
        assert!(!t.contains("CVE-2099-200000"));
    }
}

/// An upgrade step justified only by an entry whose fixed version was
/// not readable is refused by the planner's checks of the answer
/// (`pezated_plan::accept`): the entry made no record, so its CVE is not
/// among the package's facts (`unknown_cve`), and a package with only
/// such an entry is not affected at all (`package_not_affected`). The
/// same answer for a readable entry is accepted.
#[test]
fn the_planner_refuses_an_upgrade_justified_only_by_an_unreadable_entry() {
    let d = Dir::new("debian-unreadable-plan");
    let mut doc = json!({
        "openssl": {
            "CVE-2099-0301": {"releases": {"bookworm": {
                "status": "resolved", "fixed_version": "3.0.15-1~deb12u2"}}},
            "CVE-2099-0302": {"releases": {"bookworm": {
                "status": "resolved", "fixed_version": "3.0.16-"}}}},
        "nginx": {
            "CVE-2099-0303": {"releases": {"bookworm": {
                "status": "resolved", "fixed_version": "1.22.1-"}}}}
    });
    filler(&mut doc, 200);
    fetched(&d, &gz(&bytes(&doc)), Some(LAST_MODIFIED));
    let (ran, _) = run(&d, &HostRelease::Debian("bookworm"));
    assert_eq!(ran.debian.unwrap().unreadable_fixed, 2);

    let deb = pezate_pkgver::Format::Deb;
    let db = pezate_pkgdb::parse_dpkg_status(
        b"Package: openssl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 3.0.15-1~deb12u1\n\nPackage: nginx\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.22.1-9\n",
    )
    .unwrap();
    let cfg =
        pezate_config::parse(&std::fs::read(common::plan_fixture("pezate.toml")).unwrap()).unwrap();
    let feeds = pezated_plan::feeds::read_dir(&d.feeds(), me(), deb).unwrap();
    let host = pezated_plan::feeds::Host {
        db: &db,
        running_release: None,
    };
    let (adv, _) =
        pezated_plan::feeds::advisories_for_host(&feeds, "bookworm", deb, &host).unwrap();
    let header = pezated_plan::Header::new(
        "pp-20261122-0001",
        "0123456789abcdef0123456789abcdef",
        "2026-11-22T03:00:00Z",
        "2026-11-23T03:00:00Z",
    );
    let facts = pezated_plan::gather(&db, &adv, &cfg.allow, header).unwrap();
    let affected: Vec<(&str, Vec<&str>, &str)> = facts
        .advisories
        .iter()
        .map(|f| {
            (
                f.package.as_str(),
                f.cves.iter().map(String::as_str).collect(),
                f.fixed.as_str(),
            )
        })
        .collect();
    assert_eq!(
        affected,
        [("openssl", vec!["CVE-2099-0301"], "3.0.15-1~deb12u2")]
    );

    let h = &facts.header;
    let answer = |name: &str, from: &str, to: &str, cve: &str| {
        json!({
            "schema": "procedure/v1", "plan_id": h.plan_id, "host_id": h.host_id,
            "created_at": h.created_at, "expires_at": h.expires_at,
            "inventory_hash": h.inventory_hash,
            "explain": "Upgrade the package to the fixed version.",
            "steps": [
                {"op": "snapshot"},
                {"op": "package", "action": "upgrade", "name": name, "from": from,
                 "to": to, "cves": [cve]}
            ]
        })
        .to_string()
    };
    let req = pezated_plan::build_request(&facts, "test-model").unwrap();
    let take = |text: String| {
        let resp = pezated_plan::Response {
            text,
            input_tokens: 1,
            output_tokens: 1,
        };
        pezated_plan::accept(&facts, &req, &resp).map_err(|e| (e.code, e.step))
    };
    // The readable entry justifies its upgrade.
    let ok = take(answer(
        "openssl",
        "3.0.15-1~deb12u1",
        "3.0.15-1~deb12u2",
        "CVE-2099-0301",
    ));
    assert!(ok.is_ok(), "{ok:?}");
    // The unreadable entry of an affected package: its CVE is unknown.
    assert_eq!(
        take(answer(
            "openssl",
            "3.0.15-1~deb12u1",
            "3.0.16-1",
            "CVE-2099-0302"
        ))
        .unwrap_err(),
        ("unknown_cve", Some(1))
    );
    // A package whose only entry is unreadable is not affected.
    assert_eq!(
        take(answer("nginx", "1.22.1-9", "1.22.1-10", "CVE-2099-0303")).unwrap_err(),
        ("package_not_affected", Some(1))
    );
}

fn private(path: &std::path::Path, bytes: &[u8]) {
    let _ = std::fs::remove_file(path);
    std::fs::write(path, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// The file is opened as the fetcher's other files: no link, not
/// writable by others, within the input bound.
#[test]
fn the_file_is_opened_strictly() {
    let d = Dir::new("debian-open");
    let path = d.input().join(debian::INPUT);
    let read = || debian::read(&d.input(), me(), "bookworm", "2026-12-02");
    assert_eq!(read().unwrap_err().code, "source_missing");
    private(&path, &gz(&bytes(&tracker())));
    assert_eq!(read().unwrap().feed.records.len(), 2);
    assert_eq!(
        debian::read(&d.input(), me() + 1, "bookworm", "2026-12-02")
            .unwrap_err()
            .code,
        "source_wrong_owner"
    );
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o622)).unwrap();
    assert_eq!(read().unwrap_err().code, "source_writable");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let other = d.input().join("elsewhere.gz");
    std::fs::rename(&path, &other).unwrap();
    std::os::unix::fs::symlink(&other, &path).unwrap();
    assert_eq!(read().unwrap_err().code, "source_not_file");
    std::fs::remove_file(&path).unwrap();
    // Over 48 MiB (a sparse file): refused before any byte is read.
    let f = std::fs::File::create(&path).unwrap();
    f.set_len(GZ_LIMITS.max_input + 1).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(read().unwrap_err().code, gzip::GZIP_INPUT_TOO_LARGE);
}

const FETCHED: &str = "2026-12-02T10:00:00Z";
const NOW: &str = "2026-12-02T10:05:00Z";
const LAST_MODIFIED: &str = "Wed, 02 Dec 2026 09:00:00 GMT";

fn secs(t: &str) -> u64 {
    u64::try_from(pezated_collect::time::parse_time(t).unwrap()).unwrap()
}

/// What the fetcher will leave: the compressed file, its record (the
/// SHA-256 of the compressed bytes) and its state with Last-Modified.
fn fetched(d: &Dir, file: &[u8], last_modified: Option<&str>) {
    private(&d.input().join(debian::INPUT), file);
    let rec = Record {
        schema: "pezate-fetch-record/1".to_string(),
        source: "debian-tracker".to_string(),
        url: "https://tracker.invalid/data/json".to_string(),
        file: debian::INPUT.to_string(),
        fetched: FETCHED.to_string(),
        bytes: file.len() as u64,
        sha256: pezate_plan_model::hash_bytes(file),
    };
    private(&d.input().join(debian::RECORD), &rec.encode().unwrap());
    let mut st = State::default();
    st.sources.insert(
        "debian-tracker".to_string(),
        SourceState {
            last_attempt: Some(secs(FETCHED)),
            last_success: Some(secs(FETCHED)),
            last_modified: last_modified.map(str::to_string),
            ..Default::default()
        },
    );
    private(&d.fetch().join("fetch-state.json"), &st.encode().unwrap());
}

type Events = Vec<(&'static str, Value)>;

fn run(d: &Dir, release: &HostRelease) -> (pezated_collect::collect::Ran, Events) {
    let (input, feeds, fetch) = (d.input(), d.feeds(), d.fetch());
    let mut events = Vec::new();
    let ran = run_at(
        &RunAt {
            input: &input,
            feed: &feeds,
            fetch_state: &fetch,
            uid: me(),
            now: NOW,
            usn_db: UsnDb::Off,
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

fn status(d: &Dir, ran: &pezated_collect::collect::Ran) -> CollectStatus {
    let dirs = pezated_collect::collect::StatusDirs {
        status: &d.status(),
        input: &d.input(),
        fetch_state: &d.fetch(),
    };
    run_status_osv(
        &dirs,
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

/// One run on a bookworm host: the feed is written from the compressed
/// file, the planner reads it, and the status file says it is fresh
/// (the record's SHA-256 is of the compressed bytes) with the counts.
#[test]
fn a_run_writes_the_feed_and_the_counts() {
    let d = Dir::new("debian-run");
    let file = gz(&bytes(&tracker()));
    fetched(&d, &file, Some(LAST_MODIFIED));
    let (ran, events) = run(&d, &HostRelease::Debian("bookworm"));
    let c = ran.debian.unwrap();
    assert_eq!((c.not_fixed, c.no_dsa, c.temp, c.open()), (1, 1, 1, 5));
    let [Outcome::Written {
        source,
        input,
        records,
        newest_published,
        ..
    }] = &ran.outcomes[..]
    else {
        panic!("{:?}", ran.outcomes);
    };
    assert_eq!(
        (*source, *input, *records),
        ("debian-tracker", "debian-tracker", 2)
    );
    assert_eq!(newest_published["bookworm"], "2026-12-02");
    assert_eq!(
        events[0],
        (
            "collect_started",
            json!({"sources": ["debian-tracker"], "release": "bookworm"})
        )
    );
    assert_eq!(events[1].0, "source_read");
    assert_eq!(events[1].1["sha256"], pezate_plan_model::hash_bytes(&file));
    assert_eq!(events[1].1["not_fixed"], 1);
    assert_eq!(events[1].1["published"], "2026-12-02");
    assert_eq!(events[2].0, "feed_written");
    // The input is the source's own: not named.
    assert!(events[2].1.get("input").is_none());

    // The planner's reader takes the feed as it is.
    let feeds =
        pezated_plan::feeds::read_dir(&d.feeds(), me(), pezate_pkgver::Format::Deb).unwrap();
    assert_eq!(feeds.len(), 1);
    assert_eq!(feeds[0].feed.source, "debian-tracker");
    assert_eq!(feeds[0].feed.records.len(), 2);

    let s = status(&d, &ran);
    let e = s.source("debian-tracker").unwrap();
    assert_eq!(e.last_result, "written");
    assert_eq!(e.last_success.as_deref(), Some(FETCHED));
    assert_eq!(e.records, Some(2));
    assert_eq!(e.debian_counts, Some(c));
    let on_disk =
        CollectStatus::parse(&std::fs::read(d.status().join(COLLECT_STATUS_FILE)).unwrap())
            .unwrap();
    assert_eq!(on_disk, s);

    // A later refusal keeps the feed, and the status keeps the counts
    // of the feed in place.
    let mut bad = file.clone();
    let n = bad.len();
    bad[n - 8] ^= 1;
    fetched(&d, &bad, Some(LAST_MODIFIED));
    let (ran, events) = run(&d, &HostRelease::Debian("bookworm"));
    assert!(matches!(
        ran.outcomes[..],
        [Outcome::Refused {
            code: gzip::GZIP_CRC,
            ..
        }]
    ));
    assert_eq!(ran.debian, None);
    assert_eq!(
        events[1],
        (
            "source_refused",
            json!({"source": "debian-tracker", "code": "gzip_crc"})
        )
    );
    let s2 = status(&d, &ran);
    let e2 = s2.source("debian-tracker").unwrap();
    assert_eq!(e2.last_result, "gzip_crc");
    assert_eq!(e2.debian_counts, Some(c));
    assert_eq!(e2.records, Some(2));
}

/// A tracker with nothing fixed for the release writes an empty feed,
/// and the run and the status still have the counts.
#[test]
fn nothing_fixed_still_has_the_counts() {
    let d = Dir::new("debian-empty");
    let doc = json!({"pezate-demo-gamma": {"CVE-2099-0100": {"releases": {
        "bookworm": {"status": "open"}}}}});
    fetched(&d, &gz(&bytes(&doc)), Some(LAST_MODIFIED));
    let (ran, _) = run(&d, &HostRelease::Debian("bookworm"));
    assert!(matches!(
        ran.outcomes[..],
        [Outcome::Written { records: 0, .. }]
    ));
    assert_eq!(ran.debian.unwrap().not_fixed, 1);
    let s = status(&d, &ran);
    let e = s.source("debian-tracker").unwrap();
    assert_eq!(e.records, Some(0));
    assert_eq!(e.debian_counts.unwrap().not_fixed, 1);
}

/// The date comes from the fetcher's Last-Modified: none, or one that is
/// not an IMF-fixdate, refuses the file with its own code.
#[test]
fn the_date_is_the_last_modified() {
    let d = Dir::new("debian-date");
    let file = gz(&bytes(&tracker()));
    fetched(&d, &file, None);
    let (ran, events) = run(&d, &HostRelease::Debian("bookworm"));
    assert!(matches!(
        ran.outcomes[..],
        [Outcome::Refused {
            code: debian::LAST_MODIFIED_MISSING,
            ..
        }]
    ));
    assert_eq!(events[1].1["sha256"], pezate_plan_model::hash_bytes(&file));
    fetched(&d, &file, Some("2026-12-02T09:00:00Z"));
    let (ran, _) = run(&d, &HostRelease::Debian("bookworm"));
    assert!(matches!(
        ran.outcomes[..],
        [Outcome::Refused {
            code: debian::LAST_MODIFIED_BAD,
            ..
        }]
    ));
    // A missing file says so first.
    std::fs::remove_file(d.input().join(debian::INPUT)).unwrap();
    fetched_state_only(&d);
    let (ran, _) = run(&d, &HostRelease::Debian("bookworm"));
    assert!(matches!(
        ran.outcomes[..],
        [Outcome::Refused {
            code: "source_missing",
            ..
        }]
    ));
}

/// When the fetcher's state marks the source `off` (root's setting), the
/// file is not read, the last feed stays, and the status file says
/// `source_off`, never a feed with no record.
#[test]
fn a_source_turned_off_is_not_read() {
    let d = Dir::new("debian-off");
    let file = gz(&bytes(&tracker()));
    fetched(&d, &file, Some(LAST_MODIFIED));
    let (ran, _) = run(&d, &HostRelease::Debian("bookworm"));
    assert!(matches!(ran.outcomes[..], [Outcome::Written { .. }]));
    let feed = std::fs::read(d.feeds().join("debian-tracker.json")).unwrap();
    let path = d.fetch().join("fetch-state.json");
    let mut st: State = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    st.sources.get_mut("debian-tracker").unwrap().off = true;
    let bytes_off = st.encode().unwrap();
    assert!(String::from_utf8_lossy(&bytes_off).contains(r#""off":true"#));
    private(&path, &bytes_off);
    let (ran, events) = run(&d, &HostRelease::Debian("bookworm"));
    assert!(matches!(
        ran.outcomes[..],
        [Outcome::Refused {
            source: "debian-tracker",
            code: "source_off",
            ..
        }]
    ));
    assert_eq!(
        events[1],
        (
            "source_refused",
            json!({"source": "debian-tracker", "code": "source_off"})
        )
    );
    assert!(ran.debian.is_none());
    assert_eq!(
        std::fs::read(d.feeds().join("debian-tracker.json")).unwrap(),
        feed
    );
    let s = status(&d, &ran);
    assert_eq!(
        s.source("debian-tracker").unwrap().last_result,
        "source_off"
    );
    // A row that is not off writes no `off` key: the file reads as
    // before the key existed.
    st.sources.get_mut("debian-tracker").unwrap().off = false;
    assert!(!String::from_utf8_lossy(&st.encode().unwrap()).contains("off"));
}

fn fetched_state_only(d: &Dir) {
    private(
        &d.fetch().join("fetch-state.json"),
        &State::default().encode().unwrap(),
    );
}

/// A Debian release the tracker is not read for is refused for the
/// Debian feed, and nothing is read.
#[test]
fn another_debian_release_is_refused() {
    let d = Dir::new("debian-unknown");
    let (ran, events) = run(&d, &HostRelease::DebianUnknown(Some("forky".to_string())));
    assert!(matches!(
        ran.outcomes[..],
        [Outcome::Refused {
            source: "debian-tracker",
            input: "debian-tracker",
            code: "release_unknown"
        }]
    ));
    assert_eq!(
        events,
        [
            ("collect_started", json!({"sources": ["debian-tracker"]})),
            (
                "release_refused",
                json!({"source": "debian-tracker", "code": "release_unknown",
                       "release": "forky"})
            )
        ]
    );
    assert!(std::fs::read_dir(d.feeds()).unwrap().next().is_none());
}

/// The binary on a Debian 12 host (os-release `ID=debian`,
/// `VERSION_ID=12`, `VERSION_CODENAME=bookworm`): it reads the tracker's
/// file, writes the feed `debian-tracker`, prints the counts, and the
/// status file has them. On a host with an Ubuntu os-release the same
/// input directory is not read for Debian.
#[test]
fn binary_reads_the_tracker_on_a_debian_host() {
    let d = Dir::new("debian-bin");
    fetched(&d, &gz(&bytes(&tracker())), Some(LAST_MODIFIED));
    let os = b"PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\n";
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_pezated-collect"))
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
        .arg(common::os_root(&d.0, os))
        .arg("--os-release-owner")
        .arg(me().to_string())
        .arg("--distro-info-dir")
        .arg(common::fixture("distro-info"))
        .args(["--now", NOW])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("debian-tracker: 2 records written"),
        "{stdout}"
    );
    assert!(
        stdout.contains(
            "debian-tracker: 5 issues the Debian tracker lists with no fixed version for this release; they are not in any plan (not_fixed=1 no_dsa=1 postponed=1 ignored=1 undetermined=1; not_affected=1 temp=1)"
        ),
        "{stdout}"
    );
    assert!(d.feeds().join("debian-tracker.json").is_file());
    assert!(!d.feeds().join("ubuntu-usn.json").exists());
    let s = CollectStatus::parse(&std::fs::read(d.status().join(COLLECT_STATUS_FILE)).unwrap())
        .unwrap();
    let e = s.source("debian-tracker").unwrap();
    assert_eq!(e.last_result, "written");
    assert_eq!(e.newest_published.as_deref(), Some("2026-12-02"));
    assert_eq!(e.debian_counts.unwrap().open(), 5);
    assert!(s.source("ubuntu-usn").is_none());
}

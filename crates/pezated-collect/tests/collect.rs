// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! One run: the audit events, the feed written, and the planner reading
//! the feed directory to the same facts as from the equivalent advisory
//! file.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{fixture, me, plan_fixture, Dir};
use pezated_collect::collect::{run, Outcome};
use pezated_collect::event_kind;
use serde_json::{json, Value};

fn collect(d: &Dir) -> (Vec<Outcome>, Vec<(&'static str, Value)>) {
    let mut events = Vec::new();
    let out = run(&d.input(), &d.feeds(), &mut |k, v| {
        assert!(event_kind::is_known(k));
        events.push((k, v));
        Ok(())
    })
    .unwrap();
    (out, events)
}

#[test]
fn writes_the_feed_and_logs_it() {
    let d = Dir::new("collect-ok");
    d.put("ubuntu-usn.json");
    let (out, events) = collect(&d);
    let input_sha =
        pezate_plan_model::hash_bytes(&std::fs::read(fixture("ubuntu-usn.json")).unwrap());
    let feed = std::fs::read(d.feeds().join("ubuntu-usn.json")).unwrap();
    let feed_sha = pezate_plan_model::hash_bytes(&feed);
    assert_eq!(
        out,
        [Outcome::Written {
            source: "ubuntu-usn",
            input: "ubuntu-usn",
            input_sha256: input_sha.clone(),
            feed_sha256: feed_sha.clone(),
            records: 7,
            newest_published: [("jammy", "2026-11-02"), ("noble", "2026-11-02")]
                .iter()
                .map(|(r, d)| (r.to_string(), d.to_string()))
                .collect(),
            skipped: Default::default(),
            too_large: Default::default(),
        }]
    );
    let bytes = std::fs::metadata(fixture("ubuntu-usn.json")).unwrap().len();
    assert_eq!(
        events,
        [
            ("collect_started", json!({"sources": ["ubuntu-usn"]})),
            (
                "source_read",
                json!({"source": "ubuntu-usn", "sha256": input_sha, "bytes": bytes,
                       "notices": 6, "records": 7, "skipped_no_cve": 1})
            ),
            (
                "feed_written",
                json!({"source": "ubuntu-usn", "file": "ubuntu-usn.json", "sha256": feed_sha,
                       "input_sha256": input_sha, "records": 7})
            ),
        ]
    );
    // The feed is the one the planner's tests read.
    assert_eq!(
        feed,
        std::fs::read(plan_fixture("feeds/ubuntu-usn.json")).unwrap()
    );
}

#[test]
fn refusal_keeps_the_old_feed_and_logs_the_code() {
    let d = Dir::new("collect-refuse");
    d.put("ubuntu-usn.json");
    collect(&d);
    let before = std::fs::read(d.feeds().join("ubuntu-usn.json")).unwrap();
    for (name, code, notice) in [
        ("bad-version.json", "bad_version", json!(0)),
        ("bad-json.json", "bad_json", Value::Null),
    ] {
        d.put(name);
        let sha = pezate_plan_model::hash_bytes(&std::fs::read(fixture(name)).unwrap());
        let (out, events) = collect(&d);
        assert_eq!(
            out,
            [Outcome::Refused {
                source: "ubuntu-usn",
                input: "ubuntu-usn",
                code
            }]
        );
        assert_eq!(
            events[1],
            (
                "source_refused",
                json!({"source": "ubuntu-usn", "code": code, "notice": notice, "sha256": sha})
            )
        );
        assert_eq!(events.len(), 2);
        assert_eq!(
            std::fs::read(d.feeds().join("ubuntu-usn.json")).unwrap(),
            before
        );
    }
}

#[test]
fn missing_source_and_unwritable_feed() {
    let d = Dir::new("collect-missing");
    let (out, events) = collect(&d);
    assert_eq!(
        out,
        [Outcome::Refused {
            source: "ubuntu-usn",
            input: "ubuntu-usn",
            code: "source_missing"
        }]
    );
    assert_eq!(
        events[1],
        (
            "source_refused",
            json!({"source": "ubuntu-usn", "code": "source_missing"})
        )
    );
    // A symlinked source is refused, not followed.
    std::os::unix::fs::symlink(
        fixture("ubuntu-usn.json"),
        d.input().join("ubuntu-usn.json"),
    )
    .unwrap();
    assert_eq!(
        collect(&d).0,
        [Outcome::Refused {
            source: "ubuntu-usn",
            input: "ubuntu-usn",
            code: "source_not_file"
        }]
    );
    std::fs::remove_file(d.input().join("ubuntu-usn.json")).unwrap();
    d.put("ubuntu-usn.json");
    std::fs::remove_dir(d.feeds()).unwrap();
    let mut events = Vec::new();
    let out = run(&d.input(), &d.feeds(), &mut |k, v| {
        events.push((k, v));
        Ok(())
    })
    .unwrap();
    assert_eq!(
        out,
        [Outcome::Failed {
            source: "ubuntu-usn",
            code: "feed_dir_not_dir"
        }]
    );
    assert_eq!(
        events.last().unwrap(),
        &(
            "feed_failed",
            json!({"source": "ubuntu-usn", "code": "feed_dir_not_dir"})
        )
    );
}

#[test]
fn audit_failure_stops_the_run() {
    let d = Dir::new("collect-audit-fail");
    d.put("ubuntu-usn.json");
    let err = run(&d.input(), &d.feeds(), &mut |_, _| Err("full".to_string())).unwrap_err();
    assert_eq!(err, "full");
    assert!(!d.feeds().join("ubuntu-usn.json").exists());
}

/// Collect, read the feed directory as the planner does, and gather: the
/// facts equal those gathered from the equivalent advisory file.
#[test]
fn planner_reads_the_feed_dir_to_the_same_facts() {
    let d = Dir::new("collect-e2e");
    d.put("ubuntu-usn.json");
    collect(&d);
    let deb = pezate_pkgver::Format::Deb;
    let db = pezate_pkgdb::parse_dpkg_status(&std::fs::read(plan_fixture("dpkg-status")).unwrap())
        .unwrap();
    let cfg = pezate_config::parse(&std::fs::read(plan_fixture("pezate.toml")).unwrap()).unwrap();
    let header = pezated_plan::Header::new(
        "pp-20261122-0001",
        "0123456789abcdef0123456789abcdef",
        "2026-11-22T03:00:00Z",
        "2026-11-23T03:00:00Z",
    );
    let feeds = pezated_plan::feeds::read_dir(&d.feeds(), me(), deb).unwrap();
    let from_feed = pezated_plan::feeds::advisories(&feeds, "noble", deb).unwrap();
    let old = pezated_plan::AdvisoryFile::parse(
        &std::fs::read(plan_fixture("advisories-usn.json")).unwrap(),
        deb,
    )
    .unwrap();
    let a = pezated_plan::gather(&db, &from_feed, &cfg.allow, header.clone()).unwrap();
    let b = pezated_plan::gather(&db, &old, &cfg.allow, header).unwrap();
    assert_eq!(a, b);
    // One fact per package, with its open CVEs.
    let affected: Vec<(&str, Vec<&str>, &str)> = a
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
        [
            (
                "libssl3",
                vec!["CVE-2026-19001", "CVE-2026-19002"],
                "3.0.15-1ubuntu0.1"
            ),
            // The regression notice's higher version wins.
            ("nginx", vec!["CVE-2026-19003"], "1.22.1-9ubuntu0.2"),
            (
                "openssl",
                vec!["CVE-2026-19001", "CVE-2026-19002"],
                "3.0.15-1ubuntu0.1"
            ),
        ]
    );
    // Another release, or a release no feed has, gives other answers.
    let jammy = pezated_plan::feeds::advisories(&feeds, "jammy", deb).unwrap();
    assert_eq!(jammy.advisories.len(), 2);
    assert_eq!(
        pezated_plan::feeds::advisories(&feeds, "focal", deb)
            .unwrap_err()
            .code,
        "no_feed_for_release"
    );
}

/// The collector's `feed_written` and the planner's view of the same file
/// carry the same SHA-256, so the two audit logs can be joined.
#[test]
fn feed_written_hash_equals_what_the_planner_reads() {
    let d = Dir::new("collect-join");
    d.put("ubuntu-usn.json");
    let (out, events) = collect(&d);
    let written = &events.iter().find(|(k, _)| *k == "feed_written").unwrap().1;
    let read = pezated_plan::feeds::read_dir(&d.feeds(), me(), pezate_pkgver::Format::Deb).unwrap();
    assert_eq!(read.len(), 1);
    assert_eq!(written["sha256"], json!(read[0].sha256));
    assert_eq!(written["input_sha256"], json!(read[0].feed.input_sha256));
    assert_eq!(written["records"], json!(read[0].feed.records.len()));
    let Outcome::Written { feed_sha256, .. } = &out[0] else {
        panic!("{out:?}");
    };
    assert_eq!(feed_sha256, &read[0].sha256);
}

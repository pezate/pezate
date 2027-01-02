// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The status file at the end of a run: a first run, a refusal that
//! carries the last success forward, a previous file that is not used,
//! no advisory content in the file, its mode, and a failed write.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use common::{fixture, me, Dir};
use pezate_plan_model::collect_status::{CollectStatus, COLLECT_STATUS_FILE};
use pezate_plan_model::feed::Feed;
use pezate_plan_model::os_support::OsSupport;
use pezated_collect::collect::{run, run_status, StatusDirs};
use pezated_collect::{event_kind, os_support};
use serde_json::{json, Value};

type Events = Vec<(&'static str, Value)>;

fn fact() -> OsSupport {
    // Tests call this in parallel: one directory each.
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let d = Dir::new(&format!("fact-{n}"));
    os_support::check(
        os_support::OsReleaseAt {
            root: &common::noble_root(&d.0),
            owner: me(),
        },
        &fixture("distro-info"),
        "2026-11-22",
        90,
    )
}

/// One run at `now`: collect, then write the status. Returns what
/// [`run_status`] returned and the events of the status step only.
fn once_raw(d: &Dir, now: &str) -> (Result<Option<CollectStatus>, String>, Events) {
    let mut sink = |_: &'static str, _: Value| Ok(());
    let outcomes = run(&d.input(), &d.feeds(), &mut sink).unwrap();
    let mut events = Vec::new();
    let (status, input, fetch) = (d.status(), d.input(), d.fetch());
    let dirs = StatusDirs {
        status: &status,
        input: &input,
        fetch_state: &fetch,
    };
    let st = run_status(&dirs, me(), now, &outcomes, Some(&fact()), &mut |k, v| {
        assert!(event_kind::is_known(k));
        events.push((k, v));
        Ok(())
    });
    (st, events)
}

/// [`once_raw`] where the status directory exists: the status written.
fn once(d: &Dir, now: &str) -> (Result<CollectStatus, String>, Events) {
    let (st, events) = once_raw(d, now);
    (st.map(|s| s.expect("status written")), events)
}

fn file(d: &Dir) -> std::path::PathBuf {
    d.status().join(COLLECT_STATUS_FILE)
}

fn read(d: &Dir) -> (Vec<u8>, CollectStatus) {
    let bytes = std::fs::read(file(d)).unwrap();
    let st = CollectStatus::parse(&bytes).unwrap();
    (bytes, st)
}

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o7777
}

#[test]
fn first_run_writes_the_status() {
    let d = Dir::new("status-first");
    d.fetched("ubuntu-usn.json", "2026-11-22T03:00:00Z");
    let (st, events) = once(&d, "2026-11-22T03:00:00Z");
    let st = st.unwrap();
    let (bytes, on_disk) = read(&d);
    assert_eq!(on_disk, st);
    assert_eq!(
        events,
        [(
            event_kind::COLLECT_STATUS_WRITTEN,
            json!({"file": "collect-status.json",
                   "sha256": pezate_plan_model::hash_bytes(&bytes), "sources": 1})
        )]
    );
    let text = std::str::from_utf8(&bytes).unwrap();
    assert!(
        text.contains(concat!(
            r#""sources":[{"fetch_failures":0,"last_attempt":"2026-11-22T03:00:00Z","#,
            r#""last_import":{"at":"2026-11-22T03:00:00Z","skipped":0,"skipped_code":null},"#,
            r#""last_result":"written","#,
            r#""last_success":"2026-11-22T03:00:00Z","newest_published":"2026-11-02","#,
            r#""records":7,"source":"ubuntu-usn"}],"written":"2026-11-22T03:00:00Z"}"#
        )),
        "{text}"
    );
    assert_eq!(st.os_support, Some(fact()));
    assert_eq!(mode(&file(&d)), 0o644);
    assert_eq!(pezated_collect::status::STATUS_MODE, 0o644);

    // A first run that is refused: nothing to carry, so nulls.
    let d = Dir::new("status-first-refused");
    d.put("too-deep.json");
    let (st, events) = once(&d, "2026-11-22T03:00:00Z");
    let s = &st.unwrap().sources[0];
    assert_eq!(
        (
            s.last_result.as_str(),
            &s.last_success,
            s.records,
            &s.newest_published
        ),
        ("too_deep", &None, None, &None)
    );
    assert_eq!(events.len(), 1);
}

#[test]
fn refusal_carries_the_last_success_forward() {
    let d = Dir::new("status-carry");
    d.fetched("ubuntu-usn.json", "2026-11-22T03:00:00Z");
    once(&d, "2026-11-22T03:00:00Z").0.unwrap();
    d.put("too-deep.json");
    let (st, events) = once(&d, "2026-11-23T03:00:00Z");
    let st = st.unwrap();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(read(&d).1, st);
    assert_eq!(st.written, "2026-11-23T03:00:00Z");
    let s = &st.sources[0];
    assert_eq!(s.last_attempt, "2026-11-23T03:00:00Z");
    assert_eq!(s.last_success.as_deref(), Some("2026-11-22T03:00:00Z"));
    assert_eq!(s.last_result, "too_deep");
    assert_eq!(s.records, Some(7));
    assert_eq!(s.newest_published.as_deref(), Some("2026-11-02"));
    // Twice refused: still carried.
    std::fs::remove_file(d.input().join("ubuntu-usn.json")).unwrap();
    let st = once(&d, "2026-11-24T03:00:00Z").0.unwrap();
    let s = &st.sources[0];
    assert_eq!(
        (s.last_result.as_str(), s.last_success.as_deref(), s.records),
        ("source_missing", Some("2026-11-22T03:00:00Z"), Some(7))
    );
    // Accepted again: replaced.
    d.fetched("ubuntu-usn.json", "2026-11-25T03:00:00Z");
    let st = once(&d, "2026-11-25T03:00:00Z").0.unwrap();
    assert_eq!(
        st.sources[0].last_success.as_deref(),
        Some("2026-11-25T03:00:00Z")
    );
    assert_eq!(st.sources[0].last_result, "written");
}

/// A previous file that cannot be used: `collect_status_reset` with a
/// code, then a fresh status (nothing carried), and the run succeeds.
#[test]
fn invalid_previous_file_resets() {
    let put_valid = |d: &Dir| {
        d.fetched("ubuntu-usn.json", "2026-11-22T03:00:00Z");
        once(d, "2026-11-22T03:00:00Z").0.unwrap();
        d.put("too-deep.json");
    };
    type Spoil = Box<dyn Fn(&Dir)>;
    let cases: Vec<(&str, Spoil)> = vec![
        (
            "bad_json",
            Box::new(|d| std::fs::write(file(d), b"{not json").unwrap()),
        ),
        (
            "not_canonical",
            Box::new(|d| {
                let mut b = std::fs::read(file(d)).unwrap();
                b.push(b'\n');
                std::fs::write(file(d), b).unwrap();
            }),
        ),
        (
            "bad_collect_status_schema",
            Box::new(|d| {
                let b = std::fs::read_to_string(file(d)).unwrap();
                let b = b.replace("pezate-collect-status/1", "pezate-collect-status/9");
                std::fs::write(file(d), b).unwrap();
            }),
        ),
        (
            "status_too_large",
            Box::new(|d| std::fs::write(file(d), vec![b' '; 64 * 1024 + 1]).unwrap()),
        ),
        (
            "status_writable",
            Box::new(|d| {
                std::fs::set_permissions(file(d), std::fs::Permissions::from_mode(0o666)).unwrap()
            }),
        ),
        (
            "status_not_file",
            Box::new(|d| {
                let real = d.0.join("elsewhere.json");
                std::fs::rename(file(d), &real).unwrap();
                std::os::unix::fs::symlink(&real, file(d)).unwrap();
            }),
        ),
        (
            "status_not_file",
            Box::new(|d| {
                std::fs::remove_file(file(d)).unwrap();
                std::fs::create_dir(file(d)).unwrap();
            }),
        ),
        (
            "status_from_future",
            Box::new(|d| {
                // Written by a run "later" than the next one.
                d.put("ubuntu-usn.json");
                once(d, "2026-12-01T00:00:00Z").0.unwrap();
                d.put("too-deep.json");
            }),
        ),
    ];
    for (i, (code, spoil)) in cases.into_iter().enumerate() {
        let d = Dir::new(&format!("status-reset-{i}"));
        put_valid(&d);
        spoil(&d);
        let (st, events) = once(&d, "2026-11-23T03:00:00Z");
        if code == "status_not_file" && file(&d).is_dir() {
            // A directory in the way cannot be replaced: the write fails.
            assert_eq!(
                events[0].1,
                json!({"file": COLLECT_STATUS_FILE, "code": code})
            );
            assert!(st.unwrap_err().contains("rename_failed"));
            continue;
        }
        let st = st.unwrap();
        assert_eq!(
            events[0],
            (
                event_kind::COLLECT_STATUS_RESET,
                json!({"file": COLLECT_STATUS_FILE, "code": code})
            ),
            "{code}"
        );
        assert_eq!(events[1].0, event_kind::COLLECT_STATUS_WRITTEN);
        let s = &st.sources[0];
        assert_eq!(
            (s.last_result.as_str(), &s.last_success, s.records),
            ("too_deep", &None, None),
            "{code}"
        );
        // The new file is a real file again, with the right mode.
        assert!(std::fs::symlink_metadata(file(&d))
            .unwrap()
            .file_type()
            .is_file());
        assert_eq!(mode(&file(&d)), 0o644);
        assert_eq!(read(&d).1, st);
    }
}

/// The file is readable by anyone, so it must hold no advisory content:
/// none of the advisory ids, CVE ids or package names of the feed.
#[test]
fn status_holds_no_advisory_content() {
    let d = Dir::new("status-content");
    d.fetched("ubuntu-usn.json", "2026-11-22T03:00:00Z");
    once(&d, "2026-11-22T03:00:00Z").0.unwrap();
    let text = String::from_utf8(std::fs::read(file(&d)).unwrap()).unwrap();
    let feed = Feed::parse(
        &std::fs::read(d.feeds().join("ubuntu-usn.json")).unwrap(),
        pezate_pkgver::Format::Deb,
    )
    .unwrap();
    assert!(!feed.records.is_empty());
    for r in &feed.records {
        assert!(!text.contains(&r.id), "{}", r.id);
        assert!(!text.contains(&r.package), "{}", r.package);
        assert!(!text.contains(&r.fixed), "{}", r.fixed);
        for c in &r.cves {
            assert!(!text.contains(c.as_str()), "{c}");
        }
    }
    assert!(!text.contains("CVE-") && !text.contains("USN-"), "{text}");
    // After a refusal too.
    d.put("too-deep.json");
    once(&d, "2026-11-23T03:00:00Z").0.unwrap();
    let text = String::from_utf8(std::fs::read(file(&d)).unwrap()).unwrap();
    assert!(!text.contains("CVE-") && !text.contains("USN-"), "{text}");
}

/// A status path that is a regular file, not a directory: no previous
/// file can be read under it (`collect_status_reset`), then `feed_failed`
/// with the source `collect-status` and `Err` (the binary exits 1).
#[test]
fn write_failure_is_feed_failed() {
    let d = Dir::new("status-fail");
    d.fetched("ubuntu-usn.json", "2026-11-22T03:00:00Z");
    std::fs::remove_dir(d.status()).unwrap();
    std::fs::write(d.status(), b"").unwrap();
    let (st, events) = once(&d, "2026-11-22T03:00:00Z");
    assert!(st.unwrap_err().contains("feed_dir_not_dir"));
    assert_eq!(
        events,
        [
            (
                event_kind::COLLECT_STATUS_RESET,
                json!({"file": COLLECT_STATUS_FILE, "code": "status_unreadable"})
            ),
            (
                event_kind::FEED_FAILED,
                json!({"source": "collect-status", "code": "feed_dir_not_dir"})
            )
        ]
    );
    assert_eq!(std::fs::read(d.status()).unwrap(), b"");
}

/// A missing status directory: nothing is written, `collect_status_skipped`
/// is logged, and `Ok(None)` (the run's exit status is left as it was).
#[test]
fn missing_dir_is_skipped() {
    let d = Dir::new("status-missing");
    d.put("ubuntu-usn.json");
    std::fs::remove_dir(d.status()).unwrap();
    let (st, events) = once_raw(&d, "2026-11-22T03:00:00Z");
    assert_eq!(st, Ok(None));
    assert!(!d.status().exists());
    assert_eq!(
        events,
        [(
            event_kind::COLLECT_STATUS_SKIPPED,
            json!({"dir": d.status().display().to_string(), "code": "status_dir_missing"})
        )]
    );
}

/// The binary writes the status on success and on refusal, 0644, and
/// exits 1 when it cannot.
#[test]
fn binary_writes_the_status() {
    let d = Dir::new("status-bin");
    d.fetched("ubuntu-usn.json", "2026-11-22T03:00:00Z");
    let bin = |d: &Dir, now: &str| {
        std::process::Command::new(env!("CARGO_BIN_EXE_pezated-collect"))
            .env_clear()
            // The fixture is the USN database.
            .args(["--usn-db", "on"])
            .arg("--input-dir")
            .arg(d.input())
            .arg("--feed-dir")
            .arg(d.feeds())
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
            .args(["--now", now])
            .env("PEZATE_COLLECT_STATUS_DIR", d.status())
            .output()
            .unwrap()
    };
    let out = bin(&d, "2026-11-22T03:00:00Z");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(mode(&file(&d)), 0o644);
    let (_, st) = read(&d);
    assert_eq!(st.sources[0].last_result, "written");
    assert_eq!(
        st.os_support.as_ref().map(|f| f.status.as_str()),
        Some("supported")
    );
    d.put("too-deep.json");
    let out = bin(&d, "2026-11-23T03:00:00Z");
    assert_eq!(out.status.code(), Some(2));
    let (_, st) = read(&d);
    assert_eq!(
        (
            st.sources[0].last_result.as_str(),
            st.sources[0].last_success.as_deref()
        ),
        ("too_deep", Some("2026-11-22T03:00:00Z"))
    );
    std::fs::remove_file(file(&d)).unwrap();
    std::fs::remove_dir(d.status()).unwrap();
    std::fs::write(d.status(), b"").unwrap();
    let out = bin(&d, "2026-11-24T03:00:00Z");
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("collect-status.json: feed_dir_not_dir"));
    let log = std::fs::read_to_string(d.0.join("audit.jsonl")).unwrap();
    let last: Value = serde_json::from_str(log.lines().last().unwrap()).unwrap();
    assert_eq!(last["event"], "feed_failed");
    assert_eq!(
        last["data"],
        json!({"source": "collect-status", "code": "feed_dir_not_dir"})
    );
}

/// The binary with no status directory (a run between dpkg's unpack and
/// postinst): `collect_status_skipped`, nothing written, and the exit
/// status the run has anyway, 0 on success and 2 on a refusal.
#[test]
fn binary_skips_a_missing_status_dir() {
    let d = Dir::new("status-bin-missing");
    std::fs::remove_dir(d.status()).unwrap();
    let bin = |d: &Dir| {
        std::process::Command::new(env!("CARGO_BIN_EXE_pezated-collect"))
            .env_clear()
            // The fixture is the USN database.
            .args(["--usn-db", "on"])
            .arg("--input-dir")
            .arg(d.input())
            .arg("--feed-dir")
            .arg(d.feeds())
            .arg("--status-dir")
            .arg(d.status())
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
            .args(["--now", "2026-11-22T03:00:00Z"])
            .output()
            .unwrap()
    };
    let last = |d: &Dir| -> Value {
        let log = std::fs::read_to_string(d.0.join("audit.jsonl")).unwrap();
        serde_json::from_str(log.lines().last().unwrap()).unwrap()
    };
    for (input, code) in [("ubuntu-usn.json", 0), ("too-deep.json", 2)] {
        d.put(input);
        let out = bin(&d);
        assert_eq!(
            out.status.code(),
            Some(code),
            "{input}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!d.status().exists(), "{input}");
        let last = last(&d);
        assert_eq!(last["event"], "collect_status_skipped", "{input}");
        assert_eq!(
            last["data"],
            json!({"dir": d.status().display().to_string(), "code": "status_dir_missing"})
        );
    }
}

/// A database with one notice of 1025 CVEs among normal ones: that
/// notice alone is skipped; the feed has the others; the audit log, the
/// status file and a refused run after it all tell `too_many_cves`.
#[test]
fn one_notice_with_too_many_cves_is_skipped_and_told() {
    let d = Dir::new("status-skipped");
    let fixture_text = std::fs::read_to_string(fixture("ubuntu-usn.json")).unwrap();
    let cves: Vec<String> = (0..1025)
        .map(|c| format!(r#""CVE-2026-{}""#, 200_000 + c))
        .collect();
    let big = format!(
        r#""USN-9990-1":{{"id":"USN-9990-1","cves":[{}],"timestamp":1793577600,"releases":{{"noble":{{"binaries":{{"linux-image-generic":{{"pocket":"security","version":"6.8.0-90.1"}}}}}}}}}}"#,
        cves.join(",")
    );
    let open = fixture_text.find('{').unwrap();
    let text = format!(
        "{}{big},{}",
        &fixture_text[..=open],
        &fixture_text[open + 1..]
    );
    std::fs::write(d.input().join("ubuntu-usn.json"), &text).unwrap();
    let t =
        u64::try_from(pezated_collect::time::parse_time("2026-11-22T03:00:00Z").unwrap()).unwrap();
    d.fetch_record("2026-11-22T03:00:00Z");
    d.fetch_state(Some(t), Some(t));

    let mut events: Events = Vec::new();
    let outcomes = run(&d.input(), &d.feeds(), &mut |k, v| {
        assert!(event_kind::is_known(k));
        events.push((k, v));
        Ok(())
    })
    .unwrap();
    let kinds: Vec<&str> = events.iter().map(|(k, _)| *k).collect();
    assert_eq!(
        kinds,
        [
            "collect_started",
            "source_read",
            "notices_skipped",
            "feed_written"
        ]
    );
    assert_eq!(
        events[2].1,
        json!({"source": "ubuntu-usn", "code": "too_many_cves", "count": 1, "kernel": 1,
               "max_cves": 1024,
               "notices": [{"id": "USN-9990-1", "cves": 1025}]})
    );
    // The normal notices are in the feed, the big one is not.
    let feed = Feed::parse(
        &std::fs::read(d.feeds().join("ubuntu-usn.json")).unwrap(),
        pezate_pkgver::Format::Deb,
    )
    .unwrap();
    assert_eq!(feed.records.len(), 7);
    assert!(feed.records.iter().all(|r| r.id != "USN-9990-1"));
    assert_eq!(events[1].1["notices"], 6);

    // The status: the import, one skipped, and the code; no id.
    let (status, input, fetch) = (d.status(), d.input(), d.fetch());
    let dirs = StatusDirs {
        status: &status,
        input: &input,
        fetch_state: &fetch,
    };
    let now = "2026-11-22T03:00:00Z";
    let mut sink = |_: &'static str, _: Value| Ok(());
    let st = run_status(&dirs, me(), now, &outcomes, Some(&fact()), &mut sink)
        .unwrap()
        .unwrap();
    let li = st.sources[0].last_import.as_ref().unwrap();
    assert_eq!(
        (li.at.as_str(), li.skipped, li.skipped_code.as_deref()),
        (now, 1, Some("too_many_cves"))
    );
    // Its binary is `linux-image-generic`: counted as a kernel notice.
    assert_eq!(li.kernel_skipped, Some(1));
    let (bytes, _) = read(&d);
    let text = std::str::from_utf8(&bytes).unwrap();
    assert!(
        text.contains(r#""last_import":{"at":"2026-11-22T03:00:00Z","kernel_skipped":1,"skipped":1,"skipped_code":"too_many_cves"}"#),
        "{text}"
    );
    assert!(!text.contains("USN-") && !text.contains("CVE-"), "{text}");

    // A refused run after it keeps the last import as it was.
    d.put("too-deep.json");
    let (st, _) = once(&d, "2026-11-23T03:00:00Z");
    let s = &st.unwrap().sources[0];
    assert_eq!(s.last_result, "too_deep");
    assert_eq!(s.last_import.as_ref(), Some(li));
}

/// The fetcher's last run, as its state file holds it in this run, is in
/// the status file (`fetch_last_run`); left out when the state has none,
/// and never carried from the previous file.
#[test]
fn the_fetchers_last_run_is_carried_as_read() {
    use pezate_plan_model::collect_status::FetchLastRun;
    use pezated_collect::fetch_files::{self, LastRun, State};
    let d = Dir::new("status-fetch-last-run");
    d.fetched("ubuntu-usn.json", "2026-11-22T03:00:00Z");
    // A state from a fetcher before the key: left out.
    let (st, _) = once(&d, "2026-11-22T03:05:00Z");
    assert_eq!(st.unwrap().fetch_last_run, None);
    let (bytes, _) = read(&d);
    assert!(!String::from_utf8(bytes).unwrap().contains("fetch_last_run"));
    // A run with no source due (2026-11-22T04:00:00Z is 1795320000).
    let with_run = |run: Option<LastRun>| {
        let mut st: State = fetch_files::read_state(&d.fetch(), me()).unwrap().unwrap();
        st.last_run = run;
        pezated_collect::write::write_atomic_mode(
            &d.fetch(),
            fetch_files::STATE_FILE,
            &st.encode().unwrap(),
            fetch_files::STATE_MODE,
        )
        .unwrap();
    };
    with_run(Some(LastRun {
        started: 1_795_320_000,
        due: 0,
        ..LastRun::default()
    }));
    let (st, _) = once(&d, "2026-11-22T04:00:30Z");
    let want = FetchLastRun {
        started: "2026-11-22T04:00:00Z".to_string(),
        due: 0,
        failing: 0,
        failing_code: None,
    };
    assert_eq!(st.unwrap().fetch_last_run.as_ref(), Some(&want));
    let (bytes, on_disk) = read(&d);
    assert_eq!(on_disk.fetch_last_run, Some(want));
    assert!(String::from_utf8(bytes)
        .unwrap()
        .contains(r#""fetch_last_run":{"due":0,"failing":0,"started":"2026-11-22T04:00:00Z"}"#));
    // The state no longer has it: not carried from the previous file.
    with_run(None);
    let (st, _) = once(&d, "2026-11-22T05:00:30Z");
    assert_eq!(st.unwrap().fetch_last_run, None);
}

#[test]
fn a_fetch_last_run_that_does_not_fit_is_left_out() {
    use pezated_collect::fetch_files::{LastRun, State};
    use pezated_collect::status::fetch_last_run;
    let st = |started: u64, due: u32| State {
        last_run: Some(LastRun {
            started,
            due,
            ..LastRun::default()
        }),
        ..State::default()
    };
    let now = "2026-11-22T04:00:00Z";
    assert_eq!(fetch_last_run(None, now), None);
    assert_eq!(fetch_last_run(Some(&State::default()), now), None);
    // At now: kept, with the count.
    assert_eq!(
        fetch_last_run(Some(&st(1_795_320_000, 3)), now).map(|r| (r.started, r.due)),
        Some(("2026-11-22T04:00:00Z".to_string(), 3))
    );
    // After the collector's run: left out.
    assert_eq!(fetch_last_run(Some(&st(1_795_320_001, 0)), now), None);
    // More than the most sources: left out.
    assert_eq!(fetch_last_run(Some(&st(1_795_320_000, 65)), now), None);
    // Skipped while failing: the count and the code are carried.
    let failing = |failing: u32, code: Option<&str>| State {
        last_run: Some(LastRun {
            started: 1_795_320_000,
            due: 0,
            failing,
            failing_code: code.map(str::to_string),
        }),
        ..State::default()
    };
    let r = fetch_last_run(Some(&failing(2, Some("fetch_resolve_failed"))), now).unwrap();
    assert_eq!(
        (r.due, r.failing, r.failing_code.as_deref()),
        (0, 2, Some("fetch_resolve_failed"))
    );
    // A code that is not the fetcher's, or one with no source failing,
    // or too many: left out.
    assert_eq!(
        fetch_last_run(Some(&failing(1, Some("Name or service"))), now),
        None
    );
    assert_eq!(
        fetch_last_run(Some(&failing(0, Some("fetch_resolve_failed"))), now),
        None
    );
    assert_eq!(fetch_last_run(Some(&failing(65, None)), now), None);
}

/// Every fetcher input failing to resolve its name, as on a host with no
/// DNS: the feed `ubuntu-usn` read again from a USN database the fetcher
/// does not fetch (so it has no row), or not written at all, and the
/// crates.io index refused. The reason still reaches the status file:
/// on the feed from its OSV input's row, and on the language index from
/// `crates-io-osv`'s row.
#[test]
fn the_fetch_reason_reaches_the_status_when_every_input_fails() {
    use pezated_collect::collect::{LangOsvIndex, Outcome};
    use pezated_collect::fetch_files::{SourceState, State};
    use pezated_collect::freshness::{Stale, FETCH_NO_SUCCESS};
    use pezated_collect::status::{next, OsvNote};
    let now = "2027-01-02T12:15:26Z";
    let failing = || SourceState {
        last_attempt: Some(1_798_805_711),
        failures: 1,
        last_failure: Some("fetch_resolve_failed".to_string()),
        ..SourceState::default()
    };
    let mut fetch = State::default();
    fetch.sources.insert("ubuntu-osv".to_string(), failing());
    fetch.sources.insert("crates-io-osv".to_string(), failing());
    let osv = OsvNote {
        fallback: Some("osv_release_empty"),
        lang_index: Some(LangOsvIndex::Refused {
            code: FETCH_NO_SUCCESS,
        }),
        ..OsvNote::default()
    };
    let written = Outcome::Written {
        source: "ubuntu-usn",
        input: "ubuntu-usn",
        input_sha256: format!("sha256:{}", "a".repeat(64)),
        feed_sha256: format!("sha256:{}", "b".repeat(64)),
        records: 0,
        newest_published: Default::default(),
        skipped: Default::default(),
        too_large: Default::default(),
    };
    let fresh = [(
        "ubuntu-usn",
        Err(Stale {
            code: FETCH_NO_SUCCESS,
            detail: None,
        }),
    )];
    let failed = Outcome::Failed {
        source: "ubuntu-usn",
        code: "write_failed",
    };
    for (outcome, result) in [(written, FETCH_NO_SUCCESS), (failed, "write_failed")] {
        let st = next(
            None,
            now,
            std::slice::from_ref(&outcome),
            &fresh,
            None,
            Some(&fetch),
            &osv,
        );
        let e = st.source("ubuntu-usn").unwrap();
        assert_eq!(e.last_result, result);
        assert_eq!(
            (e.fetch_failures, e.fetch_last_failure.as_deref()),
            (Some(1), Some("fetch_resolve_failed")),
            "{outcome:?}"
        );
        let l = st.lang_osv_index.as_ref().unwrap();
        assert_eq!(l.last_result, FETCH_NO_SUCCESS);
        assert_eq!(
            (l.fetch_failures, l.fetch_last_failure.as_deref()),
            (Some(1), Some("fetch_resolve_failed"))
        );
        // The file written holds them and reads back the same.
        assert_eq!(CollectStatus::parse(&st.encode().unwrap()).unwrap(), st);
    }
    // The row of the input the feed was read from comes first: a USN
    // database the fetcher fetches, and got, says no failure.
    let mut got = fetch.clone();
    got.sources
        .insert("ubuntu-usn".to_string(), SourceState::default());
    let st = next(
        None,
        now,
        &[Outcome::Failed {
            source: "ubuntu-usn",
            code: "write_failed",
        }],
        &[],
        None,
        Some(&got),
        &osv,
    );
    let e = st.source("ubuntu-usn").unwrap();
    assert_eq!(
        (e.fetch_failures, e.fetch_last_failure.as_deref()),
        (Some(0), None)
    );
    // No state file: neither, on the feed or the index, even with a
    // previous file that had them.
    let before = next(None, now, &[], &[], None, Some(&fetch), &osv);
    assert!(before
        .lang_osv_index
        .as_ref()
        .unwrap()
        .fetch_failures
        .is_some());
    let st = next(
        Some(&before),
        now,
        &[],
        &[],
        None,
        None,
        &OsvNote::default(),
    );
    let l = st.lang_osv_index.as_ref().unwrap();
    assert_eq!(
        (l.fetch_failures, l.fetch_last_failure.as_deref()),
        (None, None)
    );
}

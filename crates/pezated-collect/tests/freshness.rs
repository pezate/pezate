// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! How fresh a source is, from the fetcher's state file and record
//! (`pezated_collect::freshness`): fails closed, and re-reading an old
//! input never moves `last_success`.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::os::unix::fs::PermissionsExt;

use common::{me, Dir};
use pezate_plan_model::collect_status::{CollectStatus, SourceStatus, FEED_STALE_SECS};
use pezated_collect::collect::{run, run_status, StatusDirs};
use pezated_collect::time::parse_time;
use pezated_collect::{event_kind, freshness};
use serde_json::{json, Value};

type Events = Vec<(&'static str, Value)>;

const T0: &str = "2026-11-22T03:00:00Z";
const NOW: &str = "2026-11-22T04:00:00Z";

fn secs(t: &str) -> u64 {
    u64::try_from(parse_time(t).unwrap()).unwrap()
}

/// One collector run at `now`; the status written and the status step's
/// events.
fn once(d: &Dir, now: &str) -> (CollectStatus, Events) {
    let outcomes = run(&d.input(), &d.feeds(), &mut |_, _| Ok(())).unwrap();
    let (status, input, fetch) = (d.status(), d.input(), d.fetch());
    let dirs = StatusDirs {
        status: &status,
        input: &input,
        fetch_state: &fetch,
    };
    let mut events = Vec::new();
    let st = run_status(&dirs, me(), now, &outcomes, None, &mut |k, v| {
        assert!(event_kind::is_known(k));
        events.push((k, v));
        Ok(())
    })
    .unwrap()
    .expect("status written");
    (st, events)
}

fn entry(st: &CollectStatus) -> &SourceStatus {
    &st.sources[0]
}

/// The source is stale with `code` (and `detail`): not `written`, no
/// last success on a first run, and `source_stale` logged.
fn assert_stale(d: &Dir, code: &str, detail: Option<&str>) {
    let (st, events) = once(d, NOW);
    let e = entry(&st);
    assert_eq!(e.last_result, code);
    assert_eq!((&e.last_success, e.records), (&None, None), "{code}");
    assert_eq!(e.last_attempt, NOW);
    assert_eq!(
        events[0],
        (
            event_kind::SOURCE_STALE,
            json!({"source": "ubuntu-usn", "code": code, "detail": detail})
        )
    );
    assert_eq!(events[1].0, event_kind::COLLECT_STATUS_WRITTEN);
    assert!(freshness::ALL.contains(&code));
}

#[test]
fn a_recent_200_is_fresh_as_of_the_fetch() {
    let d = Dir::new("fresh-200");
    d.fetched("ubuntu-usn.json", T0);
    let (st, events) = once(&d, NOW);
    let e = entry(&st);
    assert_eq!(e.last_result, "written");
    // The fetcher's time, not the collector's.
    assert_eq!(e.last_success.as_deref(), Some(T0));
    assert_eq!(e.last_attempt, NOW);
    assert_eq!(e.records, Some(7));
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].0, event_kind::COLLECT_STATUS_WRITTEN);
}

#[test]
fn a_304_counts_only_when_the_input_matches_its_record() {
    // A 304 an hour after the 200: the state moves, the record does not.
    let d = Dir::new("fresh-304");
    d.put("ubuntu-usn.json");
    d.fetch_record(T0);
    let t304 = "2026-11-22T03:30:00Z";
    d.fetch_state(Some(secs(t304)), Some(secs(t304)));
    let (st, _) = once(&d, NOW);
    assert_eq!(entry(&st).last_result, "written");
    assert_eq!(entry(&st).last_success.as_deref(), Some(t304));

    // The input changed under the record (not what the fetcher got).
    let other = format!("sha256:{}", "0".repeat(64));
    d.fetch_record_sha(T0, &other);
    let later = "2026-11-22T05:00:00Z";
    d.fetch_state(Some(secs(later)), Some(secs(later)));
    let (st, events) = once(&d, later);
    let e = entry(&st);
    assert_eq!(e.last_result, freshness::FETCH_RECORD_MISMATCH);
    // Not moved: the success vouched before is kept.
    assert_eq!(e.last_success.as_deref(), Some(t304));
    assert_eq!(e.records, Some(7));
    assert_eq!(
        events[0],
        (
            event_kind::SOURCE_STALE,
            json!({"source": "ubuntu-usn", "code": "fetch_record_mismatch", "detail": null})
        )
    );
}

#[test]
fn a_record_for_another_source_or_file_is_a_mismatch() {
    let d = Dir::new("fresh-other");
    d.fetched("ubuntu-usn.json", T0);
    let p = d.input().join("ubuntu-usn.fetch.json");
    let text = std::fs::read_to_string(&p).unwrap();
    for (from, to) in [
        (r#""source":"ubuntu-usn""#, r#""source":"debian-dsa""#),
        (r#""file":"ubuntu-usn.json""#, r#""file":"other.json""#),
    ] {
        std::fs::write(&p, text.replace(from, to)).unwrap();
        assert_stale(&d, freshness::FETCH_RECORD_MISMATCH, None);
    }
}

#[test]
fn a_missing_or_bad_fetch_state_is_stale() {
    // Missing.
    let d = Dir::new("stale-state-missing");
    d.put("ubuntu-usn.json");
    d.fetch_record(T0);
    assert_stale(&d, freshness::FETCH_STATE_MISSING, None);

    let state = |d: &Dir| d.fetch().join("fetch-state.json");
    type Spoil = Box<dyn Fn(&Dir)>;
    let cases: Vec<(&str, Spoil)> = vec![
        (
            "state_invalid",
            Box::new(move |d| std::fs::write(state(d), b"{not json").unwrap()),
        ),
        (
            "state_invalid",
            Box::new(move |d| {
                std::fs::write(
                    state(d),
                    br#"{"schema":"pezate-fetch-state/1","sources":{},"x":1}"#,
                )
                .unwrap()
            }),
        ),
        (
            "state_bad_schema",
            Box::new(move |d| {
                std::fs::write(
                    state(d),
                    br#"{"schema":"pezate-fetch-state/9","sources":{}}"#,
                )
                .unwrap()
            }),
        ),
        (
            // A last failure that is not one of the fetcher's codes (text
            // a server could have sent): the whole file is not trusted.
            "state_bad_failure",
            Box::new(move |d| {
                std::fs::write(
                    state(d),
                    concat!(
                        r#"{"schema":"pezate-fetch-state/1","sources":{"ubuntu-usn":"#,
                        r#"{"last_attempt":1795316400,"last_success":1795316400,"#,
                        r#""etag":null,"last_modified":null,"failures":2,"#,
                        r#""last_failure":"Name or service not known","not_before":null}}}"#
                    ),
                )
                .unwrap()
            }),
        ),
        (
            // A last failure with no failures.
            "state_bad_failure",
            Box::new(move |d| {
                std::fs::write(
                    state(d),
                    concat!(
                        r#"{"schema":"pezate-fetch-state/1","sources":{"ubuntu-usn":"#,
                        r#"{"last_attempt":1795316400,"last_success":1795316400,"#,
                        r#""etag":null,"last_modified":null,"failures":0,"#,
                        r#""last_failure":"fetch_resolve_failed","not_before":null}}}"#
                    ),
                )
                .unwrap()
            }),
        ),
        (
            // A last run whose count of due sources is over the most
            // rows: the whole file is not trusted.
            "state_bad_last_run",
            Box::new(move |d| {
                std::fs::write(
                    state(d),
                    concat!(
                        r#"{"schema":"pezate-fetch-state/1","sources":{},"#,
                        r#""last_run":{"started":1795316400,"due":65}}"#
                    ),
                )
                .unwrap()
            }),
        ),
        (
            // A last run's failure code that is not one of the fetcher's.
            "state_bad_last_run",
            Box::new(move |d| {
                std::fs::write(
                    state(d),
                    concat!(
                        r#"{"schema":"pezate-fetch-state/1","sources":{},"#,
                        r#""last_run":{"started":1795316400,"due":0,"failing":1,"#,
                        r#""failing_code":"Name or service not known"}}"#
                    ),
                )
                .unwrap()
            }),
        ),
        (
            // A start after 9999-12-31.
            "state_bad_last_run",
            Box::new(move |d| {
                std::fs::write(
                    state(d),
                    concat!(
                        r#"{"schema":"pezate-fetch-state/1","sources":{},"#,
                        r#""last_run":{"started":253402300800,"due":0}}"#
                    ),
                )
                .unwrap()
            }),
        ),
        (
            "state_writable",
            Box::new(move |d| {
                std::fs::set_permissions(state(d), std::fs::Permissions::from_mode(0o666)).unwrap()
            }),
        ),
        (
            "state_too_large",
            Box::new(move |d| std::fs::write(state(d), vec![b' '; 64 * 1024 + 1]).unwrap()),
        ),
        (
            "state_not_file",
            Box::new(move |d| {
                let real = d.0.join("elsewhere.json");
                std::fs::rename(state(d), &real).unwrap();
                std::os::unix::fs::symlink(&real, state(d)).unwrap();
            }),
        ),
        (
            "state_not_file",
            Box::new(move |d| {
                std::fs::remove_file(state(d)).unwrap();
                std::fs::create_dir(state(d)).unwrap();
            }),
        ),
    ];
    for (i, (code, spoil)) in cases.into_iter().enumerate() {
        let d = Dir::new(&format!("stale-state-{i}"));
        d.fetched("ubuntu-usn.json", T0);
        spoil(&d);
        assert_stale(&d, freshness::FETCH_STATE_UNUSABLE, Some(code));
    }

    // Unreadable (not when run as root, who reads anything).
    if me() != 0 {
        let d = Dir::new("stale-state-unreadable");
        d.fetched("ubuntu-usn.json", T0);
        std::fs::set_permissions(state(&d), std::fs::Permissions::from_mode(0o000)).unwrap();
        assert_stale(
            &d,
            freshness::FETCH_STATE_UNUSABLE,
            Some("state_unreadable"),
        );
    }
}

/// The fetcher's failures and last failure code are carried per source,
/// for written and not written sources alike, and never from the
/// previous status file.
#[test]
fn the_fetchers_failures_are_carried() {
    let d = Dir::new("fetch-failures");
    d.fetched("ubuntu-usn.json", T0);
    // A success: the count, no code.
    let (st, _) = once(&d, NOW);
    let e = entry(&st);
    assert_eq!(
        (e.fetch_failures, e.fetch_last_failure.as_deref()),
        (Some(0), None)
    );
    // Two failures to resolve since: the feed is written from the old
    // input (still fresh as of T0), with the code.
    d.fetch_state_failing(
        Some(secs(NOW)),
        Some(secs(T0)),
        2,
        Some("fetch_resolve_failed"),
    );
    let (st, _) = once(&d, NOW);
    let e = entry(&st);
    assert_eq!(e.last_result, "written");
    assert_eq!(e.last_success.as_deref(), Some(T0));
    assert_eq!(
        (e.fetch_failures, e.fetch_last_failure.as_deref()),
        (Some(2), Some("fetch_resolve_failed"))
    );
    let bytes = std::fs::read(d.status().join("collect-status.json")).unwrap();
    let text = std::str::from_utf8(&bytes).unwrap();
    assert!(
        text.contains(
            r#"{"fetch_failures":2,"fetch_last_failure":"fetch_resolve_failed","last_attempt""#
        ),
        "{text}"
    );
    assert_eq!(CollectStatus::parse(&bytes).unwrap(), st);
    // A source that is not vouched fresh carries them too.
    d.fetch_state_failing(Some(secs(NOW)), None, 3, Some("fetch_http_503"));
    let (st, _) = once(&d, NOW);
    let e = entry(&st);
    assert_eq!(e.last_result, freshness::FETCH_NO_SUCCESS);
    assert_eq!(
        (e.fetch_failures, e.fetch_last_failure.as_deref()),
        (Some(3), Some("fetch_http_503"))
    );
    // A success clears the code.
    d.fetch_state_failing(Some(secs(NOW)), Some(secs(NOW)), 0, None);
    let (st, _) = once(&d, NOW);
    let e = entry(&st);
    assert_eq!(
        (e.fetch_failures, e.fetch_last_failure.as_deref()),
        (Some(0), None)
    );
    // No state file: neither, though the previous status had them.
    d.fetch_state_failing(
        Some(secs(NOW)),
        Some(secs(T0)),
        2,
        Some("fetch_resolve_failed"),
    );
    once(&d, NOW);
    std::fs::remove_file(d.fetch().join("fetch-state.json")).unwrap();
    let (st, _) = once(&d, NOW);
    let e = entry(&st);
    assert_eq!(
        (e.fetch_failures, e.fetch_last_failure.as_deref()),
        (None, None)
    );
    // An unusable one: neither, and the source is stale.
    d.fetch_state_failing(
        Some(secs(NOW)),
        Some(secs(T0)),
        2,
        Some("fetch_resolve_failed"),
    );
    let p = d.fetch().join("fetch-state.json");
    let text = std::fs::read_to_string(&p).unwrap();
    std::fs::write(
        &p,
        text.replace("fetch_resolve_failed", "fetch_dns_is_down"),
    )
    .unwrap();
    let (st, _) = once(&d, NOW);
    let e = entry(&st);
    assert_eq!(e.last_result, freshness::FETCH_STATE_UNUSABLE);
    assert_eq!(
        (e.fetch_failures, e.fetch_last_failure.as_deref()),
        (None, None)
    );
}

/// A state file written before `last_failure` existed still reads.
#[test]
fn an_old_fetch_state_without_the_code_reads() {
    let d = Dir::new("fetch-old-state");
    d.put("ubuntu-usn.json");
    d.fetch_record(T0);
    let p = d.fetch().join("fetch-state.json");
    std::fs::write(
        &p,
        format!(
            "{{\"schema\":\"pezate-fetch-state/1\",\"sources\":{{\"ubuntu-usn\":\
             {{\"last_attempt\":{t},\"last_success\":{t},\"etag\":null,\
             \"last_modified\":null,\"failures\":4,\"not_before\":null}}}}}}\n",
            t = secs(T0)
        ),
    )
    .unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    let (st, events) = once(&d, NOW);
    let e = entry(&st);
    assert_eq!(e.last_result, "written", "{events:?}");
    assert_eq!(
        (e.fetch_failures, e.fetch_last_failure.as_deref()),
        (Some(4), None)
    );
}

#[test]
fn no_row_or_no_success_is_stale() {
    let d = Dir::new("stale-no-row");
    d.put("ubuntu-usn.json");
    d.fetch_record(T0);
    let st = br#"{"schema":"pezate-fetch-state/1","sources":{}}"#;
    std::fs::write(d.fetch().join("fetch-state.json"), st).unwrap();
    std::fs::set_permissions(
        d.fetch().join("fetch-state.json"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    assert_stale(&d, freshness::FETCH_NO_SUCCESS, None);
    // A row whose fetches all failed.
    d.fetch_state(Some(secs(T0)), None);
    assert_stale(&d, freshness::FETCH_NO_SUCCESS, None);
}

#[test]
fn a_missing_or_bad_record_is_stale() {
    let d = Dir::new("stale-record");
    d.fetched("ubuntu-usn.json", T0);
    let p = d.input().join("ubuntu-usn.fetch.json");
    std::fs::remove_file(&p).unwrap();
    assert_stale(&d, freshness::FETCH_RECORD_MISSING, None);

    d.fetch_record(T0);
    let good = std::fs::read_to_string(&p).unwrap();
    for (text, code) in [
        ("{".to_string(), "record_invalid"),
        (good.replace("sha256:", "sha512:"), "record_bad_sha256"),
        (good.replace(T0, "yesterday"), "record_bad_time"),
        (
            good.replace("pezate-fetch-record/1", "pezate-fetch-record/2"),
            "record_bad_schema",
        ),
        (good.replace(r#""bytes""#, r#""size""#), "record_invalid"),
    ] {
        std::fs::write(&p, text).unwrap();
        assert_stale(&d, freshness::FETCH_RECORD_UNUSABLE, Some(code));
    }
    std::fs::write(&p, &good).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o622)).unwrap();
    assert_stale(
        &d,
        freshness::FETCH_RECORD_UNUSABLE,
        Some("record_writable"),
    );
    std::fs::remove_file(&p).unwrap();
    let real = d.0.join("record-elsewhere.json");
    std::fs::write(&real, &good).unwrap();
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::os::unix::fs::symlink(&real, &p).unwrap();
    assert_stale(
        &d,
        freshness::FETCH_RECORD_UNUSABLE,
        Some("record_not_file"),
    );
}

#[test]
fn a_time_in_the_future_is_stale_and_recorded() {
    let now = secs(NOW);
    let slack = u64::try_from(freshness::FUTURE_SLACK_SECS).unwrap();
    // Just within the slack: taken as now.
    let d = Dir::new("future-slack");
    d.put("ubuntu-usn.json");
    d.fetch_record(T0);
    d.fetch_state(Some(now + slack), Some(now + slack));
    let (st, _) = once(&d, NOW);
    assert_eq!(entry(&st).last_result, "written");
    assert_eq!(entry(&st).last_success.as_deref(), Some(NOW));

    // Beyond it: stale, and the code is in the status file.
    let d2 = Dir::new("future-state");
    d2.put("ubuntu-usn.json");
    d2.fetch_record(T0);
    d2.fetch_state(Some(now + slack + 1), Some(now + slack + 1));
    assert_stale(&d2, freshness::FETCH_TIME_FUTURE, None);
    let text = std::fs::read_to_string(d2.status().join("collect-status.json")).unwrap();
    assert!(
        text.contains(r#""last_result":"fetch_time_future""#),
        "{text}"
    );

    // A state time beyond what fits.
    d2.fetch_state(Some(u64::MAX), Some(u64::MAX));
    assert_stale(&d2, freshness::FETCH_TIME_FUTURE, None);

    // The record's time in the future.
    let d3 = Dir::new("future-record");
    d3.put("ubuntu-usn.json");
    d3.fetch_record("2027-01-01T00:00:00Z");
    d3.fetch_state(Some(secs(T0)), Some(secs(T0)));
    assert_stale(&d3, freshness::FETCH_TIME_FUTURE, None);
}

/// The bug this fixes: the fetcher fails for days, the collector runs
/// after every attempt and reads the old input again. `last_success`
/// stays at the last good fetch, so the source turns stale.
#[test]
fn reparsing_old_input_after_failed_fetches_does_not_refresh() {
    let d = Dir::new("reparse");
    d.fetched("ubuntu-usn.json", T0);
    let (st, _) = once(&d, NOW);
    assert_eq!(entry(&st).last_success.as_deref(), Some(T0));
    // Failed attempts: the state's last attempt moves, its last success
    // does not, and the input and record are left as they were.
    let mut t = secs(T0);
    let mut now = String::new();
    for _ in 0..6 {
        t += 12 * 3600;
        d.fetch_state(Some(t), Some(secs(T0)));
        now = pezated_collect::time::format_time(i64::try_from(t).unwrap() + 60);
        let (st, events) = once(&d, &now);
        let e = entry(&st);
        assert_eq!(e.last_result, "written");
        assert_eq!(e.last_success.as_deref(), Some(T0), "{now}");
        assert_eq!(e.last_attempt, now);
        assert_eq!(events.len(), 1);
    }
    // Three days on: stale by the readers' rule.
    let now = parse_time(&now).unwrap();
    let (st, _) = once(&d, &pezated_collect::time::format_time(now));
    assert!(entry(&st).is_stale(now));
    assert!(now - parse_time(T0).unwrap() > FEED_STALE_SECS);
}

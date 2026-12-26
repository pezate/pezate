// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::time::{Duration, Instant};

use pezate_exec_host::systemd_actions::{FixedStart, FixedUnit};
use pezate_ipc::check::{
    CHECK_RATE_LIMITED, CHECK_START_UNCONFIRMED, CHECK_TIMER_DISABLED, CHECK_TIMER_UNREADABLE,
    CHECK_UNIT_FAILED_TO_START,
};
use serde_json::{json, Map, Value};

use super::{run, Answer, CheckHost, Due, Gate, INTERVAL, MAX_NOTED};
use crate::event_kind;

/// A machine and a log in memory.
struct Fake {
    fetch_timer: Result<String, &'static str>,
    scan_timer: Result<String, &'static str>,
    fetch_start: Result<FixedStart, &'static str>,
    scan_start: Result<FixedStart, &'static str>,
    /// What was asked of systemd, in order.
    calls: Vec<String>,
    /// The events written.
    log: Vec<(&'static str, Value)>,
    /// Every write fails with this code.
    log_fails: Option<&'static str>,
}

impl Fake {
    fn new() -> Fake {
        Fake {
            fetch_timer: Ok("enabled".into()),
            scan_timer: Ok("enabled".into()),
            fetch_start: Ok(FixedStart::Done),
            scan_start: Ok(FixedStart::Done),
            calls: Vec::new(),
            log: Vec::new(),
            log_fails: None,
        }
    }
    fn starts(&self) -> Vec<&str> {
        self.calls
            .iter()
            .filter_map(|c| c.strip_prefix("start "))
            .collect()
    }
    fn kinds(&self) -> Vec<&'static str> {
        self.log.iter().map(|(k, _)| *k).collect()
    }
}

impl CheckHost for Fake {
    fn timer_state(&mut self, unit: FixedUnit) -> Result<String, &'static str> {
        self.calls.push(format!("timer {}", unit.timer()));
        match unit {
            FixedUnit::Fetch => self.fetch_timer.clone(),
            FixedUnit::Scan => self.scan_timer.clone(),
        }
    }
    fn start(&mut self, unit: FixedUnit) -> Result<FixedStart, &'static str> {
        self.calls.push(format!("start {}", unit.as_str()));
        match unit {
            FixedUnit::Fetch => self.fetch_start,
            FixedUnit::Scan => self.scan_start,
        }
    }
    fn log(&mut self, kind: &'static str, data: Value) -> Result<(), &'static str> {
        if let Some(c) = self.log_fails {
            return Err(c);
        }
        self.log.push((kind, data));
        Ok(())
    }
}

fn base(uid: u32) -> Map<String, Value> {
    crate::view::Ctx::by("check", uid).fields()
}

fn check(g: &mut Gate, now: Instant, uid: u32, f: &mut Fake) -> Answer {
    run(g, now, &base(uid), uid, f)
}

fn code(a: &Answer) -> &'static str {
    match a {
        Answer::Refused { code, .. } => code,
        Answer::Started(_) => "started",
        Answer::LogFailed(c) => c,
    }
}

const FETCH: &str = "pezate-fetch.service";
const SCAN: &str = "pezate-scan.service";

#[test]
fn starts_the_fetcher_then_the_scanner_and_logs_who_asked() {
    let mut g = Gate::default();
    let mut f = Fake::new();
    let a = check(&mut g, Instant::now(), 1000, &mut f);
    let Answer::Started(s) = &a else {
        panic!("{a:?}")
    };
    assert_eq!(s.units, [FETCH, SCAN]);
    assert_eq!(s.wait, pezate_ipc::check::CHECK_WAIT);
    assert_eq!(s.next, pezate_ipc::check::CHECK_NEXT);
    // The timers are read before anything is logged or started.
    assert_eq!(
        f.calls,
        [
            "timer pezate-fetch.timer",
            "timer pezate-scan.timer",
            "start pezate-fetch.service",
            "start pezate-scan.service",
        ]
    );
    assert_eq!(
        f.log,
        [
            (
                event_kind::CHECK_REQUESTED,
                json!({"op": "check", "uid": 1000})
            ),
            (
                event_kind::CHECK_STARTED,
                json!({"op": "check", "uid": 1000, "units": [FETCH, SCAN]})
            ),
        ]
    );
}

#[test]
fn a_timer_not_enabled_refuses_before_anything_else() {
    for (which, state) in [
        (FixedUnit::Fetch, "disabled"),
        (FixedUnit::Scan, "disabled"),
        (FixedUnit::Fetch, "masked"),
        (FixedUnit::Scan, "static"),
        (FixedUnit::Fetch, "enabled-runtime"),
        (FixedUnit::Fetch, ""),
    ] {
        let mut g = Gate::default();
        let mut f = Fake::new();
        match which {
            FixedUnit::Fetch => f.fetch_timer = Ok(state.into()),
            FixedUnit::Scan => f.scan_timer = Ok(state.into()),
        }
        let a = check(&mut g, Instant::now(), 1000, &mut f);
        let Answer::Refused { code, detail } = &a else {
            panic!("{a:?}")
        };
        assert_eq!(*code, CHECK_TIMER_DISABLED, "{state}");
        assert_eq!(
            *detail,
            format!(
                "{} is disabled on this machine; enable the timer, or to run it by hand: \
                 sudo systemctl start {}",
                which.timer(),
                which.as_str()
            )
        );
        assert!(f.starts().is_empty());
        // Written each time: the refusal, its code and the timer.
        assert_eq!(
            f.log,
            [(
                event_kind::REQUEST_REFUSED,
                json!({"op": "check", "uid": 1000, "code": CHECK_TIMER_DISABLED,
                       "timer": which.timer()})
            )]
        );
        // The limit did not move.
        assert!(g.open(Instant::now()));
    }
    // The fetcher's detail is the fixed sentence.
    let mut f = Fake::new();
    f.fetch_timer = Ok("disabled".into());
    let a = check(&mut Gate::default(), Instant::now(), 1, &mut f);
    assert_eq!(
        a,
        Answer::Refused {
            code: CHECK_TIMER_DISABLED,
            detail: "pezate-fetch.timer is disabled on this machine; enable the timer, or to \
                     run it by hand: sudo systemctl start pezate-fetch.service"
                .into()
        }
    );
}

#[test]
fn a_timer_state_that_cannot_be_read_refuses() {
    let mut g = Gate::default();
    let mut f = Fake::new();
    f.scan_timer = Err("no_reply");
    let a = check(&mut g, Instant::now(), 1000, &mut f);
    assert_eq!(
        a,
        Answer::Refused {
            code: CHECK_TIMER_UNREADABLE,
            detail: "the state of pezate-scan.timer could not be read".into()
        }
    );
    assert!(f.starts().is_empty());
    assert_eq!(
        f.log,
        [(
            event_kind::REQUEST_REFUSED,
            json!({"op": "check", "uid": 1000, "code": CHECK_TIMER_UNREADABLE,
                   "timer": "pezate-scan.timer", "error": "no_reply"})
        )]
    );
}

#[test]
fn one_check_in_ten_minutes_for_everyone() {
    let t0 = Instant::now();
    let mut g = Gate::default();
    let mut f = Fake::new();
    assert_eq!(code(&check(&mut g, t0, 1000, &mut f)), "started");
    // Another uid, just before the end of the window.
    let almost = t0 + INTERVAL - Duration::from_secs(1);
    let a = check(&mut g, almost, 1001, &mut f);
    assert_eq!(
        a,
        Answer::Refused {
            code: CHECK_RATE_LIMITED,
            detail: pezate_ipc::check::CHECK_RATE_LIMITED_DETAIL.into()
        }
    );
    // The refusal did not move the window: ten minutes after the first,
    // it is open again.
    assert_eq!(code(&check(&mut g, t0 + INTERVAL, 1001, &mut f)), "started");
    assert_eq!(f.starts(), [FETCH, SCAN, FETCH, SCAN]);
    assert_eq!(INTERVAL, Duration::from_secs(600));
}

#[test]
fn a_rate_limited_refusal_is_logged_once_per_uid_per_window() {
    let t0 = Instant::now();
    let mut g = Gate::default();
    let mut f = Fake::new();
    assert_eq!(code(&check(&mut g, t0, 1000, &mut f)), "started");
    f.log.clear();
    let refusals = |f: &Fake| -> Vec<Value> {
        f.log
            .iter()
            .filter(|(k, _)| *k == event_kind::REQUEST_REFUSED)
            .map(|(_, v)| v.clone())
            .collect()
    };
    // Five refusals for 1000 and two for 1001 within a minute: one line
    // each.
    for i in 0..5 {
        let t = t0 + Duration::from_secs(10 + i);
        assert_eq!(code(&check(&mut g, t, 1000, &mut f)), CHECK_RATE_LIMITED);
    }
    for i in 0..2 {
        let t = t0 + Duration::from_secs(20 + i);
        assert_eq!(code(&check(&mut g, t, 1001, &mut f)), CHECK_RATE_LIMITED);
    }
    assert_eq!(
        refusals(&f),
        [
            json!({"op": "check", "uid": 1000, "code": CHECK_RATE_LIMITED}),
            json!({"op": "check", "uid": 1001, "code": CHECK_RATE_LIMITED}),
        ]
    );
    // Keep the limit closed with another accepted check later, then
    // refuse 1000 again in its next window: the line counts the four not
    // written.
    let t1 = t0 + INTERVAL;
    assert_eq!(code(&check(&mut g, t1, 1002, &mut f)), "started");
    f.log.clear();
    let t2 = t0 + Duration::from_secs(10) + INTERVAL + Duration::from_secs(5);
    assert_eq!(code(&check(&mut g, t2, 1000, &mut f)), CHECK_RATE_LIMITED);
    assert_eq!(code(&check(&mut g, t2, 1000, &mut f)), CHECK_RATE_LIMITED);
    assert_eq!(
        refusals(&f),
        [json!({"op": "check", "uid": 1000, "code": CHECK_RATE_LIMITED, "suppressed": 4})]
    );
    assert_eq!(f.starts().len(), 4);
}

#[test]
fn the_counters_are_bounded() {
    let t0 = Instant::now();
    let mut g = Gate::default();
    let max = u32::try_from(MAX_NOTED).unwrap();
    let rl = CHECK_RATE_LIMITED;
    let fresh = Some(Due {
        suppressed: 0,
        untracked: 0,
    });
    for uid in 0..max {
        assert_eq!(g.refusal_due(uid, rl, None, t0), fresh);
        g.refusal_written(uid, rl, None, t0);
    }
    // Full: a new key gets one line, which opens the window shared by
    // every key without a counter; until it ends, their refusals are
    // counted for their code, not written.
    assert_eq!(g.refusal_due(max + 7, rl, None, t0), fresh);
    g.refusal_written(max + 7, rl, None, t0);
    assert_eq!(g.refusal_due(max + 7, rl, None, t0), None);
    assert_eq!(g.refusal_due(max + 8, rl, None, t0), None);
    assert_eq!(g.refusal_due(0, rl, None, t0), None);
    // Once their windows are over, room is made again, but not by a
    // counter that still has a count to tell (uid 0, counted above); the
    // next line of the code carries the two counted without a counter.
    let later = t0 + INTERVAL;
    assert_eq!(
        g.refusal_due(max + 7, rl, None, later),
        Some(Due {
            suppressed: 0,
            untracked: 2
        })
    );
    g.refusal_written(max + 7, rl, None, later);
    assert_eq!(g.refusal_due(max + 7, rl, None, later), None);
    assert_eq!(
        g.refusal_due(0, rl, None, later),
        Some(Due {
            suppressed: 1,
            untracked: 0
        })
    );
}

#[test]
fn a_full_table_loses_no_count() {
    let t0 = Instant::now();
    let mut g = Gate::default();
    let max = u32::try_from(MAX_NOTED).unwrap();
    let rl = CHECK_RATE_LIMITED;
    // Every counter holds a count: none can make room.
    for uid in 0..max {
        assert!(g.refusal_due(uid, rl, None, t0).is_some());
        g.refusal_lost(uid, rl, None, t0);
    }
    // A lost line with no room for its counter is counted for its code.
    for _ in 0..3 {
        let due = g.refusal_due(max + 1, rl, None, t0 + INTERVAL).unwrap();
        assert_eq!(due.suppressed, 0);
        g.refusal_lost(max + 1, rl, None, t0 + INTERVAL);
    }
    // The next line with that code, for any uid, carries them, once.
    assert_eq!(
        g.refusal_due(5, rl, None, t0 + INTERVAL),
        Some(Due {
            suppressed: 1,
            untracked: 3
        })
    );
    g.refusal_written(5, rl, None, t0 + INTERVAL);
    assert_eq!(
        g.refusal_due(6, rl, None, t0 + INTERVAL).unwrap().untracked,
        0
    );
    // Another code's count is its own.
    g.refusal_lost(
        max + 2,
        CHECK_TIMER_DISABLED,
        Some("pezate-fetch.timer"),
        t0,
    );
    assert_eq!(g.refusal_due(7, rl, None, t0).unwrap().untracked, 0);
    assert_eq!(
        g.refusal_due(8, CHECK_TIMER_DISABLED, None, t0)
            .unwrap()
            .untracked,
        1
    );
}

#[test]
fn a_full_table_shows_its_untracked_count_in_the_line() {
    let t0 = Instant::now();
    let mut g = Gate::default();
    let mut f = Fake::new();
    assert_eq!(code(&check(&mut g, t0, 1, &mut f)), "started");
    f.log_fails = Some("log_write_failed");
    let max = u32::try_from(MAX_NOTED).unwrap();
    for uid in 0..=max {
        let a = check(&mut g, t0 + Duration::from_secs(1), 2000 + uid, &mut f);
        assert_eq!(a, Answer::LogFailed("log_write_failed"));
    }
    f.log_fails = None;
    f.log.clear();
    let a = check(&mut g, t0 + Duration::from_secs(2), 2000, &mut f);
    assert_eq!(code(&a), CHECK_RATE_LIMITED);
    assert_eq!(
        f.log,
        [(
            event_kind::REQUEST_REFUSED,
            json!({"op": "check", "uid": 2000, "code": CHECK_RATE_LIMITED,
                   "suppressed": 1, "suppressed_untracked": 1})
        )]
    );
}

#[test]
fn the_two_timers_are_counted_apart() {
    let t0 = Instant::now();
    let mut g = Gate::default();
    let mut f = Fake::new();
    f.fetch_timer = Ok("disabled".into());
    assert_eq!(code(&check(&mut g, t0, 1000, &mut f)), CHECK_TIMER_DISABLED);
    assert_eq!(code(&check(&mut g, t0, 1000, &mut f)), CHECK_TIMER_DISABLED);
    // The fetcher's timer is enabled again, the scanner's disabled: the
    // same code for another timer is its own line, not counted under the
    // first.
    f.fetch_timer = Ok("enabled".into());
    f.scan_timer = Ok("disabled".into());
    let t1 = t0 + Duration::from_secs(1);
    assert_eq!(code(&check(&mut g, t1, 1000, &mut f)), CHECK_TIMER_DISABLED);
    assert_eq!(code(&check(&mut g, t1, 1000, &mut f)), CHECK_TIMER_DISABLED);
    let timers: Vec<(&str, Option<u64>)> = f
        .log
        .iter()
        .map(|(_, v)| (v["timer"].as_str().unwrap(), v["suppressed"].as_u64()))
        .collect();
    assert_eq!(
        timers,
        [("pezate-fetch.timer", None), ("pezate-scan.timer", None)]
    );
    // Next window: each line carries its own timer's count.
    f.log.clear();
    let t2 = t0 + INTERVAL + Duration::from_secs(1);
    assert_eq!(code(&check(&mut g, t2, 1000, &mut f)), CHECK_TIMER_DISABLED);
    f.fetch_timer = Ok("disabled".into());
    assert_eq!(code(&check(&mut g, t2, 1000, &mut f)), CHECK_TIMER_DISABLED);
    let timers: Vec<(&str, Option<u64>)> = f
        .log
        .iter()
        .map(|(_, v)| (v["timer"].as_str().unwrap(), v["suppressed"].as_u64()))
        .collect();
    assert_eq!(
        timers,
        [
            ("pezate-scan.timer", Some(1)),
            ("pezate-fetch.timer", Some(1))
        ]
    );
}

#[test]
fn a_rate_limited_request_makes_no_call_to_systemd() {
    let t0 = Instant::now();
    let mut g = Gate::default();
    let mut f = Fake::new();
    assert_eq!(code(&check(&mut g, t0, 1000, &mut f)), "started");
    f.calls.clear();
    // Even with a timer that would be refused and states that cannot be
    // read: the limit comes first and reads nothing.
    f.fetch_timer = Err("no_reply");
    for uid in [1000, 1001] {
        let a = check(&mut g, t0 + Duration::from_secs(1), uid, &mut f);
        assert_eq!(code(&a), CHECK_RATE_LIMITED);
    }
    assert!(f.calls.is_empty(), "{:?}", f.calls);
}

#[test]
fn timer_refusals_are_logged_once_per_uid_per_window() {
    let t0 = Instant::now();
    let mut g = Gate::default();
    let mut f = Fake::new();
    f.fetch_timer = Ok("disabled".into());
    for i in 0..4 {
        let a = check(&mut g, t0 + Duration::from_secs(i), 1000, &mut f);
        assert_eq!(code(&a), CHECK_TIMER_DISABLED);
    }
    let a = check(&mut g, t0, 1001, &mut f);
    assert_eq!(code(&a), CHECK_TIMER_DISABLED);
    // Another code has its own window.
    f.fetch_timer = Err("no_reply");
    for _ in 0..2 {
        let a = check(&mut g, t0 + Duration::from_secs(5), 1000, &mut f);
        assert_eq!(code(&a), CHECK_TIMER_UNREADABLE);
    }
    let lines: Vec<(u64, &str)> = f
        .log
        .iter()
        .map(|(_, v)| (v["uid"].as_u64().unwrap(), v["code"].as_str().unwrap()))
        .collect();
    assert_eq!(
        lines,
        [
            (1000, CHECK_TIMER_DISABLED),
            (1001, CHECK_TIMER_DISABLED),
            (1000, CHECK_TIMER_UNREADABLE),
        ]
    );
    // The next window's first line carries the three not written.
    f.log.clear();
    f.fetch_timer = Ok("disabled".into());
    let a = check(&mut g, t0 + INTERVAL, 1000, &mut f);
    assert_eq!(code(&a), CHECK_TIMER_DISABLED);
    assert_eq!(
        f.log,
        [(
            event_kind::REQUEST_REFUSED,
            json!({"op": "check", "uid": 1000, "code": CHECK_TIMER_DISABLED,
                   "timer": "pezate-fetch.timer", "suppressed": 3})
        )]
    );
    assert!(f.starts().is_empty());
}

#[test]
fn a_refusal_line_that_could_not_be_written_is_counted() {
    let t0 = Instant::now();
    let mut g = Gate::default();
    let mut f = Fake::new();
    assert_eq!(code(&check(&mut g, t0, 1000, &mut f)), "started");
    f.log.clear();
    // The first refusal's line is lost: the request gets the log's error.
    f.log_fails = Some("log_write_failed");
    let a = check(&mut g, t0 + Duration::from_secs(1), 1001, &mut f);
    assert_eq!(a, Answer::LogFailed("log_write_failed"));
    // The next one is due at once, and counts the lost one.
    f.log_fails = None;
    let a = check(&mut g, t0 + Duration::from_secs(2), 1001, &mut f);
    assert_eq!(code(&a), CHECK_RATE_LIMITED);
    let a = check(&mut g, t0 + Duration::from_secs(3), 1001, &mut f);
    assert_eq!(code(&a), CHECK_RATE_LIMITED);
    assert_eq!(
        f.log,
        [(
            event_kind::REQUEST_REFUSED,
            json!({"op": "check", "uid": 1001, "code": CHECK_RATE_LIMITED, "suppressed": 1})
        )]
    );
    // Then the window: the third was only counted, and shows next time.
    f.log.clear();
    g.backdate(INTERVAL);
    g.accepted(t0 + Duration::from_secs(4) + INTERVAL);
    let a = check(&mut g, t0 + Duration::from_secs(5) + INTERVAL, 1001, &mut f);
    assert_eq!(code(&a), CHECK_RATE_LIMITED);
    assert_eq!(f.log[0].1["suppressed"], json!(1));
}

#[test]
fn nothing_starts_when_the_request_cannot_be_logged() {
    let mut g = Gate::default();
    let mut f = Fake::new();
    f.log_fails = Some("log_write_failed");
    let a = check(&mut g, Instant::now(), 1000, &mut f);
    assert_eq!(a, Answer::LogFailed("log_write_failed"));
    assert!(f.starts().is_empty());
    // Not accepted, so not counted against the limit.
    assert!(g.open(Instant::now()));
}

#[test]
fn a_failed_fetcher_start_does_not_start_the_scanner() {
    let mut g = Gate::default();
    let mut f = Fake::new();
    f.fetch_start = Err("access_denied");
    let a = check(&mut g, Instant::now(), 1000, &mut f);
    assert_eq!(
        a,
        Answer::Refused {
            code: CHECK_UNIT_FAILED_TO_START,
            detail: "pezate-fetch.service: access_denied".into()
        }
    );
    assert_eq!(f.starts(), [FETCH]);
    assert_eq!(
        f.kinds(),
        [
            event_kind::CHECK_REQUESTED,
            event_kind::CHECK_UNIT_FAILED_TO_START
        ]
    );
    assert_eq!(
        f.log[1].1,
        json!({"op": "check", "uid": 1000, "unit": FETCH, "code": "access_denied",
               "started": []})
    );
    // It still counts against the limit.
    assert!(!g.open(Instant::now()));
}

#[test]
fn a_failed_scanner_start_keeps_the_fetcher_running() {
    let mut g = Gate::default();
    let mut f = Fake::new();
    f.scan_start = Err("unit_masked");
    let a = check(&mut g, Instant::now(), 1000, &mut f);
    assert_eq!(
        a,
        Answer::Refused {
            code: CHECK_UNIT_FAILED_TO_START,
            detail: "pezate-scan.service: unit_masked".into()
        }
    );
    assert_eq!(f.starts(), [FETCH, SCAN]);
    assert_eq!(
        f.log[1],
        (
            event_kind::CHECK_UNIT_FAILED_TO_START,
            json!({"op": "check", "uid": 1000, "unit": SCAN, "code": "unit_masked",
                   "started": [FETCH]})
        )
    );
}

/// The events that say a unit was asked to start and did not fail.
const STARTED_KINDS: [&str; 2] = [event_kind::CHECK_STARTED, event_kind::CHECK_RUNNING];

#[test]
fn a_timer_that_does_not_answer_in_time_is_refused_and_nothing_starts() {
    for timeout in ["deadline_exceeded", "no_reply"] {
        let mut g = Gate::default();
        let mut f = Fake::new();
        f.fetch_timer = Err(timeout);
        let a = check(&mut g, Instant::now(), 1000, &mut f);
        assert_eq!(
            a,
            Answer::Refused {
                code: CHECK_TIMER_UNREADABLE,
                detail: "the state of pezate-fetch.timer could not be read".into()
            }
        );
        // Nothing was asked of systemd after the read, and nothing started.
        assert_eq!(f.calls, ["timer pezate-fetch.timer"]);
        assert_eq!(
            f.log,
            [(
                event_kind::REQUEST_REFUSED,
                json!({"op": "check", "uid": 1000, "code": CHECK_TIMER_UNREADABLE,
                       "timer": "pezate-fetch.timer", "error": timeout})
            )]
        );
        // Not accepted: it does not count against the limit.
        assert!(g.open(Instant::now()));
    }
}

#[test]
fn a_start_not_sent_in_time_is_a_failure_to_start() {
    let mut g = Gate::default();
    let mut f = Fake::new();
    // No time was left before StartUnit: it was not sent.
    f.fetch_start = Err("deadline_exceeded");
    let a = check(&mut g, Instant::now(), 1000, &mut f);
    assert_eq!(
        a,
        Answer::Refused {
            code: CHECK_UNIT_FAILED_TO_START,
            detail: "pezate-fetch.service: deadline_exceeded".into()
        }
    );
    assert_eq!(f.starts(), [FETCH]);
    assert_eq!(
        f.kinds(),
        [
            event_kind::CHECK_REQUESTED,
            event_kind::CHECK_UNIT_FAILED_TO_START
        ]
    );
}

#[test]
fn a_fetcher_start_with_no_answer_is_unconfirmed_and_never_started() {
    for word in pezate_exec_host::systemd_actions::FIXED_UNCONFIRMED_WORDS {
        let mut g = Gate::default();
        let mut f = Fake::new();
        f.fetch_start = Ok(FixedStart::Unconfirmed(word));
        let a = check(&mut g, Instant::now(), 1000, &mut f);
        let Answer::Refused { code, detail } = &a else {
            panic!("{a:?}");
        };
        assert_eq!(*code, CHECK_START_UNCONFIRMED);
        assert_eq!(
            *detail,
            pezate_ipc::check::start_unconfirmed_detail(FETCH, word)
        );
        assert!(detail.starts_with(&format!("{FETCH}: {word}; ")));
        assert!(detail.contains("cannot tell whether the unit started"));
        // Neither "it started" nor "it did not".
        assert!(!detail.contains("did not start") && !detail.contains("failed"));
        // The scanner is not started after it, and nothing is sent again.
        assert_eq!(f.starts(), [FETCH]);
        // check_requested came first; then its own event, and none that
        // says a unit started or failed to.
        assert_eq!(
            f.kinds(),
            [
                event_kind::CHECK_REQUESTED,
                event_kind::CHECK_START_UNCONFIRMED
            ]
        );
        for k in STARTED_KINDS {
            assert!(!f.kinds().contains(&k), "{k}");
        }
        assert_eq!(
            f.log[1].1,
            json!({"op": "check", "uid": 1000, "unit": FETCH, "code": word, "started": []})
        );
        // It counts against the limit: the unit may be running.
        assert!(!g.open(Instant::now()));
    }
}

#[test]
fn a_scanner_start_with_no_answer_is_unconfirmed_after_the_fetcher() {
    let mut g = Gate::default();
    let mut f = Fake::new();
    f.fetch_start = Ok(FixedStart::Running);
    f.scan_start = Ok(FixedStart::Unconfirmed("no_reply"));
    let a = check(&mut g, Instant::now(), 1000, &mut f);
    assert_eq!(code(&a), CHECK_START_UNCONFIRMED);
    assert_eq!(f.starts(), [FETCH, SCAN]);
    assert_eq!(
        f.log[1],
        (
            event_kind::CHECK_START_UNCONFIRMED,
            json!({"op": "check", "uid": 1000, "unit": SCAN, "code": "no_reply",
                   "started": [FETCH]})
        )
    );
    for k in STARTED_KINDS {
        assert!(!f.kinds().contains(&k), "{k}");
    }
}

#[test]
fn an_unconfirmed_start_that_cannot_be_logged_is_the_log_failure() {
    struct FailsSecond(Fake);
    impl CheckHost for FailsSecond {
        fn timer_state(&mut self, unit: FixedUnit) -> Result<String, &'static str> {
            self.0.timer_state(unit)
        }
        fn start(&mut self, unit: FixedUnit) -> Result<FixedStart, &'static str> {
            self.0.start(unit)
        }
        fn log(&mut self, kind: &'static str, data: Value) -> Result<(), &'static str> {
            if kind == event_kind::CHECK_REQUESTED {
                self.0.log(kind, data)
            } else {
                Err("log_write_failed")
            }
        }
    }
    let mut g = Gate::default();
    let mut f = Fake::new();
    f.fetch_start = Ok(FixedStart::Unconfirmed("no_reply"));
    let mut h = FailsSecond(f);
    let a = run(&mut g, Instant::now(), &base(1000), 1000, &mut h);
    assert_eq!(a, Answer::LogFailed("log_write_failed"));
    assert_eq!(h.0.starts(), [FETCH]);
}

#[test]
fn the_worst_case_of_a_check_is_made_of_its_own_deadlines() {
    use pezate_exec_host::systemd_actions as sa;
    // One connection, then one timer read and one start per unit: the
    // calls `run` makes of the host, each with its own deadline.
    let mut g = Gate::default();
    let mut f = Fake::new();
    let _ = check(&mut g, Instant::now(), 1000, &mut f);
    let reads = f.calls.iter().filter(|c| c.starts_with("timer ")).count();
    let starts = f.starts().len();
    assert_eq!((reads, starts), (2, 2));
    let sum = sa::FIXED_CONNECT_DEADLINE
        + sa::FIXED_TIMER_READ_DEADLINE * u32::try_from(reads).unwrap()
        + sa::FIXED_START_DEADLINE * u32::try_from(starts).unwrap();
    assert_eq!(sum, sa::FIXED_CHECK_WORST_CASE);
    // The daemon passes the start's own deadline, and connects once.
    let src = include_str!("dbus.rs");
    assert!(src.contains(
        "self.fixed_systemd()?.start_fixed(\n            unit,\n            \
         pezate_exec_host::systemd_actions::FIXED_START_DEADLINE,"
    ));
    assert!(src.contains("self.fixed_systemd()?.fixed_timer_state(unit)"));
    // Made on first use and kept: `Systemd::connect`, which waits
    // FIXED_CONNECT_DEADLINE for the bus.
    assert_eq!(
        src.matches("self.fixed = Some(pezate_exec_host::systemd::Systemd::connect()?);")
            .count(),
        1
    );
}

#[test]
fn backdate_opens_the_window() {
    let mut g = Gate::default();
    g.accepted(Instant::now());
    assert!(!g.open(Instant::now()));
    g.backdate(INTERVAL);
    assert!(g.open(Instant::now()));
}

#[test]
fn a_fetcher_at_its_start_limit_is_refused_and_the_scanner_not_started() {
    let mut g = Gate::default();
    let mut f = Fake::new();
    f.fetch_start = Ok(FixedStart::Failed("start-limit-hit"));
    let a = check(&mut g, Instant::now(), 1000, &mut f);
    assert_eq!(
        a,
        Answer::Refused {
            code: CHECK_UNIT_FAILED_TO_START,
            detail: "pezate-fetch.service: start-limit-hit".into()
        }
    );
    // The scanner is not started after a fetcher that failed.
    assert_eq!(f.starts(), [FETCH]);
    assert_eq!(
        f.kinds(),
        [
            event_kind::CHECK_REQUESTED,
            event_kind::CHECK_UNIT_FAILED_TO_START
        ]
    );
    assert!(!f.kinds().contains(&event_kind::CHECK_STARTED));
    assert!(!f.kinds().contains(&event_kind::CHECK_RUNNING));
    assert_eq!(
        f.log[1].1,
        json!({"op": "check", "uid": 1000, "unit": FETCH, "code": "start-limit-hit",
               "started": []})
    );
    assert!(!g.open(Instant::now()));
}

#[test]
fn a_job_failed_by_a_dependency_is_refused() {
    for (fetch, scan, unit, started) in [
        (
            Ok(FixedStart::Failed("job_dependency")),
            Ok(FixedStart::Done),
            FETCH,
            json!([]),
        ),
        (
            Ok(FixedStart::Running),
            Ok(FixedStart::Failed("job_dependency")),
            SCAN,
            json!([FETCH]),
        ),
    ] {
        let mut g = Gate::default();
        let mut f = Fake::new();
        f.fetch_start = fetch;
        f.scan_start = scan;
        let a = check(&mut g, Instant::now(), 1000, &mut f);
        assert_eq!(
            a,
            Answer::Refused {
                code: CHECK_UNIT_FAILED_TO_START,
                detail: format!("{unit}: job_dependency")
            }
        );
        assert_eq!(
            f.log.last().unwrap(),
            &(
                event_kind::CHECK_UNIT_FAILED_TO_START,
                json!({"op": "check", "uid": 1000, "unit": unit, "code": "job_dependency",
                       "started": started})
            )
        );
    }
}

#[test]
fn a_job_still_running_at_the_look_is_started_but_logged_as_running() {
    for (fetch, scan, running) in [
        (
            FixedStart::Running,
            FixedStart::Running,
            json!([FETCH, SCAN]),
        ),
        (FixedStart::Running, FixedStart::Done, json!([FETCH])),
        (FixedStart::Done, FixedStart::Running, json!([SCAN])),
    ] {
        let mut g = Gate::default();
        let mut f = Fake::new();
        f.fetch_start = Ok(fetch);
        f.scan_start = Ok(scan);
        let a = check(&mut g, Instant::now(), 1000, &mut f);
        let Answer::Started(s) = &a else {
            panic!("{a:?}")
        };
        assert_eq!(s.units, [FETCH, SCAN]);
        // The scanner starts after a fetcher still running.
        assert_eq!(f.starts(), [FETCH, SCAN]);
        assert_eq!(
            f.log,
            [
                (
                    event_kind::CHECK_REQUESTED,
                    json!({"op": "check", "uid": 1000})
                ),
                (
                    event_kind::CHECK_RUNNING,
                    json!({"op": "check", "uid": 1000, "units": [FETCH, SCAN],
                           "running": running})
                ),
            ]
        );
    }
}

#[test]
fn only_jobs_seen_done_are_logged_as_started() {
    let mut g = Gate::default();
    let mut f = Fake::new();
    let a = check(&mut g, Instant::now(), 1000, &mut f);
    assert!(matches!(a, Answer::Started(_)));
    assert_eq!(
        f.kinds(),
        [event_kind::CHECK_REQUESTED, event_kind::CHECK_STARTED]
    );
}

/// A count held for one code (here `check_timer_disabled`) whose code is
/// never refused again is carried by the next line written, of another
/// code, as `suppressed_untracked_by_code`, and only once.
#[test]
fn a_line_carries_the_counts_held_for_the_other_codes() {
    let t0 = Instant::now();
    let mut g = Gate::default();
    let mut f = Fake::new();
    assert_eq!(code(&check(&mut g, t0, 1, &mut f)), "started");
    f.log_fails = Some("log_write_failed");
    let max = u32::try_from(MAX_NOTED).unwrap();
    for uid in 0..=max {
        let a = check(&mut g, t0 + Duration::from_secs(1), 2000 + uid, &mut f);
        assert_eq!(a, Answer::LogFailed("log_write_failed"));
    }
    // The table full of counts: a refusal of another code that could not
    // be written is held for its code alone.
    let td = CHECK_TIMER_DISABLED;
    let fetch = Some("pezate-fetch.timer");
    let at = t0 + Duration::from_secs(1);
    assert!(g.refusal_due(9999, td, fetch, at).is_some());
    g.refusal_lost(9999, td, fetch, at);
    assert_eq!(g.refusal_carried(2000, CHECK_RATE_LIMITED, None), [(td, 1)]);
    f.log_fails = None;
    f.log.clear();
    let a = check(&mut g, t0 + Duration::from_secs(2), 2000, &mut f);
    assert_eq!(code(&a), CHECK_RATE_LIMITED);
    let a = check(&mut g, t0 + Duration::from_secs(2), 2001, &mut f);
    assert_eq!(code(&a), CHECK_RATE_LIMITED);
    assert_eq!(
        f.log,
        [
            (
                event_kind::REQUEST_REFUSED,
                json!({"op": "check", "uid": 2000, "code": CHECK_RATE_LIMITED,
                       "suppressed": 1, "suppressed_untracked": 1,
                       "suppressed_untracked_by_code": {"check_timer_disabled": 1}})
            ),
            (
                event_kind::REQUEST_REFUSED,
                json!({"op": "check", "uid": 2001, "code": CHECK_RATE_LIMITED,
                       "suppressed": 1})
            )
        ]
    );
    assert_eq!(g.refusal_carried(2002, CHECK_RATE_LIMITED, None), []);
}

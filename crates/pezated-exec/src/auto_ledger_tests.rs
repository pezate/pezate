// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used, clippy::panic)]

use serde_json::json;

use super::*;
use pezate_exec::auto::AUTO_STATE_UNREADABLE;

const H1: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";

/// A verified chain of `lines` (time, event, data) from a new genesis.
fn chain(lines: &[(&str, &str, Value)]) -> (Vec<u8>, String) {
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("pezate-ledger-{}-{n}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("audit.jsonl");
    let genesis = pezate_auditlog::new_genesis().unwrap();
    let uid = rustix::process::getuid().as_raw();
    let mut log = pezate_auditlog::Log::open(&path, &genesis, uid).unwrap();
    for (ts, ev, data) in lines {
        log.append(ts, ev, data.clone()).unwrap();
    }
    drop(log);
    let bytes = std::fs::read(&path).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    (bytes, genesis)
}

const T0: &str = "2026-11-01T00:00:00Z";
const T1: &str = "2026-11-01T01:00:00Z";
const T2: &str = "2026-11-01T02:00:00Z";
const NOW: &str = "2026-11-01T03:00:00Z";

fn all(_: u64) -> bool {
    true
}

#[test]
fn a_stop_counts_and_opens_come_from_the_log() {
    let (b, g) = chain(&[
        (
            T0,
            event_kind::DAEMON_START,
            json!({"protection_level": "PL0"}),
        ),
        (
            T0,
            event_kind::AUTO_POLICY_LOADED,
            json!({"policy_id": "p1"}),
        ),
        (T1, event_kind::AUTO_APPLY_STARTED, json!({"plan_hash": H1})),
        (
            T2,
            event_kind::AUTO_STOPPED,
            json!({"plan_hash": H1, "code": "health_failed"}),
        ),
    ]);
    let l = AutoLedger::rebuild(&b, &g, true, all, NOW);
    let s = l.stopped.clone().unwrap();
    assert_eq!(
        (s.code.as_str(), s.at.as_str(), s.policy_id.as_deref()),
        ("health_failed", T2, Some("p1"))
    );
    assert_eq!(l.count_24h(NOW), 1);
    assert_eq!(l.count_24h("2026-11-02T01:00:00Z"), 0);
    assert!(l.open.is_empty());
    assert_eq!(l.level.as_deref(), Some("PL0"));
}

#[test]
fn a_resume_lifts_only_when_trusted() {
    let lines = [
        (
            T0,
            event_kind::AUTO_STOPPED,
            json!({"code": "health_failed"}),
        ),
        (T1, event_kind::AUTO_RESUMED, json!({})),
    ];
    let (b, g) = chain(&lines);
    assert_eq!(AutoLedger::rebuild(&b, &g, true, all, NOW).stopped, None);
    let l = AutoLedger::rebuild(&b, &g, true, |seq| seq == 0, NOW);
    assert_eq!(l.stopped.unwrap().code, "health_failed");
}

#[test]
fn leaving_pl0_is_remembered() {
    let (b, g) = chain(&[
        (
            T0,
            event_kind::DAEMON_START,
            json!({"protection_level": "PL0", "new_chain": true}),
        ),
        (
            T1,
            event_kind::DAEMON_START,
            json!({"protection_level": "PL1"}),
        ),
        (
            T2,
            event_kind::DAEMON_START,
            json!({"protection_level": "PL0"}),
        ),
    ]);
    let l = AutoLedger::rebuild(&b, &g, true, all, NOW);
    assert_eq!(l.level_left_pl0_at.as_deref(), Some(T1));
    // The start that made the chain: no policy issued before it applies.
    assert_eq!(l.chain_started_at.as_deref(), Some(T0));
    assert_eq!(l.stopped, None);
}

#[test]
fn a_rotated_file_must_carry_the_record() {
    let mut before = AutoLedger::default();
    before.feed(
        T1,
        event_kind::AUTO_APPLY_STARTED,
        &json!({"plan_hash": H1}),
        true,
    );
    before.feed(
        T1,
        event_kind::DAEMON_START,
        &json!({"protection_level": "PL0"}),
        true,
    );
    let (b, g) = chain(&[(T2, event_kind::AUTO_STATE, before.carry())]);
    let l = AutoLedger::rebuild(&b, &g, false, all, NOW);
    assert_eq!(l.stopped, None);
    assert_eq!(l.applies, vec![T1.to_string()]);
    assert_eq!(l.open, vec![H1.to_string()]);
    // Without it: stopped, the day's cap reached.
    let (b, g) = chain(&[(
        T2,
        event_kind::DAEMON_START,
        json!({"protection_level": "PL0"}),
    )]);
    let l = AutoLedger::rebuild(&b, &g, false, all, NOW);
    assert_eq!(l.stopped.clone().unwrap().code, AUTO_STATE_UNREADABLE);
    assert_eq!(l.count_24h(NOW), AUTO_MAX_PER_DAY);
    // An empty rotated file, or one that does not verify.
    assert!(AutoLedger::rebuild(b"", &g, false, all, NOW)
        .stopped
        .is_some());
    let (mut b, g) = chain(&[(T2, event_kind::AUTO_STATE, before.carry())]);
    b[10] ^= 1;
    assert!(AutoLedger::rebuild(&b, &g, false, all, NOW)
        .stopped
        .is_some());
}

#[test]
fn a_carried_record_of_another_shape_is_not_taken() {
    let mut c = AutoLedger::default().carry();
    assert!(AutoLedger::from_carry(&c).is_some());
    c["applies"] = json!(["yesterday"]);
    assert!(AutoLedger::from_carry(&c).is_none());
    let mut c = AutoLedger::default().carry();
    c["open"] = json!(["x"]);
    assert!(AutoLedger::from_carry(&c).is_none());
    let mut c = AutoLedger::default().carry();
    c["stopped"] = json!({"code": "Bad Code", "at": T0, "policy_id": null});
    assert!(AutoLedger::from_carry(&c).is_none());
}

#[test]
fn the_planner_restarting_its_chain_stops() {
    let mut l = AutoLedger::default();
    l.feed(T0, event_kind::AUDIT_CHAIN_RESTARTED, &json!({}), true);
    assert_eq!(l.stopped.unwrap().code, CHAIN_RESTARTED);
}

/// The lines past the state's binding (`seq` from `bound` on) only
/// tighten: each case is a forged line after a trusted record.
#[test]
fn forged_lines_past_the_binding_only_tighten() {
    let stopped = || {
        (
            T0,
            event_kind::AUTO_STOPPED,
            json!({"code": "health_failed", "plan_hash": H1}),
        )
    };
    let up_to = |bound: u64| move |seq: u64| seq < bound;

    // (a) An `auto_state` that would clear the stop and the count: out of
    // place in the first file, stopped as of the rebuild.
    let clean = AutoLedger::default().carry();
    let (b, g) = chain(&[stopped(), (T1, event_kind::AUTO_STATE, clean.clone())]);
    let l = AutoLedger::rebuild(&b, &g, true, up_to(1), NOW);
    let s = l.stopped.clone().unwrap();
    assert_eq!(
        (s.code.as_str(), s.at.as_str()),
        (AUTO_STATE_UNREADABLE, NOW)
    );
    assert_eq!(l.count_24h(NOW), AUTO_MAX_PER_DAY);
    // Even when trusted, anywhere but a rotated file's first line.
    let l = AutoLedger::rebuild(&b, &g, true, all, NOW);
    assert_eq!(l.stopped.unwrap().code, AUTO_STATE_UNREADABLE);
    // In a rotated file: after the trusted record, a second one is not
    // taken either.
    let mut held = AutoLedger::default();
    held.feed(
        T0,
        event_kind::AUTO_STOPPED,
        &json!({"code": "health_failed"}),
        true,
    );
    let (b, g) = chain(&[
        (T0, event_kind::AUTO_STATE, held.carry()),
        (T1, event_kind::AUTO_STATE, clean.clone()),
    ]);
    let l = AutoLedger::rebuild(&b, &g, false, up_to(1), NOW);
    assert_eq!(l.stopped.unwrap().code, AUTO_STATE_UNREADABLE);
    // A rotated file whose first line is not trusted: not taken.
    let (b, g) = chain(&[(T0, event_kind::AUTO_STATE, clean)]);
    let l = AutoLedger::rebuild(&b, &g, false, up_to(0), NOW);
    let s = l.stopped.clone().unwrap();
    assert_eq!(
        (s.code.as_str(), s.at.as_str()),
        (AUTO_STATE_UNREADABLE, NOW)
    );
    assert_eq!(l.count_24h(NOW), AUTO_MAX_PER_DAY);
    // The same file trusted is read.
    assert_eq!(AutoLedger::rebuild(&b, &g, false, all, NOW).stopped, None);

    // (b) A start that would move the chain's start or the time the host
    // left PL0 earlier: kept; a later one moves them later. The rebuild's
    // time is the earliest here, so the lines' own times are used.
    let start = |ts, level: &str, new_chain: bool| {
        (
            ts,
            event_kind::DAEMON_START,
            json!({"protection_level": level, "new_chain": new_chain}),
        )
    };
    let (b, g) = chain(&[
        start(T1, "PL0", true),
        start(T2, "PL1", false),
        start(T2, "PL0", false),
        start(T0, "PL0", true),
        start(T0, "PL1", false),
    ]);
    let l = AutoLedger::rebuild(&b, &g, true, up_to(3), T0);
    assert_eq!(l.chain_started_at.as_deref(), Some(T1));
    assert_eq!(l.level_left_pl0_at.as_deref(), Some(T2));
    // Trusted, the same lines are taken as they are.
    let l = AutoLedger::rebuild(&b, &g, true, all, NOW);
    assert_eq!(l.chain_started_at.as_deref(), Some(T0));
    assert_eq!(l.level_left_pl0_at.as_deref(), Some(T0));
    let (b, g) = chain(&[
        start(T0, "PL0", true),
        start(T1, "PL1", false),
        start(T1, "PL0", false),
        start(T2, "PL0", true),
        start(T2, "PL1", false),
    ]);
    let l = AutoLedger::rebuild(&b, &g, true, up_to(3), T0);
    // The chain's start from an untrusted line is capped at the rebuild's
    // time (T0 here), which does not move the trusted one.
    assert_eq!(l.chain_started_at.as_deref(), Some(T0));
    assert_eq!(l.level_left_pl0_at.as_deref(), Some(T2));
    // Not set yet: an untrusted start sets it, as of the later of its
    // time and the rebuild's.
    let (b, g) = chain(&[start(T0, "PL0", false), start(T1, "PL1", true)]);
    let l = AutoLedger::rebuild(&b, &g, true, up_to(1), T0);
    assert_eq!(l.chain_started_at.as_deref(), Some(T1));
    assert_eq!(l.level_left_pl0_at.as_deref(), Some(T1));
    let l = AutoLedger::rebuild(&b, &g, true, up_to(1), NOW);
    assert_eq!(l.chain_started_at.as_deref(), Some(NOW));

    // (c) A procedure that started to apply is not closed by an untrusted
    // `state_changed` to `done` or `auto_stopped`, and an untrusted
    // `auto_policy_loaded` does not change the policy id.
    let (b, g) = chain(&[
        (
            T0,
            event_kind::AUTO_POLICY_LOADED,
            json!({"policy_id": "p1"}),
        ),
        (T1, event_kind::AUTO_APPLY_STARTED, json!({"plan_hash": H1})),
        (
            T2,
            event_kind::STATE_CHANGED,
            json!({"plan_hash": H1, "from": "verifying", "to": "done"}),
        ),
        (
            T2,
            event_kind::AUTO_POLICY_LOADED,
            json!({"policy_id": "p2"}),
        ),
    ]);
    let l = AutoLedger::rebuild(&b, &g, true, up_to(2), NOW);
    assert_eq!(l.open, vec![H1.to_string()]);
    assert_eq!(l.policy_id.as_deref(), Some("p1"));
    let l = AutoLedger::rebuild(&b, &g, true, all, NOW);
    assert!(l.open.is_empty());
    assert_eq!(l.policy_id.as_deref(), Some("p2"));
    let (b, g) = chain(&[
        (T1, event_kind::AUTO_APPLY_STARTED, json!({"plan_hash": H1})),
        stopped(),
    ]);
    let l = AutoLedger::rebuild(&b, &g, true, up_to(1), NOW);
    assert_eq!(l.open, vec![H1.to_string()]);
    assert_eq!(l.stopped.unwrap().code, "health_failed");
}

/// A rotated file without the record is stopped as of the rebuild, not
/// as of its first line: the cap counts from now.
#[test]
fn a_missing_record_stops_as_of_now() {
    let (b, g) = chain(&[(
        T0,
        event_kind::DAEMON_START,
        json!({"protection_level": "PL0"}),
    )]);
    let l = AutoLedger::rebuild(&b, &g, false, all, NOW);
    assert_eq!(l.stopped.unwrap().at, NOW);
    assert!(l.applies.iter().all(|t| t == NOW));
}

const LATER: &str = "2026-11-01T04:00:00Z";

/// A forged start at another level with an old time neither changes the
/// level nor hides the time a real start leaves PL0.
#[test]
fn a_forged_start_does_not_hide_leaving_pl0() {
    let (b, g) = chain(&[
        (
            T0,
            event_kind::DAEMON_START,
            json!({"protection_level": "PL0", "new_chain": true}),
        ),
        (
            "2000-01-01T00:00:00Z",
            event_kind::DAEMON_START,
            json!({"protection_level": "PL1"}),
        ),
    ]);
    let mut l = AutoLedger::rebuild(&b, &g, true, |seq| seq == 0, NOW);
    assert_eq!(l.level.as_deref(), Some("PL0"));
    // It may only tighten: as of the rebuild, not of its own time.
    assert_eq!(l.level_left_pl0_at.as_deref(), Some(NOW));
    // The real start at PL1 after it is still recorded.
    l.feed(
        LATER,
        event_kind::DAEMON_START,
        &json!({"protection_level": "PL1"}),
        true,
    );
    assert_eq!(l.level.as_deref(), Some("PL1"));
    assert_eq!(l.level_left_pl0_at.as_deref(), Some(LATER));
    // The same in one rebuild, the real start trusted after the forged.
    let (b, g) = chain(&[
        (
            T0,
            event_kind::DAEMON_START,
            json!({"protection_level": "PL0"}),
        ),
        (
            "2000-01-01T00:00:00Z",
            event_kind::DAEMON_START,
            json!({"protection_level": "PL1"}),
        ),
        (
            LATER,
            event_kind::DAEMON_START,
            json!({"protection_level": "PL1"}),
        ),
    ]);
    let l = AutoLedger::rebuild(&b, &g, true, |seq| seq != 1, NOW);
    assert_eq!(l.level_left_pl0_at.as_deref(), Some(LATER));
}

/// A forged stop with an old time is taken as of the rebuild: it does not
/// move the time of the stop earlier than a real one after it.
#[test]
fn a_forged_old_stop_does_not_move_the_stop_earlier() {
    let old = "2000-01-01T00:00:00Z";
    let (b, g) = chain(&[
        (
            T0,
            event_kind::AUTO_POLICY_LOADED,
            json!({"policy_id": "p1"}),
        ),
        (
            old,
            event_kind::AUTO_STOPPED,
            json!({"code": "health_failed"}),
        ),
        (old, event_kind::AUDIT_CHAIN_RESTARTED, json!({})),
        (
            old,
            event_kind::AUTO_APPLY_STARTED,
            json!({"plan_hash": H1}),
        ),
    ]);
    let l = AutoLedger::rebuild(&b, &g, true, |seq| seq == 0, NOW);
    let s = l.stopped.clone().unwrap();
    assert_eq!((s.code.as_str(), s.at.as_str()), ("health_failed", NOW));
    // The apply counts from now too.
    assert_eq!(l.count_24h(NOW), 1);
    // A time later than the rebuild's is kept as it is.
    let (b, g) = chain(&[(
        LATER,
        event_kind::AUTO_STOPPED,
        json!({"code": "health_failed"}),
    )]);
    let l = AutoLedger::rebuild(&b, &g, true, |_| false, NOW);
    assert_eq!(l.stopped.unwrap().at, LATER);
}

#[test]
fn a_time_that_cannot_be_read_is_now() {
    assert_eq!(not_before("not a time", NOW), NOW);
    assert_eq!(not_before(T0, NOW), NOW);
    assert_eq!(not_before(LATER, NOW), LATER);
    assert_eq!(not_before(T0, "not a time"), T0);
}

fn new_chain(ts: &str) -> (&str, &str, Value) {
    (
        ts,
        event_kind::DAEMON_START,
        json!({"protection_level": "PL0", "new_chain": true}),
    )
}

/// A forged `new_chain` start with an old time, past the binding: the
/// chain's start stays the real one at every later start, so a policy
/// issued after it stays in force.
#[test]
fn an_old_forged_chain_start_is_not_moved_to_each_start() {
    let (b, g) = chain(&[new_chain(T0), new_chain("2026-01-01T00:00:00Z")]);
    // A policy issued at T1, after the real start: two starts later the
    // chain's start is still before it.
    let t = |x: &str| pezate_ipc::utc::parse(x).unwrap();
    for now in [NOW, LATER] {
        let l = AutoLedger::rebuild(&b, &g, true, |seq| seq == 0, now);
        assert_eq!(l.chain_started_at.as_deref(), Some(T0), "{now}");
        assert!(t(T1) > t(l.chain_started_at.as_deref().unwrap()), "{now}");
    }
}

/// A forged `new_chain` start never moves the chain's start earlier and
/// never clears it; an unreadable time is taken as now.
#[test]
fn a_forged_chain_start_never_loosens() {
    let first_only = |seq: u64| seq == 0;
    // Older than the trusted start: kept.
    let (b, g) = chain(&[new_chain(T1), new_chain(T0)]);
    let l = AutoLedger::rebuild(&b, &g, true, first_only, NOW);
    assert_eq!(l.chain_started_at.as_deref(), Some(T1));
    // Later, before now: moved later, to its own time.
    let (b, g) = chain(&[new_chain(T0), new_chain(T2)]);
    let l = AutoLedger::rebuild(&b, &g, true, first_only, NOW);
    assert_eq!(l.chain_started_at.as_deref(), Some(T2));
    // Never earlier than the start carried in a rotated file's record.
    let carried = AutoLedger {
        chain_started_at: Some(T1.into()),
        ..AutoLedger::default()
    }
    .carry();
    let (b, g) = chain(&[(T1, event_kind::AUTO_STATE, carried), new_chain(T0)]);
    let l = AutoLedger::rebuild(&b, &g, false, first_only, NOW);
    assert_eq!(l.chain_started_at.as_deref(), Some(T1));
    // Not cleared by a forged start without `new_chain`.
    let (b, g) = chain(&[
        new_chain(T1),
        (
            T0,
            event_kind::DAEMON_START,
            json!({"protection_level": "PL0", "new_chain": false}),
        ),
    ]);
    let l = AutoLedger::rebuild(&b, &g, true, first_only, NOW);
    assert_eq!(l.chain_started_at.as_deref(), Some(T1));
    // The forged line's other fields still only tighten, as of now.
    let (b, g) = chain(&[
        new_chain(T0),
        (
            "2000-01-01T00:00:00Z",
            event_kind::DAEMON_START,
            json!({"protection_level": "PL1", "new_chain": true}),
        ),
    ]);
    let l = AutoLedger::rebuild(&b, &g, true, first_only, NOW);
    assert_eq!(l.chain_started_at.as_deref(), Some(T0));
    assert_eq!(l.level_left_pl0_at.as_deref(), Some(NOW));
    assert_eq!(l.level.as_deref(), Some("PL0"));
}

/// A forged `new_chain` start dated after the rebuild is taken as now.
#[test]
fn a_future_forged_chain_start_is_now() {
    let (b, g) = chain(&[new_chain(T0), new_chain(LATER)]);
    let l = AutoLedger::rebuild(&b, &g, true, |seq| seq == 0, NOW);
    assert_eq!(l.chain_started_at.as_deref(), Some(NOW));
    assert_eq!(not_after(LATER, NOW), NOW);
    assert_eq!(not_after(T0, NOW), T0);
    assert_eq!(not_after("not a time", NOW), NOW);
    assert_eq!(not_after(T0, "not a time"), T0);
}

/// No trusted start (the state missing or rebuilt, nothing trusted): a
/// forged old `new_chain` start is as of now, so no policy issued before
/// now becomes valid, and the counts are not lowered.
#[test]
fn without_a_trusted_start_a_forged_one_is_as_of_now() {
    let (b, g) = chain(&[
        (T0, event_kind::AUTO_APPLY_STARTED, json!({"plan_hash": H1})),
        new_chain("2026-01-01T00:00:00Z"),
    ]);
    for now in [NOW, LATER] {
        let l = AutoLedger::rebuild(&b, &g, true, |_| false, now);
        assert_eq!(l.chain_started_at.as_deref(), Some(now), "{now}");
        assert_eq!(l.count_24h(now), 1, "{now}");
    }
    // A rotated file without a trusted record: unreadable, as before.
    let l = AutoLedger::rebuild(&b, &g, false, |_| false, NOW);
    assert!(l.count_24h(NOW) >= AUTO_MAX_PER_DAY);
    assert_eq!(l.stopped.unwrap().code, AUTO_STATE_UNREADABLE);
}

#[test]
fn the_largest_issued_at_accepted_is_kept() {
    let loaded = |id: &str, issued: &str| {
        (
            T1,
            event_kind::AUTO_POLICY_LOADED,
            json!({"policy_id": id, "issued_at": issued}),
        )
    };
    // Newer, then older: the newer one stays.
    let (b, g) = chain(&[loaded("p1", T1), loaded("p2", T0)]);
    let l = AutoLedger::rebuild(&b, &g, true, all, NOW);
    assert_eq!(l.policy_issued_at.as_deref(), Some(T1));
    assert_eq!(l.policy_id.as_deref(), Some("p2"));
    // Older, then newer: moved later.
    let (b, g) = chain(&[loaded("p1", T0), loaded("p2", T1)]);
    let l = AutoLedger::rebuild(&b, &g, true, all, NOW);
    assert_eq!(l.policy_issued_at.as_deref(), Some(T1));
    // A line past the binding may move it later, never earlier.
    let (b, g) = chain(&[loaded("p1", T1), loaded("p2", T2)]);
    let l = AutoLedger::rebuild(&b, &g, true, |seq| seq == 0, NOW);
    assert_eq!(l.policy_issued_at.as_deref(), Some(T2));
    assert_eq!(l.policy_id.as_deref(), Some("p1"));
    let (b, g) = chain(&[loaded("p1", T1), loaded("p2", T0)]);
    let l = AutoLedger::rebuild(&b, &g, true, |seq| seq == 0, NOW);
    assert_eq!(l.policy_issued_at.as_deref(), Some(T1));
    // A line without it, or with a time that cannot be read, sets nothing.
    let (b, g) = chain(&[
        (
            T1,
            event_kind::AUTO_POLICY_LOADED,
            json!({"policy_id": "p1"}),
        ),
        loaded("p2", "soon"),
    ]);
    let l = AutoLedger::rebuild(&b, &g, true, all, NOW);
    assert_eq!(l.policy_issued_at, None);
}

#[test]
fn the_issued_at_accepted_is_carried_into_a_rotated_file() {
    let before = AutoLedger {
        policy_issued_at: Some(T1.into()),
        ..AutoLedger::default()
    };
    let carried = before.carry();
    assert_eq!(carried["policy_issued_at"], T1);
    let (b, g) = chain(&[(T2, event_kind::AUTO_STATE, carried)]);
    let l = AutoLedger::rebuild(&b, &g, false, all, NOW);
    assert_eq!(l.stopped, None);
    assert_eq!(l.policy_issued_at.as_deref(), Some(T1));
    // A record without the field is taken, with nothing recorded.
    let mut c = AutoLedger::default().carry();
    c.as_object_mut().unwrap().remove("policy_issued_at");
    let l = AutoLedger::from_carry(&c).unwrap();
    assert_eq!(l.policy_issued_at, None);
    // A value that is not a time is not of its shape.
    let mut c = AutoLedger::default().carry();
    c["policy_issued_at"] = json!("yesterday");
    assert!(AutoLedger::from_carry(&c).is_none());
    c["policy_issued_at"] = json!(1);
    assert!(AutoLedger::from_carry(&c).is_none());
}

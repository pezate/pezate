// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The manual rollback through the daemon: `show_rollback` and a
//! signed `rollback` on `admin.sock`, the helper started through the same
//! path as an automatic rollback (a fake systemd), and the audit events.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use pezate_exec::{RolledBackByHand, ShownRollback};
use pezate_exec_host::systemd_actions::JobResult;
use pezate_ipc::{AdminRequest, ErrorBody, State};
use serde_json::Value;

use crate::event_kind;
use crate::server::Kind;
use crate::tests::{approve, call, env, state_of, submit, wait_done};
use crate::verify_tests::{advance, events, verifying_on, DUE};

fn show(d: &crate::Daemon, id: &str) -> Result<ShownRollback, ErrorBody> {
    call(
        d,
        Kind::Admin,
        &AdminRequest::ShowRollback { plan_id: id.into() },
    )
}

fn rollback(
    d: &crate::Daemon,
    id: &str,
    cancel: bool,
    sig: String,
) -> Result<RolledBackByHand, ErrorBody> {
    call(
        d,
        Kind::Admin,
        &AdminRequest::Rollback {
            plan_id: id.into(),
            cancel,
            signature: sig,
        },
    )
}

#[test]
fn a_signed_rollback_starts_the_helper_and_is_logged() {
    let e = env("manual-rb");
    e.seen.lock().unwrap().sim_apply_ok = true;
    let d = e.start_sim(e.sim(JobResult::Done, "rolled_back"));
    submit(&d, "pp-1", "openssl");
    // Not applied yet: refused, with its code, and logged.
    assert_eq!(
        show(&d, "pp-1").unwrap_err().code,
        pezate_exec::ROLLBACK_STATE_NOT_ALLOWED
    );
    assert_eq!(approve(&d, &e.key, "pp-1"), State::Approved);
    wait_done(&e, &d, &["pp-1"]);

    let shown = show(&d, "pp-1").unwrap();
    assert_eq!((shown.state, shown.snapshot.as_str()), (State::Done, "42"));
    // Asked again at once: the same record.
    assert_eq!(show(&d, "pp-1").unwrap().record, shown.record);
    let rec = pezate_approval::rollback::parse(shown.record.as_bytes()).unwrap();

    // Cancel is not offered: the fixed advice, nothing started.
    let err = rollback(&d, "pp-1", true, e.key.sign_rollback(b"x")).unwrap_err();
    assert_eq!(err.code, pezate_exec::ROLLBACK_CANCEL_NOT_SUPPORTED);
    assert_eq!(err.detail, pezate_exec::ROLLBACK_CANCEL_ADVICE);
    // An approval signature over the record is not a rollback signature.
    let err = rollback(&d, "pp-1", false, e.key.sign(shown.record.as_bytes())).unwrap_err();
    assert_eq!(err.code, "wrong_namespace");
    assert!(!e
        .seen
        .lock()
        .unwrap()
        .log
        .iter()
        .any(|l| l.starts_with("rollback") || l.starts_with("start")));

    let got = rollback(
        &d,
        "pp-1",
        false,
        e.key.sign_rollback(shown.record.as_bytes()),
    )
    .unwrap();
    assert_eq!(got.state, State::AwaitingReboot);
    assert_eq!(got.reason.as_deref(), Some(pezate_exec::MANUAL_ROLLBACK));
    assert_eq!(got.signer_fingerprint, e.key.fingerprint());
    assert_eq!(state_of(&d, "pp-1"), Some(State::AwaitingReboot));
    let log = e.seen.lock().unwrap().log.clone();
    assert!(
        log.ends_with(&[
            "rollback 42".to_string(),
            "start pezate-rollback@pp-1.service".to_string()
        ]),
        "{log:?}"
    );
    // Used once.
    let err = rollback(
        &d,
        "pp-1",
        false,
        e.key.sign_rollback(shown.record.as_bytes()),
    )
    .unwrap_err();
    assert_eq!(err.code, pezate_exec::ROLLBACK_STATE_NOT_ALLOWED);
    d.stop().unwrap();

    let lines = e.log_lines();
    for l in &lines {
        assert!(
            event_kind::is_known(l["event"].as_str().unwrap()),
            "{}",
            l["event"]
        );
    }
    // The issue (asked twice within a minute, the same id: written once),
    // each refusal with its code, the acceptance with the signer's key,
    // then the same path as an automatic rollback.
    let issued = events(&lines, event_kind::ROLLBACK_ISSUED);
    assert_eq!(issued.len(), 1);
    for i in &issued {
        assert_eq!(i["data"]["approval_id"], rec.approval_id.as_str());
        assert_eq!(i["data"]["state"], "done");
        assert_eq!(i["data"]["snapshot"], "42");
        assert_eq!(i["data"]["not_after"], rec.not_after.as_str());
        assert_eq!(i["data"]["plan_hash"], shown.plan_hash.as_str());
        assert_eq!(i["data"]["op"], "show_rollback");
    }
    let refused: Vec<(&str, &str)> = events(&lines, event_kind::ROLLBACK_REFUSED)
        .into_iter()
        .map(|l| {
            (
                l["data"]["op"].as_str().unwrap(),
                l["data"]["code"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        refused,
        [
            ("show_rollback", "rollback_state_not_allowed"),
            ("rollback", "rollback_cancel_not_supported"),
            ("rollback", "wrong_namespace"),
            ("rollback", "rollback_state_not_allowed"),
        ]
    );
    let cancel = &events(&lines, event_kind::ROLLBACK_REFUSED)[1];
    assert_eq!(cancel["data"]["cancel"], true);
    assert_eq!(cancel["data"]["plan_hash"], shown.plan_hash.as_str());
    let pos = |f: &dyn Fn(&Value) -> bool| lines.iter().position(f).unwrap();
    let accepted = pos(&|l| l["event"] == event_kind::ROLLBACK_ACCEPTED);
    let a = &lines[accepted]["data"];
    assert_eq!(a["approval_id"], rec.approval_id.as_str());
    assert_eq!(a["signer_fingerprint"], e.key.fingerprint().as_str());
    assert_eq!(a["from"], "done");
    assert_eq!(a["snapshot"], "42");
    assert_eq!(a["op"], "rollback");
    let to_rolling = pos(&|l| {
        l["event"] == event_kind::STATE_CHANGED
            && l["data"]["from"] == "done"
            && l["data"]["to"] == "rolling_back"
    });
    let result = pos(&|l| l["event"] == event_kind::ROLLBACK_RESULT);
    let to_reboot =
        pos(&|l| l["event"] == event_kind::STATE_CHANGED && l["data"]["to"] == "awaiting_reboot");
    assert!(accepted < to_rolling && to_rolling < result && result < to_reboot);
    assert_eq!(lines[to_rolling]["data"]["reason"], "manual_rollback");
    assert_eq!(lines[result]["data"]["code"], "rolled_back");
}

/// Repeated `show_rollback` refusals and records are thinned as the other
/// refused requests: the first of each is written, the repeats within the
/// minute are counted; a signed `rollback` refused is written each time.
#[test]
fn repeated_show_rollback_lines_are_thinned() {
    let e = env("manual-rb-thin");
    e.seen.lock().unwrap().sim_apply_ok = true;
    let d = e.start_sim(e.sim(JobResult::Done, "rolled_back"));
    submit(&d, "pp-1", "openssl");
    for _ in 0..3 {
        assert_eq!(
            show(&d, "pp-1").unwrap_err().code,
            pezate_exec::ROLLBACK_STATE_NOT_ALLOWED
        );
    }
    assert_eq!(approve(&d, &e.key, "pp-1"), State::Approved);
    wait_done(&e, &d, &["pp-1"]);
    let shown = show(&d, "pp-1").unwrap();
    for _ in 0..3 {
        assert_eq!(show(&d, "pp-1").unwrap().record, shown.record);
    }
    for _ in 0..2 {
        let err = rollback(&d, "pp-1", true, e.key.sign_rollback(b"x")).unwrap_err();
        assert_eq!(err.code, pezate_exec::ROLLBACK_CANCEL_NOT_SUPPORTED);
    }
    d.stop().unwrap();

    let lines = e.log_lines();
    let refused = events(&lines, event_kind::ROLLBACK_REFUSED);
    let of = |op: &str| -> Vec<&Value> {
        refused
            .iter()
            .copied()
            .filter(|l| l["data"]["op"] == op)
            .collect()
    };
    // The first refusal is written, with its code and plan; the two
    // after it within the minute are only counted.
    let shows = of("show_rollback");
    assert_eq!(shows.len(), 1);
    let first = &shows[0]["data"];
    assert_eq!(first["code"], pezate_exec::ROLLBACK_STATE_NOT_ALLOWED);
    assert_eq!(first["plan_hash"], shown.plan_hash.as_str());
    assert!(first.get("suppressed").is_none());
    // The signed request keeps one line per refusal.
    assert_eq!(of("rollback").len(), 2);
    // The record handed out four times: one line.
    let issued = events(&lines, event_kind::ROLLBACK_ISSUED);
    assert_eq!(issued.len(), 1);
    let rec = pezate_approval::rollback::parse(shown.record.as_bytes()).unwrap();
    assert_eq!(issued[0]["data"]["approval_id"], rec.approval_id.as_str());
    assert!(issued[0]["data"].get("suppressed").is_none());
}

#[test]
fn a_missing_snapshot_is_refused_through_the_daemon() {
    let e = env("manual-rb-gone");
    e.seen.lock().unwrap().sim_apply_ok = true;
    let d = e.start_sim(e.sim(JobResult::Done, "rolled_back"));
    submit(&d, "pp-1", "openssl");
    approve(&d, &e.key, "pp-1");
    wait_done(&e, &d, &["pp-1"]);
    e.seen.lock().unwrap().snapshot_gone = true;
    assert_eq!(
        show(&d, "pp-1").unwrap_err().code,
        pezate_exec::SNAPSHOT_MISSING
    );
    assert_eq!(state_of(&d, "pp-1"), Some(State::Done));
    d.stop().unwrap();
}

#[test]
fn a_rolled_back_verifying_plan_loses_its_second_check() {
    let e = env("manual-rb-verifying");
    e.seen.lock().unwrap().sim_apply_ok = true;
    let d = e.start_sim(e.sim(JobResult::Done, "rolled_back"));
    verifying_on(&e, &d);
    assert_eq!(
        crate::tests::status(&d).plans[0]
            .second_check_due
            .as_deref(),
        Some(DUE)
    );
    let shown = show(&d, "pp-1").unwrap();
    assert_eq!(shown.state, State::Verifying);
    let got = rollback(
        &d,
        "pp-1",
        false,
        e.key.sign_rollback(shown.record.as_bytes()),
    )
    .unwrap();
    assert_eq!(got.reason.as_deref(), Some(pezate_exec::MANUAL_ROLLBACK));
    // The status no longer shows a deadline.
    let s = crate::tests::status(&d);
    assert_ne!(s.plans[0].state, State::Verifying);
    assert_eq!(s.plans[0].second_check_due, None);
    let raw: Value = call(&d, Kind::Admin, &AdminRequest::Status {}).unwrap();
    assert!(raw["plans"][0]["second_check_due"].is_null());
    // Past the deadline, no second check runs.
    advance(&e, 600);
    std::thread::sleep(10 * crate::tests::VERIFY_POLL);
    assert_eq!(e.seen.lock().unwrap().checks, 1);
    d.stop().unwrap();

    let lines = e.log_lines();
    assert!(events(&lines, event_kind::SECOND_CHECK_DUE).is_empty());
    let changed = events(&lines, event_kind::STATE_CHANGED);
    let from_verifying: Vec<_> = changed
        .iter()
        .filter(|l| l["data"]["from"] == "verifying")
        .collect();
    assert_eq!(from_verifying.len(), 1);
    assert_eq!(from_verifying[0]["data"]["to"], "rolling_back");
    assert_eq!(from_verifying[0]["data"]["reason"], "manual_rollback");
    // Only the change to verifying carries the deadline.
    for l in &changed {
        let has_due = l["data"].get("second_check_due").is_some();
        assert_eq!(has_due, l["data"]["to"] == "verifying", "{l}");
    }
}

#[test]
fn a_busy_package_manager_refuses_the_rollback_through_the_daemon() {
    let e = env("manual-rb-busy");
    e.seen.lock().unwrap().sim_apply_ok = true;
    let d = e.start_sim(e.sim(JobResult::Done, "rolled_back"));
    submit(&d, "pp-1", "openssl");
    approve(&d, &e.key, "pp-1");
    wait_done(&e, &d, &["pp-1"]);
    let shown = show(&d, "pp-1").unwrap();
    e.seen.lock().unwrap().busy = true;
    let err = rollback(
        &d,
        "pp-1",
        false,
        e.key.sign_rollback(shown.record.as_bytes()),
    )
    .unwrap_err();
    assert_eq!(
        err.code,
        pezate_exec::ROLLBACK_WAITING_PACKAGE_MANAGER_TIMEOUT
    );
    // Nothing started, the plan as it was.
    assert_eq!(state_of(&d, "pp-1"), Some(State::Done));
    assert!(!e
        .seen
        .lock()
        .unwrap()
        .log
        .iter()
        .any(|l| l.starts_with("rollback") || l.starts_with("start")));
    // Tried again once it has finished: it goes ahead.
    e.seen.lock().unwrap().busy = false;
    let shown = show(&d, "pp-1").unwrap();
    let got = rollback(
        &d,
        "pp-1",
        false,
        e.key.sign_rollback(shown.record.as_bytes()),
    )
    .unwrap();
    assert_eq!(got.state, State::AwaitingReboot);
    d.stop().unwrap();

    let lines = e.log_lines();
    let waits = events(&lines, event_kind::PACKAGE_MANAGER_WAIT);
    assert_eq!(waits.len(), 2, "{lines:?}");
    for w in &waits {
        assert_eq!(w["data"]["after"], pezate_exec::MANUAL_ROLLBACK);
        assert_eq!(w["data"]["plan_hash"], shown.plan_hash.as_str());
        assert_eq!(w["data"]["op"], "rollback");
    }
    assert_eq!(
        waits[0]["data"]["result"],
        pezate_exec::ROLLBACK_WAITING_PACKAGE_MANAGER_TIMEOUT
    );
    assert_eq!(
        waits[0]["data"]["waited_secs"],
        pezate_exec::ROLLBACK_WAIT_SECS
    );
    assert_eq!(
        waits[1]["data"]["result"],
        pezate_exec::PACKAGE_MANAGER_FREE
    );
    let refused = events(&lines, event_kind::ROLLBACK_REFUSED);
    assert_eq!(refused.len(), 1);
    assert_eq!(
        refused[0]["data"]["code"],
        pezate_exec::ROLLBACK_WAITING_PACKAGE_MANAGER_TIMEOUT
    );
    // No state change before the second, accepted, request.
    let pos = |f: &dyn Fn(&Value) -> bool| lines.iter().position(f).unwrap();
    let first_wait = pos(&|l| l["event"] == event_kind::PACKAGE_MANAGER_WAIT);
    let to_rolling =
        pos(&|l| l["event"] == event_kind::STATE_CHANGED && l["data"]["to"] == "rolling_back");
    let accepted = pos(&|l| l["event"] == event_kind::ROLLBACK_ACCEPTED);
    assert!(first_wait < accepted && accepted < to_rolling);
}

/// A rollback tried again by a person after the
/// automatic one failed (needs_attention) is saved as rolling_back before
/// the helper starts, so its rollback_result carries the plan's hash too,
/// and the last event for the plan is the retry's: the start after the
/// reboot confirms it from that one.
#[test]
fn a_retried_rollback_is_the_last_logged_for_the_plan() {
    let e = env("manual-rb-retry");
    // The automatic rollback fails before the switch.
    let (d, _) = crate::tests::rollback_run(&e, e.sim(JobResult::Failed, "snapper_unavailable"));
    assert_eq!(state_of(&d, "pp-1"), Some(State::NeedsAttention));
    // Tried again by hand, this time the switch is made.
    let sim = e.sim(JobResult::Done, "rolled_back");
    {
        let mut s = e.seen.lock().unwrap();
        s.next_sim = Some(sim.clone());
        s.position = Some(pezate_exec::SnapshotPosition {
            default: Some("43".into()),
            booted: Some("41".into()),
        });
    }
    let shown = show(&d, "pp-1").unwrap();
    assert_eq!(shown.state, State::NeedsAttention);
    let got = rollback(
        &d,
        "pp-1",
        false,
        e.key.sign_rollback(shown.record.as_bytes()),
    )
    .unwrap();
    assert_eq!(got.state, State::AwaitingReboot);
    d.stop().unwrap();
    let lines = e.log_lines();
    let results = events(&lines, event_kind::ROLLBACK_RESULT);
    assert_eq!(results.len(), 2, "{results:?}");
    for r in &results {
        assert_eq!(r["data"]["plan_hash"], shown.plan_hash.as_str(), "{r}");
    }
    assert_ne!(results[0]["data"]["code"], "rolled_back");
    assert_eq!(results[1]["data"]["code"], "rolled_back");
    assert_eq!(results[1]["data"]["snapshot"], 42);
    // After the reboot, on the target: confirmed from the retry's event.
    {
        let mut s = e.seen.lock().unwrap();
        s.boot += 1;
        s.position = Some(pezate_exec::SnapshotPosition {
            default: None,
            booted: None,
        });
        s.root = Some((301, "/@/.snapshots/43/snapshot"));
    }
    let d = e.start_sim(sim);
    assert_eq!(state_of(&d, "pp-1"), Some(State::RolledBack));
    d.stop().unwrap();
}

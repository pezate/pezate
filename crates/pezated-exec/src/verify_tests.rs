// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The second health check through the daemon: the waiting state,
//! its audit events, restarts and reboots during the wait, pause, and the
//! `status` and `list` answers. The fake clock is moved by hand; nothing
//! here waits minutes.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use pezate_ipc::{AdminRequest, Empty, State};
use pezate_plan_model::{CheckKind, CheckStep, Step};
use serde_json::Value;

use crate::event_kind;
use crate::server::Kind;
use crate::tests::{
    approve, call, env, list, state_of, status, submit, submit_with, wait_done, wait_for, Env,
    VERIFY_POLL,
};
use crate::Daemon;

/// The deadline of a plan whose first check passed at the fake clock's
/// start, with the default wait of 300 s.
pub(crate) const DUE: &str = "2026-11-21T04:05:00Z";

pub(crate) fn unit_check() -> Step {
    Step::Check(CheckStep {
        kind: CheckKind::UnitActive,
        name: Some("nginx.service".into()),
        port: None,
        url: None,
        expect: None,
        profile: None,
    })
}

/// pp-1 (an upgrade and a unit check), run up to its second check.
pub(crate) fn verifying_on(e: &Env, d: &Daemon) {
    submit_with(d, "pp-1", "openssl", vec![unit_check()]);
    assert_eq!(approve(d, &e.key, "pp-1"), State::Approved);
    wait_for("verifying", || {
        state_of(d, "pp-1") == Some(State::Verifying)
    });
    assert_eq!(e.seen.lock().unwrap().checks, 1);
}

pub(crate) fn advance(e: &Env, secs: i64) {
    e.seen.lock().unwrap().clock += secs;
}

pub(crate) fn events<'a>(lines: &'a [Value], kind: &str) -> Vec<&'a Value> {
    lines.iter().filter(|l| l["event"] == kind).collect()
}

fn changes(lines: &[Value]) -> Vec<(&str, &str)> {
    events(lines, event_kind::STATE_CHANGED)
        .into_iter()
        .map(|l| {
            (
                l["data"]["from"].as_str().unwrap(),
                l["data"]["to"].as_str().unwrap(),
            )
        })
        .collect()
}

/// A few idle polls of the core thread, to see that nothing happens.
fn idle() {
    std::thread::sleep(10 * VERIFY_POLL);
}

#[test]
fn pass_then_pass_is_done_with_audit_and_status() {
    let e = env("verify-ok");
    let d = e.start();
    verifying_on(&e, &d);
    // status and list show the state and the deadline.
    let s = status(&d);
    assert_eq!(s.plans[0].state, State::Verifying);
    assert_eq!(s.plans[0].second_check_due.as_deref(), Some(DUE));
    assert_eq!(list(&d)[0].second_check_due.as_deref(), Some(DUE));
    let filtered: Vec<crate::view::Listed> = call(
        &d,
        Kind::Admin,
        &AdminRequest::List {
            state: Some(State::Verifying),
        },
    )
    .unwrap();
    assert_eq!(filtered.len(), 1);
    // The JSON answer names the state in snake_case.
    let raw: Value = call(&d, Kind::Admin, &AdminRequest::Status {}).unwrap();
    assert_eq!(raw["plans"][0]["state"], "verifying");
    assert_eq!(raw["plans"][0]["second_check_due"], DUE);
    // Not due: the check waits.
    advance(&e, 299);
    idle();
    assert_eq!(state_of(&d, "pp-1"), Some(State::Verifying));
    assert_eq!(e.seen.lock().unwrap().checks, 1);
    advance(&e, 1);
    wait_for("done", || state_of(&d, "pp-1") == Some(State::Done));
    assert_eq!(e.seen.lock().unwrap().checks, 2);
    let s = status(&d);
    assert_eq!(s.plans[0].second_check_due, None);
    d.stop().unwrap();

    let lines = e.log_lines();
    let ch = changes(&lines);
    let i = ch
        .iter()
        .position(|c| *c == ("running", "verifying"))
        .unwrap();
    assert_eq!(ch[i + 1], ("verifying", "done"));
    let to_verifying = events(&lines, event_kind::STATE_CHANGED)
        .into_iter()
        .find(|l| l["data"]["to"] == "verifying")
        .unwrap();
    assert_eq!(to_verifying["data"]["second_check_due"], DUE);
    let due = events(&lines, event_kind::SECOND_CHECK_DUE);
    assert_eq!(due.len(), 1);
    assert_eq!(due[0]["data"]["due"], DUE);
    assert_eq!(due[0]["data"]["op"], "run");
    assert_eq!(due[0]["data"].get("rebooted"), None);
    assert!(events(&lines, event_kind::REBOOT_WHILE_VERIFYING).is_empty());
    // The check's start is logged before its end.
    let pos = |f: &dyn Fn(&Value) -> bool| lines.iter().position(f).unwrap();
    assert!(
        pos(&|l| l["event"] == event_kind::SECOND_CHECK_DUE)
            < pos(&|l| l["event"] == event_kind::STATE_CHANGED && l["data"]["to"] == "done")
    );
}

#[test]
fn pass_then_fail_rolls_back() {
    use pezate_exec_host::systemd_actions::JobResult;
    let e = env("verify-fail");
    e.seen.lock().unwrap().sim_apply_ok = true;
    let d = e.start_sim(e.sim(JobResult::Done, "rolled_back"));
    verifying_on(&e, &d);
    e.seen.lock().unwrap().check_fails = true;
    advance(&e, 300);
    wait_for("rolled back", || {
        state_of(&d, "pp-1") == Some(State::AwaitingReboot)
    });
    let p = &list(&d)[0];
    assert_eq!(p.failure.as_deref(), Some(pezate_exec::SECOND_CHECK_FAILED));
    assert_eq!(p.rollback.as_deref(), Some("rolled_back"));
    assert!(status(&d).paused);
    d.stop().unwrap();
    let lines = e.log_lines();
    let ch = changes(&lines);
    let i = ch
        .iter()
        .position(|c| *c == ("verifying", "rolling_back"))
        .unwrap();
    assert_eq!(ch[i + 1], ("rolling_back", "awaiting_reboot"));
    assert!(!ch.contains(&("verifying", "running")));
    let failed = events(&lines, event_kind::STATE_CHANGED)
        .into_iter()
        .find(|l| l["data"]["from"] == "verifying")
        .unwrap();
    assert_eq!(failed["data"]["failure"], pezate_exec::SECOND_CHECK_FAILED);
    assert_eq!(failed["data"]["check_code"], "check_failed");
    assert_eq!(events(&lines, event_kind::ROLLBACK_RESULT).len(), 1);
    let seen = e.seen.lock().unwrap();
    assert!(seen
        .log
        .iter()
        .any(|l| l.starts_with("start pezate-rollback@")));
}

#[test]
fn restart_before_the_deadline_keeps_it() {
    let e = env("verify-restart");
    let d = e.start();
    verifying_on(&e, &d);
    d.stop().unwrap();
    advance(&e, 100);
    let d = e.start();
    assert_eq!(state_of(&d, "pp-1"), Some(State::Verifying));
    assert_eq!(list(&d)[0].second_check_due.as_deref(), Some(DUE));
    idle();
    assert_eq!(state_of(&d, "pp-1"), Some(State::Verifying));
    assert_eq!(e.seen.lock().unwrap().checks, 1);
    advance(&e, 200);
    wait_for("done", || state_of(&d, "pp-1") == Some(State::Done));
    assert_eq!(e.seen.lock().unwrap().checks, 2);
    d.stop().unwrap();
}

#[test]
fn restart_after_the_deadline_checks_at_once() {
    let e = env("verify-late");
    let d = e.start();
    verifying_on(&e, &d);
    d.stop().unwrap();
    // Down for an hour; the check then fails: never taken as passed.
    advance(&e, 3600);
    e.seen.lock().unwrap().check_fails = true;
    let d = e.start();
    wait_for("checked", || {
        !matches!(
            state_of(&d, "pp-1"),
            Some(State::Verifying | State::Running | State::RollingBack)
        )
    });
    let p = &list(&d)[0];
    // This fake's rollback fails without a simulated helper.
    assert_eq!(p.state, State::NeedsAttention);
    assert_eq!(p.failure.as_deref(), Some(pezate_exec::SECOND_CHECK_FAILED));
    assert_eq!(e.seen.lock().unwrap().checks, 2);
    d.stop().unwrap();
    let lines = e.log_lines();
    let due = events(&lines, event_kind::SECOND_CHECK_DUE);
    assert_eq!(due.len(), 1);
    assert_eq!(due[0]["data"]["due"], DUE);
}

#[test]
fn reboot_while_verifying_is_logged_and_the_check_still_runs() {
    let e = env("verify-reboot");
    let d = e.start();
    verifying_on(&e, &d);
    d.stop().unwrap();
    e.seen.lock().unwrap().boot += 1;
    advance(&e, 60);
    let d = e.start();
    assert_eq!(state_of(&d, "pp-1"), Some(State::Verifying));
    let lines = e.log_lines();
    let rb = events(&lines, event_kind::REBOOT_WHILE_VERIFYING);
    assert_eq!(rb.len(), 1);
    assert_eq!(rb[0]["data"]["op"], "restore");
    assert_eq!(rb[0]["data"]["due"], DUE);
    // Logged by the restore, before this start's daemon_start.
    let at = |k: &str| lines.iter().rposition(|l| l["event"] == k).unwrap();
    assert!(at(event_kind::REBOOT_WHILE_VERIFYING) < at(event_kind::DAEMON_START));
    advance(&e, 240);
    wait_for("done", || state_of(&d, "pp-1") == Some(State::Done));
    d.stop().unwrap();
    let lines = e.log_lines();
    let due = events(&lines, event_kind::SECOND_CHECK_DUE);
    assert_eq!(due.len(), 1);
    assert_eq!(due[0]["data"]["rebooted"], true);
    // A further start on the same boot logs no new reboot.
    let d = e.start();
    d.stop().unwrap();
    assert_eq!(
        events(&e.log_lines(), event_kind::REBOOT_WHILE_VERIFYING).len(),
        1
    );
}

#[test]
fn pause_does_not_hold_the_second_check() {
    let e = env("verify-pause");
    let d = e.start();
    verifying_on(&e, &d);
    submit(&d, "pp-2", "zlib1g");
    assert_eq!(approve(&d, &e.key, "pp-2"), State::Approved);
    let _: Empty = call(&d, Kind::Admin, &AdminRequest::Pause {}).unwrap();
    advance(&e, 3600);
    // The check runs while paused; the next plan does not start.
    wait_for("done", || state_of(&d, "pp-1") == Some(State::Done));
    assert_eq!(e.seen.lock().unwrap().checks, 2);
    idle();
    assert_eq!(state_of(&d, "pp-2"), Some(State::Approved));
    assert!(status(&d).paused);
    d.stop().unwrap();
}

#[test]
fn a_failed_second_check_rolls_back_while_paused() {
    use pezate_exec_host::systemd_actions::JobResult;
    let e = env("verify-pause-fail");
    e.seen.lock().unwrap().sim_apply_ok = true;
    let d = e.start_sim(e.sim(JobResult::Done, "rolled_back"));
    verifying_on(&e, &d);
    let _: Empty = call(&d, Kind::Admin, &AdminRequest::Pause {}).unwrap();
    {
        let mut seen = e.seen.lock().unwrap();
        seen.check_fails = true;
        seen.check_code = Some("bus_unavailable");
    }
    advance(&e, 300);
    wait_for("rolled back", || {
        state_of(&d, "pp-1") == Some(State::AwaitingReboot)
    });
    d.stop().unwrap();
    let lines = e.log_lines();
    let failed = events(&lines, event_kind::STATE_CHANGED)
        .into_iter()
        .find(|l| l["data"]["from"] == "verifying")
        .unwrap();
    assert_eq!(failed["data"]["to"], "rolling_back");
}

#[test]
fn every_pause_and_resume_is_logged_with_its_requester() {
    let e = env("pause-audit");
    let d = e.start();
    for _ in 0..2 {
        let _: Empty = call(&d, Kind::Admin, &AdminRequest::Pause {}).unwrap();
    }
    for _ in 0..2 {
        let _: Empty = call(&d, Kind::Admin, &AdminRequest::Resume {}).unwrap();
    }
    d.stop().unwrap();
    let lines = e.log_lines();
    let me = u64::from(my_uid());
    let paused = events(&lines, event_kind::PAUSED);
    assert_eq!(paused.len(), 2);
    for p in &paused {
        assert_eq!(p["data"]["op"], "pause");
        assert_eq!(p["data"]["uid"], me);
        assert_eq!(p["data"]["paused_by_uid"], me);
        assert!(pezate_auditlog::is_timestamp(
            p["data"]["paused_at"].as_str().unwrap()
        ));
    }
    assert!(paused[0]["data"].get("already_paused").is_none());
    assert_eq!(paused[1]["data"]["already_paused"], true);
    assert_eq!(
        paused[0]["data"]["paused_at"],
        paused[1]["data"]["paused_at"]
    );
    let resumed = events(&lines, event_kind::RESUMED);
    assert_eq!(resumed.len(), 2);
    assert_eq!(resumed[0]["data"]["uid"], me);
    assert_eq!(resumed[0]["data"]["was_paused"], true);
    assert_eq!(resumed[1]["data"]["was_paused"], false);
}

#[test]
fn a_reject_is_logged_with_its_requester_and_whether_approved() {
    let e = env("reject-audit");
    let d = e.start();
    let _: Empty = call(&d, Kind::Admin, &AdminRequest::Pause {}).unwrap();
    submit(&d, "pp-1", "openssl");
    assert_eq!(approve(&d, &e.key, "pp-1"), State::Approved);
    submit(&d, "pp-2", "zlib1g");
    for id in ["pp-1", "pp-2"] {
        let _: Empty = call(
            &d,
            Kind::Admin,
            &AdminRequest::Reject {
                plan_id: id.into(),
                reason: "not wanted".into(),
            },
        )
        .unwrap();
    }
    d.stop().unwrap();
    let lines = e.log_lines();
    let me = u64::from(my_uid());
    let r = events(&lines, event_kind::PLAN_REJECTED);
    assert_eq!(r.len(), 2);
    assert_eq!(r[0]["data"]["from"], "approved");
    assert_eq!(r[0]["data"]["was_approved"], true);
    assert_eq!(r[1]["data"]["from"], "pending");
    assert_eq!(r[1]["data"]["was_approved"], false);
    assert_ne!(r[0]["data"]["plan_hash"], r[1]["data"]["plan_hash"]);
    for l in &r {
        // Never the plan id: the hash names the plan.
        assert!(l["data"].get("plan_id").is_none());
        assert!(!l.to_string().contains("pp-"));
        assert_eq!(l["data"]["op"], "reject");
        assert_eq!(l["data"]["uid"], me);
        assert!(pezate_plan_model::is_sha256(
            l["data"]["plan_hash"].as_str().unwrap()
        ));
        assert!(pezate_plan_model::is_sha256(
            l["data"]["reason_hash"].as_str().unwrap()
        ));
        assert!(pezate_auditlog::is_timestamp(
            l["data"]["rejected_at"].as_str().unwrap()
        ));
    }
}

/// A person's reason for a reject is their own text: the audit log keeps
/// only its sha256 (`reason_hash`), never the text, whether the reject is
/// accepted or refused. No file the daemon wrote holds it.
#[test]
fn a_reject_reason_is_hashed_never_written() {
    const REASON: &str = "pezate-test-reject-reason-not-for-the-log";
    let e = env("reject-reason");
    let d = e.start();
    let _: Empty = call(&d, Kind::Admin, &AdminRequest::Pause {}).unwrap();
    submit(&d, "pp-1", "openssl");
    let _: Empty = call(
        &d,
        Kind::Admin,
        &AdminRequest::Reject {
            plan_id: "pp-1".into(),
            reason: REASON.into(),
        },
    )
    .unwrap();
    // Refused (no such plan): logged without the reason either.
    let err = call::<_, Empty>(
        &d,
        Kind::Admin,
        &AdminRequest::Reject {
            plan_id: "pp-9".into(),
            reason: REASON.into(),
        },
    )
    .unwrap_err();
    assert!(!err.code.is_empty());
    d.stop().unwrap();
    let lines = e.log_lines();
    let r = events(&lines, event_kind::PLAN_REJECTED);
    assert_eq!(r.len(), 1);
    assert_eq!(
        r[0]["data"]["reason_hash"],
        pezate_plan_model::hash_bytes(REASON.as_bytes())
    );
    assert!(r[0]["data"].get("reason").is_none());
    let refused = events(&lines, event_kind::REQUEST_REFUSED);
    assert!(refused.iter().any(|l| l["data"]["op"] == "reject"));
    for l in &lines {
        assert!(!l.to_string().contains(REASON), "{l}");
    }
    // Nor any other file under the daemon's directories (the raw log
    // bytes, the state, the notifications).
    let mut dirs = vec![e.root.clone()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let p = entry.unwrap().path();
            let m = std::fs::symlink_metadata(&p).unwrap();
            if m.is_dir() {
                dirs.push(p);
            } else if m.is_file() {
                let bytes = std::fs::read(&p).unwrap();
                assert!(
                    !bytes.windows(REASON.len()).any(|w| w == REASON.as_bytes()),
                    "{}",
                    p.display()
                );
            }
        }
    }
}

/// The uid the test's requests come from.
fn my_uid() -> u32 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self").map(|m| m.uid()).unwrap()
}

#[test]
fn no_other_plan_starts_while_verifying() {
    let e = env("verify-one");
    let d = e.start();
    verifying_on(&e, &d);
    submit(&d, "pp-2", "zlib1g");
    assert_eq!(approve(&d, &e.key, "pp-2"), State::Approved);
    idle();
    assert_eq!(state_of(&d, "pp-2"), Some(State::Approved));
    assert!(!e
        .seen
        .lock()
        .unwrap()
        .log
        .iter()
        .any(|l| l.contains("zlib1g")));
    wait_done(&e, &d, &["pp-1", "pp-2"]);
    let seen = e.seen.lock().unwrap();
    let applies: Vec<&String> = seen.log.iter().filter(|l| l.starts_with("apply")).collect();
    assert_eq!(applies, ["apply openssl", "apply zlib1g"]);
    drop(seen);
    d.stop().unwrap();
}

#[test]
fn a_second_check_that_could_not_run_is_rolled_back_with_its_own_code() {
    use pezate_exec_host::systemd_actions::JobResult;
    let e = env("verify-notrun");
    e.seen.lock().unwrap().sim_apply_ok = true;
    let d = e.start_sim(e.sim(JobResult::Done, "rolled_back"));
    verifying_on(&e, &d);
    {
        let mut seen = e.seen.lock().unwrap();
        seen.check_fails = true;
        seen.check_code = Some("bus_unavailable");
    }
    advance(&e, 300);
    wait_for("rolled back", || {
        state_of(&d, "pp-1") == Some(State::AwaitingReboot)
    });
    let p = &list(&d)[0];
    assert_eq!(
        p.failure.as_deref(),
        Some(pezate_exec::SECOND_CHECK_NOT_RUN)
    );
    d.stop().unwrap();
    let lines = e.log_lines();
    let failed = events(&lines, event_kind::STATE_CHANGED)
        .into_iter()
        .find(|l| l["data"]["from"] == "verifying")
        .unwrap();
    assert_eq!(failed["data"]["to"], "rolling_back");
    assert_eq!(failed["data"]["failure"], pezate_exec::SECOND_CHECK_NOT_RUN);
    assert_eq!(failed["data"]["check_code"], "bus_unavailable");
}

#[test]
fn paused_while_verifying_is_a_status_warning() {
    let e = env("verify-warn");
    let d = e.start();
    verifying_on(&e, &d);
    assert!(status(&d).warnings.is_empty());
    let _: Empty = call(&d, Kind::Admin, &AdminRequest::Pause {}).unwrap();
    let raw: Value = call(&d, Kind::Admin, &AdminRequest::Status {}).unwrap();
    assert_eq!(raw["warnings"], serde_json::json!(["second_check_paused"]));
    // Kept across a restart while still paused.
    d.stop().unwrap();
    let d = e.start();
    assert_eq!(
        status(&d).warnings,
        [pezate_ipc::warning::SECOND_CHECK_PAUSED]
    );
    let _: Empty = call(&d, Kind::Admin, &AdminRequest::Resume {}).unwrap();
    assert!(status(&d).warnings.is_empty());
    advance(&e, 300);
    wait_for("done", || state_of(&d, "pp-1") == Some(State::Done));
    let _: Empty = call(&d, Kind::Admin, &AdminRequest::Pause {}).unwrap();
    assert!(status(&d).warnings.is_empty(), "nothing verifying");
    d.stop().unwrap();
}

/// A `unit_inactive` check that passed with marks is logged at once as
/// `check_marks`, with the plan's hash, before the change to `verifying`.
#[test]
fn a_check_that_passed_with_marks_is_logged() {
    use pezate_exec_host::host::CheckReport;
    use pezate_exec_host::systemd::{
        Inactive, MARK_UNIT_CAN_BE_TRIGGERED, MARK_UNIT_STOPPED_FAILED,
    };
    let e = env("verify-marks");
    e.seen.lock().unwrap().check_report = Some(CheckReport {
        unit: "legacy-ftp.service".into(),
        inactive: Inactive {
            marks: vec![MARK_UNIT_STOPPED_FAILED, MARK_UNIT_CAN_BE_TRIGGERED],
            active_state: "failed".into(),
            sub_state: Some("failed".into()),
            result: Some("exit-code".into()),
            processes_read: None,
        },
    });
    let d = e.start();
    verifying_on(&e, &d);
    d.stop().unwrap();
    let lines = e.log_lines();
    let got = events(&lines, event_kind::CHECK_MARKS);
    assert_eq!(got.len(), 1);
    let data = &got[0]["data"];
    assert_eq!(data["check"], "unit_inactive");
    assert_eq!(data["unit"], "legacy-ftp.service");
    assert_eq!(
        data["marks"],
        serde_json::json!(["unit_stopped_failed", "unit_can_be_triggered"])
    );
    assert_eq!(data["active_state"], "failed");
    assert_eq!(data["sub_state"], "failed");
    assert_eq!(data["result"], "exit-code");
    assert!(pezate_plan_model::is_sha256(
        data["plan_hash"].as_str().unwrap()
    ));
    let at = |kind: &str, to: Option<&str>| {
        lines
            .iter()
            .position(|l| l["event"] == kind && to.is_none_or(|t| l["data"]["to"] == t))
            .unwrap()
    };
    assert!(at(event_kind::CHECK_MARKS, None) < at(event_kind::STATE_CHANGED, Some("verifying")));
}

/// A `unit_inactive` check that passed with marks is kept with the plan
/// and given in `status` (`check_marks`), also after a restart.
#[test]
fn a_check_that_passed_with_marks_is_in_status() {
    use pezate_exec_host::host::CheckReport;
    use pezate_exec_host::systemd::{Inactive, MARK_UNIT_CAN_BE_TRIGGERED};
    let e = env("verify-marks-status");
    e.seen.lock().unwrap().check_report = Some(CheckReport {
        unit: "nginx.service".into(),
        inactive: Inactive {
            marks: vec![MARK_UNIT_CAN_BE_TRIGGERED],
            active_state: "inactive".into(),
            sub_state: Some("dead".into()),
            result: Some("success".into()),
            processes_read: None,
        },
    });
    let stopped = Step::Check(CheckStep {
        kind: CheckKind::UnitInactive,
        name: Some("nginx.service".into()),
        port: None,
        url: None,
        expect: None,
        profile: None,
    });
    let d = e.start();
    submit_with(&d, "pp-1", "openssl", vec![stopped]);
    assert_eq!(approve(&d, &e.key, "pp-1"), State::Approved);
    wait_for("verifying", || {
        state_of(&d, "pp-1") == Some(State::Verifying)
    });
    let want = vec![pezate_ipc::CheckMarks {
        unit: "nginx.service".into(),
        marks: vec!["unit_can_be_triggered".into()],
        processes_read: None,
    }];
    let plan = |d: &Daemon| {
        status(d)
            .plans
            .into_iter()
            .find(|p| p.plan_id == "pp-1")
            .unwrap()
    };
    assert_eq!(plan(&d).check_marks, want);
    d.stop().unwrap();
    let d = e.start();
    assert_eq!(plan(&d).check_marks, want);
    d.stop().unwrap();
}

/// A `unit_inactive` check that passed without its process list read
/// (systemd no longer had the unit loaded) is kept with the plan and given
/// in `status` (`check_marks`, `processes_read`), also after a restart.
#[test]
fn a_check_that_passed_without_its_process_list_is_in_status() {
    use pezate_exec_host::host::CheckReport;
    use pezate_exec_host::systemd::{Inactive, PROCESSES_READ_NOT_LOADED};
    let e = env("verify-processes-status");
    e.seen.lock().unwrap().check_report = Some(CheckReport {
        unit: "nginx.service".into(),
        inactive: Inactive {
            marks: vec![],
            active_state: "inactive".into(),
            sub_state: Some("dead".into()),
            result: Some("success".into()),
            processes_read: Some(PROCESSES_READ_NOT_LOADED),
        },
    });
    let stopped = Step::Check(CheckStep {
        kind: CheckKind::UnitInactive,
        name: Some("nginx.service".into()),
        port: None,
        url: None,
        expect: None,
        profile: None,
    });
    let d = e.start();
    submit_with(&d, "pp-1", "openssl", vec![stopped]);
    assert_eq!(approve(&d, &e.key, "pp-1"), State::Approved);
    wait_for("verifying", || {
        state_of(&d, "pp-1") == Some(State::Verifying)
    });
    let want = vec![pezate_ipc::CheckMarks {
        unit: "nginx.service".into(),
        marks: vec![],
        processes_read: Some("not_loaded".into()),
    }];
    let plan = |d: &Daemon| {
        status(d)
            .plans
            .into_iter()
            .find(|p| p.plan_id == "pp-1")
            .unwrap()
    };
    assert_eq!(plan(&d).check_marks, want);
    d.stop().unwrap();
    let d = e.start();
    assert_eq!(plan(&d).check_marks, want);
    d.stop().unwrap();
    // Logged too, with the same word.
    let lines = e.log_lines();
    let got = events(&lines, event_kind::CHECK_MARKS);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0]["data"]["processes_read"], "not_loaded");
}

/// The profile that failed before running is logged once, with the
/// change to `invalid`; one that is not a profile name and a code is
/// left out.
#[test]
fn the_profile_that_failed_before_is_logged_with_the_change() {
    use crate::view::{diff, Ctx, View};
    let h = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let view = |p: &Value| {
        View::parse(serde_json::json!({ "plans": [p] }).to_string().as_bytes()).unwrap()
    };
    let running =
        serde_json::json!({"proc": {"plan_id": "pp-1"}, "plan_hash": h, "state": "running"});
    let mut after = running.clone();
    after["state"] = "invalid".into();
    after["reason"] = pezate_exec::HEALTHCHECK_FAILED_BEFORE.into();
    after["failure"] = pezate_exec::HEALTHCHECK_FAILED_BEFORE.into();
    after["healthcheck_before"] = serde_json::json!({"profile": "web", "code": "check_failed"});
    let events = diff(&view(&running), &view(&after), &Ctx::new("run"));
    let (name, data) = events.last().unwrap();
    assert_eq!(*name, event_kind::STATE_CHANGED);
    assert_eq!(data["reason"], "healthcheck_failed_before");
    assert_eq!(
        data["healthcheck_before"],
        serde_json::json!({"profile": "web", "code": "check_failed"})
    );
    assert!(diff(&view(&after), &view(&after), &Ctx::new("run")).is_empty());
    for bad in [
        serde_json::json!({"profile": "../etc", "code": "check_failed"}),
        serde_json::json!({"profile": "web", "code": "Not A Code"}),
    ] {
        after["healthcheck_before"] = bad;
        let events = diff(&view(&running), &view(&after), &Ctx::new("run"));
        assert!(events.last().unwrap().1.get("healthcheck_before").is_none());
    }
}

/// A profile that could not be run before running is logged the same way,
/// with its own reason.
#[test]
fn the_profile_not_run_before_is_logged_with_the_change() {
    use crate::view::{diff, Ctx, View};
    let h = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let view = |p: &Value| {
        View::parse(serde_json::json!({ "plans": [p] }).to_string().as_bytes()).unwrap()
    };
    let running =
        serde_json::json!({"proc": {"plan_id": "pp-1"}, "plan_hash": h, "state": "running"});
    let mut after = running.clone();
    after["state"] = "invalid".into();
    after["reason"] = pezate_exec::HEALTHCHECK_NOT_RUN_BEFORE.into();
    after["failure"] = pezate_exec::HEALTHCHECK_NOT_RUN_BEFORE.into();
    let hb = serde_json::json!({"profile": "web", "code": "healthcheck_not_started"});
    after["healthcheck_before"] = hb.clone();
    let events = diff(&view(&running), &view(&after), &Ctx::new("run"));
    let (name, data) = events.last().unwrap();
    assert_eq!(*name, event_kind::STATE_CHANGED);
    assert_eq!(data["to"], "invalid");
    assert_eq!(data["reason"], "healthcheck_not_run_before");
    assert_eq!(data["healthcheck_before"], hb);
}

/// A pass whose process list was not read says so in the audit fields,
/// with a fixed word, never as a count.
#[test]
fn a_pass_without_its_process_list_says_so() {
    use pezate_exec_host::host::CheckReport;
    use pezate_exec_host::systemd::{Inactive, MARK_UNIT_MASKED, PROCESSES_READ_NOT_LOADED};
    let report = CheckReport {
        unit: "legacy-ftp.service".into(),
        inactive: Inactive {
            marks: vec![],
            active_state: "inactive".into(),
            sub_state: Some("dead".into()),
            result: Some("success".into()),
            processes_read: Some(PROCESSES_READ_NOT_LOADED),
        },
    };
    let m = crate::dhost::check_marks_fields(&report);
    assert_eq!(m["processes_read"], "not_loaded");
    assert_eq!(m["marks"], serde_json::json!([]));
    assert!(!m.contains_key("processes"));
    // Read (and empty): no such field.
    let mut read = report.clone();
    read.inactive.processes_read = None;
    read.inactive.marks = vec![MARK_UNIT_MASKED];
    assert!(!crate::dhost::check_marks_fields(&read).contains_key("processes_read"));
}

/// Requests that go through the core thread, sent back to back from two
/// threads until `stop` is set. Their answers are not looked at: a
/// connection over the socket's limits is closed, and the next one is
/// tried.
fn steady_requests<'s>(
    s: &'s std::thread::Scope<'s, '_>,
    d: &'s Daemon,
    stop: &'s std::sync::atomic::AtomicBool,
) {
    use std::io::{Read, Write};
    use std::sync::atomic::Ordering;
    let line = pezate_ipc::encode_request(&AdminRequest::Show {
        plan_id: "pp-1".into(),
    })
    .unwrap();
    let path = d.socket(Kind::Admin);
    for _ in 0..2 {
        let (line, path) = (line.clone(), path.clone());
        s.spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                let Ok(mut c) = std::os::unix::net::UnixStream::connect(&path) else {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                    continue;
                };
                let _ = c.set_read_timeout(Some(std::time::Duration::from_secs(10)));
                let _ = c.write_all(&line);
                let _ = c.shutdown(std::net::Shutdown::Write);
                let mut answer = Vec::new();
                let _ = c.read_to_end(&mut answer);
            }
        });
    }
}

/// Sets the flag when dropped, also on a panic, so that the threads of
/// [`steady_requests`] end and the scope can close.
struct StopOnDrop<'a>(&'a std::sync::atomic::AtomicBool);

impl Drop for StopOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

#[test]
fn a_due_second_check_runs_while_requests_keep_coming() {
    use std::sync::atomic::AtomicBool;
    let e = env("verify-steady");
    let d = e.start();
    verifying_on(&e, &d);
    let stop = AtomicBool::new(false);
    std::thread::scope(|s| {
        let _stop = StopOnDrop(&stop);
        steady_requests(s, &d, &stop);
        advance(&e, 300);
        // Read from the fake, not through a socket the requests keep busy.
        wait_for("second check", || e.seen.lock().unwrap().checks == 2);
    });
    wait_for("done", || state_of(&d, "pp-1") == Some(State::Done));
    d.stop().unwrap();
    let lines = e.log_lines();
    assert_eq!(events(&lines, event_kind::SECOND_CHECK_DUE).len(), 1);
}

/// The core loop's choice before each request, driven by a simulated
/// clock: requests are always waiting, each takes `req` to answer, and
/// the scheduled work takes `work`.
struct Stream {
    every: std::time::Duration,
    req: std::time::Duration,
    work: std::time::Duration,
}

impl Stream {
    /// When the scheduled work started, over `n` requests; and when it first
    /// started at or after `due`.
    fn run(
        &self,
        n: usize,
        due: std::time::Duration,
    ) -> (Vec<std::time::Duration>, Option<std::time::Duration>) {
        let start = std::time::Instant::now();
        let mut now = start;
        let mut pace = crate::server::Pace::new(self.every);
        let mut runs = Vec::new();
        let mut first_due = None;
        for _ in 0..n {
            if pace.due(now) {
                let at = now - start;
                runs.push(at);
                if at >= due && first_due.is_none() {
                    first_due = Some(at);
                }
                now += self.work;
                pace.ran(now);
            }
            now += self.req;
        }
        (runs, first_due)
    }
}

#[test]
fn scheduled_work_runs_between_requests_within_its_interval() {
    use std::time::Duration;
    let ms = Duration::from_millis;
    let st = Stream {
        every: ms(1000),
        req: ms(70),
        work: ms(3),
    };
    // A second check due at 2.5 s, with requests waiting all the time.
    let due = ms(2500);
    let (runs, first_due) = st.run(200, due);
    // Due at once at the start, before the first request.
    assert_eq!(runs[0], Duration::ZERO);
    let first_due = first_due.unwrap();
    assert!(
        first_due - due <= st.every + st.work + st.req,
        "ran {first_due:?} for a check due at {due:?}"
    );
    // While requests flow: never more often than once per interval, and
    // never later than the interval plus one request.
    for w in runs.windows(2) {
        let gap = w[1] - w[0];
        assert!(gap >= st.every, "gap {gap:?}");
        assert!(gap <= st.work + st.every + st.req, "gap {gap:?}");
    }
    // 200 requests of 70 ms: about 14 s, so about 14 runs, not 200.
    assert!((13..=15).contains(&runs.len()), "{} runs", runs.len());
}

#[test]
fn scheduled_work_is_due_again_only_after_its_interval() {
    use std::time::Duration;
    let t0 = std::time::Instant::now();
    let mut p = crate::server::Pace::new(Duration::from_secs(5));
    assert!(p.due(t0));
    p.ran(t0);
    assert!(!p.due(t0));
    assert!(!p.due(t0 + Duration::from_millis(4999)));
    assert!(p.due(t0 + Duration::from_secs(5)));
    // A reading before the last run (never with a monotonic clock) is
    // not due.
    p.ran(t0 + Duration::from_secs(1));
    assert!(!p.due(t0));
    // A zero interval: before every request.
    let mut z = crate::server::Pace::new(Duration::ZERO);
    z.ran(t0);
    assert!(z.due(t0));
}

/// The scheduled work run before a request already taken starts no new
/// procedure. pp-2 is approved while pp-1 waits for its second check; that
/// check is held in its settle wait while a pause waits in the queue. With
/// the scheduled work due before every request (`verify_poll` zero), the
/// run before the pause finds no procedure verifying any more and pp-2
/// approved, yet the pause is handled first, so pp-2 does not start.
#[test]
fn a_waiting_pause_is_handled_before_a_new_procedure_starts() {
    use std::sync::Arc;
    let mut e = env("verify-pause-first");
    e.opts.verify_poll = std::time::Duration::ZERO;
    let d = e.start();
    verifying_on(&e, &d);
    submit(&d, "pp-2", "zlib1g");
    assert_eq!(approve(&d, &e.key, "pp-2"), State::Approved);
    // The second check is due; 443 no longer listens, so it settles, held.
    let hold = Arc::new(crate::tests::Hold::default());
    {
        let mut seen = e.seen.lock().unwrap();
        seen.settle_hold = Some(hold.clone());
        seen.ports_closed = true;
    }
    advance(&e, 300);
    hold.wait_entered();
    std::thread::scope(|s| {
        let paused = s.spawn(|| {
            let _: Empty = call(&d, Kind::Admin, &AdminRequest::Pause {}).unwrap();
        });
        // Time for the pause to reach the core's queue.
        std::thread::sleep(std::time::Duration::from_millis(500));
        // 443 listens again: the check passes after the wait.
        e.seen.lock().unwrap().ports_closed = false;
        hold.release();
        paused.join().unwrap();
    });
    wait_for("done", || state_of(&d, "pp-1") == Some(State::Done));
    idle();
    assert_eq!(state_of(&d, "pp-2"), Some(State::Approved));
    assert!(status(&d).paused);
    d.stop().unwrap();
    let applies: Vec<String> = e
        .seen
        .lock()
        .unwrap()
        .log
        .iter()
        .filter(|l| l.starts_with("apply"))
        .cloned()
        .collect();
    assert_eq!(applies, ["apply openssl"], "pp-2 never started");
    // One procedure entered `running`: pp-1.
    let lines = e.log_lines();
    let running = events(&lines, event_kind::STATE_CHANGED)
        .into_iter()
        .filter(|l| l["data"]["to"] == "running")
        .count();
    assert_eq!(running, 1);
}

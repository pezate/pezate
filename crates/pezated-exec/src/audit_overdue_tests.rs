// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! A plan the auditor never answers for: after
//! [`pezate_exec::AUDIT_OVERDUE_SECS`] in `pending` with no result, the
//! daemon logs `audit_overdue` and makes one notification, once per plan
//! and also across restarts; `status` counts it. The plan stays
//! `pending`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::Path;

use pezate_exec::{Shown, AUDIT_OVERDUE_SECS};
use pezate_ipc::{AdminRequest, AuditOutcome, AuditRequest, PlanRequest, State};
use pezate_plan_model::notify::{Kind as NotifyKind, Notification};
use serde_json::{json, Value};

use crate::server::Kind;
use crate::tests::{
    call, env, procedure, state_of, status, submit, wait_for, Env, HEAD, VERIFY_POLL,
};
use crate::Daemon;

const LIMIT: i64 = AUDIT_OVERDUE_SECS as i64;

/// Submit a procedure from the planner only: no auditor result. Returns
/// its hash.
fn submit_only(d: &Daemon, id: &str) -> String {
    let bytes = procedure(&status(d).host_id, id, "openssl");
    let _: pezate_ipc::Empty = call(
        d,
        Kind::Plan,
        &PlanRequest::Submit {
            plan: String::from_utf8(bytes.clone()).unwrap(),
            planner_audit_head: HEAD.into(),
            scripts: vec![],
            config_sha256: None,
            planner_audit_genesis: None,
        },
    )
    .unwrap();
    pezate_plan_model::hash_bytes(&bytes)
}

/// Give the auditor's (empty) result for `id`.
fn give_result(d: &Daemon, id: &str, hash: &str) {
    let _: pezate_ipc::Empty = call(
        d,
        Kind::Audit,
        &AuditRequest::Result {
            plan_id: id.into(),
            plan_hash: hash.into(),
            outcome: AuditOutcome::NoLevelBSteps,
            reason: None,
            marks: vec![],
            request_sha256: None,
            answer_sha256: None,
        },
    )
    .unwrap();
}

fn set_clock(e: &Env, secs: i64) {
    e.seen.lock().unwrap().clock = secs;
}

/// Let the idle daemon look at the clock several times.
fn let_it_look() {
    std::thread::sleep(VERIFY_POLL * 10);
}

fn overdue_events(e: &Env) -> Vec<Value> {
    e.log_lines()
        .into_iter()
        .filter(|l| l["event"] == "audit_overdue")
        .collect()
}

/// The notifications in the spool, by id.
fn spooled(dir: &Path) -> Vec<Notification> {
    let mut out: Vec<Notification> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|f| {
            f.file_name()
                .to_str()
                .and_then(pezate_plan_model::notify::spool_id)
                .is_some()
        })
        .map(|f| Notification::parse(&std::fs::read(f.path()).unwrap()).unwrap())
        .collect();
    out.sort_by_key(|n| n.id);
    out
}

fn overdue_notes(e: &Env) -> Vec<Notification> {
    spooled(&e.root.join("notify"))
        .into_iter()
        .filter(|n| n.codes.iter().any(|c| c == pezate_exec::AUDIT_OVERDUE))
        .collect()
}

/// Wait until `n` notifications of `audit_overdue` are in the spool: the
/// last thing the daemon writes for it, after the log and the state.
fn wait_overdue(e: &Env, n: usize) {
    wait_for("audit_overdue", || overdue_notes(e).len() >= n);
}

#[test]
fn no_notice_before_the_limit_then_one_after_it() {
    let e = env("overdue");
    let d = e.start();
    let hash = submit_only(&d, "pp-1");

    // Just before the limit: nothing.
    set_clock(&e, LIMIT - 1);
    let_it_look();
    assert!(overdue_events(&e).is_empty());
    assert!(spooled(&e.root.join("notify")).is_empty());
    assert_eq!(status(&d).audit_overdue, None);

    // At the limit: one event, one notification, the count in status.
    set_clock(&e, LIMIT);
    wait_overdue(&e, 1);
    let ev = overdue_events(&e);
    assert_eq!(ev.len(), 1);
    let data = &ev[0]["data"];
    assert_eq!(data["plan_hash"], json!(hash));
    assert_eq!(data["waited_minutes"], 30);
    assert_eq!(data["limit_minutes"], 30);
    assert_eq!(data["op"], "audit_watch");
    // Never the plan id.
    assert!(!ev[0].to_string().contains("pp-1"));
    assert!(!std::fs::read_to_string(e.log_path())
        .unwrap()
        .contains("pp-1"));

    let lines = e.log_lines();
    let at = lines
        .iter()
        .position(|l| l["event"] == "audit_overdue")
        .unwrap();
    assert_eq!(lines[at + 1]["event"], "notify_queued");
    let notes = overdue_notes(&e);
    assert_eq!(notes.len(), 1);
    let n = &notes[0];
    assert_eq!(n.kind, NotifyKind::AuditOverdue);
    assert_eq!(n.codes, [pezate_exec::AUDIT_OVERDUE]);
    assert_eq!(n.plan_id.as_deref(), Some("pp-1"));
    assert_eq!(n.state.as_deref(), Some("pending"));
    assert_eq!(lines[at]["seq"], n.audit.seq);
    assert_eq!(status(&d).audit_overdue, Some(1));

    // The plan still waits: neither approved nor refused.
    assert_eq!(state_of(&d, "pp-1"), Some(State::Pending));
    let shown: Result<Shown, _> = call(
        &d,
        Kind::Admin,
        &AdminRequest::Show {
            plan_id: "pp-1".into(),
        },
    );
    assert_eq!(shown.unwrap_err().code, "audit_missing");

    // No second notice, however long it waits.
    set_clock(&e, 10 * LIMIT);
    let_it_look();
    assert_eq!(overdue_events(&e).len(), 1);
    assert_eq!(overdue_notes(&e).len(), 1);

    // A late result still counts: the usual notification follows, and
    // the count goes.
    give_result(&d, "pp-1", &hash);
    assert_eq!(status(&d).audit_overdue, None);
    let kinds: Vec<(NotifyKind, Vec<String>)> = spooled(&e.root.join("notify"))
        .into_iter()
        .map(|n| (n.kind, n.codes))
        .collect();
    assert_eq!(
        kinds,
        [
            (
                NotifyKind::AuditOverdue,
                vec![pezate_exec::AUDIT_OVERDUE.to_string()]
            ),
            (NotifyKind::AwaitingApproval, vec![]),
        ]
    );
    d.stop().unwrap();
}

#[test]
fn no_notice_once_the_result_has_arrived() {
    let e = env("overdue-result");
    let d = e.start();
    submit(&d, "pp-1", "openssl");
    set_clock(&e, 4 * LIMIT);
    let_it_look();
    assert!(overdue_events(&e).is_empty());
    assert!(overdue_notes(&e).is_empty());
    assert_eq!(status(&d).audit_overdue, None);
    d.stop().unwrap();
}

#[test]
fn a_restart_does_not_notify_again() {
    let e = env("overdue-restart");
    let d = e.start();
    submit_only(&d, "pp-1");
    set_clock(&e, LIMIT);
    wait_overdue(&e, 1);
    d.stop().unwrap();

    let d = e.start();
    assert_eq!(status(&d).audit_overdue, Some(1));
    set_clock(&e, 3 * LIMIT);
    let_it_look();
    assert_eq!(overdue_events(&e).len(), 1);
    assert_eq!(overdue_notes(&e).len(), 1);
    assert_eq!(e.saved().v, crate::audit::SAVED_VERSION);
    d.stop().unwrap();
}

#[test]
fn a_restart_before_the_limit_keeps_counting_from_the_acceptance() {
    let e = env("overdue-early");
    let d = e.start();
    submit_only(&d, "pp-1");
    set_clock(&e, LIMIT / 2);
    d.stop().unwrap();

    let d = e.start();
    set_clock(&e, LIMIT - 1);
    let_it_look();
    assert!(overdue_events(&e).is_empty());
    set_clock(&e, LIMIT);
    wait_overdue(&e, 1);
    assert_eq!(overdue_events(&e)[0]["data"]["waited_minutes"], 30);
    assert_eq!(overdue_notes(&e).len(), 1);
    d.stop().unwrap();
}

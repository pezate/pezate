// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Room for the audit log through the daemon ([`crate::log_space`]): the
//! refusals with `log_space_low`, what still answers, the hold of an
//! approved procedure, the notifications (at most one an hour), the end of
//! the state one log file above the floor, and a failed reading. The free
//! space is given by the test, never read from a real disk.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use pezate_exec::{RolledBackByHand, ShownRollback};
use pezate_exec_host::systemd_actions::JobResult;
use pezate_ipc::{AdminRequest, ErrorBody, State};
use pezate_plan_model::notify::{Kind as NoteKind, Notification};
use serde_json::Value;

use crate::log_space::{floor, Reading, LOG_SPACE_LOW, LOG_SPACE_LOW_DETAIL, RECOVER_GAP};
use crate::server::Kind;
use crate::tests::{
    approve, call, call_when_free, env, state_of, status, submit, submit_with, try_approve,
    wait_done, wait_for, Env,
};
use crate::verify_tests::{advance, unit_check};

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;
/// The size of the test file system: its floor is the minimum, 256 MiB.
const SIZE: u64 = 10 * GIB;
const ROOM: u64 = GIB;
const LOW: u64 = 100 * MIB;

/// The free space each test gives, by its log directory.
static SPACE: Mutex<BTreeMap<PathBuf, u64>> = Mutex::new(BTreeMap::new());

fn read(dir: &Path) -> Result<Reading, &'static str> {
    let free = *SPACE.lock().unwrap().get(dir).ok_or("statvfs_failed")?;
    Ok(Reading { free, size: SIZE })
}

fn set_free(e: &Env, free: u64) {
    SPACE.lock().unwrap().insert(e.opts.log_dir.clone(), free);
}

/// The next readings fail.
fn fail_reading(e: &Env) {
    SPACE.lock().unwrap().remove(&e.opts.log_dir);
}

/// An environment whose audit log's file system has `ROOM` free, read
/// again for every request.
fn space_env(tag: &str) -> Env {
    let mut e = env(tag);
    e.opts.log_space = Some(read);
    e.opts.log_space_every = Duration::ZERO;
    set_free(&e, ROOM);
    e
}

fn events<'a>(lines: &'a [Value], kind: &str) -> Vec<&'a Value> {
    lines.iter().filter(|l| l["event"] == kind).collect()
}

/// The notifications of kind `log_space_low` in the spool.
fn space_notes(e: &Env) -> Vec<Notification> {
    std::fs::read_dir(e.root.join("notify"))
        .unwrap()
        .filter_map(Result::ok)
        .filter_map(|f| Notification::parse(&std::fs::read(f.path()).ok()?).ok())
        .filter(|n| n.kind == NoteKind::LogSpaceLow)
        .collect()
}

fn applies(e: &Env) -> usize {
    e.seen
        .lock()
        .unwrap()
        .log
        .iter()
        .filter(|l| l.starts_with("apply"))
        .count()
}

fn pause(d: &crate::Daemon) -> Result<pezate_ipc::Empty, ErrorBody> {
    call(d, Kind::Admin, &AdminRequest::Pause {})
}

#[test]
fn below_the_floor_the_changing_requests_are_refused_and_nothing_starts() {
    let e = space_env("space-refuse");
    let d = e.start();
    submit(&d, "pp-1", "openssl");
    assert!(status(&d).audit_log_space.is_none());
    set_free(&e, LOW);

    let err = try_approve(&d, &e.key, "pp-1").unwrap_err();
    assert_eq!(err.code, LOG_SPACE_LOW);
    assert_eq!(err.detail, LOG_SPACE_LOW_DETAIL);
    // Asked again: refused again, the line thinned.
    assert_eq!(
        try_approve(&d, &e.key, "pp-1").unwrap_err().code,
        LOG_SPACE_LOW
    );
    for req in [AdminRequest::Check {}, AdminRequest::Resume {}] {
        let err = call::<_, pezate_ipc::Empty>(&d, Kind::Admin, &req).unwrap_err();
        assert_eq!(err.code, LOG_SPACE_LOW);
    }
    assert_eq!(state_of(&d, "pp-1"), Some(State::Pending));
    assert_eq!(applies(&e), 0);
    assert!(!e
        .seen
        .lock()
        .unwrap()
        .log
        .iter()
        .any(|l| l.starts_with("start")));
    let s = status(&d);
    let low = s.audit_log_space.unwrap();
    assert_eq!(
        (low.code.as_str(), low.free_bytes, low.floor_bytes),
        (LOG_SPACE_LOW, LOW, 256 * MIB)
    );
    // The executor still answers.
    pause(&d).unwrap();
    d.stop().unwrap();

    let lines = e.log_lines();
    let crossed = events(&lines, "log_space_low");
    assert_eq!(crossed.len(), 1, "{crossed:?}");
    assert_eq!(crossed[0]["data"]["free_bytes"], LOW);
    assert_eq!(crossed[0]["data"]["floor_bytes"], floor(SIZE));
    let refused: Vec<(&str, &str)> = events(&lines, "request_refused")
        .into_iter()
        .map(|l| {
            (
                l["data"]["op"].as_str().unwrap(),
                l["data"]["code"].as_str().unwrap(),
            )
        })
        .collect();
    // One line for the first refusal of each op; the repeat is counted.
    assert_eq!(
        refused,
        [
            ("approve", LOG_SPACE_LOW),
            ("check", LOG_SPACE_LOW),
            ("resume", LOG_SPACE_LOW)
        ]
    );
    let approve_line = events(&lines, "request_refused")[0];
    assert!(approve_line["data"]["plan_hash"]
        .as_str()
        .unwrap()
        .starts_with("sha256:"));
    assert_eq!(space_notes(&e).len(), 1);
}

#[test]
fn one_notification_an_hour_and_the_refusals_end_when_space_returns() {
    let e = space_env("space-cross");
    let d = e.start();
    submit(&d, "pp-1", "openssl");
    set_free(&e, LOW);
    for _ in 0..3 {
        assert_eq!(
            try_approve(&d, &e.key, "pp-1").unwrap_err().code,
            LOG_SPACE_LOW
        );
    }
    assert_eq!(space_notes(&e).len(), 1);
    // Still low with less free: status shows the new reading, and no
    // second notification is made.
    set_free(&e, LOW / 2);
    assert_eq!(
        try_approve(&d, &e.key, "pp-1").unwrap_err().code,
        LOG_SPACE_LOW
    );
    assert_eq!(status(&d).audit_log_space.unwrap().free_bytes, LOW / 2);
    assert_eq!(space_notes(&e).len(), 1);

    // Space back: the next request reads it, and is not refused.
    set_free(&e, ROOM);
    pause(&d).unwrap();
    assert!(status(&d).audit_log_space.is_none());
    // Low again within the hour: a second crossing, written, with no
    // second notification.
    set_free(&e, LOW);
    assert_eq!(
        try_approve(&d, &e.key, "pp-1").unwrap_err().code,
        LOG_SPACE_LOW
    );
    assert_eq!(space_notes(&e).len(), 1);
    set_free(&e, ROOM);
    let _: pezate_ipc::Empty = call_when_free(&d, Kind::Admin, &AdminRequest::Resume {}).unwrap();
    assert_eq!(approve(&d, &e.key, "pp-1"), State::Approved);
    wait_done(&e, &d, &["pp-1"]);
    d.stop().unwrap();

    let lines = e.log_lines();
    assert_eq!(events(&lines, "log_space_low").len(), 2);
    let back = events(&lines, "log_space_recovered");
    assert_eq!(back.len(), 2);
    assert_eq!(back[0]["data"]["free_bytes"], ROOM);
    assert_eq!(space_notes(&e).len(), 1);
    for n in space_notes(&e) {
        assert_eq!(n.codes, [LOG_SPACE_LOW]);
        assert!(n.plan_id.is_none());
    }
}

#[test]
fn the_refusals_end_only_one_log_file_above_the_floor() {
    let e = space_env("space-gap");
    let d = e.start();
    submit(&d, "pp-1", "openssl");
    let fl = floor(SIZE);
    set_free(&e, fl - 1);
    assert_eq!(
        try_approve(&d, &e.key, "pp-1").unwrap_err().code,
        LOG_SPACE_LOW
    );
    // At the floor, and just under one log file above it: still low.
    for free in [fl, fl + RECOVER_GAP - 1] {
        set_free(&e, free);
        assert_eq!(
            try_approve(&d, &e.key, "pp-1").unwrap_err().code,
            LOG_SPACE_LOW,
            "{free}"
        );
        assert_eq!(status(&d).audit_log_space.unwrap().free_bytes, free);
    }
    set_free(&e, fl + RECOVER_GAP);
    assert_eq!(approve(&d, &e.key, "pp-1"), State::Approved);
    wait_done(&e, &d, &["pp-1"]);
    d.stop().unwrap();
    let lines = e.log_lines();
    assert_eq!(events(&lines, "log_space_low").len(), 1);
    let back = events(&lines, "log_space_recovered");
    assert_eq!(back.len(), 1);
    assert_eq!(back[0]["data"]["free_bytes"], fl + RECOVER_GAP);
    assert_eq!(back[0]["data"]["floor_bytes"], fl);
}

#[test]
fn a_failed_reading_writes_one_line_and_keeps_the_state() {
    let e = space_env("space-unreadable");
    let d = e.start();
    submit(&d, "pp-1", "openssl");
    set_free(&e, LOW);
    assert_eq!(
        try_approve(&d, &e.key, "pp-1").unwrap_err().code,
        LOG_SPACE_LOW
    );
    // The readings fail: one line, the state stays low.
    fail_reading(&e);
    for _ in 0..3 {
        assert_eq!(
            try_approve(&d, &e.key, "pp-1").unwrap_err().code,
            LOG_SPACE_LOW
        );
    }
    assert_eq!(status(&d).audit_log_space.unwrap().free_bytes, LOW);
    // A reading that works, then failures again: one more line.
    set_free(&e, LOW);
    pause(&d).unwrap();
    fail_reading(&e);
    pause(&d).unwrap();
    pause(&d).unwrap();
    // Back: the state ends.
    set_free(&e, ROOM);
    let _: pezate_ipc::Empty = call_when_free(&d, Kind::Admin, &AdminRequest::Resume {}).unwrap();
    assert_eq!(approve(&d, &e.key, "pp-1"), State::Approved);
    wait_done(&e, &d, &["pp-1"]);
    d.stop().unwrap();
    let lines = e.log_lines();
    let unreadable = events(&lines, "log_space_unreadable");
    assert_eq!(unreadable.len(), 2, "{unreadable:?}");
    for l in &unreadable {
        assert_eq!(l["data"]["code"], "statvfs_failed");
    }
    assert_eq!(events(&lines, "log_space_low").len(), 1);
    assert_eq!(events(&lines, "log_space_recovered").len(), 1);
}

#[test]
fn status_pause_and_a_signed_rollback_still_answer() {
    let e = space_env("space-answer");
    e.seen.lock().unwrap().sim_apply_ok = true;
    let d = e.start_sim(e.sim(JobResult::Done, "rolled_back"));
    submit(&d, "pp-1", "openssl");
    assert_eq!(approve(&d, &e.key, "pp-1"), State::Approved);
    wait_done(&e, &d, &["pp-1"]);
    set_free(&e, LOW);

    let shown: ShownRollback = call(
        &d,
        Kind::Admin,
        &AdminRequest::ShowRollback {
            plan_id: "pp-1".into(),
        },
    )
    .unwrap();
    let got: RolledBackByHand = call(
        &d,
        Kind::Admin,
        &AdminRequest::Rollback {
            plan_id: "pp-1".into(),
            cancel: false,
            signature: e.key.sign_rollback(shown.record.as_bytes()),
        },
    )
    .unwrap();
    assert_eq!(got.state, State::AwaitingReboot);
    pause(&d).unwrap();
    let s = status(&d);
    assert!(s.paused);
    assert_eq!(s.audit_log_space.unwrap().code, LOG_SPACE_LOW);
    d.stop().unwrap();
    let lines = e.log_lines();
    assert_eq!(events(&lines, "log_space_low").len(), 1);
    assert!(events(&lines, "request_refused").is_empty());
}

#[test]
fn an_approved_procedure_waits_while_low_and_a_due_second_check_still_runs() {
    let e = space_env("space-hold");
    let d = e.start();
    submit_with(&d, "pp-1", "openssl", vec![unit_check()]);
    submit(&d, "pp-2", "zlib1g");
    assert_eq!(approve(&d, &e.key, "pp-1"), State::Approved);
    wait_for("verifying", || {
        state_of(&d, "pp-1") == Some(State::Verifying)
    });
    // Approved while the first waits for its second check: it waits.
    assert_eq!(approve(&d, &e.key, "pp-2"), State::Approved);
    set_free(&e, LOW);
    advance(&e, 3600);
    wait_for("done", || state_of(&d, "pp-1") == Some(State::Done));
    wait_for("low", || status(&d).audit_log_space.is_some());
    // Several looks of the idle executor later, still approved.
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(state_of(&d, "pp-2"), Some(State::Approved));
    assert_eq!(applies(&e), 1);

    // Space back: read again by the idle executor, and the procedure
    // starts with no request.
    set_free(&e, ROOM);
    wait_done(&e, &d, &["pp-2"]);
    assert!(status(&d).audit_log_space.is_none());
    assert_eq!(applies(&e), 2);
    d.stop().unwrap();
    let lines = e.log_lines();
    let crossed = events(&lines, "log_space_low");
    assert_eq!(crossed.len(), 1);
    assert_eq!(crossed[0]["data"]["op"], "run");
    assert_eq!(events(&lines, "log_space_recovered").len(), 1);
    assert!(events(&lines, "request_refused").is_empty());
}

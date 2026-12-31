// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! No rollback without a record: when the audit log or the state cannot
//! be written, neither the rollback after a failure nor the restore at
//! start starts the rollback helper, and the daemon's host refuses every
//! change to the machine once it is fatal. The first start
//! that can write again rolls back exactly once.
//!
//! A write is made to fail by putting a directory where the state file's
//! temporary file goes (the state file is replaced through it), which
//! stops root as well as any other user.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};

use pezate_exec::{Host, Resolution};
use pezate_exec_host::state::StateFile;
use pezate_exec_host::systemd_actions::JobResult;
use pezate_ipc::State;
use pezate_plan_model::UnitAction;
use serde_json::Value;

use crate::audit::{Audit, STATE_NAME};
use crate::dhost::{Cache, DaemonHost, StatusReply};
use crate::event_kind;
use crate::tests::{approve, env, state_of, submit, Env, Fake, Hold};

/// The state file can no longer be written (or can again): a directory,
/// not empty, where its temporary file goes.
fn state_writable(e: &Env, yes: bool) {
    let block = e.opts.state_dir.join(format!(".{STATE_NAME}.tmp"));
    if yes {
        std::fs::remove_dir_all(&block).unwrap();
    } else {
        std::fs::create_dir(&block).unwrap();
        std::fs::write(block.join("keep"), b"").unwrap();
    }
}

/// The rollback helper's starts and the host's rollback calls so far.
fn rollbacks(e: &Env) -> usize {
    e.seen
        .lock()
        .unwrap()
        .log
        .iter()
        .filter(|l| l.starts_with("rollback ") || l.starts_with("start pezate-rollback@"))
        .count()
}

fn saved_plan_state(e: &Env) -> Value {
    let saved = e.saved();
    let exec: Value = serde_json::from_str(saved.exec.as_deref().unwrap()).unwrap();
    exec["plans"][0]["state"].clone()
}

/// pp-1 applied and held in the first check's settle wait (443 closed by
/// the apply, so the check fails once released): the state on disk says
/// `running`, after the snapshot.
fn held_run(tag: &str) -> (Env, Arc<Hold>, crate::Daemon) {
    let e = env(tag);
    let hold = Arc::new(Hold::default());
    {
        let mut seen = e.seen.lock().unwrap();
        seen.sim_apply_ok = true;
        seen.close_ports_on_apply = true;
        seen.settle_hold = Some(hold.clone());
    }
    let d = e.start_sim(e.sim(JobResult::Done, "rolled_back"));
    submit(&d, "pp-1", "openssl");
    assert_eq!(approve(&d, &e.key, "pp-1"), State::Approved);
    hold.wait_entered();
    assert_eq!(saved_plan_state(&e), "running");
    (e, hold, d)
}

#[test]
fn an_automatic_rollback_that_cannot_be_recorded_starts_no_helper() {
    let (e, hold, d) = held_run("unrec-auto");
    // The check is about to fail; the state can no longer be written.
    state_writable(&e, false);
    hold.release();
    // The daemon stops on the failed write, before any rollback.
    let err = d.wait().unwrap_err();
    assert_eq!(err.code, "state_write_failed");
    assert_eq!(err.exit_code(), 14);
    assert_eq!(rollbacks(&e), 0, "{:?}", e.seen.lock().unwrap().log);
    state_writable(&e, true);
    assert_eq!(saved_plan_state(&e), "running");

    // Writable again: the next start rolls it back, exactly once.
    let d = e.start_sim(e.sim(JobResult::Done, "rolled_back"));
    assert_eq!(state_of(&d, "pp-1"), Some(State::AwaitingReboot));
    assert_eq!(
        e.seen
            .lock()
            .unwrap()
            .log
            .iter()
            .filter(|l| l.starts_with("rollback ") || l.starts_with("start "))
            .cloned()
            .collect::<Vec<_>>(),
        ["rollback 42", "start pezate-rollback@pp-1.service"]
    );
    d.stop().unwrap();
    // And never again at a later start (the same boot: still waiting).
    let d = e.start_sim(e.sim(JobResult::Done, "rolled_back"));
    assert_eq!(state_of(&d, "pp-1"), Some(State::AwaitingReboot));
    d.stop().unwrap();
    assert_eq!(rollbacks(&e), 2);
    let lines = e.log_lines();
    let results: Vec<&Value> = lines
        .iter()
        .filter(|l| l["event"] == event_kind::ROLLBACK_RESULT)
        .collect();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0]["data"]["op"], "restore");
}

/// The disk of a daemon that lost power while pp-1 was `running` after
/// its snapshot (log and state agree), as a new env.
fn crashed_running(tag: &str) -> Env {
    let (e, hold, d) = held_run(tag);
    let e2 = env(&format!("{tag}2"));
    std::fs::copy(e.state_path(), e2.state_path()).unwrap();
    std::fs::copy(e.log_path(), e2.log_path()).unwrap();
    std::fs::set_permissions(e2.log_path(), std::fs::Permissions::from_mode(0o640)).unwrap();
    // The first daemon finishes its own rollback and stops before its
    // files go (a daemon left running would write into removed
    // directories on its own threads).
    hold.release();
    crate::tests::wait_for("first daemon rolled back", || {
        state_of(&d, "pp-1") == Some(State::AwaitingReboot)
    });
    d.stop().unwrap();
    drop(e);
    e2
}

#[test]
fn a_start_that_cannot_write_restores_nothing_until_it_can() {
    let e2 = crashed_running("unrec-start");
    let state_before = std::fs::read(e2.state_path()).unwrap();
    state_writable(&e2, false);
    // The first write of the start fails: nothing restored, nothing
    // rolled back, the state as it was; the unit's restarts do the same.
    for _ in 0..3 {
        let Err(err) = e2.try_start() else {
            panic!("started although the state cannot be written");
        };
        assert_eq!(err.code, "state_write_failed");
        assert_eq!(err.exit_code(), 14);
        assert_eq!(rollbacks(&e2), 0);
        assert_eq!(std::fs::read(e2.state_path()).unwrap(), state_before);
    }
    // The first attempt failed at the write just before the restore.
    // (The later ones fail one write earlier: the line that attempt
    // appended is ahead of the state.)
    let lines = e2.log_lines();
    assert!(lines
        .iter()
        .any(|l| l["event"] == event_kind::RESTORE_STARTED));
    state_writable(&e2, true);

    // Writable again: rolled back exactly once.
    let d = e2.start_sim(e2.sim(JobResult::Done, "rolled_back"));
    assert_eq!(state_of(&d, "pp-1"), Some(State::AwaitingReboot));
    d.stop().unwrap();
    assert_eq!(rollbacks(&e2), 2, "{:?}", e2.seen.lock().unwrap().log);
    let lines = e2.log_lines();
    let n = |k: &str| lines.iter().filter(|l| l["event"] == k).count();
    assert_eq!(n(event_kind::ROLLBACK_RESULT), 1);
    // Each failed attempt after the first, and the start that worked,
    // found the line the attempt before it appended.
    assert_eq!(n(event_kind::STATE_BEHIND_LOG), 3);
    // The restore's record comes before the rollback it allowed.
    let at = |k: &str| lines.iter().rposition(|l| l["event"] == k).unwrap();
    assert!(at(event_kind::RESTORE_STARTED) < at(event_kind::ROLLBACK_RESULT));
}

#[test]
fn the_first_start_error_names_the_restore() {
    // A saved state, and a log that agrees with it.
    let e = env("unrec-detail");
    let d = e.start();
    submit(&d, "pp-1", "openssl");
    d.stop().unwrap();
    state_writable(&e, false);
    let Err(err) = e.try_start() else {
        panic!("started although the state cannot be written");
    };
    state_writable(&e, true);
    assert_eq!(
        (err.code, err.detail),
        (
            "state_write_failed",
            Some(crate::server::RESTORE_NOT_STARTED)
        )
    );
}

/// A daemon host over the fake machine, on `e`'s state and log.
fn daemon_host(e: &Env) -> DaemonHost<Fake> {
    daemon_host_and_cache(e).0
}

/// [`daemon_host`], with the cache it answers `status` from.
pub(crate) fn daemon_host_and_cache(e: &Env) -> (DaemonHost<Fake>, Arc<Mutex<Cache>>) {
    let uid = crate::env::my_uid().unwrap();
    let state = StateFile::new(&e.opts.state_dir, STATE_NAME, uid).unwrap();
    let (audit, _) = Audit::open(state, &e.opts.log_dir, uid, false).unwrap();
    let cache = Arc::new(Mutex::new(Cache {
        plans: Vec::new(),
        audit_pending: Vec::new(),
        status: StatusReply {
            held_for_review: None,
            auto_approval: None,
            audit_log_space: None,
            restore_backend: None,
            version: String::new(),
            host_id: String::new(),
            paused: false,
            running: None,
            log: pezate_ipc::LogPosition {
                file: String::new(),
                seq: None,
                hash: String::new(),
                genesis: None,
            },
            plans: Vec::new(),
            warnings: Vec::new(),
            config_sha256: None,
            config_loaded_at: None,
            protection_level: None,
            planner_chain_restarted_at: None,
            audit_overdue: None,
            snapshot_check: None,
            btrfs_check: None,
            boot_check: None,
            pause_reason: None,
            paused_by_uid: None,
            paused_at: None,
            limits_reopen_at: None,
            hand_offs: Vec::new(),
        },
    }));
    let host = DaemonHost::new(Fake::new(e.seen.clone()), audit, cache.clone());
    (host, cache)
}

#[test]
fn a_fatal_host_changes_nothing_on_the_machine() {
    let e = env("unrec-fatal");
    let mut h = daemon_host(&e);
    // Before: the machine is asked.
    assert_eq!(h.snapshot().unwrap(), "42");
    h.apply(&Resolution::default()).unwrap();
    assert_eq!(e.seen.lock().unwrap().log, ["apply "]);
    // This fake answers `not_implemented` for these when asked.
    let asked = Some("not_implemented");
    assert_eq!(h.hold("openssl", true).err().map(|x| x.code), asked);
    assert_eq!(
        h.unit(UnitAction::Restart, "nginx.service")
            .err()
            .map(|x| x.code),
        asked
    );
    assert_eq!(
        h.write_file("/etc/x.conf", None, "x").err().map(|x| x.code),
        asked
    );
    h.fatal = Some("log_write_failed");
    let refused = Some("persist_failed");
    assert_eq!(h.snapshot().err().map(|x| x.code), refused);
    assert_eq!(
        h.apply(&Resolution::default()).err().map(|x| x.code),
        refused
    );
    assert_eq!(h.rollback("42").err().map(|x| x.code), refused);
    assert_eq!(h.hold("openssl", true).err().map(|x| x.code), refused);
    assert_eq!(
        h.unit(UnitAction::Restart, "nginx.service")
            .err()
            .map(|x| x.code),
        refused
    );
    assert_eq!(
        h.write_file("/etc/x.conf", None, "x").err().map(|x| x.code),
        refused
    );
    // Nothing reached the machine after the failure.
    assert_eq!(e.seen.lock().unwrap().log, ["apply "]);
}

#[test]
fn a_write_failing_during_the_restore_starts_nothing_and_exits_with_its_code() {
    let e = crashed_running("unrec-mid");
    let exec_before = e.saved().exec;
    // The restore waits for a busy package manager (held in the fake's
    // sleep), after `restore_started` was written; the state file breaks
    // meanwhile, so saving `rolling_back` fails.
    let hold = Arc::new(Hold::default());
    {
        let mut seen = e.seen.lock().unwrap();
        seen.busy = true;
        seen.settle_hold = Some(hold.clone());
    }
    let err = std::thread::scope(|sc| {
        let t = sc.spawn(|| e.try_start().err());
        hold.wait_entered();
        state_writable(&e, false);
        e.seen.lock().unwrap().busy = false;
        hold.release();
        t.join().unwrap()
    })
    .expect("started although the state cannot be written");
    // The code that made the host fatal, not a guess.
    assert_eq!(
        (err.code, err.detail),
        ("state_write_failed", Some("persist_failed"))
    );
    assert_eq!(err.exit_code(), 14);
    assert_eq!(rollbacks(&e), 0, "{:?}", e.seen.lock().unwrap().log);
    // The executor's state as it was (`running`); only the log head moved,
    // with `restore_started`.
    assert_eq!(e.saved().exec, exec_before);
    let lines = e.log_lines();
    let at = |k: &str| lines.iter().position(|l| l["event"] == k);
    // Written, then the wait ended; nothing after.
    assert!(
        at(event_kind::RESTORE_STARTED).unwrap() < at(event_kind::PACKAGE_MANAGER_WAIT).unwrap()
    );
    assert_eq!(at(event_kind::ROLLBACK_RESULT), None);
    state_writable(&e, true);

    // Writable again: rolled back exactly once.
    let d = e.start_sim(e.sim(JobResult::Done, "rolled_back"));
    assert_eq!(state_of(&d, "pp-1"), Some(State::AwaitingReboot));
    d.stop().unwrap();
    assert_eq!(rollbacks(&e), 2, "{:?}", e.seen.lock().unwrap().log);
    let lines = e.log_lines();
    let n = |k: &str| lines.iter().filter(|l| l["event"] == k).count();
    assert_eq!(n(event_kind::ROLLBACK_RESULT), 1);
    assert_eq!(n(event_kind::STATE_BEHIND_LOG), 1);
}

#[test]
fn a_start_with_a_read_only_log_directory_still_records_the_rollback() {
    let e = crashed_running("unrec-logdir");
    if crate::env::my_uid().unwrap() == 0 {
        // Permission bits do not stop root.
        return;
    }
    // The open log file is appended to without the directory: only a
    // rotation needs it (and fails then, `log_rotation_failed`, exit 10).
    // So the start writes `restore_started` and records the rollback.
    std::fs::set_permissions(&e.opts.log_dir, std::fs::Permissions::from_mode(0o550)).unwrap();
    let d = e.start_sim(e.sim(JobResult::Done, "rolled_back"));
    assert_eq!(state_of(&d, "pp-1"), Some(State::AwaitingReboot));
    d.stop().unwrap();
    std::fs::set_permissions(&e.opts.log_dir, std::fs::Permissions::from_mode(0o750)).unwrap();
    assert_eq!(rollbacks(&e), 2, "{:?}", e.seen.lock().unwrap().log);
    let lines = e.log_lines();
    let at = |k: &str| lines.iter().position(|l| l["event"] == k).unwrap();
    assert!(at(event_kind::RESTORE_STARTED) < at(event_kind::ROLLBACK_RESULT));
}

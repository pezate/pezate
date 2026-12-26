// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The default checks' settle wait through the daemon: while the core
//! thread is held in it (up to 300 s on a real host), `status` and `list`
//! still answer from the cache, a request that needs the core gets `busy`
//! after `core_wait` instead of hanging, and a settle that ends in a
//! failure still rolls back. The fake's `sleep` blocks until the test
//! releases it.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::{Duration, Instant};

use pezate_exec::Shown;
use pezate_exec_host::systemd_actions::JobResult;
use pezate_ipc::{AdminRequest, ErrorBody, State};
use serde_json::Value;

use crate::event_kind;
use crate::server::Kind;
use crate::tests::{
    approve, call, call_when_free, env, list, state_of, status, submit, Env, Hold, Key, PATIENCE,
};
use crate::verify_tests::{advance, events, verifying_on, DUE};
use crate::Daemon;

/// How long a request waits for the core in these tests.
const CORE_WAIT: Duration = Duration::from_millis(300);

/// An env whose fake holds the settle wait, with a short `core_wait`.
fn held_env(tag: &str) -> (Env, Arc<Hold>) {
    let mut e = env(tag);
    e.opts.core_wait = CORE_WAIT;
    let hold = Arc::new(Hold::default());
    {
        let mut seen = e.seen.lock().unwrap();
        seen.sim_apply_ok = true;
        seen.settle_hold = Some(hold.clone());
    }
    (e, hold)
}

/// The approve request for `id`, made while the core is free.
fn approve_request(d: &Daemon, key: &Key, id: &str) -> AdminRequest {
    let shown: Shown =
        call_when_free(d, Kind::Admin, &AdminRequest::Show { plan_id: id.into() }).unwrap();
    AdminRequest::Approve {
        plan_id: id.into(),
        plan_hash: shown.plan_hash,
        txn_hash: shown.txn_hash,
        signature: key.sign(shown.record.as_bytes()),
    }
}

/// A request that needs the core, sent while it is held: `busy` after
/// about `core_wait`, never a hang.
fn busy(d: &Daemon, req: &AdminRequest) {
    let t = Instant::now();
    let r: Result<Value, ErrorBody> = call(d, Kind::Admin, req);
    let took = t.elapsed();
    assert_eq!(r.unwrap_err().code, "busy");
    assert!(took >= CORE_WAIT, "answered before core_wait: {took:?}");
    assert!(took < PATIENCE, "{took:?}");
}

/// `status` and `list` answer while the core is held (with a short
/// `core_wait`, an answer through the core would be `busy`).
fn answers_from_cache(d: &Daemon) -> crate::dhost::StatusReply {
    let s = status(d);
    assert_eq!(list(d).len(), s.plans.len());
    s
}

#[test]
fn settle_in_the_second_check_keeps_status_and_rolls_back() {
    let (e, hold) = held_env("settle-second");
    let d = e.start_sim(e.sim(JobResult::Done, "rolled_back"));
    verifying_on(&e, &d);
    // A second procedure, to be approved while the core is held.
    submit(&d, "pp-2", "zlib1g");
    let req = approve_request(&d, &e.key, "pp-2");
    let pp2 = state_of(&d, "pp-2").unwrap();
    // The second check is due; 443 no longer listens, so it settles.
    e.seen.lock().unwrap().ports_closed = true;
    advance(&e, 300);
    hold.wait_entered();
    assert_eq!(e.seen.lock().unwrap().sleeps, 1);

    let s = answers_from_cache(&d);
    let p = s.plans.iter().find(|p| p.plan_id == "pp-1").unwrap();
    assert_eq!(p.state, State::Verifying);
    assert_eq!(p.second_check_due.as_deref(), Some(DUE));
    let raw: Value = call(&d, Kind::Admin, &AdminRequest::Status {}).unwrap();
    assert_eq!(raw["plans"][0]["state"], "verifying");
    assert_eq!(raw["plans"][0]["second_check_due"], DUE);
    // The planner's status is answered from the cache too.
    let st: State = call(
        &d,
        Kind::Plan,
        &pezate_ipc::PlanRequest::Status {
            plan_id: "pp-1".into(),
        },
    )
    .unwrap();
    assert_eq!(st, State::Verifying);

    busy(&d, &req);
    busy(
        &d,
        &AdminRequest::Show {
            plan_id: "pp-1".into(),
        },
    );
    busy(&d, &AdminRequest::Pause {});
    // Still held: nothing moved.
    assert_eq!(state_of(&d, "pp-1"), Some(State::Verifying));
    assert_eq!(e.seen.lock().unwrap().checks, 1);

    hold.release();
    wait_for_end(&d, "pp-1");
    let p = list(&d).into_iter().find(|p| p.plan_id == "pp-1").unwrap();
    assert_eq!(p.state, State::AwaitingReboot);
    assert_eq!(p.failure.as_deref(), Some(pezate_exec::SECOND_CHECK_FAILED));
    assert_eq!(p.rollback.as_deref(), Some("rolled_back"));
    // The withdrawn requests were never run.
    assert_eq!(state_of(&d, "pp-2"), Some(pp2));
    // The core answers again, once it has ended the rollback (the cache
    // shows the end state before that, and `core_wait` is short here).
    let _: Shown = call_when_free(
        &d,
        Kind::Admin,
        &AdminRequest::Show {
            plan_id: "pp-2".into(),
        },
    )
    .unwrap();
    d.stop().unwrap();

    let lines = e.log_lines();
    let failed = events(&lines, event_kind::STATE_CHANGED)
        .into_iter()
        .find(|l| l["data"]["from"] == "verifying")
        .unwrap();
    assert_eq!(failed["data"]["to"], "rolling_back");
    assert_eq!(failed["data"]["check_code"], "port_closed");
    assert_eq!(events(&lines, event_kind::ROLLBACK_RESULT).len(), 1);
}

#[test]
fn settle_in_the_first_check_keeps_status_and_rolls_back() {
    let (e, hold) = held_env("settle-first");
    e.seen.lock().unwrap().close_ports_on_apply = true;
    let d = e.start_sim(e.sim(JobResult::Done, "rolled_back"));
    submit(&d, "pp-2", "zlib1g");
    let req = approve_request(&d, &e.key, "pp-2");
    let pp2 = state_of(&d, "pp-2").unwrap();
    submit(&d, "pp-1", "openssl");
    assert_eq!(approve(&d, &e.key, "pp-1"), State::Approved);
    hold.wait_entered();

    let s = answers_from_cache(&d);
    assert_eq!(s.running.as_deref(), Some("pp-1"));
    let p = s.plans.iter().find(|p| p.plan_id == "pp-1").unwrap();
    assert_eq!(p.state, State::Running);
    assert_eq!(p.second_check_due, None);

    busy(&d, &req);
    busy(&d, &AdminRequest::Pause {});
    assert_eq!(state_of(&d, "pp-1"), Some(State::Running));

    hold.release();
    wait_for_end(&d, "pp-1");
    let p = list(&d).into_iter().find(|p| p.plan_id == "pp-1").unwrap();
    assert_eq!(p.state, State::AwaitingReboot);
    assert_eq!(p.rollback.as_deref(), Some("rolled_back"));
    assert_eq!(state_of(&d, "pp-2"), Some(pp2));
    assert!(status(&d).running.is_none());
    d.stop().unwrap();
    let lines = e.log_lines();
    assert_eq!(events(&lines, event_kind::ROLLBACK_RESULT).len(), 1);
    // Never reached the second check.
    assert!(events(&lines, event_kind::SECOND_CHECK_DUE).is_empty());
}

/// Wait until `id` leaves running, verifying and rolling back.
fn wait_for_end(d: &Daemon, id: &str) {
    crate::tests::wait_for("end state", || {
        !matches!(
            state_of(d, id),
            Some(State::Verifying | State::Running | State::RollingBack)
        )
    });
}

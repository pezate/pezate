// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! No rollback starts before the package manager is free (at most ten
//! minutes of waiting): after an apply PackageKit never said had finished,
//! after any other failure, and at a restart that finds a procedure
//! running. None starts at all when it stays busy. Holds are refused at
//! V1. (The manual rollback's wait is in `manual_rollback`.)

use super::*;

/// An approved procedure whose apply fails with `code` after changing
/// openssl.
fn failing(code: &'static str, unsettled: bool) -> Executor<Fake> {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    x.host.apply_error = Some(code);
    x.host.unsettled = unsettled;
    x
}

fn rollbacks(x: &Executor<Fake>) -> usize {
    x.host
        .log
        .iter()
        .filter(|l| l.starts_with("rollback"))
        .count()
}

#[test]
fn an_unsettled_apply_rolls_back_at_once_when_free() {
    let mut x = failing("apply_cancelled", true);
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::RolledBack, Some("apply_cancelled"))
    );
    // Asked once before the run (V2) and once after the apply.
    assert_eq!(x.host.busy_asked, 2);
    assert!(x.host.slept.is_empty());
    assert_eq!(
        x.host.waits,
        vec![PackageManagerWait {
            plan_hash: x.plans[0].plan_hash.clone(),
            after: "apply_cancelled",
            result: PACKAGE_MANAGER_FREE,
            polls: 1,
            waited_secs: 0,
            last_error: None,
        }]
    );
    // The wait comes before the rollback.
    let n = x.host.log.len();
    assert_eq!(x.host.log[n - 2..], ["waited free", "rollback snap-1"]);
}

#[test]
fn an_owner_change_waits_until_the_package_manager_is_free() {
    // The host does not say unsettled: the owner change is enough.
    let mut x = failing(OWNER_CHANGED_DURING_APPLY, false);
    x.host.on_apply = Some(|f| f.busy = true);
    x.host.on_sleep = Some(|f| {
        if f.slept.len() >= 3 {
            f.busy = false;
        }
    });
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::RolledBack, Some(OWNER_CHANGED_DURING_APPLY))
    );
    assert_eq!(x.host.slept, vec![ROLLBACK_WAIT_POLL_SECS; 3]);
    assert_eq!(x.host.waits.len(), 1);
    let w = &x.host.waits[0];
    assert_eq!(
        (w.result, w.polls, w.waited_secs),
        (PACKAGE_MANAGER_FREE, 4, 15)
    );
    assert_eq!(rollbacks(&x), 1);
    assert_eq!(
        saved_plan(&x, "pp-1")["failure"],
        OWNER_CHANGED_DURING_APPLY
    );
}

#[test]
fn a_package_manager_that_stays_busy_is_left_for_a_person() {
    let mut x = failing("apply_timeout", true);
    x.host.on_apply = Some(|f| f.busy = true);
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (
            State::NeedsAttention,
            Some(ROLLBACK_WAITING_PACKAGE_MANAGER_TIMEOUT)
        )
    );
    assert_eq!(rollbacks(&x), 0, "{:?}", x.host.log);
    assert!(x.paused());
    // Ten minutes by the clock, polled every five seconds.
    assert_eq!(x.host.slept.iter().sum::<u64>(), ROLLBACK_WAIT_SECS);
    assert!(x.host.slept.iter().all(|s| *s == ROLLBACK_WAIT_POLL_SECS));
    let w = &x.host.waits[0];
    assert_eq!(
        (w.after, w.result, w.waited_secs),
        (
            "apply_timeout",
            ROLLBACK_WAITING_PACKAGE_MANAGER_TIMEOUT,
            ROLLBACK_WAIT_SECS
        )
    );
    assert_eq!(
        u64::from(w.polls),
        ROLLBACK_WAIT_SECS / ROLLBACK_WAIT_POLL_SECS + 1
    );
    let p = saved_plan(&x, "pp-1");
    assert_eq!(p["state"], "needs_attention");
    assert_eq!(p["reason"], ROLLBACK_WAITING_PACKAGE_MANAGER_TIMEOUT);
    assert_eq!(p["failure"], "apply_timeout");
    // The snapshot stays recorded, for `pezate rollback`.
    assert_eq!(p["snapshot"], "snap-1");
    // Nothing more runs.
    assert!(x.run_next().is_none());
}

#[test]
fn a_check_that_cannot_tell_counts_as_busy() {
    let mut x = failing("apply_cancelled", true);
    x.host.on_apply = Some(|f| f.busy_error = Some("proc_locks_unreadable"));
    let out = x.run_next().unwrap();
    assert_eq!(out.reason, Some(ROLLBACK_WAITING_PACKAGE_MANAGER_TIMEOUT));
    assert_eq!(rollbacks(&x), 0);
    assert_eq!(x.host.waits[0].last_error, Some("proc_locks_unreadable"));
}

#[test]
fn a_settled_failure_waits_too() {
    // PackageKit said the transaction finished, but another package
    // manager may have started since: the rollback waits all the same.
    let mut x = failing("pk_install_failed", false);
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::RolledBack, Some("pk_install_failed"))
    );
    assert_eq!(
        x.host.busy_asked, 2,
        "before running and before the rollback"
    );
    assert_eq!(x.host.waits.len(), 1);
    assert_eq!(
        (x.host.waits[0].after, x.host.waits[0].result),
        ("pk_install_failed", PACKAGE_MANAGER_FREE)
    );
    assert_eq!(x.host.waits[0].plan_hash, x.plans[0].plan_hash);
    assert!(x.host.slept.is_empty());
    assert_eq!(rollbacks(&x), 1);

    // A package manager at work afterwards: no rollback.
    let mut x = failing("pk_install_failed", false);
    x.host.on_apply = Some(|f| f.busy = true);
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (
            State::NeedsAttention,
            Some(ROLLBACK_WAITING_PACKAGE_MANAGER_TIMEOUT)
        )
    );
    assert_eq!(rollbacks(&x), 0);
    assert!(x.paused());
    assert_eq!(saved_plan(&x, "pp-1")["failure"], "pk_install_failed");
}

#[test]
fn an_unsettled_apply_waits_once() {
    // The wait before the read back is the rollback's wait: not two.
    let mut x = failing("apply_cancelled", true);
    x.host.on_apply = Some(|f| f.busy = true);
    x.host.on_sleep = Some(|f| {
        if f.slept.len() >= 2 {
            f.busy = false;
        }
    });
    assert_eq!(x.run_next().unwrap().state, State::RolledBack);
    assert_eq!(x.host.waits.len(), 1);
    assert_eq!(x.host.waits[0].polls, 3);
    assert_eq!(rollbacks(&x), 1);
}

/// pp-1 run with a unit step, and a check, to `verifying`.
fn verifying() -> Executor<Fake> {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(
        &mut x,
        &procedure("pp-1", vec![restart_nginx(), unit_active()]),
    )
    .unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    assert_eq!(x.run_next().unwrap().state, State::Verifying);
    x
}

#[test]
fn a_failed_step_waits_for_the_package_manager() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    x.host.fail_on = Some("unit");
    x.host.on_apply = Some(|f| f.busy = true);
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (
            State::NeedsAttention,
            Some(ROLLBACK_WAITING_PACKAGE_MANAGER_TIMEOUT)
        )
    );
    assert_eq!(rollbacks(&x), 0);
    assert_eq!(x.host.waits[0].after, "fake_failure");
    assert_eq!(saved_plan(&x, "pp-1")["failure"], "fake_failure");
    assert!(x.paused());
}

#[test]
fn a_failed_second_check_waits_for_the_package_manager() {
    // Free after a few polls: rolled back.
    let mut x = verifying();
    x.host.fail_on = Some("check");
    x.host.busy = true;
    x.host.on_sleep = Some(|f| {
        if f.slept.len() >= 2 {
            f.busy = false;
        }
    });
    advance(&mut x, 3600);
    let n = x.host.log.len();
    let out = x.run_next().unwrap();
    assert_eq!(out.state, State::RolledBack);
    assert_eq!(x.host.log[n..], ["waited free", "rollback snap-1"]);
    assert_eq!(x.host.waits[0].polls, 3);

    // Still at work: a person decides.
    let mut x = verifying();
    x.host.fail_on = Some("check");
    x.host.busy = true;
    advance(&mut x, 3600);
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (
            State::NeedsAttention,
            Some(ROLLBACK_WAITING_PACKAGE_MANAGER_TIMEOUT)
        )
    );
    assert_eq!(rollbacks(&x), 0);
    assert_eq!(x.host.waits[0].after, SECOND_CHECK_NOT_RUN);
    assert!(x.paused());
    let p = saved_plan(&x, "pp-1");
    assert_eq!(p["state"], "needs_attention");
    assert_eq!(p["snapshot"], "snap-1");
}

/// The state saved while pp-1 was `running` after its snapshot (a crash
/// mid-run), and the configuration.
fn crashed_while_running() -> (Vec<u8>, Config) {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    x.host.crash_after_persists = Some(3);
    x.run_next().unwrap();
    let saved = x.host.saved.clone();
    let v: serde_json::Value = serde_json::from_slice(&saved).unwrap();
    assert_eq!(v["plans"][0]["state"], "running");
    assert_eq!(v["plans"][0]["snapshot"], "snap-1");
    (saved, x.cfg.clone())
}

#[test]
fn a_restart_rolls_back_once_the_package_manager_is_free() {
    let (saved, cfg) = crashed_while_running();
    // Free at once.
    let mut fresh = Fake::new();
    fresh.log.clear();
    let y = Executor::restore(cfg.clone(), fresh, &saved).unwrap();
    assert_eq!(y.state("pp-1"), Some(State::RolledBack));
    assert_eq!(y.host.log, ["waited free", "rollback snap-1"]);
    assert_eq!(
        (y.host.waits[0].after, y.host.waits[0].polls),
        ("interrupted", 1)
    );
    assert!(y.host.slept.is_empty());

    // Free after a few polls.
    let mut fresh = Fake::new();
    fresh.log.clear();
    fresh.busy = true;
    fresh.on_sleep = Some(|f| {
        if f.slept.len() >= 4 {
            f.busy = false;
        }
    });
    let y = Executor::restore(cfg, fresh, &saved).unwrap();
    assert_eq!(y.state("pp-1"), Some(State::RolledBack));
    assert_eq!(y.host.log, ["waited free", "rollback snap-1"]);
    assert_eq!(y.host.slept, vec![ROLLBACK_WAIT_POLL_SECS; 4]);
}

#[test]
fn a_restart_leaves_a_busy_package_manager_to_a_person() {
    let (saved, cfg) = crashed_while_running();
    let mut fresh = Fake::new();
    fresh.log.clear();
    fresh.busy = true;
    let mut y = Executor::restore(cfg, fresh, &saved).unwrap();
    assert_eq!(y.state("pp-1"), Some(State::NeedsAttention));
    assert_eq!(rollbacks(&y), 0, "{:?}", y.host.log);
    assert_eq!(
        y.host.log,
        ["waited rollback_waiting_package_manager_timeout"]
    );
    assert_eq!(y.host.slept.iter().sum::<u64>(), ROLLBACK_WAIT_SECS);
    assert!(y.paused());
    let p = saved_plan(&y, "pp-1");
    assert_eq!(p["state"], "needs_attention");
    assert_eq!(p["reason"], ROLLBACK_WAITING_PACKAGE_MANAGER_TIMEOUT);
    assert_eq!(p["failure"], "interrupted");
    assert_eq!(p["snapshot"], "snap-1");
    assert!(y.run_next().is_none());
    // The next start does not roll it back on its own either.
    let saved = y.host.saved.clone();
    let mut fresh = Fake::new();
    fresh.log.clear();
    let z = Executor::restore(y.cfg.clone(), fresh, &saved).unwrap();
    assert_eq!(z.state("pp-1"), Some(State::NeedsAttention));
    assert!(z.host.log.is_empty());
}

#[test]
fn manual_mode_does_not_wait() {
    let mut x = failing("apply_cancelled", true);
    x.cfg.rollback_mode = RollbackMode::Manual;
    x.host.on_apply = Some(|f| f.busy = true);
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::NeedsAttention, Some(ROLLBACK_MANUAL_REQUIRED))
    );
    assert!(x.host.waits.is_empty());
    assert_eq!(rollbacks(&x), 0);
}

fn hold_step(action: PackageAction, name: &str, from: &str) -> Step {
    Step::Package(PackageStep {
        action,
        name: name.into(),
        from: from.into(),
        to: None,
        cves: vec![],
    })
}

#[test]
fn holds_are_refused_at_v1() {
    let k = Key::new(1);
    for action in [PackageAction::Hold, PackageAction::Unhold] {
        let mut x = exec(SecondSigner::Same, &[&k]);
        let bytes = procedure("pp-1", vec![hold_step(action, "zlib1g", "1:1.3")]);
        assert_eq!(x.submit(&bytes), Err(no(HOLD_NOT_SUPPORTED)), "{action:?}");
        // Nothing stored, nothing run, nothing asked of the machine.
        assert!(x.state("pp-1").is_none());
        assert!(x.host.saved.is_empty());
        assert!(x.host.log.is_empty());
        assert_eq!(x.host.busy_asked, 0);
    }
    // A procedure of a snapshot and a hold only.
    let mut x = exec(SecondSigner::Same, &[&k]);
    let p = Procedure {
        schema: plan::SCHEMA.into(),
        plan_id: "pp-2".into(),
        host_id: HOST.into(),
        created_at: "2026-11-21T03:00:00Z".into(),
        expires_at: "2026-11-22T03:00:00Z".into(),
        inventory_hash: INV.into(),
        steps: vec![
            Step::Snapshot {},
            hold_step(PackageAction::Hold, "openssl", "3.0.13-0ubuntu3.1"),
        ],
        explain: None,
        notices_incomplete: false,
        osv_upstream_old_hours: None,
        affected_not_planned: None,
        fixed_unverified: Vec::new(),
        to_replaced: Vec::new(),
    };
    let bytes = plan::canonical(&p).unwrap();
    assert_eq!(x.submit(&bytes), Err(no(HOLD_NOT_SUPPORTED)));
    // A hold step the model refuses keeps the model's code (checked
    // first).
    let mut x = exec(SecondSigner::Same, &[&k]);
    let bad = Step::Package(PackageStep {
        action: PackageAction::Hold,
        name: "zlib1g".into(),
        from: "1:1.3".into(),
        to: Some("1:1.4".into()),
        cves: vec![],
    });
    assert_eq!(
        x.submit(&procedure("pp-1", vec![bad])),
        Err(no("unexpected_to"))
    );
    // An upgrade alone is still accepted.
    let mut x = exec(SecondSigner::Same, &[&k]);
    assert_eq!(x.submit(&procedure("pp-1", vec![])), Ok(()));
}

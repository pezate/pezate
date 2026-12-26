// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The manual rollback a person signs: the record, every check in its
//! order, and the path to the host's rollback.

use super::*;

const ID: &str = "pp-1";

/// A signature in the rollback namespace.
fn rb_sign(k: &Key, msg: &[u8]) -> Vec<u8> {
    k.0.sign(pezate_approval::ROLLBACK_NAMESPACE, HashAlg::Sha512, msg)
        .unwrap()
        .to_pem(LineEnding::LF)
        .unwrap()
        .into_bytes()
}

/// pp-1 approved and run up to `verifying`.
fn verifying(k: &Key) -> Executor<Fake> {
    let mut x = exec(SecondSigner::Same, &[k]);
    submit(&mut x, &procedure(ID, vec![restart_nginx()])).unwrap();
    approve1(&mut x, ID, k).unwrap();
    assert_eq!(x.run_next().unwrap().state, State::Verifying);
    x
}

/// pp-1 applied and checked twice.
fn done(k: &Key) -> Executor<Fake> {
    let mut x = exec(SecondSigner::Same, &[k]);
    submit(&mut x, &procedure(ID, vec![restart_nginx()])).unwrap();
    approve1(&mut x, ID, k).unwrap();
    assert_eq!(run_done(&mut x).state, State::Done);
    x
}

/// pp-1 stopped after a change, in `[rollback] mode = "manual"`.
fn needs_attention(k: &Key) -> Executor<Fake> {
    let mut x = exec(SecondSigner::Same, &[k]);
    x.cfg.rollback_mode = RollbackMode::Manual;
    x.host.fail_on = Some("unit");
    submit(&mut x, &procedure(ID, vec![restart_nginx()])).unwrap();
    approve1(&mut x, ID, k).unwrap();
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::NeedsAttention, Some(ROLLBACK_MANUAL_REQUIRED))
    );
    x.host.fail_on = None;
    x
}

/// Show the rollback record and sign it.
fn roll_back(x: &mut Executor<Fake>, k: &Key) -> Result<RolledBackByHand, Refused> {
    let shown = x.show_rollback(ID)?;
    x.rollback_manual(ID, false, &rb_sign(k, shown.record.as_bytes()))
}

fn rollbacks(x: &Executor<Fake>) -> usize {
    x.host
        .log
        .iter()
        .filter(|l| l.starts_with("rollback"))
        .count()
}

#[test]
fn each_allowed_state_rolls_back() {
    let k = Key::new(1);
    type Setup = fn(&Key) -> Executor<Fake>;
    let setups: [(Setup, State, &str); 3] = [
        (verifying, State::Verifying, "verifying"),
        (done, State::Done, "done"),
        (needs_attention, State::NeedsAttention, "needs_attention"),
    ];
    for (setup, state, name) in setups {
        for (answer, end) in [
            (Rollback::NeedsReboot, State::AwaitingReboot),
            (Rollback::Done, State::RolledBack),
        ] {
            let mut x = setup(&k);
            x.host.rollback_result = Some(answer);
            let before = rollbacks(&x);
            let shown = x.show_rollback(ID).unwrap();
            assert_eq!((shown.state, shown.snapshot.as_str()), (state, "snap-1"));
            assert_eq!(shown.format, "deb");
            let rec = pezate_approval::rollback::parse(shown.record.as_bytes()).unwrap();
            assert_eq!(rec.state, name);
            assert_eq!(rec.snapshot, "snap-1");
            assert_eq!(rec.plan_id, ID);
            assert_eq!(rec.host_id, HOST);
            assert_eq!(rec.plan_hash, shown.plan_hash);
            assert_eq!(plan::hash_bytes(shown.plan.as_bytes()), shown.plan_hash);
            // Ten minutes by the executor's clock.
            let now = pezate_ipc::utc::parse(&x.host.now).unwrap();
            assert_eq!(rec.not_after, pezate_ipc::utc::format(now + 600));
            let sig = rb_sign(&k, shown.record.as_bytes());
            let got = x.rollback_manual(ID, false, &sig).unwrap();
            assert_eq!(got.state, end, "{name}");
            assert_eq!(got.reason.as_deref(), Some(MANUAL_ROLLBACK));
            assert_eq!(got.signer_fingerprint, k.signer("k").fingerprint());
            assert_eq!(x.state(ID), Some(end));
            assert_eq!(rollbacks(&x), before + 1, "{name}");
            assert_eq!(x.host.log.last().unwrap(), "rollback snap-1");
            let e = &x.plans[0];
            assert_eq!(e.reason.as_deref(), Some(MANUAL_ROLLBACK));
            let m = e.manual_rollback.clone().unwrap();
            assert_eq!((m.from, m.approval_id), (state, rec.approval_id.clone()));
            assert_eq!(m.fingerprint, got.signer_fingerprint);
            assert!(e.issued_rollback.is_none());
            if end == State::AwaitingReboot {
                assert_eq!(e.rollback_target.as_deref(), Some("43"));
                assert!(x.paused());
            }
            // Saved rolling back before the helper ran, then the end.
            let n = x.host.first_states.len();
            assert_eq!(
                x.host.first_states[n - 2..],
                ["rolling_back".to_string(), state_code_of(end)]
            );
            // The id is used.
            assert!(x.used_ids.contains_key(&rec.approval_id));
        }
    }
}

fn state_code_of(s: State) -> String {
    serde_json::to_value(s)
        .unwrap()
        .as_str()
        .unwrap()
        .to_string()
}

#[test]
fn other_states_are_refused() {
    let k = Key::new(1);
    for state in [
        State::Pending,
        State::AwaitingSecond,
        State::Approved,
        State::Running,
        State::RollingBack,
        State::RolledBack,
        State::AwaitingReboot,
        State::Rejected,
        State::Expired,
        State::Invalid,
    ] {
        let mut x = done(&k);
        let shown = x.show_rollback(ID).unwrap();
        x.plans[0].state = state;
        assert_eq!(
            x.show_rollback(ID),
            Err(no(ROLLBACK_STATE_NOT_ALLOWED)),
            "{state:?}"
        );
        let sig = rb_sign(&k, shown.record.as_bytes());
        assert_eq!(
            x.rollback_manual(ID, false, &sig),
            Err(no(ROLLBACK_STATE_NOT_ALLOWED)),
            "{state:?}"
        );
        assert_eq!(rollbacks(&x), 0);
    }
    // A plan never applied has no snapshot either way; one unknown is
    // unknown.
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure(ID, vec![])).unwrap();
    assert_eq!(x.show_rollback(ID), Err(no(ROLLBACK_STATE_NOT_ALLOWED)));
    assert_eq!(x.show_rollback("pp-9"), Err(no("unknown_plan")));
}

#[test]
fn a_missing_snapshot_is_refused() {
    let k = Key::new(1);
    let mut x = done(&k);
    let shown = x.show_rollback(ID).unwrap();
    let sig = rb_sign(&k, shown.record.as_bytes());
    x.host.snapshot_gone = true;
    assert_eq!(x.show_rollback(ID), Err(no(SNAPSHOT_MISSING)));
    assert_eq!(
        x.rollback_manual(ID, false, &sig),
        Err(no(SNAPSHOT_MISSING))
    );
    x.host.snapshot_gone = false;
    x.plans[0].snapshot = None;
    assert_eq!(x.show_rollback(ID), Err(no(SNAPSHOT_MISSING)));
    assert_eq!(rollbacks(&x), 0);
}

#[test]
fn a_used_id_is_refused() {
    let k = Key::new(1);
    let mut x = done(&k);
    let shown = x.show_rollback(ID).unwrap();
    let sig = rb_sign(&k, shown.record.as_bytes());
    x.rollback_manual(ID, false, &sig).unwrap();
    // The same record and signature again, with the plan back where it
    // was: the id was used.
    let rec = pezate_approval::rollback::parse(shown.record.as_bytes()).unwrap();
    x.plans[0].state = State::Done;
    x.plans[0].issued_rollback = Some(rec);
    x.plans[0].issued_rollback_at = Some(x.host.now.clone());
    assert_eq!(
        x.rollback_manual(ID, false, &sig),
        Err(no("approval_reused"))
    );
    assert_eq!(rollbacks(&x), 1);
    // Without a record issued, nothing to sign.
    x.plans[0].issued_rollback = None;
    assert_eq!(x.rollback_manual(ID, false, &sig), Err(no("not_shown")));
}

#[test]
fn signatures_must_be_by_a_signer_over_the_record_in_its_namespace() {
    let k = Key::new(1);
    let stranger = Key::new(9);
    let mut x = done(&k);
    let shown = x.show_rollback(ID).unwrap();
    let rec = shown.record.as_bytes();
    assert_eq!(
        x.rollback_manual(ID, false, &rb_sign(&stranger, rec)),
        Err(no("unknown_signer"))
    );
    // An approval signature over the same bytes is not a rollback one.
    assert_eq!(
        x.rollback_manual(ID, false, &k.sign(rec)),
        Err(no("wrong_namespace"))
    );
    assert_eq!(
        x.rollback_manual(ID, false, &rb_sign(&k, b"something else")),
        Err(no("invalid_signature"))
    );
    assert_eq!(rollbacks(&x), 0);
    // None of them used the id.
    x.rollback_manual(ID, false, &rb_sign(&k, rec)).unwrap();
}

#[test]
fn an_expired_record_is_refused() {
    let k = Key::new(1);
    let mut x = done(&k);
    let shown = x.show_rollback(ID).unwrap();
    let sig = rb_sign(&k, shown.record.as_bytes());
    advance(&mut x, 600);
    assert_eq!(
        x.rollback_manual(ID, false, &sig),
        Err(no("rollback_record_expired"))
    );
    assert_eq!(rollbacks(&x), 0);
    // A show now issues a new record with a new id.
    let again = x.show_rollback(ID).unwrap();
    assert_ne!(again.record, shown.record);
    assert_eq!(
        x.rollback_manual(ID, false, &sig),
        Err(no("invalid_signature"))
    );
    x.rollback_manual(ID, false, &rb_sign(&k, again.record.as_bytes()))
        .unwrap();
}

#[test]
fn the_same_record_is_handed_out_while_nothing_changed() {
    let k = Key::new(1);
    let mut x = verifying(&k);
    let first = x.show_rollback(ID).unwrap();
    advance(&mut x, 299);
    assert_eq!(x.show_rollback(ID).unwrap().record, first.record);
    // The state moved on (the second check passed): a new record, and the
    // one signed before is refused.
    advance(&mut x, 1);
    assert_eq!(x.run_next().unwrap().state, State::Done);
    let sig = rb_sign(&k, first.record.as_bytes());
    assert_eq!(
        x.rollback_manual(ID, false, &sig),
        Err(no("record_mismatch"))
    );
    let second = x.show_rollback(ID).unwrap();
    assert_ne!(second.record, first.record);
    assert_eq!(second.state, State::Done);
    x.rollback_manual(ID, false, &rb_sign(&k, second.record.as_bytes()))
        .unwrap();
}

#[test]
fn one_plan_at_a_time() {
    let k = Key::new(1);
    let mut x = done(&k);
    let shown = x.show_rollback(ID).unwrap();
    let sig = rb_sign(&k, shown.record.as_bytes());
    // With the package back at its old version, as pp-2 was made for.
    x.host.installed = Fake::new().installed;
    submit(&mut x, &procedure("pp-2", vec![restart_nginx()])).unwrap();
    // Another plan approved but not started does not hold the lock.
    approve1(&mut x, "pp-2", &k).unwrap();
    assert!(x.show_rollback(ID).is_ok());
    for state in [
        State::Verifying,
        State::Running,
        State::RollingBack,
        State::AwaitingReboot,
    ] {
        x.plans[1].state = state;
        assert_eq!(
            x.show_rollback(ID),
            Err(no(ANOTHER_PLAN_ACTIVE)),
            "{state:?}"
        );
        assert_eq!(
            x.rollback_manual(ID, false, &sig),
            Err(no(ANOTHER_PLAN_ACTIVE)),
            "{state:?}"
        );
    }
    assert_eq!(rollbacks(&x), 0);
}

#[test]
fn at_most_three_manual_rollbacks_a_day() {
    let k = Key::new(1);
    let mut x = done(&k);
    for _ in 0..MAX_MANUAL_ROLLBACKS_PER_DAY {
        roll_back(&mut x, &k).unwrap();
        x.plans[0].state = State::Done;
        advance(&mut x, 60);
    }
    assert_eq!(x.show_rollback(ID), Err(no(ROLLBACK_LIMIT_REACHED)));
    // A record shown before the limit was reached is refused too.
    x.manual_rollbacks.pop();
    let shown = x.show_rollback(ID).unwrap();
    x.manual_rollbacks.push(x.host.now.clone());
    assert_eq!(
        x.rollback_manual(ID, false, &rb_sign(&k, shown.record.as_bytes())),
        Err(no(ROLLBACK_LIMIT_REACHED))
    );
    assert_eq!(rollbacks(&x), MAX_MANUAL_ROLLBACKS_PER_DAY);
    // Kept across a restart.
    let bytes = x.save_bytes().unwrap();
    let mut y = Executor::restore(x.cfg.clone(), Fake::new(), &bytes).unwrap();
    y.host.now = x.host.now.clone();
    assert_eq!(y.show_rollback(ID), Err(no(ROLLBACK_LIMIT_REACHED)));
    // A clock set back still counts them.
    y.host.now = "2026-11-20T00:00:00Z".into();
    assert_eq!(y.show_rollback(ID), Err(no(ROLLBACK_LIMIT_REACHED)));
    // 24 hours after the first, one more is allowed.
    y.host.now = "2026-11-22T04:10:00Z".into();
    assert!(y.show_rollback(ID).is_ok());
}

#[test]
fn cancel_is_refused() {
    let k = Key::new(1);
    let mut x = done(&k);
    let shown = x.show_rollback(ID).unwrap();
    let sig = rb_sign(&k, shown.record.as_bytes());
    assert_eq!(
        x.rollback_manual(ID, true, &sig),
        Err(no(ROLLBACK_CANCEL_NOT_SUPPORTED))
    );
    assert_eq!(rollbacks(&x), 0);
    assert_eq!(x.state(ID), Some(State::Done));
    assert!(ROLLBACK_CANCEL_ADVICE.contains("snapper"));
    assert!(ROLLBACK_CANCEL_ADVICE.is_ascii());
}

#[test]
fn auto_mode_is_not_required() {
    let k = Key::new(1);
    let mut x = done(&k);
    x.cfg.rollback_mode = RollbackMode::Manual;
    let got = roll_back(&mut x, &k).unwrap();
    assert_eq!(got.state, State::RolledBack);
    assert_eq!(x.host.log.last().unwrap(), "rollback snap-1");
}

#[test]
fn a_failed_switch_needs_a_person() {
    let k = Key::new(1);
    let mut x = done(&k);
    x.host.rollback_result = None;
    let got = roll_back(&mut x, &k).unwrap();
    assert_eq!(
        (got.state, got.reason.as_deref()),
        (State::NeedsAttention, Some("rollback_failed"))
    );
    assert!(x.paused());
    // A state the helper cannot be sure of is not rolled back again by
    // the executor at a restart: a rolling-back plan is interrupted.
    let mut x = done(&k);
    let shown = x.show_rollback(ID).unwrap();
    x.host.crash_after_persists = Some(0);
    assert_eq!(
        x.rollback_manual(ID, false, &rb_sign(&k, shown.record.as_bytes())),
        Err(no("persist_failed"))
    );
    assert_eq!(rollbacks(&x), 0, "nothing starts when it cannot be saved");
    assert_eq!(x.state(ID), Some(State::Done));
}

/// pp-2 submitted, approved and run to `done` (the same upgrade as pp-1,
/// with the package back at its old version, as a later plan would find
/// it).
fn apply_second(x: &mut Executor<Fake>, k: &Key) {
    x.host.installed = Fake::new().installed;
    submit(x, &procedure("pp-2", vec![restart_nginx()])).unwrap();
    approve1(x, "pp-2", k).unwrap();
    assert_eq!(run_done(x).state, State::Done);
}

/// pp-1 done, then pp-2 done.
fn two_done(k: &Key) -> Executor<Fake> {
    let mut x = done(k);
    apply_second(&mut x, k);
    x
}

#[test]
fn only_the_most_recently_applied_plan_rolls_back() {
    let k = Key::new(1);
    let mut x = two_done(&k);
    let (a, b) = (x.plans[0].applied_seq, x.plans[1].applied_seq);
    assert!(a.is_some() && b.is_some() && b > a, "{a:?} {b:?}");
    // A record shown for pp-1 before pp-2 ran is refused too.
    assert_eq!(x.show_rollback(ID), Err(no(NEWER_PLAN_APPLIED)));
    assert_eq!(
        x.rollback_manual(ID, false, &rb_sign(&k, b"anything")),
        Err(no(NEWER_PLAN_APPLIED))
    );
    assert_eq!(rollbacks(&x), 0);
    // The newer one may be rolled back.
    let shown = x.show_rollback("pp-2").unwrap();
    let got = x
        .rollback_manual("pp-2", false, &rb_sign(&k, shown.record.as_bytes()))
        .unwrap();
    assert_eq!(got.state, State::RolledBack);
    assert_eq!(rollbacks(&x), 1);
    // Checked right after the state: a state not allowed is named first.
    x.plans[0].state = State::Rejected;
    assert_eq!(x.show_rollback(ID), Err(no(ROLLBACK_STATE_NOT_ALLOWED)));
}

/// pp-1 done, pp-2 done, then pp-2 rolled back by hand to `end`.
fn second_rolled_back(k: &Key, answer: Rollback, end: State) -> Executor<Fake> {
    let mut x = two_done(k);
    x.host.rollback_result = Some(answer);
    let shown = x.show_rollback("pp-2").unwrap();
    let got = x
        .rollback_manual("pp-2", false, &rb_sign(k, shown.record.as_bytes()))
        .unwrap();
    assert_eq!(got.state, end);
    x.host.rollback_result = Some(Rollback::Done);
    x
}

#[test]
fn a_newer_plan_rolled_back_does_not_count() {
    let k = Key::new(1);
    // The machine is at pp-2's snapshot, which still holds pp-1.
    let mut x = second_rolled_back(&k, Rollback::Done, State::RolledBack);
    assert_eq!(rollbacks(&x), 1);
    let got = roll_back(&mut x, &k).unwrap();
    assert_eq!(got.state, State::RolledBack);
    assert_eq!(x.state(ID), Some(State::RolledBack));
    assert_eq!(rollbacks(&x), 2);
    assert_eq!(x.host.log.last().unwrap(), "rollback snap-1");
}

#[test]
fn a_newer_plan_whose_rollback_is_not_confirmed_still_counts() {
    let k = Key::new(1);
    let mut x = second_rolled_back(&k, Rollback::NeedsReboot, State::AwaitingReboot);
    // Waiting for the reboot also holds the one-plan lock; the newer apply
    // is named first.
    assert_eq!(x.show_rollback(ID), Err(no(NEWER_PLAN_APPLIED)));
    for state in [State::RollingBack, State::NeedsAttention, State::Done] {
        x.plans[1].state = state;
        assert_eq!(
            x.show_rollback(ID),
            Err(no(NEWER_PLAN_APPLIED)),
            "{state:?}"
        );
    }
    assert_eq!(rollbacks(&x), 1);
}

#[test]
fn a_plan_applied_after_a_rolled_back_one_counts() {
    let k = Key::new(1);
    let mut x = second_rolled_back(&k, Rollback::Done, State::RolledBack);
    x.host.installed = Fake::new().installed;
    submit(&mut x, &procedure("pp-3", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-3", &k).unwrap();
    assert_eq!(run_done(&mut x).state, State::Done);
    assert!(x.plans[2].applied_seq > x.plans[1].applied_seq);
    assert_eq!(x.show_rollback(ID), Err(no(NEWER_PLAN_APPLIED)));
    assert_eq!(rollbacks(&x), 1);
}

#[test]
fn a_rolled_back_plan_without_the_apply_order_still_counts() {
    let k = Key::new(1);
    let mut x = second_rolled_back(&k, Rollback::Done, State::RolledBack);
    // Neither number known: the order cannot be known.
    x.plans[0].applied_seq = None;
    x.plans[1].applied_seq = None;
    assert_eq!(x.show_rollback(ID), Err(no(NEWER_PLAN_APPLIED)));
    // pp-1 with a number and pp-2 without: pp-2 is older.
    x.plans[0].applied_seq = Some(x.seq + 1);
    assert!(x.show_rollback(ID).is_ok());
}

#[test]
fn a_record_shown_before_a_newer_apply_is_refused() {
    let k = Key::new(1);
    let mut x = done(&k);
    let shown = x.show_rollback(ID).unwrap();
    apply_second(&mut x, &k);
    assert_eq!(
        x.rollback_manual(ID, false, &rb_sign(&k, shown.record.as_bytes())),
        Err(no(NEWER_PLAN_APPLIED))
    );
    assert_eq!(rollbacks(&x), 0);
    assert_eq!(x.state(ID), Some(State::Done));
}

#[test]
fn a_newer_plan_that_never_ran_does_not_count() {
    let k = Key::new(1);
    // Rejected without running.
    let mut x = done(&k);
    x.host.installed = Fake::new().installed;
    submit(&mut x, &procedure("pp-2", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-2", &k).unwrap();
    x.reject("pp-2").unwrap();
    roll_back(&mut x, &k).unwrap();
    assert_eq!(x.state(ID), Some(State::RolledBack));
    // Failed the check just before running (a busy package manager).
    let mut x = done(&k);
    x.host.installed = Fake::new().installed;
    submit(&mut x, &procedure("pp-2", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-2", &k).unwrap();
    x.host.busy = true;
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::Invalid, Some(PACKAGE_MANAGER_BUSY))
    );
    x.host.busy = false;
    assert_eq!(x.plans[1].applied_seq, None);
    roll_back(&mut x, &k).unwrap();
    assert_eq!(x.state(ID), Some(State::RolledBack));
}

#[test]
fn an_old_state_without_the_apply_order_is_refused() {
    let k = Key::new(1);
    let x = two_done(&k);
    // As saved before the apply order was recorded.
    let mut v: serde_json::Value = serde_json::from_slice(&x.save_bytes().unwrap()).unwrap();
    for p in v["plans"].as_array_mut().unwrap() {
        p.as_object_mut().unwrap().remove("applied_seq").unwrap();
    }
    let bytes = serde_json::to_vec(&v).unwrap();
    let mut y = Executor::restore(x.cfg.clone(), Fake::new(), &bytes).unwrap();
    y.host.now = x.host.now.clone();
    assert_eq!(y.plans[0].applied_seq, None);
    // The order cannot be known: neither is rolled back by hand.
    assert_eq!(y.show_rollback(ID), Err(no(NEWER_PLAN_APPLIED)));
    assert_eq!(y.show_rollback("pp-2"), Err(no(NEWER_PLAN_APPLIED)));
    // A procedure applied since is known to be newer than an old one.
    let mut z = Executor::restore(x.cfg.clone(), Fake::new(), &bytes).unwrap();
    z.host.now = x.host.now.clone();
    z.plans[1].applied_seq = Some(z.seq + 1);
    assert_eq!(z.show_rollback(ID), Err(no(NEWER_PLAN_APPLIED)));
    assert!(z.show_rollback("pp-2").is_ok());
    // An old state with no other procedure that ran: nothing to undo.
    let mut v: serde_json::Value = serde_json::from_slice(&done(&k).save_bytes().unwrap()).unwrap();
    v["plans"][0].as_object_mut().unwrap().remove("applied_seq");
    let bytes = serde_json::to_vec(&v).unwrap();
    let mut w = Executor::restore(x.cfg.clone(), Fake::new(), &bytes).unwrap();
    w.host.now = x.host.now.clone();
    assert!(w.show_rollback(ID).is_ok());
}

#[test]
fn a_rolled_back_verifying_plan_has_no_second_check() {
    let k = Key::new(1);
    let mut x = verifying(&k);
    assert!(x.second_check_wait().is_some());
    let checks = x.host.log.iter().filter(|l| l.starts_with("check")).count();
    roll_back(&mut x, &k).unwrap();
    assert_eq!(x.state(ID), Some(State::RolledBack));
    assert_eq!(x.second_check_wait(), None);
    advance(&mut x, SECOND_CHECK + 60);
    assert!(x.run_next().is_none());
    assert_eq!(
        x.host.log.iter().filter(|l| l.starts_with("check")).count(),
        checks,
        "no second check after the rollback"
    );
    assert_eq!(x.state(ID), Some(State::RolledBack));
}

#[test]
fn a_free_package_manager_lets_the_rollback_go_ahead() {
    let k = Key::new(1);
    let mut x = done(&k);
    let n = x.host.log.len();
    let got = roll_back(&mut x, &k).unwrap();
    assert_eq!(got.state, State::RolledBack);
    // Asked once, just before the helper starts.
    assert_eq!(x.host.log[n..], ["waited free", "rollback snap-1"]);
    assert!(x.host.slept.is_empty());
    let w = x.host.waits.last().unwrap();
    assert_eq!(
        (w.after, w.result, w.polls),
        (MANUAL_ROLLBACK, PACKAGE_MANAGER_FREE, 1)
    );
    assert_eq!(w.plan_hash, x.plans[0].plan_hash);
}

#[test]
fn the_rollback_waits_until_the_package_manager_is_free() {
    let k = Key::new(1);
    let mut x = done(&k);
    let shown = x.show_rollback(ID).unwrap();
    x.host.busy = true;
    x.host.on_sleep = Some(|f| {
        if f.slept.len() >= 3 {
            f.busy = false;
        }
    });
    let got = x
        .rollback_manual(ID, false, &rb_sign(&k, shown.record.as_bytes()))
        .unwrap();
    assert_eq!(got.state, State::RolledBack);
    assert_eq!(x.host.slept, vec![ROLLBACK_WAIT_POLL_SECS; 3]);
    let w = x.host.waits.last().unwrap();
    assert_eq!(
        (w.result, w.polls, w.waited_secs),
        (PACKAGE_MANAGER_FREE, 4, 15)
    );
    assert_eq!(rollbacks(&x), 1);
    assert_eq!(x.host.log.last().unwrap(), "rollback snap-1");
}

#[test]
fn a_package_manager_that_stays_busy_refuses_the_rollback() {
    let k = Key::new(1);
    let mut x = done(&k);
    let shown = x.show_rollback(ID).unwrap();
    let rec = pezate_approval::rollback::parse(shown.record.as_bytes()).unwrap();
    let saved = x.host.saved.clone();
    let saves = x.host.first_states.len();
    x.host.busy = true;
    let got = x.rollback_manual(ID, false, &rb_sign(&k, shown.record.as_bytes()));
    assert_eq!(got, Err(no(ROLLBACK_WAITING_PACKAGE_MANAGER_TIMEOUT)));
    // Nothing started, nothing changed, nothing saved.
    assert_eq!(rollbacks(&x), 0, "{:?}", x.host.log);
    assert_eq!(x.state(ID), Some(State::Done));
    assert_eq!(x.plans[0].reason, None);
    assert!(x.plans[0].manual_rollback.is_none());
    assert_eq!(x.host.saved, saved);
    assert_eq!(x.host.first_states.len(), saves);
    assert!(!x.paused());
    // The wait was the full one, and it is reported.
    assert_eq!(x.host.slept.iter().sum::<u64>(), ROLLBACK_WAIT_SECS);
    let w = x.host.waits.last().unwrap();
    assert_eq!(
        (w.after, w.result, w.waited_secs),
        (
            MANUAL_ROLLBACK,
            ROLLBACK_WAITING_PACKAGE_MANAGER_TIMEOUT,
            ROLLBACK_WAIT_SECS
        )
    );
    // Not used up: the id stays free and the daily limit uncounted.
    assert!(!x.used_ids.contains_key(&rec.approval_id));
    assert!(x.manual_rollbacks.is_empty());
    // A person tries again later, once it has finished.
    x.host.busy = false;
    let got = roll_back(&mut x, &k).unwrap();
    assert_eq!(got.state, State::RolledBack);
    assert_eq!(rollbacks(&x), 1);
    assert_eq!(x.manual_rollbacks.len(), 1);
}

/// What a fake `signers.d` gives when read.
type SignersRead = Result<(Vec<Signer>, String), &'static str>;

#[test]
fn a_removed_key_or_an_unreadable_signers_dir_refuses_the_rollback() {
    use std::cell::RefCell;
    use std::rc::Rc;
    let (k, other) = (Key::new(1), Key::new(2));
    let mut x = done(&k);
    let disk: Rc<RefCell<SignersRead>> = Rc::new(RefCell::new(Ok((
        vec![other.signer("k1.pub")],
        "h2".into(),
    ))));
    let d = disk.clone();
    x.set_signers_reread(Box::new(move || d.borrow().clone()));
    // The key that would sign is no longer in signers.d.
    assert_eq!(roll_back(&mut x, &k), Err(no("unknown_signer")));
    assert_eq!(x.state(ID), Some(State::Done));
    // signers.d unreadable: refused, whoever signs.
    *disk.borrow_mut() = Err("bad_mode");
    for key in [&k, &other] {
        assert_eq!(roll_back(&mut x, key), Err(no(SIGNERS_UNREADABLE)));
    }
    assert_eq!(x.state(ID), Some(State::Done));
    assert_eq!(rollbacks(&x), 0);
    // Readable again, the key back: accepted.
    *disk.borrow_mut() = Ok((vec![k.signer("k0.pub")], "h1".into()));
    roll_back(&mut x, &k).unwrap();
}

/// A manual rollback record kept by `show_rollback` is
/// dropped at a start with another restore backend, counted in the
/// change, and a signature over it is refused (`not_shown`). With the
/// same backend it is kept and works.
#[test]
fn a_backend_change_drops_the_kept_rollback_record() {
    let k = Key::new(1);
    for (to, kept) in [
        (RestoreBackend::Snapper, true),
        (RestoreBackend::None, false),
    ] {
        let mut x = done(&k);
        let shown = x.show_rollback(ID).unwrap();
        let sig = rb_sign(&k, shown.record.as_bytes());
        x.persist().unwrap();
        let mut cfg = x.cfg.clone();
        cfg.restore_backend = to;
        let mut y = Executor::restore(cfg, Fake::new(), &x.host.saved).unwrap();
        let e = y.plans.iter().find(|e| e.proc.plan_id == ID).unwrap();
        assert_eq!(e.issued_rollback.is_some(), kept, "{to:?}");
        assert_eq!(e.issued_rollback_at.is_some(), kept, "{to:?}");
        let change = y.restore_backend_change().cloned();
        if kept {
            assert_eq!(change, None);
            assert!(y.rollback_manual(ID, false, &sig).is_ok());
        } else {
            let c = change.unwrap();
            assert_eq!(c.dropped_count, 1);
            assert_eq!(c.dropped, std::slice::from_ref(&e.plan_hash));
            assert_eq!(c.invalidated_count, 0, "a procedure that ran stays");
            assert_eq!(y.state(ID), Some(State::Done));
            assert_eq!(y.rollback_manual(ID, false, &sig), Err(no("not_shown")));
            assert_eq!(rollbacks(&y), 0);
        }
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The count limits: applies and rollbacks in 24 hours, and the pause
//! after automatic rollbacks in a row. They stop new applies only.

use super::*;

/// A procedure valid for six days, so that a test can move the clock past
/// a whole window.
fn long_lived(id: &str, extra: Vec<Step>) -> Vec<u8> {
    let mut p = plan::parse(&procedure(id, extra)).unwrap();
    p.expires_at = "2026-11-27T03:00:00Z".into();
    plan::canonical(&p).unwrap()
}

/// [`long_lived`] for a package of its own, which the host is made to
/// hold, so that many of them wait at once.
fn long_lived_own(x: &mut Executor<Fake>, id: &str) -> Vec<u8> {
    let pkg = format!("pkg-{id}");
    with_packages(x, &[&pkg]);
    let mut p = plan::parse(&procedure_for(id, &pkg, vec![])).unwrap();
    p.expires_at = "2026-11-27T03:00:00Z".into();
    plan::canonical(&p).unwrap()
}

/// Submit and approve `id`, with the package back at the version the
/// procedure records (as a later plan finds it after a rollback).
fn approved(x: &mut Executor<Fake>, k: &Key, id: &str) {
    x.host.installed = Fake::new().installed;
    submit(x, &long_lived(id, vec![restart_nginx()])).unwrap();
    assert_eq!(approve1(x, id, k).unwrap(), State::Approved);
}

/// `id` approved and run to `done`.
fn apply_done(x: &mut Executor<Fake>, k: &Key, id: &str) {
    approved(x, k, id);
    assert_eq!(run_done(x).state, State::Done);
}

/// `id` approved and run; its unit step fails and it is rolled back
/// automatically (no reboot needed).
fn apply_failed(x: &mut Executor<Fake>, k: &Key, id: &str) -> Outcome {
    approved(x, k, id);
    x.host.fail_on = Some("unit");
    let out = x.run_next().unwrap();
    x.host.fail_on = None;
    out
}

fn rb_sign(k: &Key, msg: &[u8]) -> Vec<u8> {
    k.0.sign(pezate_approval::ROLLBACK_NAMESPACE, HashAlg::Sha512, msg)
        .unwrap()
        .to_pem(LineEnding::LF)
        .unwrap()
        .into_bytes()
}

/// A person's signed rollback of `id`.
fn roll_back_by_hand(x: &mut Executor<Fake>, k: &Key, id: &str) -> RolledBackByHand {
    let shown = x.show_rollback(id).unwrap();
    x.rollback_manual(id, false, &rb_sign(k, shown.record.as_bytes()))
        .unwrap()
}

fn rollbacks(x: &Executor<Fake>) -> usize {
    x.host
        .log
        .iter()
        .filter(|l| l.starts_with("rollback"))
        .count()
}

fn saved(x: &Executor<Fake>) -> serde_json::Value {
    serde_json::from_slice(&x.host.saved).unwrap()
}

/// `n` times, the clock now, as the records hold them.
fn times_now(x: &Executor<Fake>, n: usize) -> Vec<String> {
    vec![x.host.now.clone(); n]
}

#[test]
fn the_limits_are_the_fixed_values() {
    assert_eq!(MAX_APPLIES_PER_DAY, 5);
    assert_eq!(MAX_ROLLBACKS_PER_DAY, 3);
    assert_eq!(MAX_CONSECUTIVE_AUTO_ROLLBACKS, 2);
    assert_eq!(MAX_MANUAL_ROLLBACKS_PER_DAY, 3);
    assert_eq!(LimitKind::AppliesPerDay.code(), "applies_per_day");
    assert_eq!(LimitKind::RollbacksPerDay.code(), "rollbacks_per_day");
    assert_eq!(BUDGET_EXCEEDED, "budget_exceeded");
    assert_eq!(
        PauseReason::ConsecutiveAutoRollbacks.code(),
        "consecutive_auto_rollbacks"
    );
    for k in LimitKind::ALL {
        assert!(pezate_ipc::warning::ALL.contains(&k.warning()));
    }
}

#[test]
fn a_sixth_apply_in_24_hours_waits_still_approved() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    let first = x.host.now.clone();
    for i in 1..=MAX_APPLIES_PER_DAY {
        assert!(x.limits_reached().is_empty(), "{i}");
        apply_done(&mut x, &k, &format!("pp-{i}"));
    }
    assert_eq!(x.limit_count(LimitKind::AppliesPerDay), 5);
    assert_eq!(x.limits_reached(), [LimitKind::AppliesPerDay]);
    // Submissions and approvals are still taken.
    approved(&mut x, &k, "pp-6");
    let applies = x.host.log.iter().filter(|l| l.starts_with("apply")).count();
    assert!(x.run_next().is_none());
    assert_eq!(x.state("pp-6"), Some(State::Approved));
    assert_eq!(
        x.host.log.iter().filter(|l| l.starts_with("apply")).count(),
        applies
    );
    // Saved for the audit log, with when the window reopens: 24 hours
    // after the first apply.
    let reopen = pezate_ipc::utc::format(pezate_ipc::utc::parse(&first).unwrap() + 86_400);
    assert_eq!(x.limits_reopen_at().as_deref(), Some(reopen.as_str()));
    let s = saved(&x);
    assert_eq!(
        s["limit_hold"]["kinds"],
        serde_json::json!(["applies_per_day"])
    );
    assert_eq!(s["limit_hold"]["until"], reopen.as_str());
    assert_eq!(s["applies_started"].as_array().unwrap().len(), 5);
    assert!(x
        .warnings()
        .contains(&pezate_ipc::warning::BUDGET_EXCEEDED_APPLIES_PER_DAY));
    assert!(!x
        .warnings()
        .contains(&pezate_ipc::warning::BUDGET_EXCEEDED_ROLLBACKS_PER_DAY));
    // Not paused: the limit holds, the switch is untouched.
    assert!(!x.paused());
    // One second before the window reopens it still waits.
    x.host.now = pezate_ipc::utc::format(pezate_ipc::utc::parse(&reopen).unwrap() - 1);
    assert_eq!(x.limits_wait(), Some(1));
    assert!(x.run_next().is_none());
    // Exactly 24 hours after the first apply, that one has left.
    x.host.now.clone_from(&reopen);
    assert_eq!(x.limits_wait(), None);
    assert!(x.limits_reached().is_empty());
    assert_eq!(x.run_next().unwrap().state, State::Verifying);
    assert_eq!(saved(&x).get("limit_hold"), None);
}

#[test]
fn the_window_counts_by_the_executor_clock_and_errs_on_holding() {
    let now = pezate_ipc::utc::parse("2026-11-22T00:00:00Z").unwrap();
    let at = |d: i64| pezate_ipc::utc::format(now + d);
    // Just inside, just outside.
    assert_eq!(count_in_window(&[at(-86_399)], Some(now)), 1);
    assert_eq!(count_in_window(&[at(-86_400)], Some(now)), 0);
    // A time later than now (the clock was set back) counts, and so does
    // one that cannot be read; every one counts when now cannot be read.
    assert_eq!(count_in_window(&[at(3_600)], Some(now)), 1);
    assert_eq!(count_in_window(&["garbage".into()], Some(now)), 1);
    assert_eq!(count_in_window(&[at(-200_000), at(-90_000)], None), 2);
    // The window reopens when enough have left, the earliest first.
    let three = [at(-50_000), at(-10_000), at(-80_000)];
    assert_eq!(
        window_reopens(&three, 3, Some(now)),
        Some(now - 80_000 + 86_400)
    );
    assert_eq!(
        window_reopens(&three, 2, Some(now)),
        Some(now - 50_000 + 86_400)
    );
    assert_eq!(window_reopens(&three, 4, Some(now)), None);
    let future = [at(3_600), at(-10), at(-20)];
    assert_eq!(
        window_reopens(&future, 3, Some(now)),
        Some(now - 20 + 86_400)
    );
    // A time that cannot be read never leaves: the time cannot be told.
    let bad = [at(-10), "garbage".into(), at(-20)];
    assert_eq!(window_reopens(&bad, 3, Some(now)), None);
    assert_eq!(window_reopens(&three, 3, None), None);
    // Noting drops the readable times out of the window, keeps the rest,
    // and keeps at most MAX_LIMIT_RECORD.
    let mut t = vec![at(-90_000), "garbage".into(), at(-10)];
    note_time(&mut t, &at(0));
    assert_eq!(t, ["garbage".to_string(), at(-10), at(0)]);
    let mut t: Vec<String> = (0..MAX_LIMIT_RECORD as i64).map(|i| at(-i)).collect();
    note_time(&mut t, &at(1));
    assert_eq!(t.len(), MAX_LIMIT_RECORD);
    assert_eq!(t.last(), Some(&at(1)));
    assert_eq!(t.first(), Some(&at(-1)));
}

#[test]
fn a_clock_set_back_does_not_reopen_the_window() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.applies_started = times_now(&x, MAX_APPLIES_PER_DAY);
    approved(&mut x, &k, "pp-1");
    x.host.now = "2026-11-20T00:00:00Z".into();
    assert!(x.run_next().is_none());
    assert_eq!(x.state("pp-1"), Some(State::Approved));
    // A clock that cannot be read holds too.
    x.host.now = "not a time".into();
    assert_eq!(x.limits_reached(), [LimitKind::AppliesPerDay]);
    assert_eq!(x.limits_wait(), None);
}

#[test]
fn three_rollbacks_in_24_hours_stop_new_applies() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    // A person's rollback, an automatic one, a person's again: every path
    // counts in the one total.
    apply_done(&mut x, &k, "pp-1");
    roll_back_by_hand(&mut x, &k, "pp-1");
    assert_eq!(x.limit_count(LimitKind::RollbacksPerDay), 1);
    assert_eq!(apply_failed(&mut x, &k, "pp-2").state, State::RolledBack);
    assert_eq!(x.limit_count(LimitKind::RollbacksPerDay), 2);
    apply_done(&mut x, &k, "pp-3");
    roll_back_by_hand(&mut x, &k, "pp-3");
    assert_eq!(x.limit_count(LimitKind::RollbacksPerDay), 3);
    assert_eq!(rollbacks(&x), 3);
    assert_eq!(x.limits_reached(), [LimitKind::RollbacksPerDay]);
    // The next approved plan waits, still approved.
    approved(&mut x, &k, "pp-4");
    assert!(x.run_next().is_none());
    assert_eq!(x.state("pp-4"), Some(State::Approved));
    assert_eq!(
        saved(&x)["limit_hold"]["kinds"],
        serde_json::json!(["rollbacks_per_day"])
    );
    assert!(x
        .warnings()
        .contains(&pezate_ipc::warning::BUDGET_EXCEEDED_ROLLBACKS_PER_DAY));
    // Both limits together are listed in order.
    x.applies_started = times_now(&x, MAX_APPLIES_PER_DAY);
    assert_eq!(
        x.limits_reached(),
        [LimitKind::AppliesPerDay, LimitKind::RollbacksPerDay]
    );
    assert!(x.run_next().is_none());
    assert_eq!(
        saved(&x)["limit_hold"]["kinds"],
        serde_json::json!(["applies_per_day", "rollbacks_per_day"])
    );
}

#[test]
fn an_automatic_rollback_at_the_limit_still_goes_ahead() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(
        &mut x,
        &long_lived("pp-1", vec![restart_nginx(), unit_active()]),
    )
    .unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    assert_eq!(x.run_next().unwrap().state, State::Verifying);
    // The limits are reached while pp-1 waits for its second check.
    x.rollbacks_started = times_now(&x, MAX_ROLLBACKS_PER_DAY);
    x.applies_started = times_now(&x, MAX_APPLIES_PER_DAY);
    x.host.check_code = Some("unit_not_active");
    advance(&mut x, SECOND_CHECK);
    let out = x.run_next().unwrap();
    assert_eq!(out.state, State::RolledBack, "{:?}", out.reason);
    assert_eq!(x.host.log.last().unwrap(), "rollback snap-1");
    // Counted, past the limit.
    assert_eq!(x.limit_count(LimitKind::RollbacksPerDay), 4);
}

#[test]
fn a_plan_found_running_at_a_restart_rolls_back_at_the_limit() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    apply_done(&mut x, &k, "pp-1");
    // Saved as running, with both limits reached.
    let mut v = saved(&x);
    v["plans"][0]["state"] = "running".into();
    v["rollbacks_started"] = serde_json::json!(times_now(&x, MAX_ROLLBACKS_PER_DAY));
    v["applies_started"] = serde_json::json!(times_now(&x, MAX_APPLIES_PER_DAY));
    let bytes = serde_json::to_vec(&v).unwrap();
    let mut fresh = Fake::new();
    fresh.log.clear();
    fresh.now.clone_from(&x.host.now);
    let y = Executor::restore(x.cfg.clone(), fresh, &bytes).unwrap();
    assert_eq!(y.state("pp-1"), Some(State::RolledBack));
    assert_eq!(y.host.log, ["waited free", "rollback snap-1"]);
    assert_eq!(y.limit_count(LimitKind::RollbacksPerDay), 4);
    assert_eq!(y.auto_rollback_streak(), 1);
}

#[test]
fn a_manual_rollback_at_the_total_limit_still_goes_ahead() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    apply_done(&mut x, &k, "pp-1");
    x.rollbacks_started = times_now(&x, MAX_ROLLBACKS_PER_DAY);
    let got = roll_back_by_hand(&mut x, &k, "pp-1");
    assert_eq!(got.state, State::RolledBack);
    assert_eq!(x.limit_count(LimitKind::RollbacksPerDay), 4);
    // Only its own limit binds a person's rollback.
    assert_eq!(x.manual_rollbacks.len(), 1);
}

#[test]
fn a_rollback_never_started_is_not_counted() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    approved(&mut x, &k, "pp-1");
    x.host.fail_on = Some("unit");
    // Free before the run, at work from the apply on.
    x.host.on_apply = Some(|f| f.busy = true);
    let out = x.run_next().unwrap();
    assert_eq!(
        out.reason,
        Some(ROLLBACK_WAITING_PACKAGE_MANAGER_TIMEOUT),
        "{out:?}"
    );
    assert_eq!(x.limit_count(LimitKind::RollbacksPerDay), 0);
    assert_eq!(x.auto_rollback_streak(), 0);
    // The apply itself counted.
    assert_eq!(x.limit_count(LimitKind::AppliesPerDay), 1);
    // A state that cannot be saved as rolling back starts nothing and
    // counts nothing either.
    let mut x = exec(SecondSigner::Same, &[&k]);
    approved(&mut x, &k, "pp-1");
    x.host.fail_on = Some("unit");
    // Persists during run: running, step 0, step 1, step 2, then
    // rolling_back.
    x.host.crash_after_persists = Some(4);
    let out = x.run_next().unwrap();
    assert_eq!(out.reason, Some(ROLLBACK_NOT_RECORDED), "{out:?}");
    assert_eq!(x.limit_count(LimitKind::RollbacksPerDay), 0);
    assert_eq!(x.auto_rollback_streak(), 0);
    assert_eq!(x.pause_reason(), None);
}

#[test]
fn two_automatic_rollbacks_in_a_row_pause_until_resume() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    assert_eq!(apply_failed(&mut x, &k, "pp-1").state, State::RolledBack);
    assert_eq!(x.auto_rollback_streak(), 1);
    assert!(!x.paused());
    // The second one still rolls back, then the executor pauses.
    assert_eq!(apply_failed(&mut x, &k, "pp-2").state, State::RolledBack);
    assert_eq!(rollbacks(&x), 2);
    assert!(x.paused());
    assert_eq!(
        x.pause_reason(),
        Some(PauseReason::ConsecutiveAutoRollbacks)
    );
    assert!(x
        .warnings()
        .contains(&pezate_ipc::warning::CONSECUTIVE_AUTO_ROLLBACKS));
    let s = saved(&x);
    assert_eq!(s["pause_reason"], "consecutive_auto_rollbacks");
    assert_eq!(s["auto_rollback_streak"], 2);
    assert_eq!(s["paused"], true);
    // Nothing new starts.
    approved(&mut x, &k, "pp-3");
    assert!(x.run_next().is_none());
    assert_eq!(x.state("pp-3"), Some(State::Approved));
    // Neither a restart nor the time clears it.
    let mut y = Executor::restore(x.cfg.clone(), Fake::new(), &x.host.saved).unwrap();
    y.host.now = "2026-11-23T05:00:00Z".into();
    assert!(y.paused());
    assert_eq!(
        y.pause_reason(),
        Some(PauseReason::ConsecutiveAutoRollbacks)
    );
    assert!(y.limits_reached().is_empty());
    assert!(y.run_next().is_none());
    // A person's pause and resume: pause keeps the reason, resume clears
    // it and the run.
    y.pause().unwrap();
    assert_eq!(
        y.pause_reason(),
        Some(PauseReason::ConsecutiveAutoRollbacks)
    );
    y.resume().unwrap();
    assert!(!y.paused());
    assert_eq!(y.pause_reason(), None);
    assert_eq!(y.auto_rollback_streak(), 0);
    assert!(!y
        .warnings()
        .contains(&pezate_ipc::warning::CONSECUTIVE_AUTO_ROLLBACKS));
    let s: serde_json::Value = serde_json::from_slice(&y.host.saved).unwrap();
    assert_eq!(s.get("pause_reason"), None);
    assert_eq!(s.get("auto_rollback_streak"), None);
    y.host.installed = Fake::new().installed;
    assert_eq!(y.run_next().unwrap().state, State::Verifying);
}

#[test]
fn the_pause_waits_for_the_reboot_of_the_second_rollback() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    assert_eq!(apply_failed(&mut x, &k, "pp-1").state, State::RolledBack);
    x.host.rollback_result = Some(Rollback::NeedsReboot);
    x.host.position = position(Some("43"), Some("41"));
    assert_eq!(
        apply_failed(&mut x, &k, "pp-2").state,
        State::AwaitingReboot
    );
    assert_eq!(
        x.pause_reason(),
        Some(PauseReason::ConsecutiveAutoRollbacks)
    );
    // The host holds first: resume is refused and clears nothing.
    assert_eq!(x.resume(), Err(no(HOST_BLOCKED)));
    assert_eq!(
        x.pause_reason(),
        Some(PauseReason::ConsecutiveAutoRollbacks)
    );
    assert_eq!(x.auto_rollback_streak(), 2);
}

#[test]
fn a_plan_done_between_automatic_rollbacks_ends_the_run() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    assert_eq!(apply_failed(&mut x, &k, "pp-1").state, State::RolledBack);
    apply_done(&mut x, &k, "pp-2");
    assert_eq!(x.auto_rollback_streak(), 0);
    // A person's rollback is not automatic: it does not add to the run.
    roll_back_by_hand(&mut x, &k, "pp-2");
    assert_eq!(x.auto_rollback_streak(), 0);
    assert_eq!(apply_failed(&mut x, &k, "pp-3").state, State::RolledBack);
    assert_eq!(x.auto_rollback_streak(), 1);
    assert!(!x.paused());
    assert_eq!(x.pause_reason(), None);
    // Three rollbacks now: the total holds the next one instead.
    assert_eq!(x.limits_reached(), [LimitKind::RollbacksPerDay]);
}

#[test]
fn the_counts_are_kept_across_a_rollback_and_a_restart() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    assert_eq!(apply_failed(&mut x, &k, "pp-1").state, State::RolledBack);
    // The rollback switched the root; the state, outside it, keeps the
    // counts it saved.
    let s = saved(&x);
    assert_eq!(s["applies_started"].as_array().unwrap().len(), 1);
    assert_eq!(s["rollbacks_started"].as_array().unwrap().len(), 1);
    assert_eq!(s["auto_rollback_streak"], 1);
    let bytes = x.save_bytes().unwrap();
    let y = Executor::restore(x.cfg.clone(), Fake::new(), &bytes).unwrap();
    assert_eq!(y.applies_started, x.applies_started);
    assert_eq!(y.rollbacks_started, x.rollbacks_started);
    assert_eq!(y.auto_rollback_streak(), 1);
    assert_eq!(y.pause_reason(), None);
    // Written back the same.
    assert_eq!(y.save_bytes().unwrap(), bytes);
}

#[test]
fn a_state_without_the_counts_loads_with_nothing_counted() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    approved(&mut x, &k, "pp-1");
    let mut v = saved(&x);
    let m = v.as_object_mut().unwrap();
    for f in [
        "applies_started",
        "rollbacks_started",
        "auto_rollback_streak",
        "pause_reason",
        "limit_hold",
    ] {
        assert!(m.remove(f).is_none(), "{f} written while empty");
    }
    let bytes = serde_json::to_vec(&v).unwrap();
    let y = Executor::restore(x.cfg.clone(), Fake::new(), &bytes).unwrap();
    assert!(y.limits_reached().is_empty());
    assert_eq!(y.auto_rollback_streak(), 0);
    assert_eq!(y.pause_reason(), None);
}

#[test]
fn a_bad_or_unpaired_pause_reason_in_the_state() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    approved(&mut x, &k, "pp-1");
    let mut v = saved(&x);
    // An unknown reason or limit is refused, never dropped.
    v["pause_reason"] = "something_else".into();
    let bytes = serde_json::to_vec(&v).unwrap();
    assert!(Executor::restore(x.cfg.clone(), Fake::new(), &bytes).is_err());
    let mut w = saved(&x);
    w["limit_hold"] = serde_json::json!({"kinds": ["per_hour"]});
    let bytes = serde_json::to_vec(&w).unwrap();
    assert!(Executor::restore(x.cfg.clone(), Fake::new(), &bytes).is_err());
    // A reason without the switch still pauses.
    v["pause_reason"] = "consecutive_auto_rollbacks".into();
    v["paused"] = false.into();
    let bytes = serde_json::to_vec(&v).unwrap();
    let mut y = Executor::restore(x.cfg.clone(), Fake::new(), &bytes).unwrap();
    assert!(y.paused());
    assert!(y.run_next().is_none());
}

#[test]
fn sixteen_wait_and_the_seventeenth_is_refused() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.cfg.max_pending = 16;
    for i in 1..=16 {
        let bytes = long_lived_own(&mut x, &format!("pp-{i}"));
        x.submit(&bytes).unwrap();
    }
    let bytes = long_lived_own(&mut x, "pp-17");
    assert_eq!(x.submit(&bytes), Err(no("too_many_pending")));
    assert_eq!(x.state("pp-1"), Some(State::Pending));
    assert_eq!(x.state("pp-17"), None);
}

/// Three rollbacks noted at `t`, and `pp-1` approved.
fn rollbacks_noted_at(t: &str) -> (Key, Executor<Fake>) {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    approved(&mut x, &k, "pp-1");
    x.rollbacks_started = vec![t.to_string(); MAX_ROLLBACKS_PER_DAY];
    (k, x)
}

#[test]
fn a_future_time_is_rewritten_as_now_and_leaves_24_hours_later() {
    // Noted while the clock ran an hour ahead.
    let (_, mut x) = rollbacks_noted_at("2026-11-21T05:00:00Z");
    let now = x.host.now.clone();
    assert!(x.run_next().is_none());
    assert_eq!(
        x.rollbacks_started,
        vec![now.clone(); MAX_ROLLBACKS_PER_DAY]
    );
    assert_eq!(
        saved(&x)["rollbacks_started"],
        serde_json::json!(vec![now.clone(); MAX_ROLLBACKS_PER_DAY])
    );
    assert_eq!(x.state("pp-1"), Some(State::Approved));
    // One second short of 24 hours after the rewrite it still holds.
    advance(&mut x, 86_399);
    assert!(x.run_next().is_none());
    advance(&mut x, 1);
    assert!(x.limits_reached().is_empty());
    assert_eq!(x.run_next().unwrap().state, State::Verifying);
}

#[test]
fn the_far_future_of_a_broken_clock_is_rewritten_once_the_clock_reads() {
    let far = "9999-12-31T23:59:59Z";
    let (_, mut x) = rollbacks_noted_at(far);
    let good = x.host.now.clone();
    // While the clock still answers the far future, it cannot be read:
    // nothing is rewritten and everything counts.
    x.host.now = far.into();
    assert!(x.run_next().is_none());
    assert_eq!(
        x.rollbacks_started,
        vec![far.to_string(); MAX_ROLLBACKS_PER_DAY]
    );
    assert_eq!(x.limits_reached(), [LimitKind::RollbacksPerDay]);
    // A real time noted before is not dropped while the clock is broken.
    let mut t = vec![good.clone()];
    note_time(&mut t, far);
    assert_eq!(t, [good.clone(), far.to_string()]);
    // Once the clock reads again, they become now and age out from it.
    x.host.now.clone_from(&good);
    assert!(x.run_next().is_none());
    assert_eq!(
        x.rollbacks_started,
        vec![good.clone(); MAX_ROLLBACKS_PER_DAY]
    );
    advance(&mut x, 86_400);
    assert_eq!(x.run_next().unwrap().state, State::Verifying);
    // The same at a start, and for the manual rollbacks' times.
    let mut v = saved(&x);
    v["manual_rollbacks"] = serde_json::json!([far]);
    v["applies_started"] = serde_json::json!([far]);
    let bytes = serde_json::to_vec(&v).unwrap();
    let mut fresh = Fake::new();
    fresh.now.clone_from(&x.host.now);
    let y = Executor::restore(x.cfg.clone(), fresh, &bytes).unwrap();
    assert_eq!(y.manual_rollbacks, [x.host.now.clone()]);
    assert_eq!(y.applies_started, [x.host.now.clone()]);
}

#[test]
fn a_manual_rollback_not_saved_puts_its_count_back() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    apply_done(&mut x, &k, "pp-1");
    let shown = x.show_rollback("pp-1").unwrap();
    x.host.crash_after_persists = Some(0);
    assert_eq!(
        x.rollback_manual("pp-1", false, &rb_sign(&k, shown.record.as_bytes())),
        Err(no("persist_failed"))
    );
    assert_eq!(x.state("pp-1"), Some(State::Done));
    assert_eq!(rollbacks(&x), 0);
    assert!(x.rollbacks_started.is_empty());
    assert_eq!(x.auto_rollback_streak(), 0);
    assert!(!x.paused());
}

#[test]
fn a_state_with_more_than_sixteen_pending_loads_and_refuses_new_ones() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    for i in 1..=17 {
        let bytes = long_lived_own(&mut x, &format!("pp-{i}"));
        x.submit(&bytes).unwrap();
    }
    let bytes = x.save_bytes().unwrap();
    let mut cfg = x.cfg.clone();
    cfg.max_pending = 16;
    let mut y = Executor::restore(cfg, Fake::new(), &bytes).unwrap();
    for i in 1..=17 {
        assert_eq!(y.state(&format!("pp-{i}")), Some(State::Pending), "{i}");
    }
    let bytes = long_lived_own(&mut y, "pp-18");
    assert_eq!(y.submit(&bytes), Err(no("too_many_pending")));
    assert_eq!(y.state("pp-18"), None);
}

#[test]
fn a_rollback_goes_ahead_with_the_records_full() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(
        &mut x,
        &long_lived("pp-1", vec![restart_nginx(), unit_active()]),
    )
    .unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    assert_eq!(x.run_next().unwrap().state, State::Verifying);
    x.rollbacks_started = times_now(&x, MAX_LIMIT_RECORD);
    x.applies_started = times_now(&x, MAX_LIMIT_RECORD);
    x.host.check_code = Some("unit_not_active");
    advance(&mut x, SECOND_CHECK);
    let out = x.run_next().unwrap();
    assert_eq!(out.state, State::RolledBack, "{:?}", out.reason);
    assert_eq!(x.host.log.last().unwrap(), "rollback snap-1");
    assert_eq!(x.rollbacks_started.len(), MAX_LIMIT_RECORD);
    assert_eq!(x.rollbacks_started.last(), Some(&x.host.now));
}

#[test]
fn a_person_s_pause_does_not_stop_the_rollback_found_at_a_restart() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    apply_done(&mut x, &k, "pp-1");
    let mut v = saved(&x);
    v["plans"][0]["state"] = "running".into();
    v["paused"] = true.into();
    let bytes = serde_json::to_vec(&v).unwrap();
    let mut fresh = Fake::new();
    fresh.log.clear();
    fresh.now.clone_from(&x.host.now);
    let y = Executor::restore(x.cfg.clone(), fresh, &bytes).unwrap();
    assert_eq!(y.state("pp-1"), Some(State::RolledBack));
    assert_eq!(y.host.log, ["waited free", "rollback snap-1"]);
    assert!(y.paused());
    assert_eq!(y.pause_reason(), None);
}

/// A saved state as an older version wrote it: manual rollbacks recorded,
/// no record of the rollbacks started.
fn state_before_the_total(x: &Executor<Fake>, manual: Vec<String>) -> Vec<u8> {
    let mut v = saved(x);
    let m = v.as_object_mut().unwrap();
    m.remove("rollbacks_started");
    m.insert("manual_rollbacks".into(), serde_json::json!(manual));
    serde_json::to_vec(&v).unwrap()
}

#[test]
fn an_upgrade_seeds_the_rollbacks_started_from_the_manual_ones() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    approved(&mut x, &k, "pp-1");
    let now = x.host.now.clone();
    let bytes = state_before_the_total(&x, times_now(&x, MAX_ROLLBACKS_PER_DAY));
    let mut fresh = Fake::new();
    fresh.now.clone_from(&now);
    let mut y = Executor::restore(x.cfg.clone(), fresh, &bytes).unwrap();
    // The budget is not reset by the upgrade: the total is reached and
    // the approved procedure waits, still approved.
    assert_eq!(y.rollbacks_started, times_now(&x, MAX_ROLLBACKS_PER_DAY));
    assert_eq!(y.limits_reached(), [LimitKind::RollbacksPerDay]);
    assert!(y.run_next().is_none());
    assert_eq!(y.state("pp-1"), Some(State::Approved));
    // Saved with the seeded record, and read back the same.
    let s: serde_json::Value = serde_json::from_slice(&y.host.saved).unwrap();
    assert_eq!(s["rollbacks_started"].as_array().unwrap().len(), 3);
    let again = y.save_bytes().unwrap();
    let z = Executor::restore(x.cfg.clone(), Fake::new(), &again).unwrap();
    assert_eq!(z.rollbacks_started, y.rollbacks_started);
    // Times out of the window are seeded too, and leave it as ever.
    let old = "2026-11-01T00:00:00Z".to_string();
    let bytes = state_before_the_total(&x, vec![old.clone()]);
    let y = Executor::restore(x.cfg.clone(), Fake::new(), &bytes).unwrap();
    assert_eq!(y.rollbacks_started, [old]);
    assert!(y.limits_reached().is_empty());
}

#[test]
fn a_record_of_rollbacks_started_is_never_reseeded() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    approved(&mut x, &k, "pp-1");
    let mut v = saved(&x);
    v["manual_rollbacks"] = serde_json::json!(times_now(&x, 2));
    v["rollbacks_started"] = serde_json::json!(times_now(&x, 1));
    let bytes = serde_json::to_vec(&v).unwrap();
    let y = Executor::restore(x.cfg.clone(), Fake::new(), &bytes).unwrap();
    assert_eq!(y.rollbacks_started, times_now(&x, 1));
    // Nothing to seed from: still empty.
    let bytes = state_before_the_total(&x, Vec::new());
    let y = Executor::restore(x.cfg.clone(), Fake::new(), &bytes).unwrap();
    assert!(y.rollbacks_started.is_empty());
}

#[test]
fn the_seed_keeps_at_most_the_record_s_size_newest_last() {
    let many: Vec<String> = (0..MAX_LIMIT_RECORD + 3)
        .map(|i| pezate_ipc::utc::format(1_700_000_000 + i as i64))
        .collect();
    let got = seed_rollbacks_started(Vec::new(), &many);
    assert_eq!(got.len(), MAX_LIMIT_RECORD);
    assert_eq!(got.last(), many.last());
    assert_eq!(got.first(), many.get(3));
}

#[test]
fn a_time_of_the_limits_that_cannot_be_read_refuses_the_state() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    apply_done(&mut x, &k, "pp-1");
    for field in ["applies_started", "rollbacks_started", "manual_rollbacks"] {
        for bad in ["garbage", "", "2026-11-22T00:00:00", "2026-02-30T00:00:00Z"] {
            let mut v = saved(&x);
            v[field] = serde_json::json!([x.host.now.clone(), bad]);
            let bytes = serde_json::to_vec(&v).unwrap();
            let mut fresh = Fake::new();
            fresh.log.clear();
            assert_eq!(
                Executor::restore(x.cfg.clone(), fresh, &bytes).err(),
                Some(no("bad_state")),
                "{field}: {bad:?}"
            );
        }
    }
    // Checked first, before the other checks of the state: a state also
    // broken otherwise (here a plan id twice) is refused for the time, and
    // a plan found running is never rolled back from such a state.
    let mut v = saved(&x);
    let twin = v["plans"][0].clone();
    v["plans"].as_array_mut().unwrap().push(twin);
    v["plans"][0]["state"] = "running".into();
    v["applies_started"] = serde_json::json!(["not a time"]);
    let bytes = serde_json::to_vec(&v).unwrap();
    assert_eq!(
        Executor::restore(x.cfg.clone(), Fake::new(), &bytes).err(),
        Some(no("bad_state"))
    );
    // The far future of a broken clock is a time: it loads.
    let mut v = saved(&x);
    v["applies_started"] = serde_json::json!(["9999-12-31T23:59:59Z"]);
    let bytes = serde_json::to_vec(&v).unwrap();
    assert!(Executor::restore(x.cfg.clone(), Fake::new(), &bytes).is_ok());
}

#[test]
fn while_paused_the_limits_are_still_counted_and_held() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    approved(&mut x, &k, "pp-1");
    x.pause().unwrap();
    x.applies_started = times_now(&x, MAX_APPLIES_PER_DAY);
    // Paused: nothing starts, and the hold is saved (budget_exceeded).
    assert!(x.run_next().is_none());
    assert_eq!(x.state("pp-1"), Some(State::Approved));
    let s = saved(&x);
    assert_eq!(
        s["limit_hold"]["kinds"],
        serde_json::json!(["applies_per_day"])
    );
    assert!(x.warnings().contains(&LimitKind::AppliesPerDay.warning()));
    // A resume resets no count: the hold already logged still holds.
    x.resume().unwrap();
    assert!(x.run_next().is_none());
    assert_eq!(x.state("pp-1"), Some(State::Approved));
    assert_eq!(x.limits_reached(), [LimitKind::AppliesPerDay]);
    // A rollback that starts while paused is counted too.
    let before = x.limit_count(LimitKind::RollbacksPerDay);
    x.pause().unwrap();
    x.note_rollback_start(true);
    assert_eq!(x.limit_count(LimitKind::RollbacksPerDay), before + 1);
}

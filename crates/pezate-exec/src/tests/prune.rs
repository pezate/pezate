// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Ended procedures leave the saved state: after their time, past their
//! number, never while something still reads them.

use super::*;

/// A procedure made a minute ago by the executor's clock, valid for six
/// days, so that a test can move the clock on and still submit. It is
/// for a package of its own, which the host is made to hold: a newer
/// procedure for the package of one that waits would replace it.
fn fresh(x: &mut Executor<Fake>, id: &str) -> Vec<u8> {
    let pkg = format!("pkg-{id}");
    with_packages(x, &[&pkg]);
    let now = pezate_ipc::utc::parse(&x.host.now).unwrap();
    let mut p = plan::parse(&procedure_for(id, &pkg, vec![restart_nginx()])).unwrap();
    p.created_at = pezate_ipc::utc::format(now - 60);
    p.expires_at = pezate_ipc::utc::format(now + 6 * DAY_SECS);
    plan::canonical(&p).unwrap()
}

/// Submit [`fresh`] `id` and give the auditor's answer.
fn submit_fresh(x: &mut Executor<Fake>, id: &str) -> Result<(), Refused> {
    let bytes = fresh(x, id);
    submit(x, &bytes)
}

/// Submit `id` and reject it.
fn rejected(x: &mut Executor<Fake>, id: &str) {
    submit_fresh(x, id).unwrap();
    x.reject(id).unwrap();
}

/// Submit and approve `id`, with the package back at the version the
/// procedure records.
fn approved(x: &mut Executor<Fake>, k: &Key, id: &str) {
    x.host.installed = Fake::new().installed;
    submit_fresh(x, id).unwrap();
    assert_eq!(approve1(x, id, k).unwrap(), State::Approved);
}

/// `id` approved and run to `done`.
fn apply_done(x: &mut Executor<Fake>, k: &Key, id: &str) {
    approved(x, k, id);
    assert_eq!(run_done(x).state, State::Done);
}

/// `id` approved and run; its unit step fails and it is rolled back
/// automatically.
fn apply_rolled_back(x: &mut Executor<Fake>, k: &Key, id: &str) {
    approved(x, k, id);
    x.host.fail_on = Some("unit");
    assert_eq!(x.run_next().unwrap().state, State::RolledBack);
    x.host.fail_on = None;
}

fn ids(x: &Executor<Fake>) -> Vec<String> {
    x.plans.iter().map(|e| e.proc.plan_id.clone()).collect()
}

fn saved(x: &Executor<Fake>) -> serde_json::Value {
    serde_json::from_slice(&x.host.saved).unwrap()
}

/// A start from the state `x` saved last, with its clock.
fn restarted(x: &Executor<Fake>) -> Executor<Fake> {
    let mut fresh = Fake::new();
    fresh.now.clone_from(&x.host.now);
    // The host's ids go on, as random ones would not repeat.
    fresh.ids = x.host.ids;
    Executor::restore(x.cfg.clone(), fresh, &x.host.saved).unwrap()
}

fn rb_sign(k: &Key, msg: &[u8]) -> Vec<u8> {
    k.0.sign(pezate_approval::ROLLBACK_NAMESPACE, HashAlg::Sha512, msg)
        .unwrap()
        .to_pem(LineEnding::LF)
        .unwrap()
        .into_bytes()
}

#[test]
fn the_rule_is_the_fixed_values() {
    assert_eq!(KEEP_ENDED_SECS, 7 * 86_400);
    assert_eq!(MAX_ENDED_KEPT, 64);
    for s in [
        State::Done,
        State::Rejected,
        State::Expired,
        State::Invalid,
        State::RolledBack,
    ] {
        assert!(crate::prune::ended(s), "{s:?}");
    }
    for s in [
        State::Pending,
        State::AwaitingSecond,
        State::Approved,
        State::Running,
        State::Verifying,
        State::RollingBack,
        State::AwaitingReboot,
        State::NeedsAttention,
    ] {
        assert!(!crate::prune::ended(s), "{s:?}");
    }
}

/// An ended procedure is saved with the time it ended, leaves at the
/// first acceptance once that is 7 days ago, and not a second earlier. A
/// waiting procedure is saved as before, without the time.
#[test]
fn an_ended_procedure_leaves_after_seven_days() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    let ended_at = x.host.now.clone();
    rejected(&mut x, "pp-old");
    assert_eq!(saved(&x)["plans"][0]["ended_at"], ended_at.as_str());
    advance(&mut x, (KEEP_ENDED_SECS - 1) as u64);
    submit_fresh(&mut x, "pp-2").unwrap();
    assert_eq!(ids(&x), ["pp-old", "pp-2"]);
    let s = saved(&x);
    assert_eq!(s["plans"][1].get("ended_at"), None);
    assert_eq!(s.get("pruned_applied"), None);
    advance(&mut x, 1);
    submit_fresh(&mut x, "pp-3").unwrap();
    assert_eq!(ids(&x), ["pp-2", "pp-3"]);
    assert_eq!(saved(&x)["plans"][0]["proc"]["plan_id"], "pp-2");
    // A rejected procedure never ran: nothing is left for the order check.
    assert_eq!(x.pruned_applied, None);
}

/// Past [`MAX_ENDED_KEPT`] ended procedures, the oldest leave first.
#[test]
fn at_most_the_fixed_number_of_ended_procedures_stay() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    for i in 0..70 {
        rejected(&mut x, &format!("pp-{i:02}"));
        advance(&mut x, 1);
    }
    submit_fresh(&mut x, "pp-last").unwrap();
    let want: Vec<String> = (6..70)
        .map(|i| format!("pp-{i:02}"))
        .chain(["pp-last".to_string()])
        .collect();
    assert_eq!(ids(&x), want);
    assert_eq!(x.state("pp-05"), None);
    assert_eq!(x.state("pp-last"), Some(State::Pending));
}

/// No state but an ended one ever leaves, however old and however many.
#[test]
fn a_procedure_that_has_not_ended_never_leaves() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.cfg.max_pending = 1000;
    let waiting = [
        State::Pending,
        State::AwaitingSecond,
        State::Approved,
        State::Running,
        State::Verifying,
        State::RollingBack,
        State::AwaitingReboot,
        State::NeedsAttention,
    ];
    for i in 0..80 {
        submit_fresh(&mut x, &format!("pp-w{i:02}")).unwrap();
    }
    for i in 0..80 {
        submit_fresh(&mut x, &format!("pp-e{i:02}")).unwrap();
    }
    for (i, e) in x.plans.iter_mut().enumerate() {
        e.state = if i < 80 {
            waiting[i % waiting.len()]
        } else {
            State::Rejected
        };
        // Even a time that says long ago.
        e.ended_at = Some("2026-01-01T00:00:00Z".into());
    }
    // Saved so: only what a save holds ended may leave.
    x.persist().unwrap();
    advance(&mut x, 30 * DAY_SECS as u64);
    x.prune_ended();
    let left = ids(&x);
    for i in 0..80 {
        assert!(left.contains(&format!("pp-w{i:02}")), "pp-w{i:02}");
    }
    assert_eq!(left.len(), 80, "every ended one was older than 7 days");
    // Not ended: no time is kept for them.
    assert!(x.plans.iter().all(|e| e.ended_at.is_none()));
}

/// A `done` procedure a person may still roll back stays, however old and
/// however many others ended after it; once a newer one was applied it may
/// leave, and the newer one stays.
#[test]
fn a_done_procedure_that_may_be_rolled_back_stays() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    apply_done(&mut x, &k, "pp-a");
    for i in 0..70 {
        rejected(&mut x, &format!("pp-{i:02}"));
    }
    advance(&mut x, 30 * DAY_SECS as u64);
    submit_fresh(&mut x, "pp-x").unwrap();
    assert_eq!(ids(&x), ["pp-a", "pp-x"]);
    assert!(x.show_rollback("pp-a").is_ok());
    x.reject("pp-x").unwrap();
    apply_done(&mut x, &k, "pp-b");
    advance(&mut x, KEEP_ENDED_SECS as u64);
    submit_fresh(&mut x, "pp-y").unwrap();
    assert_eq!(ids(&x), ["pp-b", "pp-y"]);
    assert!(x.show_rollback("pp-b").is_ok());
    // pp-a ran: its apply number is kept for the order check.
    assert!(x.pruned_applied.is_some());
}

/// The order check of a manual rollback answers as before when a newer
/// procedure that counts left the state: pp-a stays refused with
/// [`NEWER_PLAN_APPLIED`], although only pp-c (rolled back, which does not
/// count) is left after it. pp-b ran and ended `invalid` (as a run that
/// stopped before changing anything ends), so no rollback keeps it.
#[test]
fn a_newer_apply_that_left_still_counts() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    apply_done(&mut x, &k, "pp-a");
    apply_done(&mut x, &k, "pp-b");
    apply_rolled_back(&mut x, &k, "pp-c");
    // pp-b ended long ago, pp-a just now (as after a restart that noted
    // it): only pp-b is old enough to leave.
    x.plans[1].state = State::Invalid;
    let old = "2026-11-01T00:00:00Z".to_string();
    x.plans[1].ended_at = Some(old);
    x.plans[0].ended_at = Some(x.host.now.clone());
    x.persist().unwrap();
    x.prune_ended();
    assert_eq!(ids(&x), ["pp-a", "pp-c"]);
    assert_eq!(
        x.show_rollback("pp-a").unwrap_err().code,
        NEWER_PLAN_APPLIED
    );
    // Without the record pp-b left, the check would wrongly allow it.
    let kept = x.pruned_applied.take();
    assert!(!x.newer_plan_applied("pp-a"));
    x.pruned_applied = kept;
    // Saved and read back at a start.
    x.persist().unwrap();
    assert_eq!(saved(&x)["pruned_applied"], serde_json::json!(kept));
    let mut y = restarted(&x);
    assert_eq!(y.pruned_applied, kept);
    assert_eq!(
        y.show_rollback("pp-a").unwrap_err().code,
        NEWER_PLAN_APPLIED
    );
}

/// The count limits keep their own times: procedures leaving the state do
/// not change them, before or after a start.
#[test]
fn the_daily_limits_count_across_pruning() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    apply_done(&mut x, &k, "pp-1");
    apply_done(&mut x, &k, "pp-2");
    apply_rolled_back(&mut x, &k, "pp-3");
    apply_done(&mut x, &k, "pp-4");
    for i in 0..70 {
        rejected(&mut x, &format!("pp-r{i:02}"));
    }
    submit_fresh(&mut x, "pp-x").unwrap();
    x.reject("pp-x").unwrap();
    for id in ["pp-1", "pp-2", "pp-3"] {
        assert_eq!(x.state(id), None, "{id} left by number");
    }
    assert_eq!(x.state("pp-4"), Some(State::Done));
    assert_eq!(x.limit_count(LimitKind::AppliesPerDay), 4);
    assert_eq!(x.limit_count(LimitKind::RollbacksPerDay), 1);
    assert_eq!(x.auto_rollback_streak(), 0, "pp-4 ended done");
    let mut y = restarted(&x);
    assert_eq!(y.limit_count(LimitKind::AppliesPerDay), 4);
    assert_eq!(y.limit_count(LimitKind::RollbacksPerDay), 1);
    // The fifth apply of the day runs, the sixth waits.
    apply_done(&mut y, &k, "pp-5");
    approved(&mut y, &k, "pp-6");
    assert_eq!(y.limits_reached(), [LimitKind::AppliesPerDay]);
    assert!(y.run_next().is_none());
    assert_eq!(y.state("pp-6"), Some(State::Approved));
}

/// A start reads a pruned state, and prunes too: a state saved before the
/// end time was recorded gets it at that start, and its ended procedures
/// leave 7 days later.
#[test]
fn a_start_reads_and_prunes() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    rejected(&mut x, "pp-1");
    submit_fresh(&mut x, "pp-2").unwrap();
    // As saved before the end time was recorded.
    let mut v = saved(&x);
    v["plans"][0].as_object_mut().unwrap().remove("ended_at");
    x.host.saved = serde_json::to_vec(&v).unwrap();
    advance(&mut x, 30 * DAY_SECS as u64);
    let y = restarted(&x);
    assert_eq!(ids(&y), ["pp-1", "pp-2"]);
    assert_eq!(saved(&y)["plans"][0]["ended_at"], y.host.now.as_str());
    let mut y = y;
    advance(&mut y, KEEP_ENDED_SECS as u64);
    let z = restarted(&y);
    assert_eq!(ids(&z), ["pp-2"]);
    assert_eq!(z.state("pp-2"), Some(State::Pending));
    // And the pruned state starts again as it is.
    let w = restarted(&z);
    assert_eq!(ids(&w), ["pp-2"]);
}

/// The newest rolled-back procedure behind each warning stays, so
/// `status` warns as before; an older one with the same warning leaves.
#[test]
fn the_newest_rolled_back_procedure_behind_a_warning_stays() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    for id in ["pp-1", "pp-2"] {
        submit_fresh(&mut x, id).unwrap();
        x.reject(id).unwrap();
    }
    for e in &mut x.plans {
        e.state = State::RolledBack;
        e.units_not_running = vec!["nginx.service".into()];
        e.ended_at = Some("2026-01-01T00:00:00Z".into());
    }
    assert!(x
        .warnings()
        .contains(&pezate_ipc::warning::UNITS_NOT_RUNNING_AFTER_ROLLBACK));
    x.persist().unwrap();
    x.prune_ended();
    assert_eq!(ids(&x), ["pp-2"]);
    assert!(x
        .warnings()
        .contains(&pezate_ipc::warning::UNITS_NOT_RUNNING_AFTER_ROLLBACK));
}

/// A removed procedure's id may come again, even with the same bytes: it
/// starts over as `pending`, and a signature made for the one removed is
/// never accepted for it.
#[test]
fn a_removed_id_starts_over_and_its_old_signature_is_void() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    let bytes = fresh(&mut x, "pp-1");
    submit(&mut x, &bytes).unwrap();
    let shown = x.show("pp-1").unwrap();
    let old_sig = k.sign(shown.record.as_bytes());
    x.reject("pp-1").unwrap();
    // Seen: refused while it is kept.
    assert_eq!(x.submit(&bytes).unwrap_err().code, "duplicate_plan_id");
    for i in 0..MAX_ENDED_KEPT {
        rejected(&mut x, &format!("pp-r{i:02}"));
    }
    submit_fresh(&mut x, "pp-x").unwrap();
    assert_eq!(x.state("pp-1"), None);
    submit(&mut x, &bytes).unwrap();
    assert_eq!(x.state("pp-1"), Some(State::Pending));
    let h = plan::hash_bytes(&bytes);
    let txn = shown.txn_hash.as_deref();
    assert_eq!(
        x.approve("pp-1", &h, txn, &old_sig).unwrap_err().code,
        "not_shown"
    );
    let again = x.show("pp-1").unwrap();
    assert_ne!(again.record, shown.record, "a new approval id");
    assert!(x.approve("pp-1", &h, txn, &old_sig).is_err());
    assert_eq!(x.state("pp-1"), Some(State::Pending));
    // A person's new signature approves it.
    let sig = k.sign(again.record.as_bytes());
    assert_eq!(x.approve("pp-1", &h, txn, &sig).unwrap(), State::Approved);
}

/// A manual rollback's record of a pruned id is refused as unknown.
#[test]
fn a_removed_procedure_cannot_be_rolled_back() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    apply_done(&mut x, &k, "pp-1");
    let shown = x.show_rollback("pp-1").unwrap();
    apply_done(&mut x, &k, "pp-2");
    advance(&mut x, KEEP_ENDED_SECS as u64);
    x.prune_ended();
    assert_eq!(ids(&x), ["pp-2"]);
    let sig = rb_sign(&k, shown.record.as_bytes());
    assert_eq!(
        x.rollback_manual("pp-1", false, &sig).unwrap_err().code,
        "unknown_plan"
    );
}

/// The procedures' length in the saved state, as measured for
/// [`crate::MAX_STATE_FOR_PLANS`].
fn plans_len(x: &Executor<Fake>) -> usize {
    crate::escaped_len(&serde_json::to_vec(&x.plans).unwrap()).unwrap()
}

#[test]
fn the_room_for_procedures_is_the_fixed_value_and_code() {
    assert_eq!(crate::MAX_STATE_FOR_PLANS, 32 * 1024 * 1024);
    assert_eq!(
        crate::MAX_STATE_FOR_PLANS,
        2 * crate::MAX_STATE_FOR_HAND_OFF
    );
    assert_eq!(crate::PLANS_STATE_TOO_LARGE, "plans_state_too_large");
    let x = exec(SecondSigner::Same, &[&Key::new(1)]);
    assert_eq!(x.plans_room, crate::MAX_STATE_FOR_PLANS);
}

/// A procedure that would make the procedures exceed their room is
/// refused with the fixed code; nothing is saved and nothing leaves.
#[test]
fn a_procedure_past_the_room_is_refused_and_nothing_changes() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit_fresh(&mut x, "pp-1").unwrap();
    let before = x.host.saved.clone();
    // Room for what is kept, not for one more.
    x.plans_room = plans_len(&x) + 16;
    let bytes = fresh(&mut x, "pp-2");
    assert_eq!(x.submit(&bytes), Err(no(crate::PLANS_STATE_TOO_LARGE)));
    assert_eq!(x.host.saved, before, "the saved state stays as it was");
    assert_eq!(ids(&x), ["pp-1"]);
    assert_eq!(x.state("pp-2"), None);
    // With room again, the same procedure is accepted.
    x.plans_room = crate::MAX_STATE_FOR_PLANS;
    submit(&mut x, &bytes).unwrap();
    assert_eq!(ids(&x), ["pp-1", "pp-2"]);
}

/// Past the room, the oldest ended procedures that may leave go first,
/// only as many as needed, before the new one is refused.
#[test]
fn ended_procedures_leave_by_size_oldest_first() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    for id in ["pp-a", "pp-b", "pp-c"] {
        rejected(&mut x, id);
        advance(&mut x, 1);
    }
    // Room for three procedures as large as these, not four: within
    // the 7 days and the number, only the size makes one leave.
    x.plans_room = plans_len(&x);
    submit_fresh(&mut x, "pp-new").unwrap();
    assert_eq!(ids(&x), ["pp-b", "pp-c", "pp-new"]);
    assert!(plans_len(&x) <= x.plans_room);
    let s = saved(&x);
    assert_eq!(s["plans"].as_array().unwrap().len(), 3);
    // A rejected procedure never ran: nothing is left for the order check.
    assert_eq!(x.pruned_applied, None);
}

/// What something still reads and what has not ended never leave by
/// size: the new procedure is refused instead, and the ended one that
/// could have left stays too.
#[test]
fn exempt_procedures_never_leave_by_size() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    // May still be rolled back: kept whatever its age.
    apply_done(&mut x, &k, "pp-done");
    advance(&mut x, 1);
    rejected(&mut x, "pp-r");
    advance(&mut x, 1);
    submit_fresh(&mut x, "pp-wait").unwrap();
    let before = x.host.saved.clone();
    let kept = ids(&x);
    // Without pp-r there would be room for pp-done and pp-wait only.
    let done_and_wait = {
        let mut y = x.plans.clone();
        y.retain(|e| e.proc.plan_id != "pp-r");
        crate::escaped_len(&serde_json::to_vec(&y).unwrap()).unwrap()
    };
    x.plans_room = done_and_wait + 16;
    let bytes = fresh(&mut x, "pp-new");
    assert_eq!(x.submit(&bytes), Err(no(crate::PLANS_STATE_TOO_LARGE)));
    assert_eq!(ids(&x), kept, "nothing leaves when the new one is refused");
    assert_eq!(x.host.saved, before);
    assert!(x.show_rollback("pp-done").is_ok());
    // With room for all but pp-r, pp-r leaves and the others stay.
    x.plans_room = plans_len(&x) + 64;
    submit(&mut x, &bytes).unwrap();
    assert_eq!(ids(&x), ["pp-done", "pp-wait", "pp-new"]);
}

/// Restart `x` from the state it saved last, with `cfg` instead of its
/// own configuration.
fn restarted_with(x: &Executor<Fake>, cfg: Config) -> Executor<Fake> {
    let mut fresh = Fake::new();
    fresh.now.clone_from(&x.host.now);
    fresh.ids = x.host.ids;
    Executor::restore(cfg, fresh, &x.host.saved).unwrap()
}

/// `n` rejected procedures `pp-f..`, saved as ended a day from now (the
/// clock was set back since): all young, and newer than anything ending
/// now.
fn rejected_in_future(x: &mut Executor<Fake>, n: usize) {
    for i in 0..n {
        rejected(x, &format!("pp-f{i:02}"));
    }
    let later = pezate_ipc::utc::format(pezate_ipc::utc::parse(&x.host.now).unwrap() + DAY_SECS);
    for e in &mut x.plans {
        if e.proc.plan_id.starts_with("pp-f") {
            e.ended_at = Some(later.clone());
        }
    }
    x.persist().unwrap();
}

/// A procedure the restore ends (approved under another restore backend:
/// `invalid`) is not removed in that start's save, even when it is the
/// oldest past [`MAX_ENDED_KEPT`]; it leaves at the next start, once a
/// save held it ended.
#[test]
fn a_procedure_ended_by_the_restore_stays_in_that_save() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.pause().unwrap();
    approved(&mut x, &k, "pp-a");
    rejected_in_future(&mut x, MAX_ENDED_KEPT);
    let mut cfg = x.cfg.clone();
    cfg.restore_backend = RestoreBackend::None;
    let y = restarted_with(&x, cfg.clone());
    assert_eq!(y.state("pp-a"), Some(State::Invalid));
    assert_eq!(y.plans.len(), MAX_ENDED_KEPT + 1);
    let s = saved(&y);
    assert_eq!(s["plans"][0]["proc"]["plan_id"], "pp-a");
    assert_eq!(s["plans"][0]["state"], "invalid");
    assert_eq!(s["plans"][0]["ended_at"], y.host.now.as_str());
    // The next start removes it: the oldest of 65 ended ones.
    let z = restarted_with(&y, cfg);
    assert_eq!(z.state("pp-a"), None);
    assert_eq!(z.plans.len(), MAX_ENDED_KEPT);
}

/// Nor by size: a procedure that ended since the last save stays, and the
/// new procedure is refused rather than make it leave.
#[test]
fn a_procedure_not_saved_ended_never_leaves_by_size() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    rejected(&mut x, "pp-r");
    submit_fresh(&mut x, "pp-w").unwrap();
    // pp-w ends without a save yet.
    x.plans[1].state = State::Invalid;
    let without_r = {
        let mut y = x.plans.clone();
        y.retain(|e| e.proc.plan_id != "pp-r");
        crate::escaped_len(&serde_json::to_vec(&y).unwrap()).unwrap()
    };
    // Room for pp-w and the new one only if both ended ones left.
    x.plans_room = without_r + 16;
    let bytes = fresh(&mut x, "pp-new");
    assert_eq!(x.submit(&bytes), Err(no(crate::PLANS_STATE_TOO_LARGE)));
    assert_eq!(ids(&x), ["pp-r", "pp-w"]);
}

/// While the clock cannot be read no end time is noted, so nothing leaves
/// by age; the first save with a readable clock notes it, from then.
#[test]
fn without_a_clock_nothing_leaves_by_age() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit_fresh(&mut x, "pp-1").unwrap();
    let readable = x.host.now.clone();
    x.host.now = "9999-12-31T23:59:59Z".into();
    x.reject("pp-1").unwrap();
    assert_eq!(saved(&x)["plans"][0].get("ended_at"), None);
    x.prune_ended();
    x.persist().unwrap();
    assert_eq!(ids(&x), ["pp-1"]);
    assert_eq!(saved(&x)["plans"][0].get("ended_at"), None);
    // The clock is back, 30 days on.
    x.host.now = readable;
    advance(&mut x, 30 * DAY_SECS as u64);
    submit_fresh(&mut x, "pp-2").unwrap();
    assert_eq!(ids(&x), ["pp-1", "pp-2"]);
    assert_eq!(saved(&x)["plans"][0]["ended_at"], x.host.now.as_str());
}

/// An end time later than now (the clock was set back) is not old.
#[test]
fn an_end_in_the_future_is_not_old() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    rejected(&mut x, "pp-1");
    let later =
        pezate_ipc::utc::format(pezate_ipc::utc::parse(&x.host.now).unwrap() + 30 * DAY_SECS);
    x.plans[0].ended_at = Some(later.clone());
    x.persist().unwrap();
    advance(&mut x, (KEEP_ENDED_SECS + 1) as u64);
    submit_fresh(&mut x, "pp-2").unwrap();
    assert_eq!(ids(&x), ["pp-1", "pp-2"]);
    assert_eq!(saved(&x)["plans"][0]["ended_at"], later.as_str());
}

/// Old rolled-back procedures, each as `set` makes it: only `stay` are
/// left after a pruning.
fn rolled_back_kept(n: usize, set: impl Fn(usize, &mut Entry), stay: &[&str]) -> Executor<Fake> {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    for i in 0..n {
        rejected(&mut x, &format!("pp-{i}"));
    }
    for (i, e) in x.plans.iter_mut().enumerate() {
        e.state = State::RolledBack;
        e.ended_at = Some("2026-01-01T00:00:00Z".into());
        set(i, e);
    }
    x.persist().unwrap();
    x.prune_ended();
    assert_eq!(ids(&x), stay);
    x
}

/// The newest rolled-back procedure with units still starting stays, so
/// `status` warns as before.
#[test]
fn the_newest_procedure_behind_units_starting_stays() {
    let x = rolled_back_kept(
        3,
        |i, e| {
            if i < 2 {
                e.units_starting = vec!["nginx.service".into()];
            }
        },
        &["pp-1"],
    );
    assert!(x
        .warnings()
        .contains(&pezate_ipc::warning::UNITS_STARTING_AFTER_ROLLBACK));
}

/// For each set of approvers' keys a rollback may have brought back, the
/// newest procedure that gives it stays; an older one with the same set
/// leaves. The warning is as before.
#[test]
fn the_newest_procedure_behind_each_signers_set_stays() {
    let mut x = rolled_back_kept(
        4,
        |i, e| {
            if i < 3 {
                e.signers_changed = true;
                let h = if i == 1 { "sha256:bb" } else { "sha256:aa" };
                e.signers_at_snapshot = Some(h.into());
            }
        },
        &["pp-1", "pp-2"],
    );
    for (h, want) in [
        ("sha256:aa", true),
        ("sha256:bb", true),
        ("sha256:cc", false),
    ] {
        x.signers_hash = Some(h.into());
        assert_eq!(
            x.warnings()
                .contains(&pezate_ipc::warning::SIGNER_KEYS_MAY_HAVE_REVERTED),
            want,
            "{h}"
        );
    }
}

/// A removed procedure that may have run without an apply number leaves
/// `Some(0)`: it still counts against an older one without a number, whose
/// manual rollback stays refused.
#[test]
fn a_removed_run_without_a_number_still_counts() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    apply_done(&mut x, &k, "pp-a");
    apply_done(&mut x, &k, "pp-b");
    // As saved before apply numbers were recorded.
    for e in &mut x.plans {
        e.applied_seq = None;
    }
    x.plans[1].ended_at = Some("2026-01-01T00:00:00Z".into());
    x.plans[0].ended_at = Some(x.host.now.clone());
    x.persist().unwrap();
    x.prune_ended();
    assert_eq!(ids(&x), ["pp-a"]);
    assert_eq!(x.pruned_applied, Some(0));
    assert_eq!(
        x.show_rollback("pp-a").unwrap_err().code,
        NEWER_PLAN_APPLIED
    );
    // Without it the check would allow the rollback.
    x.pruned_applied = None;
    assert!(x.show_rollback("pp-a").is_ok());
}

/// A manual rollback of a `done` procedure takes it out of the ended
/// states: its end time goes with the save of it rolling back, and once
/// rolled back it gets the time of that end, not of the first.
#[test]
fn a_manual_rollback_of_a_done_procedure_clears_its_end() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    apply_done(&mut x, &k, "pp-1");
    let done_at = x.host.now.clone();
    assert_eq!(saved(&x)["plans"][0]["ended_at"], done_at.as_str());
    advance(&mut x, 100);
    let shown = x.show_rollback("pp-1").unwrap();
    // Only the save of `rolling_back` is written.
    x.host.crash_after_persists = Some(1);
    let sig = rb_sign(&k, shown.record.as_bytes());
    let _ = x.rollback_manual("pp-1", false, &sig);
    let s = saved(&x);
    assert_eq!(s["plans"][0]["state"], "rolling_back");
    assert_eq!(s["plans"][0].get("ended_at"), None);
    // To the end, as it is saved.
    let mut x = exec(SecondSigner::Same, &[&k]);
    apply_done(&mut x, &k, "pp-1");
    advance(&mut x, 100);
    let shown = x.show_rollback("pp-1").unwrap();
    let sig = rb_sign(&k, shown.record.as_bytes());
    assert_eq!(
        x.rollback_manual("pp-1", false, &sig).unwrap().state,
        State::RolledBack
    );
    assert!(x.host.first_states.iter().any(|s| s == "rolling_back"));
    let s = saved(&x);
    assert_eq!(s["plans"][0]["state"], "rolled_back");
    assert_eq!(s["plans"][0]["ended_at"], x.host.now.as_str());
    assert_ne!(x.host.now, done_at);
}

/// A removed procedure's stored scripts are removed once a state without
/// it is saved; one whose id a kept procedure or hand-off holds is not,
/// and a failure to remove them never fails the save.
#[test]
fn a_removed_procedure_loses_its_scripts() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    rejected(&mut x, "pp-1");
    rejected(&mut x, "pp-2");
    // As if they had script steps (V1 refuses them today).
    for id in ["pp-1", "pp-2", "pp-other"] {
        x.host.stored_scripts.push((id.into(), b"[]".to_vec()));
    }
    advance(&mut x, KEEP_ENDED_SECS as u64);
    // A refused acceptance removes nothing, scripts included.
    x.plans_room = 0;
    let bytes = fresh(&mut x, "pp-3");
    assert_eq!(x.submit(&bytes), Err(no(crate::PLANS_STATE_TOO_LARGE)));
    x.persist().unwrap();
    assert!(x.host.removed_scripts.is_empty());
    x.plans_room = crate::MAX_STATE_FOR_PLANS;
    // A failure is ignored: the procedure is accepted and saved.
    x.host.remove_scripts_fails = true;
    submit_fresh(&mut x, "pp-3").unwrap();
    assert_eq!(ids(&x), ["pp-3"]);
    assert_eq!(saved(&x)["plans"].as_array().unwrap().len(), 1);
    assert!(x.host.removed_scripts.is_empty());
    // Tried once only: the files stay behind.
    x.host.remove_scripts_fails = false;
    x.persist().unwrap();
    assert!(x.host.removed_scripts.is_empty());

    // Removed after the save, once each.
    let mut x = exec(SecondSigner::Same, &[&k]);
    rejected(&mut x, "pp-1");
    rejected(&mut x, "pp-2");
    for id in ["pp-1", "pp-2", "pp-other"] {
        x.host.stored_scripts.push((id.into(), b"[]".to_vec()));
    }
    advance(&mut x, KEEP_ENDED_SECS as u64);
    submit_fresh(&mut x, "pp-3").unwrap();
    assert_eq!(x.host.removed_scripts, ["pp-1", "pp-2"]);
    let left: Vec<&str> = x
        .host
        .stored_scripts
        .iter()
        .map(|(id, _)| id.as_str())
        .collect();
    assert_eq!(left, ["pp-other"]);
    x.persist().unwrap();
    assert_eq!(x.host.removed_scripts.len(), 2);

    // An id held again by the time of the save keeps its file.
    let mut x = exec(SecondSigner::Same, &[&k]);
    rejected(&mut x, "pp-1");
    advance(&mut x, KEEP_ENDED_SECS as u64);
    x.prune_ended();
    assert_eq!(ids(&x), Vec::<String>::new());
    submit_fresh(&mut x, "pp-1").unwrap();
    assert_eq!(x.state("pp-1"), Some(State::Pending));
    assert!(x.host.removed_scripts.is_empty());
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The host hold: `paused` is only the switch of
//! `pause` and `resume`; whatever it says, no procedure starts while one is
//! `awaiting_reboot` or `rolling_back`, or `needs_attention` for a reason
//! of class B or C, and `resume` is refused then.

use super::*;

/// `pp-1` with `extra` steps and then `pp-2` (no extra steps), both
/// approved in that order (approved while the packages are as both
/// procedures recorded them); then `pp-1` runs.
fn two_then_first(x: &mut Executor<Fake>, k: &Key, extra: Vec<Step>) -> Outcome {
    with_packages(x, &["zlib1g"]);
    submit(x, &procedure("pp-1", extra)).unwrap();
    approve1(x, "pp-1", k).unwrap();
    submit(x, &procedure_for("pp-2", "zlib1g", vec![])).unwrap();
    approve1(x, "pp-2", k).unwrap();
    let out = x.run_next().unwrap();
    assert_eq!(x.state("pp-2"), Some(State::Approved));
    out
}

/// The saved state with `paused` set to `paused`: a state saved by a
/// version whose `resume` cleared it whatever was left.
fn with_paused(saved: &[u8], paused: bool) -> Vec<u8> {
    let mut v: serde_json::Value = serde_json::from_slice(saved).unwrap();
    v["paused"] = serde_json::json!(paused);
    serde_json::to_vec(&v).unwrap()
}

/// `pp-1` waiting for the reboot after its rollback switched, `pp-2`
/// approved.
fn waiting(k: &Key) -> Executor<Fake> {
    let mut x = exec(SecondSigner::Same, &[k]);
    x.host.fail_on = Some("unit");
    x.host.rollback_result = Some(Rollback::NeedsReboot);
    x.host.position = position(Some("43"), Some("41"));
    let out = two_then_first(&mut x, k, vec![restart_nginx()]);
    assert_eq!(out.state, State::AwaitingReboot);
    x.host.fail_on = None;
    x
}

/// `pp-1` failed in [`RollbackMode::Manual`] (`needs_attention`, class B),
/// `pp-2` approved.
fn left_for_a_person(k: &Key) -> Executor<Fake> {
    let mut x = exec(SecondSigner::Same, &[k]);
    x.cfg.rollback_mode = RollbackMode::Manual;
    x.host.fail_on = Some("unit");
    let out = two_then_first(&mut x, k, vec![restart_nginx()]);
    assert_eq!(
        (out.state, out.reason),
        (State::NeedsAttention, Some(ROLLBACK_MANUAL_REQUIRED))
    );
    x.host.fail_on = None;
    x
}

/// A host on another boot, `/` the target's subvolume, snapper naming
/// nothing: the landing check passes when the record agrees.
fn rebooted() -> Fake {
    let mut f = Fake::new();
    // The package of `pp-2` ([`two_then_first`]), as before the reboot.
    f.installed
        .push(("zlib1g".into(), "3.0.13-0ubuntu3.1".into()));
    f.boot = "boot-2".into();
    f.root = Some(ON_TARGET);
    f.position = position(None, None);
    f
}

#[test]
fn every_reason_is_in_one_class_and_an_unknown_one_is_c() {
    let all: Vec<&str> = RESUMABLE_REASONS
        .iter()
        .chain(PLAN_ACTION_REASONS)
        .chain(SAFETY_LOST_REASONS)
        .copied()
        .collect();
    for (i, r) in all.iter().enumerate() {
        assert!(!all[..i].contains(r), "{r} in two classes");
    }
    for r in PLAN_ACTION_REASONS {
        assert_eq!(attention_class(Some(r)), AttentionClass::PlanAction, "{r}");
    }
    for r in SAFETY_LOST_REASONS {
        assert_eq!(attention_class(Some(r)), AttentionClass::SafetyLost, "{r}");
    }
    // Not in the table, or none: class C.
    for r in [Some("a_new_reason"), Some("snapper_failed"), Some(""), None] {
        assert_eq!(attention_class(r), AttentionClass::SafetyLost, "{r:?}");
    }
    assert_eq!(
        [
            AttentionClass::Resumable,
            AttentionClass::PlanAction,
            AttentionClass::SafetyLost
        ]
        .map(AttentionClass::letter),
        ["A", "B", "C"]
    );
}

/// The case the hold exists for: the rollback switched, `/` is still the old root until the
/// reboot. A resume must not let the next approved procedure run there.
#[test]
fn resume_while_awaiting_reboot_starts_nothing() {
    let k = Key::new(1);
    let mut x = waiting(&k);
    let log = x.host.log.len();
    assert_eq!(x.resume(), Err(no(HOST_BLOCKED)));
    // Refused: nothing changed.
    assert!(x.paused());
    assert!(x.run_next().is_none());
    assert_eq!(x.state("pp-2"), Some(State::Approved));
    assert_eq!(x.state("pp-1"), Some(State::AwaitingReboot));
    let holds = x.holds();
    assert_eq!(holds.len(), 1);
    assert_eq!(holds[0].plan_id, "pp-1");
    assert_eq!(holds[0].state_code(), "awaiting_reboot");
    assert_eq!(holds[0].reason.as_deref(), Some("fake_failure"));
    assert_eq!(holds[0].class, None);
    // A state saved unpaused (an older resume): still nothing starts,
    // in the same boot.
    let unpaused = with_paused(&x.host.saved, false);
    let mut y = Executor::restore(x.cfg.clone(), Fake::new(), &unpaused).unwrap();
    assert!(!y.paused());
    assert_eq!(y.state("pp-1"), Some(State::AwaitingReboot));
    assert!(y.run_next().is_none());
    assert_eq!(y.state("pp-2"), Some(State::Approved));
    assert!(
        !x.host.log[log..].iter().any(|l| l.starts_with("apply")),
        "{:?}",
        x.host.log
    );
    assert!(!y.host.log.iter().any(|l| l.starts_with("apply")));
}

#[test]
fn the_hold_ends_when_the_reboot_confirms_the_rollback() {
    let k = Key::new(1);
    let x = waiting(&k);
    let mut y = Executor::restore(x.cfg.clone(), rebooted(), &x.host.saved).unwrap();
    assert_eq!(y.state("pp-1"), Some(State::RolledBack));
    assert!(y.holds().is_empty());
    // Still paused from the rollback; a resume (class A) now clears it and
    // the next procedure runs.
    assert!(y.paused());
    assert!(y.run_next().is_none());
    y.resume().unwrap();
    assert!(!y.paused());
    assert_eq!(run_done(&mut y).state, State::Done);
    assert_eq!(y.state("pp-2"), Some(State::Done));
}

#[test]
fn resume_after_rollback_unverified_starts_nothing() {
    let k = Key::new(1);
    let x = waiting(&k);
    // The target's ID gone from the state: the landing cannot be confirmed.
    let mut v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    v["plans"][0]
        .as_object_mut()
        .unwrap()
        .remove("rollback_target_id");
    let saved = serde_json::to_vec(&v).unwrap();
    let mut y = Executor::restore(x.cfg.clone(), rebooted(), &saved).unwrap();
    assert_eq!(y.state("pp-1"), Some(State::NeedsAttention));
    assert_eq!(saved_plan(&y, "pp-1")["reason"], ROLLBACK_UNVERIFIED);
    assert_eq!(y.resume(), Err(no(HOST_BLOCKED)));
    assert!(y.paused());
    assert!(y.run_next().is_none());
    assert_eq!(y.state("pp-2"), Some(State::Approved));
    let holds = y.holds();
    assert_eq!(holds.len(), 1);
    assert_eq!(holds[0].class, Some(AttentionClass::SafetyLost));
    // Unpaused by an older state: still nothing.
    let mut z = Executor::restore(
        y.cfg.clone(),
        rebooted(),
        &with_paused(&y.host.saved, false),
    )
    .unwrap();
    assert!(!z.paused());
    assert!(z.run_next().is_none());
    assert_eq!(z.state("pp-2"), Some(State::Approved));
    assert!(!z.host.log.iter().any(|l| l.starts_with("apply")));
}

#[test]
fn resume_with_a_class_b_reason_starts_nothing() {
    let k = Key::new(1);
    let mut x = left_for_a_person(&k);
    assert_eq!(x.resume(), Err(no(HOST_BLOCKED)));
    assert!(x.run_next().is_none());
    assert_eq!(x.state("pp-2"), Some(State::Approved));
    assert_eq!(x.holds()[0].class, Some(AttentionClass::PlanAction));
}

#[test]
fn an_unknown_reason_holds_the_host() {
    let k = Key::new(1);
    let x = left_for_a_person(&k);
    // A reason this version does not know (a newer version's, say), and
    // the state saved unpaused.
    let mut v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    v["plans"][0]["reason"] = serde_json::json!("a_new_reason");
    v["paused"] = serde_json::json!(false);
    let saved = serde_json::to_vec(&v).unwrap();
    let mut y = Executor::restore(x.cfg.clone(), Fake::new(), &saved).unwrap();
    let holds = y.holds();
    assert_eq!(holds.len(), 1);
    assert_eq!(holds[0].reason.as_deref(), Some("a_new_reason"));
    assert_eq!(holds[0].class, Some(AttentionClass::SafetyLost));
    assert!(y.run_next().is_none());
    assert_eq!(y.state("pp-2"), Some(State::Approved));
    assert_eq!(y.resume(), Err(no(HOST_BLOCKED)));
}

#[test]
fn a_plain_pause_is_still_cleared_by_resume() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-2", vec![])).unwrap();
    approve1(&mut x, "pp-2", &k).unwrap();
    x.pause().unwrap();
    assert!(x.holds().is_empty());
    assert!(x.run_next().is_none());
    x.resume().unwrap();
    assert!(!x.paused());
    assert_eq!(run_done(&mut x).state, State::Done);
}

/// Class B is exactly these named codes: a new code is class C until it
/// is added here and to the table on purpose.
#[test]
fn class_b_is_only_the_named_codes() {
    let mut got: Vec<&str> = PLAN_ACTION_REASONS.to_vec();
    got.sort_unstable();
    let mut want = vec![
        ROLLBACK_MANUAL_REQUIRED,
        ROLLBACK_WAITING_PACKAGE_MANAGER_TIMEOUT,
        CHECK_DEFINITIONS_CHANGED,
        ROLLBACK_NOT_RECORDED,
        APPLY_FAILED_NO_RESTORE_POINT,
        HEALTH_FAILED_NO_RESTORE_POINT,
        // The diff restore helper refused before any change.
        diff::DIFF_RESTORE_BUSY,
        "accounts_invalid",
        "host_id_missing",
        "status_unreadable",
        "not_implemented",
        "diff_added_removed",
        "diff_kernel_boot",
        "diff_data_package",
        "diff_core_package",
        "diff_previous_deb_missing",
        "diff_store_full",
        "diff_conffile_unsupported",
        "diff_state_moved",
        "diff_ledger_rejected",
        "diff_copy_mismatch",
        "conffile_path_changed",
        "by_hand_refused",
    ];
    want.sort_unstable();
    assert_eq!(got, want);
    // None of the class C codes, and none of the rollback codes this
    // crate names, is class B.
    for r in SAFETY_LOST_REASONS.iter().chain(&[
        MANUAL_ROLLBACK,
        ROLLBACK_OUTCOME_UNKNOWN,
        ROLLBACK_INTERRUPTED,
    ]) {
        assert_ne!(attention_class(Some(r)), AttentionClass::PlanAction, "{r}");
    }
}

/// A signature in the rollback namespace.
fn rb_sign(k: &Key, msg: &[u8]) -> Vec<u8> {
    k.0.sign(pezate_approval::ROLLBACK_NAMESPACE, HashAlg::Sha512, msg)
        .unwrap()
        .to_pem(LineEnding::LF)
        .unwrap()
        .into_bytes()
}

/// Roll `pp-1` back by hand, the switch needing a reboot onto snapshot 43.
fn signed_rollback(x: &mut Executor<Fake>, k: &Key) {
    x.host.rollback_result = Some(Rollback::NeedsReboot);
    x.host.position = position(Some("43"), Some("41"));
    let shown = x.show_rollback("pp-1").unwrap();
    let got = x
        .rollback_manual("pp-1", false, &rb_sign(k, shown.record.as_bytes()))
        .unwrap();
    assert_eq!(got.state, State::AwaitingReboot);
    // Still held until the reboot is checked.
    let holds = x.holds();
    assert_eq!(holds.len(), 1);
    assert_eq!(holds[0].state_code(), "awaiting_reboot");
    assert_eq!(x.resume(), Err(no(HOST_BLOCKED)));
    assert!(x.run_next().is_none());
    assert_eq!(x.state("pp-2"), Some(State::Approved));
}

/// After the reboot onto the rollback's target (boot `boot`), the hold is
/// gone, a resume clears the pause and `pp-2` runs.
fn reboot_then_next_runs(x: &Executor<Fake>, boot: &str) {
    let mut host = rebooted();
    host.boot = boot.into();
    // The same machine: its ids go on from where they were.
    host.ids = x.host.ids;
    let mut y = Executor::restore(x.cfg.clone(), host, &x.host.saved).unwrap();
    assert_eq!(y.state("pp-1"), Some(State::RolledBack));
    assert!(y.holds().is_empty());
    y.resume().unwrap();
    assert_eq!(run_done(&mut y).state, State::Done);
    assert_eq!(y.state("pp-2"), Some(State::Done));
}

#[test]
fn a_signed_rollback_of_a_class_b_plan_ends_the_hold() {
    let k = Key::new(1);
    let mut x = left_for_a_person(&k);
    assert_eq!(x.holds()[0].class, Some(AttentionClass::PlanAction));
    signed_rollback(&mut x, &k);
    reboot_then_next_runs(&x, "boot-2");
}

#[test]
fn a_signed_rollback_of_a_class_c_plan_ends_the_hold() {
    let k = Key::new(1);
    let x = waiting(&k);
    // The target's ID gone from the state: the landing cannot be confirmed.
    let mut v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    v["plans"][0]
        .as_object_mut()
        .unwrap()
        .remove("rollback_target_id");
    let saved = serde_json::to_vec(&v).unwrap();
    let mut host = rebooted();
    host.ids = x.host.ids;
    let mut y = Executor::restore(x.cfg.clone(), host, &saved).unwrap();
    assert_eq!(y.state("pp-1"), Some(State::NeedsAttention));
    assert_eq!(saved_plan(&y, "pp-1")["reason"], ROLLBACK_UNVERIFIED);
    assert_eq!(y.holds()[0].class, Some(AttentionClass::SafetyLost));
    signed_rollback(&mut y, &k);
    reboot_then_next_runs(&y, "boot-3");
}

/// V2's first check, reached directly (`run_next` stops before it while
/// the host holds): `invalid` with `host_blocked`, whatever `paused` says.
#[test]
fn v2_refuses_while_the_host_holds() {
    let k = Key::new(1);
    type Setup = fn(&Key) -> Executor<Fake>;
    let setups: [Setup; 2] = [waiting, left_for_a_person];
    for setup in setups {
        let x = setup(&k);
        let unpaused = with_paused(&x.host.saved, false);
        let mut y = Executor::restore(x.cfg.clone(), Fake::new(), &unpaused).unwrap();
        assert!(!y.paused());
        assert!(!y.holds().is_empty());
        let e = y
            .plans
            .iter()
            .find(|e| e.proc.plan_id == "pp-2")
            .unwrap()
            .clone();
        assert!(matches!(
            y.check_before_run(&e),
            Err((State::Invalid, HOST_BLOCKED))
        ));
        assert!(!y.host.log.iter().any(|l| l.starts_with("apply")));
    }
    // Without a hold, the same check does not stop there.
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-2", vec![])).unwrap();
    approve1(&mut x, "pp-2", &k).unwrap();
    let e = x.plans[0].clone();
    assert!(!matches!(x.check_before_run(&e), Err((_, HOST_BLOCKED))));
}

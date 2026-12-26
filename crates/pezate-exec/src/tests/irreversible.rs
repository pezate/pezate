// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Depth-A (irreversible apply): on a host whose administrator turned
//! off restore points (`snapshot.backend = "none"`), a procedure that
//! would be Depth-A gets the stage `apply_irreversible` with the reason
//! `restore_disabled_by_admin`, apart from ordinary Depth-A; it is never
//! approved automatically, needs no second approval for it, and V2
//! compares the stage again.

use super::*;
use crate::auto;
use pezate_ipc::hand_off::{IRREVERSIBLE_REASONS, RESTORE_DISABLED_BY_ADMIN};
use pezate_ipc::Stage;

fn with_backend(backend: RestoreBackend, k: &Key) -> Executor<Fake> {
    let mut x = exec(SecondSigner::Same, &[k]);
    x.cfg.restore_backend = backend;
    x.stored_backend = backend;
    if backend == RestoreBackend::DiffBackup {
        // The diff backup is for a host declared Protect-0 only.
        x.cfg.protection_level = crate::Declaration::Declared(crate::ProtectionLevel::Pl0);
    }
    x
}

/// The answer of `submit` and the saved stage, by backend: only `none`
/// gives the stage and its reason; `snapper` and `diff-backup` give the
/// empty answer of an ordinary Depth-A procedure.
#[test]
fn only_a_none_host_gives_the_irreversible_stage() {
    let k = Key::new(1);
    for backend in [
        RestoreBackend::Snapper,
        RestoreBackend::DiffBackup,
        RestoreBackend::None,
    ] {
        let mut x = with_backend(backend, &k);
        let b = procedure("pp-1", vec![restart_nginx()]);
        let got = x.submit_from(&b, &[], None).unwrap();
        if backend == RestoreBackend::None {
            assert_eq!(got.stage, Some(Stage::ApplyIrreversible));
            assert_eq!(got.reasons, [RESTORE_DISABLED_BY_ADMIN]);
            let (s, r) = x.plan_stage("pp-1").unwrap();
            assert_eq!(
                (s, r),
                (
                    Stage::ApplyIrreversible,
                    &[RESTORE_DISABLED_BY_ADMIN.to_string()][..]
                )
            );
        } else {
            assert_eq!(got, pezate_ipc::Submitted::default(), "{backend:?}");
            assert_eq!(x.plan_stage("pp-1"), None, "{backend:?}");
        }
        // Saved with the procedure for the daemon's view.
        let saved = String::from_utf8(x.host.saved.clone()).unwrap();
        assert_eq!(
            saved.contains("\"stage\":\"apply_irreversible\""),
            backend == RestoreBackend::None,
            "{backend:?}"
        );
    }
}

/// No second approval step is added for it: one signature approves a
/// procedure without marks, as on a `snapper` host. (It still does not
/// run in this version: `backend_none_not_ready`.)
#[test]
fn one_signature_approves_it() {
    let k = Key::new(1);
    let mut x = with_backend(RestoreBackend::None, &k);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    let shown = x.show("pp-1").unwrap();
    assert!(shown.record.contains("\"restore_backend\":\"none\""));
    assert_eq!(approve1(&mut x, "pp-1", &k), Ok(State::Approved));
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::Invalid, Some(BACKEND_NONE_NOT_READY))
    );
}

/// The stage values: whole words, never prefixes; the weights in the
/// order of spec section 2.
#[test]
fn stage_values_are_compared_whole() {
    for s in [Stage::Apply, Stage::ApplyIrreversible, Stage::HandOff] {
        assert_eq!(Stage::from_code(s.code()), Some(s));
        let wire = serde_json::to_string(&s).unwrap();
        assert_eq!(wire, format!("\"{}\"", s.code()));
    }
    for other in [
        "apply_",
        "apply_irr",
        "apply_irreversible ",
        "APPLY_IRREVERSIBLE",
        "apply-irreversible",
        "irreversible",
        "",
    ] {
        assert_eq!(Stage::from_code(other), None, "{other}");
        assert!(serde_json::from_str::<Stage>(&format!("\"{other}\"")).is_err());
    }
    assert!(Stage::Apply.weight() < Stage::ApplyIrreversible.weight());
    assert!(Stage::ApplyIrreversible.weight() < Stage::HandOff.weight());
    assert_eq!(IRREVERSIBLE_REASONS, [RESTORE_DISABLED_BY_ADMIN]);
}

/// Automatic approval refuses every stage but ordinary Depth-A, by the
/// stage value itself.
#[test]
fn automatic_approval_refuses_the_stage() {
    assert!(auto::check_stage(None).is_ok());
    assert!(auto::check_stage(Some(Stage::Apply)).is_ok());
    for s in [Stage::ApplyIrreversible, Stage::HandOff] {
        assert_eq!(
            auto::check_stage(Some(s)).unwrap_err().code,
            auto::AUTO_IRREVERSIBLE_APPLY
        );
    }
}

/// At each start the stage of a procedure still waiting follows the
/// backend; one that ended keeps what it had.
#[test]
fn a_start_makes_the_stage_of_a_waiting_procedure_again() {
    let k = Key::new(1);
    let mut x = with_backend(RestoreBackend::None, &k);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    let mut cfg = x.cfg.clone();
    cfg.restore_backend = RestoreBackend::Snapper;
    let y = Executor::restore(cfg.clone(), Fake::new(), &x.host.saved).unwrap();
    assert_eq!(y.plan_stage("pp-1"), None);
    cfg.restore_backend = RestoreBackend::None;
    let z = Executor::restore(cfg, Fake::new(), &x.host.saved).unwrap();
    assert_eq!(
        z.plan_stage("pp-1").map(|(s, _)| s),
        Some(Stage::ApplyIrreversible)
    );
}

/// V2 compares the saved stage with the one the host gives now: another
/// one makes the procedure `invalid` (`stage_changed`) before anything
/// changes.
#[test]
fn v2_refuses_a_stage_that_changed() {
    let k = Key::new(1);
    let mut x = with_backend(RestoreBackend::Snapper, &k);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    assert_eq!(approve1(&mut x, "pp-1", &k), Ok(State::Approved));
    x.plans[0].stage = Some(Stage::ApplyIrreversible);
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::Invalid, Some(STAGE_CHANGED))
    );
    assert!(x.host.log.is_empty(), "{:?}", x.host.log);
}

/// The gate is wired into the automatic decision: a waiting procedure
/// whose saved stage is not ordinary Depth-A is kept for a person.
#[test]
fn the_automatic_decision_reads_the_saved_stage() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.cfg.protection_level = Declaration::Declared(ProtectionLevel::Pl0);
    x.host.auto_policy = Some(Ok(auto::PolicyInForce {
        policy_sha256: "sha256:5555555555555555555555555555555555555555555555555555555555555555"
            .into(),
        policy_id: "0123456789abcdef0123456789abcdef".into(),
        not_after: "2026-12-21T04:00:00Z".into(),
        count_24h: 0,
    }));
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    x.plans[0].stage = Some(Stage::ApplyIrreversible);
    assert!(!x.auto_decide("pp-1").unwrap());
    assert_eq!(x.state("pp-1"), Some(State::Pending));
    assert_eq!(
        x.auto_note("pp-1").map(|n| n.code.as_str()),
        Some(auto::AUTO_IRREVERSIBLE_APPLY)
    );
}

// ------------------------------------------------- the renamed words

/// A procedure that still writes a Level-B step as `"op":"l3"` is
/// refused at V1; the old word is never read as `level_b`.
#[test]
fn the_old_step_word_is_refused_at_v1() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    let b = String::from_utf8(procedure("pp-1", vec![restart_nginx()])).unwrap();
    let old = b.replacen("\"op\":\"unit\"", "\"op\":\"l3\"", 1);
    assert_ne!(old, b);
    assert!(x.submit(old.as_bytes()).is_err());
    assert_eq!(x.state("pp-1"), None);
}

/// A saved state made before the rename refuses: an auditor result with
/// `no_script_steps` does not load; an approval record that names it is
/// refused at V2 and nothing is applied.
#[test]
fn old_words_in_the_state_and_the_records_are_refused() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    let b = procedure("pp-1", vec![restart_nginx()]);
    x.submit(&b).unwrap();
    let none = pezate_ipc::AuditResult {
        outcome: pezate_ipc::AuditOutcome::NoLevelBSteps,
        reason: None,
        marks: vec![],
        request_sha256: None,
        answer_sha256: None,
    };
    x.audit_result("pp-1", &plan::hash_bytes(&b), &none)
        .unwrap();
    assert_eq!(approve1(&mut x, "pp-1", &k), Ok(State::Approved));
    let saved = String::from_utf8(x.host.saved.clone()).unwrap();
    assert!(saved.contains("\"outcome\":\"no_level_b_steps\""));
    assert!(saved.contains("\"audit_outcome\":\"no_level_b_steps\""));
    // The auditor's result in the old word: the whole state is refused.
    let old_result = saved.replace(
        "\"outcome\":\"no_level_b_steps\"",
        "\"outcome\":\"no_script_steps\"",
    );
    assert!(Executor::restore(x.cfg.clone(), Fake::new(), old_result.as_bytes()).is_err());
    // The approval record in the old word: V2 refuses, nothing runs.
    let old_record = saved.replace(
        "\"audit_outcome\":\"no_level_b_steps\"",
        "\"audit_outcome\":\"no_script_steps\"",
    );
    assert_ne!(old_record, saved);
    let mut y = Executor::restore(x.cfg.clone(), Fake::new(), old_record.as_bytes()).unwrap();
    let out = y.run_next().unwrap();
    assert_eq!(out.state, State::Invalid, "{:?}", out.reason);
    assert!(y.host.log.is_empty(), "{:?}", y.host.log);
}

// ------------------------- the upgrade of a state saved before the rename

/// `bytes` as a state of before the rename: every auditor outcome and
/// record outcome `reviewed` written `no_script_steps`, then upgraded.
fn old_then_upgraded(bytes: &[u8]) -> (Vec<u8>, crate::SetAside) {
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    assert!(text.contains("\"reviewed\""), "{text}");
    let old = text.replace("\"reviewed\"", "\"no_script_steps\"");
    // Read as it is, the old state is refused, never read as new words.
    assert_eq!(
        Executor::restore(
            exec(SecondSigner::Same, &[]).cfg.clone(),
            Fake::new(),
            old.as_bytes()
        )
        .err(),
        Some(no("bad_state"))
    );
    crate::upgrade_renamed_words(old.as_bytes()).unwrap()
}

/// A plan that was running when a state of before the rename was saved:
/// the upgrade keeps it `running` and drops its records (read only
/// before running), and the restart rolls it back to its snapshot to the
/// end without them; nothing new is applied.
#[test]
fn an_old_running_plan_is_rolled_back_without_its_records() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    // The state saved just before step 2, after the snapshot.
    x.host.crash_after_persists = Some(3);
    x.run_next().unwrap();
    let saved = x.host.saved.clone();
    let (up, set) = old_then_upgraded(&saved);
    assert_eq!(set.cleared.len(), 1);
    assert!(set.invalidated.is_empty());
    let v: serde_json::Value = serde_json::from_slice(&up).unwrap();
    assert_eq!(v["plans"][0]["state"], "running");
    assert!(v["plans"][0]["stage1"].is_null() && v["plans"][0]["auditor"].is_null());
    let mut fresh = Fake::new();
    fresh.log.clear();
    let y = Executor::restore(x.cfg.clone(), fresh, &up).unwrap();
    assert_eq!(y.state("pp-1"), Some(State::RolledBack));
    assert_eq!(y.host.log, ["waited free", "rollback snap-1"]);
}

/// A plan found rolling back in a state of before the rename: as any
/// interrupted rollback, `needs_attention` with the fixed reason, the
/// executor paused, nothing run.
#[test]
fn an_old_rolling_back_plan_needs_attention_and_nothing_runs() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.fail_on = Some("unit");
    x.host.rollback_result = Some(Rollback::NeedsReboot);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    x.run_next().unwrap();
    let mut v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    v["plans"][0]["state"] = "rolling_back".into();
    v["plans"][0]["reason"] = serde_json::Value::Null;
    v["paused"] = false.into();
    let (up, set) = old_then_upgraded(&serde_json::to_vec(&v).unwrap());
    assert_eq!(set.cleared.len(), 1);
    let mut fresh = Fake::new();
    fresh.log.clear();
    let y = Executor::restore(x.cfg.clone(), fresh, &up).unwrap();
    assert_eq!(y.state("pp-1"), Some(State::NeedsAttention));
    assert!(y.host.log.is_empty(), "{:?}", y.host.log);
    assert!(y.paused());
    let w: serde_json::Value = serde_json::from_slice(&y.host.saved).unwrap();
    assert_eq!(w["plans"][0]["reason"], ROLLBACK_INTERRUPTED);
}

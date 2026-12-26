// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Keeping a stuck procedure as it is: class B only, the record the
//! executor issued and keeps, every check in its order, a second signer,
//! and the hold released so the next procedure runs.

use super::*;
use pezate_approval::keep as kp;

const ID: &str = "pp-1";

/// A signature in the keep namespace.
fn kp_sign(k: &Key, msg: &[u8]) -> Vec<u8> {
    sign_ns(k, pezate_approval::KEEP_NAMESPACE, msg)
}

fn sign_ns(k: &Key, ns: &str, msg: &[u8]) -> Vec<u8> {
    k.0.sign(ns, HashAlg::Sha512, msg)
        .unwrap()
        .to_pem(LineEnding::LF)
        .unwrap()
        .into_bytes()
}

/// pp-1 stopped after a change, in `[rollback] mode = "manual"`: class B,
/// the host holds and is paused.
fn stuck(k: &Key) -> Executor<Fake> {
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

/// The packages back as `procedure` records them, so that another
/// procedure built by it can be approved and run.
fn packages_as_before(x: &mut Executor<Fake>) {
    x.host.installed = Fake::new().installed;
}

fn set_reason(x: &mut Executor<Fake>, reason: &str) {
    let e = x.plans.iter_mut().find(|e| e.proc.plan_id == ID).unwrap();
    e.reason = Some(reason.to_string());
}

/// Show the keep record and sign it.
fn keep(x: &mut Executor<Fake>, k: &Key, why: &str) -> Result<KeptByHand, Refused> {
    let shown = x.show_keep(ID, why)?;
    x.keep_as_is(ID, &kp_sign(k, shown.record.as_bytes()))
}

#[test]
fn every_class_b_reason_is_kept_and_the_next_procedure_runs() {
    let k = Key::new(1);
    for reason in PLAN_ACTION_REASONS {
        let mut x = stuck(&k);
        set_reason(&mut x, reason);
        assert!(!x.holds().is_empty(), "{reason}");
        let log = x.host.log.clone();
        let shown = x.show_keep(ID, kp::FIXED_BY_HAND).unwrap();
        assert_eq!(shown.state, State::NeedsAttention);
        assert_eq!(shown.reason, *reason);
        assert!(shown.first_signer.is_none());
        let rec = kp::parse(shown.record.as_bytes()).unwrap();
        assert_eq!(
            (
                rec.state.as_str(),
                rec.reason.as_str(),
                rec.host_id.as_str()
            ),
            (kp::STATE, *reason, HOST)
        );
        assert_eq!(rec.plan_hash, shown.plan_hash);
        let got = x
            .keep_as_is(ID, &kp_sign(&k, shown.record.as_bytes()))
            .unwrap();
        assert_eq!(
            (got.state, got.reason.as_deref(), got.second_needed),
            (State::Done, Some(KEPT_AS_IS), false),
            "{reason}"
        );
        assert_eq!(x.state(ID), Some(State::Done));
        let kept = x.kept_as_is(ID).unwrap();
        assert_eq!(
            (kept.reason.as_str(), kept.person_reason.as_str()),
            (*reason, kp::FIXED_BY_HAND)
        );
        assert_eq!(kept.approval_id, rec.approval_id);
        assert_eq!(kept.fingerprint, k.signer("k0.pub").fingerprint());
        assert!(kept.second_fingerprint.is_none());
        assert_eq!(x.host.log, log, "{reason}: nothing on the machine changes");
        // Saved, and read back after a restart.
        let y = Executor::restore(x.cfg.clone(), Fake::new(), &x.host.saved).unwrap();
        assert_eq!(y.kept_as_is(ID), Some(kept));
        // The hold is released: resume, and the next procedure runs.
        assert!(x.holds().is_empty(), "{reason}");
        x.resume().unwrap();
        packages_as_before(&mut x);
        submit(&mut x, &procedure("pp-2", vec![restart_nginx()])).unwrap();
        approve1(&mut x, "pp-2", &k).unwrap();
        assert_eq!(run_done(&mut x).state, State::Done, "{reason}");
    }
}

#[test]
fn every_other_state_and_class_c_is_refused() {
    let k = Key::new(1);
    for reason in [
        ROLLBACK_UNVERIFIED,
        ROLLBACK_KERNEL_MISMATCH,
        "rollback_failed",
        "unknown_reason",
        KEPT_AS_IS,
    ] {
        let mut x = stuck(&k);
        set_reason(&mut x, reason);
        assert_eq!(
            x.show_keep(ID, kp::FIXED_BY_HAND).err(),
            Some(no(KEEP_STATE_NOT_ALLOWED)),
            "{reason}"
        );
        assert_eq!(
            x.keep_as_is(ID, b"x").err(),
            Some(no(KEEP_STATE_NOT_ALLOWED)),
            "{reason}"
        );
    }
    // Every state but needs_attention.
    let mut y = exec(SecondSigner::Same, &[&k]);
    submit(&mut y, &procedure(ID, vec![restart_nginx()])).unwrap();
    assert_eq!(
        y.show_keep(ID, kp::FIXED_BY_HAND).err(),
        Some(no(KEEP_STATE_NOT_ALLOWED))
    );
    approve1(&mut y, ID, &k).unwrap();
    assert_eq!(
        y.show_keep(ID, kp::FIXED_BY_HAND).err(),
        Some(no(KEEP_STATE_NOT_ALLOWED))
    );
    run_done(&mut y);
    assert_eq!(
        y.show_keep(ID, kp::FIXED_BY_HAND).err(),
        Some(no(KEEP_STATE_NOT_ALLOWED))
    );
    assert_eq!(
        y.show_keep("pp-9", kp::FIXED_BY_HAND).err(),
        Some(no("unknown_plan"))
    );
}

#[test]
fn only_the_two_person_reasons_are_accepted() {
    let k = Key::new(1);
    let mut x = stuck(&k);
    for bad in [
        "",
        "fixed",
        "it works",
        "FIXED_BY_HAND",
        "rollback_manual_required",
    ] {
        assert_eq!(
            x.show_keep(ID, bad).err(),
            Some(no(BAD_PERSON_REASON)),
            "{bad}"
        );
    }
    let got = keep(&mut x, &k, kp::ACCEPTED_AS_IS).unwrap();
    assert_eq!(got.state, State::Done);
    assert_eq!(x.kept_as_is(ID).unwrap().person_reason, kp::ACCEPTED_AS_IS);
}

#[test]
fn a_used_id_an_expired_record_and_a_rollback_signature_are_refused() {
    let k = Key::new(1);
    // Expired: valid for 600 seconds by the executor's clock.
    let mut x = stuck(&k);
    let shown = x.show_keep(ID, kp::FIXED_BY_HAND).unwrap();
    let sig = kp_sign(&k, shown.record.as_bytes());
    advance(&mut x, 600);
    assert_eq!(
        x.keep_as_is(ID, &sig).err(),
        Some(no("keep_record_expired"))
    );
    assert_eq!(x.state(ID), Some(State::NeedsAttention));

    // A signature in the rollback or the approval namespace.
    let mut x = stuck(&k);
    let shown = x.show_keep(ID, kp::FIXED_BY_HAND).unwrap();
    for ns in [
        pezate_approval::ROLLBACK_NAMESPACE,
        pezate_approval::NAMESPACE,
    ] {
        let other = sign_ns(&k, ns, shown.record.as_bytes());
        assert_eq!(
            x.keep_as_is(ID, &other).err(),
            Some(no("wrong_namespace")),
            "{ns}"
        );
    }
    // A keep signature is not a rollback either.
    let rb = x.show_rollback(ID).unwrap();
    let as_rb = kp_sign(&k, rb.record.as_bytes());
    assert_eq!(
        x.rollback_manual(ID, false, &as_rb).err(),
        Some(no("wrong_namespace"))
    );
    // A stranger's key.
    assert_eq!(
        x.keep_as_is(ID, &kp_sign(&Key::new(9), shown.record.as_bytes()))
            .err(),
        Some(no("unknown_signer"))
    );
    assert_eq!(x.state(ID), Some(State::NeedsAttention));

    // A used id: the same record and signature again, on a copy of the
    // state from before the keep whose used ids are those after it.
    let mut x = stuck(&k);
    let shown = x.show_keep(ID, kp::FIXED_BY_HAND).unwrap();
    let sig = kp_sign(&k, shown.record.as_bytes());
    let before = x.plans.clone();
    x.keep_as_is(ID, &sig).unwrap();
    x.plans = before;
    assert_eq!(x.keep_as_is(ID, &sig).err(), Some(no("approval_reused")));
    assert_eq!(x.state(ID), Some(State::NeedsAttention));

    // Not shown: nothing to sign.
    let mut x = stuck(&k);
    assert_eq!(x.keep_as_is(ID, b"x").err(), Some(no("not_shown")));
}

#[test]
fn the_record_must_still_say_what_is_true_now() {
    let k = Key::new(1);
    // Left class B between show and keep.
    let mut x = stuck(&k);
    let shown = x.show_keep(ID, kp::FIXED_BY_HAND).unwrap();
    let sig = kp_sign(&k, shown.record.as_bytes());
    set_reason(&mut x, ROLLBACK_UNVERIFIED);
    assert_eq!(
        x.keep_as_is(ID, &sig).err(),
        Some(no(KEEP_STATE_NOT_ALLOWED))
    );
    // Another class B reason: the record no longer says it.
    set_reason(&mut x, CHECK_DEFINITIONS_CHANGED);
    assert_eq!(x.keep_as_is(ID, &sig).err(), Some(no("record_mismatch")));
    assert_eq!(x.state(ID), Some(State::NeedsAttention));

    // Each field of the kept record the executor writes from its state
    // edited (hash, host, state, reason): refused before the signature is
    // looked at. The id, `not_after` and the person's reason are the
    // record's own; an edit of the signed bytes is refused by the
    // signature (below).
    type Edit = fn(&mut kp::Keep);
    let edits: [Edit; 4] = [
        |r| {
            r.plan_hash =
                "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into()
        },
        |r| r.host_id = "11111111111111111111111111111111".into(),
        |r| r.state = "done".into(),
        |r| r.reason = CHECK_DEFINITIONS_CHANGED.into(),
    ];
    for (i, edit) in edits.iter().enumerate() {
        let mut x = stuck(&k);
        x.show_keep(ID, kp::FIXED_BY_HAND).unwrap();
        let e = x.plans.iter_mut().find(|e| e.proc.plan_id == ID).unwrap();
        let mut rec = e.issued_keep.clone().unwrap();
        edit(&mut rec);
        e.issued_keep = Some(rec.clone());
        // Even signed as edited, it is not what the executor rebuilds.
        let bytes = kp::to_bytes(&rec).unwrap_or_default();
        let r = x.keep_as_is(ID, &kp_sign(&k, &bytes)).err();
        assert!(
            r == Some(no("record_mismatch")) || r == Some(no("bad_record")),
            "{i}: {r:?}"
        );
        assert_eq!(x.state(ID), Some(State::NeedsAttention), "{i}");
    }

    // The signed bytes differ from the kept record.
    let mut x = stuck(&k);
    let shown = x.show_keep(ID, kp::FIXED_BY_HAND).unwrap();
    let edited = shown.record.replace(kp::FIXED_BY_HAND, kp::ACCEPTED_AS_IS);
    assert_eq!(
        x.keep_as_is(ID, &kp_sign(&k, edited.as_bytes())).err(),
        Some(no("invalid_signature"))
    );
}

#[test]
fn show_reuses_the_record_for_the_same_reason_only() {
    let k = Key::new(1);
    let mut x = stuck(&k);
    let a = x.show_keep(ID, kp::FIXED_BY_HAND).unwrap();
    let b = x.show_keep(ID, kp::FIXED_BY_HAND).unwrap();
    assert_eq!(a.record, b.record);
    let c = x.show_keep(ID, kp::ACCEPTED_AS_IS).unwrap();
    assert_ne!(a.record, c.record);
    // Only the record issued last is accepted.
    assert_eq!(
        x.keep_as_is(ID, &kp_sign(&k, a.record.as_bytes())).err(),
        Some(no("invalid_signature"))
    );
    advance(&mut x, SHOW_REUSE_SECS as u64);
    let d = x.show_keep(ID, kp::ACCEPTED_AS_IS).unwrap();
    assert_ne!(c.record, d.record);
}

#[test]
fn a_second_signer_is_needed_when_configured() {
    let (k1, k2) = (Key::new(1), Key::new(2));
    let mut x = stuck(&k1);
    x.cfg.signers.push(k2.signer("k1.pub"));
    x.cfg.second_signer = SecondSigner::Other;
    let shown = x.show_keep(ID, kp::FIXED_BY_HAND).unwrap();
    let got = x
        .keep_as_is(ID, &kp_sign(&k1, shown.record.as_bytes()))
        .unwrap();
    assert!(got.second_needed);
    assert_eq!(got.state, State::NeedsAttention);
    assert_eq!(x.state(ID), Some(State::NeedsAttention));
    assert!(!x.holds().is_empty(), "still held");
    assert!(x.kept_as_is(ID).is_none());
    // The same record shown again names the first signer.
    let again = x.show_keep(ID, kp::FIXED_BY_HAND).unwrap();
    assert_eq!(again.record, shown.record);
    assert_eq!(
        again.first_signer.as_deref(),
        Some(k1.signer("k0.pub").fingerprint().as_str())
    );
    // The same key twice is not two people.
    assert_eq!(
        x.keep_as_is(ID, &kp_sign(&k1, shown.record.as_bytes()))
            .err(),
        Some(no("second_signer_must_differ"))
    );
    let got = x
        .keep_as_is(ID, &kp_sign(&k2, shown.record.as_bytes()))
        .unwrap();
    assert_eq!((got.state, got.second_needed), (State::Done, false));
    let kept = x.kept_as_is(ID).unwrap();
    assert_eq!(kept.fingerprint, k1.signer("k0.pub").fingerprint());
    assert_eq!(
        kept.second_fingerprint.as_deref(),
        Some(k2.signer("k1.pub").fingerprint().as_str())
    );
}

/// pp-1 stuck with `second_signer = "other"`, k1 and k2 in the signers.
fn stuck_two(k1: &Key, k2: &Key) -> Executor<Fake> {
    let mut x = stuck(k1);
    x.cfg.signers.push(k2.signer("k1.pub"));
    x.cfg.second_signer = SecondSigner::Other;
    x
}

#[test]
fn a_waiting_first_signature_is_never_dropped_by_another_reason() {
    let (k1, k2) = (Key::new(1), Key::new(2));
    let mut x = stuck_two(&k1, &k2);
    let shown = x.show_keep(ID, kp::FIXED_BY_HAND).unwrap();
    x.keep_as_is(ID, &kp_sign(&k1, shown.record.as_bytes()))
        .unwrap();
    // Another reason while the first waits: refused, nothing changes.
    let saved = x.host.saved.clone();
    assert_eq!(
        x.show_keep(ID, kp::ACCEPTED_AS_IS).err(),
        Some(no(KEEP_AWAITS_SECOND))
    );
    assert_eq!(x.host.saved, saved);
    // The same reason: the same record, still naming the first signer.
    let again = x.show_keep(ID, kp::FIXED_BY_HAND).unwrap();
    assert_eq!(again.record, shown.record);
    assert_eq!(
        again.first_signer.as_deref(),
        Some(k1.signer("k0.pub").fingerprint().as_str())
    );
    let got = x
        .keep_as_is(ID, &kp_sign(&k2, shown.record.as_bytes()))
        .unwrap();
    assert_eq!((got.state, got.second_needed), (State::Done, false));

    // A record that no longer says what is true (another class B reason)
    // is void with its first signature: a new one is issued.
    let mut x = stuck_two(&k1, &k2);
    let shown = x.show_keep(ID, kp::FIXED_BY_HAND).unwrap();
    x.keep_as_is(ID, &kp_sign(&k1, shown.record.as_bytes()))
        .unwrap();
    set_reason(&mut x, CHECK_DEFINITIONS_CHANGED);
    let other = x.show_keep(ID, kp::ACCEPTED_AS_IS).unwrap();
    assert_ne!(other.record, shown.record);
    assert!(other.first_signer.is_none());
    let got = x
        .keep_as_is(ID, &kp_sign(&k2, other.record.as_bytes()))
        .unwrap();
    assert!(got.second_needed, "the first of two again");

    // Past the reuse time the record has expired with its first
    // signature: a new one is issued.
    let mut x = stuck_two(&k1, &k2);
    let shown = x.show_keep(ID, kp::FIXED_BY_HAND).unwrap();
    x.keep_as_is(ID, &kp_sign(&k1, shown.record.as_bytes()))
        .unwrap();
    advance(&mut x, SHOW_REUSE_SECS as u64);
    let other = x.show_keep(ID, kp::ACCEPTED_AS_IS).unwrap();
    assert_ne!(other.record, shown.record);
    assert!(other.first_signer.is_none());
}

#[test]
fn a_first_signer_removed_before_the_second_stops_the_keep() {
    let (k1, k2) = (Key::new(1), Key::new(2));
    let mut x = stuck_two(&k1, &k2);
    let shown = x.show_keep(ID, kp::FIXED_BY_HAND).unwrap();
    x.keep_as_is(ID, &kp_sign(&k1, shown.record.as_bytes()))
        .unwrap();
    // The first signer's key is no longer in the signers.
    let gone = k1.signer("k0.pub").fingerprint();
    x.cfg.signers.retain(|s| s.fingerprint() != gone);
    let r = x
        .keep_as_is(ID, &kp_sign(&k2, shown.record.as_bytes()))
        .err();
    assert_eq!(r, Some(no("unknown_signer")));
    assert_eq!(x.state(ID), Some(State::NeedsAttention));
    assert!(x.kept_as_is(ID).is_none());
    assert!(!x
        .used_ids
        .contains_key(&kp::parse(shown.record.as_bytes()).unwrap().approval_id));
    assert!(!x.holds().is_empty(), "still held");
}

#[test]
fn a_failed_save_of_the_first_signature_changes_nothing() {
    let (k1, k2) = (Key::new(1), Key::new(2));
    let mut x = stuck_two(&k1, &k2);
    let shown = x.show_keep(ID, kp::FIXED_BY_HAND).unwrap();
    let sig = kp_sign(&k1, shown.record.as_bytes());
    let saved = x.host.saved.clone();
    x.host.crash_after_persists = Some(0);
    assert!(x.keep_as_is(ID, &sig).is_err());
    x.host.crash_after_persists = None;
    assert_eq!(x.host.saved, saved);
    assert_eq!(x.state(ID), Some(State::NeedsAttention));
    let e = x.plans.iter().find(|e| e.proc.plan_id == ID).unwrap();
    assert!(e.keep_first.is_none());
    let again = x.show_keep(ID, kp::FIXED_BY_HAND).unwrap();
    assert_eq!(again.record, shown.record);
    assert!(again.first_signer.is_none());
    // Tried again, it is the first of two.
    let got = x.keep_as_is(ID, &sig).unwrap();
    assert!(got.second_needed);
}

#[test]
fn a_signature_over_another_hosts_record_is_refused() {
    let k = Key::new(1);
    let mut x = stuck(&k);
    let shown = x.show_keep(ID, kp::FIXED_BY_HAND).unwrap();
    let mut rec = kp::parse(shown.record.as_bytes()).unwrap();
    rec.host_id = "22222222222222222222222222222222".into();
    let bytes = kp::to_bytes(&rec).unwrap();
    assert_eq!(
        x.keep_as_is(ID, &kp_sign(&k, &bytes)).err(),
        Some(no("invalid_signature"))
    );
    assert_eq!(x.state(ID), Some(State::NeedsAttention));
    assert!(x.kept_as_is(ID).is_none());
}

#[test]
fn a_keep_is_refused_while_the_state_lies_inside_the_root() {
    let k = Key::new(1);
    let mut x = stuck(&k);
    x.check_placement(STATE_DIR, LOG_DIR);
    let shown = x.show_keep(ID, kp::FIXED_BY_HAND).unwrap();
    let sig = kp_sign(&k, shown.record.as_bytes());
    x.host.inside = vec![STATE_DIR.into()];
    let saved = x.host.saved.clone();
    assert_eq!(
        x.keep_as_is(ID, &sig).err(),
        Some(no(STATE_INSIDE_SNAPSHOT))
    );
    assert_eq!(x.host.saved, saved);
    assert_eq!(x.state(ID), Some(State::NeedsAttention));
    assert!(x.kept_as_is(ID).is_none());
}

#[test]
fn keeping_adds_nothing_to_the_rollback_counts() {
    let k = Key::new(1);
    let mut x = stuck(&k);
    // As if automatic rollbacks had run before: the run is not ended.
    x.auto_rollback_streak = 1;
    x.rollbacks_started.push(x.now());
    let counts = x.rollback_counts();
    let manual = x.manual_rollbacks.clone();
    keep(&mut x, &k, kp::FIXED_BY_HAND).unwrap();
    assert_eq!(x.state(ID), Some(State::Done));
    assert_eq!(x.rollback_counts(), counts);
    assert_eq!(x.manual_rollbacks, manual);
}

#[test]
fn a_copied_host_and_a_failed_save_change_nothing() {
    let k = Key::new(1);
    let mut x = stuck(&k);
    let shown = x.show_keep(ID, kp::FIXED_BY_HAND).unwrap();
    let sig = kp_sign(&k, shown.record.as_bytes());
    x.set_host_id_cloned(true);
    assert_eq!(
        x.show_keep(ID, kp::FIXED_BY_HAND).err(),
        Some(no(pezate_ipc::warning::HOST_ID_CLONED))
    );
    assert_eq!(
        x.keep_as_is(ID, &sig).err(),
        Some(no(pezate_ipc::warning::HOST_ID_CLONED))
    );
    x.set_host_id_cloned(false);
    let saved = x.host.saved.clone();
    x.host.crash_after_persists = Some(0);
    assert!(x.keep_as_is(ID, &sig).is_err());
    assert_eq!(x.state(ID), Some(State::NeedsAttention));
    assert!(x.kept_as_is(ID).is_none());
    assert_eq!(x.host.saved, saved);
    x.host.crash_after_persists = None;
    x.keep_as_is(ID, &sig).unwrap();
    assert_eq!(x.state(ID), Some(State::Done));
}

/// A kept procedure counts as applied: it is newer than the one before
/// it for `newer_plan_applied`, and it adds nothing to the rollback
/// counts.
#[test]
fn a_kept_procedure_counts_as_applied() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.cfg.rollback_mode = RollbackMode::Manual;
    submit(&mut x, &procedure("pp-0", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-0", &k).unwrap();
    assert_eq!(run_done(&mut x).state, State::Done);
    packages_as_before(&mut x);
    x.host.fail_on = Some("unit");
    submit(&mut x, &procedure(ID, vec![restart_nginx()])).unwrap();
    approve1(&mut x, ID, &k).unwrap();
    assert_eq!(x.run_next().unwrap().state, State::NeedsAttention);
    x.host.fail_on = None;
    let before = x
        .host
        .log
        .iter()
        .filter(|l| l.starts_with("rollback"))
        .count();
    keep(&mut x, &k, kp::FIXED_BY_HAND).unwrap();
    assert_eq!(
        x.host
            .log
            .iter()
            .filter(|l| l.starts_with("rollback"))
            .count(),
        before
    );
    assert_eq!(x.show_rollback("pp-0").err(), Some(no(NEWER_PLAN_APPLIED)));
    // The kept one is the newest applied: its own rollback is offered.
    assert!(x.show_rollback(ID).is_ok());
}

/// A `diff-backup` executor with one key.
fn exec_diff(k: &Key) -> Executor<Fake> {
    let mut x = exec(SecondSigner::Same, &[k]);
    x.cfg.restore_backend = RestoreBackend::DiffBackup;
    x.stored_backend = RestoreBackend::DiffBackup;
    x.cfg.protection_level = Declaration::Declared(ProtectionLevel::Pl0);
    x
}

/// pp-1 failed its check and the diff restore helper answered `code`
/// (with `verified` false): what the run ended in.
fn diff_restore_answered(k: &Key, code: &'static str) -> (Executor<Fake>, Outcome) {
    let mut x = exec_diff(k);
    submit(&mut x, &procedure(ID, vec![restart_nginx()])).unwrap();
    approve1(&mut x, ID, k).unwrap();
    x.host.fail_on = Some("unit");
    x.host.diff.restore = Some((code, false));
    let out = x.run_next().unwrap();
    x.host.fail_on = None;
    (x, out)
}

/// The diff helper's codes for a restore refused before it changed
/// anything, but those it shares with the snapper helper (they stay
/// class C).
fn diff_refused_before_change() -> Vec<&'static str> {
    use diff::codes::{Group, CODES};
    CODES
        .iter()
        .filter(|(c, _, g)| {
            matches!(g, Group::BeforeChange | Group::NotCovered | Group::Refused)
                && !pezate_rollback_core::codes::RETRYABLE.contains(c)
                && !pezate_rollback_core::codes::HELPER_CODES
                    .iter()
                    .any(|(h, _)| h == c)
        })
        .map(|(c, _, _)| *c)
        .collect()
}

/// A diff restore the helper refused before any change holds the host in
/// class B, as `rollback_failed`; resume is refused; a person restores by
/// hand and closes it with a signed keep, and the next procedure runs.
#[test]
fn a_diff_restore_refused_before_any_change_is_kept() {
    let k = Key::new(1);
    let codes = diff_refused_before_change();
    for c in [
        "busy",
        "diff_copy_mismatch",
        "diff_state_moved",
        "diff_previous_deb_missing",
    ] {
        assert!(codes.contains(&c), "{c}");
    }
    for code in codes {
        let want = if code == "busy" {
            diff::DIFF_RESTORE_BUSY
        } else {
            code
        };
        let (mut x, out) = diff_restore_answered(&k, code);
        assert_eq!(
            (out.state, out.reason),
            (State::NeedsAttention, Some(want)),
            "{code}"
        );
        assert_eq!(x.plans[0].safety_lost, None, "{code}");
        assert_eq!(attention_class(Some(want)), AttentionClass::PlanAction);
        assert_eq!(restore_class(Some(want)), RestoreClass::RollbackFailed);
        let holds = x.holds();
        assert_eq!(holds.len(), 1, "{code}");
        assert_eq!(holds[0].class, Some(AttentionClass::PlanAction), "{code}");
        assert!(x.resume().is_err(), "{code}");
        let calls = x.host.diff.calls.clone();
        for why in kp::PERSON_REASONS {
            let mut y = diff_restore_answered(&k, code).0;
            let got = keep(&mut y, &k, why).unwrap();
            assert_eq!(
                (got.state, got.reason.as_deref()),
                (State::Done, Some(KEPT_AS_IS)),
                "{code} {why}"
            );
            assert_eq!(y.kept_as_is(ID).unwrap().reason, want, "{code}");
        }
        keep(&mut x, &k, kp::FIXED_BY_HAND).unwrap();
        assert_eq!(x.state(ID), Some(State::Done), "{code}");
        // The keep starts no restore and changes nothing.
        assert_eq!(x.host.diff.calls, calls, "{code}");
        assert!(x.holds().is_empty(), "{code}");
        x.resume().unwrap();
        packages_as_before(&mut x);
        submit(&mut x, &procedure("pp-2", vec![restart_nginx()])).unwrap();
        approve1(&mut x, "pp-2", &k).unwrap();
        assert_eq!(run_done(&mut x).state, State::Done, "{code}");
    }
}

/// A diff restore that may have changed the host, or whose end is not
/// known, stays class C: marked, and a keep is refused. So are the
/// helper's codes it shares with the snapper helper.
#[test]
fn a_diff_restore_that_may_have_changed_the_host_is_not_kept() {
    use diff::codes::{Group, CODES};
    let k = Key::new(1);
    let refused = |x: &mut Executor<Fake>, what: &str| {
        assert_eq!(
            x.show_keep(ID, kp::FIXED_BY_HAND).err(),
            Some(no(KEEP_STATE_NOT_ALLOWED)),
            "{what}"
        );
        assert_eq!(
            x.keep_as_is(ID, b"x").err(),
            Some(no(KEEP_STATE_NOT_ALLOWED)),
            "{what}"
        );
        assert_eq!(x.state(ID), Some(State::NeedsAttention), "{what}");
    };
    // The helper's own answers: maybe changed, its checks passed by, its
    // places not trusted. Each one is marked.
    for (code, _, g) in CODES {
        if !matches!(
            g,
            Group::MaybeChanged | Group::CheckBypassed | Group::StoreUnhealthy
        ) {
            continue;
        }
        let (mut x, out) = diff_restore_answered(&k, code);
        assert_eq!(out.state, State::NeedsAttention, "{code}");
        let reason = out.reason.unwrap();
        assert_eq!(
            attention_class(Some(reason)),
            AttentionClass::SafetyLost,
            "{code}"
        );
        assert!(x.plans[0].safety_lost.is_some(), "{code}");
        refused(&mut x, code);
    }
    // The codes shared with the snapper helper stay class C.
    for code in [
        "clock_invalid",
        "config_invalid",
        "not_root",
        "result_dir_invalid",
    ] {
        let (mut x, out) = diff_restore_answered(&k, code);
        assert_eq!(out.reason, Some(code));
        assert_eq!(
            attention_class(Some(code)),
            AttentionClass::SafetyLost,
            "{code}"
        );
        refused(&mut x, code);
    }
    // The daemon's codes for the helper's unit, and the end not known.
    for code in [
        diff::DIFF_RESTORE_INCOMPLETE,
        "diff_timeout",
        "diff_start_failed",
        "diff_job_incomplete",
        "diff_result_missing",
        "diff_result_invalid",
        "diff_result_stale",
        "diff_input_failed",
        "persist_failed",
    ] {
        let mut x = stuck(&k);
        set_reason(&mut x, code);
        refused(&mut x, code);
    }
    // A marked procedure is refused whatever its reason.
    let (mut x, _) = diff_restore_answered(&k, "diff_copy_mismatch");
    x.plans[0].safety_lost = Some(diff::DIFF_RESTORE_INCOMPLETE.to_string());
    refused(&mut x, "marked");
}

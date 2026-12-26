// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The auditor's result as the executor takes it: every refusal, the
//! plan-wide mark of a procedure the auditor did not review (it needs the
//! second stage and is named in the signed record), and `fetch`.

use super::*;
use pezate_ipc::{
    AuditMark, AuditOutcome, AuditResult, DataSection, MarkKind, NotReviewedReason, ScriptBundle,
};
use pezate_plan_model::{DataRef, ScriptStep};

fn result(outcome: AuditOutcome, reason: Option<NotReviewedReason>) -> AuditResult {
    AuditResult {
        outcome,
        reason,
        marks: vec![],
        request_sha256: None,
        answer_sha256: None,
    }
}

fn mark(step: u32, line: u32, kind: MarkKind) -> AuditMark {
    AuditMark { step, line, kind }
}

fn not_reviewed(reason: NotReviewedReason) -> AuditResult {
    result(AuditOutcome::NotReviewed, Some(reason))
}

/// A procedure (snapshot, upgrade, nginx restart) submitted, with no
/// auditor result yet.
fn submitted(x: &mut Executor<Fake>) -> String {
    let bytes = procedure("pp-1", vec![restart_nginx()]);
    x.submit(&bytes).unwrap();
    plan::hash_bytes(&bytes)
}

/// The canonical script has three lines.
fn bundle(step: u32) -> ScriptBundle {
    ScriptBundle {
        step,
        canon: "set -euo pipefail\nsystemctl reload -- nginx.service\ntrue\n".into(),
        data: vec![DataSection {
            name: "d1".into(),
            content: "server_tokens off;\n".into(),
        }],
        human: "#!/bin/bash\nset -euo pipefail\nsystemctl reload nginx.service\ntrue\n".into(),
    }
}

fn script_step(b: &ScriptBundle) -> Step {
    Step::LevelB(ScriptStep {
        canon_version: pezate_plan_model::LEVEL_B_CANON_VERSION.into(),
        canon_sha256: plan::hash_bytes(b.canon.as_bytes()),
        canon_bytes: b.canon.len() as u64,
        human_sha256: plan::hash_bytes(b.human.as_bytes()),
        human_bytes: b.human.len() as u64,
        data: b
            .data
            .iter()
            .map(|d| DataRef {
                name: d.name.clone(),
                sha256: plan::hash_bytes(d.content.as_bytes()),
                bytes: d.content.len() as u64,
            })
            .collect(),
    })
}

/// An executor holding a waiting procedure with a script step at index 2
/// and its stored scripts. V1 still refuses script steps on receipt, and
/// a saved state with one among the procedures to apply is refused
/// (`bad_state`, see `stages.rs`), so the entry is changed in memory, as
/// a later version that applies script steps would hold it.
fn with_script_pending() -> (Executor<Fake>, String, ScriptBundle, Vec<u8>) {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    submitted(&mut x);
    let b = bundle(2);
    let bytes = procedure("pp-1", vec![script_step(&b)]);
    let proc = plan::parse(&bytes).unwrap();
    let mut fresh = Fake::new();
    fresh.stored_scripts.push((
        "pp-1".into(),
        pezate_ipc::encode_scripts(std::slice::from_ref(&b)).unwrap(),
    ));
    let mut y = Executor::restore(x.cfg.clone(), fresh, &x.host.saved).unwrap();
    y.plans[0].proc = proc;
    y.plans[0].plan_hash = plan::hash_bytes(&bytes);
    (y, plan::hash_bytes(&bytes), b, bytes)
}

#[test]
fn canon_lines_count_a_last_line_without_newline() {
    assert_eq!(canon_line_count(""), 0);
    assert_eq!(canon_line_count("a\n"), 1);
    assert_eq!(canon_line_count("a\nb"), 2);
    assert_eq!(canon_line_count("a\nb\n"), 2);
    assert_eq!(canon_line_count(&bundle(0).canon), 3);
}

#[test]
fn outcomes_that_do_not_fit_are_refused() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    let h = submitted(&mut x);
    let mut with_reason = result(AuditOutcome::Reviewed, Some(NotReviewedReason::AiFailed));
    let no_reason = result(AuditOutcome::NotReviewed, None);
    let mut nss_reason = result(
        AuditOutcome::NoLevelBSteps,
        Some(NotReviewedReason::AiFailed),
    );
    let mut nss_marks = result(AuditOutcome::NoLevelBSteps, None);
    nss_marks.marks.push(mark(2, 0, MarkKind::Unclear));
    with_reason.marks.push(mark(2, 0, MarkKind::Unclear));
    nss_reason.marks.clear();
    for bad in [&with_reason, &no_reason, &nss_reason, &nss_marks] {
        assert_eq!(
            x.audit_result("pp-1", &h, bad),
            Err(no(BAD_OUTCOME)),
            "{bad:?}"
        );
    }
    // Nothing was kept: still nothing to show.
    assert_eq!(x.show("pp-1").unwrap_err(), no("audit_missing"));
    // no_level_b_steps without marks fits a procedure without script steps.
    x.audit_result("pp-1", &h, &result(AuditOutcome::NoLevelBSteps, None))
        .unwrap();
    let shown = x.show("pp-1").unwrap();
    assert_eq!(shown.audit.outcome, AuditOutcome::NoLevelBSteps);
    assert!(shown.marks.not_reviewed.is_none());
}

#[test]
fn no_level_b_steps_is_refused_for_a_procedure_with_script_steps() {
    let (mut x, h, _, _) = with_script_pending();
    assert_eq!(
        x.audit_result("pp-1", &h, &result(AuditOutcome::NoLevelBSteps, None)),
        Err(no(BAD_OUTCOME))
    );
    x.audit_result("pp-1", &h, &result(AuditOutcome::Reviewed, None))
        .unwrap();
}

#[test]
fn marks_name_a_line_their_step_has() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    let h = submitted(&mut x);
    // A step without a script has only the whole step, line 0.
    let mut r = result(AuditOutcome::Reviewed, None);
    r.marks = vec![
        mark(2, 0, MarkKind::Unclear),
        mark(1, 1, MarkKind::HiddenEffect),
    ];
    assert_eq!(x.audit_result("pp-1", &h, &r), Err(no(BAD_MARK_LINE)));
    // The whole result was refused, the good mark too.
    assert_eq!(x.show("pp-1").unwrap_err(), no("audit_missing"));
    // The same mark twice, or past the limit, is refused whole.
    let mut twice = result(AuditOutcome::Reviewed, None);
    twice.marks = vec![mark(2, 0, MarkKind::Unclear); 2];
    assert_eq!(x.audit_result("pp-1", &h, &twice), Err(no(BAD_AUDIT_MARKS)));
    let mut many = result(AuditOutcome::Reviewed, None);
    many.marks = (0..=pezate_ipc::MAX_AUDIT_MARKS as u32)
        .map(|l| mark(2, l, MarkKind::Unclear))
        .collect();
    assert_eq!(x.audit_result("pp-1", &h, &many), Err(no(BAD_AUDIT_MARKS)));
    r.marks.pop();
    x.audit_result("pp-1", &h, &r).unwrap();
    let shown = x.show("pp-1").unwrap();
    assert_eq!(shown.marks.auditor, vec![mark(2, 0, MarkKind::Unclear)]);
    assert_eq!(shown.audit, r);
}

#[test]
fn script_step_marks_stay_within_the_canonical_script() {
    let (mut x, h, b, _) = with_script_pending();
    let lines = canon_line_count(&b.canon) as u32;
    assert_eq!(lines, 3);
    let with = |marks: Vec<AuditMark>| AuditResult {
        marks,
        ..result(AuditOutcome::Reviewed, None)
    };
    for bad in [
        with(vec![mark(2, lines + 1, MarkKind::DataAsCode)]),
        with(vec![
            mark(2, 1, MarkKind::DataAsCode),
            mark(1, 2, MarkKind::Unclear),
        ]),
    ] {
        assert_eq!(x.audit_result("pp-1", &h, &bad), Err(no(BAD_MARK_LINE)));
    }
    // The last line and the whole step are lines the step has.
    let good = with(vec![
        mark(2, 0, MarkKind::CanonMismatch),
        mark(2, lines, MarkKind::WritesSensitive),
    ]);
    x.audit_result("pp-1", &h, &good).unwrap();
    assert_eq!(
        x.audit_result("pp-1", &h, &good),
        Err(no("audit_already_received"))
    );
}

#[test]
fn lines_are_checked_against_the_stored_scripts() {
    let (mut x, h, _, _) = with_script_pending();
    let r = AuditResult {
        marks: vec![mark(2, 1, MarkKind::Unclear)],
        ..result(AuditOutcome::Reviewed, None)
    };
    // Scripts that no longer match the procedure, or none at all, refuse
    // a mark on the script step.
    let mut other = bundle(2);
    other.canon.push_str("false\n");
    x.host.stored_scripts = vec![("pp-1".into(), pezate_ipc::encode_scripts(&[other]).unwrap())];
    assert_eq!(
        x.audit_result("pp-1", &h, &r).unwrap_err().code,
        pezate_ipc::scripts::SCRIPT_CANON_BYTES_MISMATCH
    );
    x.host.stored_scripts.clear();
    assert_eq!(
        x.audit_result("pp-1", &h, &r).unwrap_err().code,
        pezate_ipc::scripts::SCRIPT_BUNDLE_MISSING
    );
}

#[test]
fn not_reviewed_is_shown_and_needs_the_second_approver() {
    let a = Key::new(1);
    let b = Key::new(2);
    for (second_key, ok) in [(&a, false), (&b, true)] {
        let mut x = exec(SecondSigner::Other, &[&a, &b]);
        let h = submitted(&mut x);
        let mut r = not_reviewed(NotReviewedReason::AiDisabled);
        r.request_sha256 = Some(h.clone());
        x.audit_result("pp-1", &h, &r).unwrap();
        let shown = x.show("pp-1").unwrap();
        // No step is marked, yet the whole procedure is.
        assert!(shown.marks.second_stage().is_empty());
        assert_eq!(
            shown.marks.not_reviewed,
            Some(NotReviewedReason::AiDisabled)
        );
        assert!(shown.marks.needs_second());
        assert_eq!(shown.audit, r);
        let rec = pezate_approval::record::parse_stage1(shown.record.as_bytes()).unwrap();
        assert_eq!(rec.audit_outcome, "not_reviewed");
        assert_eq!(rec.audit_reason.as_deref(), Some("ai_disabled"));
        assert!(rec.needs_second_stage());
        let sig = a.sign(shown.record.as_bytes());
        let st = x
            .approve("pp-1", &shown.plan_hash, shown.txn_hash.as_deref(), &sig)
            .unwrap();
        assert_eq!(st, State::AwaitingSecond);
        assert!(x.run_next().is_none());
        let second = x.show_second("pp-1").unwrap();
        let rec2 = pezate_approval::record::parse_stage2(second.stage2.as_bytes()).unwrap();
        assert!(rec2.steps.is_empty());
        let r2 = x.approve_dangerous(
            "pp-1",
            &shown.plan_hash,
            &second_key.sign(second.stage2.as_bytes()),
        );
        if ok {
            assert_eq!(r2.unwrap(), State::Approved);
            assert_eq!(run_done(&mut x).state, State::Done);
        } else {
            assert_eq!(r2, Err(no("second_signer_must_differ")));
            assert_eq!(x.state("pp-1"), Some(State::AwaitingSecond));
        }
    }
}

#[test]
fn reviewed_without_marks_needs_no_second_stage() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    let h = submitted(&mut x);
    x.audit_result("pp-1", &h, &result(AuditOutcome::Reviewed, None))
        .unwrap();
    let shown = x.show("pp-1").unwrap();
    assert!(!shown.marks.needs_second());
    assert_eq!(approve1(&mut x, "pp-1", &k).unwrap(), State::Approved);
}

/// The saved state with the stored result of plan `pp-1` replaced.
fn tampered(x: &Executor<Fake>, r: &AuditResult) -> Vec<u8> {
    let mut v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    v["plans"][0]["auditor"] = serde_json::to_value(r).unwrap();
    serde_json::to_vec(&v).unwrap()
}

#[test]
fn a_record_whose_outcome_is_not_the_stored_one_is_refused() {
    let k = Key::new(1);
    // At approval: the record shown says reviewed, the stored result says
    // not reviewed.
    let mut x = exec(SecondSigner::Same, &[&k]);
    let h = submitted(&mut x);
    x.audit_result("pp-1", &h, &result(AuditOutcome::Reviewed, None))
        .unwrap();
    let shown = x.show("pp-1").unwrap();
    // `show` keeps the record it issued in memory only; put it in the
    // saved state too, as a later save would.
    let mut v: serde_json::Value =
        serde_json::from_slice(&tampered(&x, &not_reviewed(NotReviewedReason::AiFailed))).unwrap();
    let issued = pezate_approval::record::parse_stage1(shown.record.as_bytes()).unwrap();
    v["plans"][0]["issued"] = serde_json::to_value(&issued).unwrap();
    v["plans"][0]["issued_at"] = serde_json::json!(x.host.now);
    let saved = serde_json::to_vec(&v).unwrap();
    let mut y = Executor::restore(x.cfg.clone(), Fake::new(), &saved).unwrap();
    let sig = k.sign(shown.record.as_bytes());
    assert_eq!(
        y.approve("pp-1", &shown.plan_hash, shown.txn_hash.as_deref(), &sig),
        Err(no("approval_does_not_match"))
    );
    assert_eq!(y.state("pp-1"), Some(State::Pending));

    // Before running: approved as not reviewed (ai_failed), stored now as
    // another reason.
    let mut x = exec(SecondSigner::Same, &[&k]);
    let h = submitted(&mut x);
    x.audit_result("pp-1", &h, &not_reviewed(NotReviewedReason::AiFailed))
        .unwrap();
    let shown = x.show("pp-1").unwrap();
    let sig = k.sign(shown.record.as_bytes());
    x.approve("pp-1", &shown.plan_hash, shown.txn_hash.as_deref(), &sig)
        .unwrap();
    let second = x.show_second("pp-1").unwrap();
    x.approve_dangerous("pp-1", &shown.plan_hash, &k.sign(second.stage2.as_bytes()))
        .unwrap();
    let saved = tampered(&x, &not_reviewed(NotReviewedReason::NoRecording));
    let mut y = Executor::restore(x.cfg.clone(), Fake::new(), &saved).unwrap();
    let out = y.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::Invalid, Some("approval_does_not_match"))
    );
    assert!(y.host.log.is_empty());
    // The untouched state runs.
    let mut z = Executor::restore(x.cfg.clone(), Fake::new(), &x.host.saved).unwrap();
    assert_eq!(run_done(&mut z).state, State::Done);
}

#[test]
fn fetch_returns_what_was_stored() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    let bytes = procedure("pp-1", vec![restart_nginx()]);
    x.submit(&bytes).unwrap();
    let f = x.audit_fetch("pp-1").unwrap();
    assert_eq!(f.plan.as_bytes(), bytes.as_slice());
    assert_eq!(f.plan_hash, plan::hash_bytes(&bytes));
    assert!(f.scripts.is_empty());
    assert_eq!(x.audit_fetch("pp-2"), Err(no("unknown_plan")));
    // Only while waiting.
    x.audit_result("pp-1", &f.plan_hash, &result(AuditOutcome::Reviewed, None))
        .unwrap();
    assert!(x.audit_fetch("pp-1").is_ok());
    approve1(&mut x, "pp-1", &k).unwrap();
    assert_eq!(x.audit_fetch("pp-1"), Err(no("not_pending")));

    // With a script step: the scripts as stored.
    let (mut y, h, b, bytes) = with_script_pending();
    let f = y.audit_fetch("pp-1").unwrap();
    assert_eq!(f.plan.as_bytes(), bytes.as_slice());
    assert_eq!(f.plan_hash, h);
    assert_eq!(f.scripts, vec![b]);
    y.host.stored_scripts.clear();
    assert_eq!(
        y.audit_fetch("pp-1").unwrap_err().code,
        pezate_ipc::scripts::SCRIPT_BUNDLE_MISSING
    );
}

#[test]
fn the_record_names_the_same_codes_as_the_protocol() {
    assert_eq!(
        AuditOutcome::NotReviewed.code(),
        pezate_approval::record::NOT_REVIEWED
    );
    let seen = audit_seen(&not_reviewed(NotReviewedReason::AiAnswerRefused));
    assert_eq!(seen.outcome, "not_reviewed");
    assert_eq!(seen.reason, Some("ai_answer_refused"));
}

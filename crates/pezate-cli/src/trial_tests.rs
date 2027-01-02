// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The trial record bound into an approval: the CLI checks it against the
//! record and the procedure, refuses a record that binds one it was not
//! given, and shows its content before each signature. Answers are built
//! here as an executor would build them; every value is synthetic.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use crate::{check, screen};
use pezate_approval::record::{self, AuditSeen, RestoreBackend, SCHEMA_V1};
use pezate_exec::marks::Marks;
use pezate_exec::{Shown, ShownSecond};
use pezate_ipc::{AuditOutcome, AuditResult};
use pezate_plan_model::trial::{self, Trial, TrialDir, TrialEntry, TrialKind, TrialStep};
use pezate_plan_model::{self as plan, Procedure, ScriptStep, Step, LEVEL_B_CANON_VERSION};
use pezate_render::heading as h;

const ID: &str = "0123456789abcdef0123456789abcdef";

fn hx(c: char) -> String {
    format!("sha256:{}", c.to_string().repeat(64))
}

fn script() -> Step {
    Step::LevelB(ScriptStep {
        canon_version: LEVEL_B_CANON_VERSION.into(),
        canon_sha256: hx('1'),
        canon_bytes: 10,
        human_sha256: hx('2'),
        human_bytes: 12,
        data: vec![],
    })
}

/// A snapshot and two script steps (1 and 2), no package step.
fn proc() -> Procedure {
    Procedure {
        schema: plan::SCHEMA.into(),
        plan_id: "pp-1".into(),
        host_id: "0123456789abcdef0123456789abcdef".into(),
        created_at: "2026-11-21T03:00:00Z".into(),
        expires_at: "2026-11-22T03:00:00Z".into(),
        inventory_hash: hx('a'),
        steps: vec![Step::Snapshot {}, script(), script()],
        explain: None,
        notices_incomplete: false,
        osv_upstream_old_hours: None,
        affected_not_planned: None,
        fixed_unverified: Vec::new(),
        to_replaced: Vec::new(),
    }
}

fn entry(path: &str, kind: TrialKind) -> TrialEntry {
    let here = kind != TrialKind::Absent;
    TrialEntry {
        path: path.into(),
        kind,
        sha256: (kind == TrialKind::File).then(|| hx('c')),
        target: (kind == TrialKind::Symlink).then(|| "a.conf".into()),
        mode: if here { 0o640 } else { 0 },
        uid: 0,
        gid: if here { 4 } else { 0 },
        nlink: u64::from(here),
        acl: false,
        xattr: false,
        varies: false,
    }
}

fn trial_of(p: &Procedure) -> Trial {
    let mut link = entry("/etc/example/b.conf", TrialKind::Symlink);
    link.mode = 0o777;
    let mut old = entry("/etc/example/b.conf", TrialKind::File);
    old.xattr = true;
    Trial {
        schema: trial::TRIAL_SCHEMA.into(),
        plan_id: p.plan_id.clone(),
        plan_hash: plan::hash(p).unwrap(),
        steps: vec![
            TrialStep {
                index: 1,
                written: vec![entry("/etc/example/a.conf", TrialKind::File), link],
                before: vec![entry("/etc/example/a.conf", TrialKind::Absent), old],
                rw_dirs: vec![TrialDir {
                    path: "/etc/example".into(),
                    before: vec!["b.conf".into(), "old.conf".into()],
                    after: vec!["a.conf".into(), "b.conf".into()],
                }],
                opened: vec!["/etc/example".into()],
                bash_sha256: hx('b'),
                bash_version: "5.2.15(1)-release".into(),
            },
            TrialStep {
                index: 2,
                written: vec![entry("/var/lib/example/state", TrialKind::File)],
                before: vec![entry("/var/lib/example/state", TrialKind::File)],
                rw_dirs: vec![],
                opened: vec![],
                bash_sha256: hx('b'),
                bash_version: "5.2.15(1)-release".into(),
            },
        ],
    }
}

fn reviewed() -> AuditResult {
    AuditResult {
        outcome: AuditOutcome::Reviewed,
        reason: None,
        marks: vec![],
        request_sha256: None,
        answer_sha256: None,
    }
}

const SEEN: AuditSeen<'static> = AuditSeen {
    outcome: "reviewed",
    reason: None,
};

/// A `show` answer for `p` carrying `rec`.
fn shown(p: &Procedure, rec: &record::Stage1) -> Shown {
    let audit = reviewed();
    Shown {
        format: "deb".into(),
        plan: String::from_utf8(plan::canonical(p).unwrap()).unwrap(),
        plan_hash: plan::hash(p).unwrap(),
        resolution: None,
        txn_hash: None,
        marks: Marks::audited(p, &audit, None),
        audit,
        record: String::from_utf8(record::to_bytes(rec).unwrap()).unwrap(),
        outside_snapshot: None,
        outside_unchecked: vec![],
        outside_sandbox_hidden: vec![],
        warnings: vec![],
        config_sha256: None,
        protection_level: None,
        trial: None,
        supersedes: vec![],
        restart_fail_at: None,
    }
}

fn stage1_record(p: &Procedure, raw: &[u8]) -> record::Stage1 {
    record::stage1_with_trial(
        p,
        ID,
        None,
        &[1, 2],
        SEEN,
        RestoreBackend::Snapper,
        Some(raw),
    )
    .unwrap()
}

/// The record of `p` with its trial fields taken out, in `schema`: what
/// an executor that binds no trial record, or an older version, would
/// hand over.
fn bare_record(p: &Procedure, schema: &str) -> record::Stage1 {
    let raw = trial::to_bytes(&trial_of(p)).unwrap();
    let mut r = stage1_record(p, &raw);
    r.schema = schema.into();
    r.trial_sha256 = None;
    for s in &mut r.second_stage {
        s.trial_step_hash = None;
    }
    r
}

fn shown_second(p: &Procedure, first: &record::Stage1) -> ShownSecond {
    ShownSecond {
        format: "deb".into(),
        plan: String::from_utf8(plan::canonical(p).unwrap()).unwrap(),
        plan_hash: plan::hash(p).unwrap(),
        resolution: None,
        stage1: String::from_utf8(record::to_bytes(first).unwrap()).unwrap(),
        stage2: String::from_utf8(record::to_bytes(&record::stage2(first).unwrap()).unwrap())
            .unwrap(),
        trial: None,
    }
}

#[test]
fn stage_one_checks_the_bound_trial_record() {
    let p = proc();
    let t = trial_of(&p);
    let raw = trial::to_bytes(&t).unwrap();
    let rec = stage1_record(&p, &raw);
    let s = shown(&p, &rec);
    let c = check::stage1_with_trial(&s, Some(&raw)).unwrap();
    assert_eq!(c.trial.as_ref(), Some(&t));
    // A record that binds one, checked without it: refused, not signed.
    assert_eq!(check::stage1(&s).unwrap_err().code, "trial_missing");
    // Other bytes (another trial, or the same one with a space).
    let mut other = t.clone();
    other.steps[1].written[0].mode = 0o600;
    let other = trial::to_bytes(&other).unwrap();
    assert_eq!(
        check::stage1_with_trial(&s, Some(&other)).unwrap_err().code,
        "trial_missing"
    );
    let mut spaced = raw.clone();
    spaced.insert(0, b' ');
    assert_eq!(
        check::stage1_with_trial(&s, Some(&spaced))
            .unwrap_err()
            .code,
        "trial_missing"
    );
    // A record that binds none: refused without one, and given one.
    let plain = shown(&p, &bare_record(&p, record::SCHEMA));
    assert_eq!(check::stage1(&plain).unwrap_err().code, "trial_missing");
    assert_eq!(
        check::stage1_with_trial(&plain, Some(&raw))
            .unwrap_err()
            .code,
        "trial_unexpected"
    );
    // A step hash changed in the shown record: not the record rebuilt here.
    let mut forged = rec.clone();
    forged.second_stage[0].trial_step_hash = Some(hx('f'));
    assert_eq!(
        check::stage1_with_trial(&shown(&p, &forged), Some(&raw))
            .unwrap_err()
            .code,
        "record_differs"
    );
    // An older record of a procedure with script steps: refused.
    let old = bare_record(&p, SCHEMA_V1);
    assert_eq!(
        check::stage1(&shown(&p, &old)).unwrap_err().code,
        "trial_missing"
    );
}

#[test]
fn stage_two_checks_the_bound_trial_record() {
    let p = proc();
    let raw = trial::to_bytes(&trial_of(&p)).unwrap();
    let first = stage1_record(&p, &raw);
    let s = shown_second(&p, &first);
    let c = check::stage2_with_trial(&s, Some(&raw)).unwrap();
    assert_eq!(c.steps, vec![1, 2]);
    assert!(c.trial.is_some());
    assert_eq!(check::stage2(&s).unwrap_err().code, "trial_missing");
    let mut other = trial_of(&p);
    other.steps[0].opened.clear();
    let other = trial::to_bytes(&other).unwrap();
    assert_eq!(
        check::stage2_with_trial(&s, Some(&other)).unwrap_err().code,
        "trial_missing"
    );
    // Without a trial record bound: refused, and none may be given.
    let plain = shown_second(&p, &bare_record(&p, record::SCHEMA));
    assert_eq!(check::stage2(&plain).unwrap_err().code, "trial_missing");
    assert_eq!(
        check::stage2_with_trial(&plain, Some(&raw))
            .unwrap_err()
            .code,
        "trial_unexpected"
    );
    // An older stage 1 of a procedure with script steps.
    let old = bare_record(&p, SCHEMA_V1);
    assert_eq!(
        check::stage2(&shown_second(&p, &old)).unwrap_err().code,
        "trial_missing"
    );
}

#[test]
fn the_trial_record_is_shown_with_fixed_labels() {
    let p = proc();
    let t = trial_of(&p);
    let all = screen::trial_lines(&t);
    let want = format!(
        "== {} ==\n\
         Trial of step 1:\n  \
         bash: {b} version 5.2.15(1)-release\n  \
         Counts: written paths 2, changed directories 1, opened places 1\n  \
         Refused places opened for this step by the second stage:\n    \
         /etc/example\n  \
         Written paths (state after the trial; then before it):\n    \
         /etc/example/a.conf: file mode 0640 uid 0 gid 4; before: absent\n    \
         /etc/example/b.conf: symlink -> a.conf mode 0777 uid 0 gid 4; before: file mode 0640 uid 0 gid 4, has extended attributes\n  \
         Directories whose entries changed (rw_dirs):\n    \
         /etc/example:\n      \
         added: a.conf\n      \
         removed: old.conf\n\
         Trial of step 2:\n  \
         bash: {b} version 5.2.15(1)-release\n  \
         Counts: written paths 1, changed directories 0, opened places 0\n  \
         Refused places opened for this step by the second stage:\n    \
         none\n  \
         Written paths (state after the trial; then before it):\n    \
         /var/lib/example/state: file mode 0640 uid 0 gid 4; before: file mode 0640 uid 0 gid 4\n  \
         Directories whose entries changed (rw_dirs):\n    \
         none\n",
        h::TRIAL,
        b = hx('b'),
    );
    assert_eq!(all, want);
    for label in h::TRIAL_SCREEN {
        // Shown only when set, or for a long record (tested below).
        if [
            h::TRIAL_ACL,
            h::TRIAL_VARIES,
            h::TRIAL_HARD_LINKS,
            h::TRIAL_LINK_COUNT,
            h::TRIAL_LONG,
            h::TRIAL_LONG_READ,
        ]
        .contains(label)
        {
            continue;
        }
        assert!(all.contains(label), "{label}");
    }
    assert!(all.is_ascii());
    // The second-stage signer sees only that step's part.
    let one = screen::trial_step_lines(&t, 1);
    assert!(one.starts_with("Trial of step 1:\n"), "{one}");
    assert!(!one.contains("Trial of step 2"), "{one}");
    assert!(!one.contains("/var/lib/example/state"), "{one}");
    assert!(!one.contains(h::TRIAL), "{one}");
    let two = screen::trial_step_lines(&t, 2);
    assert!(two.starts_with("Trial of step 2:\n"), "{two}");
    assert!(!two.contains("/etc/example"), "{two}");
    assert_eq!(screen::trial_step_lines(&t, 0), "");
    // The flags, when set.
    let mut flagged = t.clone();
    let e = &mut flagged.steps[1].written[0];
    e.acl = true;
    e.varies = true;
    e.sha256 = None;
    let shown = screen::trial_step_lines(&flagged, 2);
    assert!(
        shown.contains(": file mode 0640 uid 0 gid 4, has an ACL, content varies between runs;"),
        "{shown}"
    );
}

/// A record of the older schema, for a procedure without script steps,
/// still passes the CLI's checks (stage 1, and stage 2 when the auditor
/// did not review it).
#[test]
fn an_older_record_without_scripts_still_passes() {
    let mut p = proc();
    p.steps.truncate(1);
    let audit = AuditResult {
        outcome: AuditOutcome::NotReviewed,
        reason: Some(pezate_ipc::NotReviewedReason::AiDisabled),
        marks: vec![],
        request_sha256: None,
        answer_sha256: None,
    };
    let seen = pezate_exec::audit_seen(&audit);
    let mut old = record::stage1(&p, ID, None, &[], seen, RestoreBackend::Snapper).unwrap();
    old.schema = SCHEMA_V1.into();
    let mut s = shown(&p, &old);
    s.marks = Marks::audited(&p, &audit, None);
    s.audit = audit;
    let c = check::stage1(&s).unwrap();
    assert_eq!(c.record.schema, SCHEMA_V1);
    assert!(c.trial.is_none());
    let second = check::stage2(&shown_second(&p, &old)).unwrap();
    assert_eq!(second.second.schema, SCHEMA_V1);
}

/// The answers carry the trial record as an optional field: left out when
/// absent, so an answer from an older executor still parses, and kept
/// byte for byte when present.
#[test]
fn the_trial_field_is_optional_in_both_answers() {
    let p = proc();
    let raw = trial::to_bytes(&trial_of(&p)).unwrap();
    let rec = stage1_record(&p, &raw);
    let s = shown(&p, &rec);
    let v = serde_json::to_value(&s).unwrap();
    assert!(v.get("trial").is_none());
    let back: Shown = serde_json::from_value(v).unwrap();
    assert_eq!(back.trial, None);
    let mut with = s.clone();
    with.trial = Some(String::from_utf8(raw.clone()).unwrap());
    let v = serde_json::to_value(&with).unwrap();
    assert_eq!(v["trial"].as_str().unwrap().as_bytes(), &raw[..]);
    assert_eq!(serde_json::from_value::<Shown>(v).unwrap(), with);
    let second = shown_second(&p, &rec);
    let v = serde_json::to_value(&second).unwrap();
    assert!(v.get("trial").is_none());
    assert_eq!(
        serde_json::from_value::<ShownSecond>(v).unwrap().trial,
        None
    );
    let mut with = second.clone();
    with.trial = Some(String::from_utf8(raw).unwrap());
    let v = serde_json::to_value(&with).unwrap();
    assert_eq!(serde_json::from_value::<ShownSecond>(v).unwrap(), with);
}

/// A carried trial record over the size limit is refused before it is
/// hashed or parsed.
#[test]
fn an_oversized_trial_field_is_refused() {
    let p = proc();
    let raw = trial::to_bytes(&trial_of(&p)).unwrap();
    let mut s = shown(&p, &stage1_record(&p, &raw));
    s.trial = Some(" ".repeat(trial::MAX_TRIAL_BYTES + 1));
    assert_eq!(check::stage1(&s).unwrap_err().code, "trial_missing");
}

/// A file whose link count is not 1 has other names the record does not
/// list: a fixed note says so, before and after.
#[test]
fn a_file_with_other_hard_links_is_noted() {
    let p = proc();
    let mut t = trial_of(&p);
    t.steps[1].written[0].nlink = 3;
    t.steps[1].before[0].nlink = 2;
    let shown = screen::trial_step_lines(&t, 2);
    assert!(
        shown.contains(
            "    /var/lib/example/state: file mode 0640 uid 0 gid 4, has hard links elsewhere, link count 3; \
             before: file mode 0640 uid 0 gid 4, has hard links elsewhere, link count 2\n"
        ),
        "{shown}"
    );
    // A link count of 1, and directories (whose count is never 1), do not.
    let plain = screen::trial_lines(&trial_of(&p));
    assert!(!plain.contains(h::TRIAL_HARD_LINKS), "{plain}");
    let mut dir = trial_of(&p);
    let e = &mut dir.steps[1].written[0];
    e.kind = TrialKind::Dir;
    e.sha256 = None;
    e.nlink = 2;
    assert!(!screen::trial_step_lines(&dir, 2).contains(h::TRIAL_HARD_LINKS));
}

/// [`trial_of`] with `n` more files written by step 1.
fn long_trial(p: &Procedure, n: usize) -> Trial {
    let mut t = trial_of(p);
    let s = &mut t.steps[0];
    for i in 0..n {
        let path = format!("/etc/example/many/f{i:04}.conf");
        s.written.push(entry(&path, TrialKind::File));
        s.before.push(entry(&path, TrialKind::Absent));
    }
    t
}

/// The counts and the opened places come before a long list of written
/// paths; every path is shown; past the fixed number of lines a fixed
/// line says how many were shown and to read them all.
#[test]
fn a_long_trial_record_is_shown_in_full_with_a_fixed_line() {
    let p = proc();
    let t = long_trial(&p, 300);
    let step = screen::trial_step_lines(&t, 1);
    let counts = step
        .find("  Counts: written paths 302, changed directories 1, opened places 1\n")
        .unwrap();
    let opened = step.find(h::TRIAL_OPENED).unwrap();
    let written = step.find(h::TRIAL_WRITTEN).unwrap();
    let dirs = step.find(h::TRIAL_RW_DIRS).unwrap();
    assert!(counts < opened && opened < written && written < dirs);
    for i in 0..300 {
        let line = format!(
            "    /etc/example/many/f{i:04}.conf: file mode 0640 uid 0 gid 4; before: absent\n"
        );
        assert!(step.contains(&line), "{i}");
    }
    let n = step.lines().count();
    assert!(n > screen::TRIAL_FULL_LINES);
    assert_eq!(
        screen::trial_long_line(&step),
        format!(
            "The trial run record above was shown in full: {n} lines. \
             Read every one of them (scroll back if needed) before you approve.\n"
        )
    );
    // At the limit, or a short record: no line.
    assert_eq!(
        screen::trial_long_line(&screen::trial_lines(&trial_of(&p))),
        ""
    );
    let at = "x\n".repeat(screen::TRIAL_FULL_LINES);
    assert_eq!(screen::trial_long_line(&at), "");
    assert!(!screen::trial_long_line(&format!("{at}x\n")).is_empty());

    // Through both stages' screens, as `pezate approve` prints them: the
    // line is last, right before the question; on the first stage's
    // screen only the line of the hash and the approval id follows it.
    let raw = trial::to_bytes(&t).unwrap();
    let rec = stage1_record(&p, &raw);
    let mut s = shown(&p, &rec);
    s.trial = Some(String::from_utf8(raw.clone()).unwrap());
    let c = check::stage1(&s).unwrap();
    let collector = crate::status::collector::load_from(
        std::path::Path::new("/nonexistent/pezate-collector-status"),
        None,
        None,
    );
    let text = screen::approve_screen(&c, None, &collector, &|_| None);
    let all = screen::trial_lines(&t);
    assert!(text.contains(&all));
    let ids = screen::signed_ids_line(&c);
    assert!(
        text.ends_with(&format!("{}{ids}", screen::trial_long_line(&all))),
        "{text}"
    );
    assert!(text.ends_with(&format!(" before you approve.\n{ids}")));
    let mut second = shown_second(&p, &rec);
    second.trial = s.trial.clone();
    let c2 = check::stage2(&second).unwrap();
    let one = screen::second_step_screen(&c2, 1).unwrap();
    assert!(one.contains(&step));
    assert!(one.ends_with(&screen::trial_long_line(&step)), "{one}");
    // Step 2's part is short: no line.
    let two = screen::second_step_screen(&c2, 2).unwrap();
    assert!(!two.contains(h::TRIAL_LONG), "{two}");
    assert_eq!(screen::second_step_screen(&c2, 9), None);
}

/// The approve path with an answer that carries a trial record, as the
/// executor sends it: `check::stage1` takes the record from the answer,
/// the screen shows it before the question, and the signature over the
/// checked bytes is accepted; then the same for the second stage, step by
/// step.
#[test]
fn approve_with_a_carried_trial_record_shows_it_then_signs() {
    let p = proc();
    let t = trial_of(&p);
    let raw = trial::to_bytes(&t).unwrap();
    let rec = stage1_record(&p, &raw);
    let mut s = shown(&p, &rec);
    s.trial = Some(String::from_utf8(raw.clone()).unwrap());
    // Through the answer as it arrives on the socket.
    let line = pezate_ipc::encode_ok(&s).unwrap();
    let s: Shown = pezate_ipc::parse_response(&line).unwrap().result.unwrap();
    let c = check::stage1(&s).unwrap();
    assert_eq!(c.trial.as_ref(), Some(&t));
    let collector = crate::status::collector::load_from(
        std::path::Path::new("/nonexistent/pezate-collector-status"),
        None,
        None,
    );
    let text = screen::approve_screen(&c, None, &collector, &|_| None);
    let at = text.find(&screen::trial_lines(&t)).unwrap();
    assert!(text.find(h::STEPS).unwrap() < at, "{text}");
    assert!(!text.contains(h::TRIAL_LONG), "{text}");
    // The signed bytes are the record shown, which binds this trial.
    assert_eq!(c.record_bytes, s.record.as_bytes());
    assert_eq!(c.record.trial_sha256, Some(trial::trial_sha256(&raw)));
    let signer = pezate_approval::Signer::parse(
        "a.pub",
        &crate::tests::key().public_key().to_openssh().unwrap(),
    )
    .unwrap();
    let sig = crate::tests::ssh_sign(pezate_approval::NAMESPACE, &c.record_bytes);
    pezate_approval::verify(std::slice::from_ref(&signer), &c.record_bytes, &sig).unwrap();
    // The executor's own check of what was signed, with the trial.
    record::check_stage1_with_trial(
        &c.record,
        &p,
        c.txn_hash.as_deref(),
        &[1, 2],
        SEEN,
        RestoreBackend::Snapper,
        Some(&raw),
    )
    .unwrap();

    // The second stage: each step shows its part only, then is signed.
    let mut second = shown_second(&p, &rec);
    second.trial = Some(String::from_utf8(raw.clone()).unwrap());
    let line = pezate_ipc::encode_ok(&second).unwrap();
    let second: ShownSecond = pezate_ipc::parse_response(&line).unwrap().result.unwrap();
    let c2 = check::stage2(&second).unwrap();
    let mut seen = vec![];
    assert!(check::confirm_each(&c2.steps, |i| {
        let text = screen::second_step_screen(&c2, i).unwrap();
        assert!(text.contains(&screen::trial_step_lines(&t, i)), "{text}");
        seen.push(i);
        true
    }));
    assert_eq!(seen, [1, 2]);
    let sig2 = crate::tests::ssh_sign(pezate_approval::NAMESPACE, &c2.second_bytes);
    pezate_approval::verify(std::slice::from_ref(&signer), &c2.second_bytes, &sig2).unwrap();
    record::check_stage2_for(&c2.second, &c2.first, &p).unwrap();

    // Another trial in the answer than the one signed: refused, nothing
    // shown or signed.
    let mut other = t.clone();
    other.steps[0].opened.clear();
    let mut forged = s.clone();
    forged.trial = Some(String::from_utf8(trial::to_bytes(&other).unwrap()).unwrap());
    assert_eq!(check::stage1(&forged).unwrap_err().code, "trial_missing");
}

#[test]
fn the_largest_trial_record_and_procedure_leave_room_in_one_answer() {
    // The trial and the procedure, as bytes, take two thirds of one
    // answer; the rest is for escaping their quotes and the record. An
    // answer that still does not fit is refused when encoded or read, so
    // nothing is shown or signed.
    const {
        assert!(
            trial::MAX_TRIAL_BYTES + pezate_plan_model::MAX_BYTES
                <= pezate_ipc::MAX_RESPONSE * 2 / 3
        )
    };
}

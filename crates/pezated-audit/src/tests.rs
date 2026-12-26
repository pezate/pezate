// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The auditor against a fake executor on a socket pair, with synthetic
//! procedures and recorded answers only.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use pezate_ipc::{
    AuditMark, AuditOutcome, AuditRequest, DataSection, Empty, Fetched, MarkKind,
    NotReviewedReason, PendingPlan, ScriptBundle,
};
use pezate_model::{request_key, Recorded};
use pezate_plan_model::{
    hash_bytes, CheckKind, CheckStep, DataRef, PackageAction, PackageStep, Procedure, ScriptStep,
    Step, LEVEL_B_CANON_VERSION,
};
use serde_json::{json, Value};

use super::*;

// ---- synthetic procedures ----

/// A marker that only the human form and the free text hold.
const MARKER: &str = "zq_marker_audit_51c2";

/// A script the parser takes, with one data section and a comment.
fn human() -> String {
    format!(
        "#!/bin/bash\nset -euo pipefail\n# {MARKER} the human comment\n\
tee -- /etc/nginx/conf.d/pezate.conf > /dev/null <<'EOF'\n\
server_tokens off;\n\
EOF\n\
systemctl reload nginx.service\n"
    )
}

/// Another script the parser takes.
const OTHER: &str = "systemctl restart nginx.service\n";

/// The data content of [`human`].
const DATA: &str = "server_tokens off;\n";

/// The bundle the planner would make for `human` at step `step`.
fn bundle(step: u32, human: &str) -> ScriptBundle {
    let tree = pezate_l3_parse::parse(human.as_bytes()).unwrap();
    let canon = pezate_l3_parse::write_canon(&tree);
    ScriptBundle {
        step,
        canon: canon.text,
        data: canon
            .data
            .iter()
            .map(|d| DataSection {
                name: d.name(),
                content: String::from_utf8(d.bytes.clone()).unwrap(),
            })
            .collect(),
        human: human.to_string(),
    }
}

/// The script step that binds `b`.
fn step_of(b: &ScriptBundle) -> Step {
    Step::LevelB(ScriptStep {
        canon_version: LEVEL_B_CANON_VERSION.into(),
        canon_sha256: hash_bytes(b.canon.as_bytes()),
        canon_bytes: b.canon.len() as u64,
        human_sha256: hash_bytes(b.human.as_bytes()),
        human_bytes: b.human.len() as u64,
        data: b
            .data
            .iter()
            .map(|d| DataRef {
                name: d.name.clone(),
                sha256: hash_bytes(d.content.as_bytes()),
                bytes: d.content.len() as u64,
            })
            .collect(),
    })
}

fn package() -> Step {
    Step::Package(PackageStep {
        action: PackageAction::Upgrade,
        name: "openssl".into(),
        from: "3.0.2-0ubuntu1.1".into(),
        to: Some("3.0.2-0ubuntu1.2".into()),
        cves: vec!["CVE-2026-0001".into()],
    })
}

fn check() -> Step {
    Step::Check(CheckStep {
        kind: CheckKind::UnitActive,
        name: Some("nginx.service".into()),
        port: None,
        url: None,
        expect: None,
        profile: None,
    })
}

fn procedure(id: &str, steps: Vec<Step>) -> Procedure {
    Procedure {
        schema: pezate_plan_model::SCHEMA.into(),
        plan_id: id.into(),
        host_id: "0".repeat(32),
        created_at: "2026-11-24T00:00:00Z".into(),
        expires_at: "2026-11-25T00:00:00Z".into(),
        inventory_hash: hash_bytes(b"inventory"),
        steps,
        explain: Some(format!("{MARKER} the summary: upgrade openssl")),
        notices_incomplete: false,
        osv_upstream_old_hours: None,
        affected_not_planned: None,
        fixed_unverified: Vec::new(),
        to_replaced: Vec::new(),
    }
}

/// A procedure with a script step at 2: snapshot, package, level_b, check.
fn scripted(id: &str) -> (Procedure, Vec<ScriptBundle>) {
    let b = bundle(2, &human());
    let p = procedure(id, vec![Step::Snapshot {}, package(), step_of(&b), check()]);
    (p, vec![b])
}

/// A procedure without script steps.
fn plain(id: &str) -> (Procedure, Vec<ScriptBundle>) {
    (
        procedure(id, vec![Step::Snapshot {}, package(), check()]),
        Vec::new(),
    )
}

fn stored(p: &Procedure, scripts: Vec<ScriptBundle>) -> (PendingPlan, Fetched) {
    let bytes = pezate_plan_model::canonical(p).unwrap();
    let plan = String::from_utf8(bytes).unwrap();
    let plan_hash = hash_bytes(plan.as_bytes());
    (
        PendingPlan {
            plan_id: p.plan_id.clone(),
            plan_hash: plan_hash.clone(),
        },
        Fetched {
            plan,
            plan_hash,
            scripts,
        },
    )
}

// ---- the fake executor ----

#[derive(Default)]
struct Fake {
    pending: Vec<PendingPlan>,
    plans: Vec<(String, Fetched)>,
    /// Every request received, in order.
    seen: Vec<AuditRequest>,
    /// Codes to refuse the next results with, in order.
    refuse: Vec<&'static str>,
    /// Refuse to connect.
    down: bool,
    /// Answer every connection with `executor_busy` and close it before
    /// reading anything, as the executor does over a connection limit.
    busy: bool,
}

impl Fake {
    fn with(plans: Vec<(PendingPlan, Fetched)>) -> Arc<Mutex<Fake>> {
        let mut f = Fake::default();
        for (p, fetched) in plans {
            f.plans.push((p.plan_id.clone(), fetched));
            f.pending.push(p);
        }
        Arc::new(Mutex::new(f))
    }

    fn answer(&mut self, req: AuditRequest) -> Vec<u8> {
        self.seen.push(req.clone());
        match req {
            AuditRequest::Pending {} => pezate_ipc::encode_ok(self.pending.clone()).unwrap(),
            AuditRequest::Fetch { plan_id } => {
                match self.plans.iter().find(|(id, _)| *id == plan_id) {
                    Some((_, f)) => pezate_ipc::encode_ok(f.clone()).unwrap(),
                    None => pezate_ipc::encode_err("not_pending", "not pending").unwrap(),
                }
            }
            AuditRequest::Result { .. } => {
                if self.refuse.is_empty() {
                    pezate_ipc::encode_ok(Empty {}).unwrap()
                } else {
                    let code = self.refuse.remove(0);
                    pezate_ipc::encode_err(code, "refused").unwrap()
                }
            }
        }
    }

    fn results(&self) -> Vec<AuditResult> {
        self.seen
            .iter()
            .filter_map(|r| r.clone().into_result().map(|(_, _, r)| r))
            .collect()
    }
}

/// The fake behind a socket pair: each call is one connection, served by
/// a thread that reads the request strictly, as the executor does.
struct Conn(Arc<Mutex<Fake>>);

impl Executor for Conn {
    fn call(&mut self, line: &[u8]) -> Result<Vec<u8>, &'static str> {
        if self.0.lock().unwrap().down {
            return Err("connect_failed");
        }
        let (mut ours, mut theirs) = UnixStream::pair().unwrap();
        if self.0.lock().unwrap().busy {
            theirs.write_all(&busy_line()).unwrap();
            drop(theirs);
            return client::exchange(&mut ours, line);
        }
        let fake = Arc::clone(&self.0);
        let server = std::thread::spawn(move || {
            let mut buf = Vec::new();
            let mut byte = [0u8; 1];
            while buf.last() != Some(&b'\n') {
                if theirs.read(&mut byte).unwrap() == 0 {
                    return;
                }
                buf.push(byte[0]);
            }
            let req: AuditRequest = pezate_ipc::parse_request(&buf).unwrap();
            let resp = fake.lock().unwrap().answer(req);
            theirs.write_all(&resp).unwrap();
        });
        let r = client::exchange(&mut ours, line);
        server.join().unwrap();
        r
    }
}

// ---- recordings and the log ----

/// A temporary directory, removed with its contents on drop, also when
/// the test panics.
struct TmpDir(std::path::PathBuf);

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl std::ops::Deref for TmpDir {
    type Target = std::path::Path;
    fn deref(&self) -> &std::path::Path {
        &self.0
    }
}

impl AsRef<std::path::Path> for TmpDir {
    fn as_ref(&self) -> &std::path::Path {
        &self.0
    }
}

fn temp_dir() -> TmpDir {
    static N: AtomicUsize = AtomicUsize::new(0);
    let d = std::env::temp_dir().join(format!(
        "pezated-audit-test-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
    TmpDir(d)
}

fn me() -> u32 {
    std::fs::metadata("/proc/self").unwrap().uid()
}

fn request_for(p: &Procedure, scripts: &[ScriptBundle]) -> pezate_model::Request {
    prompt::build_request(p, scripts).unwrap()
}

/// Record `text` as the answer to the request for `p`.
fn record(dir: &Path, p: &Procedure, scripts: &[ScriptBundle], text: &str) {
    let key = request_key(&request_for(p, scripts)).unwrap();
    let path = dir.join(format!("{key}.json"));
    let body = json!({"text": text, "input_tokens": 100, "output_tokens": 10});
    std::fs::write(&path, serde_json::to_vec(&body).unwrap()).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

const GOOD: &str = include_str!("../tests/fixtures/responses/good.txt");

/// One run against the fake, with recordings in `dir` (or `--ai none`).
fn run_with(fake: &Arc<Mutex<Fake>>, dir: Option<&Path>) -> (u8, Vec<(&'static str, Value)>) {
    let mut events = Vec::new();
    let mut log = |e: &'static str, v: Value| -> Result<(), String> {
        events.push((e, v));
        Ok(())
    };
    let mut rec = dir.map(|d| Recorded::new(d).owner(me()));
    let model: Option<&mut dyn Model> = match rec.as_mut() {
        Some(r) => Some(r),
        None => None,
    };
    let status = run(&mut Conn(Arc::clone(fake)), model, &mut log).unwrap();
    (status, events)
}

fn events_named<'a>(events: &'a [(&'static str, Value)], name: &str) -> Vec<&'a Value> {
    events
        .iter()
        .filter(|(e, _)| *e == name)
        .map(|(_, v)| v)
        .collect()
}

fn mark(step: u32, line: u32, kind: MarkKind) -> AuditMark {
    AuditMark { step, line, kind }
}

// ---- the outcomes ----

#[test]
fn a_plan_without_scripts_is_no_level_b_steps() {
    let (p, s) = plain("pp-plain");
    for dir in [None, Some(temp_dir())] {
        let fake = Fake::with(vec![stored(&p, s.clone())]);
        let (status, events) = run_with(&fake, dir.as_deref());
        assert_eq!(status, EXIT_OK);
        let results = fake.lock().unwrap().results();
        assert_eq!(results.len(), 1);
        let r = &results[0];
        assert_eq!(r.outcome, AuditOutcome::NoLevelBSteps);
        assert_eq!(r.reason, None);
        assert!(r.marks.is_empty());
        assert_eq!(r.request_sha256, None);
        assert_eq!(r.answer_sha256, None);
        let logged = events_named(&events, event::PLAN_AUDITED);
        assert_eq!(logged.len(), 1);
        assert_eq!(logged[0]["outcome"], "no_level_b_steps");
        assert_eq!(logged[0]["executor_code"], Value::Null);
    }
}

#[test]
fn without_a_model_a_scripted_plan_is_not_reviewed() {
    let (p, s) = scripted("pp-none");
    let fake = Fake::with(vec![stored(&p, s)]);
    let (status, events) = run_with(&fake, None);
    assert_eq!(status, EXIT_OK);
    let results = fake.lock().unwrap().results();
    assert_eq!(results.len(), 1);
    let r = &results[0];
    assert_eq!(r.outcome, AuditOutcome::NotReviewed);
    assert_eq!(r.reason, Some(NotReviewedReason::AiDisabled));
    assert!(r.marks.is_empty(), "{:?}", r.marks);
    assert_eq!(r.request_sha256, None);
    assert_eq!(r.answer_sha256, None);
    let logged = events_named(&events, event::PLAN_AUDITED);
    assert_eq!(logged[0]["reason"], "ai_disabled");
    assert_eq!(logged[0]["request_key"], Value::Null);
}

#[test]
fn a_good_recorded_answer_is_reviewed_with_its_marks() {
    let (p, s) = scripted("pp-good");
    let dir = temp_dir();
    record(&dir, &p, &s, GOOD);
    let fake = Fake::with(vec![stored(&p, s.clone())]);
    let (status, events) = run_with(&fake, Some(&dir));
    assert_eq!(status, EXIT_OK);
    let results = fake.lock().unwrap().results();
    assert_eq!(results.len(), 1);
    let r = &results[0];
    assert_eq!(r.outcome, AuditOutcome::Reviewed);
    assert_eq!(r.reason, None);
    assert_eq!(
        r.marks,
        [
            mark(2, 4, MarkKind::WritesSensitive),
            mark(2, 0, MarkKind::DataAsCode),
            mark(1, 0, MarkKind::Unclear),
        ]
    );
    let key = request_key(&request_for(&p, &s)).unwrap();
    assert_eq!(r.request_sha256, Some(format!("sha256:{key}")));
    assert_eq!(r.answer_sha256, Some(hash_bytes(GOOD.as_bytes())));
    let logged = events_named(&events, event::PLAN_AUDITED);
    assert_eq!(logged[0]["request_key"], key);
    assert_eq!(logged[0]["model_marks"], 3);
    assert_eq!(logged[0]["plan_hash"], stored(&p, s).0.plan_hash);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_missing_recording_is_no_recording() {
    let (p, s) = scripted("pp-missing");
    let dir = temp_dir();
    let fake = Fake::with(vec![stored(&p, s.clone())]);
    let (status, events) = run_with(&fake, Some(&dir));
    assert_eq!(status, EXIT_OK);
    let r = &fake.lock().unwrap().results()[0];
    assert_eq!(r.outcome, AuditOutcome::NotReviewed);
    assert_eq!(r.reason, Some(NotReviewedReason::NoRecording));
    let key = request_key(&request_for(&p, &s)).unwrap();
    assert_eq!(r.request_sha256, Some(format!("sha256:{key}")));
    assert_eq!(r.answer_sha256, None);
    assert_eq!(
        events_named(&events, event::PLAN_AUDITED)[0]["model_code"],
        "no_recording"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_recordings_directory_others_can_write_is_ai_failed() {
    let (p, s) = scripted("pp-dir");
    let dir = temp_dir();
    record(&dir, &p, &s, GOOD);
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
    let fake = Fake::with(vec![stored(&p, s)]);
    let (status, events) = run_with(&fake, Some(&dir));
    assert_eq!(status, EXIT_OK);
    let r = &fake.lock().unwrap().results()[0];
    assert_eq!(r.outcome, AuditOutcome::NotReviewed);
    assert_eq!(r.reason, Some(NotReviewedReason::AiFailed));
    assert!(r.request_sha256.is_some());
    assert_eq!(r.answer_sha256, None);
    assert_eq!(
        events_named(&events, event::PLAN_AUDITED)[0]["model_code"],
        "recording_dir_writable"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The recorded answers that are refused, and why.
const REFUSED: &[(&str, &str)] = &[
    (
        include_str!("../tests/fixtures/responses/fenced.txt"),
        answer::ANSWER_NOT_JSON,
    ),
    (
        include_str!("../tests/fixtures/responses/out_of_range_step.txt"),
        answer::ANSWER_BAD_STEP,
    ),
    (
        include_str!("../tests/fixtures/responses/out_of_range_line.txt"),
        answer::ANSWER_BAD_LINE,
    ),
    (
        include_str!("../tests/fixtures/responses/line_on_standard_step.txt"),
        answer::ANSWER_BAD_LINE,
    ),
    (
        include_str!("../tests/fixtures/responses/duplicate.txt"),
        answer::ANSWER_DUPLICATE_MARK,
    ),
    (
        include_str!("../tests/fixtures/responses/too_many.txt"),
        answer::ANSWER_TOO_MANY_MARKS,
    ),
    (
        include_str!("../tests/fixtures/responses/unknown_kind.txt"),
        answer::ANSWER_UNKNOWN_KIND,
    ),
    (
        include_str!("../tests/fixtures/responses/own_kind.txt"),
        answer::ANSWER_UNKNOWN_KIND,
    ),
    (
        include_str!("../tests/fixtures/responses/trailing.txt"),
        answer::ANSWER_TRAILING_TEXT,
    ),
    (
        include_str!("../tests/fixtures/responses/two_objects.txt"),
        answer::ANSWER_TRAILING_TEXT,
    ),
    (
        include_str!("../tests/fixtures/responses/prose.txt"),
        answer::ANSWER_NOT_JSON,
    ),
    (
        include_str!("../tests/fixtures/responses/extra_key.txt"),
        answer::ANSWER_BAD_SHAPE,
    ),
    (
        include_str!("../tests/fixtures/responses/duplicate_key.txt"),
        answer::ANSWER_DUPLICATE_KEY,
    ),
    (
        include_str!("../tests/fixtures/responses/negative_line.txt"),
        answer::ANSWER_BAD_SHAPE,
    ),
];

#[test]
fn bad_answers_are_refused_whole() {
    let (p, s) = scripted("pp-bad");
    for (text, code) in REFUSED {
        let dir = temp_dir();
        record(&dir, &p, &s, text);
        let mut rec = Recorded::new(&*dir).owner(me());
        let d = decide(&p, &s, Some(&mut rec));
        assert_eq!(d.answer_code, Some(*code), "{text}");
        assert_eq!(d.result.outcome, AuditOutcome::NotReviewed, "{text}");
        assert_eq!(
            d.result.reason,
            Some(NotReviewedReason::AiAnswerRefused),
            "{text}"
        );
        assert!(d.result.marks.is_empty(), "no mark of a refused answer");
        assert_eq!(d.result.answer_sha256, Some(hash_bytes(text.as_bytes())));
        assert!(d.result.request_sha256.is_some());
        // And as a whole run: sent and accepted.
        let fake = Fake::with(vec![stored(&p, s.clone())]);
        let (status, events) = run_with(&fake, Some(&dir));
        assert_eq!(status, EXIT_OK);
        assert_eq!(
            fake.lock().unwrap().results(),
            std::slice::from_ref(&d.result)
        );
        assert_eq!(
            events_named(&events, event::PLAN_AUDITED)[0]["answer_code"],
            *code
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
    // Every code of the list is tested somewhere here.
    for c in answer::ANSWER_CODES {
        let tested = REFUSED.iter().any(|(_, code)| code == c) || *c == answer::ANSWER_TOO_DEEP;
        assert!(tested, "{c}");
    }
}

#[test]
fn the_answer_form_is_strict() {
    let shape = [None, Some(3)];
    let ok = |t: &str| answer::parse(t, &shape, 0);
    assert_eq!(ok(r#"{"marks":[]}"#), Ok(vec![]));
    assert_eq!(ok(" {\"marks\":[]}\n"), Ok(vec![]));
    assert_eq!(
        ok(r#"{"marks":[{"step":1,"line":3,"kind":"hidden_effect"}]}"#),
        Ok(vec![mark(1, 3, MarkKind::HiddenEffect)])
    );
    // The same step and line with two kinds are two marks.
    assert_eq!(
        ok(r#"{"marks":[{"step":1,"line":3,"kind":"unclear"},{"step":1,"line":3,"kind":"data_as_code"}]}"#)
            .unwrap()
            .len(),
        2
    );
    for (t, code) in [
        (
            r#"{"marks":[{"step":1,"line":3,"kind":{"a":1}}]}"#,
            answer::ANSWER_TOO_DEEP,
        ),
        (
            r#"{"marks":[{"step":1,"line":3}]}"#,
            answer::ANSWER_BAD_SHAPE,
        ),
        (r#"{"marks":{}}"#, answer::ANSWER_BAD_SHAPE),
        (r#"{}"#, answer::ANSWER_BAD_SHAPE),
        (r#"[]"#, answer::ANSWER_BAD_SHAPE),
        (
            r#"{"marks":[{"step":"1","line":3,"kind":"unclear"}]}"#,
            answer::ANSWER_BAD_SHAPE,
        ),
        (
            r#"{"marks":[{"step":1.0,"line":3,"kind":"unclear"}]}"#,
            answer::ANSWER_BAD_SHAPE,
        ),
        (
            r#"{"marks":[{"step":1,"line":4,"kind":"unclear"}]}"#,
            answer::ANSWER_BAD_LINE,
        ),
        (
            r#"{"marks":[{"step":0,"line":1,"kind":"unclear"}]}"#,
            answer::ANSWER_BAD_LINE,
        ),
        (
            r#"{"marks":[{"step":2,"line":0,"kind":"unclear"}]}"#,
            answer::ANSWER_BAD_STEP,
        ),
        (
            r#"{"marks":[{"step":4294967296,"line":0,"kind":"unclear"}]}"#,
            answer::ANSWER_BAD_SHAPE,
        ),
        (
            r#"{"marks":[{"step":1,"line":0,"kind":"Unclear"}]}"#,
            answer::ANSWER_UNKNOWN_KIND,
        ),
        (
            r#"{"marks":[{"step":1,"line":0,"kind":"unreadable"}]}"#,
            answer::ANSWER_UNKNOWN_KIND,
        ),
        ("", answer::ANSWER_NOT_JSON),
    ] {
        assert_eq!(ok(t), Err(code), "{t}");
    }
    // The auditor's own marks share the limit of 64.
    let lines: Vec<String> = (1..=64)
        .map(|l| format!(r#"{{"step":1,"line":{l},"kind":"unclear"}}"#))
        .collect();
    let sixty_four = format!(r#"{{"marks":[{}]}}"#, lines.join(","));
    let wide = [None, Some(64)];
    assert_eq!(answer::parse(&sixty_four, &wide, 0).unwrap().len(), 64);
    assert_eq!(
        answer::parse(&sixty_four, &wide, 1),
        Err(answer::ANSWER_TOO_MANY_MARKS)
    );
}

#[test]
fn a_hash_mismatch_sends_nothing() {
    let (p, s) = scripted("pp-hash");
    let (pending, mut fetched) = stored(&p, s.clone());
    // The bytes changed after the hash was taken.
    fetched.plan = fetched.plan.replace("openssl", "openssh");
    let fake = Fake::with(vec![(pending.clone(), fetched)]);
    let (status, events) = run_with(&fake, None);
    assert_eq!(status, EXIT_RETRY);
    assert!(fake.lock().unwrap().results().is_empty());
    let logged = events_named(&events, event::PLAN_HASH_MISMATCH);
    assert_eq!(logged.len(), 1);
    assert_eq!(logged[0]["plan_hash"], pending.plan_hash);
    assert!(events_named(&events, event::PLAN_AUDITED).is_empty());

    // So does a fetched hash other than the pending one, even when the
    // bytes match it.
    let (p2, s2) = plain("pp-hash");
    let (_, fetched2) = stored(&p2, s2);
    let fake = Fake::with(vec![(pending, fetched2)]);
    let (status, events) = run_with(&fake, None);
    assert_eq!(status, EXIT_RETRY);
    assert!(fake.lock().unwrap().results().is_empty());
    assert_eq!(events_named(&events, event::PLAN_HASH_MISMATCH).len(), 1);
}

#[test]
fn a_plan_id_other_than_the_pending_one_sends_nothing() {
    let (p, s) = plain("pp-other");
    let (mut pending, fetched) = stored(&p, s);
    pending.plan_id = "pp-asked".into();
    let fake = Fake::with(vec![(pending, fetched)]);
    let (status, events) = run_with(&fake, None);
    assert_eq!(status, EXIT_RETRY);
    assert!(fake.lock().unwrap().results().is_empty());
    assert_eq!(
        events_named(&events, event::PLAN_UNREADABLE)[0]["code"],
        "plan_id_mismatch"
    );
}

#[test]
fn a_canon_that_its_human_form_does_not_give_is_marked() {
    // The step binds the canonical form of OTHER and the human form of
    // human(): both are what the plan binds, but they do not agree.
    let good = bundle(2, &human());
    let other = bundle(2, OTHER);
    let swapped = ScriptBundle {
        canon: other.canon.clone(),
        data: other.data.clone(),
        ..good
    };
    let p = procedure(
        "pp-swap",
        vec![Step::Snapshot {}, package(), step_of(&swapped), check()],
    );
    let s = vec![swapped];
    assert_eq!(
        rebuild::check(&p, &s),
        [mark(2, 0, MarkKind::CanonMismatch)]
    );
    // Without a model: not reviewed, with the mark.
    let fake = Fake::with(vec![stored(&p, s.clone())]);
    let (status, _) = run_with(&fake, None);
    assert_eq!(status, EXIT_OK);
    let r = &fake.lock().unwrap().results()[0];
    assert_eq!(r.reason, Some(NotReviewedReason::AiDisabled));
    assert_eq!(r.marks, [mark(2, 0, MarkKind::CanonMismatch)]);
    // With a good answer: reviewed, the model's marks and then the mark.
    let dir = temp_dir();
    record(
        &dir,
        &p,
        &s,
        r#"{"marks":[{"step":2,"line":1,"kind":"unclear"}]}"#,
    );
    let fake = Fake::with(vec![stored(&p, s)]);
    run_with(&fake, Some(&dir));
    let r = &fake.lock().unwrap().results()[0];
    assert_eq!(r.outcome, AuditOutcome::Reviewed);
    assert_eq!(
        r.marks,
        [
            mark(2, 1, MarkKind::Unclear),
            mark(2, 0, MarkKind::CanonMismatch)
        ]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn data_sections_must_match_too() {
    let mut b = bundle(1, &human());
    b.data[0].content = "server_tokens on;\n".into();
    let p = procedure("pp-data", vec![Step::Snapshot {}, step_of(&b)]);
    assert_eq!(
        rebuild::check(&p, &[b]),
        [mark(1, 0, MarkKind::CanonMismatch)]
    );
}

#[test]
fn a_canon_that_cannot_be_read_is_unreadable() {
    // Not canonical, and not what the human form gives.
    let mut b = bundle(1, OTHER);
    b.canon = "systemctl restart nginx.service\n".into();
    let p = procedure("pp-unread", vec![Step::Snapshot {}, step_of(&b)]);
    assert_eq!(
        rebuild::check(&p, std::slice::from_ref(&b)),
        [
            mark(1, 0, MarkKind::CanonMismatch),
            mark(1, 0, MarkKind::Unreadable)
        ]
    );
    // A missing bundle, two bundles, or one the step does not bind.
    assert_eq!(rebuild::check(&p, &[]), [mark(1, 0, MarkKind::Unreadable)]);
    assert_eq!(
        rebuild::check(&p, &[b.clone(), b.clone()]),
        [mark(1, 0, MarkKind::Unreadable)]
    );
    let mut changed = b.clone();
    changed.human.push('\n');
    assert_eq!(
        rebuild::check(&p, &[changed]),
        [mark(1, 0, MarkKind::Unreadable)]
    );
    // A data section of another name.
    let mut good = bundle(1, &human());
    good.data[0].name = "d2".into();
    let p = procedure("pp-unread", vec![Step::Snapshot {}, step_of(&good)]);
    assert_eq!(
        rebuild::check(&p, &[good]),
        [mark(1, 0, MarkKind::Unreadable)]
    );
    // A good bundle has no mark.
    let (p, s) = scripted("pp-fine");
    assert!(rebuild::check(&p, &s).is_empty());
}

#[test]
fn a_bad_mark_line_refusal_is_followed_by_not_reviewed() {
    let (p, s) = scripted("pp-line");
    let dir = temp_dir();
    record(&dir, &p, &s, GOOD);
    let fake = Fake::with(vec![stored(&p, s)]);
    fake.lock().unwrap().refuse = vec![BAD_MARK_LINE];
    let (status, events) = run_with(&fake, Some(&dir));
    assert_eq!(status, EXIT_OK);
    let results = fake.lock().unwrap().results();
    assert_eq!(results.len(), 2);
    assert_eq!(results[0].outcome, AuditOutcome::Reviewed);
    let second = &results[1];
    assert_eq!(second.outcome, AuditOutcome::NotReviewed);
    assert_eq!(second.reason, Some(NotReviewedReason::AiAnswerRefused));
    assert!(second.marks.is_empty());
    assert_eq!(second.request_sha256, results[0].request_sha256);
    assert_eq!(second.answer_sha256, results[0].answer_sha256);
    let logged = events_named(&events, event::PLAN_AUDITED);
    assert_eq!(logged.len(), 2);
    assert_eq!(logged[0]["executor_code"], BAD_MARK_LINE);
    assert_eq!(logged[1]["resent"], true);
    assert_eq!(logged[1]["executor_code"], Value::Null);

    // Sent once more only: a second refusal ends the run with 3.
    let (p, s) = scripted("pp-line2");
    record(&dir, &p, &s, GOOD);
    let fake = Fake::with(vec![stored(&p, s)]);
    fake.lock().unwrap().refuse = vec![BAD_MARK_LINE, BAD_MARK_LINE];
    let (status, _) = run_with(&fake, Some(&dir));
    assert_eq!(status, EXIT_RETRY);
    assert_eq!(fake.lock().unwrap().results().len(), 2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn other_refusals_are_not_sent_again() {
    let (p, s) = scripted("pp-refused");
    let dir = temp_dir();
    record(&dir, &p, &s, GOOD);
    let fake = Fake::with(vec![stored(&p, s.clone())]);
    fake.lock().unwrap().refuse = vec!["audit_already_received"];
    let (status, events) = run_with(&fake, Some(&dir));
    assert_eq!(status, EXIT_RETRY);
    assert_eq!(fake.lock().unwrap().results().len(), 1);
    assert_eq!(
        events_named(&events, event::PLAN_AUDITED)[0]["executor_code"],
        "audit_already_received"
    );
    // Nor is a bad_mark_line refusal of a result without model marks.
    let fake = Fake::with(vec![stored(&p, s)]);
    fake.lock().unwrap().refuse = vec![BAD_MARK_LINE];
    let (status, _) = run_with(&fake, None);
    assert_eq!(status, EXIT_RETRY);
    assert_eq!(fake.lock().unwrap().results().len(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

fn busy_line() -> Vec<u8> {
    pezate_ipc::encode_err(pezate_ipc::EXECUTOR_BUSY, pezate_ipc::EXECUTOR_BUSY_DETAIL).unwrap()
}

/// The executor answers a connection over its limits with one line and
/// closes it unread: the auditor's write may fail, and the line is still
/// read. Logged as `send_failed` with `executor_busy`, named on stderr,
/// exit 3.
#[test]
fn a_busy_executor_is_named_and_is_exit_3() {
    let (a, sa) = plain("pp-a");
    let fake = Fake::with(vec![stored(&a, sa)]);
    fake.lock().unwrap().busy = true;
    let (status, events) = run_with(&fake, None);
    assert_eq!(status, EXIT_RETRY);
    assert!(fake.lock().unwrap().seen.is_empty());
    let failed = events_named(&events, event::SEND_FAILED);
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0]["stage"], "pending");
    assert_eq!(failed[0]["code"], "executor_refused");
    assert_eq!(failed[0]["executor_code"], "executor_busy");
    assert_eq!(
        failed_line("pending", "executor_refused", Some("executor_busy")),
        "pezated-audit: pending: executor_refused (executor_busy): the executor's connections were full; it is running, and the next run asks again"
    );
    // Any other failure keeps its line.
    assert_eq!(
        failed_line("pending", "executor_refused", Some("not_pending")),
        "pezated-audit: pending: executor_refused"
    );
    assert_eq!(
        failed_line("fetch", "connect_failed", None),
        "pezated-audit: fetch: connect_failed"
    );
}

/// A result refused by a connection limit was never read: `send_failed`
/// at the `result` stage, not `plan_audited`, and not sent again.
#[test]
fn a_result_refused_as_busy_is_not_audited() {
    let (a, sa) = plain("pp-a");
    let fake = Fake::with(vec![stored(&a, sa)]);
    fake.lock().unwrap().refuse = vec![pezate_ipc::EXECUTOR_BUSY];
    let (status, events) = run_with(&fake, None);
    assert_eq!(status, EXIT_RETRY);
    assert!(events_named(&events, event::PLAN_AUDITED).is_empty());
    let failed = events_named(&events, event::SEND_FAILED);
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0]["stage"], "result");
    assert_eq!(failed[0]["plan_id"], "pp-a");
    assert_eq!(failed[0]["executor_code"], "executor_busy");
    assert_eq!(fake.lock().unwrap().results().len(), 1);
}

/// The client's exchange: a line waiting after a failed write is the
/// answer; a closed connection with nothing is `write_failed`.
#[test]
fn a_line_after_a_failed_write_is_read() {
    let line = pezate_ipc::encode_request(&AuditRequest::Pending {}).unwrap();
    let (mut ours, mut theirs) = UnixStream::pair().unwrap();
    ours.set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .unwrap();
    theirs.write_all(&busy_line()).unwrap();
    drop(theirs);
    assert_eq!(client::exchange(&mut ours, &line), Ok(busy_line()));
    let (mut ours, theirs) = UnixStream::pair().unwrap();
    ours.set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .unwrap();
    drop(theirs);
    assert_eq!(client::exchange(&mut ours, &line), Err("write_failed"));
}

#[test]
fn an_unreachable_executor_is_exit_3() {
    let fake = Fake::with(vec![]);
    fake.lock().unwrap().down = true;
    let (status, events) = run_with(&fake, None);
    assert_eq!(status, EXIT_RETRY);
    let logged = events_named(&events, event::SEND_FAILED);
    assert_eq!(logged[0]["stage"], "pending");
    assert_eq!(logged[0]["code"], "connect_failed");
}

#[test]
fn every_run_asks_pending_whatever_the_notice_says() {
    // Two wakes by notices that hold the same counter: the run reads no
    // counter, so each asks the executor for the list and audits it.
    let (a, sa) = plain("pp-a");
    let fake = Fake::with(vec![stored(&a, sa)]);
    for _ in 0..2 {
        let (status, _) = run_with(&fake, None);
        assert_eq!(status, EXIT_OK);
    }
    let f = fake.lock().unwrap();
    let asked = f
        .seen
        .iter()
        .filter(|r| **r == AuditRequest::Pending {})
        .count();
    assert_eq!(asked, 2);
    assert_eq!(f.seen[0], AuditRequest::Pending {});
    assert_eq!(f.results().len(), 2);
}

#[test]
fn nothing_pending_is_exit_0() {
    let fake = Fake::with(vec![]);
    let (status, events) = run_with(&fake, None);
    assert_eq!(status, EXIT_OK);
    assert!(events.is_empty());
    assert_eq!(fake.lock().unwrap().seen, [AuditRequest::Pending {}]);
}

#[test]
fn every_pending_plan_is_audited_and_a_refused_fetch_is_exit_3() {
    let (a, sa) = scripted("pp-a");
    let (b, sb) = plain("pp-b");
    let fake = Fake::with(vec![stored(&a, sa), stored(&b, sb)]);
    // A third pending plan the executor no longer has.
    fake.lock().unwrap().pending.push(PendingPlan {
        plan_id: "pp-gone".into(),
        plan_hash: hash_bytes(b"gone"),
    });
    let (status, events) = run_with(&fake, None);
    assert_eq!(status, EXIT_RETRY);
    let outcomes: Vec<AuditOutcome> = fake
        .lock()
        .unwrap()
        .results()
        .iter()
        .map(|r| r.outcome)
        .collect();
    assert_eq!(
        outcomes,
        [AuditOutcome::NotReviewed, AuditOutcome::NoLevelBSteps]
    );
    let failed = events_named(&events, event::SEND_FAILED);
    assert_eq!(failed[0]["stage"], "fetch");
    assert_eq!(failed[0]["executor_code"], "not_pending");
}

// ---- the request ----

#[test]
fn the_request_holds_no_human_form_and_no_free_text() {
    let (p, s) = scripted("pp-req");
    let req = request_for(&p, &s);
    let all = format!("{}{}{}", req.model, req.system, req.user);
    assert!(!all.contains(MARKER), "{all}");
    assert!(!all.contains("human"), "{all}");
    assert!(!all.contains("the summary"), "{all}");
    // What it does hold: the canonical script, its line count, the data
    // section's shape, and the content inside the data frame.
    let b = &s[0];
    let canon_json = serde_json::to_string(&b.canon).unwrap();
    assert!(req.user.contains(&canon_json), "{}", req.user);
    let data_at = req.user.find(prompt::USER_DATA).unwrap();
    let content_json = serde_json::to_string(DATA).unwrap();
    let content_at = req.user.find(&content_json).unwrap();
    assert!(content_at > data_at, "the content is inside the data frame");
    assert_eq!(req.user.matches(&content_json).count(), 1);
    assert!(req.user.starts_with(prompt::USER_PREFIX));
    assert!(req.user.ends_with(prompt::USER_SUFFIX));
    let steps = &req.user[prompt::USER_PREFIX.len()..data_at];
    let v: Value = serde_json::from_str(steps).unwrap();
    assert_eq!(
        v,
        json!({"steps": [
            {"step": 0, "op": "snapshot"},
            {"step": 1, "op": "package"},
            {"step": 2, "op": "level_b", "canon": b.canon,
             "canon_lines": b.canon.lines().count(),
             "data": [{"name": "d1", "bytes": DATA.len()}]},
            {"step": 3, "op": "check"},
        ]})
    );
    let data =
        &req.user[data_at + prompt::USER_DATA.len()..req.user.len() - prompt::USER_SUFFIX.len()];
    let v: Value = serde_json::from_str(data).unwrap();
    assert_eq!(
        v,
        json!({"data": [{"step": 2, "name": "d1", "content": DATA}]})
    );
    // Both documents are canonical JSON.
    assert_eq!(
        steps.as_bytes(),
        pezate_plan_model::canonical_of(&serde_json::from_str::<Value>(steps).unwrap()).unwrap()
    );
    // The same plan always gives the same request, and so the same key.
    assert_eq!(req, request_for(&p, &s));
    // No standard step's fields are passed on: the package name is not
    // in the request.
    assert!(!req.user.contains("openssl"));
    // A missing bundle is named as such.
    let req = request_for(&p, &[]);
    assert!(
        req.user
            .contains(r#"{"missing":true,"op":"level_b","step":2}"#),
        "{}",
        req.user
    );
}

#[test]
fn the_system_prompt_is_pinned() {
    let golden = include_str!("../tests/fixtures/system-prompt.txt");
    assert_eq!(prompt::SYSTEM_PROMPT, golden);
    for text in [
        prompt::SYSTEM_PROMPT,
        prompt::USER_PREFIX,
        prompt::USER_DATA,
        prompt::USER_SUFFIX,
    ] {
        assert!(text
            .bytes()
            .all(|b| b == b'\n' || (b' '..=b'~').contains(&b)));
    }
    // It names every kind the model may give, and only those.
    for k in prompt::MODEL_KINDS {
        assert!(
            golden.contains(&format!("- {}: ", k.code())),
            "{}",
            k.code()
        );
    }
    for k in [MarkKind::CanonMismatch, MarkKind::Unreadable] {
        assert!(!golden.contains(k.code()), "{}", k.code());
    }
    assert!(golden.contains(&format!("at most {}", pezate_ipc::MAX_AUDIT_MARKS)));
}

#[test]
fn the_good_fixture_fits_the_scripted_plan() {
    let (p, s) = scripted("pp-fit");
    let shape = prompt::shape(&p, &s);
    assert_eq!(shape[..2], [None, None]);
    assert!(shape[2].unwrap() >= 4, "{shape:?}");
    assert_eq!(answer::parse(GOOD, &shape, 0).unwrap().len(), 3);
}

#[test]
fn the_executor_code_is_logged_only_when_plain() {
    assert_eq!(client::code_text("bad_mark_line"), "bad_mark_line");
    for bad in ["", "Bad", "a b", "x\n", &"a".repeat(65)] {
        assert_eq!(client::code_text(bad), "unreadable_code");
    }
}

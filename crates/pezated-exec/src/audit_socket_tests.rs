// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The auditor's side of the daemon: `pending` and `fetch` on
//! `audit.sock` for the auditor only, the checked result and its audit
//! line, the notice written when a plan enters `pending`, and the
//! notification that a plan awaits approval made only once the auditor's
//! result is stored.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;

use pezate_exec::Shown;
use pezate_ipc::{
    AdminRequest, AuditMark, AuditOutcome, AuditRequest, ErrorBody, Fetched, MarkKind,
    NotReviewedReason, PendingPlan, PlanRequest, State,
};
use pezate_plan_model as plan;
use serde_json::Value;

use crate::server::Kind;
use crate::tests::{call, env, procedure, status, Env, HEAD, PATIENCE};
use crate::Daemon;

/// Submit a procedure from the planner only: no auditor result.
fn submit_only(d: &Daemon, id: &str) -> Vec<u8> {
    // A package for each id: a newer procedure for the package of one
    // that waits would replace it, or be refused.
    let pkg = match id {
        "pp-2" => "zlib1g".to_string(),
        "pp-3" => crate::tests::pkg(0),
        _ => "openssl".to_string(),
    };
    let bytes = procedure(&status(d).host_id, id, &pkg);
    let _: pezate_ipc::Empty = call(
        d,
        Kind::Plan,
        &PlanRequest::Submit {
            plan: String::from_utf8(bytes.clone()).unwrap(),
            planner_audit_head: HEAD.into(),
            scripts: vec![],
            config_sha256: None,
            planner_audit_genesis: None,
        },
    )
    .unwrap();
    bytes
}

fn result(
    id: &str,
    hash: &str,
    outcome: AuditOutcome,
    reason: Option<NotReviewedReason>,
    marks: Vec<AuditMark>,
) -> AuditRequest {
    AuditRequest::Result {
        plan_id: id.into(),
        plan_hash: hash.into(),
        outcome,
        reason,
        marks,
        request_sha256: Some(HEAD.into()),
        answer_sha256: None,
    }
}

fn pending(d: &Daemon) -> Vec<PendingPlan> {
    call(d, Kind::Audit, &AuditRequest::Pending {}).unwrap()
}

fn notice(e: &Env) -> std::path::PathBuf {
    e.opts.audit_notice.clone()
}

/// The notification files in the spool.
fn spooled(e: &Env) -> Vec<Value> {
    let mut out: Vec<(u64, Value)> = std::fs::read_dir(e.root.join("notify"))
        .unwrap()
        .filter_map(Result::ok)
        .filter_map(|f| {
            let id = f
                .file_name()
                .to_str()
                .and_then(pezate_plan_model::notify::spool_id)?;
            let v: Value = serde_json::from_slice(&std::fs::read(f.path()).unwrap()).unwrap();
            Some((id, v))
        })
        .collect();
    out.sort_by_key(|(id, _)| *id);
    out.into_iter().map(|(_, v)| v).collect()
}

fn events(e: &Env, kind: &str) -> Vec<Value> {
    e.log_lines()
        .into_iter()
        .filter(|l| l["event"] == kind)
        .collect()
}

#[test]
fn the_auditor_sees_what_waits_and_fetches_the_stored_bytes() {
    let e = env("audit-flow");
    let d = e.start();
    assert!(pending(&d).is_empty());
    assert!(!notice(&e).exists());
    let bytes = submit_only(&d, "pp-1");
    let hash = plan::hash_bytes(&bytes);
    assert_eq!(
        pending(&d),
        [PendingPlan {
            plan_id: "pp-1".into(),
            plan_hash: hash.clone(),
        }]
    );
    // The notice: the counter and a newline, mode 0640.
    let md = std::fs::symlink_metadata(notice(&e)).unwrap();
    assert!(md.file_type().is_file());
    assert_eq!(md.permissions().mode() & 0o7777, 0o640);
    assert_eq!(std::fs::read(notice(&e)).unwrap(), b"1\n");
    // No temporary file is left beside it.
    let names: Vec<String> = std::fs::read_dir(e.run.join("audit"))
        .unwrap()
        .map(|f| f.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(names.iter().all(|n| !n.ends_with(".tmp")), "{names:?}");
    // Nobody is told to approve before the auditor answered.
    assert!(spooled(&e).is_empty());

    let f: Fetched = call(
        &d,
        Kind::Audit,
        &AuditRequest::Fetch {
            plan_id: "pp-1".into(),
        },
    )
    .unwrap();
    assert_eq!(f.plan.as_bytes(), bytes.as_slice());
    assert_eq!(f.plan_hash, hash);
    assert!(f.scripts.is_empty());
    let err: ErrorBody = call::<_, Fetched>(
        &d,
        Kind::Audit,
        &AuditRequest::Fetch {
            plan_id: "pp-9".into(),
        },
    )
    .unwrap_err();
    assert_eq!(err.code, "unknown_plan");

    let _: pezate_ipc::Empty = call(
        &d,
        Kind::Audit,
        &result(
            "pp-1",
            &hash,
            AuditOutcome::NotReviewed,
            Some(NotReviewedReason::AiDisabled),
            vec![],
        ),
    )
    .unwrap();
    assert!(pending(&d).is_empty());
    // Now the approver hears of it, from the audit line of the result.
    let got = spooled(&e);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0]["kind"], "awaiting_approval");
    let marks = events(&e, "audit_marks");
    assert_eq!(marks.len(), 1);
    assert_eq!(
        marks[0]["data"],
        serde_json::json!({
            "op": "audit_result",
            "uid": crate::env::my_uid().unwrap(),
            "plan_hash": hash,
            "outcome": "not_reviewed",
            "reason": "ai_disabled",
            "marks": [],
            "request_sha256": HEAD,
        })
    );
    assert_eq!(got[0]["audit"]["seq"], marks[0]["seq"]);

    // The plan-wide mark is in show, and the plan needs the second stage.
    let shown: Shown = call(
        &d,
        Kind::Admin,
        &AdminRequest::Show {
            plan_id: "pp-1".into(),
        },
    )
    .unwrap();
    assert_eq!(
        shown.marks.not_reviewed,
        Some(NotReviewedReason::AiDisabled)
    );
    assert_eq!(shown.audit.outcome, AuditOutcome::NotReviewed);
    let st: State = call(
        &d,
        Kind::Admin,
        &AdminRequest::Approve {
            plan_id: "pp-1".into(),
            plan_hash: shown.plan_hash.clone(),
            txn_hash: shown.txn_hash.clone(),
            signature: e.key.sign(shown.record.as_bytes()),
        },
    )
    .unwrap();
    assert_eq!(st, State::AwaitingSecond);
    // Fetch is for waiting plans only.
    let err: ErrorBody = call::<_, Fetched>(
        &d,
        Kind::Audit,
        &AuditRequest::Fetch {
            plan_id: "pp-1".into(),
        },
    )
    .unwrap_err();
    assert_eq!(err.code, "not_pending");

    // One notice per plan entering pending.
    submit_only(&d, "pp-2");
    assert_eq!(std::fs::read(notice(&e)).unwrap(), b"2\n");
    d.stop().unwrap();
    assert_eq!(e.saved().audit_notice_seq, 2);
    // The check of the directories at start does not mind the notice,
    // and the counter goes on from the state.
    let d = e.start();
    assert_eq!(pending(&d).len(), 1);
    submit_only(&d, "pp-3");
    assert_eq!(std::fs::read(notice(&e)).unwrap(), b"3\n");
    d.stop().unwrap();
}

#[test]
fn results_that_do_not_fit_are_refused_whole_and_logged() {
    let e = env("audit-refused");
    let d = e.start();
    let bytes = submit_only(&d, "pp-1");
    let hash = plan::hash_bytes(&bytes);
    let m = |step, line| AuditMark {
        step,
        line,
        kind: MarkKind::Unclear,
    };
    let cases = [
        (
            result("pp-1", &hash, AuditOutcome::Reviewed, None, vec![m(1, 1)]),
            pezate_exec::BAD_MARK_LINE,
        ),
        (
            result(
                "pp-1",
                &hash,
                AuditOutcome::Reviewed,
                Some(NotReviewedReason::AiFailed),
                vec![],
            ),
            pezate_exec::BAD_OUTCOME,
        ),
        (
            result("pp-1", &hash, AuditOutcome::NotReviewed, None, vec![]),
            pezate_exec::BAD_OUTCOME,
        ),
        (
            result(
                "pp-1",
                &hash,
                AuditOutcome::NoLevelBSteps,
                None,
                vec![m(1, 0)],
            ),
            pezate_exec::BAD_OUTCOME,
        ),
        (
            result("pp-1", &hash, AuditOutcome::Reviewed, None, vec![m(9, 0)]),
            "bad_step_index",
        ),
        (
            result("pp-1", HEAD, AuditOutcome::Reviewed, None, vec![]),
            "plan_hash_mismatch",
        ),
    ];
    for (req, code) in &cases {
        let err: ErrorBody = call::<_, pezate_ipc::Empty>(&d, Kind::Audit, req).unwrap_err();
        assert_eq!(err.code, *code);
    }
    let refused: Vec<String> = events(&e, "request_refused")
        .iter()
        .map(|l| l["data"]["code"].as_str().unwrap().to_string())
        .collect();
    // One line per code: the same code again within the minute is only
    // counted (the refusal lines are thinned per uid, op, code and plan
    // hash, and every case is about pp-1).
    let mut want: Vec<&str> = Vec::new();
    for (_, c) in &cases {
        if !want.contains(c) {
            want.push(c);
        }
    }
    assert_eq!(refused, want);
    // Each names the plan by the executor's own hash.
    for l in events(&e, "request_refused") {
        assert_eq!(l["data"]["plan_hash"], hash.as_str());
    }
    assert!(events(&e, "audit_marks").is_empty());
    assert_eq!(pending(&d).len(), 1);
    // A fitting result is taken once.
    let ok = result("pp-1", &hash, AuditOutcome::Reviewed, None, vec![m(1, 0)]);
    let _: pezate_ipc::Empty = call(&d, Kind::Audit, &ok).unwrap();
    let err: ErrorBody = call::<_, pezate_ipc::Empty>(&d, Kind::Audit, &ok).unwrap_err();
    assert_eq!(err.code, "audit_already_received");
    let marks = events(&e, "audit_marks");
    assert_eq!(
        marks[0]["data"]["marks"],
        serde_json::json!([{"step": 1, "line": 0, "kind": "unclear"}])
    );
    d.stop().unwrap();
}

/// Send `line` and read the answer; a refusal sent before the request was
/// read may reset the connection instead.
fn try_raw(path: &std::path::Path, line: &[u8]) -> Option<pezate_ipc::Response<Value>> {
    let mut s = UnixStream::connect(path).unwrap();
    s.set_read_timeout(Some(PATIENCE)).unwrap();
    let _ = s.write_all(line);
    let _ = s.shutdown(std::net::Shutdown::Write);
    let mut out = Vec::new();
    match s.read_to_end(&mut out) {
        Ok(_) => Some(pezate_ipc::parse_response(&out).unwrap()),
        Err(e) => {
            assert_eq!(e.kind(), std::io::ErrorKind::ConnectionReset);
            None
        }
    }
}

#[test]
fn pending_and_fetch_are_for_the_auditor_only() {
    let mut e = env("audit-peer");
    // Another uid is the auditor.
    let me = crate::env::my_uid().unwrap();
    e.opts.audit.policy.uids = vec![me.wrapping_add(1)];
    let d = e.start();
    submit_only(&d, "pp-1");
    for req in [
        AuditRequest::Pending {},
        AuditRequest::Fetch {
            plan_id: "pp-1".into(),
        },
    ] {
        let line = pezate_ipc::encode_request(&req).unwrap();
        if let Some(r) = try_raw(&d.socket(Kind::Audit), &line) {
            assert_eq!(r.error.unwrap().code, "peer_not_allowed");
        }
        // Nor do the other sockets know them.
        for k in [Kind::Plan, Kind::Admin] {
            let r = try_raw(&d.socket(k), &line).unwrap();
            assert_eq!(r.error.unwrap().code, "bad_request", "{k:?}");
        }
    }
    d.stop().unwrap();
}

#[test]
fn a_notice_that_cannot_be_written_is_only_logged() {
    let mut e = env("audit-notice-fail");
    e.opts.audit_notice = e.run.join("missing").join("notice");
    let d = e.start();
    let bytes = submit_only(&d, "pp-1");
    assert_eq!(pending(&d).len(), 1);
    let failed = events(&e, "audit_notice_failed");
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0]["data"]["code"], "audit_notice_write_failed");
    assert_eq!(failed[0]["data"]["seq"], 1);
    // The plan goes on as usual.
    let _: pezate_ipc::Empty = call(
        &d,
        Kind::Audit,
        &result(
            "pp-1",
            &plan::hash_bytes(&bytes),
            AuditOutcome::NoLevelBSteps,
            None,
            vec![],
        ),
    )
    .unwrap();
    let shown: Shown = call(
        &d,
        Kind::Admin,
        &AdminRequest::Show {
            plan_id: "pp-1".into(),
        },
    )
    .unwrap();
    assert!(!shown.marks.needs_second());
    d.stop().unwrap();
}

#[test]
fn a_stale_temporary_notice_is_replaced() {
    let e = env("audit-notice-tmp");
    std::fs::write(e.run.join("audit").join(".notice.tmp"), b"junk").unwrap();
    let d = e.start();
    submit_only(&d, "pp-1");
    assert_eq!(std::fs::read(notice(&e)).unwrap(), b"1\n");
    assert!(!e.run.join("audit").join(".notice.tmp").exists());
    assert!(events(&e, "audit_notice_failed").is_empty());
    d.stop().unwrap();
}

/// Wait until the core has taken every job sent before this one, the
/// start's notice among them: a `fetch` goes through the core and is
/// refused without a log line.
fn through_the_core(d: &Daemon) {
    let err: ErrorBody = call::<_, Fetched>(
        d,
        Kind::Audit,
        &AuditRequest::Fetch {
            plan_id: "pp-none".into(),
        },
    )
    .unwrap_err();
    assert!(!err.code.is_empty());
}

#[test]
fn a_start_with_a_plan_waiting_for_the_auditor_writes_the_notice() {
    let e = env("audit-notice-start");
    let d = e.start();
    submit_only(&d, "pp-1");
    let written = std::fs::read(notice(&e)).unwrap();
    assert_eq!(written, b"1\n");
    d.stop().unwrap();
    // As after a reboot: the runtime directory starts empty.
    std::fs::remove_file(notice(&e)).unwrap();
    let d = e.start();
    through_the_core(&d);
    // The same file as the one a new plan writes: the counter as saved
    // and a newline, mode 0640, no temporary file left.
    let md = std::fs::symlink_metadata(notice(&e)).unwrap();
    assert!(md.file_type().is_file());
    assert_eq!(md.permissions().mode() & 0o7777, 0o640);
    assert_eq!(std::fs::read(notice(&e)).unwrap(), written);
    assert!(!e.run.join("audit").join(".notice.tmp").exists());
    // The counter is not raised: no plan was added.
    assert_eq!(e.saved().audit_notice_seq, 1);
    assert!(events(&e, "audit_notice_failed").is_empty());
    // The next plan goes on from it.
    submit_only(&d, "pp-2");
    assert_eq!(std::fs::read(notice(&e)).unwrap(), b"2\n");
    d.stop().unwrap();
}

#[test]
fn a_start_with_nothing_for_the_auditor_writes_no_notice() {
    // A first start, with no state at all.
    let e = env("audit-notice-start-none");
    let d = e.start();
    through_the_core(&d);
    assert!(!notice(&e).exists());
    // A plan the auditor has answered for.
    crate::tests::submit(&d, "pp-1", "openssl");
    d.stop().unwrap();
    std::fs::remove_file(notice(&e)).unwrap();
    let d = e.start();
    through_the_core(&d);
    assert!(!notice(&e).exists());
    d.stop().unwrap();
    assert!(events(&e, "audit_notice_failed").is_empty());
}

#[test]
fn a_start_notice_that_cannot_be_written_is_only_logged() {
    let mut e = env("audit-notice-start-fail");
    let d = e.start();
    submit_only(&d, "pp-1");
    d.stop().unwrap();
    e.opts.audit_notice = e.run.join("missing").join("notice");
    let d = e.start();
    through_the_core(&d);
    let failed = events(&e, "audit_notice_failed");
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0]["data"]["op"], "start");
    assert_eq!(failed[0]["data"]["code"], "audit_notice_write_failed");
    assert_eq!(failed[0]["data"]["seq"], 1);
    // The executor goes on as usual.
    assert_eq!(pending(&d).len(), 1);
    d.stop().unwrap();
}

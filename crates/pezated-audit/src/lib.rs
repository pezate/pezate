// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The plan auditor (`pezated-audit`): a second look at every procedure
//! that waits for approval, by a process that is not the planner.
//!
//! One run ([`run`]) asks the executor on `audit.sock` for the pending
//! procedures that have no auditor result yet, and for each one:
//!
//! 1. fetches the stored procedure and the scripts of its script steps,
//!    and checks that the SHA-256 of the procedure's bytes is the
//!    `plan_hash` the executor gave. If it is not, nothing is sent for
//!    that procedure (`plan_hash_mismatch`);
//! 2. checks every script step on its own, without a model
//!    ([`rebuild`]): `canon_mismatch` and `unreadable` marks;
//! 3. decides the outcome ([`decide`]):
//!    - no script step: `no_level_b_steps`, no mark;
//!    - without a model (`--ai none`): `not_reviewed` (`ai_disabled`)
//!      with the auditor's own marks. A procedure is never shown as
//!      reviewed when no model looked at it;
//!    - with a model: one request ([`prompt`]), whose answer is read
//!      strictly ([`answer`]). An answer that is read gives `reviewed`
//!      with the model's marks and the auditor's own; a refused answer
//!      gives `not_reviewed` (`ai_answer_refused`), a missing recording
//!      `not_reviewed` (`no_recording`), any other failure of the model
//!      `not_reviewed` (`ai_failed`), each with the auditor's own marks;
//! 4. sends the result, bound to the plan id and hash, with the SHA-256
//!    of the request and of the answer when there were any. When the
//!    executor refuses a result that holds model marks with
//!    `bad_mark_line`, the auditor sends once more, `not_reviewed`
//!    (`ai_answer_refused`) with its own marks only.
//!
//! Every procedure ends in one result or in a logged reason why none was
//! sent; the auditor never stays silent about a procedure it saw.
//!
//! When the executor refuses a connection because one of its connection
//! limits is full ([`pezate_ipc::EXECUTOR_BUSY`]), it has read nothing:
//! at any stage (`pending`, `fetch`, `result`) that is `send_failed` with
//! `code` `executor_refused` and `executor_code` `executor_busy`, never
//! `plan_audited`, the stderr line [`failed_line`] names it, and the run
//! exits with status 3, so the next run asks `pending` again.
//!
//! A run never reads the executor's notice (`/run/pezate-exec/audit/notice`)
//! or its counter: the notice only starts a run, and every run asks
//! `pending` afresh. So a notice that repeats the last counter (the one
//! the executor writes at its start) wakes a full run like any other.
//!
//! The auditor never links the planner. What it gives its model comes
//! only from what the executor stored, and never includes the human form
//! of a script or the procedure's free text ([`prompt`]).

use pezate_ipc::{
    AuditMark, AuditOutcome, AuditRequest, AuditResult, Empty, Fetched, NotReviewedReason,
    PendingPlan,
};
use pezate_model::Model;
use pezate_plan_model::{hash_bytes, Procedure, Step};
use serde_json::{json, Value};

pub mod answer;
pub mod client;
pub mod prompt;
pub mod rebuild;

use client::{ask, Answer, Executor};

/// The executor's refusal of a mark on a line its step does not have.
pub const BAD_MARK_LINE: &str = "bad_mark_line";

/// Events of the auditor's audit log.
pub mod event {
    /// The log's first line (genesis created).
    pub const AUDIT_GENESIS_CREATED: &str = pezate_auditlog::start::GENESIS_CREATED;
    /// A run started.
    pub const AUDIT_STARTED: &str = "audit_started";
    /// This run uses recorded answers (once per run).
    pub const RECORDED_ANSWERS_IN_USE: &str = "recorded_answers_in_use";
    /// A result was sent for one procedure, with the executor's answer.
    pub const PLAN_AUDITED: &str = "plan_audited";
    /// The fetched procedure did not hash to its `plan_hash`; nothing sent.
    pub const PLAN_HASH_MISMATCH: &str = "plan_hash_mismatch";
    /// The fetched procedure could not be read; nothing sent.
    pub const PLAN_UNREADABLE: &str = "plan_unreadable";
    /// A request to the executor failed on the way.
    pub const SEND_FAILED: &str = "send_failed";
}

/// Exit status: every pending procedure got a result, or none was pending.
pub const EXIT_OK: u8 = 0;
/// Exit status: bad setup (arguments, audit log).
pub const EXIT_SETUP: u8 = 1;
/// Exit status: the executor could not be reached, a request failed or
/// was refused, or a procedure got no result. The next run asks `pending`
/// again and picks it up.
pub const EXIT_RETRY: u8 = 3;

/// The auditor's decision for one procedure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    /// The result to send.
    pub result: AuditResult,
    /// The auditor's own marks (also in `result`).
    pub own_marks: Vec<AuditMark>,
    /// The number of marks of the model in `result`.
    pub model_marks: usize,
    /// The request key, when a request was made.
    pub request_key: Option<String>,
    /// The model's error code, when the call failed.
    pub model_code: Option<&'static str>,
    /// Why the answer was refused, when it was.
    pub answer_code: Option<&'static str>,
}

impl Decision {
    fn new(outcome: AuditOutcome, reason: Option<NotReviewedReason>, own: Vec<AuditMark>) -> Self {
        Decision {
            result: AuditResult {
                outcome,
                reason,
                marks: own.clone(),
                request_sha256: None,
                answer_sha256: None,
            },
            own_marks: own,
            model_marks: 0,
            request_key: None,
            model_code: None,
            answer_code: None,
        }
    }

    /// The result sent after a `bad_mark_line` refusal: `not_reviewed`
    /// (`ai_answer_refused`) with the auditor's own marks, and the same
    /// request and answer hashes.
    pub fn fallback(&self) -> AuditResult {
        AuditResult {
            outcome: AuditOutcome::NotReviewed,
            reason: Some(NotReviewedReason::AiAnswerRefused),
            marks: self.own_marks.clone(),
            request_sha256: self.result.request_sha256.clone(),
            answer_sha256: self.result.answer_sha256.clone(),
        }
    }
}

/// Decide the result for one procedure and its scripts; `model` is `None`
/// for `--ai none`. See the crate documentation.
pub fn decide(
    proc: &Procedure,
    scripts: &[pezate_ipc::ScriptBundle],
    model: Option<&mut dyn Model>,
) -> Decision {
    if !proc.steps.iter().any(|s| matches!(s, Step::LevelB(_))) {
        return Decision::new(AuditOutcome::NoLevelBSteps, None, Vec::new());
    }
    let own = rebuild::check(proc, scripts);
    let not_reviewed = |reason, own: &Vec<AuditMark>| {
        Decision::new(AuditOutcome::NotReviewed, Some(reason), own.clone())
    };
    let Some(model) = model else {
        return not_reviewed(NotReviewedReason::AiDisabled, &own);
    };
    let built = prompt::build_request(proc, scripts).and_then(|r| {
        pezate_model::request_key(&r)
            .map(|k| (r, k))
            .map_err(|e| e.code)
    });
    let (req, key) = match built {
        Ok(v) => v,
        Err(code) => {
            let mut d = not_reviewed(NotReviewedReason::AiFailed, &own);
            d.model_code = Some(code);
            return d;
        }
    };
    let request_sha256 = Some(format!("sha256:{key}"));
    let mut d = match model.complete(&req) {
        Err(e) => {
            let reason = if e.code == "no_recording" {
                NotReviewedReason::NoRecording
            } else {
                NotReviewedReason::AiFailed
            };
            let mut d = not_reviewed(reason, &own);
            d.model_code = Some(e.code);
            d
        }
        Ok(resp) => {
            let shape = prompt::shape(proc, scripts);
            let mut d = match answer::parse(&resp.text, &shape, own.len()) {
                Ok(marks) => {
                    let mut d = Decision::new(AuditOutcome::Reviewed, None, own.clone());
                    d.model_marks = marks.len();
                    d.result.marks = marks.into_iter().chain(own.iter().copied()).collect();
                    d
                }
                Err(code) => {
                    let mut d = not_reviewed(NotReviewedReason::AiAnswerRefused, &own);
                    d.answer_code = Some(code);
                    d
                }
            };
            d.result.answer_sha256 = Some(hash_bytes(resp.text.as_bytes()));
            d
        }
    };
    d.result.request_sha256 = request_sha256;
    d.request_key = Some(key);
    d
}

/// The audit log's writer: an event and its data.
pub type Log<'a> = dyn FnMut(&'static str, Value) -> Result<(), String> + 'a;

/// The words after `executor_busy` on stderr when the executor refused
/// the connection because one of its connection limits was full
/// ([`pezate_ipc::EXECUTOR_BUSY`]). Fixed text.
pub const EXECUTOR_BUSY_TEXT: &str =
    "the executor's connections were full; it is running, and the next run asks again";

/// The stderr line of a request that failed (`send_failed`): `stage` and
/// `code`, both fixed words. A refusal of the connection by a limit
/// says so, `executor_refused (executor_busy): ` and
/// [`EXECUTOR_BUSY_TEXT`], apart from any other failure; the executor's
/// other codes stay in the audit log only, as before.
pub fn failed_line(stage: &str, code: &str, executor_code: Option<&str>) -> String {
    if code == "executor_refused" && executor_code == Some(pezate_ipc::EXECUTOR_BUSY) {
        format!(
            "pezated-audit: {stage}: {code} ({}): {EXECUTOR_BUSY_TEXT}",
            pezate_ipc::EXECUTOR_BUSY
        )
    } else {
        format!("pezated-audit: {stage}: {code}")
    }
}

fn send_failed(
    log: &mut Log<'_>,
    stage: &str,
    plan_id: Option<&str>,
    code: &str,
    executor_code: Option<&str>,
) -> Result<u8, String> {
    log(
        event::SEND_FAILED,
        json!({"stage": stage, "plan_id": plan_id, "code": code, "executor_code": executor_code}),
    )?;
    eprintln!("{}", failed_line(stage, code, executor_code));
    Ok(EXIT_RETRY)
}

fn result_request(p: &PendingPlan, r: &AuditResult) -> AuditRequest {
    AuditRequest::Result {
        plan_id: p.plan_id.clone(),
        plan_hash: p.plan_hash.clone(),
        outcome: r.outcome,
        reason: r.reason,
        marks: r.marks.clone(),
        request_sha256: r.request_sha256.clone(),
        answer_sha256: r.answer_sha256.clone(),
    }
}

/// Send one result; log `plan_audited` with the executor's answer.
/// Returns the executor's refusal code, if any, or `Err` for a failure on
/// the way (already logged as `send_failed`), a refusal of the
/// connection by a limit ([`pezate_ipc::EXECUTOR_BUSY`]) included: the
/// executor did not read the result.
fn send(
    exec: &mut dyn Executor,
    p: &PendingPlan,
    d: &Decision,
    r: &AuditResult,
    resent: bool,
    log: &mut Log<'_>,
) -> Result<Result<Option<String>, u8>, String> {
    let answer = match ask::<Empty>(exec, &result_request(p, r)) {
        Ok(a) => a,
        Err(code) => return send_failed(log, "result", Some(&p.plan_id), code, None).map(Err),
    };
    let refused = match answer {
        Answer::Done(_) => None,
        // Refused by a connection limit: the executor never read the
        // result, so nothing was audited; a failure on the way, like a
        // connection that failed, never `plan_audited`.
        Answer::Refused(c) if c == pezate_ipc::EXECUTOR_BUSY => {
            return send_failed(
                log,
                "result",
                Some(&p.plan_id),
                "executor_refused",
                Some(&c),
            )
            .map(Err)
        }
        Answer::Refused(c) => Some(c),
    };
    log(
        event::PLAN_AUDITED,
        json!({
            "plan_id": p.plan_id,
            "plan_hash": p.plan_hash,
            "outcome": r.outcome.code(),
            "reason": r.reason.map(NotReviewedReason::code),
            "marks": r.marks.len(),
            "model_marks": if resent { 0 } else { d.model_marks },
            "request_key": d.request_key,
            "request_sha256": r.request_sha256,
            "answer_sha256": r.answer_sha256,
            "model_code": d.model_code,
            "answer_code": d.answer_code,
            "resent": resent,
            "executor_code": refused,
        }),
    )?;
    let shown = refused.as_deref().unwrap_or("accepted");
    println!(
        "{}: {}{} ({} marks): {shown}",
        p.plan_id,
        r.outcome.code(),
        r.reason
            .map_or(String::new(), |x| format!(" ({})", x.code())),
        r.marks.len()
    );
    Ok(Ok(refused))
}

/// Audit one pending procedure. Returns its exit status.
fn audit_one(
    exec: &mut dyn Executor,
    p: &PendingPlan,
    model: Option<&mut dyn Model>,
    log: &mut Log<'_>,
) -> Result<u8, String> {
    let id = Some(p.plan_id.as_str());
    let fetched: Fetched = match ask(
        exec,
        &AuditRequest::Fetch {
            plan_id: p.plan_id.clone(),
        },
    ) {
        Ok(Answer::Done(f)) => f,
        Ok(Answer::Refused(c)) => {
            return send_failed(log, "fetch", id, "executor_refused", Some(&c))
        }
        Err(code) => return send_failed(log, "fetch", id, code, None),
    };
    let measured = hash_bytes(fetched.plan.as_bytes());
    if measured != fetched.plan_hash || fetched.plan_hash != p.plan_hash {
        let fetched_hash =
            pezate_auditlog::is_digest(&fetched.plan_hash).then_some(fetched.plan_hash.as_str());
        log(
            event::PLAN_HASH_MISMATCH,
            json!({
                "plan_id": p.plan_id,
                "plan_hash": p.plan_hash,
                "fetched_plan_hash": fetched_hash,
                "measured": measured,
            }),
        )?;
        eprintln!(
            "pezated-audit: {}: plan_hash_mismatch; nothing sent",
            p.plan_id
        );
        return Ok(EXIT_RETRY);
    }
    let proc = match pezate_plan_model::parse(fetched.plan.as_bytes()) {
        Ok(proc) if proc.plan_id == p.plan_id => proc,
        other => {
            let code = other.err().map_or("plan_id_mismatch", |e| e.code);
            log(
                event::PLAN_UNREADABLE,
                json!({"plan_id": p.plan_id, "plan_hash": p.plan_hash, "code": code}),
            )?;
            eprintln!("pezated-audit: {}: {code}; nothing sent", p.plan_id);
            return Ok(EXIT_RETRY);
        }
    };
    let d = decide(&proc, &fetched.scripts, model);
    let refused = match send(exec, p, &d, &d.result, false, log)? {
        Ok(r) => r,
        Err(status) => return Ok(status),
    };
    let refused = match refused {
        None => return Ok(EXIT_OK),
        Some(c) if c == BAD_MARK_LINE && d.model_marks > 0 => {
            match send(exec, p, &d, &d.fallback(), true, log)? {
                Ok(r) => r,
                Err(status) => return Ok(status),
            }
        }
        Some(c) => Some(c),
    };
    Ok(if refused.is_none() {
        EXIT_OK
    } else {
        EXIT_RETRY
    })
}

/// One run: audit every pending procedure (see the crate documentation).
/// `model` is `None` for `--ai none`. Returns the exit status
/// ([`EXIT_OK`] or [`EXIT_RETRY`]); `Err` only when the audit log cannot
/// be written.
pub fn run(
    exec: &mut dyn Executor,
    mut model: Option<&mut dyn Model>,
    log: &mut Log<'_>,
) -> Result<u8, String> {
    let pending: Vec<PendingPlan> = match ask(exec, &AuditRequest::Pending {}) {
        Ok(Answer::Done(v)) => v,
        Ok(Answer::Refused(c)) => {
            return send_failed(log, "pending", None, "executor_refused", Some(&c))
        }
        Err(code) => return send_failed(log, "pending", None, code, None),
    };
    if pending.is_empty() {
        println!("nothing pending");
    }
    let mut status = EXIT_OK;
    for p in &pending {
        let m: Option<&mut dyn Model> = match model.as_mut() {
            Some(m) => Some(&mut **m),
            None => None,
        };
        if audit_one(exec, p, m, log)? != EXIT_OK {
            status = EXIT_RETRY;
        }
    }
    Ok(status)
}

#[cfg(test)]
mod tests;

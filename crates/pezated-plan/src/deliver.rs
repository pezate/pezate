// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Submitting a procedure to `plan.sock`.

use std::io::{Read, Write};

use pezate_ipc::{PlanRequest, Response};

use crate::ScriptBundle;

/// The code of a procedure that is not submitted because it has script
/// steps, which the executor cannot run yet.
pub const LEVEL_B_NOT_YET_EXECUTABLE: &str = "level_b_not_yet_executable";

/// Whether `p` has a script step (Level-B).
pub fn has_script_steps(p: &pezate_plan_model::Procedure) -> bool {
    p.steps
        .iter()
        .any(|s| matches!(s, pezate_plan_model::Step::LevelB(_)))
}

/// What the planner keeps of the detail of the executor's refusal: never
/// the text, only whether it is exactly [`pezate_ipc::NEXT_UPDATE_PINS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusalDetail {
    /// The detail is exactly [`pezate_ipc::NEXT_UPDATE_PINS`] (byte equality).
    NextUpdatePins,
    /// Any other detail.
    Other,
}

impl RefusalDetail {
    /// Classify a detail by byte equality with [`pezate_ipc::NEXT_UPDATE_PINS`].
    pub fn of(detail: &str) -> RefusalDetail {
        if detail.as_bytes() == pezate_ipc::NEXT_UPDATE_PINS.as_bytes() {
            RefusalDetail::NextUpdatePins
        } else {
            RefusalDetail::Other
        }
    }
}

/// Why a submission failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubmitError {
    /// Stable code: `executor_refused` when the executor answered with an
    /// error, otherwise what went wrong on the way.
    pub code: &'static str,
    /// The executor's own error code, when it refused. Untrusted text from
    /// another process: render it before display.
    pub executor_code: Option<String>,
    /// The detail of the executor's refusal, as [`RefusalDetail`] only.
    pub executor_detail: Option<RefusalDetail>,
}

impl SubmitError {
    fn new(code: &'static str) -> Self {
        SubmitError {
            code,
            executor_code: None,
            executor_detail: None,
        }
    }
}

/// The line a person reads when the executor refused the connection
/// because one of its connection limits was full
/// ([`pezate_ipc::EXECUTOR_BUSY`]): the executor runs, it did not read
/// the procedure, and it may be asked again. Fixed text.
pub const EXECUTOR_BUSY_LINE: &str = "The executor did not read this plan: its connections were full (executor_busy). The executor is running; the plan was not submitted. Try again later.";

/// The executor's code for a procedure refused because the most
/// procedures it keeps waiting for approval already wait: its queue is
/// full, the procedure itself was not judged.
pub const TOO_MANY_PENDING: &str = "too_many_pending";

/// The line a person reads when the executor refused the procedure with
/// [`TOO_MANY_PENDING`]: not a failure of the planner's run, and the plan
/// is made and offered again by a later run. Fixed text.
pub const TOO_MANY_PENDING_LINE: &str = "The plan was not submitted: the executor already holds the maximum number of plans waiting for approval (too_many_pending). This is not an error; a later planner run offers it again.";

/// The executor's codes for a procedure it did not take because it keeps
/// an older procedure for the same package, each with the fixed line a
/// person reads: the older one is approved or past approval
/// (`package_in_approved_plan`), a person is reviewing it
/// (`package_in_reviewed_plan`), or waiting procedures were replaced too
/// often in a day (`too_many_superseded`). Like [`TOO_MANY_PENDING`], not
/// a failure of the planner's run: the procedure itself was not judged,
/// and a later run offers the plan again.
pub const OLDER_PLAN_KEPT: [(&str, &str); 3] = [
    (
        "package_in_approved_plan",
        "The plan was not submitted: the executor already has an approved plan for the same packages (package_in_approved_plan). This is not an error; a later planner run offers it again.",
    ),
    (
        "package_in_reviewed_plan",
        "The plan was not submitted: a plan for the same packages is being reviewed (package_in_reviewed_plan). This is not an error; a later planner run offers it again.",
    ),
    (
        "too_many_superseded",
        "The plan was not submitted: plans for the same packages were replaced too often, so the executor keeps the older one (too_many_superseded). This is not an error; a later planner run offers it again.",
    ),
];

impl SubmitError {
    /// The line of [`OLDER_PLAN_KEPT`] for the executor's refusal, when
    /// it is one of those codes exactly. The run then ends as one with
    /// nothing to submit, as for [`Self::queue_full`].
    pub fn older_plan_kept(&self) -> Option<&'static str> {
        if self.code != "executor_refused" {
            return None;
        }
        let code = self.executor_code.as_deref()?;
        OLDER_PLAN_KEPT
            .iter()
            .find(|(c, _)| *c == code)
            .map(|(_, line)| *line)
    }

    /// The executor refused the connection because one of its connection
    /// limits was full ([`pezate_ipc::EXECUTOR_BUSY`]): nothing was read,
    /// unlike a refusal of the procedure itself.
    pub fn executor_busy(&self) -> bool {
        self.code == "executor_refused"
            && self.executor_code.as_deref() == Some(pezate_ipc::EXECUTOR_BUSY)
    }

    /// The executor refused the procedure with [`TOO_MANY_PENDING`]: its
    /// queue of procedures waiting for approval is full. The run ends as
    /// one with nothing to submit, and a later run offers the plan again.
    pub fn queue_full(&self) -> bool {
        self.code == "executor_refused" && self.executor_code.as_deref() == Some(TOO_MANY_PENDING)
    }

    /// The executor refused with `config_stale`: it still uses an older
    /// configuration than the one the procedure was made from.
    pub fn config_stale(&self) -> bool {
        self.executor_code.as_deref() == Some("config_stale")
    }
}

impl SubmitError {
    /// The fixed lines a person reads about the executor's refusal, from
    /// the closed table [`pezate_render::heading::submit_refusal`]: for a
    /// gate-1 code (the boot configuration) the lines that
    /// `pezate status` prints for it, otherwise `unknown refusal: <code>`,
    /// the code shown only when it passes the code check (the audit log's
    /// rule for codes, [`pezate_auditlog::is_event`]). Empty when the
    /// executor did not refuse. The answer's detail is never shown: it
    /// only selects the rolled-back host's lines for
    /// `rollback_ineffective_subvol_pinned` when it is exactly
    /// [`pezate_ipc::NEXT_UPDATE_PINS`]. A refusal of the connection by a
    /// limit ([`Self::executor_busy`]) is [`EXECUTOR_BUSY_LINE`] instead:
    /// the executor never looked at the procedure. A full queue of
    /// procedures waiting for approval ([`Self::queue_full`]) is
    /// [`TOO_MANY_PENDING_LINE`], and an older procedure kept for the same
    /// package ([`Self::older_plan_kept`]) is its line of
    /// [`OLDER_PLAN_KEPT`].
    pub fn refusal_lines(&self) -> Vec<String> {
        if self.executor_busy() {
            return vec![EXECUTOR_BUSY_LINE.to_string()];
        }
        if self.queue_full() {
            return vec![TOO_MANY_PENDING_LINE.to_string()];
        }
        if let Some(line) = self.older_plan_kept() {
            return vec![line.to_string()];
        }
        match (self.code, self.executor_code.as_deref()) {
            ("executor_refused", Some(code)) => pezate_render::heading::submit_refusal(
                code,
                pezate_auditlog::is_event(code),
                self.executor_detail == Some(RefusalDetail::NextUpdatePins),
            ),
            _ => Vec::new(),
        }
    }
}

impl std::fmt::Display for SubmitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code)
    }
}

impl std::error::Error for SubmitError {}

/// Submit canonical procedure bytes on a connected stream and wait for the
/// executor's answer: [`submit_with_scripts`] without scripts.
///
/// A procedure with a script step (Level-B) is refused with
/// `level_b_not_yet_executable` before anything is written.
pub fn submit<S: Read + Write>(
    stream: &mut S,
    plan: &[u8],
    planner_audit_head: &str,
) -> Result<(), SubmitError> {
    submit_with_scripts(stream, plan, &[], planner_audit_head)
}

/// Submit canonical procedure bytes with the bundles of its script steps
/// ([`crate::Planned::scripts`]) on a connected stream and wait for the
/// executor's answer.
///
/// One request line and one response line, as `pezate-ipc/1` defines. The
/// answer is read up to [`pezate_ipc::MAX_RESPONSE`] bytes and its first
/// newline; anything after that newline is ignored. The caller connects the
/// stream (a `UnixStream` to `plan.sock` in production) and sets timeouts.
///
/// While [`crate::SCRIPTS_EXECUTABLE`] is false, a procedure with a script
/// step (Level-B) is refused with `level_b_not_yet_executable` before
/// anything is written: the executor refuses script steps until the
/// runner and the check of the trial run exist. The message
/// itself is built by [`submit_request`], which tests use to send
/// bundles end to end.
pub fn submit_with_scripts<S: Read + Write>(
    stream: &mut S,
    plan: &[u8],
    scripts: &[ScriptBundle],
    planner_audit_head: &str,
) -> Result<(), SubmitError> {
    submit_from(stream, plan, scripts, planner_audit_head, None)
}

/// [`submit_with_scripts`], also sending `config_sha256`: the sha256 of
/// the configuration bytes this run read
/// ([`pezate_plan_model::config_hash::sha256`]). The executor compares it
/// with its own and refuses with `config_stale` when they differ (the
/// executor still uses an older configuration; see
/// [`SubmitError::config_stale`]). `None` sends no hash, as before.
pub fn submit_from<S: Read + Write>(
    stream: &mut S,
    plan: &[u8],
    scripts: &[ScriptBundle],
    planner_audit_head: &str,
    config_sha256: Option<&str>,
) -> Result<(), SubmitError> {
    submit_chained(
        stream,
        plan,
        scripts,
        planner_audit_head,
        config_sha256,
        None,
    )
    .map(|_| ())
}

/// [`submit_from`], also sending `planner_audit_genesis`: the genesis
/// value of this planner's audit chain, as its genesis file holds it
/// (`sha256:<hex>`, [`pezate_auditlog::start`]). It names the chain, so
/// the executor can tell when the planner's log and genesis were removed
/// and a new chain began (it logs `audit_chain_restarted`; the procedure
/// is not refused for it). `None` sends no genesis, as before.
///
/// Answers what the executor did with the procedure: no stage when it
/// waits for approval, [`pezate_ipc::Stage::HandOff`] with the reasons
/// when the executor stored it for a person to run (stage 2). The
/// executor alone decides the stage; nothing here asks for one.
pub fn submit_chained<S: Read + Write>(
    stream: &mut S,
    plan: &[u8],
    scripts: &[ScriptBundle],
    planner_audit_head: &str,
    config_sha256: Option<&str>,
    planner_audit_genesis: Option<&str>,
) -> Result<pezate_ipc::Submitted, SubmitError> {
    let line = submit_line(
        plan,
        scripts,
        planner_audit_head,
        config_sha256,
        planner_audit_genesis,
    )?;
    send_line(stream, &line)
}

/// The whole `submit` line of [`submit_chained`], built and checked
/// before any connection: the executor gives a connection
/// `REQUEST_DEADLINE` (5 seconds) from its accept to send its whole
/// request, so the caller builds the line first, then connects and
/// sends it with [`send_line`]. The gates of [`submit_chained`] apply
/// (a script step is refused with `level_b_not_yet_executable`).
pub fn submit_line(
    plan: &[u8],
    scripts: &[ScriptBundle],
    planner_audit_head: &str,
    config_sha256: Option<&str>,
    planner_audit_genesis: Option<&str>,
) -> Result<Vec<u8>, SubmitError> {
    if !crate::SCRIPTS_EXECUTABLE && has_script_steps(&parse_plan(plan)?) {
        return Err(SubmitError::new(LEVEL_B_NOT_YET_EXECUTABLE));
    }
    submit_request(
        plan,
        scripts,
        planner_audit_head,
        config_sha256,
        planner_audit_genesis,
    )
}

/// Send a line made by [`submit_line`] on a connected stream and read
/// the executor's answer, as [`submit_chained`] does. Nothing is built
/// or read from disk here.
pub fn send_line<S: Read + Write>(
    stream: &mut S,
    line: &[u8],
) -> Result<pezate_ipc::Submitted, SubmitError> {
    send(stream, line)
}

/// The same strict parse the executor applies: never send what it would
/// refuse as malformed.
fn parse_plan(plan: &[u8]) -> Result<pezate_plan_model::Procedure, SubmitError> {
    pezate_plan_model::parse(plan).map_err(|_| SubmitError::new("bad_plan"))
}

/// The `submit` line for `plan` and the bundles of its script steps, made
/// and checked as the executor will check it: the line parses strictly,
/// and the bundles match the procedure's script steps byte for byte
/// ([`pezate_ipc::verify_scripts`]; a difference is `bundle_mismatch`).
/// Applies no gate: [`submit_with_scripts`] does.
pub(crate) fn submit_request(
    plan: &[u8],
    scripts: &[ScriptBundle],
    planner_audit_head: &str,
    config_sha256: Option<&str>,
    planner_audit_genesis: Option<&str>,
) -> Result<Vec<u8>, SubmitError> {
    let parsed = parse_plan(plan)?;
    let plan = std::str::from_utf8(plan).map_err(|_| SubmitError::new("bad_plan"))?;
    let scripts = scripts
        .iter()
        .map(ScriptBundle::wire)
        .collect::<Option<Vec<_>>>()
        .ok_or(SubmitError::new("bundle_mismatch"))?;
    pezate_ipc::verify_scripts(&parsed, &scripts)
        .map_err(|_| SubmitError::new("bundle_mismatch"))?;
    let line = pezate_ipc::encode_request(&PlanRequest::Submit {
        plan: plan.to_string(),
        planner_audit_head: planner_audit_head.to_string(),
        scripts,
        config_sha256: config_sha256.map(str::to_string),
        planner_audit_genesis: planner_audit_genesis.map(str::to_string),
    })
    .map_err(|_| SubmitError::new("encode_failed"))?;
    // The executor parses the line strictly; check it here too, so a bad
    // audit head or genesis is caught on this side.
    pezate_ipc::parse_request::<PlanRequest>(&line).map_err(|_| SubmitError::new("bad_request"))?;
    Ok(line)
}

/// Write one request line on `stream` and read one answer line (with
/// its newline), at most [`pezate_ipc::MAX_RESPONSE`] bytes; not parsed.
///
/// A connection the executor does not serve (a connection limit full,
/// [`pezate_ipc::EXECUTOR_BUSY`], or a peer it does not allow) is answered
/// with one line and closed before the request is read, so the write may
/// fail (a broken pipe) with that line waiting to be read: it is read all
/// the same, as `pezate` reads it, and only a failed write with no answer
/// at all is `write_failed`.
pub(crate) fn exchange<S: Read + Write>(
    stream: &mut S,
    line: &[u8],
) -> Result<Vec<u8>, SubmitError> {
    let wrote = stream.write_all(line).and_then(|()| stream.flush());
    match (wrote, read_answer(stream)) {
        (Ok(()), r) => r,
        (Err(_), Ok(b)) => Ok(b),
        (Err(_), Err(_)) => Err(SubmitError::new("write_failed")),
    }
}

/// Read the executor's answer: up to [`pezate_ipc::MAX_RESPONSE`] bytes
/// and its first newline (included); anything after it is ignored.
fn read_answer<S: Read>(stream: &mut S) -> Result<Vec<u8>, SubmitError> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let end = loop {
        // A read a signal interrupts (EINTR; with a socket timeout set, the
        // kernel does not restart it) is tried again; the timeout the
        // caller set still bounds each read.
        let n = match stream.read(&mut chunk) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(SubmitError::new("read_failed")),
        };
        if n == 0 {
            return Err(SubmitError::new("no_response"));
        }
        let start = buf.len();
        buf.extend_from_slice(&chunk[..n]);
        if let Some(i) = buf[start..].iter().position(|&b| b == b'\n') {
            break start + i + 1;
        }
        if buf.len() > pezate_ipc::MAX_RESPONSE {
            return Err(SubmitError::new("response_too_large"));
        }
    };
    buf.truncate(end);
    Ok(buf)
}

/// Write one request line and read the executor's answer.
fn send<S: Read + Write>(
    stream: &mut S,
    line: &[u8],
) -> Result<pezate_ipc::Submitted, SubmitError> {
    let buf = exchange(stream, line)?;
    let r: Response<pezate_ipc::Submitted> =
        pezate_ipc::parse_response(&buf).map_err(|_| SubmitError::new("bad_response"))?;
    match (r.result, r.error) {
        (Some(s), _) => Ok(s),
        (None, Some(e)) => Err(SubmitError {
            code: "executor_refused",
            executor_detail: Some(RefusalDetail::of(&e.detail)),
            executor_code: Some(e.code),
        }),
        (None, None) => Err(SubmitError::new("bad_response")),
    }
}

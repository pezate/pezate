// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Not asking the model again when nothing changed since it made a plan
//! that now waits for approval.
//!
//! The planner runs every hour. When the request it would send is the
//! same as the one that made the plan of the previous run, asking again
//! would cost a call and could only give a second plan for the same
//! facts. So the run is skipped, under these rules:
//!
//! - **Only after a plan.** The file ([`LastRequest`], default
//!   [`LAST_REQUEST_FILE`]) says [`OUTCOME_PLAN_WAITING`] only when the
//!   previous run's plan was accepted by the executor (`plan_submitted`).
//!   The file is read only once the backend is made (a run that cannot
//!   ask the model, such as a setup failure, leaves it as it is). Then,
//!   before every model call, it is first set to [`OUTCOME_OTHER`], and
//!   every other end of that run (a failed call, a refused answer, a
//!   refused script, a call limit, a failed or withheld submission, a
//!   plan stored for a person to run) leaves it so: one deceived answer
//!   or one network failure never stops the planner from asking again. A
//!   missing file already means "ask", so it is not created for that.
//! - **Before the plan expires.** [`RECALL_SECS`] is below the plan's
//!   validity (24 hours, checked at compile time in `run.rs`), as the
//!   executor applies an expiry later and may still answer `pending`
//!   for a plan past it.
//! - **Only while the executor still waits.** Before a run is skipped,
//!   the executor is asked for the state of that plan on the planner's
//!   own socket (the existing `status` request of `plan.sock`,
//!   [`query_socket`]). Only `pending` (waiting for approval) skips; any
//!   other state (approved, rejected, expired, applied, rolled back, ...)
//!   or no answer ([`CALL_PLAN_NOT_WAITING`], [`CALL_PLAN_STATE_UNKNOWN`])
//!   asks the model. The answer decides the skip only; it never enters a
//!   request.
//! - **Hashes only.** The file holds the key below, the time of the call
//!   and the plan id, nothing else. The previous plan, refusals and the
//!   audit log are never read here (see [`crate::gather`]).
//! - **The key** ([`unchanged_key`]) is SHA-256 over a fixed sequence of
//!   fields, each written as its length in bytes (8 bytes, big endian)
//!   and then its bytes, so no two sequences encode alike: [`KEY_DOMAIN`],
//!   the backend's name, the model name, the endpoint (the `[ai] endpoint`
//!   value as written; for recorded answers their directory), the
//!   procedure format ([`pezate_plan_model::SCHEMA`]), the script format
//!   ([`pezate_plan_model::LEVEL_B_CANON_VERSION`]), the planner's
//!   version, the SHA-256 of the whole configuration file, and the
//!   canonical JSON of the full request. The request is built from the
//!   same facts as the one sent, with the three values that differ in
//!   every run (the plan id, `created_at`, `expires_at`) set to the fixed
//!   [`NEUTRAL_PLAN_ID`] and [`NEUTRAL_TIME`]; every other byte is the
//!   request's own. Last comes a hash of what the host's apt lists say
//!   about each affected package
//!   ([`crate::Facts::apt_newest_hash`]: the newest version and the
//!   versions listed, after the rules for phased updates), which is in
//!   the key only and never in a request: when only the lists change,
//!   the plan of before may name a version apt no longer has. Any
//!   change in any of them asks again.
//! - **23 hours.** A run at least [`RECALL_SECS`] (23 hours) after the call that made
//!   the plan asks again (its approval may have gone, and the plan expires
//!   an hour later), and so does a run whose clock is before that call.
//!   23 hours, not 24, so that a success comes within the notifier's
//!   24-hour window whatever the hourly timer's jitter.
//! - **A file that cannot be used asks.** No file
//!   ([`AI_LAST_REQUEST_MISSING`]), or one that is a link, not regular,
//!   owned by another user, writable by group or others, over
//!   [`MAX_LAST_REQUEST_FILE`] bytes or not one strict
//!   `pezate-ai-last-request/1` document ([`AI_LAST_REQUEST_BAD`]): the
//!   model is asked, and the code is logged. Unlike the file of calls
//!   ([`crate::ai_budget`]), this file never stops a call.
//!
//! A skipped run logs `planning_unchanged`, makes no plan file, makes no
//! call and so counts toward no limit.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use rustix::fs::{FileType, Mode, OFlags};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};

/// The schema of the file.
pub const LAST_REQUEST_SCHEMA: &str = "pezate-ai-last-request/1";
/// The default file, beside the file of calls.
pub const LAST_REQUEST_FILE: &str = "/var/lib/pezate/ai-last-request.json";
/// Largest file accepted, in bytes.
pub const MAX_LAST_REQUEST_FILE: u64 = 1024;
/// Mode of the file.
pub const LAST_REQUEST_MODE: u32 = 0o600;
/// After this many seconds since the call that made the plan, the model
/// is asked again even when nothing changed: 23 hours, at least one hour
/// below the notifier's `ai_no_success_24h` window
/// ([`pezate_plan_model::plan_status::AI_NO_SUCCESS_SECS`]), so that the
/// hourly timer's jitter cannot let a whole day pass without a success
/// while the plan waits.
pub const RECALL_SECS: i64 = 23 * 3600;
/// The first field of the key: names this encoding.
pub const KEY_DOMAIN: &str = "pezate-plan-unchanged-key/1";
/// The plan id put in the request that is hashed.
pub const NEUTRAL_PLAN_ID: &str = "pp-unchanged";
/// `created_at` and `expires_at` in the request that is hashed.
pub const NEUTRAL_TIME: &str = "1970-01-01T00:00:00Z";

/// `outcome`: the previous run's plan was accepted by the executor and
/// waits for approval.
pub const OUTCOME_PLAN_WAITING: &str = "plan_waiting";
/// `outcome`: anything else (a call is about to be made or was made and
/// gave no plan, or the run ended otherwise).
pub const OUTCOME_OTHER: &str = "other";

/// There is no file (a fresh host, or it was removed): the model is
/// asked.
pub const AI_LAST_REQUEST_MISSING: &str = "ai_last_request_missing";
/// The file cannot be used (see the module documentation): the model is
/// asked.
pub const AI_LAST_REQUEST_BAD: &str = "ai_last_request_bad";
/// The file could not be written; the next run asks the model.
pub const AI_LAST_REQUEST_WRITE_FAILED: &str = "ai_last_request_write_failed";
/// The previous run did not end with a plan waiting for approval.
pub const CALL_PREVIOUS_NOT_PLAN: &str = "previous_not_plan";
/// The key differs from the previous plan's.
pub const CALL_REQUEST_CHANGED: &str = "request_changed";
/// [`RECALL_SECS`] or more since the call that made the plan.
pub const CALL_RECALL_DUE: &str = "recall_after_23h";
/// The clock is before the call that made the plan.
pub const CALL_CLOCK_BACK: &str = "clock_went_back";
/// The executor shows the previous plan in a state other than `pending`.
pub const CALL_PLAN_NOT_WAITING: &str = "previous_plan_not_waiting";
/// The executor's state of the previous plan could not be had.
pub const CALL_PLAN_STATE_UNKNOWN: &str = "previous_plan_state_unknown";
/// No key could be made for the request (it is asked as built).
pub const CALL_KEY_UNAVAILABLE: &str = "key_unavailable";
/// `previous_plan_state` when the executor has no such plan.
pub const PLAN_STATE_UNKNOWN_PLAN: &str = "unknown_plan";
/// `previous_plan_state` when the executor could not be reached.
pub const PLAN_STATE_CONNECT_FAILED: &str = "connect_failed";
/// The run was given the record's file (`--ai-last-request` or
/// `PEZATE_PLAN_AI_LAST_REQUEST`) and would ask the endpoint: refused,
/// as another file could let a run skip that should ask. The file is
/// always [`LAST_REQUEST_FILE`] there; the option is for recorded
/// answers.
pub const AI_LAST_REQUEST_OVERRIDE_REFUSED: &str = "ai_last_request_override_refused";
/// How long the status exchange with the executor may take, each way.
pub const STATE_QUERY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// The warning on standard error when the file cannot be used.
pub const LAST_REQUEST_BAD_WARNING: &str = "pezated-plan: warning: ai_last_request_bad: the record of the last request cannot be used, so the AI is asked; remove it and the next plan writes it again";
/// The warning on standard error when the file could not be written.
pub const LAST_REQUEST_WRITE_FAILED_WARNING: &str = "pezated-plan: warning: ai_last_request_write_failed: the record of the last request could not be written; the next run asks the AI";
/// The start of the line on standard output for a skipped run; the
/// previous plan id follows.
pub const UNCHANGED_LINE: &str =
    "nothing changed since the plan waiting for approval, so the AI is not asked again (planning_unchanged):";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Doc {
    schema: String,
    outcome: String,
    key: Option<String>,
    at: String,
    plan_id: Option<String>,
    skips: u32,
}

/// What the file says, once read and checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Previous {
    /// [`AI_LAST_REQUEST_MISSING`] or [`AI_LAST_REQUEST_BAD`].
    Unusable(&'static str),
    /// [`OUTCOME_OTHER`].
    Other,
    /// [`OUTCOME_PLAN_WAITING`].
    PlanWaiting {
        /// The key of the request that made the plan (`sha256:...`).
        key: String,
        /// When that call was made, seconds since 1970.
        called_at: i64,
        /// The plan's id.
        plan_id: String,
        /// Runs skipped since.
        skips: u32,
    },
}

/// Whether to ask the model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Skip: nothing changed since `plan_id` was made at `called_at`;
    /// this is the `skips`-th skip in a row.
    Skip {
        /// The plan waiting for approval.
        plan_id: String,
        /// When the call that made it was made.
        called_at: i64,
        /// Consecutive skips, this one included.
        skips: u32,
    },
    /// Ask, for this fixed reason (a `CALL_*` constant or the file's
    /// code).
    Call(&'static str),
}

/// Decide for `key` at `now` after `previous`.
pub fn decide(previous: &Previous, key: &str, now: i64) -> Decision {
    match previous {
        Previous::Unusable(code) => Decision::Call(code),
        Previous::Other => Decision::Call(CALL_PREVIOUS_NOT_PLAN),
        Previous::PlanWaiting {
            key: k,
            called_at,
            plan_id,
            skips,
        } => {
            if k != key {
                Decision::Call(CALL_REQUEST_CHANGED)
            } else if now < *called_at {
                Decision::Call(CALL_CLOCK_BACK)
            } else if now - called_at >= RECALL_SECS {
                Decision::Call(CALL_RECALL_DUE)
            } else {
                Decision::Skip {
                    plan_id: plan_id.clone(),
                    called_at: *called_at,
                    skips: skips.saturating_add(1),
                }
            }
        }
    }
}

/// What goes into the key, besides [`KEY_DOMAIN`].
#[derive(Debug, Clone, Copy)]
pub struct KeyInputs<'a> {
    /// The backend's name (`chat_completions` or `recorded`).
    pub backend: &'a str,
    /// `[ai] model`.
    pub model: &'a str,
    /// `[ai] endpoint` as written (empty when absent), or the directory
    /// of recorded answers.
    pub endpoint: &'a str,
    /// The SHA-256 of the configuration file's bytes (`sha256:...`).
    pub config_sha256: &'a str,
    /// The canonical JSON of the request built with the neutral header.
    pub request: &'a [u8],
    /// What the host's apt lists say about the affected packages
    /// ([`crate::Facts::apt_newest_hash`]). In the key only: it is not
    /// part of `request`, nor of any request sent.
    pub apt_newest: &'a str,
}

/// The key: `sha256:` and 64 lowercase hex digits (see the module
/// documentation for the encoding).
pub fn unchanged_key(k: &KeyInputs<'_>) -> String {
    let mut h = pezate_plan_model::StreamHash::new();
    let fields: [&[u8]; 10] = [
        KEY_DOMAIN.as_bytes(),
        k.backend.as_bytes(),
        k.model.as_bytes(),
        k.endpoint.as_bytes(),
        pezate_plan_model::SCHEMA.as_bytes(),
        pezate_plan_model::LEVEL_B_CANON_VERSION.as_bytes(),
        env!("CARGO_PKG_VERSION").as_bytes(),
        k.config_sha256.as_bytes(),
        k.request,
        k.apt_newest.as_bytes(),
    ];
    for f in fields {
        h.update(&(f.len() as u64).to_be_bytes());
        h.update(f);
    }
    h.finish()
}

/// The request bytes the key covers: the request built from `facts` with
/// the plan id and both times set to [`NEUTRAL_PLAN_ID`] and
/// [`NEUTRAL_TIME`], as canonical JSON.
pub fn neutral_request(
    facts: &crate::Facts,
    model: &str,
    language: pezate_config::Language,
) -> Result<Vec<u8>, crate::PlanError> {
    let mut f = facts.clone();
    f.header.plan_id = NEUTRAL_PLAN_ID.to_string();
    f.header.created_at = NEUTRAL_TIME.to_string();
    f.header.expires_at = NEUTRAL_TIME.to_string();
    let req = crate::build_request_in(&f, model, language)?;
    pezate_plan_model::canonical_of(&req).map_err(|_| crate::PlanError::new("serialize"))
}

/// The file and the uid that must own it (the analyzer's own).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LastRequest {
    path: PathBuf,
    owner: u32,
}

impl LastRequest {
    /// The file at `path`, owned by `owner`.
    pub fn new(path: impl Into<PathBuf>, owner: u32) -> Self {
        LastRequest {
            path: path.into(),
            owner,
        }
    }

    /// The path of the file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Read and check the file. Never an error: what cannot be used is
    /// [`Previous::Unusable`].
    pub fn read(&self) -> Previous {
        match self.read_doc() {
            Ok(Some(p)) => p,
            Ok(None) => Previous::Unusable(AI_LAST_REQUEST_MISSING),
            Err(()) => Previous::Unusable(AI_LAST_REQUEST_BAD),
        }
    }

    fn read_doc(&self) -> Result<Option<Previous>, ()> {
        let fd = match rustix::fs::open(
            &self.path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(_) => return Err(()),
        };
        let st = rustix::fs::fstat(&fd).map_err(|_| ())?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
            || st.st_uid != self.owner
            || st.st_mode & 0o022 != 0
            || u64::try_from(st.st_size).map_or(true, |n| n > MAX_LAST_REQUEST_FILE)
        {
            return Err(());
        }
        let mut buf = Vec::new();
        fs::File::from(fd)
            .take(MAX_LAST_REQUEST_FILE + 1)
            .read_to_end(&mut buf)
            .map_err(|_| ())?;
        if buf.len() as u64 > MAX_LAST_REQUEST_FILE {
            return Err(());
        }
        let text = std::str::from_utf8(&buf).map_err(|_| ())?;
        crate::json::check(text, 2).map_err(|_| ())?;
        let doc: Doc = serde_json::from_str(text).map_err(|_| ())?;
        if doc.schema != LAST_REQUEST_SCHEMA {
            return Err(());
        }
        let at = crate::run::parse_time(&doc.at).ok_or(())?;
        let plan_id_ok = |p: &Option<String>| match p {
            Some(p) => pezate_plan_model::is_plan_id(p),
            None => true,
        };
        if !plan_id_ok(&doc.plan_id) {
            return Err(());
        }
        match (doc.outcome.as_str(), doc.key, doc.plan_id) {
            (OUTCOME_OTHER, None, _) if doc.skips == 0 => Ok(Some(Previous::Other)),
            (OUTCOME_PLAN_WAITING, Some(key), Some(plan_id))
                if pezate_plan_model::is_sha256(&key) =>
            {
                Ok(Some(Previous::PlanWaiting {
                    key,
                    called_at: at,
                    plan_id,
                    skips: doc.skips,
                }))
            }
            _ => Err(()),
        }
    }

    /// Record that no plan waits from this run (`plan_id`, at `now`): set
    /// before every call and at every end but a plan's.
    pub fn mark_other(&self, now: i64, plan_id: Option<&str>) -> Result<(), &'static str> {
        self.write(&Doc {
            schema: LAST_REQUEST_SCHEMA.to_string(),
            outcome: OUTCOME_OTHER.to_string(),
            key: None,
            at: crate::run::format_time(now),
            plan_id: plan_id
                .filter(|p| pezate_plan_model::is_plan_id(p))
                .map(str::to_string),
            skips: 0,
        })
    }

    /// Record that the call at `called_at` with `key` made `plan_id`,
    /// which waits for approval, after `skips` skipped runs.
    pub fn record_plan(
        &self,
        key: &str,
        called_at: i64,
        plan_id: &str,
        skips: u32,
    ) -> Result<(), &'static str> {
        if !pezate_plan_model::is_sha256(key) || !pezate_plan_model::is_plan_id(plan_id) {
            return Err(AI_LAST_REQUEST_WRITE_FAILED);
        }
        self.write(&Doc {
            schema: LAST_REQUEST_SCHEMA.to_string(),
            outcome: OUTCOME_PLAN_WAITING.to_string(),
            key: Some(key.to_string()),
            at: crate::run::format_time(called_at),
            plan_id: Some(plan_id.to_string()),
            skips,
        })
    }

    fn write(&self, doc: &Doc) -> Result<(), &'static str> {
        let fail = AI_LAST_REQUEST_WRITE_FAILED;
        let name = self.path.file_name().and_then(|n| n.to_str()).ok_or(fail)?;
        let dir = match self.path.parent() {
            Some(d) if !d.as_os_str().is_empty() => d,
            _ => Path::new("."),
        };
        let bytes = serde_json::to_vec(doc).map_err(|_| fail)?;
        crate::status_file::write_atomic_mode(dir, name, &bytes, LAST_REQUEST_MODE)
            .map_err(|_| fail)
    }

    /// [`LastRequest::mark_other`], and when that fails, remove the file,
    /// so that an older [`OUTCOME_PLAN_WAITING`] cannot stay behind. The
    /// write's failure is returned either way. No file is left as it is:
    /// it already means "ask", and nothing is created where none was.
    pub fn mark_other_or_remove(
        &self,
        now: i64,
        plan_id: Option<&str>,
    ) -> Result<(), &'static str> {
        if let Err(e) = fs::symlink_metadata(&self.path) {
            if e.kind() == std::io::ErrorKind::NotFound {
                return Ok(());
            }
        }
        self.mark_other(now, plan_id).inspect_err(|_| {
            let _ = fs::remove_file(&self.path);
        })
    }
}

/// The fixed word of an executor state, as `plan.sock` names it.
pub fn state_word(s: pezate_ipc::State) -> &'static str {
    use pezate_ipc::State as S;
    match s {
        S::Pending => "pending",
        S::AwaitingSecond => "awaiting_second",
        S::Approved => "approved",
        S::Running => "running",
        S::Verifying => "verifying",
        S::Done => "done",
        S::Rejected => "rejected",
        S::Expired => "expired",
        S::Invalid => "invalid",
        S::RollingBack => "rolling_back",
        S::RolledBack => "rolled_back",
        S::AwaitingReboot => "awaiting_reboot",
        S::NeedsAttention => "needs_attention",
        S::Superseded => "superseded",
    }
}

/// Ask the executor on `stream` for the state of `plan_id` (the `status`
/// request of `plan.sock`). `Err` is a fixed code:
/// [`PLAN_STATE_UNKNOWN_PLAN`] when the executor has no such plan, or the
/// code of a failed exchange (`write_failed`, `read_failed`,
/// `no_response`, `response_too_large`, `bad_response`,
/// `executor_refused`, `encode_failed`).
pub fn query_state<S: std::io::Read + std::io::Write>(
    stream: &mut S,
    plan_id: &str,
) -> Result<pezate_ipc::State, &'static str> {
    let line = pezate_ipc::encode_request(&pezate_ipc::PlanRequest::Status {
        plan_id: plan_id.to_string(),
    })
    .map_err(|_| "encode_failed")?;
    let buf = crate::deliver::exchange(stream, &line).map_err(|e| e.code)?;
    let r: pezate_ipc::Response<pezate_ipc::State> =
        pezate_ipc::parse_response(&buf).map_err(|_| "bad_response")?;
    match (r.result, r.error) {
        (Some(s), _) => Ok(s),
        (None, Some(e)) if e.code == PLAN_STATE_UNKNOWN_PLAN => Err(PLAN_STATE_UNKNOWN_PLAN),
        (None, Some(_)) => Err("executor_refused"),
        (None, None) => Err("bad_response"),
    }
}

/// [`query_state`] on the executor's plan socket at `socket`, with
/// [`STATE_QUERY_TIMEOUT`] each way; [`PLAN_STATE_CONNECT_FAILED`] when
/// it cannot be reached.
pub fn query_socket(socket: &Path, plan_id: &str) -> Result<pezate_ipc::State, &'static str> {
    let mut s =
        std::os::unix::net::UnixStream::connect(socket).map_err(|_| PLAN_STATE_CONNECT_FAILED)?;
    let _ = s.set_read_timeout(Some(STATE_QUERY_TIMEOUT));
    let _ = s.set_write_timeout(Some(STATE_QUERY_TIMEOUT));
    query_state(&mut s, plan_id)
}

/// A [`Decision::Skip`] stands only when the executor's answer `state`
/// for that plan is `pending`; otherwise the model is asked
/// ([`CALL_PLAN_NOT_WAITING`] or [`CALL_PLAN_STATE_UNKNOWN`]). With the
/// decision, the fixed word logged as `previous_plan_state`: the state's
/// word, or the code of the failure.
pub fn confirm_waiting(
    decision: Decision,
    state: Result<pezate_ipc::State, &'static str>,
) -> (Decision, &'static str) {
    match state {
        Ok(pezate_ipc::State::Pending) => (decision, state_word(pezate_ipc::State::Pending)),
        Ok(s) => (Decision::Call(CALL_PLAN_NOT_WAITING), state_word(s)),
        Err(code) => (Decision::Call(CALL_PLAN_STATE_UNKNOWN), code),
    }
}

#[cfg(test)]
#[path = "last_request_tests.rs"]
mod tests;

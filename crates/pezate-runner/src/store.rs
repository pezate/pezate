// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The runner's own files: the result of each step, and the two markers
//! of each approval.
//!
//! All three are canonical JSON (the procedure format's rules, read back
//! with [`pezate_plan_model::parse_canonical`]), with every key always
//! present, so a reader never has to guess what a missing key means.
//!
//! # The result of a step
//!
//! `/var/lib/pezate-runner/<plan_id>/<N>.result`, schema
//! [`RESULT_SCHEMA`]. It doubles as the step's one-time marker: a step
//! with a result is never checked again, and the directory is outside
//! what a rollback switches back. A result is created, never replaced
//! ([`crate::host::Host::create_store`]). The fields that come from a
//! script that ran (`started_at`, `exit_status`, `signal`, `duration_ms`,
//! `output`, `v10`, `bash_sha256_after`) are null in this version, which
//! never starts one.
//!
//! # The markers of an approval
//!
//! - outside the rollback, `/var/lib/pezate-runner/approvals/<id>`
//!   ([`OUTER_SCHEMA`]): `state` is `arming`, then `armed`;
//! - inside it, on the subvolume of `/`,
//!   `/var/lib/pezate-runner-root/<id>` ([`INNER_SCHEMA`]).
//!
//! They are written in a fixed order before an approval's first script
//! step (outer `arming`, inner, outer `armed`), and read with the table of
//! [`read_markers`]. No clock is used to decide anything; the times are
//! for people.

use crate::host::Failed;
use serde::{Deserialize, Serialize};

use crate::codes;

/// Schema of a step's result.
pub const RESULT_SCHEMA: &str = "pezate-runner-result/1";
/// Schema of the outer marker.
pub const OUTER_SCHEMA: &str = "pezate-runner-approval/1";
/// Schema of the inner marker.
pub const INNER_SCHEMA: &str = "pezate-runner-marker/1";
/// Largest result file read back.
pub const MAX_RESULT: usize = 512 * 1024;
/// Largest marker read back.
pub const MAX_MARKER: usize = 4 * 1024;

/// The script's output, once one runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Output {
    /// Bytes written in all.
    pub bytes: u64,
    /// Their sha256.
    pub sha256: String,
    /// The first bytes kept.
    pub kept: String,
    /// Whether more than `kept` was written.
    pub truncated: bool,
}

/// The comparison with the trial after a script ran.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V10 {
    /// Paths compared.
    pub checked: u64,
    /// Paths that differ from the trial.
    pub mismatch: Vec<String>,
    /// Changes the trial did not make.
    pub unexpected: Vec<String>,
}

/// A unit the step names, as systemd loaded it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnitChecked {
    /// The name in the procedure.
    pub name: String,
    /// systemd's `Id`.
    pub id: String,
    /// systemd's `Names`.
    pub names: Vec<String>,
}

/// The result of one step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepResult {
    /// [`RESULT_SCHEMA`].
    pub schema: String,
    /// The plan.
    pub plan_id: String,
    /// The step.
    pub step: u32,
    /// The approval, once its signature was checked.
    pub approval_id: Option<String>,
    /// The procedure's hash, once checked against the approval.
    pub plan_hash: Option<String>,
    /// The script's hash, once the step was found to be a script step of
    /// the approved procedure.
    pub canon_sha256: Option<String>,
    /// The bash checked before a run.
    pub bash_sha256: Option<String>,
    /// The bash measured again after a run.
    pub bash_sha256_after: Option<String>,
    /// One of [`codes::CODES`].
    pub code: String,
    /// When the script was started.
    pub started_at: Option<String>,
    /// When the runner ended.
    pub ended_at: Option<String>,
    /// The script's exit status.
    pub exit_status: Option<i32>,
    /// The signal that ended the script.
    pub signal: Option<String>,
    /// How long the script ran.
    pub duration_ms: Option<u64>,
    /// The script's output.
    pub output: Option<Output>,
    /// The comparison with the trial.
    pub v10: Option<V10>,
    /// The units checked before a run.
    pub units_checked: Vec<UnitChecked>,
    /// The time limit the script would get, in seconds.
    pub runtime_limit_secs: Option<u64>,
}

impl StepResult {
    /// A result with only the plan, the step and the code.
    pub fn new(plan_id: &str, step: usize, code: &str) -> StepResult {
        StepResult {
            schema: RESULT_SCHEMA.to_string(),
            plan_id: plan_id.to_string(),
            step: u32::try_from(step).unwrap_or(u32::MAX),
            approval_id: None,
            plan_hash: None,
            canon_sha256: None,
            bash_sha256: None,
            bash_sha256_after: None,
            code: code.to_string(),
            started_at: None,
            ended_at: None,
            exit_status: None,
            signal: None,
            duration_ms: None,
            output: None,
            v10: None,
            units_checked: Vec::new(),
            runtime_limit_secs: None,
        }
    }

    /// The canonical bytes.
    pub fn to_bytes(&self) -> Option<Vec<u8>> {
        pezate_plan_model::canonical_of(self).ok()
    }

    /// Read a result back strictly: canonical, every key, a known schema
    /// and code, and the plan and step it is filed under.
    pub fn parse(bytes: &[u8], plan_id: &str, step: usize) -> Option<StepResult> {
        let r: StepResult = pezate_plan_model::parse_canonical(bytes, MAX_RESULT).ok()?;
        let known = codes::CODES.iter().any(|(c, _)| *c == r.code) || r.code == STARTED;
        (r.schema == RESULT_SCHEMA && known && r.plan_id == plan_id && r.step as usize == step)
            .then_some(r)
    }
}

/// The code of a result written just before a script starts, replaced by
/// the final code when it ends. This version never writes it, but reads
/// it as [`codes::OUTCOME_UNKNOWN`].
pub const STARTED: &str = "started";

/// What an earlier result of the same step says now.
pub fn earlier_result(
    r: &StepResult,
    approval_id: &str,
    plan_hash: &str,
    canon_sha256: &str,
) -> &'static str {
    if r.code == STARTED {
        return codes::OUTCOME_UNKNOWN;
    }
    let same = r.approval_id.as_deref() == Some(approval_id)
        && r.plan_hash.as_deref() == Some(plan_hash)
        && r.canon_sha256.as_deref() == Some(canon_sha256);
    if !same {
        return codes::STEP_ALREADY_USED;
    }
    if r.code == codes::RAN || r.code == codes::ALREADY_RAN {
        return codes::ALREADY_RAN;
    }
    // The same step, refused or ended before: the same answer again.
    codes::CODES
        .iter()
        .find(|(c, _)| *c == r.code)
        .map_or(codes::OUTCOME_UNKNOWN, |(c, _)| c)
}

/// `state` of the outer marker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Arm {
    /// Written first; the inner marker may not be there yet.
    Arming,
    /// Written after the inner marker.
    Armed,
}

/// The outer marker of an approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Outer {
    /// [`OUTER_SCHEMA`].
    pub schema: String,
    /// `arming` or `armed`.
    pub state: Arm,
    /// The approval.
    pub approval_id: String,
    /// The plan.
    pub plan_id: String,
    /// The procedure's hash.
    pub plan_hash: String,
    /// The snapshot checked at the approval's first script step; null
    /// with restore backend `none`.
    pub snapshot: Option<u32>,
    /// The btrfs id of the subvolume of `/` then.
    pub root_subvol_id: u64,
    /// The approval's first script step.
    pub first_step: u32,
}

/// The inner marker of an approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inner {
    /// [`INNER_SCHEMA`].
    pub schema: String,
    /// The approval.
    pub approval_id: String,
    /// The procedure's hash.
    pub plan_hash: String,
    /// The same snapshot as the outer marker.
    pub snapshot: Option<u32>,
}

/// A marker read back strictly; `None` for anything that is not one.
pub fn parse_outer(bytes: &[u8]) -> Option<Outer> {
    let o: Outer = pezate_plan_model::parse_canonical(bytes, MAX_MARKER).ok()?;
    (o.schema == OUTER_SCHEMA).then_some(o)
}

/// [`parse_outer`] for the inner marker.
pub fn parse_inner(bytes: &[u8]) -> Option<Inner> {
    let i: Inner = pezate_plan_model::parse_canonical(bytes, MAX_MARKER).ok()?;
    (i.schema == INNER_SCHEMA).then_some(i)
}

/// What the markers of an approval say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Markers {
    /// Neither is there: the approval's first script step.
    First,
    /// Both agree and the outer one is `armed`.
    Continue(Outer),
    /// The outer one is `arming` and the inner one agrees: the runner
    /// stopped after writing the inner one. Mark it `armed` and go on.
    Advance(Outer),
    /// Refused with this code.
    Refuse(&'static str),
}

/// The fixed reading of the two markers, for approval `approval_id` of
/// plan `plan_id` with hash `plan_hash`, when the plan has no tombstone
/// (a tombstone is refused before the markers are read). `outer` and
/// `inner` are the bytes read (`Ok(None)`: missing; `Err`: unreadable).
///
/// | outer | inner | answer |
/// |---|---|---|
/// | missing | missing | [`Markers::First`] |
/// | `armed` | there and agrees | [`Markers::Continue`] |
/// | `armed` | missing or disagrees | [`codes::APPROVAL_ROLLED_BACK`] |
/// | `arming` | there and agrees | [`Markers::Advance`] |
/// | `arming` | missing or disagrees | [`codes::APPROVAL_ROLLED_BACK`] |
/// | missing | there | [`codes::APPROVAL_STATE_UNKNOWN`] |
/// | unreadable, malformed or for another approval | any | [`codes::APPROVAL_STATE_UNKNOWN`] |
/// | any | unreadable | [`codes::APPROVAL_STATE_UNKNOWN`] |
///
/// "Agrees" is the same approval id, procedure hash and snapshot as the
/// outer marker. An `arming` outer marker without its inner marker cannot
/// tell a rollback from a stop before the inner one was written, and is
/// read as a rollback, the side that stops. Then, for an outer marker that is
/// still usable, the subvolume of `/` (`root_subvol_id`) must be the one
/// it recorded, else [`codes::APPROVAL_ROLLED_BACK`].
pub fn read_markers(
    outer: Result<Option<&[u8]>, Failed>,
    inner: Result<Option<&[u8]>, Failed>,
    approval_id: &str,
    plan_id: &str,
    plan_hash: &str,
    root_subvol_id: u64,
) -> Markers {
    let (Ok(outer), Ok(inner)) = (outer, inner) else {
        return Markers::Refuse(codes::APPROVAL_STATE_UNKNOWN);
    };
    let outer = match outer {
        None => {
            return match inner {
                None => Markers::First,
                Some(_) => Markers::Refuse(codes::APPROVAL_STATE_UNKNOWN),
            };
        }
        Some(b) => match parse_outer(b) {
            Some(o)
                if o.approval_id == approval_id
                    && o.plan_id == plan_id
                    && o.plan_hash == plan_hash =>
            {
                o
            }
            _ => return Markers::Refuse(codes::APPROVAL_STATE_UNKNOWN),
        },
    };
    let agrees = inner.and_then(parse_inner).is_some_and(|i| {
        i.approval_id == outer.approval_id
            && i.plan_hash == outer.plan_hash
            && i.snapshot == outer.snapshot
    });
    if !agrees {
        return Markers::Refuse(codes::APPROVAL_ROLLED_BACK);
    }
    if outer.root_subvol_id != root_subvol_id {
        return Markers::Refuse(codes::APPROVAL_ROLLED_BACK);
    }
    match outer.state {
        Arm::Armed => Markers::Continue(outer),
        Arm::Arming => Markers::Advance(outer),
    }
}

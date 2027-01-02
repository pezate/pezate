// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The `pezate-ipc/1` socket protocol.
//!
//! One connection carries one request and one response, each a single JSON
//! object followed by a newline. Requests are parsed strictly: unknown keys,
//! duplicate keys, wrong types, oversized or deeply nested input are refused.
//! This crate does no I/O; the caller reads at most [`MAX_MESSAGE`] bytes
//! of an admin request, [`MAX_PLAN_MESSAGE`] of a plan request or of any
//! response,
//! and checks the peer with `SO_PEERCRED` itself.

use serde::{Deserialize, Serialize};

pub mod audit;
pub mod check;
pub mod hand_off;
mod reply;
pub mod restart_watch;
pub mod scripts;
pub mod utc;
pub use audit::{
    AuditMark, AuditOutcome, AuditResult, Fetched, MarkKind, NotReviewedReason, PendingPlan,
};
pub use check::CheckStarted;
pub use hand_off::{
    CauseDetail, HandOffFetched, HandOffState, HandOffStatus, NewPackage, Stage, Submitted,
};
pub use reply::{
    check_mark, is_package_token, is_typed_unit_name, is_unit_name, known_cves_claimed,
    known_restore_backend, package_summary, processes_read, warning, AuditLogSpace,
    AutoApprovalStatus, BootCheck, BootRefused, CheckMarks, DeltaKind, DiffBackupStatus,
    ExecStatus, FailedUnitsAgainStatus, FailedUnitsNewStatus, KeptAsIsStatus, LogPosition,
    PackageDelta, PartwayState, PlanStatus, RestartedOutside, UnexpectedChanges,
    APPROVED_AUTOMATICALLY, APPROVED_BY_SIGNATURE, FAILED_UNITS_NAMES_NOTICES,
    FAILED_UNITS_NAMES_TRUNCATED, FAILED_UNITS_NAMES_UNAVAILABLE, LOG_SPACE_LOW, MAX_CHECK_MARKS,
    MAX_CVES_CLAIMED, MAX_FAILED_NEW, MAX_REPORTED, MAX_RESTARTED_REPORTED, RESTORE_BACKENDS,
    SUMMARY_NO_PACKAGES, UNIT_FAILED_AGAIN,
};
pub use restart_watch::{RestartWatch, UnitRestarts};
pub use scripts::{
    encode_scripts, parse_scripts, verify_scripts, DataSection, ScriptBundle, ScriptsError,
    MAX_STORED_SCRIPTS,
};

/// The executor's runtime directory. Each socket has its own directory
/// below it, whose group decides who can reach the socket.
pub const RUNTIME_DIR: &str = "/run/pezate-exec";
/// The planner's socket.
pub const PLAN_SOCKET: &str = "/run/pezate-exec/plan/plan.sock";
/// The socket for people in `pezate-admin` (the `pezate` command).
pub const ADMIN_SOCKET: &str = "/run/pezate-exec/admin/admin.sock";
/// The auditor's socket.
pub const AUDIT_SOCKET: &str = "/run/pezate-exec/audit/audit.sock";
/// The notice the executor writes beside the auditor's socket each time a
/// procedure enters `pending`: a decimal counter and a newline, nothing
/// else. It only wakes the auditor (a systemd path unit), which then asks
/// `pending` on [`AUDIT_SOCKET`].
pub const AUDIT_NOTICE: &str = "/run/pezate-exec/audit/notice";

/// Protocol version carried in every message.
pub const VERSION: u32 = 1;
/// Largest message accepted on `admin.sock`, newline included.
pub const MAX_MESSAGE: usize = 256 * 1024;
/// Largest message accepted on `plan.sock`. A `submit` carries a whole
/// procedure (up to `pezate_plan_model::MAX_BYTES`) as an escaped JSON
/// string, which can grow when quotes are escaped, and the scripts of its
/// script steps (up to `pezate_plan_model::MAX_SCRIPT_BUNDLE_BYTES`
/// together, also escaped).
pub const MAX_PLAN_MESSAGE: usize = 3 * pezate_plan_model::MAX_BYTES;
/// Largest response. Responses such as `show` carry a whole stored
/// procedure, so they get the same limit as `plan.sock`.
pub const MAX_RESPONSE: usize = MAX_PLAN_MESSAGE;
/// Deepest nesting of arrays and objects accepted.
pub const MAX_DEPTH: usize = 12;
/// Longest identifier (plan id, reason) accepted.
pub const MAX_FIELD: usize = 512;

/// Requests on `plan.sock` (from the planner, uid `pezate`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "op",
    content = "args",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum PlanRequest {
    /// Submit a procedure. `plan` is the exact canonical procedure bytes as a
    /// string, so the executor hashes what it received.
    Submit {
        /// The procedure, canonical JSON.
        plan: String,
        /// Last hash of the planner's audit log.
        planner_audit_head: String,
        /// The texts of the procedure's script steps (Level-B), one bundle per
        /// script step. The procedure binds them by hash and size, and
        /// the executor checks them against it on receipt
        /// ([`verify_scripts`]). Absent (and empty) when the procedure has
        /// no script steps, so a message without the field still reads.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        scripts: Vec<ScriptBundle>,
        /// `sha256:<hex>` of the configuration bytes the planner made the
        /// procedure from (`pezate_plan_model::config_hash`). When it
        /// differs from the executor's own, the executor refuses with
        /// `config_stale` before any allow-list check; its own
        /// configuration still decides what is allowed. Absent from an
        /// older planner, and then not compared.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        config_sha256: Option<String>,
        /// The genesis value of the planner's audit chain: the first
        /// line's `prev` of its first log file, `sha256:<hex>`, as its
        /// genesis file holds it (`pezate_auditlog::start`). It names the
        /// chain: it stays the same across appends and rotations, and a
        /// planner whose log and genesis were removed starts a new chain
        /// with a new one. The executor remembers it and logs
        /// `audit_chain_restarted` when it changes; the procedure is not
        /// refused for it. Absent from an older planner, and then not
        /// compared.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        planner_audit_genesis: Option<String>,
    },
    /// State of one procedure.
    Status {
        /// The procedure.
        plan_id: String,
    },
}

/// Most marks the auditor may send for one procedure.
pub const MAX_AUDIT_MARKS: usize = 64;

/// Requests on `audit.sock` (from the auditor, uid `pezate-audit` only; the
/// planner cannot reach this socket).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "op",
    content = "args",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum AuditRequest {
    /// The procedures waiting for approval that have no auditor result
    /// yet. Answered with a list of [`PendingPlan`].
    Pending {},
    /// One waiting procedure and the scripts of its script steps, as
    /// stored. Answered with [`Fetched`].
    Fetch {
        /// The procedure.
        plan_id: String,
    },
    /// The auditor's result for one procedure, bound to its hash. Accepted
    /// once per procedure.
    Result {
        /// The procedure.
        plan_id: String,
        /// Hash of the procedure the auditor read.
        plan_hash: String,
        /// What the auditor did.
        outcome: AuditOutcome,
        /// Why it did not review: present exactly when `outcome` is
        /// `not_reviewed`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<NotReviewedReason>,
        /// The marks. May be empty; none twice, at most
        /// [`MAX_AUDIT_MARKS`].
        marks: Vec<AuditMark>,
        /// `sha256:<hex>` of the request sent to the model, if any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        request_sha256: Option<String>,
        /// `sha256:<hex>` of the model's answer, if any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        answer_sha256: Option<String>,
    },
}

impl AuditRequest {
    /// For `result`: the procedure, the hash and the result as the
    /// executor stores it. `None` for the other requests.
    pub fn into_result(self) -> Option<(String, String, AuditResult)> {
        match self {
            AuditRequest::Result {
                plan_id,
                plan_hash,
                outcome,
                reason,
                marks,
                request_sha256,
                answer_sha256,
            } => Some((
                plan_id,
                plan_hash,
                AuditResult {
                    outcome,
                    reason,
                    marks,
                    request_sha256,
                    answer_sha256,
                },
            )),
            AuditRequest::Pending {} | AuditRequest::Fetch { .. } => None,
        }
    }
}

/// Requests on `admin.sock` (from members of `pezate-admin`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "op",
    content = "args",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum AdminRequest {
    /// List procedures, optionally in one state.
    List {
        /// Only this state.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        state: Option<State>,
    },
    /// Show one stored procedure with its hashes.
    Show {
        /// The procedure.
        plan_id: String,
    },
    /// Show the stage-2 record and the steps it covers.
    ShowSecond {
        /// The procedure.
        plan_id: String,
    },
    /// Approve. Both hashes must equal what `show` returned, and the
    /// signature must verify over the approval record.
    Approve {
        /// The procedure.
        plan_id: String,
        /// Hash of the stored procedure.
        plan_hash: String,
        /// Hash of the dependency resolution shown; absent when the
        /// procedure has no upgrades.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        txn_hash: Option<String>,
        /// Armoured sshsig over the approval record.
        signature: String,
    },
    /// Reject.
    Reject {
        /// The procedure.
        plan_id: String,
        /// Why, for the audit log.
        reason: String,
    },
    /// Second-stage approval of the marked steps (`approve --dangerous`).
    /// Needed before any marked step runs; never batched.
    ApproveDangerous {
        /// The procedure.
        plan_id: String,
        /// Hash of the stored procedure.
        plan_hash: String,
        /// Armoured sshsig over the second-stage approval record, which
        /// lists every marked step confirmed.
        signature: String,
    },
    /// Issue the record to sign for a manual rollback of an applied
    /// procedure (`pezate rollback`), or hand out again the one issued less
    /// than ten minutes ago while it is the same. Answered with the
    /// procedure, its state and snapshot, and the record.
    ShowRollback {
        /// The procedure.
        plan_id: String,
    },
    /// Roll back an applied procedure to the snapshot the executor took
    /// before it. A human signature is required: rolling back undoes a
    /// security update. The signature (sshsig namespace
    /// `pezate-rollback/1`) is over the rollback record the last
    /// `show_rollback` issued for this procedure, which the executor keeps;
    /// the record itself is not sent back.
    Rollback {
        /// The procedure.
        plan_id: String,
        /// Cancel a rollback waiting for reboot. Not supported in v1: always
        /// refused with `rollback_cancel_not_supported`.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        cancel: bool,
        /// Armoured sshsig over the rollback record.
        signature: String,
    },
    /// Issue the record to sign for keeping a stuck procedure as it is
    /// (`pezate keep`), or hand out again the one issued less than ten
    /// minutes ago while it is the same. Only for a procedure
    /// `needs_attention` for a reason a signed action of its own clears
    /// (class B). Answered with the procedure, its state and reason, and
    /// the record, which binds `person_reason`.
    ShowKeep {
        /// The procedure.
        plan_id: String,
        /// Why the person keeps it: `fixed_by_hand` or `accepted_as_is`.
        person_reason: String,
    },
    /// Keep a stuck procedure as it is: it becomes `done`, kept by a
    /// person, and nothing on the machine changes. The signature (sshsig
    /// namespace `pezate-keep/1`) is over the keep record the last
    /// `show_keep` issued for this procedure, which the executor keeps;
    /// the record itself is not sent back. With `second_signer = "other"`
    /// two such requests are needed, signed by different keys.
    Keep {
        /// The procedure.
        plan_id: String,
        /// Armoured sshsig over the keep record.
        signature: String,
    },
    /// Hand out a stored hand-off (stage 2): the procedure's bytes and
    /// scripts as the executor stored them, with what it measured
    /// ([`HandOffFetched`]). Changes nothing but the count of fetches.
    HandOff {
        /// The procedure.
        plan_id: String,
    },
    /// Start `pezate-fetch.service`, then `pezate-scan.service`, once
    /// now ([`check`]): at most once in [`check::CHECK_INTERVAL_SECS`]
    /// for everyone, refused while either unit's timer is not enabled.
    /// The executor does not wait for the runs. Answered with
    /// [`CheckStarted`]. Also while paused: it changes nothing on the
    /// machine.
    Check {},
    /// Stop starting new work.
    Pause {},
    /// Resume.
    Resume {},
    /// The executor's own state: paused or not, the head (last `seq` and
    /// hash) of its audit log, so a person can copy it elsewhere, and every
    /// procedure as `list` gives them ([`ExecStatus`]). Read only.
    Status {},
}

pub use pezate_rollback_core::state::State;

/// A request envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope<R> {
    /// Must be [`VERSION`].
    pub v: u32,
    /// The request.
    #[serde(flatten)]
    pub req: R,
}

pub use pezate_rollback_core::boot::NEXT_UPDATE_PINS;
/// The check of [`PlanStatus::left_behind`] and
/// [`PlanStatus::left_behind_unread`] together, and its bound.
pub use pezate_rollback_core::result::{left_behind_shape, LEFT_BEHIND_REASONS, MAX_LEFT_BEHIND};
/// The [`ErrorBody::detail`] of every other refusal by the executor.
pub const REFUSED_DETAIL: &str = "refused by the executor";

/// The executor's code for every request about a procedure that a newer
/// one replaced while it waited for approval (`superseded`).
pub const PLAN_SUPERSEDED: &str = "plan_superseded";

/// The [`ErrorBody::detail`] of a refusal with [`PLAN_SUPERSEDED`]:
/// `{plan}` is replaced by the id of the newer procedure
/// ([`plan_superseded_detail`]).
pub const PLAN_SUPERSEDED_DETAIL: &str = "This procedure was replaced by {plan} before it was approved; nothing was applied. Review the new one with pezate show {plan}.";

/// [`PLAN_SUPERSEDED_DETAIL`] naming the newer procedure `new_id`, when
/// it is a plan id (`pezate_plan_model::is_plan_id`: lowercase letters,
/// digits and `-` after `pp-`, so nothing in it needs escaping); `None`
/// otherwise, and the caller answers with [`REFUSED_DETAIL`].
pub fn plan_superseded_detail(new_id: &str) -> Option<String> {
    pezate_plan_model::is_plan_id(new_id).then(|| PLAN_SUPERSEDED_DETAIL.replace("{plan}", new_id))
}

/// The code of the one fixed line the executor sends on a connection it
/// will not serve because one of its connection limits is full (the
/// socket's, or this peer uid's on that socket), before closing it. The
/// request was not read. Not the same as `busy`, which says that a read
/// request waited too long for a procedure that is running.
pub const EXECUTOR_BUSY: &str = "executor_busy";

/// The [`ErrorBody::detail`] with [`EXECUTOR_BUSY`].
pub const EXECUTOR_BUSY_DETAIL: &str = "too many connections; try again later";

/// An error answer. `code` is stable; `detail` is made by the executor
/// itself and never echoes the request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorBody {
    /// Stable code.
    pub code: String,
    /// Human-readable detail.
    pub detail: String,
    /// With the code [`TARGET_NOT_AVAILABLE`] at `show`, `show_second`
    /// and the approvals: the package steps whose target version the
    /// host does not offer. Absent with every other code, when the
    /// executor could not tell which, and in an answer from an older
    /// executor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_offered: Option<NotOffered>,
}

/// The executor's code for a procedure with a package step whose target
/// version the host's package manager does not offer.
pub const TARGET_NOT_AVAILABLE: &str = "target_not_available";

/// Most entries of [`NotOffered::packages`].
pub const MAX_NOT_OFFERED: usize = 5;

/// The package steps of one procedure whose target version the host's
/// package manager does not offer ([`ErrorBody::not_offered`]). Every
/// name and version is the stored procedure's own (its package step's
/// `name` and `to`), never text from the package manager; each is of
/// [`is_package_token`]. Clients still escape them before display and
/// show at most [`MAX_NOT_OFFERED`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotOffered {
    /// The first of them in the procedure's order, at most
    /// [`MAX_NOT_OFFERED`].
    pub packages: Vec<NotOfferedPackage>,
    /// How many more there are that `packages` does not hold.
    pub more: u32,
}

/// One entry of [`NotOffered::packages`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotOfferedPackage {
    /// The index of the package step in the procedure's steps.
    pub step: u32,
    /// The step's package name.
    pub name: String,
    /// The version the step updates to.
    pub version: String,
}

/// Why a message was refused before it reached the executor's logic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Over [`MAX_MESSAGE`].
    TooLarge,
    /// Not exactly one line ending in a newline.
    BadFraming,
    /// Nested deeper than [`MAX_DEPTH`].
    TooDeep,
    /// Not valid for the schema.
    BadRequest,
    /// Unsupported version.
    BadVersion,
    /// A field is too long or has characters it may not have.
    BadField,
}

impl Error {
    /// Stable code for the error answer.
    pub fn code(self) -> &'static str {
        match self {
            Error::TooLarge => "too_large",
            Error::BadFraming => "bad_framing",
            Error::TooDeep => "too_deep",
            Error::BadRequest => "bad_request",
            Error::BadVersion => "bad_version",
            Error::BadField => "bad_field",
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for Error {}

fn check_depth(input: &[u8]) -> Result<(), Error> {
    let (mut depth, mut in_string, mut escaped) = (0usize, false, false);
    for &b in input {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > MAX_DEPTH {
                    return Err(Error::TooDeep);
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    Ok(())
}

/// Reject duplicate keys anywhere: `serde_json` would keep the last one,
/// and two readers could then disagree.
fn check_no_duplicates(input: &[u8]) -> Result<(), Error> {
    struct Dedup;
    impl<'de> serde::de::Visitor<'de> for Dedup {
        type Value = ();
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("JSON")
        }
        fn visit_bool<E>(self, _: bool) -> Result<(), E> {
            Ok(())
        }
        fn visit_i64<E>(self, _: i64) -> Result<(), E> {
            Ok(())
        }
        fn visit_u64<E>(self, _: u64) -> Result<(), E> {
            Ok(())
        }
        fn visit_f64<E>(self, _: f64) -> Result<(), E> {
            Ok(())
        }
        fn visit_str<E>(self, _: &str) -> Result<(), E> {
            Ok(())
        }
        fn visit_unit<E>(self) -> Result<(), E> {
            Ok(())
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut a: A) -> Result<(), A::Error> {
            while a.next_element_seed(DedupSeed)?.is_some() {}
            Ok(())
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(self, mut a: A) -> Result<(), A::Error> {
            let mut seen = std::collections::BTreeSet::new();
            while let Some(k) = a.next_key::<String>()? {
                if !seen.insert(k) {
                    return Err(serde::de::Error::custom("duplicate key"));
                }
                a.next_value_seed(DedupSeed)?;
            }
            Ok(())
        }
    }
    struct DedupSeed;
    impl<'de> serde::de::DeserializeSeed<'de> for DedupSeed {
        type Value = ();
        fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
            d.deserialize_any(Dedup)
        }
    }
    let mut de = serde_json::Deserializer::from_slice(input);
    serde::de::DeserializeSeed::deserialize(DedupSeed, &mut de).map_err(|_| Error::BadRequest)?;
    de.end().map_err(|_| Error::BadRequest)
}

/// Free text such as a reason: bounded, and no character that the
/// terminal renderer would have to hide (controls, bidi, invisible).
fn text_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_FIELD && !s.chars().any(pezate_render::is_unsafe)
}

fn signature_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 16 * 1024 && s.is_ascii()
}

/// One field and the rule it must follow.
#[derive(Debug, Clone, Copy)]
pub enum Field<'a> {
    /// A plan id, same rule as the procedure format.
    PlanId(&'a str),
    /// `sha256:<hex>`, same rule as the procedure format.
    Sha256(&'a str),
    /// Optional `sha256:<hex>`.
    OptSha256(Option<&'a str>),
    /// Free text, rendered with `pezate_render::line` before display.
    Text(&'a str),
    /// An armoured signature; checked fully by `pezate-approval`.
    Signature(&'a str),
}

fn check_fields<R: Fields>(req: &R) -> Result<(), Error> {
    let ok = req.fields().into_iter().all(|f| match f {
        Field::PlanId(s) => pezate_plan_model::is_plan_id(s),
        Field::Sha256(s) => pezate_plan_model::is_sha256(s),
        Field::OptSha256(s) => s.is_none_or(pezate_plan_model::is_sha256),
        Field::Text(s) => text_ok(s),
        Field::Signature(s) => signature_ok(s),
    });
    if ok {
        Ok(())
    } else {
        Err(Error::BadField)
    }
}

/// The string fields of a request and their rules. The procedure carried
/// by `submit` is checked by `pezate_plan_model::parse` instead.
pub trait Fields {
    /// The fields.
    fn fields(&self) -> Vec<Field<'_>>;
    /// Largest message for the socket this request type belongs to.
    fn max_message() -> usize;
    /// Checks beyond string fields.
    fn check_extra(&self) -> Result<(), Error> {
        Ok(())
    }
}

impl Fields for PlanRequest {
    fn fields(&self) -> Vec<Field<'_>> {
        match self {
            PlanRequest::Submit {
                planner_audit_head,
                config_sha256,
                planner_audit_genesis,
                ..
            } => vec![
                Field::Sha256(planner_audit_head),
                Field::OptSha256(config_sha256.as_deref()),
                Field::OptSha256(planner_audit_genesis.as_deref()),
            ],
            PlanRequest::Status { plan_id } => vec![Field::PlanId(plan_id)],
        }
    }
    fn max_message() -> usize {
        MAX_PLAN_MESSAGE
    }
    /// The scripts' counts, sizes and characters. Whether they match the
    /// procedure is the executor's check ([`verify_scripts`]).
    fn check_extra(&self) -> Result<(), Error> {
        match self {
            PlanRequest::Submit { scripts, .. } => {
                scripts::check_bounds(scripts).map_err(scripts::bounds_error)
            }
            PlanRequest::Status { .. } => Ok(()),
        }
    }
}

impl Fields for AuditRequest {
    fn fields(&self) -> Vec<Field<'_>> {
        match self {
            AuditRequest::Pending {} => vec![],
            AuditRequest::Fetch { plan_id } => vec![Field::PlanId(plan_id)],
            AuditRequest::Result {
                plan_id,
                plan_hash,
                request_sha256,
                answer_sha256,
                ..
            } => vec![
                Field::PlanId(plan_id),
                Field::Sha256(plan_hash),
                Field::OptSha256(request_sha256.as_deref()),
                Field::OptSha256(answer_sha256.as_deref()),
            ],
        }
    }
    fn max_message() -> usize {
        MAX_MESSAGE
    }
    /// At most [`MAX_AUDIT_MARKS`] marks, none twice. Whether the steps,
    /// lines and outcome fit the procedure is the executor's check.
    fn check_extra(&self) -> Result<(), Error> {
        match self {
            AuditRequest::Result { marks, .. } if !audit::marks_ok(marks) => Err(Error::BadField),
            _ => Ok(()),
        }
    }
}

/// The longest `person_reason` read; the executor checks it against its
/// fixed list.
const MAX_PERSON_REASON: usize = 32;

impl Fields for AdminRequest {
    fn fields(&self) -> Vec<Field<'_>> {
        use Field::*;
        match self {
            AdminRequest::List { .. }
            | AdminRequest::Check {}
            | AdminRequest::Pause {}
            | AdminRequest::Resume {}
            | AdminRequest::Status {} => vec![],
            AdminRequest::Show { plan_id }
            | AdminRequest::HandOff { plan_id }
            | AdminRequest::ShowSecond { plan_id }
            | AdminRequest::ShowRollback { plan_id } => {
                vec![PlanId(plan_id)]
            }
            AdminRequest::Rollback {
                plan_id, signature, ..
            }
            | AdminRequest::Keep { plan_id, signature } => {
                vec![PlanId(plan_id), Signature(signature)]
            }
            AdminRequest::ShowKeep { plan_id, .. } => vec![PlanId(plan_id)],
            AdminRequest::Approve {
                plan_id,
                plan_hash,
                txn_hash,
                signature,
            } => vec![
                PlanId(plan_id),
                Sha256(plan_hash),
                OptSha256(txn_hash.as_deref()),
                Signature(signature),
            ],
            AdminRequest::ApproveDangerous {
                plan_id,
                plan_hash,
                signature,
            } => vec![PlanId(plan_id), Sha256(plan_hash), Signature(signature)],
            AdminRequest::Reject { plan_id, reason } => vec![PlanId(plan_id), Text(reason)],
        }
    }
    fn max_message() -> usize {
        MAX_MESSAGE
    }
    /// `show_keep`'s `person_reason` is a short code (lowercase ASCII and
    /// `_`); whether it is one of the fixed reasons is the executor's
    /// check.
    fn check_extra(&self) -> Result<(), Error> {
        match self {
            AdminRequest::ShowKeep { person_reason, .. }
                if person_reason.is_empty()
                    || person_reason.len() > MAX_PERSON_REASON
                    || !person_reason
                        .bytes()
                        .all(|c| c.is_ascii_lowercase() || c == b'_') =>
            {
                Err(Error::BadField)
            }
            _ => Ok(()),
        }
    }
}

/// Parse one request line (the bytes read from the socket, newline
/// included).
pub fn parse_request<R>(line: &[u8]) -> Result<R, Error>
where
    R: for<'de> Deserialize<'de> + Fields,
{
    if line.len() > R::max_message() {
        return Err(Error::TooLarge);
    }
    let body = line.strip_suffix(b"\n").ok_or(Error::BadFraming)?;
    if body.contains(&b'\n') || body.contains(&b'\r') {
        return Err(Error::BadFraming);
    }
    check_depth(body)?;
    check_no_duplicates(body)?;
    let env: Envelope<R> = serde_json::from_slice(body).map_err(|_| Error::BadRequest)?;
    if env.v != VERSION {
        return Err(Error::BadVersion);
    }
    check_fields(&env.req)?;
    env.req.check_extra()?;
    Ok(env.req)
}

/// Encode a request as one line.
pub fn encode_request<R: Serialize + Fields>(req: &R) -> Result<Vec<u8>, Error> {
    let env = Envelope { v: VERSION, req };
    let mut out = serde_json::to_vec(&env).map_err(|_| Error::BadRequest)?;
    out.push(b'\n');
    if out.len() > R::max_message() {
        return Err(Error::TooLarge);
    }
    Ok(out)
}

/// The result of a request that returns nothing but success. Use this, not
/// `()`, which would encode as `null` and read back as no result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Empty {}

/// A response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Response<T> {
    /// Must be [`VERSION`].
    pub v: u32,
    /// Success or failure.
    pub ok: bool,
    /// Present when `ok`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<T>,
    /// Present when not `ok`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorBody>,
}

/// Encode a success response as one line.
pub fn encode_ok<T: Serialize>(result: T) -> Result<Vec<u8>, Error> {
    line(&Response {
        v: VERSION,
        ok: true,
        result: Some(result),
        error: None,
    })
}

/// Encode an error response as one line. `detail` must be text the executor
/// made itself.
pub fn encode_err(code: &str, detail: &str) -> Result<Vec<u8>, Error> {
    line(&Response::<()> {
        v: VERSION,
        ok: false,
        result: None,
        error: Some(ErrorBody {
            code: code.to_string(),
            detail: detail.to_string(),
            not_offered: None,
        }),
    })
}

/// [`encode_err`] for a refusal with [`TARGET_NOT_AVAILABLE`] that names
/// the package steps concerned. `not_offered` must come from the stored
/// procedure ([`NotOffered`]); at most [`MAX_NOT_OFFERED`] entries are
/// sent, and the others are added to its `more`.
pub fn encode_err_not_offered(detail: &str, not_offered: &NotOffered) -> Result<Vec<u8>, Error> {
    let mut n = not_offered.clone();
    let extra = n.packages.len().saturating_sub(MAX_NOT_OFFERED);
    n.packages.truncate(MAX_NOT_OFFERED);
    n.more = n
        .more
        .saturating_add(u32::try_from(extra).unwrap_or(u32::MAX));
    line(&Response::<()> {
        v: VERSION,
        ok: false,
        result: None,
        error: Some(ErrorBody {
            code: TARGET_NOT_AVAILABLE.to_string(),
            detail: detail.to_string(),
            not_offered: Some(n),
        }),
    })
}

fn line<T: Serialize>(r: &Response<T>) -> Result<Vec<u8>, Error> {
    let mut out = serde_json::to_vec(r).map_err(|_| Error::BadRequest)?;
    out.push(b'\n');
    if out.len() > MAX_RESPONSE {
        return Err(Error::TooLarge);
    }
    Ok(out)
}

/// Parse a response line strictly (used by the CLI and the planner).
pub fn parse_response<T>(line: &[u8]) -> Result<Response<T>, Error>
where
    T: for<'de> Deserialize<'de>,
{
    if line.len() > MAX_RESPONSE {
        return Err(Error::TooLarge);
    }
    let body = line.strip_suffix(b"\n").ok_or(Error::BadFraming)?;
    check_depth(body)?;
    check_no_duplicates(body)?;
    let r: Response<T> = serde_json::from_slice(body).map_err(|_| Error::BadRequest)?;
    if r.v != VERSION || r.ok != r.result.is_some() || r.ok == r.error.is_some() {
        return Err(Error::BadRequest);
    }
    Ok(r)
}

#[cfg(test)]
mod tests;

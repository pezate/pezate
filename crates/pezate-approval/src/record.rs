// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Approval records: the bytes a human signs.
//!
//! The executor builds the record and hands it to the CLI; the CLI rebuilds
//! every field from the procedure it was shown and refuses to sign if any
//! differ. Records are canonical JSON, parsed with the same strict rules as
//! procedures.
//!
//! - Stage 1 approves the whole procedure and lists the steps that need a
//!   second stage (index and step hash). It also names what the auditor
//!   did with the procedure (`audit_outcome`, and `audit_reason` when it
//!   did not review it): a procedure the auditor did not review always
//!   needs the second stage, even when no step is marked.
//! - Stage 2 confirms those steps one by one; it names the stage-1 record by
//!   hash and must list exactly the marked steps.
//! - Both name the host's restore backend (`restore_backend`: `snapper`,
//!   `none` or `diff-backup`) as the executor had it configured when it
//!   issued the record. The executor writes it from its own
//!   configuration; neither the procedure, the AI nor the person
//!   approving chooses it. A record without it (an older shape) is
//!   refused.
//! - A stage-1 record of the `diff-backup` backend also names what the
//!   executor measured of the copy and what the person was shown
//!   ([`DiffCover`], `diff_backup`): the scope (`partial`), the SHA-256
//!   of the fixed sentence shown before approval, and how many packages
//!   and conffiles the copy holds. It is present exactly for that
//!   backend: a record of another backend with it, or of that backend
//!   without it, is refused (`bad_record` at the parse,
//!   `bad_restore_terms` when built). The root helper that makes the
//!   copy requires both the backend and the sentence's digest.
//! - A record may bind a trial record (`pezate-trial/1`, see
//!   [`pezate_plan_model::trial`]): stage 1 names the sha256 of the trial
//!   file's raw bytes (`trial_sha256`), and the step reference of each
//!   script step (Level-B) names [`pezate_plan_model::trial::trial_step_hash`]
//!   of that step's item (`trial_step_hash`), in stage 1's list and so in
//!   stage 2. A procedure without script steps has no trial record, and
//!   neither field is present. A procedure with a script step always needs
//!   one: building or checking its record without a trial record is
//!   refused with `trial_missing`, whatever the schema.
//!
//! The schema is [`SCHEMA`] (`pezate-approval/2`). Records of the older
//! schema [`SCHEMA_V1`] (`pezate-approval/1`, signed before trial records
//! existed) still parse and check, unchanged, for procedures without
//! script steps; for a procedure with a script step they are refused with
//! `trial_missing`. A stage-2 record always has the schema of its stage-1
//! record. The sshsig namespace stays [`crate::NAMESPACE`] for both: the
//! schema inside the signed bytes tells them apart.
//!
//! Every verifier must read records through [`parse_stage1`] and
//! [`parse_stage2`] (never with serde directly), so that the schema and
//! trial-field rules apply, and must check a stage-1 record with
//! [`check_stage1`] or [`check_stage1_with_trial`] before it trusts the
//! stage-2 record that names it.
//!
//! This crate checks only that the trial record is the one signed for: the
//! raw bytes against `trial_sha256`, then the parse and the procedure
//! ([`parse_trial`]), then each step's item against its `trial_step_hash`.
//! The runner checks in that same order. Checking `written`, `before`,
//! `rw_dirs` and `opened` against the host, before and after the script
//! runs, is the runner's job, not this crate's.

use pezate_plan_model::trial::{self, Trial};
use pezate_plan_model::{self as plan, Procedure};
use serde::{Deserialize, Serialize};

/// The schema name of new records. It differs from the sshsig namespace
/// ([`crate::NAMESPACE`]), which did not change with it.
pub const SCHEMA: &str = "pezate-approval/2";
/// The schema of records made before trial records were bound; still
/// accepted for procedures without script steps.
pub const SCHEMA_V1: &str = "pezate-approval/1";
/// Largest record accepted.
pub const MAX_RECORD: usize = 64 * 1024;

/// The restore backend a record names (`snapshot.backend` of the host's
/// configuration when the record was issued).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RestoreBackend {
    /// A snapper snapshot is taken before the steps run.
    Snapper,
    /// No restore point is taken: the changes cannot be rolled back by
    /// pezate.
    None,
    /// The previous packages and their conffiles are copied by a root
    /// helper before the change; a rollback installs them again. Only
    /// part of the system is put back ([`DiffCover`]).
    #[serde(rename = "diff-backup")]
    DiffBackup,
}

impl RestoreBackend {
    /// The record's spelling: `snapper`, `none` or `diff-backup`.
    pub fn as_str(self) -> &'static str {
        match self {
            RestoreBackend::Snapper => "snapper",
            RestoreBackend::None => "none",
            RestoreBackend::DiffBackup => "diff-backup",
        }
    }
}

/// The only scope a [`DiffCover`] names: the copy puts back part of the
/// system, never all of it.
pub const DIFF_SCOPE_PARTIAL: &str = "partial";

/// What a `diff-backup` stage-1 record says of the copy: what the
/// executor measured and showed before the approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiffCover {
    /// Always [`DIFF_SCOPE_PARTIAL`].
    pub scope: String,
    /// `sha256:<hex>` of the fixed sentence shown before approval.
    pub notice_sha256: String,
    /// Packages whose previous `.deb` is copied.
    pub packages: u32,
    /// Conffiles of those packages that are copied.
    pub conffiles: u32,
    /// A snapshot method was available on the host when this was shown
    /// (the administrator chose the diff backup anyway): the sentence
    /// approved, and so `notice_sha256`, includes the fixed risk
    /// sentence for it. Not serialized when false.
    #[serde(default, skip_serializing_if = "is_false")]
    pub snapshot_available: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Whether `diff` fits `backend`: present exactly for
/// [`RestoreBackend::DiffBackup`], with the partial scope and a digest.
fn restore_terms_ok(backend: RestoreBackend, diff: Option<&DiffCover>) -> bool {
    match (backend, diff) {
        (RestoreBackend::DiffBackup, Some(d)) => {
            d.scope == DIFF_SCOPE_PARTIAL && plan::is_sha256(&d.notice_sha256)
        }
        (RestoreBackend::DiffBackup, None) => false,
        (_, d) => d.is_none(),
    }
}

/// A step named by position and content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepRef {
    /// Index in `steps`.
    pub index: u32,
    /// [`pezate_plan_model::step_hash`] of that step.
    pub step_hash: String,
    /// [`pezate_plan_model::trial::trial_step_hash`] of that step's item
    /// in the bound trial record: present exactly for a script step (Level-B)
    /// of a record that binds a trial record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trial_step_hash: Option<String>,
}

/// Stage-1 approval of a whole procedure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stage1 {
    /// [`SCHEMA`], or [`SCHEMA_V1`] for an older record.
    pub schema: String,
    /// Must be 1.
    pub stage: u8,
    /// Random id chosen by the executor; each id is accepted once.
    pub approval_id: String,
    /// The host this approval is for.
    pub host_id: String,
    /// The procedure.
    pub plan_id: String,
    /// Hash of the canonical procedure.
    pub plan_hash: String,
    /// The inventory the procedure was made against.
    pub inventory_hash: String,
    /// Hash of the dependency resolution shown, when there are package steps.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub txn_hash: Option<String>,
    /// The procedure's `expires_at`; the approval is void after it.
    pub not_after: String,
    /// Steps that need stage 2, in index order. Empty when none do.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub second_stage: Vec<StepRef>,
    /// What the auditor did with the procedure, as the executor stored it:
    /// `reviewed`, `no_level_b_steps` or [`NOT_REVIEWED`].
    pub audit_outcome: String,
    /// Why the auditor did not review it, a code; present exactly when
    /// `audit_outcome` is [`NOT_REVIEWED`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_reason: Option<String>,
    /// The host's restore backend when the record was issued. Always
    /// present.
    pub restore_backend: RestoreBackend,
    /// What the copy holds and the sentence shown: present exactly when
    /// `restore_backend` is `diff-backup`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_backup: Option<DiffCover>,
    /// sha256 of the raw bytes of the bound trial record file. Absent when
    /// no trial record is bound (always for a procedure without script
    /// steps, and in a [`SCHEMA_V1`] record).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trial_sha256: Option<String>,
}

/// The `audit_outcome` of a procedure the auditor did not review.
pub const NOT_REVIEWED: &str = "not_reviewed";

impl Stage1 {
    /// Whether stage 2 is needed: some step is marked, or the auditor did
    /// not review the procedure.
    pub fn needs_second_stage(&self) -> bool {
        !self.second_stage.is_empty() || self.audit_outcome == NOT_REVIEWED
    }
}

/// What the auditor did with a procedure, as a stage-1 record names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditSeen<'a> {
    /// The outcome's code.
    pub outcome: &'a str,
    /// The reason's code, when the outcome is [`NOT_REVIEWED`].
    pub reason: Option<&'a str>,
}

/// Stage-2 confirmation of the marked steps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stage2 {
    /// The stage-1 record's schema.
    pub schema: String,
    /// Must be 2.
    pub stage: u8,
    /// Same id as the stage-1 record.
    pub approval_id: String,
    /// The procedure.
    pub plan_id: String,
    /// Hash of the canonical stage-1 record bytes.
    pub stage1_hash: String,
    /// Every step confirmed, in index order.
    pub steps: Vec<StepRef>,
    /// The stage-1 record's restore backend. Always present.
    pub restore_backend: RestoreBackend,
}

/// Why a record was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordError {
    /// Stable code.
    pub code: &'static str,
}

fn err(code: &'static str) -> RecordError {
    RecordError { code }
}

impl std::fmt::Display for RecordError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code)
    }
}

impl std::error::Error for RecordError {}

fn is_approval_id(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// Step references for the given indices of `proc`, binding no trial
/// record.
pub fn step_refs(proc: &Procedure, indices: &[usize]) -> Result<Vec<StepRef>, RecordError> {
    step_refs_with_trial(proc, indices, None)
}

/// Step references for the given indices of `proc`. With a trial record
/// (already checked against `proc` with
/// [`pezate_plan_model::trial::check_procedure`]), each script step names
/// the hash of its item; every script step must then be among `indices`
/// (`trial_step_not_marked`).
pub fn step_refs_with_trial(
    proc: &Procedure,
    indices: &[usize],
    trial: Option<&Trial>,
) -> Result<Vec<StepRef>, RecordError> {
    let mut out = Vec::with_capacity(indices.len());
    for &i in indices {
        let step = proc.steps.get(i).ok_or(err("bad_step_index"))?;
        let trial_step_hash = match (trial, step) {
            (Some(t), plan::Step::LevelB(_)) => {
                let item = t.step(i).ok_or(err("trial_mismatch"))?;
                Some(trial::trial_step_hash(item).map_err(|_| err("serialize"))?)
            }
            _ => None,
        };
        out.push(StepRef {
            index: u32::try_from(i).map_err(|_| err("bad_step_index"))?,
            step_hash: plan::step_hash(step).map_err(|_| err("serialize"))?,
            trial_step_hash,
        });
    }
    if let Some(t) = trial {
        if t.steps
            .iter()
            .any(|s| !indices.contains(&(s.index as usize)))
        {
            return Err(err("trial_step_not_marked"));
        }
    }
    Ok(out)
}

/// Refuse with `trial_missing` a stage-1 record of a procedure with a
/// script step (Level-B) that binds no trial record, whatever its schema.
pub fn check_trial_bound(first: &Stage1, proc: &Procedure) -> Result<(), RecordError> {
    if trial::needs_trial(proc) && first.trial_sha256.is_none() {
        return Err(err("trial_missing"));
    }
    Ok(())
}

/// Parse the raw bytes of a trial record and check that it is for `proc`.
/// Every failure is `trial_missing`, the code the runner gives for a trial
/// record that is absent, unreadable or not this procedure's.
pub fn parse_trial(raw: &[u8], proc: &Procedure) -> Result<Trial, RecordError> {
    let t = trial::parse(raw).map_err(|_| err("trial_missing"))?;
    trial::check_procedure(&t, proc).map_err(|_| err("trial_missing"))?;
    Ok(t)
}

/// A code: `[a-z][a-z0-9_]*`, at most 64 bytes.
fn is_code(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// The outcome is a code, and a reason (a code) is given exactly when the
/// outcome is [`NOT_REVIEWED`].
/// The auditor's outcomes a record may name, a closed list. A word of an
/// older version (`no_script_steps`, now `no_level_b_steps`) is not in it:
/// a record that carries one is refused, never read as the new word.
pub const AUDIT_OUTCOMES: &[&str] = &["reviewed", "no_level_b_steps", NOT_REVIEWED];

fn audit_ok(outcome: &str, reason: Option<&str>) -> bool {
    AUDIT_OUTCOMES.contains(&outcome)
        && reason.is_none_or(is_code)
        && (outcome == NOT_REVIEWED) == reason.is_some()
}

/// Build the stage-1 record for `proc`, binding no trial record. `marked`
/// are the indices of steps that need stage 2, as computed by the caller
/// from the procedure itself; `audit` is what the auditor did with it;
/// `restore_backend` is the host's configured backend. A procedure with a
/// script step needs a trial record: refused with `trial_missing`
/// ([`stage1_with_trial`]).
pub fn stage1(
    proc: &Procedure,
    approval_id: &str,
    txn_hash: Option<&str>,
    marked: &[usize],
    audit: AuditSeen<'_>,
    restore_backend: RestoreBackend,
) -> Result<Stage1, RecordError> {
    stage1_with_trial(
        proc,
        approval_id,
        txn_hash,
        marked,
        audit,
        restore_backend,
        None,
    )
}

/// [`stage1`], binding the trial record whose raw bytes are `trial_raw`
/// when given: it must parse and be for `proc` ([`parse_trial`]), which
/// needs `proc` to have a script step, and every script step must be
/// marked. Without one, `proc` must have no script step
/// (`trial_missing`). The backend may not be `diff-backup`
/// ([`stage1_restore`] for that one).
pub fn stage1_with_trial(
    proc: &Procedure,
    approval_id: &str,
    txn_hash: Option<&str>,
    marked: &[usize],
    audit: AuditSeen<'_>,
    restore_backend: RestoreBackend,
    trial_raw: Option<&[u8]>,
) -> Result<Stage1, RecordError> {
    stage1_restore(
        proc,
        approval_id,
        txn_hash,
        marked,
        audit,
        restore_backend,
        None,
        trial_raw,
    )
}

/// [`stage1_with_trial`], with the copy's terms `diff`: given exactly
/// for the `diff-backup` backend ([`DiffCover`]), else
/// `bad_restore_terms`.
#[allow(clippy::too_many_arguments)]
pub fn stage1_restore(
    proc: &Procedure,
    approval_id: &str,
    txn_hash: Option<&str>,
    marked: &[usize],
    audit: AuditSeen<'_>,
    restore_backend: RestoreBackend,
    diff: Option<&DiffCover>,
    trial_raw: Option<&[u8]>,
) -> Result<Stage1, RecordError> {
    if !restore_terms_ok(restore_backend, diff) {
        return Err(err("bad_restore_terms"));
    }
    if !is_approval_id(approval_id) {
        return Err(err("bad_approval_id"));
    }
    if !audit_ok(audit.outcome, audit.reason) {
        return Err(err("bad_audit_outcome"));
    }
    let mut marked = marked.to_vec();
    marked.sort_unstable();
    marked.dedup();
    if trial_raw.is_none() && trial::needs_trial(proc) {
        return Err(err("trial_missing"));
    }
    let trial = trial_raw.map(|raw| parse_trial(raw, proc)).transpose()?;
    Ok(Stage1 {
        schema: SCHEMA.to_string(),
        stage: 1,
        approval_id: approval_id.to_string(),
        host_id: proc.host_id.clone(),
        plan_id: proc.plan_id.clone(),
        plan_hash: plan::hash(proc).map_err(|_| err("serialize"))?,
        inventory_hash: proc.inventory_hash.clone(),
        txn_hash: txn_hash.map(str::to_string),
        not_after: proc.expires_at.clone(),
        second_stage: step_refs_with_trial(proc, &marked, trial.as_ref())?,
        audit_outcome: audit.outcome.to_string(),
        audit_reason: audit.reason.map(str::to_string),
        restore_backend,
        diff_backup: diff.cloned(),
        trial_sha256: trial_raw.map(trial::trial_sha256),
    })
}

/// Build the stage-2 record that confirms every step stage 1 listed.
pub fn stage2(first: &Stage1) -> Result<Stage2, RecordError> {
    Ok(Stage2 {
        schema: first.schema.clone(),
        stage: 2,
        approval_id: first.approval_id.clone(),
        plan_id: first.plan_id.clone(),
        stage1_hash: plan::hash_bytes(&to_bytes(first)?),
        steps: first.second_stage.clone(),
        restore_backend: first.restore_backend,
    })
}

/// Canonical bytes of a record: what is signed.
pub fn to_bytes<T: Serialize>(record: &T) -> Result<Vec<u8>, RecordError> {
    plan::canonical_of(record).map_err(|_| err("serialize"))
}

/// The trial fields fit the schema: none in a [`SCHEMA_V1`] record; in a
/// [`SCHEMA`] record, `sha256:<hex>` values. In stage 1 (`stage1`), step
/// hashes only when `trial_sha256` is present.
fn trial_fields_ok(schema: &str, stage1: Option<Option<&str>>, steps: &[StepRef]) -> bool {
    let none = steps.iter().all(|s| s.trial_step_hash.is_none());
    let hashes = steps
        .iter()
        .all(|s| s.trial_step_hash.as_deref().is_none_or(plan::is_sha256));
    match (schema, stage1) {
        (SCHEMA_V1, Some(bound)) => bound.is_none() && none,
        (SCHEMA_V1, None) => none,
        (SCHEMA, Some(bound)) => match bound {
            Some(h) => plan::is_sha256(h) && hashes,
            None => none,
        },
        (SCHEMA, None) => hashes,
        _ => false,
    }
}

/// Parse a stage-1 record strictly ([`SCHEMA`] or [`SCHEMA_V1`]).
pub fn parse_stage1(bytes: &[u8]) -> Result<Stage1, RecordError> {
    let r: Stage1 = plan::parse_canonical(bytes, MAX_RECORD).map_err(|e| err(e.code))?;
    if r.stage != 1
        || !is_approval_id(&r.approval_id)
        || !audit_ok(&r.audit_outcome, r.audit_reason.as_deref())
        || !trial_fields_ok(&r.schema, Some(r.trial_sha256.as_deref()), &r.second_stage)
        || !restore_terms_ok(r.restore_backend, r.diff_backup.as_ref())
    {
        return Err(err("bad_record"));
    }
    Ok(r)
}

/// Parse a stage-2 record strictly ([`SCHEMA`] or [`SCHEMA_V1`]). Whether
/// its steps match its stage-1 record is for [`check_stage2`].
pub fn parse_stage2(bytes: &[u8]) -> Result<Stage2, RecordError> {
    let r: Stage2 = plan::parse_canonical(bytes, MAX_RECORD).map_err(|e| err(e.code))?;
    if r.stage != 2
        || !is_approval_id(&r.approval_id)
        || !trial_fields_ok(&r.schema, None, &r.steps)
    {
        return Err(err("bad_record"));
    }
    Ok(r)
}

/// Check that a stage-1 record matches `proc` exactly, field by field,
/// that it lists exactly the steps in `marked` (recomputed by the checker,
/// never taken from the record), that it names the auditor's outcome and
/// reason the checker knows, and the restore backend `restore_backend`.
/// The record must bind no trial record ([`check_stage1_with_trial`] for
/// one that does), so a procedure with a script step is refused with
/// `trial_missing`.
pub fn check_stage1(
    record: &Stage1,
    proc: &Procedure,
    txn_hash: Option<&str>,
    marked: &[usize],
    audit: AuditSeen<'_>,
    restore_backend: RestoreBackend,
) -> Result<(), RecordError> {
    check_stage1_with_trial(record, proc, txn_hash, marked, audit, restore_backend, None)
}

/// [`check_stage1`], with the raw bytes of the trial record the record
/// must bind (`None`: it must bind none). A procedure with a script step
/// needs one: a record that binds none, of either schema, is refused with
/// `trial_missing`. A [`SCHEMA_V1`] record is checked as it was made (it
/// binds no trial record), so only for a procedure without script steps.
pub fn check_stage1_with_trial(
    record: &Stage1,
    proc: &Procedure,
    txn_hash: Option<&str>,
    marked: &[usize],
    audit: AuditSeen<'_>,
    restore_backend: RestoreBackend,
    trial_raw: Option<&[u8]>,
) -> Result<(), RecordError> {
    check_stage1_restore(
        record,
        proc,
        txn_hash,
        marked,
        audit,
        restore_backend,
        None,
        trial_raw,
    )
}

/// [`check_stage1_with_trial`], with the copy's terms `diff` the record
/// must name (exactly for the `diff-backup` backend).
#[allow(clippy::too_many_arguments)]
pub fn check_stage1_restore(
    record: &Stage1,
    proc: &Procedure,
    txn_hash: Option<&str>,
    marked: &[usize],
    audit: AuditSeen<'_>,
    restore_backend: RestoreBackend,
    diff: Option<&DiffCover>,
    trial_raw: Option<&[u8]>,
) -> Result<(), RecordError> {
    check_trial_bound(record, proc)?;
    let old = record.schema == SCHEMA_V1;
    if old && trial_raw.is_some() {
        return Err(err("trial_missing"));
    }
    let mut expected = stage1_restore(
        proc,
        &record.approval_id,
        txn_hash,
        marked,
        audit,
        restore_backend,
        diff,
        trial_raw,
    )?;
    if old {
        expected.schema = SCHEMA_V1.to_string();
    }
    if *record != expected {
        return Err(err("record_mismatch"));
    }
    Ok(())
}

/// Check that a stage-2 record confirms exactly the steps the stage-1 record
/// listed, each with its hash, names that record, and names its restore
/// backend. If one step is missing, nothing runs. It knows no procedure:
/// the caller checks `first` against the procedure first
/// ([`check_stage1_with_trial`], or [`check_trial_bound`] at least), so a
/// stage 2 of a procedure with a script step whose stage 1 binds no trial
/// record is refused with `trial_missing`; use [`check_stage2_for`] to do
/// both.
pub fn check_stage2(record: &Stage2, first: &Stage1) -> Result<(), RecordError> {
    let expected = stage2(first)?;
    if *record != expected {
        return Err(err("record_mismatch"));
    }
    Ok(())
}

/// [`check_stage2`], refusing first with `trial_missing` when `proc` has a
/// script step and `first` binds no trial record ([`check_trial_bound`]).
pub fn check_stage2_for(
    record: &Stage2,
    first: &Stage1,
    proc: &Procedure,
) -> Result<(), RecordError> {
    check_trial_bound(first, proc)?;
    check_stage2(record, first)
}

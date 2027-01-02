// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Rebuild and compare what the executor returned, before anything is shown
//! or signed.

use pezate_approval::keep as kp;
use pezate_approval::record::{self, Stage1, Stage2};
use pezate_approval::rollback as rb;
use pezate_exec::{
    marks::Marks, txn_hash, Resolution, Shown, ShownKeep, ShownRollback, ShownSecond,
};
use pezate_ipc::State;
use pezate_plan_model::trial::{self, Trial};
use pezate_plan_model::{self as plan, PackageAction, Procedure, Step};

use crate::{stop, Stop};

/// A stage-1 answer that passed every check.
#[derive(Debug, Clone)]
pub struct Checked {
    /// The procedure.
    pub proc: Procedure,
    /// The dependency resolution.
    pub resolution: Option<Resolution>,
    /// Marks recomputed here (machine) plus the auditor's.
    pub marks: Marks,
    /// The record to sign.
    pub record: Stage1,
    /// Its exact bytes.
    pub record_bytes: Vec<u8>,
    /// The procedure hash, computed here.
    pub plan_hash: String,
    /// The transaction hash, computed here.
    pub txn_hash: Option<String>,
    /// The directories the executor measured as outside the snapshot, if
    /// it measured.
    pub outside_snapshot: Option<Vec<String>>,
    /// The directories the executor could not check (on a file system
    /// that may keep its data in the root; from an older executor, also
    /// those its sandbox hides), maybe outside the snapshot; empty when
    /// none or not measured.
    pub outside_unchecked: Vec<String>,
    /// The directories the executor's sandbox hides from it: not checked,
    /// treated as outside the snapshot; empty when none or not measured.
    pub outside_sandbox_hidden: Vec<String>,
    /// The warnings for the signer the executor gave (codes from
    /// `pezate_ipc::warning`); escaped when shown.
    pub warnings: Vec<String>,
    /// The sha256 of the configuration the executor loaded at start, when
    /// it said and in the right form; compared with the file now
    /// ([`crate::status::config`]).
    pub config_sha256: Option<String>,
    /// The protection level code the executor gave, only when it is one
    /// of `pezate_plan_model::protection_level::CODES`; anything else is
    /// dropped and shown as not reported.
    pub protection_level: Option<String>,
    /// The trial record the record binds, parsed and checked against the
    /// procedure and the record's `trial_sha256`; shown before signing.
    /// `None` when the record binds none.
    pub trial: Option<Trial>,
    /// The ids of the waiting procedures this one replaced when the
    /// executor accepted it: only those of a plan id's form, at most
    /// [`pezate_ipc::MAX_REPORTED`]. Not part of the signed record: a
    /// notice for the reader, shown first.
    pub supersedes: Vec<String>,
    /// How many restarts by itself of one touched unit fail the watch
    /// after applying, as the executor gave it
    /// ([`pezate_exec::Shown::restart_fail_at`]), only when at least 1;
    /// `None` from an older executor. Never filled in here: the screen
    /// then states no number.
    pub restart_fail_at: Option<u32>,
}

/// Most directories accepted in [`Shown::outside_snapshot`], in
/// [`Shown::outside_unchecked`] and in [`Shown::outside_sandbox_hidden`].
pub const MAX_OUTSIDE_PATHS: usize = 64;

/// A measured directory as the executor reports it: absolute, printable
/// ASCII without spaces, no `.` or `..` component, at most 4096 bytes.
fn is_measured_path(p: &str) -> bool {
    p.starts_with('/')
        && p.len() <= 4096
        && p.bytes().all(|b| b.is_ascii_graphic())
        && !p.split('/').any(|c| c == "." || c == "..")
}

/// Whether `list`, a list of places the executor reports apart from the
/// measured ones, is well formed: empty, or given with a measurement
/// (`outside`), at most [`MAX_OUTSIDE_PATHS`], each one of
/// [`pezate_exec::SEPARATE_CANDIDATES`], sorted and once each, and none
/// also in `outside`.
fn candidates_apart(list: &[String], outside: Option<&[String]>) -> bool {
    list.is_empty()
        || (list.len() <= MAX_OUTSIDE_PATHS
            && list
                .iter()
                .all(|p| pezate_exec::SEPARATE_CANDIDATES.contains(&p.as_str()))
            && list.windows(2).all(|w| w[0] < w[1])
            && outside.is_some_and(|o| !list.iter().any(|p| o.contains(p))))
}

fn has_upgrades(proc: &Procedure) -> bool {
    proc.steps
        .iter()
        .any(|s| matches!(s, Step::Package(p) if p.action == PackageAction::Upgrade))
}

fn format_of(name: &str) -> Result<pezate_pkgver::Format, Stop> {
    match name {
        "deb" => Ok(pezate_pkgver::Format::Deb),
        "rpm" => Ok(pezate_pkgver::Format::Rpm),
        _ => Err(stop("bad_format")),
    }
}

/// Parse and check the procedure bytes the executor returned.
fn procedure(bytes: &[u8], format: pezate_pkgver::Format) -> Result<Procedure, Stop> {
    let proc = plan::parse(bytes).map_err(|_| stop("bad_procedure"))?;
    plan::validate(&proc, &plan::Context { format }).map_err(|_| stop("bad_procedure"))?;
    Ok(proc)
}

/// The trial record a stage-1 record binds: none when it names no
/// `trial_sha256` (then none may be given, and `proc` must have no script
/// step); otherwise `trial_raw` must be given, have that hash, and be a
/// trial record of `proc`. Checked in that order: the hash of the raw
/// bytes, then the parse ([`record::parse_trial`]), then (by the record's
/// check) each step's hash. Raw bytes over
/// [`trial::MAX_TRIAL_BYTES`] are refused before they are hashed. Any
/// failure is `trial_missing`.
fn bound_trial(
    trial_sha256: Option<&str>,
    proc: &Procedure,
    trial_raw: Option<&[u8]>,
) -> Result<Option<Trial>, Stop> {
    match (trial_sha256, trial_raw) {
        (None, None) if trial::needs_trial(proc) => Err(stop("trial_missing")),
        (None, None) => Ok(None),
        (None, Some(_)) => Err(stop("trial_unexpected")),
        (Some(_), None) => Err(stop("trial_missing")),
        (Some(want), Some(raw)) => {
            if raw.len() > trial::MAX_TRIAL_BYTES || trial::trial_sha256(raw) != want {
                return Err(stop("trial_missing"));
            }
            record::parse_trial(raw, proc)
                .map(Some)
                .map_err(|_| stop("trial_missing"))
        }
    }
}

/// Check a `show` answer with the trial record it carries
/// ([`Shown::trial`]): the one `pezate show` and `pezate approve` use.
pub fn stage1(shown: &Shown) -> Result<Checked, Stop> {
    stage1_with_trial(shown, shown.trial.as_deref().map(str::as_bytes))
}

/// Check a `show` answer, with the raw bytes of the trial record its
/// record binds, when it binds one.
pub fn stage1_with_trial(shown: &Shown, trial_raw: Option<&[u8]>) -> Result<Checked, Stop> {
    let proc = procedure(shown.plan.as_bytes(), format_of(&shown.format)?)?;
    let plan_hash = plan::hash_bytes(shown.plan.as_bytes());
    if plan_hash != shown.plan_hash {
        return Err(stop("plan_hash_differs"));
    }
    // A resolution exactly when there are upgrades, and its hash computed
    // here from the list that will be shown.
    if has_upgrades(&proc) != shown.resolution.is_some() {
        return Err(stop("resolution_missing_or_unexpected"));
    }
    let txn = shown
        .resolution
        .as_ref()
        .map(txn_hash)
        .transpose()
        .map_err(|_| stop("serialize"))?;
    if txn != shown.txn_hash {
        return Err(stop("txn_hash_differs"));
    }
    // The package facts are bounded and in the executor's shapes before
    // any of them is shown.
    if let Some(res) = &shown.resolution {
        pezate_exec::origin::check_facts(res).map_err(stop)?;
    }
    // The auditor's result fits the procedure. The lines of script steps
    // cannot be checked here (the CLI does not have the scripts); the
    // executor checked them.
    pezate_exec::check_audit(&proc, &shown.audit, &|_| None).map_err(stop)?;
    // Machine marks are recomputed; the auditor's, from its result, can
    // only add, and a procedure it did not review is marked as a whole.
    let marks = Marks::audited(&proc, &shown.audit, shown.resolution.as_ref());
    if marks.machine != shown.marks.machine
        || marks.auditor_only != shown.marks.auditor_only
        || marks.auditor != shown.marks.auditor
        || marks.not_reviewed != shown.marks.not_reviewed
    {
        return Err(stop("marks_differ"));
    }
    let marks = Marks {
        auditor_heavy: marks.auditor_heavy || shown.marks.auditor_heavy,
        ..marks
    };
    let rec = record::parse_stage1(shown.record.as_bytes()).map_err(|_| stop("bad_record"))?;
    let trial = bound_trial(rec.trial_sha256.as_deref(), &proc, trial_raw)?;
    // A diff backup's terms name the sentence shown here (this build's)
    // and as many packages as the resolution shown changes.
    if let Some(cover) = &rec.diff_backup {
        if cover.notice_sha256 != pezate_exec::diff::notice_sha256_for(cover.snapshot_available) {
            return Err(stop("notice_differs"));
        }
        let changes = shown.resolution.as_ref().map_or(0, |r| r.changes.len());
        if usize::try_from(cover.packages).ok() != Some(changes) {
            return Err(stop("record_differs"));
        }
    }
    record::check_stage1_restore(
        &rec,
        &proc,
        txn.as_deref(),
        &marks.second_stage(),
        pezate_exec::audit_seen(&shown.audit),
        // The executor's facts about its configuration and the copy; the
        // CLI cannot rebuild them, and the record's parse allows only a
        // known backend, with the copy's terms exactly for `diff-backup`.
        // Signed as given, and checked again by the executor.
        rec.restore_backend,
        rec.diff_backup.as_ref(),
        trial_raw,
    )
    .map_err(|e| {
        if e.code == "trial_missing" {
            stop("trial_missing")
        } else {
            stop("record_differs")
        }
    })?;
    if let Some(paths) = &shown.outside_snapshot {
        if paths.len() > MAX_OUTSIDE_PATHS || !paths.iter().all(|p| is_measured_path(p)) {
            return Err(stop("bad_outside_snapshot"));
        }
    }
    // Only with a measurement, only places the executor measures, sorted
    // and once each, never a path also measured as outside.
    if !candidates_apart(&shown.outside_unchecked, shown.outside_snapshot.as_deref()) {
        return Err(stop("bad_outside_unchecked"));
    }
    // The same for the places the sandbox hides, never also not checked.
    let hidden = &shown.outside_sandbox_hidden;
    if !candidates_apart(hidden, shown.outside_snapshot.as_deref())
        || hidden.iter().any(|p| shown.outside_unchecked.contains(p))
    {
        return Err(stop("bad_outside_sandbox_hidden"));
    }
    Ok(Checked {
        proc,
        resolution: shown.resolution.clone(),
        marks,
        record: rec,
        record_bytes: shown.record.as_bytes().to_vec(),
        plan_hash,
        txn_hash: txn,
        outside_snapshot: shown.outside_snapshot.clone(),
        outside_unchecked: shown.outside_unchecked.clone(),
        outside_sandbox_hidden: shown.outside_sandbox_hidden.clone(),
        warnings: shown.warnings.clone(),
        config_sha256: shown
            .config_sha256
            .clone()
            .filter(|h| pezate_plan_model::is_sha256(h)),
        protection_level: known_protection_level(shown.protection_level.as_deref()),
        trial,
        supersedes: shown
            .supersedes
            .iter()
            .filter(|id| pezate_plan_model::is_plan_id(id))
            .take(pezate_ipc::MAX_REPORTED)
            .cloned()
            .collect(),
        restart_fail_at: shown.restart_fail_at.filter(|n| *n >= 1),
    })
}

/// `code` when it is one of the fixed protection level codes
/// (`pezate_plan_model::protection_level::CODES`), else `None`: a value
/// from the executor is never printed as it is.
pub fn known_protection_level(code: Option<&str>) -> Option<String> {
    code.filter(|c| pezate_plan_model::protection_level::CODES.contains(c))
        .map(str::to_string)
}

/// A stage-2 answer that passed every check.
#[derive(Debug, Clone)]
pub struct CheckedSecond {
    /// The procedure.
    pub proc: Procedure,
    /// The approved stage-1 record.
    pub first: Stage1,
    /// The record to sign.
    pub second: Stage2,
    /// Its exact bytes.
    pub second_bytes: Vec<u8>,
    /// The procedure hash, computed here.
    pub plan_hash: String,
    /// Indices of the steps to confirm, in order.
    pub steps: Vec<usize>,
    /// The auditor did not review the procedure (the approved record says
    /// so), with the reason's code: the whole procedure is confirmed too.
    pub not_reviewed: Option<String>,
    /// The resolution, checked against the approved transaction hash.
    pub resolution: Option<Resolution>,
    /// The trial record the approved stage-1 record binds, checked; each
    /// step's part is shown under that step. `None` when it binds none.
    pub trial: Option<Trial>,
}

/// Check a `show_second` answer with the trial record it carries
/// ([`ShownSecond::trial`]): the one `pezate approve --dangerous` uses.
pub fn stage2(shown: &ShownSecond) -> Result<CheckedSecond, Stop> {
    stage2_with_trial(shown, shown.trial.as_deref().map(str::as_bytes))
}

/// Check a `show_second` answer, with the raw bytes of the trial record
/// its stage-1 record binds, when it binds one.
pub fn stage2_with_trial(
    shown: &ShownSecond,
    trial_raw: Option<&[u8]>,
) -> Result<CheckedSecond, Stop> {
    let proc = procedure(shown.plan.as_bytes(), format_of(&shown.format)?)?;
    let plan_hash = plan::hash_bytes(shown.plan.as_bytes());
    if plan_hash != shown.plan_hash {
        return Err(stop("plan_hash_differs"));
    }
    let first = record::parse_stage1(shown.stage1.as_bytes()).map_err(|_| stop("bad_record"))?;
    if first.plan_hash != plan_hash
        || first.plan_id != proc.plan_id
        || first.host_id != proc.host_id
    {
        return Err(stop("record_differs"));
    }
    // A procedure with a script step needs a bound trial record, whatever
    // the record's schema (an older one never binds one).
    let trial = bound_trial(first.trial_sha256.as_deref(), &proc, trial_raw)?;
    // The resolution is still the approved one, and its marks count too.
    if has_upgrades(&proc) != shown.resolution.is_some() {
        return Err(stop("resolution_missing_or_unexpected"));
    }
    let txn = shown
        .resolution
        .as_ref()
        .map(txn_hash)
        .transpose()
        .map_err(|_| stop("serialize"))?;
    if txn != first.txn_hash {
        return Err(stop("txn_hash_differs"));
    }
    if let Some(res) = &shown.resolution {
        pezate_exec::origin::check_facts(res).map_err(stop)?;
    }
    // Every step the machine marks must be in the second stage, and every
    // listed step must still have the hash it was approved with.
    let machine = pezate_exec::marks::machine_marks(&proc, shown.resolution.as_ref());
    let listed: Vec<usize> = first
        .second_stage
        .iter()
        .map(|s| s.index as usize)
        .collect();
    if machine.iter().any(|m| !listed.contains(&m.step)) {
        return Err(stop("marked_step_missing"));
    }
    let refs = record::step_refs_with_trial(&proc, &listed, trial.as_ref())
        .map_err(|_| stop("record_differs"))?;
    if refs != first.second_stage {
        return Err(stop("record_differs"));
    }
    let second = record::parse_stage2(shown.stage2.as_bytes()).map_err(|_| stop("bad_record"))?;
    record::check_stage2_for(&second, &first, &proc).map_err(|e| {
        if e.code == "trial_missing" {
            stop("trial_missing")
        } else {
            stop("record_differs")
        }
    })?;
    let not_reviewed = (first.audit_outcome == record::NOT_REVIEWED)
        .then(|| first.audit_reason.clone())
        .flatten();
    Ok(CheckedSecond {
        proc,
        first,
        second,
        second_bytes: shown.stage2.as_bytes().to_vec(),
        plan_hash,
        steps: listed,
        not_reviewed,
        resolution: shown.resolution.clone(),
        trial,
    })
}

/// Ask about each step in turn; the answer is yes only if every step was
/// confirmed. Stops at the first no.
pub fn confirm_each(steps: &[usize], mut ask: impl FnMut(usize) -> bool) -> bool {
    steps.iter().all(|&i| ask(i))
}

/// A `show_rollback` answer that passed every check.
#[derive(Debug, Clone)]
pub struct CheckedRollback {
    /// The procedure to roll back.
    pub proc: Procedure,
    /// Its state, as the record names it.
    pub state: State,
    /// The snapshot the executor recorded before applying it.
    pub snapshot: String,
    /// The record to sign.
    pub record: rb::Rollback,
    /// Its exact bytes.
    pub record_bytes: Vec<u8>,
    /// The procedure hash, computed here.
    pub plan_hash: String,
}

/// The name a rollback record gives a state it may start from.
fn rollback_state(s: State) -> Result<&'static str, Stop> {
    match s {
        State::Verifying => Ok("verifying"),
        State::Done => Ok("done"),
        State::NeedsAttention => Ok("needs_attention"),
        _ => Err(stop("rollback_state_not_allowed")),
    }
}

/// Check a `show_rollback` answer: the procedure and its hash, and a record
/// that names exactly this host, procedure, hash, state and snapshot.
pub fn rollback(shown: &ShownRollback) -> Result<CheckedRollback, Stop> {
    let proc = procedure(shown.plan.as_bytes(), format_of(&shown.format)?)?;
    let plan_hash = plan::hash_bytes(shown.plan.as_bytes());
    if plan_hash != shown.plan_hash {
        return Err(stop("plan_hash_differs"));
    }
    let state = rollback_state(shown.state)?;
    if !rb::is_snapshot(&shown.snapshot) {
        return Err(stop("bad_snapshot"));
    }
    let rec = rb::parse(shown.record.as_bytes()).map_err(|_| stop("bad_record"))?;
    let expected = rb::build(&rb::Fields {
        approval_id: &rec.approval_id,
        host_id: &proc.host_id,
        plan_id: &proc.plan_id,
        plan_hash: &plan_hash,
        snapshot: &shown.snapshot,
        state,
        not_after: &rec.not_after,
    })
    .map_err(|_| stop("record_differs"))?;
    if expected != rec {
        return Err(stop("record_differs"));
    }
    Ok(CheckedRollback {
        proc,
        state: shown.state,
        snapshot: shown.snapshot.clone(),
        record: rec,
        record_bytes: shown.record.as_bytes().to_vec(),
        plan_hash,
    })
}

/// A `show_keep` answer that passed every check.
#[derive(Debug, Clone)]
pub struct CheckedKeep {
    /// The procedure to keep.
    pub proc: Procedure,
    /// The record to sign.
    pub record: kp::Keep,
    /// Its exact bytes.
    pub record_bytes: Vec<u8>,
    /// The procedure hash, computed here.
    pub plan_hash: String,
    /// The first of two signers, when one signed already.
    pub first_signer: Option<String>,
}

/// `SHA256:` and 43 characters of unpadded base64.
fn is_fingerprint(s: &str) -> bool {
    s.strip_prefix("SHA256:").is_some_and(|b| {
        b.len() == 43
            && b.bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
    })
}

/// Check a `show_keep` answer: the procedure and its hash, and a record
/// that names exactly this host, procedure, hash, `needs_attention`, the
/// reason given and `person_reason`, the reason the person asked for.
pub fn keep(shown: &ShownKeep, person_reason: &str) -> Result<CheckedKeep, Stop> {
    let proc = procedure(shown.plan.as_bytes(), format_of(&shown.format)?)?;
    let plan_hash = plan::hash_bytes(shown.plan.as_bytes());
    if plan_hash != shown.plan_hash {
        return Err(stop("plan_hash_differs"));
    }
    if shown.state != State::NeedsAttention {
        return Err(stop("keep_state_not_allowed"));
    }
    let rec = kp::parse(shown.record.as_bytes()).map_err(|_| stop("bad_record"))?;
    let expected = kp::build(&kp::Fields {
        approval_id: &rec.approval_id,
        host_id: &proc.host_id,
        plan_id: &proc.plan_id,
        plan_hash: &plan_hash,
        state: kp::STATE,
        reason: &shown.reason,
        person_reason,
        not_after: &rec.not_after,
    })
    .map_err(|_| stop("record_differs"))?;
    if expected != rec {
        return Err(stop("record_differs"));
    }
    if shown
        .first_signer
        .as_deref()
        .is_some_and(|f| !is_fingerprint(f))
    {
        return Err(stop("bad_record"));
    }
    Ok(CheckedKeep {
        proc,
        record: rec,
        record_bytes: shown.record.as_bytes().to_vec(),
        plan_hash,
        first_signer: shown.first_signer.clone(),
    })
}

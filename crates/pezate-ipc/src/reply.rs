// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The answers of the read-only requests on `admin.sock`: `list` (a list of
//! [`PlanStatus`]) and `status` ([`ExecStatus`]).
//!
//! Every string here is made by the executor (codes, hashes, times, snapshot
//! numbers, the fixed-form summary of the package steps) except `plan_id`,
//! which the planner chose and the procedure format restricts, and the
//! package name in `summary`, which the plan check and
//! [`is_package_token`] restrict. Clients still escape all of them before display.

use serde::{Deserialize, Serialize};

use crate::State;

/// One procedure in a `list` or `status` answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanStatus {
    /// The plan id.
    pub plan_id: String,
    /// Hash of the stored procedure.
    pub plan_hash: String,
    /// Its state.
    pub state: State,
    /// Its stage when it is not an ordinary Depth-A procedure:
    /// [`crate::Stage::ApplyIrreversible`] on a host where restore points
    /// are turned off. Absent for an ordinary one, and in an
    /// answer from an older executor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<crate::Stage>,
    /// Why it has [`PlanStatus::stage`]: codes of
    /// [`crate::hand_off::IRREVERSIBLE_REASONS`], always
    /// `restore_disabled_by_admin` first. Empty with no stage.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stage_reasons: Vec<String>,
    /// Why it stopped, a code made by the executor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The code of the failure that stopped the run, kept when `reason`
    /// becomes the rollback's code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<String>,
    /// When the approval completed, `YYYY-MM-DDTHH:MM:SSZ`, from the
    /// executor's clock.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_at: Option<String>,
    /// How the approval completed, with [`PlanStatus::approved_at`]: one
    /// of the fixed words [`APPROVED_AUTOMATICALLY`] (the executor approved
    /// it under the signed automatic-approval policy; no person signed) or
    /// [`APPROVED_BY_SIGNATURE`] (a person's signed approval). Absent
    /// when not approved, and in an answer from an older executor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_by: Option<String>,
    /// The snapshot taken when running started, when it is a number
    /// (snapper).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<String>,
    /// How the rollback after a failure ended, read from the state:
    /// `rolled_back` in `rolled_back` and `awaiting_reboot`, the reason
    /// code in `needs_attention` (the rollback's own code, a manual
    /// rollback being required, or an interrupted rollback). Absent when
    /// no rollback was attempted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback: Option<String>,
    /// In `verifying`: when the second health check is due,
    /// `YYYY-MM-DDTHH:MM:SSZ` from the executor's clock. It runs then (or
    /// at once after a start past it), also while the executor is paused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub second_check_due: Option<String>,
    /// In `rejected`: the uid of the person who rejected it, from the
    /// request's peer credentials. Absent when not kept (a reject before
    /// it was recorded) and in an answer from an older executor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejected_by_uid: Option<u32>,
    /// In `rejected`: when, `YYYY-MM-DDTHH:MM:SSZ` from the executor's
    /// clock.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejected_at: Option<String>,
    /// In `rejected`: whether it was `approved` (both stages signed,
    /// waiting to run) when it was rejected. Absent when not kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub was_approved: Option<bool>,
    /// After a run stopped with `unexpected_package_change` (or a planned
    /// package not at its version): the packages whose state just after
    /// the apply differs from what the transaction said, compared with
    /// the state just before it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unexpected_changes: Option<UnexpectedChanges>,
    /// In `rolled_back`: the watched and operated units of the baseline
    /// that were not active when the executor checked after the reboot,
    /// sorted, at most [`MAX_REPORTED`]. The executor never starts them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub units_not_running: Vec<String>,
    /// In `rolled_back`: the watched and operated units of the baseline
    /// that were still starting (`activating`, `reloading`, `refreshing`)
    /// when the executor checked after the reboot, sorted, at most
    /// [`MAX_REPORTED`]. Not running yet; never listed in
    /// [`PlanStatus::units_not_running`] too.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub units_starting: Vec<String>,
    /// After the steps passed: the active service units whose
    /// `ActiveEnterTimestampMonotonic` changed during the run although no
    /// step of the procedure acts on them (something outside pezate, such
    /// as needrestart, restarted them). Absent when there were none.
    /// Reported only: the run does not fail or roll back for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub units_restarted_outside: Option<RestartedOutside>,
    /// Why gate 1 (boot pin, boot part) refused the procedure before it ran (at
    /// `show`, an approval or just before step 0): the code is also the
    /// `reason`. Absent otherwise, and in an answer from an older
    /// executor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_refusal: Option<BootRefused>,
    /// After the reboot of a rollback that ended in
    /// `rollback_kernel_mismatch`: the running kernel's release, a plain
    /// release string. Absent otherwise, and in an answer from an older
    /// executor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_release: Option<String>,
    /// In `needs_attention` with `reason` `rollback_unverified`: why the
    /// audit log did not confirm the rollback, one of the executor's fixed
    /// details (`pezate_exec::LANDING_DETAILS`, such as
    /// `logged_after_state`). Absent otherwise, and in an answer from an
    /// older executor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub landing_detail: Option<String>,
    /// After the steps, when the executor could not look at `/boot` at
    /// their end although it had looked after the snapshot: why, one of
    /// the executor's fixed codes (`pezate_exec::BOOT_LOOK_FAILURES`, such
    /// as `boot_inventory_unreadable`). Whether the steps changed `/boot`
    /// is then not known; a notice only. Absent otherwise, and in an
    /// answer from an older executor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_inventory_after_unavailable: Option<String>,
    /// For a `done` procedure a person kept as it is (`pezate keep`), not
    /// one pezate applied and checked: who signed, why, and the reason it
    /// had stopped for. Absent otherwise, and in an answer from an older
    /// executor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kept_as_is: Option<KeptAsIsStatus>,
    /// The diff backup the procedure holds as its restore point. Absent
    /// for another method, and in an answer from an older executor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_backup: Option<DiffBackupStatus>,
    /// The `unit_inactive` checks of the procedure that passed with marks
    /// ([`check_mark::ALL`]) or without their process list read
    /// ([`CheckMarks::processes_read`]), the last look at each unit, in
    /// the order the units were first checked, at most
    /// [`MAX_CHECK_MARKS`]. A notice only: the procedure did not fail or
    /// roll back for it. With
    /// [`check_mark::UNIT_CAN_BE_TRIGGERED`] the stopped unit may be
    /// started again by a socket, path or timer unit; a plan that also
    /// stops that unit is needed to keep it stopped. With
    /// [`check_mark::OWN_FETCH_UNREACHABLE`] (not of a check) the entry is
    /// the executor's own fetch unit, whose failure the default check
    /// `failed_units_increased` left out. Empty (and left out)
    /// when there are none, and in an answer from an older executor.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub check_marks: Vec<CheckMarks>,
    /// The procedure's `created_at` (when the planner made it),
    /// `YYYY-MM-DDTHH:MM:SSZ`. Absent when it is not of that form, and in
    /// an answer from an older executor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    /// The procedure's `expires_at` (after it, it can no longer be
    /// approved or started), `YYYY-MM-DDTHH:MM:SSZ`. Clients show a
    /// waiting procedure past it as `expired`. Absent when it is not of
    /// that form, and in an answer from an older executor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    /// A short summary the executor makes from the procedure's package
    /// steps alone, in one of the fixed forms of [`package_summary`]
    /// (`3 packages: openssl +2`). Never the planner's text (`explain`,
    /// a step's `reason`). Absent in an answer from an older executor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    /// After the second health check: how often the units the procedure
    /// touched restarted by themselves during the watch, or why that was
    /// not counted ([`crate::restart_watch`]). Absent before it, and in
    /// an answer from an older executor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restart_watch: Option<crate::RestartWatch>,
    /// For a `superseded` procedure: the id of the newer procedure that
    /// replaced it while it waited for approval. Nothing of it was
    /// applied. Absent otherwise, when the id is not a plan id, and in
    /// an answer from an older executor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_by: Option<String>,
    /// The ids of the waiting procedures this one replaced when the
    /// executor accepted it. Empty (and left out) when it replaced none,
    /// and in an answer from an older executor.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supersedes: Vec<String>,
    /// In `needs_attention` with `reason` `rollback_outcome_unknown`: the
    /// snapper snapshot numbers the root rollback helper listed after its
    /// failed switch as newer than every snapshot before it, which the
    /// switch may have left (a read-only backup, a read-write copy,
    /// possibly the default subvolume now; also any snapshot someone else
    /// took meanwhile). Numbers only, ascending, at most 8. pezate deletes
    /// none of them. Absent otherwise, when they were not read, and in an
    /// answer from an older executor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub left_behind: Option<Vec<u32>>,
    /// With it: why they are missing (`list_failed`, `timeout`) or not all
    /// there (`too_many`: the lowest 8 are given).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub left_behind_unread: Option<String>,
    /// How many CVE ids the stored procedure's package steps say they
    /// fix: the well-formed ids (`pezate_plan_model::is_cve`), each
    /// counted once, at most [`MAX_CVES_CLAIMED`]. The executor counts
    /// them in the procedure it stored; the ids themselves are the
    /// planner's claim, which the executor does not check against any
    /// advisory, so this is a count of claims and never a statement that
    /// they are fixed. It is the `total` of `cves_claimed` in a
    /// notification about the same procedure. 0 for a procedure whose
    /// package steps name none. Absent in an answer from an older
    /// executor; a client then shows no count and does not work one out
    /// from anything else.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cves_claimed: Option<u64>,
    /// When the default check `failed_units_increased` failed: the units
    /// newly `failed` since the baseline, as compared by name. Absent
    /// otherwise, and in an answer from an older executor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_units_new: Option<FailedUnitsNewStatus>,
    /// When the default check `failed_units_increased` passed without
    /// comparing every name of the failed units: one of
    /// [`FAILED_UNITS_NAMES_NOTICES`] ([`FAILED_UNITS_NAMES_UNAVAILABLE`]:
    /// only the counts were compared; [`FAILED_UNITS_NAMES_TRUNCATED`]:
    /// more units had failed than were listed, the names listed were
    /// compared). Absent otherwise, and in an answer from an older
    /// executor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_units_notice: Option<String>,
    /// [`UNIT_FAILED_AGAIN`]: units `failed` at the baseline that failed
    /// again in another run by the last health check that found one (a
    /// notice only, never a failure of the check). Absent when none was
    /// found, and in an answer from an older executor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_units_again: Option<FailedUnitsAgainStatus>,
}

/// The most [`PlanStatus::cves_claimed`] can be: every step of the
/// largest procedure with the most CVE ids a step may carry (the bound
/// of a notification's totals too). A client reads a larger number as
/// not given.
pub const MAX_CVES_CLAIMED: u64 =
    (pezate_plan_model::MAX_STEPS * pezate_plan_model::MAX_CVES) as u64;

/// [`PlanStatus::cves_claimed`] when it is within [`MAX_CVES_CLAIMED`],
/// else `None`: what a client may show.
pub fn known_cves_claimed(count: Option<u64>) -> Option<u64> {
    count.filter(|n| *n <= MAX_CVES_CLAIMED)
}

/// The words of [`ExecStatus::restore_backend`]: the restore methods as
/// the configuration spells them (`snapshot.backend`). Stable: they are
/// never renamed; a new method adds a word.
pub const RESTORE_BACKENDS: [&str; 3] = ["snapper", "none", "diff-backup"];

/// `word` when it is one of [`RESTORE_BACKENDS`], else `None`: a value
/// from the executor is never shown as it is, and a word this client
/// does not know (a newer executor) is read as not given.
pub fn known_restore_backend(word: Option<&str>) -> Option<&'static str> {
    let word = word?;
    RESTORE_BACKENDS.iter().copied().find(|w| *w == word)
}

/// The units `failed` after a procedure's steps that were not `failed`
/// at its baseline, compared by name, as `status` shows them (the
/// executor's `failed_units_increased`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FailedUnitsNewStatus {
    /// The first of them by name, sorted, at most [`MAX_FAILED_NEW`], each
    /// a unit name of [`is_typed_unit_name`]'s form.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub units: Vec<String>,
    /// How many there are, those not in `units` included.
    pub total: u32,
    /// Why the names are missing or may not all be there: one of
    /// [`FAILED_UNITS_NAMES_UNAVAILABLE`] (the baseline has no usable
    /// list: only the counts were compared) or
    /// [`FAILED_UNITS_NAMES_TRUNCATED`] (more units were failed than
    /// listed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice: Option<String>,
}

/// Most newly failed unit names in [`FailedUnitsNewStatus::units`] and in
/// the executor's audit log.
pub const MAX_FAILED_NEW: usize = 16;

/// [`FailedUnitsNewStatus::notice`]: the baseline holds no usable list of
/// failed unit names (saved before it had one, more failed units than
/// it keeps, or a name not of [`is_typed_unit_name`]'s form), so only
/// the counts of failed units were compared.
pub const FAILED_UNITS_NAMES_UNAVAILABLE: &str = "failed_units_names_unavailable";

/// [`FailedUnitsNewStatus::notice`]: more units were failed at the last
/// look than are listed, so the names compared were not all of them.
pub const FAILED_UNITS_NAMES_TRUNCATED: &str = "failed_units_names_truncated";

/// The words of [`FailedUnitsNewStatus::notice`].
pub const FAILED_UNITS_NAMES_NOTICES: &[&str] =
    &[FAILED_UNITS_NAMES_UNAVAILABLE, FAILED_UNITS_NAMES_TRUNCATED];

/// A unit that was `failed` at a procedure's baseline and is `failed`
/// again at a health check, in another run than then (its
/// `InvocationID` differs). Shown only: a unit that already failed before
/// the steps, such as one started by a timer that fails every time, is
/// never a reason to roll back. A unit whose run id was empty or could
/// not be read, at the baseline or at the check, is never in it: then
/// whether it ran again is not known.
pub const UNIT_FAILED_AGAIN: &str = "unit_failed_again";

/// The units of [`UNIT_FAILED_AGAIN`], as `status` shows them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FailedUnitsAgainStatus {
    /// The first of them by name, sorted, at most [`MAX_FAILED_NEW`], each
    /// a unit name of [`is_typed_unit_name`]'s form.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub units: Vec<String>,
    /// How many there are, those not in `units` included.
    pub total: u32,
}

/// [`PlanStatus::approved_by`] of a procedure the executor approved
/// automatically.
pub const APPROVED_AUTOMATICALLY: &str = "automatic";
/// [`PlanStatus::approved_by`] of a procedure a person's signed approval
/// approved.
pub const APPROVED_BY_SIGNATURE: &str = "signature";

/// The summary of a procedure ([`PlanStatus::summary`]), from the names of
/// its package steps in step order (`None` for a step without one). One of
/// these fixed forms:
///
/// - `no package steps`;
/// - `1 package: <name>`;
/// - `<n> packages: <name> +<n-1>`, the first package step's name;
/// - `1 package` or `<n> packages`, when that name is missing or not a
///   package name of [`is_package_token`].
///
/// Nothing else of the procedure is read, so the planner's text never
/// reaches it.
pub fn package_summary<'a>(names: impl IntoIterator<Item = Option<&'a str>>) -> String {
    let mut it = names.into_iter();
    let Some(first) = it.next() else {
        return SUMMARY_NO_PACKAGES.to_string();
    };
    let n = 1 + it.count();
    let noun = if n == 1 { "package" } else { "packages" };
    match first.filter(|s| is_package_token(s)) {
        Some(name) if n == 1 => format!("1 {noun}: {name}"),
        Some(name) => format!("{n} {noun}: {name} +{}", n - 1),
        None => format!("{n} {noun}"),
    }
}

/// [`package_summary`] for a procedure without package steps.
pub const SUMMARY_NO_PACKAGES: &str = "no package steps";

/// A `unit_inactive` check that passed with marks, or without its
/// process list read ([`PlanStatus::check_marks`]). Every field is
/// checked: a plain unit name, codes of [`check_mark::ALL`] only, and a
/// word of [`processes_read::ALL`] only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckMarks {
    /// The unit checked, a plain unit name from the procedure.
    pub unit: String,
    /// Its marks, codes of [`check_mark::ALL`], in that order, each once.
    /// Empty when the entry is there for [`CheckMarks::processes_read`]
    /// alone.
    pub marks: Vec<String>,
    /// Why the check could not list the unit's processes, a word of
    /// [`processes_read::ALL`] ([`processes_read::NOT_LOADED`]: systemd no
    /// longer had the stopped unit loaded). The check still passed; never
    /// read as 0 processes. Absent when they were read, in a state saved
    /// before it was kept, and in an answer from an older executor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub processes_read: Option<String>,
}

/// Most entries in [`PlanStatus::check_marks`].
pub const MAX_CHECK_MARKS: usize = 32;

/// The marks a passed `unit_inactive` check may carry
/// ([`PlanStatus::check_marks`]). Stable: they are never renamed; new
/// ones may be added.
pub mod check_mark {
    /// The unit is `failed`: it stopped, but stopping it ended with an
    /// error (often an exit status other than 0).
    pub const UNIT_STOPPED_FAILED: &str = "unit_stopped_failed";
    /// The unit is masked, which the procedure does not do: a change made
    /// outside it.
    pub const UNIT_MASKED: &str = "unit_masked";
    /// A unit in its `TriggeredBy` (a socket, path or timer) is not
    /// stopped, or could not be looked at, so it may be started again.
    pub const UNIT_CAN_BE_TRIGGERED: &str = "unit_can_be_triggered";
    /// Not of a check: the executor's own fetch unit
    /// (`pezate-fetch.service`) failed after the baseline only because no
    /// source could be reached, and the default check
    /// `failed_units_increased` did not count it. Kept on that unit's
    /// entry. A notice only: it changes no verdict.
    pub const OWN_FETCH_UNREACHABLE: &str = "own_fetch_unreachable";
    /// Every mark, in the order they are given.
    pub const ALL: &[&str] = &[
        UNIT_STOPPED_FAILED,
        UNIT_MASKED,
        UNIT_CAN_BE_TRIGGERED,
        OWN_FETCH_UNREACHABLE,
    ];
}

/// The words of [`CheckMarks::processes_read`]: why a passed
/// `unit_inactive` check could not list the unit's processes. Stable:
/// they are never renamed; new ones may be added. The same words as the
/// audit log's `processes_read` (`check_marks` event).
pub mod processes_read {
    /// systemd no longer had the stopped unit loaded, so its processes
    /// could not be listed.
    pub const NOT_LOADED: &str = "not_loaded";
    /// Every word, in the order they are given.
    pub const ALL: &[&str] = &[NOT_LOADED];
}

/// A procedure's diff backup, as `status` shows it. Every field is made
/// by the executor: a time, a fixed code and fixed-form lines.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiffBackupStatus {
    /// When the copy was saved, `YYYY-MM-DDTHH:MM:SSZ`.
    pub copied_at: String,
    /// The approved notice holds the sentence that a snapshot method was
    /// available but the administrator chose the diff backup.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub snapshot_available: bool,
    /// The detail of the mark `restore_safety_lost` (a fixed code),
    /// when marked: pezate will not restore it by itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub safety_lost: Option<String>,
    /// The packages found away from their version, `drift: <name>:<arch>
    /// <want>-><now>`, at most 32.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub drift: Vec<String>,
}

/// How a person kept a procedure as it is. Every field is made by the
/// executor: codes, a time, key fingerprints and a record id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeptAsIsStatus {
    /// When, from the executor's clock.
    pub at: String,
    /// Why the person kept it: `fixed_by_hand` or `accepted_as_is`.
    pub person_reason: String,
    /// The reason the procedure was `needs_attention` for.
    pub reason: String,
    /// The signer's SHA-256 key fingerprint.
    pub signer_fingerprint: String,
    /// The second signer's, with `second_signer = "other"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub second_signer_fingerprint: Option<String>,
    /// The keep record's id.
    pub approval_id: String,
}

/// Why gate 1 (boot pin, boot part) refused a procedure. Every field is a fixed code
/// of the executor's, except `package`, a package name from the host's
/// own package database or resolution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootRefused {
    /// The code: `rollback_ineffective_subvol_pinned`,
    /// `rollback_boot_config_unknown`, `boot_outside_snapshot` or
    /// `new_package_on_boot_eligible_host`.
    pub code: String,
    /// Its detail, when it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// The class of the boot part that matched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class: Option<String>,
    /// The package.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
}

/// The executor's last look at the boot configuration (gate 1, the boot pin):
/// whether a rollback by switching the default subvolume would take
/// effect on this host as far as it can read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootCheck {
    /// Whether it passed.
    pub eligible: bool,
    /// When it did not: `rollback_ineffective_subvol_pinned` or
    /// `rollback_boot_config_unknown`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// When it did not: the detail, a fixed code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Most entries kept in [`UnexpectedChanges::changes`] and
/// [`PlanStatus::units_not_running`] and [`PlanStatus::units_starting`].
pub const MAX_REPORTED: usize = 32;

/// Most unit names kept in [`RestartedOutside::units`].
pub const MAX_RESTARTED_REPORTED: usize = 64;

/// The units restarted during a run by something other than the
/// procedure ([`PlanStatus::units_restarted_outside`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestartedOutside {
    /// The first [`MAX_RESTARTED_REPORTED`] by name. Empty when
    /// `skipped`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub units: Vec<String>,
    /// How many there were in all (0 when `skipped`).
    pub count: u32,
    /// Why the comparison was not made, a code: `too_many_units` when more
    /// active service units were found than the executor reads, or the
    /// host's code when they could not be listed. Absent when it was made.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped: Option<String>,
}

/// What changed about one package other than the transaction said.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeltaKind {
    /// The installed version (`before` and `after`; absent: not
    /// installed). `expected` is the transaction's version, when the
    /// package is in it.
    Version,
    /// The package was put on hold.
    HeldAdded,
    /// The package's hold was released.
    HeldRemoved,
    /// The name became installed for several architectures with
    /// different versions.
    AmbiguousAdded,
    /// The name stopped being so.
    AmbiguousRemoved,
}

/// The state of a package the package manager left part way: the five
/// words of dpkg(1) "Package states" between not installed and installed.
/// A closed list: any other word refuses the document that carries it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PartwayState {
    /// The installation was started and not completed.
    HalfInstalled,
    /// Unpacked, not configured.
    Unpacked,
    /// Unpacked, the configuration started and not completed.
    HalfConfigured,
    /// Awaiting the trigger processing of another package.
    TriggersAwaited,
    /// Triggered, the processing not done yet.
    TriggersPending,
}

impl PartwayState {
    /// Every state, the least finished first.
    pub const ALL: [PartwayState; 5] = [
        PartwayState::HalfInstalled,
        PartwayState::Unpacked,
        PartwayState::HalfConfigured,
        PartwayState::TriggersAwaited,
        PartwayState::TriggersPending,
    ];

    /// The word, as dpkg writes it.
    pub fn as_str(self) -> &'static str {
        match self {
            PartwayState::HalfInstalled => "half-installed",
            PartwayState::Unpacked => "unpacked",
            PartwayState::HalfConfigured => "half-configured",
            PartwayState::TriggersAwaited => "triggers-awaited",
            PartwayState::TriggersPending => "triggers-pending",
        }
    }

    /// The state of the word `word`, `None` for any other word.
    pub fn from_word(word: &str) -> Option<PartwayState> {
        PartwayState::ALL.into_iter().find(|s| s.as_str() == word)
    }
}

/// One package whose state after the apply is not what the transaction
/// said.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageDelta {
    /// The package name, from the package database.
    pub name: String,
    /// What differs.
    pub kind: DeltaKind,
    /// The installed version just before the apply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<String>,
    /// The installed version just after it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    /// The state the package manager left the package in, when it is not
    /// installed after the apply (`after` is absent) because it was left
    /// part way. Absent in every other case.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_state: Option<PartwayState>,
    /// The version the transaction installs, when the package is in it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected: Option<String>,
}

/// The package changes found after an apply that the transaction did not
/// say.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnexpectedChanges {
    /// The first [`MAX_REPORTED`] by name.
    pub changes: Vec<PackageDelta>,
    /// How many there were in all.
    pub total: u32,
}

/// A package name or version as the package databases write them
/// (`[A-Za-z0-9.+~:_-]`, 1 to 128 bytes): the only ones put in an answer
/// or the audit log.
pub fn is_package_token(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".+~:_-".contains(&b))
}

/// A systemd unit name (`[A-Za-z0-9:_.\\@-]`, 1 to 255 bytes): the only ones
/// put in an answer or the audit log.
pub fn is_unit_name(s: &str) -> bool {
    (1..=255).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b":_.\\@-".contains(&b))
}

/// A unit name with its type (systemd.unit(5)): [`is_unit_name`]'s
/// characters, at most 255 bytes, a non-empty prefix and one of the unit
/// type suffixes (`.service`, `.socket`, `.device`, `.mount`,
/// `.automount`, `.swap`, `.target`, `.path`, `.timer`, `.slice`,
/// `.scope`). Escapes such as `\x2d` are kept as written, never decoded.
pub fn is_typed_unit_name(s: &str) -> bool {
    const TYPES: &[&str] = &[
        ".service",
        ".socket",
        ".device",
        ".mount",
        ".automount",
        ".swap",
        ".target",
        ".path",
        ".timer",
        ".slice",
        ".scope",
    ];
    is_unit_name(s) && TYPES.iter().any(|t| s.len() > t.len() && s.ends_with(t))
}

/// The head of the executor's audit log, as answered by `status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogPosition {
    /// The current log file.
    pub file: String,
    /// `seq` of its last line; `None` while it is empty.
    pub seq: Option<u64>,
    /// Hash of its last line, or its genesis while it is empty.
    pub hash: String,
    /// The genesis value of the first log file (`audit.jsonl`), the one
    /// the whole chain starts from; it stays the same across rotations.
    /// Absent in an answer from an older executor, from an executor
    /// whose state was first written by an older version (it never
    /// takes the value from the log itself), and while it waits on a
    /// state from a newer version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub genesis: Option<String>,
}

/// What `status` on `admin.sock` answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecStatus {
    /// The daemon's version.
    pub version: String,
    /// This host's id, for the planner's procedures.
    pub host_id: String,
    /// Whether new work is stopped.
    pub paused: bool,
    /// Why the executor paused itself (`consecutive_auto_rollbacks`),
    /// until `resume`. Absent for a person's pause, when not paused, and
    /// in an answer from an older executor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pause_reason: Option<String>,
    /// While paused by a person's `pause`: that request's uid, from its
    /// peer credentials. Absent when the executor paused itself, when not
    /// paused, and in an answer from an older executor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paused_by_uid: Option<u32>,
    /// While paused: when the pause in force began,
    /// `YYYY-MM-DDTHH:MM:SSZ` from the executor's clock. Absent while
    /// paused only for a pause read from a state saved before a pause kept
    /// its origin (who or what began it cannot be known; `paused_by_uid`
    /// is then absent too), and in an answer from an older executor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paused_at: Option<String>,
    /// While a count limit is reached (`warnings` then holds
    /// [`warning::BUDGET_EXCEEDED_APPLIES_PER_DAY`] or
    /// [`warning::BUDGET_EXCEEDED_ROLLBACKS_PER_DAY`]): when the window
    /// reopens for every limit reached, `YYYY-MM-DDTHH:MM:SSZ` from the
    /// executor's clock. Absent otherwise, when that cannot be told, and
    /// in an answer from an older executor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits_reopen_at: Option<String>,
    /// The procedure running or rolling back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub running: Option<String>,
    /// The head of the audit log (copy it elsewhere to notice a
    /// later rewrite of the whole log).
    pub log: LogPosition,
    /// Every procedure, as `list` answers them, from the same saved state
    /// as the rest of this answer.
    #[serde(default)]
    pub plans: Vec<PlanStatus>,
    /// Conditions a person should know of, as codes from [`warning::ALL`]
    /// in that order. Empty (and left out) when there are none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    /// `sha256:<hex>` of the configuration bytes the executor loaded at
    /// its start (empty bytes for a missing file:
    /// `pezate_plan_model::config_hash`). A client compares it with the
    /// file now and shows `executor_config_stale` when they differ. Absent
    /// in an answer from an older executor, and while it waits on a state
    /// from a newer version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_sha256: Option<String>,
    /// When the executor loaded that configuration,
    /// `YYYY-MM-DDTHH:MM:SSZ` from its clock. Absent when
    /// [`ExecStatus::config_sha256`] is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_loaded_at: Option<String>,
    /// The host's protection level as the configuration loaded at start
    /// declares it: a code of
    /// [`pezate_plan_model::protection_level::CODES`] (`PL0` to `PL3`,
    /// `not_declared`, `invalid`), never the raw value. Absent in an
    /// answer from an older executor, and while it waits on a state from
    /// a newer version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protection_level: Option<String>,
    /// When the executor last saw the planner's audit chain start again:
    /// a `submit` carried another genesis value than the one it
    /// remembered (`audit_chain_restarted` in its audit log),
    /// `YYYY-MM-DDTHH:MM:SSZ` from its clock. While set, `warnings` holds
    /// [`warning::PLANNER_CHAIN_RESTARTED`]. Absent when it never did,
    /// and in an answer from an older executor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub planner_chain_restarted_at: Option<String>,
    /// How many procedures wait in `pending` with no auditor result after
    /// the executor's limit (`audit_overdue` in its audit log, and a
    /// notification each): the auditor is likely not running. They are
    /// neither approved nor refused for it. Absent when there are none,
    /// and in an answer from an older executor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_overdue: Option<u64>,
    /// The code of the last read-only check, failed, that the executor
    /// may take a snapshot (snapper `GetConfig`, made at its start and
    /// again for each procedure submitted): [`warning::SNAPSHOT_NOT_PERMITTED`]
    /// when snapper refuses the executor's user (then also in `warnings`),
    /// otherwise the code of why snapper could not be asked
    /// (`snapper_not_running`, `bus_unavailable`, `no_reply`, ...). Absent
    /// when the last check succeeded, and in an answer from an older
    /// executor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_check: Option<String>,
    /// [`warning::BTRFS_NOT_FOUND`] when the executor's last look (at its
    /// start, and again for each procedure submitted) found neither
    /// `/usr/bin/btrfs` nor `/usr/sbin/btrfs` (then also in `warnings`).
    /// Absent when it found one, and in an answer from an older executor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub btrfs_check: Option<String>,
    /// The executor's last look at the boot configuration (at its start,
    /// and again for each procedure submitted and before each run).
    /// Absent before the first look, and in an answer from an older
    /// executor (`pezate status` then prints `Rollback: not checked`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_check: Option<BootCheck>,
    /// The stored hand-offs (stage 2: prepared for a person to run,
    /// never applied by pezate), from the same saved state. Empty (and
    /// left out) when there are none, and in an answer from an older
    /// executor.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hand_offs: Vec<crate::HandOffStatus>,
    /// While `warnings` holds [`warning::PACKAGE_IN_REVIEWED_PLAN`]: the
    /// id of the waiting procedure under review for which the planner's
    /// newer procedure was refused. Absent otherwise, and in an answer
    /// from an older executor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held_for_review: Option<String>,
    /// Automatic approval, when the configuration asks for it
    /// (`approval.mode = "auto-low-risk"`). Absent otherwise, and in an
    /// answer from an older executor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_approval: Option<AutoApprovalStatus>,
    /// While the free space of the file system holding the executor's
    /// audit log is low (it went below the floor the executor keeps for
    /// it and is not yet the floor plus 64 MiB again): nothing new
    /// starts. Absent otherwise (left out of the answer, not sent as
    /// null), and in an answer from an older executor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_log_space: Option<AuditLogSpace>,
    /// The restore method the executor itself runs with: a word of
    /// [`RESTORE_BACKENDS`], from the settings it made of the
    /// configuration it loaded at its start (`snapshot.backend`; a
    /// missing file or key is `snapper`). It is what the executor uses
    /// until its next start, whatever the file says now, and it does not
    /// say that a restore point can be taken on this host
    /// (`snapshot_check`, `btrfs_check` and `boot_check` say that).
    /// Absent in an answer from an older executor, and while it waits on
    /// a state from a newer version; a client then shows no method and
    /// does not read one from the configuration file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore_backend: Option<String>,
}

/// The code of [`AuditLogSpace::code`], and of the executor's refusals
/// while the free space of its audit log's file system is below the
/// floor.
pub const LOG_SPACE_LOW: &str = "log_space_low";

/// The free space of the file system holding the executor's audit log,
/// while it is low.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditLogSpace {
    /// The fixed code of the state: [`LOG_SPACE_LOW`].
    pub code: String,
    /// Bytes free to unprivileged users at the executor's last reading.
    pub free_bytes: u64,
    /// The floor: the state turns low when the free bytes go below it,
    /// and ends when they are at least the floor plus 64 MiB.
    pub floor_bytes: u64,
}

/// Whether automatic approval is in force, as the executor last read its
/// policy and its audit log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoApprovalStatus {
    /// The signed policy is in force: a low-risk security update may be
    /// approved without a person.
    pub in_force: bool,
    /// The executor's security-update gate can find a security update.
    /// While it cannot (a system other than Ubuntu 24.04, or the archive
    /// keyring or gpgv missing), no update qualifies and every procedure waits for a person, even with the
    /// policy in force. Looked at with every read of the policy, so as of
    /// `read_at` or later. Absent (an older executor) reads as false.
    #[serde(default)]
    pub gate_ready: bool,
    /// Why not, a fixed code (`policy_missing`, `auto_stopped`, ...);
    /// absent when in force, and before the policy was first read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// With `code` `auto_stopped`: why automatic approval stopped, one
    /// fixed code of a closed list (`audit_chain_restarted`,
    /// `auto_unfinished_at_start`, `auto_post_check_failed`,
    /// `auto_deb_unverified`, `auto_facts_changed`, `auto_plan_failed`).
    /// Absent otherwise (left out of the answer, not sent as null), and
    /// in an answer from an older executor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_reason: Option<String>,
    /// When the policy in force ends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
    /// When the executor last read the policy, from its clock (it reads
    /// it again at least every minute). Absent before the first read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_at: Option<String>,
    /// Automatic applies started in the last 24 hours.
    pub count_24h: u64,
    /// The most in 24 hours.
    pub max_24h: u64,
}

/// The codes in [`ExecStatus::warnings`]. Stable: they are never renamed;
/// new ones may be added. [`STATE_INSIDE_SNAPSHOT`],
/// [`STATE_LOCATION_UNKNOWN`], [`POLKIT_RULES_NOT_APPLIED`] and
/// [`POLKIT_RULES_OUTDATED`] are also the codes with which the executor
/// refuses an approval (`request_refused`) while they hold;
/// [`STATE_FROM_NEWER_VERSION`] the code with which it refuses every
/// request but `status`.
pub mod warning {
    /// The executor's state file was written by a newer pezate than the
    /// one running, most likely because an update of pezate was rolled
    /// back while the state, outside the snapshot, stayed new. The
    /// executor waits: it writes neither its state nor its audit log,
    /// answers only `status`, and refuses every other request with this
    /// code until pezate is updated again. When given, it is the only
    /// warning: the rest of the `status` answer is empty.
    pub const STATE_FROM_NEWER_VERSION: &str = "state_from_newer_version";
    /// The executor's state or audit log directory is in the same btrfs
    /// subvolume as `/`, which the snapshot holds: a rollback would rewind
    /// them. No new run starts.
    pub const STATE_INSIDE_SNAPSHOT: &str = "state_inside_snapshot";
    /// Whether the state and audit log directories are outside the
    /// snapshot could not be measured. No new run starts.
    pub const STATE_LOCATION_UNKNOWN: &str = "state_location_unknown";
    /// `/var/log/journal` is in the same subvolume as `/`: the journal copy
    /// of the audit log head is rewound by a rollback. Nothing is stopped.
    pub const JOURNAL_INSIDE_SNAPSHOT: &str = "journal_inside_snapshot";
    /// A procedure was rolled back: `/etc/pezate`, which stays in the root
    /// subvolume, is back as it was at the snapshot, so a signer key
    /// removed after the snapshot may be configured again.
    pub const SIGNER_KEYS_MAY_HAVE_REVERTED: &str = "signer_keys_may_have_reverted";
    /// The approvers' key set in force is empty: `signers.d` is missing,
    /// holds no key file, or could not be read at the last check. Every
    /// signature is then refused (`unknown_signer`, or
    /// `signers_unreadable` for a failed read), which fails closed; the
    /// executor keeps running and nothing else is refused. Cleared as soon
    /// as a read finds a key (before each signature is verified), with no
    /// restart. Given while so.
    pub const NO_APPROVER_KEYS: &str = "no_approver_keys";
    /// `/etc/pezate/polkit-applied` is missing, unreadable or not a valid
    /// record: the polkit rules may not have been generated from the
    /// configuration. Nothing new is approved or run until root runs
    /// `pezate-config-apply`; no restart is needed.
    pub const POLKIT_RULES_NOT_APPLIED: &str = "polkit_rules_not_applied";
    /// `/etc/pezate/polkit-applied` records rules generated from other rule
    /// inputs (units, health-check profiles) than the configuration the
    /// executor loaded, or from another template version. Nothing new is
    /// approved or run until they match again.
    pub const POLKIT_RULES_OUTDATED: &str = "polkit_rules_outdated";
    /// The executor is paused while a procedure is `verifying`. The pause
    /// stops new plans only: that procedure's second health check still
    /// runs when due (`second_check_due`), and a failed check still rolls
    /// it back by itself (with `[rollback] mode = "auto"`).
    pub const SECOND_CHECK_PAUSED: &str = "second_check_paused";
    /// A procedure was rolled back and, after the reboot, some units of
    /// its baseline were not active. The executor does not start them; the
    /// procedure's `units_not_running` names them.
    pub const UNITS_NOT_RUNNING_AFTER_ROLLBACK: &str = "units_not_running_after_rollback";
    /// A procedure was rolled back and, after the reboot, some units of
    /// its baseline were still starting: not running yet. The procedure's
    /// `units_starting` names them; check again shortly.
    pub const UNITS_STARTING_AFTER_ROLLBACK: &str = "units_starting_after_rollback";
    /// The sha256 of `/etc/machine-id` differs from the one the executor
    /// recorded at its first start: the disk was most likely copied from
    /// another machine, which then has the same host id. Plans and
    /// approvals made for that machine carry this host id too. Nothing is
    /// refused and the host id is not changed. Also given in the `show`
    /// answer, where the signer looks.
    pub const HOST_ID_CLONED: &str = "host_id_cloned";
    /// At its start the executor found no host id file for the root
    /// runner (`/var/lib/pezate-runner/host_id`, root's, written when the
    /// package is installed or reconfigured): the file, or a directory on
    /// the way to it, does not exist (`ENOENT`, and nothing else). The
    /// executor started with the host id in its state, but the runner
    /// refuses every script step (`wrong_host`). Given until a start finds
    /// the file usable: with the executor running, as root run
    /// `dpkg-reconfigure pezate`, then restart the executor. A path that
    /// is there in any form but is not usable is
    /// [`RUNNER_HOST_ID_UNTRUSTED`] instead, since the package does not
    /// change a path that is already there.
    pub const RUNNER_HOST_ID_MISSING: &str = "runner_host_id_missing";
    /// At its start the executor found the root runner's host id file
    /// (`/var/lib/pezate-runner/host_id`) there but not as the package
    /// left it: a symbolic link (at the file or on the way), not a regular
    /// file (a directory, FIFO, socket or device), not readable or under a
    /// directory that may not be searched, under a path part that is not
    /// a directory, owned by another user than root, writable by group or
    /// others, not of the exact form, or not readable for another reason.
    /// A mistake as root or an attacker made it so. The executor started
    /// with the host id in its state, but the runner refuses every script
    /// step (`wrong_host`). Given until a start finds the file usable.
    /// The package does not change a file that is already there: check
    /// who changed it, remove it, and with the executor running, as root
    /// run `dpkg-reconfigure pezate`, then restart the executor. The
    /// start's `daemon_start` event names what was wrong
    /// (`runner_host_id_reason`).
    pub const RUNNER_HOST_ID_UNTRUSTED: &str = "runner_host_id_untrusted";
    /// The running kernel's image is older than the newest installed
    /// image of the same flavour (`linux-image-<release>`, from the dpkg
    /// status): kernel fixes in the newer image take effect only after a
    /// reboot into it. Read only; nothing is refused, and pezate does not
    /// reboot for it. Not given when the running kernel or its image could
    /// not be told. Also given in the `show` answer.
    pub const RUNNING_KERNEL_OLDER: &str = "running_kernel_older";
    /// `openat2` answered `ENOSYS` (an old kernel, or the seccomp filter of
    /// systemd's `RestrictSUIDSGID=yes`), so the executor opened paths one
    /// component at a time instead, with the same checks: no link is
    /// followed and nothing outside the start is reached. Nothing is
    /// refused; the code says which way files are opened. Equal to
    /// `pezate_safe_open::FALLBACK_CODE`.
    pub const OPENAT2_FALLBACK: &str = "openat2_fallback";
    /// A `submit` carried another genesis value of the planner's audit
    /// chain than the one the executor remembered: the planner's log and
    /// genesis file were removed or replaced, and it started a new chain.
    /// Nothing is refused; [`super::ExecStatus::planner_chain_restarted_at`]
    /// says when, and the executor's audit log holds both values
    /// (`audit_chain_restarted`).
    pub const PLANNER_CHAIN_RESTARTED: &str = "planner_chain_restarted";
    /// snapper refuses the executor's user (`pezate-exec` is not in the
    /// root config's `ALLOW_USERS`), as a read-only check at the start or
    /// at the last `submit` found: every procedure would stop at its
    /// snapshot step, so `submit` refuses them with this code before
    /// anyone approves. Cleared by the next check that succeeds; no
    /// restart is needed. [`super::ExecStatus::snapshot_check`] holds it
    /// too.
    pub const SNAPSHOT_NOT_PERMITTED: &str = "snapshot_not_permitted";
    /// Neither `/usr/bin/btrfs` nor `/usr/sbin/btrfs` is an executable
    /// regular file, as the executor found at its start or at the last
    /// `submit` (it looks, never runs it): the root rollback helper could
    /// not read the default subvolume, so no rollback could run, and
    /// `submit` refuses every procedure with this code. Cleared by the
    /// next look that finds it; no restart is needed.
    /// [`super::ExecStatus::btrfs_check`] holds it too.
    pub const BTRFS_NOT_FOUND: &str = "btrfs_not_found";
    /// A procedure is `needs_attention` with the reason
    /// `rollback_outcome_unknown`: its rollback switch may or may not have
    /// happened (the helper started `snapper rollback`, or could not verify
    /// the default subvolume it left). A person checks the default
    /// subvolume before the next reboot. Given while such a procedure is
    /// there.
    pub const ROLLBACK_OUTCOME_UNKNOWN: &str = "rollback_outcome_unknown";
    /// The configuration sets `snapshot.backend = "none"` (no restore
    /// point). This version reads it and binds it into the approval
    /// records, but does not accept it for a run yet: procedures can be
    /// shown and approved, and every one is refused before step 0 with the
    /// same code, nothing changed. Given while the setting is there.
    pub const BACKEND_NONE_NOT_READY: &str = "backend_none_not_ready";
    /// The configuration sets `snapshot.backend = "diff-backup"` with
    /// `approval.mode = "auto-low-risk"`: the diff backup restores only
    /// part of the host, so nothing is approved automatically and every
    /// procedure waits for a person, as with `manual`. Given while the
    /// setting is there.
    pub const AUTO_RESTORE_PARTIAL: &str = "auto_restore_partial";
    /// A procedure with a diff backup is marked `restore_safety_lost`
    /// (its transaction did not land as the copy covers, or its restore
    /// did not finish): pezate will not restore it by itself, and a
    /// person restores it by hand from the copy (`status` shows the
    /// command). Given while such a procedure is there.
    pub const DIFF_MANUAL_RESTORE_NEEDED: &str = "diff_manual_restore_needed";
    /// The configuration sets `snapshot.backend = "diff-backup"` on a host
    /// where a snapshot method is available (`/` is btrfs): the
    /// administrator's choice is kept, and every approval shows the risk
    /// sentence. Given while it is so at the executor's start.
    pub const DIFF_BACKUP_CHOSEN_OVER_SNAPSHOT: &str = "diff_backup_chosen_over_snapshot";
    /// The configuration the executor loaded sets `snapshot.retain_days`
    /// above 7 days, the root rollback helper's fixed window: it is read
    /// as 7, and a snapshot older than that is still refused for a
    /// rollback (`snapshot_too_old`). Nothing else changes; the executor
    /// starts as usual. Given while the setting is there.
    pub const RETAIN_DAYS_ROUNDED: &str = "retain_days_rounded";
    /// The executor's last look at the boot configuration (gate 1, the boot pin,
    /// at its start, V1, `show` and V2) found `/` mounted from another
    /// subvolume than the top level of its btrfs file system: usually the
    /// host was rolled back once and now runs from a snapshot. pezate has
    /// not checked that a rollback takes effect in that layout, so gate 1
    /// refuses every new procedure (`rollback_ineffective_subvol_pinned`,
    /// detail `next_update_pins`). Given while that look says so; a person
    /// brings the system back to its normal layout (`/` on the top level),
    /// or reinstalls it, before pezate applies plans again. Not stored: the
    /// executor looks again at each start.
    pub const HOST_ROLLED_BACK_NOT_APPLYING: &str = "host_rolled_back_not_applying";
    /// The configuration the executor loaded does not declare this host
    /// `PL0` or `PL1` (`[host] protection_level`: another level, none, or
    /// a value that is not a level, all treated as `PL2`). This preview
    /// applies procedures only on hosts declared `PL0` or `PL1`, so
    /// `submit` refuses every procedure, and one approved earlier is
    /// refused before step 0, with the same code. Given while so.
    /// [`super::ExecStatus::protection_level`] says what is declared.
    pub const PROTECTION_LEVEL_NOT_PREVIEW: &str =
        pezate_plan_model::protection_level::PROTECTION_LEVEL_NOT_PREVIEW;
    /// Five procedures (the executor's fixed limit) entered `running` in
    /// the last 24 hours by the executor's clock: no new one starts. An
    /// approved procedure waits, still approved, and runs once the window
    /// reopens ([`super::ExecStatus::limits_reopen_at`]). Rollbacks are
    /// never held. Given while so.
    pub const BUDGET_EXCEEDED_APPLIES_PER_DAY: &str = "budget_exceeded_applies_per_day";
    /// Three rollbacks (the executor's fixed limit, every path together)
    /// started in the last 24 hours by the executor's clock: no new
    /// procedure starts, as with [`BUDGET_EXCEEDED_APPLIES_PER_DAY`].
    /// Rollbacks themselves are never held or refused for it. Given while
    /// so.
    pub const BUDGET_EXCEEDED_ROLLBACKS_PER_DAY: &str = "budget_exceeded_rollbacks_per_day";
    /// The executor paused itself after two automatic rollbacks in a row
    /// with no procedure `done` between them (both rollbacks went ahead).
    /// Nothing new starts until a person runs `pezate resume`; a restart
    /// or the time does not clear it. Also
    /// [`super::ExecStatus::pause_reason`]. Given while so.
    pub const CONSECUTIVE_AUTO_ROLLBACKS: &str = "consecutive_auto_rollbacks";
    /// A procedure is `running`, `verifying` or `rolling_back` and the
    /// executor's look at `/boot` (its entries' types, sizes and times,
    /// never their content; GRUB's environment block aside) at the end of
    /// its steps differed from the look at step 0: on a host where `/boot`
    /// is not rolled back, an automatic rollback of it will stop and ask a
    /// person (the root helper compares `/boot` again before switching, and
    /// decides). A notice only, read by the executor, which a compromised
    /// executor could hide. Given while so.
    pub const BOOT_INVENTORY_CHANGED: &str = "boot_inventory_changed";
    /// A procedure is `awaiting_reboot` and, since its rollback switched,
    /// the executor's periodic look at `/boot` and the module directories
    /// found them changed (for example a kernel installed outside pezate):
    /// the next boot could start the old system with new boot files.
    /// Nothing is cancelled by itself; a person decides before rebooting.
    /// Given while so, until the reboot.
    pub const BOOT_CHANGED_WHILE_AWAITING_REBOOT: &str = "boot_changed_while_awaiting_reboot";
    /// A procedure is `awaiting_reboot` and the executor's periodic look
    /// at `/boot` could not be taken at its last try (past its bounds,
    /// unreadable, changing between two reads, or the boot id unreadable):
    /// [`BOOT_CHANGED_WHILE_AWAITING_REBOOT`] cannot be told meanwhile.
    /// Cleared by the next look that is taken. Given while so.
    pub const BOOT_WATCH_UNAVAILABLE: &str = "boot_watch_unavailable";
    /// A look at `/boot` the executor relies on holds a fixed mark for a
    /// directory under it that could not be looked at: the look right
    /// after the switch of a procedure `awaiting_reboot` (until a later
    /// look finds `/boot` changed, or the reboot), or the look at the end
    /// of the steps of a procedure `running`, `verifying` or
    /// `rolling_back`. A change under that directory would not be seen, so
    /// the absence of [`BOOT_CHANGED_WHILE_AWAITING_REBOOT`] or
    /// [`BOOT_INVENTORY_CHANGED`] tells only that the parts of `/boot` that
    /// could be looked at did not change. Given while so.
    pub const BOOT_WATCH_PARTIAL: &str = "boot_watch_partial";
    /// The planner's newer procedure for a package was refused because a
    /// waiting procedure with that package is being reviewed: `show`
    /// issued a record for it that can still be signed, so the executor
    /// did not replace it. [`super::ExecStatus::held_for_review`] names
    /// the procedure under review. Given while that record is in force;
    /// the planner offers its procedure again later.
    pub const PACKAGE_IN_REVIEWED_PLAN: &str = "package_in_reviewed_plan";
    /// The executor replaced 8 waiting procedures by newer ones for the
    /// same packages in the last 24 hours, its fixed limit: until the
    /// window reopens a further one is refused and the older procedure
    /// stays, still open to approval. Given while so.
    pub const TOO_MANY_SUPERSEDED: &str = "too_many_superseded";

    /// Every code, in the order `status` lists them.
    pub const ALL: &[&str] = &[
        STATE_FROM_NEWER_VERSION,
        STATE_INSIDE_SNAPSHOT,
        STATE_LOCATION_UNKNOWN,
        JOURNAL_INSIDE_SNAPSHOT,
        SIGNER_KEYS_MAY_HAVE_REVERTED,
        NO_APPROVER_KEYS,
        POLKIT_RULES_NOT_APPLIED,
        POLKIT_RULES_OUTDATED,
        SECOND_CHECK_PAUSED,
        UNITS_NOT_RUNNING_AFTER_ROLLBACK,
        UNITS_STARTING_AFTER_ROLLBACK,
        HOST_ID_CLONED,
        RUNNER_HOST_ID_MISSING,
        RUNNER_HOST_ID_UNTRUSTED,
        RUNNING_KERNEL_OLDER,
        PLANNER_CHAIN_RESTARTED,
        SNAPSHOT_NOT_PERMITTED,
        BTRFS_NOT_FOUND,
        ROLLBACK_OUTCOME_UNKNOWN,
        BACKEND_NONE_NOT_READY,
        AUTO_RESTORE_PARTIAL,
        DIFF_MANUAL_RESTORE_NEEDED,
        DIFF_BACKUP_CHOSEN_OVER_SNAPSHOT,
        RETAIN_DAYS_ROUNDED,
        HOST_ROLLED_BACK_NOT_APPLYING,
        PROTECTION_LEVEL_NOT_PREVIEW,
        BUDGET_EXCEEDED_APPLIES_PER_DAY,
        BUDGET_EXCEEDED_ROLLBACKS_PER_DAY,
        CONSECUTIVE_AUTO_ROLLBACKS,
        BOOT_INVENTORY_CHANGED,
        BOOT_CHANGED_WHILE_AWAITING_REBOOT,
        BOOT_WATCH_UNAVAILABLE,
        BOOT_WATCH_PARTIAL,
        PACKAGE_IN_REVIEWED_PLAN,
        TOO_MANY_SUPERSEDED,
        OPENAT2_FALLBACK,
    ];
}

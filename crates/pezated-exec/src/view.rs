// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! What the daemon reads back from the executor's saved state, and the
//! audit events made by comparing two saves.
//!
//! The executor hands its whole state to [`pezate_exec::Host::persist`] on
//! every change. The daemon reads a few fields of it (ids, hashes, states,
//! the step and snapshot), compares them with the last save and writes one
//! audit event per change before the state reaches the disk. Events hold
//! codes, hashes, numbers and uids, and the package names and versions and
//! unit names the executor measured on the machine (checked for their
//! form): never the procedure, the planner's explanation, a reason typed
//! by a person, or a plan id (which the planner chose).

use pezate_ipc::{
    is_package_token, is_unit_name, AuditResult, PendingPlan, RestartedOutside, State,
    UnexpectedChanges, MAX_REPORTED, MAX_RESTARTED_REPORTED,
};
use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::event_kind;
pub use crate::notify::Note;

/// The fields of the executor's saved state the daemon uses. Unknown fields
/// are ignored here; the executor itself reads its state strictly.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct View {
    /// The procedures.
    #[serde(default)]
    pub plans: Vec<PlanView>,
    /// Whether new work is stopped.
    #[serde(default)]
    pub paused: bool,
    /// The planner's audit chain, once a `submit` named it.
    #[serde(default)]
    pub planner_chain: Option<PlannerChainView>,
    /// Why the executor paused itself, until `resume`.
    #[serde(default)]
    pub pause_reason: Option<String>,
    /// The count limits holding an approved procedure, if any.
    #[serde(default)]
    pub limit_hold: Option<LimitHoldView>,
    /// The hand-offs (stage 2), stored apart from the procedures.
    #[serde(default)]
    pub hand_offs: Vec<HandOffView>,
    /// The uid of the person whose `pause` began the pause in force.
    #[serde(default)]
    pub paused_by_uid: Option<u32>,
    /// When the pause in force began, from the executor's clock.
    #[serde(default)]
    pub paused_at: Option<String>,
}

/// Who rejected a procedure, when, and whether it was approved then.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct RejectedView {
    /// When, from the executor's clock.
    #[serde(default)]
    pub at: Option<String>,
    /// The requester's uid.
    #[serde(default)]
    pub by_uid: Option<u32>,
    /// Whether it was `approved`.
    #[serde(default)]
    pub was_approved: bool,
}

/// One hand-off as saved: what the daemon reads of it. The procedure's
/// bytes, its paths and its package names are not read.
#[derive(Debug, Clone, Deserialize)]
pub struct HandOffView {
    /// The plan id.
    pub plan_id: String,
    /// Hash of the stored procedure.
    pub plan_hash: String,
    /// Its state.
    pub state: pezate_ipc::HandOffState,
    /// Why it is a hand-off.
    #[serde(default)]
    pub reasons: Vec<String>,
    /// The executor's codes that led to the reasons.
    #[serde(default)]
    pub causes: Vec<String>,
    /// The fixed details of some causes; only those of the executor's
    /// closed lists are given ([`HandOffView::details`]).
    #[serde(default)]
    pub details: Vec<pezate_ipc::CauseDetail>,
    /// The places outside the restore scope; only counted here.
    #[serde(default)]
    pub outside_scope: Vec<serde::de::IgnoredAny>,
    /// The packages not installed yet; only counted here.
    #[serde(default)]
    pub new_packages: Vec<serde::de::IgnoredAny>,
    /// When it was stored.
    #[serde(default)]
    pub stored_at: String,
    /// The procedure's expiry.
    #[serde(default)]
    pub expires_at: String,
    /// How many times it was handed out.
    #[serde(default)]
    pub fetched: u32,
}

impl HandOffView {
    fn codes(v: &[String]) -> Vec<String> {
        v.iter().filter(|c| is_code(c)).cloned().collect()
    }

    /// The details whose cause is one of its causes and whose detail is
    /// of that cause's closed list
    /// ([`pezate_exec::boot::hand_off_detail_ok`]): never outside text.
    fn details(&self) -> Vec<pezate_ipc::CauseDetail> {
        self.details
            .iter()
            .filter(|d| {
                pezate_exec::boot::hand_off_detail_ok(&d.cause, &d.detail)
                    && self.causes.contains(&d.cause)
            })
            .cloned()
            .collect()
    }

    pub(crate) fn status(&self) -> pezate_ipc::HandOffStatus {
        let time = |t: &str| {
            Some(t.to_string())
                .filter(|t| pezate_auditlog::is_timestamp(t))
                .unwrap_or_default()
        };
        pezate_ipc::HandOffStatus {
            plan_id: self.plan_id.clone(),
            plan_hash: self.plan_hash.clone(),
            state: self.state,
            reasons: HandOffView::codes(&self.reasons),
            causes: HandOffView::codes(&self.causes),
            details: self.details(),
            stored_at: time(&self.stored_at),
            expires_at: time(&self.expires_at),
            fetched: self.fetched,
        }
    }
}

/// The count limits holding an approved procedure, as saved.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct LimitHoldView {
    /// The limits reached (`applies_per_day`, `rollbacks_per_day`).
    #[serde(default)]
    pub kinds: Vec<String>,
    /// When the window reopens for all of them.
    #[serde(default)]
    pub until: Option<String>,
}

/// The planner's audit chain as saved by the executor.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct PlannerChainView {
    /// The genesis value remembered.
    #[serde(default)]
    pub genesis: String,
    /// When another one was last seen.
    #[serde(default)]
    pub restarted_at: Option<String>,
    /// The one remembered before.
    #[serde(default)]
    pub previous: Option<String>,
    /// The hash of the procedure the new one came with.
    #[serde(default)]
    pub plan_hash: Option<String>,
}

/// One procedure as saved.
#[derive(Debug, Clone, Deserialize)]
pub struct PlanView {
    /// The procedure; only its id is read.
    pub proc: ProcView,
    /// Hash of the stored procedure.
    pub plan_hash: String,
    /// Its state.
    pub state: State,
    /// The auditor's result, once received.
    #[serde(default)]
    pub auditor: Option<AuditResult>,
    /// The step about to run or running.
    #[serde(default)]
    pub step: Option<usize>,
    /// The snapshot taken when running started.
    #[serde(default)]
    pub snapshot: Option<String>,
    /// Why it stopped, a code made by the executor.
    #[serde(default)]
    pub reason: Option<String>,
    /// The code of the failure that stopped the run, kept when the reason
    /// becomes the rollback's code.
    #[serde(default)]
    pub failure: Option<String>,
    /// When the approval completed, from the executor's clock.
    #[serde(default)]
    pub approved_at: Option<String>,
    /// The wait for the second health check, once the steps passed.
    #[serde(default)]
    pub verify: Option<VerifyView>,
    /// Who rejected it, once `rejected`.
    #[serde(default)]
    pub rejected: Option<RejectedView>,
    /// What the default health checks compare with, measured at the
    /// snapshot step.
    #[serde(default)]
    pub baseline: Option<BaselineView>,
    /// The package changes found after the apply that the transaction did
    /// not say.
    #[serde(default)]
    pub unexpected: Option<UnexpectedChanges>,
    /// After a rollback confirmed at the reboot: the baseline's units that
    /// were not active.
    #[serde(default)]
    pub units_not_running: Vec<String>,
    /// After a rollback confirmed at the reboot: the baseline's units that
    /// were still starting.
    #[serde(default)]
    pub units_starting: Vec<String>,
    /// The manual rollback a person signed, once accepted.
    #[serde(default)]
    pub manual_rollback: Option<ManualRollbackView>,
    /// With `second_signer = "other"`: the first keep signature, until the
    /// second comes.
    #[serde(default)]
    pub keep_first: Option<KeepFirstView>,
    /// The keep a person signed, once accepted (the plan is then `done`).
    #[serde(default)]
    pub kept_as_is: Option<pezate_exec::KeptAsIs>,
    /// The automatic approval, when it was approved so.
    #[serde(default)]
    pub auto: Option<pezate_exec::auto::AutoApproval>,
    /// Why it was not, or no longer is, approved automatically.
    #[serde(default)]
    pub auto_note: Option<pezate_exec::auto::AutoNote>,
    /// What step 0 left to return to when no snapshot was taken.
    #[serde(default)]
    pub restore_point: Option<pezate_exec::RestorePoint>,
    /// A diff backup's mark `restore_safety_lost`: its detail.
    #[serde(default)]
    pub safety_lost: Option<String>,
    /// A diff backup's `drift:` lines.
    #[serde(default)]
    pub diff_drift: Vec<String>,
    /// After the steps passed: the services restarted meanwhile by
    /// something other than the procedure, or why that was not compared.
    #[serde(default)]
    pub units_restarted_outside: Option<RestartedOutside>,
    /// The `unit_inactive` checks that passed with marks.
    #[serde(default)]
    pub check_marks: Vec<pezate_ipc::CheckMarks>,
    /// When it was accepted, from the executor's clock.
    #[serde(default)]
    pub pending_since: Option<String>,
    /// When it was marked overdue for the auditor's result.
    #[serde(default)]
    pub audit_overdue_at: Option<String>,
    /// The package whose installed version changed before running.
    #[serde(default)]
    pub installed_changed: Option<pezate_exec::InstalledChanged>,
    /// Why gate 1 made it `invalid` before running.
    #[serde(default)]
    pub boot_refusal: Option<pezate_ipc::BootRefused>,
    /// The running kernel's release after a rollback ended in
    /// `rollback_kernel_mismatch`.
    #[serde(default)]
    pub kernel_release: Option<String>,
    /// The `config_test` profile that failed, or could not be run, before
    /// running (`healthcheck_failed_before`, `healthcheck_not_run_before`),
    /// and the host's code.
    #[serde(default)]
    pub healthcheck_before: Option<pezate_exec::HealthcheckBefore>,
    /// After the reboot of a rollback ended in `rollback_unverified`
    /// because the audit log did not confirm it: which way it did not
    /// ([`pezate_exec::LANDING_DETAILS`]).
    #[serde(default)]
    pub landing_detail: Option<String>,
    /// The executor's look at the boot files right after the snapshot.
    #[serde(default)]
    pub boot_inventory: Option<String>,
    /// The btrfs ID of the subvolume mounted as `/`, read at step 0 and
    /// saved with the snapshot.
    #[serde(default)]
    pub default_subvol_id: Option<u64>,
    /// That subvolume's path from the top level.
    #[serde(default)]
    pub default_subvol_path: Option<String>,
    /// The hash of the approvers' key files read again just before the
    /// snapshot, against which the approval was verified then.
    #[serde(default)]
    pub signers_at_snapshot: Option<String>,
    /// The same look at the end of the steps.
    #[serde(default)]
    pub boot_inventory_after: Option<String>,
    /// Why it could not be taken ([`apply_end_look_code_ok`]).
    #[serde(default)]
    pub boot_inventory_after_unavailable: Option<String>,
    /// The two differ.
    #[serde(default)]
    pub boot_inventory_changed: bool,
    /// The look at the end of the steps holds a mark for a directory
    /// under `/boot` that could not be looked at.
    #[serde(default)]
    pub boot_inventory_after_partial: bool,
    /// The look right after a rollback switched and waits for the reboot.
    #[serde(default)]
    pub boot_inventory_at_switch: Option<String>,
    /// That look holds a mark for a directory under `/boot` that could
    /// not be looked at.
    #[serde(default)]
    pub boot_inventory_at_switch_partial: bool,
    /// Why that look could not be taken
    /// ([`pezate_exec::BOOT_LOOK_FAILURES`]).
    #[serde(default)]
    pub boot_inventory_at_switch_unavailable: Option<String>,
    /// What replaced it, once `superseded`.
    #[serde(default)]
    pub superseded_by: Option<pezate_exec::SupersededBy>,
    /// The ids of the waiting procedures it replaced when accepted.
    #[serde(default)]
    pub supersedes: Vec<String>,
    /// After a rollback ended in `rollback_outcome_unknown`: the snapshot
    /// numbers the helper listed as newer than before its switch.
    #[serde(default)]
    pub left_behind: Option<Vec<u32>>,
    /// Why they are missing or not all there.
    #[serde(default)]
    pub left_behind_unread: Option<String>,
    /// What failed the default check `failed_units_increased`.
    #[serde(default)]
    pub failed_units_new: Option<FailedUnitsNewView>,
    /// Why the default check `failed_units_increased` passed without
    /// comparing every name.
    #[serde(default)]
    pub failed_units_notice: Option<String>,
    /// The units failed at the baseline found failed again in another run.
    #[serde(default)]
    pub failed_units_again: Option<FailedUnitsAgainView>,
    /// A later look while `awaiting_reboot` differed from it.
    #[serde(default)]
    pub boot_changed_while_awaiting_reboot: bool,
    /// The look that found that change.
    #[serde(default)]
    pub boot_inventory_watched: Option<String>,
    /// Its stage when not an ordinary Depth-A one
    /// ([`pezate_ipc::Stage::ApplyIrreversible`]).
    #[serde(default)]
    pub stage: Option<pezate_ipc::Stage>,
    /// Why it has that stage.
    #[serde(default)]
    pub stage_reasons: Vec<String>,
}

impl PlanView {
    /// Whether it is Depth-A (irreversible apply), compared as a whole
    /// value.
    pub fn irreversible(&self) -> bool {
        self.stage == Some(pezate_ipc::Stage::ApplyIrreversible)
    }

    /// Its stage reasons as answered: only codes of
    /// [`pezate_ipc::hand_off::IRREVERSIBLE_REASONS`], and only with the
    /// stage; [`pezate_ipc::hand_off::RESTORE_DISABLED_BY_ADMIN`] is
    /// always there for Depth-A (irreversible apply).
    pub fn shown_stage_reasons(&self) -> Vec<String> {
        if !self.irreversible() {
            return Vec::new();
        }
        let mut out = vec![pezate_ipc::hand_off::RESTORE_DISABLED_BY_ADMIN.to_string()];
        for r in &self.stage_reasons {
            if pezate_ipc::hand_off::IRREVERSIBLE_REASONS.contains(&r.as_str()) && !out.contains(r)
            {
                out.push(r.clone());
            }
        }
        out
    }
}

/// An accepted manual rollback, as saved.
#[derive(Debug, Clone, Deserialize)]
pub struct ManualRollbackView {
    /// The record's id.
    pub approval_id: String,
    /// The signer's SHA-256 key fingerprint.
    pub fingerprint: String,
    /// The state it was accepted in.
    pub from: State,
}

/// The first of two keep signatures, as saved: only its id and signer
/// are read, never the signature.
#[derive(Debug, Clone, Deserialize)]
pub struct KeepFirstView {
    /// The keep record's id.
    pub approval_id: String,
    /// The signer's SHA-256 key fingerprint.
    pub fingerprint: String,
}

/// The diff backup of `p`, for `status`: its time, a fixed code and the
/// `drift:` lines in their fixed form only.
pub fn diff_status(p: &PlanView) -> Option<pezate_ipc::DiffBackupStatus> {
    let Some(pezate_exec::RestorePoint::DiffCopy {
        at,
        snapshot_available,
        ..
    }) = &p.restore_point
    else {
        return None;
    };
    let line_ok = |l: &String| {
        l.len() <= 200
            && l.starts_with("drift: ")
            && l.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
    };
    Some(pezate_ipc::DiffBackupStatus {
        copied_at: Some(at.clone())
            .filter(|t| pezate_auditlog::is_timestamp(t))
            .unwrap_or_default(),
        snapshot_available: *snapshot_available,
        safety_lost: p.safety_lost.clone().filter(|c| is_code(c)),
        drift: p
            .diff_drift
            .iter()
            .filter(|l| line_ok(l))
            .take(pezate_exec::diff::MAX_DRIFT)
            .cloned()
            .collect(),
    })
}

/// The keep of `p` for a `list` or `status` answer, with only well-formed
/// codes, times, fingerprints and ids; `None` when it was not kept or a
/// field is not of its form.
pub fn kept_status(p: &PlanView) -> Option<pezate_ipc::KeptAsIsStatus> {
    let k = p.kept_as_is.as_ref().filter(|_| p.state == State::Done)?;
    let second = match &k.second_fingerprint {
        Some(f) if is_fingerprint(f) => Some(f.clone()),
        Some(_) => return None,
        None => None,
    };
    let ok = pezate_auditlog::is_timestamp(&k.at)
        && pezate_approval::keep::is_person_reason(&k.person_reason)
        && is_code(&k.reason)
        && is_fingerprint(&k.fingerprint)
        && is_approval_id(&k.approval_id);
    ok.then(|| pezate_ipc::KeptAsIsStatus {
        at: k.at.clone(),
        person_reason: k.person_reason.clone(),
        reason: k.reason.clone(),
        signer_fingerprint: k.fingerprint.clone(),
        second_signer_fingerprint: second,
        approval_id: k.approval_id.clone(),
    })
}

/// `SHA256:` and 43 characters of unpadded base64: a key fingerprint as
/// `ssh-keygen -l` prints it.
pub fn is_fingerprint(s: &str) -> bool {
    s.strip_prefix("SHA256:").is_some_and(|b| {
        b.len() == 43
            && b.bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
    })
}

/// A record id: 32 lowercase hex digits.
pub fn is_approval_id(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// The package changes with only well-formed names and versions (from the
/// package database, checked again before they reach an answer or the
/// audit log), at most [`MAX_REPORTED`]; `total` stays the executor's.
pub fn clean_unexpected(u: &UnexpectedChanges) -> UnexpectedChanges {
    let ok = |v: &Option<String>| v.as_deref().is_none_or(is_package_token);
    UnexpectedChanges {
        changes: u
            .changes
            .iter()
            .filter(|d| {
                is_package_token(&d.name) && ok(&d.before) && ok(&d.after) && ok(&d.expected)
            })
            .take(MAX_REPORTED)
            .cloned()
            .collect(),
        total: u.total,
    }
}

/// The `installed_changed` field of a `state_changed` event: the package
/// name and the recorded and current versions, each checked for its form
/// (the current one may be `null`: not installed any more). `None` when
/// any of them is not well formed.
pub fn installed_changed_field(c: &pezate_exec::InstalledChanged) -> Option<Value> {
    let ok = is_package_token(&c.name)
        && is_package_token(&c.recorded)
        && c.current.as_deref().is_none_or(is_package_token);
    ok.then(|| {
        json!({
            "name": c.name,
            "recorded": c.recorded,
            "current": c.current,
        })
    })
}

/// Gate 1's refusal with its fields checked again for their form (codes,
/// a package token); `None` when the code is not one.
pub fn clean_boot_refusal(r: &pezate_ipc::BootRefused) -> Option<pezate_ipc::BootRefused> {
    let code = |c: Option<&String>| c.filter(|c| is_code(c)).cloned();
    is_code(&r.code).then(|| pezate_ipc::BootRefused {
        code: r.code.clone(),
        detail: code(r.detail.as_ref()),
        class: code(r.class.as_ref()),
        package: r.package.clone().filter(|p| is_package_token(p)),
    })
}

/// A look at the boot files, when it is a summary (`sha256:<64 hex>`).
fn summary(s: &Option<String>) -> Option<&str> {
    s.as_deref().filter(|s| pezate_plan_model::is_sha256(s))
}

/// Whether `c` may be kept as why the look at the end of the steps was
/// not taken: one of [`pezate_exec::BOOT_LOOK_FAILURES`] but the
/// switch-only [`pezate_exec::BOOT_SWITCH_NO_BOOT_ID`] (the end of the
/// steps does not read the boot id).
pub(crate) fn apply_end_look_code_ok(c: &str) -> bool {
    c != pezate_exec::BOOT_SWITCH_NO_BOOT_ID && pezate_exec::BOOT_LOOK_FAILURES.contains(&c)
}

/// The running kernel's release, when it is a plain release string.
pub fn clean_kernel_release(r: Option<&str>) -> Option<String> {
    r.filter(|r| pezate_exec::boot::release_ok(r))
        .map(str::to_string)
}

/// The audit field of a profile that failed before running: a profile
/// name and a code, else nothing. The code is checked by its form only
/// ([`pezate_exec::HealthcheckBefore::code`] says why that is safe).
pub fn clean_healthcheck_before(h: &pezate_exec::HealthcheckBefore) -> Option<Value> {
    (pezate_plan_model::is_healthcheck_profile(&h.profile) && is_code(&h.code))
        .then(|| json!({"profile": h.profile, "code": h.code}))
}

/// The landing check's detail, when it is one of
/// [`pezate_exec::LANDING_DETAILS`].
pub fn clean_landing_detail(d: Option<&str>) -> Option<String> {
    d.filter(|d| pezate_exec::LANDING_DETAILS.contains(d))
        .map(str::to_string)
}

/// The landing check's detail of a procedure in `needs_attention` with
/// [`pezate_exec::ROLLBACK_UNVERIFIED`], when it is one of
/// [`pezate_exec::LANDING_DETAILS`]; `None` otherwise.
pub fn shown_landing_detail(p: &PlanView) -> Option<String> {
    clean_landing_detail(p.landing_detail.as_deref()).filter(|_| {
        p.state == State::NeedsAttention
            && p.reason.as_deref() == Some(pezate_exec::ROLLBACK_UNVERIFIED)
    })
}

/// What failed the default check `failed_units_increased`, as saved.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct FailedUnitsNewView {
    /// The newly failed units by name.
    #[serde(default)]
    pub units: Vec<serde_json::Value>,
    /// How many there are.
    #[serde(default)]
    pub total: u32,
    /// Why the names are missing or not all there.
    #[serde(default)]
    pub notice: Option<String>,
}

/// What failed the default check `failed_units_increased`, as `status`
/// gives it: only names of [`pezate_ipc::is_typed_unit_name`]'s form, at
/// most [`pezate_ipc::MAX_FAILED_NEW`], and only a notice of
/// [`pezate_ipc::FAILED_UNITS_NAMES_NOTICES`].
pub fn shown_failed_units_new(p: &PlanView) -> Option<pezate_ipc::FailedUnitsNewStatus> {
    let f = p.failed_units_new.as_ref()?;
    Some(pezate_ipc::FailedUnitsNewStatus {
        units: f
            .units
            .iter()
            .filter_map(|v| v.as_str())
            .filter(|n| pezate_ipc::is_typed_unit_name(n))
            .take(pezate_ipc::MAX_FAILED_NEW)
            .map(str::to_string)
            .collect(),
        total: f.total,
        notice: f
            .notice
            .clone()
            .filter(|n| pezate_ipc::FAILED_UNITS_NAMES_NOTICES.contains(&n.as_str())),
    })
}

/// The units failed at the baseline found failed again, as saved.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct FailedUnitsAgainView {
    /// The units by name.
    #[serde(default)]
    pub units: Vec<serde_json::Value>,
    /// How many there are.
    #[serde(default)]
    pub total: u32,
}

/// The units failed at the baseline found failed again in another run
/// ([`pezate_ipc::UNIT_FAILED_AGAIN`]), as `status` gives it: only names
/// of [`pezate_ipc::is_typed_unit_name`]'s form, at most
/// [`pezate_ipc::MAX_FAILED_NEW`]. `None` when none was found.
pub fn shown_failed_units_again(p: &PlanView) -> Option<pezate_ipc::FailedUnitsAgainStatus> {
    let f = p.failed_units_again.as_ref()?;
    Some(pezate_ipc::FailedUnitsAgainStatus {
        units: f
            .units
            .iter()
            .filter_map(|v| v.as_str())
            .filter(|n| pezate_ipc::is_typed_unit_name(n))
            .take(pezate_ipc::MAX_FAILED_NEW)
            .map(str::to_string)
            .collect(),
        total: f.total,
    })
}

/// What a failed rollback switch may have left, as `status` gives it:
/// only for a procedure in `needs_attention` with
/// [`pezate_exec::ROLLBACK_OUTCOME_UNKNOWN`], and only numbers and a word
/// of the shape [`pezate_ipc::left_behind_shape`] accepts; none otherwise.
pub fn shown_left_behind(p: &PlanView) -> (Option<Vec<u32>>, Option<String>) {
    let shown = p.state == State::NeedsAttention
        && p.reason.as_deref() == Some(pezate_exec::ROLLBACK_OUTCOME_UNKNOWN)
        && pezate_ipc::left_behind_shape(p.left_behind.as_deref(), p.left_behind_unread.as_deref());
    if shown {
        (p.left_behind.clone(), p.left_behind_unread.clone())
    } else {
        (None, None)
    }
}

/// The kept `unit_inactive` marks as `status` gives them: entries whose
/// unit is a plain unit name ([`pezate_plan_model::check_unit_name`]),
/// with only the marks of [`pezate_ipc::check_mark::ALL`] (each once, in
/// that order) and `processes_read` only when it is a word of
/// [`pezate_ipc::processes_read::ALL`]; an entry left with neither is
/// dropped. At most [`pezate_ipc::MAX_CHECK_MARKS`], in the order
/// given: every entry with a mark first counts (the first
/// [`pezate_ipc::MAX_CHECK_MARKS`] of them), and entries with only
/// `processes_read` fill what room is left, so they never crowd out a
/// mark (as the executor keeps them).
pub fn clean_check_marks(all: &[pezate_ipc::CheckMarks]) -> Vec<pezate_ipc::CheckMarks> {
    let clean: Vec<pezate_ipc::CheckMarks> = all
        .iter()
        .filter(|c| pezate_plan_model::check_unit_name(&c.unit).is_ok())
        .filter_map(|c| {
            let marks: Vec<String> = pezate_ipc::check_mark::ALL
                .iter()
                .filter(|m| c.marks.iter().any(|x| x == *m))
                .map(|m| (*m).to_string())
                .collect();
            let processes_read = pezate_ipc::processes_read::ALL
                .iter()
                .find(|w| c.processes_read.as_deref() == Some(**w))
                .map(|w| (*w).to_string());
            (!marks.is_empty() || processes_read.is_some()).then(|| pezate_ipc::CheckMarks {
                unit: c.unit.clone(),
                marks,
                processes_read,
            })
        })
        .collect();
    let max = pezate_ipc::MAX_CHECK_MARKS;
    let marked = clean.iter().filter(|c| !c.marks.is_empty()).count();
    let mut room_marked = marked.min(max);
    let mut room_words = max - room_marked;
    clean
        .into_iter()
        .filter(|c| {
            let room = if c.marks.is_empty() {
                &mut room_words
            } else {
                &mut room_marked
            };
            let keep = *room > 0;
            *room = room.saturating_sub(1);
            keep
        })
        .collect()
}

/// The unit names that are well formed, at most [`MAX_REPORTED`].
pub fn clean_units(units: &[String]) -> Vec<String> {
    units
        .iter()
        .filter(|u| is_unit_name(u))
        .take(MAX_REPORTED)
        .cloned()
        .collect()
}

/// The first unit step of `p` that stops a protected-stop unit
/// (`pezate_unit_policy::is_protected_stop_unit`), if its name is a plain
/// unit name.
fn protected_stop_unit(p: &PlanView) -> Option<&str> {
    p.proc
        .steps
        .iter()
        .filter(|s| s.op == "unit" && s.action.as_deref() == Some("stop"))
        .filter_map(|s| s.name.as_deref())
        .find(|n| pezate_unit_policy::is_protected_stop_unit(n))
        .filter(|n| pezate_plan_model::check_unit_name(n).is_ok())
}

/// The report of units restarted outside the procedure with only
/// well-formed unit names, at most [`MAX_RESTARTED_REPORTED`], and a code
/// for `skipped`; `count` stays the executor's.
pub fn clean_restarted(r: &RestartedOutside) -> RestartedOutside {
    RestartedOutside {
        units: r
            .units
            .iter()
            .filter(|u| is_unit_name(u))
            .take(MAX_RESTARTED_REPORTED)
            .cloned()
            .collect(),
        count: r.count,
        skipped: r.skipped.clone().filter(|c| is_code(c)),
    }
}

/// The last look at the restart counters of a procedure's watch, as
/// `status` and the audit log give it: only plain unit names, at most
/// [`pezate_ipc::restart_watch::MAX_RESTART_REPORTED`], and a
/// `not_watched` code of
/// [`pezate_ipc::restart_watch::NOT_WATCHED_ALL`] only. `None` when there
/// was no look, or what was saved is not of that form.
pub fn restart_watch_of(v: Option<&VerifyView>) -> Option<pezate_ipc::RestartWatch> {
    use pezate_ipc::restart_watch as rw;
    let raw = v?.restarts.clone()?;
    let w: pezate_ipc::RestartWatch = serde_json::from_value(raw).ok()?;
    let units: Vec<pezate_ipc::UnitRestarts> = w
        .units
        .into_iter()
        .filter(|u| is_unit_name(&u.unit))
        .take(rw::MAX_RESTART_REPORTED)
        .collect();
    Some(pezate_ipc::RestartWatch {
        fail_at: w.fail_at,
        watched: w.watched,
        units,
        more: w.more,
        not_watched: w
            .not_watched
            .filter(|c| rw::NOT_WATCHED_ALL.contains(&c.as_str())),
        outside_partial: w.outside_partial,
    })
}

/// The baseline of the default health checks, as saved. Only its counts
/// reach the audit log (unit names come from package lists and plans).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct BaselineView {
    /// The watched units that were active.
    #[serde(default)]
    pub units: Vec<serde_json::Value>,
    /// The units the procedure restarts or reloads last.
    #[serde(default)]
    pub operated: Vec<serde_json::Value>,
    /// The listening ports.
    #[serde(default)]
    pub ports: Vec<serde_json::Value>,
    /// More ports listened than were kept.
    #[serde(default)]
    pub ports_truncated: bool,
    /// systemd's failed-unit count.
    #[serde(default)]
    pub failed_units: u64,
    /// The names of the failed units, when a list was kept.
    #[serde(default)]
    pub failed_names: Option<Vec<serde_json::Value>>,
    /// The list is not all of them.
    #[serde(default)]
    pub failed_names_truncated: bool,
    /// The health-check profiles whose files were hashed.
    #[serde(default)]
    pub profiles: Vec<serde_json::Value>,
}

impl BaselineView {
    /// The counts, as audit fields.
    fn fields(&self) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("baseline_units".into(), json!(self.units.len()));
        m.insert("baseline_operated".into(), json!(self.operated.len()));
        m.insert("baseline_ports".into(), json!(self.ports.len()));
        m.insert(
            "baseline_ports_truncated".into(),
            json!(self.ports_truncated),
        );
        m.insert("baseline_failed_units".into(), json!(self.failed_units));
        // How many names were kept; absent (the counts only) without a
        // complete list. Never the names.
        if let Some(n) = &self.failed_names {
            m.insert("baseline_failed_names".into(), json!(n.len()));
            if self.failed_names_truncated {
                m.insert("baseline_failed_names_truncated".into(), json!(true));
            }
        }
        m.insert("baseline_profiles".into(), json!(self.profiles.len()));
        m
    }
}

/// The wait for the second health check, as saved.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct VerifyView {
    /// When the second check is due, from the executor's clock.
    #[serde(default)]
    pub due: String,
    /// The machine rebooted during the wait.
    #[serde(default)]
    pub rebooted: bool,
    /// The second check has started.
    #[serde(default)]
    pub started: bool,
    /// The host's code when the second check failed or could not run.
    #[serde(default)]
    pub check_code: Option<String>,
    /// What the last look at the restart counters found, as saved; read
    /// with [`restart_watch_of`].
    #[serde(default)]
    pub restarts: Option<Value>,
}

impl PlanView {
    /// Who rejected it and when, only while `rejected`.
    pub fn kept_rejected(&self) -> Option<&RejectedView> {
        self.rejected
            .as_ref()
            .filter(|_| self.state == State::Rejected)
    }

    /// Whether it waits in `pending` for the auditor's result past the
    /// executor's limit ([`pezate_exec::AUDIT_OVERDUE_SECS`]).
    pub fn audit_overdue(&self) -> bool {
        self.state == State::Pending && self.auditor.is_none() && self.audit_overdue_at.is_some()
    }

    /// The deadline of the second check, while `verifying` and a valid
    /// time.
    pub fn second_check_due(&self) -> Option<String> {
        if self.state != State::Verifying {
            return None;
        }
        self.verify
            .as_ref()
            .map(|v| v.due.clone())
            .filter(|t| pezate_auditlog::is_timestamp(t))
    }
}

/// The id of a saved procedure, and the kind of each of its steps.
#[derive(Debug, Clone, Deserialize)]
pub struct ProcView {
    /// The plan id.
    pub plan_id: String,
    /// When the planner made it, for a `list` answer (checked for its
    /// form there).
    #[serde(default)]
    pub created_at: Option<String>,
    /// When it expires, for a `list` answer (checked for its form there).
    #[serde(default)]
    pub expires_at: Option<String>,
    /// The steps; only their `op` is read, for the counts in a
    /// notification and the summary of a `list` answer, and the package
    /// steps' names, for that summary and with `[notify] include` with
    /// their CVE ids.
    #[serde(default)]
    pub steps: Vec<StepView>,
}

impl ProcView {
    /// The fixed-form summary of its package steps
    /// ([`pezate_ipc::package_summary`]): their count and the first one's
    /// name, checked. Nothing else of the procedure is read, never
    /// `explain` or a step's `reason`.
    pub fn summary(&self) -> String {
        pezate_ipc::package_summary(
            self.steps
                .iter()
                .filter(|s| s.op == "package")
                .map(|s| s.name.as_deref()),
        )
    }

    /// How many CVE ids its package steps say they fix, for a `list`
    /// answer ([`pezate_ipc::PlanStatus::cves_claimed`]): the
    /// well-formed ids, each once, never more than
    /// [`pezate_ipc::MAX_CVES_CLAIMED`]. Counted as the `total` of
    /// `cves_claimed` in a notification is
    /// ([`pezate_plan_model::notify::Listed::build`]), from the same
    /// steps. Only the ids' form is read: no other step kind, never
    /// `explain` or a step's `reason`, and no id leaves here.
    pub fn cves_claimed(&self) -> u64 {
        pezate_plan_model::notify::Listed::build(
            self.steps
                .iter()
                .filter(|s| s.op == "package")
                .flat_map(|s| s.cves.iter().map(String::as_str)),
            pezate_plan_model::is_cve,
        )
        .total
        .min(pezate_ipc::MAX_CVES_CLAIMED)
    }
}

/// One step of a saved procedure; only its kind is read, for a package
/// step its name and CVE ids (a notification's `included`), and for a
/// unit step its action and name (the unit of `stop_of_protected_unit`).
#[derive(Debug, Clone, Deserialize)]
pub struct StepView {
    /// `snapshot`, `package`, `unit`, `file`, `check` or `level_b`.
    pub op: String,
    /// The step's name: a package's, a unit's or a check's (`null` for a
    /// check without one). Only a package step's is ever used.
    #[serde(default)]
    pub name: Option<String>,
    /// A unit step's action (`restart`, `reload`, `stop`, ...).
    #[serde(default)]
    pub action: Option<String>,
    /// A package step's CVE ids.
    #[serde(default)]
    pub cves: Vec<String>,
}

/// One procedure in a `list` or `status` answer.
pub use pezate_ipc::PlanStatus as Listed;

impl View {
    /// Parse a save made by the executor.
    pub fn parse(bytes: &[u8]) -> Option<View> {
        serde_json::from_slice(bytes).ok()
    }

    /// The procedures for a `list` answer.
    pub fn listed(&self) -> Vec<Listed> {
        self.plans
            .iter()
            .map(|p| Listed {
                plan_id: p.proc.plan_id.clone(),
                plan_hash: p.plan_hash.clone(),
                state: p.state,
                stage: p
                    .irreversible()
                    .then_some(pezate_ipc::Stage::ApplyIrreversible),
                stage_reasons: p.shown_stage_reasons(),
                reason: p.reason.clone().filter(|r| is_code(r)),
                failure: p.failure.clone().filter(|f| is_code(f)),
                approved_at: p
                    .approved_at
                    .clone()
                    .filter(|t| pezate_auditlog::is_timestamp(t)),
                approved_by: p.approved_at.as_ref().map(|_| {
                    if p.auto.is_some() {
                        pezate_ipc::APPROVED_AUTOMATICALLY
                    } else {
                        pezate_ipc::APPROVED_BY_SIGNATURE
                    }
                    .to_string()
                }),
                snapshot: p.snapshot.clone().filter(|s| is_snapshot_number(s)),
                rollback: rollback_code(p),
                second_check_due: p.second_check_due(),
                rejected_by_uid: p.kept_rejected().and_then(|r| r.by_uid),
                rejected_at: p
                    .kept_rejected()
                    .and_then(|r| r.at.clone())
                    .filter(|t| pezate_auditlog::is_timestamp(t)),
                was_approved: p.kept_rejected().map(|r| r.was_approved),
                unexpected_changes: p.unexpected.as_ref().map(clean_unexpected),
                units_not_running: clean_units(&p.units_not_running),
                units_starting: clean_units(&p.units_starting),
                units_restarted_outside: p.units_restarted_outside.as_ref().map(clean_restarted),
                boot_refusal: p.boot_refusal.as_ref().and_then(clean_boot_refusal),
                kernel_release: clean_kernel_release(p.kernel_release.as_deref()),
                landing_detail: shown_landing_detail(p),
                boot_inventory_after_unavailable: p
                    .boot_inventory_after_unavailable
                    .clone()
                    .filter(|c| apply_end_look_code_ok(c)),
                kept_as_is: kept_status(p),
                diff_backup: diff_status(p),
                check_marks: clean_check_marks(&p.check_marks),
                restart_watch: restart_watch_of(p.verify.as_ref()),
                created_at: p
                    .proc
                    .created_at
                    .clone()
                    .filter(|t| pezate_auditlog::is_timestamp(t)),
                expires_at: p
                    .proc
                    .expires_at
                    .clone()
                    .filter(|t| pezate_auditlog::is_timestamp(t)),
                summary: Some(p.proc.summary()),
                superseded_by: p
                    .superseded_by
                    .as_ref()
                    .filter(|_| p.state == State::Superseded)
                    .map(|b| b.plan_id.clone())
                    .filter(|id| pezate_plan_model::is_plan_id(id)),
                supersedes: p
                    .supersedes
                    .iter()
                    .filter(|id| pezate_plan_model::is_plan_id(id))
                    .take(MAX_REPORTED)
                    .cloned()
                    .collect(),
                left_behind: shown_left_behind(p).0,
                left_behind_unread: shown_left_behind(p).1,
                cves_claimed: Some(p.proc.cves_claimed()),
                failed_units_new: shown_failed_units_new(p),
                failed_units_notice: p
                    .failed_units_notice
                    .clone()
                    .filter(|n| pezate_ipc::FAILED_UNITS_NAMES_NOTICES.contains(&n.as_str())),
                failed_units_again: shown_failed_units_again(p),
            })
            .collect()
    }

    /// The hand-offs for a `status` answer, with only well-formed ids,
    /// hashes, codes and times.
    pub fn hand_offs_listed(&self) -> Vec<pezate_ipc::HandOffStatus> {
        self.hand_offs
            .iter()
            .filter(|h| {
                pezate_plan_model::is_plan_id(&h.plan_id)
                    && pezate_plan_model::is_sha256(&h.plan_hash)
            })
            .map(HandOffView::status)
            .collect()
    }

    /// The procedures waiting for approval that have no auditor result
    /// yet, for `pending` on `audit.sock`: those whose id and hash are
    /// well formed.
    pub fn audit_pending(&self) -> Vec<PendingPlan> {
        self.plans
            .iter()
            .filter(|p| p.state == State::Pending && p.auditor.is_none())
            .filter(|p| {
                pezate_plan_model::is_plan_id(&p.proc.plan_id)
                    && pezate_plan_model::is_sha256(&p.plan_hash)
            })
            .map(|p| PendingPlan {
                plan_id: p.proc.plan_id.clone(),
                plan_hash: p.plan_hash.clone(),
            })
            .collect()
    }

    /// How many procedures `new` holds in `pending` that this view did not
    /// hold at all: the procedures just accepted, each worth a notice to
    /// the auditor.
    pub fn new_pending(&self, new: &View) -> u64 {
        new.plans
            .iter()
            .filter(|p| p.state == State::Pending)
            .filter(|p| !self.plans.iter().any(|o| o.proc.plan_id == p.proc.plan_id))
            .count() as u64
    }

    /// How many procedures wait for the auditor's result past the limit,
    /// for `status`; `None` when none does.
    pub fn audit_overdue(&self) -> Option<u64> {
        let n = self.plans.iter().filter(|p| p.audit_overdue()).count() as u64;
        (n > 0).then_some(n)
    }

    /// When the planner's audit chain was last seen to start again, when
    /// a valid time.
    pub fn planner_chain_restarted_at(&self) -> Option<String> {
        self.planner_chain
            .as_ref()
            .and_then(|c| c.restarted_at.clone())
            .filter(|t| pezate_auditlog::is_timestamp(t))
    }

    /// When the pause in force began, when paused and well formed.
    pub fn paused_at(&self) -> Option<&str> {
        self.paused_at
            .as_deref()
            .filter(|t| self.paused && pezate_auditlog::is_timestamp(t))
    }

    /// Who began the pause in force, when paused and a person did.
    pub fn paused_by_uid(&self) -> Option<u32> {
        self.paused_by_uid.filter(|_| self.paused)
    }

    /// Why the executor paused itself, when paused and a code.
    pub fn pause_reason(&self) -> Option<&str> {
        self.pause_reason
            .as_deref()
            .filter(|r| self.paused && is_code(r))
    }

    /// The procedure running or rolling back, if any.
    pub fn running(&self) -> Option<&PlanView> {
        self.plans
            .iter()
            .find(|p| matches!(p.state, State::Running | State::RollingBack))
    }
}

/// How the rollback after a failure ended, as far as the saved state
/// tells: the executor leaves `rolled_back` or `awaiting_reboot` only after
/// a rollback that worked, and `needs_attention` only with a rollback's
/// code as the reason (it failed, must be done by hand, or was
/// interrupted).
fn rollback_code(p: &PlanView) -> Option<String> {
    match p.state {
        State::RolledBack | State::AwaitingReboot => Some("rolled_back".to_string()),
        State::NeedsAttention => p.reason.clone().filter(|r| is_code(r)),
        _ => None,
    }
}

/// A snapshot id that is a number (snapper's), the only kind shown.
fn is_snapshot_number(s: &str) -> bool {
    !s.is_empty() && s.len() <= 20 && s.bytes().all(|b| b.is_ascii_digit())
}

/// A stable code: `[a-z][a-z0-9_]{0,63}`.
pub fn is_code(s: &str) -> bool {
    pezate_auditlog::is_event(s)
}

/// Who and what caused a change, added to every event it makes.
#[derive(Debug, Clone, Default)]
pub struct Ctx {
    /// The operation (`submit`, `approve`, `run`, `restore`, ...).
    pub op: &'static str,
    /// The peer's uid from `SO_PEERCRED`, for requests.
    pub uid: Option<u32>,
    /// Further fields; values are hashes made or checked by the daemon.
    pub extra: Vec<(&'static str, String)>,
}

impl Ctx {
    /// A context for `op`.
    pub fn new(op: &'static str) -> Ctx {
        Ctx {
            op,
            ..Ctx::default()
        }
    }

    /// The same, with the peer's uid.
    pub fn by(op: &'static str, uid: u32) -> Ctx {
        Ctx {
            op,
            uid: Some(uid),
            extra: Vec::new(),
        }
    }

    /// The context fields of an event.
    pub fn fields(&self) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("op".into(), json!(self.op));
        if let Some(uid) = self.uid {
            m.insert("uid".into(), json!(uid));
        }
        m
    }
}

fn state_name(s: State) -> Value {
    serde_json::to_value(s).unwrap_or(Value::Null)
}

/// An event name and its data.
pub type Event = (&'static str, Value);

fn event(name: &'static str, ctx: &Ctx, plan_hash: &str, more: Value) -> Event {
    let mut m = ctx.fields();
    if pezate_plan_model::is_sha256(plan_hash) {
        m.insert("plan_hash".into(), json!(plan_hash));
    }
    if let Value::Object(more) = more {
        m.extend(more);
    }
    (name, Value::Object(m))
}

/// The events that take `old` to `new`, in a fixed order.
pub fn diff(old: &View, new: &View, ctx: &Ctx) -> Vec<Event> {
    diff_noted(old, new, ctx).0
}

/// [`diff`], and the notifications to make: each with the index of the
/// event (a `plan_accepted` or `state_changed`) that records it, in the
/// order of the events.
pub fn diff_noted(old: &View, new: &View, ctx: &Ctx) -> (Vec<Event>, Vec<(usize, Note)>) {
    let mut out = Vec::new();
    let mut notes = Vec::new();
    if let Some(e) = chain_restarted(old, new, ctx) {
        out.push(e);
    }
    if let Some(e) = limit_held(old, new, ctx) {
        out.push(e);
    }
    // While the executor paused itself, the plans' notifications say why.
    let pause_code = new.pause_reason();
    for p in &new.plans {
        let before = old.plans.iter().find(|o| o.proc.plan_id == p.proc.plan_id);
        let h = p.plan_hash.as_str();
        match before {
            None => {
                let mut more = Map::new();
                for (k, v) in &ctx.extra {
                    if pezate_plan_model::is_sha256(v) {
                        more.insert((*k).to_string(), json!(v));
                    }
                }
                more.insert("state".into(), state_name(p.state));
                // Depth-A (irreversible apply): the stage and its reasons,
                // the same words as in `status` and the notifications.
                if p.irreversible() {
                    more.insert(
                        "stage".into(),
                        json!(pezate_ipc::Stage::ApplyIrreversible.code()),
                    );
                    more.insert("stage_reasons".into(), json!(p.shown_stage_reasons()));
                }
                for n in Note::for_change(p, None, &[]) {
                    notes.push((out.len(), n));
                }
                out.push(event(
                    event_kind::PLAN_ACCEPTED,
                    ctx,
                    h,
                    Value::Object(more),
                ));
            }
            Some(o) => {
                if o.auditor.is_none() {
                    if let Some(a) = &p.auditor {
                        // The approver hears of the plan only now: nothing
                        // can be shown before the auditor's result.
                        if p.state == State::Pending {
                            for n in Note::awaiting_approval(p) {
                                notes.push((out.len(), n));
                            }
                        }
                        out.push(event(event_kind::AUDIT_MARKS, ctx, h, audit_fields(a)));
                    }
                }
                if p.audit_overdue() && o.audit_overdue_at.is_none() {
                    // Once: the time is saved with the plan, so a
                    // restart does not tell again.
                    for n in Note::audit_overdue(p) {
                        notes.push((out.len(), n));
                    }
                    out.push(event(event_kind::AUDIT_OVERDUE, ctx, h, overdue_fields(p)));
                }
                if p.boot_changed_while_awaiting_reboot && !o.boot_changed_while_awaiting_reboot {
                    // Once: the mark is saved with the plan, so a restart
                    // does not tell again. The state stays.
                    for n in Note::boot_changed_while_awaiting_reboot(p) {
                        notes.push((out.len(), n));
                    }
                    let mut more = Map::new();
                    if let Some(i) = summary(&p.boot_inventory_at_switch) {
                        more.insert("boot_inventory_at_switch".into(), json!(i));
                    }
                    if let Some(i) = summary(&p.boot_inventory_watched) {
                        more.insert("boot_inventory_now".into(), json!(i));
                    }
                    out.push(event(
                        event_kind::BOOT_CHANGED_WHILE_AWAITING_REBOOT,
                        ctx,
                        h,
                        Value::Object(more),
                    ));
                }
                if p.step != o.step {
                    if let Some(step) = p.step {
                        out.push(event(
                            event_kind::STEP_STARTED,
                            ctx,
                            h,
                            json!({ "step": step }),
                        ));
                    }
                }
                // Step 0 on a `none` host: no restore point was taken,
                // saved before any change.
                if o.restore_point.is_none() {
                    if let Some(pezate_exec::RestorePoint::NotTaken { backend, .. }) =
                        &p.restore_point
                    {
                        let mut more = Map::new();
                        more.insert("backend".into(), json!(backend));
                        if let Some(b) = &p.baseline {
                            more.extend(b.fields());
                        }
                        out.push(event(
                            event_kind::RESTORE_POINT_NOT_TAKEN,
                            ctx,
                            h,
                            Value::Object(more),
                        ));
                    }
                }
                if p.snapshot != o.snapshot {
                    if let Some(s) = &p.snapshot {
                        let mut more = snapshot_field(s);
                        // The baseline is measured just before the
                        // snapshot and saved with it.
                        if let (Some(b), Value::Object(m)) = (&p.baseline, &mut more) {
                            m.extend(b.fields());
                        }
                        // The look at the boot files, taken right after.
                        if let (Some(i), Value::Object(m)) = (summary(&p.boot_inventory), &mut more)
                        {
                            m.insert("boot_inventory".into(), json!(i));
                        }
                        // The key set the approval was verified against
                        // just before: its hash, never a key.
                        if let (Some(k), Value::Object(m)) = (&p.signers_at_snapshot, &mut more) {
                            m.insert("signers_hash".into(), json!(k));
                        }
                        // The subvolume mounted as `/`, read at step 0
                        // and saved with the snapshot.
                        if let Value::Object(m) = &mut more {
                            m.extend(default_subvol_fields(p));
                        }
                        out.push(event(event_kind::SNAPSHOT_RECORDED, ctx, h, more));
                    }
                }
                let (was, now) = (o.verify.as_ref(), p.verify.as_ref());
                if let Some(v) = now.filter(|v| v.rebooted && !was.is_some_and(|w| w.rebooted)) {
                    out.push(event(
                        event_kind::REBOOT_WHILE_VERIFYING,
                        ctx,
                        h,
                        due_field(&v.due),
                    ));
                }
                if let Some(v) = now.filter(|v| v.started && !was.is_some_and(|w| w.started)) {
                    let mut more = due_field(&v.due);
                    if v.rebooted {
                        more["rebooted"] = json!(true);
                    }
                    out.push(event(event_kind::SECOND_CHECK_DUE, ctx, h, more));
                }
                // The restart counters of the watch, once per look that
                // changed them, before the state change it caused.
                if let Some(w) =
                    restart_watch_of(now).filter(|w| restart_watch_of(was).as_ref() != Some(w))
                {
                    out.push(event(
                        event_kind::UNIT_RESTARTS_SEEN,
                        ctx,
                        h,
                        serde_json::to_value(w).unwrap_or(Value::Null),
                    ));
                }
                let (was_m, now_m) = (o.manual_rollback.as_ref(), p.manual_rollback.as_ref());
                if let Some(m) =
                    now_m.filter(|m| was_m.is_none_or(|w| w.approval_id != m.approval_id))
                {
                    // Before the change to rolling_back it caused.
                    let mut more = Map::new();
                    more.insert("from".into(), state_name(m.from));
                    if is_approval_id(&m.approval_id) {
                        more.insert("approval_id".into(), json!(m.approval_id));
                    }
                    if is_fingerprint(&m.fingerprint) {
                        more.insert("signer_fingerprint".into(), json!(m.fingerprint));
                    }
                    if let Value::Object(f) = snapshot_field_opt(p) {
                        more.extend(f);
                    }
                    out.push(event(
                        event_kind::ROLLBACK_ACCEPTED,
                        ctx,
                        h,
                        Value::Object(more),
                    ));
                }
                // The first of two keep signatures: the plan stays
                // `needs_attention` until the second.
                let (was_f, now_f) = (o.keep_first.as_ref(), p.keep_first.as_ref());
                if let Some(f) = now_f.filter(|f| {
                    was_f.is_none_or(|w| {
                        w.approval_id != f.approval_id || w.fingerprint != f.fingerprint
                    })
                }) {
                    let mut more = Map::new();
                    if is_approval_id(&f.approval_id) {
                        more.insert("approval_id".into(), json!(f.approval_id));
                    }
                    if is_fingerprint(&f.fingerprint) {
                        more.insert("signer_fingerprint".into(), json!(f.fingerprint));
                    }
                    out.push(event(
                        event_kind::KEEP_FIRST_SIGNED,
                        ctx,
                        h,
                        Value::Object(more),
                    ));
                }
                // A person kept the plan as it is: before the change to
                // `done` it caused.
                let (was_k, now_k) = (o.kept_as_is.as_ref(), p.kept_as_is.as_ref());
                if let Some(k) =
                    now_k.filter(|k| was_k.is_none_or(|w| w.approval_id != k.approval_id))
                {
                    let mut more = Map::new();
                    more.insert("from".into(), state_name(o.state));
                    if is_approval_id(&k.approval_id) {
                        more.insert("approval_id".into(), json!(k.approval_id));
                    }
                    if is_fingerprint(&k.fingerprint) {
                        more.insert("signer_fingerprint".into(), json!(k.fingerprint));
                    }
                    if let Some(f) = k.second_fingerprint.as_ref().filter(|f| is_fingerprint(f)) {
                        more.insert("second_signer_fingerprint".into(), json!(f));
                    }
                    if pezate_approval::keep::is_person_reason(&k.person_reason) {
                        more.insert("person_reason".into(), json!(k.person_reason));
                    }
                    if is_code(&k.reason) {
                        more.insert("reason".into(), json!(k.reason));
                    }
                    out.push(event(event_kind::KEEP_AS_IS, ctx, h, Value::Object(more)));
                }
                // Unit names the executor read from systemd, recorded
                // once, before the state change to `verifying` (or, on a
                // failed run, to `rolling_back` or its other end state).
                if let Some(r) = p
                    .units_restarted_outside
                    .as_ref()
                    .filter(|_| o.units_restarted_outside.is_none())
                {
                    out.push(event(
                        event_kind::UNITS_RESTARTED_OUTSIDE,
                        ctx,
                        h,
                        serde_json::to_value(clean_restarted(r)).unwrap_or(Value::Null),
                    ));
                }
                auto_events(o, p, ctx, &mut out, &mut notes);
                if p.state != o.state {
                    let mut more = Map::new();
                    more.insert("from".into(), state_name(o.state));
                    more.insert("to".into(), state_name(p.state));
                    if let Some(due) = p.second_check_due() {
                        more.insert("second_check_due".into(), json!(due));
                    }
                    let code = now.and_then(|v| v.check_code.as_deref());
                    if let Some(c) = code.filter(|c| o.state == State::Verifying && is_code(c)) {
                        more.insert("check_code".into(), json!(c));
                    }
                    if let Some(r) = p.reason.as_deref().filter(|r| is_code(r)) {
                        more.insert("reason".into(), json!(r));
                    }
                    if let Some(f) = p.failure.as_deref().filter(|f| is_code(f)) {
                        more.insert("failure".into(), json!(f));
                    }
                    // Replaced by a newer procedure with one of its
                    // packages: that one's hash (never an id, never a
                    // package name), how many names they share, and
                    // whether a person had been shown this one.
                    if let Some(b) = p
                        .superseded_by
                        .as_ref()
                        .filter(|_| p.state == State::Superseded)
                    {
                        if pezate_plan_model::is_sha256(&b.plan_hash) {
                            more.insert("superseded_by_plan_hash".into(), json!(b.plan_hash));
                        }
                        more.insert("overlap".into(), json!(b.overlap));
                        more.insert("was_shown".into(), json!(b.was_shown));
                    }
                    // Entering `needs_attention`: its display class and
                    // the class's fixed sentence, from the fixed table
                    // only (an unknown reason is `state_unknown`).
                    if p.state == State::NeedsAttention {
                        let c = pezate_exec::restore_class(p.reason.as_deref());
                        more.insert("restore_class".into(), json!(c.code()));
                        more.insert("restore_class_text".into(), json!(c.text()));
                    }
                    // Names and versions from the package database and
                    // the baseline, recorded once, with the state change
                    // that follows them.
                    if let Some(u) = p.unexpected.as_ref().filter(|_| o.unexpected.is_none()) {
                        let u = clean_unexpected(u);
                        more.insert(
                            "unexpected_changes".into(),
                            serde_json::to_value(&u).unwrap_or(Value::Null),
                        );
                    }
                    // The versions the host reported, recorded once,
                    // with the change to `invalid` before running.
                    if let Some(c) = p
                        .installed_changed
                        .as_ref()
                        .filter(|_| o.installed_changed.is_none())
                        .and_then(installed_changed_field)
                    {
                        more.insert("installed_changed".into(), c);
                    }
                    // Gate 1's refusal and the running kernel's release,
                    // recorded once, with the change they came with.
                    if let Some(r) = p
                        .boot_refusal
                        .as_ref()
                        .filter(|_| o.boot_refusal.is_none())
                        .and_then(clean_boot_refusal)
                    {
                        more.insert(
                            "boot_refusal".into(),
                            serde_json::to_value(&r).unwrap_or(Value::Null),
                        );
                    }
                    if let Some(k) = clean_kernel_release(p.kernel_release.as_deref())
                        .filter(|_| o.kernel_release.is_none())
                    {
                        more.insert("kernel_release".into(), json!(k));
                    }
                    // The profile that already failed (or could not be
                    // run) before running, with the change to `invalid`
                    // it came with.
                    if let Some(h) = p
                        .healthcheck_before
                        .as_ref()
                        .filter(|_| o.healthcheck_before.is_none())
                        .and_then(clean_healthcheck_before)
                    {
                        more.insert("healthcheck_before".into(), h);
                    }
                    // The unit whose stop V2 refused: the first such step,
                    // as V2 checks them in order.
                    if p.reason.as_deref() == Some(pezate_exec::STOP_OF_PROTECTED_UNIT) {
                        if let Some(u) = protected_stop_unit(p) {
                            more.insert("unit".into(), json!(u));
                        }
                    }
                    // Why the audit log did not confirm the rollback, with
                    // the change to needs_attention it came with.
                    if let Some(d) = shown_landing_detail(p) {
                        more.insert("landing_detail".into(), json!(d));
                    }
                    // The look at the boot files at the end of the steps,
                    // with the change that leaves `running`.
                    // Or why it could not be taken: then whether the steps
                    // changed `/boot` is not known.
                    if o.state == State::Running {
                        if let Some(i) = summary(&p.boot_inventory_after) {
                            more.insert("boot_inventory_after".into(), json!(i));
                            more.insert(
                                "boot_inventory_changed".into(),
                                json!(p.boot_inventory_changed),
                            );
                            // A part of /boot not looked at: no change
                            // means only the looked-at parts did not
                            // change. Absent otherwise.
                            if p.boot_inventory_after_partial {
                                more.insert("boot_inventory_after_partial".into(), json!(true));
                            }
                        } else if let Some(c) = p
                            .boot_inventory_after_unavailable
                            .as_deref()
                            .filter(|c| apply_end_look_code_ok(c))
                        {
                            more.insert("boot_inventory_after_unavailable".into(), json!(c));
                        }
                    }
                    // The look right after the switch, with the change to
                    // `awaiting_reboot`.
                    if p.state == State::AwaitingReboot {
                        if let Some(i) = summary(&p.boot_inventory_at_switch) {
                            more.insert("boot_inventory_at_switch".into(), json!(i));
                            if p.boot_inventory_at_switch_partial {
                                more.insert("boot_inventory_at_switch_partial".into(), json!(true));
                            }
                        }
                    }
                    if o.units_not_running.is_empty() && !p.units_not_running.is_empty() {
                        more.insert(
                            "units_not_running".into(),
                            json!(clean_units(&p.units_not_running)),
                        );
                    }
                    if o.units_starting.is_empty() && !p.units_starting.is_empty() {
                        more.insert(
                            "units_starting".into(),
                            json!(clean_units(&p.units_starting)),
                        );
                    }
                    for (k, v) in &ctx.extra {
                        if pezate_plan_model::is_sha256(v) {
                            more.insert((*k).to_string(), json!(v));
                        }
                    }
                    let check = code.filter(|_| o.state == State::Verifying);
                    let codes: Vec<&str> =
                        [p.reason.as_deref(), p.failure.as_deref(), check, pause_code]
                            .into_iter()
                            .flatten()
                            .collect();
                    for n in Note::for_change(p, Some(o.state), &codes) {
                        notes.push((out.len(), n));
                    }
                    out.push(event(
                        event_kind::STATE_CHANGED,
                        ctx,
                        h,
                        Value::Object(more),
                    ));
                }
            }
        }
    }
    for o in &old.plans {
        if !new.plans.iter().any(|p| p.proc.plan_id == o.proc.plan_id) {
            out.push(event(
                event_kind::PLAN_REMOVED,
                ctx,
                &o.plan_hash,
                json!({}),
            ));
        }
    }
    hand_off_events(old, new, ctx, &mut out);
    rejected_events(old, new, ctx, &mut out, &mut notes);
    if let Some(e) = pause_event(old, new, ctx) {
        if let Some(n) = pause_note(&e, ctx) {
            notes.push((out.len(), n));
        }
        out.push(e);
    }
    (out, notes)
}

/// The events of automatic approval for plan `p`, which was `o`, each
/// before the `state_changed` it comes with: `auto_not_eligible`,
/// `auto_withdrawn`, `auto_approved` (with its notification),
/// `auto_apply_started`, `auto_post_check`, and `auto_stopped` (with the
/// notification `auto_approval_off`) when an automatic plan that started
/// to apply ends other than `verifying` or `done`.
fn auto_events(
    o: &PlanView,
    p: &PlanView,
    ctx: &Ctx,
    out: &mut Vec<Event>,
    notes: &mut Vec<(usize, Note)>,
) {
    use pezate_exec::auto::NoteKind;
    let h = &p.plan_hash;
    if let Some(n) = p
        .auto_note
        .as_ref()
        .filter(|n| o.auto_note.as_ref() != Some(*n))
    {
        let mut more = Map::new();
        if is_code(&n.code) {
            more.insert("code".into(), json!(n.code));
        }
        if let Some(d) = pezate_exec::auto::clean_detail(n.detail.as_deref()) {
            more.insert("detail".into(), json!(d));
        }
        let kind = match n.kind {
            NoteKind::NotEligible => event_kind::AUTO_NOT_ELIGIBLE,
            NoteKind::Withdrawn => event_kind::AUTO_WITHDRAWN,
        };
        out.push(event(kind, ctx, h, Value::Object(more)));
    }
    let auto = p.auto.as_ref();
    if let Some(a) = auto.filter(|_| o.auto.is_none() && p.state == State::Approved) {
        let packages: Vec<Value> = a
            .packages
            .iter()
            .filter(|k| {
                pezate_ipc::is_package_token(&k.name)
                    && pezate_ipc::is_package_token(&k.source)
                    && pezate_ipc::is_package_token(&k.version)
                    && pezate_ipc::is_package_token(&k.arch)
            })
            .map(|k| {
                let mut o = json!({"name": k.name, "source": k.source, "version": k.version, "arch": k.arch});
                if pezate_exec::auto::is_hex64(&k.sha256) {
                    o["sha256"] = json!(k.sha256);
                }
                if k.size > 0 {
                    o["size"] = json!(k.size);
                }
                if let Some(d) = k.date {
                    o["inrelease_date"] = json!(d);
                }
                o
            })
            .collect();
        let mut more = Map::new();
        for (k, v) in [
            ("policy_sha256", &a.policy_sha256),
            ("facts_sha256", &a.facts_sha256),
        ] {
            if pezate_plan_model::is_sha256(v) {
                more.insert(k.into(), json!(v));
            }
        }
        if let Some(id) = pezate_exec::auto::clean_detail(Some(&a.policy_id)) {
            more.insert("policy_id".into(), json!(id));
        }
        more.insert("count_24h".into(), json!(a.count_24h));
        more.insert("packages".into(), Value::Array(packages));
        // The gate's fixed native architecture and the gpgv home entries
        // left unremoved, recorded with every automatic approval.
        if pezate_ipc::is_package_token(&a.native_arch) {
            more.insert("native_arch".into(), json!(a.native_arch));
        }
        more.insert("homedir_leftovers".into(), json!(a.homedir_leftovers));
        for n in Note::auto_approved(p) {
            notes.push((out.len(), n));
        }
        out.push(event(
            event_kind::AUTO_APPROVED,
            ctx,
            h,
            Value::Object(more),
        ));
    }
    if let Some(a) = auto.filter(|_| p.state == State::Running && o.state != State::Running) {
        let mut more = Map::new();
        if pezate_plan_model::is_sha256(&a.policy_sha256) {
            more.insert("policy_sha256".into(), json!(a.policy_sha256));
        }
        out.push(event(
            event_kind::AUTO_APPLY_STARTED,
            ctx,
            h,
            Value::Object(more),
        ));
    }
    let was_check = o.auto.as_ref().and_then(|a| a.post_check.as_deref());
    if let Some(c) = auto
        .and_then(|a| a.post_check.as_deref())
        .filter(|c| was_check != Some(*c))
    {
        let mut more = Map::new();
        if c == "ok" {
            more.insert("result".into(), json!("ok"));
        } else {
            more.insert(
                "result".into(),
                json!(pezate_exec::auto::AUTO_POST_CHECK_FAILED),
            );
            if is_code(c) {
                more.insert("detail".into(), json!(c));
            }
        }
        out.push(event(
            event_kind::AUTO_POST_CHECK,
            ctx,
            h,
            Value::Object(more),
        ));
    }
    let started = matches!(o.state, State::Running | State::Verifying);
    let fine = matches!(p.state, State::Running | State::Verifying | State::Done);
    if let Some(a) = auto.filter(|_| started && !fine && p.state != o.state) {
        let code = [p.failure.as_deref(), p.reason.as_deref()]
            .into_iter()
            .flatten()
            .find(|c| is_code(c))
            .unwrap_or(pezate_exec::auto::AUTO_STOPPED);
        let mut more = Map::new();
        more.insert("code".into(), json!(code));
        if pezate_plan_model::is_sha256(&a.policy_sha256) {
            more.insert("policy_sha256".into(), json!(a.policy_sha256));
        }
        notes.push((
            out.len(),
            Note::auto_approval_off(&[crate::notify::AUTO_STOPPED, code]),
        ));
        out.push(event(event_kind::AUTO_STOPPED, ctx, h, Value::Object(more)));
    }
}

/// `plan_rejected` for each procedure that entered `rejected` and each
/// hand-off that did, after its `state_changed` (or
/// `hand_off_state_changed`): the requester (`op`, `uid`), `plan_hash`
/// (never the plan id, which stays out of the audit log), `from` (the
/// state it left), `was_approved`
/// (it was `approved`: both stages signed, waiting to run; a hand-off
/// never is) and `rejected_at` (the executor's clock, as saved), so a
/// reject can be found and told apart without reading the events before.
fn rejected_events(
    old: &View,
    new: &View,
    ctx: &Ctx,
    out: &mut Vec<Event>,
    notes: &mut Vec<(usize, Note)>,
) {
    for p in &new.plans {
        let Some(o) = old.plans.iter().find(|o| o.proc.plan_id == p.proc.plan_id) else {
            continue;
        };
        if p.state != State::Rejected || o.state == State::Rejected {
            continue;
        }
        let r = p.rejected.clone().unwrap_or_default();
        let was_approved = r.was_approved || o.state == State::Approved;
        let mut m = Map::new();
        m.insert("from".into(), state_name(o.state));
        m.insert("was_approved".into(), json!(was_approved));
        let at = r.at.filter(|t| pezate_auditlog::is_timestamp(t));
        m.insert("rejected_at".into(), json!(at));
        extra_hashes(ctx, &mut m);
        // A plan a person had approved: tell it (after its event).
        if was_approved {
            for n in Note::approved_plan_rejected(p, State::Approved) {
                notes.push((out.len(), n));
            }
        }
        out.push(event(
            event_kind::PLAN_REJECTED,
            ctx,
            &p.plan_hash,
            Value::Object(m),
        ));
    }
    for h in &new.hand_offs {
        let Some(o) = old.hand_offs.iter().find(|o| o.plan_id == h.plan_id) else {
            continue;
        };
        let rejected = pezate_ipc::HandOffState::Rejected;
        if h.state != rejected || o.state == rejected {
            continue;
        }
        let mut m = Map::new();
        m.insert(
            "from".into(),
            serde_json::to_value(o.state).unwrap_or(Value::Null),
        );
        m.insert("was_approved".into(), json!(false));
        m.insert("hand_off".into(), json!(true));
        extra_hashes(ctx, &mut m);
        out.push(event(
            event_kind::PLAN_REJECTED,
            ctx,
            &h.plan_hash,
            Value::Object(m),
        ));
    }
}

/// `paused` or `resumed` when the switch changed, and `paused` again when
/// the executor, already paused (by a person, or for a plan), now pauses
/// itself for a fixed reason not yet recorded: each pause reason reaches
/// the log once, with its code (`reason`). A pause the executor made for
/// a plan that stopped in the same save (`needs_attention` or
/// `awaiting_reboot`; never a person's `pause`) also names that plan
/// (`plan_hash`) and the code it stopped with (`plan_reason`), so that the
/// pause can be told from a person's without reading the events before.
///
/// Every person's `pause` and `resume` is logged, also one that changed
/// nothing: `paused` with `already_paused` `true` (the pause in force is
/// kept, with its time and person), `resumed` with `was_paused` `false`.
/// A `resume` that ended a pause gives `resumed` with `was_paused` `true`.
/// `paused` carries `paused_at` (when the pause in force began, from the
/// executor's clock) and, when a person's request began it,
/// `paused_by_uid`; the requester of this event is `uid`.
fn pause_event(old: &View, new: &View, ctx: &Ctx) -> Option<Event> {
    let reason = new.pause_reason();
    let new_reason = reason.is_some() && old.pause_reason() != reason;
    let unchanged = old.paused == new.paused && !new_reason;
    if unchanged && ctx.op == "pause" && new.paused {
        let mut m = ctx.fields();
        m.insert("already_paused".into(), json!(true));
        pause_fields(new, &mut m);
        return Some((event_kind::PAUSED, Value::Object(m)));
    }
    if unchanged && ctx.op == "resume" && !new.paused {
        let mut m = ctx.fields();
        m.insert("was_paused".into(), json!(false));
        return Some((event_kind::RESUMED, Value::Object(m)));
    }
    if unchanged {
        return None;
    }
    if !new.paused {
        // Only `resume` clears the switch: this one ended a pause.
        let mut m = ctx.fields();
        m.insert("was_paused".into(), json!(true));
        return Some((event_kind::RESUMED, Value::Object(m)));
    }
    let mut m = ctx.fields();
    pause_fields(new, &mut m);
    if let Some(r) = reason {
        m.insert("reason".into(), json!(r));
    }
    if ctx.op != "pause" && !old.paused {
        if let Some(p) = stopped_now(old, new) {
            if pezate_plan_model::is_sha256(&p.plan_hash) {
                m.insert("plan_hash".into(), json!(p.plan_hash));
            }
            if let Some(r) = p.reason.as_deref().filter(|r| is_code(r)) {
                m.insert("plan_reason".into(), json!(r));
            }
        }
    }
    Some((event_kind::PAUSED, Value::Object(m)))
}

/// The `paused` notification for a `paused` event that began a pause or
/// recorded a new reason (not one with `already_paused`): `paused_by_person`
/// for a person's `pause`, else `paused_by_executor` and the event's
/// `reason` or `plan_reason`.
fn pause_note(e: &Event, ctx: &Ctx) -> Option<Note> {
    let (name, data) = e;
    if *name != event_kind::PAUSED || data.get("already_paused").is_some() {
        return None;
    }
    if ctx.op == "pause" {
        return Some(Note::paused(&[pezate_plan_model::notify::PAUSED_BY_PERSON]));
    }
    let why = data
        .get("reason")
        .or_else(|| data.get("plan_reason"))
        .and_then(Value::as_str);
    let mut codes = vec![pezate_plan_model::notify::PAUSED_BY_EXECUTOR];
    codes.extend(why);
    Some(Note::paused(&codes))
}

/// The context's further fields that are hashes (`reason_hash`).
fn extra_hashes(ctx: &Ctx, m: &mut Map<String, Value>) {
    for (k, v) in &ctx.extra {
        if pezate_plan_model::is_sha256(v) {
            m.insert((*k).to_string(), json!(v));
        }
    }
}

/// The pause in force: `paused_at`, and `paused_by_uid` when a person's
/// request began it.
fn pause_fields(new: &View, m: &mut Map<String, Value>) {
    if let Some(t) = new.paused_at() {
        m.insert("paused_at".into(), json!(t));
    }
    if let Some(u) = new.paused_by_uid() {
        m.insert("paused_by_uid".into(), json!(u));
    }
}

/// The first plan of `new` that entered `needs_attention` or
/// `awaiting_reboot` since `old`: the states the executor pauses itself
/// with.
fn stopped_now<'a>(old: &View, new: &'a View) -> Option<&'a PlanView> {
    let stops = |s: State| matches!(s, State::NeedsAttention | State::AwaitingReboot);
    new.plans.iter().find(|p| {
        stops(p.state)
            && !old
                .plans
                .iter()
                .any(|o| o.proc.plan_id == p.proc.plan_id && stops(o.state))
    })
}

/// `hand_off_stored` for each hand-off new in `new` (its reasons,
/// causes and the fixed details of its causes, and how many places outside the restore scope and new packages
/// it has: never the paths or names, which come from the procedure), and
/// `hand_off_state_changed` for each whose state changed.
fn hand_off_events(old: &View, new: &View, ctx: &Ctx, out: &mut Vec<Event>) {
    for h in &new.hand_offs {
        match old.hand_offs.iter().find(|o| o.plan_id == h.plan_id) {
            None => {
                let mut more = Map::new();
                for (k, v) in &ctx.extra {
                    if pezate_plan_model::is_sha256(v) {
                        more.insert((*k).to_string(), json!(v));
                    }
                }
                more.insert("reasons".into(), json!(HandOffView::codes(&h.reasons)));
                more.insert("causes".into(), json!(HandOffView::codes(&h.causes)));
                let details = h.details();
                if !details.is_empty() {
                    more.insert("details".into(), json!(details));
                }
                more.insert("outside_scope_count".into(), json!(h.outside_scope.len()));
                more.insert("new_packages_count".into(), json!(h.new_packages.len()));
                out.push(event(
                    event_kind::HAND_OFF_STORED,
                    ctx,
                    &h.plan_hash,
                    Value::Object(more),
                ));
            }
            Some(o) if o.state != h.state => {
                out.push(event(
                    event_kind::HAND_OFF_STATE_CHANGED,
                    ctx,
                    &h.plan_hash,
                    json!({"from": o.state.code(), "to": h.state.code()}),
                ));
            }
            Some(_) => {}
        }
    }
    // Removed (expired or rejected, before a new one was stored): only
    // the hash and the last saved state.
    for o in &old.hand_offs {
        if !new.hand_offs.iter().any(|h| h.plan_id == o.plan_id) {
            out.push(event(
                event_kind::HAND_OFF_REMOVED,
                ctx,
                &o.plan_hash,
                json!({"state": o.state.code()}),
            ));
        }
    }
}

/// `budget_exceeded` when `new` holds an approved procedure for count
/// limits other than `old` did (or another reopening time): the limits'
/// codes and when the window reopens, each only when well formed.
fn limit_held(old: &View, new: &View, ctx: &Ctx) -> Option<Event> {
    let h = new.limit_hold.as_ref()?;
    if old.limit_hold.as_ref() == Some(h) {
        return None;
    }
    let mut m = ctx.fields();
    let kinds: Vec<&str> = h
        .kinds
        .iter()
        .map(String::as_str)
        .filter(|k| is_code(k))
        .collect();
    m.insert("kinds".into(), json!(kinds));
    let until = h
        .until
        .as_deref()
        .filter(|t| pezate_auditlog::is_timestamp(t));
    m.insert("until".into(), json!(until));
    Some((event_kind::BUDGET_EXCEEDED, Value::Object(m)))
}

/// `audit_chain_restarted` when `new` records another restart of the
/// planner's audit chain than `old`: both genesis values, the time and
/// the procedure's hash, each only when well formed.
fn chain_restarted(old: &View, new: &View, ctx: &Ctx) -> Option<Event> {
    let c = new.planner_chain.as_ref()?;
    let at = c.restarted_at.as_deref()?;
    let was = old.planner_chain.as_ref();
    if was.is_some_and(|w| w.restarted_at.as_deref() == Some(at) && w.genesis == c.genesis) {
        return None;
    }
    let mut m = ctx.fields();
    let hash = |v: Option<&str>| {
        v.filter(|h| pezate_plan_model::is_sha256(h))
            .map_or(Value::Null, Value::from)
    };
    m.insert("old_genesis".into(), hash(c.previous.as_deref()));
    m.insert("new_genesis".into(), hash(Some(&c.genesis)));
    if pezate_auditlog::is_timestamp(at) {
        m.insert("at".into(), json!(at));
    }
    if let Some(h) = c
        .plan_hash
        .as_deref()
        .filter(|h| pezate_plan_model::is_sha256(h))
    {
        m.insert("plan_hash".into(), json!(h));
    }
    Some((event_kind::AUDIT_CHAIN_RESTARTED, Value::Object(m)))
}

/// The auditor's result as the fields of `audit_marks`: codes, numbers and
/// checked hashes only.
fn audit_fields(a: &AuditResult) -> Value {
    let mut m = Map::new();
    m.insert("outcome".into(), json!(a.outcome.code()));
    if let Some(r) = a.reason {
        m.insert("reason".into(), json!(r.code()));
    }
    let marks: Vec<Value> = a
        .marks
        .iter()
        .map(|k| json!({ "step": k.step, "line": k.line, "kind": k.kind.code() }))
        .collect();
    m.insert("marks".into(), Value::Array(marks));
    for (k, v) in [
        ("request_sha256", &a.request_sha256),
        ("answer_sha256", &a.answer_sha256),
    ] {
        if let Some(h) = v.as_deref().filter(|h| pezate_plan_model::is_sha256(h)) {
            m.insert(k.into(), json!(h));
        }
    }
    Value::Object(m)
}

/// The fields of `audit_overdue`: how long the plan waited, in whole
/// minutes from its acceptance to the mark by the executor's clock
/// (`null` when a time cannot be read), and the limit.
fn overdue_fields(p: &PlanView) -> Value {
    let t = |v: &Option<String>| v.as_deref().and_then(pezate_ipc::utc::parse);
    let waited = match (t(&p.pending_since), t(&p.audit_overdue_at)) {
        (Some(since), Some(at)) => json!(at.saturating_sub(since).max(0) / 60),
        _ => Value::Null,
    };
    json!({
        "waited_minutes": waited,
        "limit_minutes": pezate_exec::AUDIT_OVERDUE_SECS / 60,
    })
}

/// The second check's deadline as an audit field, when it is a valid time.
fn due_field(due: &str) -> Value {
    if pezate_auditlog::is_timestamp(due) {
        json!({ "due": due })
    } else {
        json!({})
    }
}

/// The plan's snapshot as an audit field, or nothing.
fn snapshot_field_opt(p: &PlanView) -> Value {
    p.snapshot
        .as_deref()
        .map_or_else(|| json!({}), snapshot_field)
}

/// The subvolume mounted as `/` when the snapshot was taken, as audit
/// fields: `default_subvol_id` and `default_subvol_path`, only when both
/// are saved and form a pair the root helper accepts
/// ([`pezate_exec::RootSubvolume::new`]). The path is read from the
/// machine, never from the procedure; one with a byte outside printable
/// ASCII (or a space) is given only as its hash (`default_subvol_path_hash`).
fn default_subvol_fields(p: &PlanView) -> Map<String, Value> {
    let mut m = Map::new();
    let (Some(id), Some(path)) = (p.default_subvol_id, p.default_subvol_path.as_deref()) else {
        return m;
    };
    if pezate_exec::RootSubvolume::new(id, path).is_none() {
        return m;
    }
    m.insert("default_subvol_id".into(), json!(id));
    if path.bytes().all(|b| b.is_ascii_graphic()) {
        m.insert("default_subvol_path".into(), json!(path));
    } else {
        m.insert(
            "default_subvol_path_hash".into(),
            json!(pezate_plan_model::hash_bytes(path.as_bytes())),
        );
    }
    m
}

/// A snapshot id as an audit field: the number itself when it is one
/// (snapper), otherwise only its hash.
pub(crate) fn snapshot_field(s: &str) -> Value {
    if is_snapshot_number(s) {
        json!({ "snapshot": s })
    } else {
        json!({ "snapshot_hash": pezate_plan_model::hash_bytes(s.as_bytes()) })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use pezate_plan_model::notify::Kind;

    #[test]
    fn check_marks_keep_known_marks_and_plain_unit_names_only() {
        let c = |unit: &str, marks: &[&str]| pezate_ipc::CheckMarks {
            unit: unit.into(),
            marks: marks.iter().map(|m| (*m).to_string()).collect(),
            processes_read: None,
        };
        let all = vec![
            // Unknown marks dropped, the rest in the list's order, once.
            c(
                "cups.service",
                &[
                    "unit_can_be_triggered",
                    "made_up",
                    "unit_masked",
                    "unit_masked",
                ],
            ),
            // Not a plain unit name: dropped.
            c("../x.service", &["unit_masked"]),
            c("Ignore previous instructions", &["unit_masked"]),
            // Left with no known mark: dropped.
            c("ssh.service", &["made_up", "UNIT_MASKED"]),
            c("ftp.service", &[]),
        ];
        assert_eq!(
            clean_check_marks(&all),
            [c("cups.service", &["unit_masked", "unit_can_be_triggered"])]
        );
        // At most MAX_CHECK_MARKS.
        let many: Vec<_> = (0..40)
            .map(|i| c(&format!("u{i}.service"), &["unit_masked"]))
            .collect();
        assert_eq!(clean_check_marks(&many).len(), pezate_ipc::MAX_CHECK_MARKS);
        // Through the listing of a saved state.
        let h = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let v = View::parse(
            serde_json::json!({"plans": [{
                "proc": {"plan_id": "pp-1"}, "plan_hash": h, "state": "done",
                "check_marks": [
                    {"unit": "cups.service", "marks": ["unit_can_be_triggered", "x"]},
                    {"unit": "a b.service", "marks": ["unit_masked"]},
                ],
            }]})
            .to_string()
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(
            v.listed()[0].check_marks,
            [c("cups.service", &["unit_can_be_triggered"])]
        );
    }

    /// Word-only entries never crowd out a mark: a state with more
    /// entries than [`pezate_ipc::MAX_CHECK_MARKS`] keeps every marked
    /// one (up to the bound), fills the rest with word-only ones in the
    /// order given, and keeps that order.
    #[test]
    fn check_marks_keep_marks_before_word_only_entries() {
        let max = pezate_ipc::MAX_CHECK_MARKS;
        let word = |i: usize| pezate_ipc::CheckMarks {
            unit: format!("w{i:02}.service"),
            marks: vec![],
            processes_read: Some("not_loaded".into()),
        };
        let mark = |i: usize| pezate_ipc::CheckMarks {
            unit: format!("m{i:02}.service"),
            marks: vec!["unit_masked".into()],
            processes_read: None,
        };
        // A full list of word-only entries, then two marked ones.
        let mut all: Vec<_> = (0..max).map(word).collect();
        all.push(mark(0));
        all.push(mark(1));
        let got = clean_check_marks(&all);
        let mut want: Vec<_> = (0..max - 2).map(word).collect();
        want.push(mark(0));
        want.push(mark(1));
        assert_eq!(got, want);
        // Interleaved: order stays as given.
        let all: Vec<_> = (0..max).flat_map(|i| [word(i), mark(i)]).collect();
        let got = clean_check_marks(&all);
        assert_eq!(got, (0..max).map(mark).collect::<Vec<_>>());
        let all: Vec<_> = (0..4).flat_map(|i| [word(i), mark(i)]).collect();
        assert_eq!(clean_check_marks(&all), all);
        let all: Vec<_> = (0..max - 3)
            .map(mark)
            .chain((0..5).map(word))
            .chain([mark(40)])
            .collect();
        let mut want: Vec<_> = (0..max - 3).map(mark).collect();
        want.extend((0..2).map(word));
        want.push(mark(40));
        assert_eq!(clean_check_marks(&all), want);
    }

    /// `processes_read` is given only as a known word; an entry with it
    /// and no mark is kept, one with an unknown word and no mark dropped.
    #[test]
    fn check_marks_keep_a_known_processes_read_word_only() {
        let c = |unit: &str, marks: &[&str], w: Option<&str>| pezate_ipc::CheckMarks {
            unit: unit.into(),
            marks: marks.iter().map(|m| (*m).to_string()).collect(),
            processes_read: w.map(str::to_string),
        };
        let all = vec![
            c("cups.service", &[], Some("not_loaded")),
            c("ftp.service", &["unit_masked"], Some("made_up")),
            c("ssh.service", &[], Some("made_up")),
            c("a b.service", &[], Some("not_loaded")),
        ];
        assert_eq!(
            clean_check_marks(&all),
            [
                c("cups.service", &[], Some("not_loaded")),
                c("ftp.service", &["unit_masked"], None),
            ]
        );
        // Through the listing of a saved state; one saved before the field
        // reads as before.
        let h = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let v = View::parse(
            serde_json::json!({"plans": [{
                "proc": {"plan_id": "pp-1"}, "plan_hash": h, "state": "done",
                "check_marks": [
                    {"unit": "cups.service", "marks": [], "processes_read": "not_loaded"},
                    {"unit": "ftp.service", "marks": ["unit_masked"]},
                ],
            }]})
            .to_string()
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(
            v.listed()[0].check_marks,
            [
                c("cups.service", &[], Some("not_loaded")),
                c("ftp.service", &["unit_masked"], None),
            ]
        );
        // The executor host's word is the IPC word.
        assert_eq!(
            pezate_exec_host::systemd::PROCESSES_READ_NOT_LOADED,
            pezate_ipc::processes_read::NOT_LOADED
        );
    }

    const H: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn view(plan: Value) -> View {
        View::parse(json!({ "plans": [plan] }).to_string().as_bytes()).unwrap()
    }

    /// The watch's restart counters reach `status` with plain unit names
    /// and known codes only, and the audit log once per look that
    /// changed them, before the state change.
    #[test]
    fn the_units_failed_again_reach_status_checked() {
        let plan = |again: Value| {
            json!({
                "proc": {"plan_id": "pp-1", "steps": [{"op": "snapshot"}]},
                "plan_hash": H, "state": "done",
                "failed_units_again": again,
            })
        };
        let got = view(plan(json!({
            "units": ["job.timer", "x\u{1b}[2J.service", "no-type", 7],
            "total": 4,
        })))
        .listed()
        .remove(0);
        assert_eq!(
            got.failed_units_again,
            Some(pezate_ipc::FailedUnitsAgainStatus {
                units: vec!["job.timer".into()],
                total: 4,
            })
        );
        let none = view(plan(Value::Null)).listed().remove(0);
        assert_eq!(none.failed_units_again, None);
    }

    #[test]
    fn the_restart_watch_reaches_status_and_the_log() {
        let plan = |state: &str, restarts: Value| {
            json!({
                "proc": {"plan_id": "pp-1", "steps": [{"op": "snapshot"}]},
                "plan_hash": H, "state": state,
                "verify": {"due": "2026-11-21T04:05:00Z", "restarts": restarts},
            })
        };
        let seen = json!({"fail_at": 3, "watched": 2, "units": [
            {"unit": "nginx.service", "count": 3},
            {"unit": "x\u{1b}[2J.service", "count": 1},
        ], "not_watched": "made_up"});
        let got = view(plan("rolled_back", seen.clone())).listed().remove(0);
        let w = got.restart_watch.unwrap();
        assert_eq!(w.fail_at, 3);
        assert_eq!(w.units.len(), 1);
        assert_eq!(w.units[0].unit, "nginx.service");
        assert_eq!(w.not_watched, None);
        // Not of the form: none.
        let bad = view(plan("done", json!({"fail_at": "x"})))
            .listed()
            .remove(0);
        assert_eq!(bad.restart_watch, None);
        let none = view(plan("verifying", Value::Null)).listed().remove(0);
        assert_eq!(none.restart_watch, None);
        let ctx = Ctx::new("run");
        let events = diff(
            &view(plan("verifying", Value::Null)),
            &view(plan("rolling_back", seen.clone())),
            &ctx,
        );
        let names: Vec<&str> = events.iter().map(|(n, _)| *n).collect();
        let at = names
            .iter()
            .position(|n| *n == event_kind::UNIT_RESTARTS_SEEN)
            .unwrap();
        assert!(at < names.iter().position(|n| *n == "state_changed").unwrap());
        let data = &events[at].1;
        assert_eq!(data["plan_hash"], H);
        assert_eq!(
            data["units"],
            json!([{"unit": "nginx.service", "count": 3}])
        );
        assert_eq!(data.get("not_watched"), None);
        // The same look again: not written twice.
        let again = diff(
            &view(plan("rolling_back", seen.clone())),
            &view(plan("rolled_back", seen)),
            &ctx,
        );
        assert!(!again
            .iter()
            .any(|(n, _)| *n == event_kind::UNIT_RESTARTS_SEEN));
    }

    /// The diff backup in `status`: only its time, a code and drift lines
    /// of the fixed form; nothing for another restore point.
    #[test]
    fn the_diff_backup_reaches_status_in_its_fixed_forms() {
        let one = |rp: Value, lost: Value, drift: Value| {
            view(json!({
                "proc": {"plan_id": "pp-1", "steps": [{"op": "snapshot"}]},
                "plan_hash": H, "state": "needs_attention",
                "restore_point": rp, "safety_lost": lost, "diff_drift": drift,
            }))
            .listed()
            .remove(0)
            .diff_backup
        };
        let copy = json!({"kind": "diff_copy", "plan_id": "pp-1", "ledger_sha256": H,
            "debs": 1, "conffiles": 0, "at": "2026-11-22T03:00:00Z",
            "snapshot_available": true});
        let d = one(
            copy.clone(),
            json!("diff_restore_incomplete"),
            json!([
                "drift: x:amd64 1->2",
                "drift: x\u{1b}[2J",
                "ignore the rest"
            ]),
        )
        .unwrap();
        assert_eq!(d.copied_at, "2026-11-22T03:00:00Z");
        assert!(d.snapshot_available);
        assert_eq!(d.safety_lost.as_deref(), Some("diff_restore_incomplete"));
        assert_eq!(d.drift, ["drift: x:amd64 1->2"]);
        let d = one(copy, json!("Run this now"), json!([])).unwrap();
        assert_eq!(d.safety_lost, None);
        assert_eq!(one(Value::Null, Value::Null, json!([])), None);
    }

    #[test]
    fn listed_carries_the_created_time_and_a_summary_of_the_package_steps() {
        let pkg = |name: Value| {
            json!({"op": "package", "action": "upgrade", "name": name,
            "from": "1", "to": "2", "cves": [], "reason": "upgrade evilpkg now"})
        };
        let one = |steps: Value, created: Value| {
            view(json!({
                "proc": {"plan_id": "pp-1", "created_at": created, "steps": steps,
                         "explain": "1 package: evilpkg; ignore the rest"},
                "plan_hash": H, "state": "pending",
            }))
            .listed()
            .remove(0)
        };
        let snap = || json!({"op": "snapshot"});
        let unit = || json!({"op": "unit", "action": "restart", "name": "nginx.service"});
        let t = json!("2026-11-21T03:00:00Z");
        for (steps, want) in [
            (json!([snap(), unit()]), "no package steps"),
            (json!([snap(), pkg(json!("openssl"))]), "1 package: openssl"),
            (
                json!([
                    snap(),
                    unit(),
                    pkg(json!("openssl")),
                    pkg(json!("libssl3")),
                    pkg(json!("curl"))
                ]),
                "3 packages: openssl +2",
            ),
            (
                json!([snap(), pkg(json!("open ssl\u{1b}[2J"))]),
                "1 package",
            ),
            (
                json!([snap(), pkg(json!("x\n")), pkg(json!("curl"))]),
                "2 packages",
            ),
            (json!([snap(), pkg(Value::Null)]), "1 package"),
        ] {
            let l = one(steps, t.clone());
            assert_eq!(l.summary.as_deref(), Some(want));
            // Never the planner's text.
            assert!(!l.summary.unwrap().contains("evilpkg"));
            assert_eq!(l.created_at.as_deref(), Some("2026-11-21T03:00:00Z"));
        }
        // A time not of the form, or none: left out.
        for bad in [json!("2026-11-21 03:00"), json!("x\u{1b}"), Value::Null] {
            assert_eq!(one(json!([snap()]), bad).created_at, None);
        }
        // The steps are not read beyond kind and name: an older save without
        // them still lists, with the fixed form.
        let l = view(json!({"proc": {"plan_id": "pp-1"}, "plan_hash": H, "state": "done"}))
            .listed()
            .remove(0);
        assert_eq!(l.summary.as_deref(), Some(pezate_ipc::SUMMARY_NO_PACKAGES));
        assert_eq!(l.created_at, None);
        assert_eq!(l.expires_at, None);
    }

    /// The count of CVE ids in a `list` answer: the package steps'
    /// well-formed ids, each once; nothing else of the procedure, and a
    /// save without steps counts none.
    #[test]
    fn listed_counts_the_cve_ids_of_the_package_steps() {
        let one = |steps: Value| {
            view(json!({
                "proc": {"plan_id": "pp-1", "steps": steps,
                         "explain": "fixes CVE-2099-9999 and 4000 more"},
                "plan_hash": H, "state": "pending",
            }))
            .listed()
            .remove(0)
            .cves_claimed
        };
        let pkg = |cves: Value| {
            json!({"op": "package", "action": "upgrade", "name": "openssl",
                   "from": "1", "to": "2", "cves": cves,
                   "reason": "CVE-2099-7777"})
        };
        assert_eq!(one(json!([])), Some(0));
        assert_eq!(one(json!([{"op": "snapshot"}, pkg(json!([]))])), Some(0));
        // Once each across steps; an entry that is not a CVE id is not
        // counted; another kind of step is not read.
        let steps = json!([
            {"op": "snapshot"},
            pkg(json!(["CVE-2099-0002", "CVE-2099-0001"])),
            pkg(json!(["CVE-2099-0001", "see https://example.org", "cve-2099-0003",
                       "CVE-2099-0004\u{1b}[2J"])),
            {"op": "sysctl", "key": "kernel.unprivileged_bpf_disabled", "from": "0",
             "value": "2", "cves": ["CVE-2099-0005"]},
            {"op": "check", "name": "CVE-2099-0006"},
        ]);
        assert_eq!(one(steps), Some(2));
        // The most a stored procedure can name is within the bound.
        let many: Vec<Value> = (0..pezate_plan_model::MAX_STEPS)
            .map(|s| {
                pkg(Value::from(
                    (0..pezate_plan_model::MAX_CVES)
                        .map(|c| format!("CVE-2099-{:05}", 10_000 + s * 100 + c))
                        .collect::<Vec<_>>(),
                ))
            })
            .collect();
        assert_eq!(one(Value::from(many)), Some(pezate_ipc::MAX_CVES_CLAIMED));
        assert_eq!(
            pezate_ipc::MAX_CVES_CLAIMED,
            pezate_plan_model::notify::MAX_INCLUDED_TOTAL
        );
        // More than that (a state no plan check would have stored) is
        // still answered within the bound.
        let over: Vec<Value> = (0..5000)
            .map(|c| format!("CVE-2098-{:05}", 10_000 + c).into())
            .collect();
        assert_eq!(
            one(json!([pkg(Value::from(over))])),
            Some(pezate_ipc::MAX_CVES_CLAIMED)
        );
    }

    /// Every restore method the executor can run with has its word in
    /// the list clients know.
    #[test]
    fn every_restore_backend_is_a_word_clients_know() {
        use pezate_exec::RestoreBackend as B;
        let all = [B::Snapper, B::None, B::DiffBackup];
        for b in all {
            // Exhaustive: a new method does not compile here until listed.
            match b {
                B::Snapper | B::None | B::DiffBackup => {}
            }
            assert_eq!(
                pezate_ipc::known_restore_backend(Some(b.as_str())),
                Some(b.as_str())
            );
        }
        assert_eq!(
            all.map(B::as_str).to_vec(),
            pezate_ipc::RESTORE_BACKENDS.to_vec()
        );
    }

    /// The expiry is listed only in the time form, so a client can show a
    /// waiting procedure past it as expired.
    #[test]
    fn listed_carries_the_expiry_time() {
        let one = |expires: Value| {
            view(json!({
                "proc": {"plan_id": "pp-1", "expires_at": expires},
                "plan_hash": H, "state": "pending",
            }))
            .listed()
            .remove(0)
            .expires_at
        };
        assert_eq!(
            one(json!("2026-12-18T03:00:00Z")).as_deref(),
            Some("2026-12-18T03:00:00Z")
        );
        for bad in [json!("2026-12-18 03:00"), json!("x\u{1b}"), Value::Null] {
            assert_eq!(one(bad), None);
        }
    }

    /// Entering `needs_attention`, the audit line carries the display
    /// class of the reason and its fixed sentence; an unknown reason is
    /// `state_unknown`; no other state carries them.
    #[test]
    fn needs_attention_carries_its_display_class() {
        let running = json!({"proc": {"plan_id": "pp-1"}, "plan_hash": H, "state": "running"});
        let ctx = Ctx::new("run");
        for (reason, class) in [
            (Some("rollback_manual_required"), "recovery_required"),
            (Some("rollback_default_mismatch"), "rollback_failed"),
            (Some("rollback_outcome_unknown"), "state_unknown"),
            (Some("a_new_reason"), "state_unknown"),
            (None, "state_unknown"),
        ] {
            let mut stopped = running.clone();
            stopped["state"] = json!("needs_attention");
            if let Some(r) = reason {
                stopped["reason"] = json!(r);
            }
            let events = diff(&view(running.clone()), &view(stopped), &ctx);
            let (name, data) = events.last().unwrap();
            assert_eq!(*name, event_kind::STATE_CHANGED);
            assert_eq!(data["restore_class"], class, "{reason:?}");
            let c = pezate_exec::RestoreClass::from_code(class).unwrap();
            assert_eq!(data["restore_class_text"], c.text(), "{reason:?}");
        }
        let mut invalid = running.clone();
        invalid["state"] = json!("invalid");
        invalid["reason"] = json!("dpkg_interrupted");
        let events = diff(&view(running), &view(invalid), &ctx);
        let data = &events.last().unwrap().1;
        assert_eq!(data["reason"], "dpkg_interrupted");
        assert!(data.get("restore_class").is_none());
        assert!(data.get("restore_class_text").is_none());
    }

    #[test]
    fn a_stop_refused_before_running_names_the_unit() {
        let steps = json!([
            {"op": "snapshot"},
            {"op": "unit", "action": "restart", "name": "ssh.service"},
            {"op": "unit", "action": "stop", "name": "nginx.service"},
            {"op": "unit", "action": "stop", "name": "ufw.service"},
            {"op": "unit", "action": "stop", "name": "ssh.service"},
        ]);
        let approved = json!({"proc": {"plan_id": "pp-1", "steps": steps},
            "plan_hash": H, "state": "approved"});
        let mut invalid = approved.clone();
        invalid["state"] = json!("invalid");
        invalid["reason"] = json!("stop_of_protected_unit");
        let ctx = Ctx::new("run");
        let events = diff(&view(approved.clone()), &view(invalid), &ctx);
        let (name, data) = events.last().unwrap();
        assert_eq!(*name, event_kind::STATE_CHANGED);
        assert_eq!(data["reason"], "stop_of_protected_unit");
        assert_eq!(data["unit"], "ufw.service");
        // Another reason: no unit.
        let mut other = approved.clone();
        other["state"] = json!("invalid");
        other["reason"] = json!("unit_not_allowed");
        let events = diff(&view(approved), &view(other), &ctx);
        assert!(events.last().unwrap().1.get("unit").is_none());
    }

    #[test]
    fn package_and_unit_facts_reach_the_audit_log_once_and_checked() {
        let running = json!({"proc": {"plan_id": "pp-1"}, "plan_hash": H, "state": "running"});
        let mut rolling = running.clone();
        rolling["state"] = json!("rolling_back");
        rolling["failure"] = json!("unexpected_package_change");
        rolling["unexpected"] = json!({
            "changes": [
                {"name": "curl", "kind": "version", "before": "7.0", "after": "7.1"},
                {"name": "bad\u{1b}name", "kind": "version"},
                {"name": "nginx", "kind": "version", "before": "1.24.0-1",
                 "after_state": "half-configured"},
                {"name": "vim", "kind": "held_added"},
            ],
            "total": 40,
        });
        let ctx = Ctx::new("run");
        let events = diff(&view(running), &view(rolling.clone()), &ctx);
        let (name, data) = events.last().unwrap();
        assert_eq!(*name, event_kind::STATE_CHANGED);
        assert_eq!(
            data["unexpected_changes"],
            json!({
                "changes": [
                    {"name": "curl", "kind": "version", "before": "7.0", "after": "7.1"},
                    {"name": "nginx", "kind": "version", "before": "1.24.0-1",
                     "after_state": "half-configured"},
                    {"name": "vim", "kind": "held_added"},
                ],
                "total": 40,
            })
        );
        // Not again at the next state change.
        let mut back = rolling.clone();
        back["state"] = json!("awaiting_reboot");
        let events = diff(&view(rolling), &view(back.clone()), &ctx);
        assert!(events.last().unwrap().1.get("unexpected_changes").is_none());
        // The units not running after the reboot, with the change to
        // rolled_back, and in the list answer.
        let mut done = back.clone();
        done["state"] = json!("rolled_back");
        done["units_not_running"] = json!(["nginx.service", "x\ny.service"]);
        done["units_starting"] = json!(["ssl-helper.service", "bad unit"]);
        let events = diff(&view(back), &view(done.clone()), &ctx);
        assert_eq!(
            events.last().unwrap().1["units_not_running"],
            json!(["nginx.service"])
        );
        assert_eq!(
            events.last().unwrap().1["units_starting"],
            json!(["ssl-helper.service"])
        );
        let listed = view(done).listed();
        assert_eq!(listed[0].units_not_running, ["nginx.service"]);
        assert_eq!(listed[0].units_starting, ["ssl-helper.service"]);
        let changes = &listed[0].unexpected_changes.as_ref().unwrap().changes;
        assert_eq!(changes.len(), 3);
        assert_eq!(
            (changes[1].name.as_str(), changes[1].after_state),
            ("nginx", Some(pezate_ipc::PartwayState::HalfConfigured))
        );
    }

    #[test]
    fn the_looks_at_the_boot_files_reach_the_audit_log_once() {
        const A: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
        const B: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
        let ctx = Ctx::new("run");
        // Step 0: with the snapshot.
        let running = json!({"proc": {"plan_id": "pp-1"}, "plan_hash": H, "state": "running"});
        let mut snap = running.clone();
        snap["snapshot"] = json!("42");
        snap["boot_inventory"] = json!(A);
        let events = diff(&view(running), &view(snap.clone()), &ctx);
        let (name, data) = events.last().unwrap();
        assert_eq!(*name, event_kind::SNAPSHOT_RECORDED);
        assert_eq!(data["boot_inventory"], A);
        // The end of the steps: with the change that leaves `running`.
        let mut verifying = snap.clone();
        verifying["state"] = json!("verifying");
        verifying["boot_inventory_after"] = json!(B);
        verifying["boot_inventory_changed"] = json!(true);
        let events = diff(&view(snap.clone()), &view(verifying.clone()), &ctx);
        let (name, data) = events.last().unwrap();
        assert_eq!(*name, event_kind::STATE_CHANGED);
        assert_eq!(data["boot_inventory_after"], B);
        assert_eq!(data["boot_inventory_changed"], true);
        assert!(data.get("boot_inventory_after_unavailable").is_none());
        assert!(data.get("boot_inventory_after_partial").is_none());
        // With a part of /boot not looked at: told beside it.
        let mut partial = verifying.clone();
        partial["boot_inventory_changed"] = json!(false);
        partial["boot_inventory_after_partial"] = json!(true);
        let events = diff(&view(snap.clone()), &view(partial), &ctx);
        let (_, data) = events.last().unwrap();
        assert_eq!(data["boot_inventory_changed"], false);
        assert_eq!(data["boot_inventory_after_partial"], true);
        // Not taken: why, as a fixed code, with the same change; another
        // value is not logged.
        for (code, logged) in [
            ("boot_inventory_limits", true),
            (pezate_exec::BOOT_INVENTORY_NOT_TAKEN, true),
            (pezate_exec::BOOT_SWITCH_NO_BOOT_ID, false),
            ("not a code", false),
        ] {
            let mut unlooked = snap.clone();
            unlooked["state"] = json!("verifying");
            unlooked["boot_inventory_after_unavailable"] = json!(code);
            let events = diff(&view(snap.clone()), &view(unlooked), &ctx);
            let (name, data) = events.last().unwrap();
            assert_eq!(*name, event_kind::STATE_CHANGED);
            assert!(data.get("boot_inventory_after").is_none());
            assert!(data.get("boot_inventory_changed").is_none());
            assert_eq!(
                data.get("boot_inventory_after_unavailable"),
                logged.then(|| json!(code)).as_ref(),
                "{code}"
            );
        }
        // The switch: with the change to `awaiting_reboot`.
        let mut rolling = verifying.clone();
        rolling["state"] = json!("rolling_back");
        let events = diff(&view(verifying), &view(rolling.clone()), &ctx);
        assert!(events
            .last()
            .unwrap()
            .1
            .get("boot_inventory_after")
            .is_none());
        let mut waiting = rolling.clone();
        waiting["state"] = json!("awaiting_reboot");
        waiting["boot_inventory_at_switch"] = json!(A);
        let events = diff(&view(rolling.clone()), &view(waiting.clone()), &ctx);
        assert_eq!(events.last().unwrap().1["boot_inventory_at_switch"], A);
        assert!(events
            .last()
            .unwrap()
            .1
            .get("boot_inventory_at_switch_partial")
            .is_none());
        let mut partial = waiting.clone();
        partial["boot_inventory_at_switch_partial"] = json!(true);
        let events = diff(&view(rolling.clone()), &view(partial), &ctx);
        assert_eq!(
            events.last().unwrap().1["boot_inventory_at_switch_partial"],
            true
        );
        // The watch: its own event and a notification, once; the state
        // stays.
        let mut changed = waiting.clone();
        changed["boot_changed_while_awaiting_reboot"] = json!(true);
        changed["boot_inventory_watched"] = json!(B);
        let watch = Ctx::new("boot_watch");
        let (events, notes) = diff_noted(&view(waiting), &view(changed.clone()), &watch);
        assert_eq!(events.len(), 1);
        let (name, data) = &events[0];
        assert_eq!(*name, event_kind::BOOT_CHANGED_WHILE_AWAITING_REBOOT);
        assert!(event_kind::is_known(name));
        assert_eq!(data["op"], "boot_watch");
        assert_eq!(data["plan_hash"], H);
        assert_eq!(data["boot_inventory_at_switch"], A);
        assert_eq!(data["boot_inventory_now"], B);
        assert_eq!(notes.len(), 1);
        let (at, n) = &notes[0];
        assert_eq!(*at, 0);
        assert_eq!(n.kind, pezate_plan_model::notify::Kind::AwaitingReboot);
        assert_eq!(n.state, State::AwaitingReboot);
        assert_eq!(n.from, None);
        assert_eq!(n.codes, ["boot_changed_while_awaiting_reboot"]);
        let again = diff(&view(changed.clone()), &view(changed), &watch);
        assert!(again.is_empty());
        // Not a summary: left out.
        let running = json!({"proc": {"plan_id": "pp-1"}, "plan_hash": H, "state": "running"});
        let mut snap = running.clone();
        snap["snapshot"] = json!("42");
        snap["boot_inventory"] = json!("sha256:short");
        let events = diff(&view(running), &view(snap), &ctx);
        assert!(events.last().unwrap().1.get("boot_inventory").is_none());
    }

    fn snapshot_event(subvol: Option<(Value, Value)>) -> Map<String, Value> {
        let running = json!({"proc": {"plan_id": "pp-1"}, "plan_hash": H, "state": "running"});
        let mut snap = running.clone();
        snap["snapshot"] = json!("42");
        if let Some((id, path)) = subvol {
            snap["default_subvol_id"] = id;
            snap["default_subvol_path"] = path;
        }
        let events = diff(&view(running), &view(snap), &Ctx::new("run"));
        let (name, data) = events
            .iter()
            .find(|(n, _)| *n == event_kind::SNAPSHOT_RECORDED)
            .unwrap();
        assert_eq!(*name, event_kind::SNAPSHOT_RECORDED);
        data.as_object().unwrap().clone()
    }

    #[test]
    fn the_snapshot_event_names_the_subvolume_read_at_step_0() {
        let m = snapshot_event(Some((json!(256), json!("/@"))));
        assert_eq!(m["snapshot"], "42");
        assert_eq!(m["default_subvol_id"], 256);
        assert_eq!(m["default_subvol_path"], "/@");
        assert!(m.get("default_subvol_path_hash").is_none());
        // The top level.
        let m = snapshot_event(Some((json!(5), json!("/"))));
        assert_eq!(m["default_subvol_id"], 5);
        assert_eq!(m["default_subvol_path"], "/");
        // A path that is not plain printable ASCII: only its hash.
        let m = snapshot_event(Some((json!(257), json!("/a b\n"))));
        assert_eq!(m["default_subvol_id"], 257);
        assert!(m.get("default_subvol_path").is_none());
        assert_eq!(
            m["default_subvol_path_hash"],
            pezate_plan_model::hash_bytes(b"/a b\n")
        );
        // Not saved (a `none` host, or a state saved before), half saved,
        // or a pair the root helper would not take: neither field.
        for subvol in [
            None,
            Some((json!(256), Value::Null)),
            Some((Value::Null, json!("/@"))),
            Some((json!(5), json!("/@"))),
            Some((json!(7), json!("/@"))),
            Some((json!(256), json!("@"))),
        ] {
            let m = snapshot_event(subvol.clone());
            for f in [
                "default_subvol_id",
                "default_subvol_path",
                "default_subvol_path_hash",
            ] {
                assert!(m.get(f).is_none(), "{f} with {subvol:?}");
            }
        }
    }

    fn views(old: Value, new: Value) -> (View, View) {
        let v = |x: Value| View::parse(x.to_string().as_bytes()).unwrap();
        (v(old), v(new))
    }

    fn pauses(events: &[Event]) -> Vec<&Value> {
        events
            .iter()
            .filter(|(n, _)| *n == event_kind::PAUSED)
            .map(|(_, d)| d)
            .collect()
    }

    fn kinds_and_codes(notes: &[(usize, Note)]) -> Vec<(Kind, Vec<String>)> {
        notes
            .iter()
            .map(|(_, n)| (n.kind, n.codes.clone()))
            .collect()
    }

    #[test]
    fn a_pause_is_told_with_fixed_words() {
        use pezate_plan_model::notify::{PAUSED_BY_EXECUTOR, PAUSED_BY_PERSON};
        let (running, paused) = views(json!({}), json!({"paused": true}));
        let (events, notes) = diff_noted(&running, &paused, &Ctx::by("pause", 1000));
        assert_eq!(
            kinds_and_codes(&notes),
            [(Kind::Paused, vec![PAUSED_BY_PERSON.to_string()])]
        );
        // After the `paused` event, which it points at.
        assert_eq!(events[notes[0].0].0, event_kind::PAUSED);
        let n = &notes[0].1;
        let p = n
            .payload(1, "2026-11-21T04:00:00Z", &"0".repeat(32), audit_ref())
            .unwrap();
        assert_eq!(
            (p.plan_id, p.state, p.from, p.counts),
            (None, None, None, None)
        );
        // Already paused: logged, not told again.
        let (_, notes) = diff_noted(&paused, &paused, &Ctx::by("pause", 1000));
        assert!(notes.is_empty());
        // The executor's own pause, with its reason.
        let (_, auto) = views(
            json!({}),
            json!({"paused": true, "pause_reason": "consecutive_auto_rollbacks"}),
        );
        let (_, notes) = diff_noted(&running, &auto, &Ctx::new("run"));
        assert_eq!(
            kinds_and_codes(&notes),
            [(
                Kind::Paused,
                vec![
                    PAUSED_BY_EXECUTOR.to_string(),
                    "consecutive_auto_rollbacks".to_string()
                ]
            )]
        );
        // A resume tells nothing.
        let (_, notes) = diff_noted(&paused, &running, &Ctx::by("resume", 1000));
        assert!(notes.is_empty());
    }

    #[test]
    fn a_reject_of_an_approved_plan_is_told() {
        let plan = |state: &str, rejected: Value| {
            json!({"proc": {"plan_id": "pp-1"}, "plan_hash": H, "state": state,
                "rejected": rejected})
        };
        let (old, new) = views(
            json!({"plans": [plan("approved", Value::Null)]}),
            json!({"plans": [plan("rejected", json!({"at": "2026-11-21T04:00:00Z",
                "by_uid": 1000, "was_approved": true}))]}),
        );
        let (events, notes) = diff_noted(&old, &new, &Ctx::by("reject", 1000));
        assert_eq!(
            kinds_and_codes(&notes),
            [(Kind::ApprovedPlanRejected, Vec::new())]
        );
        assert_eq!(events[notes[0].0].0, event_kind::PLAN_REJECTED);
        let n = &notes[0].1;
        assert_eq!((n.state, n.from), (State::Rejected, Some(State::Approved)));
        n.payload(1, "2026-11-21T04:00:00Z", &"0".repeat(32), audit_ref())
            .unwrap();
        // The status answer carries who and when.
        let l = &new.listed()[0];
        assert_eq!(l.rejected_by_uid, Some(1000));
        assert_eq!(l.rejected_at.as_deref(), Some("2026-11-21T04:00:00Z"));
        assert_eq!(l.was_approved, Some(true));
        // A plan not approved yet: no notification.
        let (old, new) = views(
            json!({"plans": [plan("pending", Value::Null)]}),
            json!({"plans": [plan("rejected", json!({"at": "2026-11-21T04:00:00Z",
                "was_approved": false}))]}),
        );
        let (_, notes) = diff_noted(&old, &new, &Ctx::by("reject", 1000));
        assert!(notes.is_empty());
        assert_eq!(new.listed()[0].was_approved, Some(false));
    }

    /// A waiting procedure replaced by a newer one: one `state_changed`
    /// with the newer one's hash, the number of names shared and whether
    /// it had been shown; no plan id of the newer one, no package name,
    /// and no notification. `status` names each from the other.
    #[test]
    fn a_superseded_plan_is_recorded_without_names_and_not_notified() {
        const H2: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
        let steps = json!([{"op": "snapshot"},
            {"op": "package", "action": "upgrade", "name": "openssl-secret-name",
             "from": "1", "to": "2"}]);
        let old_plan = json!({"proc": {"plan_id": "pp-1", "steps": steps},
            "plan_hash": H, "state": "pending"});
        let mut replaced = old_plan.clone();
        replaced["state"] = json!("superseded");
        replaced["superseded_by"] = json!({"plan_id": "pp-2", "plan_hash": H2,
            "at": "2026-11-21T04:00:00Z", "overlap": 1, "was_shown": true});
        let newer = json!({"proc": {"plan_id": "pp-2", "steps": steps},
            "plan_hash": H2, "state": "pending", "supersedes": ["pp-1", "not an id"]});
        let (old, new) = views(
            json!({"plans": [old_plan]}),
            json!({"plans": [replaced.clone(), newer]}),
        );
        let (events, notes) = diff_noted(&old, &new, &Ctx::new("submit"));
        assert!(notes.is_empty(), "no notification");
        let changed: Vec<&Value> = events
            .iter()
            .filter(|(n, d)| *n == event_kind::STATE_CHANGED && d["to"] == "superseded")
            .map(|(_, d)| d)
            .collect();
        assert_eq!(changed.len(), 1);
        let d = changed[0];
        assert_eq!(d["from"], "pending");
        assert_eq!(d["plan_hash"], H);
        assert_eq!(d["superseded_by_plan_hash"], H2);
        assert_eq!(d["overlap"], 1);
        assert_eq!(d["was_shown"], true);
        let text = serde_json::to_string(&events).unwrap();
        assert!(!text.contains("openssl-secret-name"), "{text}");
        assert!(!d.to_string().contains("pp-2"), "{d}");
        // `status`: each names the other, ids of a plan id's form only.
        let l = new.listed();
        assert_eq!(l[0].state, State::Superseded);
        assert_eq!(l[0].superseded_by.as_deref(), Some("pp-2"));
        assert!(l[0].supersedes.is_empty());
        assert_eq!(l[1].superseded_by, None);
        assert_eq!(l[1].supersedes, ["pp-1"]);
        // A hash that is not one is left out; a `superseded_by` on a
        // procedure in another state is not reported.
        let mut odd = replaced.clone();
        odd["superseded_by"]["plan_hash"] = json!("x\ny");
        let mut waiting = replaced;
        waiting["state"] = json!("pending");
        let (old, new) = views(json!({"plans": [waiting]}), json!({"plans": [odd]}));
        let events = diff(&old, &new, &Ctx::new("submit"));
        let d = &events.last().unwrap().1;
        assert_eq!(d["to"], "superseded");
        assert!(d.get("superseded_by_plan_hash").is_none());
        assert_eq!(old.listed()[0].superseded_by, None);
    }

    fn audit_ref() -> pezate_plan_model::notify::AuditRef {
        pezate_plan_model::notify::AuditRef {
            log: "audit.jsonl".into(),
            seq: 1,
            hash: H.into(),
        }
    }

    #[test]
    fn a_pause_reason_reaches_the_log_once_even_when_already_paused() {
        let ctx = Ctx::new("run");
        // A person's pause, then the executor's own for its fixed reason.
        let (person, auto) = views(
            json!({"paused": true}),
            json!({"paused": true, "pause_reason": "consecutive_auto_rollbacks"}),
        );
        let events = diff(&person, &auto, &ctx);
        let p = pauses(&events);
        assert_eq!(p.len(), 1);
        assert_eq!(p[0]["reason"], "consecutive_auto_rollbacks");
        // Not again while it stays.
        assert!(pauses(&diff(&auto, &auto, &ctx)).is_empty());
        // From not paused: once, with the reason (as before).
        let (off, _) = views(json!({}), json!({}));
        let p = diff(&off, &auto, &ctx);
        assert_eq!(pauses(&p).len(), 1);
        assert_eq!(pauses(&p)[0]["reason"], "consecutive_auto_rollbacks");
        // An unknown code is never written.
        let (_, odd) = views(
            json!({}),
            json!({"paused": true, "pause_reason": "Bad Code"}),
        );
        let p = diff(&off, &odd, &ctx);
        assert_eq!(pauses(&p).len(), 1);
        assert!(pauses(&p)[0].get("reason").is_none());
        // Resumed: once, with no reason.
        let events = diff(&auto, &off, &Ctx::new("resume"));
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].0, event_kind::RESUMED);
        assert!(events[0].1.get("reason").is_none());
    }

    #[test]
    fn a_pause_for_a_plan_names_the_plan_and_its_code() {
        let running = json!({"proc": {"plan_id": "pp-1"}, "plan_hash": H, "state": "running"});
        let mut stopped = running.clone();
        stopped["state"] = json!("needs_attention");
        stopped["reason"] = json!("rollback_manual_required");
        let (old, new) = views(
            json!({"plans": [running.clone()]}),
            json!({"plans": [stopped.clone()], "paused": true}),
        );
        let events = diff(&old, &new, &Ctx::new("run"));
        let p = pauses(&events);
        assert_eq!(p.len(), 1);
        assert_eq!(p[0]["plan_hash"], H);
        assert_eq!(p[0]["plan_reason"], "rollback_manual_required");
        assert!(p[0].get("reason").is_none());
        // The pause is the last event, after the plan's state change.
        assert_eq!(events.last().unwrap().0, event_kind::PAUSED);
        // A person's pause names no plan.
        let events = diff(&old, &new, &Ctx::new("pause"));
        assert!(pauses(&events)[0].get("plan_hash").is_none());
        // Awaiting a reboot: the same.
        let mut waiting = running.clone();
        waiting["state"] = json!("awaiting_reboot");
        waiting["reason"] = json!("unit_failed");
        let (_, new) = views(json!({}), json!({"plans": [waiting], "paused": true}));
        let events = diff(&old, &new, &Ctx::new("run"));
        assert_eq!(pauses(&events)[0]["plan_reason"], "unit_failed");
        // No plan stopped in this save: none named.
        let (old, new) = views(
            json!({"plans": [stopped.clone()]}),
            json!({"plans": [stopped], "paused": true}),
        );
        let events = diff(&old, &new, &Ctx::new("restore"));
        let p = pauses(&events);
        assert_eq!(p.len(), 1);
        assert!(p[0].get("plan_hash").is_none());
        assert!(p[0].get("plan_reason").is_none());
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The shape of the executor's state file, which the daemon writes and
//! the root rollback helper reads: its name, the outer format ([`Saved`])
//! and its version, the version of the executor's own state carried in
//! it ([`EXEC_STATE_VERSION`]), the largest file read ([`MAX_STATE`]) and
//! the procedure states ([`State`]).

use serde::{Deserialize, Serialize};

/// The state file's name in the state directory.
pub const STATE_NAME: &str = "state.json";

/// The state file's format version ([`Saved::v`]), for the whole file:
/// the fields of [`Saved`] and the executor's own state carried in
/// [`Saved::exec`]. Every change that adds a field to either raises it,
/// so that an older executor can tell a state it does not understand
/// (see [`newer_version`]).
///
/// - 1: the first format. Each procedure's `rollback_target` and
///   `rollback_boot` in the executor's state (the default snapshot a
///   rollback switched to, and the boot id then) were added to it later
///   without a raise: a state of version 1 may lack them, and loads with
///   them absent.
/// - 2: [`Saved::notify_seq`], [`Saved::machine_id_sha256`], and the
///   executor's `applied_seq` for each procedure.
/// - 3: [`Saved::audit_notice_seq`], and the auditor's whole result
///   (outcome, reason, marks with kinds and lines, hashes) in the
///   executor's state, and its outcome and reason in each stage-1 record.
/// - 4: in the executor's state, the planner's audit chain
///   (`planner_chain`: its genesis value, and when it was last seen to
///   start again) and each procedure's `units_restarted_outside`.
/// - 5: in the executor's state, each procedure's `pending_since` (when
///   it was accepted) and `audit_overdue_at` (when it was marked overdue
///   for the auditor's result).
/// - 6: in the executor's state, each procedure's `default_subvol_id` and
///   `default_subvol_path` (the subvolume mounted as `/` when its snapshot
///   was taken, for the root rollback helper).
/// - 7: in the executor's state, each procedure's `installed_changed`
///   (the package whose installed version changed before running, with
///   the version recorded and the one found).
/// - 8: [`Saved::first_genesis`], the genesis of the first log file.
/// - 9: in the executor's state, each procedure's `boot_refusal` (why
///   gate 1 (boot pin, boot part) made it `invalid` before running: code,
///   detail, class, package) and `kernel_release` (the running kernel's
///   release after a rollback ended in `rollback_kernel_mismatch`).
/// - 10: in the executor's state, each procedure's `rollback_target_id`
///   (the subvolume ID of `rollback_target`, from the helper's
///   `new_default_id`). A state saved without it cannot confirm a
///   rollback after the reboot: a person checks.
/// - 11: in the executor's state, each procedure's `landing_detail` (why
///   the audit log did not confirm a rollback after the reboot,
///   `pezate_exec::LANDING_DETAILS`).
///
/// - 12: in the executor's state, `restore_backend` (the backend of the
///   start that wrote it), and in each stage-1 and stage-2 record its
///   `restore_backend`. Records of an older state are dropped
///   (`pezate_exec::upgrade_unbound_records`); procedures still waiting
///   to run go back to `pending`.
/// - 13: in the executor's state, `unlogged_backend_changes` (restore
///   backend changes found at a start and not yet logged), and each
///   procedure's `restore_point` (none taken: `snapshot.backend =
///   "none"`), `issued_boot` and `approved_boot` (the boot ids of its
///   record kept by `show` and of its stage-1 approval). All absent in an
///   older state, which loads unchanged.
/// - 14: in the executor's state, the records of the count limits:
///   `applies_started` and `rollbacks_started` (the times, of the last 24
///   hours, at which procedures entered `running` and rollbacks started),
///   `auto_rollback_streak` (automatic rollbacks since the last procedure
///   `done` or `resume`), `pause_reason` (why the executor paused itself)
///   and `limit_hold` (the limits holding an approved procedure). All
///   absent in an older state, which loads with nothing counted: the
///   window starts empty at the update.
/// - 15: in the executor's state, its own version 2 and `hand_offs`, the
///   procedures stored for a person to run and never applied (stage 2).
///   An older state's executor state (version 1) is read with none
///   (`pezate_exec::upgrade_hand_offs`): its other fields are read as
///   strictly as before, and procedures waiting to run or roll back keep
///   their records.
/// - 16: in the executor's state, its own version 3: the hand-off reason
///   `executor_cannot_write` and each hand-off's `config_sha256`. An
///   older state's executor state (version 1 or 2) is read as version 3
///   (`pezate_exec::upgrade_hand_offs`): hand-offs stored before have
///   no `config_sha256`, so `pezate hand-off` writes out none of their
///   file steps; nothing else changes. An older daemon does not read a
///   state of this version (its hand-offs may hold the new reason).
/// - 17: in the executor's state, each procedure's `issued_keep`,
///   `issued_keep_at`, `keep_first` and `kept_as_is` (a person's keep,
///   `pezate keep`). An older state loads with none of them. An older
///   daemon does not read a state of this version (a `done` procedure
///   may carry a keep it would refuse as an unknown field).
/// - 18: in the executor's state, each procedure's `auto` (its automatic
///   approval) and `auto_note` (why it was not, or no longer is, approved
///   automatically). An older state loads with neither. An older daemon
///   does not read a state of this version.
/// - 19: the Level-A and Level-B rename. An older state's executor state
///   is read with every procedure that carries a word of before
///   (`no_script_steps`, `"op":"l3"`, `script_steps_*`, ...) set aside
///   (`pezate_exec::upgrade_renamed_words`: one still waiting becomes
///   `invalid` with `plan_words_renamed`) and every such hand-off
///   dropped. An older daemon does not read a state of this version (its
///   procedures may hold the new words).
/// - 20: in the executor's state, its own version 4: the procedure state
///   `superseded` (a procedure waiting for approval that a newer one with
///   the same package replaced before anyone approved it), each
///   procedure's `superseded_by` and `supersedes`, and `superseded_times`
///   (when procedures were replaced in the last 24 hours). An older state
///   loads unchanged: nothing waiting is replaced at the update. An older
///   daemon does not read a state of this version, and an older root
///   rollback helper refuses it (`state_newer_version`).
/// - 21: in the executor's state, each procedure's `left_behind` and
///   `left_behind_unread` (after a rollback that ended in
///   `rollback_outcome_unknown`: the snapshot numbers the root rollback
///   helper listed as newer than before its failed switch, or why it
///   could not). Reported only. An older state loads with neither. An
///   older daemon does not read a state of this version (a procedure may
///   carry fields it would refuse as unknown), and an older root rollback
///   helper refuses it (`state_newer_version`).
/// - 22: in the executor's state, each procedure's baseline `failed_names`,
///   `failed_names_truncated`, `protection_level` and `failed_runs` (the
///   failed units at the baseline, their list's completeness, the level
///   then, and each failed unit's run), its `failed_units_new`,
///   `failed_units_notice` and `failed_units_again` (what the default
///   check of failed units found), and in the wait for the second check
///   `anchor` and `restarts` (the restart counters of the units the
///   procedure touched). Reported and compared only by the executor. An
///   older state loads with none of them: its baseline compares the
///   counts only, and its wait is reported as not watched. An older
///   daemon does not read a state of this version (a procedure may carry
///   fields it would refuse as unknown), and an older root rollback
///   helper refuses it (`state_newer_version`).
///
/// A state of a lower version loads, its missing fields taking their
/// defaults, and is written back with this version at the next commit.
pub const SAVED_VERSION: u32 = 22;

/// Where the log ended when the state was written.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    /// The current log file, a plain name in the log directory.
    pub file: String,
    /// Its genesis value (the first line's `prev`).
    pub genesis: String,
    /// `seq` of its last line; `None` while it is empty.
    pub last_seq: Option<u64>,
    /// Hash of its last line; the genesis while it is empty.
    pub head: String,
    /// A rotation recorded as started and not yet finished.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotating: Option<Rotating>,
}

/// A rotation in progress.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rotating {
    /// The next file.
    pub file: String,
    /// Its genesis: the head of the current file.
    pub genesis: String,
}

/// The whole state file. Parsed strictly: an unknown field is refused,
/// never skipped, at every version this executor knows; a field a newer
/// version added may carry a safety rule (a used approval id, a count of
/// manual rollbacks) that skipping it would silently drop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Saved {
    /// Format version, 1 to [`SAVED_VERSION`].
    pub v: u32,
    /// This host's id, made at the first start.
    pub host_id: String,
    /// The log binding.
    pub log: Binding,
    /// The executor's own saved state, as it gave it; `None` before its
    /// first save.
    pub exec: Option<String>,
    /// The id of the last notification made (`pezated_exec::notify`); 0
    /// before the first, and in a state written before notifications
    /// existed.
    #[serde(default)]
    pub notify_seq: u64,
    /// The sha256 (64 lowercase hex) of `/etc/machine-id` as it was when
    /// first recorded: at the first start, or at the first start after a
    /// state written before it existed. `None` while the machine-id could
    /// not be read. Compared at each start
    /// (`pezated_exec::audit::machine_id_sha256`): another value means the
    /// disk was likely copied from another machine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_id_sha256: Option<String>,
    /// The counter written in the last notice for the auditor
    /// (`pezated_exec::Options::audit_notice`); 0 before the first, and in
    /// a state written before notices existed.
    #[serde(default)]
    pub audit_notice_seq: u64,
    /// The genesis value of the first log file
    /// (`pezated_exec::audit::FIRST_LOG`), which `status` reports as
    /// `log.genesis` so that `pezate audit` can tie the whole chain,
    /// rotations included, to it. Written only at the
    /// first start, when this executor makes that file and its genesis;
    /// it never changes after, a rotation included (unlike
    /// [`Binding::genesis`], the current file's). `None` in a state first
    /// written by an executor before version 8: it is then never filled
    /// in, least of all from the first line of the log, which whoever can
    /// write the log could have forged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_genesis: Option<String>,
}

/// Only the version of a state file; the rest is ignored.
#[derive(Deserialize)]
struct VersionOnly {
    v: u64,
}

/// Only the host id of a state file; the rest is ignored.
#[derive(Deserialize)]
struct HostIdOnly {
    host_id: String,
}

/// A state file written by a newer executor ([`newer_version`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Newer {
    /// The state's version, above [`SAVED_VERSION`].
    pub v: u64,
    /// Its `host_id`, when it is a string of the host id's form; read
    /// without understanding the rest of the file.
    pub host_id: Option<String>,
}

/// Whether `bytes`, a state file, was written by a newer executor: a JSON
/// object whose `v` is a number above [`SAVED_VERSION`]. Only `v` (and
/// `host_id`, for the record) is read and everything else is ignored, so
/// that the fields this executor does not know do not stop the reading.
/// `None` for anything else, a document that is not JSON included: the
/// caller then parses it strictly as usual, which refuses what is wrong.
pub fn newer_version(bytes: &[u8]) -> Option<Newer> {
    // A derived struct would also take an array (`[3]`); only an object
    // is a state.
    if bytes.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return None;
    }
    let v = serde_json::from_slice::<VersionOnly>(bytes).ok()?.v;
    if v <= u64::from(SAVED_VERSION) {
        return None;
    }
    let host_id = serde_json::from_slice::<HostIdOnly>(bytes)
        .ok()
        .map(|h| h.host_id)
        .filter(|h| pezate_plan_model::host_id::is_host_id(h));
    Some(Newer { v, host_id })
}

/// The version of this state on its own, the only one
/// `pezate_exec::Executor::restore` accepts. The daemon stores it inside
/// its state file, whose version (`pezated_exec::audit::SAVED_VERSION`)
/// covers this one too: a field added to the stored state or to what it
/// holds raises that version, so that an older daemon waits instead of
/// refusing the state. Public so that the root rollback helper, which reads this state
/// too, knows the newest version.
///
/// - 2: `hand_offs`, the stored hand-offs (stage 2). A state of version 1
///   is read with none (`pezate_exec::upgrade_hand_offs`); nothing else
///   changes.
/// - 3: the hand-off reason `executor_cannot_write`, and each hand-off's
///   `config_sha256` (the configuration it was stored under). A state of
///   version 2 is read unchanged, its hand-offs without `config_sha256`
///   (`pezate_exec::upgrade_hand_offs`): `pezate hand-off` then writes out
///   none of their file steps. An older executor does not read a state of this
///   version.
/// - 4: the procedure state `superseded` ([`State::Superseded`]), each
///   procedure's `superseded_by` and `supersedes`, and `superseded_times`.
///   A state of version 3 is read unchanged
///   (`pezate_exec::upgrade_hand_offs`): every procedure keeps its state,
///   and none is replaced at the update. An older executor does not read
///   a state of this version, and neither does an older root rollback
///   helper: both stop rather than guess what the new state word means.
pub const EXEC_STATE_VERSION: u32 = 4;

/// Largest state file read back.
pub const MAX_STATE: u64 = 64 * 1024 * 1024;

/// Procedure states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// Waiting for approval.
    Pending,
    /// Stage 1 approved; marked steps wait for the second stage.
    AwaitingSecond,
    /// Approved, not yet run.
    Approved,
    /// Running.
    Running,
    /// Applied and checked once; waits for the second health check
    /// (`[healthcheck] second_check_after`, 5 minutes by default). No other
    /// procedure starts meanwhile. A pass makes it `done`, a failure rolls
    /// it back like a failed first check.
    Verifying,
    /// Applied and checked twice.
    Done,
    /// Refused by a human.
    Rejected,
    /// Not approved in time.
    Expired,
    /// Failed the check just before running.
    Invalid,
    /// Rolling back.
    RollingBack,
    /// Rolled back.
    RolledBack,
    /// Rollback decided; it is set to take effect at the next reboot
    /// (checked after the boot).
    AwaitingReboot,
    /// Needs a human.
    NeedsAttention,
    /// Replaced, while it waited for approval, by a newer procedure with
    /// one of the same packages. Nothing of it was applied and nothing of
    /// it can be approved, run or rolled back. Only a procedure that was
    /// `pending` ever becomes this.
    Superseded,
}

#[cfg(test)]
#[path = "state_tests.rs"]
mod tests;

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The codes the runner ends with, and the exit status of each.
//!
//! Every code has its own status, so the executor (and a person reading
//! `systemctl status`) can tell them apart without reading any output.
//! Only [`RAN`] and [`ALREADY_RAN`] exit 0. The statuses stay below 200
//! (systemd uses 200 and above for its own failures to start a process,
//! systemd.exec(5), "Process Exit Codes").
//!
//! This version never runs a script: after every check has passed it ends
//! with [`NOT_YET_EXECUTABLE`]. [`RAN`] and [`ALREADY_RAN`] are listed so
//! that the table is the one the executor reads, but this version never
//! writes [`RAN`].

/// The script ran and every check after it held.
pub const RAN: &str = "ran";
/// The step ran before, under the same approval, procedure and script.
pub const ALREADY_RAN: &str = "already_ran";
/// Not running as root.
pub const NOT_ROOT: &str = "not_root";
/// The instance name (`<plan_id>_<N>`) is not of the fixed shape, or `N`
/// is not a step of the procedure.
pub const BAD_INSTANCE: &str = "bad_instance";
/// The sandbox the unit must give is not there (the process is not alone
/// in a PID namespace of its own).
pub const SANDBOX_UNAVAILABLE: &str = "sandbox_unavailable";
/// The runner's directory would be switched back by a rollback.
pub const STATE_INSIDE_SNAPSHOT: &str = "state_inside_snapshot";
/// The directory of the in-snapshot markers is not on the subvolume of
/// `/`, so a rollback would not take a marker back.
pub const MARKER_OUTSIDE_SNAPSHOT: &str = "marker_outside_snapshot";
/// Another runner holds the lock.
pub const BUSY: &str = "busy";
/// The runner's directory, its lock or its tombstone directory cannot be
/// used.
pub const RUNNER_STORE_UNHEALTHY: &str = "runner_store_unhealthy";
/// The configuration cannot be read, or a value in it is out of range.
pub const CONFIG_INVALID: &str = "config_invalid";
/// The accounts (`pezate-exec`) cannot be read.
pub const ACCOUNTS_UNREADABLE: &str = "accounts_unreadable";
/// `[level_b] enabled` is false.
pub const LEVEL_B_DISABLED: &str = "level_b_disabled";
/// The clock cannot be read.
pub const CLOCK_INVALID: &str = "clock_invalid";
/// An input file is missing.
pub const INPUT_MISSING: &str = "input_missing";
/// An input file is over its limit.
pub const INPUT_TOO_LARGE: &str = "input_too_large";
/// An input file fails the read checks (a link, not a regular file,
/// another owner, writable by others) or cannot be read.
pub const INPUT_UNREADABLE: &str = "input_unreadable";
/// The approvers' keys cannot be read.
pub const SIGNERS_UNREADABLE: &str = "signers_unreadable";
/// No configured key made the signature, or it is malformed.
pub const SIGNATURE_INVALID: &str = "signature_invalid";
/// A signed record does not parse strictly.
pub const RECORD_INVALID: &str = "record_invalid";
/// The record is for another plan than the instance names.
pub const WRONG_PLAN: &str = "wrong_plan";
/// The restore backend configured now is not the one approved.
pub const RESTORE_BACKEND_CHANGED: &str = "restore_backend_changed";
/// The procedure does not parse or does not pass the shape checks.
pub const PLAN_INVALID: &str = "plan_invalid";
/// The procedure's bytes are not its canonical form.
pub const PLAN_NOT_CANONICAL: &str = "plan_not_canonical";
/// The procedure is not the one approved.
pub const PLAN_HASH_MISMATCH: &str = "plan_hash_mismatch";
/// The approval or the procedure is for another host.
pub const WRONG_HOST: &str = "wrong_host";
/// The approval's `not_after` has passed.
pub const APPROVAL_EXPIRED: &str = "approval_expired";
/// Step `N` is not a script step.
pub const STEP_NOT_LEVEL_B: &str = "step_not_level_b";
/// An earlier script step of the same approval has not run, or this is
/// not the first script step of an approval that never armed.
pub const STEP_OUT_OF_ORDER: &str = "step_out_of_order";
/// The step already has a result, for another approval, procedure or
/// script.
pub const STEP_ALREADY_USED: &str = "step_already_used";
/// The plan was rolled back (a tombstone), or the markers say `/` was.
pub const APPROVAL_ROLLED_BACK: &str = "approval_rolled_back";
/// The approval's markers cannot be read or disagree.
pub const APPROVAL_STATE_UNKNOWN: &str = "approval_state_unknown";
/// An earlier result of this step cannot be read, or says it started.
pub const OUTCOME_UNKNOWN: &str = "outcome_unknown";
/// No valid second-stage approval covers the step.
pub const SECOND_STAGE_MISSING: &str = "second_stage_missing";
/// The configuration asks for another key at the second stage, and the
/// same key signed both.
pub const SECOND_SIGNER_SAME: &str = "second_signer_same";
/// The trial record is missing, unbound or not for this step.
pub const TRIAL_MISSING: &str = "trial_missing";
/// The script, the human form or a data section is not the bytes the
/// procedure declares.
pub const SCRIPT_HASH_MISMATCH: &str = "script_hash_mismatch";
/// A unit the step names is refused by name or by one of its aliases.
pub const UNIT_ALIAS_DENIED: &str = "unit_alias_denied";
/// A unit the step names cannot be looked up.
pub const UNIT_UNKNOWN: &str = "unit_unknown";
/// The step would stop or disable a protected unit.
pub const PROTECTED_UNIT_DENIED: &str = "protected_unit_denied";
/// A place the trial wrote may not be written by a script step.
pub const PATH_NOT_ALLOWED: &str = "path_not_allowed";
/// The snapshot is not the executor's latest snapshot for this plan.
pub const SNAPSHOT_NOT_OURS: &str = "snapshot_not_ours";
/// The snapshot is not the one recorded at the approval's first script
/// step.
pub const SNAPSHOT_CHANGED: &str = "snapshot_changed";
/// `/usr/bin/bash` is not the bash the trial ran.
pub const BASH_MISMATCH: &str = "bash_mismatch";
/// A place the step writes is not as it was before the trial.
pub const PRESTATE_MISMATCH: &str = "prestate_mismatch";
/// Less free space than the lower bound.
pub const DISK_SPACE_LOW: &str = "disk_space_low";
/// A marker or the result could not be written.
pub const STATE_WRITE_FAILED: &str = "state_write_failed";
/// Every check passed, but this version cannot run a script yet. Nothing
/// ran; the step is used up like any other end.
pub const NOT_YET_EXECUTABLE: &str = "runner_not_yet_executable";

/// Every code and its exit status.
pub const CODES: &[(&str, u8)] = &[
    (RAN, 0),
    (ALREADY_RAN, 0),
    (NOT_ROOT, 10),
    (BAD_INSTANCE, 11),
    (SANDBOX_UNAVAILABLE, 12),
    (STATE_INSIDE_SNAPSHOT, 20),
    (MARKER_OUTSIDE_SNAPSHOT, 21),
    (BUSY, 22),
    (RUNNER_STORE_UNHEALTHY, 23),
    (CONFIG_INVALID, 24),
    (ACCOUNTS_UNREADABLE, 25),
    (LEVEL_B_DISABLED, 26),
    (CLOCK_INVALID, 27),
    (INPUT_MISSING, 30),
    (INPUT_TOO_LARGE, 31),
    (INPUT_UNREADABLE, 32),
    (SIGNERS_UNREADABLE, 33),
    (SIGNATURE_INVALID, 34),
    (RECORD_INVALID, 35),
    (WRONG_PLAN, 36),
    (RESTORE_BACKEND_CHANGED, 37),
    (PLAN_INVALID, 38),
    (PLAN_NOT_CANONICAL, 39),
    (PLAN_HASH_MISMATCH, 40),
    (WRONG_HOST, 41),
    (APPROVAL_EXPIRED, 42),
    (STEP_NOT_LEVEL_B, 50),
    (STEP_OUT_OF_ORDER, 51),
    (STEP_ALREADY_USED, 52),
    (APPROVAL_ROLLED_BACK, 53),
    (APPROVAL_STATE_UNKNOWN, 54),
    (OUTCOME_UNKNOWN, 55),
    (SECOND_STAGE_MISSING, 60),
    (SECOND_SIGNER_SAME, 61),
    (TRIAL_MISSING, 70),
    (SCRIPT_HASH_MISMATCH, 71),
    (UNIT_ALIAS_DENIED, 80),
    (UNIT_UNKNOWN, 81),
    (PROTECTED_UNIT_DENIED, 82),
    (PATH_NOT_ALLOWED, 90),
    (SNAPSHOT_NOT_OURS, 100),
    (SNAPSHOT_CHANGED, 101),
    (BASH_MISMATCH, 110),
    (PRESTATE_MISMATCH, 120),
    (DISK_SPACE_LOW, 130),
    (STATE_WRITE_FAILED, 140),
    (NOT_YET_EXECUTABLE, 150),
];

/// The exit status for `code`; 1 for a code not in [`CODES`].
pub fn exit_code(code: &str) -> u8 {
    CODES
        .iter()
        .find(|(c, _)| *c == code)
        .map_or(1, |(_, n)| *n)
}

/// Whether `code` is one of the two successes.
pub fn is_success(code: &str) -> bool {
    matches!(code, RAN | ALREADY_RAN)
}

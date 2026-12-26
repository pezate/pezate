// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The reason codes this crate hands out and the time limits of the
//! helper's child processes. The codes are words in result files,
//! journal lines and the ledger; they are never shown as prose.

/// Whether this backend restores on a request that carries no
/// signature of a person. It does not: the ledger refuses such a merge
/// request and a row that records one. The code that decides when the
/// helper may believe a failure it read itself is not in this version,
/// and nothing outside this crate can switch it on.
pub const LVM_AUTO_ROLLBACK: bool = false;
/// Whether a snapshot is taken on an approval that a policy gave
/// without a person's signature. It is not: the helper cannot check
/// the policy itself in this version.
pub const LVM_POLICY_APPROVAL: bool = false;

/// A merge was asked without a person's signature.
pub const LVM_AUTO_ROLLBACK_NOT_ENABLED: &str = "lvm_auto_rollback_not_enabled";
/// A take was asked on an approval given by a policy.
pub const POLICY_APPROVAL_NOT_SUPPORTED: &str = "policy_approval_not_supported";
/// A report of an LVM tool was too large, malformed or unexpected.
pub const LVM_REPORT_INVALID: &str = "lvm_report_invalid";
/// What setup recorded does not match what the tools report now.
pub const LVM_ANCHOR_MISMATCH: &str = "lvm_anchor_mismatch";
/// A recorded PV UUID shows on two devices or in two rows.
pub const LVM_DUPLICATE_PV: &str = "lvm_duplicate_pv";
/// The root LV is a thin volume; this backend does not handle those.
pub const LVM_ROOT_THIN: &str = "lvm_root_thin";
/// The root LV is laid out in a way this backend does not handle.
pub const LVM_ROOT_LAYOUT_UNSUPPORTED: &str = "lvm_root_layout_unsupported";
/// The ledger is unreadable or malformed.
pub const LEDGER_INVALID: &str = "ledger_invalid";
/// The snapshot does not fit, with a detail code.
pub const INSUFFICIENT_SPACE: &str = "insufficient_space";
/// Detail: the swap files on the root LV need more than the size cap.
pub const LVM_SWAP_ON_ROOT: &str = "lvm_swap_on_root";
/// Detail: the volume group has too little free space.
pub const LVM_VG_FREE: &str = "lvm_vg_free";
/// The ledger is blocked, or a held row is alive; root must look.
pub const LVM_BLOCKED_NEEDS_ROOT: &str = "lvm_blocked_needs_root";
/// Detail and daily notice: a row is held for a plan needing attention.
pub const LVM_ATTENTION_HELD: &str = "lvm_attention_held";
/// A merge is requested or running; no new snapshot.
pub const LVM_SNAPSHOT_BUSY: &str = "lvm_snapshot_busy";
/// A merge into the root LV runs or waits to be finished; no new
/// snapshot until it ends. Not a block: the same request passes once
/// the merge is over, by itself or by the patrol.
pub const LVM_MERGE_IN_PROGRESS: &str = "lvm_merge_in_progress";
/// An `intent` row is alive and its snapshot must be settled first.
pub const LVM_ORPHAN_UNRESOLVED: &str = "lvm_orphan_unresolved";
/// The patrol removed the restore point.
pub const RESTORE_POINT_DROPPED: &str = "restore_point_dropped";
/// Detail: the keep time ran out.
pub const LVM_SNAPSHOT_EXPIRED: &str = "lvm_snapshot_expired";
/// Detail: the snapshot overflowed and is invalid.
pub const LVM_SNAPSHOT_INVALID: &str = "lvm_snapshot_invalid";
/// Detail: a held row reached the hard limit.
pub const LVM_ATTENTION_EXPIRED: &str = "lvm_attention_expired";
/// Notice: the clock stands before the time a snapshot was taken or
/// last looked at, or leapt ahead since; nothing is removed by age.
pub const LVM_CLOCK_SUSPECT: &str = "lvm_clock_suspect";
/// The merge failed part way; also a block reason.
pub const LVM_MERGE_FAILED: &str = "lvm_merge_failed";
/// The requested rollback did not take effect.
pub const ROLLBACK_NOT_EFFECTIVE: &str = "rollback_not_effective";
/// Detail and block reason: the snapshot overflowed after the request.
pub const LVM_MERGE_INVALIDATED: &str = "lvm_merge_invalidated";
/// The snapshot vanished before the reboot; also a block reason.
pub const ROLLBACK_LOST_BEFORE_REBOOT: &str = "rollback_lost_before_reboot";
/// The landing could not be decided.
pub const ROLLBACK_UNVERIFIED: &str = "rollback_unverified";
/// Finishing the merge failed; after [`crate::finish::MAX_FINISH_ATTEMPTS`]
/// tries also a block reason.
pub const LVM_MERGE_FINISH_FAILED: &str = "lvm_merge_finish_failed";

/// Block reason: the snapshot of a held row became invalid or vanished
/// before root looked. Losing the snapshot must not be a way around
/// the hold, so the hold turns into this block.
pub const LVM_HELD_SNAPSHOT_LOST: &str = "lvm_held_snapshot_lost";

/// A merge was asked for a plan whose row is not the newest.
pub const NOT_LATEST: &str = "not_latest";
/// A merge was asked for a snapshot past the hard limit.
pub const EXPIRED: &str = "expired";
/// The merge was already requested.
pub const ALREADY_ROLLED_BACK: &str = "already_rolled_back";

/// Why the ledger may be blocked, a closed list.
pub const BLOCK_REASONS: &[&str] = &[
    LVM_MERGE_INVALIDATED,
    LVM_MERGE_FAILED,
    LVM_MERGE_FINISH_FAILED,
    ROLLBACK_LOST_BEFORE_REBOOT,
    LVM_HELD_SNAPSHOT_LOST,
];

/// Longest run of one LVM command that only reads, in seconds.
pub const READ_SECS: u64 = 20;
/// Longest run of one LVM command that changes something, in seconds.
pub const CHANGE_SECS: u64 = 60;
/// Longest signature check, in seconds.
pub const VERIFY_SECS: u64 = 10;
/// Time limit of the take and merge units, in seconds.
pub const TAKE_UNIT_SECS: u64 = 300;
/// Time limit of the check and keep units, in seconds.
pub const CHECK_UNIT_SECS: u64 = 60;
/// Time limit of the patrol and landing units, in seconds.
pub const WATCH_UNIT_SECS: u64 = 120;

// One finishing run of the patrol and one more read fit its unit, and
// the units are ordered check < patrol < take. Checked when compiled.
const _: () = assert!(crate::finish::FINISH_NEEDS_SECS + READ_SECS <= WATCH_UNIT_SECS);
const _: () = assert!(CHECK_UNIT_SECS < WATCH_UNIT_SECS && WATCH_UNIT_SECS < TAKE_UNIT_SECS);

/// The longest a run with this many children of each kind may take, or
/// `None` on overflow. The helper compares it with its unit's limit.
pub fn budget_secs(reads: u64, changes: u64, verifies: u64) -> Option<u64> {
    reads
        .checked_mul(READ_SECS)?
        .checked_add(changes.checked_mul(CHANGE_SECS)?)?
        .checked_add(verifies.checked_mul(VERIFY_SECS)?)
}

#[cfg(test)]
#[path = "codes_tests.rs"]
mod tests;

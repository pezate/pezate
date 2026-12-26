// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Did the system boot into the restored content.
//!
//! Two things are read, and both must agree before anything is said:
//!
//! - the mark file on the root LV. The helper writes one random value
//!   before it takes the snapshot and another right after, so the
//!   snapshot holds the first and the running root the second. Reads
//!   of an origin whose snapshot is merging show the snapshot's content
//!   (lvconvert(8)), so the first value is back once the merge began;
//! - the snapshot and the origin in the `lvs` report, found by UUID.
//!
//! The origin keeps its name and UUID through a merge, and a snapshot
//! that waits to merge looks the same in the report as one that
//! merges, so the report alone decides nothing. On a root LV the
//! snapshot also stays after its data is merged, until the patrol
//! finishes it ([`crate::finish`]).

use crate::anchor::Anchor;
use crate::codes::{
    LVM_MERGE_FAILED, LVM_MERGE_FINISH_FAILED, LVM_MERGE_INVALIDATED, ROLLBACK_LOST_BEFORE_REBOOT,
    ROLLBACK_NOT_EFFECTIVE, ROLLBACK_UNVERIFIED,
};
use crate::ledger::{Row, RowState, TakeRefusal};
use crate::report::{lv_by_uuid, Flag, LvRow};

/// Largest mark file read, in bytes.
pub const MAX_MARK_BYTES: usize = 64;

/// What the mark file shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    /// The value written before the snapshot: the restored content.
    Before,
    /// The value written after it: the content the plan left.
    After,
    /// Unreadable, or neither value.
    Unknown,
}

/// Compares the bytes of the mark file with the two values of the row.
/// One trailing newline is allowed. `None` stands for a file that could
/// not be read.
pub fn mark_seen(row: &Row, bytes: Option<&[u8]>) -> Mark {
    let Some(bytes) = bytes.filter(|b| b.len() <= MAX_MARK_BYTES) else {
        return Mark::Unknown;
    };
    let bytes = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    if bytes == row.mark_before.as_bytes() {
        Mark::Before
    } else if bytes == row.mark_after.as_bytes() {
        Mark::After
    } else {
        Mark::Unknown
    }
}

/// What the report shows of the ledger's snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotSeen {
    /// No LV with the ledger's UUID.
    Gone,
    /// There and valid.
    Valid,
    /// There and invalid, or showing a failed merge.
    Invalid,
    /// There, but the tools printed `unknown` where they say whether
    /// it is invalid or its merge failed (recorded for a snapshot that
    /// is not active). Neither valid nor invalid:
    /// nothing is removed and nothing is finished on this.
    Unknown,
}

/// What the report shows of the ledger's snapshot and of the root LV.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LvmSeen {
    /// The snapshot.
    pub snapshot: SnapshotSeen,
    /// The root LV has a snapshot that waits to merge or merges. Which
    /// snapshot that is the root LV's row does not say.
    pub origin_merging: bool,
    /// The ledger's snapshot itself waits to merge or merges. False
    /// when it is gone.
    pub snapshot_merging: bool,
    /// The snapshot's usage in hundredths of a percent, when it is
    /// there and active.
    pub snap_percent: Option<u32>,
}

/// Looks up the row's snapshot and the anchor's root LV in the report.
/// `None`, which every caller treats as "unknown", when:
///
/// - the row was made for another root LV or another volume group than
///   the anchor's, or has no snapshot UUID;
/// - the root LV is not in the report, is hidden, is in a volume group
///   with another UUID than the anchor's, or its `lv_merging` word and
///   bit 1 of its attributes disagree;
/// - the LV with the snapshot's UUID is not a snapshot, has another
///   origin than the root LV, is in a volume group with another UUID
///   than the anchor's, or has another name (brackets off) than the
///   ledger's;
/// - the snapshot's own `lv_merging` word and bit 1 of its attributes
///   disagree, or it shows as merging while the root LV does not.
///
/// The volume group is compared by UUID and never by name: a second
/// volume group with the same name can appear when a disk is attached
/// (lvm(8), "duplicate VG names").
pub fn observe(row: &Row, anchor: &Anchor, lvs: &[LvRow]) -> Option<LvmSeen> {
    let snap_uuid = row.snap_uuid.as_deref()?;
    if row.origin_uuid != anchor.root_lv_uuid || row.vg_uuid != anchor.vg_uuid {
        return None;
    }
    let origin = lv_by_uuid(lvs, &anchor.root_lv_uuid).filter(|o| !o.hidden)?;
    if origin.vg_uuid != anchor.vg_uuid {
        return None;
    }
    if origin.merging != origin.attr.is_merging_origin() {
        return None;
    }
    let (snapshot, snapshot_merging, snap_percent) = match lv_by_uuid(lvs, snap_uuid) {
        None => (SnapshotSeen::Gone, false, None),
        Some(s) => {
            let ours = s.attr.is_snapshot()
                && s.origin_uuid.as_deref() == Some(anchor.root_lv_uuid.as_str())
                && s.vg_uuid == anchor.vg_uuid
                && s.name == row.snap_name;
            if !ours {
                return None;
            }
            if s.merging != s.attr.is_merging_snapshot() || (s.merging && !origin.merging) {
                return None;
            }
            let seen = if s.is_invalid() || s.merge_failed() {
                SnapshotSeen::Invalid
            } else if s.snapshot_invalid == Flag::Unknown || s.merge_failed == Flag::Unknown {
                SnapshotSeen::Unknown
            } else {
                SnapshotSeen::Valid
            };
            (seen, s.merging, s.snap_percent)
        }
    };
    Some(LvmSeen {
        snapshot,
        origin_merging: origin.merging,
        snapshot_merging,
        snap_percent,
    })
}

/// What the report says to a new take, after the ledger let it pass
/// ([`crate::ledger::Ledger::take_gate`]): no snapshot while the root
/// LV shows as merging, by its `lv_merging` word or by bit 1 of its
/// attributes, whoever asked for that merge. `lvcreate` would be
/// refused then, and the answer is
/// [`TakeRefusal::MergeRunning`], which may be asked again: recorded
/// merges of a root LV end by themselves within about a minute of the
/// boot on some systems and with the patrol's finishing run on the
/// others.
pub fn take_report_gate(anchor: &Anchor, lvs: &[LvRow]) -> Result<(), TakeRefusal> {
    let root = lv_by_uuid(lvs, &anchor.root_lv_uuid)
        .filter(|o| !o.hidden && o.vg_uuid == anchor.vg_uuid)
        .ok_or(TakeRefusal::RootNotFound)?;
    if root.merging || root.attr.is_merging_origin() {
        return Err(TakeRefusal::MergeRunning);
    }
    Ok(())
}

/// The answer of the landing check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Landing {
    /// Restored, and the merge is finished.
    LandedMerged,
    /// Restored; the snapshot still merges or waits to be finished.
    LandedMerging,
    /// Restored content shows, but the snapshot is invalid: the root
    /// may be half restored.
    MergeFailed,
    /// The merge has not begun.
    NotLanded,
    /// The snapshot overflowed after the request: the restore did not
    /// and will not happen.
    MergeInvalidated,
    /// The snapshot is gone and nothing was restored.
    Lost,
    /// Nothing can be said.
    Unknown,
}

impl Landing {
    /// The word for this answer in result files.
    pub fn as_str(self) -> &'static str {
        match self {
            Landing::LandedMerged => "landed_merged",
            Landing::LandedMerging => "landed_merging",
            Landing::MergeFailed => "merge_failed",
            Landing::NotLanded => "not_landed",
            Landing::MergeInvalidated => "merge_invalidated",
            Landing::Lost => "lost",
            Landing::Unknown => "unknown",
        }
    }
}

/// Decides the landing from the mark and the report. Any pair the
/// table below does not name is [`Landing::Unknown`].
///
/// | mark   | snapshot | merging        | answer            |
/// |--------|----------|----------------|-------------------|
/// | before | gone     | origin: no     | landed_merged     |
/// | before | valid    | both           | landed_merging    |
/// | before | invalid  | any            | merge_failed      |
/// | after  | valid    | both           | not_landed        |
/// | after  | invalid  | both           | merge_invalidated |
/// | after  | gone     | any            | lost              |
/// | unknown| any      | any            | unknown           |
///
/// "both" is the root LV and the ledger's snapshot itself. A root LV
/// that shows as merging while our snapshot does not is merging some
/// other snapshot, and that says nothing about ours. A snapshot seen
/// as [`SnapshotSeen::Unknown`] is in no line.
pub fn landing(mark: Mark, seen: Option<LvmSeen>) -> Landing {
    use SnapshotSeen::*;
    let Some(seen) = seen else {
        return Landing::Unknown;
    };
    let both = seen.origin_merging && seen.snapshot_merging;
    match (mark, seen.snapshot, seen.origin_merging, both) {
        (Mark::Before, Gone, false, _) => Landing::LandedMerged,
        (Mark::Before, Valid, _, true) => Landing::LandedMerging,
        (Mark::Before, Invalid, _, _) => Landing::MergeFailed,
        (Mark::After, Valid, _, true) => Landing::NotLanded,
        (Mark::After, Invalid, _, true) => Landing::MergeInvalidated,
        (Mark::After, Gone, _, _) => Landing::Lost,
        _ => Landing::Unknown,
    }
}

/// The state of the plan after a landing check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanAfter {
    /// `rolled_back`.
    RolledBack,
    /// `rolling_back`: restored, the merge is not finished; no new plan
    /// starts.
    RollingBack,
    /// `awaiting_reboot`: unchanged.
    AwaitingReboot,
    /// `needs_attention` with this reason and detail.
    NeedsAttention {
        /// The reason code.
        reason: &'static str,
        /// The detail code.
        detail: Option<&'static str>,
    },
}

/// What follows from a landing answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LandingEffect {
    /// The state of the plan.
    pub plan: PlanAfter,
    /// The state the ledger row moves to, if it moves.
    pub row: Option<RowState>,
    /// The reason to block the ledger with, if it is to be blocked.
    pub block: Option<&'static str>,
    /// Set the executor's mark that refuses all further changes: the
    /// root may be half restored.
    pub restore_safety_lost: bool,
    /// Remove the invalid snapshot after the block is written, with
    /// the command of [`crate::remove::remove_decision`]. Only
    /// ever set for a snapshot seen invalid with the content not
    /// restored; a valid snapshot with a merge requested is never
    /// removed, and neither is an invalid one under restored content.
    pub remove_invalid_snapshot: bool,
    /// Count one more boot without landing.
    pub count_reboot: bool,
    /// The restore was requested in an earlier boot and has not taken
    /// effect: give notice now if
    /// [`crate::ledger::Ledger::not_landed_notice_due`] says so, and
    /// again every day while this stays the answer.
    pub daily_notice: bool,
}

/// The effect of a landing answer. `same_boot` is whether the boot id
/// now equals the one the merge was requested in.
pub fn landing_effect(landing: Landing, same_boot: bool) -> LandingEffect {
    let quiet = LandingEffect {
        plan: PlanAfter::AwaitingReboot,
        row: None,
        block: None,
        restore_safety_lost: false,
        remove_invalid_snapshot: false,
        count_reboot: false,
        daily_notice: false,
    };
    let attention = |reason, detail| PlanAfter::NeedsAttention { reason, detail };
    match landing {
        Landing::LandedMerged => LandingEffect {
            plan: PlanAfter::RolledBack,
            row: Some(RowState::Merged),
            ..quiet
        },
        Landing::LandedMerging => LandingEffect {
            plan: PlanAfter::RollingBack,
            row: Some(RowState::Merging),
            ..quiet
        },
        Landing::MergeFailed => LandingEffect {
            plan: attention(LVM_MERGE_FAILED, None),
            row: Some(RowState::Failed),
            block: Some(LVM_MERGE_FAILED),
            restore_safety_lost: true,
            ..quiet
        },
        Landing::NotLanded if same_boot => quiet,
        Landing::NotLanded => LandingEffect {
            plan: attention(ROLLBACK_NOT_EFFECTIVE, None),
            count_reboot: true,
            daily_notice: true,
            ..quiet
        },
        Landing::MergeInvalidated => LandingEffect {
            plan: attention(ROLLBACK_NOT_EFFECTIVE, Some(LVM_MERGE_INVALIDATED)),
            row: Some(RowState::Failed),
            block: Some(LVM_MERGE_INVALIDATED),
            remove_invalid_snapshot: true,
            ..quiet
        },
        Landing::Lost => LandingEffect {
            plan: attention(ROLLBACK_LOST_BEFORE_REBOOT, None),
            row: Some(RowState::Failed),
            block: Some(ROLLBACK_LOST_BEFORE_REBOOT),
            ..quiet
        },
        Landing::Unknown => LandingEffect {
            plan: attention(ROLLBACK_UNVERIFIED, None),
            ..quiet
        },
    }
}

/// The state of the plan once the finishing runs are used up: the
/// content is restored but the snapshot still shows as merging. Not the
/// path of a failed restore: nothing is removed and the executor's
/// safety mark is not set.
pub fn finish_failed_plan() -> PlanAfter {
    PlanAfter::NeedsAttention {
        reason: LVM_MERGE_FINISH_FAILED,
        detail: None,
    }
}

#[cfg(test)]
#[path = "landing_tests.rs"]
mod tests;

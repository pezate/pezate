// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Removing a snapshot.
//!
//! Removing a snapshot gives up the restore point, and removing the
//! wrong LV loses data, so the command exists only as a
//! [`RemoveCommand`], and a `RemoveCommand` is made only by
//! [`remove_decision`] from the ledger, the anchor and the reports read
//! in the same round. There is no other way to get the argv.
//!
//! Four things ask for a removal ([`RemoveAsk`]). Whatever asks:
//!
//! - the LV is the one the ledger names, by UUID, or for an orphan the
//!   one snapshot of the root LV that carries the name of the `intent`
//!   row; it is a snapshot of the anchor's root LV in the anchor's
//!   volume group;
//! - a valid snapshot that waits to merge or merges is never removed,
//!   and neither is the snapshot of a row whose merge is pending while
//!   it is valid or cannot be read (lvremove(8) refused the first in
//!   the recorded runs; the second was not tried, since it could leave
//!   the origin half restored);
//! - an invalid snapshot is not removed while the restored content
//!   shows: the root LV may be half restored and root has to look.

use crate::anchor::Anchor;
use crate::codes::LVM_MERGE_INVALIDATED;
use crate::landing::{landing, observe, Landing, Mark, SnapshotSeen};
use crate::ledger::{DropReason, Ledger, Row, RowState, Sweep, TakeGate};
use crate::names::{is_lvm_name, is_snapshot_name};
use crate::report::{lv_by_uuid, LvRow, VgRow};

/// What asks for the removal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoveAsk {
    /// The patrol, by the retention rule ([`Row::sweep`]), at `now`
    /// with this keep time.
    Retention {
        /// Seconds since the epoch.
        now: u64,
        /// The keep time from [`crate::ledger::keep_secs`].
        keep: u64,
    },
    /// A new take, whose gate answered
    /// [`TakeGate::ReplaceOld`].
    ReplaceOld,
    /// The patrol or a new take, for the snapshot an `intent` row may
    /// have left behind.
    Orphan,
    /// The landing check, for a snapshot that overflowed after its
    /// merge was requested. `mark` is the mark file as read in this
    /// round.
    MergeInvalidated {
        /// What the mark file shows.
        mark: Mark,
    },
}

/// Why the removal was allowed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoveReason {
    /// The retention rule gave this reason.
    Retention(DropReason),
    /// A new snapshot replaces it.
    Replaced,
    /// It is the orphan of an `intent` row.
    Orphan,
    /// It overflowed after its merge was requested and nothing was
    /// restored.
    MergeInvalidated,
}

/// Why nothing is removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoveRefusal {
    /// The ledger has no row in the state this ask is for.
    NoSuchRow,
    /// The row, the anchor, the `vgs` row and the report do not name
    /// the same volume group, root LV and snapshot. For an orphan the
    /// caller refuses the take with
    /// [`crate::codes::LVM_ORPHAN_UNRESOLVED`].
    NotOurVolumes,
    /// There is no such snapshot: nothing to remove. The row may be
    /// closed.
    Gone,
    /// The snapshot waits to merge or merges, or its row has a merge
    /// pending, and it is not shown to be invalid with nothing
    /// restored.
    MergePending,
    /// The retention rule keeps it.
    Kept,
    /// The take gate does not ask to replace the old snapshot.
    NotReplaceable,
    /// The ledger is not blocked for this plan with
    /// [`LVM_MERGE_INVALIDATED`]: the block is written first.
    NotBlocked,
}

/// The decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoveDecision {
    /// Run this command, with the time limit
    /// [`crate::codes::CHANGE_SECS`].
    Run(RemoveCommand),
    /// Remove nothing.
    DontRun(RemoveRefusal),
}

/// The one command that removes a snapshot. Only [`remove_decision`]
/// makes one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoveCommand {
    vg_name: String,
    lv_name: String,
    lv_uuid: String,
    reason: RemoveReason,
}

impl RemoveCommand {
    /// The argv: `lvremove -y VG/LV`. No force option: lvremove(8)
    /// then asks nothing more than `-y` answers, and refuses an LV
    /// that is open or a valid snapshot that merges.
    pub fn argv(&self) -> Vec<String> {
        vec![
            "lvremove".to_owned(),
            "-y".to_owned(),
            format!("{}/{}", self.vg_name, self.lv_name),
        ]
    }

    /// The UUID of the snapshot the command is for, to compare with a
    /// fresh report right before the run and for the journal.
    pub fn lv_uuid(&self) -> &str {
        &self.lv_uuid
    }

    /// Why it was allowed.
    pub fn reason(&self) -> RemoveReason {
        self.reason
    }
}

/// What the caller read in this round.
#[derive(Debug, Clone, Copy)]
pub struct RemoveFacts<'a> {
    /// The ledger.
    pub ledger: &'a Ledger,
    /// The anchor, already checked against `vgs` and `pvs`.
    pub anchor: &'a Anchor,
    /// The `vgs` row that check returned.
    pub vg: &'a VgRow,
    /// The `lvs` report of the anchor's volume group.
    pub lvs: &'a [LvRow],
}

/// Decides whether a snapshot is removed, and gives the command.
///
/// - [`RemoveAsk::Retention`]: the live row is `taken`, its snapshot
///   does not show as merging, and [`Row::sweep`] on what the report
///   shows says to drop it for a reason that has a snapshot to remove.
///   A snapshot the tools cannot tell about is kept.
/// - [`RemoveAsk::ReplaceOld`]: [`Ledger::take_gate`] answers
///   [`TakeGate::ReplaceOld`] (not blocked, `taken`, no hold) and the
///   snapshot does not show as merging. Valid, invalid or unreadable
///   alike: a snapshot that does not merge can be dropped without
///   touching its origin.
/// - [`RemoveAsk::Orphan`]: the live row is `intent`; exactly one LV in
///   the anchor's volume group has the row's snapshot name, and it is a
///   snapshot of the anchor's root LV that does not show as merging.
/// - [`RemoveAsk::MergeInvalidated`]: the row is the live row in
///   `merge_requested`, or the newest finished row closed as `failed`
///   after a merge request and before any finishing run; the ledger is
///   blocked for its plan with [`LVM_MERGE_INVALIDATED`]; and the mark
///   and the report give the landing answer
///   [`Landing::MergeInvalidated`]: content not restored, snapshot
///   invalid, snapshot and root LV both merging.
pub fn remove_decision(facts: &RemoveFacts<'_>, ask: RemoveAsk) -> RemoveDecision {
    match check(facts, ask) {
        Ok(cmd) => RemoveDecision::Run(cmd),
        Err(why) => RemoveDecision::DontRun(why),
    }
}

fn check(facts: &RemoveFacts<'_>, ask: RemoveAsk) -> Result<RemoveCommand, RemoveRefusal> {
    let ledger = facts.ledger;
    let live = ledger.live.as_ref();
    let row = match ask {
        RemoveAsk::Retention { .. } | RemoveAsk::ReplaceOld => {
            let row = live.ok_or(RemoveRefusal::NoSuchRow)?;
            match row.state {
                RowState::Taken => {}
                RowState::Intent => return Err(RemoveRefusal::NoSuchRow),
                _ => return Err(RemoveRefusal::MergePending),
            }
            row
        }
        RemoveAsk::Orphan => {
            let row = live
                .filter(|r| r.state == RowState::Intent && r.snap_uuid.is_none())
                .ok_or(RemoveRefusal::NoSuchRow)?;
            let vg = our_vg(facts, row)?;
            let orphan = find_orphan(facts, row)?;
            return command(vg, orphan, row, RemoveReason::Orphan);
        }
        RemoveAsk::MergeInvalidated { .. } => {
            let row = match live {
                Some(r) if r.state == RowState::MergeRequested => r,
                Some(_) => return Err(RemoveRefusal::NoSuchRow),
                None => ledger
                    .done
                    .first()
                    .filter(|r| r.state == RowState::Failed && r.merge.is_some())
                    .ok_or(RemoveRefusal::NoSuchRow)?,
            };
            if row.finish.attempts != 0 {
                return Err(RemoveRefusal::NoSuchRow);
            }
            row
        }
    };
    let vg = our_vg(facts, row)?;
    let seen = observe(row, facts.anchor, facts.lvs);
    let snapshot = seen.map_or(SnapshotSeen::Unknown, |s| s.snapshot);
    let reason = match ask {
        RemoveAsk::Retention { now, keep } => {
            if seen.is_some_and(|s| s.snapshot_merging) {
                return Err(RemoveRefusal::MergePending);
            }
            match row.sweep(now, keep, snapshot) {
                Sweep::Drop(why) if why.removes_snapshot() => RemoveReason::Retention(why),
                Sweep::Drop(_) => return Err(RemoveRefusal::Gone),
                Sweep::Keep | Sweep::KeepHeld { .. } | Sweep::ClockSuspect => {
                    return Err(RemoveRefusal::Kept)
                }
                Sweep::NotTaken => return Err(RemoveRefusal::MergePending),
            }
        }
        RemoveAsk::ReplaceOld => {
            if ledger.take_gate() != Ok(TakeGate::ReplaceOld) {
                return Err(RemoveRefusal::NotReplaceable);
            }
            let seen = seen.ok_or(RemoveRefusal::NotOurVolumes)?;
            if seen.snapshot_merging {
                return Err(RemoveRefusal::MergePending);
            }
            if seen.snapshot == SnapshotSeen::Gone {
                return Err(RemoveRefusal::Gone);
            }
            RemoveReason::Replaced
        }
        RemoveAsk::MergeInvalidated { mark } => {
            let blocked = ledger
                .blocked()
                .is_some_and(|b| b.reason == LVM_MERGE_INVALIDATED && b.plan_id == row.plan_id);
            if !blocked {
                return Err(RemoveRefusal::NotBlocked);
            }
            let seen = seen.ok_or(RemoveRefusal::NotOurVolumes)?;
            if seen.snapshot == SnapshotSeen::Gone {
                return Err(RemoveRefusal::Gone);
            }
            if landing(mark, Some(seen)) != Landing::MergeInvalidated {
                return Err(RemoveRefusal::MergePending);
            }
            RemoveReason::MergeInvalidated
        }
        // Answered above.
        RemoveAsk::Orphan => return Err(RemoveRefusal::NoSuchRow),
    };
    let snap_uuid = row
        .snap_uuid
        .as_deref()
        .ok_or(RemoveRefusal::NotOurVolumes)?;
    let lv = lv_by_uuid(facts.lvs, snap_uuid).ok_or(RemoveRefusal::NotOurVolumes)?;
    command(vg, lv, row, reason)
}

/// The `vgs` row, if it, the anchor and the row all name one volume
/// group and the row was made for the anchor's root LV.
fn our_vg<'a>(facts: &RemoveFacts<'a>, row: &Row) -> Result<&'a VgRow, RemoveRefusal> {
    let anchor = facts.anchor;
    let vg = facts.vg;
    let ours = vg.uuid == anchor.vg_uuid
        && row.vg_uuid == anchor.vg_uuid
        && row.origin_uuid == anchor.root_lv_uuid
        && is_lvm_name(&vg.vg_name);
    if ours {
        Ok(vg)
    } else {
        Err(RemoveRefusal::NotOurVolumes)
    }
}

/// The one LV with the name of the `intent` row, if it is a snapshot
/// of the root LV that does not merge.
fn find_orphan<'a>(facts: &RemoveFacts<'a>, row: &Row) -> Result<&'a LvRow, RemoveRefusal> {
    let anchor = facts.anchor;
    let root = lv_by_uuid(facts.lvs, &anchor.root_lv_uuid)
        .filter(|o| !o.hidden && o.vg_uuid == anchor.vg_uuid)
        .ok_or(RemoveRefusal::NotOurVolumes)?;
    if root.merging != root.attr.is_merging_origin() {
        return Err(RemoveRefusal::NotOurVolumes);
    }
    let mut named = facts
        .lvs
        .iter()
        .filter(|l| l.name == row.snap_name && l.vg_uuid == anchor.vg_uuid);
    let Some(lv) = named.next() else {
        return Err(RemoveRefusal::Gone);
    };
    if named.next().is_some() {
        return Err(RemoveRefusal::NotOurVolumes);
    }
    let known = facts
        .ledger
        .done
        .iter()
        .any(|r| r.snap_uuid.as_deref() == Some(lv.uuid.as_str()));
    let ours = lv.attr.is_snapshot()
        && lv.origin_uuid.as_deref() == Some(anchor.root_lv_uuid.as_str())
        && lv.uuid != anchor.root_lv_uuid
        && !anchor.is_state_lv(&lv.uuid)
        && !known;
    if !ours {
        return Err(RemoveRefusal::NotOurVolumes);
    }
    if lv.merging || lv.attr.is_merging_snapshot() {
        return Err(RemoveRefusal::MergePending);
    }
    Ok(lv)
}

fn command(
    vg: &VgRow,
    lv: &LvRow,
    row: &Row,
    reason: RemoveReason,
) -> Result<RemoveCommand, RemoveRefusal> {
    let ours = lv.vg_uuid == vg.uuid
        && lv.vg_name == vg.vg_name
        && lv.name == row.snap_name
        && is_snapshot_name(&lv.name)
        && lv.attr.is_snapshot();
    if !ours {
        return Err(RemoveRefusal::NotOurVolumes);
    }
    Ok(RemoveCommand {
        vg_name: vg.vg_name.clone(),
        lv_name: lv.name.clone(),
        lv_uuid: lv.uuid.clone(),
        reason,
    })
}

#[cfg(test)]
#[path = "remove_tests.rs"]
mod tests;

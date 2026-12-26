// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Finishing a merge of the root LV.
//!
//! After the reboot the root LV shows the restored content and the
//! snapshot's usage falls to 0.00, but on the systems tested the
//! snapshot stays in the report as merging, and while it does no new
//! snapshot of the root LV can be taken. lvchange(8) documents
//! `--poll y` as restarting a transformation interrupted by a reboot;
//! `lvchange --refresh --poll y VG/LV` on the root LV ends it.
//!
//! Only the patrol, which takes no input, runs that command, and only
//! when every condition of [`finish_decision`] holds. The one command
//! this module can express names the root LV of the anchor and nothing
//! else: never a volume group as a whole, a snapshot, a state volume
//! or an LV of another group.

use crate::anchor::Anchor;
use crate::landing::{landing, observe, Landing, Mark, SnapshotSeen};
use crate::ledger::{Ledger, RowState};
use crate::names::{is_lv_name, is_lvm_name};
use crate::report::{lv_by_uuid, LvRow, VgRow};

/// Most finishing runs for one row.
pub const MAX_FINISH_ATTEMPTS: u32 = 3;
/// How long the report is read again after the command, in seconds.
pub const FINISH_REREAD_SECS: u64 = 30;
/// The time one finishing run needs before the patrol's deadline:
/// the changing command and the re-reads.
pub const FINISH_NEEDS_SECS: u64 = crate::codes::CHANGE_SECS + FINISH_REREAD_SECS;

/// Why the finishing command is not run this round.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinishRefusal {
    /// Condition 1: there is no live row in the state `merging` whose
    /// merge this backend requested in an earlier boot.
    NotOurMerge,
    /// Condition 2: the snapshot of the ledger and the root LV of the
    /// anchor are not both in the report as the ledger describes them
    /// (UUID, name, origin), or the root LV has no usable name.
    NotOurVolumes,
    /// Condition 3: the snapshot is not valid, the root LV does not
    /// show as merging, or the usage is not exactly 0.00.
    NotDrained,
    /// Condition 4: the mark file, read in this round, does not show
    /// the restored content.
    NotRestored,
    /// Condition 5: the ledger is blocked.
    Blocked,
    /// Condition 5: [`MAX_FINISH_ATTEMPTS`] runs were made. The patrol
    /// blocks the ledger if it is not blocked yet.
    AttemptsUsedUp,
    /// Less than [`FINISH_NEEDS_SECS`] remain before the deadline.
    NoTimeLeft,
}

/// The command that finishes the merge. It can only be made by
/// [`finish_decision`], from the row of the anchor's root LV.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinishCommand {
    vg_name: String,
    lv_name: String,
    lv_uuid: String,
}

impl FinishCommand {
    /// The arguments after the absolute path of `lvm`. The caller may
    /// put options that restrict the visible devices before them; it
    /// adds no other LV.
    pub fn argv(&self) -> Vec<String> {
        vec![
            "lvchange".to_owned(),
            "--refresh".to_owned(),
            "--poll".to_owned(),
            "y".to_owned(),
            format!("{}/{}", self.vg_name, self.lv_name),
        ]
    }

    /// The UUID of the LV the command names: the anchor's root LV.
    pub fn lv_uuid(&self) -> &str {
        &self.lv_uuid
    }
}

/// Run the command, or not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FinishDecision {
    /// Every condition holds.
    Run(FinishCommand),
    /// Nothing is left to finish: the row is `merging` in a later boot
    /// than the request, the restored content shows, the snapshot is
    /// gone and the root LV no longer merges. No command is run and no
    /// run is counted; the row is closed as `merged`
    /// ([`Ledger::close`]). Recorded where the boot activates the
    /// volume group once more after the root switch (the merge then
    /// ends by itself within a minute), and after a second reboot
    /// elsewhere. A block that is set stays until root resolves it.
    AlreadyDone,
    /// A condition does not hold; nothing is run.
    DontRun(FinishRefusal),
}

/// What the patrol read in this round.
#[derive(Debug, Clone, Copy)]
pub struct FinishFacts<'a> {
    /// The ledger.
    pub ledger: &'a Ledger,
    /// The anchor, already checked against `vgs` and `pvs`.
    pub anchor: &'a Anchor,
    /// The `vgs` row that check returned ([`Anchor::check`]). The
    /// volume group name of the command is taken from here.
    pub vg: &'a VgRow,
    /// The `lvs` report of the anchor's volume group.
    pub lvs: &'a [LvRow],
    /// The boot id now.
    pub boot_id: &'a str,
    /// The mark file as read in this round, not an earlier answer.
    pub mark: Mark,
    /// Seconds left before the patrol's deadline.
    pub secs_left: u64,
}

/// Decides whether the patrol runs the finishing command. All of these
/// must hold; if any one is missing nothing is run:
///
/// 1. the live row of the ledger is `merging`: this backend requested
///    the merge, saw the system land, and the boot now is not the one
///    the merge was requested in;
/// 2. the snapshot with the ledger's UUID is in the report, its name
///    (brackets off) is the ledger's, and its origin is the root LV of
///    the anchor, which is also the row's origin; the row, the root LV
///    and the snapshot all carry the volume group UUID of the anchor,
///    and the `vgs` row with that UUID has the name the root LV's row
///    shows;
/// 3. the snapshot is valid, the snapshot itself and the root LV both
///    show as merging, and the usage of the snapshot is exactly 0.00;
/// 4. the mark file read in this round shows the restored content;
/// 5. the ledger is not blocked and fewer than
///    [`MAX_FINISH_ATTEMPTS`] runs were made.
///
/// A merging LV that does not fit condition 2 is somebody else's and is
/// left alone.
///
/// When condition 1 holds and the merge has ended by itself, the
/// answer is [`FinishDecision::AlreadyDone`], whatever conditions 3 to
/// 5 say.
pub fn finish_decision(facts: &FinishFacts<'_>) -> FinishDecision {
    match check(facts) {
        Ok(Some(cmd)) => FinishDecision::Run(cmd),
        Ok(None) => FinishDecision::AlreadyDone,
        Err(why) => FinishDecision::DontRun(why),
    }
}

/// `Ok(None)` stands for a merge that has ended by itself.
fn check(facts: &FinishFacts<'_>) -> Result<Option<FinishCommand>, FinishRefusal> {
    // 1.
    let row = facts
        .ledger
        .live
        .as_ref()
        .filter(|r| r.state == RowState::Merging)
        .ok_or(FinishRefusal::NotOurMerge)?;
    let merge = row.merge.as_ref().ok_or(FinishRefusal::NotOurMerge)?;
    if merge.boot_id == facts.boot_id || facts.boot_id.is_empty() {
        return Err(FinishRefusal::NotOurMerge);
    }
    // 2.
    let seen = observe(row, facts.anchor, facts.lvs).ok_or(FinishRefusal::NotOurVolumes)?;
    if seen.snapshot == SnapshotSeen::Gone {
        return match landing(facts.mark, Some(seen)) {
            Landing::LandedMerged => Ok(None),
            _ => Err(FinishRefusal::NotOurVolumes),
        };
    }
    let root =
        lv_by_uuid(facts.lvs, &facts.anchor.root_lv_uuid).ok_or(FinishRefusal::NotOurVolumes)?;
    let vg = facts.vg;
    if vg.uuid != facts.anchor.vg_uuid || root.vg_uuid != vg.uuid || root.vg_name != vg.vg_name {
        return Err(FinishRefusal::NotOurVolumes);
    }
    if root.uuid != row.origin_uuid || !is_lvm_name(&vg.vg_name) || !is_lv_name(&root.name) {
        return Err(FinishRefusal::NotOurVolumes);
    }
    // 3.
    if seen.snapshot != SnapshotSeen::Valid
        || !seen.origin_merging
        || !seen.snapshot_merging
        || seen.snap_percent != Some(0)
    {
        return Err(FinishRefusal::NotDrained);
    }
    // 4.
    if facts.mark != Mark::Before {
        return Err(FinishRefusal::NotRestored);
    }
    // 5.
    if facts.ledger.blocked().is_some() {
        return Err(FinishRefusal::Blocked);
    }
    if row.finish.attempts >= MAX_FINISH_ATTEMPTS {
        return Err(FinishRefusal::AttemptsUsedUp);
    }
    if facts.secs_left < FINISH_NEEDS_SECS {
        return Err(FinishRefusal::NoTimeLeft);
    }
    Ok(Some(FinishCommand {
        vg_name: vg.vg_name.clone(),
        lv_name: root.name.clone(),
        lv_uuid: root.uuid.clone(),
    }))
}

#[cfg(test)]
#[path = "finish_tests.rs"]
mod tests;

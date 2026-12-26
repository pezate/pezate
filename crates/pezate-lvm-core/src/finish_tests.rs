// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used, clippy::panic)]

use super::*;
use crate::ledger::{FinishResult, Row};
use crate::test_data::vg_row;
use crate::test_data::{
    anchor, in_other_vg, ledger_with, lv_json, lvs, lvs_invalidated, lvs_merging, lvs_plain,
    lvs_taken, lvs_waiting, root_json, row_merging, row_requested, row_taken, snap_json, BOOT_A,
    BOOT_B, EXEC, OTHER, OTHER_SNAP, OTHER_VG, PLAN, ROOT, SNAP, SNAP_NAME, T0,
};

/// Decides with everything good except what the caller changes.
struct Case {
    ledger: Ledger,
    anchor: Anchor,
    vg: VgRow,
    lvs: Vec<LvRow>,
    boot_id: &'static str,
    mark: Mark,
    secs_left: u64,
}

impl Case {
    fn good() -> Case {
        Case {
            ledger: ledger_with(row_merging()),
            anchor: anchor(),
            vg: vg_row(),
            lvs: lvs_merging("0.00"),
            boot_id: BOOT_B,
            mark: Mark::Before,
            secs_left: 100,
        }
    }

    fn decide(&self) -> FinishDecision {
        finish_decision(&FinishFacts {
            ledger: &self.ledger,
            anchor: &self.anchor,
            vg: &self.vg,
            lvs: &self.lvs,
            boot_id: self.boot_id,
            mark: self.mark,
            secs_left: self.secs_left,
        })
    }

    fn refusal(&self) -> FinishRefusal {
        match self.decide() {
            FinishDecision::DontRun(why) => why,
            FinishDecision::AlreadyDone => panic!("already done"),
            FinishDecision::Run(cmd) => panic!("would run {:?}", cmd.argv()),
        }
    }

    fn row(&mut self) -> &mut Row {
        self.ledger.live.as_mut().unwrap()
    }
}

const ARGV: [&str; 5] = [
    "lvchange",
    "--refresh",
    "--poll",
    "y",
    "ubuntu-vg/ubuntu-lv",
];

/// All five conditions hold: the one command, for the root LV.
#[test]
fn runs_when_every_condition_holds() {
    let case = Case::good();
    let FinishDecision::Run(cmd) = case.decide() else {
        panic!("{:?}", case.decide());
    };
    assert_eq!(cmd.argv(), ARGV);
    assert_eq!(cmd.lv_uuid(), ROOT);
    // The snapshot's name is nowhere in it.
    assert!(cmd.argv().iter().all(|a| !a.contains(SNAP_NAME)));
    // Runs 1 and 2 were made: a third is allowed.
    let mut case = Case::good();
    for _ in 0..2 {
        case.ledger.begin_finish(T0).unwrap();
        case.ledger
            .end_finish(T0, FinishResult::StillMerging)
            .unwrap();
    }
    assert!(matches!(case.decide(), FinishDecision::Run(_)));
    // Exactly the time needed is enough.
    let mut case = Case::good();
    case.secs_left = FINISH_NEEDS_SECS;
    assert!(matches!(case.decide(), FinishDecision::Run(_)));
}

/// Condition 1 alone fails: the live row is not a merge this backend
/// requested and saw land in an earlier boot.
#[test]
fn condition_1_our_merge_after_a_reboot() {
    // No live row.
    let mut case = Case::good();
    case.ledger.live = None;
    assert_eq!(case.refusal(), FinishRefusal::NotOurMerge);
    // The row is finished.
    let mut case = Case::good();
    case.ledger.close(RowState::Merged, T0 + 900).unwrap();
    assert_eq!(case.refusal(), FinishRefusal::NotOurMerge);
    // Requested but the landing was not seen yet.
    let mut case = Case::good();
    case.ledger.live = Some(row_requested());
    assert_eq!(case.refusal(), FinishRefusal::NotOurMerge);
    // No merge requested at all: somebody else merges our snapshot.
    let mut case = Case::good();
    case.ledger.live = Some(row_taken());
    assert_eq!(case.refusal(), FinishRefusal::NotOurMerge);
    let mut case = Case::good();
    case.row().state = RowState::MergeIntent;
    assert_eq!(case.refusal(), FinishRefusal::NotOurMerge);
    let mut case = Case::good();
    case.row().state = RowState::Intent;
    assert_eq!(case.refusal(), FinishRefusal::NotOurMerge);
    // A merging row without a recorded request.
    let mut case = Case::good();
    case.row().merge = None;
    assert_eq!(case.refusal(), FinishRefusal::NotOurMerge);
    // Still the boot the merge was requested in, or no boot id read.
    let mut case = Case::good();
    case.boot_id = BOOT_A;
    assert_eq!(case.refusal(), FinishRefusal::NotOurMerge);
    case.boot_id = "";
    assert_eq!(case.refusal(), FinishRefusal::NotOurMerge);
}

/// Condition 2 alone fails: the volumes in the report are not the
/// ones the ledger and the anchor name.
#[test]
fn condition_2_our_snapshot_of_our_root() {
    let merging_snap = || snap_json(true, "Swi-aos---", "0.00", "merging");
    let merging_root = || root_json("Owi-aos---", "merging");
    // The snapshot is gone but the restored content does not show.
    for mark in [Mark::After, Mark::Unknown] {
        let mut case = Case::good();
        case.lvs = lvs_plain();
        case.mark = mark;
        assert_eq!(case.refusal(), FinishRefusal::NotOurVolumes);
    }
    // Gone, while the root merges something that is not ours.
    let mut case = Case::good();
    case.lvs = lvs(&[
        lv_json(
            "[nightly]",
            OTHER_SNAP,
            "Swi-aos---",
            ("ubuntu-lv", ROOT),
            "0.00",
            ("252", "0"),
            "",
            "merging",
            "public,snapshot,thicksnapshot",
        ),
        merging_root(),
    ]);
    assert_eq!(case.refusal(), FinishRefusal::NotOurVolumes);
    // The ledger's UUID carries another name.
    let mut case = Case::good();
    case.lvs = lvs(&[
        merging_snap().replace(SNAP_NAME, "pezate_snap_0badc0de"),
        merging_root(),
    ]);
    assert_eq!(case.refusal(), FinishRefusal::NotOurVolumes);
    let mut case = Case::good();
    case.row().snap_name = "pezate_snap_0badc0de".to_owned();
    assert_eq!(case.refusal(), FinishRefusal::NotOurVolumes);
    // The ledger names another snapshot UUID.
    let mut case = Case::good();
    case.row().snap_uuid = Some(OTHER_SNAP.to_owned());
    assert_eq!(case.refusal(), FinishRefusal::NotOurVolumes);
    // The snapshot's origin is not the root LV.
    let mut case = Case::good();
    case.lvs = lvs(&[merging_snap().replace(ROOT, OTHER), merging_root()]);
    assert_eq!(case.refusal(), FinishRefusal::NotOurVolumes);
    // The row was made for another origin than the anchor's root LV.
    let mut case = Case::good();
    case.row().origin_uuid = OTHER.to_owned();
    assert_eq!(case.refusal(), FinishRefusal::NotOurVolumes);
    let mut case = Case::good();
    case.anchor.root_lv_uuid = OTHER.to_owned();
    assert_eq!(case.refusal(), FinishRefusal::NotOurVolumes);
    // The root LV is not in the report.
    let mut case = Case::good();
    case.lvs = lvs(&[merging_snap()]);
    assert_eq!(case.refusal(), FinishRefusal::NotOurVolumes);
    let mut case = Case::good();
    case.lvs = Vec::new();
    assert_eq!(case.refusal(), FinishRefusal::NotOurVolumes);
    // The same names in a volume group with another UUID: the root
    // LV, the snapshot, or both.
    for (snap_moved, root_moved) in [(true, false), (false, true), (true, true)] {
        let mut case = Case::good();
        let pick = |row: String, moved: bool| if moved { in_other_vg(&row) } else { row };
        case.lvs = lvs(&[
            pick(merging_snap(), snap_moved),
            pick(merging_root(), root_moved),
        ]);
        assert_eq!(case.refusal(), FinishRefusal::NotOurVolumes);
    }
    // The row or the anchor names another volume group.
    let mut case = Case::good();
    case.row().vg_uuid = OTHER_VG.to_owned();
    assert_eq!(case.refusal(), FinishRefusal::NotOurVolumes);
    let mut case = Case::good();
    case.anchor.vg_uuid = OTHER_VG.to_owned();
    assert_eq!(case.refusal(), FinishRefusal::NotOurVolumes);
    // The `vgs` row is not the anchor's volume group, or shows another
    // name than the root LV's row.
    let mut case = Case::good();
    case.vg.uuid = OTHER_VG.to_owned();
    assert_eq!(case.refusal(), FinishRefusal::NotOurVolumes);
    let mut case = Case::good();
    case.vg.vg_name = "other-vg".to_owned();
    assert_eq!(case.refusal(), FinishRefusal::NotOurVolumes);
    // The root LV has a name no user-visible LV can have.
    let mut case = Case::good();
    case.lvs = lvs(&[
        merging_snap(),
        merging_root().replace("ubuntu-lv", "pvmove"),
    ]);
    assert_eq!(case.refusal(), FinishRefusal::NotOurVolumes);
}

/// Condition 3 alone fails: the snapshot is not a valid, fully merged
/// snapshot of a root LV that shows as merging.
#[test]
fn condition_3_valid_merging_and_drained() {
    // The data still merges: wait, however long.
    for percent in ["0.01", "10.72", "14.61", "19.65", "100.00"] {
        let mut case = Case::good();
        case.lvs = lvs_merging(percent);
        assert_eq!(case.refusal(), FinishRefusal::NotDrained, "{percent}");
    }
    // No usage shown (the snapshot is not active).
    let mut case = Case::good();
    case.lvs = lvs(&[
        snap_json(true, "Swi---s---", "", "merging")
            .replace("\"252\"", "\"-1\"")
            .replace("\"lv_kernel_minor\":\"0\"", "\"lv_kernel_minor\":\"-1\""),
        root_json("Owi-aos---", "merging"),
    ]);
    assert_eq!(case.refusal(), FinishRefusal::NotDrained);
    // Invalid: the failed-merge line of the landing table, not this.
    let mut case = Case::good();
    case.lvs = lvs_invalidated();
    assert_eq!(case.refusal(), FinishRefusal::NotDrained);
    let mut case = Case::good();
    case.lvs = lvs(&[
        snap_json(true, "Swi-Ios---", "0.00", "merging"),
        root_json("Owi-Ios---", "merging"),
    ]);
    assert_eq!(case.refusal(), FinishRefusal::NotDrained);
    // The root LV does not show as merging.
    let mut case = Case::good();
    case.lvs = lvs(&[
        snap_json(false, "swi-a-s---", "0.00", ""),
        root_json("owi-aos---", ""),
    ]);
    assert_eq!(case.refusal(), FinishRefusal::NotDrained);
    let mut case = Case::good();
    case.lvs = lvs_taken();
    assert_eq!(case.refusal(), FinishRefusal::NotDrained);
    // The root LV merges, but some other snapshot: ours does not show
    // as merging.
    let mut case = Case::good();
    case.lvs = lvs(&[
        snap_json(false, "swi-a-s---", "0.00", ""),
        root_json("Owi-aos---", "merging"),
    ]);
    assert_eq!(case.refusal(), FinishRefusal::NotDrained);
    // The tools could not tell whether the snapshot is invalid.
    for field in ["lv_snapshot_invalid", "lv_merge_failed"] {
        let mut case = Case::good();
        let good = format!("\"{field}\":\"\"");
        let row = snap_json(true, "Swi-aos---", "0.00", "merging");
        assert!(row.contains(&good));
        case.lvs = lvs(&[
            row.replace(&good, &format!("\"{field}\":\"unknown\"")),
            root_json("Owi-aos---", "merging"),
        ]);
        assert_eq!(case.refusal(), FinishRefusal::NotDrained, "{field}");
    }
}

/// Condition 4 alone fails: the content is not shown to be restored
/// in this round.
#[test]
fn condition_4_the_mark_shows_the_restored_content() {
    for mark in [Mark::After, Mark::Unknown] {
        let mut case = Case::good();
        case.mark = mark;
        assert_eq!(case.refusal(), FinishRefusal::NotRestored, "{mark:?}");
    }
}

/// Condition 5 alone fails: the ledger is blocked, or three runs were
/// made.
#[test]
fn condition_5_not_blocked_and_runs_left() {
    for reason in crate::codes::BLOCK_REASONS {
        let mut case = Case::good();
        case.ledger.block(reason, PLAN, T0).unwrap();
        assert_eq!(case.refusal(), FinishRefusal::Blocked, "{reason}");
    }
    let mut case = Case::good();
    for _ in 0..MAX_FINISH_ATTEMPTS {
        case.ledger.begin_finish(T0).unwrap();
    }
    // Used up but not blocked yet (the record of the last run is
    // missing): still no run.
    assert_eq!(case.refusal(), FinishRefusal::AttemptsUsedUp);
    assert_eq!(case.ledger.block_if_finish_used_up(T0), Ok(true));
    assert_eq!(case.refusal(), FinishRefusal::Blocked);
    // Root resolved the block: the runs stay used up.
    case.ledger.resolve();
    assert_eq!(case.refusal(), FinishRefusal::AttemptsUsedUp);
}

/// Too close to the deadline: wait for the next round.
#[test]
fn no_run_without_time() {
    let mut case = Case::good();
    case.secs_left = FINISH_NEEDS_SECS - 1;
    assert_eq!(case.refusal(), FinishRefusal::NoTimeLeft);
    case.secs_left = 0;
    assert_eq!(case.refusal(), FinishRefusal::NoTimeLeft);
}

/// With every condition missing, and with each single one restored,
/// nothing runs.
#[test]
fn all_conditions_missing() {
    let broken = || {
        let mut case = Case::good();
        case.ledger.live = Some(row_taken());
        case.ledger
            .block(crate::codes::LVM_MERGE_FAILED, PLAN, T0)
            .unwrap();
        case.lvs = lvs_waiting();
        case.boot_id = BOOT_A;
        case.mark = Mark::After;
        case.secs_left = 0;
        case
    };
    assert!(matches!(broken().decide(), FinishDecision::DontRun(_)));
    let mut case = broken();
    case.ledger.live = Some(row_merging());
    case.boot_id = BOOT_B;
    assert!(matches!(case.decide(), FinishDecision::DontRun(_)));
    let mut case = broken();
    case.lvs = lvs_merging("0.00");
    assert!(matches!(case.decide(), FinishDecision::DontRun(_)));
    let mut case = broken();
    case.mark = Mark::Before;
    assert!(matches!(case.decide(), FinishDecision::DontRun(_)));
    let mut case = broken();
    case.ledger.resolve();
    case.secs_left = 600;
    assert!(matches!(case.decide(), FinishDecision::DontRun(_)));
}

/// Whatever else is in the report, the command names the LV with the
/// anchor's root UUID or nothing is run. Other merging volumes, state
/// volumes and volumes with confusing names never get into the argv.
#[test]
fn the_command_never_names_another_lv() {
    let extra = |name: &str, uuid: &str, attr: &str, origin: (&str, &str), merging: &str| {
        lv_json(
            name,
            uuid,
            attr,
            origin,
            "",
            ("252", "9"),
            "unknown",
            merging,
            "public",
        )
    };
    let others = [
        // Somebody else's merge in the same group.
        extra("data", OTHER, "Owi-aos---", ("", ""), "merging"),
        lv_json(
            "[data_snap]",
            OTHER_SNAP,
            "Swi-aos---",
            ("data", OTHER),
            "0.00",
            ("252", "9"),
            "",
            "merging",
            "public,snapshot,thicksnapshot",
        ),
        // A state volume, and names that look like ours or like options.
        extra("pezate_exec", EXEC, "-wi-ao----", ("", ""), ""),
        extra(
            "pezate_snap_00c0ffef",
            "Fake00-0000-0000-0000-0000-0000-000001",
            "-wi-a-----",
            ("", ""),
            "",
        ),
        extra(
            "ubuntu-lv.old",
            "Old000-0000-0000-0000-0000-0000-000001",
            "-wi-a-----",
            ("", ""),
            "",
        ),
    ];
    let mut rows = vec![
        snap_json(true, "Swi-aos---", "0.00", "merging"),
        root_json("Owi-aos---", "merging"),
    ];
    rows.extend(others.iter().cloned());
    let mut case = Case::good();
    case.lvs = lvs(&rows);
    let FinishDecision::Run(cmd) = case.decide() else {
        panic!("{:?}", case.decide());
    };
    assert_eq!(cmd.argv(), ARGV);
    assert_eq!(cmd.lv_uuid(), case.anchor.root_lv_uuid);

    // Point the anchor, the ledger, or both at each other LV in turn:
    // either nothing runs, or (never here) the argv is the root's.
    let uuids = [OTHER, OTHER_SNAP, EXEC, SNAP, PLAN, ""];
    for a in uuids {
        for b in uuids {
            for c in uuids {
                let mut case = Case::good();
                case.lvs = lvs(&rows);
                case.anchor.root_lv_uuid = a.to_owned();
                case.row().origin_uuid = b.to_owned();
                case.row().snap_uuid = Some(c.to_owned());
                // No command either way; "already done" (a snapshot
                // UUID the report does not have) runs nothing.
                assert!(
                    !matches!(case.decide(), FinishDecision::Run(_)),
                    "{a} {b} {c}"
                );
            }
        }
    }
    // Only the root's own merge gone: the other merge is left alone.
    let mut case = Case::good();
    let mut without = vec![root_json("-wi-ao----", "")];
    without.extend(others.iter().cloned());
    case.lvs = lvs(&without);
    assert_eq!(case.decide(), FinishDecision::AlreadyDone);

    // The argv is five words: no whole volume group, no option made
    // from a name, exactly one VG/LV.
    let argv = cmd.argv();
    assert_eq!(argv.len(), 5);
    assert_eq!(argv.iter().filter(|a| a.contains('/')).count(), 1);
    assert!(!argv
        .iter()
        .any(|a| a == "vgchange" || a == "lvremove" || a == "lvconvert"));
}

/// The merge ended by itself: nothing is run, no run is counted, and
/// the row closes as merged. Seen where the boot activates the volume
/// group again after the root switch, and after a second reboot.
#[test]
fn a_merge_that_ended_by_itself_needs_no_command() {
    let mut case = Case::good();
    case.lvs = lvs_plain();
    assert_eq!(case.decide(), FinishDecision::AlreadyDone);
    // Conditions 3 to 5 do not matter: no time left, runs used up,
    // blocked.
    case.secs_left = 0;
    assert_eq!(case.decide(), FinishDecision::AlreadyDone);
    for _ in 0..MAX_FINISH_ATTEMPTS {
        case.ledger.begin_finish(T0 + 900).unwrap();
        case.ledger
            .end_finish(T0 + 901, FinishResult::StillMerging)
            .unwrap();
    }
    assert!(case.ledger.blocked().is_some());
    assert_eq!(case.decide(), FinishDecision::AlreadyDone);
    // No run was begun for it: the count stays, the row closes, the
    // block waits for root.
    let mut fresh = Case::good();
    fresh.lvs = lvs_plain();
    assert_eq!(fresh.decide(), FinishDecision::AlreadyDone);
    assert_eq!(fresh.row().finish.attempts, 0);
    fresh.ledger.close(RowState::Merged, T0 + 960).unwrap();
    fresh.ledger.validate().unwrap();
    assert_eq!(fresh.ledger.done[0].finish.attempts, 0);
    assert_eq!(fresh.ledger.blocked(), None);
    assert_eq!(fresh.ledger.take_gate(), Ok(crate::ledger::TakeGate::Clear));
    case.ledger.close(RowState::Merged, T0 + 960).unwrap();
    assert!(case.ledger.blocked().is_some());
    // Condition 1 still has to hold: our row, merging, a later boot.
    let mut other = Case::good();
    other.lvs = lvs_plain();
    other.boot_id = BOOT_A;
    assert_eq!(other.refusal(), FinishRefusal::NotOurMerge);
    for row in [row_taken(), row_requested()] {
        let mut other = Case::good();
        other.lvs = lvs_plain();
        other.ledger = ledger_with(row);
        assert_eq!(other.refusal(), FinishRefusal::NotOurMerge);
    }
    // Gone while the root LV merges something else, or in another
    // volume group: not done.
    let mut other = Case::good();
    other.lvs = lvs(&[root_json("Owi-aos---", "merging")]);
    assert_eq!(other.refusal(), FinishRefusal::NotOurVolumes);
    let mut other = Case::good();
    other.lvs = lvs(&[in_other_vg(&root_json("-wi-ao----", ""))]);
    assert_eq!(other.refusal(), FinishRefusal::NotOurVolumes);
    // Still there: the command, not this.
    assert!(matches!(Case::good().decide(), FinishDecision::Run(_)));
}

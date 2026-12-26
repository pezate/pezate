// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used)]

use super::*;
use crate::test_data::{
    anchor, in_other_vg, lv_json, lvs, lvs_invalidated, lvs_merging, lvs_plain, lvs_taken,
    lvs_waiting, root_json, row_requested, snap_json, MARK_AFTER, MARK_BEFORE, OTHER, OTHER_VG,
    ROOT, SNAP, SNAP_NAME,
};

fn seen(snapshot: SnapshotSeen, origin_merging: bool) -> Option<LvmSeen> {
    Some(LvmSeen {
        snapshot,
        origin_merging,
        snapshot_merging: origin_merging && snapshot != SnapshotSeen::Gone,
        snap_percent: None,
    })
}

#[test]
fn the_mark_file() {
    let row = row_requested();
    let before = MARK_BEFORE.as_bytes();
    let after = MARK_AFTER.as_bytes();
    assert_eq!(mark_seen(&row, Some(before)), Mark::Before);
    assert_eq!(mark_seen(&row, Some(after)), Mark::After);
    assert_eq!(
        mark_seen(&row, Some(format!("{MARK_BEFORE}\n").as_bytes())),
        Mark::Before
    );
    assert_eq!(
        mark_seen(&row, Some(format!("{MARK_AFTER}\n").as_bytes())),
        Mark::After
    );
    assert_eq!(mark_seen(&row, None), Mark::Unknown);
    for other in [
        String::new(),
        "\n".to_owned(),
        format!("{MARK_BEFORE}\n\n"),
        format!(" {MARK_BEFORE}"),
        MARK_BEFORE[..31].to_owned(),
        MARK_BEFORE.to_uppercase(),
        format!("{MARK_BEFORE}{MARK_AFTER}"),
        "00000000000000000000000000000000".to_owned(),
        "x".repeat(MAX_MARK_BYTES + 1),
    ] {
        assert_eq!(
            mark_seen(&row, Some(other.as_bytes())),
            Mark::Unknown,
            "{other:?}"
        );
    }
}

/// What the report shows, from the recorded shapes.
#[test]
fn observing_the_snapshot_and_the_root() {
    let row = row_requested();
    let a = anchor();
    let o = |rows: &[crate::report::LvRow]| observe(&row, &a, rows).unwrap();
    // Merge finished, or nothing there: gone, origin plain.
    let s = o(&lvs_plain());
    assert_eq!(
        (s.snapshot, s.origin_merging, s.snap_percent),
        (SnapshotSeen::Gone, false, None)
    );
    // Requested, waiting for the reboot.
    let s = o(&lvs_waiting());
    assert_eq!(
        (s.snapshot, s.origin_merging, s.snap_percent),
        (SnapshotSeen::Valid, true, Some(1965))
    );
    // After the reboot, merging, and with the data merged.
    let s = o(&lvs_merging("10.72"));
    assert_eq!(
        (s.snapshot, s.origin_merging, s.snap_percent),
        (SnapshotSeen::Valid, true, Some(1072))
    );
    let s = o(&lvs_merging("0.00"));
    assert_eq!(
        (s.snapshot, s.origin_merging, s.snap_percent),
        (SnapshotSeen::Valid, true, Some(0))
    );
    // Overflowed after the request.
    let s = o(&lvs_invalidated());
    assert_eq!(
        (s.snapshot, s.origin_merging, s.snap_percent),
        (SnapshotSeen::Invalid, true, Some(10_000))
    );
    // Taken, no merge requested (for instance a request that failed).
    let s = o(&lvs_taken());
    assert_eq!((s.snapshot, s.origin_merging), (SnapshotSeen::Valid, false));
    // Overflowed before any request, as recorded: swi-I-s---.
    let s = o(&lvs(&[
        snap_json(false, "swi-I-s---", "100.00", ""),
        root_json("owi-aos---", ""),
    ]));
    assert_eq!(
        (s.snapshot, s.origin_merging),
        (SnapshotSeen::Invalid, false)
    );
    // A failed merge, if the tools ever show one, counts as invalid.
    let s = o(&lvs(&[
        snap_json(true, "Swi-m-s---", "40.00", "merging"),
        root_json("Owi-aos---", "merging"),
    ]));
    assert_eq!(s.snapshot, SnapshotSeen::Invalid);
    // The tools could not tell whether ours is invalid.
    let unknown = |row: String| {
        let good = "\"lv_snapshot_invalid\":\"\"";
        assert!(row.contains(good));
        row.replace(good, "\"lv_snapshot_invalid\":\"unknown\"")
    };
    let s = o(&lvs(&[
        unknown(snap_json(true, "Swi-aos---", "0.00", "merging")),
        root_json("Owi-aos---", "merging"),
    ]));
    assert_eq!(
        (s.snapshot, s.origin_merging, s.snapshot_merging),
        (SnapshotSeen::Unknown, true, true)
    );
    let s = o(&lvs(&[
        snap_json(false, "swi-a-s---", "3.00", "").replace(
            "\"lv_merge_failed\":\"\"",
            "\"lv_merge_failed\":\"unknown\"",
        ),
        root_json("owi-aos---", ""),
    ]));
    assert_eq!(s.snapshot, SnapshotSeen::Unknown);
    // The attribute bit outranks the word.
    let s = o(&lvs(&[
        unknown(snap_json(true, "Swi-Ios---", "100.00", "merging").replace(
            "\"lv_snapshot_invalid\":\"snapshot invalid\"",
            "\"lv_snapshot_invalid\":\"\"",
        )),
        root_json("Owi-Ios---", "merging"),
    ]));
    assert_eq!(s.snapshot, SnapshotSeen::Invalid);
    // The snapshot's own merging word is carried.
    assert!(o(&lvs_waiting()).snapshot_merging);
    assert!(o(&lvs_merging("0.00")).snapshot_merging);
    assert!(o(&lvs_invalidated()).snapshot_merging);
    assert!(!o(&lvs_taken()).snapshot_merging);
    assert!(!o(&lvs_plain()).snapshot_merging);
    // Ours does not merge while the root LV merges another snapshot.
    let s = o(&lvs(&[
        snap_json(false, "swi-a-s---", "3.00", ""),
        root_json("Owi-aos---", "merging"),
    ]));
    assert_eq!(
        (s.snapshot, s.origin_merging, s.snapshot_merging),
        (SnapshotSeen::Valid, true, false)
    );
    // Gone while the root still shows as merging with something else.
    let s = o(&lvs(&[root_json("Owi-aos---", "merging")]));
    assert_eq!((s.snapshot, s.origin_merging), (SnapshotSeen::Gone, true));
}

#[test]
fn what_is_not_ours_is_unknown() {
    let row = row_requested();
    let a = anchor();
    let none = |rows: &[crate::report::LvRow]| assert_eq!(observe(&row, &a, rows), None);
    // No root LV in the report, or only hidden.
    none(&[]);
    none(&lvs(&[snap_json(true, "Swi-aos---", "0.00", "merging")]));
    none(&lvs(&[
        snap_json(true, "Swi-aos---", "0.00", "merging"),
        root_json("Owi-aos---", "merging").replace("ubuntu-lv\"", "[ubuntu-lv]\""),
    ]));
    // The word and the attribute bit of the root disagree.
    none(&lvs(&[root_json("Owi-aos---", "")]));
    none(&lvs(&[root_json("owi-aos---", "merging")]));
    // The LV with the ledger's UUID has another name.
    none(&lvs(&[
        snap_json(true, "Swi-aos---", "0.00", "merging").replace(SNAP_NAME, "pezate_snap_0badc0de"),
        root_json("Owi-aos---", "merging"),
    ]));
    // The word and the attribute bit of the snapshot disagree, or the
    // snapshot merges while the root LV does not.
    none(&lvs(&[
        snap_json(true, "Swi-aos---", "0.00", ""),
        root_json("Owi-aos---", "merging"),
    ]));
    none(&lvs(&[
        snap_json(false, "swi-a-s---", "0.00", "merging"),
        root_json("Owi-aos---", "merging"),
    ]));
    none(&lvs(&[
        snap_json(true, "Swi-aos---", "0.00", "merging"),
        root_json("owi-aos---", ""),
    ]));
    // It is a snapshot of another LV.
    none(&lvs(&[
        snap_json(true, "Swi-aos---", "0.00", "merging").replace(ROOT, OTHER),
        root_json("Owi-aos---", "merging"),
    ]));
    // It is not a snapshot at all.
    none(&lvs(&[
        lv_json(
            SNAP_NAME,
            SNAP,
            "-wi-a-----",
            ("", ""),
            "",
            ("252", "3"),
            "unknown",
            "",
            "public",
        ),
        root_json("-wi-ao----", ""),
    ]));
    // It is in another volume group, whatever that one is called.
    none(&lvs(&[
        in_other_vg(&snap_json(true, "Swi-aos---", "0.00", "merging")),
        root_json("Owi-aos---", "merging"),
    ]));
    // The root LV is, or both are.
    none(&lvs(&[
        snap_json(true, "Swi-aos---", "0.00", "merging"),
        in_other_vg(&root_json("Owi-aos---", "merging")),
    ]));
    none(&lvs(&[
        in_other_vg(&snap_json(true, "Swi-aos---", "0.00", "merging")),
        in_other_vg(&root_json("Owi-aos---", "merging")),
    ]));
    // The volume group name is not what decides.
    assert!(observe(
        &row,
        &a,
        &lvs(&[
            snap_json(true, "Swi-aos---", "0.00", "merging").replace("ubuntu-vg", "renamed"),
            root_json("Owi-aos---", "merging").replace("ubuntu-vg", "renamed"),
        ])
    )
    .is_some());
    // The row or the anchor names another volume group.
    let mut other = row_requested();
    other.vg_uuid = OTHER_VG.to_owned();
    assert_eq!(observe(&other, &a, &lvs_merging("0.00")), None);
    let mut moved = anchor();
    moved.vg_uuid = OTHER_VG.to_owned();
    assert_eq!(observe(&row, &moved, &lvs_merging("0.00")), None);
    // The row was made for another root LV than the anchor's.
    let mut other = row_requested();
    other.origin_uuid = OTHER.to_owned();
    assert_eq!(observe(&other, &a, &lvs_merging("0.00")), None);
    let mut moved = anchor();
    moved.root_lv_uuid = OTHER.to_owned();
    assert_eq!(observe(&row, &moved, &lvs_merging("0.00")), None);
    // A row without a snapshot UUID.
    let mut intent = row_requested();
    intent.snap_uuid = None;
    assert_eq!(observe(&intent, &a, &lvs_merging("0.00")), None);
}

/// The seven lines of the landing table, and every other combination.
#[test]
fn landing_table() {
    use SnapshotSeen::*;
    let lines = [
        (Mark::Before, Gone, false, Landing::LandedMerged),
        (Mark::Before, Valid, true, Landing::LandedMerging),
        (Mark::Before, Invalid, true, Landing::MergeFailed),
        (Mark::Before, Invalid, false, Landing::MergeFailed),
        (Mark::After, Valid, true, Landing::NotLanded),
        (Mark::After, Invalid, true, Landing::MergeInvalidated),
        (Mark::After, Gone, false, Landing::Lost),
        (Mark::After, Gone, true, Landing::Lost),
    ];
    for mark in [Mark::Before, Mark::After, Mark::Unknown] {
        for snapshot in [Gone, Valid, Invalid, Unknown] {
            for merging in [false, true] {
                let want = lines
                    .iter()
                    .find(|l| (l.0, l.1, l.2) == (mark, snapshot, merging))
                    .map_or(Landing::Unknown, |l| l.3);
                assert_eq!(
                    landing(mark, seen(snapshot, merging)),
                    want,
                    "{mark:?} {snapshot:?} {merging}"
                );
            }
        }
        // The report could not be matched to the ledger.
        assert_eq!(landing(mark, None), Landing::Unknown);
    }
    // The combinations outside the table, by name.
    assert_eq!(landing(Mark::Before, seen(Gone, true)), Landing::Unknown);
    assert_eq!(landing(Mark::Before, seen(Valid, false)), Landing::Unknown);
    assert_eq!(landing(Mark::After, seen(Valid, false)), Landing::Unknown);
    assert_eq!(landing(Mark::After, seen(Invalid, false)), Landing::Unknown);
    assert_eq!(landing(Mark::Unknown, seen(Gone, false)), Landing::Unknown);
    // The root LV merges, but not the ledger's snapshot: only the
    // lines that do not ask for a merge still answer.
    for mark in [Mark::Before, Mark::After, Mark::Unknown] {
        for snapshot in [Valid, Invalid, Unknown] {
            let other = Some(LvmSeen {
                snapshot,
                origin_merging: true,
                snapshot_merging: false,
                snap_percent: Some(0),
            });
            let want = match (mark, snapshot) {
                (Mark::Before, Invalid) => Landing::MergeFailed,
                _ => Landing::Unknown,
            };
            assert_eq!(landing(mark, other), want, "{mark:?} {snapshot:?}");
        }
    }
}

/// The table again from report text and mark bytes, as the patrol
/// meets them.
#[test]
fn landing_from_recorded_shapes() {
    let row = row_requested();
    let a = anchor();
    let before = Some(MARK_BEFORE.as_bytes());
    let after = Some(MARK_AFTER.as_bytes());
    let l = |mark, rows: &[crate::report::LvRow]| {
        landing(mark_seen(&row, mark), observe(&row, &a, rows))
    };
    assert_eq!(l(before, &lvs_plain()), Landing::LandedMerged);
    assert_eq!(l(before, &lvs_merging("14.61")), Landing::LandedMerging);
    assert_eq!(l(before, &lvs_merging("0.00")), Landing::LandedMerging);
    assert_eq!(l(before, &lvs_invalidated()), Landing::MergeFailed);
    assert_eq!(l(after, &lvs_waiting()), Landing::NotLanded);
    assert_eq!(l(after, &lvs_invalidated()), Landing::MergeInvalidated);
    assert_eq!(l(after, &lvs_plain()), Landing::Lost);
    assert_eq!(l(None, &lvs_merging("0.00")), Landing::Unknown);
    assert_eq!(
        l(Some(&b"something else"[..]), &lvs_plain()),
        Landing::Unknown
    );
    assert_eq!(l(before, &[]), Landing::Unknown);
    // The root LV merges somebody else's snapshot while ours is plain.
    let other_merge = lvs(&[
        snap_json(false, "swi-a-s---", "3.00", ""),
        root_json("Owi-aos---", "merging"),
    ]);
    assert_eq!(l(after, &other_merge), Landing::Unknown);
    assert_eq!(l(before, &other_merge), Landing::Unknown);
    // The request never took: a plain snapshot under the after mark.
    assert_eq!(l(after, &lvs_taken()), Landing::Unknown);
}

#[test]
fn landing_words() {
    let words: Vec<&str> = [
        Landing::LandedMerged,
        Landing::LandedMerging,
        Landing::MergeFailed,
        Landing::NotLanded,
        Landing::MergeInvalidated,
        Landing::Lost,
        Landing::Unknown,
    ]
    .iter()
    .map(|l| l.as_str())
    .collect();
    assert_eq!(
        words,
        [
            "landed_merged",
            "landed_merging",
            "merge_failed",
            "not_landed",
            "merge_invalidated",
            "lost",
            "unknown"
        ]
    );
}

/// What follows from each answer: the plan's state, the row's state,
/// the block, the safety mark, removing the invalid snapshot.
#[test]
fn landing_effects() {
    let attention = |reason, detail| PlanAfter::NeedsAttention { reason, detail };
    let none = LandingEffect {
        plan: PlanAfter::AwaitingReboot,
        row: None,
        block: None,
        restore_safety_lost: false,
        remove_invalid_snapshot: false,
        count_reboot: false,
        daily_notice: false,
    };
    // The daily notice is for not landed in a later boot and nothing
    // else.
    for l in [
        Landing::LandedMerged,
        Landing::LandedMerging,
        Landing::MergeFailed,
        Landing::NotLanded,
        Landing::MergeInvalidated,
        Landing::Lost,
        Landing::Unknown,
    ] {
        for same_boot in [true, false] {
            assert_eq!(
                landing_effect(l, same_boot).daily_notice,
                l == Landing::NotLanded && !same_boot,
                "{l:?} {same_boot}"
            );
        }
    }
    for same_boot in [true, false] {
        assert_eq!(
            landing_effect(Landing::LandedMerged, same_boot),
            LandingEffect {
                plan: PlanAfter::RolledBack,
                row: Some(RowState::Merged),
                ..none
            }
        );
        assert_eq!(
            landing_effect(Landing::LandedMerging, same_boot),
            LandingEffect {
                plan: PlanAfter::RollingBack,
                row: Some(RowState::Merging),
                ..none
            }
        );
        // Maybe half restored: block, refuse further changes, and leave
        // the snapshot for root to look at.
        assert_eq!(
            landing_effect(Landing::MergeFailed, same_boot),
            LandingEffect {
                plan: attention("lvm_merge_failed", None),
                row: Some(RowState::Failed),
                block: Some("lvm_merge_failed"),
                restore_safety_lost: true,
                ..none
            }
        );
        // Not restored and never will be: block, then remove the
        // invalid snapshot. The root is intact, so no safety mark.
        assert_eq!(
            landing_effect(Landing::MergeInvalidated, same_boot),
            LandingEffect {
                plan: attention("rollback_not_effective", Some("lvm_merge_invalidated")),
                row: Some(RowState::Failed),
                block: Some("lvm_merge_invalidated"),
                remove_invalid_snapshot: true,
                ..none
            }
        );
        assert_eq!(
            landing_effect(Landing::Lost, same_boot),
            LandingEffect {
                plan: attention("rollback_lost_before_reboot", None),
                row: Some(RowState::Failed),
                block: Some("rollback_lost_before_reboot"),
                ..none
            }
        );
        assert_eq!(
            landing_effect(Landing::Unknown, same_boot),
            LandingEffect {
                plan: attention("rollback_unverified", None),
                ..none
            }
        );
    }
    // Not landed: still waiting in the boot of the request; after
    // another boot the rollback did not take effect.
    assert_eq!(landing_effect(Landing::NotLanded, true), none);
    assert_eq!(
        landing_effect(Landing::NotLanded, false),
        LandingEffect {
            plan: attention("rollback_not_effective", None),
            count_reboot: true,
            daily_notice: true,
            ..none
        }
    );
    assert_eq!(
        finish_failed_plan(),
        attention("lvm_merge_finish_failed", None)
    );
}

/// Every row state an effect names is reachable from the states a row
/// with a merge requested can be in, and every block reason is one the
/// ledger accepts.
#[test]
fn effects_fit_the_ledger() {
    let all = [
        Landing::LandedMerged,
        Landing::LandedMerging,
        Landing::MergeFailed,
        Landing::NotLanded,
        Landing::MergeInvalidated,
        Landing::Lost,
        Landing::Unknown,
    ];
    for l in all {
        for same_boot in [true, false] {
            let e = landing_effect(l, same_boot);
            if let Some(next) = e.row {
                assert!(RowState::MergeRequested.can_become(next), "{l:?}");
                if next != RowState::Merging {
                    assert!(RowState::Merging.can_become(next), "{l:?}");
                }
            }
            if let Some(reason) = e.block {
                assert!(crate::codes::BLOCK_REASONS.contains(&reason), "{l:?}");
                assert!(matches!(e.plan, PlanAfter::NeedsAttention { .. }));
            }
            // Only the invalidated snapshot is ever removed.
            assert_eq!(e.remove_invalid_snapshot, l == Landing::MergeInvalidated);
            assert_eq!(e.restore_safety_lost, l == Landing::MergeFailed);
        }
    }
}

/// No take while the root LV merges; the refusal is the one that may
/// be asked again, and it is gone once the merge is over.
#[test]
fn no_take_while_the_root_lv_merges() {
    let a = anchor();
    // Shortly after the boot: merging, drained or not; and before the
    // reboot, while the merge waits.
    for rows in [
        lvs_merging("14.61"),
        lvs_merging("0.00"),
        lvs_waiting(),
        lvs_invalidated(),
        // Somebody else's merge, or the word and the bit disagreeing.
        lvs(&[root_json("Owi-aos---", "merging")]),
        lvs(&[root_json("Owi-aos---", "")]),
        lvs(&[root_json("owi-aos---", "merging")]),
    ] {
        let refusal = take_report_gate(&a, &rows).unwrap_err();
        assert_eq!(refusal, TakeRefusal::MergeRunning);
        assert!(refusal.retryable());
        assert_eq!(refusal.code(), "lvm_merge_in_progress");
    }
    // The merge is over, by itself or by the patrol; or none ever ran.
    assert_eq!(take_report_gate(&a, &lvs_plain()), Ok(()));
    assert_eq!(take_report_gate(&a, &lvs_taken()), Ok(()));
    // No root LV to look at.
    for rows in [
        Vec::new(),
        lvs(&[in_other_vg(&root_json("-wi-ao----", ""))]),
        lvs(&[root_json("-wi-ao----", "").replace("\"ubuntu-lv\"", "\"[ubuntu-lv]\"")]),
    ] {
        let refusal = take_report_gate(&a, &rows).unwrap_err();
        assert_eq!(refusal, TakeRefusal::RootNotFound);
        assert!(!refusal.retryable());
    }
}

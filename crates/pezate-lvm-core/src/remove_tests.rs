// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used, clippy::panic)]

use super::*;
use crate::codes::{LVM_MERGE_FAILED, LVM_MERGE_FINISH_FAILED, LVM_MERGE_INVALIDATED};
use crate::ledger::{keep_secs, HoldBy, DAY_SECS, HARD_LIMIT_SECS};
use crate::test_data::{
    anchor, in_other_vg, ledger_with, lv_json, lvs, lvs_invalidated, lvs_merging, lvs_plain,
    lvs_taken, lvs_waiting, root_json, row_merging, row_requested, row_taken, snap_json, vg_row,
    EXEC, OTHER, OTHER_SNAP, OTHER_VG, PLAN, ROOT, SNAP, SNAP_NAME, T0,
};

const ARGV: [&str; 3] = ["lvremove", "-y", "ubuntu-vg/pezate_snap_00c0ffee"];
const MARKS: [Mark; 3] = [Mark::Before, Mark::After, Mark::Unknown];

fn row_intent() -> Row {
    let mut row = row_taken();
    row.state = RowState::Intent;
    row.snap_uuid = None;
    row.last_percent = None;
    row
}

fn row_merge_intent() -> Row {
    let mut row = row_taken();
    row.state = RowState::MergeIntent;
    row
}

/// A ledger whose row was closed as failed after a merge request and
/// that is blocked for the overflow.
fn ledger_invalidated(closed: bool) -> Ledger {
    let mut l = ledger_with(row_requested());
    l.block(LVM_MERGE_INVALIDATED, PLAN, T0 + 900).unwrap();
    if closed {
        l.close(RowState::Failed, T0 + 900).unwrap();
    }
    l.validate().unwrap();
    l
}

/// An invalid snapshot that never had a merge requested, as recorded.
fn lvs_overflowed() -> Vec<LvRow> {
    lvs(&[
        snap_json(false, "swi-I-s---", "100.00", ""),
        root_json("owi-aos---", ""),
    ])
}

/// A snapshot the tools print `unknown` for (not active).
fn lvs_unreadable() -> Vec<LvRow> {
    let good = "\"lv_snapshot_invalid\":\"\"";
    let row = snap_json(false, "swi---s---", "", "")
        .replace("\"252\"", "\"-1\"")
        .replace("\"lv_kernel_minor\":\"3\"", "\"lv_kernel_minor\":\"-1\"");
    assert!(row.contains(good));
    lvs(&[
        row.replace(good, "\"lv_snapshot_invalid\":\"unknown\""),
        root_json("owi-aos---", ""),
    ])
}

/// Every shape of report the tests use, with whether the ledger's
/// snapshot is in it, valid, and merging.
fn shapes() -> Vec<(&'static str, Vec<LvRow>)> {
    vec![
        ("plain", lvs_plain()),
        ("taken", lvs_taken()),
        ("overflowed", lvs_overflowed()),
        ("unreadable", lvs_unreadable()),
        ("waiting", lvs_waiting()),
        ("merging", lvs_merging("10.72")),
        ("drained", lvs_merging("0.00")),
        ("invalidated", lvs_invalidated()),
        ("empty", Vec::new()),
    ]
}

fn asks() -> Vec<RemoveAsk> {
    let mut asks = vec![RemoveAsk::ReplaceOld, RemoveAsk::Orphan];
    for now in [T0, T0 + DAY_SECS, T0 + HARD_LIMIT_SECS, u64::MAX] {
        asks.push(RemoveAsk::Retention {
            now,
            keep: keep_secs(None),
        });
    }
    asks.extend(MARKS.map(|mark| RemoveAsk::MergeInvalidated { mark }));
    asks
}

/// Decides with a patrol that looked a moment before a retention ask.
fn decide(ledger: &Ledger, lvs: &[LvRow], ask: RemoveAsk) -> RemoveDecision {
    let mut ledger = ledger.clone();
    if let RemoveAsk::Retention { now, .. } = ask {
        ledger.note_seen(now);
    }
    remove_decision(
        &RemoveFacts {
            ledger: &ledger,
            anchor: &anchor(),
            vg: &vg_row(),
            lvs,
        },
        ask,
    )
}

fn run(ledger: &Ledger, lvs: &[LvRow], ask: RemoveAsk) -> RemoveCommand {
    match decide(ledger, lvs, ask) {
        RemoveDecision::Run(cmd) => cmd,
        RemoveDecision::DontRun(why) => panic!("refused: {why:?}"),
    }
}

fn refusal(ledger: &Ledger, lvs: &[LvRow], ask: RemoveAsk) -> RemoveRefusal {
    match decide(ledger, lvs, ask) {
        RemoveDecision::DontRun(why) => why,
        RemoveDecision::Run(cmd) => panic!("would run {:?}", cmd.argv()),
    }
}

fn retention(now: u64) -> RemoveAsk {
    RemoveAsk::Retention {
        now,
        keep: keep_secs(None),
    }
}

/// The retention rule: the command exists once the rule says to drop a
/// snapshot that is there, and names the ledger's snapshot.
#[test]
fn retention_removes_what_the_rule_drops() {
    let l = ledger_with(row_taken());
    let keep = keep_secs(None);
    assert_eq!(
        refusal(&l, &lvs_taken(), retention(T0 + keep - 1)),
        RemoveRefusal::Kept
    );
    let cmd = run(&l, &lvs_taken(), retention(T0 + keep));
    assert_eq!(cmd.argv(), ARGV);
    assert_eq!(cmd.lv_uuid(), SNAP);
    assert_eq!(cmd.reason(), RemoveReason::Retention(DropReason::Expired));
    // Invalid: at any age.
    let cmd = run(&l, &lvs_overflowed(), retention(T0));
    assert_eq!(cmd.argv(), ARGV);
    assert_eq!(cmd.reason(), RemoveReason::Retention(DropReason::Invalid));
    // Gone: nothing to remove.
    assert_eq!(
        refusal(&l, &lvs_plain(), retention(u64::MAX)),
        RemoveRefusal::Gone
    );
    // The tools cannot tell, or the report does not fit the ledger:
    // kept at every age.
    for now in [T0, T0 + keep, T0 + HARD_LIMIT_SECS, u64::MAX] {
        assert_eq!(
            refusal(&l, &lvs_unreadable(), retention(now)),
            RemoveRefusal::Kept
        );
        assert_eq!(refusal(&l, &[], retention(now)), RemoveRefusal::Kept);
    }
    // Held: kept past the keep time, removed at the hard limit or when
    // invalid.
    let mut held = ledger_with(row_taken());
    held.hold(PLAN, HoldBy::KeepRequest, T0 + 60).unwrap();
    assert_eq!(
        refusal(&held, &lvs_taken(), retention(T0 + keep + 5)),
        RemoveRefusal::Kept
    );
    assert_eq!(
        refusal(&held, &lvs_unreadable(), retention(u64::MAX)),
        RemoveRefusal::Kept
    );
    assert_eq!(
        run(&held, &lvs_taken(), retention(T0 + HARD_LIMIT_SECS)).reason(),
        RemoveReason::Retention(DropReason::AttentionExpired)
    );
    assert_eq!(
        run(&held, &lvs_overflowed(), retention(T0 + 61)).reason(),
        RemoveReason::Retention(DropReason::Invalid)
    );
    // A clock that leapt since the last look, or stands before the
    // take: kept.
    for now in [T0 - 1, T0 + keep + DAY_SECS, u64::MAX] {
        let facts = RemoveFacts {
            ledger: &l,
            anchor: &anchor(),
            vg: &vg_row(),
            lvs: &lvs_taken(),
        };
        assert_eq!(
            remove_decision(&facts, retention(now)),
            RemoveDecision::DontRun(RemoveRefusal::Kept),
            "{now}"
        );
    }
    // A taken row whose snapshot shows as merging: the ledger and the
    // report disagree, nothing is removed.
    assert_eq!(
        refusal(&l, &lvs_waiting(), retention(u64::MAX)),
        RemoveRefusal::MergePending
    );
    assert_eq!(
        refusal(&l, &lvs_invalidated(), retention(u64::MAX)),
        RemoveRefusal::MergePending
    );
    // No row, or an intent row.
    assert_eq!(
        refusal(&Ledger::new(), &lvs_taken(), retention(u64::MAX)),
        RemoveRefusal::NoSuchRow
    );
    assert_eq!(
        refusal(
            &ledger_with(row_intent()),
            &lvs_taken(),
            retention(u64::MAX)
        ),
        RemoveRefusal::NoSuchRow
    );
}

/// A new take replaces a taken snapshot that is not held.
#[test]
fn a_new_take_replaces_the_old_snapshot() {
    let l = ledger_with(row_taken());
    for rows in [lvs_taken(), lvs_overflowed(), lvs_unreadable()] {
        let cmd = run(&l, &rows, RemoveAsk::ReplaceOld);
        assert_eq!(cmd.argv(), ARGV);
        assert_eq!(cmd.lv_uuid(), SNAP);
        assert_eq!(cmd.reason(), RemoveReason::Replaced);
    }
    assert_eq!(
        refusal(&l, &lvs_plain(), RemoveAsk::ReplaceOld),
        RemoveRefusal::Gone
    );
    assert_eq!(
        refusal(&l, &[], RemoveAsk::ReplaceOld),
        RemoveRefusal::NotOurVolumes
    );
    assert_eq!(
        refusal(&l, &lvs_waiting(), RemoveAsk::ReplaceOld),
        RemoveRefusal::MergePending
    );
    // Held or blocked: the gate does not ask for it.
    let mut held = ledger_with(row_taken());
    held.hold(PLAN, HoldBy::Helper, T0 + 60).unwrap();
    assert_eq!(
        refusal(&held, &lvs_taken(), RemoveAsk::ReplaceOld),
        RemoveRefusal::NotReplaceable
    );
    let mut blocked = ledger_with(row_taken());
    blocked.block(LVM_MERGE_FAILED, PLAN, T0).unwrap();
    assert_eq!(
        refusal(&blocked, &lvs_taken(), RemoveAsk::ReplaceOld),
        RemoveRefusal::NotReplaceable
    );
}

/// The orphan of an intent row: found by the row's name, removed only
/// as a snapshot of the root LV that does not merge.
#[test]
fn the_orphan_of_an_intent_row() {
    let l = ledger_with(row_intent());
    let orphan = |attr: &str, merging: &str| {
        lv_json(
            SNAP_NAME,
            OTHER_SNAP,
            attr,
            ("ubuntu-lv", ROOT),
            "0.10",
            ("252", "3"),
            "",
            merging,
            "public,snapshot,thicksnapshot",
        )
    };
    let rows = lvs(&[orphan("swi-a-s---", ""), root_json("owi-aos---", "")]);
    let cmd = run(&l, &rows, RemoveAsk::Orphan);
    assert_eq!(cmd.argv(), ARGV);
    assert_eq!(cmd.lv_uuid(), OTHER_SNAP);
    assert_eq!(cmd.reason(), RemoveReason::Orphan);
    // Invalid already: removed as well.
    let rows = lvs(&[
        orphan("swi-I-s---", "").replace(
            "\"lv_snapshot_invalid\":\"\"",
            "\"lv_snapshot_invalid\":\"snapshot invalid\"",
        ),
        root_json("owi-aos---", ""),
    ]);
    assert_eq!(run(&l, &rows, RemoveAsk::Orphan).argv(), ARGV);
    // No LV of that name: the take never made one.
    assert_eq!(
        refusal(&l, &lvs_plain(), RemoveAsk::Orphan),
        RemoveRefusal::Gone
    );
    // It merges, by the word or by the bit: never touched.
    for (attr, merging) in [
        ("Swi-a-s---", "merging"),
        ("Swi-a-s---", ""),
        ("swi-a-s---", "merging"),
    ] {
        let rows = lvs(&[
            orphan(attr, merging).replace(SNAP_NAME, &format!("[{SNAP_NAME}]")),
            root_json("Owi-aos---", "merging"),
        ]);
        assert_eq!(
            refusal(&l, &rows, RemoveAsk::Orphan),
            RemoveRefusal::MergePending,
            "{attr} {merging}"
        );
    }
    // The name on something that is not a snapshot of the root LV.
    let not_ours = [
        // A plain LV.
        lv_json(
            SNAP_NAME,
            OTHER_SNAP,
            "-wi-a-----",
            ("", ""),
            "",
            ("252", "3"),
            "unknown",
            "",
            "public",
        ),
        // A snapshot of another LV.
        orphan("swi-a-s---", "").replace(ROOT, OTHER),
        // One of the state LVs of the anchor.
        orphan("swi-a-s---", "").replace(OTHER_SNAP, EXEC),
    ];
    for row in not_ours {
        let rows = lvs(&[row, root_json("owi-aos---", "")]);
        assert_eq!(
            refusal(&l, &rows, RemoveAsk::Orphan),
            RemoveRefusal::NotOurVolumes
        );
    }
    // The same name in another volume group is not ours to look at.
    let rows = lvs(&[
        in_other_vg(&orphan("swi-a-s---", "")),
        root_json("owi-aos---", ""),
    ]);
    assert_eq!(refusal(&l, &rows, RemoveAsk::Orphan), RemoveRefusal::Gone);
    // No root LV in the report, or the root LV in another group.
    let rows = lvs(&[orphan("swi-a-s---", "")]);
    assert_eq!(
        refusal(&l, &rows, RemoveAsk::Orphan),
        RemoveRefusal::NotOurVolumes
    );
    let rows = lvs(&[
        orphan("swi-a-s---", ""),
        in_other_vg(&root_json("owi-aos---", "")),
    ]);
    assert_eq!(
        refusal(&l, &rows, RemoveAsk::Orphan),
        RemoveRefusal::NotOurVolumes
    );
    // A snapshot an earlier row already owned is not this row's orphan.
    let mut older = ledger_with(row_taken());
    older.close(RowState::Dropped, T0 + 5).unwrap();
    let mut next = row_intent();
    next.plan_id = "pp-20261210-0002".to_owned();
    next.approval_id = "ap-0002".to_owned();
    older.open(next).unwrap();
    let rows = lvs(&[
        orphan("swi-a-s---", "").replace(OTHER_SNAP, SNAP),
        root_json("owi-aos---", ""),
    ]);
    assert_eq!(
        refusal(&older, &rows, RemoveAsk::Orphan),
        RemoveRefusal::NotOurVolumes
    );
    // Only for an intent row.
    for row in [
        row_taken(),
        row_merge_intent(),
        row_requested(),
        row_merging(),
    ] {
        let rows = lvs(&[orphan("swi-a-s---", ""), root_json("owi-aos---", "")]);
        assert_eq!(
            refusal(&ledger_with(row), &rows, RemoveAsk::Orphan),
            RemoveRefusal::NoSuchRow
        );
    }
    assert_eq!(
        refusal(&Ledger::new(), &lvs_taken(), RemoveAsk::Orphan),
        RemoveRefusal::NoSuchRow
    );
}

/// A snapshot that overflowed after its merge was requested is removed
/// once the block is written, and only while nothing was restored.
#[test]
fn an_invalidated_merge_is_removed_after_the_block() {
    let ask = RemoveAsk::MergeInvalidated { mark: Mark::After };
    for closed in [false, true] {
        let l = ledger_invalidated(closed);
        let cmd = run(&l, &lvs_invalidated(), ask);
        assert_eq!(cmd.argv(), ARGV);
        assert_eq!(cmd.lv_uuid(), SNAP);
        assert_eq!(cmd.reason(), RemoveReason::MergeInvalidated);
        // The restored content shows, or the mark cannot be read: the
        // root LV may be half restored.
        for mark in [Mark::Before, Mark::Unknown] {
            assert_eq!(
                refusal(&l, &lvs_invalidated(), RemoveAsk::MergeInvalidated { mark }),
                RemoveRefusal::MergePending
            );
        }
        // Valid, in every shape: never.
        for rows in [
            lvs_waiting(),
            lvs_merging("10.72"),
            lvs_merging("0.00"),
            lvs_taken(),
        ] {
            for mark in MARKS {
                assert_eq!(
                    refusal(&l, &rows, RemoveAsk::MergeInvalidated { mark }),
                    RemoveRefusal::MergePending
                );
            }
        }
        // Invalid but not merging (the request never took).
        assert_eq!(
            refusal(&l, &lvs_overflowed(), ask),
            RemoveRefusal::MergePending
        );
        assert_eq!(refusal(&l, &lvs_plain(), ask), RemoveRefusal::Gone);
        assert_eq!(refusal(&l, &[], ask), RemoveRefusal::NotOurVolumes);
    }
    // Not blocked, blocked for another reason, or for another plan.
    let l = ledger_with(row_requested());
    assert_eq!(
        refusal(&l, &lvs_invalidated(), ask),
        RemoveRefusal::NotBlocked
    );
    for (reason, plan) in [
        (LVM_MERGE_FAILED, PLAN),
        (LVM_MERGE_FINISH_FAILED, PLAN),
        (LVM_MERGE_INVALIDATED, "pp-20261210-0002"),
    ] {
        let mut l = ledger_with(row_requested());
        l.block(reason, plan, T0 + 900).unwrap();
        assert_eq!(
            refusal(&l, &lvs_invalidated(), ask),
            RemoveRefusal::NotBlocked
        );
    }
    // A row that landed (merging), or failed after a finishing run:
    // the failed-merge line, nothing is removed.
    let mut l = ledger_with(row_merging());
    l.block(LVM_MERGE_INVALIDATED, PLAN, T0 + 900).unwrap();
    assert_eq!(
        refusal(&l, &lvs_invalidated(), ask),
        RemoveRefusal::NoSuchRow
    );
    let mut l = ledger_with(row_merging());
    l.begin_finish(T0 + 900).unwrap();
    l.block(LVM_MERGE_INVALIDATED, PLAN, T0 + 900).unwrap();
    l.close(RowState::Failed, T0 + 901).unwrap();
    assert_eq!(
        refusal(&l, &lvs_invalidated(), ask),
        RemoveRefusal::NoSuchRow
    );
    // The newest finished row is another one, or was never requested.
    let mut l = ledger_with(row_taken());
    l.block(LVM_MERGE_INVALIDATED, PLAN, T0 + 900).unwrap();
    l.close(RowState::Lost, T0 + 901).unwrap();
    assert_eq!(
        refusal(&l, &lvs_invalidated(), ask),
        RemoveRefusal::NoSuchRow
    );
    for row in [row_intent(), row_taken(), row_merge_intent()] {
        let mut l = ledger_with(row);
        l.block(LVM_MERGE_INVALIDATED, PLAN, T0 + 900).unwrap();
        assert_eq!(
            refusal(&l, &lvs_invalidated(), ask),
            RemoveRefusal::NoSuchRow
        );
    }
}

/// The volume group is the anchor's, by UUID, in the row, the `vgs`
/// row and the report.
#[test]
fn only_in_the_anchors_volume_group() {
    let keep = keep_secs(None);
    let ask = retention(T0 + keep);
    let l = ledger_with(row_taken());
    let facts = |ledger: &Ledger, a: &Anchor, vg: &VgRow, rows: &[LvRow]| {
        remove_decision(
            &RemoveFacts {
                ledger,
                anchor: a,
                vg,
                lvs: rows,
            },
            ask,
        )
    };
    let no = RemoveDecision::DontRun(RemoveRefusal::NotOurVolumes);
    assert!(matches!(
        facts(&l, &anchor(), &vg_row(), &lvs_taken()),
        RemoveDecision::Run(_)
    ));
    let mut other_vg = vg_row();
    other_vg.uuid = OTHER_VG.to_owned();
    assert_eq!(facts(&l, &anchor(), &other_vg, &lvs_taken()), no);
    let mut bad_name = vg_row();
    bad_name.vg_name = "-vg".to_owned();
    assert_eq!(facts(&l, &anchor(), &bad_name, &lvs_taken()), no);
    let mut renamed = vg_row();
    renamed.vg_name = "other-vg".to_owned();
    assert_eq!(facts(&l, &anchor(), &renamed, &lvs_taken()), no);
    let mut moved = anchor();
    moved.vg_uuid = OTHER_VG.to_owned();
    assert_eq!(facts(&l, &moved, &vg_row(), &lvs_taken()), no);
    let mut other_root = anchor();
    other_root.root_lv_uuid = OTHER.to_owned();
    assert_eq!(facts(&l, &other_root, &vg_row(), &lvs_taken()), no);
    let mut row = row_taken();
    row.vg_uuid = OTHER_VG.to_owned();
    assert_eq!(
        facts(&ledger_with(row), &anchor(), &vg_row(), &lvs_taken()),
        no
    );
    // The snapshot or the root LV in a group with another UUID: the
    // report does not fit the ledger, so the rule keeps.
    let rows = lvs(&[
        in_other_vg(&snap_json(false, "swi-a-s---", "19.64", "")),
        root_json("owi-aos---", ""),
    ]);
    assert_eq!(
        facts(&l, &anchor(), &vg_row(), &rows),
        RemoveDecision::DontRun(RemoveRefusal::Kept)
    );
    // The ledger's UUID under another name.
    let rows = lvs(&[
        snap_json(false, "swi-a-s---", "19.64", "").replace(SNAP_NAME, "pezate_snap_0badc0de"),
        root_json("owi-aos---", ""),
    ]);
    assert_eq!(
        facts(&l, &anchor(), &vg_row(), &rows),
        RemoveDecision::DontRun(RemoveRefusal::Kept)
    );
}

/// Every row state, every report shape, every ask: a command is made
/// only for the ledger's snapshot name, never while a merge is pending
/// on a snapshot that is valid or cannot be read, and never for an
/// invalid one unless nothing was restored and the block is written.
#[test]
fn no_command_for_a_valid_snapshot_with_a_merge_pending() {
    let mut ledgers = vec![
        ("none", Ledger::new()),
        ("intent", ledger_with(row_intent())),
        ("taken", ledger_with(row_taken())),
        ("merge_intent", ledger_with(row_merge_intent())),
        ("merge_requested", ledger_with(row_requested())),
        ("merging", ledger_with(row_merging())),
        ("invalidated", ledger_invalidated(false)),
        ("invalidated closed", ledger_invalidated(true)),
    ];
    let mut held = ledger_with(row_taken());
    held.hold(PLAN, HoldBy::Helper, T0 + 60).unwrap();
    ledgers.push(("held", held));
    for reason in [LVM_MERGE_FAILED, LVM_MERGE_FINISH_FAILED] {
        for row in [row_requested(), row_merging()] {
            let mut l = ledger_with(row);
            l.block(reason, PLAN, T0 + 900).unwrap();
            ledgers.push(("blocked", l));
        }
    }
    let mut runs = 0;
    let mut cases = 0;
    for (lname, ledger) in &ledgers {
        let pending = ledger
            .live
            .as_ref()
            .is_some_and(|r| r.state.is_merge_pending());
        for (sname, rows) in shapes() {
            let merging = lv_by_uuid(&rows, SNAP).is_some_and(|s| s.merging);
            let invalid = lv_by_uuid(&rows, SNAP).is_some_and(|s| s.is_invalid());
            for ask in asks() {
                cases += 1;
                let RemoveDecision::Run(cmd) = decide(ledger, &rows, ask) else {
                    continue;
                };
                runs += 1;
                let what = format!("{lname} / {sname} / {ask:?}");
                assert_eq!(cmd.argv(), ARGV, "{what}");
                assert_eq!(cmd.lv_uuid(), SNAP, "{what}");
                if merging || pending {
                    assert!(invalid, "{what}");
                    assert_eq!(
                        ask,
                        RemoveAsk::MergeInvalidated { mark: Mark::After },
                        "{what}"
                    );
                    assert_eq!(
                        ledger.blocked().map(|b| b.reason.as_str()),
                        Some(LVM_MERGE_INVALIDATED),
                        "{what}"
                    );
                }
                // A row that landed is never the ground for a removal.
                assert!(
                    ledger
                        .live
                        .as_ref()
                        .is_none_or(|r| r.state != RowState::Merging),
                    "{what}"
                );
            }
        }
    }
    assert_eq!(cases, ledgers.len() * 9 * 9);
    // The loop met the removals the other tests name.
    assert!(runs >= 8, "{runs}");
}

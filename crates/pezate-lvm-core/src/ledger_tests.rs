// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used)]

use super::*;
use crate::test_data::{
    ledger_with, row_merging, row_requested, row_taken, BOOT_A, MARK_BEFORE, PLAN, ROOT, SNAP, T0,
};

const VALID: SnapshotSeen = SnapshotSeen::Valid;
const SEEN: [SnapshotSeen; 4] = [
    SnapshotSeen::Valid,
    SnapshotSeen::Invalid,
    SnapshotSeen::Gone,
    SnapshotSeen::Unknown,
];

fn row_intent() -> Row {
    let mut row = row_taken();
    row.state = RowState::Intent;
    row.snap_uuid = None;
    row.last_percent = None;
    row
}

/// A live row in each live state.
fn live_rows() -> Vec<Row> {
    let mut merge_intent = row_taken();
    merge_intent.state = RowState::MergeIntent;
    vec![
        row_intent(),
        row_taken(),
        merge_intent,
        row_requested(),
        row_merging(),
    ]
}

/// Every pair of states: the allowed moves are exactly these.
#[test]
fn state_transitions() {
    use RowState::*;
    let allowed = [
        (Intent, Taken),
        (Intent, Failed),
        (Intent, Dropped),
        (Taken, MergeIntent),
        (Taken, Dropped),
        (Taken, Lost),
        (MergeIntent, MergeRequested),
        (MergeIntent, Taken),
        (MergeRequested, Merging),
        (MergeRequested, Merged),
        (MergeRequested, Failed),
        (Merging, Merged),
        (Merging, Failed),
    ];
    let mut count = 0;
    for from in RowState::ALL {
        for to in RowState::ALL {
            let want = allowed.contains(&(from, to));
            assert_eq!(from.can_become(to), want, "{from:?} -> {to:?}");
            count += usize::from(want);
        }
    }
    assert_eq!(count, allowed.len());
    for st in RowState::ALL {
        // Final states move nowhere; no state moves to itself or to intent.
        if !st.is_live() {
            assert!(RowState::ALL.iter().all(|to| !st.can_become(*to)), "{st:?}");
        }
        assert!(!st.can_become(st));
        assert!(!st.can_become(Intent));
    }
    assert_eq!(
        RowState::ALL.map(RowState::is_live),
        [true, true, true, true, true, false, false, false, false]
    );
    assert_eq!(
        RowState::ALL.map(RowState::is_merge_pending),
        [false, false, true, true, true, false, false, false, false]
    );
    // A snapshot with a merge requested is never dropped or lost.
    for st in [MergeIntent, MergeRequested, Merging] {
        assert!(!st.can_become(Dropped) && !st.can_become(Lost), "{st:?}");
    }
}

#[test]
fn state_names_in_the_file() {
    let names: Vec<String> = RowState::ALL
        .iter()
        .map(|s| serde_json::to_string(s).unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "\"intent\"",
            "\"taken\"",
            "\"merge_intent\"",
            "\"merge_requested\"",
            "\"merging\"",
            "\"merged\"",
            "\"dropped\"",
            "\"lost\"",
            "\"failed\""
        ]
    );
}

/// The whole life of a row through the ledger's own operations.
#[test]
fn a_row_from_intent_to_merged() {
    let mut l = Ledger::new();
    assert_eq!(l.advance(RowState::Taken), Err(LedgerError::NoSuchRow));
    assert_eq!(l.close(RowState::Dropped, T0), Err(LedgerError::NoSuchRow));
    assert_eq!(l.open(row_taken()), Err(LedgerError::BadTransition));
    l.open(row_intent()).unwrap();
    assert_eq!(l.open(row_intent()), Err(LedgerError::RowAlive));
    assert_eq!(
        l.advance(RowState::Merging),
        Err(LedgerError::BadTransition)
    );
    assert_eq!(l.advance(RowState::Failed), Err(LedgerError::BadTransition));
    assert_eq!(
        l.close(RowState::Taken, T0),
        Err(LedgerError::BadTransition)
    );
    assert_eq!(
        l.close(RowState::Merged, T0),
        Err(LedgerError::BadTransition)
    );

    l.advance(RowState::Taken).unwrap();
    l.live.as_mut().unwrap().snap_uuid = Some(SNAP.to_owned());
    l.validate().unwrap();
    l.advance(RowState::MergeIntent).unwrap();
    l.validate().unwrap();
    // The request failed and nothing waits to merge: back to taken.
    l.advance(RowState::Taken).unwrap();
    l.advance(RowState::MergeIntent).unwrap();
    l.advance(RowState::MergeRequested).unwrap();
    assert_eq!(l.validate(), Err(LedgerError::BadValue("merge")));
    l.live.as_mut().unwrap().merge = row_requested().merge;
    l.validate().unwrap();
    l.advance(RowState::Merging).unwrap();
    l.close(RowState::Merged, T0 + 900).unwrap();
    assert!(l.live.is_none());
    assert_eq!(l.done.len(), 1);
    assert_eq!(l.done[0].state, RowState::Merged);
    assert_eq!(l.done[0].ended_at, Some(T0 + 900));
    l.validate().unwrap();
    assert_eq!(parse_ledger(&l.to_bytes().unwrap()), Ok(l));
}

#[test]
fn finished_rows_are_kept_newest_first_up_to_sixteen() {
    let mut l = Ledger::new();
    for i in 0..20u64 {
        let mut row = row_intent();
        row.plan_id = format!("pp-plan-{i}");
        row.approval_id = format!("ap-{i}");
        row.taken_at = T0 + i;
        l.open(row).unwrap();
        l.advance(RowState::Taken).unwrap();
        l.live.as_mut().unwrap().snap_uuid = Some(SNAP.to_owned());
        l.close(RowState::Dropped, T0 + i).unwrap();
    }
    assert_eq!(l.done.len(), MAX_DONE_ROWS);
    assert_eq!(l.done[0].plan_id, "pp-plan-19");
    assert_eq!(l.done[15].plan_id, "pp-plan-4");
    l.validate().unwrap();
    assert!(l.to_bytes().unwrap().len() < MAX_LEDGER_BYTES / 4);
    // The approvals of the rows still kept are spent; the live row's too.
    assert!(l.approval_seen("ap-19") && l.approval_seen("ap-4"));
    assert!(!l.approval_seen("ap-3") && !l.approval_seen("ap-20") && !l.approval_seen(""));
    l.open(row_intent()).unwrap();
    assert!(l.approval_seen("ap-0001"));

    let mut l = parse_ledger(&l.to_bytes().unwrap()).unwrap();
    l.done.push(l.done[0].clone());
    assert_eq!(l.validate(), Err(LedgerError::BadValue("done")));
}

/// Taking failed and no snapshot was made: the approval is free again.
#[test]
fn an_unused_approval_does_not_count() {
    let mut l = Ledger::new();
    l.open(row_intent()).unwrap();
    assert!(l.approval_seen("ap-0001"));
    l.close(RowState::Failed, T0 + 5).unwrap();
    assert!(l.approval_seen("ap-0001"));
    l.done[0].approval_unused = true;
    l.validate().unwrap();
    assert!(!l.approval_seen("ap-0001"));
    // The flag fits no other row.
    for mut row in live_rows() {
        row.approval_unused = true;
        assert_eq!(
            row.validate(),
            Err(LedgerError::BadValue("approval_unused"))
        );
    }
}

#[test]
fn round_trip_and_bounds() {
    for row in live_rows() {
        let l = ledger_with(row);
        let bytes = l.to_bytes().unwrap();
        assert!(bytes.is_ascii() && bytes.ends_with(b"}\n"));
        assert_eq!(parse_ledger(&bytes), Ok(l));
    }
    let empty = Ledger::new();
    assert_eq!(parse_ledger(&empty.to_bytes().unwrap()), Ok(empty.clone()));
    assert_eq!(Ledger::default(), empty);

    let err = parse_ledger(&vec![b' '; MAX_LEDGER_BYTES + 1]).unwrap_err();
    assert_eq!(err, LedgerError::TooLarge);
    assert_eq!(err.code(), "ledger_invalid");
    let good = String::from_utf8(ledger_with(row_taken()).to_bytes().unwrap()).unwrap();
    for bad in [
        String::new(),
        "{}".to_owned(),
        "null".to_owned(),
        good.replace("\"done\"", "\"finished\""),
        good.replacen('{', "{\"note\":1,", 1),
        good.replace("\"taken\"", "\"Taken\""),
        good.replace("\"taken\"", "\"removed\""),
        good.replace("\"reboots\":0", "\"reboots\":-1"),
        good.replace("\"reboots\":0", "\"reboots\":0,\"reboots\":0"),
        good.replace("\"approval_unused\":false", "\"approval_unused\":0"),
        format!("{good}x"),
    ] {
        assert_eq!(
            parse_ledger(bad.as_bytes()),
            Err(LedgerError::Malformed),
            "{bad}"
        );
    }
    for (from, to, field) in [
        ("pezate-lvm-ledger/1", "pezate-lvm-ledger/2", "format"),
        ("\"taken\"", "\"merged\"", "live"),
        (PLAN, "plan-1", "plan_id"),
        (PLAN, "pp-../x", "plan_id"),
        ("ap-0001", "", "approval_id"),
        ("ap-0001", "a b", "approval_id"),
        ("pezate_snap_00c0ffee", "nightly", "snap_name"),
        (SNAP, "", "snap_uuid"),
        (SNAP, ROOT, "snap_uuid"),
        (BOOT_A, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "taken_boot_id"),
        (
            BOOT_A,
            "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
            "taken_boot_id",
        ),
        (MARK_BEFORE, "before", "mark_before"),
        (
            "ffeeddccbbaa99887766554433221100",
            MARK_BEFORE,
            "mark_after",
        ),
        ("\"cow_bytes\":4114612224", "\"cow_bytes\":0", "cow_bytes"),
        (
            "\"cow_bytes\":4114612224",
            "\"cow_bytes\":17179869185",
            "cow_bytes",
        ),
        (
            "\"window_secs\":1800",
            "\"window_secs\":7201",
            "baseline.window_secs",
        ),
        ("\"openssl\"", "\"Open SSL\"", "baseline.packages"),
        ("\"openssl\"", "\"-o\"", "baseline.packages"),
        (
            "\"last_percent\":1",
            "\"last_percent\":10001",
            "last_percent",
        ),
        ("\"reboots\":0", "\"reboots\":1", "reboots"),
        ("\"ended_at\":null", "\"ended_at\":1796860900", "ended_at"),
        ("\"attempts\":0", "\"attempts\":1", "finish"),
    ] {
        assert!(good.contains(from), "{from}");
        assert_eq!(
            parse_ledger(good.replace(from, to).as_bytes()),
            Err(LedgerError::BadValue(field)),
            "{to}"
        );
    }
}

#[test]
fn rows_fit_their_state() {
    // A merge request only on a row that got that far, and always there.
    let mut row = row_taken();
    row.merge = row_requested().merge;
    assert_eq!(row.validate(), Err(LedgerError::BadValue("merge")));
    let mut row = row_requested();
    row.merge = None;
    assert_eq!(row.validate(), Err(LedgerError::BadValue("merge")));
    // A person's request names its record; an automatic one has none.
    let mut row = row_requested();
    row.merge.as_mut().unwrap().rollback_id = None;
    assert_eq!(row.validate(), Err(LedgerError::BadValue("merge")));
    let mut row = row_requested();
    row.merge.as_mut().unwrap().basis = "Unit Failed".to_owned();
    assert_eq!(row.validate(), Err(LedgerError::BadValue("merge")));
    // An intent row has no snapshot UUID yet; a taken one must.
    let mut row = row_intent();
    row.snap_uuid = Some(SNAP.to_owned());
    assert_eq!(row.validate(), Err(LedgerError::BadValue("snap_uuid")));
    let mut row = row_taken();
    row.snap_uuid = None;
    assert_eq!(row.validate(), Err(LedgerError::BadValue("snap_uuid")));
    // Finishing runs only once merging.
    let mut row = row_requested();
    row.finish.attempts = 1;
    row.finish.last = Some(FinishNote {
        at: T0,
        result: FinishResult::Begun,
    });
    assert_eq!(row.validate(), Err(LedgerError::BadValue("finish")));
    row.state = RowState::Merging;
    assert_eq!(row.validate(), Ok(()));
    row.finish.attempts = MAX_FINISH_ATTEMPTS + 1;
    assert_eq!(row.validate(), Err(LedgerError::BadValue("finish")));
    // Bounds of the baseline.
    let mut row = row_taken();
    row.baseline.units = (0..=MAX_UNITS)
        .map(|i| UnitBaseline {
            name: format!("u{i}.service"),
            active: true,
        })
        .collect();
    assert_eq!(row.validate(), Err(LedgerError::BadValue("baseline.units")));
    row.baseline.units.pop();
    assert_eq!(row.validate(), Ok(()));
    row.baseline.units[0].name = "a b.service".to_owned();
    assert_eq!(row.validate(), Err(LedgerError::BadValue("baseline.units")));
    let mut row = row_taken();
    row.baseline.packages = (0..=MAX_PACKAGES).map(|i| format!("pkg{i}")).collect();
    assert_eq!(
        row.validate(),
        Err(LedgerError::BadValue("baseline.packages"))
    );
    // A live row among the finished ones.
    let mut l = Ledger::new();
    l.done.push(row_taken());
    assert_eq!(l.validate(), Err(LedgerError::BadValue("done")));
}

#[test]
fn ids_and_marks() {
    assert!(is_boot_id(BOOT_A) && is_mark(MARK_BEFORE));
    for bad in [
        "",
        "abc",
        &BOOT_A[1..],
        &format!("{BOOT_A}a"),
        &BOOT_A.to_uppercase(),
    ] {
        assert!(!is_boot_id(bad) && !is_mark(bad), "{bad}");
    }
    assert!(!is_boot_id("gggggggggggggggggggggggggggggggg"));
    for ok in ["a", "ap-0001", "sha256:abcd", "A.b_c:d-e", &"a".repeat(128)] {
        assert!(is_record_id(ok), "{ok}");
    }
    for bad in ["", "a b", "a/b", "a\n", &"a".repeat(129), "caf\u{e9}"] {
        assert!(!is_record_id(bad), "{bad:?}");
    }
}

/// What a new take meets in the ledger, for every live state and with
/// the block and hold marks.
#[test]
fn take_gate() {
    assert_eq!(Ledger::new().take_gate(), Ok(TakeGate::Clear));
    let want = [
        Ok(TakeGate::SettleOrphan),
        Ok(TakeGate::ReplaceOld),
        Err(TakeRefusal::SnapshotBusy),
        Err(TakeRefusal::SnapshotBusy),
        Err(TakeRefusal::MergeRunning),
    ];
    // Only a running merge passes by itself; it is not a block.
    for refusal in [
        TakeRefusal::Blocked,
        TakeRefusal::AttentionHeld,
        TakeRefusal::SnapshotBusy,
        TakeRefusal::RootNotFound,
    ] {
        assert!(!refusal.retryable());
        assert_ne!(refusal.code(), "lvm_merge_in_progress");
    }
    assert!(TakeRefusal::MergeRunning.retryable());
    assert_eq!(TakeRefusal::MergeRunning.code(), "lvm_merge_in_progress");
    assert_eq!(TakeRefusal::MergeRunning.detail(), None);
    assert_eq!(TakeRefusal::RootNotFound.code(), "lvm_anchor_mismatch");
    assert!(!crate::codes::BLOCK_REASONS.contains(&"lvm_merge_in_progress"));
    // The merge ended by itself: the row closes with no run counted
    // and the next take is clear.
    let mut l = ledger_with(row_merging());
    assert_eq!(l.take_gate(), Err(TakeRefusal::MergeRunning));
    l.close(RowState::Merged, T0 + 960).unwrap();
    l.validate().unwrap();
    assert_eq!(l.done[0].finish, Finish::default());
    assert_eq!(l.blocked, None);
    assert_eq!(l.take_gate(), Ok(TakeGate::Clear));
    for (row, want) in live_rows().into_iter().zip(want) {
        let state = row.state;
        let mut l = ledger_with(row);
        assert_eq!(l.take_gate(), want, "{state:?}");
        // A block refuses whatever the row is.
        l.block(crate::codes::LVM_MERGE_FAILED, PLAN, T0).unwrap();
        assert_eq!(l.take_gate(), Err(TakeRefusal::Blocked), "{state:?}");
    }
    // Finished rows do not stand in the way; a block alone does.
    let mut l = ledger_with(row_taken());
    l.close(RowState::Dropped, T0).unwrap();
    assert_eq!(l.take_gate(), Ok(TakeGate::Clear));
    l.block(crate::codes::LVM_MERGE_INVALIDATED, PLAN, T0)
        .unwrap();
    assert_eq!(l.take_gate(), Err(TakeRefusal::Blocked));

    assert_eq!(TakeRefusal::Blocked.code(), "lvm_blocked_needs_root");
    assert_eq!(TakeRefusal::Blocked.detail(), None);
    assert_eq!(TakeRefusal::AttentionHeld.code(), "lvm_blocked_needs_root");
    assert_eq!(
        TakeRefusal::AttentionHeld.detail(),
        Some("lvm_attention_held")
    );
    assert_eq!(TakeRefusal::SnapshotBusy.code(), "lvm_snapshot_busy");
    assert_eq!(TakeRefusal::SnapshotBusy.detail(), None);
}

#[test]
fn merge_gate() {
    let l = ledger_with(row_taken());
    assert_eq!(
        l.merge_gate(PLAN, Requester::Human, T0 + 60)
            .unwrap()
            .plan_id,
        PLAN
    );
    assert_eq!(
        l.merge_gate(PLAN, Requester::Human, T0 + HARD_LIMIT_SECS)
            .unwrap()
            .plan_id,
        PLAN
    );
    assert_eq!(
        l.merge_gate(PLAN, Requester::Human, T0 + HARD_LIMIT_SECS + 1),
        Err(MergeRefusal::Expired)
    );
    assert_eq!(
        l.merge_gate("pp-other", Requester::Human, T0),
        Err(MergeRefusal::NotLatest)
    );
    assert_eq!(
        Ledger::new().merge_gate(PLAN, Requester::Human, T0),
        Err(MergeRefusal::NotLatest)
    );
    let want = [
        Err(MergeRefusal::NotTaken),
        Ok(()),
        Err(MergeRefusal::AlreadyRequested),
        Err(MergeRefusal::AlreadyRequested),
        Err(MergeRefusal::AlreadyRequested),
    ];
    for (row, want) in live_rows().into_iter().zip(want) {
        let mut l = ledger_with(row);
        assert_eq!(
            l.merge_gate(PLAN, Requester::Human, T0 + 700).map(|_| ()),
            want
        );
        l.block(crate::codes::LVM_MERGE_FAILED, PLAN, T0).unwrap();
        assert_eq!(
            l.merge_gate(PLAN, Requester::Human, T0 + 700),
            Err(MergeRefusal::Blocked)
        );
    }
    // A finished row is not the newest any more.
    let mut l = ledger_with(row_taken());
    l.close(RowState::Dropped, T0).unwrap();
    assert_eq!(
        l.merge_gate(PLAN, Requester::Human, T0),
        Err(MergeRefusal::NotLatest)
    );
    // A hold keeps the snapshot; it does not stop a person's rollback.
    let mut l = ledger_with(row_taken());
    l.hold(PLAN, HoldBy::Helper, T0 + 10).unwrap();
    assert!(l.merge_gate(PLAN, Requester::Human, T0 + 60).is_ok());
    l.advance(RowState::MergeIntent).unwrap();
    l.validate().unwrap();

    assert_eq!(
        MergeRefusal::AutoNotEnabled.code(),
        "lvm_auto_rollback_not_enabled"
    );
    assert_eq!(MergeRefusal::Blocked.code(), "lvm_blocked_needs_root");
    assert_eq!(MergeRefusal::NotLatest.code(), "not_latest");
    assert_eq!(MergeRefusal::NotTaken.code(), "not_latest");
    assert_eq!(MergeRefusal::AlreadyRequested.code(), "already_rolled_back");
    assert_eq!(MergeRefusal::Expired.code(), "expired");
}

#[test]
fn the_block_is_set_once_and_lifted_only_by_resolve() {
    let mut l = ledger_with(row_merging());
    assert_eq!(
        l.block("because", PLAN, T0),
        Err(LedgerError::BadValue("blocked"))
    );
    assert_eq!(
        l.block(crate::codes::LVM_MERGE_FAILED, "plan", T0),
        Err(LedgerError::BadValue("blocked"))
    );
    for reason in crate::codes::BLOCK_REASONS {
        let mut l = Ledger::new();
        assert_eq!(l.block(reason, PLAN, T0), Ok(true));
        l.validate().unwrap();
        assert_eq!(parse_ledger(&l.to_bytes().unwrap()), Ok(l));
    }
    assert_eq!(
        l.block(crate::codes::LVM_MERGE_INVALIDATED, PLAN, T0),
        Ok(true)
    );
    // A second block does not replace the first.
    assert_eq!(
        l.block(crate::codes::LVM_MERGE_FAILED, PLAN, T0 + 9),
        Ok(false)
    );
    let b = l.blocked.clone().unwrap();
    assert_eq!((b.reason.as_str(), b.at), ("lvm_merge_invalidated", T0));
    // Closing the row does not lift it.
    l.close(RowState::Failed, T0 + 10).unwrap();
    assert!(l.blocked.is_some());
    let r = l.resolve();
    assert_eq!(r.block, Some(b));
    assert_eq!(r.hold, None);
    assert!(l.blocked.is_none());
    assert_eq!(
        l.resolve(),
        Resolved {
            block: None,
            hold: None,
            landing_check_first: false
        }
    );

    let mut bad = Ledger::new();
    bad.blocked = Some(Block {
        reason: "because".to_owned(),
        plan_id: PLAN.to_owned(),
        at: T0,
    });
    assert_eq!(bad.validate(), Err(LedgerError::BadValue("blocked")));
}

/// The hold: set only on the newest row, in the state taken, for its
/// own plan; set once; lifted only by resolve.
#[test]
fn the_hold_mark() {
    assert_eq!(
        Ledger::new().hold(PLAN, HoldBy::KeepRequest, T0),
        Err(HoldRefusal::NoLiveRow)
    );
    let want = [
        Err(HoldRefusal::NotTaken),
        Ok(true),
        Err(HoldRefusal::NotTaken),
        Err(HoldRefusal::NotTaken),
        Err(HoldRefusal::NotTaken),
    ];
    for (row, want) in live_rows().into_iter().zip(want) {
        let mut l = ledger_with(row);
        assert_eq!(
            l.hold("pp-other", HoldBy::KeepRequest, T0),
            Err(HoldRefusal::OtherPlan)
        );
        assert_eq!(l.hold(PLAN, HoldBy::KeepRequest, T0 + 5), want);
        l.validate().unwrap();
    }
    // A finished row is never held.
    let mut l = ledger_with(row_taken());
    l.close(RowState::Dropped, T0).unwrap();
    assert_eq!(
        l.hold(PLAN, HoldBy::Helper, T0),
        Err(HoldRefusal::NoLiveRow)
    );

    let mut l = ledger_with(row_taken());
    assert_eq!(l.hold(PLAN, HoldBy::Helper, T0 + 100), Ok(true));
    // Asking again, by either way, changes nothing: no later time.
    for i in 0..50 {
        assert_eq!(l.hold(PLAN, HoldBy::KeepRequest, T0 + 200 + i), Ok(false));
    }
    let h = l.live.as_ref().unwrap().hold.clone().unwrap();
    assert_eq!(
        (h.at, h.by, h.last_notice),
        (T0 + 100, HoldBy::Helper, None)
    );
    assert_eq!(l.take_gate(), Err(TakeRefusal::AttentionHeld));
    l.note_notice(T0 + 300);
    assert_eq!(
        l.live.as_ref().unwrap().hold.as_ref().unwrap().last_notice,
        Some(T0 + 300)
    );
    assert_eq!(parse_ledger(&l.to_bytes().unwrap()), Ok(l.clone()));
    // With a block as well, the block is named first.
    l.block(crate::codes::LVM_MERGE_FAILED, PLAN, T0).unwrap();
    assert_eq!(l.take_gate(), Err(TakeRefusal::Blocked));
    let r = l.resolve();
    assert!(r.block.is_some());
    assert_eq!(r.hold.unwrap().at, T0 + 100);
    assert_eq!(l.live.as_ref().unwrap().state, RowState::Taken);
    assert_eq!(l.take_gate(), Ok(TakeGate::ReplaceOld));
    // A hold set before the row was opened is moved to its start.
    let mut l = ledger_with(row_taken());
    l.hold(PLAN, HoldBy::KeepRequest, T0 - 50).unwrap();
    assert_eq!(l.live.as_ref().unwrap().hold.as_ref().unwrap().at, T0);
    l.note_notice(T0 - 50);
    l.validate().unwrap();
    // No notice without a hold.
    let mut l = ledger_with(row_taken());
    l.note_notice(T0);
    assert_eq!(l.live.as_ref().unwrap().hold, None);
}

#[test]
fn keep_time_is_clamped() {
    assert_eq!(keep_secs(None), 86_400);
    assert_eq!(keep_secs(Some(0)), 3600);
    assert_eq!(keep_secs(Some(3599)), 3600);
    assert_eq!(keep_secs(Some(7200)), 7200);
    assert_eq!(keep_secs(Some(7 * 86_400)), 7 * 86_400);
    assert_eq!(keep_secs(Some(u64::MAX)), 7 * 86_400);
}

/// The retention table, row by row.
#[test]
fn retention() {
    let keep = keep_secs(None);
    let row = row_taken();
    // Within the keep time: kept.
    assert_eq!(row.sweep_now(T0, keep, VALID), Sweep::Keep);
    assert_eq!(row.sweep_now(T0 + keep - 1, keep, VALID), Sweep::Keep);
    // Past the keep time, no hold: removed.
    assert_eq!(
        row.sweep_now(T0 + keep, keep, VALID),
        Sweep::Drop(DropReason::Expired)
    );
    assert_eq!(
        row.sweep_now(u64::MAX, keep, VALID),
        Sweep::Drop(DropReason::Expired)
    );
    // Other keep times, and one out of range is clamped.
    assert_eq!(
        row.sweep_now(T0 + 3600, 3600, VALID),
        Sweep::Drop(DropReason::Expired)
    );
    assert_eq!(row.sweep_now(T0 + 3599, 0, VALID), Sweep::Keep);
    assert_eq!(
        row.sweep_now(T0 + 3600, 0, VALID),
        Sweep::Drop(DropReason::Expired)
    );
    assert_eq!(
        row.sweep_now(T0 + 7 * DAY_SECS - 1, u64::MAX, VALID),
        Sweep::Keep
    );
    assert_eq!(
        row.sweep_now(T0 + 7 * DAY_SECS, u64::MAX, VALID),
        Sweep::Drop(DropReason::Expired)
    );
    // Invalid: removed at any age, held or not. Gone: the row is
    // closed and there is nothing to remove.
    assert_eq!(
        row.sweep_now(T0, keep, SnapshotSeen::Invalid),
        Sweep::Drop(DropReason::Invalid)
    );
    assert_eq!(
        row.sweep_now(T0, keep, SnapshotSeen::Gone),
        Sweep::Drop(DropReason::Gone)
    );
    assert!(DropReason::Invalid.removes_snapshot());
    assert!(DropReason::Expired.removes_snapshot());
    assert!(DropReason::AttentionExpired.removes_snapshot());
    assert!(!DropReason::Gone.removes_snapshot());
    // The tools cannot tell: kept at every age, never dropped.
    for now in [
        0,
        T0,
        T0 + keep,
        T0 + 7 * DAY_SECS,
        T0 + 30 * DAY_SECS,
        u64::MAX,
    ] {
        assert_eq!(row.sweep_now(now, keep, SnapshotSeen::Unknown), Sweep::Keep);
    }

    // Held: not removed by the keep time; a notice once a day.
    let mut l = ledger_with(row_taken());
    l.hold(PLAN, HoldBy::Helper, T0 + 600).unwrap();
    let held = |l: &Ledger, now| l.live.as_ref().unwrap().sweep_now(now, keep, VALID);
    assert_eq!(held(&l, T0 + 700), Sweep::KeepHeld { notice_due: true });
    l.note_notice(T0 + 700);
    assert_eq!(held(&l, T0 + 701), Sweep::KeepHeld { notice_due: false });
    assert_eq!(
        held(&l, T0 + keep + 5),
        Sweep::KeepHeld { notice_due: false }
    );
    assert_eq!(
        held(&l, T0 + 700 + DAY_SECS - 1),
        Sweep::KeepHeld { notice_due: false }
    );
    assert_eq!(
        held(&l, T0 + 700 + DAY_SECS),
        Sweep::KeepHeld { notice_due: true }
    );
    assert_eq!(
        held(&l, T0 + 6 * DAY_SECS),
        Sweep::KeepHeld { notice_due: true }
    );
    // The hard limit counts from the take, not from the hold.
    assert_eq!(
        held(&l, T0 + 7 * DAY_SECS - 1),
        Sweep::KeepHeld { notice_due: true }
    );
    assert_eq!(
        held(&l, T0 + 7 * DAY_SECS),
        Sweep::Drop(DropReason::AttentionExpired)
    );
    assert_eq!(
        l.live
            .as_ref()
            .unwrap()
            .sweep_now(T0 + 700, keep, SnapshotSeen::Invalid),
        Sweep::Drop(DropReason::Invalid)
    );
    assert_eq!(
        l.live
            .as_ref()
            .unwrap()
            .sweep_now(T0 + 700, keep, SnapshotSeen::Gone),
        Sweep::Drop(DropReason::Gone)
    );
    // Held and the tools cannot tell: kept past the hard limit too,
    // and the daily notice goes on.
    for now in [T0 + 701, T0 + keep + 5, T0 + 7 * DAY_SECS, u64::MAX] {
        assert_eq!(
            l.live
                .as_ref()
                .unwrap()
                .sweep_now(now, keep, SnapshotSeen::Unknown),
            Sweep::KeepHeld {
                notice_due: now >= T0 + 700 + DAY_SECS
            }
        );
    }
    // Resolved after the keep time: the ordinary rule removes it.
    l.resolve();
    assert_eq!(held(&l, T0 + keep + 5), Sweep::Drop(DropReason::Expired));

    // Rows in other states are never removed by this rule.
    for row in live_rows() {
        if row.state != RowState::Taken {
            for snapshot in SEEN {
                assert_eq!(
                    row.sweep_now(u64::MAX, keep, snapshot),
                    Sweep::NotTaken,
                    "{:?}",
                    row.state
                );
            }
        }
    }

    for (reason, end, detail) in [
        (
            DropReason::Expired,
            RowState::Dropped,
            "lvm_snapshot_expired",
        ),
        (DropReason::Invalid, RowState::Lost, "lvm_snapshot_invalid"),
        (DropReason::Gone, RowState::Lost, "lvm_snapshot_invalid"),
        (
            DropReason::AttentionExpired,
            RowState::Dropped,
            "lvm_attention_expired",
        ),
    ] {
        assert_eq!(reason.end_state(), end);
        assert_eq!(reason.detail(), detail);
        // The end state is one a taken row can reach.
        let mut l = ledger_with(row_taken());
        l.close(end, T0 + 1).unwrap();
        l.validate().unwrap();
    }
}

/// Three finishing runs that do not end the merge block the ledger and
/// leave the row merging.
#[test]
fn finishing_runs_are_counted() {
    for row in live_rows() {
        if row.state != RowState::Merging {
            let mut l = ledger_with(row);
            assert_eq!(l.begin_finish(T0), Err(LedgerError::NoSuchRow));
            assert_eq!(
                l.end_finish(T0, FinishResult::Done),
                Err(LedgerError::NoSuchRow)
            );
            assert_eq!(l.block_if_finish_used_up(T0), Ok(false));
        }
    }
    let mut l = ledger_with(row_merging());
    // An end without a begin is refused.
    assert_eq!(
        l.end_finish(T0, FinishResult::Done),
        Err(LedgerError::BadTransition)
    );
    let results = [
        FinishResult::CommandFailed,
        FinishResult::TimedOut,
        FinishResult::StillMerging,
    ];
    for (i, result) in results.into_iter().enumerate() {
        let now = T0 + 1000 + 300 * i as u64;
        assert_eq!(l.begin_finish(now), Ok(i as u32 + 1));
        l.validate().unwrap();
        assert_eq!(
            l.end_finish(now + 1, FinishResult::Begun),
            Err(LedgerError::BadTransition)
        );
        let next = l.end_finish(now + 1, result).unwrap();
        assert_eq!(
            next,
            if i < 2 {
                FinishNext::Retry
            } else {
                FinishNext::Blocked
            }
        );
        // The same run cannot be ended twice.
        assert_eq!(
            l.end_finish(now + 2, result),
            Err(LedgerError::BadTransition)
        );
        assert_eq!(l.block_if_finish_used_up(now), Ok(false));
    }
    let row = l.live.as_ref().unwrap();
    assert_eq!(row.state, RowState::Merging);
    assert_eq!(row.finish.attempts, 3);
    let b = l.blocked.clone().unwrap();
    assert_eq!(b.reason, "lvm_merge_finish_failed");
    assert_eq!(b.plan_id, PLAN);
    assert_eq!(l.begin_finish(T0 + 5000), Err(LedgerError::NoSuchRow));
    assert_eq!(parse_ledger(&l.to_bytes().unwrap()), Ok(l.clone()));
    // Root finished it by hand and resolved: no further runs, and the
    // row closes through the landing check.
    l.resolve();
    assert_eq!(l.begin_finish(T0 + 5000), Err(LedgerError::NoSuchRow));
    l.close(RowState::Merged, T0 + 6000).unwrap();
    l.validate().unwrap();
}

#[test]
fn a_finishing_run_that_ends_the_merge_closes_the_row() {
    let mut l = ledger_with(row_merging());
    assert_eq!(l.begin_finish(T0 + 1000), Ok(1));
    assert_eq!(
        l.end_finish(T0 + 1001, FinishResult::CommandFailed),
        Ok(FinishNext::Retry)
    );
    assert_eq!(l.begin_finish(T0 + 1300), Ok(2));
    assert_eq!(
        l.end_finish(T0 + 1301, FinishResult::Done),
        Ok(FinishNext::Merged)
    );
    assert!(l.live.is_none() && l.blocked.is_none());
    assert_eq!(l.done[0].state, RowState::Merged);
    assert_eq!(l.done[0].finish.attempts, 2);
    assert_eq!(
        l.done[0].finish.last,
        Some(FinishNote {
            at: T0 + 1301,
            result: FinishResult::Done
        })
    );
    l.validate().unwrap();
    // Done on the last run is done, not a block.
    let mut l = ledger_with(row_merging());
    for _ in 0..2 {
        l.begin_finish(T0 + 1000).unwrap();
        l.end_finish(T0 + 1001, FinishResult::StillMerging).unwrap();
    }
    l.begin_finish(T0 + 1000).unwrap();
    assert_eq!(
        l.end_finish(T0 + 1001, FinishResult::Done),
        Ok(FinishNext::Merged)
    );
    assert!(l.blocked.is_none());
}

#[test]
fn an_invalidated_snapshot_goes_to_the_failed_merge_line() {
    let mut l = ledger_with(row_merging());
    l.begin_finish(T0 + 1000).unwrap();
    assert_eq!(
        l.end_finish(T0 + 1001, FinishResult::Invalidated),
        Ok(FinishNext::MergeFailed)
    );
    assert!(l.blocked.is_none());
    assert_eq!(l.live.as_ref().unwrap().state, RowState::Merging);
}

/// The helper died between a run and its record, three times.
#[test]
fn runs_used_up_without_a_record_still_block() {
    let mut l = ledger_with(row_merging());
    for i in 1..=3 {
        assert_eq!(l.begin_finish(T0 + 1000), Ok(i));
    }
    assert_eq!(l.begin_finish(T0 + 1000), Err(LedgerError::NoSuchRow));
    assert!(l.blocked.is_none());
    assert_eq!(l.block_if_finish_used_up(T0 + 2000), Ok(true));
    assert_eq!(
        l.blocked.as_ref().unwrap().reason,
        "lvm_merge_finish_failed"
    );
    assert_eq!(l.block_if_finish_used_up(T0 + 2001), Ok(false));
    l.validate().unwrap();
}

/// No restore without a person's signature: the gate refuses the
/// request whatever the ledger holds, and a row that records such a
/// request is not a valid row, in memory or in the file.
#[test]
fn no_merge_without_a_persons_signature() {
    let mut ledgers = vec![Ledger::new()];
    ledgers.extend(live_rows().into_iter().map(ledger_with));
    for mut l in ledgers {
        for plan in [PLAN, "pp-other"] {
            for now in [0, T0, T0 + 60, T0 + HARD_LIMIT_SECS + 1] {
                assert_eq!(
                    l.merge_gate(plan, Requester::Auto, now),
                    Err(MergeRefusal::AutoNotEnabled)
                );
            }
        }
        l.block(crate::codes::LVM_MERGE_FAILED, PLAN, T0).unwrap();
        assert_eq!(
            l.merge_gate(PLAN, Requester::Auto, T0 + 60),
            Err(MergeRefusal::AutoNotEnabled)
        );
    }
    // Stored rows: with and without a record id, in every state that
    // can carry a merge request.
    for state in [
        RowState::MergeRequested,
        RowState::Merging,
        RowState::Merged,
        RowState::Failed,
    ] {
        for rollback_id in [None, Some("rb-1".to_owned())] {
            let mut row = row_requested();
            row.state = state;
            if !state.is_live() {
                row.ended_at = Some(T0 + 900);
            }
            assert_eq!(row.validate(), Ok(()));
            let merge = row.merge.as_mut().unwrap();
            merge.by = Requester::Auto;
            merge.rollback_id = rollback_id;
            assert_eq!(row.validate(), Err(LedgerError::BadValue("merge")));
        }
    }
    // The file.
    let good = String::from_utf8(ledger_with(row_requested()).to_bytes().unwrap()).unwrap();
    assert!(parse_ledger(good.as_bytes()).is_ok());
    assert!(good.contains("\"by\":\"human\""));
    let auto = good.replace("\"by\":\"human\"", "\"by\":\"auto\"");
    assert_eq!(
        parse_ledger(auto.as_bytes()),
        Err(LedgerError::BadValue("merge"))
    );
    let mut l = ledger_with(row_requested());
    let merge = l.live.as_mut().unwrap().merge.as_mut().unwrap();
    merge.by = Requester::Auto;
    merge.rollback_id = None;
    assert_eq!(l.to_bytes(), Err(LedgerError::BadValue("merge")));
}

/// A snapshot is taken only on an approval a person signed.
#[test]
fn take_only_on_a_persons_approval() {
    assert_eq!(take_allowed(ApprovalKind::Human), Ok(()));
    assert_eq!(
        take_allowed(ApprovalKind::Policy),
        Err(ApprovalRefusal::PolicyNotSupported)
    );
    assert_eq!(
        ApprovalRefusal::PolicyNotSupported.code(),
        "policy_approval_not_supported"
    );
}

/// Losing the snapshot of a held row is not a way around the hold: the
/// row ends, the block takes the hold's place, and only root lifts it.
#[test]
fn a_held_row_that_loses_its_snapshot_leaves_a_block() {
    let keep = keep_secs(None);
    for (seen, reason) in [
        (SnapshotSeen::Invalid, DropReason::Invalid),
        (SnapshotSeen::Gone, DropReason::Gone),
    ] {
        let mut l = ledger_with(row_taken());
        l.hold(PLAN, HoldBy::KeepRequest, T0 + 60).unwrap();
        assert_eq!(l.take_gate(), Err(TakeRefusal::AttentionHeld));
        assert_eq!(
            l.live.as_ref().unwrap().sweep_now(T0 + 120, keep, seen),
            Sweep::Drop(reason)
        );
        l.close(reason.end_state(), T0 + 120).unwrap();
        l.validate().unwrap();
        assert_eq!(l.live, None);
        let block = l.blocked.clone().unwrap();
        assert_eq!(block.reason, "lvm_held_snapshot_lost");
        assert_eq!(block.plan_id, PLAN);
        assert_eq!(block.at, T0 + 120);
        // No new snapshot, through the file and back, until root looks.
        assert_eq!(l.take_gate(), Err(TakeRefusal::Blocked));
        let mut l = parse_ledger(&l.to_bytes().unwrap()).unwrap();
        assert_eq!(l.take_gate(), Err(TakeRefusal::Blocked));
        assert_eq!(l.resolve().block, Some(block));
        assert_eq!(l.take_gate(), Ok(TakeGate::Clear));
    }
    // A block already set is kept as it is.
    let mut l = ledger_with(row_taken());
    l.hold(PLAN, HoldBy::Helper, T0 + 60).unwrap();
    l.block(crate::codes::LVM_MERGE_FAILED, PLAN, T0 + 70)
        .unwrap();
    l.close(RowState::Lost, T0 + 120).unwrap();
    let block = l.blocked.as_ref().unwrap();
    assert_eq!(
        (block.reason.as_str(), block.at),
        ("lvm_merge_failed", T0 + 70)
    );
    // Not held: the row ends and the way is clear.
    let mut l = ledger_with(row_taken());
    l.close(RowState::Lost, T0 + 120).unwrap();
    assert_eq!(l.blocked, None);
    assert_eq!(l.take_gate(), Ok(TakeGate::Clear));
    // Held and dropped at the hard limit: the hold ends with the row.
    let mut l = ledger_with(row_taken());
    l.hold(PLAN, HoldBy::Helper, T0 + 60).unwrap();
    assert_eq!(
        l.live
            .as_ref()
            .unwrap()
            .sweep_now(T0 + HARD_LIMIT_SECS, keep, SnapshotSeen::Valid),
        Sweep::Drop(DropReason::AttentionExpired)
    );
    l.close(
        DropReason::AttentionExpired.end_state(),
        T0 + HARD_LIMIT_SECS,
    )
    .unwrap();
    assert_eq!(l.blocked, None);
    assert_eq!(l.take_gate(), Ok(TakeGate::Clear));
    assert!(crate::codes::BLOCK_REASONS.contains(&"lvm_held_snapshot_lost"));
}

/// The file is read only in the form it is written in: objects, with
/// every key there.
#[test]
fn arrays_and_missing_keys_are_refused() {
    let mut l = ledger_with(row_merging());
    let row = l.live.as_mut().unwrap();
    row.hold = Some(Hold {
        at: T0 + 60,
        by: HoldBy::Helper,
        last_notice: None,
    });
    row.finish = Finish {
        attempts: 1,
        last: Some(FinishNote {
            at: T0 + 900,
            result: FinishResult::StillMerging,
        }),
    };
    let good = String::from_utf8(l.to_bytes().unwrap()).unwrap();
    assert_eq!(parse_ledger(good.as_bytes()), Ok(l));
    // Each key whose value may be null, taken out with its value.
    let mut cut = Vec::new();
    for key in [
        "\"blocked\":null,",
        "\"last_notice\":null",
        "\"ended_at\":null",
    ] {
        assert!(good.contains(key), "{key}");
        cut.push(good.replace(key, "").replace(",}", "}"));
    }
    let empty = String::from_utf8(Ledger::new().to_bytes().unwrap()).unwrap();
    cut.push(empty.replace("\"blocked\":null,", ""));
    cut.push(empty.replace("\"live\":null,", ""));
    let taken = String::from_utf8(ledger_with(row_taken()).to_bytes().unwrap()).unwrap();
    for key in [
        "\"merge\":null,",
        "\"hold\":null,",
        "\"last\":null",
        "\"ended_at\":null",
    ] {
        assert!(taken.contains(key), "{key}");
        cut.push(taken.replace(key, "").replace(",}", "}"));
    }
    let mut intent = row_intent();
    intent.boot_hash = None;
    let intent = String::from_utf8(ledger_with(intent).to_bytes().unwrap()).unwrap();
    for key in [
        "\"snap_uuid\":null,",
        "\"boot_hash\":null,",
        "\"last_percent\":null,",
    ] {
        assert!(intent.contains(key), "{key}");
        cut.push(intent.replace(key, ""));
    }
    let mut auto = row_requested();
    auto.merge.as_mut().unwrap().rollback_id = None;
    let auto = serde_json::to_string(&ledger_with(auto)).unwrap();
    assert!(auto.contains(",\"rollback_id\":null,\"last_notice\":null"));
    cut.push(auto.replace(",\"rollback_id\":null,\"last_notice\":null", ""));
    for bad in cut {
        assert_eq!(
            parse_ledger(bad.as_bytes()),
            Err(LedgerError::Malformed),
            "{bad}"
        );
    }
    // Structures as arrays in field order.
    let finish = "\"finish\":{\"attempts\":0,\"last\":null}";
    let baseline_units = "{\"name\":\"nginx.service\",\"active\":true}";
    let mut with_unit = row_taken();
    with_unit.baseline.units.push(UnitBaseline {
        name: "nginx.service".to_owned(),
        active: true,
    });
    let with_unit = String::from_utf8(ledger_with(with_unit).to_bytes().unwrap()).unwrap();
    assert!(taken.contains(finish) && with_unit.contains(baseline_units));
    for bad in [
        format!("[\"{LEDGER_FORMAT}\",null,null,[]]"),
        taken.replace(finish, "\"finish\":[0,null]"),
        with_unit.replace(baseline_units, "[\"nginx.service\",true]"),
    ] {
        assert_eq!(
            parse_ledger(bad.as_bytes()),
            Err(LedgerError::Malformed),
            "{bad}"
        );
    }
}

/// A new row starts as an intent with nothing set, and opens.
#[test]
fn a_new_row_is_an_intent() {
    let taken = row_taken();
    let row = Row::intent(NewRow {
        plan_id: taken.plan_id.clone(),
        approval_id: taken.approval_id.clone(),
        plan_hash: taken.plan_hash.clone(),
        snap_name: taken.snap_name.clone(),
        origin_uuid: taken.origin_uuid.clone(),
        vg_uuid: taken.vg_uuid.clone(),
        cow_bytes: taken.cow_bytes,
        taken_at: taken.taken_at,
        taken_boot_id: taken.taken_boot_id.clone(),
        mark_before: taken.mark_before.clone(),
        mark_after: taken.mark_after.clone(),
        boot_hash: taken.boot_hash.clone(),
        baseline: taken.baseline.clone(),
        swap_bytes: taken.swap_bytes,
    });
    assert_eq!(row, row_intent());
    assert_eq!(row.hold(), None);
    assert_eq!(row.validate(), Ok(()));
    let mut l = Ledger::new();
    assert_eq!(l.blocked(), None);
    l.open(row).unwrap();
    l.advance(RowState::Taken).unwrap();
    l.hold(PLAN, HoldBy::Helper, T0 + 5).unwrap();
    l.block(crate::codes::LVM_MERGE_FAILED, PLAN, T0 + 6)
        .unwrap();
    assert_eq!(l.live.as_ref().unwrap().hold().map(|h| h.at), Some(T0 + 5));
    assert_eq!(l.blocked().map(|b| b.at), Some(T0 + 6));
}

/// A clock that stands before the take or the last look, or leapt
/// ahead since the last look, removes nothing by age.
#[test]
fn a_suspect_clock_drops_nothing() {
    let keep = keep_secs(None);
    let mut l = ledger_with(row_taken());
    let sweep = |l: &Ledger, now| l.live.as_ref().unwrap().sweep(now, keep, VALID);
    assert_eq!(l.live.as_ref().unwrap().seen_at, T0);
    // Before the take.
    for now in [0, T0 - 5000, T0 - 1] {
        assert!(l.live.as_ref().unwrap().clock_suspect(now));
        assert_eq!(sweep(&l, now), Sweep::ClockSuspect);
    }
    // Rounds an hour apart: the ordinary rule.
    for hour in 0..24 {
        let now = T0 + hour * 3600;
        assert_eq!(sweep(&l, now), Sweep::Keep, "{hour}");
        l.note_seen(now);
    }
    assert_eq!(sweep(&l, T0 + keep), Sweep::Drop(DropReason::Expired));
    // The clock leaps a year ahead between two rounds: kept, with a
    // notice. The look is recorded all the same.
    let leap = T0 + 23 * 3600 + 365 * DAY_SECS;
    assert_eq!(sweep(&l, leap), Sweep::ClockSuspect);
    assert_eq!(sweep(&l, u64::MAX), Sweep::ClockSuspect);
    l.note_seen(leap);
    // Set right again: now it stands before the last look, kept once
    // more; the round after goes by age.
    let right = T0 + 23 * 3600 + 600;
    assert_eq!(sweep(&l, right), Sweep::ClockSuspect);
    l.note_seen(right);
    assert_eq!(sweep(&l, right + 600), Sweep::Keep);
    l.note_seen(right + 600);
    assert_eq!(sweep(&l, T0 + keep + 5), Sweep::Drop(DropReason::Expired));
    // The edge: exactly a day since the last look is trusted.
    let mut l = ledger_with(row_taken());
    assert_eq!(
        sweep(&l, T0 + MAX_LOOK_GAP_SECS),
        Sweep::Drop(DropReason::Expired)
    );
    assert_eq!(sweep(&l, T0 + MAX_LOOK_GAP_SECS + 1), Sweep::ClockSuspect);
    // A machine that was off for a week: kept in the first round,
    // dropped in the next.
    let back = T0 + 7 * DAY_SECS;
    assert_eq!(sweep(&l, back), Sweep::ClockSuspect);
    l.note_seen(back);
    assert_eq!(sweep(&l, back + 60), Sweep::Drop(DropReason::Expired));
    // A held row at the hard limit, the same way.
    let mut l = ledger_with(row_taken());
    l.hold(PLAN, HoldBy::Helper, T0 + 60).unwrap();
    assert_eq!(sweep(&l, T0 + HARD_LIMIT_SECS), Sweep::ClockSuspect);
    l.note_seen(T0 + HARD_LIMIT_SECS);
    assert_eq!(
        sweep(&l, T0 + HARD_LIMIT_SECS + 60),
        Sweep::Drop(DropReason::AttentionExpired)
    );
    // What the report shows does not wait for the clock.
    let row = row_taken();
    assert_eq!(
        row.sweep(0, keep, SnapshotSeen::Invalid),
        Sweep::Drop(DropReason::Invalid)
    );
    assert_eq!(
        row.sweep(u64::MAX, keep, SnapshotSeen::Gone),
        Sweep::Drop(DropReason::Gone)
    );
    assert_eq!(
        row.sweep(u64::MAX, keep, SnapshotSeen::Unknown),
        Sweep::Keep
    );
    // Through the file and back; no live row is no error.
    l.note_seen(T0 + 99);
    let l = parse_ledger(&l.to_bytes().unwrap()).unwrap();
    assert_eq!(l.live.as_ref().unwrap().seen_at, T0 + 99);
    Ledger::new().note_seen(T0);
}

/// While a requested restore has not taken effect in a later boot, the
/// notice is due once a day.
#[test]
fn the_not_landed_notice_repeats_daily() {
    let mut l = ledger_with(row_requested());
    let at = T0 + 600;
    assert!(l.not_landed_notice_due(at + 60));
    l.note_not_landed_notice(at + 60);
    l.validate().unwrap();
    assert!(!l.not_landed_notice_due(at + 61));
    assert!(!l.not_landed_notice_due(at + 60 + DAY_SECS - 1));
    assert!(l.not_landed_notice_due(at + 60 + DAY_SECS));
    // A clock that went back: not due, and the record stays valid.
    assert!(!l.not_landed_notice_due(0));
    l.note_not_landed_notice(0);
    l.validate().unwrap();
    assert_eq!(
        l.live.as_ref().unwrap().merge.as_ref().unwrap().last_notice,
        Some(at)
    );
    // Through the file and back.
    l.note_not_landed_notice(at + 2 * DAY_SECS);
    let mut l = parse_ledger(&l.to_bytes().unwrap()).unwrap();
    assert!(!l.not_landed_notice_due(at + 2 * DAY_SECS + 5));
    assert!(l.not_landed_notice_due(at + 3 * DAY_SECS));
    // A notice before the request is not a valid record.
    l.live.as_mut().unwrap().merge.as_mut().unwrap().last_notice = Some(at - 1);
    assert_eq!(l.validate(), Err(LedgerError::BadValue("merge")));
    // Only for a row that waits for its merge.
    for row in [row_intent(), row_taken(), row_merging()] {
        let mut l = ledger_with(row);
        assert!(!l.not_landed_notice_due(u64::MAX));
        let before = l.clone();
        l.note_not_landed_notice(T0 + 900);
        assert_eq!(l, before);
    }
    assert!(!Ledger::new().not_landed_notice_due(u64::MAX));
}

/// After root resolved, the landing check comes first for a row whose
/// merge is pending.
#[test]
fn resolve_asks_for_the_landing_check() {
    assert!(!Ledger::new().resolve().landing_check_first);
    for row in live_rows() {
        let pending = row.state.is_merge_pending();
        let mut l = ledger_with(row);
        l.block(crate::codes::LVM_MERGE_FINISH_FAILED, PLAN, T0 + 900)
            .unwrap();
        let state = l.live.as_ref().unwrap().state;
        let r = l.resolve();
        assert_eq!(r.landing_check_first, pending, "{state:?}");
        assert!(r.block.is_some());
        // Nothing but the two marks changed.
        assert_eq!(l.live.as_ref().unwrap().state, state);
    }
    // A finished row does not ask for it.
    let mut l = ledger_with(row_requested());
    l.block(crate::codes::LVM_MERGE_INVALIDATED, PLAN, T0 + 900)
        .unwrap();
    l.close(RowState::Failed, T0 + 900).unwrap();
    assert!(!l.resolve().landing_check_first);
}

/// The size stored in a row is the size asked for: every size the
/// rule gives is one a row accepts.
#[test]
fn the_asked_size_fits_the_row() {
    use crate::cow::{cow_size, GIB, MIB};
    for origin in [0, GIB, 10 * GIB, 37 * GIB, 100 * GIB, u64::MAX] {
        for swap in [0, 2 * GIB, 4 * GIB + 1, 14 * GIB] {
            for extent in [512, 4 * MIB, 4 * MIB + 512, 3 * GIB] {
                let Ok(size) = cow_size(origin, swap, extent) else {
                    continue;
                };
                let mut row = row_taken();
                row.cow_bytes = size;
                assert_eq!(row.validate(), Ok(()), "{origin} {swap} {extent}");
            }
        }
    }
    let mut row = row_taken();
    row.cow_bytes = crate::cow::MAX_COW + 4 * MIB;
    assert_eq!(row.validate(), Err(LedgerError::BadValue("cow_bytes")));
}

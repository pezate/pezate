// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Golden tests for what this crate shares with the root rollback helper
//! (`pezate-rollback`): the executor's inner state (its version, its
//! serialized form, and the fields of a procedure the helper reads), the
//! procedure state words, and the gate words the helper writes or checks.
//!
//! Every expected value is written out literally, so that any change
//! shows as a change to this file. Moving the definitions elsewhere must
//! leave every test here passing unchanged.

use super::*;

/// The inner state with every optional field unset.
fn inner_minimal() -> Saved {
    Saved {
        v: STATE_VERSION,
        plans: Vec::new(),
        hand_offs: Vec::new(),
        used_ids: BTreeMap::new(),
        seq: 0,
        paused: false,
        manual_rollbacks: Vec::new(),
        planner_chain: None,
        restore_backend: None,
        unlogged_backend_changes: Vec::new(),
        applies_started: Vec::new(),
        rollbacks_started: Vec::new(),
        superseded_times: Vec::new(),
        auto_rollback_streak: 0,
        pause_reason: None,
        limit_hold: None,
        pruned_applied: None,
        paused_by_uid: None,
        paused_at: None,
        config_baseline: None,
    }
}

/// The inner state with every optional field set.
fn inner_full() -> Saved {
    Saved {
        v: STATE_VERSION,
        plans: Vec::new(),
        hand_offs: Vec::new(),
        used_ids: BTreeMap::from([("a1".to_string(), "2026-11-23T00:00:00Z".to_string())]),
        seq: 2,
        paused: true,
        manual_rollbacks: vec!["2026-11-22T00:00:01Z".into()],
        planner_chain: Some(PlannerChain {
            genesis: "sha256:1111111111111111111111111111111111111111111111111111111111111111"
                .into(),
            restarted_at: Some("2026-11-22T00:00:02Z".into()),
            previous: Some(
                "sha256:2222222222222222222222222222222222222222222222222222222222222222".into(),
            ),
            plan_hash: Some(
                "sha256:3333333333333333333333333333333333333333333333333333333333333333".into(),
            ),
        }),
        restore_backend: Some(RestoreBackend::Snapper),
        unlogged_backend_changes: vec![RestoreBackendChange {
            from: RestoreBackend::Snapper,
            to: RestoreBackend::None,
            invalidated: vec!["h1".into()],
            invalidated_count: 1,
            dropped: vec!["h2".into()],
            dropped_count: 1,
        }],
        applies_started: vec!["2026-11-22T00:00:03Z".into()],
        rollbacks_started: vec!["2026-11-22T00:00:04Z".into()],
        superseded_times: vec!["2026-11-22T00:00:06Z".into()],
        auto_rollback_streak: 2,
        pause_reason: Some(PauseReason::ConsecutiveAutoRollbacks),
        limit_hold: Some(LimitHold {
            kinds: vec![LimitKind::AppliesPerDay, LimitKind::RollbacksPerDay],
            until: Some("2026-11-23T00:00:03Z".into()),
        }),
        pruned_applied: Some(7),
        paused_by_uid: Some(1000),
        paused_at: Some("2026-11-22T00:00:05Z".into()),
        config_baseline: Some(
            [("host.protection_level".to_string(), "PL1".to_string())]
                .into_iter()
                .collect(),
        ),
    }
}

const INNER_MINIMAL_BYTES: &str =
    r#"{"v":4,"plans":[],"hand_offs":[],"used_ids":{},"seq":0,"paused":false}"#;

const INNER_FULL_BYTES: &str = concat!(
    r#"{"v":4,"plans":[],"hand_offs":[],"used_ids":{"a1":"2026-11-23T00:00:00Z"},"#,
    r#""seq":2,"paused":true,"manual_rollbacks":["2026-11-22T00:00:01Z"],"#,
    r#""planner_chain":{"#,
    r#""genesis":"sha256:1111111111111111111111111111111111111111111111111111111111111111","#,
    r#""restarted_at":"2026-11-22T00:00:02Z","#,
    r#""previous":"sha256:2222222222222222222222222222222222222222222222222222222222222222","#,
    r#""plan_hash":"sha256:3333333333333333333333333333333333333333333333333333333333333333"},"#,
    r#""restore_backend":"snapper","#,
    r#""unlogged_backend_changes":[{"from":"snapper","to":"none","#,
    r#""invalidated":["h1"],"invalidated_count":1,"dropped":["h2"],"dropped_count":1}],"#,
    r#""applies_started":["2026-11-22T00:00:03Z"],"#,
    r#""rollbacks_started":["2026-11-22T00:00:04Z"],"#,
    r#""superseded_times":["2026-11-22T00:00:06Z"],"#,
    r#""auto_rollback_streak":2,"#,
    r#""pause_reason":"consecutive_auto_rollbacks","#,
    r#""limit_hold":{"kinds":["applies_per_day","rollbacks_per_day"],"#,
    r#""until":"2026-11-23T00:00:03Z"},"#,
    r#""pruned_applied":7,"paused_by_uid":1000,"paused_at":"2026-11-22T00:00:05Z","#,
    r#""config_baseline":{"host.protection_level":"PL1"}}"#,
);

#[test]
fn helper_wire_inner_state_version() {
    assert_eq!(STATE_VERSION, 4);
}

#[test]
fn helper_wire_inner_state_bytes() {
    for (saved, want) in [
        (inner_minimal(), INNER_MINIMAL_BYTES),
        (inner_full(), INNER_FULL_BYTES),
    ] {
        let bytes = serde_json::to_vec(&saved).unwrap();
        assert_eq!(std::str::from_utf8(&bytes).unwrap(), want);
        let back: Saved = serde_json::from_slice(want.as_bytes()).unwrap();
        assert_eq!(serde_json::to_vec(&back).unwrap(), bytes);
    }
}

/// The fields of a procedure the helper reads from a state the executor
/// really saved, after a run that ended `done`: their names, their JSON
/// types and their values (`pezate_rollback::state`).
#[test]
fn helper_wire_inner_state_plan_fields_the_helper_reads() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    let out = run_done(&mut x);
    assert_eq!(out.state, State::Done, "{:?}", out.reason);
    let v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    assert_eq!(v["v"], 4);
    let plans = v["plans"].as_array().unwrap();
    assert_eq!(plans.len(), 1);
    let p = &plans[0];
    assert_eq!(p["proc"]["plan_id"], "pp-1");
    assert!(p["proc"]["created_at"].is_string());
    assert_eq!(p["state"], "done");
    assert_eq!(p["snapshot"], "snap-1");
    assert!(p["approved_at"].is_string());
    assert_eq!(p["default_subvol_id"], 256);
    assert_eq!(p["default_subvol_path"], "/@");
    // `[record, signature]`, the record naming the plan and its approval id.
    let stage1 = p["stage1"].as_array().unwrap();
    assert_eq!(stage1.len(), 2);
    assert_eq!(stage1[0]["plan_id"], "pp-1");
    let id = stage1[0]["approval_id"].as_str().unwrap();
    assert_eq!(id.len(), 32);
    assert!(id
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
}

#[test]
fn helper_wire_procedure_state_words() {
    use pezate_ipc::State as S;
    let all = [
        (S::Pending, "pending"),
        (S::AwaitingSecond, "awaiting_second"),
        (S::Approved, "approved"),
        (S::Running, "running"),
        (S::Verifying, "verifying"),
        (S::Done, "done"),
        (S::Rejected, "rejected"),
        (S::Expired, "expired"),
        (S::Invalid, "invalid"),
        (S::RollingBack, "rolling_back"),
        (S::RolledBack, "rolled_back"),
        (S::AwaitingReboot, "awaiting_reboot"),
        (S::NeedsAttention, "needs_attention"),
        (S::Superseded, "superseded"),
    ];
    for (s, word) in all {
        assert_eq!(serde_json::to_string(&s).unwrap(), format!("\"{word}\""));
        assert_eq!(
            serde_json::from_str::<S>(&format!("\"{word}\"")).unwrap(),
            s
        );
    }
}

#[test]
fn helper_wire_boot_gate_words() {
    assert_eq!(
        boot::ROLLBACK_INEFFECTIVE_SUBVOL_PINNED,
        "rollback_ineffective_subvol_pinned"
    );
    assert_eq!(
        boot::ROLLBACK_BOOT_CONFIG_UNKNOWN,
        "rollback_boot_config_unknown"
    );
    assert_eq!(
        boot::BOOT_CHANGED_SINCE_SNAPSHOT,
        "boot_changed_since_snapshot"
    );
    assert_eq!(boot::BOOT_COMPARE_FAILED, "boot_compare_failed");
    assert_eq!(
        boot::BOOT_CHANGE_KINDS,
        &[
            "kernel",
            "grub_cfg",
            "grubenv",
            "grub_files",
            "initrd",
            "boot_other",
        ]
    );
    assert_eq!(
        boot::BOOT_COMPARE_DETAILS,
        &[
            "snapshot_boot_missing",
            "snapshot_not_n",
            "boot_is_subvolume",
            "nested_mount",
            "unknown_type",
            "link_outside",
            "limits",
            "timeout",
            "unreadable",
        ]
    );
}

#[test]
fn helper_wire_pin_words() {
    assert_eq!(boot::NEXT_UPDATE_PINS, "next_update_pins");
    assert_eq!(pezate_ipc::NEXT_UPDATE_PINS, "next_update_pins");
}

#[test]
fn helper_wire_placement_words() {
    assert_eq!(PLACE_MOUNTINFO_UNREADABLE, "mountinfo_unreadable");
    assert_eq!(FS_TYPE_NOT_ALLOWED, "fs_type_not_allowed");
    assert_eq!(NOT_BLOCK_DEVICE, "not_block_device");
}

#[test]
fn helper_wire_root_subvolume_bounds() {
    assert_eq!(FS_TREE_ID, 5);
    assert_eq!(MAX_SUBVOL_PATH, 4096);
    assert!(RootSubvolume::new(5, "/").is_some());
    assert!(RootSubvolume::new(255, "/@").is_none());
    assert!(RootSubvolume::new(256, "/@").is_some());
    assert!(RootSubvolume::new(u64::MAX - 255, "/@").is_some());
    assert!(RootSubvolume::new(u64::MAX - 254, "/@").is_none());
}

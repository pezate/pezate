// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The subvolume mounted as `/` is recorded with the snapshot at
//! step 0 (`default_subvol_id`, `default_subvol_path`), and an unclear one
//! stops the run there with [`ROOT_MOUNT_UNCLEAR`] before anything
//! changed. V1 refuses with [`BTRFS_NOT_FOUND`] when the `btrfs` program
//! is not there, and `status` warns about it and about a rollback whose
//! outcome is unknown.

use super::*;

fn saved(x: &Executor<Fake>) -> serde_json::Value {
    serde_json::from_slice(&x.host.saved).unwrap()
}

#[test]
fn the_codes_are_stable() {
    assert_eq!(ROOT_MOUNT_UNCLEAR, "root_mount_unclear");
    assert_eq!(BTRFS_NOT_FOUND, "btrfs_not_found");
    assert_eq!(ROLLBACK_OUTCOME_UNKNOWN, "rollback_outcome_unknown");
    assert_eq!(
        ROLLBACK_OUTCOME_UNKNOWN_ACTION,
        "check with btrfs subvolume get-default / and snapper list before rebooting"
    );
    assert!(ROLLBACK_OUTCOME_UNKNOWN_ACTION
        .bytes()
        .all(|b| (0x20..0x7f).contains(&b) && b != b'"'));
}

#[test]
fn step_0_records_the_root_subvolume_with_the_snapshot() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    // Not recorded before step 0.
    assert!(saved(&x)["plans"][0].get("default_subvol_id").is_none());
    approve1(&mut x, "pp-1", &k).unwrap();
    let out = run_done(&mut x);
    assert_eq!(out.state, State::Done, "{:?}", out.reason);
    assert_eq!(x.host.root_asked.get(), 1);
    let p = &saved(&x)["plans"][0];
    assert_eq!(p["default_subvol_id"], 256);
    assert_eq!(p["default_subvol_path"], "/@");
    assert_eq!(p["snapshot"], "snap-1");
}

#[test]
fn an_unclear_root_mount_stops_before_the_snapshot() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    x.host.root_unclear = Some("whatever_the_host_said");
    let out = x.run_next().unwrap();
    assert_eq!(out.reason, Some(ROOT_MOUNT_UNCLEAR), "{:?}", out.state);
    assert_ne!(out.state, State::Done);
    // No snapshot, no apply, no rollback: nothing changed.
    assert!(
        !x.host.log.iter().any(|l| l == "snapshot"),
        "{:?}",
        x.host.log
    );
    assert!(
        !x.host.log.iter().any(|l| l.starts_with("apply")),
        "{:?}",
        x.host.log
    );
    assert!(
        !x.host.log.iter().any(|l| l.starts_with("rollback")),
        "{:?}",
        x.host.log
    );
    let p = &saved(&x)["plans"][0];
    assert!(p.get("default_subvol_id").is_none());
    assert!(p.get("default_subvol_path").is_none());
}

#[test]
fn a_state_saved_without_the_fields_still_loads() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    let mut entry = saved(&x)["plans"][0].clone();
    let o = entry.as_object_mut().unwrap();
    assert!(!o.contains_key("default_subvol_id"));
    o.remove("default_subvol_path");
    let e: Entry = serde_json::from_value(entry).unwrap();
    assert_eq!((e.default_subvol_id, e.default_subvol_path), (None, None));
}

#[test]
fn v1_hands_off_without_the_btrfs_program_and_status_warns() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.btrfs_missing = true;
    assert_eq!(x.check_btrfs(), Some(BTRFS_NOT_FOUND));
    assert!(x.warnings().contains(&pezate_ipc::warning::BTRFS_NOT_FOUND));
    // No restore point can be made: a hand-off (stage 2), never applied.
    assert_eq!(
        handed_off(&mut x, &procedure("pp-1", vec![])),
        [BTRFS_NOT_FOUND]
    );
    assert!(x.host.log.is_empty(), "{:?}", x.host.log);
    // Installed: the next submit looks again and the warning goes.
    x.host.btrfs_missing = false;
    let asked = x.host.btrfs_asked.get();
    submit(&mut x, &procedure("pp-2", vec![])).unwrap();
    assert_eq!(x.host.btrfs_asked.get(), asked + 1);
    assert_eq!(x.btrfs_check(), None);
    assert!(!x.warnings().contains(&pezate_ipc::warning::BTRFS_NOT_FOUND));
}

#[test]
fn status_warns_while_a_rollback_outcome_is_unknown() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    assert!(!x
        .warnings()
        .contains(&pezate_ipc::warning::ROLLBACK_OUTCOME_UNKNOWN));
    let e = x
        .plans
        .iter_mut()
        .find(|e| e.proc.plan_id == "pp-1")
        .unwrap();
    e.state = State::NeedsAttention;
    e.reason = Some(ROLLBACK_OUTCOME_UNKNOWN.into());
    assert!(x
        .warnings()
        .contains(&pezate_ipc::warning::ROLLBACK_OUTCOME_UNKNOWN));
    // Another reason is not this warning.
    let e = x
        .plans
        .iter_mut()
        .find(|e| e.proc.plan_id == "pp-1")
        .unwrap();
    e.reason = Some("rollback_failed".into());
    assert!(!x
        .warnings()
        .contains(&pezate_ipc::warning::ROLLBACK_OUTCOME_UNKNOWN));
}

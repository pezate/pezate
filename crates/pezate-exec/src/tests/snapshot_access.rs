// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The snapshot permission: one read-only check at start and again at V1,
//! so that a user missing from snapper's `ALLOW_USERS` is found before
//! approval, not at the first step of the run.

use super::*;

/// The plan ids in the saved state.
fn saved_ids(x: &Executor<Fake>) -> Vec<String> {
    if x.host.saved.is_empty() {
        return Vec::new();
    }
    let v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    v["plans"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|p| p["proc"]["plan_id"].as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn the_code_is_the_status_warning() {
    assert_eq!(
        SNAPSHOT_NOT_PERMITTED,
        pezate_ipc::warning::SNAPSHOT_NOT_PERMITTED
    );
}

#[test]
fn a_refusal_at_start_sets_the_status_field_and_creates_nothing() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    assert_eq!(x.snapshot_check(), None);
    x.host.access_error = Some(SNAPSHOT_NO_PERMISSIONS);
    assert_eq!(x.check_snapshot_access(), Some(SNAPSHOT_NOT_PERMITTED));
    assert_eq!(x.snapshot_check(), Some(SNAPSHOT_NOT_PERMITTED));
    assert_eq!(
        x.warnings(),
        vec![pezate_ipc::warning::SNAPSHOT_NOT_PERMITTED]
    );
    assert_eq!(x.host.access_asked, 1);
    // Reading only: no snapshot was taken.
    assert!(x.host.log.is_empty(), "{:?}", x.host.log);
}

#[test]
fn snapper_not_reachable_is_reported_but_refuses_nothing() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.access_error = Some("snapper_not_running");
    assert_eq!(x.check_snapshot_access(), Some("snapper_not_running"));
    // Only the field, no warning.
    assert!(x.warnings().is_empty());
    x.submit(&procedure("pp-1", vec![])).unwrap();
    assert_eq!(x.state("pp-1"), Some(State::Pending));
    assert_eq!(x.snapshot_check(), Some("snapper_not_running"));
    assert!(x.host.log.is_empty(), "{:?}", x.host.log);
}

#[test]
fn v1_hands_off_when_snapper_refuses() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.access_error = Some(SNAPSHOT_NO_PERMISSIONS);
    assert_eq!(
        handed_off(&mut x, &procedure("pp-1", vec![restart_nginx()])),
        [SNAPSHOT_NOT_PERMITTED]
    );
    assert!(!saved_ids(&x).contains(&"pp-1".to_string()));
    assert_eq!(x.snapshot_check(), Some(SNAPSHOT_NOT_PERMITTED));
    assert_eq!(
        x.warnings(),
        vec![pezate_ipc::warning::SNAPSHOT_NOT_PERMITTED]
    );
    // Asked once, reading only: no snapshot, nothing else ran.
    assert_eq!(x.host.access_asked, 1);
    assert!(x.host.log.is_empty(), "{:?}", x.host.log);
}

#[test]
fn v1_accepts_when_snapper_allows_and_the_check_is_read_only() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    assert_eq!(x.state("pp-1"), Some(State::Pending));
    assert!(saved_ids(&x).contains(&"pp-1".to_string()));
    assert_eq!(x.host.access_asked, 1);
    assert_eq!(x.snapshot_check(), None);
    assert!(x.warnings().is_empty());
    // The check took no snapshot; the run takes the only one.
    assert!(x.host.log.is_empty(), "{:?}", x.host.log);
    assert_eq!(approve1(&mut x, "pp-1", &k).unwrap(), State::Approved);
    let out = run_done(&mut x);
    assert_eq!(out.state, State::Done, "{:?}", out.reason);
    assert_eq!(
        x.host.log.iter().filter(|l| *l == "snapshot").count(),
        1,
        "{:?}",
        x.host.log
    );
}

#[test]
fn a_permission_removed_after_start_is_caught_at_v1() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    // Allowed at start.
    assert_eq!(x.check_snapshot_access(), None);
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    // Root removes pezate-exec from ALLOW_USERS.
    x.host.access_error = Some(SNAPSHOT_NO_PERMISSIONS);
    assert_eq!(
        handed_off(&mut x, &procedure("pp-2", vec![])),
        [SNAPSHOT_NOT_PERMITTED]
    );
    assert_eq!(x.state("pp-1"), Some(State::Pending));
    assert_eq!(
        x.warnings(),
        vec![pezate_ipc::warning::SNAPSHOT_NOT_PERMITTED]
    );
    // Put back: the next submit is accepted and the warning clears, with
    // no restart.
    x.host.access_error = None;
    x.submit(&procedure("pp-3", vec![])).unwrap();
    assert_eq!(x.state("pp-3"), Some(State::Pending));
    assert_eq!(x.snapshot_check(), None);
    assert!(x.warnings().is_empty());
    assert_eq!(x.host.access_asked, 4);
    assert!(x.host.log.is_empty(), "{:?}", x.host.log);
}

#[test]
fn earlier_refusals_do_not_ask_snapper() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.submit(&procedure("pp-1", vec![])).unwrap();
    assert_eq!(x.host.access_asked, 1);
    x.host.access_error = Some(SNAPSHOT_NO_PERMISSIONS);
    // A duplicate is refused for that, before snapper is asked.
    assert_eq!(
        x.submit(&procedure("pp-1", vec![])),
        Err(no("duplicate_plan_id"))
    );
    assert_eq!(x.host.access_asked, 1);
    assert_eq!(x.snapshot_check(), None);
}

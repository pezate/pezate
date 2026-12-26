// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! After the reboot of a rollback, the target and its subvolume ID in the
//! executor's state must be what the last `rollback_result` in its audit
//! log names ([`check_logged`]): the state file is bound to the log only
//! by where the log ended, so a state rewritten alone must not pass.

use super::*;

/// A procedure waiting for the reboot after a rollback to snapshot 43
/// (ID [`TARGET_ID`]).
fn waiting(k: &Key) -> Executor<Fake> {
    let mut x = exec(SecondSigner::Same, &[k]);
    x.host.fail_on = Some("unit");
    x.host.rollback_result = Some(Rollback::NeedsReboot);
    x.host.position = position(Some("43"), Some("41"));
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", k).unwrap();
    assert_eq!(x.run_next().unwrap().state, State::AwaitingReboot);
    x
}

/// A host on another boot, `/` the target's subvolume, snapper naming
/// nothing (so that only the record and `/` decide).
fn rebooted() -> Fake {
    let mut f = Fake::new();
    f.boot = "boot-2".into();
    f.root = Some(ON_TARGET);
    f.position = position(None, None);
    f
}

/// `saved` with the first procedure's field `key` set to `value`.
fn with_field(saved: &[u8], key: &str, value: serde_json::Value) -> Vec<u8> {
    let mut v: serde_json::Value = serde_json::from_slice(saved).unwrap();
    v["plans"][0][key] = value;
    serde_json::to_vec(&v).unwrap()
}

fn landed(x: &Executor<Fake>, host: Fake, saved: &[u8]) -> (State, serde_json::Value) {
    let y = Executor::restore(x.cfg.clone(), host, saved).unwrap();
    let state = y.state("pp-1").unwrap();
    (state, saved_plan(&y, "pp-1"))
}

#[test]
fn state_and_log_agreeing_is_rolled_back() {
    let k = Key::new(1);
    let x = waiting(&k);
    let y = Executor::restore(x.cfg.clone(), rebooted(), &x.host.saved).unwrap();
    assert_eq!(y.state("pp-1"), Some(State::RolledBack));
    // Asked about this procedure, by its hash.
    let p = saved_plan(&y, "pp-1");
    assert_eq!(
        *y.host.logged_asked.borrow(),
        [p["plan_hash"].as_str().unwrap()]
    );
}

#[test]
fn a_state_rewritten_alone_is_unverified() {
    let k = Key::new(1);
    let x = waiting(&k);
    // The ID set to the subvolume mounted as `/` now: the landing alone
    // would pass, the log names another ID.
    let id = with_field(&x.host.saved, "rollback_target_id", serde_json::json!(302));
    let mut host = rebooted();
    host.root = Some((302, "/@/.snapshots/44/snapshot"));
    let (state, p) = landed(&x, host, &id);
    assert_eq!(state, State::NeedsAttention);
    assert_eq!(p["reason"], ROLLBACK_UNVERIFIED);
    // The ID removed.
    let mut v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    v["plans"][0]
        .as_object_mut()
        .unwrap()
        .remove("rollback_target_id");
    let gone = serde_json::to_vec(&v).unwrap();
    let (state, p) = landed(&x, rebooted(), &gone);
    assert_eq!(state, State::NeedsAttention);
    assert_eq!(p["reason"], ROLLBACK_UNVERIFIED);
    // The target changed, the ID kept: `/` still matches the ID.
    let target = with_field(&x.host.saved, "rollback_target", serde_json::json!("44"));
    let (state, p) = landed(&x, rebooted(), &target);
    assert_eq!(state, State::NeedsAttention);
    assert_eq!(p["reason"], ROLLBACK_UNVERIFIED);
}

#[test]
fn no_logged_switch_or_no_log_is_unverified() {
    let k = Key::new(1);
    let x = waiting(&k);
    let good = LoggedRollback {
        rolled_back: true,
        new_default: Some("43".into()),
        new_default_id: Some(TARGET_ID),
        snapshot: Some("snap-1".into()),
    };
    let failed = LoggedRollback {
        rolled_back: false,
        ..good.clone()
    };
    let other_snapshot = LoggedRollback {
        snapshot: Some("snap-2".into()),
        ..good.clone()
    };
    let no_snapshot = LoggedRollback {
        snapshot: None,
        ..good.clone()
    };
    // The code is always rollback_unverified; the detail tells a log that
    // changed after the start from a log without the event.
    for (logged, detail) in [
        // No `rollback_result` for the procedure.
        (Ok(None), NO_ROLLBACK_RESULT),
        // The log cannot be read, or does not end where the state says.
        (Err("log_unreadable"), AUDIT_LOG_UNREADABLE),
        (Err("log_mismatch"), AUDIT_LOG_MISMATCH),
        (Err("log_event_invalid"), AUDIT_LOG_EVENT_INVALID),
        (Err(AUDIT_LOG_UNAVAILABLE), AUDIT_LOG_UNAVAILABLE),
        // The last one is past the state read at the start.
        (Err(LOGGED_AFTER_STATE), LOGGED_AFTER_STATE),
        // The last one is not a switch that was made.
        (Ok(Some(failed)), LOGGED_NOT_ROLLED_BACK),
        // A switch from another snapshot than the state's step 0.
        (Ok(Some(other_snapshot)), LOGGED_SNAPSHOT_MISMATCH),
        (Ok(Some(no_snapshot)), LOGGED_SNAPSHOT_MISMATCH),
    ] {
        let mut host = rebooted();
        host.logged = Some(logged.clone());
        let y = Executor::restore(x.cfg.clone(), host, &x.host.saved).unwrap();
        let p = saved_plan(&y, "pp-1");
        assert_eq!(y.state("pp-1"), Some(State::NeedsAttention), "{logged:?}");
        assert_eq!(p["reason"], ROLLBACK_UNVERIFIED, "{logged:?}");
        assert_eq!(p["landing_detail"], detail, "{logged:?}");
        assert_eq!(y.landing_detail("pp-1"), Some(detail), "{logged:?}");
        assert!(LANDING_DETAILS.contains(&detail));
    }
    // Agreeing: no detail.
    let mut host = rebooted();
    host.logged = Some(Ok(Some(good)));
    let y = Executor::restore(x.cfg.clone(), host, &x.host.saved).unwrap();
    assert_eq!(y.state("pp-1"), Some(State::RolledBack));
    assert_eq!(y.landing_detail("pp-1"), None);
    assert!(saved_plan(&y, "pp-1").get("landing_detail").is_none());
}

/// The state's step-0 snapshot rewritten alone (the target and its ID
/// kept): the log names another snapshot, so the landing is unverified.
#[test]
fn a_snapshot_rewritten_alone_is_unverified() {
    let k = Key::new(1);
    let x = waiting(&k);
    let snap = with_field(&x.host.saved, "snapshot", serde_json::json!("snap-9"));
    let (state, p) = landed(&x, rebooted(), &snap);
    assert_eq!(state, State::NeedsAttention);
    assert_eq!(p["reason"], ROLLBACK_UNVERIFIED);
    assert_eq!(p["landing_detail"], LOGGED_SNAPSHOT_MISMATCH);
}

#[test]
fn logged_rules() {
    let rec = Recorded {
        snapshot: Some("6"),
        root_before: Some(256),
        target: Some("7"),
        target_id: Some(301),
    };
    let l = LoggedRollback {
        rolled_back: true,
        new_default: Some("7".into()),
        new_default_id: Some(301),
        snapshot: Some("6".into()),
    };
    assert_eq!(check_logged(&rec, Some(&l)), Ok(()));
    for bad in [
        LoggedRollback {
            new_default_id: Some(302),
            ..l.clone()
        },
        LoggedRollback {
            new_default_id: None,
            ..l.clone()
        },
        LoggedRollback {
            new_default: Some("8".into()),
            ..l.clone()
        },
        LoggedRollback {
            new_default: None,
            ..l.clone()
        },
        LoggedRollback {
            rolled_back: false,
            ..l.clone()
        },
        LoggedRollback {
            snapshot: Some("5".into()),
            ..l.clone()
        },
        LoggedRollback {
            snapshot: None,
            ..l.clone()
        },
    ] {
        assert_eq!(
            check_logged(&rec, Some(&bad)),
            Err(ROLLBACK_UNVERIFIED),
            "{bad:?}"
        );
    }
    assert_eq!(check_logged(&rec, None), Err(ROLLBACK_UNVERIFIED));
    // The state without the ID: only a log without it agrees (and the
    // landing then refuses it).
    let no_id = Recorded {
        target_id: None,
        ..rec
    };
    assert_eq!(check_logged(&no_id, Some(&l)), Err(ROLLBACK_UNVERIFIED));
    // The state without its step-0 snapshot: nothing to compare with.
    let no_snap = Recorded {
        snapshot: None,
        ..rec
    };
    assert_eq!(check_logged(&no_snap, Some(&l)), Err(ROLLBACK_UNVERIFIED));
    // The details, in their order.
    let d = |l: Result<Option<&LoggedRollback>, &str>| check_logged_detail(&rec, l);
    assert_eq!(d(Ok(Some(&l))), Ok(()));
    assert_eq!(d(Ok(None)), Err(NO_ROLLBACK_RESULT));
    assert_eq!(d(Err("log_mismatch")), Err(AUDIT_LOG_MISMATCH));
    assert_eq!(d(Err("log_unreadable")), Err(AUDIT_LOG_UNREADABLE));
    assert_eq!(d(Err("anything_else")), Err(AUDIT_LOG_UNREADABLE));
    let all_wrong = LoggedRollback {
        rolled_back: false,
        new_default: Some("8".into()),
        snapshot: None,
        ..l.clone()
    };
    assert_eq!(d(Ok(Some(&all_wrong))), Err(LOGGED_NOT_ROLLED_BACK));
    let target_and_snapshot = LoggedRollback {
        new_default: Some("8".into()),
        snapshot: None,
        ..l.clone()
    };
    assert_eq!(
        d(Ok(Some(&target_and_snapshot))),
        Err(LOGGED_TARGET_MISMATCH)
    );
    // No target: left to check_landing (`rollback_target_unknown`).
    let none = Recorded {
        target: None,
        ..rec
    };
    assert_eq!(check_logged(&none, None), Ok(()));
}

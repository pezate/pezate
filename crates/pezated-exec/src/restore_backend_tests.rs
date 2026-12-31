// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The restore backend (`snapshot.backend`) in the daemon:
//! `daemon_start` names it; a start with another backend than the
//! previous one logs `restore_backend_changed` and a critical journal
//! line, and makes the procedures approved under the old one `invalid`;
//! on a `none` host `status` warns and every run is refused with
//! `backend_none_not_ready`; a state of version 11 loses its approval
//! records (they did not name the backend).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::fs::PermissionsExt;

use pezate_ipc::{AdminRequest, Empty, State};
use serde_json::{json, Value};

use crate::server::Kind;
use crate::tests::{
    approve, call, env, state_of, status, submit, wait_for, write_polkit_applied, Env,
};

/// `bytes` after the fixtures' `[host]` table (a host declared PL1).
fn with_host(bytes: &[u8]) -> Vec<u8> {
    crate::tests::with_host_pl1(bytes)
}

fn set_config(e: &Env, bytes: &[u8]) {
    let p = e.root.join("etc/pezate.toml");
    std::fs::write(&p, with_host(bytes)).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    write_polkit_applied(&e.root.join("etc"), bytes);
}

fn events(e: &Env, kind: &str) -> Vec<Value> {
    e.log_lines()
        .into_iter()
        .filter(|l| l["event"] == kind)
        .map(|l| l["data"].clone())
        .collect()
}

/// The fake host's approval ids start again at each start; forget the
/// ones used before, so that a new approval can be made.
fn forget_used_ids(e: &Env) {
    let mut v: Value = serde_json::from_slice(&std::fs::read(e.state_path()).unwrap()).unwrap();
    let mut exec: Value = serde_json::from_str(v["exec"].as_str().unwrap()).unwrap();
    exec["used_ids"] = json!({});
    v["exec"] = Value::from(serde_json::to_string(&exec).unwrap());
    std::fs::write(e.state_path(), serde_json::to_vec(&v).unwrap()).unwrap();
}

/// The plan hashes in the saved state, in the stored order.
fn plan_hashes(e: &Env) -> Vec<String> {
    let v: Value = serde_json::from_slice(&std::fs::read(e.state_path()).unwrap()).unwrap();
    let exec: Value = serde_json::from_str(v["exec"].as_str().unwrap()).unwrap();
    exec["plans"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["plan_hash"].as_str().unwrap().to_string())
        .collect()
}

/// Rewrite the executor's state inside the saved state file.
fn edit_exec(e: &Env, f: impl FnOnce(&mut Value, &mut Value)) {
    let mut v: Value = serde_json::from_slice(&std::fs::read(e.state_path()).unwrap()).unwrap();
    let mut exec: Value = serde_json::from_str(v["exec"].as_str().unwrap()).unwrap();
    f(&mut v, &mut exec);
    v["exec"] = Value::from(serde_json::to_string(&exec).unwrap());
    std::fs::write(e.state_path(), serde_json::to_vec(&v).unwrap()).unwrap();
}

const NONE: &[u8] = b"[snapshot]\nbackend = \"none\"\n";

/// Approved under `snapper`, started with
/// `none`: the approval is `invalid` with
/// `restore_backend_changed_since_approval`, the change is logged; a new
/// approval under `none` is refused before it runs with
/// `backend_none_not_ready`; `status` warns. Back to `snapper`: logged
/// again, the warning goes.
#[test]
fn a_backend_change_at_start_invalidates_and_none_is_not_run_yet() {
    let e = env("backend-change");
    let d = e.start();
    assert!(!status(&d)
        .warnings
        .contains(&pezate_ipc::warning::BACKEND_NONE_NOT_READY.to_string()));
    assert_eq!(status(&d).restore_backend.as_deref(), Some("snapper"));
    let _: Empty = call(&d, Kind::Admin, &AdminRequest::Pause {}).unwrap();
    submit(&d, "pp-1", "openssl");
    assert_eq!(approve(&d, &e.key, "pp-1"), State::Approved);
    d.stop().unwrap();
    assert_eq!(events(&e, "daemon_start")[0]["restore_backend"], "snapper");

    set_config(&e, NONE);
    forget_used_ids(&e);
    let d = e.start();
    // `status` names the method this start runs with, as the start
    // record does.
    assert_eq!(status(&d).restore_backend.as_deref(), Some("none"));
    assert_eq!(state_of(&d, "pp-1"), Some(State::Invalid));
    assert!(status(&d)
        .warnings
        .contains(&pezate_ipc::warning::BACKEND_NONE_NOT_READY.to_string()));
    let changed = events(&e, crate::event_kind::RESTORE_BACKEND_CHANGED);
    assert_eq!(changed.len(), 1);
    let c = &changed[0];
    assert_eq!(
        (c["from"].clone(), c["to"].clone()),
        (json!("snapper"), json!("none"))
    );
    assert_eq!(c["invalidated_count"], 1);
    assert_eq!(c["invalidated"].as_array().unwrap().len(), 1);
    assert_eq!(c["dropped_count"], 0);
    assert_eq!(
        c["config_sha256"],
        pezate_plan_model::config_hash::sha256(&with_host(NONE))
    );
    let to_invalid: Vec<Value> = events(&e, "state_changed")
        .into_iter()
        .filter(|s| s["to"] == "invalid")
        .collect();
    assert_eq!(
        to_invalid[0]["reason"],
        pezate_exec::RESTORE_BACKEND_CHANGED_SINCE_APPROVAL
    );
    assert_eq!(events(&e, "daemon_start")[1]["restore_backend"], "none");

    // A new approval under `none` is refused before step 0.
    submit(&d, "pp-2", "openssl");
    // It is Depth-A (irreversible apply), in status, the audit log and
    // its notification; the one made under `snapper` is not.
    let listed: Vec<pezate_ipc::PlanStatus> =
        call(&d, Kind::Admin, &AdminRequest::List { state: None }).unwrap();
    let stage_of = |id: &str| {
        let p = listed.iter().find(|p| p.plan_id == id).unwrap();
        (p.stage, p.stage_reasons.clone())
    };
    assert_eq!(
        stage_of("pp-2"),
        (
            Some(pezate_ipc::Stage::ApplyIrreversible),
            vec![pezate_ipc::hand_off::RESTORE_DISABLED_BY_ADMIN.to_string()]
        )
    );
    assert_eq!(stage_of("pp-1"), (None, vec![]));
    let accepted = events(&e, "plan_accepted");
    let last = accepted.last().unwrap();
    assert_eq!(last["stage"], "apply_irreversible");
    assert_eq!(last["stage_reasons"], json!(["restore_disabled_by_admin"]));
    assert!(accepted[0].get("stage").is_none());
    assert_eq!(approve(&d, &e.key, "pp-2"), State::Approved);
    let _: Empty = call(&d, Kind::Admin, &AdminRequest::Resume {}).unwrap();
    wait_for("refused", || state_of(&d, "pp-2") == Some(State::Invalid));
    d.stop().unwrap();
    let last = events(&e, "state_changed")
        .into_iter()
        .rfind(|s| s["to"] == "invalid")
        .unwrap();
    assert_eq!(last["reason"], pezate_exec::BACKEND_NONE_NOT_READY);
    let log = e.seen.lock().unwrap().log.clone();
    assert!(!log.iter().any(|l| l.starts_with("apply")), "{log:?}");

    // Back to `snapper`: logged again, nothing to invalidate.
    set_config(&e, b"");
    let d = e.start();
    assert!(!status(&d)
        .warnings
        .contains(&pezate_ipc::warning::BACKEND_NONE_NOT_READY.to_string()));
    d.stop().unwrap();
    let changed = events(&e, crate::event_kind::RESTORE_BACKEND_CHANGED);
    assert_eq!(changed.len(), 2);
    assert_eq!(changed[1]["from"], "none");
    assert_eq!(changed[1]["invalidated_count"], 0);
}

/// The critical journal line: priority 3, the event name and codes
/// first, then the fixed sentence.
#[test]
fn the_change_line_is_critical_and_fixed() {
    let c = pezate_exec::RestoreBackendChange {
        from: pezate_exec::RestoreBackend::Snapper,
        to: pezate_exec::RestoreBackend::None,
        invalidated: vec![],
        invalidated_count: 2,
        dropped: vec![],
        dropped_count: 1,
    };
    assert_eq!(
        crate::server::restore_backend_change_line(&c),
        "<3>pezated-exec restore_backend_changed from=snapper to=none invalidated=2 dropped=1: \
         Restore backend changed from snapper to none. Approved plans signed under snapper \
         were invalidated."
    );
}

/// A state of version 11: its approval records did not name the
/// backend, so they are dropped and an approved procedure goes back to
/// `pending`; the upgrade is logged.
#[test]
fn a_version_11_state_drops_its_approval_records() {
    let e = env("v11-records");
    let d = e.start();
    let _: Empty = call(&d, Kind::Admin, &AdminRequest::Pause {}).unwrap();
    submit(&d, "pp-1", "openssl");
    assert_eq!(approve(&d, &e.key, "pp-1"), State::Approved);
    d.stop().unwrap();
    let mut v: Value = serde_json::from_slice(&std::fs::read(e.state_path()).unwrap()).unwrap();
    v["v"] = Value::from(11);
    let mut exec: Value = serde_json::from_str(v["exec"].as_str().unwrap()).unwrap();
    exec.as_object_mut().unwrap().remove("restore_backend");
    for p in exec["plans"].as_array_mut().unwrap() {
        if let Some(pair) = p["stage1"].as_array_mut() {
            assert!(pair[0]
                .as_object_mut()
                .unwrap()
                .remove("restore_backend")
                .is_some());
        }
    }
    exec["used_ids"] = json!({});
    v["exec"] = Value::from(serde_json::to_string(&exec).unwrap());
    std::fs::write(e.state_path(), serde_json::to_vec(&v).unwrap()).unwrap();
    let d = e.start();
    assert_eq!(state_of(&d, "pp-1"), Some(State::Pending));
    assert_eq!(approve(&d, &e.key, "pp-1"), State::Approved);
    d.stop().unwrap();
    let up = events(&e, "state_upgraded");
    assert_eq!(up.len(), 1);
    assert_eq!(up[0]["from"], 11);
    // By plan hash, with the count.
    assert_eq!(up[0]["reset"], json!([plan_hashes(&e)[0].clone()]));
    assert_eq!(up[0]["reset_count"], 1);
    assert!(events(&e, crate::event_kind::RESTORE_BACKEND_CHANGED).is_empty());
}

/// A version 11 state with every kind of record at once (an
/// approved procedure, one awaiting its second stage, one that ran, one
/// pending with a stage-1 record kept by `show`), started with `none`
/// configured: the upgrade sends the two waiting ones back to `pending`
/// and logs them by plan hash, the one that ran keeps its state, the kept
/// record is dropped, and the same start logs the backend change from
/// `snapper` with nothing left to invalidate.
#[test]
fn a_mixed_version_11_state_upgrades_with_a_backend_change() {
    let e = env("v11-mixed");
    let d = e.start();
    let _: Empty = call(&d, Kind::Admin, &AdminRequest::Pause {}).unwrap();
    for (n, id) in ["pp-1", "pp-2", "pp-3"].into_iter().enumerate() {
        submit(&d, id, &crate::tests::pkg(n));
        assert_eq!(approve(&d, &e.key, id), State::Approved);
    }
    submit(&d, "pp-4", &crate::tests::pkg(3));
    let _: pezate_exec::Shown = call(
        &d,
        Kind::Admin,
        &AdminRequest::Show {
            plan_id: "pp-4".into(),
        },
    )
    .unwrap();
    // `show` keeps its record in memory; a later change saves it.
    submit(&d, "pp-5", &crate::tests::pkg(4));
    d.stop().unwrap();
    let hashes = plan_hashes(&e);
    edit_exec(&e, |v, exec| {
        v["v"] = Value::from(11);
        exec.as_object_mut().unwrap().remove("restore_backend");
        exec["used_ids"] = json!({});
        let plans = exec["plans"].as_array_mut().unwrap();
        plans[1]["state"] = json!("awaiting_second");
        plans[2]["state"] = json!("done");
        for p in plans.iter_mut() {
            if let Some(pair) = p["stage1"].as_array_mut() {
                pair[0].as_object_mut().unwrap().remove("restore_backend");
            }
            if let Some(m) = p["issued"].as_object_mut() {
                m.remove("restore_backend");
            }
        }
        assert!(plans[3]["issued"].is_object(), "pp-4 kept a record");
    });
    set_config(&e, NONE);
    let d = e.start();
    assert_eq!(state_of(&d, "pp-1"), Some(State::Pending));
    assert_eq!(state_of(&d, "pp-2"), Some(State::Pending));
    assert_eq!(state_of(&d, "pp-3"), Some(State::Done));
    assert_eq!(state_of(&d, "pp-4"), Some(State::Pending));
    d.stop().unwrap();
    let up = events(&e, "state_upgraded");
    assert_eq!(up.len(), 1);
    assert_eq!(up[0]["from"], 11);
    assert_eq!(up[0]["reset"], json!([hashes[0], hashes[1]]));
    assert_eq!(up[0]["reset_count"], 2);
    let changed = events(&e, crate::event_kind::RESTORE_BACKEND_CHANGED);
    assert_eq!(changed.len(), 1);
    assert_eq!(
        (changed[0]["from"].clone(), changed[0]["to"].clone()),
        (json!("snapper"), json!("none"))
    );
    assert_eq!(changed[0]["invalidated_count"], 0);
    assert_eq!(changed[0]["dropped_count"], 0);
    let v: Value = serde_json::from_slice(&std::fs::read(e.state_path()).unwrap()).unwrap();
    assert_eq!(v["v"], crate::audit::SAVED_VERSION);
    let exec: Value = serde_json::from_str(v["exec"].as_str().unwrap()).unwrap();
    for p in exec["plans"].as_array().unwrap() {
        assert!(p["issued"].is_null(), "{}", p["proc"]["plan_id"]);
        assert!(p["stage1"].is_null(), "{}", p["proc"]["plan_id"]);
    }
    assert!(exec.get("unlogged_backend_changes").is_none());
}

/// At most 32 plan hashes are listed; the count is complete.
#[test]
fn state_upgraded_lists_at_most_32_plan_hashes() {
    let mut o = env("v11-many");
    o.opts.max_pending = 40;
    let e = o;
    let d = e.start();
    let _: Empty = call(&d, Kind::Admin, &AdminRequest::Pause {}).unwrap();
    for i in 0..34 {
        let id = format!("pp-{i}");
        submit(&d, &id, &crate::tests::pkg(i));
        assert_eq!(approve(&d, &e.key, &id), State::Approved);
    }
    d.stop().unwrap();
    let hashes = plan_hashes(&e);
    edit_exec(&e, |v, exec| {
        v["v"] = Value::from(11);
        exec.as_object_mut().unwrap().remove("restore_backend");
        exec["used_ids"] = json!({});
        for p in exec["plans"].as_array_mut().unwrap() {
            if let Some(pair) = p["stage1"].as_array_mut() {
                pair[0].as_object_mut().unwrap().remove("restore_backend");
            }
        }
    });
    e.start().stop().unwrap();
    let up = events(&e, "state_upgraded");
    assert_eq!(up[0]["reset_count"], 34);
    let listed = up[0]["reset"].as_array().unwrap();
    assert_eq!(listed.len(), pezate_exec::MAX_CHANGE_LISTED);
    assert_eq!(listed[0], json!(hashes[0]));
}

/// A change saved with the state but never logged (the start
/// stopped before `restore_backend_changed` was written) is logged at the
/// next start, once, and then forgotten.
#[test]
fn an_unlogged_backend_change_is_logged_at_the_next_start() {
    let e = env("backend-unlogged");
    set_config(&e, NONE);
    let d = e.start();
    submit(&d, "pp-1", "openssl");
    d.stop().unwrap();
    assert!(events(&e, crate::event_kind::RESTORE_BACKEND_CHANGED).is_empty());
    // As a start that saved the change and stopped before logging it.
    edit_exec(&e, |_, exec| {
        exec["restore_backend"] = json!("none");
        exec["unlogged_backend_changes"] = json!([{
            "from": "snapper",
            "to": "none",
            "invalidated": [],
            "invalidated_count": 0,
            "dropped": [],
            "dropped_count": 0,
        }]);
    });
    e.start().stop().unwrap();
    let changed = events(&e, crate::event_kind::RESTORE_BACKEND_CHANGED);
    assert_eq!(changed.len(), 1);
    assert_eq!(changed[0]["from"], "snapper");
    assert_eq!(changed[0]["to"], "none");
    e.start().stop().unwrap();
    assert_eq!(
        events(&e, crate::event_kind::RESTORE_BACKEND_CHANGED).len(),
        1,
        "logged once"
    );
    let v: Value = serde_json::from_slice(&std::fs::read(e.state_path()).unwrap()).unwrap();
    let exec: Value = serde_json::from_str(v["exec"].as_str().unwrap()).unwrap();
    assert!(exec.get("unlogged_backend_changes").is_none());
}

/// A `snapshot.retain_days` above the rollback helper's window, which
/// earlier versions accepted, does not stop the executor: it starts,
/// takes procedures, and `status` warns `retain_days_rounded` (in the
/// order of `warning::ALL`). Up to the window, no warning.
#[test]
fn a_retain_days_above_the_window_starts_with_a_warning() {
    let rounded = pezate_ipc::warning::RETAIN_DAYS_ROUNDED.to_string();
    let e = env("retain-days");
    let d = e.start();
    assert!(!status(&d).warnings.contains(&rounded));
    d.stop().unwrap();

    for days in [8, 14, 365] {
        set_config(&e, format!("[snapshot]\nretain_days = {days}\n").as_bytes());
        let d = e.start();
        let s = status(&d);
        assert!(s.warnings.contains(&rounded), "{days}: {:?}", s.warnings);
        let pos = |c: &str| pezate_ipc::warning::ALL.iter().position(|w| *w == c);
        let order: Vec<_> = s.warnings.iter().map(|w| pos(w)).collect();
        assert!(order.iter().all(Option::is_some), "{:?}", s.warnings);
        assert!(order.windows(2).all(|p| p[0] < p[1]), "{:?}", s.warnings);
        d.stop().unwrap();
    }
    // Procedures are taken as usual.
    let d = e.start();
    submit(&d, "pp-1", "openssl");
    assert!(state_of(&d, "pp-1").is_some());
    d.stop().unwrap();

    for days in [1, 7] {
        set_config(&e, format!("[snapshot]\nretain_days = {days}\n").as_bytes());
        let d = e.start();
        assert!(!status(&d).warnings.contains(&rounded), "{days}");
        d.stop().unwrap();
    }
}

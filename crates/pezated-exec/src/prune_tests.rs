// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Ended procedures leaving the executor's state, as the daemon sees
//! them: gone from `list`, and logged as `plan_removed`; never in the
//! save that ended them, so their change is logged first; their stored
//! scripts removed with them.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt;

use pezate_ipc::{AdminRequest, AuditRequest, PlanRequest, State};
use pezate_plan_model as plan;
use serde_json::{json, Value};

use crate::event_kind;
use crate::server::Kind;
use crate::tests::{
    approve, call, env, list, procedure, state_of, status, submit, write_polkit_applied, Env, HEAD,
};
use crate::Daemon;

/// Submit `bytes` and give the auditor's (empty) marks.
fn submit_bytes(d: &Daemon, bytes: &[u8]) {
    let p = plan::parse(bytes).unwrap();
    let _: pezate_ipc::Empty = call(
        d,
        Kind::Plan,
        &PlanRequest::Submit {
            plan: String::from_utf8(bytes.to_vec()).unwrap(),
            planner_audit_head: HEAD.into(),
            scripts: vec![],
            config_sha256: None,
            planner_audit_genesis: None,
        },
    )
    .unwrap();
    let _: pezate_ipc::Empty = call(
        d,
        Kind::Audit,
        &AuditRequest::Result {
            plan_id: p.plan_id,
            plan_hash: plan::hash_bytes(bytes),
            outcome: pezate_ipc::AuditOutcome::NoLevelBSteps,
            reason: None,
            marks: vec![],
            request_sha256: None,
            answer_sha256: None,
        },
    )
    .unwrap();
}

#[test]
fn an_ended_procedure_leaves_and_is_logged() {
    let e = env("prune");
    let d = e.start();
    let host_id = status(&d).host_id;
    submit(&d, "pp-1", "openssl");
    let gone = plan::hash_bytes(&procedure(&host_id, "pp-1", "openssl"));
    let _: pezate_ipc::Empty = call(
        &d,
        Kind::Admin,
        &AdminRequest::Reject {
            plan_id: "pp-1".into(),
            reason: "not wanted".into(),
        },
    )
    .unwrap();
    let week = pezate_exec::KEEP_ENDED_SECS;
    e.seen.lock().unwrap().clock += week;
    // A procedure made now, valid after the move of the clock.
    let mut p = plan::parse(&procedure(&host_id, "pp-2", "openssl")).unwrap();
    let now = pezate_ipc::utc::parse(crate::tests::CLOCK).unwrap() + week;
    p.created_at = pezate_ipc::utc::format(now - 60);
    p.expires_at = pezate_ipc::utc::format(now + 3600);
    submit_bytes(&d, &plan::canonical(&p).unwrap());
    let ids: Vec<String> = list(&d).into_iter().map(|p| p.plan_id).collect();
    assert_eq!(ids, ["pp-2"]);
    let removed: Vec<_> = e
        .log_lines()
        .into_iter()
        .filter(|l| l["event"] == event_kind::PLAN_REMOVED)
        .collect();
    assert_eq!(removed.len(), 1);
    assert_eq!(removed[0]["data"]["plan_hash"], gone.as_str());
}

/// Reject `id`.
fn reject(d: &Daemon, id: &str) {
    let _: pezate_ipc::Empty = call(
        d,
        Kind::Admin,
        &AdminRequest::Reject {
            plan_id: id.into(),
            reason: "not wanted".into(),
        },
    )
    .unwrap();
}

/// Rewrite the executor's state inside the saved state file.
fn edit_exec(e: &Env, f: impl FnOnce(&mut Value)) {
    let mut v: Value = serde_json::from_slice(&std::fs::read(e.state_path()).unwrap()).unwrap();
    let mut exec: Value = serde_json::from_str(v["exec"].as_str().unwrap()).unwrap();
    f(&mut exec);
    v["exec"] = Value::from(serde_json::to_string(&exec).unwrap());
    std::fs::write(e.state_path(), serde_json::to_vec(&v).unwrap()).unwrap();
}

fn events(e: &Env, kind: &str) -> Vec<Value> {
    e.log_lines()
        .into_iter()
        .filter(|l| l["event"] == kind)
        .collect()
}

/// A procedure the restore ends (approved under `snapper`, started with
/// `none`: `invalid`) has its `state_changed` logged at that start and
/// stays in its save, though it is the oldest of more ended ones than are
/// kept; it leaves at the next start, logged as `plan_removed`.
#[test]
fn a_procedure_ended_at_start_is_logged_before_it_leaves() {
    let e = env("prune-start");
    let d = e.start();
    let host_id = status(&d).host_id;
    let _: pezate_ipc::Empty = call(&d, Kind::Admin, &AdminRequest::Pause {}).unwrap();
    submit(&d, "pp-a", "openssl");
    assert_eq!(approve(&d, &e.key, "pp-a"), State::Approved);
    let hash = plan::hash_bytes(&procedure(&host_id, "pp-a", "openssl"));
    for i in 0..pezate_exec::MAX_ENDED_KEPT {
        let id = format!("pp-f{i:02}");
        submit(&d, &id, "zlib1g");
        reject(&d, &id);
    }
    d.stop().unwrap();
    // The others ended "later" (the clock was set back since): pp-a,
    // ending now, is the oldest.
    edit_exec(&e, |exec| {
        for p in exec["plans"].as_array_mut().unwrap() {
            if p["state"] == "rejected" {
                p["ended_at"] = json!("2030-01-01T00:00:00Z");
            }
        }
    });
    let cfg = e.root.join("etc/pezate.toml");
    let none = b"[snapshot]\nbackend = \"none\"\n";
    let mut bytes = crate::tests::HOST_PL1.as_bytes().to_vec();
    bytes.extend_from_slice(none);
    std::fs::write(&cfg, &bytes).unwrap();
    std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o644)).unwrap();
    write_polkit_applied(&e.root.join("etc"), none);

    let d = e.start();
    assert_eq!(state_of(&d, "pp-a"), Some(State::Invalid));
    assert_eq!(list(&d).len(), pezate_exec::MAX_ENDED_KEPT + 1);
    let changed: Vec<Value> = events(&e, event_kind::STATE_CHANGED)
        .into_iter()
        .filter(|l| l["data"]["to"] == "invalid" && l["data"]["plan_hash"] == hash.as_str())
        .collect();
    assert_eq!(changed.len(), 1, "logged at the start that ended it");
    assert!(events(&e, event_kind::PLAN_REMOVED).is_empty());
    d.stop().unwrap();

    let d = e.start();
    assert_eq!(state_of(&d, "pp-a"), None);
    assert_eq!(list(&d).len(), pezate_exec::MAX_ENDED_KEPT);
    let removed = events(&e, event_kind::PLAN_REMOVED);
    assert_eq!(removed.len(), 1);
    assert_eq!(removed[0]["data"]["plan_hash"], hash.as_str());
}

/// A procedure that leaves loses the scripts stored beside the state for
/// it; scripts that cannot be removed stay behind without stopping the
/// start; those of a kept id stay.
#[test]
fn a_removed_procedure_loses_its_stored_scripts() {
    use crate::audit::scripts_name;
    let e = env("prune-scripts");
    let d = e.start();
    for (n, id) in ["pp-1", "pp-2", "pp-3"].into_iter().enumerate() {
        submit(&d, id, &crate::tests::pkg(n));
    }
    reject(&d, "pp-1");
    reject(&d, "pp-2");
    d.stop().unwrap();
    // As if they had script steps (refused at V1 today): a file for
    // pp-1 and pp-3, and for pp-2 a directory, which cannot be removed
    // as a file.
    let dir = &e.opts.state_dir;
    for id in ["pp-1", "pp-3"] {
        std::fs::write(dir.join(scripts_name(id)), b"[]").unwrap();
    }
    std::fs::create_dir(dir.join(scripts_name("pp-2"))).unwrap();
    std::fs::write(dir.join(scripts_name("pp-2")).join("x"), b"[]").unwrap();
    e.seen.lock().unwrap().clock += pezate_exec::KEEP_ENDED_SECS;

    let d = e.start();
    let ids: Vec<String> = list(&d).into_iter().map(|p| p.plan_id).collect();
    assert_eq!(ids, ["pp-3"]);
    assert!(!dir.join(scripts_name("pp-1")).exists());
    assert!(dir.join(scripts_name("pp-2")).join("x").exists());
    assert!(dir.join(scripts_name("pp-3")).exists());
    assert_eq!(events(&e, event_kind::PLAN_REMOVED).len(), 2);
}

/// A rejected hand-off that leaves when a new one is stored loses the
/// scripts stored beside the state for it; scripts that cannot be
/// removed stay behind without refusing the new one; those of a kept
/// hand-off stay.
#[test]
fn a_removed_hand_off_loses_its_stored_scripts() {
    use crate::audit::scripts_name;
    let e = env("prune-hand-off-scripts");
    // Every procedure touching openssl is a hand-off (a boot part).
    e.seen.lock().unwrap().boot_class = vec![("openssl".into(), pezate_exec::boot::BOOT_PATH)];
    let d = e.start();
    let host_id = status(&d).host_id;
    let send = |id: &str| {
        let got: pezate_ipc::Submitted = call(
            &d,
            Kind::Plan,
            &PlanRequest::Submit {
                plan: String::from_utf8(procedure(&host_id, id, "openssl")).unwrap(),
                planner_audit_head: HEAD.into(),
                scripts: vec![],
                config_sha256: None,
                planner_audit_genesis: None,
            },
        )
        .unwrap();
        assert_eq!(got.stage, Some(pezate_ipc::Stage::HandOff));
    };
    for id in ["pp-1", "pp-2", "pp-3"] {
        send(id);
    }
    reject(&d, "pp-1");
    reject(&d, "pp-2");
    // As if they had script steps (refused at V1 today): a file for
    // pp-1 and pp-3, and for pp-2 a directory, which cannot be removed
    // as a file.
    let dir = &e.opts.state_dir;
    for id in ["pp-1", "pp-3"] {
        std::fs::write(dir.join(scripts_name(id)), b"[]").unwrap();
    }
    std::fs::create_dir(dir.join(scripts_name("pp-2"))).unwrap();
    std::fs::write(dir.join(scripts_name("pp-2")).join("x"), b"[]").unwrap();

    send("pp-4");
    let ids: Vec<String> = status(&d)
        .hand_offs
        .into_iter()
        .map(|h| h.plan_id)
        .collect();
    assert_eq!(ids, ["pp-3", "pp-4"]);
    assert!(!dir.join(scripts_name("pp-1")).exists());
    assert!(dir.join(scripts_name("pp-2")).join("x").exists());
    assert!(dir.join(scripts_name("pp-3")).exists());
    d.stop().unwrap();
    assert_eq!(events(&e, event_kind::HAND_OFF_REMOVED).len(), 2);
}

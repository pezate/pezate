// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! A newer procedure for the same package, as the daemon sees it: the
//! waiting one becomes `superseded` in the save that accepts the newer
//! one, the audit log says so without a package name, requests about it
//! are refused with the newer one's id, and a state of the version before
//! is read with nothing replaced.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use pezate_exec::Shown;
use pezate_ipc::{AdminRequest, ErrorBody, PlanRequest, State};
use pezate_plan_model as plan;
use serde_json::Value;

use crate::audit::SAVED_VERSION;
use crate::event_kind;
use crate::server::Kind;
use crate::tests::{
    approve, call, call_when_free, env, list, procedure, state_of, status, submit, Env, HEAD,
};
use crate::Daemon;

/// Submit a procedure for `pkg` and give back the refusal.
fn refused_submit(d: &Daemon, id: &str, pkg: &str) -> ErrorBody {
    let host_id = status(d).host_id;
    let bytes = procedure(&host_id, id, pkg);
    call_when_free::<_, pezate_ipc::Submitted>(
        d,
        Kind::Plan,
        &PlanRequest::Submit {
            plan: String::from_utf8(bytes).unwrap(),
            planner_audit_head: HEAD.into(),
            scripts: vec![],
            config_sha256: None,
            planner_audit_genesis: None,
        },
    )
    .unwrap_err()
}

fn show(d: &Daemon, id: &str) -> Result<Shown, ErrorBody> {
    call_when_free(d, Kind::Admin, &AdminRequest::Show { plan_id: id.into() })
}

fn events(e: &Env, kind: &str) -> Vec<Value> {
    e.log_lines()
        .into_iter()
        .filter(|l| l["event"] == kind)
        .collect()
}

fn exec_state(e: &Env) -> Value {
    let v: Value = serde_json::from_slice(&std::fs::read(e.state_path()).unwrap()).unwrap();
    serde_json::from_str(v["exec"].as_str().unwrap()).unwrap()
}

#[test]
fn a_newer_procedure_replaces_the_waiting_one_and_the_log_says_so() {
    let e = env("superseded");
    let d = e.start();
    let host_id = status(&d).host_id;
    submit(&d, "pp-1", "openssl");
    submit(&d, "pp-z", "zlib1g");
    let notified = events(&e, event_kind::NOTIFY_QUEUED).len();
    submit(&d, "pp-2", "openssl");
    assert_eq!(state_of(&d, "pp-1"), Some(State::Superseded));
    assert_eq!(state_of(&d, "pp-z"), Some(State::Pending));
    assert_eq!(state_of(&d, "pp-2"), Some(State::Pending));
    let l = list(&d);
    let of = |id: &str| l.iter().find(|p| p.plan_id == id).unwrap();
    assert_eq!(of("pp-1").superseded_by.as_deref(), Some("pp-2"));
    assert_eq!(of("pp-2").supersedes, ["pp-1"]);
    assert!(of("pp-z").superseded_by.is_none() && of("pp-z").supersedes.is_empty());
    // One line for the replaced procedure: hashes and counts, never a
    // package name or the newer procedure's id.
    let changed: Vec<Value> = events(&e, event_kind::STATE_CHANGED)
        .into_iter()
        .filter(|l| l["data"]["to"] == "superseded")
        .collect();
    assert_eq!(changed.len(), 1);
    let data = &changed[0]["data"];
    assert_eq!(data["from"], "pending");
    assert_eq!(
        data["plan_hash"],
        plan::hash_bytes(&procedure(&host_id, "pp-1", "openssl")).as_str()
    );
    assert_eq!(
        data["superseded_by_plan_hash"],
        plan::hash_bytes(&procedure(&host_id, "pp-2", "openssl")).as_str()
    );
    assert_eq!(data["overlap"], 1);
    assert_eq!(data["was_shown"], false);
    let text = data.to_string();
    assert!(
        !text.contains("openssl") && !text.contains("pp-2"),
        "{text}"
    );
    // The newer one's acceptance is logged too, and nobody is notified
    // of the replacement.
    assert_eq!(events(&e, event_kind::PLAN_ACCEPTED).len(), 3);
    let after: Vec<Value> = events(&e, event_kind::NOTIFY_QUEUED)
        .into_iter()
        .skip(notified)
        .collect();
    assert!(
        after.iter().all(|l| !l.to_string().contains("superseded")),
        "{after:?}"
    );
    // On disk: the current versions, both changes in the state.
    let v: Value = serde_json::from_slice(&std::fs::read(e.state_path()).unwrap()).unwrap();
    assert_eq!(v["v"], SAVED_VERSION);
    let exec = exec_state(&e);
    assert_eq!(exec["v"], pezate_exec::STATE_VERSION);
    assert_eq!(exec["superseded_times"].as_array().unwrap().len(), 1);
    // Every request about the replaced one is refused, naming the newer.
    let detail = "This procedure was replaced by pp-2 before it was approved; nothing was applied. Review the new one with pezate show pp-2.";
    let err = show(&d, "pp-1").unwrap_err();
    assert_eq!(
        (err.code.as_str(), err.detail.as_str()),
        ("plan_superseded", detail)
    );
    let err = call::<_, State>(
        &d,
        Kind::Admin,
        &AdminRequest::Approve {
            plan_id: "pp-1".into(),
            plan_hash: plan::hash_bytes(&procedure(&host_id, "pp-1", "openssl")),
            txn_hash: None,
            signature: e.key.sign(b"an old record"),
        },
    )
    .unwrap_err();
    assert_eq!(
        (err.code.as_str(), err.detail.as_str()),
        ("plan_superseded", detail)
    );
    let err = call::<_, pezate_ipc::Empty>(
        &d,
        Kind::Admin,
        &AdminRequest::Reject {
            plan_id: "pp-1".into(),
            reason: "not wanted".into(),
        },
    )
    .unwrap_err();
    assert_eq!(
        (err.code.as_str(), err.detail.as_str()),
        ("plan_superseded", detail)
    );
    assert_eq!(state_of(&d, "pp-1"), Some(State::Superseded));
    // After a restart it is still superseded, and the newer one is
    // shown as replacing it and can be approved.
    d.stop().unwrap();
    let d = e.start();
    assert_eq!(state_of(&d, "pp-1"), Some(State::Superseded));
    assert_eq!(show(&d, "pp-1").unwrap_err().detail, detail);
    assert_eq!(show(&d, "pp-2").unwrap().supersedes, ["pp-1"]);
    let _: pezate_ipc::Empty = call(&d, Kind::Admin, &AdminRequest::Pause {}).unwrap();
    assert_eq!(approve(&d, &e.key, "pp-2"), State::Approved);
    d.stop().unwrap();
}

#[test]
fn a_procedure_under_review_holds_the_newer_one_back_and_status_names_it() {
    let e = env("superseded-held");
    let d = e.start();
    submit(&d, "pp-1", "openssl");
    let s = status(&d);
    assert_eq!(s.held_for_review, None);
    // A person looks at it.
    show(&d, "pp-1").unwrap();
    let err = refused_submit(&d, "pp-2", "openssl");
    assert_eq!(err.code, "package_in_reviewed_plan");
    assert_eq!(state_of(&d, "pp-1"), Some(State::Pending));
    assert_eq!(state_of(&d, "pp-2"), None);
    let s = status(&d);
    assert_eq!(s.held_for_review.as_deref(), Some("pp-1"));
    assert!(s
        .warnings
        .iter()
        .any(|w| w == pezate_ipc::warning::PACKAGE_IN_REVIEWED_PLAN));
    // Approved: the newer one is refused for that reason instead, the
    // warning is gone, and the approved one is unchanged.
    let _: pezate_ipc::Empty = call(&d, Kind::Admin, &AdminRequest::Pause {}).unwrap();
    assert_eq!(approve(&d, &e.key, "pp-1"), State::Approved);
    let err = refused_submit(&d, "pp-2", "openssl");
    assert_eq!(err.code, "package_in_approved_plan");
    assert_eq!(state_of(&d, "pp-1"), Some(State::Approved));
    let s = status(&d);
    assert_eq!(s.held_for_review, None);
    assert!(!s
        .warnings
        .iter()
        .any(|w| w == pezate_ipc::warning::PACKAGE_IN_REVIEWED_PLAN));
    assert!(events(&e, event_kind::STATE_CHANGED)
        .iter()
        .all(|l| l["data"]["to"] != "superseded"));
    d.stop().unwrap();
}

/// A state the version before wrote (outer 19, the executor's 3) is read
/// at the start as it is: every procedure keeps its state, the file is
/// written back at the current versions, and the upgrade is logged.
#[test]
fn a_state_of_the_version_before_is_read_and_nothing_is_replaced() {
    let e = env("superseded-v19");
    let d = e.start();
    submit(&d, "pp-1", "openssl");
    submit(&d, "pp-2", "zlib1g");
    d.stop().unwrap();
    let mut v: Value = serde_json::from_slice(&std::fs::read(e.state_path()).unwrap()).unwrap();
    let mut exec: Value = serde_json::from_str(v["exec"].as_str().unwrap()).unwrap();
    assert_eq!(
        (&v["v"], &exec["v"]),
        (&Value::from(SAVED_VERSION), &Value::from(4))
    );
    assert!(exec.get("superseded_times").is_none());
    v["v"] = 19.into();
    exec["v"] = 3.into();
    v["exec"] = Value::from(serde_json::to_string(&exec).unwrap());
    std::fs::write(e.state_path(), serde_json::to_vec(&v).unwrap()).unwrap();
    let d = e.start();
    assert_eq!(state_of(&d, "pp-1"), Some(State::Pending));
    assert_eq!(state_of(&d, "pp-2"), Some(State::Pending));
    d.stop().unwrap();
    let up = events(&e, event_kind::STATE_UPGRADED);
    assert_eq!(up.len(), 1);
    assert_eq!(up[0]["data"]["from"], 19);
    let v: Value = serde_json::from_slice(&std::fs::read(e.state_path()).unwrap()).unwrap();
    assert_eq!(v["v"], SAVED_VERSION);
    assert_eq!(exec_state(&e)["v"], 4);
    // A state one version newer than this executor's is not read: the
    // executor waits, and approves and applies nothing.
    let mut newer = v.clone();
    newer["v"] = (SAVED_VERSION + 1).into();
    std::fs::write(e.state_path(), serde_json::to_vec(&newer).unwrap()).unwrap();
    let d = e.start();
    assert!(status(&d)
        .warnings
        .iter()
        .any(|w| w == "state_from_newer_version"));
    assert_eq!(
        show(&d, "pp-1").unwrap_err().code,
        "state_from_newer_version"
    );
    d.stop().unwrap();
}

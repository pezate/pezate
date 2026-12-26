// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! End to end at the daemon: a procedure with a script step (Level-B) is never
//! one pezate applies. `submit` refuses it (`level_b_unsupported`)
//! and stores nothing, so `show` and `approve` of its plan id stop at
//! `unknown_plan`. Mixed with a step the fences refuse, the first refusing
//! step in the procedure's order gives the code. A saved state that holds
//! one anyway is refused at start, so the check before running and the
//! loop that applies the steps never see it.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use pezate_exec::Shown;
use pezate_ipc::{AdminRequest, DataSection, Empty, ErrorBody, PlanRequest, ScriptBundle};
use pezate_plan_model::{hash_bytes, DataRef, FileStep, ScriptStep, Step, UnitAction, UnitStep};
use serde_json::Value;

use crate::server::Kind;
use crate::tests::{call, env, procedure_with, state_of, status, submit, HEAD};

const ID: &str = "pp-1";

fn bundle(step: u32) -> ScriptBundle {
    ScriptBundle {
        step,
        canon: "set -euo pipefail\nsystemctl reload -- nginx.service\n".into(),
        data: vec![DataSection {
            name: "d1".into(),
            content: "server_tokens off;\n".into(),
        }],
        human: "#!/bin/bash\nset -euo pipefail\nsystemctl reload nginx.service\n".into(),
    }
}

fn script_step(b: &ScriptBundle) -> Step {
    Step::LevelB(ScriptStep {
        canon_version: pezate_plan_model::LEVEL_B_CANON_VERSION.into(),
        canon_sha256: hash_bytes(b.canon.as_bytes()),
        canon_bytes: b.canon.len() as u64,
        human_sha256: hash_bytes(b.human.as_bytes()),
        human_bytes: b.human.len() as u64,
        data: b
            .data
            .iter()
            .map(|d| DataRef {
                name: d.name.clone(),
                sha256: hash_bytes(d.content.as_bytes()),
                bytes: d.content.len() as u64,
            })
            .collect(),
    })
}

/// A unit step the fixtures' (empty) unit allow list refuses.
fn unit_step() -> Step {
    Step::Unit(UnitStep {
        action: UnitAction::Restart,
        name: "nginx.service".into(),
    })
}

/// A file step the fixtures' (empty) file allow list refuses.
fn file_step() -> Step {
    Step::File(FileStep {
        path: "/etc/app/x.conf".into(),
        before_sha256: None,
        content: "x".into(),
    })
}

fn submit_bytes(
    d: &crate::Daemon,
    bytes: &[u8],
    scripts: Vec<ScriptBundle>,
) -> Result<Empty, ErrorBody> {
    call(
        d,
        Kind::Plan,
        &PlanRequest::Submit {
            plan: String::from_utf8(bytes.to_vec()).unwrap(),
            planner_audit_head: HEAD.into(),
            scripts,
            config_sha256: None,
            planner_audit_genesis: None,
        },
    )
}

fn show(d: &crate::Daemon, id: &str) -> Result<Shown, ErrorBody> {
    call(d, Kind::Admin, &AdminRequest::Show { plan_id: id.into() })
}

fn approve(d: &crate::Daemon, id: &str, plan_hash: &str) -> Result<pezate_ipc::State, ErrorBody> {
    call(
        d,
        Kind::Admin,
        &AdminRequest::Approve {
            plan_id: id.into(),
            plan_hash: plan_hash.into(),
            txn_hash: None,
            signature: "x".into(),
        },
    )
}

fn approve_dangerous(
    d: &crate::Daemon,
    id: &str,
    plan_hash: &str,
) -> Result<pezate_ipc::State, ErrorBody> {
    call(
        d,
        Kind::Admin,
        &AdminRequest::ApproveDangerous {
            plan_id: id.into(),
            plan_hash: plan_hash.into(),
            signature: "x".into(),
        },
    )
}

/// The codes of the `plan_refused` events in the log, in order.
fn refusals(e: &crate::tests::Env) -> Vec<String> {
    e.log_lines()
        .iter()
        .filter(|l| l["event"] == crate::event_kind::PLAN_REFUSED)
        .map(|l| l["data"]["code"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn a_procedure_with_a_script_step_cannot_be_shown_or_approved() {
    let e = env("l3-e2e");
    let d = e.start();
    let host = status(&d).host_id;
    let b = bundle(2);
    let bytes = procedure_with(&host, ID, "openssl", vec![script_step(&b)]);
    let hash = hash_bytes(&bytes);

    // Its scripts are right, so the step itself is what is refused.
    let err = submit_bytes(&d, &bytes, vec![b]).unwrap_err();
    assert_eq!(err.code, "level_b_unsupported");
    assert_eq!(err.detail, pezate_ipc::REFUSED_DETAIL);
    // Nothing kept: neither a procedure nor a hand-off.
    assert_eq!(state_of(&d, ID), None);
    assert!(status(&d).hand_offs.is_empty());

    // Show, approve and the second stage all stop at the unknown id,
    // with the executor's fixed detail.
    let err = show(&d, ID).unwrap_err();
    assert_eq!(
        (err.code.as_str(), err.detail.as_str()),
        ("unknown_plan", pezate_ipc::REFUSED_DETAIL)
    );
    let err = approve(&d, ID, &hash).unwrap_err();
    assert_eq!(
        (err.code.as_str(), err.detail.as_str()),
        ("unknown_plan", pezate_ipc::REFUSED_DETAIL)
    );
    let err: ErrorBody = call::<_, pezate_exec::ShownSecond>(
        &d,
        Kind::Admin,
        &AdminRequest::ShowSecond { plan_id: ID.into() },
    )
    .unwrap_err();
    assert_eq!(err.code, "unknown_plan");
    let err = approve_dangerous(&d, ID, &hash).unwrap_err();
    assert_eq!(err.code, "unknown_plan");
    // Still nothing.
    assert_eq!(state_of(&d, ID), None);
    d.stop().unwrap();
    assert_eq!(refusals(&e), ["level_b_unsupported"]);
}

/// The fences go through the steps in order, and the first that refuses
/// gives the code: a script step before an out-of-scope step is
/// `level_b_unsupported`, after it the other step's code. Either
/// way nothing is stored.
#[test]
fn a_mixed_procedure_is_refused_at_its_first_refusing_step() {
    let e = env("l3-mixed");
    let d = e.start();
    let host = status(&d).host_id;
    let b = bundle(2);
    let l3_first_unit =
        procedure_with(&host, "pp-1", "openssl", vec![script_step(&b), unit_step()]);
    let unit_first = procedure_with(
        &host,
        "pp-2",
        "openssl",
        vec![unit_step(), script_step(&bundle(3))],
    );
    let l3_first_file =
        procedure_with(&host, "pp-3", "openssl", vec![script_step(&b), file_step()]);
    let file_first = procedure_with(
        &host,
        "pp-4",
        "openssl",
        vec![file_step(), script_step(&bundle(3))],
    );

    let cases: [(&[u8], ScriptBundle, &str); 4] = [
        (&l3_first_unit, bundle(2), "level_b_unsupported"),
        (&unit_first, bundle(3), "unit_not_allowed"),
        (&l3_first_file, bundle(2), "level_b_unsupported"),
        (&file_first, bundle(3), "path_not_allowed"),
    ];
    for (bytes, b, want) in cases {
        assert_eq!(submit_bytes(&d, bytes, vec![b]).unwrap_err().code, want);
    }
    for id in ["pp-1", "pp-2", "pp-3", "pp-4"] {
        assert_eq!(state_of(&d, id), None, "{id}");
        assert_eq!(show(&d, id).unwrap_err().code, "unknown_plan", "{id}");
    }
    // The scripts are checked before any fence: without them, the
    // missing bundle is the code whatever the order.
    assert_eq!(
        submit_bytes(&d, &unit_first, vec![]).unwrap_err().code,
        "script_bundle_missing"
    );
    d.stop().unwrap();
    assert_eq!(
        refusals(&e),
        [
            "level_b_unsupported",
            "unit_not_allowed",
            "level_b_unsupported",
            "path_not_allowed",
            "script_bundle_missing",
        ]
    );
}

/// The only way a script step could reach the check before running or
/// the loop that applies the steps is a saved state that holds one: the
/// start refuses such a state, whatever the procedure's stage, so the
/// daemon does not run at all.
#[test]
fn a_saved_state_with_a_script_step_is_refused_at_start() {
    let e = env("l3-state");
    let d = e.start();
    let _: Empty = call(&d, Kind::Admin, &AdminRequest::Pause {}).unwrap();
    let host = status(&d).host_id;
    submit(&d, ID, "openssl");
    d.stop().unwrap();

    let saved = e.saved();
    assert!(crate::audit::check_saved(&saved));
    let exec: Value = serde_json::from_str(saved.exec.as_deref().unwrap()).unwrap();
    assert_eq!(exec["plans"][0]["proc"]["plan_id"], ID);
    // The same procedure with a script step, and its own hash.
    let bytes = procedure_with(&host, ID, "openssl", vec![script_step(&bundle(2))]);
    let put = |bytes: &[u8], state: &str| {
        let mut x = exec.clone();
        x["plans"][0]["proc"] = serde_json::from_slice(bytes).unwrap();
        x["plans"][0]["plan_hash"] = hash_bytes(bytes).into();
        x["plans"][0]["state"] = state.into();
        let mut s = saved.clone();
        s.exec = Some(x.to_string());
        s
    };
    let with = |state: &str| put(&bytes, state);
    // The unchanged state starts.
    let d = e.start();
    assert_eq!(state_of(&d, ID), Some(pezate_ipc::State::Pending));
    d.stop().unwrap();
    let good = std::fs::read(e.state_path()).unwrap();

    for state in ["pending", "approved", "running"] {
        // The daemon's own check of the state passes, so the refusal
        // below is the executor's.
        assert!(crate::audit::check_saved(&with(state)), "{state}");
        std::fs::write(e.state_path(), serde_json::to_vec(&with(state)).unwrap()).unwrap();
        match e.try_start() {
            // The executor's restore refuses it (check_stages).
            Err(err) => assert_eq!(
                (err.code, err.detail),
                ("restore_failed", Some("bad_state")),
                "{state}"
            ),
            Ok(d) => {
                d.stop().unwrap();
                panic!("started with a script step in a {state} procedure");
            }
        }
        // The executor's part is left as it was: nothing dropped or
        // changed. (The daemon's log fields may move: the refused start
        // is itself logged.)
        assert!(e.saved().exec == with(state).exec, "{state}");
    }
    // The same edit with another step in place of the script step
    // starts: the refusal above is for the script step.
    let unit = procedure_with(&host, ID, "openssl", vec![unit_step()]);
    std::fs::write(
        e.state_path(),
        serde_json::to_vec(&put(&unit, "pending")).unwrap(),
    )
    .unwrap();
    let d = e.start();
    assert_eq!(state_of(&d, ID), Some(pezate_ipc::State::Pending));
    d.stop().unwrap();
    // Put back, it starts again.
    std::fs::write(e.state_path(), good).unwrap();
    let d = e.start();
    assert_eq!(state_of(&d, ID), Some(pezate_ipc::State::Pending));
    d.stop().unwrap();
}

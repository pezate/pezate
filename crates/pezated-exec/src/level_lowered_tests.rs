// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! A lowered protection level in the daemon: a start with a lower
//! effective `[host] protection_level` than the previous start (read
//! from the chained audit log) makes the `approved`, `awaiting_second`
//! and `pending` procedures `invalid` with `protection_level_lowered`,
//! and `protection_level_changed` counts them by state. So does, at any
//! start, a procedure accepted under a higher level than the one in
//! force, or with no level recorded. A raised level and the same level
//! make nothing `invalid`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::fs::PermissionsExt;

use pezate_ipc::{AdminRequest, AuditRequest, Empty, ErrorBody, PlanRequest, State};
use serde_json::{json, Value};

use crate::server::Kind;
use crate::tests::{
    approve, call, call_when_free, env, procedure, state_of, status, submit, wait_done,
    write_polkit_applied, Env, HEAD, HOST_PL1,
};
use crate::Daemon;

/// The fixtures' configuration with the host declared `level`, and the
/// polkit record made from it.
fn set_level(e: &Env, level: &str) -> Vec<u8> {
    let bytes = HOST_PL1.replace("PL1", level).into_bytes();
    let p = e.root.join("etc/pezate.toml");
    std::fs::write(&p, &bytes).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    write_polkit_applied(&e.root.join("etc"), &bytes);
    bytes
}

fn events(e: &Env, kind: &str) -> Vec<Value> {
    e.log_lines()
        .into_iter()
        .filter(|l| l["event"] == kind)
        .map(|l| l["data"].clone())
        .collect()
}

/// Rewrite the executor's state inside the saved state file.
fn edit_exec(e: &Env, f: impl FnOnce(&mut Value)) {
    let mut v: Value = serde_json::from_slice(&std::fs::read(e.state_path()).unwrap()).unwrap();
    let mut exec: Value = serde_json::from_str(v["exec"].as_str().unwrap()).unwrap();
    f(&mut exec);
    v["exec"] = Value::from(serde_json::to_string(&exec).unwrap());
    std::fs::write(e.state_path(), serde_json::to_vec(&v).unwrap()).unwrap();
}

/// The executor's state inside the saved state file.
fn exec_state(e: &Env) -> Value {
    let v: Value = serde_json::from_slice(&std::fs::read(e.state_path()).unwrap()).unwrap();
    serde_json::from_str(v["exec"].as_str().unwrap()).unwrap()
}

/// Submit a procedure the auditor did not review: its first approval
/// leaves it `awaiting_second`.
fn submit_not_reviewed(d: &Daemon, id: &str) {
    let bytes = procedure(&status(d).host_id, id, &crate::tests::pkg(1));
    let _: pezate_ipc::Submitted = call_when_free(
        d,
        Kind::Plan,
        &PlanRequest::Submit {
            plan: String::from_utf8(bytes.clone()).unwrap(),
            planner_audit_head: HEAD.into(),
            scripts: vec![],
            config_sha256: None,
            planner_audit_genesis: None,
        },
    )
    .unwrap();
    let _: Empty = call_when_free(
        d,
        Kind::Audit,
        &AuditRequest::Result {
            plan_id: id.into(),
            plan_hash: pezate_plan_model::hash_bytes(&bytes),
            outcome: pezate_ipc::AuditOutcome::NotReviewed,
            reason: Some(pezate_ipc::NotReviewedReason::AiDisabled),
            marks: vec![],
            request_sha256: None,
            answer_sha256: None,
        },
    )
    .unwrap();
}

/// pp-1 `approved` (held by a pause), pp-2 `awaiting_second`, pp-3
/// `pending`, on a host declared `level`; then stopped.
fn three_waiting(e: &Env, level: &str) {
    set_level(e, level);
    let d = e.start();
    let _: Empty = call(&d, Kind::Admin, &AdminRequest::Pause {}).unwrap();
    submit(&d, "pp-1", "openssl");
    assert_eq!(approve(&d, &e.key, "pp-1"), State::Approved);
    submit_not_reviewed(&d, "pp-2");
    assert_eq!(approve(&d, &e.key, "pp-2"), State::AwaitingSecond);
    submit(&d, "pp-3", &crate::tests::pkg(0));
    assert_eq!(state_of(&d, "pp-3"), Some(State::Pending));
    d.stop().unwrap();
}

fn states(d: &Daemon) -> [Option<State>; 3] {
    ["pp-1", "pp-2", "pp-3"].map(|id| state_of(d, id))
}

const WAITING: [Option<State>; 3] = [
    Some(State::Approved),
    Some(State::AwaitingSecond),
    Some(State::Pending),
];

/// Protect-1 to Protect-0: the same level first changes nothing; the
/// lowered level makes the three `invalid`, each logged with the reason
/// before the event that counts them; they are not shown, approved or
/// run again; the next start logs nothing more.
#[test]
fn a_lowered_level_invalidates_what_waited_and_counts_it() {
    let e = env("level-lowered");
    three_waiting(&e, "PL1");
    // The same level: nothing changes, nothing is logged.
    let d = e.start();
    assert_eq!(states(&d), WAITING);
    d.stop().unwrap();
    assert!(events(&e, "protection_level_changed").is_empty());

    let bytes = set_level(&e, "PL0");
    // The fake host's approval ids start again at each start; forget the
    // ones used before, so that a new approval can be made below.
    edit_exec(&e, |exec| exec["used_ids"] = json!({}));
    let d = e.start();
    assert_eq!(states(&d), [Some(State::Invalid); 3]);
    let got = events(&e, "protection_level_changed");
    assert_eq!(got.len(), 1);
    assert_eq!(
        got[0],
        json!({
            "op": "start",
            "before": "PL1",
            "after": "PL0",
            "lowered": true,
            "invalidated": {"approved": 1, "awaiting_second": 1, "pending": 1},
            "invalidated_count": 3,
            "config_sha256": pezate_plan_model::config_hash::sha256(&bytes),
        })
    );
    let lines = e.log_lines();
    let invalid: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, l)| l["event"] == "state_changed" && l["data"]["to"] == "invalid")
        .map(|(i, _)| i)
        .collect();
    assert_eq!(invalid.len(), 3);
    let event = lines
        .iter()
        .position(|l| l["event"] == "protection_level_changed")
        .unwrap();
    for i in invalid {
        assert_eq!(
            lines[i]["data"]["reason"],
            pezate_exec::PROTECTION_LEVEL_LOWERED
        );
        assert!(i < event);
    }

    // The existing refusals; nothing runs once the pause ends.
    let refused = |req: &AdminRequest| {
        let r: Result<Value, ErrorBody> = call(&d, Kind::Admin, req);
        r.expect_err("refused").code
    };
    for id in ["pp-1", "pp-3"] {
        assert_eq!(
            refused(&AdminRequest::Show { plan_id: id.into() }),
            "not_pending"
        );
    }
    assert_eq!(
        refused(&AdminRequest::ShowSecond {
            plan_id: "pp-2".into()
        }),
        "not_awaiting_second"
    );
    let _: Empty = call(&d, Kind::Admin, &AdminRequest::Resume {}).unwrap();
    // A procedure submitted and approved now runs; the old ones (for
    // other packages) never do.
    submit(&d, "pp-4", "zlib1g");
    assert_eq!(approve(&d, &e.key, "pp-4"), State::Approved);
    wait_done(&e, &d, &["pp-4"]);
    assert_eq!(states(&d), [Some(State::Invalid); 3]);
    d.stop().unwrap();
    let applied: Vec<String> = e
        .seen
        .lock()
        .unwrap()
        .log
        .iter()
        .filter(|l| l.starts_with("apply"))
        .cloned()
        .collect();
    assert_eq!(applied, ["apply zlib1g"]);

    // The next start logs nothing more.
    let d = e.start();
    assert_eq!(states(&d), [Some(State::Invalid); 3]);
    d.stop().unwrap();
    assert_eq!(events(&e, "protection_level_changed").len(), 1);
}

/// Protect-0 to Protect-1: logged as not lowered with nothing counted,
/// and the three keep their states. Back to Protect-0: the previous
/// start, as the audit log tells, ran at Protect-1, so the three become
/// `invalid` although each was accepted under Protect-0.
#[test]
fn a_raised_level_invalidates_nothing_and_the_way_back_does() {
    let e = env("level-raised");
    three_waiting(&e, "PL0");
    set_level(&e, "PL1");
    let d = e.start();
    assert_eq!(states(&d), WAITING);
    d.stop().unwrap();
    let got = events(&e, "protection_level_changed");
    assert_eq!(got.len(), 1);
    assert_eq!(got[0]["before"], "PL0");
    assert_eq!(got[0]["after"], "PL1");
    assert_eq!(got[0]["lowered"], false);
    assert_eq!(
        got[0]["invalidated"],
        json!({"approved": 0, "awaiting_second": 0, "pending": 0})
    );
    assert_eq!(got[0]["invalidated_count"], 0);
    assert!(!e
        .log_lines()
        .iter()
        .any(|l| l["event"] == "state_changed" && l["data"]["to"] == "invalid"));
    for p in exec_state(&e)["plans"].as_array().unwrap() {
        assert_eq!(p["protection_level"], "PL0");
    }

    set_level(&e, "PL0");
    let d = e.start();
    assert_eq!(states(&d), [Some(State::Invalid); 3]);
    d.stop().unwrap();
    let got = events(&e, "protection_level_changed");
    assert_eq!(got.len(), 2);
    assert_eq!(got[1]["before"], "PL1");
    assert_eq!(got[1]["after"], "PL0");
    assert_eq!(got[1]["lowered"], true);
    assert_eq!(got[1]["invalidated_count"], 3);
}

/// A start with the lower level that stopped after writing its
/// `daemon_start` and before its changes were saved: the audit log says
/// the previous start already ran at the lower level, the saved state
/// still holds the three as they waited. The next start makes them
/// `invalid` all the same, from the level each one recorded, and logs
/// the counts.
#[test]
fn a_start_that_stopped_before_saving_does_not_let_a_procedure_through() {
    let e = env("level-crash");
    three_waiting(&e, "PL1");
    let waiting = exec_state(&e)["plans"].clone();
    set_level(&e, "PL0");
    let d = e.start();
    assert_eq!(states(&d), [Some(State::Invalid); 3]);
    d.stop().unwrap();
    assert_eq!(events(&e, "protection_level_changed").len(), 1);
    // As if that start's state changes had never been saved.
    edit_exec(&e, |exec| exec["plans"] = waiting);
    let d = e.start();
    assert_eq!(states(&d), [Some(State::Invalid); 3]);
    d.stop().unwrap();
    let got = events(&e, "protection_level_changed");
    assert_eq!(got.len(), 2);
    assert_eq!(got[1]["before"], "PL0");
    assert_eq!(got[1]["after"], "PL0");
    assert_eq!(got[1]["lowered"], false);
    assert_eq!(
        got[1]["invalidated"],
        json!({"approved": 1, "awaiting_second": 1, "pending": 1})
    );
    let log = e.seen.lock().unwrap().log.clone();
    assert!(!log.iter().any(|l| l.starts_with("apply")), "{log:?}");
}

/// A state saved before procedures recorded their level: at the first
/// start that reads it, the same level as before, the three become
/// `invalid` (nothing says which level they were accepted under).
#[test]
fn a_procedure_with_no_recorded_level_is_invalidated() {
    let e = env("level-unrecorded");
    three_waiting(&e, "PL1");
    edit_exec(&e, |exec| {
        for p in exec["plans"].as_array_mut().unwrap() {
            assert_eq!(p["protection_level"], "PL1");
            p.as_object_mut().unwrap().remove("protection_level");
        }
    });
    let d = e.start();
    assert_eq!(states(&d), [Some(State::Invalid); 3]);
    d.stop().unwrap();
    let got = events(&e, "protection_level_changed");
    assert_eq!(got.len(), 1);
    assert_eq!(got[0]["before"], "PL1");
    assert_eq!(got[0]["after"], "PL1");
    assert_eq!(got[0]["lowered"], false);
    assert_eq!(got[0]["invalidated_count"], 3);
}

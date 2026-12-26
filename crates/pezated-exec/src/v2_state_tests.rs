// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! A state saved by version 2, before the auditor's result had its
//! current shape: it loads, no old auditor mark list counts as a review,
//! and no old stage-1 record is trusted. A procedure approved but not yet
//! run goes back to `pending` and must be approved again.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use pezate_exec::Shown;
use pezate_ipc::{
    AdminRequest, AuditOutcome, AuditRequest, Empty, ErrorBody, NotReviewedReason, PendingPlan,
    PlanRequest, State,
};
use pezate_plan_model as plan;
use serde_json::{json, Value};

use crate::audit::SAVED_VERSION;
use crate::server::Kind;
use crate::tests::{approve, call, env, procedure, state_of, status, Env, Fake, HEAD};
use crate::Daemon;

fn submit_only(d: &Daemon, id: &str) -> String {
    // A package for each id: a newer procedure for the package of one
    // that waits would replace it, or be refused.
    let pkg = match id {
        "pp-b" => "zlib1g".to_string(),
        "pp-c" => crate::tests::pkg(0),
        _ => "openssl".to_string(),
    };
    let bytes = procedure(&status(d).host_id, id, &pkg);
    let _: Empty = call(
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
    plan::hash_bytes(&bytes)
}

fn result(d: &Daemon, id: &str, hash: &str, outcome: AuditOutcome, r: Option<NotReviewedReason>) {
    let _: Empty = call(
        d,
        Kind::Audit,
        &AuditRequest::Result {
            plan_id: id.into(),
            plan_hash: hash.into(),
            outcome,
            reason: r,
            marks: vec![],
            request_sha256: None,
            answer_sha256: None,
        },
    )
    .unwrap();
}

fn state_value(e: &Env) -> Value {
    serde_json::from_slice(&std::fs::read(e.state_path()).unwrap()).unwrap()
}

fn plans_of(state: &Value) -> Value {
    serde_json::from_str(state["exec"].as_str().unwrap()).unwrap()
}

/// Rewrite the saved state as version 2 wrote it: the old auditor mark
/// list, stage-1 records without the audit outcome, and no notice counter.
fn as_version_2(e: &Env, old_marks: &[(&str, Value)], issued_to: &str) -> Value {
    let mut v = state_value(e);
    v["v"] = Value::from(2);
    v.as_object_mut().unwrap().remove("audit_notice_seq");
    let mut exec = plans_of(&v);
    let mut old_record = Value::Null;
    for p in exec["plans"].as_array_mut().unwrap() {
        let id = p["proc"]["plan_id"].as_str().unwrap().to_string();
        let marks = old_marks
            .iter()
            .find(|(i, _)| *i == id)
            .map_or(Value::Null, |(_, m)| m.clone());
        p["auditor"] = marks;
        if let Some(pair) = p["stage1"].as_array_mut() {
            let rec = pair[0].as_object_mut().unwrap();
            assert!(rec.remove("audit_outcome").is_some());
            rec.remove("audit_reason");
            old_record = pair[0].clone();
        }
    }
    // A record handed out by `show`, in the old shape too.
    for p in exec["plans"].as_array_mut().unwrap() {
        if p["proc"]["plan_id"] == issued_to {
            let mut rec = old_record.clone();
            rec["plan_id"] = Value::from(issued_to);
            p["issued"] = rec;
            p["issued_at"] = Value::from("2026-01-01T00:00:00Z");
        }
    }
    // The fake host's approval ids start again at each start; the ones
    // used before are forgotten so a new approval can be made below.
    exec["used_ids"] = json!({});
    v["exec"] = Value::from(serde_json::to_string(&exec).unwrap());
    std::fs::write(e.state_path(), serde_json::to_vec(&v).unwrap()).unwrap();
    v
}

fn refused(d: &Daemon, req: &AdminRequest) -> String {
    let r: Result<Value, ErrorBody> = call(d, Kind::Admin, req);
    r.expect_err("refused").code
}

#[test]
fn a_version_2_state_loads_with_no_review_and_no_trusted_approval() {
    let e = env("v2-state");
    let d = e.start();
    // pp-a: only submitted. Its old mark list is written below.
    let hash_a = submit_only(&d, "pp-a");
    // pp-b: approved at stage 1, waiting for stage 2.
    let hash_b = submit_only(&d, "pp-b");
    result(
        &d,
        "pp-b",
        &hash_b,
        AuditOutcome::NotReviewed,
        Some(NotReviewedReason::AiDisabled),
    );
    assert_eq!(approve(&d, &e.key, "pp-b"), State::AwaitingSecond);
    // pp-c: approved, held by the pause so it does not run.
    let _: Empty = call(&d, Kind::Admin, &AdminRequest::Pause {}).unwrap();
    let hash_c = submit_only(&d, "pp-c");
    result(&d, "pp-c", &hash_c, AuditOutcome::NoLevelBSteps, None);
    assert_eq!(approve(&d, &e.key, "pp-c"), State::Approved);
    d.stop().unwrap();

    as_version_2(
        &e,
        &[
            ("pp-a", json!([1])),
            ("pp-b", json!([])),
            ("pp-c", json!([1, 2])),
        ],
        "pp-a",
    );
    let d = e.start();
    // Nothing is trusted: every procedure waits for the auditor and for
    // an approval made from now on.
    for id in ["pp-a", "pp-b", "pp-c"] {
        assert_eq!(state_of(&d, id), Some(State::Pending), "{id}");
        assert_eq!(
            refused(&d, &AdminRequest::Show { plan_id: id.into() }),
            "audit_missing"
        );
    }
    for (id, hash) in [("pp-a", &hash_a), ("pp-b", &hash_b), ("pp-c", &hash_c)] {
        let approve = AdminRequest::Approve {
            plan_id: id.into(),
            plan_hash: hash.clone(),
            txn_hash: None,
            signature: e.key.sign(b"an old record"),
        };
        assert_eq!(refused(&d, &approve), "audit_missing", "{id}");
    }
    // The auditor is asked again for each of them.
    let waiting: Vec<PendingPlan> = call(&d, Kind::Audit, &AuditRequest::Pending {}).unwrap();
    let ids: Vec<&str> = waiting.iter().map(|p| p.plan_id.as_str()).collect();
    assert_eq!(ids, ["pp-a", "pp-b", "pp-c"]);
    // A new result, then a new approval, work as for any procedure.
    result(&d, "pp-c", &hash_c, AuditOutcome::NoLevelBSteps, None);
    let shown: Shown = call(
        &d,
        Kind::Admin,
        &AdminRequest::Show {
            plan_id: "pp-c".into(),
        },
    )
    .unwrap();
    assert!(shown.record.contains("audit_outcome"));
    assert_eq!(approve(&d, &e.key, "pp-c"), State::Approved);
    d.stop().unwrap();

    // The start logged where the state came from and what it reset.
    let up: Vec<Value> = e
        .log_lines()
        .into_iter()
        .filter(|l| l["event"] == "state_upgraded")
        .collect();
    assert_eq!(up.len(), 1);
    assert_eq!(up[0]["data"]["from"], 2);
    // Named by plan hash, with the count.
    assert_eq!(up[0]["data"]["reset"], json!([hash_b, hash_c]));
    assert_eq!(up[0]["data"]["reset_count"], 2);
    // Written back as the current version, the old fields gone.
    let v = state_value(&e);
    assert_eq!(v["v"], SAVED_VERSION);
    let exec = plans_of(&v);
    for p in exec["plans"].as_array().unwrap() {
        if p["proc"]["plan_id"] != "pp-c" {
            assert!(p["auditor"].is_null());
            assert!(p["stage1"].is_null());
            assert!(p["issued"].is_null());
        }
        assert!(p["stage2"].is_null());
    }
}

#[test]
fn a_version_2_auditor_field_of_another_shape_is_refused() {
    let e = env("v2-bad-auditor");
    let d = e.start();
    submit_only(&d, "pp-a");
    d.stop().unwrap();
    as_version_2(&e, &[("pp-a", json!({ "outcome": "reviewed" }))], "none");
    let seen = e.seen.clone();
    let r = crate::start(e.opts.clone(), move |_, _| Ok(Fake::new(seen)));
    assert_eq!(r.err().unwrap().code, "state_invalid");
}

#[test]
fn a_version_2_approval_of_a_procedure_that_ran_is_dropped_and_its_state_kept() {
    let old = json!({
        "plans": [
            {
                "proc": { "plan_id": "pp-done" },
                "state": "done",
                "auditor": [3],
                "issued": null,
                "stage1": [{ "stage": 1 }, [1, 2]],
                "stage2": [3],
                "approved_seq": 7,
                "approved_at": "2026-01-01T00:00:00Z"
            },
            {
                "proc": { "plan_id": "pp-second" },
                "plan_hash": "sha256:second",
                "state": "awaiting_second",
                "auditor": [],
                "issued": null,
                "stage1": [{ "stage": 1 }, [1, 2]],
                "stage2": null,
                "approved_seq": 8,
                "approved_at": null
            }
        ]
    });
    let (bytes, reset) = pezate_exec::upgrade_v2_state(&serde_json::to_vec(&old).unwrap()).unwrap();
    assert_eq!(reset, ["sha256:second"]);
    let new: Value = serde_json::from_slice(&bytes).unwrap();
    let done = &new["plans"][0];
    assert_eq!(done["state"], "done");
    assert_eq!(done["approved_seq"], 7);
    assert_eq!(done["approved_at"], "2026-01-01T00:00:00Z");
    for p in new["plans"].as_array().unwrap() {
        assert!(p["auditor"].is_null());
        assert!(p["stage1"].is_null());
        assert!(p["stage2"].is_null());
    }
    let second = &new["plans"][1];
    assert_eq!(second["state"], "pending");
    assert_eq!(second["approved_seq"], 0);
    // Not a state of version 2 or of any version: refused.
    for bad in [json!([]), json!({ "plans": {} }), json!({ "plans": [1] })] {
        let r = pezate_exec::upgrade_v2_state(&serde_json::to_vec(&bad).unwrap());
        assert_eq!(r.err().unwrap().code, "bad_state");
    }
}

/// A procedure approved under version 2 goes back to `pending` with no
/// auditor result: the start writes the notice so that the auditor is
/// asked at once, not at its timer.
#[test]
fn a_start_after_an_upgrade_that_reset_plans_writes_the_notice() {
    let e = env("v2-notice");
    let d = e.start();
    let _: Empty = call(&d, Kind::Admin, &AdminRequest::Pause {}).unwrap();
    let hash = submit_only(&d, "pp-c");
    result(&d, "pp-c", &hash, AuditOutcome::NoLevelBSteps, None);
    assert_eq!(approve(&d, &e.key, "pp-c"), State::Approved);
    d.stop().unwrap();
    as_version_2(&e, &[("pp-c", json!([1]))], "none");
    let notice = e.opts.audit_notice.clone();
    std::fs::remove_file(&notice).unwrap();
    let d = e.start();
    assert_eq!(state_of(&d, "pp-c"), Some(State::Pending));
    // `show` goes through the core after the start's notice.
    assert_eq!(
        refused(
            &d,
            &AdminRequest::Show {
                plan_id: "pp-c".into()
            }
        ),
        "audit_missing"
    );
    // The counter as saved: version 2 had none, so 0.
    assert_eq!(std::fs::read(&notice).unwrap(), b"0\n");
    d.stop().unwrap();
}

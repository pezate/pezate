// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Through the sockets:
//!
//! - The genesis value of the planner's audit chain that `submit`
//!   carries is remembered; another one is logged as
//!   `audit_chain_restarted` and shown by `status`, and refuses nothing.
//! - The services restarted during a run by something other than
//!   the procedure are logged (`units_restarted_outside`) and listed with
//!   the procedure, also when the run fails and rolls back (logged
//!   before the change to `rolling_back`).

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use pezate_ipc::{AuditRequest, PlanRequest, State};
use serde_json::{json, Value};

use crate::server::Kind;
use crate::tests::{approve, call, env, list, procedure, status, wait_done, Env, CLOCK, HEAD};

const G1: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const G2: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
const G3: &str = "sha256:3333333333333333333333333333333333333333333333333333333333333333";

/// Submit `id` for `host_id` with `genesis`; the answer's error code, if
/// refused. Accepted plans get the auditor's (empty) result.
fn submit_chained(
    d: &crate::Daemon,
    host_id: &str,
    id: &str,
    genesis: Option<&str>,
) -> Option<String> {
    let bytes = procedure(host_id, id, "openssl");
    let r: Result<pezate_ipc::Empty, _> = call(
        d,
        Kind::Plan,
        &PlanRequest::Submit {
            plan: String::from_utf8(bytes.clone()).unwrap(),
            planner_audit_head: HEAD.into(),
            scripts: vec![],
            config_sha256: None,
            planner_audit_genesis: genesis.map(str::to_string),
        },
    );
    if let Err(e) = r {
        return Some(e.code);
    }
    let _: pezate_ipc::Empty = call(
        d,
        Kind::Audit,
        &AuditRequest::Result {
            plan_id: id.into(),
            plan_hash: pezate_plan_model::hash_bytes(&bytes),
            outcome: pezate_ipc::AuditOutcome::NoLevelBSteps,
            reason: None,
            marks: vec![],
            request_sha256: None,
            answer_sha256: None,
        },
    )
    .unwrap();
    None
}

fn events<'a>(lines: &'a [Value], kind: &str) -> Vec<&'a Value> {
    lines.iter().filter(|l| l["event"] == kind).collect()
}

fn position(lines: &[Value], f: impl Fn(&Value) -> bool) -> usize {
    lines.iter().position(f).unwrap()
}

#[test]
fn a_new_planner_chain_is_logged_and_shown_not_refused() {
    let e = env("chain");
    let d = e.start();
    let host = status(&d).host_id;

    // The first genesis is only remembered.
    assert_eq!(submit_chained(&d, &host, "pp-1", Some(G1)), None);
    // The same again, and none at all (an older planner): nothing.
    assert_eq!(submit_chained(&d, &host, "pp-2", Some(G1)), None);
    assert_eq!(submit_chained(&d, &host, "pp-3", None), None);
    let lines = e.log_lines();
    assert!(events(&lines, "audit_chain_restarted").is_empty());
    let s = status(&d);
    assert_eq!(s.planner_chain_restarted_at, None);
    assert!(s.warnings.is_empty(), "{:?}", s.warnings);
    // The accepted plan's event names the chain beside the head.
    let first = events(&lines, "plan_accepted")[0];
    assert_eq!(first["data"]["planner_audit_genesis"], G1);
    assert_eq!(first["data"]["planner_audit_head"], HEAD);

    // Another genesis: logged, shown, and the plan is still accepted.
    e.seen.lock().unwrap().clock = 60;
    let at = pezate_ipc::utc::format(pezate_ipc::utc::parse(CLOCK).unwrap() + 60);
    assert_eq!(submit_chained(&d, &host, "pp-4", Some(G2)), None);
    assert_eq!(
        list(&d)
            .iter()
            .find(|p| p.plan_id == "pp-4")
            .map(|p| p.state),
        Some(State::Pending)
    );
    let lines = e.log_lines();
    let restarted = events(&lines, "audit_chain_restarted");
    assert_eq!(restarted.len(), 1);
    let data = &restarted[0]["data"];
    let hash = pezate_plan_model::hash_bytes(&procedure(&host, "pp-4", "openssl"));
    assert_eq!(data["old_genesis"], G1);
    assert_eq!(data["new_genesis"], G2);
    assert_eq!(data["at"], json!(at));
    assert_eq!(data["plan_hash"], json!(hash));
    assert_eq!(data["op"], "submit");
    // Before the plan's own event, and never a plan id.
    let r = position(&lines, |l| l["event"] == "audit_chain_restarted");
    let a = position(&lines, |l| {
        l["event"] == "plan_accepted" && l["data"]["plan_hash"] == json!(hash)
    });
    assert!(r < a, "{r} {a}");
    assert!(!restarted[0].to_string().contains("pp-4"));
    let s = status(&d);
    assert_eq!(s.planner_chain_restarted_at.as_deref(), Some(at.as_str()));
    assert_eq!(s.warnings, [pezate_ipc::warning::PLANNER_CHAIN_RESTARTED]);

    // Kept across a restart of the executor.
    d.stop().unwrap();
    let d = e.start();
    let s = status(&d);
    assert_eq!(s.planner_chain_restarted_at.as_deref(), Some(at.as_str()));
    assert_eq!(s.warnings, [pezate_ipc::warning::PLANNER_CHAIN_RESTARTED]);

    // A plan refused for its own reason still records a new chain first.
    assert_eq!(
        submit_chained(&d, "fedcba9876543210fedcba9876543210", "pp-5", Some(G3)),
        Some("wrong_host".to_string())
    );
    let lines = e.log_lines();
    let restarted = events(&lines, "audit_chain_restarted");
    assert_eq!(restarted.len(), 2);
    assert_eq!(restarted[1]["data"]["old_genesis"], G2);
    assert_eq!(restarted[1]["data"]["new_genesis"], G3);
    let r = position(&lines, |l| {
        l["event"] == "audit_chain_restarted" && l["data"]["new_genesis"] == G3
    });
    let refused = position(&lines, |l| l["event"] == "plan_refused");
    assert!(r < refused);
    d.stop().unwrap();
}

/// Run `pp-1` to `done` on a machine whose service timestamps can be read.
fn run_one(e: &Env) -> (crate::Daemon, Vec<Value>) {
    let d = e.start();
    let host = status(&d).host_id;
    assert_eq!(submit_chained(&d, &host, "pp-1", None), None);
    assert_eq!(approve(&d, &e.key, "pp-1"), State::Approved);
    wait_done(e, &d, &["pp-1"]);
    let lines = e.log_lines();
    (d, lines)
}

#[test]
fn units_restarted_outside_are_logged_and_listed() {
    let e = env("outside");
    {
        let mut s = e.seen.lock().unwrap();
        s.unit_times = Some(vec![
            ("cron.service".into(), 5),
            ("nginx.service".into(), 7),
        ]);
        s.restart_on_apply = vec!["cron.service".into()];
    }
    let (d, lines) = run_one(&e);
    let ev = events(&lines, "units_restarted_outside");
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0]["data"]["units"], json!(["cron.service"]));
    assert_eq!(ev[0]["data"]["count"], 1);
    assert!(ev[0]["data"].get("skipped").is_none());
    assert_eq!(ev[0]["data"]["op"], "run");
    // Just before the state change to `verifying`; the run went on.
    let u = position(&lines, |l| l["event"] == "units_restarted_outside");
    let v = position(&lines, |l| {
        l["event"] == "state_changed" && l["data"]["to"] == "verifying"
    });
    assert!(u < v, "{u} {v}");
    assert!(!lines
        .iter()
        .any(|l| l["event"] == "state_changed" && l["data"]["to"] == "rolling_back"));
    let p = list(&d).into_iter().find(|p| p.plan_id == "pp-1").unwrap();
    assert_eq!(p.state, State::Done);
    let r = p.units_restarted_outside.unwrap();
    assert_eq!(r.units, ["cron.service"]);
    assert_eq!(r.count, 1);
    assert_eq!(r.skipped, None);
    d.stop().unwrap();
}

#[test]
fn nothing_restarted_and_a_host_that_cannot_tell_log_nothing() {
    for times in [Some(vec![("cron.service".to_string(), 5)]), None] {
        let e = env("noutside");
        e.seen.lock().unwrap().unit_times = times;
        let (d, lines) = run_one(&e);
        assert!(events(&lines, "units_restarted_outside").is_empty());
        let p = list(&d).into_iter().find(|p| p.plan_id == "pp-1").unwrap();
        assert_eq!(p.state, State::Done);
        assert_eq!(p.units_restarted_outside, None);
        d.stop().unwrap();
    }
}

#[test]
fn too_many_units_is_logged_as_skipped() {
    let e = env("toomany");
    e.seen.lock().unwrap().unit_times = Some(
        (0..=pezate_exec::MAX_TIMESTAMPED_UNITS)
            .map(|i| (format!("u{i}.service"), 1))
            .collect(),
    );
    let (d, lines) = run_one(&e);
    let ev = events(&lines, "units_restarted_outside");
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0]["data"]["skipped"], pezate_exec::TOO_MANY_UNITS);
    assert_eq!(ev[0]["data"]["count"], 0);
    assert!(ev[0]["data"].get("units").is_none());
    d.stop().unwrap();
}

#[test]
fn units_restarted_outside_are_logged_before_a_rollback() {
    use pezate_exec_host::systemd_actions::JobResult;
    let e = env("outside-fail");
    {
        let mut s = e.seen.lock().unwrap();
        s.unit_times = Some(vec![
            ("cron.service".into(), 5),
            ("nginx.service".into(), 7),
        ]);
        s.restart_on_apply = vec!["cron.service".into()];
        // The apply works but closes a port: the first check fails.
        s.sim_apply_ok = true;
        s.close_ports_on_apply = true;
    }
    let d = e.start_sim(e.sim(JobResult::Done, "rolled_back"));
    let host = status(&d).host_id;
    assert_eq!(submit_chained(&d, &host, "pp-1", None), None);
    assert_eq!(approve(&d, &e.key, "pp-1"), State::Approved);
    crate::tests::wait_for("rolled back", || {
        crate::tests::state_of(&d, "pp-1") == Some(State::AwaitingReboot)
    });
    let p = list(&d).into_iter().find(|p| p.plan_id == "pp-1").unwrap();
    let r = p.units_restarted_outside.unwrap();
    assert_eq!(r.units, ["cron.service"]);
    assert_eq!(r.count, 1);
    d.stop().unwrap();
    let lines = e.log_lines();
    let ev = events(&lines, "units_restarted_outside");
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0]["data"]["units"], json!(["cron.service"]));
    let u = position(&lines, |l| l["event"] == "units_restarted_outside");
    let rb = position(&lines, |l| {
        l["event"] == "state_changed" && l["data"]["to"] == "rolling_back"
    });
    assert!(u < rb, "{u} {rb}");
    let seen = e.seen.lock().unwrap();
    assert!(seen
        .log
        .iter()
        .any(|l| l.starts_with("start pezate-rollback@")));
}

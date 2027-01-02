// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The state file's version: the current and older versions parsed
//! strictly, an older one completed with defaults, and a state from a
//! newer version (an update of pezate rolled back) that makes the daemon
//! wait without writing anything.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use pezate_exec::Shown;
use pezate_ipc::{AdminRequest, AuditRequest, ErrorBody, PlanRequest};
use serde_json::Value;

use crate::audit::SAVED_VERSION;
use crate::server::Kind;
use crate::tests::{call, env, procedure, status, submit, Env, Fake, HEAD};

const NEWER: &str = pezate_ipc::warning::STATE_FROM_NEWER_VERSION;

fn try_start(e: &Env) -> Result<crate::Daemon, crate::StartError> {
    let seen = e.seen.clone();
    crate::start(e.opts.clone(), move |_, _| Ok(Fake::new(seen)))
}

fn state_value(e: &Env) -> Value {
    serde_json::from_slice(&std::fs::read(e.state_path()).unwrap()).unwrap()
}

fn write_state(e: &Env, v: &Value) {
    std::fs::write(e.state_path(), serde_json::to_vec(v).unwrap()).unwrap();
}

/// Every file below `dir`, with its bytes.
fn files(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        for ent in std::fs::read_dir(&d).unwrap() {
            let p = ent.unwrap().path();
            let m = std::fs::symlink_metadata(&p).unwrap();
            if m.is_dir() {
                todo.push(p);
            } else {
                out.insert(p.clone(), std::fs::read(&p).unwrap());
            }
        }
    }
    out
}

#[test]
fn the_current_version_is_written_and_parsed_strictly() {
    let e = env("ver-current");
    let d = e.start();
    d.stop().unwrap();
    let mut v = state_value(&e);
    assert_eq!(v["v"], SAVED_VERSION);
    // Starts again as it is.
    try_start(&e).unwrap().stop().unwrap();
    // An unknown field is refused, not skipped.
    v.as_object_mut()
        .unwrap()
        .insert("future_rule".into(), Value::from(1));
    write_state(&e, &v);
    assert_eq!(try_start(&e).err().unwrap().code, "state_invalid");
    // Also inside the log binding.
    let mut v = state_value(&e);
    v.as_object_mut().unwrap().remove("future_rule");
    v["log"]
        .as_object_mut()
        .unwrap()
        .insert("extra".into(), Value::from(1));
    write_state(&e, &v);
    assert_eq!(try_start(&e).err().unwrap().code, "state_invalid");
    // Version 0 is no version.
    let mut v = state_value(&e);
    v["log"].as_object_mut().unwrap().remove("extra");
    v["v"] = Value::from(0);
    write_state(&e, &v);
    assert_eq!(try_start(&e).err().unwrap().code, "state_invalid");
}

#[test]
fn an_older_version_loads_with_defaults_and_is_written_back_current() {
    let e = env("ver-older");
    std::fs::write(
        &e.opts.machine_id_file,
        "0123456789abcdef0123456789abcdef\n",
    )
    .unwrap();
    let d = e.start();
    let id = e.saved().host_id;
    d.stop().unwrap();
    let recorded = e.saved().machine_id_sha256;
    assert!(recorded.is_some());
    // Version 1, without the fields added since.
    let mut v = state_value(&e);
    v["v"] = Value::from(1);
    let o = v.as_object_mut().unwrap();
    o.remove("notify_seq");
    o.remove("machine_id_sha256");
    write_state(&e, &v);
    let d = e.start();
    assert_eq!(status(&d).host_id, id);
    assert!(status(&d).warnings.is_empty());
    d.stop().unwrap();
    let s = e.saved();
    assert_eq!(s.v, SAVED_VERSION);
    assert_eq!(s.notify_seq, 0);
    assert_eq!(s.machine_id_sha256, recorded);
    // An older version is still parsed strictly.
    let mut v = state_value(&e);
    v["v"] = Value::from(1);
    v.as_object_mut()
        .unwrap()
        .insert("future_rule".into(), Value::from(1));
    write_state(&e, &v);
    assert_eq!(try_start(&e).err().unwrap().code, "state_invalid");
}

/// The version before this one (written by the executor before the
/// failed units were compared by name and the restarts watched) still
/// loads, and is written back as this version.
#[test]
fn the_previous_version_loads_and_is_written_back_current() {
    assert_eq!(SAVED_VERSION, 22);
    let e = env("ver-previous");
    let d = e.start();
    d.stop().unwrap();
    let mut v = state_value(&e);
    v["v"] = Value::from(SAVED_VERSION - 1);
    write_state(&e, &v);
    let d = e.start();
    assert!(status(&d).warnings.is_empty());
    d.stop().unwrap();
    assert_eq!(e.saved().v, SAVED_VERSION);
}

/// Every request but `status`, on each socket.
/// One request of every kind refused while waiting: on admin.sock, on
/// plan.sock and on audit.sock.
fn refused_requests(
    approve: &AdminRequest,
    sig: &str,
) -> (Vec<AdminRequest>, Vec<PlanRequest>, Vec<AuditRequest>) {
    let admin = vec![
        AdminRequest::List { state: None },
        AdminRequest::Show {
            plan_id: "pp-1".into(),
        },
        AdminRequest::ShowSecond {
            plan_id: "pp-1".into(),
        },
        approve.clone(),
        AdminRequest::ApproveDangerous {
            plan_id: "pp-1".into(),
            plan_hash: HEAD.into(),
            signature: sig.into(),
        },
        AdminRequest::Reject {
            plan_id: "pp-1".into(),
            reason: "no".into(),
        },
        AdminRequest::ShowRollback {
            plan_id: "pp-1".into(),
        },
        AdminRequest::Rollback {
            plan_id: "pp-1".into(),
            cancel: false,
            signature: sig.into(),
        },
        AdminRequest::ShowKeep {
            plan_id: "pp-1".into(),
            person_reason: "fixed_by_hand".into(),
        },
        AdminRequest::Keep {
            plan_id: "pp-1".into(),
            signature: sig.into(),
        },
        AdminRequest::Pause {},
        AdminRequest::Resume {},
        AdminRequest::Check {},
        AdminRequest::HandOff {
            plan_id: "pp-1".into(),
        },
    ];
    let plan = vec![
        PlanRequest::Submit {
            plan: String::from_utf8(procedure(&"0".repeat(32), "pp-2", "openssl")).unwrap(),
            planner_audit_head: HEAD.into(),
            scripts: vec![],
            config_sha256: None,
            planner_audit_genesis: None,
        },
        PlanRequest::Status {
            plan_id: "pp-1".into(),
        },
    ];
    let audit = vec![
        AuditRequest::Pending {},
        AuditRequest::Fetch {
            plan_id: "pp-1".into(),
        },
        AuditRequest::Result {
            plan_id: "pp-1".into(),
            plan_hash: HEAD.into(),
            outcome: pezate_ipc::AuditOutcome::NoLevelBSteps,
            reason: None,
            marks: vec![],
            request_sha256: None,
            answer_sha256: None,
        },
    ];
    (admin, plan, audit)
}

fn refused_everywhere(d: &crate::Daemon, approve: &AdminRequest, sig: &str) {
    let (admin, plan, audit) = refused_requests(approve, sig);
    for r in &admin {
        let err: ErrorBody = call::<_, Value>(d, Kind::Admin, r).unwrap_err();
        assert_eq!(err.code, NEWER, "{r:?}");
    }
    for r in &plan {
        let err: ErrorBody = call::<_, Value>(d, Kind::Plan, r).unwrap_err();
        assert_eq!(err.code, NEWER, "{r:?}");
    }
    for r in &audit {
        let err: ErrorBody = call::<_, Value>(d, Kind::Audit, r).unwrap_err();
        assert_eq!(err.code, NEWER, "{r:?}");
    }
}

#[test]
fn a_newer_version_waits_answers_status_and_writes_nothing() {
    let e = env("ver-newer");
    let d = e.start();
    let id = e.saved().host_id;
    submit(&d, "pp-1", "openssl");
    let shown: Shown = call(
        &d,
        Kind::Admin,
        &AdminRequest::Show {
            plan_id: "pp-1".into(),
        },
    )
    .unwrap();
    let approve = AdminRequest::Approve {
        plan_id: "pp-1".into(),
        plan_hash: shown.plan_hash,
        txn_hash: shown.txn_hash,
        signature: e.key.sign(shown.record.as_bytes()),
    };
    let sig = e.key.sign(b"anything");
    d.stop().unwrap();

    // A newer version wrote the state, with a field this one does not know.
    let mut v = state_value(&e);
    v["v"] = Value::from(u64::from(SAVED_VERSION) + 1);
    v.as_object_mut()
        .unwrap()
        .insert("future_rule".into(), serde_json::json!({"used": ["x"]}));
    write_state(&e, &v);
    let state_dir = files(&e.opts.state_dir);
    let log_dir = files(&e.opts.log_dir);
    let host_file = std::fs::read(&e.opts.host_id_file).unwrap();

    let d = try_start(&e).expect("waits instead of failing");
    let s = status(&d);
    assert_eq!(s.warnings, vec![NEWER.to_string()]);
    assert!(s.plans.is_empty());
    assert!(s.paused);
    assert_eq!(s.running, None);
    // The published file holds the state's id: shown, and left alone.
    assert_eq!(s.host_id, id);
    refused_everywhere(&d, &approve, &sig);
    // Still up and answering after all that.
    assert_eq!(status(&d).warnings, vec![NEWER.to_string()]);
    d.stop().unwrap();

    assert_eq!(files(&e.opts.state_dir), state_dir);
    assert_eq!(files(&e.opts.log_dir), log_dir);
    assert_eq!(std::fs::read(&e.opts.host_id_file).unwrap(), host_file);

    // After a reboot /run is empty: the host id file is not written, and
    // status shows no host id.
    std::fs::remove_file(&e.opts.host_id_file).unwrap();
    let d = try_start(&e).unwrap();
    assert_eq!(status(&d).host_id, "");
    assert_eq!(status(&d).warnings, vec![NEWER.to_string()]);
    d.stop().unwrap();
    assert!(!e.opts.host_id_file.exists());
    assert_eq!(files(&e.opts.state_dir), state_dir);
    assert_eq!(files(&e.opts.log_dir), log_dir);

    // A stale file with another id is neither shown nor replaced.
    let other = "fedcba9876543210fedcba9876543210\n";
    std::fs::write(&e.opts.host_id_file, other).unwrap();
    let d = try_start(&e).unwrap();
    assert_eq!(status(&d).host_id, "");
    d.stop().unwrap();
    assert_eq!(
        std::fs::read_to_string(&e.opts.host_id_file).unwrap(),
        other
    );

    // A second daemon on the same state still finds the lock taken.
    let d = try_start(&e).unwrap();
    assert_eq!(try_start(&e).err().unwrap().code, "already_running");
    d.stop().unwrap();
}

#[test]
fn a_newer_version_that_is_not_json_fails_as_before() {
    let e = env("ver-newer-bad");
    e.start().stop().unwrap();
    let v = u64::from(SAVED_VERSION) + 1;
    for bad in [
        format!("{{\"v\":{v},"),
        format!("{{\"v\":{v}}} trailing"),
        format!("{{\"v\":\"{v}\"}}"),
        format!("[{v}]"),
        String::new(),
    ] {
        std::fs::write(e.state_path(), &bad).unwrap();
        assert_eq!(try_start(&e).err().unwrap().code, "state_invalid", "{bad}");
        for k in [Kind::Plan, Kind::Admin, Kind::Audit] {
            assert!(!e.run.join(k.dir()).join(k.file()).exists());
        }
    }
}

#[test]
fn each_refused_op_has_its_fixed_line() {
    use crate::refusal_note::{line, KNOWN_OPS};
    use crate::server::{admin_op, audit_op, plan_op};
    let approve = AdminRequest::Approve {
        plan_id: "pp-1".into(),
        plan_hash: HEAD.into(),
        txn_hash: None,
        signature: "sig".into(),
    };
    let (admin, plan, audit) = refused_requests(&approve, "sig");
    let mut ops: Vec<(&str, Value)> = Vec::new();
    for r in &admin {
        ops.push((admin_op(r), serde_json::to_value(r).unwrap()));
    }
    for r in &plan {
        ops.push((plan_op(r), serde_json::to_value(r).unwrap()));
    }
    for r in &audit {
        ops.push((audit_op(r), serde_json::to_value(r).unwrap()));
    }
    // status on admin.sock is answered, not refused, but has a name too.
    let st = AdminRequest::Status {};
    ops.push((admin_op(&st), serde_json::to_value(&st).unwrap()));
    for (op, wire) in &ops {
        // The name is the op of the protocol, and one of the fixed list.
        assert_eq!(wire["op"], Value::from(*op), "{wire}");
        assert!(KNOWN_OPS.contains(op), "{op}");
        assert_eq!(
            line(op, 0),
            format!("pezated-exec refused op={op} code={NEWER}")
        );
    }
    // Every known op is reached by some request.
    for k in KNOWN_OPS {
        assert!(ops.iter().any(|(op, _)| op == k), "{k}");
    }
}

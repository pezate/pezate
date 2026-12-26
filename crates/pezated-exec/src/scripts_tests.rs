// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The scripts of script steps at the daemon: `submit` carries
//! them, the executor checks them against the procedure on receipt, still
//! refuses the script step at V1 and stores nothing; the store beside the
//! state file, with its limit, mode and read-back.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt;

use pezate_ipc::{DataSection, PlanRequest, ScriptBundle, State};
use pezate_plan_model::{DataRef, ScriptStep, Step};

use crate::audit::{scripts_name, Audit, STATE_NAME};
use crate::server::Kind;
use crate::tests::{call, env, procedure, procedure_with, raw, state_of, status, Env, HEAD};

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
    use pezate_plan_model::hash_bytes;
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

fn submit_scripts(
    d: &crate::Daemon,
    bytes: &[u8],
    scripts: Vec<ScriptBundle>,
) -> Result<pezate_ipc::Empty, pezate_ipc::ErrorBody> {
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

/// The stored scripts and temporary files in the state directory.
fn stored(e: &Env) -> Vec<String> {
    std::fs::read_dir(&e.opts.state_dir)
        .unwrap()
        .map(|f| f.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.ends_with(".level_b.json") || n.ends_with(".tmp"))
        .collect()
}

/// The codes of the `plan_refused` events in the log, in order.
fn refusals(e: &Env) -> Vec<String> {
    e.log_lines()
        .iter()
        .filter(|l| l["event"] == crate::event_kind::PLAN_REFUSED)
        .map(|l| l["data"]["code"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn script_steps_are_checked_on_receipt_and_still_refused() {
    let e = env("scripts-submit");
    let d = e.start();
    let host = status(&d).host_id;
    let good = bundle(2);
    let bytes = procedure_with(&host, "pp-1", "openssl", vec![script_step(&good)]);

    // The right scripts: the check passes, and V1 refuses the script step
    // as before.
    let err = submit_scripts(&d, &bytes, vec![good.clone()]).unwrap_err();
    assert_eq!(err.code, "level_b_unsupported");
    // Without them, or with others, the check refuses first.
    let mut other = good.clone();
    other.canon = other.canon.replace("reload", "reXoad");
    let mut short = good.clone();
    short.data[0].content.pop();
    let cases = [
        (vec![], "script_bundle_missing"),
        (vec![other], "script_canon_sha256_mismatch"),
        (vec![short], "script_data_bytes_mismatch"),
        (vec![good.clone(), bundle(1)], "script_bundle_extra"),
        (vec![good.clone(), good.clone()], "script_bundle_duplicate"),
    ];
    for (scripts, want) in cases {
        assert_eq!(submit_scripts(&d, &bytes, scripts).unwrap_err().code, want);
    }
    // Over the limit: the socket refuses it before the executor's logic.
    let mut big = good.clone();
    big.data[0].content = "a".repeat(pezate_plan_model::MAX_DATA_BYTES + 1);
    assert_eq!(
        submit_scripts(&d, &bytes, vec![big]).unwrap_err().code,
        "too_large"
    );

    // Nothing was kept: no procedure, no stored scripts.
    assert_eq!(state_of(&d, "pp-1"), None);
    assert!(stored(&e).is_empty(), "{:?}", stored(&e));
    d.stop().unwrap();
    assert_eq!(
        refusals(&e),
        [
            "level_b_unsupported",
            "script_bundle_missing",
            "script_canon_sha256_mismatch",
            "script_data_bytes_mismatch",
            "script_bundle_extra",
            "script_bundle_duplicate",
        ]
    );
}

#[test]
fn an_old_submit_without_the_field_is_accepted() {
    let e = env("scripts-old");
    let d = e.start();
    let host = status(&d).host_id;
    let plan = String::from_utf8(procedure(&host, "pp-1", "openssl")).unwrap();
    // Written by hand, as a planner without the field writes it.
    let line = format!(
        "{{\"v\":1,\"op\":\"submit\",\"args\":{{\"plan\":{},\"planner_audit_head\":\"{HEAD}\"}}}}\n",
        serde_json::to_string(&plan).unwrap()
    );
    let out = raw(&d.socket(Kind::Plan), line.as_bytes());
    let r: pezate_ipc::Response<pezate_ipc::Empty> = pezate_ipc::parse_response(&out).unwrap();
    assert!(r.ok, "{r:?}");
    assert_eq!(state_of(&d, "pp-1"), Some(State::Pending));
    // Scripts for a procedure without script steps are refused.
    let bytes = procedure(&host, "pp-2", "openssl");
    assert_eq!(
        submit_scripts(&d, &bytes, vec![bundle(2)])
            .unwrap_err()
            .code,
        "script_bundle_extra"
    );
    assert!(stored(&e).is_empty());
    d.stop().unwrap();
}

/// The store itself, through the audit's state file: beside it, mode
/// 0600, read back byte for byte, bounded, and only for plan ids.
#[test]
fn scripts_are_stored_beside_the_state_and_read_back() {
    let e = env("scripts-store");
    let d = e.start();
    d.stop().unwrap();
    let o = &e.opts;
    let state =
        pezate_exec_host::state::StateFile::new(&o.state_dir, STATE_NAME, o.state_owner).unwrap();
    let (audit, _) = Audit::open(state, &o.log_dir, o.log_owner, false).unwrap();

    assert_eq!(audit.load_scripts("pp-1").unwrap(), None);
    let bytes = pezate_ipc::encode_scripts(&[bundle(2)]).unwrap();
    audit.store_scripts("pp-1", &bytes).unwrap();
    let path = o.state_dir.join(scripts_name("pp-1"));
    assert_eq!(scripts_name("pp-1"), "pp-1.level_b.json");
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let back = audit.load_scripts("pp-1").unwrap().unwrap();
    assert_eq!(back, bytes);
    assert_eq!(pezate_ipc::parse_scripts(&back).unwrap(), [bundle(2)]);
    // No temporary file is left; the state file is untouched.
    assert_eq!(stored(&e), ["pp-1.level_b.json"]);

    // A file of the name before the Level-B rename is never read: the
    // scripts of that plan are refused, on read and on write.
    let old = o.state_dir.join(crate::audit::old_scripts_name("pp-1"));
    assert_eq!(crate::audit::old_scripts_name("pp-1"), "pp-1.l3.json");
    std::fs::write(&old, b"[]").unwrap();
    assert_eq!(
        audit.load_scripts("pp-1"),
        Err(crate::audit::SCRIPTS_OLD_NAME)
    );
    assert_eq!(
        audit.store_scripts("pp-1", &bytes),
        Err(crate::audit::SCRIPTS_OLD_NAME)
    );
    assert_eq!(crate::audit::SCRIPTS_OLD_NAME, "scripts_old_name");
    std::fs::remove_file(&old).unwrap();
    std::os::unix::fs::symlink("/nonexistent", &old).unwrap();
    assert_eq!(
        audit.load_scripts("pp-1"),
        Err(crate::audit::SCRIPTS_OLD_NAME)
    );
    std::fs::remove_file(&old).unwrap();
    assert_eq!(audit.load_scripts("pp-1").unwrap().unwrap(), bytes);

    // Over the limit, on write and on read.
    let big = vec![b' '; pezate_ipc::MAX_STORED_SCRIPTS + 1];
    assert_eq!(audit.store_scripts("pp-2", &big), Err("scripts_too_large"));
    std::fs::write(o.state_dir.join(scripts_name("pp-3")), &big).unwrap();
    assert_eq!(audit.load_scripts("pp-3"), Err("scripts_too_large"));
    // Only plan ids name a file.
    for bad in ["", "../x", "pp-1/x", ".pp", "PP-1"] {
        assert_eq!(audit.store_scripts(bad, b"[]"), Err("bad_plan_id"), "{bad}");
    }
    let _ = std::fs::remove_file(o.state_dir.join(scripts_name("pp-3")));
}

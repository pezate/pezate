// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! A state saved before the Level-A and Level-B rename (daemon state
//! version 18): the daemon still starts; every procedure that carries an
//! old word is set aside (`invalid` with `plan_words_renamed` when it was
//! waiting), never read as the new word and never applied; one without
//! an old word loads as before; one audit line says how many.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use pezate_ipc::{AdminRequest, Empty, State};
use serde_json::{json, Value};

use crate::server::Kind;
use crate::tests::{approve, call, env, state_of, submit, Env};

fn events(e: &Env, kind: &str) -> Vec<Value> {
    e.log_lines()
        .into_iter()
        .filter(|l| l["event"] == kind)
        .map(|l| l["data"].clone())
        .collect()
}

/// The saved state turned into what version 18 wrote: the version, and
/// the auditor's outcome and the records of `old` in the word of before.
/// `fresh` waits for the auditor (no outcome, no record).
fn as_before_the_rename(e: &Env, old: &[&str], fresh: &str) {
    let mut v: Value = serde_json::from_slice(&std::fs::read(e.state_path()).unwrap()).unwrap();
    let mut exec: Value = serde_json::from_str(v["exec"].as_str().unwrap()).unwrap();
    for p in exec["plans"].as_array_mut().unwrap() {
        let id = p["proc"]["plan_id"].as_str().unwrap().to_string();
        if old.contains(&id.as_str()) {
            let text = serde_json::to_string(p).unwrap();
            assert!(text.contains("\"no_level_b_steps\""), "{text}");
            let text = text.replace("\"no_level_b_steps\"", "\"no_script_steps\"");
            *p = serde_json::from_str(&text).unwrap();
        } else if id == fresh {
            p["auditor"] = Value::Null;
            p["issued"] = Value::Null;
        }
    }
    v["exec"] = Value::from(serde_json::to_string(&exec).unwrap());
    v["v"] = Value::from(18);
    std::fs::write(e.state_path(), serde_json::to_vec(&v).unwrap()).unwrap();
}

#[test]
fn a_state_from_before_the_rename_starts_with_its_old_plans_set_aside() {
    let e = env("renamed-words");
    let d = e.start();
    let _: Empty = call(&d, Kind::Admin, &AdminRequest::Pause {}).unwrap();
    submit(&d, "pp-1", "openssl");
    assert_eq!(approve(&d, &e.key, "pp-1"), State::Approved);
    submit(&d, "pp-2", "zlib1g");
    submit(&d, "pp-3", &crate::tests::pkg(0));
    d.stop().unwrap();
    as_before_the_rename(&e, &["pp-1", "pp-2"], "pp-3");

    let d = e.start();
    assert_eq!(state_of(&d, "pp-1"), Some(State::Invalid));
    assert_eq!(state_of(&d, "pp-2"), Some(State::Invalid));
    // Without an old word: as before, still waiting for the auditor.
    assert_eq!(state_of(&d, "pp-3"), Some(State::Pending));
    let up = events(&e, crate::event_kind::STATE_UPGRADED);
    assert_eq!(up.len(), 1);
    let u = &up[0];
    assert_eq!(u["from"], 18);
    assert_eq!(u["set_aside_reason"], pezate_exec::PLAN_WORDS_RENAMED);
    assert_eq!(u["set_aside_count"], 2);
    assert_eq!(u["set_aside_invalidated_count"], 2);
    assert_eq!(u["set_aside"].as_array().unwrap().len(), 2);
    assert_eq!(u["hand_offs_dropped_count"], 0);
    // Resumed, nothing is applied.
    let _: Empty = call(&d, Kind::Admin, &AdminRequest::Resume {}).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(300));
    d.stop().unwrap();
    let log = e.seen.lock().unwrap().log.clone();
    assert!(!log.iter().any(|l| l.starts_with("apply")), "{log:?}");
    // The state written back holds no old word, and the reason.
    let v: Value = serde_json::from_slice(&std::fs::read(e.state_path()).unwrap()).unwrap();
    assert_eq!(v["v"], crate::audit::SAVED_VERSION);
    let exec = v["exec"].as_str().unwrap();
    assert!(!exec.contains("no_script_steps"), "{exec}");
    let exec: Value = serde_json::from_str(exec).unwrap();
    let reasons: Vec<Value> = exec["plans"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| json!([p["proc"]["plan_id"], p["state"], p["reason"]]))
        .collect();
    assert!(
        reasons.contains(&json!(["pp-1", "invalid", "plan_words_renamed"])),
        "{reasons:?}"
    );
    assert!(
        reasons.contains(&json!(["pp-2", "invalid", "plan_words_renamed"])),
        "{reasons:?}"
    );
    // A start of the current version sets nothing aside again.
    let d = e.start();
    assert_eq!(state_of(&d, "pp-3"), Some(State::Pending));
    d.stop().unwrap();
    assert_eq!(events(&e, crate::event_kind::STATE_UPGRADED).len(), 1);
}

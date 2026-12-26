// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The count limits as the daemon sees them in the executor's saves: the
//! audit events (`budget_exceeded`, `paused` with its reason), the code in
//! the notifications while the executor paused itself, and the fixed
//! limit of procedures waiting for approval.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use serde_json::{json, Value};

use crate::event_kind;
use crate::view::{diff, diff_noted, Ctx, View};

const HASH: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn view(v: &Value) -> View {
    View::parse(&serde_json::to_vec(v).unwrap()).unwrap()
}

fn plan(state: &str) -> Value {
    json!({"proc": {"plan_id": "pp-1", "steps": []}, "plan_hash": HASH, "state": state})
}

fn named(events: &[(&'static str, Value)], name: &str) -> Vec<Value> {
    events
        .iter()
        .filter(|(n, _)| *n == name)
        .map(|(_, v)| v.clone())
        .collect()
}

#[test]
fn the_waiting_limit_is_sixteen() {
    assert_eq!(crate::MAX_PENDING, 16);
}

#[test]
fn a_hold_for_the_limits_is_logged_once_and_again_when_it_changes() {
    let ctx = Ctx::new("run");
    let none = view(&json!({"plans": [plan("approved")]}));
    let held = view(&json!({
        "plans": [plan("approved")],
        "limit_hold": {"kinds": ["applies_per_day"], "until": "2026-11-22T04:00:00Z"},
    }));
    let e = named(&diff(&none, &held, &ctx), event_kind::BUDGET_EXCEEDED);
    assert_eq!(e.len(), 1);
    assert_eq!(e[0]["kinds"], json!(["applies_per_day"]));
    assert_eq!(e[0]["until"], "2026-11-22T04:00:00Z");
    assert_eq!(e[0]["op"], "run");
    // The same hold again: nothing.
    assert!(named(&diff(&held, &held, &ctx), event_kind::BUDGET_EXCEEDED).is_empty());
    // Another limit as well: logged again; a value not a code or a time
    // is dropped.
    let both = view(&json!({
        "plans": [plan("approved")],
        "limit_hold": {"kinds": ["applies_per_day", "rollbacks_per_day", "Bad Code"], "until": "soon"},
    }));
    let e = named(&diff(&held, &both, &ctx), event_kind::BUDGET_EXCEEDED);
    assert_eq!(
        e[0]["kinds"],
        json!(["applies_per_day", "rollbacks_per_day"])
    );
    assert_eq!(e[0]["until"], Value::Null);
    // The hold ending is not an event of its own: the plan's start is.
    assert!(named(&diff(&both, &none, &ctx), event_kind::BUDGET_EXCEEDED).is_empty());
    assert_eq!(event_kind::BUDGET_EXCEEDED, pezate_exec::BUDGET_EXCEEDED);
    assert!(event_kind::is_known("budget_exceeded"));
}

#[test]
fn the_pause_after_automatic_rollbacks_is_logged_and_notified_with_its_reason() {
    let ctx = Ctx::new("run");
    let running = view(&json!({"plans": [plan("running")], "paused": false}));
    let rolling = view(&json!({
        "plans": [plan("rolling_back")],
        "paused": true,
        "pause_reason": "consecutive_auto_rollbacks",
    }));
    let events = diff(&running, &rolling, &ctx);
    let p = named(&events, event_kind::PAUSED);
    assert_eq!(p.len(), 1);
    assert_eq!(p[0]["reason"], "consecutive_auto_rollbacks");
    // The rollback's end is notified with the code.
    let mut done = rolling.clone();
    done.plans[0].state = pezate_ipc::State::RolledBack;
    done.plans[0].reason = Some("check_failed".into());
    let (_, notes) = diff_noted(&rolling, &done, &ctx);
    assert_eq!(notes.len(), 1);
    assert!(notes[0]
        .1
        .codes
        .contains(&"consecutive_auto_rollbacks".to_string()));
    // A person's pause has no reason; resume none either.
    let paused = view(&json!({"plans": [plan("done")], "paused": true}));
    let resumed = view(&json!({"plans": [plan("done")], "paused": false}));
    let p = named(&diff(&resumed, &paused, &ctx), event_kind::PAUSED);
    assert_eq!(p[0].get("reason"), None);
    let r = named(&diff(&rolling, &resumed, &ctx), event_kind::RESUMED);
    assert_eq!(r[0].get("reason"), None);
    // `status` gives the reason only while paused.
    assert_eq!(rolling.pause_reason(), Some("consecutive_auto_rollbacks"));
    let mut unpaired = rolling.clone();
    unpaired.paused = false;
    assert_eq!(unpaired.pause_reason(), None);
}

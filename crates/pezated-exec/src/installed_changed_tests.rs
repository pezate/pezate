// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The audit event of a procedure made `invalid` before running because
//! an installed version changed: a `state_changed` with both
//! versions, checked for their form, recorded once.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use serde_json::{json, Value};

use crate::event_kind;
use crate::view::{diff, Ctx, View};

const H: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn view(plan: &Value) -> View {
    View::parse(json!({ "plans": [plan] }).to_string().as_bytes()).unwrap()
}

/// The saved shape of the executor's own type.
fn changed(current: Option<&str>) -> Value {
    serde_json::to_value(pezate_exec::InstalledChanged {
        name: "openssl".into(),
        recorded: "3.0.13-0ubuntu3.1".into(),
        current: current.map(str::to_string),
    })
    .unwrap()
}

#[test]
fn the_change_to_invalid_carries_both_versions() {
    let pending = json!({"proc": {"plan_id": "pp-1"}, "plan_hash": H, "state": "pending"});
    let mut invalid = pending.clone();
    invalid["state"] = json!("invalid");
    invalid["reason"] = json!(pezate_exec::INSTALLED_VERSION_CHANGED);
    invalid["installed_changed"] = changed(Some("3.0.13-0ubuntu3.2"));
    let events = diff(&view(&pending), &view(&invalid), &Ctx::by("show", 1000));
    let (name, data) = events.last().unwrap();
    assert_eq!(*name, event_kind::STATE_CHANGED);
    assert_eq!(data["from"], "pending");
    assert_eq!(data["to"], "invalid");
    assert_eq!(data["reason"], "installed_version_changed");
    assert_eq!(data["plan_hash"], H);
    assert_eq!(data["op"], "show");
    assert_eq!(
        data["installed_changed"],
        json!({"name": "openssl", "recorded": "3.0.13-0ubuntu3.1", "current": "3.0.13-0ubuntu3.2"})
    );
    // Never the planner's plan id.
    assert!(!data.to_string().contains("pp-1"));
    // Removed: `current` is null.
    invalid["installed_changed"] = changed(None);
    let events = diff(&view(&pending), &view(&invalid), &Ctx::by("approve", 1000));
    assert_eq!(
        events.last().unwrap().1["installed_changed"]["current"],
        Value::Null
    );
}

#[test]
fn badly_formed_versions_are_left_out_and_nothing_is_logged_twice() {
    let pending = json!({"proc": {"plan_id": "pp-1"}, "plan_hash": H, "state": "pending"});
    let mut invalid = pending.clone();
    invalid["state"] = json!("invalid");
    invalid["reason"] = json!("installed_version_changed");
    invalid["installed_changed"] =
        json!({"name": "openssl", "recorded": "1", "current": "bad\u{1b}v"});
    let events = diff(&view(&pending), &view(&invalid), &Ctx::new("show"));
    let (name, data) = events.last().unwrap();
    assert_eq!(*name, event_kind::STATE_CHANGED);
    assert!(data.get("installed_changed").is_none());
    // A later save of the same plan adds no event.
    assert!(diff(&view(&invalid), &view(&invalid), &Ctx::new("run")).is_empty());
}

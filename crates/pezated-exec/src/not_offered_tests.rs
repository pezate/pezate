// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! A refusal with `target_not_available` names the package steps whose
//! target version the host does not offer: in the answer, as a field of
//! the error, and in the audit log (`request_refused`), for `show` too.
//! The names and versions are the stored procedure's own; the host gives
//! indexes only.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use pezate_exec::Shown;
use pezate_ipc::{AdminRequest, ErrorBody, NotOffered, NotOfferedPackage, State};
use pezate_plan_model::{PackageAction, PackageStep, Step};
use serde_json::{json, Value};

use crate::server::Kind;
use crate::tests::{call, env, pkg, submit_with, Env};
use crate::Daemon;

const FROM: &str = "1.2.13-1";
const TO: &str = "1.2.13-1.1";

fn upgrade(n: usize) -> Step {
    Step::Package(PackageStep {
        action: PackageAction::Upgrade,
        name: pkg(n),
        from: FROM.into(),
        to: Some(TO.into()),
        cves: vec![],
    })
}

/// Submit `id`: a snapshot, then upgrades of the pool's packages 0 to
/// `count - 1` (steps 1 to `count`).
fn submit_upgrades(d: &Daemon, id: &str, count: usize) {
    submit_with(d, id, &pkg(0), (1..count).map(upgrade).collect());
}

fn show(d: &Daemon, id: &str) -> Result<Shown, ErrorBody> {
    call(d, Kind::Admin, &AdminRequest::Show { plan_id: id.into() })
}

fn entry(step: u32, n: usize) -> NotOfferedPackage {
    NotOfferedPackage {
        step,
        name: pkg(n),
        version: TO.into(),
    }
}

fn refusals(e: &Env) -> Vec<Value> {
    e.log_lines()
        .into_iter()
        .filter(|l| l["event"] == "request_refused")
        .collect()
}

/// Two of three, in the procedure's order: in the answer to `show` and
/// in a `request_refused` line. The procedure stays as it is.
#[test]
fn a_refused_show_names_the_packages_and_is_logged() {
    let e = env("not-offered-show");
    let d = e.start();
    submit_upgrades(&d, "pp-1", 3);
    // The host names them out of order; steps 1 and 3 are meant.
    e.seen.lock().unwrap().no_target = Some(vec![2, 0]);
    let err = show(&d, "pp-1").unwrap_err();
    assert_eq!(err.code, "target_not_available");
    assert_eq!(err.detail, pezate_ipc::REFUSED_DETAIL);
    assert_eq!(
        err.not_offered,
        Some(NotOffered {
            packages: vec![entry(1, 0), entry(3, 2)],
            more: 0,
        })
    );
    let lines = refusals(&e);
    assert_eq!(lines.len(), 1, "{lines:?}");
    let data = &lines[0]["data"];
    assert_eq!(data["op"], "show");
    assert_eq!(data["code"], "target_not_available");
    assert!(pezate_plan_model::is_sha256(
        data["plan_hash"].as_str().unwrap()
    ));
    assert_eq!(
        data["not_offered"],
        json!([
            {"step": 1, "name": pkg(0), "version": TO},
            {"step": 3, "name": pkg(2), "version": TO},
        ])
    );
    assert_eq!(data["not_offered_total"], 2);
    // Never the planner's plan id.
    assert!(!data.to_string().contains("pp-1"));
    assert_eq!(crate::tests::state_of(&d, "pp-1"), Some(State::Pending));
    // Asked again within the window: answered the same, not logged again.
    let again = show(&d, "pp-1").unwrap_err();
    assert_eq!(again.not_offered, err.not_offered);
    assert_eq!(refusals(&e).len(), 1);
    // Another refusal of show is answered without the field and, as
    // before, not logged.
    let other = show(&d, "pp-9").unwrap_err();
    assert_ne!(other.code, "target_not_available");
    assert_eq!(other.not_offered, None);
    assert_eq!(refusals(&e).len(), 1);
    // With the target back, show works and names nothing.
    e.seen.lock().unwrap().no_target = None;
    show(&d, "pp-1").unwrap();
    d.stop().unwrap();
}

/// Seven of seven: five entries and the count of the others.
#[test]
fn at_most_five_packages_are_named() {
    let e = env("not-offered-many");
    let d = e.start();
    submit_upgrades(&d, "pp-1", 7);
    e.seen.lock().unwrap().no_target = Some((0..7).collect());
    let err = show(&d, "pp-1").unwrap_err();
    let n = err.not_offered.unwrap();
    assert_eq!(
        n.packages,
        (0..5)
            .map(|i| entry(u32::try_from(i).unwrap() + 1, i))
            .collect::<Vec<_>>()
    );
    assert_eq!(n.more, 2);
    let lines = refusals(&e);
    let data = &lines[0]["data"];
    assert_eq!(data["not_offered"].as_array().unwrap().len(), 5);
    assert_eq!(data["not_offered_total"], 7);
    d.stop().unwrap();
}

/// An approval refused the same way names them too, in its own line.
#[test]
fn a_refused_approval_names_the_packages() {
    let e = env("not-offered-approve");
    let d = e.start();
    submit_upgrades(&d, "pp-1", 2);
    let shown = show(&d, "pp-1").unwrap();
    e.seen.lock().unwrap().no_target = Some(vec![1]);
    let err = call::<_, State>(
        &d,
        Kind::Admin,
        &AdminRequest::Approve {
            plan_id: "pp-1".into(),
            plan_hash: shown.plan_hash,
            txn_hash: shown.txn_hash,
            signature: e.key.sign(shown.record.as_bytes()),
        },
    )
    .unwrap_err();
    assert_eq!(err.code, "target_not_available");
    assert_eq!(
        err.not_offered,
        Some(NotOffered {
            packages: vec![entry(2, 1)],
            more: 0,
        })
    );
    let lines = refusals(&e);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0]["data"]["op"], "approve");
    assert_eq!(
        lines[0]["data"]["not_offered"],
        json!([{"step": 2, "name": pkg(1), "version": TO}])
    );
    assert_eq!(lines[0]["data"]["not_offered_total"], 1);
    d.stop().unwrap();
}

/// A host that cannot tell which, or names only indexes outside the
/// procedure's upgrades: the refusal as before (no field), still logged.
#[test]
fn a_host_that_names_nothing_usable_gives_the_code_alone() {
    for (tag, at) in [
        ("not-offered-none", vec![]),
        ("not-offered-outside", vec![1, usize::MAX]),
    ] {
        let e = env(tag);
        let d = e.start();
        submit_upgrades(&d, "pp-1", 1);
        e.seen.lock().unwrap().no_target = Some(at);
        let err = show(&d, "pp-1").unwrap_err();
        assert_eq!(err.code, "target_not_available");
        assert_eq!(err.not_offered, None);
        let lines = refusals(&e);
        assert_eq!(lines.len(), 1, "{tag}: {lines:?}");
        assert_eq!(lines[0]["data"]["op"], "show");
        assert!(lines[0]["data"].get("not_offered").is_none());
        assert!(lines[0]["data"].get("not_offered_total").is_none());
        d.stop().unwrap();
    }
}

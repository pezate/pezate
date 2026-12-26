// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! A procedure the auditor never answers for is marked overdue once,
//! after [`AUDIT_OVERDUE_SECS`] on the executor's clock, and stays
//! `pending`.

use super::*;

fn overdue_at(x: &Executor<Fake>, id: &str) -> serde_json::Value {
    saved_plan(x, id)["audit_overdue_at"].clone()
}

#[test]
fn marked_once_after_the_limit_and_left_pending() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.submit(&procedure("pp-1", vec![])).unwrap();
    assert_eq!(
        saved_plan(&x, "pp-1")["pending_since"],
        "2026-11-21T04:00:00Z"
    );
    assert_eq!(x.audit_overdue_wait(), Some(AUDIT_OVERDUE_SECS));

    // Just before the limit: nothing.
    advance(&mut x, AUDIT_OVERDUE_SECS - 1);
    assert_eq!(x.audit_overdue_wait(), Some(1));
    assert_eq!(x.note_audit_overdue(), Ok(0));
    assert_eq!(overdue_at(&x, "pp-1"), serde_json::Value::Null);

    // At the limit: marked, saved, still pending.
    advance(&mut x, 1);
    assert_eq!(x.audit_overdue_wait(), Some(0));
    assert_eq!(x.note_audit_overdue(), Ok(1));
    assert_eq!(overdue_at(&x, "pp-1"), "2026-11-21T04:30:00Z");
    assert_eq!(x.state("pp-1"), Some(State::Pending));
    assert_eq!(x.audit_overdue_count(), 1);
    assert_eq!(x.show("pp-1").unwrap_err(), no("audit_missing"));

    // Never again, and nothing more to wait for.
    assert_eq!(x.audit_overdue_wait(), None);
    advance(&mut x, 3600);
    assert_eq!(x.note_audit_overdue(), Ok(0));
    assert_eq!(overdue_at(&x, "pp-1"), "2026-11-21T04:30:00Z");

    // The result still counts when it comes late.
    let h = plan::hash_bytes(&procedure("pp-1", vec![]));
    x.audit_result("pp-1", &h, &reviewed(&[])).unwrap();
    assert_eq!(x.audit_overdue_count(), 0);
    assert_eq!(approve1(&mut x, "pp-1", &k).unwrap(), State::Approved);
}

#[test]
fn a_plan_with_its_result_is_never_overdue() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    assert_eq!(x.audit_overdue_wait(), None);
    advance(&mut x, 2 * AUDIT_OVERDUE_SECS);
    assert_eq!(x.note_audit_overdue(), Ok(0));
    assert_eq!(overdue_at(&x, "pp-1"), serde_json::Value::Null);
    // Nor a rejected one.
    x.submit(&procedure("pp-2", vec![])).unwrap();
    x.reject("pp-2").unwrap();
    advance(&mut x, 2 * AUDIT_OVERDUE_SECS);
    assert_eq!(x.note_audit_overdue(), Ok(0));
}

#[test]
fn a_restart_keeps_the_wait_and_the_mark() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    with_packages(&mut x, &["zlib1g"]);
    x.submit(&procedure("pp-1", vec![])).unwrap();
    x.submit(&procedure_for("pp-2", "zlib1g", vec![])).unwrap();
    advance(&mut x, AUDIT_OVERDUE_SECS);
    // pp-1 is marked; pp-2 is accepted later.
    let mut v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    v["plans"][1]["pending_since"] = serde_json::json!("2026-11-21T04:10:00Z");
    let saved = serde_json::to_vec(&v).unwrap();
    let mut x = Executor::restore(x.cfg.clone(), Fake::new(), &saved).unwrap();
    x.host.now = "2026-11-21T04:30:00Z".into();
    assert_eq!(x.note_audit_overdue(), Ok(1));
    assert_eq!(x.audit_overdue_wait(), Some(600));

    // After a restart: the mark is kept, the other's wait goes on from
    // when it was accepted.
    let fresh = Fake {
        now: "2026-11-21T04:35:00Z".into(),
        ..Fake::new()
    };
    let mut y = Executor::restore(x.cfg.clone(), fresh, &x.host.saved).unwrap();
    assert_eq!(overdue_at(&y, "pp-1"), "2026-11-21T04:30:00Z");
    assert_eq!(y.audit_overdue_wait(), Some(300));
    assert_eq!(y.note_audit_overdue(), Ok(0));
    advance(&mut y, 300);
    assert_eq!(y.note_audit_overdue(), Ok(1));
    assert_eq!(overdue_at(&y, "pp-2"), "2026-11-21T04:40:00Z");
    assert_eq!(overdue_at(&y, "pp-1"), "2026-11-21T04:30:00Z");
}

#[test]
fn a_state_without_the_acceptance_time_counts_from_the_start() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    with_packages(&mut x, &["zlib1g"]);
    x.submit(&procedure("pp-1", vec![])).unwrap();
    submit(&mut x, &procedure_for("pp-2", "zlib1g", vec![])).unwrap();
    let mut v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    for p in v["plans"].as_array_mut().unwrap() {
        assert!(p.as_object_mut().unwrap().remove("pending_since").is_some());
    }
    let old = serde_json::to_vec(&v).unwrap();
    let fresh = Fake {
        now: "2026-11-21T06:00:00Z".into(),
        ..Fake::new()
    };
    let mut y = Executor::restore(x.cfg.clone(), fresh, &old).unwrap();
    // Only the one still waiting for the auditor gets this start's time.
    assert_eq!(
        saved_plan(&y, "pp-1")["pending_since"],
        "2026-11-21T06:00:00Z"
    );
    assert_eq!(
        saved_plan(&y, "pp-2")["pending_since"],
        serde_json::Value::Null
    );
    assert_eq!(y.audit_overdue_wait(), Some(AUDIT_OVERDUE_SECS));
    assert_eq!(y.note_audit_overdue(), Ok(0));
}

#[test]
fn a_clock_that_went_back_waits_and_an_unreadable_time_is_overdue() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.submit(&procedure("pp-1", vec![])).unwrap();
    x.host.now = "2026-11-21T03:00:00Z".into();
    assert_eq!(x.audit_overdue_wait(), Some(AUDIT_OVERDUE_SECS + 3600));
    assert_eq!(x.note_audit_overdue(), Ok(0));
    let mut v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    v["plans"][0]["pending_since"] = serde_json::json!("not a time");
    let bad = serde_json::to_vec(&v).unwrap();
    let mut y = Executor::restore(x.cfg.clone(), Fake::new(), &bad).unwrap();
    assert_eq!(y.audit_overdue_wait(), Some(0));
    assert_eq!(y.note_audit_overdue(), Ok(1));
}

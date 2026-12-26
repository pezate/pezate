// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The restore backend (`snapshot.backend`) in the executor: the configured backend
//! is named in every approval record, a start with another backend
//! invalidates what was approved under the old one and drops the records
//! kept for signing, V2 refuses a record of another backend in either
//! direction, and on a `none` host every run is refused with
//! `backend_none_not_ready` before step 0.

use super::*;

fn exec_with(backend: RestoreBackend, k: &Key) -> Executor<Fake> {
    let mut x = exec(SecondSigner::Same, &[k]);
    x.cfg.restore_backend = backend;
    x.stored_backend = backend;
    x
}

fn other(b: RestoreBackend) -> RestoreBackend {
    match b {
        RestoreBackend::Snapper => RestoreBackend::None,
        RestoreBackend::None | RestoreBackend::DiffBackup => RestoreBackend::Snapper,
    }
}

fn reason(x: &Executor<Fake>, id: &str) -> Option<String> {
    x.plans
        .iter()
        .find(|e| e.proc.plan_id == id)
        .and_then(|e| e.reason.clone())
}

fn restart(x: &Executor<Fake>, backend: RestoreBackend) -> Executor<Fake> {
    let mut cfg = x.cfg.clone();
    cfg.restore_backend = backend;
    Executor::restore(cfg, fresh_host(x), &x.host.saved).unwrap()
}

/// The oldest change not yet logged, marked logged (as the daemon does
/// after writing `restore_backend_changed`).
fn take_change(x: &mut Executor<Fake>) -> Option<RestoreBackendChange> {
    let c = x.restore_backend_change().cloned();
    x.restore_backend_change_logged().unwrap();
    c
}

fn saved_backend(x: &Executor<Fake>) -> serde_json::Value {
    let v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    v["restore_backend"].clone()
}

#[test]
fn every_record_names_the_configured_backend() {
    let k = Key::new(1);
    for b in [RestoreBackend::Snapper, RestoreBackend::None] {
        let mut x = exec_with(b, &k);
        submit(
            &mut x,
            &procedure("pp-1", vec![restart_nginx(), restart_ssh()]),
        )
        .unwrap();
        let shown = x.show("pp-1").unwrap();
        let rec = record::parse_stage1(shown.record.as_bytes()).unwrap();
        assert_eq!(rec.restore_backend, b);
        let sig = k.sign(shown.record.as_bytes());
        let st = x
            .approve("pp-1", &shown.plan_hash, shown.txn_hash.as_deref(), &sig)
            .unwrap();
        assert_eq!(st, State::AwaitingSecond);
        let second = x.show_second("pp-1").unwrap();
        let rec2 = record::parse_stage2(second.stage2.as_bytes()).unwrap();
        assert_eq!(rec2.restore_backend, b);
        assert_eq!(x.restore_backend(), b);
        assert_eq!(saved_backend(&x), b.as_str());
    }
}

/// On a `none` host a procedure is shown and approved,
/// then refused before step 0 with `backend_none_not_ready`; nothing is
/// taken or changed; `status` says so. A `snapper` host is unaffected.
#[test]
fn none_is_approved_but_never_run_yet() {
    let k = Key::new(1);
    let mut x = exec_with(RestoreBackend::None, &k);
    assert!(x
        .warnings()
        .contains(&pezate_ipc::warning::BACKEND_NONE_NOT_READY));
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    assert_eq!(approve1(&mut x, "pp-1", &k).unwrap(), State::Approved);
    let log = x.host.log.clone();
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::Invalid, Some(BACKEND_NONE_NOT_READY))
    );
    assert_eq!(x.host.log, log, "no snapshot, nothing applied");
    assert!(x.run_next().is_none());

    let mut y = exec_with(RestoreBackend::Snapper, &k);
    assert!(!y
        .warnings()
        .contains(&pezate_ipc::warning::BACKEND_NONE_NOT_READY));
    submit(&mut y, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut y, "pp-1", &k).unwrap();
    assert_eq!(run_done(&mut y).state, State::Done);
}

/// A start with another backend makes the
/// `approved` and `awaiting_second` procedures `invalid`, drops the
/// stage-1 record a `pending` one kept (a signature over it is refused;
/// the next `show` issues one under the new backend), and reports the
/// change once. Both directions.
#[test]
fn a_start_with_another_backend_drops_what_was_approved_under_the_old() {
    let k = Key::new(1);
    for from in [RestoreBackend::Snapper, RestoreBackend::None] {
        let to = other(from);
        let mut x = exec_with(from, &k);
        with_packages(&mut x, &["zlib1g", "libssl3", "postgresql-16"]);
        submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
        approve1(&mut x, "pp-1", &k).unwrap();
        submit(
            &mut x,
            &procedure_for("pp-2", "zlib1g", vec![restart_nginx(), restart_ssh()]),
        )
        .unwrap();
        assert_eq!(approve1(&mut x, "pp-2", &k).unwrap(), State::AwaitingSecond);
        submit(
            &mut x,
            &procedure_for("pp-3", "libssl3", vec![restart_nginx()]),
        )
        .unwrap();
        let old = x.show("pp-3").unwrap();
        let old_sig = k.sign(old.record.as_bytes());
        // `show` keeps its record in memory; a later change saves it.
        submit(
            &mut x,
            &procedure_for("pp-4", "postgresql-16", vec![restart_nginx()]),
        )
        .unwrap();

        // The same backend again: nothing changes.
        let mut same = restart(&x, from);
        assert_eq!(take_change(&mut same), None);
        assert_eq!(same.state("pp-1"), Some(State::Approved));

        let mut y = restart(&x, to);
        for id in ["pp-1", "pp-2"] {
            assert_eq!(y.state(id), Some(State::Invalid), "{id}");
            assert_eq!(
                reason(&y, id).as_deref(),
                Some(RESTORE_BACKEND_CHANGED_SINCE_APPROVAL)
            );
        }
        assert_eq!(y.state("pp-3"), Some(State::Pending));
        let hash = |id: &str| {
            y.plans
                .iter()
                .find(|e| e.proc.plan_id == id)
                .unwrap()
                .plan_hash
                .clone()
        };
        let want = RestoreBackendChange {
            from,
            to,
            invalidated: vec![hash("pp-1"), hash("pp-2")],
            invalidated_count: 2,
            dropped: vec![hash("pp-3")],
            dropped_count: 1,
        };
        assert_eq!(take_change(&mut y), Some(want));
        assert_eq!(take_change(&mut y), None);
        assert_eq!(saved_backend(&y), to.as_str());
        // The record issued under the old backend is gone.
        assert_eq!(
            y.approve("pp-3", &old.plan_hash, old.txn_hash.as_deref(), &old_sig),
            Err(no("not_shown"))
        );
        let new = y.show("pp-3").unwrap();
        let rec = record::parse_stage1(new.record.as_bytes()).unwrap();
        assert_eq!(rec.restore_backend, to);
        assert_ne!(new.record, old.record);
        // Nothing runs.
        let log = y.host.log.clone();
        assert!(y.run_next().is_none());
        assert_eq!(y.host.log, log);
        // The next start with the same backend finds no change.
        let mut z = restart(&y, to);
        assert_eq!(take_change(&mut z), None);
    }
}

/// `none`, then `snapper`, then `none`: the
/// first approval never runs, with no epoch kept.
#[test]
fn a_round_trip_of_backends_never_revives_an_approval() {
    let k = Key::new(1);
    let mut x = exec_with(RestoreBackend::None, &k);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    let y = restart(&x, RestoreBackend::Snapper);
    assert_eq!(y.state("pp-1"), Some(State::Invalid));
    let mut z = restart(&y, RestoreBackend::None);
    assert_eq!(z.state("pp-1"), Some(State::Invalid));
    assert!(take_change(&mut z).is_some());
    assert!(z.run_next().is_none());
}

/// With the start's move skipped (the
/// configuration changed under a live state), V2 refuses a record of
/// another backend in either direction, before step 0; approve and
/// approve_dangerous refuse too.
#[test]
fn v2_refuses_a_record_of_another_backend() {
    let k = Key::new(1);
    for from in [RestoreBackend::Snapper, RestoreBackend::None] {
        let mut x = exec_with(from, &k);
        with_packages(&mut x, &["zlib1g", "libssl3"]);
        submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
        approve1(&mut x, "pp-1", &k).unwrap();
        submit(
            &mut x,
            &procedure_for("pp-2", "zlib1g", vec![restart_nginx()]),
        )
        .unwrap();
        let shown = x.show("pp-2").unwrap();
        submit(
            &mut x,
            &procedure_for("pp-3", "libssl3", vec![restart_nginx(), restart_ssh()]),
        )
        .unwrap();
        approve1(&mut x, "pp-3", &k).unwrap();
        let second = x.show_second("pp-3").unwrap();
        x.cfg.restore_backend = other(from);
        let log = x.host.log.clone();
        let out = x.run_next().unwrap();
        assert_eq!(out.plan_id, "pp-1");
        assert_eq!(
            (out.state, out.reason),
            (State::Invalid, Some(RESTORE_BACKEND_CHANGED_SINCE_APPROVAL))
        );
        assert_eq!(x.host.log, log, "nothing taken or changed");
        let sig = k.sign(shown.record.as_bytes());
        assert_eq!(
            x.approve("pp-2", &shown.plan_hash, shown.txn_hash.as_deref(), &sig),
            Err(no(RESTORE_BACKEND_CHANGED_SINCE_APPROVAL))
        );
        assert_eq!(x.state("pp-2"), Some(State::Pending));
        let sig2 = k.sign(second.stage2.as_bytes());
        assert_eq!(
            x.approve_dangerous("pp-3", &second.plan_hash, &sig2),
            Err(no(RESTORE_BACKEND_CHANGED_SINCE_APPROVAL))
        );
        assert_eq!(x.state("pp-3"), Some(State::AwaitingSecond));
    }
}

/// A state saved before the backend was recorded reads as `snapper`: no
/// change with `snapper`, a change from `snapper` with `none`.
#[test]
fn a_state_without_the_backend_reads_as_snapper() {
    let k = Key::new(1);
    let mut x = exec_with(RestoreBackend::Snapper, &k);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    let mut v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    v.as_object_mut().unwrap().remove("restore_backend");
    let bytes = serde_json::to_vec(&v).unwrap();
    let mut cfg = x.cfg.clone();
    let mut y = Executor::restore(cfg.clone(), Fake::new(), &bytes).unwrap();
    assert_eq!(take_change(&mut y), None);
    assert_eq!(y.state("pp-1"), Some(State::Approved));
    cfg.restore_backend = RestoreBackend::None;
    let mut z = Executor::restore(cfg, Fake::new(), &bytes).unwrap();
    let c = take_change(&mut z).unwrap();
    assert_eq!(
        (c.from, c.to),
        (RestoreBackend::Snapper, RestoreBackend::None)
    );
    assert_eq!(z.state("pp-1"), Some(State::Invalid));
}

/// The records of a state saved before they named the backend are
/// dropped by the upgrade: a procedure waiting to run goes back to
/// `pending`, one that ran keeps its state, and the state then loads.
#[test]
fn records_without_the_backend_are_dropped_by_the_upgrade() {
    let k = Key::new(1);
    let mut x = exec_with(RestoreBackend::Snapper, &k);
    with_packages(&mut x, &["zlib1g", "libssl3"]);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    // As if it had run (running it would change the installed versions
    // the other procedures were made against).
    x.plans[0].state = State::Done;
    submit(
        &mut x,
        &procedure_for("pp-2", "zlib1g", vec![restart_nginx()]),
    )
    .unwrap();
    approve1(&mut x, "pp-2", &k).unwrap();
    submit(
        &mut x,
        &procedure_for("pp-3", "libssl3", vec![restart_nginx()]),
    )
    .unwrap();
    x.show("pp-3").unwrap();
    x.persist().unwrap();
    let mut v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    v.as_object_mut().unwrap().remove("restore_backend");
    for p in v["plans"].as_array_mut().unwrap() {
        for f in ["issued", "stage1"] {
            let r = match f {
                "issued" => p.get_mut("issued"),
                _ => p.get_mut("stage1").and_then(|s| s.get_mut(0)),
            };
            if let Some(serde_json::Value::Object(m)) = r {
                m.remove("restore_backend");
            }
        }
    }
    let old = serde_json::to_vec(&v).unwrap();
    // The old shape does not load as it is.
    assert!(Executor::restore(x.cfg.clone(), Fake::new(), &old).is_err());
    let (bytes, reset) = upgrade_unbound_records(&old).unwrap();
    assert_eq!(reset, [x.plans[1].plan_hash.clone()]);
    let mut y = Executor::restore(x.cfg.clone(), fresh_host(&x), &bytes).unwrap();
    assert_eq!(y.state("pp-1"), Some(State::Done));
    assert_eq!(y.state("pp-2"), Some(State::Pending));
    assert_eq!(y.state("pp-3"), Some(State::Pending));
    assert!(y
        .plans
        .iter()
        .all(|e| e.issued.is_none() && e.stage1.is_none()));
    assert_eq!(take_change(&mut y), None);
    // A new record, naming the backend, can be shown again.
    let shown = y.show("pp-2").unwrap();
    let rec = record::parse_stage1(shown.record.as_bytes()).unwrap();
    assert_eq!(rec.restore_backend, RestoreBackend::Snapper);
}

/// The change found at a start is saved with the state as
/// not yet logged, and forgotten only once the daemon says it logged it.
/// A start that stops in between (the log write failed) finds it again
/// at the next start, even with the same backend then.
#[test]
fn a_backend_change_is_kept_until_logged() {
    let k = Key::new(1);
    let mut x = exec_with(RestoreBackend::Snapper, &k);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    let y = restart(&x, RestoreBackend::None);
    let found = y.restore_backend_change().cloned().unwrap();
    let v: serde_json::Value = serde_json::from_slice(&y.host.saved).unwrap();
    assert_eq!(v["unlogged_backend_changes"].as_array().unwrap().len(), 1);
    assert_eq!(saved_backend(&y), "none");
    // Never logged: the next start (same backend, no new change) has it.
    let mut z = restart(&y, RestoreBackend::None);
    assert_eq!(z.restore_backend_change(), Some(&found));
    z.restore_backend_change_logged().unwrap();
    assert_eq!(z.restore_backend_change(), None);
    let v: serde_json::Value = serde_json::from_slice(&z.host.saved).unwrap();
    assert!(v.get("unlogged_backend_changes").is_none());
    let w = restart(&z, RestoreBackend::None);
    assert_eq!(w.restore_backend_change(), None);
    // Two changes not logged are kept in order.
    let a = restart(&x, RestoreBackend::None);
    let mut b = restart(&a, RestoreBackend::Snapper);
    assert_eq!(
        take_change(&mut b).map(|c| (c.from, c.to)),
        Some((RestoreBackend::Snapper, RestoreBackend::None))
    );
    assert_eq!(
        take_change(&mut b).map(|c| (c.from, c.to)),
        Some((RestoreBackend::None, RestoreBackend::Snapper))
    );
    assert_eq!(take_change(&mut b), None);
    // Marked logged but the save fails: kept for the next start.
    let mut c = restart(&x, RestoreBackend::None);
    c.host.crash_after_persists = Some(0);
    assert!(c.restore_backend_change_logged().is_err());
    assert!(c.restore_backend_change().is_some());
}

/// A procedure found `running` at start whose step 0 took
/// no restore point (`none`) is never taken as "nothing changed": it
/// becomes `needs_attention` with `apply_failed_no_restore_point`, class
/// B (the host holds), paused, and nothing is rolled back. Without the
/// saved restore point and without a snapshot it stays as before (failed
/// before step 0: `invalid`).
#[test]
fn a_run_without_a_restore_point_found_running_needs_attention() {
    let k = Key::new(1);
    for (not_taken, want) in [
        (
            true,
            (State::NeedsAttention, Some(APPLY_FAILED_NO_RESTORE_POINT)),
        ),
        (false, (State::Invalid, Some("interrupted"))),
    ] {
        let mut x = exec_with(RestoreBackend::None, &k);
        submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
        approve1(&mut x, "pp-1", &k).unwrap();
        x.plans[0].state = State::Running;
        x.plans[0].step = Some(1);
        if not_taken {
            x.plans[0].restore_point = Some(RestorePoint::NotTaken {
                backend: RestoreBackend::None,
                at: "2026-11-21T03:00:00Z".into(),
            });
        }
        x.persist().unwrap();
        let v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
        if not_taken {
            assert_eq!(
                v["plans"][0]["restore_point"],
                serde_json::json!({
                    "kind": "not_taken",
                    "backend": "none",
                    "at": "2026-11-21T03:00:00Z",
                })
            );
        } else {
            assert!(v["plans"][0].get("restore_point").is_none());
        }
        let y = restart(&x, RestoreBackend::None);
        let got = (y.state("pp-1").unwrap(), reason(&y, "pp-1"));
        assert_eq!((got.0, got.1.as_deref()), want, "{not_taken}");
        assert!(
            !y.host.log.iter().any(|l| l.starts_with("rollback")),
            "{:?}",
            y.host.log
        );
        if not_taken {
            assert!(y.paused());
            let holds = y.holds();
            assert_eq!(holds.len(), 1);
            assert_eq!(holds[0].class, Some(AttentionClass::PlanAction));
            assert_eq!(
                attention_class(Some(APPLY_FAILED_NO_RESTORE_POINT)).letter(),
                "B"
            );
            assert_eq!(
                attention_class(Some(HEALTH_FAILED_NO_RESTORE_POINT)).letter(),
                "B"
            );
            let mut y = y;
            assert_eq!(y.resume(), Err(no(HOST_BLOCKED)));
            assert!(y.run_next().is_none());
        }
    }
}

/// The restore point's stored form is strict: an unknown kind or field
/// does not load.
#[test]
fn the_restore_point_is_read_strictly() {
    let ok: RestorePoint =
        serde_json::from_str(r#"{"kind":"not_taken","backend":"none","at":"x"}"#).unwrap();
    assert!(matches!(ok, RestorePoint::NotTaken { .. }));
    for bad in [
        r#"{"kind":"taken","backend":"none","at":"x"}"#,
        r#"{"kind":"not_taken","backend":"none","at":"x","more":1}"#,
        r#"{"kind":"not_taken","backend":"lvm","at":"x"}"#,
        r#"{"backend":"none","at":"x"}"#,
    ] {
        assert!(serde_json::from_str::<RestorePoint>(bad).is_err(), "{bad}");
    }
}

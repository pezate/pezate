// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The active services restarted during a run by something other
//! than the procedure (needrestart, a person) are reported with the
//! procedure; the run neither fails nor rolls back for it.

use super::*;

/// Restart `unit` on the fake machine, as something outside pezate does.
fn restart_outside(f: &mut Fake, unit: &str) {
    f.starts += 1;
    let n = f.starts;
    f.started.retain(|(u, _)| u != unit);
    f.started.push((unit.to_string(), n));
}

/// A machine whose service timestamps can be read, with nginx, cron and
/// ssh running, and `pp-1` (`extra` after the upgrade) approved.
fn approved(k: &Key, extra: Vec<Step>) -> Executor<Fake> {
    let mut x = exec(SecondSigner::Same, &[k]);
    x.host.timestamps = true;
    x.host.active = vec![
        "nginx.service".into(),
        "cron.service".into(),
        "ssh.service".into(),
        "dbus.socket".into(),
    ];
    submit(&mut x, &procedure("pp-1", extra)).unwrap();
    approve1(&mut x, "pp-1", k).unwrap();
    x
}

fn saved_report(x: &Executor<Fake>) -> serde_json::Value {
    let v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    v["plans"][0]["units_restarted_outside"].clone()
}

#[test]
fn a_unit_restarted_outside_is_reported() {
    let k = Key::new(1);
    let mut x = approved(&k, vec![restart_nginx()]);
    x.host.on_apply = Some(|f| restart_outside(f, "cron.service"));
    let out = x.run_next().unwrap();
    // Reported only: the run goes on to its second check.
    assert_eq!((out.state, out.reason), (State::Verifying, None));
    assert_eq!(
        saved_report(&x),
        serde_json::json!({"units": ["cron.service"], "count": 1})
    );
    // Read once before the first step and once after the checks.
    assert_eq!(x.host.timestamp_reads, 2);
    // No rollback.
    assert!(!x.host.log.iter().any(|l| l.starts_with("rollback")));
    assert!(x.run_next().is_none(), "the second check ran early");
    advance(&mut x, SECOND_CHECK);
    let out = x.run_next().unwrap();
    assert_eq!(out.state, State::Done);
    // Kept with the procedure after the second check.
    assert_eq!(
        saved_report(&x)["units"],
        serde_json::json!(["cron.service"])
    );
}

#[test]
fn a_unit_the_procedure_restarts_is_not_reported() {
    let k = Key::new(1);
    let mut x = approved(&k, vec![restart_nginx()]);
    let out = x.run_next().unwrap();
    assert_eq!((out.state, out.reason), (State::Verifying, None));
    // nginx was restarted by its own step: its timestamp changed, but
    // nothing is reported, and the field is left out.
    assert!(x.host.log.iter().any(|l| l == "unit Restart nginx.service"));
    assert_eq!(saved_report(&x), serde_json::Value::Null);
    assert_eq!(x.host.timestamp_reads, 2);
}

#[test]
fn a_service_of_an_upgraded_package_is_not_reported() {
    let k = Key::new(1);
    let mut x = approved(&k, vec![]);
    // openssl ships cron.service here, and its maintainer script restarts
    // it during the apply: the procedure's own doing.
    x.host.pkg_units = vec![("openssl".into(), vec!["cron.service".into()])];
    x.host.on_apply = Some(|f| {
        restart_outside(f, "cron.service");
        restart_outside(f, "ssh.service");
    });
    let out = x.run_next().unwrap();
    assert_eq!((out.state, out.reason), (State::Verifying, None));
    assert_eq!(
        saved_report(&x),
        serde_json::json!({"units": ["ssh.service"], "count": 1})
    );
}

#[test]
fn the_names_are_capped_and_counted() {
    let k = Key::new(1);
    let mut x = approved(&k, vec![]);
    for i in 0..70 {
        x.host.active.push(format!("svc{i:02}.service"));
    }
    x.host.on_apply = Some(|f| {
        for i in 0..70 {
            restart_outside(f, &format!("svc{i:02}.service"));
        }
    });
    let out = x.run_next().unwrap();
    assert_eq!((out.state, out.reason), (State::Verifying, None));
    let r = saved_report(&x);
    assert_eq!(r["count"], 70);
    let units = r["units"].as_array().unwrap();
    assert_eq!(units.len(), pezate_ipc::MAX_RESTARTED_REPORTED);
    // The first by name.
    assert_eq!(units[0], "svc00.service");
    assert_eq!(units[63], "svc63.service");
}

#[test]
fn too_many_units_skips_the_comparison() {
    let k = Key::new(1);
    let mut x = approved(&k, vec![]);
    for i in 0..MAX_TIMESTAMPED_UNITS {
        x.host.active.push(format!("many{i}.service"));
    }
    x.host.on_apply = Some(|f| restart_outside(f, "cron.service"));
    let out = x.run_next().unwrap();
    assert_eq!((out.state, out.reason), (State::Verifying, None));
    assert_eq!(
        saved_report(&x),
        serde_json::json!({"count": 0, "skipped": TOO_MANY_UNITS})
    );
    // Not read again after the steps: nothing to compare with.
    assert_eq!(x.host.timestamp_reads, 1);
}

#[test]
fn a_failed_read_is_reported_and_changes_nothing_else() {
    let k = Key::new(1);
    let mut x = approved(&k, vec![]);
    x.host.timestamps_error = Some("bus_unavailable");
    let out = x.run_next().unwrap();
    assert_eq!((out.state, out.reason), (State::Verifying, None));
    assert_eq!(
        saved_report(&x),
        serde_json::json!({"count": 0, "skipped": "bus_unavailable"})
    );
}

#[test]
fn a_host_that_cannot_tell_reports_nothing() {
    let k = Key::new(1);
    let mut x = approved(&k, vec![]);
    x.host.timestamps = false;
    x.host.on_apply = Some(|f| restart_outside(f, "cron.service"));
    let out = x.run_next().unwrap();
    assert_eq!((out.state, out.reason), (State::Verifying, None));
    assert_eq!(saved_report(&x), serde_json::Value::Null);
}

#[test]
fn a_failed_step_reports_before_the_rollback() {
    let k = Key::new(1);
    let mut x = approved(&k, vec![restart_nginx()]);
    x.host.on_apply = Some(|f| restart_outside(f, "cron.service"));
    x.host.fail_on = Some("unit");
    let out = x.run_next().unwrap();
    assert_eq!(out.state, State::RolledBack);
    let want = serde_json::json!({"units": ["cron.service"], "count": 1});
    // In the save marking `rolling_back`, the last one before the
    // rollback started; and kept after it.
    assert_eq!(x.host.outside_at_rollback, Some(want.clone()));
    assert_eq!(saved_report(&x), want);
    assert!(x.host.log.iter().any(|l| l == "rollback snap-1"));
    assert_eq!(x.host.timestamp_reads, 2);
}

#[test]
fn a_failed_default_check_reports_before_the_rollback() {
    let k = Key::new(1);
    let mut x = approved(&k, vec![restart_nginx()]);
    x.host.on_apply = Some(|f| {
        restart_outside(f, "cron.service");
        // The restart does not bring nginx up: the default check fails.
        f.active.retain(|u| u != "nginx.service");
        f.fail_start.push("nginx.service".into());
    });
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::RolledBack, Some("unit_not_active"))
    );
    let want = serde_json::json!({"units": ["cron.service"], "count": 1});
    assert_eq!(x.host.outside_at_rollback, Some(want.clone()));
    assert_eq!(saved_report(&x), want);
}

#[test]
fn a_failed_procedure_check_reports_before_the_rollback() {
    let k = Key::new(1);
    let mut x = approved(&k, vec![unit_active()]);
    x.host.on_apply = Some(|f| restart_outside(f, "ssh.service"));
    x.host.fail_on = Some("check");
    let out = x.run_next().unwrap();
    assert_eq!(out.state, State::RolledBack);
    let want = serde_json::json!({"units": ["ssh.service"], "count": 1});
    assert_eq!(x.host.outside_at_rollback, Some(want.clone()));
    assert_eq!(saved_report(&x), want);
}

#[test]
fn a_failed_read_on_a_failed_run_is_reported_and_the_rollback_goes_on() {
    let k = Key::new(1);
    let mut x = approved(&k, vec![restart_nginx()]);
    x.host.on_apply = Some(|f| {
        restart_outside(f, "cron.service");
        f.timestamps_error = Some("bus_unavailable");
    });
    x.host.fail_on = Some("unit");
    let out = x.run_next().unwrap();
    assert_eq!(out.state, State::RolledBack);
    let want = serde_json::json!({"count": 0, "skipped": "bus_unavailable"});
    assert_eq!(x.host.outside_at_rollback, Some(want.clone()));
    assert_eq!(saved_report(&x), want);
    assert!(x.host.log.iter().any(|l| l == "rollback snap-1"));
}

#[test]
fn a_failed_run_left_to_a_person_reports_too() {
    let k = Key::new(1);
    let mut x = approved(&k, vec![restart_nginx()]);
    x.cfg.rollback_mode = RollbackMode::Manual;
    x.host.on_apply = Some(|f| restart_outside(f, "cron.service"));
    x.host.fail_on = Some("unit");
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::NeedsAttention, Some(ROLLBACK_MANUAL_REQUIRED))
    );
    assert!(!x.host.log.iter().any(|l| l.starts_with("rollback")));
    assert_eq!(
        saved_report(&x),
        serde_json::json!({"units": ["cron.service"], "count": 1})
    );
}

#[test]
fn a_failed_run_with_nothing_restarted_outside_reports_nothing() {
    for timestamps in [true, false] {
        let k = Key::new(1);
        let mut x = approved(&k, vec![restart_nginx()]);
        x.host.timestamps = timestamps;
        x.host.fail_on = Some("unit");
        let out = x.run_next().unwrap();
        assert_eq!(out.state, State::RolledBack);
        assert_eq!(x.host.outside_at_rollback, Some(serde_json::Value::Null));
        assert_eq!(saved_report(&x), serde_json::Value::Null);
    }
}

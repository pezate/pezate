// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The default health checks: the baseline at the snapshot step, the
//! checks at the first and the second health check, and the definitions
//! check.

use super::*;

/// A change made to the fake machine.
type Tweak = fn(&mut Fake);

/// A machine where openssl ships two services (one running) and nginx and
/// ssh run, with two ports listening and one failed unit.
fn machine(x: &mut Executor<Fake>) {
    x.host.pkg_units = vec![(
        "openssl".into(),
        vec!["openssl-a.service".into(), "openssl-b.service".into()],
    )];
    x.host.active = vec![
        "openssl-a.service".into(),
        "nginx.service".into(),
        "ssh.service".into(),
    ];
    x.host.ports = vec![443, 22, 22];
    x.host.failed = 1;
}

fn config_test(profile: &str) -> Step {
    Step::Check(CheckStep {
        kind: plan::CheckKind::ConfigTest,
        name: None,
        port: None,
        url: None,
        expect: None,
        profile: Some(profile.into()),
    })
}

/// An executor with the machine above and `pp-1` (`extra` after the
/// upgrade) approved.
fn approved(k: &Key, extra: Vec<Step>) -> Executor<Fake> {
    let mut x = exec(SecondSigner::Same, &[k]);
    machine(&mut x);
    submit(&mut x, &procedure("pp-1", extra)).unwrap();
    approve1(&mut x, "pp-1", k).unwrap();
    x
}

/// The same, run through its first check.
fn verifying_on_machine(k: &Key) -> Executor<Fake> {
    let mut x = approved(k, vec![restart_nginx(), unit_active()]);
    let out = x.run_next().unwrap();
    assert_eq!((out.state, out.reason), (State::Verifying, None));
    x
}

fn saved_baseline(x: &Executor<Fake>) -> serde_json::Value {
    let v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    v["plans"][0]["baseline"].clone()
}

fn saved_failure(x: &Executor<Fake>) -> serde_json::Value {
    let v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    v["plans"][0]["failure"].clone()
}

#[test]
fn the_baseline_is_saved_and_both_checks_pass() {
    let k = Key::new(1);
    let mut x = approved(
        &k,
        vec![restart_nginx(), config_test("nginx"), unit_active()],
    );
    let out = run_done(&mut x);
    assert_eq!((out.state, out.reason), (State::Done, None));
    let b = saved_baseline(&x);
    // The package's running service and the restarted unit; the
    // package's stopped service is not watched.
    assert_eq!(b["units"], serde_json::json!(["openssl-a.service"]));
    assert_eq!(
        b["operated"],
        serde_json::json!([{ "name": "nginx.service", "since": 0 }])
    );
    assert_eq!(b["ports"], serde_json::json!([22, 443]));
    assert_eq!(b.get("ports_truncated"), None);
    assert_eq!(b["failed_units"], 1);
    assert_eq!(b["healthcheck"], "sha256:settings");
    assert_eq!(
        b["profiles"],
        serde_json::json!([{ "name": "nginx", "sha256": "sha256:nginx" }])
    );
    // Measured at the baseline, at the first check and at the second.
    assert_eq!(x.host.defs_asked, ["defs nginx"; 3]);
}

#[test]
fn a_stopped_package_service_is_not_checked() {
    let k = Key::new(1);
    let mut x = verifying_on_machine(&k);
    // Still stopped at the second check, as it was at the baseline.
    assert!(!x.host.active.iter().any(|u| u == "openssl-b.service"));
    advance(&mut x, SECOND_CHECK);
    assert_eq!(x.run_next().unwrap().state, State::Done);
}

#[test]
fn a_unit_the_plan_stops_is_not_watched() {
    let k = Key::new(1);
    // nginx is restarted, then stopped: its last action is a stop.
    let stop = Step::Unit(UnitStep {
        action: UnitAction::Stop,
        name: "nginx.service".into(),
    });
    let mut x = approved(&k, vec![restart_nginx(), stop]);
    let out = run_done(&mut x);
    assert_eq!((out.state, out.reason), (State::Done, None));
    assert!(!x.host.active.iter().any(|u| u == "nginx.service"));
    let units = saved_baseline(&x)["units"].clone();
    assert_eq!(units, serde_json::json!(["openssl-a.service"]));
}

#[test]
fn each_default_check_fails_at_the_first_check() {
    let k = Key::new(1);
    let breaks: [(Tweak, &str); 4] = [
        (
            |f| f.active.retain(|u| u != "openssl-a.service"),
            "unit_not_active",
        ),
        // The restart does not bring it up.
        (
            |f| {
                f.active.retain(|u| u != "nginx.service");
                f.fail_start.push("nginx.service".into());
            },
            "unit_not_active",
        ),
        (|f| f.ports = vec![22], "port_closed"),
        (|f| f.failed = 2, FAILED_UNITS_INCREASED),
    ];
    for (brk, code) in breaks {
        let mut x = approved(&k, vec![restart_nginx(), unit_active()]);
        x.host.on_apply = Some(brk);
        let out = x.run_next().unwrap();
        assert_eq!((out.state, out.reason), (State::RolledBack, Some(code)));
        assert_eq!(saved_failure(&x), code);
        assert!(CHECK_VERDICTS.contains(&code));
        // After the last change, before the procedure's own check.
        assert_eq!(
            x.host.log,
            [
                "snapshot",
                "apply 1",
                "unit Restart nginx.service",
                "waited free",
                "rollback snap-1"
            ]
        );
    }
    // Fewer failed units, or more ports, is fine.
    let mut x = approved(&k, vec![unit_active()]);
    x.host.on_apply = Some(|f| {
        f.failed = 0;
        f.ports.push(8080);
    });
    assert_eq!(x.run_next().unwrap().state, State::Verifying);
}

#[test]
fn each_default_check_fails_at_the_second_check() {
    let k = Key::new(1);
    let breaks: [(Tweak, &str); 3] = [
        (
            |f| f.active.retain(|u| u != "openssl-a.service"),
            "unit_not_active",
        ),
        (|f| f.ports = vec![443], "port_closed"),
        (|f| f.failed = 5, FAILED_UNITS_INCREASED),
    ];
    for (brk, code) in breaks {
        let mut x = verifying_on_machine(&k);
        brk(&mut x.host);
        advance(&mut x, SECOND_CHECK);
        let checks_before = checks(&x);
        let out = x.run_next().unwrap();
        assert_eq!(
            (out.state, out.reason),
            (State::RolledBack, Some(SECOND_CHECK_FAILED))
        );
        assert_eq!(saved_verify(&x)["check_code"], code);
        // The procedure's own checks did not run.
        assert_eq!(checks(&x), checks_before);
    }
}

#[test]
fn a_measurement_that_fails_is_not_a_verdict() {
    let k = Key::new(1);
    for what in ["unit_active", "listening_ports", "failed_units"] {
        // At the baseline: the run stops before the snapshot.
        let mut x = approved(&k, vec![unit_active()]);
        x.host.fact_error = Some(what);
        let out = x.run_next().unwrap();
        assert_eq!(
            (out.state, out.reason),
            (State::Invalid, Some("fact_unreadable")),
            "{what}"
        );
        assert!(x.host.log.is_empty(), "{what}: {:?}", x.host.log);
        // At the second check: could not run, rolled back all the same.
        let mut x = verifying_on_machine(&k);
        x.host.fact_error = Some(what);
        advance(&mut x, SECOND_CHECK);
        let out = x.run_next().unwrap();
        assert_eq!(
            (out.state, out.reason),
            (State::RolledBack, Some(SECOND_CHECK_NOT_RUN)),
            "{what}"
        );
        assert_eq!(saved_verify(&x)["check_code"], "fact_unreadable");
    }
    // A package's file list that cannot be read: before the snapshot.
    let mut x = approved(&k, vec![]);
    x.host.fact_error = Some("package_units");
    let out = x.run_next().unwrap();
    assert_eq!(out.state, State::Invalid);
    assert!(x.host.log.is_empty());
    // A profile file that cannot be read at the baseline: the same.
    let mut x = approved(&k, vec![config_test("nginx")]);
    x.host.fact_error = Some("profile");
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::Invalid, Some("fact_unreadable"))
    );
    assert!(x.host.log.is_empty());
    // At the first check: rolled back with the host's code.
    let mut x = approved(&k, vec![]);
    x.host.on_apply = Some(|f| f.fact_error = Some("listening_ports"));
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::RolledBack, Some("fact_unreadable"))
    );
}

#[test]
fn the_baseline_survives_a_restart() {
    let k = Key::new(1);
    let x = verifying_on_machine(&k);
    let cfg = x.cfg.clone();
    let saved = x.host.saved.clone();
    // A fresh host after the restart: what it would measure now is not a
    // new baseline; the saved one is compared.
    let fresh = |f: fn(&mut Fake)| {
        let mut h = Fake::new();
        h.now = "2026-11-21T09:00:00Z".into();
        h.active = vec!["openssl-a.service".into(), "nginx.service".into()];
        h.ports = vec![22, 443];
        h.failed = 1;
        f(&mut h);
        h
    };
    let mut y = Executor::restore(cfg.clone(), fresh(|_| {}), &saved).unwrap();
    assert_eq!(y.state("pp-1"), Some(State::Verifying));
    assert_eq!(saved_baseline(&y), saved_baseline(&x));
    assert_eq!(y.run_next().unwrap().state, State::Done);

    let mut y = Executor::restore(cfg.clone(), fresh(|h| h.ports = vec![443]), &saved).unwrap();
    let out = y.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::RolledBack, Some(SECOND_CHECK_FAILED))
    );
    assert_eq!(saved_verify(&y)["check_code"], "port_closed");

    // A procedure saved before baselines existed cannot be checked.
    let mut v: serde_json::Value = serde_json::from_slice(&saved).unwrap();
    v["plans"][0].as_object_mut().unwrap().remove("baseline");
    let old = serde_json::to_vec(&v).unwrap();
    let mut y = Executor::restore(cfg, fresh(|_| {}), &old).unwrap();
    let out = y.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::RolledBack, Some(SECOND_CHECK_NOT_RUN))
    );
    assert_eq!(saved_verify(&y)["check_code"], "no_baseline");
}

#[test]
fn caps() {
    let k = Key::new(1);
    // More ports than kept: the lowest are kept, the fact is recorded, and
    // only those are checked.
    let mut x = approved(&k, vec![]);
    x.host.ports = (1..=5000).collect();
    x.host.on_apply = Some(|f| f.ports.retain(|p| *p != 4097 && *p != 5000));
    let out = run_done(&mut x);
    assert_eq!((out.state, out.reason), (State::Done, None));
    let b = saved_baseline(&x);
    assert_eq!(b["ports"].as_array().unwrap().len(), MAX_BASELINE_PORTS);
    assert_eq!(b["ports"][MAX_BASELINE_PORTS - 1], 4096);
    assert_eq!(b["ports_truncated"], true);
    // A recorded one closing still fails.
    let mut x = approved(&k, vec![]);
    x.host.ports = (1..=5000).collect();
    x.host.on_apply = Some(|f| f.ports.retain(|p| *p != 4096));
    let out = x.run_next().unwrap();
    assert_eq!(out.reason, Some("port_closed"));

    // Too many units to watch: the run stops before the snapshot.
    let mut x = approved(&k, vec![]);
    x.host.pkg_units = vec![(
        "openssl".into(),
        (0..=MAX_WATCHED_UNITS)
            .map(|i| format!("u{i}.service"))
            .collect(),
    )];
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::Invalid, Some("too_many_watched_units"))
    );
    assert!(x.host.log.is_empty());
    // Exactly the cap is fine.
    let mut x = approved(&k, vec![]);
    x.host.pkg_units = vec![(
        "openssl".into(),
        (0..MAX_WATCHED_UNITS)
            .map(|i| format!("u{i}.service"))
            .collect(),
    )];
    assert_eq!(x.run_next().unwrap().state, State::Verifying);
}

#[test]
fn changed_definitions_go_to_a_person_at_the_first_check() {
    let k = Key::new(1);
    // Each also takes a unit down: the definitions are looked at first,
    // and no check of either definition runs, nothing is rolled back.
    let changes: [Tweak; 4] = [
        |f| {
            f.active.clear();
            f.settings = "sha256:other".into();
        },
        |f| {
            f.active.clear();
            f.profile_hash = vec![("nginx".into(), "sha256:new".into())];
        },
        |f| {
            f.active.clear();
            f.fact_error = Some("profile");
        },
        |f| {
            f.active.clear();
            f.fact_error = Some("settings");
        },
    ];
    for change in changes {
        let mut x = approved(&k, vec![config_test("nginx"), unit_active()]);
        x.host.on_apply = Some(change);
        let out = x.run_next().unwrap();
        assert_eq!(
            (out.state, out.reason),
            (State::NeedsAttention, Some(CHECK_DEFINITIONS_CHANGED))
        );
        assert_eq!(saved_failure(&x), CHECK_DEFINITIONS_CHANGED);
        // The profile ran once before the snapshot, never after.
        assert_eq!(x.host.log, ["check", "snapshot", "apply 1"]);
        assert!(x.paused());
    }
}

#[test]
fn changed_definitions_go_to_a_person_at_the_second_check() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    machine(&mut x);
    submit(
        &mut x,
        &procedure("pp-1", vec![config_test("nginx"), unit_active()]),
    )
    .unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    assert_eq!(x.run_next().unwrap().state, State::Verifying);
    let checks_before = checks(&x);
    // config-apply during the wait: the profile was edited.
    x.host.profile_hash = vec![("nginx".into(), "sha256:edited".into())];
    advance(&mut x, SECOND_CHECK);
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::NeedsAttention, Some(CHECK_DEFINITIONS_CHANGED))
    );
    assert_eq!(saved_failure(&x), CHECK_DEFINITIONS_CHANGED);
    assert_eq!(saved_verify(&x)["check_code"], CHECK_DEFINITIONS_CHANGED);
    assert_eq!(checks(&x), checks_before);
    assert!(!x.host.log.iter().any(|l| l.starts_with("rollback")));
    assert!(x.paused());
}

#[test]
fn a_plan_cannot_turn_the_defaults_off() {
    let k = Key::new(1);
    // No check step at all: the defaults run after the last step.
    let mut x = approved(&k, vec![]);
    x.host.on_apply = Some(|f| f.active.clear());
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::RolledBack, Some("unit_not_active"))
    );
    // A check placed before the upgrade does not move them before it.
    let mut x = exec(SecondSigner::Same, &[&k]);
    machine(&mut x);
    let early = Procedure {
        steps: vec![
            Step::Snapshot {},
            unit_active(),
            Step::Package(PackageStep {
                action: PackageAction::Upgrade,
                name: "openssl".into(),
                from: "3.0.13-0ubuntu3.1".into(),
                to: Some("3.0.13-0ubuntu3.2".into()),
                cves: vec![],
            }),
        ],
        ..plan::parse(&procedure("pp-1", vec![])).unwrap()
    };
    submit(&mut x, &plan::canonical(&early).unwrap()).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    x.host.on_apply = Some(|f| f.failed = 9);
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::RolledBack, Some(FAILED_UNITS_INCREASED))
    );
    assert_eq!(
        x.host.log,
        [
            "snapshot",
            "check",
            "apply 1",
            "waited free",
            "rollback snap-1"
        ]
    );
    // Nothing in a procedure can name them: an unknown field is refused.
    let mut v: serde_json::Value =
        serde_json::from_slice(&procedure("pp-2", vec![unit_active()])).unwrap();
    v["default_checks"] = serde_json::json!(false);
    assert!(x.submit(&serde_json::to_vec(&v).unwrap()).is_err());
    let mut v: serde_json::Value =
        serde_json::from_slice(&procedure("pp-3", vec![unit_active()])).unwrap();
    v["steps"][2]["default"] = serde_json::json!(false);
    assert!(x.submit(&serde_json::to_vec(&v).unwrap()).is_err());
}

#[test]
fn a_unit_the_plan_restarts_must_run_afterwards() {
    let k = Key::new(1);
    // Not running before: the restart starts it, and it must be running
    // at both checks.
    let mut x = approved(&k, vec![restart_nginx()]);
    x.host.active.retain(|u| u != "nginx.service");
    let first = x.run_next().unwrap();
    assert_eq!((first.state, first.reason), (State::Verifying, None));
    let op = saved_baseline(&x)["operated"].clone();
    assert_eq!(op[0]["name"], "nginx.service");
    x.host.active.retain(|u| u != "nginx.service");
    advance(&mut x, SECOND_CHECK);
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::RolledBack, Some(SECOND_CHECK_FAILED))
    );
    assert_eq!(saved_verify(&x)["check_code"], "unit_not_active");
    // The restart does not bring it up: a verdict at the first check.
    let mut x = approved(&k, vec![restart_nginx()]);
    x.host.active.retain(|u| u != "nginx.service");
    x.host.fail_start.push("nginx.service".into());
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::RolledBack, Some("unit_not_active"))
    );
    // A package's service that a step restarts is judged as restarted,
    // not against the baseline.
    let mut x = approved(&k, vec![restart_nginx()]);
    x.host.pkg_units[0].1.push("nginx.service".into());
    x.host.active.retain(|u| u != "nginx.service");
    assert_eq!(run_done(&mut x).state, State::Done);
    let b = saved_baseline(&x);
    assert_eq!(b["units"], serde_json::json!(["openssl-a.service"]));
    assert_eq!(b["operated"][0]["name"], "nginx.service");
}

#[test]
fn a_one_shot_passes_when_it_ran_after_the_step_and_succeeded() {
    let k = Key::new(1);
    let mut x = approved(&k, vec![restart_nginx()]);
    x.host.active.retain(|u| u != "nginx.service");
    x.host.oneshot = vec![("nginx.service".into(), true)];
    // It ran once before the plan.
    x.host.started = vec![("nginx.service".into(), 7)];
    x.host.starts = 7;
    assert_eq!(run_done(&mut x).state, State::Done);
    assert_eq!(saved_baseline(&x)["operated"][0]["since"], 7);
    // Failed: a verdict.
    let mut x = approved(&k, vec![restart_nginx()]);
    x.host.active.retain(|u| u != "nginx.service");
    x.host.oneshot = vec![("nginx.service".into(), false)];
    let out = x.run_next().unwrap();
    assert_eq!(out.reason, Some("unit_not_active"));
    // Succeeded, but not since the step: a verdict.
    let mut x = approved(&k, vec![restart_nginx()]);
    x.host.active.retain(|u| u != "nginx.service");
    x.host.oneshot = vec![("nginx.service".into(), true)];
    x.host.started = vec![("nginx.service".into(), 7)];
    x.host.fail_start.push("nginx.service".into());
    let out = x.run_next().unwrap();
    assert_eq!(out.reason, Some("unit_not_active"));
}

#[test]
fn ephemeral_and_ignored_ports_are_left_out() {
    let k = Key::new(1);
    let mut x = approved(&k, vec![]);
    x.host.ports = vec![22, 443, 32768, 40000, 60999, 61000];
    // The ephemeral ones close or move: no verdict.
    x.host.on_apply = Some(|f| f.ports = vec![22, 443, 61000, 45000]);
    assert_eq!(run_done(&mut x).state, State::Done);
    assert_eq!(
        saved_baseline(&x)["ports"],
        serde_json::json!([22, 443, 61000])
    );
    // The kernel's own range, as read.
    let mut x = approved(&k, vec![]);
    x.host.ports = vec![22, 443, 61000];
    x.host.ephemeral = Some((1024, 65535));
    x.run_next().unwrap();
    assert_eq!(saved_baseline(&x)["ports"], serde_json::json!([22, 443]));
    // Ports and units root leaves out.
    let mut x = approved(&k, vec![restart_nginx()]);
    x.cfg.defaults.ignore_ports = vec![443];
    x.cfg.defaults.ignore_units = vec!["openssl-a.service".into(), "nginx.service".into()];
    x.host.on_apply = Some(|f| {
        f.ports = vec![22];
        f.active.clear();
        f.fail_start.push("nginx.service".into());
    });
    assert_eq!(x.run_next().unwrap().state, State::Verifying);
    let b = saved_baseline(&x);
    assert_eq!(b["ports"], serde_json::json!([22]));
    assert_eq!(b["units"], serde_json::json!([]));
    assert_eq!(b.get("operated"), None);
}

#[test]
fn starting_and_stopping_units_are_waited_for_alike() {
    let k = Key::new(1);
    let up: fn(&mut Fake) = |f| {
        f.active.retain(|u| u != "openssl-a.service");
        f.starting.push("openssl-a.service".into());
    };
    let down: fn(&mut Fake) = |f| {
        f.active.retain(|u| u != "openssl-a.service");
        f.stopping.push("openssl-a.service".into());
    };
    for (on_apply, what) in [(up, "starting"), (down, "stopping")] {
        // Active again at the next look: passes after one wait.
        let mut x = approved(&k, vec![]);
        x.host.on_apply = Some(on_apply);
        x.host.on_sleep = Some(|f| {
            f.starting.clear();
            f.stopping.clear();
            f.active.push("openssl-a.service".into());
        });
        assert_eq!(x.run_next().unwrap().state, State::Verifying, "{what}");
        assert_eq!(x.host.slept, [SETTLE_POLL_SECS], "{what}");
        // Never active: unit_not_active once the settle time has passed.
        let mut x = approved(&k, vec![]);
        x.cfg.defaults.settle = 10;
        x.host.on_apply = Some(on_apply);
        let out = x.run_next().unwrap();
        assert_eq!(out.reason, Some("unit_not_active"), "{what}");
        assert_eq!(x.host.slept.iter().sum::<u64>(), 10, "{what}");
    }
}

#[test]
fn the_checks_settle_before_deciding() {
    let k = Key::new(1);
    // Still activating at the first look, active at the next.
    let mut x = approved(&k, vec![]);
    x.host.on_apply = Some(|f| {
        f.active.retain(|u| u != "openssl-a.service");
        f.starting.push("openssl-a.service".into());
        f.ports.retain(|p| *p != 443);
    });
    x.host.on_sleep = Some(|f| {
        f.starting.clear();
        f.active.push("openssl-a.service".into());
        f.ports.push(443);
    });
    assert_eq!(x.run_next().unwrap().state, State::Verifying);
    assert_eq!(x.host.slept, [SETTLE_POLL_SECS]);
    // Never comes up: decided after the settle time, by the clock.
    for (settle, code) in [
        (60, "unit_not_active"),
        (10, "unit_not_active"),
        (0, "unit_not_active"),
    ] {
        let mut x = approved(&k, vec![]);
        x.cfg.defaults.settle = settle;
        x.host.on_apply = Some(|f| {
            f.active.retain(|u| u != "openssl-a.service");
            f.starting.push("openssl-a.service".into());
        });
        let out = x.run_next().unwrap();
        assert_eq!(out.reason, Some(code), "{settle}");
        assert_eq!(x.host.slept.iter().sum::<u64>(), settle, "{settle}");
    }
    // A port never listening again: port_closed after the wait.
    let mut x = approved(&k, vec![]);
    x.host.on_apply = Some(|f| f.ports.retain(|p| *p != 443));
    assert_eq!(x.run_next().unwrap().reason, Some("port_closed"));
    assert_eq!(x.host.slept.iter().sum::<u64>(), 60);
    // At most MAX_SETTLE_SECS, whatever the setting.
    let mut x = approved(&k, vec![]);
    x.cfg.defaults.settle = 100_000;
    x.host.on_apply = Some(|f| f.ports.retain(|p| *p != 443));
    assert_eq!(x.run_next().unwrap().reason, Some("port_closed"));
    assert_eq!(x.host.slept.iter().sum::<u64>(), MAX_SETTLE_SECS);
    // A definite failure is not waited for, even with something settling.
    let mut x = approved(&k, vec![]);
    x.host.on_apply = Some(|f| {
        f.ports.retain(|p| *p != 443);
        f.failed = 3;
    });
    assert_eq!(x.run_next().unwrap().reason, Some(FAILED_UNITS_INCREASED));
    assert!(x.host.slept.is_empty());
    // The second check settles too.
    let mut x = verifying_on_machine(&k);
    x.host.ports.retain(|p| *p != 443);
    x.host.on_sleep = Some(|f| f.ports.push(443));
    advance(&mut x, SECOND_CHECK);
    assert_eq!(x.run_next().unwrap().state, State::Done);
    assert_eq!(x.host.slept, [SETTLE_POLL_SECS]);
}

/// A `unit_inactive` check of `name`.
fn unit_inactive(name: &str) -> Step {
    Step::Check(CheckStep {
        kind: plan::CheckKind::UnitInactive,
        name: Some(name.into()),
        port: None,
        url: None,
        expect: None,
        profile: None,
    })
}

/// The checks asked for before the snapshot (the fake logs a passed
/// check as `check`, the snapshot as `snapshot`).
fn checks_before_snapshot(x: &Executor<Fake>) -> usize {
    x.host
        .log
        .iter()
        .take_while(|l| *l != "snapshot")
        .filter(|l| *l == "check")
        .count()
}

#[test]
fn each_profile_runs_once_before_the_snapshot() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    machine(&mut x);
    x.cfg.healthcheck_allow.push("web".into());
    let steps = vec![
        restart_nginx(),
        unit_active(),
        config_test("web"),
        config_test("nginx"),
        unit_inactive("auditd.service"),
    ];
    submit(&mut x, &procedure("pp-1", steps)).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    let out = x.run_next().unwrap();
    assert_eq!((out.state, out.reason), (State::Verifying, None));
    // Once per profile, in name order, before anything changed; never
    // unit_active or unit_inactive.
    assert_eq!(checks_before_snapshot(&x), 2);
    assert_eq!(
        x.host.checked[..2],
        ["config_test:nginx", "config_test:web"]
    );
    assert_eq!(x.host.log[..3], ["check", "check", "snapshot"]);
    // Then the procedure's own checks after the steps, as before.
    assert_eq!(
        x.host.checked[2..],
        [
            "unit_active:nginx.service",
            "config_test:web",
            "config_test:nginx",
            "unit_inactive:auditd.service",
        ]
    );
    assert!(x.healthcheck_before_of("pp-1").is_none());
    let v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    assert!(v["plans"][0].get("healthcheck_before").is_none());
}

#[test]
fn a_profile_named_twice_is_refused_on_arrival() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    machine(&mut x);
    x.cfg.healthcheck_allow.push("web".into());
    let steps = vec![
        restart_nginx(),
        unit_active(),
        config_test("web"),
        config_test("nginx"),
        config_test("web"),
    ];
    assert_eq!(
        x.submit(&procedure("pp-1", steps)).unwrap_err().code,
        "duplicate_health_check"
    );
    assert!(x.host.checked.is_empty());
    // Distinct profiles are taken.
    let steps = vec![
        restart_nginx(),
        unit_active(),
        config_test("web"),
        config_test("nginx"),
    ];
    submit(&mut x, &procedure("pp-1", steps)).unwrap();
}

/// A check that ran and failed is `healthcheck_failed_before`; a run that
/// gave no verdict (the host's code is not one of [`CHECK_VERDICTS`]) is
/// `healthcheck_not_run_before`. Both stop the run the same way.
#[test]
fn a_profile_that_fails_before_stops_the_run_before_the_snapshot() {
    let k = Key::new(1);
    for (code, why) in [
        ("check_failed", HEALTHCHECK_FAILED_BEFORE),
        ("check_timeout", HEALTHCHECK_FAILED_BEFORE),
        (
            "healthcheck_profile_not_configured",
            HEALTHCHECK_NOT_RUN_BEFORE,
        ),
        ("healthcheck_not_started", HEALTHCHECK_NOT_RUN_BEFORE),
        ("healthcheck_not_run", HEALTHCHECK_NOT_RUN_BEFORE),
        ("healthcheck_unexpected_result", HEALTHCHECK_NOT_RUN_BEFORE),
        ("deadline_exceeded", HEALTHCHECK_NOT_RUN_BEFORE),
    ] {
        let mut x = exec(SecondSigner::Same, &[&k]);
        machine(&mut x);
        x.cfg.healthcheck_allow.push("web".into());
        x.host.profile_fails = vec![("web".into(), code)];
        submit(
            &mut x,
            &procedure(
                "pp-1",
                vec![
                    restart_nginx(),
                    config_test("nginx"),
                    config_test("web"),
                    unit_active(),
                ],
            ),
        )
        .unwrap();
        approve1(&mut x, "pp-1", &k).unwrap();
        let out = x.run_next().unwrap();
        assert_eq!(
            (out.state, out.reason),
            (State::Invalid, Some(why)),
            "{code}"
        );
        // Nothing changed: no snapshot, no apply, no unit action, no
        // rollback; only the two profiles were run.
        assert_eq!(x.host.log, ["check"], "{code}");
        assert_eq!(x.host.checked, ["config_test:nginx", "config_test:web"]);
        assert!(!x.paused());
        assert_eq!(
            x.healthcheck_before_of("pp-1"),
            Some(&HealthcheckBefore {
                profile: "web".into(),
                code: code.into(),
            })
        );
        let v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
        assert_eq!(
            v["plans"][0]["healthcheck_before"],
            serde_json::json!({"profile": "web", "code": code})
        );
        assert_eq!(saved_failure(&x), why, "{code}");
        assert!(v["plans"][0]["snapshot"].is_null());
        // Kept across a restart.
        let y = Executor::restore(x.cfg.clone(), Fake::new(), &x.host.saved).unwrap();
        assert_eq!(y.healthcheck_before_of("pp-1").unwrap().profile, "web");
    }
}

/// With restore backend `none` the profile runs at step 0 too, before the
/// restore point is recorded. (V2 still refuses every run on such a
/// host, `backend_none_not_ready`, so the steps are run directly.)
#[test]
fn a_profile_that_fails_before_stops_a_none_run_before_its_restore_point() {
    let k = Key::new(1);
    for fails in [false, true] {
        let mut x = exec(SecondSigner::Same, &[&k]);
        x.cfg.restore_backend = RestoreBackend::None;
        x.stored_backend = RestoreBackend::None;
        if fails {
            x.host.profile_fails = vec![("nginx".into(), "check_failed")];
        }
        submit(&mut x, &procedure("pp-1", vec![config_test("nginx")])).unwrap();
        approve1(&mut x, "pp-1", &k).unwrap();
        x.plans[0].state = State::Running;
        let proc = Procedure {
            steps: vec![Step::Snapshot {}, config_test("nginx")],
            ..x.plans[0].proc.clone()
        };
        let out = x.apply_steps(0, &proc, None);
        if fails {
            assert_eq!(out, (State::Invalid, Some(HEALTHCHECK_FAILED_BEFORE)));
            assert!(x.plans[0].restore_point.is_none());
            assert!(x.plans[0].baseline.is_none());
            assert_eq!(x.host.checked, ["config_test:nginx"]);
            assert_eq!(
                x.healthcheck_before_of("pp-1").map(|h| h.code.as_str()),
                Some("check_failed")
            );
            assert!(!x.paused());
        } else {
            assert_eq!(out, (State::Verifying, None));
            assert!(matches!(
                x.plans[0].restore_point,
                Some(RestorePoint::NotTaken { .. })
            ));
            assert_eq!(x.host.checked, ["config_test:nginx", "config_test:nginx"]);
        }
        assert!(!x.host.log.iter().any(|l| l == "snapshot"));
    }
}

#[test]
fn unit_inactive_marks_are_kept_with_the_plan() {
    use pezate_ipc::check_mark as m;
    let k = Key::new(1);
    let mut x = approved(
        &k,
        vec![
            restart_nginx(),
            unit_inactive("auditd.service"),
            unit_inactive("ssh.service"),
        ],
    );
    // A mark the executor does not know is never kept.
    x.host.inactive_marks = vec![
        (
            "auditd.service".into(),
            vec![m::UNIT_CAN_BE_TRIGGERED, "made_up_mark"],
        ),
        ("ssh.service".into(), vec!["made_up_mark"]),
    ];
    let out = x.run_next().unwrap();
    // A notice only: the run goes on to its second check.
    assert_eq!((out.state, out.reason), (State::Verifying, None));
    let want = vec![pezate_ipc::CheckMarks {
        unit: "auditd.service".into(),
        marks: vec![m::UNIT_CAN_BE_TRIGGERED.into()],
        processes_read: None,
    }];
    assert_eq!(x.check_marks_of("pp-1"), want.as_slice());
    // Saved with the plan, and read back after a restart.
    let v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    assert_eq!(
        v["plans"][0]["check_marks"],
        serde_json::json!([{"unit": "auditd.service", "marks": ["unit_can_be_triggered"]}])
    );
    let y = Executor::restore(x.cfg.clone(), Fake::new(), &x.host.saved).unwrap();
    assert_eq!(y.check_marks_of("pp-1"), want.as_slice());
    // The second check's look replaces it: now masked too; ssh gets one.
    x.host.inactive_marks = vec![
        (
            "auditd.service".into(),
            vec![m::UNIT_MASKED, m::UNIT_CAN_BE_TRIGGERED],
        ),
        ("ssh.service".into(), vec![m::UNIT_STOPPED_FAILED]),
    ];
    advance(&mut x, SECOND_CHECK);
    assert_eq!(x.run_next().unwrap().state, State::Done);
    let marks: Vec<(&str, Vec<&str>)> = x
        .check_marks_of("pp-1")
        .iter()
        .map(|c| {
            (
                c.unit.as_str(),
                c.marks.iter().map(String::as_str).collect(),
            )
        })
        .collect();
    assert_eq!(
        marks,
        [
            (
                "auditd.service",
                vec![m::UNIT_MASKED, m::UNIT_CAN_BE_TRIGGERED]
            ),
            ("ssh.service", vec![m::UNIT_STOPPED_FAILED]),
        ]
    );
}

#[test]
fn a_pass_without_marks_clears_the_unit_and_a_failure_keeps_none() {
    use pezate_ipc::check_mark as m;
    let k = Key::new(1);
    let mut x = approved(&k, vec![restart_nginx(), unit_inactive("auditd.service")]);
    x.host.inactive_marks = vec![("auditd.service".into(), vec![m::UNIT_MASKED])];
    assert_eq!(x.run_next().unwrap().state, State::Verifying);
    assert_eq!(x.check_marks_of("pp-1").len(), 1);
    // Stopped plainly at the second check: the mark is gone.
    x.host.inactive_marks.clear();
    advance(&mut x, SECOND_CHECK);
    assert_eq!(x.run_next().unwrap().state, State::Done);
    assert!(x.check_marks_of("pp-1").is_empty());
    let v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    assert!(v["plans"][0].get("check_marks").is_none());
    // A check that fails keeps no marks, whatever the host gave.
    let mut x = approved(&k, vec![restart_nginx(), unit_inactive("auditd.service")]);
    x.host.inactive_marks = vec![("auditd.service".into(), vec![m::UNIT_MASKED])];
    x.host.check_code = Some("unit_still_active");
    let out = x.run_next().unwrap();
    assert_ne!(out.state, State::Verifying);
    assert!(x.check_marks_of("pp-1").is_empty());
}

/// A stop of `name`.
fn stop(name: &str) -> Step {
    Step::Unit(UnitStep {
        action: UnitAction::Stop,
        name: name.into(),
    })
}

/// [`approved`], with the units `pp-1` stops allowed.
fn approved_stopping(k: &Key, extra: Vec<Step>) -> Executor<Fake> {
    let mut x = exec(SecondSigner::Same, &[k]);
    machine(&mut x);
    for u in ["legacy-ftp.service", "worker@a.service"] {
        x.cfg.unit_allow.push(u.into());
    }
    submit(&mut x, &procedure("pp-1", extra)).unwrap();
    approve1(&mut x, "pp-1", k).unwrap();
    x
}

/// `pp-1` stops `legacy-ftp.service` and checks it stopped; after the
/// apply, the units in `failing` become failed.
fn stops_ftp(k: &Key, failing: Tweak) -> Executor<Fake> {
    let mut x = approved_stopping(
        k,
        vec![
            stop("legacy-ftp.service"),
            unit_inactive("legacy-ftp.service"),
        ],
    );
    x.host.on_apply = Some(failing);
    x
}

#[test]
fn a_unit_the_plan_stops_that_ends_failed_is_marked_not_rolled_back() {
    use pezate_ipc::check_mark as m;
    let k = Key::new(1);
    // The check before a last step, so that the first health check runs
    // after it (the fake's check gives no marks of its own).
    let mut x = approved_stopping(
        &k,
        vec![
            stop("legacy-ftp.service"),
            unit_inactive("legacy-ftp.service"),
            restart_nginx(),
        ],
    );
    x.host.on_apply = Some(|f| {
        f.failed += 1;
        f.failed_names.push("legacy-ftp.service".into());
    });
    let out = x.run_next().unwrap();
    assert_eq!((out.state, out.reason), (State::Verifying, None));
    assert_eq!(
        saved_baseline(&x)["stopped"],
        serde_json::json!([{"name": "legacy-ftp.service"}])
    );
    let want = vec![pezate_ipc::CheckMarks {
        unit: "legacy-ftp.service".into(),
        marks: vec![m::UNIT_STOPPED_FAILED.into()],
        processes_read: None,
    }];
    assert_eq!(x.check_marks_of("pp-1"), want.as_slice());
    // The second check passes too (its own checks run after the default
    // ones; the fake's plain pass then clears the unit's marks, where a
    // real host would give the same mark for a failed unit).
    advance(&mut x, SECOND_CHECK);
    assert_eq!(x.run_next().unwrap().state, State::Done);
}

#[test]
fn another_unit_that_ends_failed_still_rolls_back() {
    let k = Key::new(1);
    // Not in the plan at all.
    let mut x = stops_ftp(&k, |f| {
        f.failed += 1;
        f.failed_names.push("other.service".into());
    });
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::RolledBack, Some(FAILED_UNITS_INCREASED))
    );
    // The stopped unit and another: the other still counts.
    let mut x = stops_ftp(&k, |f| {
        f.failed += 2;
        f.failed_names.push("legacy-ftp.service".into());
        f.failed_names.push("other.service".into());
    });
    assert_eq!(x.run_next().unwrap().reason, Some(FAILED_UNITS_INCREASED));
}

#[test]
fn an_alias_or_instance_of_the_stopped_unit_is_another_unit() {
    let k = Key::new(1);
    // An alias name of it.
    let mut x = stops_ftp(&k, |f| {
        f.failed += 1;
        f.failed_names.push("vsftpd.service".into());
    });
    assert_eq!(x.run_next().unwrap().reason, Some(FAILED_UNITS_INCREASED));
    // Another instance of a template the plan stops an instance of.
    let mut x = approved_stopping(
        &k,
        vec![stop("worker@a.service"), unit_inactive("worker@a.service")],
    );
    x.host.on_apply = Some(|f| {
        f.failed += 1;
        f.failed_names.push("worker@b.service".into());
    });
    assert_eq!(x.run_next().unwrap().reason, Some(FAILED_UNITS_INCREASED));
    // Stopped but not checked stopped: counted.
    let mut x = approved_stopping(&k, vec![stop("legacy-ftp.service")]);
    x.host.on_apply = Some(|f| {
        f.failed += 1;
        f.failed_names.push("legacy-ftp.service".into());
    });
    assert_eq!(x.run_next().unwrap().reason, Some(FAILED_UNITS_INCREASED));
}

#[test]
fn a_stopped_unit_failed_already_at_the_baseline_is_counted_there() {
    let k = Key::new(1);
    // Failed before the run (in the baseline's count): another unit that
    // fails is not hidden behind it.
    let mut x = approved_stopping(
        &k,
        vec![
            stop("legacy-ftp.service"),
            unit_inactive("legacy-ftp.service"),
        ],
    );
    x.host.failed = 2;
    x.host.failed_names = vec!["legacy-ftp.service".into()];
    x.host.on_apply = Some(|f| {
        f.failed += 1;
        f.failed_names.push("other.service".into());
    });
    assert_eq!(x.run_next().unwrap().reason, Some(FAILED_UNITS_INCREASED));
    assert_eq!(
        saved_baseline(&x)["stopped"],
        serde_json::json!([{"name": "legacy-ftp.service", "failed": true}])
    );
}

#[test]
fn the_decision_to_not_count_the_plans_stopped_units_is_told() {
    let k = Key::new(1);
    let mut x = approved_stopping(
        &k,
        vec![
            stop("legacy-ftp.service"),
            unit_inactive("legacy-ftp.service"),
            restart_nginx(),
        ],
    );
    x.host.on_apply = Some(|f| {
        f.failed += 1;
        f.failed_names.push("legacy-ftp.service".into());
    });
    assert_eq!(x.run_next().unwrap().state, State::Verifying);
    let want = FailedUnitsExcused {
        units: vec!["legacy-ftp.service".into()],
        failed_before: 1,
        failed_now: 2,
        own_fetch: None,
    };
    // Once for the first health check (after its last look).
    assert_eq!(x.host.excused, std::slice::from_ref(&want));
    // The procedure's own check of the unit was told the kept mark, and
    // keeps it although the fake's look gives none (a released unit).
    advance(&mut x, SECOND_CHECK);
    assert_eq!(x.run_next().unwrap().state, State::Done);
    assert_eq!(x.host.excused, [want.clone(), want]);
    assert_eq!(
        x.host.kept.last().unwrap(),
        &(
            "legacy-ftp.service".to_string(),
            vec![pezate_ipc::check_mark::UNIT_STOPPED_FAILED]
        )
    );
    assert_eq!(
        x.check_marks_of("pp-1"),
        [pezate_ipc::CheckMarks {
            unit: "legacy-ftp.service".into(),
            marks: vec![pezate_ipc::check_mark::UNIT_STOPPED_FAILED.into()],
            processes_read: None,
        }]
    );
}

#[test]
fn no_decision_is_told_when_nothing_was_excused() {
    let k = Key::new(1);
    // No unit became failed.
    let mut x = stops_ftp(&k, |_| {});
    assert_eq!(x.run_next().unwrap().state, State::Verifying);
    assert!(x.host.excused.is_empty());
    // Not marked: the check of the unit is told nothing is kept.
    assert_eq!(
        x.host.kept,
        [("legacy-ftp.service".to_string(), Vec::new())]
    );
    // Another unit failed too: the check fails, and no excuse is told.
    let mut x = stops_ftp(&k, |f| {
        f.failed += 2;
        f.failed_names.push("legacy-ftp.service".into());
        f.failed_names.push("other.service".into());
    });
    assert_eq!(x.run_next().unwrap().reason, Some(FAILED_UNITS_INCREASED));
    assert!(x.host.excused.is_empty());
}

#[test]
fn a_stop_seen_to_end_failed_is_marked_and_the_mark_stays() {
    use pezate_ipc::check_mark as m;
    let k = Key::new(1);
    let mut x = stops_ftp(&k, |_| {});
    x.host.stop_ends_failed = vec!["legacy-ftp.service".into()];
    // The fake's look at the unit gives no mark (systemd released it).
    let out = x.run_next().unwrap();
    assert_eq!((out.state, out.reason), (State::Verifying, None));
    let want = [pezate_ipc::CheckMarks {
        unit: "legacy-ftp.service".into(),
        marks: vec![m::UNIT_STOPPED_FAILED.into()],
        processes_read: None,
    }];
    assert_eq!(x.check_marks_of("pp-1"), want);
    // Other marks of a later look are added beside it, in order.
    x.host.inactive_marks = vec![("legacy-ftp.service".into(), vec![m::UNIT_CAN_BE_TRIGGERED])];
    advance(&mut x, SECOND_CHECK);
    assert_eq!(x.run_next().unwrap().state, State::Done);
    assert_eq!(
        x.check_marks_of("pp-1")[0].marks,
        [m::UNIT_STOPPED_FAILED, m::UNIT_CAN_BE_TRIGGERED]
    );
    // Not seen: no mark, the step the same.
    let mut x = stops_ftp(&k, |_| {});
    let out = x.run_next().unwrap();
    assert_eq!((out.state, out.reason), (State::Verifying, None));
    assert!(x.check_marks_of("pp-1").is_empty());
}

#[test]
fn a_pass_without_its_process_list_is_kept_with_the_plan() {
    use pezate_ipc::check_mark as m;
    use pezate_ipc::processes_read::NOT_LOADED;
    let k = Key::new(1);
    let mut x = approved(
        &k,
        vec![
            restart_nginx(),
            unit_inactive("auditd.service"),
            unit_inactive("ssh.service"),
            unit_inactive("cups.service"),
        ],
    );
    // Alone; beside a mark; a word the executor does not know is not kept.
    x.host.inactive_processes = vec![
        ("auditd.service".into(), NOT_LOADED),
        ("ssh.service".into(), NOT_LOADED),
        ("cups.service".into(), "made_up"),
    ];
    x.host.inactive_marks = vec![("ssh.service".into(), vec![m::UNIT_MASKED])];
    let out = x.run_next().unwrap();
    // A notice only: the run goes on to its second check.
    assert_eq!((out.state, out.reason), (State::Verifying, None));
    let want = vec![
        pezate_ipc::CheckMarks {
            unit: "auditd.service".into(),
            marks: vec![],
            processes_read: Some(NOT_LOADED.into()),
        },
        pezate_ipc::CheckMarks {
            unit: "ssh.service".into(),
            marks: vec![m::UNIT_MASKED.into()],
            processes_read: Some(NOT_LOADED.into()),
        },
    ];
    assert_eq!(x.check_marks_of("pp-1"), want.as_slice());
    // Saved with the plan, and read back after a restart.
    let v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    assert_eq!(
        v["plans"][0]["check_marks"],
        serde_json::json!([
            {"unit": "auditd.service", "marks": [], "processes_read": "not_loaded"},
            {"unit": "ssh.service", "marks": ["unit_masked"], "processes_read": "not_loaded"},
        ])
    );
    let y = Executor::restore(x.cfg.clone(), Fake::new(), &x.host.saved).unwrap();
    assert_eq!(y.check_marks_of("pp-1"), want.as_slice());
    // The second look read the processes: auditd is gone, ssh keeps its
    // mark without the word.
    x.host.inactive_processes.clear();
    advance(&mut x, SECOND_CHECK);
    assert_eq!(x.run_next().unwrap().state, State::Done);
    assert_eq!(
        x.check_marks_of("pp-1"),
        [pezate_ipc::CheckMarks {
            unit: "ssh.service".into(),
            marks: vec![m::UNIT_MASKED.into()],
            processes_read: None,
        }]
    );
    let v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    assert!(v["plans"][0]["check_marks"][0]
        .get("processes_read")
        .is_none());
}

#[test]
fn a_check_that_fails_keeps_no_processes_read() {
    let k = Key::new(1);
    let mut x = approved(&k, vec![restart_nginx(), unit_inactive("auditd.service")]);
    x.host.inactive_processes = vec![(
        "auditd.service".into(),
        pezate_ipc::processes_read::NOT_LOADED,
    )];
    x.host.check_code = Some("unit_still_active");
    assert_ne!(x.run_next().unwrap().state, State::Verifying);
    assert!(x.check_marks_of("pp-1").is_empty());
}

/// A list full of entries with only `processes_read` still takes a unit
/// with a mark: it replaces the last such entry, the others keep their
/// order, and a further entry with only the word stays out.
#[test]
fn word_only_entries_never_crowd_out_a_mark() {
    use pezate_ipc::check_mark as m;
    use pezate_ipc::processes_read::NOT_LOADED;
    let max = pezate_ipc::MAX_CHECK_MARKS;
    let words: Vec<String> = (0..=max).map(|i| format!("w{i:02}.service")).collect();
    let mut steps = vec![restart_nginx()];
    steps.extend(words.iter().map(|u| unit_inactive(u)));
    steps.push(unit_inactive("m1.service"));
    steps.push(unit_inactive("m2.service"));
    let k = Key::new(1);
    let mut x = approved(&k, steps);
    x.host.inactive_processes = words.iter().map(|u| (u.clone(), NOT_LOADED)).collect();
    x.host.inactive_marks = vec![
        ("m1.service".into(), vec![m::UNIT_MASKED]),
        ("m2.service".into(), vec![m::UNIT_CAN_BE_TRIGGERED]),
    ];
    assert_eq!(x.run_next().unwrap().state, State::Verifying);
    let word = |u: &String| pezate_ipc::CheckMarks {
        unit: u.clone(),
        marks: vec![],
        processes_read: Some(NOT_LOADED.into()),
    };
    // w32 found the list full; m1 and m2 took the places of w31 and w30.
    let mut want: Vec<pezate_ipc::CheckMarks> = words[..max - 2].iter().map(word).collect();
    want.push(pezate_ipc::CheckMarks {
        unit: "m1.service".into(),
        marks: vec![m::UNIT_MASKED.into()],
        processes_read: None,
    });
    want.push(pezate_ipc::CheckMarks {
        unit: "m2.service".into(),
        marks: vec![m::UNIT_CAN_BE_TRIGGERED.into()],
        processes_read: None,
    });
    assert_eq!(x.check_marks_of("pp-1"), want.as_slice());
    // The same after a restart.
    let y = Executor::restore(x.cfg.clone(), Fake::new(), &x.host.saved).unwrap();
    assert_eq!(y.check_marks_of("pp-1"), want.as_slice());
}

/// The bound itself: in order while there is room; when full, a mark
/// replaces the last word-only entry; a full list of marks, or a new
/// entry without a mark, leaves the list as it is.
#[test]
fn the_check_marks_bound_keeps_marks_first_and_in_order() {
    use pezate_ipc::check_mark as m;
    let max = pezate_ipc::MAX_CHECK_MARKS;
    let e = |u: String, marked: bool| pezate_ipc::CheckMarks {
        unit: u,
        marks: if marked {
            vec![m::UNIT_MASKED.into()]
        } else {
            vec![]
        },
        processes_read: (!marked).then(|| pezate_ipc::processes_read::NOT_LOADED.into()),
    };
    let units = |l: &[pezate_ipc::CheckMarks]| -> Vec<String> {
        l.iter().map(|c| c.unit.clone()).collect()
    };
    // Even units have a mark, odd ones only the word.
    let mut list = Vec::new();
    for i in 0..max {
        crate::keep_check_marks(&mut list, e(format!("u{i:02}"), i % 2 == 0));
    }
    let first = units(&list);
    assert_eq!(first.len(), max);
    // Full: the word-only newcomer stays out.
    crate::keep_check_marks(&mut list, e("late-word".into(), false));
    assert_eq!(units(&list), first);
    // Full: each marked newcomer replaces the last word-only entry.
    let mut want = first.clone();
    for i in 0..max / 2 {
        crate::keep_check_marks(&mut list, e(format!("n{i:02}"), true));
        let last_word = want
            .iter()
            .rposition(|u| u.starts_with('u') && u[1..].parse::<usize>().unwrap() % 2 == 1)
            .unwrap();
        want.remove(last_word);
        want.push(format!("n{i:02}"));
        assert_eq!(units(&list), want);
    }
    // All marks now: a further mark stays out too.
    assert!(list.iter().all(|c| !c.marks.is_empty()));
    crate::keep_check_marks(&mut list, e("late-mark".into(), true));
    assert_eq!(units(&list), want);
    assert_eq!(list.len(), max);
}

#[test]
fn a_stop_mark_and_a_process_list_not_read_are_kept_together() {
    use pezate_ipc::check_mark as m;
    let k = Key::new(1);
    let mut x = stops_ftp(&k, |_| {});
    x.host.stop_ends_failed = vec!["legacy-ftp.service".into()];
    // systemd released the failed unit: its processes cannot be listed.
    x.host.inactive_processes = vec![(
        "legacy-ftp.service".into(),
        pezate_ipc::processes_read::NOT_LOADED,
    )];
    assert_eq!(x.run_next().unwrap().state, State::Verifying);
    assert_eq!(
        x.check_marks_of("pp-1"),
        [pezate_ipc::CheckMarks {
            unit: "legacy-ftp.service".into(),
            marks: vec![m::UNIT_STOPPED_FAILED.into()],
            processes_read: Some("not_loaded".into()),
        }]
    );
}

/// The stop mark does not need a `unit_inactive` check of the unit: a
/// stop seen to end `failed` is marked by itself.
#[test]
fn a_stop_seen_to_end_failed_is_marked_without_a_unit_inactive_check() {
    let k = Key::new(1);
    let mut x = approved_stopping(&k, vec![stop("legacy-ftp.service")]);
    x.host.stop_ends_failed = vec!["legacy-ftp.service".into()];
    let out = x.run_next().unwrap();
    assert_eq!((out.state, out.reason), (State::Verifying, None));
    assert!(!x
        .host
        .checked
        .iter()
        .any(|c| c.starts_with("unit_inactive:")));
    assert_eq!(
        x.check_marks_of("pp-1"),
        [pezate_ipc::CheckMarks {
            unit: "legacy-ftp.service".into(),
            marks: vec![pezate_ipc::check_mark::UNIT_STOPPED_FAILED.into()],
            processes_read: None,
        }]
    );
}

/// The decision to not count the plan's stopped units is told even when
/// the health check then fails on another of its parts (here a port
/// that stays closed): it is told apart from the verdict.
#[test]
fn the_decision_is_told_even_when_the_health_check_fails() {
    let k = Key::new(1);
    let mut x = stops_ftp(&k, |f| {
        f.failed += 1;
        f.failed_names.push("legacy-ftp.service".into());
        f.ports = vec![22];
    });
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::RolledBack, Some("port_closed"))
    );
    assert_eq!(
        x.host.excused,
        [FailedUnitsExcused {
            units: vec!["legacy-ftp.service".into()],
            failed_before: 1,
            failed_now: 2,
            own_fetch: None,
        }]
    );
    // The unit stays marked too, also after a restart.
    let want = [pezate_ipc::CheckMarks {
        unit: "legacy-ftp.service".into(),
        marks: vec![pezate_ipc::check_mark::UNIT_STOPPED_FAILED.into()],
        processes_read: None,
    }];
    assert_eq!(x.check_marks_of("pp-1"), want);
    let y = Executor::restore(x.cfg.clone(), Fake::new(), &x.host.saved).unwrap();
    assert_eq!(y.check_marks_of("pp-1"), want);
}

/// [`approved`], on a host that lists the failed units by name: one,
/// `old.service`, is failed before the run (the count is 1).
fn approved_by_name(k: &Key) -> Executor<Fake> {
    let mut x = approved(k, vec![restart_nginx(), unit_active()]);
    x.host.list_failed = true;
    x.host.failed_names = vec!["old.service".into()];
    x
}

/// Run `x`'s plan with `brk` made after the apply.
fn run_with(mut x: Executor<Fake>, brk: Tweak) -> (Executor<Fake>, Outcome) {
    x.host.on_apply = Some(brk);
    let out = x.run_next().unwrap();
    (x, out)
}

fn rolled_back_failed(out: &Outcome) {
    assert_eq!(
        (out.state, out.reason),
        (State::RolledBack, Some(FAILED_UNITS_INCREASED))
    );
}

/// The newly failed units told and kept with `pp-1`.
fn new_failed(units: &[&str], total: u32, before: u32, now: u32) -> FailedUnitsNew {
    FailedUnitsNew {
        units: units.iter().map(|u| u.to_string()).collect(),
        total,
        failed_before: before,
        failed_now: now,
        notice: None,
    }
}

fn saved_failed_new(x: &Executor<Fake>) -> serde_json::Value {
    let v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    v["plans"][0]["failed_units_new"].clone()
}

#[test]
fn the_failed_names_are_kept_in_the_baseline() {
    let k = Key::new(1);
    let mut x = approved_by_name(&k);
    x.host.failed_names = vec!["b.service".into(), "a.service".into(), "b.service".into()];
    let (x, out) = run_with(x, |_| {});
    assert_eq!(out.state, State::Verifying);
    let b = saved_baseline(&x);
    assert_eq!(
        b["failed_names"],
        serde_json::json!(["a.service", "b.service"])
    );
    assert_eq!(b.get("failed_names_truncated"), None);
    assert_eq!(b["failed_units"], 1);
    assert_eq!(saved_failed_new(&x), serde_json::Value::Null);
    // None failed: an empty list is kept as a list, not as no list.
    let mut x = approved_by_name(&k);
    x.host.failed_names.clear();
    let (x, _) = run_with(x, |_| {});
    assert_eq!(saved_baseline(&x)["failed_names"], serde_json::json!([]));
}

#[test]
fn a_unit_newly_failed_while_another_recovered_rolls_back() {
    let k = Key::new(1);
    // The count stays at 1.
    let (x, out) = run_with(approved_by_name(&k), |f| {
        f.failed_names = vec!["new.service".into()];
    });
    rolled_back_failed(&out);
    assert_eq!(x.host.failed, 1);
    let want = new_failed(&["new.service"], 1, 1, 1);
    assert_eq!(x.host.failed_new, std::slice::from_ref(&want));
    assert_eq!(saved_failed_new(&x), serde_json::to_value(&want).unwrap());
    assert_eq!(x.host.log.last().unwrap(), "rollback snap-1");
}

#[test]
fn a_renamed_unit_that_fails_rolls_back() {
    let k = Key::new(1);
    let mut x = approved_by_name(&k);
    x.host.failed_names = vec!["app-old.service".into()];
    let (x, out) = run_with(x, |f| f.failed_names = vec!["app-new.service".into()]);
    rolled_back_failed(&out);
    assert_eq!(x.host.failed_new[0].units, ["app-new.service"]);
}

#[test]
fn recovered_units_and_the_same_set_pass() {
    let k = Key::new(1);
    // Only a recovery.
    let (x, out) = run_with(approved_by_name(&k), |f| {
        f.failed = 0;
        f.failed_names.clear();
    });
    assert_eq!((out.state, out.reason), (State::Verifying, None));
    assert!(x.host.failed_new.is_empty());
    // The same set, still failed.
    let mut x = approved_by_name(&k);
    x.host.failed = 2;
    x.host.failed_names = vec!["a.service".into(), "b.service".into()];
    let (x, out) = run_with(x, |f| {
        f.failed_names = vec!["b.service".into(), "a.service".into()];
    });
    assert_eq!((out.state, out.reason), (State::Verifying, None));
    assert!(x.host.failed_new.is_empty());
    assert!(x.host.excused.is_empty());
}

#[test]
fn a_new_failure_on_top_rolls_back_and_is_named() {
    let k = Key::new(1);
    let (x, out) = run_with(approved_by_name(&k), |f| {
        f.failed = 2;
        f.failed_names.push("new.service".into());
    });
    rolled_back_failed(&out);
    assert_eq!(saved_failure(&x), FAILED_UNITS_INCREASED);
    assert_eq!(x.host.failed_new, [new_failed(&["new.service"], 1, 1, 2)]);
}

#[test]
fn the_count_still_rolls_back_when_the_names_are_the_same() {
    let k = Key::new(1);
    // Read apart: the count went up, the list did not show it yet.
    let (x, out) = run_with(approved_by_name(&k), |f| f.failed = 2);
    rolled_back_failed(&out);
    assert_eq!(x.host.failed_new, [new_failed(&[], 0, 1, 2)]);
}

#[test]
fn a_new_failure_by_name_at_the_second_check_rolls_back() {
    let k = Key::new(1);
    let (mut x, out) = run_with(approved_by_name(&k), |_| {});
    assert_eq!(out.state, State::Verifying);
    x.host.failed_names = vec!["new.service".into()];
    advance(&mut x, SECOND_CHECK);
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::RolledBack, Some(SECOND_CHECK_FAILED))
    );
    assert_eq!(saved_verify(&x)["check_code"], FAILED_UNITS_INCREASED);
    assert_eq!(x.host.failed_new, [new_failed(&["new.service"], 1, 1, 1)]);
}

#[test]
fn names_are_compared_byte_for_byte() {
    let k = Key::new(1);
    // An escape is not decoded, another instance is another unit, and
    // case counts. The count stays the same; only the name changes.
    let cases: [(&str, Tweak, &str); 4] = [
        (
            "a\\x2db.service",
            |f| f.failed_names = vec!["a-b.service".into()],
            "a-b.service",
        ),
        (
            "a-b.service",
            |f| f.failed_names = vec!["a\\x2db.service".into()],
            "a\\x2db.service",
        ),
        (
            "foo@a.service",
            |f| f.failed_names = vec!["foo@b.service".into()],
            "foo@b.service",
        ),
        (
            "Old.service",
            |f| f.failed_names = vec!["old.service".into()],
            "old.service",
        ),
    ];
    for (before, brk, now) in cases {
        let mut x = approved_by_name(&k);
        x.host.failed_names = vec![before.into()];
        let (x, out) = run_with(x, brk);
        rolled_back_failed(&out);
        assert_eq!(x.host.failed_new[0].units, [now], "{before}");
    }
}

#[test]
fn the_newly_failed_names_told_are_bounded_and_checked() {
    let k = Key::new(1);
    let (x, out) = run_with(approved_by_name(&k), |f| {
        for i in 0..20 {
            f.failed_names.push(format!("n{i:02}.service"));
        }
        // Not of a unit name's form: compared and counted, never told.
        f.failed_names.push("bad name.service".into());
        f.failed_names.push("no-type".into());
    });
    rolled_back_failed(&out);
    let want: Vec<String> = (0..MAX_REPORTED_FAILED_NEW)
        .map(|i| format!("n{i:02}.service"))
        .collect();
    assert_eq!(MAX_REPORTED_FAILED_NEW, 16);
    let got = &x.host.failed_new[0];
    assert_eq!((&got.units, got.total), (&want, 22));
    // Only a name not of the form: still a new failure.
    let (x, out) = run_with(approved_by_name(&k), |f| {
        f.failed_names.push("bad\nname.service".into());
    });
    rolled_back_failed(&out);
    assert_eq!(x.host.failed_new, [new_failed(&[], 1, 1, 1)]);
}

#[test]
fn the_baseline_list_beyond_its_bound_or_unchecked_is_truncated() {
    let list = |names: Vec<String>, truncated| Some(FailedUnitList { names, truncated });
    let many: Vec<String> = (0..=MAX_BASELINE_FAILED_UNITS)
        .map(|i| format!("u{i:03}.service"))
        .collect();
    let (kept, truncated) = baseline_failed_names(list(many.clone(), false));
    assert_eq!(
        (kept.unwrap().len(), truncated),
        (MAX_BASELINE_FAILED_UNITS, true)
    );
    let fit = many[..MAX_BASELINE_FAILED_UNITS].to_vec();
    assert!(!baseline_failed_names(list(fit.clone(), false)).1);
    assert!(baseline_failed_names(list(fit, true)).1);
    assert_eq!(
        baseline_failed_names(list(
            vec!["b.service".into(), "a.service".into(), "b.service".into()],
            false
        )),
        (
            Some(vec!["a.service".to_string(), "b.service".to_string()]),
            false
        )
    );
    assert_eq!(
        baseline_failed_names(list(vec!["a b.service".into(), "c.service".into()], false)),
        (Some(vec!["c.service".to_string()]), true)
    );
    assert_eq!(baseline_failed_names(None), (None, false));

    // Too many failed at the baseline: marked, never read as empty; only
    // the counts are compared.
    let k = Key::new(1);
    let mut x = approved_by_name(&k);
    x.host.failed_names = many;
    let (x, out) = run_with(x, |f| f.failed_names = vec!["new.service".into()]);
    assert_eq!(out.state, State::Verifying);
    assert_eq!(saved_baseline(&x)["failed_names_truncated"], true);
    let mut x = approved_by_name(&k);
    x.host.failed_names = (0..=MAX_BASELINE_FAILED_UNITS)
        .map(|i| format!("u{i:03}.service"))
        .collect();
    let (x, out) = run_with(x, |f| f.failed = 2);
    rolled_back_failed(&out);
    let mut want = new_failed(&[], 0, 1, 2);
    want.notice = Some(pezate_ipc::FAILED_UNITS_NAMES_UNAVAILABLE.into());
    assert_eq!(x.host.failed_new, [want]);
}

#[test]
fn a_truncated_list_at_a_look_is_still_compared() {
    let k = Key::new(1);
    // More failed now than read: a new name among those read rolls back.
    let (x, out) = run_with(approved_by_name(&k), |f| {
        f.failed_names = (0..=MAX_BASELINE_FAILED_UNITS)
            .map(|i| format!("u{i:03}.service"))
            .collect();
    });
    rolled_back_failed(&out);
    let got = &x.host.failed_new[0];
    assert_eq!(got.total, u32::try_from(MAX_BASELINE_FAILED_UNITS).unwrap());
    assert_eq!(got.units.len(), MAX_REPORTED_FAILED_NEW);
    assert_eq!(
        got.notice.as_deref(),
        Some(pezate_ipc::FAILED_UNITS_NAMES_TRUNCATED)
    );
}

#[test]
fn a_list_that_cannot_be_read_rolls_back_with_its_code() {
    let k = Key::new(1);
    let (x, out) = run_with(approved_by_name(&k), |f| {
        f.fact_error = Some("failed_unit_names");
    });
    assert_eq!(
        (out.state, out.reason),
        (State::RolledBack, Some("fact_unreadable"))
    );
    assert!(x.host.failed_new.is_empty());
    // At the baseline: the run stops before the snapshot.
    let mut x = approved_by_name(&k);
    x.host.fact_error = Some("failed_unit_names");
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::Invalid, Some("fact_unreadable"))
    );
    assert!(x.host.log.is_empty());
}

#[test]
fn a_baseline_without_names_compares_the_counts() {
    let k = Key::new(1);
    // A host that cannot list them at the baseline: the swap is not seen,
    // more failed units are.
    let mut x = approved(&k, vec![restart_nginx(), unit_active()]);
    x.host.failed_names = vec!["old.service".into()];
    let (x, out) = run_with(x, |f| {
        f.list_failed = true;
        f.failed_names = vec!["new.service".into()];
    });
    assert_eq!(out.state, State::Verifying);
    assert_eq!(saved_baseline(&x).get("failed_names"), None);
    let mut x = approved(&k, vec![restart_nginx(), unit_active()]);
    x.host.failed_names = vec!["old.service".into()];
    let (x, out) = run_with(x, |f| {
        f.list_failed = true;
        f.failed = 2;
        f.failed_names.push("new.service".into());
    });
    rolled_back_failed(&out);
    let mut want = new_failed(&[], 0, 1, 2);
    want.notice = Some(pezate_ipc::FAILED_UNITS_NAMES_UNAVAILABLE.into());
    assert_eq!(x.host.failed_new, [want]);

    // A state saved before the names were kept loads, and its second
    // check compares the counts although the host can list the names.
    let (x, out) = run_with(approved_by_name(&k), |_| {});
    assert_eq!(out.state, State::Verifying);
    let mut v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    v["plans"][0]["baseline"]
        .as_object_mut()
        .unwrap()
        .remove("failed_names")
        .unwrap();
    let old = serde_json::to_vec(&v).unwrap();
    let restored = |swap: bool| {
        let mut h = Fake::new();
        h.now = x.host.now.clone();
        h.active = x.host.active.clone();
        h.ports = x.host.ports.clone();
        h.list_failed = true;
        h.failed = if swap { 1 } else { 2 };
        h.failed_names = if swap {
            vec!["new.service".into()]
        } else {
            vec!["old.service".into(), "new.service".into()]
        };
        let mut y = Executor::restore(x.cfg.clone(), h, &old).unwrap();
        advance(&mut y, SECOND_CHECK);
        let out = y.run_next().unwrap();
        (y, out)
    };
    let (y, out) = restored(true);
    assert_eq!(out.state, State::Done);
    assert!(y.host.failed_new.is_empty());
    // Never filled in from the look, and `status` is told why the swap
    // was not seen.
    assert_eq!(saved_baseline(&y).get("failed_names"), None);
    assert_eq!(
        y.host.names_notices.last().map(|n| n.notice),
        Some(pezate_ipc::FAILED_UNITS_NAMES_UNAVAILABLE)
    );
    let (y, out) = restored(false);
    assert_eq!(out.reason, Some(SECOND_CHECK_FAILED));
    assert_eq!(saved_verify(&y)["check_code"], FAILED_UNITS_INCREASED);
    assert_eq!(
        y.host.failed_new[0].notice.as_deref(),
        Some(pezate_ipc::FAILED_UNITS_NAMES_UNAVAILABLE)
    );
}

#[test]
fn the_plans_stopped_unit_is_not_counted_by_name_either() {
    let k = Key::new(1);
    // Its own stopped unit fails while old.service recovers: excused, and
    // marked.
    let mut x = stops_ftp(&k, |f| {
        f.failed_names = vec!["legacy-ftp.service".into()];
    });
    x.host.list_failed = true;
    x.host.failed_names = vec!["old.service".into()];
    let out = x.run_next().unwrap();
    assert_eq!((out.state, out.reason), (State::Verifying, None));
    assert!(x.host.failed_new.is_empty());
    assert_eq!(
        x.host.excused,
        [FailedUnitsExcused {
            units: vec!["legacy-ftp.service".into()],
            failed_before: 1,
            failed_now: 1,
            own_fetch: None,
        }]
    );
    // And an unrelated unit too: that one is named, not the stopped one.
    let mut x = stops_ftp(&k, |f| {
        f.failed_names = vec!["legacy-ftp.service".into(), "other.service".into()];
    });
    x.host.list_failed = true;
    x.host.failed_names = vec!["old.service".into()];
    rolled_back_failed(&x.run_next().unwrap());
    assert_eq!(x.host.failed_new[0].units, ["other.service"]);
    assert!(x.host.excused.is_empty());
    // A transient or scope unit is not left out.
    let mut x = stops_ftp(&k, |f| {
        f.failed_names = vec!["run-u12.service".into(), "session-3.scope".into()];
    });
    x.host.list_failed = true;
    x.host.failed_names = vec!["old.service".into()];
    rolled_back_failed(&x.run_next().unwrap());
    assert_eq!(
        x.host.failed_new[0].units,
        ["run-u12.service", "session-3.scope"]
    );
}

/// A baseline with the failed unit names `names` (`None`: saved before
/// they were kept) and `truncated`.
fn names_baseline(names: Option<&[&str]>, truncated: bool) -> Baseline {
    let mut v = serde_json::json!({
        "units": [],
        "ports": [],
        "failed_units": 1,
        "profiles": [],
        "healthcheck": "sha256:settings",
    });
    if let Some(n) = names {
        v["failed_names"] = serde_json::json!(n);
    }
    if truncated {
        v["failed_names_truncated"] = serde_json::json!(true);
    }
    serde_json::from_value(v).unwrap()
}

fn listed(names: &[&str], truncated: bool) -> Option<FailedUnitList> {
    Some(FailedUnitList {
        names: names.iter().map(|n| n.to_string()).collect(),
        truncated,
    })
}

#[test]
fn failed_names_are_compared_as_sets() {
    let none = |_: &str| false;
    let b = names_baseline(Some(&["old.service"]), false);
    // One recovered, another newly failed: the count stays, the name
    // fails, at every level.
    for strict in [false, true] {
        let got = compare_failed_names(&b, listed(&["new.service"], false), strict, none);
        assert_eq!(got.new, ["new.service"]);
        assert_eq!((got.notice, got.fail), (None, true));
    }
    // The same set, in any order and with repeats: passes.
    let b2 = names_baseline(Some(&["a.service", "b.service"]), false);
    let l = listed(&["b.service", "a.service", "b.service"], false);
    assert_eq!(
        compare_failed_names(&b2, l, true, none),
        NamesCompared::default()
    );
    // A recovery alone passes.
    let got = compare_failed_names(&b, listed(&[], false), true, none);
    assert_eq!(got, NamesCompared::default());
    // Not counted: the names the caller leaves out, and nothing else.
    let got = compare_failed_names(
        &b,
        listed(&["own.service", "x.service"], false),
        false,
        |n| n == "own.service",
    );
    assert_eq!(
        (got.new, got.not_counted),
        (
            vec!["x.service".to_string()],
            vec!["own.service".to_string()]
        )
    );
    // Byte for byte: an escape is not decoded, a name of another form is
    // new (it can never be in a baseline).
    let b3 = names_baseline(Some(&["a\\x2db.service"]), false);
    let got = compare_failed_names(&b3, listed(&["a-b.service", "no-type"], false), false, none);
    assert_eq!(got.new, ["a-b.service", "no-type"]);
}

#[test]
fn a_failed_list_cut_at_its_limit_fails_where_names_are_required() {
    let none = |_: &str| false;
    let b = names_baseline(Some(&["old.service"]), false);
    // Protect-2: a list read now that is not complete fails, even when
    // none of the names read is new.
    let got = compare_failed_names(&b, listed(&["old.service"], true), true, none);
    assert!(got.fail);
    assert!(got.new.is_empty());
    assert_eq!(got.notice, Some(pezate_ipc::FAILED_UNITS_NAMES_TRUNCATED));
    // Protect-0 and 1: the names read are compared, with the notice.
    let got = compare_failed_names(&b, listed(&["old.service"], true), false, none);
    assert!(!got.fail);
    assert_eq!(got.notice, Some(pezate_ipc::FAILED_UNITS_NAMES_TRUNCATED));
    let got = compare_failed_names(&b, listed(&["new.service"], true), false, none);
    assert!(got.fail);
    assert_eq!(got.new, ["new.service"]);
    // A baseline list that is not complete, or none now: nothing is
    // compared; only where names are required does it fail.
    let cut = names_baseline(Some(&["old.service"]), true);
    for (base, now) in [(&cut, listed(&["old.service"], false)), (&b, None)] {
        for strict in [false, true] {
            let got = compare_failed_names(base, now.clone(), strict, none);
            assert_eq!(got.fail, strict);
            assert!(got.new.is_empty());
            assert_eq!(got.notice, Some(pezate_ipc::FAILED_UNITS_NAMES_UNAVAILABLE));
        }
    }
}

#[test]
fn a_baseline_without_names_is_never_filled_in() {
    // Saved before the names were kept: the look's list is not taken as
    // the baseline, at any level; only the counts decide.
    let old = names_baseline(None, false);
    for strict in [false, true] {
        let got = compare_failed_names(&old, listed(&["new.service"], false), strict, |_| false);
        assert!(!got.fail);
        assert!(got.new.is_empty());
        assert_eq!(got.notice, Some(pezate_ipc::FAILED_UNITS_NAMES_UNAVAILABLE));
    }
}

#[test]
fn names_are_required_from_protect_2_and_the_stricter_level_decides() {
    use pezate_plan_model::protection_level::ProtectionLevel as L;
    for (level, want) in [
        (Declaration::Declared(L::Pl0), false),
        (Declaration::Declared(L::Pl1), false),
        (Declaration::Declared(L::Pl2), true),
        (Declaration::Declared(L::Pl3), true),
        (Declaration::NotDeclared, true),
        (Declaration::Invalid, true),
    ] {
        assert_eq!(failed_names_required(level), want, "{level:?}");
        assert_eq!(failed_names_required_at(Some(level.code())), want);
    }
    // Not kept (an older baseline): the level now decides alone; a code
    // not known counts as required.
    assert!(!failed_names_required_at(None));
    assert!(failed_names_required_at(Some("PL9")));
}

#[test]
fn the_baseline_keeps_its_level_and_refuses_without_names_at_protect_2() {
    let k = Key::new(1);
    let (x, out) = run_with(approved_by_name(&k), |_| {});
    assert_eq!(out.state, State::Verifying);
    assert_eq!(saved_baseline(&x)["protection_level"], "PL1");
    // At Protect-2 the baseline needs a complete list: none from the
    // host, more failed units than kept, or a name not of the form, stop
    // the run there, before the snapshot.
    let pl2 = Declaration::Declared(ProtectionLevel::Pl2);
    let cases: [Tweak; 3] = [
        |f| f.list_failed = false,
        |f| {
            f.failed_names = (0..=MAX_BASELINE_FAILED_UNITS)
                .map(|i| format!("u{i}.service"))
                .collect()
        },
        |f| f.failed_names = vec!["no-type".into()],
    ];
    for tweak in cases {
        let mut x = approved_by_name(&k);
        tweak(&mut x.host);
        x.cfg.protection_level = pl2;
        let proc = x.plans[0].proc.clone();
        let res = x.resolve_unchanged("pp-1", &proc).unwrap();
        let got = x.measure_baseline(0, &proc, res.as_ref()).map(|_| ());
        assert_eq!(got.unwrap_err().code, FAILED_UNITS_NOT_LISTABLE);
        assert!(!x.host.log.iter().any(|l| l.starts_with("snapshot")));
        // At Protect-1 the same baseline is measured, with the counts.
        x.cfg.protection_level = Declaration::Declared(ProtectionLevel::Pl1);
        assert!(x.measure_baseline(0, &proc, res.as_ref()).is_ok());
    }
    let mut x = approved_by_name(&k);
    x.cfg.protection_level = pl2;
    let proc = x.plans[0].proc.clone();
    let res = x.resolve_unchanged("pp-1", &proc).unwrap();
    let b = x.measure_baseline(0, &proc, res.as_ref()).unwrap();
    assert_eq!(b.protection_level.as_deref(), Some("PL2"));
    assert_eq!(b.failed_names, Some(vec!["old.service".to_string()]));
}

#[test]
fn the_level_kept_in_the_baseline_wins_when_stricter() {
    let k = Key::new(1);
    let (x, out) = run_with(approved_by_name(&k), |_| {});
    assert_eq!(out.state, State::Verifying);
    // The level kept is made Protect-2 while the executor runs at
    // Protect-1: a list cut at its limit at the second check now fails.
    let mut v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    let restored = |v: &serde_json::Value| {
        let mut h = Fake::new();
        h.now = x.host.now.clone();
        h.active = x.host.active.clone();
        h.ports = x.host.ports.clone();
        h.list_failed = true;
        h.failed = MAX_BASELINE_FAILED_UNITS as u32 + 1;
        h.failed_names = std::iter::once("old.service".to_string())
            .chain((0..MAX_BASELINE_FAILED_UNITS).map(|i| format!("v{i}.service")))
            .collect();
        let mut y = Executor::restore(x.cfg.clone(), h, &serde_json::to_vec(v).unwrap()).unwrap();
        advance(&mut y, SECOND_CHECK);
        let out = y.run_next().unwrap();
        (y, out)
    };
    // The baseline holds the first names the look reads (sorted), and
    // the same count: at Protect-1 nothing is new.
    let mut all: Vec<String> = std::iter::once("old.service".to_string())
        .chain((0..MAX_BASELINE_FAILED_UNITS).map(|i| format!("v{i}.service")))
        .collect();
    all.sort();
    all.truncate(MAX_BASELINE_FAILED_UNITS);
    v["plans"][0]["baseline"]["failed_units"] = serde_json::json!(MAX_BASELINE_FAILED_UNITS + 1);
    v["plans"][0]["baseline"]["failed_names"] = serde_json::json!(all);
    let (y, out) = restored(&v);
    // Protect-1: the names read (the first 256, sorted) are all in the
    // baseline, the count is the same: passes with the notice.
    assert_eq!(out.state, State::Done, "{:?}", y.host.failed_new);
    assert_eq!(
        y.host.names_notices.last().map(|n| n.notice),
        Some(pezate_ipc::FAILED_UNITS_NAMES_TRUNCATED)
    );
    let saved: serde_json::Value = serde_json::from_slice(&y.host.saved).unwrap();
    assert_eq!(
        saved["plans"][0]["failed_units_notice"],
        pezate_ipc::FAILED_UNITS_NAMES_TRUNCATED
    );
    v["plans"][0]["baseline"]["protection_level"] = serde_json::json!("PL2");
    let (y, out) = restored(&v);
    assert_eq!(out.reason, Some(SECOND_CHECK_FAILED));
    assert_eq!(saved_verify(&y)["check_code"], FAILED_UNITS_INCREASED);
    assert_eq!(
        y.host.failed_new[0].notice.as_deref(),
        Some(pezate_ipc::FAILED_UNITS_NAMES_TRUNCATED)
    );
    assert!(y.host.failed_new[0].units.is_empty());
}

#[test]
fn a_pass_without_every_name_compared_is_told_and_kept() {
    let k = Key::new(1);
    // A host that cannot list them at the baseline: the counts only.
    let mut x = approved(&k, vec![restart_nginx(), unit_active()]);
    x.host.failed_names = vec!["old.service".into()];
    let (x, out) = run_with(x, |_| {});
    assert_eq!(out.state, State::Verifying);
    assert_eq!(
        x.host.names_notices,
        [FailedNamesNotice {
            notice: pezate_ipc::FAILED_UNITS_NAMES_UNAVAILABLE,
            failed_before: 1,
            failed_now: 1,
        }]
    );
    let v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    assert_eq!(
        v["plans"][0]["failed_units_notice"],
        pezate_ipc::FAILED_UNITS_NAMES_UNAVAILABLE
    );
    // Every name compared: nothing told, nothing kept.
    let (x, _) = run_with(approved_by_name(&k), |_| {});
    assert!(x.host.names_notices.is_empty());
    let v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    assert_eq!(v["plans"][0].get("failed_units_notice"), None);
}

/// Two runs of a unit, as the host reads `InvocationID`.
const RUN_A: &str = "0123456789abcdef0123456789abcdef";
const RUN_B: &str = "fedcba9876543210fedcba9876543210";

/// [`approved_by_name`] with `old.service`, failed before the run, in
/// the run [`RUN_A`].
fn approved_with_run(k: &Key) -> Executor<Fake> {
    let mut x = approved_by_name(k);
    x.host.invocations = vec![("old.service".into(), RUN_A.into())];
    x
}

fn saved_failed_again(x: &Executor<Fake>) -> serde_json::Value {
    let v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    v["plans"][0]["failed_units_again"].clone()
}

fn again(units: &[&str], total: u32) -> serde_json::Value {
    serde_json::to_value(pezate_ipc::FailedUnitsAgainStatus {
        units: units.iter().map(|u| u.to_string()).collect(),
        total,
    })
    .unwrap()
}

#[test]
fn the_baseline_keeps_the_run_of_each_failed_unit() {
    let k = Key::new(1);
    let mut x = approved_with_run(&k);
    x.host.failed = 3;
    x.host.failed_names = vec!["old.service".into(), "b.timer".into(), "c.mount".into()];
    x.host
        .invocations
        .push(("b.timer".into(), "not-an-id".into()));
    let (x, out) = run_with(x, |_| {});
    assert_eq!(out.state, State::Verifying);
    // Only the runs read in their documented form; none for a unit
    // without one.
    assert_eq!(
        saved_baseline(&x)["failed_runs"],
        serde_json::json!({"old.service": RUN_A})
    );
    assert_eq!(saved_failed_again(&x), serde_json::Value::Null);
    // None read: nothing kept.
    let (x, _) = run_with(approved_by_name(&k), |_| {});
    assert_eq!(saved_baseline(&x).get("failed_runs"), None);
}

#[test]
fn a_unit_failed_before_and_again_in_another_run_is_named_not_failed() {
    let k = Key::new(1);
    let (mut x, out) = run_with(approved_with_run(&k), |f| {
        f.invocations = vec![("old.service".into(), RUN_B.into())];
    });
    assert_eq!((out.state, out.reason), (State::Verifying, None));
    assert!(x.host.failed_new.is_empty());
    assert_eq!(saved_failed_again(&x), again(&["old.service"], 1));
    // The second check passes too, and keeps it.
    advance(&mut x, SECOND_CHECK);
    let out = x.run_next().unwrap();
    assert_eq!((out.state, out.reason), (State::Done, None));
    assert_eq!(saved_failed_again(&x), again(&["old.service"], 1));
}

#[test]
fn the_same_run_still_failed_is_not_named() {
    let k = Key::new(1);
    let (x, out) = run_with(approved_with_run(&k), |_| {});
    assert_eq!(out.state, State::Verifying);
    assert_eq!(saved_failed_again(&x), serde_json::Value::Null);
    assert!(x.host.invocations_read.iter().any(|u| u == "old.service"));
}

#[test]
fn a_run_found_again_at_the_second_check_is_named() {
    let k = Key::new(1);
    let (mut x, out) = run_with(approved_with_run(&k), |_| {});
    assert_eq!(out.state, State::Verifying);
    x.host.invocations = vec![("old.service".into(), RUN_B.into())];
    advance(&mut x, SECOND_CHECK);
    let out = x.run_next().unwrap();
    assert_eq!((out.state, out.reason), (State::Done, None));
    assert_eq!(saved_failed_again(&x), again(&["old.service"], 1));
}

#[test]
fn a_run_without_an_id_or_unread_is_never_same_nor_other() {
    let k = Key::new(1);
    // No id at the baseline: not kept, so never named later.
    let (x, out) = run_with(approved_by_name(&k), |f| {
        f.invocations = vec![("old.service".into(), RUN_B.into())];
    });
    assert_eq!(out.state, State::Verifying);
    assert_eq!(saved_failed_again(&x), serde_json::Value::Null);
    // Unreadable at the baseline: the same.
    let mut x = approved_with_run(&k);
    x.host.invocation_errors = vec!["old.service".into()];
    let (x, out) = run_with(x, |f| {
        f.invocation_errors.clear();
        f.invocations = vec![("old.service".into(), RUN_B.into())];
    });
    assert_eq!(out.state, State::Verifying);
    assert_eq!(saved_baseline(&x).get("failed_runs"), None);
    assert_eq!(saved_failed_again(&x), serde_json::Value::Null);
    // No id at the check, or unreadable then: nothing named, and the
    // check passes as before.
    let tweaks: [Tweak; 2] = [
        |f| f.invocations.clear(),
        |f| f.invocation_errors = vec!["old.service".into()],
    ];
    for t in tweaks {
        let (x, out) = run_with(approved_with_run(&k), t);
        assert_eq!((out.state, out.reason), (State::Verifying, None));
        assert_eq!(saved_failed_again(&x), serde_json::Value::Null);
    }
}

#[test]
fn a_unit_no_longer_failed_is_not_named() {
    let k = Key::new(1);
    let (x, out) = run_with(approved_with_run(&k), |f| {
        f.failed = 0;
        f.failed_names.clear();
        f.invocations = vec![("old.service".into(), RUN_B.into())];
    });
    assert_eq!(out.state, State::Verifying);
    assert_eq!(saved_failed_again(&x), serde_json::Value::Null);
}

#[test]
fn failed_again_is_named_beside_a_new_failure_that_rolls_back() {
    let k = Key::new(1);
    let (x, out) = run_with(approved_with_run(&k), |f| {
        f.failed = 2;
        f.failed_names.push("new.service".into());
        f.invocations = vec![("old.service".into(), RUN_B.into())];
    });
    rolled_back_failed(&out);
    assert_eq!(x.host.failed_new, [new_failed(&["new.service"], 1, 1, 2)]);
    assert_eq!(saved_failed_again(&x), again(&["old.service"], 1));
}

#[test]
fn the_units_failed_again_are_bounded_and_counted() {
    let k = Key::new(1);
    let mut x = approved_by_name(&k);
    let names: Vec<String> = (0..20).map(|i| format!("t{i:02}.service")).collect();
    x.host.failed = 20;
    x.host.failed_names = names.clone();
    x.host.invocations = names.iter().map(|n| (n.clone(), RUN_A.into())).collect();
    let (x, out) = run_with(x, |f| {
        for (_, id) in &mut f.invocations {
            *id = RUN_B.into();
        }
    });
    assert_eq!(out.state, State::Verifying);
    let got = saved_failed_again(&x);
    assert_eq!(got["total"], 20);
    let listed: Vec<&str> = got["units"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(listed.len(), MAX_REPORTED_FAILED_NEW);
    assert_eq!(listed[0], "t00.service");
    assert_eq!(listed[15], "t15.service");
}

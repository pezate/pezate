// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The watch after applying: a unit the procedure touched that restarts
//! by itself too often fails the second health check
//! ([`UNIT_RESTART_LOOP`]); fewer restarts are reported only. The values
//! are made from org.freedesktop.systemd1(5) (`NRestarts`, an unsigned
//! counter; `InvocationID`, 16 bytes) and systemctl(1) (`reset-failed`
//! sets the counter back to 0).

use super::*;
use pezate_ipc::restart_watch as rw;

const INV_A: &str = "0123456789abcdef0123456789abcdef";
const INV_B: &str = "fedcba9876543210fedcba9876543210";

/// A machine where openssl ships a running service and nginx runs, with
/// `pp-1` (a restart of nginx) approved under `level`.
fn approved_at(k: &Key, level: Declaration) -> Executor<Fake> {
    let mut x = exec(SecondSigner::Same, &[k]);
    x.cfg.protection_level = level;
    x.host.pkg_units = vec![("openssl".into(), vec!["openssl-a.service".into()])];
    x.host.active = vec![
        "openssl-a.service".into(),
        "nginx.service".into(),
        "cron.service".into(),
    ];
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", k).unwrap();
    x
}

/// The same under `PL1`, run through its first check.
fn verifying_at(k: &Key, level: Declaration) -> Executor<Fake> {
    let mut x = approved_at(k, level);
    let out = x.run_next().unwrap();
    assert_eq!((out.state, out.reason), (State::Verifying, None));
    x
}

/// The host a restart of `x`'s executor finds: the same machine.
fn host_like(x: &Executor<Fake>) -> Fake {
    let mut f = fresh_host(x);
    f.pkg_units.clone_from(&x.host.pkg_units);
    f.active.clone_from(&x.host.active);
    f.now.clone_from(&x.host.now);
    f
}

/// Set `unit`'s counter and run on the fake machine.
fn set(f: &mut Fake, unit: &str, n: u32, inv: Option<&str>) {
    f.restart_counts.retain(|(u, _, _)| u != unit);
    f.restart_counts
        .push((unit.to_string(), n, inv.map(str::to_string)));
}

fn saved_plan(x: &Executor<Fake>) -> serde_json::Value {
    let v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    v["plans"][0].clone()
}

/// Run the due second check; its outcome and the check code.
fn second(x: &mut Executor<Fake>) -> (State, Option<&'static str>, serde_json::Value) {
    advance(x, SECOND_CHECK);
    let out = x.run_next().unwrap();
    (
        out.state,
        out.reason,
        saved_plan(x)["verify"]["check_code"].clone(),
    )
}

fn watch(x: &Executor<Fake>) -> serde_json::Value {
    saved_plan(x)["verify"]["restarts"].clone()
}

const PL0: Declaration = Declaration::Declared(ProtectionLevel::Pl0);
const PL1: Declaration = Declaration::Declared(ProtectionLevel::Pl1);
const PL2: Declaration = Declaration::Declared(ProtectionLevel::Pl2);

#[test]
fn the_limit_is_three_only_on_a_declared_pl0_or_pl1() {
    assert_eq!(restart_loop_fail_at(PL0), 3);
    assert_eq!(restart_loop_fail_at(PL1), 3);
    assert_eq!(RESTART_LOOP_FAIL, 3);
    for l in [
        PL2,
        Declaration::Declared(ProtectionLevel::Pl3),
        Declaration::NotDeclared,
        Declaration::Invalid,
    ] {
        assert_eq!(restart_loop_fail_at(l), 1, "{l:?}");
    }
    assert_eq!(RESTART_LOOP_FAIL_PROTECT2, 1);
    assert!(CHECK_VERDICTS.contains(&UNIT_RESTART_LOOP));
}

#[test]
fn the_anchor_is_taken_after_the_first_check_from_the_touched_units() {
    let k = Key::new(1);
    let mut x = approved_at(&k, PL1);
    // The restart of the procedure sets nginx's counter back; what it is
    // when the first check passed is what counts.
    set(&mut x.host, "nginx.service", 7, Some(INV_A));
    set(&mut x.host, "cron.service", 40, None);
    let out = x.run_next().unwrap();
    assert_eq!(out.state, State::Verifying);
    let a = saved_plan(&x)["verify"]["anchor"].clone();
    assert_eq!(a["boot"], "boot-1");
    assert_eq!(a["level"], "PL1");
    assert_eq!(
        a["units"],
        serde_json::json!([
            { "name": "nginx.service", "restarts": 7, "invocation": INV_A },
            { "name": "openssl-a.service", "restarts": 0 },
        ])
    );
    // A unit the procedure did not touch is never read.
    assert!(!x.host.restarts_read.iter().any(|u| u == "cron.service"));
}

#[test]
fn below_at_and_above_the_limit_on_pl0_and_pl1() {
    let k = Key::new(1);
    for level in [PL0, PL1] {
        for (n, fails) in [(0, false), (1, false), (2, false), (3, true), (9, true)] {
            let mut x = verifying_at(&k, level);
            set(&mut x.host, "nginx.service", n, None);
            let (state, reason, code) = second(&mut x);
            let w = watch(&x);
            assert_eq!(w["fail_at"], 3, "{level:?} {n}");
            assert_eq!(w["watched"], 2);
            if fails {
                assert_eq!(
                    (state, reason, code.as_str()),
                    (
                        State::RolledBack,
                        Some(SECOND_CHECK_FAILED),
                        Some(UNIT_RESTART_LOOP)
                    ),
                    "{level:?} {n}"
                );
            } else {
                assert_eq!((state, reason), (State::Done, None), "{level:?} {n}");
            }
            if n == 0 {
                assert_eq!(w.get("units"), None);
            } else {
                assert_eq!(
                    w["units"],
                    serde_json::json!([{ "unit": "nginx.service", "count": n }])
                );
            }
        }
    }
}

#[test]
fn one_restart_fails_when_pl2_is_in_force_at_the_look() {
    let k = Key::new(1);
    let x = verifying_at(&k, PL1);
    let mut cfg = x.cfg.clone();
    cfg.protection_level = PL2;
    for (n, state) in [
        (0, State::Done),
        (1, State::RolledBack),
        (2, State::RolledBack),
    ] {
        let mut y = Executor::restore(cfg.clone(), host_like(&x), &x.host.saved).unwrap();
        set(&mut y.host, "openssl-a.service", n, None);
        let (got, _, code) = second(&mut y);
        assert_eq!(got, state, "{n}");
        assert_eq!(watch(&y)["fail_at"], 1);
        if n > 0 {
            assert_eq!(code, UNIT_RESTART_LOOP);
        }
    }
}

#[test]
fn the_stricter_level_kept_in_the_anchor_decides() {
    let k = Key::new(1);
    let x = verifying_at(&k, PL1);
    for (code, fail_at) in [("PL2", 1), ("not_declared", 1), ("made_up", 1), ("PL0", 3)] {
        let mut v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
        v["plans"][0]["verify"]["anchor"]["level"] = serde_json::json!(code);
        let saved = serde_json::to_vec(&v).unwrap();
        let mut y = Executor::restore(x.cfg.clone(), host_like(&x), &saved).unwrap();
        set(&mut y.host, "nginx.service", 1, None);
        let (state, _, _) = second(&mut y);
        assert_eq!(watch(&y)["fail_at"], fail_at, "{code}");
        let want = if fail_at == 1 {
            State::RolledBack
        } else {
            State::Done
        };
        assert_eq!(state, want, "{code}");
    }
}

#[test]
fn a_counter_set_back_counts_the_value_now_as_at_least() {
    let k = Key::new(1);
    for (now, state) in [(1, State::Done), (3, State::RolledBack)] {
        let mut x = approved_at(&k, PL1);
        set(&mut x.host, "nginx.service", 5, Some(INV_A));
        assert_eq!(x.run_next().unwrap().state, State::Verifying);
        // Someone restarted it (or ran reset-failed): the counter went
        // down; never a negative or wrapped count.
        set(&mut x.host, "nginx.service", now, Some(INV_B));
        let (got, _, _) = second(&mut x);
        assert_eq!(got, state, "{now}");
        assert_eq!(
            watch(&x)["units"],
            serde_json::json!([
                { "unit": "nginx.service", "count": now, "counter_reset": true }
            ])
        );
    }
}

#[test]
fn another_run_without_a_restart_by_itself_is_a_notice_only() {
    let k = Key::new(1);
    let mut x = approved_at(&k, PL1);
    set(&mut x.host, "nginx.service", 0, Some(INV_A));
    x.run_next().unwrap();
    // A timer, a socket or a person started it again.
    set(&mut x.host, "nginx.service", 0, Some(INV_B));
    let (state, _, _) = second(&mut x);
    assert_eq!(state, State::Done);
    assert_eq!(
        watch(&x)["units"],
        serde_json::json!([{ "unit": "nginx.service", "count": 0, "reinvoked": true }])
    );
    // An unknown run on either side tells nothing.
    let mut x = approved_at(&k, PL1);
    set(&mut x.host, "nginx.service", 0, None);
    x.run_next().unwrap();
    set(&mut x.host, "nginx.service", 0, Some(INV_B));
    assert_eq!(second(&mut x).0, State::Done);
    assert_eq!(watch(&x).get("units"), None);
}

#[test]
fn units_the_procedure_did_not_touch_are_ignored() {
    let k = Key::new(1);
    let mut x = verifying_at(&k, PL1);
    set(&mut x.host, "cron.service", 50, None);
    let read_before = x.host.restarts_read.len();
    assert_eq!(second(&mut x).0, State::Done);
    let read: Vec<&String> = x.host.restarts_read[read_before..].iter().collect();
    assert_eq!(read, ["nginx.service", "openssl-a.service"]);
    // An ignored unit is not watched either.
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.cfg.defaults.ignore_units = vec!["openssl-a.service".into()];
    x.host.pkg_units = vec![("openssl".into(), vec!["openssl-a.service".into()])];
    x.host.active = vec!["openssl-a.service".into(), "nginx.service".into()];
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    x.run_next().unwrap();
    set(&mut x.host, "openssl-a.service", 50, None);
    assert_eq!(second(&mut x).0, State::Done);
    assert_eq!(watch(&x)["watched"], 1);
}

#[test]
fn a_unit_restarted_outside_during_the_run_is_watched() {
    let k = Key::new(1);
    let mut x = approved_at(&k, PL1);
    x.host.timestamps = true;
    x.host.on_apply = Some(|f| {
        f.starts += 1;
        let n = f.starts;
        f.started.retain(|(u, _)| u != "cron.service");
        f.started.push(("cron.service".to_string(), n));
    });
    assert_eq!(x.run_next().unwrap().state, State::Verifying);
    set(&mut x.host, "cron.service", 3, None);
    let (state, _, code) = second(&mut x);
    assert_eq!(
        (state, code.as_str()),
        (State::RolledBack, Some(UNIT_RESTART_LOOP))
    );
    assert_eq!(watch(&x)["watched"], 3);
}

#[test]
fn a_watch_without_an_anchor_is_not_filled_in() {
    let k = Key::new(1);
    let x = verifying_at(&k, PL1);
    // A wait saved before the anchor was kept.
    let mut v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    v["plans"][0]["verify"]
        .as_object_mut()
        .unwrap()
        .remove("anchor");
    let saved = serde_json::to_vec(&v).unwrap();
    let mut y = Executor::restore(x.cfg.clone(), host_like(&x), &saved).unwrap();
    set(&mut y.host, "nginx.service", 9, None);
    let read_before = y.host.restarts_read.len();
    // Decided by the other checks alone, and said so.
    assert_eq!(second(&mut y).0, State::Done);
    assert_eq!(y.host.restarts_read.len(), read_before);
    assert_eq!(
        watch(&y),
        serde_json::json!({ "fail_at": 3, "watched": 0, "not_watched": rw::NOT_WATCHED_NO_ANCHOR })
    );
    assert!(saved_plan(&y)["verify"].get("anchor").is_none());
}

#[test]
fn a_reboot_during_the_watch_is_not_counted() {
    let k = Key::new(1);
    let x = verifying_at(&k, PL1);
    for boot in ["boot-2", ""] {
        let mut fresh = host_like(&x);
        fresh.boot = boot.into();
        let mut y = Executor::restore(x.cfg.clone(), fresh, &x.host.saved).unwrap();
        set(&mut y.host, "nginx.service", 9, None);
        assert_eq!(second(&mut y).0, State::Done, "{boot:?}");
        assert_eq!(watch(&y)["not_watched"], rw::NOT_WATCHED_REBOOTED);
    }
}

#[test]
fn a_host_that_cannot_tell_is_not_watched() {
    let k = Key::new(1);
    let mut x = approved_at(&k, PL1);
    x.host.restarts_not_told = true;
    assert_eq!(x.run_next().unwrap().state, State::Verifying);
    assert_eq!(second(&mut x).0, State::Done);
    assert_eq!(watch(&x)["not_watched"], rw::NOT_WATCHED_NOT_TOLD);
}

#[test]
fn a_counter_that_cannot_be_read_is_not_a_pass() {
    let k = Key::new(1);
    // At the second check: the check did not run, rolled back.
    let mut x = verifying_at(&k, PL1);
    x.host.restarts_error = Some("systemd_call_failed");
    let (state, reason, code) = second(&mut x);
    assert_eq!(
        (state, reason, code.as_str()),
        (
            State::RolledBack,
            Some(SECOND_CHECK_NOT_RUN),
            Some("systemd_call_failed")
        )
    );
    // At the anchor: as a first check that could not run.
    let mut x = approved_at(&k, PL1);
    x.host.restarts_error = Some("systemd_call_failed");
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::RolledBack, Some("systemd_call_failed"))
    );
}

#[test]
fn restarts_decide_over_a_unit_still_starting() {
    let k = Key::new(1);
    let mut x = verifying_at(&k, PL1);
    // A one-shot service with Restart=on-failure stays activating while
    // its counter goes up.
    x.host.active.retain(|u| u != "nginx.service");
    x.host.starting.push("nginx.service".into());
    set(&mut x.host, "nginx.service", 4, None);
    let (state, _, code) = second(&mut x);
    assert_eq!(
        (state, code.as_str()),
        (State::RolledBack, Some(UNIT_RESTART_LOOP))
    );
    // Without the restarts, the unit check's own verdict.
    let mut x = verifying_at(&k, PL1);
    x.host.active.retain(|u| u != "nginx.service");
    x.host.starting.push("nginx.service".into());
    let (_, _, code) = second(&mut x);
    assert_eq!(code, "unit_not_active");
}

#[test]
fn the_failing_unit_is_listed_first_within_the_limit() {
    let k = Key::new(1);
    let x = verifying_at(&k, PL1);
    let names: Vec<String> = (0..20).map(|i| format!("a{i:02}.service")).collect();
    let mut v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    let units: Vec<serde_json::Value> = names
        .iter()
        .chain(std::iter::once(&"z.service".to_string()))
        .map(|n| serde_json::json!({ "name": n, "restarts": 0 }))
        .collect();
    v["plans"][0]["verify"]["anchor"]["units"] = serde_json::json!(units);
    let saved = serde_json::to_vec(&v).unwrap();
    let mut y = Executor::restore(x.cfg.clone(), host_like(&x), &saved).unwrap();
    for n in &names {
        set(&mut y.host, n, 1, None);
    }
    set(&mut y.host, "z.service", 3, None);
    let (_, _, code) = second(&mut y);
    assert_eq!(code, UNIT_RESTART_LOOP);
    let w = watch(&y);
    assert_eq!(w["units"][0]["unit"], "z.service");
    assert_eq!(
        w["units"].as_array().unwrap().len(),
        rw::MAX_RESTART_REPORTED
    );
    assert_eq!(w["more"], 21 - rw::MAX_RESTART_REPORTED);
}

/// The number `show` gives the approval screen follows the check's rule.
#[test]
fn the_number_shown_follows_the_rule_of_the_check() {
    use crate::restart_watch::shown_fail_at;
    let pl = |l| Declaration::Declared(l);
    assert_eq!(shown_fail_at(pl(ProtectionLevel::Pl0), None), 3);
    assert_eq!(shown_fail_at(pl(ProtectionLevel::Pl1), None), 3);
    assert_eq!(shown_fail_at(pl(ProtectionLevel::Pl2), None), 1);
    assert_eq!(shown_fail_at(pl(ProtectionLevel::Pl3), None), 1);
    assert_eq!(shown_fail_at(Declaration::NotDeclared, None), 1);
    assert_eq!(shown_fail_at(Declaration::Invalid, None), 1);
    // The stricter of the level now and the one kept; a code not known
    // is the strictest.
    assert_eq!(shown_fail_at(pl(ProtectionLevel::Pl1), Some("PL2")), 1);
    assert_eq!(shown_fail_at(pl(ProtectionLevel::Pl2), Some("PL1")), 1);
    assert_eq!(shown_fail_at(pl(ProtectionLevel::Pl1), Some("PL0")), 3);
    assert_eq!(shown_fail_at(pl(ProtectionLevel::Pl1), Some("junk")), 1);
}

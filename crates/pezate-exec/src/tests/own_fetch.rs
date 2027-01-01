// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The executor's own fetch unit in the default check
//! `failed_units_increased`: left out only when it failed because the
//! sources could not be reached, and out of the baseline's count when it
//! was failed then.

use super::*;

/// A change made to the fake machine.
type Tweak = fn(&mut Fake);

const UNREACHABLE: OwnFetchState = OwnFetchState::FailedUnreachable;

/// `pp-1` upgrades `pkg` and restarts nginx, approved, on a machine with
/// nginx running, `old.service` failed, and the fetch unit read as
/// `fetch` (`None`: a host that cannot tell).
fn approved_fetch(k: &Key, pkg: &str, fetch: Option<OwnFetchState>) -> Executor<Fake> {
    approved_with_dep(k, pkg, fetch, None)
}

/// [`approved_fetch`], with `dep` changed too by the transaction (a
/// dependency, not a step of its own).
fn approved_with_dep(
    k: &Key,
    pkg: &str,
    fetch: Option<OwnFetchState>,
    dep: Option<&str>,
) -> Executor<Fake> {
    let mut x = exec(SecondSigner::Same, &[k]);
    x.host.extra = dep.map(|d| Change {
        name: d.into(),
        arch: "amd64".into(),
        from: Some("1.0".into()),
        to: Some("1.1".into()),
        origin: None,
        files: None,
    });
    with_packages(&mut x, &[pkg]);
    x.host.active = vec!["nginx.service".into()];
    x.host.failed = 1;
    x.host.failed_names = vec!["old.service".into()];
    x.host.own_fetch = fetch;
    let p = procedure_for("pp-1", pkg, vec![restart_nginx(), unit_active()]);
    submit(&mut x, &p).unwrap();
    // A change of pezate itself needs the second stage too.
    if approve1(&mut x, "pp-1", k).unwrap() == State::AwaitingSecond {
        let second = x.show_second("pp-1").unwrap();
        let sig = k.sign(second.stage2.as_bytes());
        let st = x.approve_dangerous("pp-1", &second.plan_hash, &sig);
        assert_eq!(st.unwrap(), State::Approved, "{pkg}");
    }
    x
}

/// Run `x`'s plan with `brk` made after the apply.
fn run_with(mut x: Executor<Fake>, brk: Tweak) -> (Executor<Fake>, Outcome) {
    x.host.on_apply = Some(brk);
    let out = x.run_next().unwrap();
    (x, out)
}

/// The fetch unit fails as `pezate-fetch` does when no source can be
/// reached.
fn fetch_unreachable(f: &mut Fake) {
    f.failed += 1;
    f.failed_names.push(OWN_FETCH_UNIT.into());
    f.own_fetch = Some(UNREACHABLE);
}

fn saved_baseline(x: &Executor<Fake>) -> serde_json::Value {
    let v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    v["plans"][0]["baseline"].clone()
}

fn rolled_back_failed(out: &Outcome) {
    assert_eq!(
        (out.state, out.reason),
        (State::RolledBack, Some(FAILED_UNITS_INCREASED))
    );
}

fn not_counted(decision: &'static str, before: u32, now: u32) -> Option<OwnFetchNotCounted> {
    Some(OwnFetchNotCounted {
        decision,
        failed_before_counted: before,
        failed_now_counted: now,
    })
}

#[test]
fn the_fetch_unit_failed_unreachable_is_left_out() {
    let k = Key::new(1);
    let x = approved_fetch(&k, "curl", Some(OwnFetchState::NotFailed));
    let (mut x, out) = run_with(x, fetch_unreachable);
    assert_eq!((out.state, out.reason), (State::Verifying, None));
    let b = saved_baseline(&x);
    assert_eq!(b["own_fetch_ok"], true);
    assert_eq!(b.get("own_fetch_failed"), None);
    let want = FailedUnitsExcused {
        units: vec![OWN_FETCH_UNIT.into()],
        failed_before: 1,
        failed_now: 2,
        own_fetch: not_counted(OWN_FETCH_UNREACHABLE_NOT_COUNTED, 1, 1),
    };
    assert_eq!(x.host.excused, std::slice::from_ref(&want));
    // The second health check, still failed: left out again.
    advance(&mut x, SECOND_CHECK);
    assert_eq!(x.run_next().unwrap().state, State::Done);
    assert_eq!(x.host.excused, [want.clone(), want]);
}

#[test]
fn the_fetch_unit_is_left_out_at_the_second_check() {
    let k = Key::new(1);
    let x = approved_fetch(&k, "curl", Some(OwnFetchState::NotFailed));
    let (mut x, out) = run_with(x, |_| {});
    assert_eq!(out.state, State::Verifying);
    assert!(x.host.excused.is_empty());
    fetch_unreachable(&mut x.host);
    advance(&mut x, SECOND_CHECK);
    assert_eq!(x.run_next().unwrap().state, State::Done);
    assert_eq!(x.host.excused.len(), 1);
}

#[test]
fn the_fetch_unit_is_counted_on_another_boot_than_the_baselines() {
    let k = Key::new(1);
    // Rebooted between the baseline and the second check.
    let x = approved_fetch(&k, "curl", Some(OwnFetchState::NotFailed));
    let (mut x, out) = run_with(x, |_| {});
    assert_eq!(out.state, State::Verifying);
    assert_eq!(saved_baseline(&x)["own_fetch_boot"], "boot-1");
    fetch_unreachable(&mut x.host);
    x.host.boot = "boot-2".into();
    advance(&mut x, SECOND_CHECK);
    assert_eq!(x.run_next().unwrap().reason, Some(SECOND_CHECK_FAILED));
    assert!(x.host.excused.is_empty());
    // A boot id that cannot be read at the look: counted too.
    let x = approved_fetch(&k, "curl", Some(OwnFetchState::NotFailed));
    let (x, out) = run_with(x, |f| {
        fetch_unreachable(f);
        f.boot = String::new();
    });
    rolled_back_failed(&out);
    assert!(x.host.excused.is_empty());
}

#[test]
fn another_exit_of_the_fetch_unit_is_counted() {
    let k = Key::new(1);
    let x = approved_fetch(&k, "curl", Some(OwnFetchState::NotFailed));
    let (x, out) = run_with(x, |f| {
        fetch_unreachable(f);
        f.own_fetch = Some(OwnFetchState::FailedOther);
    });
    rolled_back_failed(&out);
    assert!(x.host.excused.is_empty());
}

#[test]
fn the_fetch_unit_and_another_unit_still_roll_back() {
    let k = Key::new(1);
    let x = approved_fetch(&k, "curl", Some(OwnFetchState::NotFailed));
    let (x, out) = run_with(x, |f| {
        fetch_unreachable(f);
        f.failed += 1;
        f.failed_names.push("other.service".into());
    });
    rolled_back_failed(&out);
    assert!(x.host.excused.is_empty());
}

#[test]
fn a_plan_that_changes_name_resolution_tls_or_pezate_counts_the_fetch_unit() {
    let k = Key::new(1);
    for pkg in OWN_FETCH_GUARDED_PACKAGES {
        let x = approved_fetch(&k, pkg, Some(OwnFetchState::NotFailed));
        let (x, out) = run_with(x, fetch_unreachable);
        rolled_back_failed(&out);
        assert_eq!(saved_baseline(&x).get("own_fetch_ok"), None, "{pkg}");
        assert!(x.host.excused.is_empty(), "{pkg}");
    }
    // Changed as a dependency of the transaction, not a step of its own.
    for dep in ["libc6", "libssl3t64", "ca-certificates", "pezate"] {
        let x = approved_with_dep(&k, "curl", Some(OwnFetchState::NotFailed), Some(dep));
        let (x, out) = run_with(x, fetch_unreachable);
        rolled_back_failed(&out);
        assert_eq!(saved_baseline(&x).get("own_fetch_ok"), None, "{dep}");
    }
}

#[test]
fn which_procedures_may_change_what_the_fetch_unit_relies_on() {
    let p = |extra: Vec<Step>| plan::parse(&procedure_for("pp-1", "curl", extra)).unwrap();
    let unit = |name: &str| {
        Step::Unit(UnitStep {
            action: UnitAction::Restart,
            name: name.into(),
        })
    };
    assert!(!touches_own_fetch(&p(vec![restart_nginx()]), None));
    assert!(touches_own_fetch(&p(vec![unit(OWN_FETCH_UNIT)]), None));
    for name in OWN_FETCH_GUARDED_UNITS {
        assert!(touches_own_fetch(&p(vec![unit(name)]), None), "{name}");
    }
    for name in [
        "systemd-networkd.service",
        "NetworkManager.service",
        "networking.service",
        "nftables.service",
        "dbus-org.freedesktop.resolve1.service",
        "systemd-resolved.service",
    ] {
        assert!(OWN_FETCH_GUARDED_UNITS.contains(&name), "{name}");
    }
    // Byte for byte: another unit, or another case, is not guarded.
    assert!(!touches_own_fetch(
        &p(vec![unit("networkmanager.service")]),
        None
    ));
    assert!(!touches_own_fetch(
        &p(vec![unit("systemd-networkd-wait-online.service")]),
        None
    ));
    let file = Step::File(FileStep {
        path: "/etc/app.conf".into(),
        before_sha256: None,
        content: "x".into(),
    });
    assert!(touches_own_fetch(&p(vec![file]), None));
    // Every other kind that changes the machine; checked on a parsed
    // procedure with the step added, as validation is not the point.
    let with = |step: Step| {
        let mut pr = p(vec![]);
        pr.steps.push(step);
        touches_own_fetch(&pr, None)
    };
    assert!(with(Step::Sysctl(plan::SysctlStep {
        key: "net.ipv4.conf.all.accept_redirects".into(),
        value: "0".into(),
        cves: vec!["CVE-2000-0001".into()],
    })));
    assert!(with(Step::ModuleBlock(plan::ModuleBlockStep {
        module: "dccp".into(),
        cves: vec!["CVE-2000-0001".into()],
    })));
    assert!(with(Step::SshdOption(plan::SshdOptionStep {
        key: "LoginGraceTime".into(),
        value: "0".into(),
        cves: vec!["CVE-2000-0001".into()],
    })));
    assert!(with(Step::LevelB(plan::ScriptStep {
        canon_version: pezate_plan_model::LEVEL_B_CANON_VERSION.into(),
        canon_sha256: plan::hash_bytes(b"c"),
        canon_bytes: 1,
        human_sha256: plan::hash_bytes(b"h"),
        human_bytes: 1,
        data: vec![],
    })));
    // Snapshot and check steps alone change nothing it relies on.
    assert!(!with(Step::Snapshot {}));
    assert!(!touches_own_fetch(&p(vec![unit_active()]), None));
    // A package step, with or without an architecture.
    assert!(touches_own_fetch(
        &plan::parse(&procedure_for("pp-1", "libc6", vec![])).unwrap(),
        None
    ));
    let res = |name: &str| Resolution {
        changes: vec![Change {
            name: name.into(),
            arch: "amd64".into(),
            from: Some("1".into()),
            to: Some("2".into()),
            origin: None,
            files: None,
        }],
        pins_by_pattern: false,
    };
    assert!(touches_own_fetch(&p(vec![]), Some(&res("libssl3"))));
    assert!(touches_own_fetch(&p(vec![]), Some(&res("libc6:amd64"))));
    assert!(!touches_own_fetch(&p(vec![]), Some(&res("curl"))));
    assert!(!touches_own_fetch(&p(vec![]), Some(&res("libc6-dev"))));
    // The network configuration packages, as a dependency too.
    for name in [
        "resolvconf",
        "netplan.io",
        "ifupdown",
        "network-manager",
        "nftables",
        "iptables",
    ] {
        assert!(OWN_FETCH_GUARDED_PACKAGES.contains(&name), "{name}");
        assert!(touches_own_fetch(&p(vec![]), Some(&res(name))), "{name}");
    }
}

#[test]
fn a_plan_that_acts_on_a_network_unit_counts_the_fetch_unit() {
    let k = Key::new(1);
    for name in OWN_FETCH_GUARDED_UNITS {
        let mut x = exec(SecondSigner::Same, &[&k]);
        with_packages(&mut x, &["curl"]);
        x.cfg.unit_allow.push((*name).to_string());
        x.host.active = vec!["nginx.service".into(), (*name).to_string()];
        x.host.failed = 1;
        x.host.failed_names = vec!["old.service".into()];
        x.host.own_fetch = Some(OwnFetchState::NotFailed);
        let step = Step::Unit(UnitStep {
            action: UnitAction::Restart,
            name: (*name).into(),
        });
        let p = procedure_for("pp-1", "curl", vec![step]);
        submit(&mut x, &p).unwrap();
        // A network unit may need the second stage too.
        if approve1(&mut x, "pp-1", &k).unwrap() == State::AwaitingSecond {
            let second = x.show_second("pp-1").unwrap();
            let sig = k.sign(second.stage2.as_bytes());
            let st = x.approve_dangerous("pp-1", &second.plan_hash, &sig);
            assert_eq!(st.unwrap(), State::Approved, "{name}");
        }
        assert_eq!(x.state("pp-1"), Some(State::Approved), "{name}");
        let (x, out) = run_with(x, fetch_unreachable);
        rolled_back_failed(&out);
        assert_eq!(saved_baseline(&x).get("own_fetch_ok"), None, "{name}");
        assert!(x.host.excused.is_empty(), "{name}");
    }
}

#[test]
fn a_host_whose_packages_are_not_deb_never_leaves_the_fetch_unit_out() {
    let k = Key::new(1);
    let mut x = approved_fetch(&k, "curl", Some(OwnFetchState::NotFailed));
    x.cfg.format = pezate_pkgver::Format::Rpm;
    let (x, out) = run_with(x, fetch_unreachable);
    rolled_back_failed(&out);
    let b = saved_baseline(&x);
    assert_eq!(
        (b.get("own_fetch_ok"), b.get("own_fetch_boot")),
        (None, None)
    );
    assert!(x.host.excused.is_empty());
    // Failed at the baseline: still out of the baseline's count, as that
    // needs no package names.
    let mut x = approved_fetch(&k, "curl", Some(OwnFetchState::FailedOther));
    x.cfg.format = pezate_pkgver::Format::Rpm;
    x.host.failed = 2;
    x.host.failed_names = vec!["old.service".into(), OWN_FETCH_UNIT.into()];
    let (x, out) = run_with(x, |_| {});
    assert_eq!((out.state, out.reason), (State::Verifying, None));
    assert_eq!(saved_baseline(&x)["own_fetch_failed"], true);
}

#[test]
fn a_host_that_cannot_tell_counts_the_fetch_unit() {
    let k = Key::new(1);
    let x = approved_fetch(&k, "curl", None);
    let (x, out) = run_with(x, |f| {
        f.failed += 1;
        f.failed_names.push(OWN_FETCH_UNIT.into());
    });
    rolled_back_failed(&out);
    let b = saved_baseline(&x);
    assert_eq!(
        (b.get("own_fetch_ok"), b.get("own_fetch_failed")),
        (None, None)
    );
    assert!(x.host.excused.is_empty());
}

#[test]
fn a_count_that_moves_while_the_fetch_unit_is_read_leaves_nothing_out() {
    let k = Key::new(1);
    let x = approved_fetch(&k, "curl", Some(OwnFetchState::NotFailed));
    let (x, out) = run_with(x, |f| {
        fetch_unreachable(f);
        // Once, at the first look: another unit fails meanwhile.
        f.on_own_fetch = Some(|f| {
            f.failed += 1;
            f.on_own_fetch = None;
        });
    });
    rolled_back_failed(&out);
    assert!(x.host.excused.is_empty());
    // At the baseline: it is kept as unknown, never left out later.
    let mut x = approved_fetch(&k, "curl", Some(OwnFetchState::NotFailed));
    x.host.on_own_fetch = Some(|f| {
        f.failed += 1;
        f.failed_names.push("late.service".into());
        f.on_own_fetch = None;
    });
    let (x, out) = run_with(x, fetch_unreachable);
    rolled_back_failed(&out);
    let b = saved_baseline(&x);
    assert_eq!(b.get("own_fetch_ok"), None);
    assert!(x.host.excused.is_empty());
}

#[test]
fn a_fetch_unit_failed_at_the_baseline_is_left_out_of_its_count() {
    let k = Key::new(1);
    // Failed before the run: counted in the baseline.
    let fetch_failed_before = |k: &Key| {
        let mut x = approved_fetch(k, "curl", Some(OwnFetchState::FailedOther));
        x.host.failed = 2;
        x.host.failed_names = vec!["old.service".into(), OWN_FETCH_UNIT.into()];
        x
    };
    // It runs again (not failed) while another unit newly fails: the
    // count stays 2, but without it the baseline had 1 and now 2.
    let x = fetch_failed_before(&k);
    let (x, out) = run_with(x, |f| {
        f.own_fetch = Some(OwnFetchState::NotFailed);
        f.failed_names.retain(|n| n != OWN_FETCH_UNIT);
        f.failed_names.push("other.service".into());
    });
    rolled_back_failed(&out);
    let b = saved_baseline(&x);
    assert_eq!(b["own_fetch_failed"], true);
    assert_eq!(b.get("own_fetch_ok"), None);
    assert!(x.host.excused.is_empty());
    // Still failed, nothing else: passes, and nothing is told.
    let x = fetch_failed_before(&k);
    let (x, out) = run_with(x, |_| {});
    assert_eq!((out.state, out.reason), (State::Verifying, None));
    assert!(x.host.excused.is_empty());
    // Failed again, unreachable this time: not left out as new (it was
    // failed before), and nothing else failed: passes.
    let x = fetch_failed_before(&k);
    let (x, out) = run_with(x, |f| f.own_fetch = Some(UNREACHABLE));
    assert_eq!((out.state, out.reason), (State::Verifying, None));
    assert!(x.host.excused.is_empty());
    // It recovered and nothing else failed: passes.
    let x = fetch_failed_before(&k);
    let (_, out) = run_with(x, |f| {
        f.failed = 1;
        f.own_fetch = Some(OwnFetchState::NotFailed);
    });
    assert_eq!((out.state, out.reason), (State::Verifying, None));
}

#[test]
fn a_fetch_unit_failed_at_the_baseline_never_excuses_a_new_failure() {
    let k = Key::new(1);
    // Failed at the baseline, so not `own_fetch_ok`: still failed and
    // another unit fails: rolls back as before.
    let mut x = approved_fetch(&k, "curl", Some(UNREACHABLE));
    x.host.failed = 2;
    x.host.failed_names = vec!["old.service".into(), OWN_FETCH_UNIT.into()];
    let (x, out) = run_with(x, |f| {
        f.failed += 1;
        f.failed_names.push("other.service".into());
    });
    rolled_back_failed(&out);
    assert!(x.host.excused.is_empty());
}

#[test]
fn the_fetch_unit_is_not_read_when_the_baseline_leaves_it_in() {
    let k = Key::new(1);
    let x = approved_fetch(&k, "libc6", Some(OwnFetchState::NotFailed));
    let (x, out) = run_with(x, |_| {});
    assert_eq!(out.state, State::Verifying);
    // Once, at the baseline only.
    assert_eq!(x.host.own_fetch_asked, 1);
}

#[test]
fn the_fetch_unit_constants_match_the_fetcher_and_its_unit() {
    // The fetcher's exit status for "no source could be reached".
    const FETCH: &str = include_str!("../../../pezate-fetch/src/fetch.rs");
    assert!(FETCH.contains(&format!(
        "pub const EXIT_SOURCES_UNREACHABLE: u8 = {OWN_FETCH_UNREACHABLE_STATUS};"
    )));
    // The unit: its name, and the status leaves it failed.
    const UNIT: &str = include_str!("../../../../packaging/systemd/pezate-fetch.service");
    assert!(UNIT.contains("ExecStart=/usr/libexec/pezate/pezate-fetch\n"));
    let success: Vec<&str> = UNIT
        .lines()
        .filter_map(|l| l.strip_prefix("SuccessExitStatus="))
        .collect();
    assert_eq!(success, ["3"]);
    assert_eq!(OWN_FETCH_UNIT, "pezate-fetch.service");
}

/// The fetch unit failed at the baseline; at the look the host cannot
/// tell (`None`, or a read error).
fn failed_before_then(k: &Key, look: Tweak) -> (Executor<Fake>, Outcome) {
    let mut x = approved_fetch(k, "curl", Some(OwnFetchState::FailedOther));
    x.host.failed = 2;
    x.host.failed_names = vec!["old.service".into(), OWN_FETCH_UNIT.into()];
    x.host.on_apply = Some(look);
    let out = x.run_next().unwrap();
    (x, out)
}

#[test]
fn a_fetch_unit_failed_at_the_baseline_and_unknown_now_is_out_of_the_baseline_only() {
    let k = Key::new(1);
    // It recovered and another unit failed: the count stays 2. Without
    // it the baseline had 1; now, counted as usual, 2: rolls back.
    let (x, out) = failed_before_then(&k, |f| {
        f.own_fetch = None;
        f.failed_names.retain(|n| n != OWN_FETCH_UNIT);
        f.failed_names.push("other.service".into());
    });
    rolled_back_failed(&out);
    assert!(x.host.excused.is_empty());
    // It recovered and nothing else failed: passes.
    let (x, out) = failed_before_then(&k, |f| {
        f.own_fetch = None;
        f.failed = 1;
    });
    assert_eq!((out.state, out.reason), (State::Verifying, None));
    assert!(x.host.excused.is_empty());
    // Still failed, but not known to be: counted now, so the count is up
    // by one against the baseline without it, and it rolls back. Never
    // taken off the count now without being read failed.
    let (x, out) = failed_before_then(&k, |f| f.own_fetch = None);
    rolled_back_failed(&out);
    assert!(x.host.excused.is_empty());
}

#[test]
fn a_read_error_of_the_fetch_unit_at_a_look_counts_it_as_usual() {
    let k = Key::new(1);
    // Failed since the baseline, unreachable, but its state cannot be
    // read at the look: counted, and the check fails as
    // FAILED_UNITS_INCREASED, not with the read's code.
    let x = approved_fetch(&k, "curl", Some(OwnFetchState::NotFailed));
    let (x, out) = run_with(x, |f| {
        fetch_unreachable(f);
        f.fact_error = Some("own_fetch_state");
    });
    rolled_back_failed(&out);
    assert!(x.host.excused.is_empty());
    // Nothing failed and the state cannot be read: the look passes, the
    // read error changes nothing.
    let x = approved_fetch(&k, "curl", Some(OwnFetchState::NotFailed));
    let (x, out) = run_with(x, |f| f.fact_error = Some("own_fetch_state"));
    assert_eq!((out.state, out.reason), (State::Verifying, None));
    assert!(x.host.excused.is_empty());
    // The count read again after the state fails: counted too.
    let x = approved_fetch(&k, "curl", Some(OwnFetchState::NotFailed));
    let (x, out) = run_with(x, |f| {
        fetch_unreachable(f);
        f.on_own_fetch = Some(|f| {
            f.fact_error = Some("failed_units");
            f.on_own_fetch = None;
        });
    });
    assert_eq!(out.state, State::RolledBack, "{out:?}");
    assert!(x.host.excused.is_empty());
    // Failed at the baseline, and a read error at the look: out of the
    // baseline's count only, as when the host cannot tell.
    let (x, out) = failed_before_then(&k, |f| {
        f.failed = 1;
        f.own_fetch = Some(OwnFetchState::NotFailed);
        f.fact_error = Some("own_fetch_state");
    });
    assert_eq!((out.state, out.reason), (State::Verifying, None));
    assert!(x.host.excused.is_empty());
}

/// The marks kept with `pp-1`, as (unit, marks).
fn marks_of(x: &Executor<Fake>) -> Vec<(String, Vec<String>)> {
    x.check_marks_of("pp-1")
        .iter()
        .map(|c| (c.unit.clone(), c.marks.clone()))
        .collect()
}

/// The one mark a fetch unit left out of the count gets.
fn fetch_marked() -> Vec<(String, Vec<String>)> {
    vec![(
        OWN_FETCH_UNIT.to_string(),
        vec![check_mark::OWN_FETCH_UNREACHABLE.to_string()],
    )]
}

/// The fetch unit runs again and no longer is failed.
fn fetch_recovered(f: &mut Fake) {
    f.failed -= 1;
    f.failed_names.retain(|n| n != OWN_FETCH_UNIT);
    f.own_fetch = Some(OwnFetchState::NotFailed);
}

#[test]
fn a_fetch_unit_left_out_is_marked_with_the_procedure() {
    let k = Key::new(1);
    let x = approved_fetch(&k, "curl", Some(OwnFetchState::NotFailed));
    let (mut x, out) = run_with(x, fetch_unreachable);
    // The outcome is stage 1's: the mark changes nothing.
    assert_eq!((out.state, out.reason), (State::Verifying, None));
    assert_eq!(marks_of(&x), fetch_marked());
    // Saved with the plan, as `status` reads it.
    let v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    assert_eq!(
        v["plans"][0]["check_marks"],
        serde_json::json!([{"unit": OWN_FETCH_UNIT, "marks": ["own_fetch_unreachable"]}])
    );
    // Recovered by the second check: the mark stays, once.
    fetch_recovered(&mut x.host);
    advance(&mut x, SECOND_CHECK);
    assert_eq!(x.run_next().unwrap().state, State::Done);
    assert_eq!(marks_of(&x), fetch_marked());
    assert_eq!(x.host.excused.len(), 1);
}

#[test]
fn a_fetch_unit_left_out_at_the_second_check_is_marked() {
    let k = Key::new(1);
    let x = approved_fetch(&k, "curl", Some(OwnFetchState::NotFailed));
    let (mut x, out) = run_with(x, |_| {});
    assert_eq!(out.state, State::Verifying);
    assert!(marks_of(&x).is_empty());
    fetch_unreachable(&mut x.host);
    advance(&mut x, SECOND_CHECK);
    assert_eq!(x.run_next().unwrap().state, State::Done);
    assert_eq!(marks_of(&x), fetch_marked());
}

#[test]
fn the_fetch_unit_is_not_marked_when_it_was_not_left_out() {
    let k = Key::new(1);
    // Nothing failed.
    let x = approved_fetch(&k, "curl", Some(OwnFetchState::NotFailed));
    let (x, out) = run_with(x, |_| {});
    assert_eq!(out.state, State::Verifying);
    assert!(marks_of(&x).is_empty());
    // Another exit: counted, rolled back, no mark.
    let x = approved_fetch(&k, "curl", Some(OwnFetchState::NotFailed));
    let (x, out) = run_with(x, |f| {
        fetch_unreachable(f);
        f.own_fetch = Some(OwnFetchState::FailedOther);
    });
    rolled_back_failed(&out);
    assert!(marks_of(&x).is_empty());
    // The plan changes a guarded package: never left out, no mark.
    let x = approved_fetch(&k, "libc6", Some(OwnFetchState::NotFailed));
    let (x, out) = run_with(x, fetch_unreachable);
    rolled_back_failed(&out);
    assert!(marks_of(&x).is_empty());
    // Failed at the baseline already: left out of the counts, but not
    // a failure since the plan started, so no mark.
    let mut x = approved_fetch(&k, "curl", Some(OwnFetchState::FailedOther));
    x.host.failed = 2;
    x.host.failed_names = vec!["old.service".into(), OWN_FETCH_UNIT.into()];
    let (x, out) = run_with(x, |f| f.own_fetch = Some(UNREACHABLE));
    assert_eq!((out.state, out.reason), (State::Verifying, None));
    assert!(marks_of(&x).is_empty());
    // Left out, but another unit failed too: rolled back as stage 1
    // decides, and no mark (the check did not pass by leaving it out).
    let x = approved_fetch(&k, "curl", Some(OwnFetchState::NotFailed));
    let (x, out) = run_with(x, |f| {
        fetch_unreachable(f);
        f.failed += 1;
        f.failed_names.push("other.service".into());
    });
    rolled_back_failed(&out);
    assert!(marks_of(&x).is_empty());
}

#[test]
fn a_kept_fetch_mark_never_excuses_a_later_failure() {
    let k = Key::new(1);
    let x = approved_fetch(&k, "curl", Some(OwnFetchState::NotFailed));
    let (mut x, out) = run_with(x, fetch_unreachable);
    assert_eq!(out.state, State::Verifying);
    assert_eq!(marks_of(&x), fetch_marked());
    // At the second check another unit fails too: rolled back exactly
    // as without the mark.
    x.host.failed += 1;
    x.host.failed_names.push("other.service".into());
    advance(&mut x, SECOND_CHECK);
    assert_eq!(x.run_next().unwrap().reason, Some(SECOND_CHECK_FAILED));
    // The mark stays a notice with the rolled-back plan.
    assert_eq!(marks_of(&x), fetch_marked());
}

#[test]
fn a_plain_pass_of_the_plans_own_check_keeps_the_fetch_mark() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    with_packages(&mut x, &["curl"]);
    x.host.active = vec!["nginx.service".into()];
    x.host.failed = 1;
    x.host.failed_names = vec!["old.service".into()];
    x.host.own_fetch = Some(OwnFetchState::NotFailed);
    let inactive = Step::Check(CheckStep {
        kind: plan::CheckKind::UnitInactive,
        name: Some(OWN_FETCH_UNIT.into()),
        port: None,
        url: None,
        expect: None,
        profile: None,
    });
    let p = procedure_for("pp-1", "curl", vec![restart_nginx(), inactive]);
    submit(&mut x, &p).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    let (mut x, out) = run_with(x, fetch_unreachable);
    assert_eq!((out.state, out.reason), (State::Verifying, None));
    assert_eq!(marks_of(&x), fetch_marked());
    // The second check: the default checks first (nothing left out
    // now), then the plan's own check of the unit passes plainly.
    fetch_recovered(&mut x.host);
    advance(&mut x, SECOND_CHECK);
    assert_eq!(x.run_next().unwrap().state, State::Done);
    assert_eq!(marks_of(&x), fetch_marked());
}

/// On a host that lists the failed units by name, the fetch unit is left
/// out of the names exactly when it is left out of the count, and by its
/// fixed name only.
#[test]
fn the_fetch_unit_is_left_out_by_name_as_by_count() {
    let k = Key::new(1);
    let mut x = approved_fetch(&k, "curl", Some(OwnFetchState::NotFailed));
    x.host.list_failed = true;
    let (x, out) = run_with(x, fetch_unreachable);
    assert_eq!((out.state, out.reason), (State::Verifying, None));
    assert!(x.host.failed_new.is_empty());
    assert_eq!(x.host.excused[0].units, [OWN_FETCH_UNIT]);
    // While old.service recovers, too: the count stays, the name is not
    // counted.
    let mut x = approved_fetch(&k, "curl", Some(OwnFetchState::NotFailed));
    x.host.list_failed = true;
    let (x, out) = run_with(x, |f| {
        fetch_unreachable(f);
        f.failed -= 1;
        f.failed_names.retain(|n| n != "old.service");
    });
    assert_eq!((out.state, out.reason), (State::Verifying, None));
    assert!(x.host.failed_new.is_empty());
    // A look that cannot tell (another exit): named as any other unit.
    let mut x = approved_fetch(&k, "curl", Some(OwnFetchState::NotFailed));
    x.host.list_failed = true;
    let (x, out) = run_with(x, |f| {
        fetch_unreachable(f);
        f.failed -= 1;
        f.failed_names.retain(|n| n != "old.service");
        f.own_fetch = Some(OwnFetchState::FailedOther);
    });
    rolled_back_failed(&out);
    assert_eq!(x.host.failed_new[0].units, [OWN_FETCH_UNIT]);
}

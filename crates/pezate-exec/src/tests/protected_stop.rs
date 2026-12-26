// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! A stop of a unit on the protected-stop list is refused at V1 and again
//! at V2 (`stop_of_protected_unit`), even when `allow.units` lists it.
//! Restart and reload of the same units still pass when allowed.

use super::*;

fn unit(action: UnitAction, name: &str) -> Step {
    Step::Unit(UnitStep {
        action,
        name: name.into(),
    })
}

/// A unit name to act on for one entry of the list: the name itself, or
/// an instance of a template entry.
fn concrete(entry: &str) -> String {
    entry.replace(pezate_unit_policy::PROTECTED_TEMPLATE_MARK, "@x1.")
}

/// An executor that allows every unit of the list (and nginx).
fn allowing_all(k: &Key) -> Executor<Fake> {
    let mut x = exec(SecondSigner::Same, &[k]);
    x.cfg.unit_allow = pezate_unit_policy::PROTECTED_STOP_UNITS
        .iter()
        .map(|e| concrete(e))
        .chain(["nginx.service".to_string()])
        .collect();
    x
}

#[test]
fn the_code_is_stable() {
    assert_eq!(STOP_OF_PROTECTED_UNIT, "stop_of_protected_unit");
}

#[test]
fn a_stop_of_each_entry_is_refused_at_submit() {
    let k = Key::new(1);
    let mut x = allowing_all(&k);
    for (i, e) in pezate_unit_policy::PROTECTED_STOP_UNITS.iter().enumerate() {
        let name = concrete(e);
        let bytes = procedure(&format!("pp-{i}"), vec![unit(UnitAction::Stop, &name)]);
        assert_eq!(x.submit(&bytes), Err(no(STOP_OF_PROTECTED_UNIT)), "{name}");
        assert_eq!(x.take_protected_stop().as_deref(), Some(name.as_str()));
        assert_eq!(x.take_protected_stop(), None, "taken once");
    }
    assert!(x.plans.is_empty(), "nothing stored");
}

#[test]
fn restart_and_reload_of_each_entry_still_pass() {
    let k = Key::new(1);
    let mut x = allowing_all(&k);
    for (i, e) in pezate_unit_policy::PROTECTED_STOP_UNITS.iter().enumerate() {
        let name = concrete(e);
        let steps = vec![
            unit(UnitAction::Restart, &name),
            unit(UnitAction::Reload, &name),
        ];
        assert_eq!(
            x.submit(&procedure(&format!("pp-{i}"), steps)),
            Ok(()),
            "{name}"
        );
        assert_eq!(x.take_protected_stop(), None);
        // Not to fill the pending limit.
        x.plans.clear();
    }
}

#[test]
fn the_refusal_comes_before_the_allow_list() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    // Not in allow.units: still said as a protected stop.
    for name in ["sshd.socket", "nftables.service", "getty@tty1.service"] {
        assert!(!x.cfg.unit_allow.iter().any(|u| u == name));
        assert_eq!(
            x.submit(&procedure("pp-1", vec![unit(UnitAction::Stop, name)])),
            Err(no(STOP_OF_PROTECTED_UNIT)),
            "{name}"
        );
    }
    // A stop of an allowed unit off the list still passes.
    let stop = unit(UnitAction::Stop, "nginx.service");
    assert!(submit(&mut x, &procedure("pp-2", vec![stop])).is_ok());
}

#[test]
fn spelling_variants_are_refused() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    // The allow list holds the spelling exactly; the protected list is
    // compared without regard to ASCII case, and an alias or another
    // distribution's name is on it as well.
    x.cfg.unit_allow = ["SSH.service", "sshd.service", "sshd@x.service"]
        .map(String::from)
        .to_vec();
    for name in [
        "SSH.service",
        "sshd.service",
        "sshd@x.service",
        "NetworkManager.service",
        "networkmanager.service",
        "UFW.service",
        "Getty@tty1.service",
    ] {
        assert_eq!(
            x.submit(&procedure("pp-1", vec![unit(UnitAction::Stop, name)])),
            Err(no(STOP_OF_PROTECTED_UNIT)),
            "{name}"
        );
    }
}

#[test]
fn kill_mask_and_isolate_are_not_unit_actions() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    let bytes = procedure("pp-1", vec![unit(UnitAction::Restart, "ssh.service")]);
    let text = String::from_utf8(bytes).unwrap();
    assert!(text.contains("\"restart\""), "{text}");
    for verb in ["kill", "mask", "isolate", "start", "freeze"] {
        let other = text.replacen("\"restart\"", &format!("\"{verb}\""), 1);
        let r = x.submit(other.as_bytes()).unwrap_err();
        assert_ne!(r.code, STOP_OF_PROTECTED_UNIT, "{verb}");
        assert!(x.plans.is_empty(), "{verb}: refused at parse");
    }
}

#[test]
fn a_stop_is_refused_again_before_running() {
    // V1 refuses such a step, so the stored procedure is changed here to
    // show that V2 does not rely on V1: it fails closed on its own.
    let k = Key::new(1);
    let mut x = allowing_all(&k);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    x.plans[0]
        .proc
        .steps
        .push(unit(UnitAction::Stop, "ssh.service"));
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::Invalid, Some(STOP_OF_PROTECTED_UNIT))
    );
    assert_eq!(x.take_protected_stop().as_deref(), Some("ssh.service"));
    assert!(
        !x.host.log.iter().any(|l| l.starts_with("snapshot")),
        "{:?}",
        x.host.log
    );
}

#[test]
fn a_reload_of_ssh_runs() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    let steps = vec![unit(UnitAction::Reload, "ssh.service")];
    submit(&mut x, &procedure("pp-1", steps)).unwrap();
    assert_eq!(approve1(&mut x, "pp-1", &k).unwrap(), State::Approved);
    let out = run_done(&mut x);
    assert_eq!(out.state, State::Done, "{:?}", out.reason);
    assert!(x.host.log.iter().any(|l| l == "unit Reload ssh.service"));
}

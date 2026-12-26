// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The package allow list (`allow.packages`, `allow.packages_all_security`)
//! at V1 and again at V2, as the executor applies it on its own.

use super::*;

fn upgrade(name: &str, cves: &[&str]) -> Step {
    Step::Package(PackageStep {
        action: PackageAction::Upgrade,
        name: name.into(),
        from: "1.0-1".into(),
        to: Some("1.0-2".into()),
        cves: cves.iter().map(|c| c.to_string()).collect(),
    })
}

#[test]
fn a_package_outside_the_list_is_refused_at_v1() {
    let mut x = exec(SecondSigner::Same, &[]);
    x.host.installed.push(("curl".into(), "1.0-1".into()));
    assert_eq!(
        x.submit(&procedure(
            "pp-1",
            vec![upgrade("curl", &["CVE-2026-0001"])]
        )),
        Err(no(PACKAGE_NOT_ALLOWED))
    );
    // Nothing stored: neither a procedure to approve nor a hand-off.
    assert_eq!(x.state("pp-1"), None);
    assert!(x.hand_offs.is_empty());
    assert!(x.plans.is_empty());
    // The fixtures' own package step, once its name leaves the list.
    x.cfg.package_allow.retain(|p| p != "openssl");
    assert_eq!(
        x.submit(&procedure("pp-2", vec![])),
        Err(no(PACKAGE_NOT_ALLOWED))
    );
    // Exact names only.
    x.cfg.package_allow.push("openss".into());
    x.cfg.package_allow.push("openssl1".into());
    assert_eq!(
        x.submit(&procedure("pp-3", vec![])),
        Err(no(PACKAGE_NOT_ALLOWED))
    );
}

#[test]
fn a_package_in_the_list_is_accepted_and_runs() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.installed.push(("curl".into(), "1.0-1".into()));
    x.cfg.package_allow.push("curl".into());
    submit(&mut x, &procedure("pp-1", vec![upgrade("curl", &[])])).unwrap();
    assert_eq!(x.state("pp-1"), Some(State::Pending));
    approve1(&mut x, "pp-1", &k).unwrap();
    let out = run_done(&mut x);
    assert_eq!(out.state, State::Done, "{:?}", out.reason);
}

#[test]
fn all_security_accepts_upgrades_that_name_their_cves() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.installed.push(("curl".into(), "1.0-1".into()));
    x.cfg.packages_all_security = true;
    // An upgrade with its CVEs: accepted for a package not listed.
    submit(
        &mut x,
        &procedure("pp-1", vec![upgrade("curl", &["CVE-2026-0001"])]),
    )
    .unwrap();
    assert_eq!(x.state("pp-1"), Some(State::Pending));
    // An upgrade of a package not listed that names no CVE: refused.
    assert_eq!(
        x.submit(&procedure("pp-2", vec![upgrade("curl", &[])])),
        Err(no(PACKAGE_NOT_ALLOWED))
    );
    // Without the flag, the CVEs do not matter.
    x.cfg.packages_all_security = false;
    assert_eq!(
        x.submit(&procedure(
            "pp-3",
            vec![upgrade("curl", &["CVE-2026-0001"])]
        )),
        Err(no(PACKAGE_NOT_ALLOWED))
    );
    // The rule itself.
    let listed = vec!["curl".to_string()];
    let hold = plan::PackageStep {
        action: PackageAction::Hold,
        name: "zsh".into(),
        from: "1".into(),
        to: None,
        cves: vec!["CVE-2026-0001".into()],
    };
    assert!(!package_step_allowed(&listed, true, &hold));
    let Step::Package(with_cves) = upgrade("zsh", &["CVE-2026-0001"]) else {
        unreachable!()
    };
    assert!(package_step_allowed(&[], true, &with_cves));
    assert!(!package_step_allowed(&[], false, &with_cves));
    let Step::Package(listed_no_cves) = upgrade("curl", &[]) else {
        unreachable!()
    };
    assert!(package_step_allowed(&listed, false, &listed_no_cves));
    assert!(!package_step_allowed(&[], true, &listed_no_cves));
}

#[test]
fn a_package_removed_from_the_list_after_approval_stops_the_run() {
    let k = Key::new(1);
    // The executor started again with a configuration that no longer
    // lists the package (or no longer has the flag): V2 refuses before
    // step 0 and the procedure becomes invalid.
    type Narrow = fn(&mut Config);
    let narrow: [(Narrow, Vec<Step>); 2] = [
        (|c| c.package_allow.retain(|p| p != "openssl"), vec![]),
        (
            |c| c.packages_all_security = false,
            vec![upgrade("curl", &["CVE-2026-0001"])],
        ),
    ];
    for (change, extra) in narrow {
        let mut x = exec(SecondSigner::Same, &[&k]);
        x.host.installed.push(("curl".into(), "1.0-1".into()));
        x.cfg.packages_all_security = true;
        submit(&mut x, &procedure("pp-1", extra)).unwrap();
        approve1(&mut x, "pp-1", &k).unwrap();
        change(&mut x.cfg);
        let out = x.run_next().unwrap();
        assert_eq!(
            (out.state, out.reason),
            (State::Invalid, Some(PACKAGE_NOT_ALLOWED))
        );
        assert!(x.host.log.is_empty(), "nothing ran: {:?}", x.host.log);
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `repositories.custom_packages`: with `refuse`, a transaction that
//! upgrades a package marked `custom_package` or `package_files_changed`
//! is refused with `custom_package_refused` when it arrives (V1), at
//! `show` and just before running (V2); with `mark` (the default) it needs
//! the second stage as before. A pin by a pattern is not counted, and a
//! procedure with neither mark is the same in both modes. With `refuse`, a
//! resolution that fails at V1 is refused the same way (fail closed).
//!
//! An installed version found only in the dpkg status is not marked, so
//! `refuse` does not refuse it: a version that left the lists cannot be
//! told apart between an old official build and a local rebuild.

use super::*;
use origin::{FilesKind as F, OriginKind as K};

fn exec_with(mode: CustomPackages, k: &Key) -> Executor<Fake> {
    let mut x = exec(SecondSigner::Same, &[k]);
    x.cfg.custom_packages = mode;
    x
}

fn facts(x: &mut Executor<Fake>, o: K, f: F) {
    x.host.origin = Some(origin_of(o));
    x.host.files = Some(files_of(f));
}

/// The facts that give `custom_package` or `package_files_changed`.
const MARKED: &[(K, F)] = &[
    (K::OtherRepository, F::Unchanged),
    (K::Unknown, F::Unchanged),
    (K::Archive, F::Changed),
    (K::Archive, F::Unknown),
    (K::NotInRepository, F::Changed),
    (K::NotInRepository, F::Unknown),
];

#[test]
fn the_default_is_mark() {
    let k = Key::new(1);
    let x = exec(SecondSigner::Same, &[&k]);
    assert_eq!(x.cfg.custom_packages, CustomPackages::Mark);
    assert_eq!(CustomPackages::default(), CustomPackages::Mark);
    assert_eq!(CUSTOM_PACKAGE_REFUSED, "custom_package_refused");
}

#[test]
fn refuse_refuses_a_marked_package_when_it_arrives() {
    let k = Key::new(1);
    for (o, f) in MARKED {
        let mut x = exec_with(CustomPackages::Refuse, &k);
        facts(&mut x, *o, *f);
        let bytes = procedure("pp-1", vec![]);
        assert_eq!(
            x.submit(&bytes).err(),
            Some(no(CUSTOM_PACKAGE_REFUSED)),
            "{o:?} {f:?}"
        );
        // Nothing is kept and nothing changed.
        assert!(x.state("pp-1").is_none());
        assert!(x.host.log.is_empty());
    }
    // A dependency the update pulls in counts too.
    let mut x = exec_with(CustomPackages::Refuse, &k);
    facts(&mut x, K::Archive, F::Unchanged);
    x.host.extra = Some(Change {
        name: "libdep1".into(),
        arch: "amd64".into(),
        from: Some("1.0".into()),
        to: Some("1.1".into()),
        origin: Some(origin_of(K::OtherRepository)),
        files: None,
    });
    assert_eq!(
        x.submit(&procedure("pp-1", vec![])).err(),
        Some(no(CUSTOM_PACKAGE_REFUSED))
    );
}

#[test]
fn mark_keeps_the_second_stage() {
    let k = Key::new(1);
    for (o, f) in MARKED {
        let mut x = exec_with(CustomPackages::Mark, &k);
        facts(&mut x, *o, *f);
        submit(&mut x, &procedure("pp-1", vec![])).unwrap();
        let shown = x.show("pp-1").unwrap();
        assert_eq!(shown.marks.second_stage(), vec![1], "{o:?} {f:?}");
        assert_eq!(
            approve1(&mut x, "pp-1", &k).unwrap(),
            State::AwaitingSecond,
            "{o:?} {f:?}"
        );
        assert!(x.run_next().is_none());
        let second = x.show_second("pp-1").unwrap();
        let sig = k.sign(second.stage2.as_bytes());
        assert_eq!(
            x.approve_dangerous("pp-1", &shown.plan_hash, &sig).unwrap(),
            State::Approved
        );
        assert_eq!(run_done(&mut x).state, State::Done, "{o:?} {f:?}");
    }
}

#[test]
fn an_unmarked_package_passes_in_both_modes() {
    let k = Key::new(1);
    for mode in [CustomPackages::Mark, CustomPackages::Refuse] {
        for (o, f) in [
            (K::Archive, F::Unchanged),
            (K::SeenBefore, F::Unchanged),
            // Only in the dpkg status, files as shipped: not refused.
            (K::NotInRepository, F::Unchanged),
        ] {
            let mut x = exec_with(mode, &k);
            facts(&mut x, o, f);
            submit(&mut x, &procedure("pp-1", vec![])).unwrap();
            let shown = x.show("pp-1").unwrap();
            assert!(shown.marks.machine.is_empty(), "{mode:?} {o:?}");
            assert_eq!(approve1(&mut x, "pp-1", &k).unwrap(), State::Approved);
            assert_eq!(run_done(&mut x).state, State::Done, "{mode:?} {o:?}");
        }
        // No fact measured at all (absent): nothing to count.
        let mut x = exec_with(mode, &k);
        submit(&mut x, &procedure("pp-1", vec![])).unwrap();
        assert_eq!(approve1(&mut x, "pp-1", &k).unwrap(), State::Approved);
    }
}

#[test]
fn a_pattern_pin_is_not_counted() {
    let k = Key::new(1);
    let mut x = exec_with(CustomPackages::Refuse, &k);
    facts(&mut x, K::Archive, F::Unchanged);
    x.host.pins_by_pattern = true;
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    let shown = x.show("pp-1").unwrap();
    let got: Vec<marks::Reason> = shown.marks.machine.iter().map(|m| m.reason).collect();
    assert_eq!(got, vec![marks::Reason::PinnedByPattern]);
    assert_eq!(approve1(&mut x, "pp-1", &k).unwrap(), State::AwaitingSecond);
}

#[test]
fn refuse_at_show_when_the_facts_change_after_arrival() {
    let k = Key::new(1);
    let mut x = exec_with(CustomPackages::Refuse, &k);
    facts(&mut x, K::Archive, F::Unchanged);
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    // The installed version is now found only in a source that is not
    // official.
    facts(&mut x, K::OtherRepository, F::Unchanged);
    assert_eq!(x.show("pp-1").err(), Some(no(CUSTOM_PACKAGE_REFUSED)));
    assert_eq!(x.state("pp-1"), Some(State::Invalid));
    let e = x.plans.iter().find(|e| e.proc.plan_id == "pp-1").unwrap();
    assert_eq!(e.reason.as_deref(), Some(CUSTOM_PACKAGE_REFUSED));
    assert!(e.issued.is_none());
    assert!(x.host.log.is_empty());
}

#[test]
fn refuse_at_the_approval_when_the_facts_change_after_show() {
    let k = Key::new(1);
    let mut x = exec_with(CustomPackages::Refuse, &k);
    facts(&mut x, K::Archive, F::Unchanged);
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    let shown = x.show("pp-1").unwrap();
    facts(&mut x, K::Archive, F::Changed);
    let sig = k.sign(shown.record.as_bytes());
    assert_eq!(
        x.approve("pp-1", &shown.plan_hash, shown.txn_hash.as_deref(), &sig),
        Err(no(CUSTOM_PACKAGE_REFUSED))
    );
    assert_eq!(x.state("pp-1"), Some(State::Invalid));
}

#[test]
fn refuse_before_the_run_when_the_facts_change_after_approval() {
    let k = Key::new(1);
    for (o, f) in MARKED {
        let mut x = exec_with(CustomPackages::Refuse, &k);
        facts(&mut x, K::Archive, F::Unchanged);
        submit(&mut x, &procedure("pp-1", vec![])).unwrap();
        assert_eq!(approve1(&mut x, "pp-1", &k).unwrap(), State::Approved);
        facts(&mut x, *o, *f);
        let out = x.run_next().unwrap();
        // Its own code, ahead of `approval_does_not_match`.
        assert_eq!(
            (out.state, out.reason),
            (State::Invalid, Some(CUSTOM_PACKAGE_REFUSED)),
            "{o:?} {f:?}"
        );
        assert!(x.host.log.is_empty());
    }
    // With mark, the same change after approval stops on the record.
    let mut x = exec_with(CustomPackages::Mark, &k);
    facts(&mut x, K::Archive, F::Unchanged);
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    facts(&mut x, K::NotInRepository, F::Unchanged);
    let out = x.run_next().unwrap();
    assert_eq!(out.reason, Some("approval_does_not_match"));
    assert!(x.host.log.is_empty());
    // With refuse, a version that turns out to be only in the dpkg
    // status after the approval is not refused by its own code, but the
    // facts are part of what was approved: stopped on the record.
    let mut x = exec_with(CustomPackages::Refuse, &k);
    facts(&mut x, K::Archive, F::Unchanged);
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    facts(&mut x, K::NotInRepository, F::Unchanged);
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::Invalid, Some("approval_does_not_match"))
    );
    assert!(x.host.log.is_empty());
}

#[test]
fn an_empty_resolution_is_not_refused() {
    let k = Key::new(1);
    let mut x = exec_with(CustomPackages::Refuse, &k);
    facts(&mut x, K::NotInRepository, F::Changed);
    let resolution = Resolution {
        changes: vec![],
        pins_by_pattern: false,
    };
    assert!(!marks::has_custom_change(&resolution));
    assert_eq!(x.custom_refusal(None), Ok(()));
    assert_eq!(x.custom_refusal(Some(&resolution)), Ok(()));
}

/// A resolution that fails: the fake's resolver pulls in a removal
/// (`removal_in_transaction`).
fn failing_resolution(x: &mut Executor<Fake>) {
    x.host.extra = Some(Change {
        name: "libold1".into(),
        arch: "amd64".into(),
        from: Some("1".into()),
        to: None,
        origin: None,
        files: None,
    });
}

/// A file step outside the snapshot: without the refusal, a hand-off.
fn outside_file() -> Step {
    Step::File(FileStep {
        path: "/srv/app.conf".into(),
        before_sha256: None,
        content: "x".into(),
    })
}

#[test]
fn refuse_refuses_a_failed_resolution_when_it_arrives() {
    let k = Key::new(1);
    for extra in [vec![], vec![outside_file()]] {
        let mut x = exec_with(CustomPackages::Refuse, &k);
        x.host.outside = vec!["/srv/".into()];
        failing_resolution(&mut x);
        let bytes = procedure("pp-1", extra.clone());
        assert_eq!(
            x.submit_from(&bytes, &[], None).err(),
            Some(no(CUSTOM_PACKAGE_REFUSED)),
            "{extra:?}"
        );
        // Nothing is stored, nothing handed off, nothing changed.
        assert!(x.state("pp-1").is_none(), "{extra:?}");
        assert!(x.hand_offs.is_empty(), "{extra:?}");
        assert!(x.host.saved.is_empty(), "{extra:?}");
        assert!(x.host.log.is_empty(), "{extra:?}");
    }
}

#[test]
fn mark_keeps_a_failed_resolution_as_before() {
    let k = Key::new(1);
    // Stored at arrival; `show` refuses with the resolution's own code
    // and the procedure stays as it is.
    let mut x = exec_with(CustomPackages::Mark, &k);
    failing_resolution(&mut x);
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    assert_eq!(x.state("pp-1"), Some(State::Pending));
    assert_eq!(x.show("pp-1").err(), Some(no("removal_in_transaction")));
    assert_eq!(x.state("pp-1"), Some(State::Pending));
    assert!(x.host.log.is_empty());
    // A file outside the snapshot still makes it a hand-off.
    let mut x = exec_with(CustomPackages::Mark, &k);
    x.host.outside = vec!["/srv/".into()];
    failing_resolution(&mut x);
    handed_off(&mut x, &procedure("pp-1", vec![outside_file()]));
    assert_eq!(x.hand_offs.len(), 1);
    assert!(x.host.log.is_empty());
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The approvers' keys are read again before each signature is verified
//! (stage 1, and just before a run): a key removed from `signers.d`
//! stops working at once, a failed read refuses, and the change of
//! fingerprints is reported once.

use std::cell::RefCell;
use std::rc::Rc;

use super::*;

/// What the fake `signers.d` holds now.
type Disk = Rc<RefCell<Result<(Vec<Signer>, String), &'static str>>>;

fn install(x: &mut Executor<Fake>, keys: &[&Key], hash: &str) -> Disk {
    let disk: Disk = Rc::new(RefCell::new(Ok((signers(keys), hash.to_string()))));
    let d = disk.clone();
    x.set_signers_reread(Box::new(move || d.borrow().clone()));
    disk
}

fn signers(keys: &[&Key]) -> Vec<Signer> {
    keys.iter()
        .enumerate()
        .map(|(i, k)| k.signer(&format!("k{i}.pub")))
        .collect()
}

fn fp(k: &Key) -> String {
    k.signer("x").fingerprint()
}

#[test]
fn a_removed_key_is_refused_and_an_added_key_works_at_once() {
    let (k1, k2) = (Key::new(1), Key::new(2));
    let mut x = exec(SecondSigner::Same, &[&k1]);
    x.set_signers_hash("h1").unwrap();
    let disk = install(&mut x, &[&k1], "h1");
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    // Nothing changed yet: nothing to report.
    assert_eq!(x.take_signers_change(), None);
    // k1 removed and k2 added, no restart.
    *disk.borrow_mut() = Ok((signers(&[&k2]), "h2".into()));
    assert_eq!(approve1(&mut x, "pp-1", &k1), Err(no("unknown_signer")));
    assert_eq!(x.state("pp-1"), Some(State::Pending));
    assert_eq!(
        x.take_signers_change(),
        Some(SignersChange {
            added: vec![fp(&k2)],
            removed: vec![fp(&k1)],
            signers_hash: "h2".into(),
            key_count: 1,
        })
    );
    // Reported once.
    assert_eq!(x.take_signers_change(), None);
    assert_eq!(approve1(&mut x, "pp-1", &k2), Ok(State::Approved));
    assert_eq!(x.take_signers_change(), None);
}

#[test]
fn a_key_removed_after_approval_stops_the_run() {
    let k1 = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k1]);
    let disk = install(&mut x, &[&k1], "h1");
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", &k1).unwrap();
    *disk.borrow_mut() = Ok((vec![], "h0".into()));
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::Invalid, Some("unknown_signer"))
    );
    assert!(x.host.log.is_empty(), "nothing ran, not even the snapshot");
    let c = x.take_signers_change().unwrap();
    assert_eq!((c.added, c.removed), (vec![], vec![fp(&k1)]));
    // No key left: the count says 0.
    assert_eq!(c.key_count, 0);
}

#[test]
fn an_empty_key_set_is_a_warning_until_a_key_is_read() {
    use pezate_ipc::warning::NO_APPROVER_KEYS;
    let k1 = Key::new(1);
    // No key at start: the warning is given, nothing is refused but the
    // signatures.
    let mut x = exec(SecondSigner::Same, &[]);
    with_packages(&mut x, &["zlib1g"]);
    assert_eq!(x.signer_count(), 0);
    assert!(x.warnings().contains(&NO_APPROVER_KEYS));
    let disk = install(&mut x, &[], "h0");
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    assert_eq!(approve1(&mut x, "pp-1", &k1), Err(no("unknown_signer")));
    assert!(x.warnings().contains(&NO_APPROVER_KEYS));
    // A key placed: read at the next approval, the warning clears.
    *disk.borrow_mut() = Ok((signers(&[&k1]), "h1".into()));
    assert_eq!(approve1(&mut x, "pp-1", &k1), Ok(State::Approved));
    assert_eq!(x.signer_count(), 1);
    assert!(!x.warnings().contains(&NO_APPROVER_KEYS));
    assert_eq!(x.take_signers_change().map(|c| c.key_count), Some(1));
    // A read that fails keeps nothing: the warning is back.
    *disk.borrow_mut() = Err("not_owner");
    submit(
        &mut x,
        &procedure_for("pp-2", "zlib1g", vec![restart_nginx()]),
    )
    .unwrap();
    assert_eq!(approve1(&mut x, "pp-2", &k1), Err(no(SIGNERS_UNREADABLE)));
    assert_eq!(x.signer_count(), 0);
    assert!(x.warnings().contains(&NO_APPROVER_KEYS));
}

#[test]
fn a_failed_read_refuses_and_keeps_nothing_from_before() {
    let k1 = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k1]);
    with_packages(&mut x, &["zlib1g"]);
    let disk = install(&mut x, &[&k1], "h1");
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    submit(
        &mut x,
        &procedure_for("pp-2", "zlib1g", vec![restart_nginx()]),
    )
    .unwrap();
    *disk.borrow_mut() = Err("not_owner");
    assert_eq!(approve1(&mut x, "pp-1", &k1), Err(no(SIGNERS_UNREADABLE)));
    assert_eq!(x.state("pp-1"), Some(State::Pending));
    // A failed read is not a change of keys.
    assert_eq!(x.take_signers_change(), None);
    // A duplicate key is refused the same way.
    *disk.borrow_mut() = Ok((signers(&[&k1, &k1]), "hd".into()));
    assert_eq!(approve1(&mut x, "pp-1", &k1), Err(no(SIGNERS_UNREADABLE)));
    // Readable again: it works.
    *disk.borrow_mut() = Ok((signers(&[&k1]), "h1".into()));
    assert_eq!(approve1(&mut x, "pp-1", &k1), Ok(State::Approved));
    // Unreadable just before the run: the run is refused.
    *disk.borrow_mut() = Err("bad_mode");
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::Invalid, Some(SIGNERS_UNREADABLE))
    );
    assert!(x.host.log.is_empty());
}

#[test]
fn a_key_removed_before_stage_2_is_refused() {
    let (k1, k2) = (Key::new(1), Key::new(2));
    let mut x = exec(SecondSigner::Same, &[&k1, &k2]);
    let disk = install(&mut x, &[&k1, &k2], "h12");
    submit(
        &mut x,
        &procedure("pp-1", vec![restart_nginx(), restart_ssh()]),
    )
    .unwrap();
    assert_eq!(approve1(&mut x, "pp-1", &k1), Ok(State::AwaitingSecond));
    let second = x.show_second("pp-1").unwrap();
    let sig2 = k2.sign(second.stage2.as_bytes());
    // k2 removed before its stage-2 signature is sent.
    *disk.borrow_mut() = Ok((signers(&[&k1]), "h1".into()));
    assert_eq!(
        x.approve_dangerous("pp-1", &second.plan_hash, &sig2),
        Err(no("unknown_signer"))
    );
    assert_eq!(x.state("pp-1"), Some(State::AwaitingSecond));
    // Unreadable: refused too, even for the key still there.
    *disk.borrow_mut() = Err("not_owner");
    let sig1 = k1.sign(second.stage2.as_bytes());
    assert_eq!(
        x.approve_dangerous("pp-1", &second.plan_hash, &sig1),
        Err(no(SIGNERS_UNREADABLE))
    );
    assert_eq!(x.state("pp-1"), Some(State::AwaitingSecond));
    // The key still in signers.d: accepted.
    *disk.borrow_mut() = Ok((signers(&[&k1]), "h1".into()));
    assert_eq!(
        x.approve_dangerous("pp-1", &second.plan_hash, &sig1),
        Ok(State::Approved)
    );
}

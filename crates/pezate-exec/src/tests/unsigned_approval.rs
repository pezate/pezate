// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! An approval without a signature is refused, at every place one is
//! checked: on the wire (an `approve` or `approve_dangerous` request whose
//! `signature` is empty or absent), at approve time for stage 1 and
//! stage 2 (empty, whitespace only, or armour with nothing inside), and at
//! V2, when a saved state holds an empty signature. In every case the
//! procedure is not run, nothing on the host changes, nothing is saved,
//! and the record shown can still be signed properly afterwards.

use super::*;
use pezate_ipc::AdminRequest;

/// Signatures that are not one: empty, whitespace only, and armour with
/// no body, each with the code the executor refuses it with.
const UNSIGNED: &[(&[u8], &str)] = &[
    (b"", "trailing_data"),
    (b"\n", "trailing_data"),
    (b" ", "trailing_data"),
    (b"\t \r\n", "trailing_data"),
    (
        b"-----BEGIN SSH SIGNATURE-----\n-----END SSH SIGNATURE-----\n",
        "bad_signature",
    ),
    (
        b"-----BEGIN SSH SIGNATURE-----\n\n-----END SSH SIGNATURE-----\n",
        "bad_signature",
    ),
];

const H: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn wire(line: &str) -> Result<AdminRequest, pezate_ipc::Error> {
    pezate_ipc::parse_request(format!("{line}\n").as_bytes())
}

#[test]
fn the_wire_refuses_an_empty_or_absent_signature() {
    use pezate_ipc::Error;
    // Empty: a field that breaks its rule.
    assert_eq!(
        wire(&format!(
            r#"{{"v":1,"op":"approve","args":{{"plan_id":"pp-1","plan_hash":"{H}","signature":""}}}}"#
        )),
        Err(Error::BadField)
    );
    assert_eq!(
        wire(&format!(
            r#"{{"v":1,"op":"approve_dangerous","args":{{"plan_id":"pp-1","plan_hash":"{H}","signature":""}}}}"#
        )),
        Err(Error::BadField)
    );
    // Absent or null: not a valid request at all.
    for op in ["approve", "approve_dangerous"] {
        assert_eq!(
            wire(&format!(
                r#"{{"v":1,"op":"{op}","args":{{"plan_id":"pp-1","plan_hash":"{H}"}}}}"#
            )),
            Err(Error::BadRequest),
            "{op}"
        );
        assert_eq!(
            wire(&format!(
                r#"{{"v":1,"op":"{op}","args":{{"plan_id":"pp-1","plan_hash":"{H}","signature":null}}}}"#
            )),
            Err(Error::BadRequest),
            "{op}"
        );
    }
    // A request built the way the CLI builds one, with an empty signature,
    // encodes but does not parse back.
    let req = AdminRequest::Approve {
        plan_id: "pp-1".into(),
        plan_hash: H.into(),
        txn_hash: None,
        signature: String::new(),
    };
    let line = pezate_ipc::encode_request(&req).unwrap();
    assert_eq!(
        pezate_ipc::parse_request::<AdminRequest>(&line),
        Err(Error::BadField)
    );
    // Whitespace only passes the wire's rule (non-empty ASCII); the
    // executor refuses it (below).
    assert!(wire(&format!(
        r#"{{"v":1,"op":"approve","args":{{"plan_id":"pp-1","plan_hash":"{H}","signature":" "}}}}"#
    ))
    .is_ok());
}

#[test]
fn stage1_without_a_signature_is_refused_and_changes_nothing() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    let shown = x.show("pp-1").unwrap();
    let saved = x.host.saved.clone();
    for (sig, code) in UNSIGNED {
        assert_eq!(
            x.approve("pp-1", &shown.plan_hash, shown.txn_hash.as_deref(), sig),
            Err(no(code)),
            "{sig:?}"
        );
        assert_eq!(x.state("pp-1"), Some(State::Pending), "{sig:?}");
        assert_eq!(x.host.saved, saved, "nothing saved for {sig:?}");
        assert!(x.run_next().is_none(), "ran after {sig:?}");
        assert!(x.host.log.is_empty(), "{:?}", x.host.log);
    }
    // Nothing was used up: the same record, properly signed, approves.
    let sig = k.sign(shown.record.as_bytes());
    assert_eq!(
        x.approve("pp-1", &shown.plan_hash, shown.txn_hash.as_deref(), &sig)
            .unwrap(),
        State::Approved
    );
}

/// A procedure with a marked step, approved at stage 1 and waiting for
/// stage 2.
fn awaiting_second(k: &Key) -> Executor<Fake> {
    let mut x = exec(SecondSigner::Same, &[k]);
    submit(
        &mut x,
        &procedure("pp-1", vec![restart_nginx(), restart_ssh()]),
    )
    .unwrap();
    assert_eq!(approve1(&mut x, "pp-1", k).unwrap(), State::AwaitingSecond);
    x
}

#[test]
fn stage2_without_a_signature_is_refused_and_changes_nothing() {
    let k = Key::new(1);
    let mut x = awaiting_second(&k);
    let second = x.show_second("pp-1").unwrap();
    let saved = x.host.saved.clone();
    for (sig, code) in UNSIGNED {
        assert_eq!(
            x.approve_dangerous("pp-1", &second.plan_hash, sig),
            Err(no(code)),
            "{sig:?}"
        );
        assert_eq!(x.state("pp-1"), Some(State::AwaitingSecond), "{sig:?}");
        assert_eq!(x.host.saved, saved, "nothing saved for {sig:?}");
        assert!(x.run_next().is_none(), "ran after {sig:?}");
        assert!(x.host.log.is_empty(), "{:?}", x.host.log);
    }
    let sig = k.sign(second.stage2.as_bytes());
    assert_eq!(
        x.approve_dangerous("pp-1", &second.plan_hash, &sig)
            .unwrap(),
        State::Approved
    );
}

/// Replace the saved signature at `pointer` with empty bytes and start
/// a fresh executor from that state.
fn restore_with_empty(x: &Executor<Fake>, pointer: &str) -> Executor<Fake> {
    let mut v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    let slot = v.pointer_mut(pointer).unwrap();
    assert!(
        slot.as_array().is_some_and(|a| !a.is_empty()),
        "{pointer}: {slot}"
    );
    *slot = serde_json::json!([]);
    let bytes = serde_json::to_vec(&v).unwrap();
    let mut fresh = Fake::new();
    fresh.now = x.host.now.clone();
    Executor::restore(x.cfg.clone(), fresh, &bytes).unwrap()
}

#[test]
fn v2_refuses_an_empty_stage1_signature_and_runs_nothing() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    assert_eq!(approve1(&mut x, "pp-1", &k).unwrap(), State::Approved);
    let mut y = restore_with_empty(&x, "/plans/0/stage1/1");
    let out = y.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::Invalid, Some("trailing_data"))
    );
    assert!(y.host.log.is_empty(), "{:?}", y.host.log);
    assert!(y.run_next().is_none());
}

#[test]
fn v2_refuses_an_empty_stage2_signature_and_runs_nothing() {
    let k = Key::new(1);
    let mut x = awaiting_second(&k);
    let second = x.show_second("pp-1").unwrap();
    let sig = k.sign(second.stage2.as_bytes());
    x.approve_dangerous("pp-1", &second.plan_hash, &sig)
        .unwrap();
    let mut y = restore_with_empty(&x, "/plans/0/stage2");
    let out = y.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::Invalid, Some("trailing_data"))
    );
    assert!(y.host.log.is_empty(), "{:?}", y.host.log);
    assert!(y.run_next().is_none());
}

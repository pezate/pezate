// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Policies: their shape, canonical bytes, and the namespace apart from
//! every other signed record.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::{Error, KEEP_NAMESPACE, NAMESPACE, ROLLBACK_NAMESPACE};
use ssh_key::{private::Ed25519Keypair, HashAlg, LineEnding, PrivateKey};

fn policy() -> Policy {
    Policy {
        schema: SCHEMA.into(),
        policy_id: "0123456789abcdef0123456789abcdef".into(),
        mode: MODE.into(),
        enabled: true,
        host_id: "00000000000000000000000000000000".into(),
        protection_level: "PL0".into(),
        restore_backend: "snapper".into(),
        issued_at: "2026-11-29T01:50:00Z".into(),
        not_after: "2026-12-29T01:50:00Z".into(),
    }
}

fn key(seed: u8) -> PrivateKey {
    PrivateKey::from(Ed25519Keypair::from_seed(&[seed; 32]))
}

fn sign(k: &PrivateKey, ns: &str, msg: &[u8]) -> Vec<u8> {
    k.sign(ns, HashAlg::Sha512, msg)
        .unwrap()
        .to_pem(LineEnding::LF)
        .unwrap()
        .into_bytes()
}

fn signer(k: &PrivateKey) -> Signer {
    Signer::parse("a.pub", &k.public_key().to_openssh().unwrap()).unwrap()
}

#[test]
fn round_trip_and_strict_reading() {
    assert_eq!(SCHEMA, "pezate-policy/1");
    let p = policy();
    let bytes = to_bytes(&p).unwrap();
    assert_eq!(parse(&bytes).unwrap(), p);
    let s = String::from_utf8(bytes.clone()).unwrap();
    // Not canonical, an unknown field, or too large: refused.
    let mut spaced = b" ".to_vec();
    spaced.extend(&bytes);
    assert!(parse(&spaced).is_err());
    assert!(parse(s.replacen('{', "{\"aa\":1,", 1).as_bytes()).is_err());
    assert!(parse(&vec![b' '; MAX_POLICY + 1]).is_err());
    // Each field out of its shape.
    for (from, to) in [
        (
            "\"schema\":\"pezate-policy/1\"",
            "\"schema\":\"pezate-approval/1\"",
        ),
        ("\"mode\":\"auto-low-risk\"", "\"mode\":\"auto-kev\""),
        (
            "\"protection_level\":\"PL0\"",
            "\"protection_level\":\"PL1\"",
        ),
        (
            "\"restore_backend\":\"snapper\"",
            "\"restore_backend\":\"none\"",
        ),
        (
            "0123456789abcdef0123456789abcdef",
            "0123456789ABCDEF0123456789ABCDEF",
        ),
        (
            "\"host_id\":\"00000000000000000000000000000000\"",
            "\"host_id\":\"00\"",
        ),
        ("2026-12-29T01:50:00Z", "2026-11-29T01:50:00Z"),
        ("2026-12-29T01:50:00Z", "2026-12-29 01:50:00"),
        ("\"enabled\":true", "\"enabled\":1"),
    ] {
        let bad = s.replace(from, to);
        assert_ne!(bad, s, "{from}");
        assert!(parse(bad.as_bytes()).is_err(), "{to}");
    }
    let mut off = policy();
    off.enabled = false;
    assert!(!parse(&to_bytes(&off).unwrap()).unwrap().enabled);
}

#[test]
fn only_the_policy_namespace_verifies_a_policy() {
    let k = key(7);
    let signers = vec![signer(&k)];
    let bytes = to_bytes(&policy()).unwrap();
    let good = sign(&k, POLICY_NAMESPACE_FOR_TEST, &bytes);
    assert_eq!(verify(&signers, &bytes, &good).unwrap().signer, "a.pub");
    for ns in [NAMESPACE, ROLLBACK_NAMESPACE, KEEP_NAMESPACE] {
        let other = sign(&k, ns, &bytes);
        assert_eq!(verify(&signers, &bytes, &other), Err(Error::WrongNamespace));
        // And a policy signature is no approval, rollback or keep.
        assert_eq!(
            crate::verify_in(ns, &signers, &bytes, &good),
            Err(Error::WrongNamespace)
        );
    }
    // Another key, or other bytes.
    assert_eq!(
        verify(&[signer(&key(8))], &bytes, &good),
        Err(Error::UnknownSigner)
    );
    let mut changed = policy();
    changed.enabled = false;
    let other_bytes = to_bytes(&changed).unwrap();
    assert_eq!(verify(&signers, &other_bytes, &good), Err(Error::Invalid));
}

const POLICY_NAMESPACE_FOR_TEST: &str = "pezate-policy/1";

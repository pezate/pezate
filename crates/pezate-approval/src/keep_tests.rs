// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Keep records: their shape, the check against what the executor
//! rebuilds, and the namespace apart from approvals and rollbacks.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::{rollback, Error, NAMESPACE, ROLLBACK_NAMESPACE};
use ssh_key::{private::Ed25519Keypair, HashAlg, LineEnding, PrivateKey};

const ID: &str = "0123456789abcdef0123456789abcdef";
const HOST: &str = "00000000000000000000000000000000";
const H: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const NA: &str = "2026-11-24T10:10:00Z";

fn fields(not_after: &str) -> Fields<'_> {
    Fields {
        approval_id: ID,
        host_id: HOST,
        plan_id: "pp-1",
        plan_hash: H,
        state: STATE,
        reason: "rollback_manual_required",
        person_reason: FIXED_BY_HAND,
        not_after,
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
fn round_trip_and_fields() {
    let r = build(&fields(NA)).unwrap();
    assert_eq!((r.schema.as_str(), r.kind.as_str()), (SCHEMA, KIND));
    assert_eq!(SCHEMA, "pezate-keep/1");
    let bytes = to_bytes(&r).unwrap();
    assert_eq!(parse(&bytes).unwrap(), r);
    let mut spaced = b" ".to_vec();
    spaced.extend(&bytes);
    assert!(parse(&spaced).is_err());
    let s = String::from_utf8(bytes).unwrap();
    assert!(parse(s.replacen('{', "{\"aa\":1,", 1).as_bytes()).is_err());
    for (from, to) in [
        ("\"kind\":\"keep_as_is\"", "\"kind\":\"rollback\""),
        ("\"state\":\"needs_attention\"", "\"state\":\"done\""),
        (
            "\"person_reason\":\"fixed_by_hand\"",
            "\"person_reason\":\"it is fine\"",
        ),
        (
            "\"reason\":\"rollback_manual_required\"",
            "\"reason\":\"Bad Reason\"",
        ),
        (
            "\"not_after\":\"2026-11-24T10:10:00Z\"",
            "\"not_after\":\"soon\"",
        ),
        ("pezate-keep/1", "pezate-rollback/1"),
    ] {
        let bad = s.replacen(from, to, 1);
        assert_ne!(bad, s, "{from}");
        assert!(parse(bad.as_bytes()).is_err(), "{to}");
    }
    for p in PERSON_REASONS {
        let mut f = fields(NA);
        f.person_reason = p;
        assert!(build(&f).is_ok(), "{p}");
    }
    for bad in ["", "fixed", "Fixed_by_hand", "fixed_by_hand ", "other"] {
        let mut f = fields(NA);
        f.person_reason = bad;
        assert_eq!(build(&f).unwrap_err().code, "bad_person_reason", "{bad}");
    }
    for bad in ["done", "verifying", "approved", "rolled_back"] {
        let mut f = fields(NA);
        f.state = bad;
        assert!(build(&f).is_err(), "{bad}");
    }
    let long = "a".repeat(MAX_REASON + 1);
    for bad in ["", "1abc", "a-b", "a b", long.as_str()] {
        let mut f = fields(NA);
        f.reason = bad;
        assert!(build(&f).is_err(), "{bad}");
    }
    let mut f = fields(NA);
    f.approval_id = "short";
    assert_eq!(build(&f).unwrap_err().code, "bad_approval_id");
}

#[test]
fn check_binds_every_field_and_expires() {
    let r = build(&fields(NA)).unwrap();
    check(&r, &fields(NA), "2026-11-24T10:09:59Z").unwrap();
    for now in [NA, "2026-11-25T00:00:00Z"] {
        assert_eq!(
            check(&r, &fields(NA), now).unwrap_err().code,
            "keep_record_expired"
        );
    }
    assert_eq!(
        check(&r, &fields(NA), "not a time").unwrap_err().code,
        "clock_invalid"
    );
    let now = "2026-11-24T10:00:00Z";
    type Change = fn(&mut Fields<'_>);
    let changes: [Change; 6] = [
        |f| f.host_id = "11111111111111111111111111111111",
        |f| f.plan_id = "pp-2",
        |f| f.plan_hash = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        |f| f.reason = "check_definitions_changed",
        |f| f.person_reason = ACCEPTED_AS_IS,
        |f| f.approval_id = "ffffffffffffffffffffffffffffffff",
    ];
    for (i, change) in changes.iter().enumerate() {
        let mut f = fields(NA);
        change(&mut f);
        assert_eq!(
            check(&r, &f, now).unwrap_err().code,
            "record_mismatch",
            "{i}"
        );
    }
}

#[test]
fn keep_and_rollback_records_never_parse_as_each_other() {
    let keep = to_bytes(&build(&fields(NA)).unwrap()).unwrap();
    assert!(rollback::parse(&keep).is_err());
    assert!(crate::record::parse_stage1(&keep).is_err());
    let rb = rollback::to_bytes(
        &rollback::build(&rollback::Fields {
            approval_id: ID,
            host_id: HOST,
            plan_id: "pp-1",
            plan_hash: H,
            snapshot: "42",
            state: "needs_attention",
            not_after: NA,
        })
        .unwrap(),
    )
    .unwrap();
    assert!(parse(&rb).is_err());
}

#[test]
fn only_the_keep_namespace_verifies() {
    let k = key(3);
    let signers = vec![signer(&k)];
    let bytes = to_bytes(&build(&fields(NA)).unwrap()).unwrap();
    let good = sign(&k, crate::KEEP_NAMESPACE, &bytes);
    assert!(verify(&signers, &bytes, &good)
        .unwrap()
        .fingerprint
        .starts_with("SHA256:"));
    // A rollback or an approval signature over the same bytes is refused
    // as a keep, and a keep signature is refused as either.
    for ns in [ROLLBACK_NAMESPACE, NAMESPACE, "file"] {
        let other = sign(&k, ns, &bytes);
        assert_eq!(
            verify(&signers, &bytes, &other),
            Err(Error::WrongNamespace),
            "{ns}"
        );
    }
    assert_eq!(
        rollback::verify(&signers, &bytes, &good),
        Err(Error::WrongNamespace)
    );
    assert_eq!(
        crate::verify(&signers, &bytes, &good),
        Err(Error::WrongNamespace)
    );
    let stranger = sign(&key(4), crate::KEEP_NAMESPACE, &bytes);
    assert_eq!(
        verify(&signers, &bytes, &stranger),
        Err(Error::UnknownSigner)
    );
    assert_eq!(verify(&signers, b"other", &good), Err(Error::Invalid));
}

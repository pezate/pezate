// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used, clippy::panic)]

use super::*;
use crate::tests::Key;

const HOST: &str = "0123456789abcdef0123456789abcdef";
const NOW: &str = "2026-11-29T12:00:00Z";

fn policy() -> Policy {
    Policy {
        schema: policy::SCHEMA.into(),
        policy_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        mode: policy::MODE.into(),
        enabled: true,
        host_id: HOST.into(),
        protection_level: "PL0".into(),
        restore_backend: "snapper".into(),
        issued_at: "2026-11-29T11:00:00Z".into(),
        not_after: "2026-12-20T11:00:00Z".into(),
    }
}

fn settings() -> Settings {
    Settings {
        asked: true,
        base: String::new(),
        owner: 0,
        pl0: true,
        snapper: true,
    }
}

fn files(k: &Key, p: &Policy) -> Vec<(String, Vec<u8>)> {
    let bytes = policy::to_bytes(p).unwrap();
    let sig = k.sign_policy(&bytes).into_bytes();
    vec![(POLICY_FILE.into(), bytes), (SIGNATURE_FILE.into(), sig)]
}

fn signers(k: &Key) -> Vec<Signer> {
    vec![Signer::parse("a.pub", &k.public()).unwrap()]
}

#[test]
fn a_signed_policy_for_this_host_is_in_force() {
    let k = Key::new(1);
    let l = evaluate(
        &files(&k, &policy()),
        &signers(&k),
        HOST,
        NOW,
        &settings(),
        After::default(),
    )
    .unwrap();
    assert_eq!(l.fingerprint, k.fingerprint());
    assert!(pezate_plan_model::is_sha256(&l.sha256));
}

#[test]
fn each_condition_refuses_with_its_code() {
    let k = Key::new(1);
    let other = Key::new(2);
    let ok = files(&k, &policy());
    let with = |f: fn(&mut Policy)| {
        let mut p = policy();
        f(&mut p);
        files(&k, &p)
    };
    let s = settings();
    let run = |f: &[(String, Vec<u8>)], s: &Settings, left: Option<&str>| {
        let after = After {
            left_pl0: left,
            ..After::default()
        };
        evaluate(f, &signers(&k), HOST, NOW, s, after).unwrap_err()
    };
    assert_eq!(run(&[], &s, None), auto::POLICY_MISSING);
    assert_eq!(run(&ok[..1], &s, None), auto::POLICY_MISSING);
    let mut extra = ok.clone();
    extra.push(("other".into(), b"x".to_vec()));
    assert_eq!(run(&extra, &s, None), auto::POLICY_INVALID);
    let mut bad = ok.clone();
    bad[0].1.insert(0, b' ');
    // Changed after signing: the signature is checked before parsing.
    assert_eq!(run(&bad, &s, None), auto::POLICY_SIGNER_UNKNOWN);
    assert_eq!(
        evaluate(&ok, &signers(&other), HOST, NOW, &s, After::default()).unwrap_err(),
        auto::POLICY_SIGNER_UNKNOWN
    );
    // A signature of another namespace does not verify a policy.
    let bytes = policy::to_bytes(&policy()).unwrap();
    let approval = vec![
        (POLICY_FILE.to_string(), bytes.clone()),
        (SIGNATURE_FILE.to_string(), k.sign(&bytes).into_bytes()),
    ];
    assert_eq!(run(&approval, &s, None), auto::POLICY_SIGNER_UNKNOWN);
    assert_eq!(
        run(&with(|p| p.enabled = false), &s, None),
        auto::POLICY_DISABLED
    );
    assert_eq!(
        run(
            &with(|p| p.host_id = "ffffffffffffffffffffffffffffffff".into()),
            &s,
            None
        ),
        auto::POLICY_HOST_MISMATCH
    );
    let mut not_pl0 = settings();
    not_pl0.pl0 = false;
    assert_eq!(run(&ok, &not_pl0, None), auto::POLICY_LEVEL_MISMATCH);
    let mut btrfs = settings();
    btrfs.snapper = false;
    assert_eq!(run(&ok, &btrfs, None), auto::POLICY_BACKEND_MISMATCH);
    assert_eq!(
        run(
            &with(|p| p.not_after = "2026-11-29T11:30:00Z".into()),
            &s,
            None
        ),
        auto::POLICY_EXPIRED
    );
    // More than 30 days, or issued more than 5 minutes ahead.
    assert_eq!(
        run(
            &with(|p| p.not_after = "2026-12-29T11:00:01Z".into()),
            &s,
            None
        ),
        auto::POLICY_INVALID
    );
    assert_eq!(
        run(
            &with(|p| p.issued_at = "2026-11-29T12:05:01Z".into()),
            &s,
            None
        ),
        auto::POLICY_INVALID
    );
    // Issued before the host last left PL0.
    assert_eq!(
        run(&ok, &s, Some("2026-11-29T11:30:00Z")),
        auto::POLICY_LEVEL_LOWERED
    );
    let after = |left, chain| After {
        left_pl0: left,
        chain_started: chain,
        accepted: None,
    };
    let early = Some("2026-11-29T10:00:00Z");
    assert!(evaluate(&ok, &signers(&k), HOST, NOW, &s, after(early, early)).is_ok());
    // Issued before the audit chain began.
    let late = Some("2026-11-29T11:30:00Z");
    assert_eq!(
        evaluate(&ok, &signers(&k), HOST, NOW, &s, after(None, late)).unwrap_err(),
        auto::POLICY_INVALID
    );
}

#[test]
fn a_policy_issued_before_the_newest_accepted_is_refused() {
    let k = Key::new(1);
    let ok = files(&k, &policy());
    let run = |accepted: Option<&str>| {
        let after = After {
            accepted,
            ..After::default()
        };
        evaluate(&ok, &signers(&k), HOST, NOW, &settings(), after)
    };
    // Nothing recorded yet: accepted.
    assert!(run(None).is_ok());
    // The same `issued_at` (the same policy read again): accepted.
    assert!(run(Some("2026-11-29T11:00:00Z")).is_ok());
    // Issued after the recorded one: accepted.
    assert!(run(Some("2026-11-29T10:59:59Z")).is_ok());
    // Issued before it: refused with its code.
    assert_eq!(
        run(Some("2026-11-29T11:00:01Z")).unwrap_err(),
        auto::POLICY_OLDER_THAN_ACCEPTED
    );
    // A recorded time that cannot be read is taken as just now.
    assert_eq!(
        run(Some("not a time")).unwrap_err(),
        auto::POLICY_OLDER_THAN_ACCEPTED
    );
}

#[test]
fn only_a_new_policy_issued_after_the_stop_lifts_it() {
    let k = Key::new(1);
    let l = evaluate(
        &files(&k, &policy()),
        &signers(&k),
        HOST,
        NOW,
        &settings(),
        After::default(),
    )
    .unwrap();
    assert!(lifts(&l, "2026-11-29T10:00:00Z", None));
    assert!(lifts(
        &l,
        "2026-11-29T10:00:00Z",
        Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
    ));
    assert!(!lifts(
        &l,
        "2026-11-29T10:00:00Z",
        Some(&l.policy.policy_id)
    ));
    assert!(!lifts(&l, "2026-11-29T11:00:00Z", None));
}

/// A signed policy that names a level other than `PL0` in any spelling,
/// or that carries a field of its own (such as a list of levels), is
/// refused as invalid, whatever the host declares. The policy as made
/// is in force.
#[test]
fn a_policy_naming_another_level_or_an_extra_field_is_invalid() {
    let k = Key::new(1);
    let s = settings();
    let made = policy::to_bytes(&policy()).unwrap();
    let text = String::from_utf8(made.clone()).unwrap();
    let signed = |bytes: Vec<u8>| {
        let sig = k.sign_policy(&bytes).into_bytes();
        vec![
            (POLICY_FILE.to_string(), bytes),
            (SIGNATURE_FILE.to_string(), sig),
        ]
    };
    let run = |f: &[(String, Vec<u8>)], s: &Settings| {
        evaluate(f, &signers(&k), HOST, NOW, s, After::default())
    };
    assert!(run(&signed(made.clone()), &s).is_ok(), "the pair");
    let level = "\"protection_level\":\"PL0\"";
    assert!(text.contains(level), "{text}");
    let mut cases: Vec<String> = [
        "PL1",
        "PL2",
        "PL3",
        "pl0",
        "Pl0",
        " PL0",
        "PL0 ",
        "PL00",
        "Protect-0",
        "Protect-1",
        "",
    ]
    .iter()
    .map(|v| text.replace(level, &format!("\"protection_level\":\"{v}\"")))
    .collect();
    cases.push(text.replace(level, "\"protection_level\":[\"PL0\",\"PL1\"]"));
    cases.push(text.replace(level, "\"protection_level\":0"));
    cases.push(text.replacen('{', "{\"auto_levels\":[\"PL0\",\"PL1\"],", 1));
    cases.push(text.replacen('{', "{\"data_judge\":\"none\",", 1));
    cases.push(text.replace(level, &format!("{level},\"protection_levels\":[\"PL1\"]")));
    let mut not_pl0 = settings();
    not_pl0.pl0 = false;
    for c in cases {
        assert_ne!(c, text);
        let f = signed(c.clone().into_bytes());
        assert_eq!(run(&f, &s).unwrap_err(), auto::POLICY_INVALID, "{c}");
        assert_eq!(run(&f, &not_pl0).unwrap_err(), auto::POLICY_INVALID, "{c}");
    }
}

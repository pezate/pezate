// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! `gpgv::judge` on the real status lines of one `InRelease` of the
//! Ubuntu 24.04 security archive, so that a change to the status reading
//! (several signatures, revoked and expired keys) cannot silently stop
//! accepting the archive the 0.5.0 preview accepted.
//!
//! The fixture `tests/fixtures/noble-security-inrelease.gpgv-status` is
//! the standard output of
//! `gpgv --status-fd 1 --keyring /usr/share/keyrings/ubuntu-archive-keyring.gpg InRelease`
//! (gpgv 2.4.4, exit status 0) on
//! `http://security.ubuntu.com/ubuntu/dists/noble-security/InRelease`,
//! fetched on 2026-12-06 (its `Date:` is 2026-12-05; it has no
//! `Valid-Until:`). Only the status lines are kept, unchanged, timestamps
//! included. The `InRelease` itself is not kept: `judge` reads the status
//! lines and the exit status, and uses standard output only as the
//! signed text it returns. The keywords are those of the GnuPG
//! `doc/DETAILS` document.

use crate::gpgv::{self, RunOutput, Verification, FAILING, PASS_THROUGH, REJECTING};

/// The status lines, as captured.
const STATUS: &str = include_str!("../tests/fixtures/noble-security-inrelease.gpgv-status");

/// The Ubuntu Archive Automatic Signing Key (2018): it signs with its
/// primary key, so the signing and primary fingerprints are the same.
const UBUNTU_2018: &str = "F6ECB3762474EDA9D21B7022871920D1991BC93C";

/// Stands for the signed text gpgv prints on standard output.
const BODY: &[u8] = b"Origin: Ubuntu\nSuite: noble-security\n";

fn run() -> RunOutput {
    RunOutput {
        status: Some(0),
        stdout: BODY.to_vec(),
        stderr: STATUS.as_bytes().to_vec(),
    }
}

#[test]
fn fixture_is_one_signature_by_the_2018_key() {
    let kws: Vec<&str> = STATUS
        .lines()
        .map(|l| {
            let rest = l.strip_prefix("[GNUPG:] ").expect("only status lines");
            rest.split(' ').next().unwrap()
        })
        .collect();
    assert_eq!(
        kws,
        ["NEWSIG", "KEY_CONSIDERED", "SIG_ID", "GOODSIG", "VALIDSIG"]
    );
    assert!(STATUS.ends_with('\n'));
    assert!(STATUS.contains(&format!("[GNUPG:] GOODSIG {} ", &UBUNTU_2018[24..])));
    assert!(STATUS.contains(&format!("[GNUPG:] VALIDSIG {UBUNTU_2018} ")));
    assert!(STATUS.contains(&format!(" 10 01 {UBUNTU_2018}\n")));
}

/// Every keyword is one the reader knows, and none of them refuses or
/// rejects the run: nothing is `status_unknown_keyword`.
#[test]
fn no_keyword_is_unknown_or_refusing() {
    const SIGNATURE: &[&str] = &["GOODSIG", "VALIDSIG"];
    for l in STATUS.lines() {
        let kw = l["[GNUPG:] ".len()..].split(' ').next().unwrap();
        assert!(
            kw == "NEWSIG" || PASS_THROUGH.contains(&kw) || SIGNATURE.contains(&kw),
            "{kw}"
        );
        assert!(!FAILING.iter().any(|(k, _)| *k == kw), "{kw}");
        assert!(!REJECTING.iter().any(|(k, _)| *k == kw), "{kw}");
        assert!(kw != "REVKEYSIG" && kw != "KEYREVOKED" && kw != "EXPKEYSIG");
    }
}

/// Accepted, with the same one-signature result the 0.5.0 preview gave:
/// there `Verified` held one `signing_fingerprint` and one
/// `primary_fingerprint` (both the 2018 key) and refused any run without
/// exactly one `NEWSIG`, `GOODSIG` and `VALIDSIG`. Now `signers` holds
/// that one signer, `ignored` is empty, and the first-signer accessors
/// and the list the audit facts read give the same values.
#[test]
fn accepted_with_the_0_5_0_shape() {
    let Verification::Verified(v) = gpgv::judge(run()).expect("not refused") else {
        panic!("rejected");
    };
    assert_eq!(v.signers.len(), 1);
    assert_eq!(v.signers[0].signing_fingerprint, UBUNTU_2018);
    assert_eq!(v.signers[0].primary_fingerprint, UBUNTU_2018);
    assert!(v.ignored.is_empty());
    assert_eq!(v.signing_fingerprint(), UBUNTU_2018);
    assert_eq!(v.primary_fingerprint(), UBUNTU_2018);
    // One entry: a ledger writes the list only with more than one, so its
    // record keeps the 0.5.0 fields.
    assert_eq!(v.primary_fingerprints(), [UBUNTU_2018.to_string()]);
    assert_eq!(v.body, BODY);
    assert_eq!(v.body_sha256, crate::sha256_hex(BODY));
}

/// The same lines with any other exit status are not accepted, as in
/// 0.5.0 (a run that gpgv itself failed is not taken from its status
/// lines alone).
#[test]
fn not_accepted_with_a_failing_exit_status() {
    for code in [1, 2] {
        let out = RunOutput {
            status: Some(code),
            ..run()
        };
        assert!(
            !matches!(gpgv::judge(out), Ok(Verification::Verified(_))),
            "{code}"
        );
    }
}

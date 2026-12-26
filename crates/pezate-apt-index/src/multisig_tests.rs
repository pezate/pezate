// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! `gpgv::judge` on made-up status transcripts of `InRelease` files with
//! several signatures. The transcripts and the expected answers are
//! written from gpgv(1) (RETURN VALUE) and the status keywords of the
//! GnuPG `doc/DETAILS` document; every fingerprint is invented.

use crate::clearsign;
use crate::gpgv::{
    self, IgnoredKind, RunOutput, Verification, Verified, MAX_SIGNATURES, MAX_STATUS_LINE,
    MAX_STATUS_LINES,
};
use crate::Code;

/// Made-up keys: (signing key, primary key). A and C sign with a subkey,
/// B with its primary key.
const A: (&str, &str) = (
    "A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1",
    "A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0",
);
const B: (&str, &str) = (
    "B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0",
    "B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0",
);
const C: (&str, &str) = (
    "C1C1C1C1C1C1C1C1C1C1C1C1C1C1C1C1C1C1C1C1",
    "C0C0C0C0C0C0C0C0C0C0C0C0C0C0C0C0C0C0C0C0",
);
/// Keys not in the keyring.
const X: &str = "E1E1E1E1E1E1E1E1E1E1E1E1E1E1E1E1E1E1E1E1";
const Y: &str = "F1F1F1F1F1F1F1F1F1F1F1F1F1F1F1F1F1F1F1F1";

const BODY: &[u8] = b"Origin: X\nValid-Until: Thu, 03 Dec 2026 12:00:00 UTC\n";

/// The long key id of a v4 fingerprint (its last 16 hex digits).
fn keyid(fpr: &str) -> &str {
    &fpr[24..]
}

fn validsig(key: (&str, &str), hash: &str, class: &str) -> String {
    format!(
        "[GNUPG:] VALIDSIG {} 2026-11-26 1795000000 0 4 0 1 {hash} {class} {}\n",
        key.0, key.1
    )
}

/// A good signature, with the informational lines gpgv prints around
/// it.
fn good_with(key: (&str, &str), hash: &str, class: &str) -> String {
    format!(
        "[GNUPG:] NEWSIG\n[GNUPG:] KEY_CONSIDERED {} 0\n[GNUPG:] SIG_ID c2lnbmF0dXJl 2026-11-26 1795000000\n\
         [GNUPG:] KEY_CONSIDERED {} 0\n[GNUPG:] GOODSIG {} Made-up Archive Key\n{}",
        key.1,
        key.1,
        keyid(key.0),
        validsig(key, hash, class)
    )
}

fn good(key: (&str, &str)) -> String {
    good_with(key, "8", "01")
}

/// A signature by a key that is not in the keyring.
fn unknown(fpr: &str) -> String {
    let k = keyid(fpr);
    format!(
        "[GNUPG:] NEWSIG\n[GNUPG:] ERRSIG {k} 1 8 01 1795000000 9 {fpr}\n[GNUPG:] NO_PUBKEY {k}\n"
    )
}

fn expired_key(key: (&str, &str)) -> String {
    format!(
        "[GNUPG:] NEWSIG\n[GNUPG:] KEYEXPIRED 1700000000\n[GNUPG:] EXPKEYSIG {} Old Key\n{}",
        keyid(key.0),
        validsig(key, "8", "01")
    )
}

fn revoked(key: (&str, &str)) -> String {
    format!(
        "[GNUPG:] NEWSIG\n[GNUPG:] REVKEYSIG {} Old Key\n{}",
        keyid(key.0),
        validsig(key, "8", "01")
    )
}

fn bad(key: (&str, &str)) -> String {
    format!(
        "[GNUPG:] NEWSIG\n[GNUPG:] BADSIG {} Made-up Archive Key\n",
        keyid(key.0)
    )
}

fn expired_sig(key: (&str, &str)) -> String {
    format!(
        "[GNUPG:] NEWSIG\n[GNUPG:] EXPSIG {} Made-up Archive Key\n{}",
        keyid(key.0),
        validsig(key, "8", "01")
    )
}

fn run(status: Option<i32>, stderr: &str) -> Result<Verification, crate::Refusal> {
    gpgv::judge(RunOutput {
        status,
        stdout: BODY.to_vec(),
        stderr: format!("[GNUPG:] PLAINTEXT 74 0 \n{stderr}").into_bytes(),
    })
}

fn verified(status: i32, stderr: &str) -> Verified {
    match run(Some(status), stderr) {
        Ok(Verification::Verified(v)) => v,
        other => panic!("not verified: {other:?}"),
    }
}

fn refused(status: i32, stderr: &str) -> (Code, String) {
    let r = run(Some(status), stderr).expect_err("expected a refusal");
    (r.code, r.detail)
}

fn malformed(status: i32, stderr: &str, want: &str) {
    assert_eq!(
        refused(status, stderr),
        (Code::InreleaseMalformed, want.to_string()),
        "{stderr}"
    );
}

fn rejected(status: i32, stderr: &str) -> &'static str {
    match run(Some(status), stderr) {
        Ok(Verification::Rejected(w)) => w,
        other => panic!("not rejected: {other:?}"),
    }
}

fn signing(v: &Verified) -> Vec<&str> {
    v.signers
        .iter()
        .map(|s| s.signing_fingerprint.as_str())
        .collect()
}

fn primary(v: &Verified) -> Vec<&str> {
    v.signers
        .iter()
        .map(|s| s.primary_fingerprint.as_str())
        .collect()
}

#[test]
fn one_good_signature_as_before() {
    let v = verified(0, &good(A));
    assert_eq!(signing(&v), [A.0]);
    assert_eq!(v.primary_fingerprint(), A.1);
    assert_eq!(v.signing_fingerprint(), A.0);
    assert!(v.ignored.is_empty());
    assert_eq!(v.body, BODY);
}

#[test]
fn three_good_signatures_keep_their_order() {
    let v = verified(0, &format!("{}{}{}", good(A), good(B), good(C)));
    assert_eq!(signing(&v), [A.0, B.0, C.0]);
    assert_eq!(primary(&v), [A.1, B.1, C.1]);
    assert_eq!(v.primary_fingerprints(), [A.1, B.1, C.1]);
    let v = verified(0, &format!("{}{}{}", good(C), good(A), good(B)));
    assert_eq!(signing(&v), [C.0, A.0, B.0]);
}

#[test]
fn signatures_by_keys_not_in_the_keyring_are_not_counted() {
    // Exit status 2, as gpgv(1) gives when a key is missing.
    let v = verified(2, &format!("{}{}{}", good(A), unknown(X), unknown(Y)));
    assert_eq!(signing(&v), [A.0]);
    let kinds: Vec<_> = v.ignored.iter().map(|i| i.kind).collect();
    assert_eq!(kinds, [IgnoredKind::UnknownKey, IgnoredKind::UnknownKey]);
    assert_eq!(v.ignored[0].fingerprint.as_deref(), Some(X));
    assert_eq!(v.ignored[1].fingerprint.as_deref(), Some(Y));
    assert_eq!(IgnoredKind::UnknownKey.word(), "unknown_key");
    // The good one in the middle.
    let v = verified(2, &format!("{}{}{}", unknown(X), good(A), unknown(Y)));
    assert_eq!(signing(&v), [A.0]);
    assert_eq!(v.ignored.len(), 2);
    // No fingerprint, or `-`, in ERRSIG: kept as none.
    for last in ["-", ""] {
        let k = keyid(X);
        let line = format!(
            "[GNUPG:] NEWSIG\n[GNUPG:] ERRSIG {k} 1 8 01 1795000000 9 {last}\n[GNUPG:] NO_PUBKEY {k}\n"
        );
        let v = verified(2, &format!("{}{line}", good(A)));
        assert_eq!(v.ignored[0].fingerprint, None, "{last:?}");
    }
}

#[test]
fn no_good_signature_is_rejected() {
    assert_eq!(
        rejected(2, &format!("{}{}", unknown(X), unknown(Y))),
        "no_pubkey"
    );
    assert_eq!(rejected(0, &expired_key(B)), "exp_key_sig");
}

#[test]
fn a_bad_signature_rejects_the_file() {
    // gpgv stops at the bad one: the file is not accepted.
    assert_eq!(rejected(1, &format!("{}{}", good(A), bad(B))), "bad_sig");
    assert_eq!(rejected(1, &bad(A)), "bad_sig");
    assert_eq!(rejected(1, &format!("{}{}", unknown(X), bad(A))), "bad_sig");
    // Exit status 2 with a bad signature is not explained by a missing key.
    assert!(!matches!(
        run(Some(2), &format!("{}{}{}", good(A), bad(B), unknown(X))),
        Ok(Verification::Verified(_))
    ));
}

#[test]
fn a_signature_by_an_expired_key_is_not_counted() {
    let v = verified(0, &format!("{}{}", good(A), expired_key(B)));
    assert_eq!(signing(&v), [A.0]);
    assert_eq!(v.ignored.len(), 1);
    assert_eq!(v.ignored[0].kind, IgnoredKind::ExpiredKey);
    assert_eq!(v.ignored[0].fingerprint.as_deref(), Some(B.0));
    assert_eq!(IgnoredKind::ExpiredKey.word(), "expired_key");
    // With a key not in the keyring too, exit status 2.
    let v = verified(2, &format!("{}{}{}", expired_key(B), good(A), unknown(X)));
    assert_eq!(signing(&v), [A.0]);
    assert_eq!(v.ignored.len(), 2);
}

#[test]
fn a_signature_by_a_revoked_key_refuses_the_file() {
    for stderr in [
        format!("{}{}", good(A), revoked(B)),
        format!("{}{}", revoked(B), good(A)),
        // Without VALIDSIG, too.
        format!(
            "{}[GNUPG:] NEWSIG\n[GNUPG:] REVKEYSIG {} Old Key\n",
            good(A),
            keyid(B.0)
        ),
    ] {
        malformed(0, &stderr, "status_key_revoked");
    }
    // Whatever the exit status.
    for status in [1, 2] {
        malformed(
            status,
            &format!("{}{}{}", good(A), revoked(B), unknown(X)),
            "status_key_revoked",
        );
    }
}

#[test]
fn an_expired_signature_is_rejected() {
    assert_eq!(
        rejected(1, &format!("{}{}", good(A), expired_sig(B))),
        "exp_sig"
    );
    malformed(
        0,
        &format!("{}{}", good(A), expired_sig(B)),
        "status_rejecting",
    );
}

#[test]
fn a_signature_that_cannot_be_checked_is_rejected() {
    // rc 4: an algorithm gpgv does not know, key there or not.
    let k = keyid(X);
    let rc4 = format!("[GNUPG:] NEWSIG\n[GNUPG:] ERRSIG {k} 99 8 01 1795000000 4 {X}\n");
    assert_eq!(rejected(2, &format!("{}{rc4}", good(A))), "err_sig");
    assert_eq!(
        rejected(2, &format!("{}{rc4}{}", good(A), unknown(Y))),
        "err_sig"
    );
    assert_eq!(rejected(2, &rc4), "err_sig");
    malformed(0, &format!("{}{rc4}", good(A)), "status_rejecting");
}

#[test]
fn a_missing_key_needs_its_two_lines() {
    let k = keyid(X);
    for group in [
        // rc 9 with no NO_PUBKEY.
        format!("[GNUPG:] NEWSIG\n[GNUPG:] ERRSIG {k} 1 8 01 1795000000 9 {X}\n"),
        // NO_PUBKEY of another key id.
        format!(
            "[GNUPG:] NEWSIG\n[GNUPG:] ERRSIG {k} 1 8 01 1795000000 9 {X}\n[GNUPG:] NO_PUBKEY {}\n",
            keyid(Y)
        ),
        // NO_PUBKEY with no ERRSIG.
        format!("[GNUPG:] NEWSIG\n[GNUPG:] NO_PUBKEY {k}\n"),
        // Twice.
        format!(
            "[GNUPG:] NEWSIG\n[GNUPG:] ERRSIG {k} 1 8 01 1795000000 9 {X}\n[GNUPG:] NO_PUBKEY {k}\n[GNUPG:] NO_PUBKEY {k}\n"
        ),
        // A key id that is not hex.
        "[GNUPG:] NEWSIG\n[GNUPG:] ERRSIG xyz 1 8 01 1795000000 9 -\n[GNUPG:] NO_PUBKEY xyz\n"
            .to_string(),
    ] {
        malformed(2, &format!("{}{group}", good(A)), "status_group_shape");
    }
    // NO_PUBKEY right after the good group, with no NEWSIG.
    malformed(
        2,
        &format!("{}[GNUPG:] NO_PUBKEY {k}\n", good(A)),
        "status_group_shape",
    );
}

#[test]
fn exit_status_zero_with_a_missing_key_is_refused() {
    malformed(
        0,
        &format!("{}{}", good(A), unknown(X)),
        "status_exit_mismatch",
    );
}

#[test]
fn exit_status_two_is_taken_only_when_a_missing_key_explains_it() {
    let both = format!("{}{}", good(A), unknown(X));
    for extra in [
        "[GNUPG:] ERROR keydb_search 1\n",
        "[GNUPG:] FAILURE gpgv 1\n",
        "[GNUPG:] NODATA 4\n",
        "[GNUPG:] UNEXPECTED 0\n",
        "[GNUPG:] BADARMOR\n",
    ] {
        let r = run(Some(2), &format!("{both}{extra}"));
        assert!(!matches!(r, Ok(Verification::Verified(_))), "{extra}");
    }
    // Good signatures only, exit status 2: not explained.
    assert_eq!(rejected(2, &good(A)), "exit_status");
    assert_eq!(
        rejected(2, &format!("{}{}", good(A), expired_key(B))),
        "exp_key_sig"
    );
    // Another exit status, even with a good signature and a missing key.
    for status in [1, 3, 255] {
        assert!(
            !matches!(run(Some(status), &both), Ok(Verification::Verified(_))),
            "{status}"
        );
    }
}

#[test]
fn signatures_are_limited_in_number() {
    let goods: Vec<String> = (0..=MAX_SIGNATURES)
        .map(|i| {
            let s = format!("{i:X}").repeat(40);
            good((s.as_str(), s.as_str()))
        })
        .collect();
    assert_eq!(goods.len(), 9);
    malformed(0, &goods.concat(), "status_too_many_signatures");
    // Eight are taken.
    let v = verified(0, &goods[..MAX_SIGNATURES].concat());
    assert_eq!(v.signers.len(), MAX_SIGNATURES);
    // Eight keys not in the keyring and a good one.
    let unknowns: String = (0..MAX_SIGNATURES)
        .map(|i| unknown(&format!("{:X}", i + 1).repeat(40)))
        .collect();
    malformed(
        2,
        &format!("{unknowns}{}", good(A)),
        "status_too_many_signatures",
    );
}

#[test]
fn status_lines_are_limited_in_length_and_number() {
    // A NEWSIG line one byte over the limit, then one at the limit.
    let prefix = "[GNUPG:] NEWSIG ";
    let long = |n: usize| {
        format!(
            "{prefix}{}\n{}",
            "a".repeat(n - prefix.len()),
            &good(A)["[GNUPG:] NEWSIG\n".len()..]
        )
    };
    malformed(0, &long(MAX_STATUS_LINE + 1), "status_line_too_long");
    assert_eq!(signing(&verified(0, &long(MAX_STATUS_LINE))), [A.0]);
    // More lines than allowed (informational ones count).
    let many = "[GNUPG:] KEY_CONSIDERED A0A0 0\n".repeat(MAX_STATUS_LINES);
    malformed(0, &format!("{}{many}", good(A)), "status_too_many_lines");
    // Just within: PLAINTEXT, the good group of six lines, and the rest.
    let fill = MAX_STATUS_LINES - 1 - 6;
    let ok = "[GNUPG:] KEY_CONSIDERED A0A0 0\n".repeat(fill);
    assert_eq!(signing(&verified(0, &format!("{}{ok}", good(A)))), [A.0]);
}

#[test]
fn unknown_keywords_refuse_and_informational_ones_pass() {
    for kw in [
        "FOO 1",
        "TRUST_UNDEFINED 0 pgp",
        "WARNING x 1",
        "SIGEXPIRED",
        "NEWSIGX",
        "goodsig 1",
    ] {
        malformed(
            0,
            &format!("{}[GNUPG:] {kw}\n", good(A)),
            "status_unknown_keyword",
        );
    }
    // Informational lines of DETAILS, anywhere: not read.
    let info = "[GNUPG:] PLAINTEXT_LENGTH 120\n[GNUPG:] NOTATION_NAME a@example.invalid\n\
                [GNUPG:] NOTATION_FLAGS 0 1\n[GNUPG:] NOTATION_DATA x%20y\n\
                [GNUPG:] POLICY_URL https%3A//example.invalid\n[GNUPG:] SIG_SUBPACKET 20 0 4 x\n\
                [GNUPG:] KEYREVOKED\n[GNUPG:] VERIFICATION_COMPLIANCE_MODE 23\n";
    let g = good(A);
    let (head, tail) = g.split_at(g.find("[GNUPG:] VALIDSIG").unwrap());
    let v = verified(
        0,
        &format!("{info}{head}{info}{tail}{info}{}{info}", good(B)),
    );
    assert_eq!(signing(&v), [A.0, B.0]);
}

#[test]
fn each_group_has_one_known_shape() {
    let g = good(A);
    let validsig_a = validsig(A, "8", "01");
    let goodsig_a = format!("[GNUPG:] GOODSIG {} x\n", keyid(A.0));
    for stderr in [
        // Two GOODSIG in one group.
        format!("[GNUPG:] NEWSIG\n{goodsig_a}{goodsig_a}{validsig_a}"),
        // Two VALIDSIG in one group.
        format!("{g}{validsig_a}"),
        // The VALIDSIG in the next group.
        format!(
            "[GNUPG:] NEWSIG\n{goodsig_a}[GNUPG:] NEWSIG\n{validsig_a}{}",
            good(B)
        ),
        // VALIDSIG before GOODSIG.
        format!("[GNUPG:] NEWSIG\n{validsig_a}{goodsig_a}"),
        // A group with no result.
        format!("{g}[GNUPG:] NEWSIG\n"),
        // No NEWSIG at all.
        String::new(),
        // Two NEWSIG arguments.
        g.replacen("[GNUPG:] NEWSIG\n", "[GNUPG:] NEWSIG a b\n", 1),
    ] {
        malformed(0, &stderr, "status_group_shape");
    }
    // A result before the first NEWSIG.
    malformed(
        0,
        &format!("{goodsig_a}{validsig_a}{g}"),
        "status_group_shape",
    );
}

#[test]
fn the_same_signing_key_twice_is_refused() {
    malformed(
        0,
        &format!("{}{}", good(A), good(A)),
        "status_duplicate_signer",
    );
    // The same primary key, other subkeys: two signers.
    let a2 = ("A2A2A2A2A2A2A2A2A2A2A2A2A2A2A2A2A2A2A2A2", A.1);
    let v = verified(0, &format!("{}{}", good(A), good(a2)));
    assert_eq!(primary(&v), [A.1, A.1]);
}

#[test]
fn every_good_signature_is_checked() {
    malformed(
        0,
        &format!("{}{}", good(A), good_with(B, "2", "01")),
        "validsig_hash_weak",
    );
    malformed(
        0,
        &format!("{}{}", good(A), good_with(B, "8", "00")),
        "validsig_class",
    );
    let other = good(B).replacen(
        &format!("GOODSIG {}", keyid(B.0)),
        &format!("GOODSIG {}", keyid(C.0)),
        1,
    );
    malformed(0, &format!("{}{other}", good(A)), "goodsig_keyid");
    let short = good(B).replace(&format!(" 01 {}\n", B.1), " 01\n");
    malformed(0, &format!("{}{short}", good(A)), "validsig_fields");
    // A group not counted is checked for its shape.
    let bad_fpr = expired_key(B).replace(&format!("VALIDSIG {}", B.0), "VALIDSIG b0b0");
    malformed(0, &format!("{}{bad_fpr}", good(A)), "validsig_fields");
}

#[test]
fn the_signers_own_user_id_is_not_read() {
    let v = verified(
        0,
        &good(A).replacen("NEWSIG\n", "NEWSIG a@example.invalid\n", 1),
    );
    assert_eq!(signing(&v), [A.0]);
    let r = format!("{v:?}");
    assert!(!r.contains("example.invalid"));
}

#[test]
fn status_lines_on_standard_output_count_for_nothing() {
    let out = RunOutput {
        status: Some(2),
        stdout: format!("Origin: X\n{}", good(B)).into_bytes(),
        stderr: format!("{}{}", good(A), unknown(X)).into_bytes(),
    };
    match gpgv::judge(out) {
        Ok(Verification::Verified(v)) => assert_eq!(signing(&v), [A.0]),
        other => panic!("{other:?}"),
    }
    let out = RunOutput {
        status: Some(2),
        stdout: format!("Origin: X\n{}", good(B)).into_bytes(),
        stderr: format!("{}{}", unknown(X), unknown(Y)).into_bytes(),
    };
    assert_eq!(gpgv::judge(out), Ok(Verification::Rejected("no_pubkey")));
}

#[test]
fn a_last_line_with_no_newline_is_dropped() {
    let all = format!("{}{}", good(A), good(B));
    let cut = all.trim_end_matches('\n');
    // The second VALIDSIG is cut: its group has no VALIDSIG.
    malformed(0, cut, "status_group_shape");
}

#[test]
fn a_killed_run_is_never_taken() {
    let r = run(None, &format!("{}{}{}", good(A), good(B), good(C))).unwrap_err();
    assert_eq!((r.code, r.detail.as_str()), (Code::GpgvFailed, "killed"));
}

#[test]
fn the_signed_text_is_rebuilt_as_the_framework_defines_it() {
    let file = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nOrigin: X\nLabel: a \t \n\
                - -dash\n- plain escaped\n\n- \nlast\n-----BEGIN PGP SIGNATURE-----\n\nAAAA\n\
                -----END PGP SIGNATURE-----\n";
    assert_eq!(
        clearsign::signed_text(file.as_bytes()).unwrap(),
        b"Origin: X\nLabel: a\n-dash\nplain escaped\n\n\nlast\n"
    );
    // The shape is checked first.
    let r = clearsign::signed_text(b"Origin: X\n").unwrap_err();
    assert_eq!(r.code, Code::InreleaseMalformed);
}

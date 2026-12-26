// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Differential tests against `ssh-keygen -Y verify`.
//!
//! Keys and signatures are made fresh with `ssh-keygen` in a temporary
//! directory. Every case is checked both by this crate and by OpenSSH. Where
//! pezate is deliberately stricter (key type, hash), the test says so. If
//! `ssh-keygen` is not installed the tests are skipped with a message.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use super::*;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn tempdir(tag: &str) -> Dir {
    let p = std::env::temp_dir().join(format!(
        "pezate-approval-test-{}-{}-{}",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&p).unwrap();
    Dir(p)
}

fn have_ssh_keygen() -> bool {
    Command::new("ssh-keygen")
        .arg("-?")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok()
}

fn keygen(dir: &Path, name: &str, kind: &str) -> PathBuf {
    let key = dir.join(name);
    let ok = Command::new("ssh-keygen")
        .args(["-q", "-t", kind, "-N", "", "-C", "test", "-f"])
        .arg(&key)
        .stdin(Stdio::null())
        .status()
        .unwrap()
        .success();
    assert!(ok, "ssh-keygen -t {kind}");
    key
}

fn sign(dir: &Path, key: &Path, ns: &str, hash: &str, msg: &[u8]) -> Vec<u8> {
    let file = dir.join("message");
    fs::write(&file, msg).unwrap();
    // ssh-keygen refuses to overwrite an existing signature file.
    let _ = fs::remove_file(dir.join("message.sig"));
    let ok = Command::new("ssh-keygen")
        .args(["-q", "-Y", "sign", "-n", ns, "-O"])
        .arg(format!("hashalg={hash}"))
        .arg("-f")
        .arg(key)
        .arg(&file)
        .stdin(Stdio::null())
        .status()
        .unwrap()
        .success();
    assert!(ok, "ssh-keygen -Y sign");
    fs::read(dir.join("message.sig")).unwrap()
}

/// OpenSSH's answer for the same inputs.
fn openssh_accepts(dir: &Path, pubkey: &str, ns: &str, msg: &[u8], sig: &[u8]) -> bool {
    let allowed = dir.join("allowed_signers");
    fs::write(&allowed, format!("approver {pubkey}")).unwrap();
    let sigfile = dir.join("check.sig");
    fs::write(&sigfile, sig).unwrap();
    let mut child = Command::new("ssh-keygen")
        .args(["-Y", "verify", "-I", "approver", "-n", ns, "-f"])
        .arg(&allowed)
        .arg("-s")
        .arg(&sigfile)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        // ssh-keygen may exit before reading everything; that is its answer.
        let _ = child.stdin.take().unwrap().write_all(msg);
    }
    child.wait().unwrap().success()
}

/// In CI set PEZATE_REQUIRE_SSH_KEYGEN=1 so a missing ssh-keygen fails
/// instead of silently skipping the differential tests.
macro_rules! need_ssh_keygen {
    () => {
        if !have_ssh_keygen() {
            if std::env::var_os("PEZATE_REQUIRE_SSH_KEYGEN").is_some() {
                panic!("ssh-keygen is required (PEZATE_REQUIRE_SSH_KEYGEN is set)");
            }
            eprintln!("skipped: ssh-keygen not found");
            return;
        }
    };
}

#[test]
fn ed25519_matches_openssh() {
    need_ssh_keygen!();
    let d = tempdir("ed");
    let key = keygen(&d.0, "a", "ed25519");
    let other = keygen(&d.0, "b", "ed25519");
    let pub_a = fs::read_to_string(key.with_extension("pub")).unwrap();
    let pub_b = fs::read_to_string(other.with_extension("pub")).unwrap();
    let signers = vec![Signer::parse("a.pub", &pub_a).unwrap()];
    let msg = b"{\"schema\":\"pezate-approval/1\"}";

    // Valid: both accept.
    let sig = sign(&d.0, &key, NAMESPACE, "sha512", msg);
    assert!(openssh_accepts(&d.0, &pub_a, NAMESPACE, msg, &sig));
    let v = verify(&signers, msg, &sig).unwrap();
    assert_eq!(v.signer, "a.pub");
    assert!(v.fingerprint.starts_with("SHA256:"));

    // Changed message: both refuse.
    let changed = b"{\"schema\":\"pezate-approval/2\"}";
    assert!(!openssh_accepts(&d.0, &pub_a, NAMESPACE, changed, &sig));
    assert_eq!(verify(&signers, changed, &sig), Err(Error::Invalid));

    // Other namespace: both refuse.
    let sig_ns = sign(&d.0, &key, "file", "sha512", msg);
    assert!(!openssh_accepts(&d.0, &pub_a, NAMESPACE, msg, &sig_ns));
    assert_eq!(verify(&signers, msg, &sig_ns), Err(Error::WrongNamespace));

    // Key that is not a signer: both refuse.
    let sig_b = sign(&d.0, &other, NAMESPACE, "sha512", msg);
    assert!(!openssh_accepts(&d.0, &pub_a, NAMESPACE, msg, &sig_b));
    assert_eq!(verify(&signers, msg, &sig_b), Err(Error::UnknownSigner));
    // ...and accepted once it is configured.
    let both = vec![
        Signer::parse("a.pub", &pub_a).unwrap(),
        Signer::parse("b.pub", &pub_b).unwrap(),
    ];
    assert_eq!(verify(&both, msg, &sig_b).unwrap().signer, "b.pub");

    // SHA-256: OpenSSH accepts, pezate refuses on purpose.
    let sig_256 = sign(&d.0, &key, NAMESPACE, "sha256", msg);
    assert!(openssh_accepts(&d.0, &pub_a, NAMESPACE, msg, &sig_256));
    assert_eq!(verify(&signers, msg, &sig_256), Err(Error::WrongHash));

    // Corrupted signature: both refuse.
    let mut broken = sig.clone();
    let mid = broken.len() / 2;
    broken[mid] = if broken[mid] == b'A' { b'B' } else { b'A' };
    assert!(!openssh_accepts(&d.0, &pub_a, NAMESPACE, msg, &broken));
    assert!(verify(&signers, msg, &broken).is_err());
}

#[test]
fn other_key_types_are_refused() {
    need_ssh_keygen!();
    let d = tempdir("types");
    for kind in ["rsa", "ecdsa"] {
        let key = keygen(&d.0, kind, kind);
        let pubkey = fs::read_to_string(key.with_extension("pub")).unwrap();
        assert_eq!(
            Signer::parse(kind, &pubkey).unwrap_err(),
            Error::KeyTypeNotAllowed
        );
        // OpenSSH would accept this signature; pezate refuses the key type.
        let msg = b"m";
        let sig = sign(&d.0, &key, NAMESPACE, "sha512", msg);
        assert!(openssh_accepts(&d.0, &pubkey, NAMESPACE, msg, &sig));
        // Without RSA and ECDSA support the signature does not even decode.
        assert!(matches!(
            verify(&[], msg, &sig),
            Err(Error::KeyTypeNotAllowed | Error::BadSignature)
        ));
    }
}

#[test]
fn signer_file_rules() {
    need_ssh_keygen!();
    let d = tempdir("files");
    let key = keygen(&d.0, "a", "ed25519");
    let pubkey = fs::read_to_string(key.with_extension("pub")).unwrap();
    assert!(Signer::parse("a", &pubkey).is_ok());
    // Options before the key are refused.
    assert_eq!(
        Signer::parse("a", &format!("cert-authority {pubkey}")).unwrap_err(),
        Error::KeyTypeNotAllowed
    );
    // An allowed_signers line (principal first) is refused.
    assert_eq!(
        Signer::parse("a", &format!("root@example {pubkey}")).unwrap_err(),
        Error::KeyTypeNotAllowed
    );
    // Two keys in one file are refused.
    assert_eq!(
        Signer::parse("a", &format!("{pubkey}{pubkey}")).unwrap_err(),
        Error::BadSignerFile
    );
    assert_eq!(Signer::parse("a", "").unwrap_err(), Error::BadSignerFile);
    assert_eq!(
        Signer::parse("a", "ssh-ed25519 !!!notbase64").unwrap_err(),
        Error::BadSignerFile
    );
}

#[test]
fn garbage_signatures_are_refused() {
    assert_eq!(
        verify(&[], b"m", b"not a signature"),
        Err(Error::TrailingData)
    );
    assert_eq!(
        verify(&[], b"m", &vec![b'A'; MAX_SIGNATURE + 1]),
        Err(Error::SignatureTooLarge)
    );
    let armored = b"-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n";
    assert_eq!(verify(&[], b"m", armored), Err(Error::BadSignature));
}

/// Build a security-key (sk-ssh-ed25519) sshsig signature without hardware,
/// following PROTOCOL.u2f: the authenticator signs
/// SHA256(application) || flags || counter || SHA256(sshsig signed data).
fn synthetic_sk(msg: &[u8], flags: u8) -> (String, Vec<u8>) {
    use ed25519_dalek::{Signer as _, SigningKey};
    use sha2::{Digest, Sha256};
    use ssh_key::public::{Ed25519PublicKey, KeyData, SkEd25519};
    use ssh_key::{LineEnding, Signature};

    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let app = "ssh:";
    let key = KeyData::SkEd25519(SkEd25519::new(
        Ed25519PublicKey(sk.verifying_key().to_bytes()),
        app,
    ));
    let blob = SshSig::signed_data(NAMESPACE, HashAlg::Sha512, msg).unwrap();
    let counter = 1u32.to_be_bytes();
    let mut signed = Vec::new();
    signed.extend(Sha256::digest(app.as_bytes()));
    signed.push(flags);
    signed.extend(counter);
    signed.extend(Sha256::digest(&blob));
    let mut raw = sk.sign(&signed).to_bytes().to_vec();
    raw.push(flags);
    raw.extend(counter);
    let sig = SshSig::new(
        key.clone(),
        NAMESPACE,
        HashAlg::Sha512,
        Signature::new(Algorithm::SkEd25519, raw).unwrap(),
    )
    .unwrap();
    let pem = sig.to_pem(LineEnding::LF).unwrap().into_bytes();
    let pubkey = PublicKey::from(key).to_openssh().unwrap();
    (pubkey, pem)
}

#[test]
fn sk_user_presence_is_checked() {
    need_ssh_keygen!();
    let d = tempdir("sk");
    let msg = b"approve";
    for (flags, want_ok) in [
        (0x01u8, true),
        (0x00u8, false),
        (0x05u8, true),
        (0x04u8, false),
    ] {
        let (pubkey, sig) = synthetic_sk(msg, flags);
        let signers = vec![Signer::parse("sk", &pubkey).unwrap()];
        let ours = verify(&signers, msg, &sig);
        // OpenSSH 9.6 `ssh-keygen -Y verify` does not check the user-presence
        // flag, so it accepts all of these: that it accepts them shows the
        // synthetic signature is well formed. pezate is stricter on purpose.
        assert!(
            openssh_accepts(&d.0, &pubkey, NAMESPACE, msg, &sig),
            "openssh, flags {flags:#04x}"
        );
        if want_ok {
            assert!(ours.is_ok(), "pezate, flags {flags:#04x}: {ours:?}");
        } else {
            assert_eq!(ours, Err(Error::UserNotPresent), "flags {flags:#04x}");
        }
        // A changed message fails the signature itself, for both.
        assert_eq!(verify(&signers, b"other", &sig), Err(Error::Invalid));
        assert!(!openssh_accepts(&d.0, &pubkey, NAMESPACE, b"other", &sig));
    }
}

#[test]
fn duplicate_signers_and_trailing_data() {
    need_ssh_keygen!();
    let d = tempdir("dup");
    let key = keygen(&d.0, "a", "ed25519");
    let pubkey = fs::read_to_string(key.with_extension("pub")).unwrap();
    let msg = b"m";
    let sig = sign(&d.0, &key, NAMESPACE, "sha512", msg);
    let twice = vec![
        Signer::parse("a.pub", &pubkey).unwrap(),
        Signer::parse("copy.pub", &pubkey).unwrap(),
    ];
    assert_eq!(check_distinct(&twice), Err(Error::DuplicateSigner));
    assert_eq!(verify(&twice, msg, &sig), Err(Error::DuplicateSigner));

    let one = vec![Signer::parse("a.pub", &pubkey).unwrap()];
    let mut padded = b"hello\n".to_vec();
    padded.extend(&sig);
    assert_eq!(verify(&one, msg, &padded), Err(Error::TrailingData));
    let mut after = sig.clone();
    after.extend(b"extra\n");
    assert_eq!(verify(&one, msg, &after), Err(Error::TrailingData));

    let v1 = verify(&one, msg, &sig).unwrap();
    let renamed = vec![Signer::parse("other-name.pub", &pubkey).unwrap()];
    let v2 = verify(&renamed, msg, &sig).unwrap();
    assert!(!different_signers(&v1, &v2), "same key under another name");
}

mod records {
    use crate::record::*;
    use pezate_plan_model::{PackageAction, PackageStep, Procedure, Step, UnitAction, UnitStep};

    fn proc() -> Procedure {
        Procedure {
            schema: pezate_plan_model::SCHEMA.into(),
            plan_id: "pp-1".into(),
            host_id: "0".repeat(32),
            created_at: "2026-11-21T03:00:00Z".into(),
            expires_at: "2026-11-22T03:00:00Z".into(),
            inventory_hash: format!("sha256:{}", "a".repeat(64)),
            steps: vec![
                Step::Snapshot {},
                Step::Package(PackageStep {
                    action: PackageAction::Upgrade,
                    name: "openssl".into(),
                    from: "3.0.13-0ubuntu3.1".into(),
                    to: Some("3.0.13-0ubuntu3.2".into()),
                    cves: vec![],
                }),
                Step::Unit(UnitStep {
                    action: UnitAction::Restart,
                    name: "ssh.service".into(),
                }),
            ],
            explain: None,
            notices_incomplete: false,
            osv_upstream_old_hours: None,
            affected_not_planned: None,
            fixed_unverified: Vec::new(),
            to_replaced: Vec::new(),
        }
    }

    const ID: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn stage1_round_trip_and_binding() {
        let p = proc();
        let r = stage1(&p, ID, Some("sha256:x"), &[2], REVIEWED, SNAPPER).unwrap();
        let bytes = to_bytes(&r).unwrap();
        assert_eq!(parse_stage1(&bytes).unwrap(), r);
        check_stage1(&r, &p, Some("sha256:x"), &[2], REVIEWED, SNAPPER).unwrap();
        // Any change to the procedure, the transaction, the marks or the
        // auditor's outcome voids it.
        let mut q = p.clone();
        q.expires_at = "2026-11-22T04:00:00Z".into();
        assert!(check_stage1(&r, &q, Some("sha256:x"), &[2], REVIEWED, SNAPPER).is_err());
        assert!(check_stage1(&r, &p, Some("sha256:y"), &[2], REVIEWED, SNAPPER).is_err());
        assert!(check_stage1(&r, &p, None, &[2], REVIEWED, SNAPPER).is_err());
        assert!(check_stage1(&r, &p, Some("sha256:x"), &[], REVIEWED, SNAPPER).is_err());
        assert!(check_stage1(&r, &p, Some("sha256:x"), &[1, 2], REVIEWED, SNAPPER).is_err());
        assert!(check_stage1(&r, &p, Some("sha256:x"), &[2], NOT_REVIEWED_OFF, SNAPPER).is_err());
        // Not canonical, unknown field, wrong stage.
        let mut spaced = b" ".to_vec();
        spaced.extend(&bytes);
        assert!(parse_stage1(&spaced).is_err());
        let s = String::from_utf8(bytes.clone()).unwrap();
        assert!(parse_stage1(s.replacen("{", "{\"aa\":1,", 1).as_bytes()).is_err());
        let two = s.replacen("\"stage\":1", "\"stage\":2", 1);
        assert!(parse_stage1(two.as_bytes()).is_err());
        assert!(stage1(&p, "short", None, &[], REVIEWED, SNAPPER).is_err());
        assert!(stage1(&p, ID, None, &[9], REVIEWED, SNAPPER).is_err());
    }

    const REVIEWED: AuditSeen<'static> = AuditSeen {
        outcome: "reviewed",
        reason: None,
    };
    const NOT_REVIEWED_OFF: AuditSeen<'static> = AuditSeen {
        outcome: NOT_REVIEWED,
        reason: Some("ai_disabled"),
    };
    const SNAPPER: RestoreBackend = RestoreBackend::Snapper;

    fn cover() -> DiffCover {
        DiffCover {
            scope: DIFF_SCOPE_PARTIAL.to_string(),
            notice_sha256: format!("sha256:{}", "c".repeat(64)),
            packages: 2,
            conffiles: 3,
            snapshot_available: false,
        }
    }

    /// The snapshot flag is part of the signed terms: absent when false
    /// (older records parse the same), present and checked when true.
    #[test]
    fn the_snapshot_flag_is_signed_with_the_terms() {
        let p = proc();
        let b = RestoreBackend::DiffBackup;
        let plain = stage1_restore(&p, ID, None, &[2], REVIEWED, b, Some(&cover()), None).unwrap();
        let text = String::from_utf8(to_bytes(&plain).unwrap()).unwrap();
        assert!(!text.contains("snapshot_available"), "{text}");
        let flagged = DiffCover {
            snapshot_available: true,
            ..cover()
        };
        let r = stage1_restore(&p, ID, None, &[2], REVIEWED, b, Some(&flagged), None).unwrap();
        let bytes = to_bytes(&r).unwrap();
        assert!(String::from_utf8(bytes.clone())
            .unwrap()
            .contains(r#""snapshot_available":true"#));
        assert_eq!(parse_stage1(&bytes).unwrap(), r);
        assert!(
            check_stage1_restore(&r, &p, None, &[2], REVIEWED, b, Some(&cover()), None).is_err()
        );
    }

    /// A `diff-backup` record names the copy's terms, exactly for that
    /// backend; the terms are part of what is signed and checked.
    #[test]
    fn diff_backup_records_carry_the_copy_terms() {
        let p = proc();
        let b = RestoreBackend::DiffBackup;
        assert_eq!(b.as_str(), "diff-backup");
        // Without the terms, or the terms with another backend: not built.
        for (backend, terms) in [
            (b, None),
            (RestoreBackend::Snapper, Some(cover())),
            (RestoreBackend::None, Some(cover())),
        ] {
            assert_eq!(
                stage1_restore(&p, ID, None, &[2], REVIEWED, backend, terms.as_ref(), None)
                    .unwrap_err()
                    .code,
                "bad_restore_terms"
            );
        }
        for bad in [
            DiffCover {
                scope: "full".into(),
                ..cover()
            },
            DiffCover {
                notice_sha256: "c".repeat(64),
                ..cover()
            },
        ] {
            assert!(stage1_restore(&p, ID, None, &[2], REVIEWED, b, Some(&bad), None).is_err());
        }
        let r = stage1_restore(&p, ID, None, &[2], REVIEWED, b, Some(&cover()), None).unwrap();
        let bytes = to_bytes(&r).unwrap();
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert!(
            text.contains(r#""restore_backend":"diff-backup""#),
            "{text}"
        );
        assert!(text.contains(r#""scope":"partial""#), "{text}");
        assert_eq!(parse_stage1(&bytes).unwrap(), r);
        check_stage1_restore(&r, &p, None, &[2], REVIEWED, b, Some(&cover()), None).unwrap();
        // Other terms, or none, do not match.
        let more = DiffCover {
            conffiles: 4,
            ..cover()
        };
        assert!(check_stage1_restore(&r, &p, None, &[2], REVIEWED, b, Some(&more), None).is_err());
        assert!(check_stage1(&r, &p, None, &[2], REVIEWED, b).is_err());
        // A record of that backend without its terms, or terms with another
        // backend, does not parse.
        let mut bare = r.clone();
        bare.diff_backup = None;
        assert_eq!(
            parse_stage1(&to_bytes(&bare).unwrap()).unwrap_err().code,
            "bad_record"
        );
        let mut other = r.clone();
        other.restore_backend = RestoreBackend::Snapper;
        assert_eq!(
            parse_stage1(&to_bytes(&other).unwrap()).unwrap_err().code,
            "bad_record"
        );
        // Stage 2 carries the backend.
        let second = stage2(&r).unwrap();
        assert_eq!(second.restore_backend, b);
        check_stage2(&second, &r).unwrap();
    }

    /// Both records name the restore backend the executor
    /// gave; another backend is another record, in either direction; a
    /// record without it (the older shape) or with another value does not
    /// parse.
    #[test]
    fn the_restore_backend_is_bound_into_both_records() {
        let p = proc();
        for (b, name) in [
            (RestoreBackend::Snapper, "snapper"),
            (RestoreBackend::None, "none"),
        ] {
            assert_eq!(b.as_str(), name);
            let r = stage1(&p, ID, None, &[2], REVIEWED, b).unwrap();
            assert_eq!(r.restore_backend, b);
            let bytes = to_bytes(&r).unwrap();
            let text = String::from_utf8(bytes.clone()).unwrap();
            assert!(
                text.contains(&format!(r#""restore_backend":"{name}""#)),
                "{text}"
            );
            assert_eq!(parse_stage1(&bytes).unwrap(), r);
            check_stage1(&r, &p, None, &[2], REVIEWED, b).unwrap();
            let other = match b {
                RestoreBackend::Snapper => RestoreBackend::None,
                RestoreBackend::None | RestoreBackend::DiffBackup => RestoreBackend::Snapper,
            };
            assert_eq!(
                check_stage1(&r, &p, None, &[2], REVIEWED, other)
                    .unwrap_err()
                    .code,
                "record_mismatch"
            );
            // Stage 2 carries it, and one for another backend is refused.
            let second = stage2(&r).unwrap();
            assert_eq!(second.restore_backend, b);
            check_stage2(&second, &r).unwrap();
            let sbytes = to_bytes(&second).unwrap();
            assert_eq!(parse_stage2(&sbytes).unwrap(), second);
            let mut wrong = second.clone();
            wrong.restore_backend = other;
            assert!(check_stage2(&wrong, &r).is_err());
            let mut first_other = r.clone();
            first_other.restore_backend = other;
            assert!(check_stage2(&second, &first_other).is_err());
            // Without the field, or with another value: no record.
            let gone = text.replacen(&format!(r#","restore_backend":"{name}""#), "", 1);
            assert_ne!(gone, text);
            assert!(parse_stage1(gone.as_bytes()).is_err());
            let stext = String::from_utf8(sbytes).unwrap();
            let sgone = stext.replacen(&format!(r#","restore_backend":"{name}""#), "", 1);
            assert_ne!(sgone, stext);
            assert!(parse_stage2(sgone.as_bytes()).is_err());
            for bad in ["None", "NONE", "lvm", "", "out_of_host"] {
                let t = text.replacen(
                    &format!(r#""restore_backend":"{name}""#),
                    &format!(r#""restore_backend":"{bad}""#),
                    1,
                );
                assert!(parse_stage1(t.as_bytes()).is_err(), "{bad}");
            }
        }
    }

    #[test]
    fn the_auditor_outcome_is_signed_and_not_reviewed_needs_stage_two() {
        let p = proc();
        let r = stage1(&p, ID, None, &[], NOT_REVIEWED_OFF, SNAPPER).unwrap();
        assert!(r.second_stage.is_empty());
        assert!(r.needs_second_stage());
        let bytes = to_bytes(&r).unwrap();
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert!(text.contains(r#""audit_outcome":"not_reviewed""#), "{text}");
        assert!(text.contains(r#""audit_reason":"ai_disabled""#), "{text}");
        assert_eq!(parse_stage1(&bytes).unwrap(), r);
        check_stage1(&r, &p, None, &[], NOT_REVIEWED_OFF, SNAPPER).unwrap();
        // Another reason, or another outcome, is another record.
        let failed = AuditSeen {
            outcome: NOT_REVIEWED,
            reason: Some("ai_failed"),
        };
        assert!(check_stage1(&r, &p, None, &[], failed, SNAPPER).is_err());
        assert!(check_stage1(&r, &p, None, &[], REVIEWED, SNAPPER).is_err());
        // Reviewed without marks needs no stage 2.
        let ok = stage1(&p, ID, None, &[], REVIEWED, SNAPPER).unwrap();
        assert!(!ok.needs_second_stage());
        // A reason exactly with not_reviewed, and codes only.
        for bad in [
            AuditSeen {
                outcome: NOT_REVIEWED,
                reason: None,
            },
            AuditSeen {
                outcome: "reviewed",
                reason: Some("ai_failed"),
            },
            AuditSeen {
                outcome: "Reviewed",
                reason: None,
            },
            AuditSeen {
                outcome: "",
                reason: None,
            },
            // The word of an older version is refused, never read as the
            // new one; so is any other code.
            AuditSeen {
                outcome: "no_script_steps",
                reason: None,
            },
            AuditSeen {
                outcome: "approved",
                reason: None,
            },
            AuditSeen {
                outcome: NOT_REVIEWED,
                reason: Some("ai failed"),
            },
        ] {
            assert!(stage1(&p, ID, None, &[], bad, SNAPPER).is_err(), "{bad:?}");
        }
        // A record made before the rename (`no_script_steps`) does not
        // parse; the same record with the new word does.
        let plain = stage1(
            &p,
            ID,
            None,
            &[],
            AuditSeen {
                outcome: "no_level_b_steps",
                reason: None,
            },
            SNAPPER,
        )
        .unwrap();
        let new_text = String::from_utf8(to_bytes(&plain).unwrap()).unwrap();
        assert!(parse_stage1(new_text.as_bytes()).is_ok());
        let old_text = new_text.replacen("\"no_level_b_steps\"", "\"no_script_steps\"", 1);
        assert_ne!(old_text, new_text);
        assert!(parse_stage1(old_text.as_bytes()).is_err());
        assert!(!crate::record::AUDIT_OUTCOMES.contains(&"no_script_steps"));
        // A record without the outcome, or with a reason and no
        // not_reviewed, does not parse.
        let gone = text.replacen(r#","audit_outcome":"not_reviewed""#, "", 1);
        assert_ne!(gone, text);
        assert!(parse_stage1(gone.as_bytes()).is_err());
        let ok_bytes = String::from_utf8(to_bytes(&ok).unwrap()).unwrap();
        let mut with_reason = ok.clone();
        with_reason.audit_reason = Some("ai_failed".into());
        let bad = String::from_utf8(to_bytes(&with_reason).unwrap()).unwrap();
        assert_ne!(bad, ok_bytes);
        assert!(parse_stage1(bad.as_bytes()).is_err());
    }

    #[test]
    fn stage2_must_cover_every_marked_step() {
        let p = proc();
        let first = stage1(&p, ID, None, &[1, 2], REVIEWED, SNAPPER).unwrap();
        let second = stage2(&first).unwrap();
        check_stage2(&second, &first).unwrap();
        let bytes = to_bytes(&second).unwrap();
        assert_eq!(parse_stage2(&bytes).unwrap(), second);

        let mut missing = second.clone();
        missing.steps.pop();
        assert!(check_stage2(&missing, &first).is_err());

        let mut wrong_hash = second.clone();
        wrong_hash.steps[0].step_hash = format!("sha256:{}", "f".repeat(64));
        assert!(check_stage2(&wrong_hash, &first).is_err());

        // A stage 2 made for a different stage 1 does not carry over.
        let other_first = stage1(&p, ID, None, &[2], REVIEWED, SNAPPER).unwrap();
        assert!(check_stage2(&second, &other_first).is_err());
        let mut other_id = first.clone();
        other_id.approval_id = "f".repeat(32);
        assert!(check_stage2(&second, &other_id).is_err());
    }
}

mod rollback_records {
    use crate::record::{self, parse_stage1, parse_stage2, stage1, stage2};
    use crate::rollback::*;
    use crate::{Error, Signer, NAMESPACE, ROLLBACK_NAMESPACE};
    use pezate_plan_model::{Procedure, Step};
    use ssh_key::{private::Ed25519Keypair, HashAlg, LineEnding, PrivateKey};

    const ID: &str = "0123456789abcdef0123456789abcdef";
    const SNAPPER: record::RestoreBackend = record::RestoreBackend::Snapper;
    const HOST: &str = "00000000000000000000000000000000";
    const H: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn fields(not_after: &str) -> Fields<'_> {
        Fields {
            approval_id: ID,
            host_id: HOST,
            plan_id: "pp-1",
            plan_hash: H,
            snapshot: "42",
            state: "done",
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
        let r = build(&fields("2026-11-24T10:10:00Z")).unwrap();
        assert_eq!((r.schema.as_str(), r.kind.as_str()), (SCHEMA, KIND));
        assert_eq!(SCHEMA, "pezate-rollback/1");
        let bytes = to_bytes(&r).unwrap();
        assert_eq!(parse(&bytes).unwrap(), r);
        // Canonical only, no unknown field, every field in its shape.
        let mut spaced = b" ".to_vec();
        spaced.extend(&bytes);
        assert!(parse(&spaced).is_err());
        let s = String::from_utf8(bytes).unwrap();
        assert!(parse(s.replacen('{', "{\"aa\":1,", 1).as_bytes()).is_err());
        for (from, to) in [
            ("\"kind\":\"rollback\"", "\"kind\":\"rollback_cancel\""),
            ("\"state\":\"done\"", "\"state\":\"approved\""),
            ("\"snapshot\":\"42\"", "\"snapshot\":\"4 2\""),
            (
                "\"not_after\":\"2026-11-24T10:10:00Z\"",
                "\"not_after\":\"soon\"",
            ),
            ("pezate-rollback/1", "pezate-approval/1"),
        ] {
            let bad = s.replacen(from, to, 1);
            assert_ne!(bad, s, "{from}");
            assert!(parse(bad.as_bytes()).is_err(), "{to}");
        }
        for state in STATES {
            let mut f = fields("2026-11-24T10:10:00Z");
            f.state = state;
            assert!(build(&f).is_ok(), "{state}");
        }
        for bad in [
            "pending",
            "approved",
            "running",
            "rolling_back",
            "rolled_back",
            "awaiting_reboot",
        ] {
            let mut f = fields("2026-11-24T10:10:00Z");
            f.state = bad;
            assert!(build(&f).is_err(), "{bad}");
        }
        let mut f = fields("2026-11-24T10:10:00Z");
        f.approval_id = "short";
        assert_eq!(build(&f).unwrap_err().code, "bad_approval_id");
    }

    #[test]
    fn check_binds_every_field_and_expires() {
        let na = "2026-11-24T10:10:00Z";
        let r = build(&fields(na)).unwrap();
        check(&r, &fields(na), "2026-11-24T10:00:00Z").unwrap();
        check(&r, &fields(na), "2026-11-24T10:09:59Z").unwrap();
        // Expired at not_after and after it.
        for now in ["2026-11-24T10:10:00Z", "2026-11-25T00:00:00Z"] {
            assert_eq!(
                check(&r, &fields(na), now).unwrap_err().code,
                "rollback_record_expired"
            );
        }
        assert_eq!(
            check(&r, &fields(na), "not a time").unwrap_err().code,
            "clock_invalid"
        );
        // Another snapshot, state, hash or id: not this record.
        let mut f = fields(na);
        f.snapshot = "43";
        assert_eq!(
            check(&r, &f, "2026-11-24T10:00:00Z").unwrap_err().code,
            "record_mismatch"
        );
        let mut f = fields(na);
        f.state = "verifying";
        assert!(check(&r, &f, "2026-11-24T10:00:00Z").is_err());
        let mut f = fields(na);
        f.approval_id = "ffffffffffffffffffffffffffffffff";
        assert!(check(&r, &f, "2026-11-24T10:00:00Z").is_err());
    }

    fn procedure() -> Procedure {
        Procedure {
            schema: pezate_plan_model::SCHEMA.into(),
            plan_id: "pp-1".into(),
            host_id: HOST.into(),
            created_at: "2026-11-21T03:00:00Z".into(),
            expires_at: "2026-11-22T03:00:00Z".into(),
            inventory_hash: H.into(),
            steps: vec![Step::Snapshot {}],
            explain: None,
            notices_incomplete: false,
            osv_upstream_old_hours: None,
            affected_not_planned: None,
            fixed_unverified: Vec::new(),
            to_replaced: Vec::new(),
        }
    }

    #[test]
    fn stage_and_rollback_records_never_parse_as_each_other() {
        let audit = record::AuditSeen {
            outcome: "no_level_b_steps",
            reason: None,
        };
        let first = stage1(&procedure(), ID, None, &[], audit, SNAPPER).unwrap();
        let first_bytes = record::to_bytes(&first).unwrap();
        let second_bytes = record::to_bytes(&stage2(&first).unwrap()).unwrap();
        // A stage record is not a rollback record.
        assert!(parse(&first_bytes).is_err());
        assert!(parse(&second_bytes).is_err());
        // A rollback record is not a stage record.
        let rb = to_bytes(&build(&fields("2026-11-24T10:10:00Z")).unwrap()).unwrap();
        assert!(parse_stage1(&rb).is_err());
        assert!(parse_stage2(&rb).is_err());
    }

    #[test]
    fn only_the_rollback_namespace_verifies() {
        let k = key(3);
        let signers = vec![signer(&k)];
        let bytes = to_bytes(&build(&fields("2026-11-24T10:10:00Z")).unwrap()).unwrap();
        let good = sign(&k, ROLLBACK_NAMESPACE, &bytes);
        let v = verify(&signers, &bytes, &good).unwrap();
        assert!(v.fingerprint.starts_with("SHA256:"));
        // An approval signature over the same bytes is refused here, and a
        // rollback signature is refused as an approval.
        let approval = sign(&k, NAMESPACE, &bytes);
        assert_eq!(
            verify(&signers, &bytes, &approval),
            Err(Error::WrongNamespace)
        );
        assert_eq!(
            crate::verify(&signers, &bytes, &good),
            Err(Error::WrongNamespace)
        );
        let other = sign(&k, "file", &bytes);
        assert_eq!(verify(&signers, &bytes, &other), Err(Error::WrongNamespace));
        // Another key, another message.
        let stranger = sign(&key(4), ROLLBACK_NAMESPACE, &bytes);
        assert_eq!(
            verify(&signers, &bytes, &stranger),
            Err(Error::UnknownSigner)
        );
        assert_eq!(verify(&signers, b"other", &good), Err(Error::Invalid));
    }
}

/// An approval without a signature is refused: empty bytes, whitespace
/// only, and an armoured block with nothing inside, for the stage-1,
/// stage-2 and rollback records, with a real signer configured (so the
/// refusal is not merely "no signers").
mod empty_signatures {
    use crate::record::{stage1, stage2, to_bytes, AuditSeen, RestoreBackend};
    use crate::rollback::{self, Fields};
    use crate::{verify, Error, Signer, NAMESPACE, ROLLBACK_NAMESPACE};
    use pezate_plan_model::{PackageAction, PackageStep, Procedure, Step, UnitAction, UnitStep};
    use ssh_key::{private::Ed25519Keypair, HashAlg, LineEnding, PrivateKey};

    const ID: &str = "0123456789abcdef0123456789abcdef";
    const REVIEWED: AuditSeen<'static> = AuditSeen {
        outcome: "reviewed",
        reason: None,
    };
    const SNAPPER: RestoreBackend = RestoreBackend::Snapper;

    fn key() -> PrivateKey {
        PrivateKey::from(Ed25519Keypair::from_seed(&[7; 32]))
    }

    fn signer(k: &PrivateKey) -> Signer {
        Signer::parse("a.pub", &k.public_key().to_openssh().unwrap()).unwrap()
    }

    fn sign(k: &PrivateKey, ns: &str, msg: &[u8]) -> Vec<u8> {
        k.sign(ns, HashAlg::Sha512, msg)
            .unwrap()
            .to_pem(LineEnding::LF)
            .unwrap()
            .into_bytes()
    }

    fn proc() -> Procedure {
        Procedure {
            schema: pezate_plan_model::SCHEMA.into(),
            plan_id: "pp-1".into(),
            host_id: "0".repeat(32),
            created_at: "2026-11-21T03:00:00Z".into(),
            expires_at: "2026-11-22T03:00:00Z".into(),
            inventory_hash: format!("sha256:{}", "a".repeat(64)),
            steps: vec![
                Step::Snapshot {},
                Step::Package(PackageStep {
                    action: PackageAction::Upgrade,
                    name: "openssl".into(),
                    from: "3.0.13-0ubuntu3.1".into(),
                    to: Some("3.0.13-0ubuntu3.2".into()),
                    cves: vec![],
                }),
                Step::Unit(UnitStep {
                    action: UnitAction::Restart,
                    name: "ssh.service".into(),
                }),
            ],
            explain: None,
            notices_incomplete: false,
            osv_upstream_old_hours: None,
            affected_not_planned: None,
            fixed_unverified: Vec::new(),
            to_replaced: Vec::new(),
        }
    }

    /// Empty and whitespace-only signatures: no armour at all.
    const NO_ARMOUR: &[&[u8]] = &[
        b"",
        b"\n",
        b"\r\n",
        b" ",
        b"\t",
        b" \n",
        b"\n\n",
        b"   \t \r\n ",
    ];

    /// Armour with nothing (or only whitespace) between the lines. Distinct
    /// from the `AAAA` case: there is no base64 body at all.
    const EMPTY_BODY: &[&[u8]] = &[
        b"-----BEGIN SSH SIGNATURE-----\n-----END SSH SIGNATURE-----\n",
        b"-----BEGIN SSH SIGNATURE-----\n-----END SSH SIGNATURE-----",
        b"-----BEGIN SSH SIGNATURE-----\n\n-----END SSH SIGNATURE-----\n",
        b"-----BEGIN SSH SIGNATURE-----\n \n-----END SSH SIGNATURE-----\n",
    ];

    /// Every unsigned form is refused by `check`, with the stable code
    /// expected for its kind; and a real signature over the same message
    /// does verify, so the refusal is about the signature alone.
    fn refuses_unsigned(check: &dyn Fn(&[u8]) -> Result<crate::Verified, Error>, good: &[u8]) {
        for sig in NO_ARMOUR {
            assert_eq!(check(sig), Err(Error::TrailingData), "{sig:?}");
        }
        for sig in EMPTY_BODY {
            assert_eq!(check(sig), Err(Error::BadSignature), "{sig:?}");
        }
        assert_eq!(check(good).unwrap().signer, "a.pub");
    }

    #[test]
    fn the_codes_are_stable() {
        assert_eq!(Error::TrailingData.code(), "trailing_data");
        assert_eq!(Error::BadSignature.code(), "bad_signature");
    }

    #[test]
    fn an_unsigned_stage1_record_is_refused() {
        let k = key();
        let signers = [signer(&k)];
        let p = proc();
        let rec = to_bytes(&stage1(&p, ID, None, &[2], REVIEWED, SNAPPER).unwrap()).unwrap();
        let good = sign(&k, NAMESPACE, &rec);
        refuses_unsigned(&|s| verify(&signers, &rec, s), &good);
        // With no signer configured, still refused, never accepted.
        for sig in NO_ARMOUR.iter().chain(EMPTY_BODY) {
            assert!(verify(&[], &rec, sig).is_err(), "{sig:?}");
        }
    }

    #[test]
    fn an_unsigned_stage2_record_is_refused() {
        let k = key();
        let signers = [signer(&k)];
        let p = proc();
        let first = stage1(&p, ID, None, &[2], REVIEWED, SNAPPER).unwrap();
        let rec = to_bytes(&stage2(&first).unwrap()).unwrap();
        let good = sign(&k, NAMESPACE, &rec);
        refuses_unsigned(&|s| verify(&signers, &rec, s), &good);
    }

    #[test]
    fn an_unsigned_rollback_record_is_refused() {
        let k = key();
        let signers = [signer(&k)];
        let h = format!("sha256:{}", "a".repeat(64));
        let host = "0".repeat(32);
        let rec = rollback::build(&Fields {
            approval_id: ID,
            host_id: &host,
            plan_id: "pp-1",
            plan_hash: &h,
            snapshot: "42",
            state: "done",
            not_after: "2026-11-22T03:00:00Z",
        })
        .unwrap();
        let bytes = rollback::to_bytes(&rec).unwrap();
        let good = sign(&k, ROLLBACK_NAMESPACE, &bytes);
        refuses_unsigned(&|s| rollback::verify(&signers, &bytes, s), &good);
    }
}

/// The trial binding (`trial_sha256`, `trial_step_hash`), the schema
/// version, and the records of the older schema.
mod trial_binding {
    use crate::record::*;
    use crate::{verify, Signer, NAMESPACE};
    use pezate_plan_model::trial::{self as tr, Trial, TrialDir, TrialEntry, TrialKind, TrialStep};
    use pezate_plan_model::{
        PackageAction, PackageStep, Procedure, ScriptStep, Step, LEVEL_B_CANON_VERSION,
    };
    use ssh_key::{private::Ed25519Keypair, HashAlg, LineEnding, PrivateKey};

    const ID: &str = "0123456789abcdef0123456789abcdef";
    const REVIEWED: AuditSeen<'static> = AuditSeen {
        outcome: "reviewed",
        reason: None,
    };
    const SNAPPER: RestoreBackend = RestoreBackend::Snapper;

    fn h(c: char) -> String {
        format!("sha256:{}", c.to_string().repeat(64))
    }

    fn package() -> Step {
        Step::Package(PackageStep {
            action: PackageAction::Upgrade,
            name: "openssl".into(),
            from: "3.0.13-0ubuntu3.1".into(),
            to: Some("3.0.13-0ubuntu3.2".into()),
            cves: vec![],
        })
    }

    fn script() -> Step {
        Step::LevelB(ScriptStep {
            canon_version: LEVEL_B_CANON_VERSION.into(),
            canon_sha256: h('1'),
            canon_bytes: 10,
            human_sha256: h('2'),
            human_bytes: 12,
            data: vec![],
        })
    }

    fn proc_with(steps: Vec<Step>) -> Procedure {
        Procedure {
            schema: pezate_plan_model::SCHEMA.into(),
            plan_id: "pp-1".into(),
            host_id: "0".repeat(32),
            created_at: "2026-11-21T03:00:00Z".into(),
            expires_at: "2026-11-22T03:00:00Z".into(),
            inventory_hash: h('a'),
            steps,
            explain: None,
            notices_incomplete: false,
            osv_upstream_old_hours: None,
            affected_not_planned: None,
            fixed_unverified: Vec::new(),
            to_replaced: Vec::new(),
        }
    }

    /// No script step.
    fn plain() -> Procedure {
        proc_with(vec![Step::Snapshot {}, package()])
    }

    /// A package step (1) and a script step (2).
    fn scripted() -> Procedure {
        proc_with(vec![Step::Snapshot {}, package(), script()])
    }

    fn trial_for(p: &Procedure, mode: u32) -> Trial {
        let path = "/etc/example/a.conf";
        Trial {
            schema: tr::TRIAL_SCHEMA.into(),
            plan_id: p.plan_id.clone(),
            plan_hash: pezate_plan_model::hash(p).unwrap(),
            steps: vec![TrialStep {
                index: 2,
                written: vec![TrialEntry {
                    path: path.into(),
                    kind: TrialKind::File,
                    sha256: Some(h('c')),
                    target: None,
                    mode,
                    uid: 0,
                    gid: 0,
                    nlink: 1,
                    acl: false,
                    xattr: false,
                    varies: false,
                }],
                before: vec![TrialEntry {
                    path: path.into(),
                    kind: TrialKind::Absent,
                    sha256: None,
                    target: None,
                    mode: 0,
                    uid: 0,
                    gid: 0,
                    nlink: 0,
                    acl: false,
                    xattr: false,
                    varies: false,
                }],
                rw_dirs: vec![TrialDir {
                    path: "/etc/example".into(),
                    before: vec![],
                    after: vec!["a.conf".into()],
                }],
                opened: vec!["/etc/example".into()],
                bash_sha256: h('b'),
                bash_version: "5.2.15(1)-release".into(),
            }],
        }
    }

    fn raw(t: &Trial) -> Vec<u8> {
        tr::to_bytes(t).unwrap()
    }

    fn key() -> PrivateKey {
        PrivateKey::from(Ed25519Keypair::from_seed(&[9; 32]))
    }

    #[test]
    fn new_records_have_the_new_schema_and_no_trial_fields_without_scripts() {
        let p = plain();
        let r = stage1(&p, ID, Some("sha256:x"), &[1], REVIEWED, SNAPPER).unwrap();
        assert_eq!(r.schema, "pezate-approval/2");
        assert_eq!(SCHEMA, "pezate-approval/2");
        assert_eq!(SCHEMA_V1, "pezate-approval/1");
        // The sshsig namespace did not change.
        assert_eq!(NAMESPACE, "pezate-approval/1");
        let text = String::from_utf8(to_bytes(&r).unwrap()).unwrap();
        assert!(text.contains(r#""schema":"pezate-approval/2""#), "{text}");
        assert!(!text.contains("trial"), "{text}");
        let second = stage2(&r).unwrap();
        assert_eq!(second.schema, SCHEMA);
        let stext = String::from_utf8(to_bytes(&second).unwrap()).unwrap();
        assert!(!stext.contains("trial"), "{stext}");
        // No trial record for a procedure without script steps.
        let other = trial_for(&scripted(), 0o644);
        assert_eq!(
            stage1_with_trial(&p, ID, None, &[1], REVIEWED, SNAPPER, Some(&raw(&other)))
                .unwrap_err()
                .code,
            "trial_missing"
        );
        // An unknown schema does not parse.
        let three = text.replacen("pezate-approval/2", "pezate-approval/3", 1);
        assert!(parse_stage1(three.as_bytes()).is_err());
    }

    /// A record of the older schema, signed before this change, still
    /// parses into the same bytes, verifies, and checks, for a procedure
    /// without script steps; its stage 2 keeps the old schema.
    #[test]
    fn old_records_still_verify_without_scripts() {
        let p = plain();
        let mut old = stage1(&p, ID, None, &[1], REVIEWED, SNAPPER).unwrap();
        old.schema = SCHEMA_V1.into();
        let bytes = to_bytes(&old).unwrap();
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert!(text.starts_with("{\"approval_id\":"), "{text}");
        assert!(text.contains(r#""schema":"pezate-approval/1""#), "{text}");
        assert!(!text.contains("trial"), "{text}");
        let k = key();
        let signer = Signer::parse("a.pub", &k.public_key().to_openssh().unwrap()).unwrap();
        let sig = k
            .sign(NAMESPACE, HashAlg::Sha512, &bytes)
            .unwrap()
            .to_pem(LineEnding::LF)
            .unwrap()
            .into_bytes();
        let parsed = parse_stage1(&bytes).unwrap();
        assert_eq!(to_bytes(&parsed).unwrap(), bytes);
        verify(
            std::slice::from_ref(&signer),
            &to_bytes(&parsed).unwrap(),
            &sig,
        )
        .unwrap();
        check_stage1(&parsed, &p, None, &[1], REVIEWED, SNAPPER).unwrap();
        let second = stage2(&parsed).unwrap();
        assert_eq!(second.schema, SCHEMA_V1);
        let sbytes = to_bytes(&second).unwrap();
        assert_eq!(parse_stage2(&sbytes).unwrap(), second);
        check_stage2(&second, &parsed).unwrap();
        // A stage 2 of the new schema for an old stage 1 is another record.
        let mut newer = second.clone();
        newer.schema = SCHEMA.into();
        assert!(check_stage2(&newer, &parsed).is_err());
        // The old schema never carries trial fields.
        let mut with = old.clone();
        with.trial_sha256 = Some(h('d'));
        assert_eq!(
            parse_stage1(&to_bytes(&with).unwrap()).unwrap_err().code,
            "bad_record"
        );
        let mut with = old.clone();
        with.second_stage[0].trial_step_hash = Some(h('d'));
        assert!(parse_stage1(&to_bytes(&with).unwrap()).is_err());
        let mut s = second.clone();
        s.steps[0].trial_step_hash = Some(h('d'));
        assert!(parse_stage2(&to_bytes(&s).unwrap()).is_err());
        // Checked against a trial record, an old record is refused.
        assert_eq!(
            check_stage1_with_trial(&parsed, &p, None, &[1], REVIEWED, SNAPPER, Some(b"{}"))
                .unwrap_err()
                .code,
            "trial_missing"
        );
    }

    /// A record of a procedure with a script step that binds no trial
    /// record is refused with `trial_missing`, whatever its schema: it is
    /// never built, and never passes a check, of stage 1 or stage 2.
    #[test]
    fn records_with_scripts_and_no_trial_are_refused() {
        let p = scripted();
        let bytes = raw(&trial_for(&p, 0o644));
        // Never built without a trial record.
        assert_eq!(
            stage1(&p, ID, None, &[1, 2], REVIEWED, SNAPPER)
                .unwrap_err()
                .code,
            "trial_missing"
        );
        assert_eq!(
            stage1_with_trial(&p, ID, None, &[1, 2], REVIEWED, SNAPPER, None)
                .unwrap_err()
                .code,
            "trial_missing"
        );
        // The same record with its trial fields taken out, in either
        // schema (as an executor or an older version might hand it).
        let bound =
            stage1_with_trial(&p, ID, None, &[1, 2], REVIEWED, SNAPPER, Some(&bytes)).unwrap();
        let mut bare = bound.clone();
        bare.trial_sha256 = None;
        for s in &mut bare.second_stage {
            s.trial_step_hash = None;
        }
        for schema in [SCHEMA, SCHEMA_V1] {
            let mut r = bare.clone();
            r.schema = schema.into();
            let parsed = parse_stage1(&to_bytes(&r).unwrap()).unwrap();
            assert!(parsed.trial_sha256.is_none());
            assert_eq!(
                check_trial_bound(&parsed, &p).unwrap_err().code,
                "trial_missing"
            );
            assert_eq!(
                check_stage1(&parsed, &p, None, &[1, 2], REVIEWED, SNAPPER)
                    .unwrap_err()
                    .code,
                "trial_missing",
                "{schema}"
            );
            assert_eq!(
                check_stage1_with_trial(
                    &parsed,
                    &p,
                    None,
                    &[1, 2],
                    REVIEWED,
                    SNAPPER,
                    Some(&bytes)
                )
                .unwrap_err()
                .code,
                "trial_missing",
                "{schema}"
            );
            let second = stage2(&parsed).unwrap();
            assert_eq!(
                check_stage2_for(&second, &parsed, &p).unwrap_err().code,
                "trial_missing",
                "{schema}"
            );
        }
        // Without script steps, nothing is needed.
        let plain = plain();
        let r = stage1(&plain, ID, None, &[1], REVIEWED, SNAPPER).unwrap();
        check_trial_bound(&r, &plain).unwrap();
        check_stage2_for(&stage2(&r).unwrap(), &r, &plain).unwrap();
    }

    #[test]
    fn a_trial_record_is_bound_into_both_stages() {
        let p = scripted();
        let t = trial_for(&p, 0o644);
        let bytes = raw(&t);
        let r = stage1_with_trial(&p, ID, None, &[1, 2], REVIEWED, SNAPPER, Some(&bytes)).unwrap();
        assert_eq!(r.schema, SCHEMA);
        assert_eq!(
            r.trial_sha256.as_deref(),
            Some(pezate_plan_model::hash_bytes(&bytes).as_str())
        );
        // The package step names no trial item; the script step names its
        // item's hash, by the one shared function.
        assert_eq!(r.second_stage[0].index, 1);
        assert!(r.second_stage[0].trial_step_hash.is_none());
        assert_eq!(r.second_stage[1].index, 2);
        assert_eq!(
            r.second_stage[1].trial_step_hash.as_deref(),
            Some(tr::trial_step_hash(&t.steps[0]).unwrap().as_str())
        );
        let rbytes = to_bytes(&r).unwrap();
        assert_eq!(parse_stage1(&rbytes).unwrap(), r);
        check_stage1_with_trial(&r, &p, None, &[1, 2], REVIEWED, SNAPPER, Some(&bytes)).unwrap();
        // Without the trial record, with another one, or with the same
        // content in other bytes: not this record.
        assert_eq!(
            check_stage1(&r, &p, None, &[1, 2], REVIEWED, SNAPPER)
                .unwrap_err()
                .code,
            "trial_missing"
        );
        let other = raw(&trial_for(&p, 0o600));
        assert!(
            check_stage1_with_trial(&r, &p, None, &[1, 2], REVIEWED, SNAPPER, Some(&other))
                .is_err()
        );
        let mut spaced = bytes.clone();
        spaced.push(b' ');
        assert_eq!(
            check_stage1_with_trial(&r, &p, None, &[1, 2], REVIEWED, SNAPPER, Some(&spaced))
                .unwrap_err()
                .code,
            "trial_missing"
        );
        // Stage 2 carries the step's trial hash; another hash is refused.
        let second = stage2(&r).unwrap();
        assert_eq!(second.steps, r.second_stage);
        let sbytes = to_bytes(&second).unwrap();
        assert!(String::from_utf8(sbytes.clone())
            .unwrap()
            .contains("\"trial_step_hash\""));
        assert_eq!(parse_stage2(&sbytes).unwrap(), second);
        check_stage2(&second, &r).unwrap();
        let mut wrong = second.clone();
        wrong.steps[1].trial_step_hash = Some(h('f'));
        assert!(check_stage2(&wrong, &r).is_err());
        let mut gone = second.clone();
        gone.steps[1].trial_step_hash = None;
        assert!(check_stage2(&gone, &r).is_err());
    }

    #[test]
    fn a_trial_record_must_fit_the_procedure_and_the_marks() {
        let p = scripted();
        let bytes = raw(&trial_for(&p, 0o644));
        // The script step is not marked.
        assert_eq!(
            stage1_with_trial(&p, ID, None, &[1], REVIEWED, SNAPPER, Some(&bytes))
                .unwrap_err()
                .code,
            "trial_step_not_marked"
        );
        // Another procedure's trial, or bytes that are no trial record.
        let mut q = p.clone();
        q.expires_at = "2026-11-22T04:00:00Z".into();
        for bad in [raw(&trial_for(&q, 0o644)), b"{}".to_vec(), Vec::new()] {
            assert_eq!(
                stage1_with_trial(&p, ID, None, &[1, 2], REVIEWED, SNAPPER, Some(&bad))
                    .unwrap_err()
                    .code,
                "trial_missing"
            );
        }
        // Parsing: step hashes only with a trial_sha256, and only hashes.
        let r = stage1_with_trial(&p, ID, None, &[1, 2], REVIEWED, SNAPPER, Some(&bytes)).unwrap();
        let mut no_sha = r.clone();
        no_sha.trial_sha256 = None;
        assert_eq!(
            parse_stage1(&to_bytes(&no_sha).unwrap()).unwrap_err().code,
            "bad_record"
        );
        let mut bad_sha = r.clone();
        bad_sha.trial_sha256 = Some("sha256:x".into());
        assert!(parse_stage1(&to_bytes(&bad_sha).unwrap()).is_err());
        let mut bad_step = r.clone();
        bad_step.second_stage[1].trial_step_hash = Some("x".into());
        assert!(parse_stage1(&to_bytes(&bad_step).unwrap()).is_err());
        let mut s = stage2(&r).unwrap();
        s.steps[1].trial_step_hash = Some("x".into());
        assert!(parse_stage2(&to_bytes(&s).unwrap()).is_err());
    }
}

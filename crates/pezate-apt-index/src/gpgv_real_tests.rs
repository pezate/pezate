// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! [`Gpgv::verify`] with the real `/usr/bin/gpgv` on files with several
//! signatures, made with throwaway keys that gpg(1) creates in a
//! temporary directory, removed (and its agent stopped) when the test
//! ends, whatever the result. Skipped when `gpgv` or `gpg` is not there.
//! No key or file of any archive is used.

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use crate::clearsign;
use crate::gpgv::{Gpgv, IgnoredKind, SystemRunner, Verification, GPGV};
use crate::Code;

/// The time the keys are made and the files signed (2020-01-01).
const MADE: &str = "1577836800";
/// One hour later.
const SIGNED: &str = "1577840400";

/// A temporary directory with its own GnuPG home.
struct Tmp {
    root: PathBuf,
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = Command::new("gpgconf")
            .arg("--homedir")
            .arg(self.gnupg())
            .args(["--kill", "all"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Tmp {
    fn new() -> Tmp {
        static N: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "pezate-gpgv-real-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let t = Tmp { root };
        for d in [t.root.clone(), t.gnupg(), t.home()] {
            std::fs::create_dir(&d).unwrap();
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        t
    }
    fn gnupg(&self) -> PathBuf {
        self.root.join("g")
    }
    fn home(&self) -> PathBuf {
        self.root.join("home")
    }
    fn gpg(&self, at: Option<&str>, args: &[&str]) -> Vec<u8> {
        let mut c = Command::new("gpg");
        c.env_clear()
            .env("GNUPGHOME", self.gnupg())
            .args(["--batch", "--quiet", "--no-tty"])
            .args(["--pinentry-mode", "loopback", "--passphrase", ""]);
        if let Some(t) = at {
            c.args(["--faked-system-time", t]);
        }
        let out = c.args(args).stdin(Stdio::null()).output().unwrap();
        assert!(out.status.success(), "gpg {args:?}: {out:?}");
        out.stdout
    }
    fn key(&self, name: &str, expire: &str) -> String {
        let uid = format!("{name} <{name}@example.invalid>");
        self.gpg(
            Some(MADE),
            &["--quick-gen-key", &uid, "ed25519", "sign", expire],
        );
        let list = self.gpg(None, &["--with-colons", "--list-keys", &uid]);
        let list = String::from_utf8(list).unwrap();
        let fpr = list
            .lines()
            .find_map(|l| l.strip_prefix("fpr:"))
            .and_then(|l| l.split(':').find(|f| !f.is_empty()))
            .unwrap();
        fpr.to_string()
    }
    /// Clearsign `text` with every key of `keys`, at `at`, with `extra`
    /// options.
    fn sign(&self, text: &str, keys: &[&str], extra: &[&str]) -> Vec<u8> {
        let input = self.root.join("in.txt");
        let output = self.root.join("out.asc");
        let _ = std::fs::remove_file(&output);
        std::fs::write(&input, text).unwrap();
        let mut args = vec!["--digest-algo", "SHA512"];
        for k in keys {
            args.extend(["--local-user", k]);
        }
        args.extend(extra);
        let (i, o) = (
            input.to_str().unwrap().to_string(),
            output.to_str().unwrap().to_string(),
        );
        args.extend(["--output", &o, "--clearsign", &i]);
        self.gpg(Some(SIGNED), &args);
        std::fs::read(&output).unwrap()
    }
    /// A keyring file holding `keys`.
    fn keyring(&self, name: &str, keys: &[&str]) -> PathBuf {
        let mut args = vec!["--export"];
        args.extend(keys);
        let bytes = self.gpg(None, &args);
        assert!(!bytes.is_empty());
        let path = self.root.join(name);
        std::fs::write(&path, bytes).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        path
    }
    /// Revoke `fpr` with the revocation certificate gpg made with it.
    fn revoke(&self, fpr: &str) {
        let rev = self
            .gnupg()
            .join("openpgp-revocs.d")
            .join(format!("{fpr}.rev"));
        let text = std::fs::read_to_string(&rev).unwrap();
        let cert = self.root.join("revoke.asc");
        std::fs::write(&cert, text.replacen(":-----BEGIN", "-----BEGIN", 1)).unwrap();
        self.gpg(None, &["--import", cert.to_str().unwrap()]);
    }
    fn verify(&self, keyring: &Path, file: &[u8]) -> Result<Verification, crate::Refusal> {
        let uid = std::fs::metadata(&self.root).unwrap().uid();
        Gpgv::with_paths(
            SystemRunner,
            Path::new(GPGV),
            keyring,
            &self.home(),
            uid,
            uid,
            Duration::from_secs(20),
        )
        .verify(file)
    }
}

fn tools_present() -> bool {
    let runs = |p: &str| {
        Command::new(p)
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    };
    Path::new(GPGV).is_file() && runs(GPGV) && runs("gpg") && runs("gpgconf")
}

fn verified(r: Result<Verification, crate::Refusal>) -> crate::gpgv::Verified {
    match r {
        Ok(Verification::Verified(v)) => v,
        other => panic!("not verified: {other:?}"),
    }
}

#[test]
fn the_real_gpgv_on_several_signatures() {
    if !tools_present() {
        eprintln!("skipped: gpgv or gpg is not installed");
        return;
    }
    let t = Tmp::new();
    let a = t.key("archive-a", "never");
    let b = t.key("archive-b", "never");
    let c = t.key("not-in-keyring", "never");
    let e = t.key("expired", "1d");
    let r = t.key("revoked", "never");
    let text = "Origin: Made-up\nLabel: spaces at the end   \n-dash line\n\
                Valid-Until: Thu, 03 Dec 2026 12:00:00 UTC\n";

    let one = t.sign(text, &[&a], &[]);
    let two = t.sign(text, &[&a, &b], &[]);
    let three = t.sign(text, &[&a, &b, &c], &[]);
    let only_c = t.sign(text, &[&c], &[]);
    let with_e = t.sign(text, &[&a, &e], &[]);
    let with_r = t.sign(text, &[&r, &a], &[]);
    let expired_sig = t.sign(text, &[&a], &["--default-sig-expire", "1d"]);
    t.revoke(&r);
    let ring = t.keyring("ring.gpg", &[&a, &b, &e, &r]);

    // One signature, as before.
    let v = verified(t.verify(&ring, &one));
    assert_eq!(v.primary_fingerprints(), std::slice::from_ref(&a));
    assert!(v.ignored.is_empty());
    assert_eq!(v.body, clearsign::signed_text(&one).unwrap());
    assert!(v.body.ends_with(
        b"Label: spaces at the end\n-dash line\nValid-Until: Thu, 03 Dec 2026 12:00:00 UTC\n"
    ));

    // Two, in order.
    let v = verified(t.verify(&ring, &two));
    assert_eq!(v.primary_fingerprints(), [a.clone(), b.clone()]);

    // A key not in the keyring: exit status 2, not counted.
    let v = verified(t.verify(&ring, &three));
    assert_eq!(v.primary_fingerprints(), [a.clone(), b.clone()]);
    assert_eq!(v.ignored.len(), 1);
    assert_eq!(v.ignored[0].kind, IgnoredKind::UnknownKey);
    assert_eq!(v.ignored[0].fingerprint.as_deref(), Some(c.as_str()));

    // No key of the keyring.
    assert_eq!(
        t.verify(&ring, &only_c).unwrap(),
        Verification::Rejected("no_pubkey")
    );

    // A changed text: the first signature is bad.
    let s = String::from_utf8(three.clone()).unwrap();
    let changed = s.replacen("Origin: Made-up", "Origin: Made-uq", 1);
    assert_eq!(
        t.verify(&ring, changed.as_bytes()).unwrap(),
        Verification::Rejected("bad_sig")
    );

    // An expired key: not counted.
    let v = verified(t.verify(&ring, &with_e));
    assert_eq!(v.primary_fingerprints(), std::slice::from_ref(&a));
    assert_eq!(v.ignored.len(), 1);
    assert_eq!(v.ignored[0].kind, IgnoredKind::ExpiredKey);
    assert_eq!(v.ignored[0].fingerprint.as_deref(), Some(e.as_str()));

    // A revoked key: refused.
    let err = t.verify(&ring, &with_r).unwrap_err();
    assert_eq!(
        (err.code, err.detail.as_str()),
        (Code::InreleaseMalformed, "status_key_revoked")
    );

    // An expired signature.
    assert_eq!(
        t.verify(&ring, &expired_sig).unwrap(),
        Verification::Rejected("exp_sig")
    );
}

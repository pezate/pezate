// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The default approval key, in a temporary directory with its own
//! passwd file, home directory and `signers.d`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use ssh_key::{private::Ed25519Keypair, PrivateKey};

use super::*;

static N: AtomicUsize = AtomicUsize::new(0);

/// Stands for the private key's bytes; must never be printed.
const SECRET: &str = "SECRET-PRIVATE-KEY-BYTES-0123456789";

fn public(seed: u8, comment: &str) -> String {
    let mut k = PrivateKey::from(Ed25519Keypair::from_seed(&[seed; 32]));
    k.set_comment(comment);
    format!("{}\n", k.public_key().to_openssh().unwrap())
}

/// A temporary tree: `passwd`, `home/` and `signers.d/`, removed on drop.
struct Tree {
    root: PathBuf,
    uid: u32,
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

impl Tree {
    /// A home with a good key pair, listed in `signers.d`.
    fn new(tag: &str) -> Tree {
        let root = std::env::temp_dir().join(format!(
            "pezate-cli-default-key-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("home/.config/pezate")).unwrap();
        fs::create_dir_all(root.join("signers.d")).unwrap();
        fs::set_permissions(root.join("signers.d"), fs::Permissions::from_mode(0o755)).unwrap();
        for d in ["home", "home/.config", "home/.config/pezate"] {
            fs::set_permissions(root.join(d), fs::Permissions::from_mode(0o755)).unwrap();
        }
        let uid = fs::metadata(&root).unwrap().uid();
        let t = Tree { root, uid };
        t.passwd(&t.home());
        t.key(0o600, &public(7, "person@host"));
        t.signer("person.pub", &public(7, "added-by-setup"));
        t
    }

    fn home(&self) -> PathBuf {
        self.root.join("home")
    }

    fn passwd(&self, home: &Path) {
        fs::write(
            self.root.join("passwd"),
            format!(
                "# comment\nroot:x:0:0:root:/root:/bin/sh\nperson:x:{}:{}::{}:/bin/sh\n",
                self.uid,
                self.uid,
                home.display()
            ),
        )
        .unwrap();
    }

    fn key(&self, mode: u32, public: &str) {
        let private = self.home().join(pezate_config::approval_key::PRIVATE);
        let _ = fs::remove_file(&private);
        fs::write(&private, SECRET).unwrap();
        fs::set_permissions(&private, fs::Permissions::from_mode(mode)).unwrap();
        let pubf = self.home().join(pezate_config::approval_key::PUBLIC);
        let _ = fs::remove_file(&pubf);
        fs::write(&pubf, public).unwrap();
        fs::set_permissions(&pubf, fs::Permissions::from_mode(0o644)).unwrap();
    }

    fn signer(&self, name: &str, text: &str) {
        let p = self.root.join("signers.d").join(name);
        fs::write(&p, text).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
    }

    /// As the caller `uid`, with the test user standing for root.
    fn find_as(&self, uid: u32) -> Result<PathBuf, &'static str> {
        self.find_with(uid, self.uid)
    }

    fn find_with(&self, uid: u32, root: u32) -> Result<PathBuf, &'static str> {
        let passwd = self.root.join("passwd");
        let signers = self.root.join("signers.d/");
        find(&Places {
            passwd: &passwd,
            signers: &signers,
            uid,
            root,
        })
    }

    fn find(&self) -> Result<PathBuf, &'static str> {
        self.find_as(self.uid)
    }
}

#[test]
fn the_key_below_pw_dir_is_found_when_it_is_in_signers_d() {
    let t = Tree::new("good");
    assert_eq!(
        t.find().unwrap(),
        t.home().join(".config/pezate/approval_ed25519")
    );
    // Compared by the key, not by the comment or the file name.
    t.signer("person.pub", &public(7, "other comment"));
    assert!(t.find().is_ok());
}

/// [`find_with_fingerprint`] gives the key [`find`] gives, with the
/// fingerprint of its public half in the form `ssh-keygen -l` prints
/// (`SHA256:` and 43 characters of unpadded base64): the value compared
/// with `signers.d`, whatever the comment. A refusal is the same code.
/// [`given_fingerprint`] reads the same value from a key given by path,
/// and nothing when there is no single public key to read.
#[test]
fn the_default_key_is_found_with_its_fingerprint() {
    let t = Tree::new("fingerprint");
    let passwd = t.root.join("passwd");
    let signers = t.root.join("signers.d/");
    let places = Places {
        passwd: &passwd,
        signers: &signers,
        uid: t.uid,
        root: t.uid,
    };
    let private = t.home().join(pezate_config::approval_key::PRIVATE);
    let (key, fingerprint) = find_with_fingerprint(&places).unwrap();
    assert_eq!(key, private);
    assert_eq!(Ok(key), find(&places));
    let b64 = fingerprint.strip_prefix("SHA256:").unwrap();
    assert_eq!(b64.len(), 43, "{fingerprint}");
    assert!(
        b64.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/'),
        "{fingerprint}"
    );
    // The key itself decides, not its comment or file name.
    let of = |seed: u8, comment: &str| {
        pezate_approval::Signer::parse("x.pub", &public(seed, comment))
            .unwrap()
            .fingerprint()
    };
    assert_eq!(fingerprint, of(7, "another comment"));
    assert_ne!(fingerprint, of(8, "person@host"));
    // A key given by path, or by the path of its public key.
    assert_eq!(given_fingerprint(&private), Some(fingerprint.clone()));
    let pubf = t.home().join(pezate_config::approval_key::PUBLIC);
    assert_eq!(given_fingerprint(&pubf), Some(fingerprint));
    assert_eq!(given_fingerprint(&t.root.join("no-such-key")), None);
    // Another key in place: refused as `find` refuses it, and the
    // fingerprint read from the path is the other key's.
    t.key(0o600, &public(8, "other"));
    assert_eq!(find_with_fingerprint(&places), Err(NOT_IN_SIGNERS));
    assert_eq!(find(&places), Err(NOT_IN_SIGNERS));
    assert_eq!(given_fingerprint(&private), Some(of(8, "x")));
    t.key(0o600, "not a key\n");
    assert_eq!(find_with_fingerprint(&places), Err(BAD_PUBLIC));
    assert_eq!(given_fingerprint(&private), None);
}

#[test]
fn the_home_variable_is_not_read() {
    let t = Tree::new("home");
    // A good key pair elsewhere, where HOME might point: it is not used.
    let decoy = t.root.join("decoy");
    fs::create_dir_all(decoy.join(pezate_config::approval_key::DIR)).unwrap();
    fs::write(decoy.join(pezate_config::approval_key::PRIVATE), SECRET).unwrap();
    fs::write(
        decoy.join(pezate_config::approval_key::PUBLIC),
        public(7, "x"),
    )
    .unwrap();
    fs::remove_file(t.home().join(pezate_config::approval_key::PRIVATE)).unwrap();
    assert_eq!(t.find(), Err(MISSING));
    // The home directory comes from the passwd file only: the module
    // reads no environment variable at all (no `std::env` anywhere in
    // it), so HOME cannot choose the key.
    let src = include_str!("default_key.rs");
    assert!(!src.contains("env::"), "the module reads the environment");
    assert!(!src.contains("var_os"));
}

#[test]
fn a_missing_or_unusable_passwd_entry_is_refused() {
    let t = Tree::new("passwd");
    assert_eq!(t.find_as(t.uid.wrapping_add(1)), Err(NO_USER));
    fs::write(
        t.root.join("passwd"),
        format!("p:x:{0}:{0}::home:/bin/sh\n", t.uid),
    )
    .unwrap();
    assert_eq!(t.find(), Err(NO_USER));
    fs::remove_file(t.root.join("passwd")).unwrap();
    assert_eq!(t.find(), Err(NO_USER));
    // The first entry of the uid; short or long lines are not entries.
    let text = format!("a:x:{0}:0:/one:/bin/sh\nb:x:{0}:0::/two:/bin/sh\n", t.uid);
    assert_eq!(
        pw_dir_in(text.as_bytes(), t.uid),
        Some(PathBuf::from("/two"))
    );
    assert_eq!(pw_dir_in(b"+:x:5:0::/nis:/bin/sh\n", 5), None);
}

#[test]
fn a_missing_key_is_refused() {
    let t = Tree::new("missing");
    fs::remove_file(t.home().join(pezate_config::approval_key::PUBLIC)).unwrap();
    assert_eq!(t.find(), Err(MISSING));
    fs::remove_dir_all(t.home().join(".config")).unwrap();
    assert_eq!(t.find(), Err(MISSING));
    fs::remove_dir_all(t.home()).unwrap();
    assert_eq!(t.find(), Err(MISSING));
}

#[test]
fn a_link_is_refused_at_the_key_or_in_a_directory() {
    let t = Tree::new("link");
    let private = t.home().join(pezate_config::approval_key::PRIVATE);
    let real = t.root.join("real_key");
    fs::rename(&private, &real).unwrap();
    symlink(&real, &private).unwrap();
    assert_eq!(t.find(), Err(LINK));
    // A link to a file below the home directory too.
    fs::rename(&real, t.home().join("k")).unwrap();
    fs::remove_file(&private).unwrap();
    symlink("../../k", &private).unwrap();
    assert_eq!(t.find(), Err(LINK));
    // A link for the public key.
    let t = Tree::new("link-pub");
    let pubf = t.home().join(pezate_config::approval_key::PUBLIC);
    fs::rename(&pubf, t.root.join("real.pub")).unwrap();
    symlink(t.root.join("real.pub"), &pubf).unwrap();
    assert_eq!(t.find(), Err(LINK));
    // A link for the directory.
    let t = Tree::new("link-dir");
    let dir = t.home().join(".config");
    fs::rename(&dir, t.root.join("config")).unwrap();
    symlink(t.root.join("config"), &dir).unwrap();
    assert_eq!(t.find(), Err(LINK));
}

#[test]
fn a_fifo_or_a_directory_is_refused() {
    let t = Tree::new("fifo");
    let private = t.home().join(pezate_config::approval_key::PRIVATE);
    fs::remove_file(&private).unwrap();
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &private,
        FileType::Fifo,
        Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
    // O_NONBLOCK: the open does not wait for a writer.
    assert_eq!(t.find(), Err(NOT_FILE));
    fs::remove_file(&private).unwrap();
    fs::create_dir(&private).unwrap();
    assert_eq!(t.find(), Err(NOT_FILE));
}

#[test]
fn another_owner_is_refused() {
    let t = Tree::new("owner");
    // The files are the test user's; the caller is said to be another uid
    // whose passwd entry names the same home.
    let other = t.uid.wrapping_add(1);
    fs::write(
        t.root.join("passwd"),
        format!("other:x:{other}:{other}::{}:/bin/sh\n", t.home().display()),
    )
    .unwrap();
    assert_eq!(t.find_as(other), Err(WRONG_OWNER));
    // The same check on the values fstat gives.
    assert_eq!(check_stat(0o100600, 1000, 1000, 0o077), Ok(()));
    assert_eq!(check_stat(0o100600, 0, 1000, 0o077), Err(WRONG_OWNER));
    assert_eq!(check_stat(0o010600, 1000, 1000, 0o077), Err(NOT_FILE));
    assert_eq!(check_stat(0o020600, 1000, 1000, 0o077), Err(NOT_FILE));
    assert_eq!(check_stat(0o060600, 1000, 1000, 0o077), Err(NOT_FILE));
    assert_eq!(check_stat(0o120777, 1000, 1000, 0o077), Err(NOT_FILE));
}

#[test]
fn a_directory_on_the_way_must_be_the_callers_or_roots_and_closed() {
    for d in ["home", "home/.config", "home/.config/pezate"] {
        for mode in [0o775, 0o757, 0o777] {
            let t = Tree::new("dir-mode");
            fs::set_permissions(t.root.join(d), fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(t.find(), Err(DIR_UNTRUSTED), "{d} {mode:o}");
        }
    }
    // Owned by neither the caller nor root: the test user's directories,
    // with the caller and root said to be two other uids.
    let t = Tree::new("dir-owner");
    let other = t.uid.wrapping_add(1);
    fs::write(
        t.root.join("passwd"),
        format!("other:x:{other}:{other}::{}:/bin/sh\n", t.home().display()),
    )
    .unwrap();
    assert_eq!(
        t.find_with(other, t.uid.wrapping_add(2)),
        Err(DIR_UNTRUSTED)
    );
    // A file in place of a directory.
    let t = Tree::new("dir-file");
    fs::remove_dir_all(t.home().join(".config/pezate")).unwrap();
    fs::write(t.home().join(".config/pezate"), "x").unwrap();
    assert_eq!(t.find(), Err(DIR_UNTRUSTED));
    // The same check on the values fstat gives.
    assert_eq!(check_dir_stat(0o040700, 1000, 1000, 0), Ok(()));
    assert_eq!(check_dir_stat(0o040755, 0, 1000, 0), Ok(()));
    assert_eq!(check_dir_stat(0o041777, 0, 1000, 0), Err(DIR_UNTRUSTED));
    assert_eq!(check_dir_stat(0o040755, 7, 1000, 0), Err(DIR_UNTRUSTED));
    assert_eq!(check_dir_stat(0o120777, 1000, 1000, 0), Err(LINK));
    assert_eq!(check_dir_stat(0o100600, 1000, 1000, 0), Err(DIR_UNTRUSTED));
}

#[test]
fn pw_dir_as_a_link_is_refused() {
    let t = Tree::new("home-link");
    let link = t.root.join("home-link");
    symlink(t.home(), &link).unwrap();
    t.passwd(&link);
    assert_eq!(t.find(), Err(LINK));
    // The same home by its own path is fine.
    t.passwd(&t.home());
    assert!(t.find().is_ok());
}

#[test]
fn a_private_key_open_to_others_is_refused() {
    for mode in [0o640, 0o604, 0o620, 0o602, 0o610, 0o601] {
        let t = Tree::new("mode");
        t.key(mode, &public(7, "x"));
        assert_eq!(t.find(), Err(OPEN_TO_OTHERS), "{mode:o}");
    }
    let t = Tree::new("mode-pub");
    let pubf = t.home().join(pezate_config::approval_key::PUBLIC);
    fs::set_permissions(&pubf, fs::Permissions::from_mode(0o666)).unwrap();
    assert_eq!(t.find(), Err(OPEN_TO_OTHERS));
    fs::set_permissions(&pubf, fs::Permissions::from_mode(0o444)).unwrap();
    assert!(t.find().is_ok());
}

#[test]
fn a_security_key_is_refused_by_its_public_key_type() {
    use ssh_key::public::{Ed25519PublicKey, KeyData, SkEd25519};
    let k = Ed25519Keypair::from_seed(&[9; 32]);
    let data = KeyData::SkEd25519(SkEd25519::new(Ed25519PublicKey(k.public.0), "ssh:"));
    let line = format!(
        "{}\n",
        ssh_key::PublicKey::new(data, "sk").to_openssh().unwrap()
    );
    assert!(line.starts_with("sk-ssh-ed25519@openssh.com "));
    assert!(pezate_approval::Signer::parse("x", &line).is_ok());
    // Parsed as a signer, but not used as the approval key in this
    // version, listed in signers.d or not.
    let t = Tree::new("sk");
    t.key(0o600, &line);
    assert_eq!(t.find(), Err(KIND_NOT_SUPPORTED));
    t.signer("person.pub", &line);
    assert_eq!(t.find(), Err(KIND_NOT_SUPPORTED));
    assert!(!kind_supported(&line));
    assert!(kind_supported(&public(7, "x")));
    assert!(kind_supported(""));
    // --key: the .pub next to it, or the .pub it names.
    let private = t.home().join(pezate_config::approval_key::PRIVATE);
    assert_eq!(given_kind(&private), Err(KIND_NOT_SUPPORTED));
    let pubf = t.home().join(pezate_config::approval_key::PUBLIC);
    assert_eq!(given_kind(&pubf), Err(KIND_NOT_SUPPORTED));
    t.key(0o600, &public(7, "x"));
    assert_eq!(given_kind(&private), Ok(()));
    // Nothing to decide from: on to the passphrase check.
    assert_eq!(given_kind(&t.root.join("no-such-key")), Ok(()));
}

#[test]
fn a_bad_public_key_is_refused() {
    for text in ["", "not a key\n", "ssh-rsa AAAA x\n", "ssh-ed25519 !!!\n"] {
        let t = Tree::new("bad-pub");
        t.key(0o600, text);
        assert_eq!(t.find(), Err(BAD_PUBLIC), "{text}");
    }
    let t = Tree::new("big-pub");
    t.key(0o600, &"a".repeat(pezate_approval::MAX_SIGNER_FILE + 1));
    assert_eq!(t.find(), Err(BAD_PUBLIC));
}

#[test]
fn a_key_not_in_signers_d_is_refused_with_no_fallback() {
    let t = Tree::new("not-in");
    t.signer("person.pub", &public(8, "someone else"));
    // Another key of the person, where ssh would look, is not tried.
    fs::create_dir_all(t.home().join(".ssh")).unwrap();
    fs::write(t.home().join(".ssh/id_ed25519.pub"), public(8, "x")).unwrap();
    assert_eq!(t.find(), Err(NOT_IN_SIGNERS));
    // Not a regular file of the owner: passed over.
    fs::remove_file(t.root.join("signers.d/person.pub")).unwrap();
    let elsewhere = t.root.join("elsewhere.pub");
    fs::write(&elsewhere, public(7, "x")).unwrap();
    symlink(&elsewhere, t.root.join("signers.d/link.pub")).unwrap();
    assert_eq!(t.find(), Err(NOT_IN_SIGNERS));
    // An empty or missing directory holds no key.
    fs::remove_file(t.root.join("signers.d/link.pub")).unwrap();
    assert_eq!(t.find(), Err(NOT_IN_SIGNERS));
    fs::remove_dir(t.root.join("signers.d")).unwrap();
    assert_eq!(t.find(), Err(NOT_IN_SIGNERS));
}

/// A key given with `--key` is compared with `signers.d` by its public
/// key, as the default key is, and refused with the executor's code.
#[test]
fn a_given_key_not_in_signers_d_is_refused_as_an_unknown_signer() {
    assert_eq!(UNKNOWN_SIGNER, pezate_approval::Error::UnknownSigner.code());
    let t = Tree::new("given");
    let dir = t.root.join("signers.d");
    let private = t.home().join(pezate_config::approval_key::PRIVATE);
    let pubf = t.home().join(pezate_config::approval_key::PUBLIC);
    // Listed (under another comment): goes on.
    assert_eq!(given_in_signers(&private, &dir, t.uid), Ok(()));
    assert_eq!(given_in_signers(&pubf, &dir, t.uid), Ok(()));
    // Not listed, or no signers.d at all.
    t.key(0o600, &public(8, "other"));
    assert_eq!(given_in_signers(&private, &dir, t.uid), Err(UNKNOWN_SIGNER));
    assert_eq!(given_in_signers(&pubf, &dir, t.uid), Err(UNKNOWN_SIGNER));
    let missing = t.root.join("no-signers.d");
    assert_eq!(
        given_in_signers(&private, &missing, t.uid),
        Err(UNKNOWN_SIGNER)
    );
    // Nothing to decide from: no readable public key, not one key, or a
    // signers.d that cannot be trusted. The executor decides.
    assert_eq!(
        given_in_signers(&t.root.join("no-such-key"), &dir, t.uid),
        Ok(())
    );
    let r = given_in_signers(&private, &dir, t.uid.wrapping_add(1));
    assert_eq!(r, Ok(()));
    t.key(0o600, "not a key\n");
    assert_eq!(given_in_signers(&private, &dir, t.uid), Ok(()));
}

#[test]
fn an_untrusted_signers_d_is_refused() {
    let t = Tree::new("signers-mode");
    let dir = t.root.join("signers.d");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).unwrap();
    assert_eq!(t.find(), Err(SIGNERS_UNREADABLE));
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    // Owned by another uid than the one required.
    let passwd = t.root.join("passwd");
    let r = find(&Places {
        passwd: &passwd,
        signers: &dir,
        uid: t.uid,
        root: t.uid.wrapping_add(1),
    });
    assert_eq!(r, Err(SIGNERS_UNREADABLE));
    // A link in place of the directory, with or without a trailing slash.
    fs::rename(&dir, t.root.join("real.d")).unwrap();
    symlink(t.root.join("real.d"), &dir).unwrap();
    assert_eq!(t.find(), Err(SIGNERS_UNREADABLE));
    let r = find(&Places {
        passwd: &passwd,
        signers: &dir,
        uid: t.uid,
        root: t.uid,
    });
    assert_eq!(r, Err(SIGNERS_UNREADABLE));
}

#[test]
fn more_than_256_signers_entries_are_refused() {
    let t = Tree::new("many");
    // The matching key is among them, but the directory is over the limit.
    for i in 0..MAX_SIGNERS {
        t.signer(&format!("k{i:03}.pub"), &public(8, "x"));
    }
    assert_eq!(t.find(), Err(SIGNERS_UNREADABLE));
    // At the limit (the person's file plus 255 others) it is read.
    fs::remove_file(t.root.join("signers.d/k000.pub")).unwrap();
    assert!(t.find().is_ok());
}

#[test]
fn key_given_wins_and_the_default_is_not_looked_at() {
    let given = Path::new("/somewhere/key");
    let got = choose(Some(given), || panic!("the default key was looked at"));
    assert_eq!(got.unwrap(), given);
    assert_eq!(choose(None, || Err(MISSING)), Err(MISSING));
    let t = Tree::new("choose");
    assert_eq!(
        choose(None, || t.find()).unwrap(),
        t.home().join(".config/pezate/approval_ed25519")
    );
}

#[test]
fn every_refusal_has_a_fixed_ascii_sentence_with_the_way_out() {
    let codes = [
        NO_USER,
        MISSING,
        LINK,
        NOT_FILE,
        WRONG_OWNER,
        OPEN_TO_OTHERS,
        UNREADABLE,
        DIR_UNTRUSTED,
        BAD_PUBLIC,
        SIGNERS_UNREADABLE,
        NOT_IN_SIGNERS,
    ];
    // The refusals of the key itself and of the terminal its passphrase
    // is asked on: the way out is to fix the key or the login, not
    // another path.
    let of_the_key = [KIND_NOT_SUPPORTED, NO_PASSPHRASE, NO_TERMINAL];
    assert_eq!(REFUSALS.len(), codes.len() + of_the_key.len());
    for code in of_the_key {
        let text = advice(code);
        assert!(text.bytes().all(|b| (0x20..0x7f).contains(&b)), "{code}");
        assert!(code.starts_with("approval_key_"));
        assert!(!text.contains("pezate setup"), "{code}");
    }
    assert!(advice(NO_PASSPHRASE).contains("ssh-keygen -p -f ~/.config/pezate/approval_ed25519"));
    assert!(advice(NO_PASSPHRASE).contains("pezate never reads it"));
    assert_eq!(NO_TERMINAL, "approval_key_no_terminal");
    assert!(advice(NO_TERMINAL).ends_with(
        "Run this from a login that has a terminal, such as an SSH session or the console."
    ));
    assert!(advice(NO_TERMINAL).contains("nothing was signed"));
    assert!(!advice(NO_TERMINAL).contains("--key"));
    assert!(advice(KIND_NOT_SUPPORTED)
        .contains("\"2. Allow yourself to approve\" in the getting-started guide"));
    for code in codes {
        let text = advice(code);
        assert!(!text.is_empty(), "{code}");
        assert!(text.bytes().all(|b| (0x20..0x7f).contains(&b)), "{code}");
        // The refusals of the file checks name only the fix of the
        // files: `--key` skips those checks, so it is no way past them.
        let file_check = FILE_CHECKS.contains(&code);
        assert_eq!(text.contains("--key"), !file_check, "{code}");
        assert_eq!(text.contains("--key <path>"), !file_check, "{code}");
        assert!(code.starts_with("approval_key_"));
        // After the first setup, `pezate setup` only says that a
        // configuration exists: never the way out.
        assert!(!text.contains("pezate setup"), "{code}");
        assert!(!text.contains("guided setup"), "{code}");
        let by_hand =
            text.contains("\"2. Allow yourself to approve\" in the getting-started guide");
        assert_eq!(
            by_hand,
            ![NO_USER, OPEN_TO_OTHERS, DIR_UNTRUSTED].contains(&code),
            "{code}"
        );
    }
    assert_eq!(advice("other"), "");
}

/// The refusals of the safety checks of the default key's files.
const FILE_CHECKS: [&str; 5] = [LINK, NOT_FILE, WRONG_OWNER, OPEN_TO_OTHERS, DIR_UNTRUSTED];

#[test]
fn the_file_check_refusals_do_not_offer_another_key() {
    let want = [
        (
            LINK,
            "a link is at the approval key path or in a directory below your home directory; pezate does not follow links there. Put the files themselves there (see \"2. Allow yourself to approve\" in the getting-started guide).",
        ),
        (
            NOT_FILE,
            "the approval key path is not a regular file. Put the key files themselves there (see \"2. Allow yourself to approve\" in the getting-started guide).",
        ),
        (
            WRONG_OWNER,
            "the approval key is not owned by your user id. Create your own key as yourself with ssh-keygen (see \"2. Allow yourself to approve\" in the getting-started guide).",
        ),
        (
            OPEN_TO_OTHERS,
            "the private approval key is open to group or others, or its .pub file can be written by them. Make the private key readable by you only (chmod 600) and the .pub writable by you only.",
        ),
        (
            DIR_UNTRUSTED,
            "your home directory, ~/.config or ~/.config/pezate is not a directory owned by you or root, or can be written by group or others. Make it writable by you only (chmod go-w).",
        ),
    ];
    for (code, text) in want {
        assert_eq!(advice(code), text, "{code}");
        assert!(!advice(code).contains("or pass --key"), "{code}");
    }
}

#[test]
fn the_private_key_bytes_never_appear_in_any_output() {
    let mut out = String::new();
    for text in REFUSALS.iter().map(|(c, t)| format!("{c} {t}")) {
        out.push_str(&text);
    }
    let t = Tree::new("secret");
    out.push_str(&format!("{:?}", t.find()));
    t.key(0o644, &public(7, "x"));
    out.push_str(&format!("{:?}", t.find()));
    t.key(0o600, SECRET);
    out.push_str(&format!("{:?}", t.find()));
    t.key(0o600, &public(7, "x"));
    t.signer("person.pub", SECRET);
    out.push_str(&format!("{:?}", t.find()));
    assert!(!out.contains(SECRET));
    assert!(!out.contains("SECRET"));
}

#[test]
fn signers_d_is_the_configured_one_or_the_default() {
    assert_eq!(configured_signers(None), PathBuf::from(DEFAULT_SIGNERS));
    assert_eq!(
        configured_signers(Some(b"")),
        PathBuf::from(DEFAULT_SIGNERS)
    );
    assert_eq!(
        configured_signers(Some(
            b"[approval]\nsigners = \"/etc/pezate/approvers.d/\"\n"
        )),
        PathBuf::from("/etc/pezate/approvers.d/")
    );
    assert_eq!(
        configured_signers(Some(b"not toml [")),
        PathBuf::from(DEFAULT_SIGNERS)
    );
}

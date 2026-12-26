// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Every fixture here is made up in the test: invented names, versions,
//! digests and a fake `gpgv`. No archive file or other tool's test table
//! is used.

use std::collections::BTreeSet;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use crate::gpgv::{
    self, DroppedRunner, Gpgv, Invocation, RunError, RunOutput, Runner, SystemRunner, Verification,
};
use crate::lists::{self, Binding, Deb, ScanOptions, Unbound};
use crate::packages::{self, Key};
use crate::release::{self, ValidUntil};
use crate::{clearsign, deb822, sha256_hex, Code, DISTROS};

const SUB_FPR: &str = "1111111111111111111111111111111111111111";
const PRI_FPR: &str = "2222222222222222222222222222222222222222";

// ---------------------------------------------------------------- fake

/// A fake gpgv: the token on the first armor line of the signature picks
/// the answer; the signed text is rebuilt from the clearsigned input.
#[derive(Default)]
struct Fake {
    calls: Mutex<Vec<Call>>,
}

/// One recorded call: program, arguments, standard input.
type Call = (PathBuf, Vec<String>, Vec<u8>);

fn body_of(input: &str) -> (String, String) {
    let mut lines = input.split('\n');
    lines.next();
    for l in lines.by_ref() {
        if l.is_empty() {
            break;
        }
    }
    let mut body = String::new();
    for l in lines.by_ref() {
        if l == "-----BEGIN PGP SIGNATURE-----" {
            break;
        }
        body.push_str(l.strip_prefix("- ").unwrap_or(l));
        body.push('\n');
    }
    let token = lines
        .find(|l| !l.is_empty())
        .unwrap_or_default()
        .to_string();
    (body, token)
}

fn good_status() -> String {
    format!(
        "[GNUPG:] NEWSIG\n[GNUPG:] KEY_CONSIDERED {PRI_FPR} 0\n[GNUPG:] GOODSIG 1111111111111111 Test Archive\n\
         [GNUPG:] VALIDSIG {SUB_FPR} 2026-11-26 1795000000 0 4 0 1 10 01 {PRI_FPR}\n"
    )
}

impl Runner for Fake {
    fn run(&self, inv: &Invocation<'_>) -> Result<RunOutput, RunError> {
        self.calls.lock().unwrap().push((
            inv.program.to_path_buf(),
            inv.args.to_vec(),
            inv.stdin.to_vec(),
        ));
        let (body, token) = body_of(std::str::from_utf8(inv.stdin).unwrap());
        let ok = |stderr: String, stdout: String| {
            Ok(RunOutput {
                status: Some(0),
                stdout: stdout.into_bytes(),
                stderr: stderr.into_bytes(),
            })
        };
        match token.as_str() {
            "GOOD" => ok(format!("gpgv: noise\n{}", good_status()), body),
            "TWICE" => ok(format!("{}{}", good_status(), good_status()), body),
            "EXPSIG" => ok(
                format!("{}[GNUPG:] NEWSIG\n[GNUPG:] EXPSIG 11 x\n", good_status()),
                body,
            ),
            "NOBODY" => ok(good_status(), String::new()),
            "OTHER" => Ok(RunOutput {
                status: Some(2),
                stdout: Vec::new(),
                stderr: b"[GNUPG:] NEWSIG\n[GNUPG:] ERRSIG 33 1 10 01 0 9\n[GNUPG:] NO_PUBKEY 33\n"
                    .to_vec(),
            }),
            "BAD" => Ok(RunOutput {
                status: Some(1),
                stdout: Vec::new(),
                stderr: b"[GNUPG:] NEWSIG\n[GNUPG:] BADSIG 11 x\n".to_vec(),
            }),
            "BROKEN" => Ok(RunOutput {
                status: Some(2),
                stdout: Vec::new(),
                stderr: b"gpgv: keyring missing\n".to_vec(),
            }),
            "KILLED" => Ok(RunOutput {
                status: None,
                stdout: Vec::new(),
                stderr: Vec::new(),
            }),
            "WRITES" => {
                // The home directory is fresh, private and empty.
                let home = Path::new(&inv.args[1]);
                let md = std::fs::symlink_metadata(home).unwrap();
                assert!(md.is_dir());
                assert_eq!(md.permissions().mode() & 0o7777, 0o700);
                assert_eq!(std::fs::read_dir(home).unwrap().count(), 0);
                std::fs::create_dir(home.join("private-keys-v1.d")).unwrap();
                std::fs::write(home.join("private-keys-v1.d").join("k"), b"x").unwrap();
                std::fs::write(home.join("trustdb.gpg"), b"x").unwrap();
                ok(good_status(), body)
            }
            "LINKS" => {
                // Links in the home directory pointing out of it: the
                // removal must take the links, not what they name.
                let home = Path::new(&inv.args[1]);
                let outside = home.parent().unwrap().parent().unwrap();
                symlink(outside.join("keyring.gpg"), home.join("file-link")).unwrap();
                symlink(outside.join("lists"), home.join("dir-link")).unwrap();
                std::fs::create_dir(home.join("sub")).unwrap();
                symlink(outside, home.join("sub").join("up")).unwrap();
                ok(good_status(), body)
            }
            "DEEP" => {
                // A tree deeper than the removal descends.
                let mut d = PathBuf::from(&inv.args[1]);
                for i in 0..gpgv::HOMEDIR_MAX_DEPTH + 2 {
                    d.push(format!("d{i}"));
                }
                std::fs::create_dir_all(&d).unwrap();
                std::fs::write(d.join("f"), b"x").unwrap();
                ok(good_status(), body)
            }
            "TIMEOUT" => Err(RunError::Timeout),
            "HUGE" => Err(RunError::TooLarge),
            t => match status_case(t) {
                Some((status, stderr, stdout)) => Ok(RunOutput {
                    status: Some(status),
                    stdout: stdout.unwrap_or(body).into_bytes(),
                    stderr: stderr.into_bytes(),
                }),
                None => Err(RunError::Spawn),
            },
        }
    }
}

/// More status sets: (exit status, standard error, standard output when
/// not the signed text).
fn status_case(token: &str) -> Option<(i32, String, Option<String>)> {
    let good = good_status();
    let newsig = "[GNUPG:] NEWSIG\n";
    let goodsig = "[GNUPG:] GOODSIG 1111111111111111 Test Archive\n";
    let validsig = |class: &str| {
        format!("[GNUPG:] VALIDSIG {SUB_FPR} 2026-11-26 1795000000 0 4 0 1 10 {class} {PRI_FPR}\n")
    };
    let with = |extra: &str| format!("{good}[GNUPG:] {extra}\n");
    let unknown = "[GNUPG:] NEWSIG\n[GNUPG:] ERRSIG 3333333333333333 1 10 01 1795000000 9 -\n\
                   [GNUPG:] NO_PUBKEY 3333333333333333\n";
    Some(match token {
        // Status lines on standard output count for nothing.
        "STDOUTONLY" => (0, String::new(), Some(good.clone())),
        "STDOUTBAD" => (
            0,
            good.clone(),
            Some("Origin: X\n[GNUPG:] BADSIG 11 x\n[GNUPG:] NEWSIG\n".to_string()),
        ),
        // A status line split in the middle, and one cut at the end.
        "SPLIT" => (
            0,
            format!("{newsig}{goodsig}[GNUPG:] VALID\nSIG {SUB_FPR} 2026-11-26 1795000000 0 4 0 1 10 01 {PRI_FPR}\n"),
            None,
        ),
        "NONEWLINE" => (
            0,
            format!("{newsig}{goodsig}{}", validsig("01").trim_end()),
            None,
        ),
        "NEWSIGTWICE" => (0, format!("{newsig}{good}"), None),
        "EXPKEYZERO" => (0, with("EXPKEYSIG 1111111111111111 x"), None),
        "NODATAZERO" => (0, with("NODATA 1"), None),
        "UNEXPECTEDZERO" => (0, with("UNEXPECTED 0"), None),
        "BADARMORZERO" => (0, with("BADARMOR"), None),
        "FAILUREZERO" => (0, with("FAILURE gpgv 1"), None),
        "ERRORZERO" => (0, with("ERROR keydb_search 1"), None),
        "NODATAONE" => (2, "[GNUPG:] NODATA 4\n".to_string(), Some(String::new())),
        "FAILUREONE" => (
            2,
            "[GNUPG:] FAILURE gpgv 1\n".to_string(),
            Some(String::new()),
        ),
        "OTHERKEYID" => (
            0,
            format!("{newsig}[GNUPG:] GOODSIG 3333333333333333 Someone\n{}", validsig("01")),
            None,
        ),
        "FULLKEYID" => (
            0,
            format!("{newsig}[GNUPG:] GOODSIG {SUB_FPR} Test Archive\n{}", validsig("01")),
            None,
        ),
        "BINARYCLASS" => (0, format!("{newsig}{goodsig}{}", validsig("00")), None),
        // Real gpgv prints the whole signed text on standard output even
        // when it rejects the signature.
        "BADBODYONE" => (1, format!("{newsig}[GNUPG:] BADSIG 1111111111111111 x\n"), None),
        "ERRBODYTWO" => (
            2,
            format!("{newsig}[GNUPG:] ERRSIG 3333333333333333 1 10 01 1795000000 9 -\n[GNUPG:] NO_PUBKEY 3333333333333333\n"),
            None,
        ),
        // A good signature and one by a key not in the keyring (exit
        // status 2); the same with the printed text cut short.
        "MULTITWO" => (2, format!("{good}{unknown}"), None),
        "CUTTWO" => (
            2,
            format!("{good}{unknown}"),
            Some("Origin: Debian\n".to_string()),
        ),
        "BADBODYZERO" => (
            0,
            format!("{good}{newsig}[GNUPG:] BADSIG 1111111111111111 x\n"),
            None,
        ),
        // The same, with a printed text that would not even parse.
        "BADJUNKONE" => (
            1,
            format!("{newsig}[GNUPG:] BADSIG 1111111111111111 x\n"),
            Some("Origin: A\nOrigin: B\n".to_string()),
        ),
        _ => return None,
    })
}

// ------------------------------------------------------------ fixtures

/// A fresh directory with `lists/`, `home/` (0700, empty) and a keyring
/// file, removed when dropped.
struct Env {
    root: PathBuf,
    uid: u32,
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = std::fs::set_permissions(self.home(), std::fs::Permissions::from_mode(0o700));
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Env {
    fn new() -> Env {
        static N: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "pezate-apt-index-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(root.join("lists")).unwrap();
        std::fs::set_permissions(root.join("lists"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        std::fs::create_dir(root.join("home")).unwrap();
        std::fs::set_permissions(root.join("home"), std::fs::Permissions::from_mode(0o700))
            .unwrap();
        // Not writable by group or others whatever the umask: the
        // program checks look at the program's directory.
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
        let uid = std::fs::metadata(&root).unwrap().uid();
        let env = Env { root, uid };
        env.write_mode(&env.keyring(), b"made-up keyring", 0o644);
        env
    }
    fn lists(&self) -> PathBuf {
        self.root.join("lists")
    }
    fn home(&self) -> PathBuf {
        self.root.join("home")
    }
    fn keyring(&self) -> PathBuf {
        self.root.join("keyring.gpg")
    }
    fn write_mode(&self, path: &Path, bytes: &[u8], mode: u32) {
        std::fs::write(path, bytes).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    fn put(&self, name: &str, bytes: &[u8]) {
        self.write_mode(&self.lists().join(name), bytes, 0o644);
    }
    fn gpgv<'a>(&self, fake: &'a Fake) -> Gpgv<&'a Fake> {
        Gpgv::with_paths(
            fake,
            Path::new("/fixed/gpgv"),
            &self.keyring(),
            &self.home(),
            self.uid,
            self.uid,
            Duration::from_secs(1),
        )
    }
    fn opts(&self) -> ScanOptions {
        ScanOptions::new(self.uid)
    }
    fn scan(&self) -> Result<lists::ListsIndex, crate::Refusal> {
        let fake = Fake::default();
        lists::scan(&self.lists(), &self.gpgv(&fake), &self.opts())
    }
}

impl Runner for &Fake {
    fn run(&self, inv: &Invocation<'_>) -> Result<RunOutput, RunError> {
        (*self).run(inv)
    }
}

/// A made-up stanza.
fn stanza(name: &str, version: &str, arch: &str, sha: &str) -> String {
    format!(
        "Package: {name}\nArchitecture: {arch}\nVersion: {version}\nPriority: optional\n\
         Source: {name}-src ({version})\nFilename: pool/main/x/{name}_{version}_{arch}.deb\n\
         Size: 1234\nSHA256: {sha}\nDescription: made-up package\n a continuation line\n .\n more\n"
    )
}

fn packages_of(stanzas: &[String]) -> String {
    stanzas.join("\n")
}

fn release_body(origin: &str, suite: &str, codename: &str, entries: &[(&str, &[u8])]) -> String {
    let mut s = format!(
        "Origin: {origin}\nLabel: {origin}\nSuite: {suite}\nVersion: 99.04\nCodename: {codename}\n\
         Date: Thu, 26 Nov 2026 12:00:00 UTC\nArchitectures: amd64\nComponents: main\n\
         Description: made-up\nSHA256:\n"
    );
    for (path, bytes) in entries {
        s.push_str(&format!(
            " {} {:>8} {path}\n",
            sha256_hex(bytes),
            bytes.len()
        ));
        s.push_str(&format!(" {} {:>8} {path}.xz\n", sha256_hex(b"other"), 5));
    }
    s
}

fn clearsign(body: &str, token: &str) -> Vec<u8> {
    let mut s = String::from("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n");
    for l in body.strip_suffix('\n').unwrap_or(body).split('\n') {
        if l.starts_with('-') {
            s.push_str("- ");
        }
        s.push_str(l);
        s.push('\n');
    }
    s.push_str(&format!(
        "-----BEGIN PGP SIGNATURE-----\n\n{token}\nAAAA\n=abcd\n-----END PGP SIGNATURE-----\n"
    ));
    s.into_bytes()
}

const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const PKG: &str = "main/binary-amd64/Packages";

/// Put a suite: its InRelease (signed with `token`) and its Packages.
fn put_suite(env: &Env, prefix: &str, origin: &str, suite: &str, token: &str, pk: &str) {
    let body = release_body(origin, suite, "zesty", &[(PKG, pk.as_bytes())]);
    env.put(&format!("{prefix}_InRelease"), &clearsign(&body, token));
    env.put(
        &format!("{prefix}_main_binary-amd64_Packages"),
        pk.as_bytes(),
    );
}

fn key() -> Key {
    Key::new("libmade1", "1.2-3ubuntu0.1", "amd64")
}

fn security_env() -> (Env, String) {
    let env = Env::new();
    let pk = packages_of(&[
        stanza("libmade1", "1.2-3ubuntu0.1", "amd64", SHA_A),
        stanza("made-tools", "1.2-3ubuntu0.1", "amd64", SHA_B),
    ]);
    put_suite(
        &env,
        "mirror.test_x_dists_zesty-security",
        "Ubuntu",
        "zesty-security",
        "GOOD",
        &pk,
    );
    (env, pk)
}

const DISTRO: crate::Distro = crate::Distro {
    id: "ubuntu",
    version_id: "99.04",
    keyring: "/unused",
    origin: "Ubuntu",
    codename: "zesty",
    security: crate::SecurityNaming::SuiteSuffix,
    requires_valid_until: false,
    measured: true,
};

/// The clock of the gate tests (a day after the made-up `Date`).
const NOW: i64 = 1_795_780_800;

fn gate(env: &Env, keys: &[Key]) -> Result<Vec<lists::Evidence>, crate::Refusal> {
    env.scan()?
        .security_gate(&DISTRO, "zesty", "amd64", NOW, keys)
}

fn code(r: Result<impl std::fmt::Debug, crate::Refusal>) -> Code {
    r.expect_err("expected a refusal").code
}

// ----------------------------------------------------------- the gate

#[test]
fn security_stanza_passes_with_facts() {
    let (env, pk) = security_env();
    let ev = gate(&env, &[key()]).unwrap();
    assert_eq!(ev.len(), 1);
    let e = &ev[0];
    assert_eq!(e.info.sha256, SHA_A);
    assert_eq!(e.info.source, "libmade1-src");
    assert_eq!(e.info.source_version.as_deref(), Some("1.2-3ubuntu0.1"));
    assert_eq!(e.origin.suite.as_deref(), Some("zesty-security"));
    assert_eq!(e.origin.primary_fingerprint, PRI_FPR);
    assert_eq!(e.origin.packages_sha256, sha256_hex(pk.as_bytes()));
    assert_eq!(e.stanzas, 1);
}

#[test]
fn gpgv_gets_fixed_args_and_the_same_bytes() {
    let (env, _) = security_env();
    let fake = Fake::default();
    lists::scan(&env.lists(), &env.gpgv(&fake), &env.opts()).unwrap();
    let calls = fake.calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    let (prog, args, stdin) = &calls[0];
    assert_eq!(prog, Path::new("/fixed/gpgv"));
    // A fresh home directory under the base for the call, gone after.
    let home = PathBuf::from(&args[1]);
    assert_eq!(home.parent(), Some(env.home().as_path()));
    assert!(home
        .file_name()
        .unwrap()
        .to_string_lossy()
        .starts_with("call-"));
    assert!(!home.exists());
    assert_eq!(std::fs::read_dir(env.home()).unwrap().count(), 0);
    let home = home.to_string_lossy().into_owned();
    let kr = env.keyring().to_string_lossy().into_owned();
    let want: Vec<String> = [
        "--homedir",
        &home,
        "--keyring",
        &kr,
        "--log-file",
        "/dev/null",
        "--status-fd",
        "2",
        "--output",
        "-",
        "--",
        "-",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    assert_eq!(args, &want);
    let file = std::fs::read(
        env.lists()
            .join("mirror.test_x_dists_zesty-security_InRelease"),
    )
    .unwrap();
    assert_eq!(stdin, &file);
}

#[test]
fn production_constants() {
    assert_eq!(gpgv::GPGV, "/usr/bin/gpgv");
    assert_eq!(
        crate::UBUNTU_ARCHIVE_KEYRING,
        "/usr/share/keyrings/ubuntu-archive-keyring.gpg"
    );
    let d = crate::distro("ubuntu", "24.04").unwrap();
    assert_eq!(d.keyring, crate::UBUNTU_ARCHIVE_KEYRING);
    assert_eq!(DISTROS.len(), 4);
    assert_eq!(
        crate::distro("debian", "12").unwrap().keyring,
        crate::DEBIAN_ARCHIVE_KEYRING
    );
    assert_eq!(
        crate::distro("debian", "13").unwrap().keyring,
        crate::DEBIAN_ARCHIVE_KEYRING_PGP
    );
    assert_eq!(
        crate::DEBIAN_ARCHIVE_KEYRING_PGP,
        "/usr/share/keyrings/debian-archive-keyring.pgp"
    );
    assert!(crate::distro("debian", "11").is_none());
    assert_eq!(gpgv::GPGV_HOMEDIR, "/run/pezate-exec/gpgv");
    let g = Gpgv::system(d, 990);
    let args = g.args(Path::new("/run/pezate-exec/gpgv/call-1"));
    assert_eq!(args[1], "/run/pezate-exec/gpgv/call-1");
    assert_eq!(args[3], crate::UBUNTU_ARCHIVE_KEYRING);
}

#[test]
fn system_in_uses_the_given_homedir_base_and_owner() {
    let env = Env::new();
    let d = crate::distro("ubuntu", "24.04").unwrap();
    // `system` keeps the executor's base.
    let exec = Gpgv::system(d, 990);
    assert_eq!(exec.args(Path::new("/h"))[3], crate::UBUNTU_ARCHIVE_KEYRING);
    // The right base and owner: a fresh 0700 home below the base, gone
    // after the call; nothing is run.
    let g = Gpgv::system_in(d, &env.home(), env.uid);
    assert_eq!(g.args(Path::new("/h"))[3], crate::UBUNTU_ARCHIVE_KEYRING);
    let home = g.try_home().unwrap();
    assert_eq!(home.parent(), Some(env.home().as_path()));
    assert!(!home.exists());
    assert_eq!(std::fs::read_dir(env.home()).unwrap().count(), 0);
    assert_eq!(g.homedir_leftovers(), 0);
    // A wrong owner.
    let r = Gpgv::system_in(d, &env.home(), env.uid.wrapping_add(1))
        .try_home()
        .unwrap_err();
    assert_eq!(
        (r.code, r.detail.as_str()),
        (Code::GpgvFailed, "homedir_wrong_owner")
    );
    // A wrong mode.
    std::fs::set_permissions(env.home(), std::fs::Permissions::from_mode(0o750)).unwrap();
    let r = g.try_home().unwrap_err();
    assert_eq!(
        (r.code, r.detail.as_str()),
        (Code::GpgvFailed, "homedir_wrong_mode")
    );
    std::fs::set_permissions(env.home(), std::fs::Permissions::from_mode(0o700)).unwrap();
    // Reached through a link.
    let real = env.root.join("home-real");
    std::fs::rename(env.home(), &real).unwrap();
    symlink(&real, env.home()).unwrap();
    let r = g.try_home().unwrap_err();
    assert_eq!(r.detail, "homedir_link");
    std::fs::remove_file(env.home()).unwrap();
    std::fs::rename(&real, env.home()).unwrap();
    // Missing.
    let r = Gpgv::system_in(d, &env.root.join("none"), env.uid)
        .try_home()
        .unwrap_err();
    assert_eq!(r.detail, "homedir_missing");
    assert!(g.try_home().is_ok());
}

#[test]
fn security_and_updates_with_the_same_digest_pass() {
    let (env, pk) = security_env();
    put_suite(
        &env,
        "mirror.test_x_dists_zesty-updates",
        "Ubuntu",
        "zesty-updates",
        "GOOD",
        &pk,
    );
    let ev = gate(&env, &[key()]).unwrap();
    assert_eq!(ev[0].stanzas, 2);
    assert_eq!(ev[0].origin.suite.as_deref(), Some("zesty-security"));
}

#[test]
fn updates_with_another_digest_is_a_mismatch() {
    let (env, _) = security_env();
    let other = packages_of(&[stanza("libmade1", "1.2-3ubuntu0.1", "amd64", SHA_B)]);
    put_suite(
        &env,
        "mirror.test_x_dists_zesty-updates",
        "Ubuntu",
        "zesty-updates",
        "GOOD",
        &other,
    );
    assert_eq!(code(gate(&env, &[key()])), Code::Sha256Mismatch);
}

#[test]
fn same_version_from_an_unsigned_origin_waits() {
    for sha in [SHA_A, SHA_B] {
        let (env, _) = security_env();
        let ppa = packages_of(&[stanza("libmade1", "1.2-3ubuntu0.1", "amd64", sha)]);
        put_suite(
            &env,
            "ppa.test_y_dists_zesty",
            "Someone",
            "zesty",
            "OTHER",
            &ppa,
        );
        let r = gate(&env, &[key()]);
        assert_eq!(code(r), Code::OtherOriginSameVersion);
        assert_eq!(
            Code::OtherOriginSameVersion.auto_word(),
            "auto_other_origin_same_version"
        );
    }
}

/// The security suite offering `libmade1` for `sec_arch`, and a third
/// party (not signed by the keyring) the same version for `ppa_arch`.
fn arch_env(sec_arch: &str, ppa_arch: &str) -> Env {
    let env = Env::new();
    let sec = packages_of(&[stanza("libmade1", "1.2-3ubuntu0.1", sec_arch, SHA_A)]);
    put_suite(
        &env,
        "mirror.test_x_dists_zesty-security",
        "Ubuntu",
        "zesty-security",
        "GOOD",
        &sec,
    );
    let ppa = packages_of(&[stanza("libmade1", "1.2-3ubuntu0.1", ppa_arch, SHA_B)]);
    put_suite(
        &env,
        "ppa.test_y_dists_zesty",
        "Someone",
        "zesty",
        "OTHER",
        &ppa,
    );
    env
}

#[test]
fn arch_all_and_native_are_one_other_origin_check() {
    let all = Key::new("libmade1", "1.2-3ubuntu0.1", "all");
    let native = key();
    // Security has `all`, a third party the native one: apt may take
    // the native one, so the gate stops.
    let env = arch_env("all", "amd64");
    let idx = env.scan().unwrap();
    let r = idx.security_gate(&DISTRO, "zesty", "amd64", NOW, std::slice::from_ref(&all));
    assert_eq!(code(r), Code::OtherOriginSameVersion);
    // The other way round.
    let env = arch_env("amd64", "all");
    let idx = env.scan().unwrap();
    let r = idx.security_gate(
        &DISTRO,
        "zesty",
        "amd64",
        NOW,
        std::slice::from_ref(&native),
    );
    assert_eq!(code(r), Code::OtherOriginSameVersion);
    // A foreign architecture of the third party is not a choice for apt
    // here.
    let env = arch_env("amd64", "i386");
    let idx = env.scan().unwrap();
    assert!(idx
        .security_gate(
            &DISTRO,
            "zesty",
            "amd64",
            NOW,
            std::slice::from_ref(&native)
        )
        .is_ok());
    // An `all` key with a third-party copy for the native architecture
    // given as another word (arm64 system): still found.
    let env = arch_env("all", "arm64");
    let idx = env.scan().unwrap();
    assert_eq!(
        code(idx.security_gate(&DISTRO, "zesty", "arm64", NOW, std::slice::from_ref(&all))),
        Code::OtherOriginSameVersion
    );
    assert!(idx
        .security_gate(&DISTRO, "zesty", "amd64", NOW, std::slice::from_ref(&all))
        .is_ok());
    // A bound list of the distribution with the other architecture is not
    // another origin.
    let env = Env::new();
    let sec = packages_of(&[
        stanza("libmade1", "1.2-3ubuntu0.1", "all", SHA_A),
        stanza("libmade1", "1.2-3ubuntu0.1", "amd64", SHA_B),
    ]);
    put_suite(
        &env,
        "mirror.test_x_dists_zesty-security",
        "Ubuntu",
        "zesty-security",
        "GOOD",
        &sec,
    );
    let idx = env.scan().unwrap();
    assert!(idx
        .security_gate(&DISTRO, "zesty", "amd64", NOW, &[all])
        .is_ok());
    // The native architecture must be one word.
    for bad in ["", "amd64 all", "AMD64", "amd64\n"] {
        let r = idx.security_gate(&DISTRO, "zesty", bad, NOW, std::slice::from_ref(&native));
        assert_eq!(
            r.map(|_| ()).unwrap_err(),
            crate::Refusal::new(Code::NotSecurityOrigin, "native_arch")
        );
    }
}

#[test]
fn a_list_no_inrelease_lists_is_another_origin() {
    let (env, _) = security_env();
    let extra = packages_of(&[stanza("libmade1", "1.2-3ubuntu0.1", "amd64", SHA_A)]);
    env.put("local.test_z_Packages", extra.as_bytes());
    assert_eq!(code(gate(&env, &[key()])), Code::OtherOriginSameVersion);
}

#[test]
fn other_key_claiming_ubuntu_security_is_not_security() {
    let env = Env::new();
    let pk = packages_of(&[stanza("libmade1", "1.2-3ubuntu0.1", "amd64", SHA_A)]);
    put_suite(
        &env,
        "evil.test_x_dists_zesty-security",
        "Ubuntu",
        "zesty-security",
        "OTHER",
        &pk,
    );
    let r = gate(&env, &[key()]);
    assert_eq!(code(r.clone()), Code::NotSecurityOrigin);
    assert_eq!(r.unwrap_err().code.auto_word(), "auto_not_security_origin");
}

#[test]
fn only_updates_is_not_security() {
    let env = Env::new();
    let pk = packages_of(&[stanza("libmade1", "1.2-3ubuntu0.1", "amd64", SHA_A)]);
    put_suite(
        &env,
        "m_dists_zesty-updates",
        "Ubuntu",
        "zesty-updates",
        "GOOD",
        &pk,
    );
    assert_eq!(code(gate(&env, &[key()])), Code::NotSecurityOrigin);
    // A wrong Origin or Codename with the security suite name.
    let env = Env::new();
    put_suite(
        &env,
        "m_dists_zesty-security",
        "Other",
        "zesty-security",
        "GOOD",
        &pk,
    );
    assert_eq!(code(gate(&env, &[key()])), Code::NotSecurityOrigin);
}

#[test]
fn rewritten_packages_list_is_a_mismatch() {
    let (env, pk) = security_env();
    let changed = pk.replace(SHA_A, SHA_B);
    env.put(
        "mirror.test_x_dists_zesty-security_main_binary-amd64_Packages",
        changed.as_bytes(),
    );
    let idx = env.scan().unwrap();
    assert_eq!(idx.packages[0].binding, Binding::Unbound(Unbound::Mismatch));
    let r = idx.security_gate(&DISTRO, "zesty", "amd64", NOW, &[key()]);
    assert_eq!(code(r), Code::Sha256Mismatch);
    assert_eq!(Code::Sha256Mismatch.auto_word(), "auto_sha256_mismatch");
}

#[test]
fn missing_stanza_and_every_key_checked() {
    let (env, _) = security_env();
    let r = gate(&env, &[Key::new("libmade1", "9.9", "amd64")]);
    assert_eq!(code(r), Code::NoStanza);
    let r = gate(
        &env,
        &[key(), Key::new("libmade1", "1.2-3ubuntu0.1", "arm64")],
    );
    let e = r.unwrap_err();
    assert_eq!(e.code, Code::NoStanza);
    assert_eq!(e.detail, "libmade1=1.2-3ubuntu0.1:arm64");
    assert_eq!(e.code.auto_word(), "auto_not_security_origin");
    let ok = gate(
        &env,
        &[key(), Key::new("made-tools", "1.2-3ubuntu0.1", "amd64")],
    )
    .unwrap();
    assert_eq!(ok.len(), 2);
}

#[test]
fn outer_text_is_never_read() {
    // A line before the header, or after the signature, is refused by the
    // frame check before gpgv runs.
    let (env, _) = security_env();
    let name = "mirror.test_x_dists_zesty-security_InRelease";
    let good = std::fs::read(env.lists().join(name)).unwrap();
    let mut before = b"Origin: Ubuntu\n".to_vec();
    before.extend_from_slice(&good);
    env.put(name, &before);
    let fake = Fake::default();
    let r = lists::scan(&env.lists(), &env.gpgv(&fake), &env.opts());
    assert_eq!(code(r), Code::InreleaseMalformed);
    assert!(fake.calls.lock().unwrap().is_empty());
    let mut after = good.clone();
    after.extend_from_slice(b"Suite: zesty-security\n");
    env.put(name, &after);
    assert_eq!(code(env.scan()), Code::InreleaseMalformed);
    // Trailing blank lines and spaces are fine.
    let mut blank = good;
    blank.extend_from_slice(b"\n  \n\t\n");
    env.put(name, &blank);
    env.scan().unwrap();
}

#[test]
fn values_come_from_the_gpgv_output() {
    // The armor header is outside the signed text; a value in the text
    // that gpgv prints is what counts.
    let (env, _) = security_env();
    let idx = env.scan().unwrap();
    let crate::lists::InReleaseState::Signed { verified, release } = &idx.inreleases[0].state
    else {
        panic!("not signed");
    };
    assert_eq!(release.suite.as_deref(), Some("zesty-security"));
    assert_eq!(verified.body_sha256, sha256_hex(&verified.body));
    assert_eq!(verified.signing_fingerprint(), SUB_FPR);
    assert_eq!(verified.signers.len(), 1);
    assert!(verified.ignored.is_empty());
}

// --------------------------------------------------------- malformed

#[test]
fn clearsign_frames() {
    let good = clearsign("Origin: X\n- dash\n", "GOOD");
    clearsign::check(&good).unwrap();
    let s = String::from_utf8(good.clone()).unwrap();
    let bad_cases = [
        format!("-----BEGIN PGP SIGNED MESSAGE-----\n{s}"),
        s.replacen("Hash: SHA512", "Comment: hi", 1),
        s.replacen("- - dash", "-----BEGIN PGP SIGNED MESSAGE-----", 1),
        s.replacen("- - dash", "--x", 1),
        format!("{s}-----BEGIN PGP SIGNATURE-----\nxx\n-----END PGP SIGNATURE-----\n"),
        s.replace('\n', "\r\n"),
        s.replacen("-----END PGP SIGNATURE-----\n", "", 1),
        s.replacen("Hash: SHA512\n\n", "Hash: SHA512\n", 1),
        "-----BEGIN PGP SIGNED MESSAGE-----\n\n-----BEGIN PGP SIGNATURE-----\nA\n-----END PGP SIGNATURE-----\n".to_string(),
    ];
    for b in &bad_cases {
        let r = clearsign::check(b.as_bytes());
        assert_eq!(r.unwrap_err().code, Code::InreleaseMalformed, "{b:?}");
    }
    assert!(clearsign::check(b"\xff\xfe").is_err());
    assert!(clearsign::check(&s.replacen("AAAA", "A\0A", 1).into_bytes()).is_err());
}

#[test]
fn release_duplicates_and_shapes() {
    let ok = release_body("Ubuntu", "zesty-security", "zesty", &[(PKG, b"x")]);
    let rel = release::parse(ok.as_bytes(), ValidUntil::Ignore).unwrap();
    assert_eq!(rel.sha256.get(PKG).unwrap().size, 1);
    assert!(rel.date.is_some());
    let line = format!(" {} 1 {PKG}\n", sha256_hex(b"x"));
    let bad = [
        format!("{ok}Suite: again\n"),
        format!("{ok}suite: again\n"),
        format!("{ok}{line}"),
        ok.replacen("Suite: zesty-security", "Suite: zesty-security\n more", 1),
        ok.replacen("SHA256:", "SHA256: x", 1),
        format!("{ok} {SHA_A} 1\n"),
        format!("{ok} {} 1 a/../b\n", SHA_A),
        format!("{ok} {} 1 /abs\n", SHA_A),
        format!("{ok} {} x path\n", SHA_A),
        format!("{ok} {} 1 path extra\n", SHA_A.to_uppercase()),
        format!("{ok}\nOrigin: second-stanza\n"),
        format!("# comment\n{ok}"),
        format!("{ok}   \n"),
        ok.replacen("Date: Thu, 26 Nov 2026 12:00:00 UTC", "Date: yesterday", 1),
        format!("\u{feff}{ok}"),
        String::new(),
    ];
    for b in &bad {
        let r = release::parse(b.as_bytes(), ValidUntil::Ignore);
        assert_eq!(r.unwrap_err().code, Code::InreleaseMalformed, "{b:?}");
    }
    assert!(release::parse(b"Origin: \xff\n", ValidUntil::Ignore).is_err());
}

#[test]
fn duplicate_suite_in_a_signed_inrelease_fails_the_scan() {
    let env = Env::new();
    let pk = packages_of(&[stanza("libmade1", "1.2-3ubuntu0.1", "amd64", SHA_A)]);
    let body = format!(
        "{}Suite: zesty-security\n",
        release_body("Ubuntu", "zesty-updates", "zesty", &[(PKG, pk.as_bytes())])
    );
    env.put(
        "m_dists_zesty-security_InRelease",
        &clearsign(&body, "GOOD"),
    );
    env.put(
        "m_dists_zesty-security_main_binary-amd64_Packages",
        pk.as_bytes(),
    );
    let r = env.scan().unwrap_err();
    assert_eq!(r.code, Code::InreleaseMalformed);
    assert_eq!(r.code.auto_word(), "auto_inrelease_malformed");
    assert!(r.detail.starts_with("m_dists_zesty-security_InRelease:"));
}

#[test]
fn valid_until_flag() {
    let mut body = release_body("Ubuntu", "zesty-security", "zesty", &[]);
    body.push_str("Valid-Until: Fri, 27 Nov 2026 12:00:00 UTC\n");
    let until = crate::date::parse("Fri, 27 Nov 2026 12:00:00 UTC").unwrap();
    release::parse(body.as_bytes(), ValidUntil::Ignore).unwrap();
    release::parse(body.as_bytes(), ValidUntil::Enforce { now: until }).unwrap();
    let r = release::parse(body.as_bytes(), ValidUntil::Enforce { now: until + 1 });
    assert_eq!(r.unwrap_err().code, Code::InreleaseExpired);
    // Through a scan.
    let env = Env::new();
    env.put(
        "m_dists_zesty-security_InRelease",
        &clearsign(&body, "GOOD"),
    );
    let mut o = env.opts();
    o.valid_until = ValidUntil::Enforce { now: until + 1 };
    let fake = Fake::default();
    let r = lists::scan(&env.lists(), &env.gpgv(&fake), &o);
    assert_eq!(code(r), Code::InreleaseExpired);
    env.scan().unwrap();
}

#[test]
fn packages_strictness() {
    let good = stanza("libmade1", "1:1.2-3", "all", SHA_A);
    let all = packages::parse(good.as_bytes(), &|_| true).unwrap();
    let info = all.get(&Key::new("libmade1", "1:1.2-3", "all")).unwrap();
    assert_eq!(info.size, 1234);
    assert_eq!(info.priority.as_deref(), Some("optional"));
    assert!(!info.essential && !info.protected);
    let flags = good.replacen(
        "Priority: optional\n",
        "Priority: required\nEssential: yes\nProtected: yes\n",
        1,
    );
    let f = packages::parse(flags.as_bytes(), &|_| true).unwrap();
    let i = f.values().next().unwrap();
    assert!(i.essential && i.protected);
    // No Source: the package is its own source.
    let nosrc = good.replacen("Source: libmade1-src (1:1.2-3)\n", "", 1);
    let n = packages::parse(nosrc.as_bytes(), &|_| true).unwrap();
    assert_eq!(n.values().next().unwrap().source, "libmade1");
    assert_eq!(n.values().next().unwrap().source_version, None);
    let bad = [
        format!("{good}Package: again\n"),
        format!("{good}\n{good}"),
        good.replacen("SHA256: ", "SHA256: x", 1),
        good.replacen(&format!("SHA256: {SHA_A}\n"), "", 1),
        good.replacen("Size: 1234", "Size: 12a", 1),
        good.replacen("Essential", "X", 1)
            .replacen("Priority: optional", "Essential: maybe", 1),
        good.replacen("Package: libmade1", "Package: LibMade", 1),
        good.replacen("Version: 1:1.2-3", "Version: v1", 1),
        good.replacen("Architecture: all", "Architecture: AMD64", 1),
        good.replacen("(1:1.2-3)", "1:1.2-3", 1),
        good.replacen("Filename: pool", "Filename: ../pool", 1),
        good.replacen(" more\n", "  \n", 1),
        good.replacen(" more\n", " a\rb\n", 1),
        format!(" orphan\n{good}"),
        format!("#c\n{good}"),
        good.replacen("Package:", "Package", 1),
    ];
    for b in &bad {
        assert!(packages::parse(b.as_bytes(), &|_| true).is_err(), "{b:?}");
    }
    assert!(packages::parse(b"Package: \xc3\x28\n", &|_| true).is_err());
    // Filtered: other names are checked but not kept.
    let two = format!("{good}\n{}", stanza("other", "1", "all", SHA_B));
    let only = packages::parse(two.as_bytes(), &|n| n == "other").unwrap();
    assert_eq!(only.len(), 1);
    assert!(packages::parse(format!("{two}\n{two}").as_bytes(), &|n| n == "x").is_err());
    // Empty list.
    assert!(packages::parse(b"", &|_| true).unwrap().is_empty());
}

#[test]
fn deb822_limits() {
    let lim = deb822::Limits {
        max_stanzas: 1,
        max_fields: 2,
        max_line: 10,
    };
    let run = |t: &str| deb822::for_each_stanza(t, lim, |_| Ok::<(), &str>(()), |b| b);
    assert!(run("A: b\n").is_ok());
    assert_eq!(run("A: b\n\nC: d\n"), Err("too_many_stanzas"));
    assert_eq!(run("A: b\nB: c\nC: d\n"), Err("too_many_fields"));
    assert_eq!(run("A: 0123456789\n"), Err("line_too_long"));
    assert_eq!(run("-A: b\n"), Err("bad_field_name"));
}

// ------------------------------------------------------ unreadable lists

#[test]
fn compressed_or_odd_lists_fail_the_scan() {
    for name in [
        "ppa.test_y_dists_zesty_main_binary-amd64_Packages.lz4",
        "ppa.test_y_dists_zesty_main_binary-amd64_Packages.gz",
        "ppa.test_y_dists_zesty_main_binary-amd64_Packages.xz",
        "ppa.test_y_dists_zesty_main_binary-amd64_Packages.diff_Index",
        "ppa.test_y_dists_zesty_main_binary-amd64_Release",
    ] {
        let (env, _) = security_env();
        env.put(name, b"whatever");
        let r = env.scan().unwrap_err();
        assert_eq!(r.code, Code::ListsUnreadable, "{name}");
        assert_eq!(r.code.auto_word(), "auto_lists_unreadable");
        assert!(r.detail.starts_with(name));
    }
    // Plain names with compressed contents.
    for magic in [
        &b"\xfd7zXZ\x00rest"[..],
        b"\x1f\x8brest",
        b"\x28\xb5\x2f\xfdz",
    ] {
        let (env, _) = security_env();
        env.put("ppa.test_y_dists_zesty_main_binary-amd64_Packages", magic);
        assert_eq!(code(env.scan()), Code::ListsUnreadable);
    }
    // A list that does not parse.
    let (env, _) = security_env();
    env.put(
        "ppa.test_y_dists_zesty_main_binary-amd64_Packages",
        b"Package libmade1\n",
    );
    assert_eq!(code(env.scan()), Code::ListsUnreadable);
}

#[test]
fn other_files_are_ignored() {
    let (env, _) = security_env();
    for name in [
        "mirror.test_x_dists_zesty-security_main_i18n_Translation-en",
        "mirror.test_x_dists_zesty-security_main_dep11_Components-amd64.yml.gz",
        "mirror.test_x_dists_zesty-security_main_source_Sources",
        "mirror.test_x_dists_old_Release",
        "mirror.test_x_dists_old_Release.gpg",
        "lock",
    ] {
        env.put(name, b"\x1f\x8bnot read");
    }
    std::fs::create_dir(env.lists().join("partial")).unwrap();
    gate(&env, &[key()]).unwrap();
}

#[test]
fn links_owners_modes_and_caps() {
    // A symlinked Packages list.
    let (env, pk) = security_env();
    let name = "mirror.test_x_dists_zesty-security_main_binary-amd64_Packages";
    let real = env.root.join("real-packages");
    env.write_mode(&real, pk.as_bytes(), 0o644);
    std::fs::remove_file(env.lists().join(name)).unwrap();
    symlink(&real, env.lists().join(name)).unwrap();
    let r = env.scan().unwrap_err();
    assert_eq!(
        (r.code, r.detail.as_str()),
        (Code::ListsUnreadable, &*format!("{name}:link"))
    );

    // A symlinked InRelease.
    let (env, _) = security_env();
    let ir = "mirror.test_x_dists_zesty-security_InRelease";
    let real = env.root.join("real-inrelease");
    std::fs::rename(env.lists().join(ir), &real).unwrap();
    symlink(&real, env.lists().join(ir)).unwrap();
    assert_eq!(code(env.scan()), Code::ListsUnreadable);

    // A group-writable list.
    let (env, _) = security_env();
    std::fs::set_permissions(
        env.lists().join(name),
        std::fs::Permissions::from_mode(0o664),
    )
    .unwrap();
    let r = env.scan().unwrap_err();
    assert_eq!(r.detail, format!("{name}:writable"));

    // The wrong owner (the expected one is another uid).
    let (env, _) = security_env();
    let fake = Fake::default();
    let mut o = env.opts();
    o.owner = env.uid.wrapping_add(1);
    let r = lists::scan(&env.lists(), &env.gpgv(&fake), &o).unwrap_err();
    assert_eq!(
        (r.code, r.detail.as_str()),
        (Code::ListsUnreadable, ".:wrong_owner")
    );

    // A lists directory reached through a link.
    let (env, _) = security_env();
    let link = env.root.join("lists-link");
    symlink(env.lists(), &link).unwrap();
    let fake = Fake::default();
    let r = lists::scan(&link, &env.gpgv(&fake), &env.opts()).unwrap_err();
    assert_eq!(r.detail, ".:link");

    // Size caps.
    let (env, _) = security_env();
    let fake = Fake::default();
    let mut o = env.opts();
    o.max_packages = 10;
    let r = lists::scan(&env.lists(), &env.gpgv(&fake), &o).unwrap_err();
    assert_eq!(r.detail, format!("{name}:too_large"));
    let mut o = env.opts();
    o.max_inrelease = 10;
    let r = lists::scan(&env.lists(), &env.gpgv(&fake), &o).unwrap_err();
    assert_eq!(r.detail, format!("{ir}:too_large"));
}

#[test]
fn keyring_checks() {
    let (env, _) = security_env();
    let fake = Fake::default();
    let g = env.gpgv(&fake);
    let facts = g.check_keyring().unwrap();
    assert_eq!(facts.sha256, sha256_hex(b"made-up keyring"));
    // Wrong owner.
    let other = Gpgv::with_paths(
        &fake,
        Path::new("/fixed/gpgv"),
        &env.keyring(),
        &env.home(),
        env.uid.wrapping_add(1),
        env.uid,
        Duration::from_secs(1),
    );
    let r = lists::scan(&env.lists(), &other, &env.opts()).unwrap_err();
    assert_eq!(
        (r.code, r.detail.as_str()),
        // The parent directory is checked first, with the same owner.
        (Code::KeyringUnsafe, "dir_wrong_owner")
    );
    assert_eq!(r.code.auto_word(), "auto_keyring_unsafe");
    // Writable by others.
    std::fs::set_permissions(env.keyring(), std::fs::Permissions::from_mode(0o646)).unwrap();
    assert_eq!(code(env.scan()), Code::KeyringUnsafe);
    // A link.
    std::fs::set_permissions(env.keyring(), std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::rename(env.keyring(), env.root.join("k2")).unwrap();
    symlink(env.root.join("k2"), env.keyring()).unwrap();
    // Refused, never followed, even when the link and its target are the
    // owner's (as `/usr/share/keyrings/debian-archive-keyring.gpg` is a
    // link to the `.pgp` file on Debian 13, whose row therefore names the
    // `.pgp` file itself).
    let r = env.scan().unwrap_err();
    assert_eq!((r.code, r.detail.as_str()), (Code::KeyringUnsafe, "link"));
    std::fs::remove_file(env.keyring()).unwrap();
    std::fs::rename(env.root.join("k2"), env.keyring()).unwrap();
    assert!(env.scan().is_ok());
}

#[test]
fn keyring_directory_checks() {
    let (env, _) = security_env();
    let fake = Fake::default();
    // The parent directory writable by others.
    std::fs::set_permissions(&env.root, std::fs::Permissions::from_mode(0o757)).unwrap();
    let r = env.gpgv(&fake).check_keyring().unwrap_err();
    assert_eq!(
        (r.code, r.detail.as_str()),
        (Code::KeyringUnsafe, "dir_writable")
    );
    std::fs::set_permissions(&env.root, std::fs::Permissions::from_mode(0o775)).unwrap();
    assert_eq!(
        env.gpgv(&fake).check_keyring().unwrap_err().detail,
        "dir_writable"
    );
    std::fs::set_permissions(&env.root, std::fs::Permissions::from_mode(0o755)).unwrap();
    // The parent directory of another owner.
    let other = Gpgv::with_paths(
        &fake,
        Path::new("/fixed/gpgv"),
        Path::new("/keyring.gpg"),
        &env.home(),
        env.uid.wrapping_add(1),
        env.uid,
        Duration::from_secs(1),
    );
    let r = other.check_keyring().unwrap_err();
    assert_eq!(r.code, Code::KeyringUnsafe);
    assert!(r.detail.starts_with("dir_"), "{}", r.detail);
    // The keyring reached through a linked directory.
    std::fs::create_dir(env.root.join("kdir")).unwrap();
    std::fs::set_permissions(
        env.root.join("kdir"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    std::fs::copy(env.keyring(), env.root.join("kdir").join("k.gpg")).unwrap();
    symlink(env.root.join("kdir"), env.root.join("klink")).unwrap();
    let linked = Gpgv::with_paths(
        &fake,
        Path::new("/fixed/gpgv"),
        &env.root.join("klink").join("k.gpg"),
        &env.home(),
        env.uid,
        env.uid,
        Duration::from_secs(1),
    );
    let r = linked.check_keyring().unwrap_err();
    assert_eq!(
        (r.code, r.detail.as_str()),
        (Code::KeyringUnsafe, "dir_link")
    );
    let direct = Gpgv::with_paths(
        &fake,
        Path::new("/fixed/gpgv"),
        &env.root.join("kdir").join("k.gpg"),
        &env.home(),
        env.uid,
        env.uid,
        Duration::from_secs(1),
    );
    assert!(direct.check_keyring().is_ok());
}

// ------------------------------------------------------------- gpgv

fn verify_token(token: &str) -> Result<Verification, crate::Refusal> {
    let env = Env::new();
    let fake = Fake::default();
    env.gpgv(&fake).verify(&clearsign("Origin: X\n", token))
}

#[test]
fn gpgv_answers() {
    assert!(matches!(
        verify_token("GOOD"),
        Ok(Verification::Verified(_))
    ));
    assert_eq!(
        verify_token("OTHER").unwrap(),
        Verification::Rejected("no_pubkey")
    );
    assert_eq!(
        verify_token("BAD").unwrap(),
        Verification::Rejected("bad_sig")
    );
    for (t, c, w) in [
        ("TWICE", Code::InreleaseMalformed, "status_duplicate_signer"),
        ("EXPSIG", Code::InreleaseMalformed, "status_rejecting"),
        ("NOBODY", Code::GpgvFailed, "no_signed_text"),
        ("BROKEN", Code::GpgvFailed, "exit_status"),
        ("KILLED", Code::GpgvFailed, "killed"),
        ("TIMEOUT", Code::GpgvFailed, "timeout"),
        ("HUGE", Code::GpgvFailed, "output_too_large"),
        ("SPAWN", Code::GpgvFailed, "spawn"),
    ] {
        let r = verify_token(t).unwrap_err();
        assert_eq!((r.code, r.detail.as_str()), (c, w), "{t}");
    }
    assert_eq!(Code::GpgvFailed.auto_word(), "auto_gpgv_failed");
}

#[test]
fn gpgv_status_rules() {
    // Status-like lines inside the signed text count for nothing.
    let env = Env::new();
    let fake = Fake::default();
    let inside = "Origin: X\n[GNUPG:] BADSIG 11 x\n[GNUPG:] NEWSIG\n";
    assert!(matches!(
        env.gpgv(&fake).verify(&clearsign(inside, "GOOD")),
        Ok(Verification::Verified(_))
    ));
    assert!(matches!(
        verify_token("FULLKEYID"),
        Ok(Verification::Verified(_))
    ));
    assert_eq!(
        verify_token("NODATAONE").unwrap(),
        Verification::Rejected("no_data")
    );
    for (t, c, w) in [
        // A printed text that is not the file's signed text.
        ("STDOUTBAD", Code::GpgvFailed, "signed_text_mismatch"),
        ("STDOUTONLY", Code::InreleaseMalformed, "status_group_shape"),
        ("SPLIT", Code::InreleaseMalformed, "status_unknown_keyword"),
        ("NONEWLINE", Code::InreleaseMalformed, "status_group_shape"),
        (
            "NEWSIGTWICE",
            Code::InreleaseMalformed,
            "status_group_shape",
        ),
        ("EXPKEYZERO", Code::InreleaseMalformed, "status_group_shape"),
        ("NODATAZERO", Code::InreleaseMalformed, "status_rejecting"),
        (
            "UNEXPECTEDZERO",
            Code::InreleaseMalformed,
            "status_rejecting",
        ),
        ("BADARMORZERO", Code::InreleaseMalformed, "status_rejecting"),
        ("FAILUREZERO", Code::InreleaseMalformed, "status_rejecting"),
        ("ERRORZERO", Code::InreleaseMalformed, "status_rejecting"),
        ("FAILUREONE", Code::GpgvFailed, "failure"),
        ("OTHERKEYID", Code::InreleaseMalformed, "goodsig_keyid"),
        ("BINARYCLASS", Code::InreleaseMalformed, "validsig_class"),
    ] {
        let r = verify_token(t).unwrap_err();
        assert_eq!((r.code, r.detail.as_str()), (c, w), "{t}");
    }
}

#[test]
fn a_rejected_signature_never_hands_out_the_printed_text() {
    let body = "Origin: Ubuntu\nSuite: zesty-security\nCodename: zesty\n";
    // verify(): a rejection carries a fixed word only, an error a fixed
    // detail; neither holds the bytes gpgv printed.
    for (t, want) in [
        ("BADBODYONE", Ok(Verification::Rejected("bad_sig"))),
        ("ERRBODYTWO", Ok(Verification::Rejected("no_pubkey"))),
        ("BADJUNKONE", Ok(Verification::Rejected("bad_sig"))),
        (
            "BADBODYZERO",
            Err(crate::Refusal::new(
                Code::InreleaseMalformed,
                "status_rejecting",
            )),
        ),
    ] {
        let env = Env::new();
        let fake = Fake::default();
        let r = env.gpgv(&fake).verify(&clearsign(body, t));
        assert_eq!(r, want, "{t}");
        assert!(!format!("{r:?}").contains("zesty"), "{t}");
    }
    // judge() on the same runs, with the whole text on stdout.
    for status in [Some(1), Some(2), Some(0)] {
        let out = RunOutput {
            status,
            stdout: body.as_bytes().to_vec(),
            stderr: b"[GNUPG:] NEWSIG\n[GNUPG:] BADSIG 1111111111111111 x\n".to_vec(),
        };
        let r = gpgv::judge(out);
        assert!(!matches!(r, Ok(Verification::Verified(_))), "{status:?}");
        assert!(!format!("{r:?}").contains("zesty"), "{status:?}");
    }
    // Downstream: an InRelease claiming the security suite but rejected
    // by gpgv binds nothing, and its printed text is never parsed (the
    // junk one would fail the whole scan if it were).
    let pk = packages_of(&[stanza("libmade1", "1.2-3ubuntu0.1", "amd64", SHA_A)]);
    for t in ["BADBODYONE", "ERRBODYTWO", "BADJUNKONE"] {
        let env = Env::new();
        put_suite(
            &env,
            "mirror.test_x_dists_zesty-security",
            "Ubuntu",
            "zesty-security",
            t,
            &pk,
        );
        let idx = env.scan().unwrap();
        assert!(
            matches!(idx.inreleases[0].state, lists::InReleaseState::Rejected(_)),
            "{t}"
        );
        assert_eq!(
            idx.packages[0].binding,
            Binding::Unbound(Unbound::NotListed),
            "{t}"
        );
        assert_eq!(
            code(idx.security_gate(&DISTRO, "zesty", "amd64", NOW, &[key()])),
            Code::NotSecurityOrigin,
            "{t}"
        );
        assert_eq!(
            code(idx.chain(
                &key(),
                Deb::Sha256 {
                    sha256: SHA_A,
                    size: None
                }
            )),
            Code::NoStanza,
            "{t}"
        );
    }
    // Exit 0 with BADSIG fails the whole scan before any parse.
    let env = Env::new();
    put_suite(
        &env,
        "mirror.test_x_dists_zesty-security",
        "Ubuntu",
        "zesty-security",
        "BADBODYZERO",
        &pk,
    );
    let r = env.scan().unwrap_err();
    assert_eq!(
        (r.code, r.detail.as_str()),
        (
            Code::InreleaseMalformed,
            "mirror.test_x_dists_zesty-security_InRelease:status_rejecting"
        )
    );
}

/// A reader that gives some bytes and then fails.
struct FailsMidway(usize);

impl std::io::Read for FailsMidway {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.0 == 0 {
            return Err(std::io::Error::other("cut"));
        }
        let n = self.0.min(buf.len()).min(3);
        buf[..n].fill(b'x');
        self.0 -= n;
        Ok(n)
    }
}

#[test]
fn a_read_error_on_a_pipe_is_an_error() {
    assert_eq!(
        gpgv::read_capped(Some(FailsMidway(7)), 100).unwrap_err(),
        RunError::Io
    );
    assert_eq!(
        gpgv::read_capped(Some(&b"whole"[..]), 100).unwrap(),
        b"whole".to_vec()
    );
    assert!(gpgv::read_capped(None::<&[u8]>, 100).unwrap().is_empty());
    assert_eq!(RunError::Io.word(), "io");
}

#[test]
fn gpgv_failure_fails_the_scan() {
    let env = Env::new();
    let pk = packages_of(&[stanza("libmade1", "1.2-3ubuntu0.1", "amd64", SHA_A)]);
    put_suite(
        &env,
        "m_dists_zesty-security",
        "Ubuntu",
        "zesty-security",
        "TIMEOUT",
        &pk,
    );
    let r = env.scan().unwrap_err();
    assert_eq!(r.code, Code::GpgvFailed);
    assert_eq!(r.detail, "m_dists_zesty-security_InRelease:timeout");
}

#[test]
fn gpgv_homedir_base_must_be_private() {
    let env = Env::new();
    let fake = Fake::default();
    let doc = clearsign("Origin: X\n", "GOOD");
    // Something left in the base does not reach the call.
    std::fs::write(env.home().join("left"), b"x").unwrap();
    assert!(matches!(
        env.gpgv(&fake).verify(&doc),
        Ok(Verification::Verified(_))
    ));
    std::fs::remove_file(env.home().join("left")).unwrap();
    std::fs::set_permissions(env.home(), std::fs::Permissions::from_mode(0o750)).unwrap();
    let r = env.gpgv(&fake).verify(&doc).unwrap_err();
    assert_eq!(
        (r.code, r.detail.as_str()),
        (Code::GpgvFailed, "homedir_wrong_mode")
    );
    std::fs::set_permissions(env.home(), std::fs::Permissions::from_mode(0o700)).unwrap();
    // The base reached through a link.
    let real = env.root.join("home-real");
    std::fs::rename(env.home(), &real).unwrap();
    symlink(&real, env.home()).unwrap();
    let r = env.gpgv(&fake).verify(&doc).unwrap_err();
    assert_eq!(r.detail, "homedir_link");
    std::fs::remove_file(env.home()).unwrap();
    std::fs::rename(&real, env.home()).unwrap();
    assert_eq!(fake.calls.lock().unwrap().len(), 1);
}

#[test]
fn gpgv_that_writes_its_home_does_not_break_the_next_call() {
    let env = Env::new();
    let fake = Fake::default();
    let g = env.gpgv(&fake);
    let doc = clearsign("Origin: X\n", "WRITES");
    for _ in 0..3 {
        assert!(matches!(g.verify(&doc), Ok(Verification::Verified(_))));
        assert_eq!(std::fs::read_dir(env.home()).unwrap().count(), 0);
    }
    let calls = fake.calls.lock().unwrap();
    assert_eq!(calls.len(), 3);
    // Each call had its own home directory.
    let homes: BTreeSet<&String> = calls.iter().map(|(_, a, _)| &a[1]).collect();
    assert_eq!(homes.len(), 3);
}

#[test]
fn system_runner_is_bounded_and_clean() {
    let cat = Path::new("/bin/cat");
    let inv = |program: &'static Path, args: &'static [String], stdin: &'static [u8], ms, max| {
        SystemRunner.run(&Invocation {
            program,
            args,
            stdin,
            timeout: Duration::from_millis(ms),
            max_output: max,
        })
    };
    let out = inv(cat, &[], b"same bytes", 5000, 100).unwrap();
    assert_eq!(
        (out.status, out.stdout.as_slice()),
        (Some(0), &b"same bytes"[..])
    );
    assert_eq!(
        inv(cat, &[], b"0123456789", 5000, 4).unwrap_err(),
        RunError::TooLarge
    );
    // The environment is empty.
    let env = inv(Path::new("/usr/bin/env"), &[], b"", 5000, 4096).unwrap();
    assert!(
        env.stdout.is_empty(),
        "{:?}",
        String::from_utf8_lossy(&env.stdout)
    );
    // A child that does not finish is killed at the deadline.
    static SLEEP: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    let args = SLEEP.get_or_init(|| vec!["30".to_string()]);
    let started = std::time::Instant::now();
    let r = SystemRunner.run(&Invocation {
        program: Path::new("/bin/sleep"),
        args,
        stdin: b"",
        timeout: Duration::from_millis(200),
        max_output: 10,
    });
    assert_eq!(r.unwrap_err(), RunError::Timeout);
    assert!(started.elapsed() < Duration::from_secs(10));
    assert_eq!(
        inv(Path::new("/nonexistent/gpgv"), &[], b"", 1000, 10).unwrap_err(),
        RunError::Spawn
    );
}

#[test]
fn dropped_runner_checks_the_childs_credentials() {
    let me = std::fs::metadata("/proc/self").unwrap();
    let (uid, gid) = (me.uid(), me.gid());
    let ok = DroppedRunner { uid, gid };
    let inv = Invocation {
        program: Path::new("/bin/cat"),
        args: &[],
        stdin: b"same bytes",
        timeout: Duration::from_secs(5),
        max_output: 100,
    };
    // Its own ids: the child runs (an unprivileged test cannot give it
    // others), unless this test itself holds capabilities (as root),
    // which the child would keep: then it is refused.
    let own = std::fs::read_to_string("/proc/self/status").unwrap();
    let capless = own
        .lines()
        .filter(|l| {
            ["CapInh:", "CapPrm:", "CapEff:", "CapAmb:"]
                .iter()
                .any(|k| l.starts_with(k))
        })
        .all(|l| {
            l.split_whitespace()
                .nth(1)
                .is_some_and(|v| v.bytes().all(|b| b == b'0'))
        });
    if capless {
        let out = ok.run(&inv).unwrap();
        assert_eq!(out.stdout, b"same bytes");
        // Another uid without CAP_SETUID: setuid(2) in the child says
        // EPERM before exec, which is its own word, not "spawn".
        let other = DroppedRunner {
            uid: uid.wrapping_add(1),
            gid,
        };
        assert_eq!(other.run(&inv).unwrap_err(), RunError::DropFailed);
        assert_eq!(RunError::DropFailed.word(), "drop_failed");
    } else {
        assert_eq!(ok.run(&inv).unwrap_err(), RunError::NotDropped);
    }
    assert_eq!(RunError::NotDropped.word(), "child_not_dropped");
    // The status text rules (proc(5)).
    let text = |u: &str, g: &str, groups: &str| {
        format!(
            "Name:\tgpgv\nUid:\t{u}\nGid:\t{g}\nGroups:\t{groups}\n\
             CapInh:\t0000000000000000\nCapPrm:\t0000000000000000\n\
             CapEff:\t0000000000000000\nCapBnd:\t000001ffffffffff\n\
             CapAmb:\t0000000000000000\n"
        )
    };
    let good = text("995\t995\t995\t995", "994\t994\t994\t994", "");
    assert!(gpgv::credentials_dropped(&good, 995, 994, true));
    for bad in [
        text("995\t0\t995\t995", "994\t994\t994\t994", ""),
        text("995\t995\t995\t995", "994\t994\t0\t994", ""),
        text("995\t995\t995", "994\t994\t994\t994", ""),
        text("995\t995\t995\t995", "994\t994\t994\t994", "0 4"),
        text("995\t995\t995\tx", "994\t994\t994\t994", ""),
        good.replace("Groups:\t\n", ""),
        format!("{good}Uid:\t995\t995\t995\t995\n"),
        // Any capability left: refused.
        good.replace("CapEff:\t0000000000000000", "CapEff:\t0000000000000001"),
        good.replace("CapPrm:\t0000000000000000", "CapPrm:\t0000000000200000"),
        good.replace("CapAmb:\t0000000000000000", "CapAmb:\t0000000000000080"),
        good.replace("CapInh:\t0000000000000000", "CapInh:\t0000000000000400"),
        good.replace("CapInh:\t0000000000000000\n", ""),
        // A set missing, repeated, or not a number.
        good.replace("CapEff:\t0000000000000000\n", ""),
        format!("{good}CapAmb:\t0000000000000000\n"),
        good.replace("CapPrm:\t0000000000000000", "CapPrm:\t"),
        good.replace("CapPrm:\t0000000000000000", "CapPrm:\t-0"),
    ] {
        assert!(!gpgv::credentials_dropped(&bad, 995, 994, true), "{bad:?}");
    }
    // Groups count only when this process is root.
    let grouped = text("995\t995\t995\t995", "994\t994\t994\t994", "27");
    assert!(gpgv::credentials_dropped(&grouped, 995, 994, false));
}

#[test]
fn a_home_given_to_another_user_below_a_root_base() {
    let env = Env::new();
    let d = crate::distro("ubuntu", "24.04").unwrap();
    let gid = std::fs::metadata(env.home()).unwrap().gid();
    std::fs::set_permissions(env.home(), std::fs::Permissions::from_mode(0o711)).unwrap();
    let base = |owner: u32, group: Option<u32>, mode: u32| {
        Gpgv::system_in(d, &env.home(), env.uid).giving_home(owner, group, mode, gid)
    };
    let g = base(env.uid, None, 0o711);
    let home = g.try_home().unwrap();
    assert_eq!(home.parent(), Some(env.home().as_path()));
    assert!(!home.exists());
    // The home stays the base owner's, of the child's group, 0750: the
    // child may read and search it, never write to it.
    let facts = g
        .with_home(|h| {
            let m = std::fs::symlink_metadata(h).unwrap();
            (m.uid(), m.gid(), m.mode() & 0o7777, m.file_type().is_dir())
        })
        .unwrap();
    assert_eq!(facts, (env.uid, gid, gpgv::DROPPED_HOME_MODE, true));
    assert_eq!(gpgv::DROPPED_HOME_MODE, 0o750);
    // The base's exact mode is the caller's.
    let strict = base(env.uid, None, 0o700);
    assert_eq!(strict.try_home().unwrap_err().detail, "homedir_wrong_mode");
    // The base's owner too.
    let other = base(env.uid.wrapping_add(1), None, 0o711);
    assert_eq!(other.try_home().unwrap_err().detail, "homedir_wrong_owner");
    // And, when asked for, the base's group.
    let wrong_group = base(env.uid, Some(gid.wrapping_add(1)), 0o711);
    assert_eq!(
        wrong_group.try_home().unwrap_err().detail,
        "homedir_wrong_group"
    );
    std::fs::set_permissions(env.home(), std::fs::Permissions::from_mode(0o710)).unwrap();
    assert!(base(env.uid, Some(gid), 0o710).try_home().is_ok());
    std::fs::set_permissions(env.home(), std::fs::Permissions::from_mode(0o711)).unwrap();
    // A group the call cannot give the home (not root, not one of its
    // own): refused.
    if env.uid != 0 {
        let r = g
            .clone()
            .giving_home(env.uid, None, 0o711, 4_000_000_000)
            .try_home()
            .unwrap_err();
        assert_eq!(r.detail, "homedir_chown");
    }
    assert_eq!(std::fs::read_dir(env.home()).unwrap().count(), 0);
}

#[test]
fn what_is_left_in_a_home_is_removed_whatever_its_modes() {
    let env = Env::new();
    let d = crate::distro("ubuntu", "24.04").unwrap();
    let gid = std::fs::metadata(env.home()).unwrap().gid();
    std::fs::set_permissions(env.home(), std::fs::Permissions::from_mode(0o711)).unwrap();
    let g = Gpgv::system_in(d, &env.home(), env.uid).giving_home(env.uid, None, 0o711, gid);
    g.with_home(|h| {
        // A nested tree as another user would leave it: directories its
        // owner may not write (0500 stands for "not ours"), a file and a
        // link in each.
        let a = h.join("a");
        let b = a.join("b");
        std::fs::create_dir_all(&b).unwrap();
        std::fs::write(a.join("f"), b"x").unwrap();
        std::fs::write(b.join("g"), b"y").unwrap();
        std::os::unix::fs::symlink("/", b.join("l")).unwrap();
        for dir in [&b, &a] {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        }
    })
    .unwrap();
    assert_eq!(g.homedir_leftovers(), 0);
    assert_eq!(std::fs::read_dir(env.home()).unwrap().count(), 0);
}

// ------------------------------------------------------------- chain

#[test]
fn chain_over_the_scan() {
    let (env, _) = security_env();
    let idx = env.scan().unwrap();
    let ev = idx
        .chain(
            &key(),
            Deb::Sha256 {
                sha256: SHA_A,
                size: Some(1234),
            },
        )
        .unwrap();
    assert_eq!(ev.origin.suite.as_deref(), Some("zesty-security"));
    let r = idx.chain(
        &key(),
        Deb::Sha256 {
            sha256: SHA_B,
            size: None,
        },
    );
    assert_eq!(code(r), Code::Sha256Mismatch);
    let r = idx.chain(
        &key(),
        Deb::Sha256 {
            sha256: SHA_A,
            size: Some(1),
        },
    );
    assert_eq!(code(r), Code::Sha256Mismatch);
    let r = idx.chain(&Key::new("absent", "1", "amd64"), Deb::Bytes(b"x"));
    assert_eq!(code(r), Code::NoStanza);
}

#[test]
fn chain_from_deb_bytes_and_kept_bytes() {
    let env = Env::new();
    let deb = b"a made-up deb".to_vec();
    let st = stanza("libmade1", "1.2-3ubuntu0.1", "amd64", &sha256_hex(&deb)).replacen(
        "Size: 1234",
        &format!("Size: {}", deb.len()),
        1,
    );
    let pk = packages_of(&[st]);
    let body = release_body("Ubuntu", "zesty-security", "zesty", &[(PKG, pk.as_bytes())]);
    let ir = clearsign(&body, "GOOD");
    let fake = Fake::default();
    let g = env.gpgv(&fake);
    let ev = lists::verify_chain_bytes(
        &g,
        &ir,
        pk.as_bytes(),
        PKG,
        &key(),
        Deb::Bytes(&deb),
        ValidUntil::Ignore,
    )
    .unwrap();
    assert_eq!(ev.origin.inrelease_file, None);
    assert_eq!(ev.origin.inrelease_sha256, sha256_hex(&ir));
    assert_eq!(ev.origin.packages_file, PKG);
    let run = |ir: &[u8], pk: &[u8], path: &str, deb: &[u8]| {
        lists::verify_chain_bytes(
            &g,
            ir,
            pk,
            path,
            &key(),
            Deb::Bytes(deb),
            ValidUntil::Ignore,
        )
    };
    assert_eq!(
        code(run(&ir, pk.as_bytes(), PKG, b"another deb")),
        Code::Sha256Mismatch
    );
    let changed = pk.replace("made-up package", "made-up packagf");
    assert_eq!(
        code(run(&ir, changed.as_bytes(), PKG, &deb)),
        Code::Sha256Mismatch
    );
    assert_eq!(
        code(run(&ir, pk.as_bytes(), "main/binary-arm64/Packages", &deb)),
        Code::Sha256Mismatch
    );
    let unsigned = clearsign(&body, "OTHER");
    let r = run(&unsigned, pk.as_bytes(), PKG, &deb).unwrap_err();
    assert_eq!(
        (r.code, r.detail.as_str()),
        (Code::InreleaseNotSigned, "no_pubkey")
    );
    let other = packages_of(&[stanza("other", "1", "all", SHA_A)]);
    let body2 = release_body(
        "Ubuntu",
        "zesty-security",
        "zesty",
        &[(PKG, other.as_bytes())],
    );
    let r = run(&clearsign(&body2, "GOOD"), other.as_bytes(), PKG, &deb);
    assert_eq!(code(r), Code::NoStanza);
}

#[test]
fn names_filter_and_kept_bytes() {
    let (env, pk) = security_env();
    let fake = Fake::default();
    let mut o = env.opts();
    o.keep_bytes = true;
    o.names = Some(BTreeSet::from(["made-tools".to_string()]));
    let idx = lists::scan(&env.lists(), &env.gpgv(&fake), &o).unwrap();
    assert_eq!(idx.packages[0].stanzas.len(), 1);
    assert_eq!(idx.packages[0].bytes.as_deref(), Some(pk.as_bytes()));
    assert!(idx.inreleases[0].bytes.is_some());
    assert!(matches!(idx.packages[0].binding, Binding::Bound { .. }));
}

#[test]
fn a_name_claimed_twice_binds_to_neither() {
    // "a_b" + "_main/binary-amd64/Packages" and "a" + "_b_main/..." give
    // the same list name.
    let env = Env::new();
    let pk = packages_of(&[stanza("libmade1", "1.2-3ubuntu0.1", "amd64", SHA_A)]);
    let b1 = release_body("Ubuntu", "zesty-security", "zesty", &[(PKG, pk.as_bytes())]);
    let b2 = release_body(
        "Ubuntu",
        "zesty-security",
        "zesty",
        &[("b/main/binary-amd64/Packages", pk.as_bytes())],
    );
    env.put("a_b_InRelease", &clearsign(&b1, "GOOD"));
    env.put("a_InRelease", &clearsign(&b2, "GOOD"));
    env.put("a_b_main_binary-amd64_Packages", pk.as_bytes());
    let idx = env.scan().unwrap();
    assert_eq!(
        idx.packages[0].binding,
        Binding::Unbound(Unbound::Ambiguous)
    );
    assert_eq!(
        code(idx.security_gate(&DISTRO, "zesty", "amd64", NOW, &[key()])),
        Code::NotSecurityOrigin
    );
}

#[test]
fn looks_like_packages_names() {
    for n in [
        "x_Packages",
        "x_Packages.gz",
        "x_binary-amd64_Release",
        "x_Packages_y",
    ] {
        assert!(lists::looks_like_packages(n.as_bytes()), "{n}");
    }
    for n in [
        "x_InRelease",
        "x_source_Sources",
        "x_i18n_Translation-en",
        "lock",
    ] {
        assert!(!lists::looks_like_packages(n.as_bytes()), "{n}");
    }
}

// ------------------------------------------------ versions spelled twice

/// The security suite offering `libmade1 <sec>` for amd64, and a list of
/// `third` (signed with `token`) offering `libmade1 <other>` for `arch`.
fn spelling_env(sec: &str, other: &str, arch: &str, token: &str, sha: &str) -> Env {
    let env = Env::new();
    let pk = packages_of(&[stanza("libmade1", sec, "amd64", SHA_A)]);
    put_suite(
        &env,
        "mirror.test_x_dists_zesty-security",
        "Ubuntu",
        "zesty-security",
        "GOOD",
        &pk,
    );
    let third = packages_of(&[stanza("libmade1", other, arch, sha)]);
    put_suite(
        &env,
        "ppa.test_y_dists_zesty",
        "Someone",
        "zesty",
        token,
        &third,
    );
    env
}

#[test]
fn an_equal_version_spelled_otherwise_is_another_origin() {
    // Equal by Debian Policy 5.6.12: an explicit zero epoch, leading
    // zeros in a digit run, and a missing revision against `-0`.
    for (sec, other) in [
        ("1.2-3ubuntu0.1", "0:1.2-3ubuntu0.1"),
        ("0:1.2-3ubuntu0.1", "1.2-3ubuntu0.1"),
        ("1.2-3ubuntu0.1", "1.02-3ubuntu0.1"),
        ("1.2-3ubuntu0.1", "01.2-3ubuntu00.1"),
        ("2.0", "2.0-0"),
        ("2.0-0", "2.0"),
        ("2.0", "0:02.00-0"),
    ] {
        let k = Key::new("libmade1", sec, "amd64");
        for arch in ["amd64", "all"] {
            for sha in [SHA_A, SHA_B] {
                let env = spelling_env(sec, other, arch, "OTHER", sha);
                let r = gate(&env, std::slice::from_ref(&k));
                assert_eq!(
                    r.map(|_| ()).unwrap_err(),
                    crate::Refusal::new(Code::OtherOriginSameVersion, k.to_string()),
                    "{sec} {other} {arch}"
                );
            }
        }
        // The same spelling in a list no InRelease lists.
        let env = spelling_env(sec, sec, "amd64", "GOOD", SHA_A);
        let extra = packages_of(&[stanza("libmade1", other, "amd64", SHA_A)]);
        env.put("local.test_z_Packages", extra.as_bytes());
        assert_eq!(
            code(gate(&env, std::slice::from_ref(&k))),
            Code::OtherOriginSameVersion
        );
    }
}

#[test]
fn a_different_version_or_foreign_arch_elsewhere_passes() {
    let k = key();
    for (other, arch) in [
        ("1.2-3ubuntu0.2", "amd64"),
        ("1:1.2-3ubuntu0.1", "amd64"),
        ("1.2-3ubuntu0.1~", "all"),
        ("1.2-3ubuntu0.10", "amd64"),
        ("0:1.2-3ubuntu0.1", "i386"),
    ] {
        let env = spelling_env(&k.version, other, arch, "OTHER", SHA_B);
        assert!(
            gate(&env, std::slice::from_ref(&k)).is_ok(),
            "{other} {arch}"
        );
    }
}

#[test]
fn an_unparsable_version_elsewhere_counts_as_equal() {
    // `1.2-` has an empty revision: Policy 5.6.12 rejects it, so it
    // cannot be compared; an unbound list with it stops the gate.
    let k = key();
    let env = spelling_env(&k.version, "1.2-", "amd64", "OTHER", SHA_B);
    assert_eq!(
        code(gate(&env, std::slice::from_ref(&k))),
        Code::OtherOriginSameVersion
    );
    // From a bound list it is not the key's version and is ignored.
    let env = Env::new();
    let pk = packages_of(&[
        stanza("libmade1", "1.2-3ubuntu0.1", "amd64", SHA_A),
        stanza("libmade1", "1.2-", "amd64", SHA_B),
    ]);
    put_suite(
        &env,
        "mirror.test_x_dists_zesty-security",
        "Ubuntu",
        "zesty-security",
        "GOOD",
        &pk,
    );
    assert!(gate(&env, std::slice::from_ref(&k)).is_ok());
}

#[test]
fn a_key_version_policy_rejects_is_not_security() {
    let env = spelling_env("1.2-", "9", "amd64", "OTHER", SHA_B);
    let k = Key::new("libmade1", "1.2-", "amd64");
    assert_eq!(code(gate(&env, &[k])), Code::NotSecurityOrigin);
}

#[test]
fn a_bound_equal_spelling_must_name_the_same_file() {
    let k = key();
    for (sha, ok) in [(SHA_A, true), (SHA_B, false)] {
        // Signed by the distribution key: bound, so not another origin,
        // but apt would take either stanza.
        let env = spelling_env(&k.version, "0:1.02-3ubuntu0.1", "amd64", "GOOD", sha);
        let r = gate(&env, std::slice::from_ref(&k));
        if ok {
            let ev = r.unwrap();
            // The evidence is the stanza spelled as in the key.
            assert_eq!(ev[0].key, k);
            assert_eq!(ev[0].origin.suite.as_deref(), Some("zesty-security"));
        } else {
            assert_eq!(code(r), Code::Sha256Mismatch);
        }
    }
    // An `all` stanza of an equal version may name another file.
    let env = spelling_env(&k.version, "0:1.2-3ubuntu0.1", "all", "GOOD", SHA_B);
    assert!(gate(&env, std::slice::from_ref(&k)).is_ok());
}

#[test]
fn the_chain_matches_the_exact_spelling_only() {
    let (env, _) = security_env();
    let idx = env.scan().unwrap();
    let deb = Deb::Sha256 {
        sha256: SHA_A,
        size: Some(1234),
    };
    assert!(idx.chain(&key(), deb).is_ok());
    let other = Key::new("libmade1", "0:1.2-3ubuntu0.1", "amd64");
    assert_eq!(code(idx.chain(&other, deb)), Code::NoStanza);
}

// ------------------------------------------------ home directory removal

#[test]
fn links_in_the_home_are_removed_not_followed() {
    let env = Env::new();
    let fake = Fake::default();
    let g = env.gpgv(&fake);
    let before = std::fs::read(env.keyring()).unwrap();
    std::fs::write(env.lists().join("keep"), b"x").unwrap();
    assert!(matches!(
        g.verify(&clearsign("Origin: X\n", "LINKS")),
        Ok(Verification::Verified(_))
    ));
    assert_eq!(std::fs::read_dir(env.home()).unwrap().count(), 0);
    assert_eq!(std::fs::read(env.keyring()).unwrap(), before);
    assert!(env.lists().join("keep").exists());
    assert_eq!(g.homedir_leftovers(), 0);
}

#[test]
fn what_cannot_be_removed_is_counted() {
    let env = Env::new();
    let fake = Fake::default();
    let g = env.gpgv(&fake);
    assert_eq!(g.homedir_leftovers(), 0);
    assert!(matches!(
        g.verify(&clearsign("Origin: X\n", "DEEP")),
        Ok(Verification::Verified(_))
    ));
    // The subtree below the depth limit stays, and so do the directories
    // above it that are therefore not empty.
    let left = g.homedir_leftovers();
    assert!(left > 0);
    let clone = g.clone();
    // The next call still gets a fresh, empty home of its own.
    assert!(matches!(
        clone.verify(&clearsign("Origin: X\n", "WRITES")),
        Ok(Verification::Verified(_))
    ));
    assert_eq!(g.homedir_leftovers(), left);
    assert_eq!(std::fs::read_dir(env.home()).unwrap().count(), 1);
}

// ------------------------------------------------------ status lines

fn judge_with(status: i32, stderr: String) -> Result<Verification, crate::Refusal> {
    gpgv::judge(RunOutput {
        status: Some(status),
        stdout: b"Origin: X\n".to_vec(),
        stderr: stderr.into_bytes(),
    })
}

#[test]
fn rejecting_status_on_exit_zero_is_malformed() {
    for (group, want) in [
        (
            "REVKEYSIG 1111111111111111 x\n[GNUPG:] VALIDSIG 3333333333333333333333333333333333333333 2026-11-26 1795000000 0 4 0 1 10 01 3333333333333333333333333333333333333333",
            "status_key_revoked",
        ),
        (
            "ERRSIG 3333333333333333 1 10 01 1795000000 9 -\n[GNUPG:] NO_PUBKEY 3333333333333333",
            "status_exit_mismatch",
        ),
        ("BADSIG 3333333333333333 x", "status_rejecting"),
        ("ERRSIG 3333333333333333 1 10 01 1795000000 4 -", "status_rejecting"),
    ] {
        let stderr = format!("{}[GNUPG:] NEWSIG\n[GNUPG:] {group}\n", good_status());
        let r = judge_with(0, stderr).unwrap_err();
        assert_eq!(
            (r.code, r.detail.as_str()),
            (Code::InreleaseMalformed, want),
            "{group}"
        );
    }
    // A signature line after the good group's VALIDSIG, with no NEWSIG of
    // its own, is not of a known shape.
    for extra in [
        "REVKEYSIG 1111111111111111 x",
        "ERRSIG 3333333333333333 1 10 01 1795000000 9 -",
        "NO_PUBKEY 3333333333333333",
    ] {
        let r = judge_with(0, format!("{}[GNUPG:] {extra}\n", good_status())).unwrap_err();
        assert_eq!(
            (r.code, r.detail.as_str()),
            (Code::InreleaseMalformed, "status_group_shape"),
            "{extra}"
        );
    }
}

#[test]
fn goodsig_keyid_for_v4_and_v6_keys() {
    let v4 = "AAAAAAAAAAAAAAAAAAAAAAAA0123456789ABCDEF";
    let v6 = "FEDCBA98765432100123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
    let status = |keyid: &str, fpr: &str| {
        format!(
            "[GNUPG:] NEWSIG\n[GNUPG:] GOODSIG {keyid} Test Archive\n\
             [GNUPG:] VALIDSIG {fpr} 2026-11-26 1795000000 0 4 0 1 10 01 {fpr}\n"
        )
    };
    for (keyid, fpr, ok) in [
        // v4: the last 64 bits.
        ("0123456789ABCDEF", v4, true),
        ("0123456789abcdef", v4, true),
        ("AAAAAAAAAAAAAAAA", v4, false),
        ("AAAAAAAA01234567", v4, false),
        ("01234567", v4, false),
        (v4, v4, true),
        // v6: the first 64 bits.
        ("FEDCBA9876543210", v6, true),
        ("fedcba9876543210", v6, true),
        ("0123456789ABCDEF", v6, false),
        (v6, v6, true),
        (&v6[..40], v6, false),
    ] {
        assert_eq!(gpgv::keyid_matches(keyid, fpr), ok, "{keyid} {fpr}");
        let r = judge_with(0, status(keyid, fpr));
        if ok {
            assert!(matches!(r, Ok(Verification::Verified(_))), "{keyid}");
        } else {
            assert_eq!(r.unwrap_err().detail, "goodsig_keyid", "{keyid}");
        }
    }
}

#[test]
fn a_lowercase_keyid_is_the_same_key() {
    let fpr = "00000000000000000000000089ABCDEF01234567";
    let lower = good_status()
        .replace("GOODSIG 1111111111111111", "GOODSIG 89abcdef01234567")
        .replace(SUB_FPR, fpr);
    assert!(matches!(
        judge_with(0, lower),
        Ok(Verification::Verified(_))
    ));
}

#[test]
fn native_arch_is_fixed_at_build_time() {
    let a = crate::native_arch();
    assert_eq!(a.as_ref().ok().copied(), crate::NATIVE_ARCH);
    if cfg!(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64"
    )) {
        assert_eq!(a.unwrap(), "amd64");
    } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        assert_eq!(a.unwrap(), "arm64");
    }
    if let Some(n) = crate::NATIVE_ARCH {
        assert!(packages::valid_arch(n));
        assert!(["amd64", "arm64", "armhf", "i386", "ppc64el", "s390x", "riscv64"].contains(&n));
    } else {
        assert_eq!(
            crate::native_arch().unwrap_err(),
            crate::Refusal::new(Code::NotSecurityOrigin, "native_arch")
        );
    }
}

// ------------------------------------------------- the hash and program

/// A `VALIDSIG` hash-algorithm field is accepted only when it is one of
/// SHA-256 (8), SHA-384 (9), SHA-512 (10) and SHA-224 (11), the ids of
/// RFC 4880 section 9.4 (as the GnuPG `doc/DETAILS` document refers to
/// them), written exactly so; anything else is `validsig_hash_weak`.
#[test]
fn only_strong_validsig_hashes_are_accepted() {
    let out = |hash: &str| RunOutput {
        status: Some(0),
        stdout: b"Origin: X\n".to_vec(),
        stderr: format!(
            "[GNUPG:] NEWSIG\n[GNUPG:] GOODSIG 1111111111111111 Test Archive\n\
             [GNUPG:] VALIDSIG {SUB_FPR} 2026-11-26 1795000000 0 4 0 1 {hash} 01 {PRI_FPR}\n"
        )
        .into_bytes(),
    };
    for hash in [
        "1", "2", "3", "02", "08", "010", "0", "4", "5", "6", "7", "12", "100", "-8", "+8",
        "SHA256", "8a", "x", "8.0",
    ] {
        let r = gpgv::judge(out(hash)).unwrap_err();
        assert_eq!(
            (r.code, r.detail.as_str()),
            (Code::InreleaseMalformed, "validsig_hash_weak"),
            "{hash}"
        );
    }
    for hash in ["8", "9", "10", "11"] {
        assert!(
            matches!(gpgv::judge(out(hash)), Ok(Verification::Verified(_))),
            "{hash}"
        );
    }
}

/// The program must be a regular file of the given owner that group and
/// others cannot write, reached with no link; it is checked before the
/// run (nothing is run when it fails).
#[test]
fn the_program_is_checked_before_the_run() {
    let env = Env::new();
    let prog = env.root.join("gpgv");
    let div = env.root.join("diversions");
    env.write_mode(&prog, b"#!/bin/false\n", 0o755);
    let fake = Fake::default();
    let call = |owner: u32| {
        Gpgv::with_paths(
            &fake,
            &prog,
            &env.keyring(),
            &env.home(),
            env.uid,
            env.uid,
            Duration::from_secs(1),
        )
        .checking_program(owner, &div)
    };
    let input = clearsign("Origin: X\n", "GOOD");
    // No diversions file: no diversion.
    assert!(matches!(
        call(env.uid).verify(&input),
        Ok(Verification::Verified(_))
    ));
    assert_eq!(fake.calls.lock().unwrap().len(), 1);
    let detail = |owner: u32| call(owner).verify(&input).unwrap_err();
    // Another owner: the program's directory (of the same owner here) is
    // checked first, so it is the one named.
    let r = detail(env.uid.wrapping_add(1));
    assert_eq!(
        (r.code, r.detail.as_str()),
        (Code::GpgvFailed, "program_dir_wrong_owner")
    );
    std::fs::set_permissions(&prog, std::fs::Permissions::from_mode(0o757)).unwrap();
    assert_eq!(detail(env.uid).detail, "program_writable");
    std::fs::set_permissions(&prog, std::fs::Permissions::from_mode(0o755)).unwrap();
    let dir = env.root.join("gpgv-dir");
    std::fs::create_dir(&dir).unwrap();
    let r = Gpgv::with_paths(
        &fake,
        &dir,
        &env.keyring(),
        &env.home(),
        env.uid,
        env.uid,
        Duration::from_secs(1),
    )
    .checking_program(env.uid, &div)
    .verify(&input)
    .unwrap_err();
    assert_eq!(r.detail, "program_not_regular");
    let link = env.root.join("gpgv-link");
    symlink(&prog, &link).unwrap();
    let r = Gpgv::with_paths(
        &fake,
        &link,
        &env.keyring(),
        &env.home(),
        env.uid,
        env.uid,
        Duration::from_secs(1),
    )
    .checking_program(env.uid, &div)
    .verify(&input)
    .unwrap_err();
    assert_eq!(r.detail, "program_link");
    let missing = Gpgv::with_paths(
        &fake,
        &env.root.join("none"),
        &env.keyring(),
        &env.home(),
        env.uid,
        env.uid,
        Duration::from_secs(1),
    )
    .checking_program(env.uid, &div)
    .verify(&input)
    .unwrap_err();
    assert_eq!(missing.detail, "program_missing");
    // None of the refused calls ran anything.
    assert_eq!(fake.calls.lock().unwrap().len(), 1);
    // The production calls check the program; the test ones do not.
    let d = crate::distro("ubuntu", "24.04").unwrap();
    assert!(Gpgv::system(d, 990).checks_program());
    assert!(!env.gpgv(&fake).checks_program());
}

/// A dpkg diversion of the program (dpkg-divert(1)), as the original or
/// as the target and in either merged-`/usr` spelling, refuses the call
/// before the run; other diversions do not.
#[test]
fn a_diverted_program_is_refused() {
    let p = Path::new("/usr/bin/gpgv");
    let other = b"/usr/bin/x\n/usr/bin/x.distrib\npkg\n".to_vec();
    assert_eq!(gpgv::diverted(&other, p), Ok(false));
    assert_eq!(gpgv::diverted(b"", p), Ok(false));
    for text in [
        "/usr/bin/gpgv\n/usr/bin/gpgv.real\n:\n",
        "/bin/gpgv\n/bin/gpgv.distrib\nsome-pkg\n",
        "/usr/bin/y\n/usr/bin/gpgv\nsome-pkg\n",
        "/usr/bin/x\n/usr/bin/x.d\npkg\n/usr/bin/gpgv\n/usr/bin/gpgv.d\npkg",
    ] {
        assert_eq!(gpgv::diverted(text.as_bytes(), p), Ok(true), "{text}");
    }
    // Names that only start the same are not the program.
    assert_eq!(
        gpgv::diverted(b"/usr/bin/gpgv2\n/usr/bin/gpgv2.d\npkg\n", p),
        Ok(false)
    );
    let r = gpgv::diverted(b"/usr/bin/x\n/usr/bin/x.d\n", p).unwrap_err();
    assert_eq!(
        (r.code, r.detail.as_str()),
        (Code::GpgvFailed, "diversions_malformed")
    );
    // Through the call.
    let env = Env::new();
    let prog = env.root.join("gpgv");
    let div = env.root.join("diversions");
    env.write_mode(&prog, b"#!/bin/false\n", 0o755);
    let fake = Fake::default();
    let call = Gpgv::with_paths(
        &fake,
        &prog,
        &env.keyring(),
        &env.home(),
        env.uid,
        env.uid,
        Duration::from_secs(1),
    )
    .checking_program(env.uid, &div);
    let input = clearsign("Origin: X\n", "GOOD");
    env.write_mode(&div, &other, 0o644);
    assert!(matches!(call.verify(&input), Ok(Verification::Verified(_))));
    let named = format!("{}\n{}.real\n:\n", prog.display(), prog.display());
    env.write_mode(&div, named.as_bytes(), 0o644);
    let r = call.verify(&input).unwrap_err();
    assert_eq!(
        (r.code, r.detail.as_str()),
        (Code::GpgvFailed, "gpgv_diverted")
    );
    env.write_mode(&div, &other, 0o666);
    assert_eq!(
        call.verify(&input).unwrap_err().detail,
        "diversions_writable"
    );
    assert_eq!(fake.calls.lock().unwrap().len(), 1);
}

/// With the production rule (a missing diversions file is not taken on
/// its own to mean no diversion): a present file is parsed; a missing
/// one passes only when its directory is a directory of the owner, not
/// writable by group or others, reached with no link, holding a regular
/// `status` file; otherwise (no `status`, no directory, a link, another
/// owner, a writable directory) the call is refused,
/// `diversions_missing`, before anything is run.
#[test]
fn a_missing_diversions_file_needs_the_dpkg_database() {
    let env = Env::new();
    let prog = env.root.join("gpgv");
    env.write_mode(&prog, b"#!/bin/false\n", 0o755);
    let fake = Fake::default();
    let input = clearsign("Origin: X\n", "GOOD");
    let call = |div: &Path, owner: u32| {
        Gpgv::with_paths(
            &fake,
            &prog,
            &env.keyring(),
            &env.home(),
            env.uid,
            env.uid,
            Duration::from_secs(1),
        )
        .checking_program(owner, div)
        .requiring_diversions()
    };
    let refused = |r: Result<Verification, crate::Refusal>| {
        let r = r.unwrap_err();
        assert_eq!(
            (r.code, r.detail.as_str()),
            (Code::GpgvFailed, "diversions_missing")
        );
    };
    let db = env.root.join("dpkg");
    std::fs::create_dir(&db).unwrap();
    std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o755)).unwrap();
    let div = db.join("diversions");
    assert!(call(&div, env.uid).requires_diversions());
    // The directory is there but has no status file.
    refused(call(&div, env.uid).verify(&input));
    // The directory and its status file: no diversion.
    env.write_mode(&db.join("status"), b"Package: x\n", 0o644);
    assert!(matches!(
        call(&div, env.uid).verify(&input),
        Ok(Verification::Verified(_))
    ));
    assert_eq!(fake.calls.lock().unwrap().len(), 1);
    // The file present: parsed as before.
    let named = format!("{}\n{}.real\n:\n", prog.display(), prog.display());
    env.write_mode(&div, named.as_bytes(), 0o644);
    assert_eq!(
        call(&div, env.uid).verify(&input).unwrap_err().detail,
        "gpgv_diverted"
    );
    env.write_mode(&div, b"/usr/bin/x\n/usr/bin/x.d\npkg\n", 0o644);
    assert!(matches!(
        call(&div, env.uid).verify(&input),
        Ok(Verification::Verified(_))
    ));
    assert_eq!(fake.calls.lock().unwrap().len(), 2);
    std::fs::remove_file(&div).unwrap();
    // The status file not a regular file.
    std::fs::remove_file(db.join("status")).unwrap();
    std::fs::create_dir(db.join("status")).unwrap();
    refused(call(&div, env.uid).verify(&input));
    std::fs::remove_dir(db.join("status")).unwrap();
    env.write_mode(&db.join("status"), b"Package: x\n", 0o644);
    // The directory writable by others.
    std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o757)).unwrap();
    refused(call(&div, env.uid).verify(&input));
    std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o755)).unwrap();
    // The directory reached through a link: the read itself is refused
    // for the link, never passed.
    let link = env.root.join("dpkg-link");
    symlink(&db, &link).unwrap();
    assert!(call(&link.join("diversions"), env.uid)
        .verify(&input)
        .is_err());
    // The directory missing (a sandbox hiding it).
    refused(call(&env.root.join("none").join("diversions"), env.uid).verify(&input));
    assert_eq!(fake.calls.lock().unwrap().len(), 2);
}

/// The program's directory must be a directory of the owner that group
/// and others cannot write, reached with no link (`program_dir_<problem>`),
/// checked before the run.
#[test]
fn the_program_directory_is_checked() {
    let env = Env::new();
    let dir = env.root.join("bin");
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let prog = dir.join("gpgv");
    env.write_mode(&prog, b"#!/bin/false\n", 0o755);
    let div = env.root.join("diversions");
    let fake = Fake::default();
    let input = clearsign("Origin: X\n", "GOOD");
    let call = |program: &Path, owner: u32| {
        Gpgv::with_paths(
            &fake,
            program,
            &env.keyring(),
            &env.home(),
            env.uid,
            env.uid,
            Duration::from_secs(1),
        )
        .checking_program(owner, &div)
        .verify(&input)
    };
    assert!(matches!(
        call(&prog, env.uid),
        Ok(Verification::Verified(_))
    ));
    assert_eq!(fake.calls.lock().unwrap().len(), 1);
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o775)).unwrap();
    assert_eq!(
        call(&prog, env.uid).unwrap_err().detail,
        "program_dir_writable"
    );
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o757)).unwrap();
    assert_eq!(
        call(&prog, env.uid).unwrap_err().detail,
        "program_dir_writable"
    );
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    // Another owner: the directory is checked before the file.
    let r = call(&prog, env.uid.wrapping_add(1)).unwrap_err();
    assert_eq!(
        (r.code, r.detail.as_str()),
        (Code::GpgvFailed, "program_dir_wrong_owner")
    );
    let link = env.root.join("bin-link");
    symlink(&dir, &link).unwrap();
    assert_eq!(
        call(&link.join("gpgv"), env.uid).unwrap_err().detail,
        "program_dir_link"
    );
    assert_eq!(
        call(&env.root.join("none").join("gpgv"), env.uid)
            .unwrap_err()
            .detail,
        "program_dir_missing"
    );
    assert_eq!(fake.calls.lock().unwrap().len(), 1);
}

/// The production call of a root program ([`Gpgv::system_dropped`])
/// checks the program before each run, with a missing diversions file
/// refused unless dpkg's database is there, as [`Gpgv::system`] does.
#[test]
fn system_dropped_checks_the_program() {
    let d = crate::distro("ubuntu", "24.04").unwrap();
    let g = Gpgv::system_dropped(
        d,
        Path::new("/run/pezate-test-none"),
        0,
        None,
        0o755,
        DroppedRunner { uid: 990, gid: 990 },
    );
    assert!(g.checks_program());
    assert!(g.requires_diversions());
    let s = Gpgv::system(d, 990);
    assert!(s.checks_program());
    assert!(s.requires_diversions());
    let env = Env::new();
    let fake = Fake::default();
    assert!(!env.gpgv(&fake).requires_diversions());
}

/// `gpgv` writes the signed text to standard output only with
/// `--output -`, and writes it in full even when the signature is bad:
/// the exit status and the status lines decide, never the text being
/// there.
#[test]
fn a_written_body_never_counts_without_one_good_signature() {
    let g = Gpgv::system(crate::distro("ubuntu", "24.04").unwrap(), 0);
    let args = g.args(Path::new("/h"));
    let at = args.iter().position(|a| a == "--output").unwrap();
    assert_eq!(args.get(at + 1).map(String::as_str), Some("-"));
    let body = b"Origin: Ubuntu\nSuite: noble\n".to_vec();
    let out = |status: i32, stderr: &str| RunOutput {
        status: Some(status),
        stdout: body.clone(),
        stderr: stderr.as_bytes().to_vec(),
    };
    // BADSIG, exit 1, the body written in full: rejected.
    assert!(matches!(
        gpgv::judge(out(
            1,
            "[GNUPG:] NEWSIG\n[GNUPG:] BADSIG 1111111111111111 x\n"
        )),
        Ok(Verification::Rejected("bad_sig"))
    ));
    // No signature, exit 2: refused, not verified.
    assert!(!matches!(
        gpgv::judge(out(2, "[GNUPG:] NODATA 1\n")),
        Ok(Verification::Verified(_))
    ));
    // Exit 0 with a body but no status lines: refused.
    assert!(gpgv::judge(out(0, "")).is_err());
    // Exit 0 with a body and a rejecting line: refused.
    assert!(gpgv::judge(out(
        0,
        "[GNUPG:] NEWSIG\n[GNUPG:] BADSIG 1111111111111111 x\n"
    ))
    .is_err());
}

// ------------------------------------------- dates and flat repositories

/// A release whose `Date` has a one-digit hour padded with a space, as
/// the Debian repository format asks clients to accept (made-up values;
/// the Ubuntu 24.04 `noble-security` release file has this form).
#[test]
fn a_space_padded_hour_in_a_signed_inrelease_is_read() {
    let env = Env::new();
    let pk = packages_of(&[stanza("libmade1", "1.2-3ubuntu0.1", "amd64", SHA_A)]);
    let body = release_body("Ubuntu", "zesty-security", "zesty", &[(PKG, pk.as_bytes())]).replacen(
        "Date: Thu, 26 Nov 2026 12:00:00 UTC",
        "Date: Mon, 23 Nov 2026  7:50:24 UTC",
        1,
    );
    let rel = release::parse(body.as_bytes(), ValidUntil::Ignore).unwrap();
    let padded = crate::date::parse("Mon, 23 Nov 2026 07:50:24 UTC");
    assert_eq!(rel.date, padded);
    let prefix = "mirror.test_x_dists_zesty-security";
    env.put(&format!("{prefix}_InRelease"), &clearsign(&body, "GOOD"));
    env.put(
        &format!("{prefix}_main_binary-amd64_Packages"),
        pk.as_bytes(),
    );
    assert_eq!(gate(&env, &[key()]).unwrap().len(), 1);
    // Any other extra space is still refused.
    let bad = body.replacen("Nov 2026  7:50", "Nov  2026 7:50", 1);
    assert_eq!(
        release::parse(bad.as_bytes(), ValidUntil::Ignore)
            .unwrap_err()
            .code,
        Code::InreleaseMalformed
    );
}

/// A flat repository (`deb uri ./`): its `InRelease` lists `Packages`
/// with no component, and its stanzas name their files `./<file>`. The
/// list is read, bound by the same size and SHA-256 check, and does not
/// break the scan.
#[test]
fn flat_repository_lists_are_read_and_bound() {
    let (env, _) = security_env();
    let flat = stanza("made-flat", "1.0", "all", SHA_B).replacen(
        "Filename: pool/main/x/made-flat_1.0_all.deb",
        "Filename: ./made-flat_1.0_all.deb",
        1,
    );
    let body = format!(
        "Date: Thu, 26 Nov 2026 12:00:00 +0000\nSHA256:\n {} {:>8} Packages\n",
        sha256_hex(flat.as_bytes()),
        flat.len()
    );
    let prefix = "_srv_made_.";
    env.put(&format!("{prefix}_InRelease"), &clearsign(&body, "GOOD"));
    env.put(&format!("{prefix}_Packages"), flat.as_bytes());
    let idx = env.scan().unwrap();
    let list = idx
        .packages
        .iter()
        .find(|p| p.file == format!("{prefix}_Packages"))
        .unwrap();
    assert!(
        matches!(&list.binding, Binding::Bound { path, .. } if path == "Packages"),
        "{:?}",
        list.binding
    );
    let k = Key::new("made-flat", "1.0", "all");
    assert_eq!(list.stanzas[&k].filename, "./made-flat_1.0_all.deb");
    // The security package still passes; the flat list is no security
    // suite.
    assert_eq!(gate(&env, &[key()]).unwrap().len(), 1);
    assert_eq!(code(gate(&env, &[k])), Code::NotSecurityOrigin);
    // A flat list whose bytes differ from the signed digest is unbound.
    env.put(
        &format!("{prefix}_Packages"),
        format!("{flat}\n").as_bytes(),
    );
    let idx = env.scan().unwrap();
    let list = idx
        .packages
        .iter()
        .find(|p| p.file == format!("{prefix}_Packages"))
        .unwrap();
    assert_eq!(list.binding, Binding::Unbound(Unbound::Mismatch));
}

/// Only one leading `./` is taken as the same directory.
#[test]
fn flat_filenames() {
    let st = |f: &str| {
        stanza("made-flat", "1.0", "all", SHA_B).replacen(
            "Filename: pool/main/x/made-flat_1.0_all.deb",
            &format!("Filename: {f}"),
            1,
        )
    };
    assert!(packages::parse(st("./made-flat_1.0_all.deb").as_bytes(), &|_| true).is_ok());
    assert!(packages::parse(st("./sub/made.deb").as_bytes(), &|_| true).is_ok());
    for bad in [
        "././made.deb",
        "./",
        "./../made.deb",
        ".//made.deb",
        "a/./made.deb",
    ] {
        assert_eq!(
            packages::parse(st(bad).as_bytes(), &|_| true).unwrap_err(),
            "bad_filename",
            "{bad}"
        );
    }
}

// ------------------------------------------------- the automatic gate

use crate::autogate::{self, AutoGate, Places};

/// The gate over `env`: its lists, `archives/` and `status` there, all of
/// the test user's.
fn auto_gate<'a>(env: &Env, fake: &'a Fake) -> AutoGate<&'a Fake> {
    AutoGate::with_parts(
        env.gpgv(fake),
        &DISTRO,
        Places {
            lists: env.lists(),
            archives: env.root.join("archives"),
            dpkg_status: env.root.join("status"),
            owner: env.uid,
            cache_owner: env.uid,
        },
    )
}

fn auto_code(r: Result<impl std::fmt::Debug, crate::Refusal>) -> &'static str {
    code(r).auto_word()
}

#[test]
fn auto_gate_passes_a_security_package_with_its_facts() {
    let (env, pk) = security_env();
    let fake = Fake::default();
    let mut g = auto_gate(&env, &fake);
    let read = g.check(&[key()]).unwrap();
    assert_eq!(read.found.len(), 1);
    let f = &read.found[0];
    assert_eq!((f.key.clone(), f.sha256.as_str()), (key(), SHA_A));
    assert_eq!(f.source, "libmade1-src");
    assert_eq!(f.size, 1234);
    assert_eq!(f.origin.suite.as_deref(), Some("zesty-security"));
    assert_eq!(f.origin.packages_sha256, sha256_hex(pk.as_bytes()));
    assert_eq!(read.native_arch, crate::native_arch().unwrap());
    assert_eq!(read.keyring_sha256, sha256_hex(b"made-up keyring"));
    assert_eq!(read.homedir_leftovers, g.homedir_leftovers());
    assert_eq!(read.distro.codename, "zesty");
    // The Date of the security InRelease, recorded (Thu, 26 Nov 2026
    // 12:00:00 UTC).
    assert_eq!(f.date, Some(1_795_694_400));
    // Only the plan's names were asked for: one gpgv call per InRelease.
    assert_eq!(fake.calls.lock().unwrap().len(), 1);
}

#[test]
fn auto_gate_refuses_each_case_with_its_code() {
    type Setup = fn(&Env);
    let cases: Vec<(&str, Setup, &str)> = vec![
        (
            "another origin",
            |env| {
                let pk = packages_of(&[stanza("libmade1", "1.2-3ubuntu0.1", "amd64", SHA_A)]);
                put_suite(
                    env,
                    "m.test_x_dists_zesty-security",
                    "Elsewhere",
                    "zesty-security",
                    "GOOD",
                    &pk,
                );
            },
            "auto_not_security_origin",
        ),
        (
            "not the security suite",
            |env| {
                let pk = packages_of(&[stanza("libmade1", "1.2-3ubuntu0.1", "amd64", SHA_A)]);
                put_suite(
                    env,
                    "m.test_x_dists_zesty-updates",
                    "Ubuntu",
                    "zesty-updates",
                    "GOOD",
                    &pk,
                );
            },
            "auto_not_security_origin",
        ),
        (
            "the same name and version in another repository",
            |env| {
                let pk = packages_of(&[stanza("libmade1", "1.2-3ubuntu0.1", "amd64", SHA_A)]);
                put_suite(
                    env,
                    "m.test_x_dists_zesty-security",
                    "Ubuntu",
                    "zesty-security",
                    "GOOD",
                    &pk,
                );
                put_suite(env, "ppa.test_y_dists_zesty", "PPA", "zesty", "OTHER", &pk);
            },
            "auto_other_origin_same_version",
        ),
        (
            "a list that does not match its signed hash",
            |env| {
                let pk = packages_of(&[stanza("libmade1", "1.2-3ubuntu0.1", "amd64", SHA_A)]);
                put_suite(
                    env,
                    "m.test_x_dists_zesty-security",
                    "Ubuntu",
                    "zesty-security",
                    "GOOD",
                    &pk,
                );
                env.put(
                    "m.test_x_dists_zesty-security_main_binary-amd64_Packages",
                    packages_of(&[stanza("libmade1", "1.2-3ubuntu0.1", "amd64", SHA_B)]).as_bytes(),
                );
            },
            "auto_sha256_mismatch",
        ),
        (
            "an InRelease that is not signed",
            |env| {
                let pk = packages_of(&[stanza("libmade1", "1.2-3ubuntu0.1", "amd64", SHA_A)]);
                let body =
                    release_body("Ubuntu", "zesty-security", "zesty", &[(PKG, pk.as_bytes())]);
                env.put("m.test_x_dists_zesty-security_InRelease", body.as_bytes());
                env.put(
                    "m.test_x_dists_zesty-security_main_binary-amd64_Packages",
                    pk.as_bytes(),
                );
            },
            "auto_inrelease_malformed",
        ),
        (
            "a Release and Release.gpg pair only",
            |env| {
                let pk = packages_of(&[stanza("libmade1", "1.2-3ubuntu0.1", "amd64", SHA_A)]);
                let body =
                    release_body("Ubuntu", "zesty-security", "zesty", &[(PKG, pk.as_bytes())]);
                env.put("m.test_x_dists_zesty-security_Release", body.as_bytes());
                env.put("m.test_x_dists_zesty-security_Release.gpg", b"made-up");
                env.put(
                    "m.test_x_dists_zesty-security_main_binary-amd64_Packages",
                    pk.as_bytes(),
                );
            },
            "auto_not_security_origin",
        ),
        (
            "a signature from a key outside the keyring",
            |env| {
                let pk = packages_of(&[stanza("libmade1", "1.2-3ubuntu0.1", "amd64", SHA_A)]);
                put_suite(
                    env,
                    "m.test_x_dists_zesty-security",
                    "Ubuntu",
                    "zesty-security",
                    "OTHER",
                    &pk,
                );
            },
            "auto_not_security_origin",
        ),
        (
            "gpgv fails",
            |env| {
                let pk = packages_of(&[stanza("libmade1", "1.2-3ubuntu0.1", "amd64", SHA_A)]);
                put_suite(
                    env,
                    "m.test_x_dists_zesty-security",
                    "Ubuntu",
                    "zesty-security",
                    "BROKEN",
                    &pk,
                );
            },
            "auto_gpgv_failed",
        ),
        (
            "gpgv times out",
            |env| {
                let pk = packages_of(&[stanza("libmade1", "1.2-3ubuntu0.1", "amd64", SHA_A)]);
                put_suite(
                    env,
                    "m.test_x_dists_zesty-security",
                    "Ubuntu",
                    "zesty-security",
                    "TIMEOUT",
                    &pk,
                );
            },
            "auto_gpgv_failed",
        ),
        (
            "gpgv cannot be started",
            |env| {
                let pk = packages_of(&[stanza("libmade1", "1.2-3ubuntu0.1", "amd64", SHA_A)]);
                put_suite(
                    env,
                    "m.test_x_dists_zesty-security",
                    "Ubuntu",
                    "zesty-security",
                    "NOPROGRAM",
                    &pk,
                );
            },
            "auto_gpgv_failed",
        ),
        (
            "the keyring is missing",
            |env| {
                let pk = packages_of(&[stanza("libmade1", "1.2-3ubuntu0.1", "amd64", SHA_A)]);
                put_suite(
                    env,
                    "m.test_x_dists_zesty-security",
                    "Ubuntu",
                    "zesty-security",
                    "GOOD",
                    &pk,
                );
                std::fs::remove_file(env.keyring()).unwrap();
            },
            "auto_keyring_unsafe",
        ),
        (
            "pezate's own repository only",
            |env| {
                // Its own key, not the distribution's: never bound.
                let pk = packages_of(&[stanza("libmade1", "1.2-3ubuntu0.1", "amd64", SHA_A)]);
                put_suite(
                    env,
                    "pkgs.pezate.test_dists_stable",
                    "pezate",
                    "stable",
                    "OTHER",
                    &pk,
                );
            },
            "auto_not_security_origin",
        ),
        (
            "pezate's own repository beside the security suite",
            |env| {
                let pk = packages_of(&[stanza("libmade1", "1.2-3ubuntu0.1", "amd64", SHA_A)]);
                put_suite(
                    env,
                    "m.test_x_dists_zesty-security",
                    "Ubuntu",
                    "zesty-security",
                    "GOOD",
                    &pk,
                );
                put_suite(
                    env,
                    "pkgs.pezate.test_dists_stable",
                    "pezate",
                    "stable",
                    "OTHER",
                    &pk,
                );
            },
            "auto_other_origin_same_version",
        ),
        (
            "a compressed list",
            |env| {
                let pk = packages_of(&[stanza("libmade1", "1.2-3ubuntu0.1", "amd64", SHA_A)]);
                put_suite(
                    env,
                    "m.test_x_dists_zesty-security",
                    "Ubuntu",
                    "zesty-security",
                    "GOOD",
                    &pk,
                );
                env.put(
                    "ppa.test_y_dists_zesty_main_binary-amd64_Packages.lz4",
                    b"\x04\x22\x4d\x18x",
                );
            },
            "auto_lists_unreadable",
        ),
    ];
    for (what, setup, want) in cases {
        let env = Env::new();
        setup(&env);
        let fake = Fake::default();
        let mut g = auto_gate(&env, &fake);
        assert_eq!(auto_code(g.check(&[key()])), want, "{what}");
    }
}

#[test]
fn os_release_names_the_one_distribution() {
    let ok = b"NAME=\"Ubuntu\"\nID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n";
    let d = crate::distro_of_os_release(ok).unwrap();
    assert_eq!(
        (d.id, d.version_id, d.codename),
        ("ubuntu", "24.04", "noble")
    );
    assert_eq!(d.keyring, crate::UBUNTU_ARCHIVE_KEYRING);
    let quoted = b"# made-up\nID='ubuntu'\nVERSION_ID=24.04\nVERSION_CODENAME=\"noble\"\n";
    assert!(crate::distro_of_os_release(quoted).is_ok());
    for bad in [
        &b"ID=ubuntu\nVERSION_ID=\"22.04\"\nVERSION_CODENAME=jammy\n"[..],
        b"ID=debian\nVERSION_ID=\"11\"\nVERSION_CODENAME=bullseye\n",
        b"ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=oracular\n",
        b"ID=ubuntu\nVERSION_ID=\"24.04\"\n",
        b"ID=ubuntu\nID=debian\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n",
        b"ID=\"ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n",
        b"ID=ubuntu-core\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n",
        b"\xff\xfe",
        b"",
    ] {
        let r = crate::distro_of_os_release(bad);
        assert_eq!(code(r), Code::OsNotSupported);
        assert_eq!(Code::OsNotSupported.auto_word(), "os_not_supported");
    }
}

#[test]
fn the_trusted_roots_are_a_fixed_list() {
    assert_eq!(
        crate::TRUSTED_ROOTS,
        [
            "/usr/share/keyrings/ubuntu-archive-keyring.gpg",
            "/usr/share/keyrings/debian-archive-keyring.gpg",
            "/usr/share/keyrings/debian-archive-keyring.pgp",
            "/usr/bin/gpgv",
        ]
    );
    for d in DISTROS {
        assert!(crate::TRUSTED_ROOTS.contains(&d.keyring));
    }
    assert!(crate::TRUSTED_ROOTS.contains(&gpgv::GPGV));
    // The production gate uses the fixed call and places.
    let p = Places::system();
    assert_eq!(p.lists, Path::new(crate::APT_LISTS_DIR));
    assert_eq!(p.archives, Path::new("/var/cache/apt/archives"));
    assert_eq!(p.dpkg_status, Path::new("/var/lib/dpkg/status"));
    // Root only, for the lists and for a cached `.deb`.
    assert_eq!((p.owner, p.cache_owner), (0, 0));
    let g = AutoGate::system(&DISTROS[0], 990);
    assert_eq!(g.distro().keyring, crate::UBUNTU_ARCHIVE_KEYRING);
    assert_eq!(
        autogate::OS_RELEASE,
        ["/etc/os-release", "/usr/lib/os-release"]
    );
}

#[test]
fn x32_is_not_amd64() {
    if cfg!(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64"
    )) {
        assert_eq!(crate::NATIVE_ARCH, Some("amd64"));
    }
    if cfg!(all(target_arch = "x86_64", target_pointer_width = "32")) {
        // The x32 ABI is not amd64.
        assert_eq!(crate::NATIVE_ARCH, None);
    }
}

/// A suite whose stanza names the SHA-256 and size of `deb`.
fn deb_env(deb: &[u8]) -> (Env, Key) {
    let env = Env::new();
    let k = key();
    let st = format!(
        "Package: {}\nArchitecture: {}\nVersion: {}\nSource: libmade\nFilename: pool/main/l/x.deb\n\
         Size: {}\nSHA256: {}\nDescription: made-up\n",
        k.name,
        k.arch,
        k.version,
        deb.len(),
        sha256_hex(deb)
    );
    put_suite(
        &env,
        "m.test_x_dists_zesty-security",
        "Ubuntu",
        "zesty-security",
        "GOOD",
        &st,
    );
    std::fs::create_dir(env.root.join("archives")).unwrap();
    std::fs::set_permissions(
        env.root.join("archives"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    (env, k)
}

#[test]
fn the_deb_file_name_writes_the_epoch_colon_as_pct3a() {
    let n = |n: &str, v: &str, a: &str| autogate::deb_file_name(&Key::new(n, v, a));
    assert_eq!(
        n("libmade1", "1.2-3ubuntu0.1", "amd64"),
        "libmade1_1.2-3ubuntu0.1_amd64.deb"
    );
    assert_eq!(n("made", "1:2.1.5-3", "all"), "made_1%3a2.1.5-3_all.deb");
    assert_eq!(
        n("made", "2:1~rc1+b1", "amd64"),
        "made_2%3a1~rc1+b1_amd64.deb"
    );
}

#[test]
fn cached_deb_hashes_the_one_file_of_the_package() {
    let deb = b"made-up deb bytes, not an archive";
    let (env, k) = deb_env(deb);
    let fake = Fake::default();
    let g = auto_gate(&env, &fake);
    // No scan is needed: the name, version and architecture are enough.
    assert_eq!(g.cached_deb(&k).unwrap(), None);
    let a = env.root.join("archives");
    let put = |name: &str, bytes: &[u8], mode: u32| {
        std::fs::write(a.join(name), bytes).unwrap();
        std::fs::set_permissions(a.join(name), std::fs::Permissions::from_mode(mode)).unwrap();
    };
    // Files of other versions, architectures and packages are never read.
    put("libmade1_1.2-3ubuntu0.0_amd64.deb", b"older", 0o644);
    put("libmade1_1.2-3ubuntu0.1_i386.deb", deb, 0o644);
    put("libmade10_1.2-3ubuntu0.1_amd64.deb", deb, 0o666);
    assert_eq!(g.cached_deb(&k).unwrap(), None);
    put("libmade1_1.2-3ubuntu0.1_amd64.deb", deb, 0o644);
    assert_eq!(
        g.cached_deb(&k).unwrap(),
        Some(autogate::CachedDeb {
            file: "libmade1_1.2-3ubuntu0.1_amd64.deb".into(),
            size: deb.len() as u64,
            sha256: sha256_hex(deb),
        })
    );
    // An epoch: the colon is `%3a` in the name.
    let ek = Key::new("libmade1", "1:1.2-3", "amd64");
    put("libmade1_1%3a1.2-3_amd64.deb", b"epoch", 0o644);
    assert_eq!(
        g.cached_deb(&ek).unwrap().unwrap().sha256,
        sha256_hex(b"epoch")
    );
    // Writable by others, or a link: refused, naming the package.
    put("libmade1_1.2-3ubuntu0.1_amd64.deb", deb, 0o664);
    let r = g.cached_deb(&k).unwrap_err();
    assert_eq!(
        (r.code, r.detail.as_str()),
        (Code::Sha256Mismatch, "libmade1:deb_writable")
    );
    std::fs::remove_file(a.join("libmade1_1.2-3ubuntu0.1_amd64.deb")).unwrap();
    symlink(
        a.join("libmade1_1%3a1.2-3_amd64.deb"),
        a.join("libmade1_1.2-3ubuntu0.1_amd64.deb"),
    )
    .unwrap();
    assert_eq!(g.cached_deb(&k).unwrap_err().detail, "libmade1:deb_link");
    // A cache that is not there holds nothing.
    std::fs::remove_dir_all(&a).unwrap();
    assert_eq!(g.cached_deb(&k).unwrap(), None);
}

/// Only root's `.deb` passes in production; here the owner is the test
/// user, so a file of anyone else is refused (shown with a directory
/// that is not of the cache owner's, which the test user can make).
#[test]
fn cached_deb_needs_the_cache_owner() {
    let deb = b"made-up deb bytes";
    let (env, k) = deb_env(deb);
    let fake = Fake::default();
    let mut g = auto_gate(&env, &fake);
    std::fs::write(
        env.root.join("archives").join(autogate::deb_file_name(&k)),
        deb,
    )
    .unwrap();
    std::fs::set_permissions(
        env.root.join("archives").join(autogate::deb_file_name(&k)),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    assert!(g.cached_deb(&k).unwrap().is_some());
    g = AutoGate::with_parts(
        env.gpgv(&fake),
        &DISTRO,
        Places {
            lists: env.lists(),
            archives: env.root.join("archives"),
            dpkg_status: env.root.join("status"),
            owner: env.uid,
            cache_owner: env.uid.wrapping_add(1),
        },
    );
    assert_eq!(
        g.cached_deb(&k).unwrap_err().detail,
        "libmade1:deb_wrong_owner"
    );
}

#[test]
fn the_noble_security_date_form_is_read() {
    // Two spaces before a one-digit hour, as the Ubuntu 24.04 security
    // release file writes it.
    assert_eq!(
        crate::date::parse("Mon, 30 Nov 2026  0:13:16 UTC"),
        Some(1_795_997_596)
    );
}

/// os-release: the first path, and the second only when the first is a
/// link or missing (`/etc/os-release` is often a link to the second).
#[test]
fn os_release_falls_back_on_a_link() {
    let env = Env::new();
    let ok = "ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n";
    let first = env.root.join("os-release");
    let second = env.root.join("usr-os-release");
    env.write_mode(&second, ok.as_bytes(), 0o644);
    symlink(&second, &first).unwrap();
    let d = autogate::distro_from(&first, &second, env.uid).unwrap();
    assert_eq!(d.codename, "noble");
    // Neither there: os_not_supported.
    std::fs::remove_file(&second).unwrap();
    let r = autogate::distro_from(&first, &second, env.uid).unwrap_err();
    assert_eq!(r.code, Code::OsNotSupported);
    // The first a regular file of another OS: no fallback.
    std::fs::remove_file(&first).unwrap();
    env.write_mode(
        &first,
        b"ID=debian\nVERSION_ID=\"11\"\nVERSION_CODENAME=bullseye\n",
        0o644,
    );
    env.write_mode(&second, ok.as_bytes(), 0o644);
    assert_eq!(
        autogate::distro_from(&first, &second, env.uid)
            .unwrap_err()
            .code,
        Code::OsNotSupported
    );
}

#[test]
fn installed_reads_dpkg_status() {
    let env = Env::new();
    let fake = Fake::default();
    let g = auto_gate(&env, &fake);
    let status = env.root.join("status");
    let want = vec![
        ("libmade1".to_string(), "amd64".to_string()),
        ("made-tools".to_string(), "amd64".to_string()),
    ];
    // Missing file.
    assert_eq!(code(g.installed(&want)), Code::ListsUnreadable);
    let text = "Package: libmade1\nStatus: install ok installed\nArchitecture: amd64\n\
                Version: 1.2-3ubuntu0.1\nSource: libmade (1.2-3)\nDescription: x\n\n\
                Package: made-tools\nStatus: deinstall ok config-files\nArchitecture: amd64\n\
                Version: 1.1\n\n\
                Package: libmade1\nStatus: install ok installed\nArchitecture: i386\n\
                Version: 1.2-3ubuntu0.1\n\n\
                Package: other\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1\n";
    env.write_mode(&status, text.as_bytes(), 0o644);
    let got = g.installed(&want).unwrap();
    assert_eq!(
        got,
        [autogate::Installed {
            name: "libmade1".into(),
            arch: "amd64".into(),
            version: "1.2-3ubuntu0.1".into(),
            source: "libmade".into(),
        }]
    );
    // No Source: the binary name.
    env.write_mode(
        &status,
        b"Package: made-tools\nStatus: install ok installed\nArchitecture: amd64\nVersion: 2\n",
        0o644,
    );
    assert_eq!(g.installed(&want).unwrap()[0].source, "made-tools");
    // Listed twice, or writable by others: refused.
    let twice = format!("{text}\n{}", text.split("\n\n").next().unwrap());
    env.write_mode(&status, twice.as_bytes(), 0o644);
    assert_eq!(code(g.installed(&want)), Code::ListsUnreadable);
    env.write_mode(&status, text.as_bytes(), 0o666);
    assert_eq!(code(g.installed(&want)), Code::ListsUnreadable);
}

#[test]
fn an_unreadable_version_elsewhere_says_so() {
    let k = key();
    let env = spelling_env(&k.version, "1.2-", "amd64", "OTHER", SHA_B);
    let r = gate(&env, std::slice::from_ref(&k)).unwrap_err();
    assert_eq!(r.code, Code::OtherOriginSameVersion);
    assert_eq!(r.detail, "libmade1:version_unreadable");
    // An equal version, readable: the key in the detail.
    let env = spelling_env(&k.version, "0:1.2-3ubuntu0.1", "amd64", "OTHER", SHA_B);
    let r = gate(&env, std::slice::from_ref(&k)).unwrap_err();
    assert_eq!(r.code, Code::OtherOriginSameVersion);
    assert_eq!(r.detail, k.to_string());
}

/// The answer does not depend on the order of the lists: an equal
/// readable version elsewhere is named whether the unreadable one comes
/// before or after it.
#[test]
fn the_answer_does_not_depend_on_the_order_of_the_lists() {
    let k = key();
    for (first, second) in [("1.2-", "0:1.2-3ubuntu0.1"), ("0:1.2-3ubuntu0.1", "1.2-")] {
        let env = Env::new();
        put_suite(
            &env,
            "mirror.test_x_dists_zesty-security",
            "Ubuntu",
            "zesty-security",
            "GOOD",
            &packages_of(&[stanza("libmade1", &k.version, "amd64", SHA_A)]),
        );
        for (site, v) in [
            ("a.test_y_dists_zesty", first),
            ("z.test_y_dists_zesty", second),
        ] {
            put_suite(
                &env,
                site,
                "Someone",
                "zesty",
                "OTHER",
                &packages_of(&[stanza("libmade1", v, "amd64", SHA_B)]),
            );
        }
        let r = gate(&env, std::slice::from_ref(&k)).unwrap_err();
        assert_eq!(r.code, Code::OtherOriginSameVersion);
        assert_eq!(r.detail, k.to_string(), "{first} {second}");
    }
}

#[test]
fn the_reduction_agrees_with_the_comparison() {
    let vs = [
        "1.2-3",
        "0:1.2-3",
        "1.02-3",
        "1.2-03",
        "1.2",
        "1.2-0",
        "1.2.0",
        "1.2.",
        "1:1.2-3",
        "1.2~rc1",
        "1.2+b1",
        "1.2a",
        "1.2a0",
        "2.0",
        "2.0-0",
        "10",
        "010",
        "1.2-3ubuntu0.1",
        "1.2-3ubuntu0.01",
        "1.2-3ubuntu0.10",
        "a",
        // `~` and trailing parts: an end, a `~` before an end, a `~`
        // before a digit, at the end of the upstream part and of the
        // revision.
        "1.2~",
        "1.2~0",
        "1.2~~",
        "1.2~-3",
        "1.2-3~",
        "1.2-3~0",
        "1.2.~",
        "1.2~a",
        "1.2-0~",
        "1.2-~",
    ];
    for a in vs {
        for b in vs {
            let want = pezate_pkgver::deb::compare(a, b)
                .ok()
                .map(|o| o == std::cmp::Ordering::Equal);
            let got = match (
                crate::lists::reduce_for_tests(a),
                crate::lists::reduce_for_tests(b),
            ) {
                (Some(x), Some(y)) => Some(x == y),
                _ => None,
            };
            assert_eq!(got, want, "{a} {b}");
        }
    }
}

// ------------------------------------------------- the four distributions

// os-release text written from the fields os-release(5) defines (NAME,
// VERSION, ID, ID_LIKE, VERSION_ID, VERSION_CODENAME, PRETTY_NAME,
// HOME_URL), in the shape each release uses: Debian gives the major
// release only as VERSION_ID, Ubuntu YY.MM.
const OS_DEBIAN_12: &str = "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\n\
    NAME=\"Debian GNU/Linux\"\nVERSION_ID=\"12\"\nVERSION=\"12 (bookworm)\"\n\
    VERSION_CODENAME=bookworm\nID=debian\nHOME_URL=\"https://www.debian.org/\"\n";
const OS_DEBIAN_13: &str = "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\n\
    NAME=\"Debian GNU/Linux\"\nVERSION_ID=\"13\"\nVERSION=\"13 (trixie)\"\n\
    VERSION_CODENAME=trixie\nID=debian\nHOME_URL=\"https://www.debian.org/\"\n";
const OS_UBUNTU_2404: &str = "PRETTY_NAME=\"Ubuntu 24.04 LTS\"\nNAME=\"Ubuntu\"\n\
    VERSION_ID=\"24.04\"\nVERSION=\"24.04 LTS (Noble Numbat)\"\nVERSION_CODENAME=noble\n\
    ID=ubuntu\nID_LIKE=debian\nHOME_URL=\"https://www.ubuntu.com/\"\nUBUNTU_CODENAME=noble\n";
const OS_UBUNTU_2604: &str = "PRETTY_NAME=\"Ubuntu 26.04 LTS\"\nNAME=\"Ubuntu\"\n\
    VERSION_ID=\"26.04\"\nVERSION=\"26.04 LTS (Resolute Raccoon)\"\nVERSION_CODENAME=resolute\n\
    ID=ubuntu\nID_LIKE=debian\nHOME_URL=\"https://www.ubuntu.com/\"\nUBUNTU_CODENAME=resolute\n";

#[test]
fn os_release_names_each_of_the_four_distributions() {
    for (text, id, version_id, codename, keyring) in [
        (
            OS_DEBIAN_12,
            "debian",
            "12",
            "bookworm",
            crate::DEBIAN_ARCHIVE_KEYRING,
        ),
        (
            OS_DEBIAN_13,
            "debian",
            "13",
            "trixie",
            crate::DEBIAN_ARCHIVE_KEYRING_PGP,
        ),
        (
            OS_UBUNTU_2404,
            "ubuntu",
            "24.04",
            "noble",
            crate::UBUNTU_ARCHIVE_KEYRING,
        ),
        (
            OS_UBUNTU_2604,
            "ubuntu",
            "26.04",
            "resolute",
            crate::UBUNTU_ARCHIVE_KEYRING,
        ),
    ] {
        let d = crate::distro_of_os_release(text.as_bytes()).unwrap();
        assert_eq!((d.id, d.version_id, d.codename), (id, version_id, codename));
        assert_eq!(d.keyring, keyring, "{id} {version_id}");
        let (origin, naming) = match id {
            "debian" => ("Debian", crate::SecurityNaming::CodenameSuffix),
            _ => ("Ubuntu", crate::SecurityNaming::SuiteSuffix),
        };
        assert_eq!(
            (d.origin, d.security),
            (origin, naming),
            "{id} {version_id}"
        );
    }
}

#[test]
fn os_release_refuses_a_mismatched_codename() {
    for (text, from, to) in [
        (
            OS_DEBIAN_12,
            "VERSION_CODENAME=bookworm",
            "VERSION_CODENAME=trixie",
        ),
        (
            OS_DEBIAN_13,
            "VERSION_CODENAME=trixie",
            "VERSION_CODENAME=bookworm",
        ),
        (
            OS_DEBIAN_13,
            "VERSION_CODENAME=trixie",
            "VERSION_CODENAME=forky",
        ),
        (
            OS_UBUNTU_2404,
            "VERSION_CODENAME=noble",
            "VERSION_CODENAME=resolute",
        ),
        (
            OS_UBUNTU_2604,
            "VERSION_CODENAME=resolute",
            "VERSION_CODENAME=noble",
        ),
        (
            OS_UBUNTU_2604,
            "VERSION_CODENAME=resolute",
            "VERSION_CODENAME=",
        ),
        (OS_DEBIAN_12, "VERSION_CODENAME=bookworm\n", ""),
    ] {
        let bad = text.replacen(from, to, 1);
        assert_ne!(bad, text);
        let r = crate::distro_of_os_release(bad.as_bytes());
        assert_eq!(code(r), Code::OsNotSupported, "{to}");
    }
}

#[test]
fn os_release_refuses_an_unknown_version() {
    for (text, from, to) in [
        // Debian 11, a known codename of an unknown row.
        (OS_DEBIAN_12, "VERSION_ID=\"12\"", "VERSION_ID=\"11\""),
        // A point release is not a VERSION_ID the rows know.
        (OS_DEBIAN_12, "VERSION_ID=\"12\"", "VERSION_ID=\"12.8\""),
        (OS_DEBIAN_13, "VERSION_ID=\"13\"", "VERSION_ID=\"13.1\""),
        // A release without VERSION_ID (testing, unstable).
        (OS_DEBIAN_13, "VERSION_ID=\"13\"\n", ""),
        (
            OS_UBUNTU_2404,
            "VERSION_ID=\"24.04\"",
            "VERSION_ID=\"25.10\"",
        ),
        (
            OS_UBUNTU_2604,
            "VERSION_ID=\"26.04\"",
            "VERSION_ID=\"26.10\"",
        ),
        // The ID of another distribution with a version of a known row.
        (OS_DEBIAN_12, "ID=debian", "ID=raspbian"),
        (OS_UBUNTU_2604, "\nID=ubuntu", "\nID=debian"),
    ] {
        let bad = text.replacen(from, to, 1);
        assert_ne!(bad, text);
        let r = crate::distro_of_os_release(bad.as_bytes());
        assert_eq!(code(r), Code::OsNotSupported, "{to}");
    }
    let bullseye = "ID=debian\nVERSION_ID=\"11\"\nVERSION_CODENAME=bullseye\n";
    assert_eq!(
        code(crate::distro_of_os_release(bullseye.as_bytes())),
        Code::OsNotSupported
    );
    assert!(crate::distro("debian", "11").is_none());
}

#[test]
fn every_row_names_a_trusted_root_keyring_of_its_archive() {
    let mut seen = BTreeSet::new();
    for d in DISTROS {
        assert!(crate::TRUSTED_ROOTS.contains(&d.keyring), "{}", d.id);
        assert_ne!(d.keyring, gpgv::GPGV);
        let want = match (d.id, d.version_id) {
            ("debian", "12") => crate::DEBIAN_ARCHIVE_KEYRING,
            // Debian 13 installs the keyring under its `.pgp` name and
            // makes the `.gpg` name a link, which is refused.
            ("debian", "13") => crate::DEBIAN_ARCHIVE_KEYRING_PGP,
            ("ubuntu", _) => crate::UBUNTU_ARCHIVE_KEYRING,
            other => panic!("unexpected row {other:?}"),
        };
        assert_eq!(d.keyring, want, "{} {}", d.id, d.version_id);
        // One row per (ID, VERSION_ID) and per codename.
        assert!(seen.insert((d.id, d.version_id)));
        assert!(seen.insert(("codename", d.codename)));
    }
    // The first row is Ubuntu 24.04.
    assert_eq!((DISTROS[0].id, DISTROS[0].codename), ("ubuntu", "noble"));
}

/// The rows are the releases of `packaging/deb-target.sh` (the source of
/// truth for the suite names): its `<target>) suite=<codename>
/// keyring=<package> ;;` lines, read here so that the two cannot drift.
#[test]
fn the_rows_match_the_packaging_targets() {
    const TARGETS: &str = include_str!("../../../packaging/deb-target.sh");
    let mut from_packaging = BTreeSet::new();
    for line in TARGETS.lines() {
        let line = line.trim();
        let Some((target, rest)) = line.split_once(") suite=") else {
            continue;
        };
        let rest = rest.strip_suffix(" ;;").unwrap();
        let (suite, keyring) = rest.split_once(" keyring=").unwrap();
        let (id, version_id) = if let Some(v) = target.strip_prefix("deb") {
            ("debian", v)
        } else if let Some(v) = target.strip_prefix("ubuntu") {
            ("ubuntu", v)
        } else {
            panic!("unexpected target {target}");
        };
        assert!(
            ["debian-archive-keyring", "ubuntu-keyring"].contains(&keyring),
            "unexpected keyring package {keyring}"
        );
        from_packaging.insert((id, version_id, suite, keyring));
    }
    assert_eq!(from_packaging.len(), 4);
    // The package each row's keyring file belongs to.
    let package_of = |path: &str| match path {
        crate::DEBIAN_ARCHIVE_KEYRING | crate::DEBIAN_ARCHIVE_KEYRING_PGP => {
            "debian-archive-keyring"
        }
        crate::UBUNTU_ARCHIVE_KEYRING => "ubuntu-keyring",
        other => panic!("unexpected keyring {other}"),
    };
    let rows: BTreeSet<_> = DISTROS
        .iter()
        .map(|d| (d.id, d.version_id, d.codename, package_of(d.keyring)))
        .collect();
    assert_eq!(rows, from_packaging);
}

#[test]
fn security_naming_of_each_archive() {
    use crate::SecurityNaming::{CodenameSuffix, SuiteSuffix};
    let s = |n: crate::SecurityNaming, suite: Option<&str>, codename: Option<&str>| {
        n.is_security_suite("bookworm", suite, codename)
    };
    // Ubuntu: Suite <codename>-security, Codename <codename>.
    assert!(s(SuiteSuffix, Some("bookworm-security"), Some("bookworm")));
    for (suite, codename) in [
        (Some("bookworm"), Some("bookworm")),
        (Some("bookworm-updates"), Some("bookworm")),
        (Some("bookworm-security"), Some("trixie")),
        (Some("trixie-security"), Some("bookworm")),
        (Some("oldstable-security"), Some("bookworm-security")),
        (None, Some("bookworm")),
        (Some("bookworm-security"), None),
    ] {
        assert!(!s(SuiteSuffix, suite, codename), "{suite:?} {codename:?}");
    }
    // Debian: Codename <codename>-security, Suite <class>-security.
    for suite in [
        "stable-security",
        "oldstable-security",
        "oldoldstable-security",
    ] {
        assert!(s(CodenameSuffix, Some(suite), Some("bookworm-security")));
    }
    for (suite, codename) in [
        // The main archive and its updates.
        (Some("oldstable"), Some("bookworm")),
        (Some("oldstable-updates"), Some("bookworm-updates")),
        (
            Some("oldstable-proposed-updates"),
            Some("bookworm-proposed-updates"),
        ),
        // The Ubuntu shape under the Debian naming.
        (Some("bookworm-security"), Some("bookworm")),
        // Another release's security suite.
        (Some("stable-security"), Some("trixie-security")),
        // A Suite that is not a class with -security.
        (Some("-security"), Some("bookworm-security")),
        (Some("oldstable"), Some("bookworm-security")),
        (Some("Stable-security"), Some("bookworm-security")),
        (Some("stable-security-security"), Some("bookworm-security")),
        (
            Some("bookworm-security"),
            Some("bookworm-security-security"),
        ),
        (None, Some("bookworm-security")),
        (Some("stable-security"), None),
    ] {
        assert!(
            !s(CodenameSuffix, suite, codename),
            "{suite:?} {codename:?}"
        );
    }
}

const DEBIAN_SHAPED: crate::Distro = crate::Distro {
    id: "debian",
    version_id: "99",
    keyring: "/unused",
    origin: "Debian",
    codename: "zesty",
    security: crate::SecurityNaming::CodenameSuffix,
    requires_valid_until: true,
    measured: true,
};

/// One security suite of the given signed `Origin`, `Suite` and
/// `Codename`, offering the package of [`key`], valid until a week
/// after its `Date`.
fn named_security_env(origin: &str, suite: &str, codename: &str) -> Env {
    security_env_until(
        origin,
        suite,
        codename,
        Some("Thu, 03 Dec 2026 12:00:00 UTC"),
        "GOOD",
    )
}

/// The same, with `Valid-Until` given or left out and the fake `gpgv`'s
/// answer.
fn security_env_until(
    origin: &str,
    suite: &str,
    codename: &str,
    until: Option<&str>,
    token: &str,
) -> Env {
    let env = Env::new();
    let pk = packages_of(&[stanza("libmade1", "1.2-3ubuntu0.1", "amd64", SHA_A)]);
    let mut body = release_body(origin, suite, codename, &[(PKG, pk.as_bytes())]);
    if let Some(u) = until {
        body = body.replacen(
            "Architectures:",
            &format!("Valid-Until: {u}\nArchitectures:"),
            1,
        );
    }
    let prefix = "mirror.test_x_dists_zesty-security";
    env.put(&format!("{prefix}_InRelease"), &clearsign(&body, token));
    env.put(
        &format!("{prefix}_main_binary-amd64_Packages"),
        pk.as_bytes(),
    );
    env
}

#[test]
fn the_gate_follows_each_security_naming() {
    let debian = named_security_env("Debian", "oldstable-security", "zesty-security");
    let idx = debian.scan().unwrap();
    let ev = idx
        .security_gate(&DEBIAN_SHAPED, "zesty", "amd64", NOW, &[key()])
        .unwrap();
    assert_eq!(ev[0].origin.suite.as_deref(), Some("oldstable-security"));
    assert_eq!(ev[0].origin.codename.as_deref(), Some("zesty-security"));
    // The Ubuntu naming does not take the Debian shape.
    assert_eq!(
        code(idx.security_gate(&DISTRO, "zesty", "amd64", NOW, &[key()])),
        Code::NotSecurityOrigin
    );
    // Nor the Debian naming the Ubuntu shape.
    let ubuntu_shaped = named_security_env("Debian", "zesty-security", "zesty");
    let idx = ubuntu_shaped.scan().unwrap();
    assert_eq!(
        code(idx.security_gate(&DEBIAN_SHAPED, "zesty", "amd64", NOW, &[key()])),
        Code::NotSecurityOrigin
    );
    // The Debian shape with another Origin, or of another release.
    for (origin, suite, codename) in [
        ("Ubuntu", "oldstable-security", "zesty-security"),
        ("Debian", "oldstable-security", "artful-security"),
        ("Debian", "oldstable-updates", "zesty-updates"),
        ("Debian", "oldstable", "zesty"),
    ] {
        let env = named_security_env(origin, suite, codename);
        let idx = env.scan().unwrap();
        assert_eq!(
            code(idx.security_gate(&DEBIAN_SHAPED, "zesty", "amd64", NOW, &[key()])),
            Code::NotSecurityOrigin,
            "{origin} {suite} {codename}"
        );
    }
}

// ------------------------------------- several signatures, Valid-Until

/// The `Valid-Until` of the made-up security suites, a week after their
/// `Date`.
const UNTIL: i64 = 1_796_299_200;

#[test]
fn a_security_suite_must_not_have_expired_on_any_row() {
    let ubuntu = security_env_until(
        "Ubuntu",
        "zesty-security",
        "zesty",
        Some("Thu, 03 Dec 2026 12:00:00 UTC"),
        "GOOD",
    );
    let debian = named_security_env("Debian", "oldstable-security", "zesty-security");
    for (env, distro) in [(&ubuntu, &DISTRO), (&debian, &DEBIAN_SHAPED)] {
        let idx = env.scan().unwrap();
        for now in [NOW, UNTIL] {
            assert!(
                idx.security_gate(distro, "zesty", "amd64", now, &[key()])
                    .is_ok(),
                "{} {now}",
                distro.id
            );
        }
        let r = idx
            .security_gate(distro, "zesty", "amd64", UNTIL + 1, &[key()])
            .unwrap_err();
        assert_eq!(r.code, Code::InreleaseExpired, "{}", distro.id);
        assert!(r.detail.ends_with("_InRelease:valid_until"), "{}", r.detail);
    }
}

#[test]
fn a_debian_security_suite_without_valid_until_is_refused() {
    let env = security_env_until(
        "Debian",
        "oldstable-security",
        "zesty-security",
        None,
        "GOOD",
    );
    let idx = env.scan().unwrap();
    let r = idx
        .security_gate(&DEBIAN_SHAPED, "zesty", "amd64", NOW, &[key()])
        .unwrap_err();
    assert_eq!(r.code, Code::InreleaseExpired);
    assert!(r.detail.ends_with(":valid_until_missing"), "{}", r.detail);
    // The Ubuntu rows do not ask for it.
    let env = security_env_until("Ubuntu", "zesty-security", "zesty", None, "GOOD");
    let idx = env.scan().unwrap();
    assert!(idx
        .security_gate(&DISTRO, "zesty", "amd64", NOW, &[key()])
        .is_ok());
    // The fixed rows: Debian's ask for it, Ubuntu's do not.
    for d in DISTROS {
        assert_eq!(d.requires_valid_until, d.id == "debian", "{}", d.version_id);
    }
}

#[test]
fn a_security_suite_with_a_missing_key_passes_with_every_signature_kept() {
    let env = security_env_until(
        "Debian",
        "oldstable-security",
        "zesty-security",
        Some("Thu, 03 Dec 2026 12:00:00 UTC"),
        "MULTITWO",
    );
    let idx = env.scan().unwrap();
    let ev = idx
        .security_gate(&DEBIAN_SHAPED, "zesty", "amd64", NOW, &[key()])
        .unwrap();
    let o = &ev[0].origin;
    assert_eq!(o.primary_fingerprint, PRI_FPR);
    assert_eq!(o.primary_fingerprints, [PRI_FPR]);
    assert_eq!(o.ignored_signatures.len(), 1);
    assert_eq!(
        o.ignored_signatures[0].kind,
        crate::gpgv::IgnoredKind::UnknownKey
    );
    assert_eq!(o.ignored_signatures[0].fingerprint, None);
    // The same run with the printed text cut short (no Valid-Until in
    // it): refused before anything is parsed.
    let env = security_env_until(
        "Debian",
        "oldstable-security",
        "zesty-security",
        Some("Thu, 03 Dec 2026 12:00:00 UTC"),
        "CUTTWO",
    );
    let r = env.scan().unwrap_err();
    assert_eq!(r.code, Code::GpgvFailed);
    assert!(r.detail.ends_with(":signed_text_mismatch"), "{}", r.detail);
}

/// Ubuntu 26.04 is a known row that is not measured: os-release still
/// names it (the boot checks tell it from an unknown OS by this), but
/// the security gate has no distribution there. Ubuntu 24.04 and
/// Debian 12 and 13 are measured and unchanged.
#[test]
fn only_measured_rows_have_a_security_gate() {
    let measured: Vec<_> = DISTROS
        .iter()
        .filter(|d| d.measured)
        .map(|d| (d.id, d.version_id))
        .collect();
    assert_eq!(
        measured,
        [("ubuntu", "24.04"), ("debian", "12"), ("debian", "13")]
    );
    assert!(!crate::distro("ubuntu", "26.04").unwrap().measured);
    assert_eq!(Code::ReleaseNotMeasured.word(), "release_not_measured");
    assert_eq!(Code::ReleaseNotMeasured.auto_word(), "release_not_measured");

    let env = Env::new();
    let first = env.root.join("os-release");
    let second = env.root.join("usr-os-release");
    for (text, want) in [
        (OS_UBUNTU_2404, Ok("noble")),
        (OS_DEBIAN_12, Ok("bookworm")),
        (OS_DEBIAN_13, Ok("trixie")),
        (OS_UBUNTU_2604, Err(Code::ReleaseNotMeasured)),
    ] {
        // The reader names every row, the unmeasured one included.
        let d = crate::distro_of_os_release(text.as_bytes()).unwrap();
        assert_eq!(d.measured, want.is_ok(), "{}", d.codename);
        let _ = std::fs::remove_file(&first);
        env.write_mode(&first, text.as_bytes(), 0o644);
        let got = autogate::distro_from(&first, &second, env.uid);
        match want {
            Ok(codename) => assert_eq!(got.unwrap().codename, codename),
            Err(c) => {
                let r = got.unwrap_err();
                assert_eq!((r.code, r.detail.as_str()), (c, "os_release"));
            }
        }
    }
}

/// The gate itself refuses a row that is not measured, before it looks
/// at the lists: the same lists pass for the measured row.
#[test]
fn the_security_gate_refuses_a_release_not_measured() {
    let env = security_env_until("Ubuntu", "zesty-security", "zesty", None, "GOOD");
    let idx = env.scan().unwrap();
    assert!(idx
        .security_gate(&DISTRO, "zesty", "amd64", NOW, &[key()])
        .is_ok());
    let unmeasured = crate::Distro {
        measured: false,
        ..DISTRO
    };
    let r = idx
        .security_gate(&unmeasured, "zesty", "amd64", NOW, &[key()])
        .unwrap_err();
    assert_eq!(
        (r.code, r.detail.as_str()),
        (Code::ReleaseNotMeasured, "zesty")
    );
    // The fixed Ubuntu 26.04 row, whatever the lists hold.
    let resolute = crate::distro("ubuntu", "26.04").unwrap();
    assert_eq!(
        code(idx.security_gate(resolute, "resolute", "amd64", NOW, &[key()])),
        Code::ReleaseNotMeasured
    );
}

/// KNOWN GAP, today: a scan gives every `InRelease` file in the lists
/// directory to `gpgv`, those of other repositories included, although
/// the gate only uses the distribution's security suite. Here the
/// security suite and two other repositories (one signed by a key the
/// keyring does not hold, one by a key it does) make three calls, and
/// the gate passes. Expected after the coming change: only the
/// security suite's file is given to `gpgv` (one call), with the same
/// answer of the gate.
#[test]
fn known_gap_every_inrelease_is_given_to_gpgv() {
    let (env, _) = security_env();
    let other = packages_of(&[stanza("demo-tool", "2.0-1", "amd64", SHA_B)]);
    put_suite(
        &env,
        "third.invalid_a_dists_zesty",
        "Someone",
        "zesty",
        "OTHER",
        &other,
    );
    put_suite(
        &env,
        "third.invalid_b_dists_zesty",
        "SomeoneElse",
        "zesty",
        "GOOD",
        &other,
    );
    let fake = Fake::default();
    let idx = lists::scan(&env.lists(), &env.gpgv(&fake), &env.opts()).unwrap();
    let calls = fake.calls.lock().unwrap();
    assert_eq!(calls.len(), 3);
    let given: BTreeSet<Vec<u8>> = calls.iter().map(|(_, _, stdin)| stdin.clone()).collect();
    for name in [
        "mirror.test_x_dists_zesty-security_InRelease",
        "third.invalid_a_dists_zesty_InRelease",
        "third.invalid_b_dists_zesty_InRelease",
    ] {
        let file = std::fs::read(env.lists().join(name)).unwrap();
        assert!(given.contains(&file), "{name}");
    }
    let ev = idx
        .security_gate(&DISTRO, "zesty", "amd64", NOW, &[key()])
        .unwrap();
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].origin.suite.as_deref(), Some("zesty-security"));
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The signed automatic-approval policy (`pezate-policy/1`): made only
//! with `sudo pezate-config-apply --auto-policy` ([`run_auto_policy`]).
//! The guided setup never signs a policy and prints nothing about
//! automatic approval; `pezate help` and pezate-config-apply(8) name that
//! command.
//!
//! What a policy says is fixed by this code and by
//! `pezate_approval::policy`: automatic approval on, this host's id, `PL0`,
//! the `snapper` backend, issued now and ending [`pezate_approval::policy::
//! MAX_DAYS`] days later, and a random id. Nothing of it comes from the
//! setup's bundle or from the AI: the bundle cannot name the policy at
//! all (its reader refuses unknown keys, and `approval.mode` is one of
//! the keys the setup never changes), and `--auto-policy` runs only on a
//! configuration that declares `PL0` and the `snapper` backend.
//!
//! The order:
//!
//! 0. before it opens anything, the program lists `/proc/self/fd`: a
//!    descriptor other than 0, 1, 2 and the one listing it is
//!    [`AUTO_FD_INHERITED`] ([`fds_ok`]). sudo(8) closes the others; a
//!    descriptor this program opens later is close-on-exec, so the
//!    signing child gets 0, 1 and 2 only;
//! 1. the host id is read from the file the executor publishes and a
//!    random policy id is taken; the policy's canonical bytes are made;
//! 2. the whole policy is shown on the terminal (with the policy in place
//!    now, if any), with [`IN_ADVANCE`], then asked `y` (anything else is
//!    no);
//! 3. the person's approval key is looked at, as root, without opening
//!    it: `~/.config/pezate/approval_ed25519` below the home of the
//!    passwd(5) entry, every directory walked with no link; the key must
//!    be a regular file of the person with mode 0600 or narrower, and its
//!    directory the person's with mode 0700 or narrower
//!    ([`BAD_KEY_MODE`] otherwise, and nothing is signed);
//! 4. ssh-keygen(1) `-y -P '' -f <key>` runs as the person, the same way
//!    as the signing of step 5 ([`real::person_command`]), with standard
//!    input, output and error on `/dev/null`, in a process group of its
//!    own, for at most [`PASSPHRASE_TIMEOUT_SECS`] seconds: exit status 0
//!    means the key opens with the empty passphrase, which is
//!    [`APPROVAL_KEY_NO_PASSPHRASE`], and nothing is signed. A run that
//!    cannot start or does not end in time is
//!    [`PASSPHRASE_CHECK_FAILED`] (its process group is killed). pezate
//!    never reads the key or a passphrase; the passphrase given is always
//!    the empty one, never a real one on a command line;
//! 5. ssh-keygen(1) `-Y sign -n pezate-policy/1 -f <key>` runs as the
//!    person (uid and primary gid of the passwd entry, no supplementary
//!    group, the environment only `HOME` and `PATH`; no `SSH_AUTH_SOCK`,
//!    so no agent key can sign; `no_new_privs` set), with the policy's bytes on its standard
//!    input and the signature read from its standard output; root never
//!    opens the private key. When the passphrase typed was wrong,
//!    ssh-keygen is run again with the same request, at most three runs
//!    in all (`pezate_approval::signing`, the rule of every command that
//!    signs); steps 1 to 4 are not done again. Its standard error is
//!    read for that comparison; that of the run that ends the signing
//!    is shown once on the terminal after the line "ssh-keygen said:",
//!    with control characters replaced, and is never logged;
//! 6. root checks the returned signature over its own bytes, in the
//!    namespace `pezate-policy/1`, with the same verifier as the
//!    executor (`pezate_approval::policy::verify`) and the keys of
//!    `signers.d` now, and that the key is the person's ([`POLICY_SIGN_FAILED`]
//!    otherwise, and nothing is placed);
//! 7. the two files are placed in `/etc/pezate/auto-approval/`, where the
//!    executor reads them ([`place_new`]: each made unnamed and linked in,
//!    never over a file; or [`replace`]: both written in a new directory
//!    that is swapped with the old one in one `renameat2(2)`
//!    `RENAME_EXCHANGE`).
//!
//! A security key (a `.pub` whose key type starts with `sk-`) is
//! [`APPROVAL_KEY_KIND_NOT_SUPPORTED`], decided from the public key root
//! reads before anything is shown ([`read_public`]).
//!
//! Behaviour taken from the manual pages only: ssh-keygen(1) (`-Y sign`,
//! `-n`, `-f`, signing standard input to standard output; `-y`, `-P`),
//! sudo(8)
//! (closing descriptors), proc(5) (`/proc/self/fd`), prctl(2)
//! (`PR_SET_NO_NEW_PRIVS`), pipe(7), open(2), linkat(2), renameat2(2),
//! passwd(5).

// The system traits answer `Err(())` on purpose, as in `from_setup`.
#![allow(clippy::result_unit_err)]

use std::ffi::OsStr;
use std::io::Write;
use std::os::fd::OwnedFd;

use pezate_approval::policy::{self, Policy};
use pezate_approval::Signer;
use rustix::fs::{self as rfs, AtFlags, FileType, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;

use crate::approver::{self, Person};
use crate::from_setup::{SetupPaths, SetupSystem, Terminal};
use crate::{fsio, Error, Paths};

/// The option. Only alone.
pub const AUTO_POLICY_OPTION: &str = "--auto-policy";

/// The policy's directory below the configuration directory: the
/// executor's (`pezated-exec`'s `auto_policy::POLICY_DIR`).
pub const POLICY_DIR: &str = "auto-approval";
/// The policy.
pub const POLICY_FILE: &str = "policy.json";
/// Its armoured signature.
pub const SIGNATURE_FILE: &str = "policy.json.sig";
/// The new directory [`replace`] fills before the swap, below the
/// configuration directory.
pub const STAGING_DIR: &str = ".auto-approval.new";
/// Mode of the directory and of the two files.
pub const DIR_MODE: u32 = 0o755;

/// The program that signs, at a fixed path.
pub const SSH_KEYGEN: &str = "/usr/bin/ssh-keygen";
/// `PATH` of the signing child.
pub const SIGN_PATH: &str = "/usr/bin:/bin";
/// How long the signing child may take (the person may type a
/// passphrase), in seconds.
pub const SIGN_TIMEOUT_SECS: u64 = 300;

/// How long the passphrase check may take, in seconds: it never asks
/// anything, so it ends at once.
pub const PASSPHRASE_TIMEOUT_SECS: u64 = 10;

/// The variables an `ssh-keygen` started here must not have: the agent's
/// socket (a key an agent holds would sign without its passphrase being
/// typed), the askpass program and its switch, and the displays an
/// askpass program would use. Both children get an environment of
/// `HOME` and `PATH` only, so none of these is ever set.
pub const AGENT_VARS: [&str; 5] = [
    "SSH_AUTH_SOCK",
    "SSH_ASKPASS",
    "SSH_ASKPASS_REQUIRE",
    "DISPLAY",
    "WAYLAND_DISPLAY",
];

/// ssh-keygen's arguments for the passphrase check: print the public key
/// of the private key `key`, opening it with the empty passphrase
/// (ssh-keygen(1), `-y`, `-P`). `-P` is always the empty string, so
/// ssh-keygen never asks and no real passphrase is ever on a command
/// line (where `/proc/<pid>/cmdline` would show it).
pub fn passphrase_args(key: &str) -> [&str; 5] {
    ["-y", "-P", "", "-f", key]
}

/// ssh-keygen's arguments: sign standard input in the policy namespace
/// with `key`, to standard output (ssh-keygen(1), `-Y sign`).
pub fn sign_args(key: &str) -> [&str; 6] {
    [
        "-Y",
        "sign",
        "-n",
        pezate_approval::POLICY_NAMESPACE,
        "-f",
        key,
    ]
}

/// The host is not declared `PL0` (`--auto-policy`).
pub const AUTO_NOT_PL0: &str = "auto_not_pl0";
/// The configuration does not use the `snapper` backend.
pub const AUTO_NOT_SNAPPER: &str = "auto_not_snapper";
/// No person with an approval key registered in `signers.d`.
pub const AUTO_NO_APPROVAL_KEY: &str = "auto_no_approval_key";
/// The private key or its directory is a link, another owner's, or open
/// to others.
pub const BAD_KEY_MODE: &str = "bad_key_mode";
/// ssh-keygen failed, or its signature is not over root's bytes with the
/// person's registered key.
pub const POLICY_SIGN_FAILED: &str = "policy_sign_failed";
/// The private key opens with the empty passphrase.
pub const APPROVAL_KEY_NO_PASSPHRASE: &str = "approval_key_no_passphrase";
/// The key is a security key (an `sk-` key type).
pub const APPROVAL_KEY_KIND_NOT_SUPPORTED: &str = "approval_key_kind_not_supported";
/// The passphrase check could not run: ssh-keygen is missing or not
/// root's, could not be started as the person, or did not end in time.
pub const PASSPHRASE_CHECK_FAILED: &str = "passphrase_check_failed";
/// The executor's host id file cannot be read.
pub const HOST_ID_UNAVAILABLE: &str = "host_id_unavailable";
/// A policy appeared in its directory after it was looked at.
pub const POLICY_EXISTS: &str = "policy_exists";
/// [`STAGING_DIR`] is there already, left by a run that stopped.
pub const POLICY_STAGING_LEFT: &str = "policy_staging_left";
/// The program was started with a descriptor open other than 0, 1 and 2
/// ([`fds_ok`]).
pub const AUTO_FD_INHERITED: &str = "auto_fd_inherited";

/// The codes of the policy and their exit statuses. Statuses 16 to 19
/// and 33 to 35 are this option's own; none overlaps `pezate-setup-root`'s
/// (20 to 31, 36 and 37) or 32, kept free next to them for the setup.
/// [`AUTO_FD_INHERITED`] shares 3 with `not_root` (not started the way
/// it must be).
pub const AUTO_CODES: &[(&str, u8)] = &[
    (AUTO_NOT_PL0, 16),
    (AUTO_NOT_SNAPPER, 16),
    (AUTO_NO_APPROVAL_KEY, 17),
    (BAD_KEY_MODE, 18),
    (POLICY_SIGN_FAILED, 19),
    (APPROVAL_KEY_NO_PASSPHRASE, 33),
    (APPROVAL_KEY_KIND_NOT_SUPPORTED, 34),
    (PASSPHRASE_CHECK_FAILED, 35),
    (HOST_ID_UNAVAILABLE, 7),
    (POLICY_EXISTS, 6),
    (POLICY_STAGING_LEFT, 6),
    (AUTO_FD_INHERITED, 3),
];

/// The fixed sentence of each code of [`AUTO_CODES`].
pub fn sentence(code: &str) -> Option<&'static str> {
    Some(match code {
        AUTO_NOT_PL0 => {
            "This host is not declared Protect-0. Automatic approval works only on a \
             Protect-0 host, a test machine you can rebuild; do not lower the protection \
             level to use it."
        }
        AUTO_NOT_SNAPPER => {
            "automatic approval needs snapper restore points: [snapshot] backend must be \
             \"snapper\" in /etc/pezate/pezate.toml"
        }
        AUTO_NO_APPROVAL_KEY => {
            "the person who ran sudo has no approval key registered: create \
             ~/.config/pezate/approval_ed25519 and put its public key in \
             /etc/pezate/signers.d/ as in \"2. Allow yourself to approve\" of the \
             getting-started guide, then run: sudo pezate-config-apply --auto-policy"
        }
        BAD_KEY_MODE => {
            "nothing was signed: the approval key must be a file of its owner with mode \
             0600 in a directory with mode 0700, and neither may be a link. Fix it with: \
             chmod 700 ~/.config/pezate; chmod 600 ~/.config/pezate/approval_ed25519"
        }
        POLICY_SIGN_FAILED => {
            "the policy was not signed by your registered approval key over the policy \
             shown, so nothing was placed"
        }
        APPROVAL_KEY_NO_PASSPHRASE => {
            "the approval key has no passphrase, so pezate does not use it and nothing was \
             signed. Add one, as yourself, with ssh-keygen -p -f \
             ~/.config/pezate/approval_ed25519; ssh-keygen asks for it on your terminal, and \
             pezate never reads it. Then run: sudo pezate-config-apply --auto-policy"
        }
        APPROVAL_KEY_KIND_NOT_SUPPORTED => {
            "pezate does not use a security key (sk-ssh-ed25519) as the approval key in this \
             version. Make an ed25519 key with a passphrase (see \"2. Allow yourself to \
             approve\" in the getting-started guide)."
        }
        PASSPHRASE_CHECK_FAILED => {
            "nothing was signed: /usr/bin/ssh-keygen could not check, as you, that the \
             approval key has a passphrase (it is missing, not root's, or did not end within \
             10 seconds)"
        }
        HOST_ID_UNAVAILABLE => {
            "the executor's host id (/run/pezate-exec/host_id) cannot be read: start \
             pezated-exec, then run: sudo pezate-config-apply --auto-policy"
        }
        POLICY_EXISTS => {
            "a policy appeared in /etc/pezate/auto-approval after it was looked at, so \
             nothing was written; look at it, then run: sudo pezate-config-apply \
             --auto-policy"
        }
        POLICY_STAGING_LEFT => {
            "the directory /etc/pezate/.auto-approval.new is left from a run that stopped, \
             so nothing was written; remove it with: sudo rm -r \
             /etc/pezate/.auto-approval.new, then run: sudo pezate-config-apply \
             --auto-policy"
        }
        AUTO_FD_INHERITED => {
            "it was started with a file descriptor open other than 0, 1 and 2, which the \
             signing ssh-keygen would inherit; run it through sudo, which closes the \
             others: sudo pezate-config-apply --auto-policy"
        }
        _ => return None,
    })
}

/// The line before the policy's text.
pub const POLICY_HEADER: &str =
    "The automatic-approval policy to sign (/etc/pezate/auto-approval/policy.json):";

/// The lines after the policy's text.
pub const POLICY_NOTE: &[&str] = &[
    "With it, and with [approval] mode = \"auto-low-risk\" and [rollback] mode = \"auto\" in \
     /etc/pezate/pezate.toml, pezate approves by itself, on this host until not_after, the \
     security updates that pezate's fixed rules class as low-risk, and takes a snapper \
     restore point first. Which updates qualify and how many a day are fixed in pezate's \
     code; the policy cannot widen them.",
    "To stop it, remove /etc/pezate/auto-approval/policy.json, or remove your key from \
     /etc/pezate/signers.d.",
];

/// Shown just before [`SIGN_PROMPT`] or [`REPLACE_PROMPT`].
pub const IN_ADVANCE: &str = "Signing a policy is your approval, given in advance, of every \
     procedure it covers; pezate does not ask you again before it applies them. A rollback \
     itself can fail.";

/// The line before the policy in place now.
pub const OLD_HEADER: &str = "The policy in place now (it would be replaced):";

/// Shown instead of a policy in place that is not printable text.
pub const OLD_NOT_SHOWN: &str = "(the file in place is not printable text; it is not shown)";

/// Asked after the policy.
pub const SIGN_PROMPT: &str = "Sign this policy with your approval key \
     (~/.config/pezate/approval_ed25519) and place it? Type y to sign [y/N]: ";

/// Asked after the policy in place and the new one.
pub const REPLACE_PROMPT: &str = "Replace the policy in place with this one, signed with your \
     approval key (~/.config/pezate/approval_ed25519)? Type y to replace [y/N]: ";

/// Printed just before ssh-keygen runs.
pub const SIGNING_LINE: &str =
    "ssh-keygen now signs the policy as you; it asks for your approval key's passphrase.";

/// Printed when the policy was placed.
pub fn placed_line(s: &Signed) -> String {
    format!(
        "Automatic approval policy placed: /etc/pezate/auto-approval/{POLICY_FILE} ({}, \
         signed by {}, until {}).",
        s.sha256, s.fingerprint, s.policy.not_after
    )
}

/// A setting of `pezate.toml` that automatic approval needs: its table,
/// its key and the value.
pub type Setting = (&'static str, &'static str, &'static str);

/// `[approval] mode`: the configuration asks for the mode the policy
/// names ([`pezate_approval::policy::MODE`], the same word in both).
pub const APPROVAL_SETTING: Setting = ("approval", "mode", pezate_approval::policy::MODE);

/// `[rollback] mode`: automatic rollback, the default. The tests read
/// both settings with the configuration's own reader, so a spelling
/// that it no longer takes fails there.
pub const ROLLBACK_SETTING: Setting = ("rollback", "mode", "auto");

/// `s` as [`not_active_line`] writes it: `[approval] mode =
/// "auto-low-risk"`.
pub fn setting_text(s: Setting) -> String {
    format!("[{}] {} = \"{}\"", s.0, s.1, s.2)
}

/// The settings of `cfg` that keep a signed policy from being in force:
/// [`APPROVAL_SETTING`] while the approval mode is another one, and
/// [`ROLLBACK_SETTING`] while rollback is not automatic.
pub fn not_active_settings(cfg: &pezate_config::Config) -> Vec<Setting> {
    let mut v = Vec::new();
    if cfg.approval.mode != pezate_config::Mode::AutoLowRisk {
        v.push(APPROVAL_SETTING);
    }
    if cfg.rollback.mode != pezate_config::RollbackMode::Auto {
        v.push(ROLLBACK_SETTING);
    }
    v
}

/// [`not_active_line`] as a template; `{keys}` is one setting, or the
/// two joined with [`KEYS_JOIN`].
pub const NOT_ACTIVE: &str = "Automatic approval is signed but not active yet: set {keys} in \
     /etc/pezate/pezate.toml, then run sudo pezate-config-apply. See \
     pezate-config-apply(8).";

/// Between the two settings of [`NOT_ACTIVE`].
pub const KEYS_JOIN: &str = " and ";

/// Printed after [`placed_line`] while the configuration read by this
/// run still keeps automatic approval off: it names exactly the settings
/// of [`not_active_settings`]. `None` when there is none. English
/// only, as every other line of `--auto-policy`.
pub fn not_active_line(cfg: &pezate_config::Config) -> Option<String> {
    let keys: Vec<String> = not_active_settings(cfg)
        .into_iter()
        .map(setting_text)
        .collect();
    (!keys.is_empty())
        .then(|| pezate_i18n::subst(NOT_ACTIVE, &[("keys", keys.join(KEYS_JOIN).as_str())]))
}

/// The event of the `--auto-policy` record.
pub const AUDIT_EVENT: &str = "auto_policy_placed";

/// `secs` since 1970 as `YYYY-MM-DDTHH:MM:SSZ` (UTC, the proleptic
/// Gregorian calendar of the civil-from-days computation).
pub fn utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// The policy for `host_id`, with the id `policy_id`, issued at `now`:
/// every field fixed but these three, and its canonical bytes.
pub fn build(host_id: &str, policy_id: &str, now: u64) -> Result<(Policy, Vec<u8>), Error> {
    let days = u64::try_from(policy::MAX_DAYS).map_err(|_| Error::new("bad_value"))?;
    let p = Policy {
        schema: policy::SCHEMA.to_string(),
        policy_id: policy_id.to_string(),
        mode: policy::MODE.to_string(),
        enabled: true,
        host_id: host_id.to_string(),
        protection_level: policy::PROTECTION_LEVEL.to_string(),
        restore_backend: policy::RESTORE_BACKEND.to_string(),
        issued_at: utc(now),
        not_after: utc(now + days * 86_400),
    };
    let bytes = policy::to_bytes(&p).map_err(|_| Error::new("bad_value"))?;
    Ok((p, bytes))
}

/// The person who signs, with the home of their passwd(5) entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Holder {
    /// The checked person.
    pub person: Person,
    /// `pw_dir`.
    pub home: String,
}

/// The home of `name` in `passwd` (the first line of that name, as
/// getpwnam(3) answers): an absolute path.
pub fn home_of(passwd: &str, name: &str) -> Result<String, Error> {
    let refused = || Error {
        code: "approver_refused",
        detail: Some("home"),
        field: None,
        profile: None,
    };
    let line = passwd
        .lines()
        .find(|l| l.split(':').next() == Some(name))
        .ok_or_else(refused)?;
    let home = line.split(':').nth(5).ok_or_else(refused)?;
    if !home.starts_with('/') {
        return Err(refused());
    }
    Ok(home.to_string())
}

/// The person `SUDO_UID` names (the first passwd line of that uid, as
/// getpwuid(3) answers), checked as the setup checks the person of fd 3
/// ([`approver::check_person`]), and their home. `approver_refused`
/// otherwise; `auto_no_approval_key` when `SUDO_UID` is not set (root's
/// own shell: nobody to sign).
pub fn holder_of_uid(passwd: &str, sudo_uid: Option<&OsStr>) -> Result<Holder, Error> {
    let Some(raw) = sudo_uid else {
        return Err(Error::new(AUTO_NO_APPROVAL_KEY));
    };
    let refused = || Error {
        code: "approver_refused",
        detail: Some("sudo_uid"),
        field: None,
        profile: None,
    };
    let want = raw.to_str().ok_or_else(refused)?;
    let name = passwd
        .lines()
        .map(|l| l.split(':').collect::<Vec<_>>())
        .find(|f| f.get(2) == Some(&want))
        .and_then(|f| f.first().map(|n| n.to_string()))
        .ok_or_else(refused)?;
    let person = approver::check_person(passwd, &name, sudo_uid)?;
    let home = home_of(passwd, &person.name)?;
    Ok(Holder { person, home })
}

fn walk_err(e: Errno, missing: &'static str) -> Error {
    match e {
        Errno::NOENT => Error::new(missing),
        _ => Error::new(BAD_KEY_MODE),
    }
}

/// The directory of the approval key, [`pezate_config::approval_key::DIR`]
/// below `home`, opened as root without opening the key: every component
/// from `/` with no link (`openat2`, `RESOLVE_NO_SYMLINKS`), the home and
/// every directory below it a directory of `uid` not writable by group or
/// others. A missing directory is [`AUTO_NO_APPROVAL_KEY`]; a link,
/// another owner or a writable mode is [`BAD_KEY_MODE`].
pub fn open_key_dir(home: &str, uid: u32) -> Result<OwnedFd, Error> {
    let mut dir = fsio::open_dir(home, uid).map_err(|e| match e.code {
        "not_found" => Error::new(AUTO_NO_APPROVAL_KEY),
        _ => Error::new(BAD_KEY_MODE),
    })?;
    for part in pezate_config::approval_key::DIR.split('/') {
        let next = pezate_safe_open::openat2(
            &dir,
            part,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS | ResolveFlags::BENEATH,
        )
        .map_err(|e| walk_err(e, AUTO_NO_APPROVAL_KEY))?;
        let st = rfs::fstat(&next).map_err(|_| Error::new(BAD_KEY_MODE))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::Directory
            || st.st_uid != uid
            || st.st_mode & 0o022 != 0
        {
            return Err(Error::new(BAD_KEY_MODE));
        }
        dir = next;
    }
    Ok(dir)
}

/// The modes of the key in `dir` (from [`open_key_dir`]), looked at with
/// `fstat` and `fstatat(AT_SYMLINK_NOFOLLOW)` only: the directory mode
/// 0700 or narrower, the key a regular file of `uid` with mode 0600 or
/// narrower. [`BAD_KEY_MODE`] otherwise (a link included);
/// [`AUTO_NO_APPROVAL_KEY`] when there is no key.
pub fn check_key_mode(dir: &OwnedFd, uid: u32) -> Result<(), Error> {
    let st = rfs::fstat(dir).map_err(|_| Error::new(BAD_KEY_MODE))?;
    if st.st_uid != uid || st.st_mode & 0o077 != 0 {
        return Err(Error::new(BAD_KEY_MODE));
    }
    let key = rfs::statat(
        dir,
        pezate_config::approval_key::NAME,
        AtFlags::SYMLINK_NOFOLLOW,
    )
    .map_err(|e| walk_err(e, AUTO_NO_APPROVAL_KEY))?;
    if FileType::from_raw_mode(key.st_mode) != FileType::RegularFile
        || key.st_uid != uid
        || key.st_mode & 0o7177 != 0
    {
        return Err(Error::new(BAD_KEY_MODE));
    }
    Ok(())
}

/// The person's public approval key, read as root from `dir` (from
/// [`open_key_dir`]): a regular file of `uid`, no link, at most
/// [`pezate_approval::MAX_SIGNER_FILE`] bytes, parsed as the executor
/// parses a signer. [`AUTO_NO_APPROVAL_KEY`] otherwise;
/// [`APPROVAL_KEY_KIND_NOT_SUPPORTED`] for a security key
/// ([`kind_supported`]).
pub fn read_public(dir: &OwnedFd, uid: u32) -> Result<Signer, Error> {
    let none = || Error::new(AUTO_NO_APPROVAL_KEY);
    let name = format!("{}.pub", pezate_config::approval_key::NAME);
    let (bytes, _) =
        fsio::read_file(dir, &name, uid, pezate_approval::MAX_SIGNER_FILE).map_err(|_| none())?;
    let text = std::str::from_utf8(&bytes).map_err(|_| none())?;
    let signer = Signer::parse(&name, text).map_err(|_| none())?;
    if !kind_supported(text) {
        return Err(Error::new(APPROVAL_KEY_KIND_NOT_SUPPORTED));
    }
    Ok(signer)
}

/// Whether the public key text `text` is of a kind used as the approval
/// key: its first word (the key type of an OpenSSH `.pub` file) does not
/// start with `sk-` (a security key, not used in this version).
pub fn kind_supported(text: &str) -> bool {
    !text
        .split_ascii_whitespace()
        .next()
        .is_some_and(|t| t.starts_with("sk-"))
}

/// What the passphrase check found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Passphrase {
    /// ssh-keygen opened the key with the empty passphrase (exit 0).
    Empty,
    /// It did not: the key has a passphrase, or cannot be opened at all
    /// (the signing that follows then fails). What ssh-keygen prints is
    /// never read; its words differ between versions.
    NotEmpty,
}

/// The keys of `signers.d` now (none when it does not exist), read as
/// [`approver::read_signers`] reads them.
pub fn current_signers(paths: &Paths, spaths: &SetupPaths) -> Result<Vec<Signer>, Error> {
    let path = format!(
        "{}/{}",
        paths.config_dir.trim_end_matches('/'),
        spaths.signers_name
    );
    match fsio::open_dir(&path, paths.owner) {
        Ok(d) => Ok(approver::read_signers(&d, paths.owner)?
            .into_iter()
            .map(|(_, s)| s)
            .collect()),
        Err(e) if e.code == "not_found" => Ok(Vec::new()),
        Err(_) => Err(Error::new("signers_invalid")),
    }
}

/// What the signing child is given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignRequest<'a> {
    /// The person's uid.
    pub uid: u32,
    /// Their primary gid.
    pub gid: u32,
    /// Their home (`HOME` of the child).
    pub home: &'a str,
    /// The private key's absolute path (`-f`); never opened by root.
    pub key: String,
    /// The policy's bytes, for the child's standard input.
    pub bytes: &'a [u8],
}

/// A policy signed and checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed {
    /// The policy.
    pub policy: Policy,
    /// Its canonical bytes: root's own, the ones checked and placed.
    pub bytes: Vec<u8>,
    /// The armoured signature.
    pub sig: Vec<u8>,
    /// `sha256:<hex>` of `bytes`.
    pub sha256: String,
    /// The signer's fingerprint.
    pub fingerprint: String,
}

/// Check `sig` over root's own `bytes` with `signers`, in the policy
/// namespace, with the executor's verifier, and that `want` (the person's
/// key) made it. [`POLICY_SIGN_FAILED`] otherwise. Returns the
/// fingerprint.
pub fn check_signature(
    signers: &[Signer],
    bytes: &[u8],
    sig: &[u8],
    want: &str,
) -> Result<String, Error> {
    let failed = || Error::new(POLICY_SIGN_FAILED);
    if sig.len() > pezate_approval::MAX_SIGNATURE {
        return Err(failed());
    }
    let v = policy::verify(signers, bytes, sig).map_err(|_| failed())?;
    if v.fingerprint != want {
        return Err(failed());
    }
    Ok(v.fingerprint)
}

/// What [`make_policy`] needs.
pub struct Maker<'a> {
    /// Who signs.
    pub holder: &'a Holder,
    /// The keys the signature is checked with.
    pub signers: &'a [Signer],
    /// The fingerprint of the person's key.
    pub want: &'a str,
    /// Seconds since 1970.
    pub now: u64,
    /// The policy in place now, shown before the new one: `Some(None)`
    /// when it is not a readable file ([`OLD_NOT_SHOWN`]).
    pub old: Option<Option<&'a [u8]>>,
    /// The question asked after the policy.
    pub prompt: &'a str,
}

fn unwritable(_: ()) -> Error {
    Error::new("terminal_unwritable")
}

/// Ask `prompt`; `true` only for `y`. Typed-ahead input is dropped first;
/// the end of input is no.
pub fn ask_yes(term: &mut dyn Terminal, prompt: &str) -> Result<bool, Error> {
    term.flush_input().map_err(unwritable)?;
    term.write_str(prompt).map_err(unwritable)?;
    Ok(term.read_line().map_err(unwritable)?.as_deref() == Some("y"))
}

fn printable(b: &[u8]) -> bool {
    b.iter().all(|c| *c == b'\n' || (0x20..=0x7e).contains(c))
}

/// Make the policy, show it, ask, check the key, check that it has a
/// passphrase and sign it as the person, with one request for both, and
/// check the signature (steps 1 to 6 of the module documentation).
/// `declined` when the answer is not `y`; nothing is written here.
pub fn make_policy(
    term: &mut dyn Terminal,
    sys: &dyn SetupSystem,
    m: &Maker<'_>,
) -> Result<Signed, Error> {
    let host_id = sys
        .host_id()
        .ok()
        .filter(|h| pezate_plan_model::host_id::is_host_id(h))
        .ok_or(Error::new(HOST_ID_UNAVAILABLE))?;
    let id = sys
        .random_id()
        .ok()
        .filter(|h| pezate_plan_model::host_id::is_host_id(h))
        .ok_or(Error::new("io"))?;
    let (p, bytes) = build(&host_id, &id, m.now)?;
    let mut screen = String::from("\n");
    if let Some(old) = m.old {
        screen.push_str(OLD_HEADER);
        screen.push('\n');
        match old {
            Some(b) if printable(b) && b.len() <= policy::MAX_POLICY => {
                screen.push_str(&String::from_utf8_lossy(b));
            }
            _ => screen.push_str(OLD_NOT_SHOWN),
        }
        screen.push_str("\n\n");
    }
    screen.push_str(POLICY_HEADER);
    screen.push('\n');
    screen.push_str(&String::from_utf8_lossy(&bytes));
    screen.push('\n');
    for l in POLICY_NOTE {
        screen.push_str(l);
        screen.push('\n');
    }
    screen.push_str(IN_ADVANCE);
    screen.push('\n');
    term.write_str(&screen).map_err(unwritable)?;
    if !ask_yes(term, m.prompt)? {
        return Err(Error::new("declined"));
    }
    let who = &m.holder.person;
    let dir = open_key_dir(&m.holder.home, who.uid)?;
    check_key_mode(&dir, who.uid)?;
    drop(dir);
    let key = format!(
        "{}/{}",
        m.holder.home.trim_end_matches('/'),
        pezate_config::approval_key::PRIVATE
    );
    // One request for the check and the signing: the same person, the
    // same home and the same key path.
    let req = SignRequest {
        uid: who.uid,
        gid: who.gid,
        home: &m.holder.home,
        key,
        bytes: &bytes,
    };
    match sys.key_passphrase(&req) {
        Ok(Passphrase::NotEmpty) => {}
        Ok(Passphrase::Empty) => return Err(Error::new(APPROVAL_KEY_NO_PASSPHRASE)),
        Err(()) => return Err(Error::new(PASSPHRASE_CHECK_FAILED)),
    }
    term.write_str(&format!("{SIGNING_LINE}\n"))
        .map_err(unwritable)?;
    // The same request, so the same bytes, for every run; nothing above
    // is done again. A wrong passphrase is asked for again only on a
    // terminal, the rule every command that signs follows. The writer
    // is the terminal alone: what ssh-keygen wrote in the run that ends
    // the signing is shown there and reaches no log.
    let terminal = term.is_terminal();
    let sig = pezate_approval::signing::sign_with_retries(
        req.key.as_bytes(),
        terminal,
        &mut || sys.sign_policy(&req),
        &mut |line| term.write_str(&format!("{line}\n")).is_ok(),
    )
    .map_err(|_| Error::new(POLICY_SIGN_FAILED))?;
    let fingerprint = check_signature(m.signers, &bytes, &sig, m.want)?;
    Ok(Signed {
        sha256: pezate_plan_model::hash_bytes(&bytes),
        policy: p,
        bytes,
        sig,
        fingerprint,
    })
}

/// What is in the policy's directory now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InPlace {
    /// No directory.
    NoDir,
    /// An empty directory (as the package ships it).
    Empty,
    /// Something is there; the bytes of `policy.json` when it is a
    /// readable file.
    Present(Option<Vec<u8>>),
}

fn policy_dir_path(paths: &Paths) -> String {
    format!("{}/{POLICY_DIR}", paths.config_dir.trim_end_matches('/'))
}

/// Look at the policy's directory: opened with no link, owned by the
/// owner, not writable by group or others (the file codes otherwise).
pub fn in_place(paths: &Paths) -> Result<InPlace, Error> {
    let dir = match fsio::open_dir(&policy_dir_path(paths), paths.owner) {
        Ok(d) => d,
        Err(e) if e.code == "not_found" => return Ok(InPlace::NoDir),
        Err(e) => return Err(e),
    };
    if entries(&dir)?.is_empty() {
        return Ok(InPlace::Empty);
    }
    let bytes = fsio::read_file(&dir, POLICY_FILE, paths.owner, policy::MAX_POLICY)
        .ok()
        .map(|(b, _)| b);
    Ok(InPlace::Present(bytes))
}

fn entries(dir: &OwnedFd) -> Result<Vec<String>, Error> {
    let listed = dir.try_clone().map_err(|_| Error::new("io"))?;
    let mut out = Vec::new();
    for e in rfs::Dir::read_from(&listed).map_err(|_| Error::new("io"))? {
        let e = e.map_err(|_| Error::new("io"))?;
        let raw = e.file_name().to_bytes();
        if raw != b"." && raw != b".." {
            out.push(String::from_utf8_lossy(raw).into_owned());
        }
    }
    Ok(out)
}

/// What [`place_new`] did, for [`restore_new`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Placed {
    /// The directory was made by this run.
    pub made_dir: bool,
    /// The files named so far, in order.
    pub named: Vec<&'static str>,
}

impl Placed {
    /// Whether anything is there to put back.
    pub fn is_empty(&self) -> bool {
        !self.made_dir && self.named.is_empty()
    }
}

/// Open (or make, root 0755) the policy's directory below `config_dir`.
fn policy_dir(config_dir: &OwnedFd, paths: &Paths, made: &mut bool) -> Result<OwnedFd, Error> {
    match rfs::mkdirat(config_dir, POLICY_DIR, Mode::from_raw_mode(DIR_MODE)) {
        Ok(()) => *made = true,
        Err(Errno::EXIST) => {}
        Err(_) => return Err(Error::new("io")),
    }
    let dir = fsio::open_dir(&policy_dir_path(paths), paths.owner)?;
    if *made {
        rfs::fchmod(&dir, Mode::from_raw_mode(DIR_MODE)).map_err(|_| Error::new("io"))?;
    }
    Ok(dir)
}

fn write_both(
    dir: &OwnedFd,
    spare: &OwnedFd,
    s: &Signed,
    paths: &Paths,
    sys: &dyn SetupSystem,
    named: &mut Vec<&'static str>,
) -> Result<(), Error> {
    for (name, bytes) in [(POLICY_FILE, &s.bytes), (SIGNATURE_FILE, &s.sig)] {
        let mut done = false;
        let r = fsio::write_new(
            dir,
            spare,
            name,
            bytes,
            paths.owner,
            paths.group,
            fsio::FILE_MODE,
            &mut || sys.before_rename(name),
            &mut done,
        );
        if done {
            named.push(name);
        }
        r.map_err(|e| match e.code {
            "target_exists" => Error::new(POLICY_EXISTS),
            _ => e,
        })?;
    }
    Ok(())
}

/// Place `s` in an empty (or missing) policy directory: each file made
/// unnamed and linked in, never over a file ([`fsio::write_new`]), so the
/// executor never reads a half-written one. A directory that holds
/// anything is [`POLICY_EXISTS`]. `placed` tells what to put back.
pub fn place_new(
    config_dir: &OwnedFd,
    paths: &Paths,
    s: &Signed,
    sys: &dyn SetupSystem,
    placed: &mut Placed,
) -> Result<(), Error> {
    let dir = policy_dir(config_dir, paths, &mut placed.made_dir)?;
    if !entries(&dir)?.is_empty() {
        return Err(Error::new(POLICY_EXISTS));
    }
    write_both(&dir, config_dir, s, paths, sys, &mut placed.named)
}

/// Put back what [`place_new`] did: the files it named removed (unlinkat
/// removes a link itself, never what it points to), then the directory
/// when this run made it.
pub fn restore_new(config_dir: &OwnedFd, paths: &Paths, placed: &Placed) -> Result<(), Error> {
    if !placed.named.is_empty() {
        let dir = fsio::open_dir(&policy_dir_path(paths), paths.owner)?;
        for name in placed.named.iter().rev() {
            match rfs::unlinkat(&dir, *name, AtFlags::empty()) {
                Ok(()) | Err(Errno::NOENT) => {}
                Err(_) => return Err(Error::new("io")),
            }
        }
    }
    if placed.made_dir {
        rfs::unlinkat(config_dir, POLICY_DIR, AtFlags::REMOVEDIR).map_err(|_| Error::new("io"))?;
    }
    Ok(())
}

fn clear_dir(config_dir: &OwnedFd, name: &str, paths: &Paths) -> Result<(), Error> {
    let path = format!("{}/{name}", paths.config_dir.trim_end_matches('/'));
    let dir = fsio::open_dir(&path, paths.owner)?;
    for e in entries(&dir)? {
        rfs::unlinkat(&dir, e.as_str(), AtFlags::empty()).map_err(|_| Error::new("io"))?;
    }
    drop(dir);
    rfs::unlinkat(config_dir, name, AtFlags::REMOVEDIR).map_err(|_| Error::new("io"))
}

/// The warning when [`replace`] placed the new policy but could not
/// remove the old directory.
pub const OLD_LEFT: &str = "old_policy_left";

/// The sentence after [`OLD_LEFT`].
pub const AUTO_WARNINGS: &[(&str, &str)] = &[(
    OLD_LEFT,
    "the new policy is in place, but the previous one is left in the directory \
     /etc/pezate/.auto-approval.new; remove that directory by hand: sudo rm -r \
     /etc/pezate/.auto-approval.new",
)];

/// Replace whatever is in the policy's directory with `s`: a new
/// directory [`STAGING_DIR`] (root 0755; [`POLICY_STAGING_LEFT`] when
/// it is there already) gets both files, and is swapped with the policy's
/// directory in one `renameat2(RENAME_EXCHANGE)` (or moved in with
/// `RENAME_NOREPLACE` when there is none), so the executor sees either
/// the old pair or the new one. The old directory, now at the staging
/// name, is then emptied and removed; `Ok(false)` when that failed (the
/// new policy is in place).
pub fn replace(
    config_dir: &OwnedFd,
    paths: &Paths,
    s: &Signed,
    sys: &dyn SetupSystem,
) -> Result<bool, Error> {
    match rfs::mkdirat(config_dir, STAGING_DIR, Mode::from_raw_mode(DIR_MODE)) {
        Ok(()) => {}
        Err(Errno::EXIST) => return Err(Error::new(POLICY_STAGING_LEFT)),
        Err(_) => return Err(Error::new("io")),
    }
    let staged = (|| {
        let path = format!("{}/{STAGING_DIR}", paths.config_dir.trim_end_matches('/'));
        let dir = fsio::open_dir(&path, paths.owner)?;
        rfs::fchmod(&dir, Mode::from_raw_mode(DIR_MODE)).map_err(|_| Error::new("io"))?;
        write_both(&dir, config_dir, s, paths, sys, &mut Vec::new())?;
        rfs::fsync(&dir).map_err(|_| Error::new("io"))?;
        let exists = match rfs::statat(config_dir, POLICY_DIR, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) if FileType::from_raw_mode(st.st_mode) == FileType::Directory => true,
            Ok(_) => return Err(Error::new("not_directory")),
            Err(Errno::NOENT) => false,
            Err(_) => return Err(Error::new("io")),
        };
        let flags = if exists {
            rfs::RenameFlags::EXCHANGE
        } else {
            rfs::RenameFlags::NOREPLACE
        };
        rfs::renameat_with(config_dir, STAGING_DIR, config_dir, POLICY_DIR, flags)
            .map_err(|_| Error::new("io"))?;
        Ok(exists)
    })();
    let exists = match staged {
        Ok(e) => e,
        Err(e) => {
            let _ = clear_dir(config_dir, STAGING_DIR, paths);
            return Err(e);
        }
    };
    let _ = rfs::fsync(config_dir);
    if !exists {
        return Ok(true);
    }
    Ok(clear_dir(config_dir, STAGING_DIR, paths).is_ok())
}

/// Read the file at the absolute `path` as the inputs are read.
fn read_abs(path: &str, owner: u32) -> Result<Vec<u8>, Error> {
    let (dir, name) = path.rsplit_once('/').ok_or(Error::new("bad_path"))?;
    let dir = fsio::open_dir(if dir.is_empty() { "/" } else { dir }, owner)?;
    Ok(fsio::read_file(&dir, name, owner, approver::ACCOUNTS_MAX)?.0)
}

fn passwd_text(spaths: &SetupPaths, owner: u32) -> Result<String, Error> {
    let refused = || Error {
        code: "approver_refused",
        detail: Some("passwd"),
        field: None,
        profile: None,
    };
    String::from_utf8(read_abs(&spaths.passwd, owner).map_err(|_| refused())?)
        .map_err(|_| refused())
}

/// Whether the configuration lets the policy be offered: declared `PL0`
/// and the `snapper` backend. The code of the first that fails.
pub fn config_allows(cfg: &pezate_config::Config) -> Result<(), &'static str> {
    use pezate_config::{Declaration, ProtectionLevel, SnapshotBackend};
    if cfg.host.protection_level != Declaration::Declared(ProtectionLevel::Pl0) {
        return Err(AUTO_NOT_PL0);
    }
    if cfg.snapshot.backend != SnapshotBackend::Snapper {
        return Err(AUTO_NOT_SNAPPER);
    }
    Ok(())
}

/// The fingerprint of the holder's public approval key, when it is one
/// of `signers`; [`AUTO_NO_APPROVAL_KEY`] otherwise.
fn registered(h: &Holder, signers: &[Signer]) -> Result<String, Error> {
    let dir = open_key_dir(&h.home, h.person.uid)?;
    let fp = read_public(&dir, h.person.uid)?.fingerprint();
    if signers.iter().any(|s| s.fingerprint() == fp) {
        Ok(fp)
    } else {
        Err(Error::new(AUTO_NO_APPROVAL_KEY))
    }
}

/// Whether the names listed in `/proc/self/fd` at the start (`.` and
/// `..` left out) are only `0`, `1`, `2` and `listing`, the number of the
/// descriptor that lists them, each written as the kernel writes it (no
/// sign, no leading zero). Any other name is no.
pub fn fds_ok(names: &[String], listing: i32) -> bool {
    let canonical = |n: &str| {
        !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) && (n == "0" || !n.starts_with('0'))
    };
    names.iter().all(|n| {
        canonical(n)
            && n.parse::<i32>()
                .is_ok_and(|fd| (0..=2).contains(&fd) || fd == listing)
    })
}

/// What a successful `--auto-policy` run did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoReport {
    /// The record sent to the system log.
    pub record: String,
    /// `setup_record_not_sent`, [`OLD_LEFT`].
    pub warnings: Vec<crate::Warning>,
}

impl AutoReport {
    /// Always 0 for a run that succeeded.
    pub fn exit_code(&self) -> u8 {
        0
    }
}

/// The record of `--auto-policy`: the event, the policy's hash and id,
/// its end, the signer's fingerprint, whether a policy was replaced, and
/// `SUDO_UID`. Never key bytes or the signature.
pub fn auto_record(s: &Signed, replaced: bool, sudo_uid: Option<&OsStr>) -> String {
    format!(
        "{AUDIT_EVENT} policy={} policy_id={} not_after={} signer={} replaced={} sudo_uid={}",
        s.sha256,
        s.policy.policy_id,
        s.policy.not_after,
        s.fingerprint,
        if replaced { "yes" } else { "no" },
        crate::from_setup::sudo_uid_word(sudo_uid)
    )
}

/// Run `--auto-policy`: as root, with the setup lock, on a configuration
/// that declares `PL0` and uses `snapper`, for the person `SUDO_UID`
/// names whose approval key is in `signers.d`; on the terminal, show the
/// policy in place (if any) and the new one, ask `y`, then
/// [`make_policy`] and place it ([`place_new`] into an empty directory,
/// [`replace`] otherwise), and send one record to the system log.
pub fn run_auto_policy(
    paths: &Paths,
    spaths: &SetupPaths,
    sys: &dyn SetupSystem,
    out: &mut dyn Write,
) -> Result<AutoReport, Error> {
    if sys.euid() != 0 {
        return Err(Error::new("not_root"));
    }
    sys.harden().map_err(|()| Error::new("harden_failed"))?;
    let now = sys.now().ok_or(Error::new("clock_invalid"))?;
    let _lock = crate::from_setup::lock::take(&spaths.lock, paths.owner, None, sys.pid(), "")?;
    let config_dir = crate::open_dir_or(&paths.config_dir, paths.owner, "config_not_found")?;
    let (raw, mode) =
        crate::read_config_file(&config_dir, paths)?.ok_or(Error::new("config_not_found"))?;
    crate::check_config_mode(mode)?;
    let cfg = crate::parse_config(&raw)?;
    config_allows(&cfg).map_err(Error::new)?;
    let defaults = pezate_config::parse(b"").map_err(|_| Error::new("signers_not_default"))?;
    if cfg.approval.signers.trim_end_matches('/') != defaults.approval.signers.trim_end_matches('/')
    {
        return Err(Error::new("signers_not_default"));
    }
    let sudo_uid = sys.sudo_uid_env();
    let passwd = passwd_text(spaths, paths.owner)?;
    let holder = holder_of_uid(&passwd, sudo_uid.as_deref())?;
    let signers = current_signers(paths, spaths)?;
    let want = registered(&holder, &signers)?;
    let before = in_place(paths)?;
    let old = match &before {
        InPlace::Present(b) => Some(b.as_deref()),
        _ => None,
    };
    let mut term = sys.terminal().map_err(|()| Error::new("no_terminal"))?;
    let m = Maker {
        holder: &holder,
        signers: &signers,
        want: &want,
        now,
        old,
        prompt: if old.is_some() {
            REPLACE_PROMPT
        } else {
            SIGN_PROMPT
        },
    };
    let signed = match make_policy(term.as_mut(), sys, &m) {
        Ok(s) => s,
        Err(e) => {
            if e.code == "declined" {
                let _ = term.write_str(&format!("{}\n", crate::from_setup::DECLINED_LINE));
            }
            return Err(e);
        }
    };
    drop(term);
    let mut warnings = Vec::new();
    let replaced = old.is_some();
    if replaced {
        if !replace(&config_dir, paths, &signed, sys)? {
            warnings.push(crate::Warning {
                code: OLD_LEFT,
                detail: None,
                field: None,
            });
        }
    } else {
        let mut placed = Placed::default();
        if let Err(e) = place_new(&config_dir, paths, &signed, sys, &mut placed) {
            let _ = restore_new(&config_dir, paths, &placed);
            return Err(e);
        }
    }
    let dir = policy_dir_path(paths);
    let _ = writeln!(out, "wrote {dir}/{POLICY_FILE}");
    let _ = writeln!(out, "wrote {dir}/{SIGNATURE_FILE}");
    let record = auto_record(&signed, replaced, sudo_uid.as_deref());
    if sys.audit(&record).is_err() {
        warnings.push(crate::Warning {
            code: crate::from_setup::AUDIT_NOT_SENT,
            detail: None,
            field: None,
        });
    }
    let _ = writeln!(out, "{}", placed_line(&signed));
    if let Some(line) = not_active_line(&cfg) {
        let _ = writeln!(out, "{line}");
    }
    Ok(AutoReport { record, warnings })
}

/// The real system's parts of the policy.
pub mod real {
    use std::io::{ErrorKind, Read, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use pezate_approval::signing::Attempt;
    use rustix::fs::{Mode, OFlags};

    use super::{
        passphrase_args, sign_args, Passphrase, SignRequest, PASSPHRASE_TIMEOUT_SECS, SIGN_PATH,
        SIGN_TIMEOUT_SECS, SSH_KEYGEN,
    };
    use crate::Error;

    /// `PROC_SUPER_MAGIC` (linux/magic.h).
    const PROC_SUPER_MAGIC: i128 = 0x9fa0;

    /// The first step of `--auto-policy`, before it opens anything else:
    /// `/proc/self/fd` (a proc file system, opened with no link) listed
    /// through one descriptor of its own, and [`super::fds_ok`].
    /// [`super::AUTO_FD_INHERITED`] when another descriptor is open or
    /// the list cannot be read. Its descriptor is closed before it
    /// returns.
    pub fn check_fds() -> Result<(), Error> {
        let refused = || Error::new(super::AUTO_FD_INHERITED);
        let fd = rustix::fs::open(
            "/proc/self/fd",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| refused())?;
        let st = rustix::fs::fstatfs(&fd).map_err(|_| refused())?;
        if i128::from(st.f_type) & 0xffff_ffff != PROC_SUPER_MAGIC {
            return Err(refused());
        }
        let listing = fd.as_raw_fd();
        // Dir::new reads through this descriptor (no second one).
        let dir = rustix::fs::Dir::new(fd).map_err(|_| refused())?;
        let mut names = Vec::new();
        for e in dir {
            let e = e.map_err(|_| refused())?;
            let raw = e.file_name().to_bytes();
            if raw != b"." && raw != b".." {
                names.push(String::from_utf8_lossy(raw).into_owned());
            }
        }
        if super::fds_ok(&names, listing) {
            Ok(())
        } else {
            Err(refused())
        }
    }

    /// The executor's host id: `/run/pezate-exec/host_id`, read with
    /// `pezate_plan_model::host_id::read_file` as the planner reads it,
    /// owned by the uid of `pezate-exec` in `/etc/passwd`.
    pub fn host_id() -> Result<String, ()> {
        use pezate_plan_model::host_id::{read_file, EXEC_USER, HOST_ID_FILE};
        let passwd = super::read_abs("/etc/passwd", 0).map_err(|_| ())?;
        let passwd = String::from_utf8(passwd).map_err(|_| ())?;
        let uid = passwd
            .lines()
            .map(|l| l.split(':').collect::<Vec<_>>())
            .find(|f| f.first() == Some(&EXEC_USER))
            .and_then(|f| f.get(2).and_then(|u| u.parse::<u32>().ok()))
            .ok_or(())?;
        read_file(std::path::Path::new(HOST_ID_FILE), uid).map_err(|_| ())
    }

    /// 16 bytes of `/dev/urandom` (a character device), as 32 lower-case
    /// hex digits.
    pub fn random_id() -> Result<String, ()> {
        use std::os::unix::fs::FileTypeExt;
        let mut f = std::fs::File::open("/dev/urandom").map_err(|_| ())?;
        if !f.metadata().map_err(|_| ())?.file_type().is_char_device() {
            return Err(());
        }
        let mut b = [0u8; 16];
        f.read_exact(&mut b).map_err(|_| ())?;
        Ok(b.iter().map(|x| format!("{x:02x}")).collect())
    }

    /// What a read of the child's standard output came to.
    enum Drained {
        /// Nothing more to read now.
        Later,
        /// The end of the pipe.
        End,
        /// A read failed.
        Failed,
    }

    /// Read what the non-blocking pipe holds now, up to `max` bytes in
    /// all.
    fn drain(pipe: &mut dyn Read, buf: &mut Vec<u8>, max: usize) -> Drained {
        let mut chunk = [0u8; 1024];
        while buf.len() < max {
            let room = (max - buf.len()).min(chunk.len());
            match pipe.read(&mut chunk[..room]) {
                Ok(0) => return Drained::End,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Drained::Later,
                Err(_) => return Drained::Failed,
            }
        }
        Drained::Later
    }

    /// `program` as the person of `req`, the identity both children of
    /// `--auto-policy` run with: std's child sets the groups to none,
    /// then the gid, then the uid (as root, all of real, effective and
    /// saved); no shell; the environment only `HOME` and `PATH` (so none
    /// of [`super::AGENT_VARS`]); working directory `/`. The key is named
    /// by its path, opened by ssh-keygen as the person, never by root.
    pub fn person_command(program: &str, req: &SignRequest<'_>) -> Command {
        let mut c = Command::new(program);
        c.uid(req.uid)
            .gid(req.gid)
            .env_clear()
            .env("HOME", req.home)
            .env("PATH", SIGN_PATH)
            .current_dir("/");
        c
    }

    /// The signing child: [`person_command`] with [`sign_args`], the
    /// policy on a pipe to standard input, the signature on a pipe from
    /// standard output, standard error on a pipe too: it is read to
    /// tell a wrong passphrase from any other failure and shown only
    /// for the run that ends the signing, with control characters
    /// replaced (`pezate_approval::signing`).
    pub fn sign_command(program: &str, req: &SignRequest<'_>) -> Command {
        let mut c = person_command(program, req);
        c.args(sign_args(&req.key))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c
    }

    /// The passphrase check's child: [`person_command`] with
    /// [`passphrase_args`], standard input, output and error on
    /// `/dev/null`, in a process group of its own. It is not made a
    /// session leader (setsid(2) between fork and exec needs unsafe
    /// code, which this workspace forbids): its own process group is not
    /// the terminal's foreground group, so a read from the terminal
    /// would stop it rather than take typed input, and the timeout kills
    /// the whole group.
    pub fn passphrase_command(program: &str, req: &SignRequest<'_>) -> Command {
        let mut c = person_command(program, req);
        c.args(passphrase_args(&req.key))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0);
        c
    }

    /// Whether the person's key opens with the empty passphrase:
    /// [`passphrase_command`] with [`SSH_KEYGEN`], `PR_SET_NO_NEW_PRIVS`
    /// set first as for [`sign`]. Exit status 0 is
    /// [`Passphrase::Empty`], any other end [`Passphrase::NotEmpty`].
    /// `Err` when it cannot be started or has not ended after
    /// [`PASSPHRASE_TIMEOUT_SECS`] (its process group is killed and it is
    /// reaped first).
    pub fn passphrase(req: &SignRequest<'_>) -> Result<Passphrase, ()> {
        rustix::thread::set_no_new_privs(true).map_err(|_| ())?;
        if rustix::thread::no_new_privs() != Ok(true) {
            return Err(());
        }
        passphrase_within(
            SSH_KEYGEN,
            req,
            Duration::from_secs(PASSPHRASE_TIMEOUT_SECS),
        )
    }

    /// [`passphrase`] with `program` and the wait `timeout`.
    pub(crate) fn passphrase_within(
        program: &str,
        req: &SignRequest<'_>,
        timeout: Duration,
    ) -> Result<Passphrase, ()> {
        let mut child = passphrase_command(program, req).spawn().map_err(|_| ())?;
        let deadline = Instant::now() + timeout;
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break st,
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                _ => {
                    kill_group(&mut child);
                    return Err(());
                }
            }
        };
        if status.code() == Some(0) {
            Ok(Passphrase::Empty)
        } else {
            Ok(Passphrase::NotEmpty)
        }
    }

    /// Kill `child` and every member of its process group (its pid, as
    /// it was started with `process_group(0)`), then reap it.
    fn kill_group(child: &mut std::process::Child) {
        if let Some(pid) = i32::try_from(child.id())
            .ok()
            .and_then(rustix::process::Pid::from_raw)
        {
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::Kill);
        }
        let _ = child.kill();
        let _ = child.wait();
    }

    /// Run [`SSH_KEYGEN`] with [`sign_args`] as the person
    /// ([`sign_command`], built on [`person_command`]): std's child
    /// sets the groups to none, then the gid, then the uid (as root, all
    /// of real, effective and saved); no shell; the environment only
    /// `HOME` and `PATH`; working directory `/`; the bytes on its
    /// standard input (at most `pezate_approval::policy::MAX_POLICY`
    /// bytes, less than a pipe holds, so the write never waits for the
    /// child). ssh-keygen writes the passphrase prompt to the
    /// controlling terminal, not to its standard error.
    /// [`Attempt::Signed`] with the signature when it exited 0.
    ///
    /// The workspace forbids `unsafe`, so no code runs in the child
    /// between fork and exec. Instead, `PR_SET_NO_NEW_PRIVS` is set on
    /// this thread first and read back (the child inherits it; the only
    /// other program this program starts, the passphrase check's child
    /// just before, is started after the same call), and the child gets
    /// descriptors 0, 1 and 2 only: [`check_fds`] refused any other
    /// descriptor at the start, and every one opened since is
    /// close-on-exec.
    ///
    /// Its standard output is read without blocking, in this thread, at
    /// most `pezate_approval::MAX_SIGNATURE` + 1 bytes, while its exit is
    /// awaited; once it exited, what the pipe holds is read and the pipe
    /// is closed, without waiting for an end of file that a descendant
    /// holding the pipe could keep away. Killed after
    /// [`SIGN_TIMEOUT_SECS`], or when it writes more than the limit, and
    /// the pipe closed: nothing here waits without a deadline.
    ///
    /// Its standard error is read the same way, at most
    /// `pezate_approval::signing::MAX_STDERR` + 1 bytes, and killed when
    /// it writes more. When it exited with a status other than 0, those
    /// bytes are the answer's ([`Attempt::Exited`]), for
    /// `pezate_approval::signing::sign_with_retries` to compare with the
    /// one line of a wrong passphrase and, when no run follows, to show
    /// on the terminal; they are not logged or kept. Every
    /// other end (a signal, the timeout, a failed read or write, too
    /// much output) is [`Attempt::Stopped`], which is never run again.
    pub fn sign(req: &SignRequest<'_>) -> Attempt {
        if rustix::thread::set_no_new_privs(true).is_err()
            || rustix::thread::no_new_privs() != Ok(true)
        {
            return Attempt::Stopped;
        }
        sign_with(
            sign_command(SSH_KEYGEN, req),
            req.bytes,
            Duration::from_secs(SIGN_TIMEOUT_SECS),
        )
    }

    /// [`sign`] with the child `command`, the bytes for its standard
    /// input and the wait `timeout`.
    pub(crate) fn sign_with(mut command: Command, bytes: &[u8], timeout: Duration) -> Attempt {
        let Ok(mut child) = command.spawn() else {
            return Attempt::Stopped;
        };
        let stop = |child: &mut std::process::Child| {
            let _ = child.kill();
            let _ = child.wait();
        };
        let (Some(mut stdout), Some(mut stderr)) = (child.stdout.take(), child.stderr.take())
        else {
            stop(&mut child);
            return Attempt::Stopped;
        };
        let nonblocking = rustix::fs::fcntl_getfl(&stdout)
            .and_then(|f| rustix::fs::fcntl_setfl(&stdout, f | OFlags::NONBLOCK))
            .is_ok()
            && rustix::fs::fcntl_getfl(&stderr)
                .and_then(|f| rustix::fs::fcntl_setfl(&stderr, f | OFlags::NONBLOCK))
                .is_ok();
        let wrote = nonblocking
            && bytes.len() <= pezate_approval::policy::MAX_POLICY
            && child
                .stdin
                .take()
                .map(|mut i| i.write_all(bytes).is_ok())
                .unwrap_or(false);
        if !wrote {
            stop(&mut child);
            return Attempt::Stopped;
        }
        let max = pezate_approval::MAX_SIGNATURE + 1;
        let max_err = pezate_approval::signing::MAX_STDERR + 1;
        let deadline = Instant::now() + timeout;
        let mut buf = Vec::new();
        let mut err = Vec::new();
        let mut read_ok = true;
        let mut ended = false;
        let mut err_ended = false;
        let status = loop {
            if !ended {
                match drain(&mut stdout, &mut buf, max) {
                    Drained::Later => {}
                    Drained::End => ended = true,
                    Drained::Failed => {
                        read_ok = false;
                        ended = true;
                    }
                }
            }
            if !err_ended {
                match drain(&mut stderr, &mut err, max_err) {
                    Drained::Later => {}
                    Drained::End => err_ended = true,
                    Drained::Failed => {
                        read_ok = false;
                        err_ended = true;
                    }
                }
            }
            match child.try_wait() {
                Ok(Some(s)) => {
                    // What it wrote before it exited is in the pipes now.
                    if !ended && matches!(drain(&mut stdout, &mut buf, max), Drained::Failed) {
                        read_ok = false;
                    }
                    if !err_ended
                        && matches!(drain(&mut stderr, &mut err, max_err), Drained::Failed)
                    {
                        read_ok = false;
                    }
                    break Some(s);
                }
                Ok(None)
                    if Instant::now() < deadline
                        && buf.len() < max
                        && err.len() < max_err
                        && read_ok =>
                {
                    std::thread::sleep(Duration::from_millis(50));
                }
                _ => {
                    stop(&mut child);
                    break None;
                }
            }
        };
        drop(stdout);
        drop(stderr);
        let whole = read_ok && buf.len() < max && err.len() < max_err;
        match status.and_then(|s| s.code()) {
            Some(0) if whole => Attempt::Signed(buf),
            Some(code) if code != 0 && whole => Attempt::Exited { code, stderr: err },
            _ => Attempt::Stopped,
        }
    }
}

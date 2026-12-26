// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The one `gpgv` call (gpgv(1), and the status keywords of the GnuPG
//! `DETAILS` document it refers to).
//!
//! The program is [`GPGV`]; the arguments are fixed:
//!
//! ```text
//! --homedir <private empty dir> --keyring <fixed keyring>
//! --log-file /dev/null --status-fd 2 --output - -- -
//! ```
//!
//! The `InRelease` bytes are written to standard input; `gpgv` writes the
//! signed text to standard output and the status lines to standard error
//! (fd 2), and its human log goes to `/dev/null`, so standard error holds
//! status lines only. Lines there that do not start with `[GNUPG:] ` are
//! ignored. (fd 2 rather than a separate fd 3: mapping an extra descriptor
//! into the child needs `pre_exec`, which is unsafe code, and an
//! inheritable pipe would leak into other children of the process.)
//!
//! The environment is empty (no `GNUPGHOME`, no `HOME`), the working
//! directory is `/`, the run is bounded in time and in output, and the
//! child is killed at the deadline.
//!
//! # The home directory
//!
//! The fixed base [`GPGV_HOMEDIR`] must be a directory of the executor's
//! user with mode `0700`, reached with no link. A program other than the
//! executor names its own base and owner with [`Gpgv::system_in`]; that
//! base is checked the same way. Each call makes a fresh,
//! empty subdirectory in it (mode `0700`, made through the opened base
//! descriptor and checked again on its own descriptor), passes that one
//! as `--homedir`, and removes it with whatever `gpgv` left in it after
//! the run, through the base descriptor (`unlinkat`, never a path, links
//! not followed). A `gpgv` that writes to its home directory therefore
//! never changes what the next call sees; what cannot be removed is
//! counted in [`Gpgv::homedir_leftovers`].
//!
//! # A root caller
//!
//! A program running as root names, with [`Gpgv::system_dropped`], a
//! dedicated unprivileged user for `gpgv` ([`DroppedRunner`]): the child
//! starts with that gid and uid (setgid(2) then setuid(2) in the child,
//! before `exec`; the standard library drops every supplementary group
//! with an empty setgroups(2) when it sets the uid and no groups are
//! given), and the runner reads the child's `/proc/<pid>/status` before
//! writing anything to it: every uid and gid must be the ones asked for,
//! and when this process runs as root the list of supplementary groups
//! must be empty, else the child is killed and the call fails
//! (`gpgv_failed`, `child_not_dropped`). A child that cannot take the
//! gid or uid at all (setgid(2) or setuid(2) refused with `EPERM`, as for
//! a parent without `CAP_SETUID`) never runs `gpgv` (`gpgv_failed`,
//! `drop_failed`). The base then stays root's (its owner,
//! optionally its group, and its exact mode given by the caller; the
//! child reaches its home by path, so the base must be searchable by the
//! child, through its group or by others), and each call's home is made by
//! root and stays root's: only its group is that user's gid (fchown(2)),
//! with mode `0750`, checked so (owner, group, exact mode, no link) and
//! empty. The child may read and search its home but never write to it:
//! `gpgv` needs nothing written there (the keyring is the fixed file
//! named by `--keyring`, the log goes to `/dev/null`, the status to the
//! pipe).
//!
//! # The keyring
//!
//! The keyring must be a regular file of root's (in production) that
//! group and others cannot write, reached with no link; its parent
//! directory must also be root's and not writable by group or others.
//!
//! # The status lines
//!
//! Only complete lines (ending in a newline) of standard error that start
//! with `[GNUPG:] ` are read; standard output (the signed text) is never
//! read for status, so status-like lines inside the signed text count for
//! nothing. The rules, from gpgv(1) (RETURN VALUE: 0 when everything is
//! fine, 1 when at least one signature is bad, other values for fatal
//! errors) and the status keywords of `DETAILS`:
//!
//! - At most [`MAX_STATUS_LINES`] status lines, each at most
//!   [`MAX_STATUS_LINE`] bytes with its prefix (`status_too_many_lines`,
//!   `status_line_too_long`).
//! - Every keyword is known (`status_unknown_keyword` otherwise). The
//!   informational ones of [`PASS_THROUGH`] are allowed anywhere and never
//!   read. The others are the signature keywords below and [`FAILING`]
//!   (`NODATA`, `UNEXPECTED`, `BADARMOR`, `FAILURE`, `ERROR`), which
//!   always stop the signature from being accepted.
//! - `NEWSIG` starts the group of one signature, with no argument or one
//!   word that is never read (it is the signer's own claim); a signature
//!   keyword before the first `NEWSIG` is `status_group_shape`. There are
//!   1 to [`MAX_SIGNATURES`] groups (`status_group_shape` for none,
//!   `status_too_many_signatures` for more).
//! - Each group is exactly one of these shapes (`status_group_shape`
//!   otherwise):
//!
//!   | Group | Meaning | Effect |
//!   |---|---|---|
//!   | `GOODSIG`, `VALIDSIG` | good | counted, after the checks below |
//!   | `EXPKEYSIG`, `VALIDSIG` | made by an expired key | not counted, not refused |
//!   | `ERRSIG` with rc `9`, `NO_PUBKEY` of the same key id | key not in the keyring | not counted, not refused |
//!   | `REVKEYSIG`, optionally `VALIDSIG` | made by a revoked key | refused, `status_key_revoked` |
//!   | `BADSIG` | bad | rejected, `bad_sig` |
//!   | `EXPSIG`, optionally `VALIDSIG` | expired signature | rejected, `exp_sig` |
//!   | `ERRSIG` with another rc (`4`, an unknown algorithm) | cannot be checked | rejected, `err_sig` |
//!
//!   `VALIDSIG` also follows `EXPKEYSIG` and `REVKEYSIG`, so it is never
//!   counted alone: only a `GOODSIG` and the `VALIDSIG` of the same group
//!   make a good signature.
//! - A good signature: the `VALIDSIG` has at least ten fields, its
//!   signing and primary fingerprints are 40 or 64 uppercase hex digits
//!   (`validsig_fields`); its sig-class field is `01` (a canonical text
//!   document, which is what a cleartext signature is,
//!   `validsig_class`); its hash-algorithm field is one of
//!   [`ALLOWED_HASHES`] (SHA-256, SHA-384, SHA-512, SHA-224, as decimal
//!   ids with no leading zero; anything else, MD5, SHA-1 and RIPEMD-160
//!   included, is `validsig_hash_weak`); and the key id of `GOODSIG` is
//!   the `VALIDSIG` fingerprint or the long key id it implies (the last
//!   16 hex digits of a v4 fingerprint, the first 16 of a v6 one,
//!   `goodsig_keyid`). Two good signatures by the same signing key are
//!   `status_duplicate_signer`. The groups not counted are checked for
//!   their shape only (`validsig_fields`).
//! - Exit status 0: accepted when every group is good or made by an
//!   expired key and at least one is good; no good one is rejected
//!   (`exp_key_sig`); a group whose key is not in the keyring, which gpgv
//!   reports with exit status 2, is `status_exit_mismatch`; any of
//!   [`FAILING`] or a bad, expired or unchecked signature is
//!   `status_rejecting`.
//! - Exit status 2: accepted only when that status is explained by a
//!   key that is not in the keyring: at least one such group, at least
//!   one good signature, every group good, made by an expired key or of a
//!   key not in the keyring, and none of [`FAILING`]. With no good
//!   signature it is rejected (`no_pubkey`).
//! - Any other case is not accepted: rejected with the word of the first
//!   bad, expired or unchecked signature (`bad_sig`, `exp_sig`,
//!   `err_sig`), else of the first rejecting keyword in the order of
//!   [`REJECTING`] (`no_pubkey`, `bad_sig`, `err_sig`, `exp_key_sig`,
//!   `exp_sig`, `no_data`, `unexpected`, `bad_armor`), else
//!   `exit_status` when there was a signature, else `gpgv_failed` with
//!   `failure`, `error` or `exit_status`.
//!
//! So gpgv's exit status alone never decides: it is 0 for signatures by
//! expired or revoked keys too. gpgv checks key expiry and revocation from
//! what the keyring holds (`EXPKEYSIG`, `REVKEYSIG`); a key revoked or
//! expired after the keyring was built is only known once the keyring
//! package is updated.
//!
//! Every good signature is returned ([`Verified::signers`], in the order
//! of the status lines, which is the order of the signatures in the
//! file), and so is every signature not counted ([`Verified::ignored`]).
//! [`Gpgv::verify`] also compares the text `gpgv` printed with the signed
//! text rebuilt from the file ([`clearsign::signed_text`]): a run whose
//! text is cut short or differs is `gpgv_failed`, `signed_text_mismatch`.
//!
//! # The program
//!
//! Before each run, the production calls check the program: reached with
//! no link, a regular file of root's that group and others cannot write
//! (`gpgv_failed`, `program_<problem>`), in a directory of root's that
//! group and others cannot write, reached with no link
//! (`program_dir_<problem>`), and with no dpkg diversion of
//! its path, in either merged-`/usr` spelling, as original or as target
//! (read from [`DPKG_DIVERSIONS`], dpkg-divert(1): `gpgv_diverted`; a
//! file that [`crate::fsread`] refuses (a link, not a regular file of
//! root's, writable by group or others, too large, or a read error) is
//! `diversions_<problem>`, one whose
//! lines do not come in threes is `diversions_malformed`). A missing
//! diversions file means no diversion only when dpkg's database is
//! there: its directory (`/var/lib/dpkg`) is a directory of root's that
//! group and others cannot write, reached with no link, and holds
//! `status` ([`DPKG_STATUS`]), a regular file of root's that group and
//! others cannot write. Otherwise (the directory missing, unreadable, of
//! another owner, or with no `status`, as when a sandbox hides it) the
//! call is refused, `diversions_missing`.

use std::ffi::{CStr, CString};
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustix::fs::{self as rfs, AtFlags, FileType, Mode, OFlags};

use crate::fsread::{self, Problem};
use crate::{clearsign, sha256_hex, Code, Refusal};

/// The program, a constant.
pub const GPGV: &str = "/usr/bin/gpgv";
/// The base of the executor's private home directories for `gpgv` (made
/// by tmpfiles, mode `0700`); each call uses a fresh subdirectory of it.
pub const GPGV_HOMEDIR: &str = "/run/pezate-exec/gpgv";
/// Where `gpgv` writes its human log.
pub const LOG_FILE: &str = "/dev/null";
/// The time limit of one run.
pub const TIMEOUT: Duration = Duration::from_secs(10);
/// The largest `InRelease`, and the largest output kept from `gpgv`
/// (16 MiB each for standard output and standard error).
pub const MAX_INRELEASE: usize = 16 * 1024 * 1024;
/// The largest keyring file read for its digest (1 MiB).
pub const MAX_KEYRING: u64 = 1024 * 1024;
/// dpkg's list of the diversions in effect (dpkg-divert(1), FILES).
pub const DPKG_DIVERSIONS: &str = "/var/lib/dpkg/diversions";
/// dpkg's status database, next to [`DPKG_DIVERSIONS`] (dpkg(1),
/// FILES); its presence tells a system with no diversion yet from one
/// whose dpkg directory is hidden.
pub const DPKG_STATUS: &str = "status";
/// The largest diversions file read (4 MiB).
pub const MAX_DIVERSIONS: u64 = 4 * 1024 * 1024;
/// The `VALIDSIG` hash-algorithm ids accepted, exactly as written in the
/// status line: SHA-256 (8), SHA-384 (9), SHA-512 (10) and SHA-224 (11),
/// the ids of RFC 4880 section 9.4 that the GnuPG `doc/DETAILS` document
/// says the field holds. Any other text is refused, MD5 (1), SHA-1 (2)
/// and RIPEMD-160 (3) included, and so are non-numeric values and
/// spellings with a leading zero (`02`, `08`).
pub const ALLOWED_HASHES: [&str; 4] = ["8", "9", "10", "11"];

/// What a runner is asked to run.
#[derive(Debug, Clone, Copy)]
pub struct Invocation<'a> {
    /// The program path.
    pub program: &'a Path,
    /// The arguments (fixed, see the module documentation).
    pub args: &'a [String],
    /// The bytes for standard input.
    pub stdin: &'a [u8],
    /// The time limit.
    pub timeout: Duration,
    /// The most bytes kept from standard output and from standard error;
    /// more is [`RunError::TooLarge`].
    pub max_output: usize,
}

/// What a finished run returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOutput {
    /// The exit code; `None` when killed by a signal.
    pub status: Option<i32>,
    /// Standard output.
    pub stdout: Vec<u8>,
    /// Standard error.
    pub stderr: Vec<u8>,
}

/// Why a run gave no output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunError {
    /// The program could not be started.
    Spawn,
    /// The child of a [`DroppedRunner`] could not take its gid or uid
    /// before `exec` (setgid(2) or setuid(2) said `EPERM`: this process
    /// lacks `CAP_SETGID` or `CAP_SETUID`); nothing was run.
    DropFailed,
    /// The child of a [`DroppedRunner`] started with other ids, groups
    /// or capabilities than asked for (see the module documentation, "A
    /// root caller"); it was killed before any byte was written to it.
    NotDropped,
    /// The time limit passed; the child was killed.
    Timeout,
    /// More output than allowed.
    TooLarge,
    /// Any other error.
    Io,
}

impl RunError {
    /// A fixed word.
    pub fn word(self) -> &'static str {
        match self {
            RunError::Spawn => "spawn",
            RunError::DropFailed => "drop_failed",
            RunError::NotDropped => "child_not_dropped",
            RunError::Timeout => "timeout",
            RunError::TooLarge => "output_too_large",
            RunError::Io => "io",
        }
    }
}

/// Runs `gpgv`. Tests give a fake; production uses [`SystemRunner`].
pub trait Runner {
    /// Run `inv` and return its output.
    fn run(&self, inv: &Invocation<'_>) -> Result<RunOutput, RunError>;
}

/// Runs the program as a child with an empty environment and `/` as the
/// working directory, every pipe read on its own thread under the cap and
/// every wait bounded by the deadline.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemRunner;

/// [`SystemRunner`], with the child started as `uid` and `gid` and its
/// credentials checked before any byte is written to it (see the module
/// documentation, "A root caller").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DroppedRunner {
    /// The child's uid.
    pub uid: u32,
    /// The child's gid.
    pub gid: u32,
}

/// The ids of one `Uid:`, `Gid:` or `Groups:` line of a `/proc/<pid>/status`
/// text (proc(5)); `None` when the line is missing, repeated or not all
/// numbers.
fn status_ids(text: &str, key: &str) -> Option<Vec<u32>> {
    let mut found = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix(key).and_then(|r| r.strip_prefix(':')) {
            if found.is_some() {
                return None;
            }
            let ids: Option<Vec<u32>> = rest.split_whitespace().map(|w| w.parse().ok()).collect();
            found = Some(ids?);
        }
    }
    found
}

/// Whether the one `key:` line of a `/proc/<pid>/status` text is a
/// capability set (hexadecimal, proc(5)) with no capability in it.
fn caps_empty(text: &str, key: &str) -> bool {
    let mut found = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix(key).and_then(|r| r.strip_prefix(':')) {
            if found.is_some() {
                return false;
            }
            let v = rest.trim();
            let zero = !v.is_empty()
                && v.len() <= 16
                && v.bytes().all(|b| b.is_ascii_hexdigit())
                && u64::from_str_radix(v, 16) == Ok(0);
            found = Some(zero);
        }
    }
    found == Some(true)
}

/// The capability sets of a `/proc/<pid>/status` text that must be
/// empty in a dropped child (capabilities(7)): inheritable, permitted,
/// effective and ambient. An inheritable set left over could give a
/// program the child runs a capability through its file capabilities.
pub const EMPTY_CAPS: &[&str] = &["CapInh", "CapPrm", "CapEff", "CapAmb"];

/// Whether a `/proc/<pid>/status` text shows a process whose real,
/// effective, saved and file-system uids are all `uid`, whose gids are
/// all `gid`, whose [`EMPTY_CAPS`] sets hold no capability, and, when
/// `no_groups`, with no supplementary group.
pub fn credentials_dropped(text: &str, uid: u32, gid: u32, no_groups: bool) -> bool {
    let all = |key: &str, want: u32| {
        status_ids(text, key).is_some_and(|v| v.len() == 4 && v.iter().all(|x| *x == want))
    };
    let groups_ok = !no_groups || status_ids(text, "Groups").is_some_and(|g| g.is_empty());
    let caps_ok = EMPTY_CAPS.iter().all(|k| caps_empty(text, k));
    all("Uid", uid) && all("Gid", gid) && groups_ok && caps_ok
}

/// Whether this process's effective uid is 0, from `/proc/self/status`;
/// `true` when that cannot be read (the stricter check then applies).
fn running_as_root() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|t| status_ids(&t, "Uid"))
        .and_then(|v| v.get(1).copied())
        .is_none_or(|e| e == 0)
}

/// The most bytes of a `/proc/<pid>/status` read.
const MAX_PROC_STATUS: u64 = 64 * 1024;

/// Read `pipe` to its end, at most `cap + 1` bytes. A read error is
/// [`RunError::Io`]: a body cut short must never pass as the whole one.
pub(crate) fn read_capped(pipe: Option<impl Read>, cap: usize) -> Result<Vec<u8>, RunError> {
    let mut buf = Vec::new();
    if let Some(p) = pipe {
        p.take(cap as u64 + 1)
            .read_to_end(&mut buf)
            .map_err(|_| RunError::Io)?;
    }
    Ok(buf)
}

impl Runner for SystemRunner {
    fn run(&self, inv: &Invocation<'_>) -> Result<RunOutput, RunError> {
        run_child(inv, None)
    }
}

impl Runner for DroppedRunner {
    fn run(&self, inv: &Invocation<'_>) -> Result<RunOutput, RunError> {
        run_child(inv, Some(*self))
    }
}

/// Check the credentials of the running `child` (see [`DroppedRunner`]).
fn check_child(child: &std::process::Child, d: DroppedRunner) -> Result<(), RunError> {
    let path = format!("/proc/{}/status", child.id());
    let mut text = String::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_PROC_STATUS).read_to_string(&mut text))
        .map_err(|_| RunError::Spawn)?;
    if credentials_dropped(&text, d.uid, d.gid, running_as_root()) {
        Ok(())
    } else {
        Err(RunError::NotDropped)
    }
}

fn run_child(inv: &Invocation<'_>, drop_to: Option<DroppedRunner>) -> Result<RunOutput, RunError> {
    let deadline = Instant::now() + inv.timeout;
    let mut cmd = Command::new(inv.program);
    cmd.args(inv.args)
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(d) = drop_to {
        use std::os::unix::process::CommandExt;
        cmd.gid(d.gid).uid(d.uid);
    }
    // The standard library reports a failed setgid(2) or setuid(2) of
    // the child as the spawn's own error, with the child's errno.
    let mut child = cmd.spawn().map_err(|e| {
        let eperm = e.raw_os_error() == Some(rustix::io::Errno::PERM.raw_os_error());
        if drop_to.is_some() && eperm {
            RunError::DropFailed
        } else {
            RunError::Spawn
        }
    })?;
    if let Some(d) = drop_to {
        if let Err(e) = check_child(&child, d) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
    }
    let cap = inv.max_output;
    let (tx, rx) = mpsc::channel::<(u8, Result<Vec<u8>, RunError>)>();
    let mut spawned = Ok(());
    // Standard input on its own thread: a child that stops reading
    // cannot block this one; once the child is gone the write fails.
    if let Some(mut stdin) = child.stdin.take() {
        let data = inv.stdin.to_vec();
        if std::thread::Builder::new()
            .spawn(move || {
                let _ = stdin.write_all(&data);
            })
            .is_err()
        {
            spawned = Err(RunError::Io);
        }
    }
    let out = child.stdout.take();
    let tx1 = tx.clone();
    if std::thread::Builder::new()
        .spawn(move || {
            let _ = tx1.send((1, read_capped(out, cap)));
        })
        .is_err()
    {
        spawned = Err(RunError::Io);
    }
    let err = child.stderr.take();
    if std::thread::Builder::new()
        .spawn(move || {
            let _ = tx.send((2, read_capped(err, cap)));
        })
        .is_err()
    {
        spawned = Err(RunError::Io);
    }
    if let Err(e) = spawned {
        let _ = child.kill();
        let _ = child.wait();
        return Err(e);
    }
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {}
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(RunError::Io);
            }
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(RunError::Timeout);
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    // The pipes close when the child exits, unless something it
    // started keeps them open: wait for the readers until the
    // deadline (and a short grace), never longer.
    let (mut stdout, mut stderr) = (None, None);
    let grace = deadline.max(Instant::now()) + Duration::from_secs(1);
    while stdout.is_none() || stderr.is_none() {
        let left = grace.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok((1, b)) => stdout = Some(b?),
            Ok((_, b)) => stderr = Some(b?),
            Err(_) => return Err(RunError::Timeout),
        }
    }
    let (stdout, stderr) = (stdout.unwrap_or_default(), stderr.unwrap_or_default());
    if stdout.len() > cap || stderr.len() > cap {
        return Err(RunError::TooLarge);
    }
    Ok(RunOutput {
        status: status.code(),
        stdout,
        stderr,
    })
}

/// One good signature of a verified `InRelease`: the fingerprints of its
/// `VALIDSIG` line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signer {
    /// The fingerprint of the signing (sub)key.
    pub signing_fingerprint: String,
    /// The fingerprint of the primary key.
    pub primary_fingerprint: String,
}

/// Why a signature was not counted (see the module documentation).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IgnoredKind {
    /// `ERRSIG` with rc 9 and `NO_PUBKEY`: the key is not in the keyring.
    UnknownKey,
    /// `EXPKEYSIG`: made by a key that has expired.
    ExpiredKey,
}

impl IgnoredKind {
    /// A fixed word.
    pub fn word(self) -> &'static str {
        match self {
            IgnoredKind::UnknownKey => "unknown_key",
            IgnoredKind::ExpiredKey => "expired_key",
        }
    }
}

/// A signature that was not counted, and did not refuse the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ignored {
    /// Why.
    pub kind: IgnoredKind,
    /// The fingerprint gpgv gave (the last field of `ERRSIG`, the first
    /// of `VALIDSIG`), when it is 40 or 64 uppercase hex digits.
    pub fingerprint: Option<String>,
}

/// A verified `InRelease`: the signed text `gpgv` printed and the
/// signatures of its status lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// The signed text, exactly as `gpgv` printed it.
    pub body: Vec<u8>,
    /// SHA-256 of [`Verified::body`].
    pub body_sha256: String,
    /// Every good signature, in the order of the status lines (one or
    /// more).
    pub signers: Vec<Signer>,
    /// Every signature not counted, in the same order.
    pub ignored: Vec<Ignored>,
}

impl Verified {
    /// The signing key fingerprint of the first good signature.
    pub fn signing_fingerprint(&self) -> &str {
        self.signers
            .first()
            .map_or("", |s| s.signing_fingerprint.as_str())
    }

    /// The primary key fingerprint of the first good signature.
    pub fn primary_fingerprint(&self) -> &str {
        self.signers
            .first()
            .map_or("", |s| s.primary_fingerprint.as_str())
    }

    /// The primary key fingerprints of every good signature, in order.
    pub fn primary_fingerprints(&self) -> Vec<String> {
        self.signers
            .iter()
            .map(|s| s.primary_fingerprint.clone())
            .collect()
    }
}

/// The answer of `gpgv` for one `InRelease`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verification {
    /// Signed by a key of the fixed keyring.
    Verified(Verified),
    /// Not accepted (a key outside the keyring, a bad signature): the
    /// origin is not bound. The word is fixed (`no_pubkey`, `bad_sig`,
    /// `err_sig`, `exp_key_sig`, `exp_sig`, `no_data`, `unexpected`,
    /// `bad_armor`, `exit_status`).
    Rejected(&'static str),
}

/// Facts about the keyring for the audit (its digest is not a check: a
/// correct keyring update changes it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyringFacts {
    /// The path.
    pub path: PathBuf,
    /// SHA-256 of the file.
    pub sha256: String,
}

/// The fixed `gpgv` call with its runner.
#[derive(Debug, Clone)]
pub struct Gpgv<R> {
    runner: R,
    program: PathBuf,
    keyring: PathBuf,
    homedir_base: PathBuf,
    keyring_owner: u32,
    base_owner: u32,
    base_group: Option<u32>,
    base_mode: u32,
    home_group: Option<u32>,
    timeout: Duration,
    leftovers: Arc<AtomicU64>,
    /// The program's owner and the diversions file checked before each
    /// run; `None` for this crate's tests with a made-up program.
    program_check: Option<ProgramCheck>,
}

/// What [`Gpgv::check_program`] checks the program against.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ProgramCheck {
    /// The owner of the program and of its directory.
    owner: u32,
    /// dpkg's diversions file.
    diversions: PathBuf,
    /// Whether a missing diversions file means no diversion (only this
    /// crate's tests; production passes it only when dpkg's database
    /// is there, see [`dpkg_database_present`]).
    missing_ok: bool,
}

impl ProgramCheck {
    /// The production check: root's program, [`DPKG_DIVERSIONS`], which
    /// must exist.
    fn system() -> ProgramCheck {
        ProgramCheck {
            owner: 0,
            diversions: PathBuf::from(DPKG_DIVERSIONS),
            missing_ok: false,
        }
    }
}

impl Gpgv<SystemRunner> {
    /// The production call: [`GPGV`], the distribution's fixed keyring
    /// (root's), a fresh subdirectory of [`GPGV_HOMEDIR`] (owned by
    /// `homedir_owner`, the executor's uid), [`TIMEOUT`].
    pub fn system(distro: &crate::Distro, homedir_owner: u32) -> Gpgv<SystemRunner> {
        Gpgv::system_in(distro, Path::new(GPGV_HOMEDIR), homedir_owner)
    }

    /// The production call of another program than the executor (a
    /// helper running as root, for example): the same as
    /// [`Gpgv::system`], but the home directories are made below
    /// `homedir_base`, which must be a directory owned by `homedir_owner`
    /// with mode `0700`, reached with no link (checked on every call,
    /// exactly as [`GPGV_HOMEDIR`] is). The program, the keyring (root's)
    /// and the time limit stay fixed.
    pub fn system_in(
        distro: &crate::Distro,
        homedir_base: &Path,
        homedir_owner: u32,
    ) -> Gpgv<SystemRunner> {
        Gpgv {
            runner: SystemRunner,
            program: PathBuf::from(GPGV),
            keyring: PathBuf::from(distro.keyring),
            homedir_base: homedir_base.to_path_buf(),
            keyring_owner: 0,
            base_owner: homedir_owner,
            base_group: None,
            base_mode: 0o700,
            home_group: None,
            timeout: TIMEOUT,
            leftovers: Arc::default(),
            program_check: Some(ProgramCheck::system()),
        }
    }
}

impl Gpgv<DroppedRunner> {
    /// The production call of a program running as root: [`GPGV`], the
    /// distribution's fixed keyring (root's), [`TIMEOUT`], the child run
    /// as `user` ([`DroppedRunner`]). The base `homedir_base` must be a
    /// directory of `base_owner` (and, when `base_group` is given, of
    /// that group) with exactly `base_mode` (no write for group or
    /// others), reached with no link; each call's home is made in it,
    /// root's, of `user`'s group, mode [`DROPPED_HOME_MODE`] (see the
    /// module documentation).
    pub fn system_dropped(
        distro: &crate::Distro,
        homedir_base: &Path,
        base_owner: u32,
        base_group: Option<u32>,
        base_mode: u32,
        user: DroppedRunner,
    ) -> Gpgv<DroppedRunner> {
        Gpgv {
            runner: user,
            program: PathBuf::from(GPGV),
            keyring: PathBuf::from(distro.keyring),
            homedir_base: homedir_base.to_path_buf(),
            keyring_owner: 0,
            base_owner,
            base_group,
            base_mode,
            home_group: Some(user.gid),
            timeout: TIMEOUT,
            leftovers: Arc::default(),
            program_check: Some(ProgramCheck::system()),
        }
    }
}

/// The mode of a call's home when the child runs as another user: the
/// child's group may read and search it, nobody but its owner may write.
pub const DROPPED_HOME_MODE: u32 = 0o750;

/// How deep [`CallHome`] descends into what `gpgv` left in its home
/// directory; anything deeper is left and counted.
pub const HOMEDIR_MAX_DEPTH: usize = 8;

/// A private home directory for one call, removed when dropped.
///
/// The removal goes through the descriptor of the base directory held
/// since the home was made (`unlinkat` on each entry, then on the home
/// itself), never through a path: a link swapped into the path after the
/// call cannot redirect it. Entries are examined without following links
/// (a link is removed, not its target). What cannot be removed is added
/// to the shared leftover counter, see [`Gpgv::homedir_leftovers`].
struct CallHome {
    base: OwnedFd,
    owner: u32,
    name: CString,
    path: PathBuf,
    leftovers: Arc<AtomicU64>,
}

/// Remove `name` in `dir` and everything under it, without following
/// links; return how many entries were left (0 when all were removed).
/// Each directory, opened by descriptor, is first given to `owner` with
/// mode `0700` (a net: a caller without `CAP_DAC_OVERRIDE` could not
/// remove what another user wrote in it otherwise); one that cannot be
/// is left whole and counted.
fn remove_entry(dir: &OwnedFd, name: &CStr, depth: usize, owner: u32) -> u64 {
    let Ok(st) = rfs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) else {
        return 1;
    };
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
        return u64::from(rfs::unlinkat(dir, name, AtFlags::empty()).is_err());
    }
    if depth >= HOMEDIR_MAX_DEPTH {
        return 1;
    }
    let Ok(sub) = rfs::openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) else {
        return 1;
    };
    match rfs::fstat(&sub) {
        Ok(again) if again.st_ino == st.st_ino && again.st_dev == st.st_dev => {}
        _ => return 1,
    }
    // Without the directory as its own, what is in it is not read: it
    // is counted as left.
    if std::os::unix::fs::fchown(&sub, Some(owner), None).is_err()
        || rfs::fchmod(&sub, Mode::RWXU).is_err()
    {
        return 1;
    }
    let mut left = 0;
    let mut names = Vec::new();
    match rfs::Dir::read_from(&sub) {
        Ok(mut d) => {
            while let Some(e) = d.read() {
                let Ok(e) = e else {
                    left += 1;
                    break;
                };
                let n = e.file_name();
                if n.to_bytes() != b"." && n.to_bytes() != b".." {
                    names.push(n.to_owned());
                }
            }
        }
        Err(_) => left += 1,
    }
    for n in &names {
        left += remove_entry(&sub, n, depth + 1, owner);
    }
    if rfs::unlinkat(dir, name, AtFlags::REMOVEDIR).is_err() {
        left += 1;
    }
    left
}

impl Drop for CallHome {
    fn drop(&mut self) {
        let left = remove_entry(&self.base, &self.name, 0, self.owner);
        if left > 0 {
            self.leftovers.fetch_add(left, Ordering::Relaxed);
        }
    }
}

impl<R: Runner> Gpgv<R> {
    /// A call with other paths and owners, for this crate's tests only
    /// (production code uses [`Gpgv::system`]; the keyring is never
    /// configurable).
    #[cfg(test)]
    pub(crate) fn with_paths(
        runner: R,
        program: &Path,
        keyring: &Path,
        homedir_base: &Path,
        keyring_owner: u32,
        homedir_owner: u32,
        timeout: Duration,
    ) -> Gpgv<R> {
        Gpgv {
            runner,
            program: program.to_path_buf(),
            keyring: keyring.to_path_buf(),
            homedir_base: homedir_base.to_path_buf(),
            keyring_owner,
            base_owner: homedir_owner,
            base_group: None,
            base_mode: 0o700,
            home_group: None,
            timeout,
            leftovers: Arc::default(),
            program_check: None,
        }
    }

    /// The same call with the program checked before each run as the
    /// production calls do, against `owner` and the diversions file
    /// `diversions`; for this crate's tests.
    #[cfg(test)]
    pub(crate) fn checking_program(mut self, owner: u32, diversions: &Path) -> Self {
        self.program_check = Some(ProgramCheck {
            owner,
            diversions: diversions.to_path_buf(),
            missing_ok: true,
        });
        self
    }

    /// The same call with a missing diversions file refused, as the
    /// production calls do; for this crate's tests (after
    /// [`Gpgv::checking_program`]).
    #[cfg(test)]
    pub(crate) fn requiring_diversions(mut self) -> Self {
        if let Some(c) = self.program_check.as_mut() {
            c.missing_ok = false;
        }
        self
    }

    /// Whether this call refuses a missing diversions file (the
    /// production calls do); for this crate's tests.
    #[cfg(test)]
    pub(crate) fn requires_diversions(&self) -> bool {
        self.program_check.as_ref().is_some_and(|c| !c.missing_ok)
    }

    /// Whether this call checks the program before each run (the
    /// production calls do).
    pub fn checks_program(&self) -> bool {
        self.program_check.is_some()
    }

    /// Check the program as [`Gpgv::verify`] does before a run (see the
    /// module documentation, "The program"); `Ok` when this call does
    /// not check it.
    pub fn check_program(&self) -> Result<(), Refusal> {
        let Some(check) = &self.program_check else {
            return Ok(());
        };
        let owner = check.owner;
        // The directory first: a writable or linked one could swap the
        // program between this check and the run.
        let dir = self
            .program
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .ok_or_else(|| Refusal::new(Code::GpgvFailed, "program_dir_unreadable"))?;
        fsread::open_dir(dir, owner, None)
            .map_err(|p| Refusal::new(Code::GpgvFailed, format!("program_dir_{}", p.word())))?;
        fsread::check_path(&self.program, owner)
            .map_err(|p| Refusal::new(Code::GpgvFailed, format!("program_{}", p.word())))?;
        let text = match fsread::read_path(&check.diversions, owner, MAX_DIVERSIONS) {
            Ok(b) => b,
            Err(Problem::Missing) if check.missing_ok => return Ok(()),
            Err(Problem::Missing) => {
                if dpkg_database_present(&check.diversions, owner) {
                    return Ok(());
                }
                return Err(Refusal::new(Code::GpgvFailed, "diversions_missing"));
            }
            Err(p) => {
                return Err(Refusal::new(
                    Code::GpgvFailed,
                    format!("diversions_{}", p.word()),
                ))
            }
        };
        if diverted(&text, &self.program)? {
            return Err(Refusal::new(Code::GpgvFailed, "gpgv_diverted"));
        }
        Ok(())
    }

    /// The same call with the home given to another user than the base's
    /// owner, as [`Gpgv::system_dropped`] does; for this crate's tests.
    #[cfg(test)]
    pub(crate) fn giving_home(
        mut self,
        base_owner: u32,
        base_group: Option<u32>,
        base_mode: u32,
        group: u32,
    ) -> Self {
        self.base_owner = base_owner;
        self.base_group = base_group;
        self.base_mode = base_mode;
        self.home_group = Some(group);
        self
    }

    /// How many entries of the calls' home directories could not be
    /// removed after the runs so far (shared by clones of this value).
    /// Not 0 means `gpgv`, or something else, left files the executor's
    /// user cannot remove, or a tree deeper than [`HOMEDIR_MAX_DEPTH`]:
    /// the next calls still get a fresh, checked-empty directory, but the
    /// caller should log the count.
    pub fn homedir_leftovers(&self) -> u64 {
        self.leftovers.load(Ordering::Relaxed)
    }

    /// Make and check one call's home directory as [`Gpgv::verify`] does,
    /// run nothing, remove it; return its path. For this crate's tests.
    #[cfg(test)]
    pub(crate) fn try_home(&self) -> Result<PathBuf, Refusal> {
        let home = self.make_home()?;
        Ok(home.path.clone())
    }

    /// Make one call's home as [`Gpgv::verify`] does, give its path to
    /// `f` (in place of `gpgv`), then remove it; for this crate's tests.
    #[cfg(test)]
    pub(crate) fn with_home<T>(&self, f: impl FnOnce(&Path) -> T) -> Result<T, Refusal> {
        let home = self.make_home()?;
        let out = f(&home.path);
        drop(home);
        Ok(out)
    }

    /// The fixed arguments, with `homedir` the call's own home directory.
    pub fn args(&self, homedir: &Path) -> Vec<String> {
        vec![
            "--homedir".into(),
            homedir.to_string_lossy().into_owned(),
            "--keyring".into(),
            self.keyring.to_string_lossy().into_owned(),
            "--log-file".into(),
            LOG_FILE.into(),
            "--status-fd".into(),
            "2".into(),
            "--output".into(),
            "-".into(),
            "--".into(),
            "-".into(),
        ]
    }

    /// Check the keyring file (no link, a regular file of root's that
    /// group and others cannot write), its parent directory (no link,
    /// root's, not writable by group or others) and return its digest.
    /// `Err` is [`Code::KeyringUnsafe`].
    pub fn check_keyring(&self) -> Result<KeyringFacts, Refusal> {
        let parent = self
            .keyring
            .parent()
            .ok_or_else(|| Refusal::new(Code::KeyringUnsafe, "dir_missing"))?;
        fsread::open_dir(parent, self.keyring_owner, None)
            .map_err(|p| Refusal::new(Code::KeyringUnsafe, format!("dir_{}", p.word())))?;
        let bytes = fsread::read_path(&self.keyring, self.keyring_owner, MAX_KEYRING)
            .map_err(|p| Refusal::new(Code::KeyringUnsafe, p.word()))?;
        Ok(KeyringFacts {
            path: self.keyring.clone(),
            sha256: sha256_hex(&bytes),
        })
    }

    /// Check the base, make the call's fresh home directory in it and
    /// check that one too.
    fn make_home(&self) -> Result<CallHome, Refusal> {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let fail = |p: Problem| Refusal::new(Code::GpgvFailed, format!("homedir_{}", p.word()));
        let base = fsread::open_dir_of(
            &self.homedir_base,
            self.base_owner,
            self.base_group,
            Some(self.base_mode),
        )
        .map_err(fail)?;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let name = format!(
            "call-{}-{}-{nanos}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let cname = CString::new(name.as_str())
            .map_err(|_| Refusal::new(Code::GpgvFailed, "homedir_create"))?;
        rfs::mkdirat(&base, cname.as_c_str(), Mode::RWXU)
            .map_err(|_| Refusal::new(Code::GpgvFailed, "homedir_create"))?;
        let made = fsread::open_dir_in(&base, name.as_bytes(), self.base_owner, Some(0o700));
        let home = CallHome {
            base,
            owner: self.base_owner,
            name: cname,
            path: self.homedir_base.join(&name),
            leftovers: Arc::clone(&self.leftovers),
        };
        let mut fd = made.map_err(fail)?;
        if let Some(gid) = self.home_group {
            std::os::unix::fs::fchown(&fd, None, Some(gid))
                .map_err(|_| Refusal::new(Code::GpgvFailed, "homedir_chown"))?;
            rfs::fchmod(&fd, Mode::from_raw_mode(DROPPED_HOME_MODE))
                .map_err(|_| Refusal::new(Code::GpgvFailed, "homedir_chown"))?;
            fd = fsread::open_dir_in_of(
                &home.base,
                name.as_bytes(),
                self.base_owner,
                Some(gid),
                Some(DROPPED_HOME_MODE),
            )
            .map_err(fail)?;
        }
        if !fsread::dir_is_empty(&fd).map_err(fail)? {
            return Err(Refusal::new(Code::GpgvFailed, "homedir_not_empty"));
        }
        Ok(home)
    }

    /// Check the clearsign shape of `inrelease` ([`clearsign::check`]),
    /// make the call's home directory, then run `gpgv` on these bytes.
    ///
    /// `Err` is [`Code::InreleaseMalformed`] (the shape, or status lines
    /// outside the rules of the module documentation) or
    /// [`Code::GpgvFailed`] (could not run, timed out, too much output,
    /// killed, an exit status with no signature status at all, a printed
    /// text that is not the file's signed text, the home directory, the
    /// program or its diversion: [`Gpgv::check_program`]).
    pub fn verify(&self, inrelease: &[u8]) -> Result<Verification, Refusal> {
        if inrelease.len() > MAX_INRELEASE {
            return Err(Refusal::new(Code::InreleaseMalformed, "too_large"));
        }
        clearsign::check(inrelease)?;
        self.check_program()?;
        // The program is then run by its path, not through a descriptor
        // of the file just checked, so a swap between the check and the
        // exec is not ruled out by the check itself. That is acceptable
        // here: the path is a constant, and the file and its directory
        // are root's and not writable by group or others with no link on
        // the way, so only root could swap it, and root can change the
        // program in any case. The check catches a mistaken or
        // diverted install, not a root attacker.
        let home = self.make_home()?;
        let args = self.args(&home.path);
        let out = self
            .runner
            .run(&Invocation {
                program: &self.program,
                args: &args,
                stdin: inrelease,
                timeout: self.timeout,
                max_output: MAX_INRELEASE,
            })
            .map_err(|e| Refusal::new(Code::GpgvFailed, e.word()))?;
        drop(home);
        if out.stdout.len() > MAX_INRELEASE || out.stderr.len() > MAX_INRELEASE {
            return Err(Refusal::new(Code::GpgvFailed, "output_too_large"));
        }
        let verdict = judge(out)?;
        if let Verification::Verified(v) = &verdict {
            // The text gpgv printed must be the file's own signed text,
            // whole: a run that stopped part way (exit status 2 is also
            // gpgv's fatal error) must not pass with fields missing.
            if v.body != clearsign::signed_text(inrelease)? {
                return Err(Refusal::new(Code::GpgvFailed, "signed_text_mismatch"));
            }
        }
        Ok(verdict)
    }
}

/// Whether the directory of the (missing) diversions file `diversions`
/// is dpkg's database: a directory of `owner` that group and others
/// cannot write, reached with no link, holding [`DPKG_STATUS`] as a
/// regular file of `owner` that group and others cannot write.
fn dpkg_database_present(diversions: &Path, owner: u32) -> bool {
    let Some(dir) = diversions.parent().filter(|d| !d.as_os_str().is_empty()) else {
        return false;
    };
    fsread::open_dir(dir, owner, None).is_ok()
        && fsread::check_path(&dir.join(DPKG_STATUS), owner).is_ok()
}

/// Whether dpkg's diversions text (dpkg-divert(1): each diversion is
/// three lines, the original path, the path it is diverted to, and the
/// package or `:` for a local one) names `program`, in either
/// merged-`/usr` spelling (`/usr/bin/x` and `/bin/x`), as the original or
/// the target. Lines that do not come in threes are
/// `diversions_malformed`.
pub(crate) fn diverted(text: &[u8], program: &Path) -> Result<bool, Refusal> {
    use std::os::unix::ffi::OsStrExt;
    let malformed = || Refusal::new(Code::GpgvFailed, "diversions_malformed");
    let prog = program.as_os_str().as_bytes();
    let short = prog.strip_prefix(b"/usr");
    let names = |p: &[u8]| p == prog || short.is_some_and(|s| p == s);
    let mut lines: Vec<&[u8]> = text.split(|b| *b == b'\n').collect();
    if lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }
    if lines.len() % 3 != 0 {
        return Err(malformed());
    }
    Ok(lines.chunks(3).any(|d| names(d[0]) || names(d[1])))
}

/// The most signatures (`NEWSIG` groups) of one `InRelease`.
pub const MAX_SIGNATURES: usize = 8;
/// The longest status line, in bytes, with its `[GNUPG:] ` prefix and
/// without its newline.
pub const MAX_STATUS_LINE: usize = 4096;
/// The most status lines of one run.
pub const MAX_STATUS_LINES: usize = 128;

/// Informational status keywords of the `DETAILS` document: allowed
/// anywhere, never read. Any keyword that is neither here, nor a
/// signature keyword, nor in [`FAILING`] is `status_unknown_keyword`.
pub const PASS_THROUGH: &[&str] = &[
    "PLAINTEXT",
    "PLAINTEXT_LENGTH",
    "KEY_CONSIDERED",
    "SIG_ID",
    "KEYEXPIRED",
    "KEYREVOKED",
    "NOTATION_NAME",
    "NOTATION_FLAGS",
    "NOTATION_DATA",
    "POLICY_URL",
    "SIG_SUBPACKET",
    "VERIFICATION_COMPLIANCE_MODE",
];

/// The signature keywords, read into groups.
const SIGNATURE: &[&str] = &[
    "GOODSIG",
    "EXPKEYSIG",
    "REVKEYSIG",
    "BADSIG",
    "EXPSIG",
    "ERRSIG",
    "VALIDSIG",
    "NO_PUBKEY",
];

/// One status line: keyword and arguments.
type Line = (String, Vec<String>);

fn malformed(why: &'static str) -> Refusal {
    Refusal::new(Code::InreleaseMalformed, why)
}

/// What the status lines of one run hold.
#[derive(Debug, Default)]
struct Status {
    /// The groups, one per `NEWSIG`, each with its signature lines.
    groups: Vec<Vec<Line>>,
    /// Every keyword seen, informational ones included, in order.
    keywords: Vec<String>,
}

impl Status {
    fn has(&self, kw: &str) -> bool {
        self.keywords.iter().any(|k| k == kw)
    }
}

/// Read the complete status lines of `stderr` (see the module
/// documentation). A last piece with no newline is not a complete line
/// and is dropped; a line that does not start with `[GNUPG:] ` is not a
/// status line.
fn read_status(stderr: &[u8]) -> Result<Status, Refusal> {
    let mut pieces: Vec<&[u8]> = stderr.split(|b| *b == b'\n').collect();
    // The piece after the last newline (empty when the text ends in one).
    pieces.pop();
    let mut st = Status::default();
    let mut count = 0usize;
    for raw in pieces {
        let Some(rest) = raw.strip_prefix(b"[GNUPG:] ") else {
            continue;
        };
        count += 1;
        if count > MAX_STATUS_LINES {
            return Err(malformed("status_too_many_lines"));
        }
        if raw.len() > MAX_STATUS_LINE {
            return Err(malformed("status_line_too_long"));
        }
        let text = String::from_utf8_lossy(rest);
        let mut it = text.split(' ').filter(|s| !s.is_empty());
        let kw = it.next().unwrap_or("").to_string();
        let args: Vec<String> = it.map(str::to_string).collect();
        let known = kw == "NEWSIG"
            || PASS_THROUGH.contains(&kw.as_str())
            || SIGNATURE.contains(&kw.as_str())
            || FAILING.iter().any(|(k, _)| *k == kw);
        if !known {
            return Err(malformed("status_unknown_keyword"));
        }
        st.keywords.push(kw.clone());
        if kw == "NEWSIG" {
            // The argument is the signer's own claim: its shape only.
            if args.len() > 1 {
                return Err(malformed("status_group_shape"));
            }
            if st.groups.len() == MAX_SIGNATURES {
                return Err(malformed("status_too_many_signatures"));
            }
            st.groups.push(Vec::new());
        } else if SIGNATURE.contains(&kw.as_str()) {
            let Some(g) = st.groups.last_mut() else {
                return Err(malformed("status_group_shape"));
            };
            g.push((kw, args));
        }
    }
    Ok(st)
}

/// One group, by its shape.
#[derive(Debug)]
enum Group<'a> {
    /// `GOODSIG` and its `VALIDSIG` arguments.
    Good(&'a [String], &'a [String]),
    /// Not counted, not refused.
    Ignored(Ignored),
    /// `REVKEYSIG`.
    Revoked,
    /// Rejected with this word (`bad_sig`, `exp_sig`, `err_sig`).
    Rejected(&'static str),
}

/// Whether `v` (the arguments of a `VALIDSIG`) has at least ten fields
/// with the signing and primary fingerprints of the right shape.
fn validsig_shape(v: &[String]) -> Result<(), Refusal> {
    match (v.first(), v.get(9)) {
        (Some(s), Some(p)) if valid_fpr(s) && valid_fpr(p) => Ok(()),
        _ => Err(malformed("validsig_fields")),
    }
}

/// The shape of one group (see the module documentation).
fn group_of(g: &[Line]) -> Result<Group<'_>, Refusal> {
    let kws: Vec<&str> = g.iter().map(|(k, _)| k.as_str()).collect();
    let shape = || malformed("status_group_shape");
    match kws.as_slice() {
        ["GOODSIG", "VALIDSIG"] => {
            validsig_shape(&g[1].1)?;
            Ok(Group::Good(&g[0].1, &g[1].1))
        }
        ["EXPKEYSIG", "VALIDSIG"] => {
            validsig_shape(&g[1].1)?;
            Ok(Group::Ignored(Ignored {
                kind: IgnoredKind::ExpiredKey,
                fingerprint: g[1].1.first().cloned(),
            }))
        }
        ["ERRSIG", "NO_PUBKEY"] => {
            // ERRSIG <keyid> <pkalgo> <hashalgo> <sig_class> <time> <rc> <fpr>
            let e = &g[0].1;
            let keyid = e.first().filter(|k| is_hex(k)).ok_or_else(shape)?;
            if e.get(5).map(String::as_str) != Some("9") {
                return Ok(Group::Rejected("err_sig"));
            }
            if g[1].1.first() != Some(keyid) {
                return Err(shape());
            }
            Ok(Group::Ignored(Ignored {
                kind: IgnoredKind::UnknownKey,
                fingerprint: e.get(6).filter(|f| valid_fpr(f)).cloned(),
            }))
        }
        ["ERRSIG"] => {
            // With rc 9 gpgv says which key is missing; without that line
            // the group is not of a known shape.
            if g[0].1.get(5).map(String::as_str) == Some("9") {
                Err(shape())
            } else {
                Ok(Group::Rejected("err_sig"))
            }
        }
        ["REVKEYSIG"] | ["REVKEYSIG", "VALIDSIG"] => Ok(Group::Revoked),
        ["BADSIG"] => Ok(Group::Rejected("bad_sig")),
        ["EXPSIG"] | ["EXPSIG", "VALIDSIG"] => Ok(Group::Rejected("exp_sig")),
        _ => Err(shape()),
    }
}

/// The checks of one good signature (see the module documentation).
fn good_signer(g: &[String], v: &[String]) -> Result<Signer, Refusal> {
    // VALIDSIG <fpr> <date> <timestamp> <expire> <version> <reserved>
    //          <pubkey-algo> <hash-algo> <sig-class> <primary-fpr>
    let (Some(signing), Some(hash), Some(class), Some(primary)) =
        (v.first(), v.get(7), v.get(8), v.get(9))
    else {
        return Err(malformed("validsig_fields"));
    };
    if !valid_fpr(signing) || !valid_fpr(primary) {
        return Err(malformed("validsig_fields"));
    }
    if class != TEXT_SIG_CLASS {
        return Err(malformed("validsig_class"));
    }
    if !ALLOWED_HASHES.contains(&hash.as_str()) {
        return Err(malformed("validsig_hash_weak"));
    }
    // GOODSIG <long_keyid_or_fpr> <username>
    if !g.first().is_some_and(|k| keyid_matches(k, signing)) {
        return Err(malformed("goodsig_keyid"));
    }
    Ok(Signer {
        signing_fingerprint: signing.clone(),
        primary_fingerprint: primary.clone(),
    })
}

fn valid_fpr(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64)
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
}

fn is_hex(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Whether the `GOODSIG` key id names the key of the `VALIDSIG`
/// fingerprint: the whole fingerprint, or the 64-bit long key id it
/// implies (16 hex digits, compared without regard to case). Per the
/// GnuPG `DETAILS` document and RFC 4880 / RFC 9580, the key id of a v4
/// key (a 40-digit fingerprint) is the last 64 bits of the fingerprint,
/// and the key id of a v6 key (a 64-digit fingerprint) is the first 64
/// bits. Any other fingerprint length names no key id.
pub(crate) fn keyid_matches(keyid: &str, fpr: &str) -> bool {
    if !is_hex(keyid) {
        return false;
    }
    if keyid.len() == fpr.len() {
        return keyid.eq_ignore_ascii_case(fpr);
    }
    if keyid.len() != 16 {
        return false;
    }
    let implied = match fpr.len() {
        40 => fpr.get(24..),
        64 => fpr.get(..16),
        _ => None,
    };
    implied.is_some_and(|id| id.eq_ignore_ascii_case(keyid))
}

/// Status keywords whose presence, when the run is not accepted, gives
/// the word of the rejection, the first one found in this order.
pub const REJECTING: &[(&str, &str)] = &[
    ("NO_PUBKEY", "no_pubkey"),
    ("BADSIG", "bad_sig"),
    ("ERRSIG", "err_sig"),
    ("EXPKEYSIG", "exp_key_sig"),
    ("EXPSIG", "exp_sig"),
    ("NODATA", "no_data"),
    ("UNEXPECTED", "unexpected"),
    ("BADARMOR", "bad_armor"),
];

/// Status keywords that never let a run be accepted: about the input
/// (`NODATA`, `UNEXPECTED`, `BADARMOR`) or a failure of `gpgv` itself
/// (`FAILURE`, `ERROR`).
pub const FAILING: &[(&str, &str)] = &[
    ("NODATA", "no_data"),
    ("UNEXPECTED", "unexpected"),
    ("BADARMOR", "bad_armor"),
    ("FAILURE", "failure"),
    ("ERROR", "error"),
];

/// The `VALIDSIG` sig-class of a canonical text document (a cleartext
/// signature).
const TEXT_SIG_CLASS: &str = "01";

/// Decide from a finished run (see the module documentation, "The status
/// lines"). [`Gpgv::verify`] then also compares the printed text with
/// the file's own signed text.
///
/// Standard output is used only in the last step, after the exit status
/// and every status-line rule accepted the run: real `gpgv` prints the
/// whole signed text even for a bad or unknown signature, and that text
/// must never leave this function in a rejection or an error.
pub fn judge(out: RunOutput) -> Result<Verification, Refusal> {
    let Some(code) = out.status else {
        return Err(Refusal::new(Code::GpgvFailed, "killed"));
    };
    let st = read_status(&out.stderr)?;
    let groups = st
        .groups
        .iter()
        .map(|g| group_of(g))
        .collect::<Result<Vec<_>, _>>()?;
    if groups.iter().any(|g| matches!(g, Group::Revoked)) {
        return Err(malformed("status_key_revoked"));
    }
    let failing = FAILING.iter().find(|(kw, _)| st.has(kw)).map(|(_, w)| *w);
    let refused = groups.iter().any(|g| matches!(g, Group::Rejected(_)));
    let unknown = groups.iter().any(|g| {
        matches!(
            g,
            Group::Ignored(Ignored {
                kind: IgnoredKind::UnknownKey,
                ..
            })
        )
    });
    let accept = match code {
        0 => {
            if failing.is_some() || refused {
                return Err(malformed("status_rejecting"));
            }
            if unknown {
                return Err(malformed("status_exit_mismatch"));
            }
            if groups.is_empty() {
                return Err(malformed("status_group_shape"));
            }
            Some("exp_key_sig")
        }
        // Exit status 2 is also gpgv's fatal error: taken only when a key
        // missing from the keyring explains it.
        2 if failing.is_none() && !refused && unknown => Some("no_pubkey"),
        _ => None,
    };
    let Some(none_good) = accept else {
        if let Some(w) = groups.iter().find_map(|g| match g {
            Group::Rejected(w) => Some(*w),
            _ => None,
        }) {
            return Ok(Verification::Rejected(w));
        }
        if let Some((_, w)) = REJECTING.iter().find(|(kw, _)| st.has(kw)) {
            return Ok(Verification::Rejected(w));
        }
        if !groups.is_empty() {
            return Ok(Verification::Rejected("exit_status"));
        }
        // No signature was even looked at: gpgv itself failed (no
        // keyring, bad arguments), which must not read as "unbound".
        return Err(Refusal::new(
            Code::GpgvFailed,
            failing.unwrap_or("exit_status"),
        ));
    };
    let mut signers: Vec<Signer> = Vec::new();
    let mut ignored = Vec::new();
    for g in groups {
        match g {
            Group::Good(goodsig, validsig) => {
                let s = good_signer(goodsig, validsig)?;
                if signers
                    .iter()
                    .any(|o| o.signing_fingerprint == s.signing_fingerprint)
                {
                    return Err(malformed("status_duplicate_signer"));
                }
                signers.push(s);
            }
            Group::Ignored(i) => ignored.push(i),
            Group::Revoked | Group::Rejected(_) => {
                return Err(malformed("status_rejecting"));
            }
        }
    }
    if signers.is_empty() {
        return Ok(Verification::Rejected(none_good));
    }
    if out.stdout.is_empty() {
        return Err(Refusal::new(Code::GpgvFailed, "no_signed_text"));
    }
    Ok(Verification::Verified(Verified {
        body_sha256: sha256_hex(&out.stdout),
        body: out.stdout,
        signers,
        ignored,
    }))
}

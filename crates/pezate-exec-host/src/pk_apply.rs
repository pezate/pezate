// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The real package update through PackageKit: `UpdatePackages` with
//! `ONLY_TRUSTED` and nothing else, on exactly the package_ids the check
//! just before running (V2) simulated ([`crate::packagekit::Prepared`]).
//!
//! Two rules hold here:
//!
//! - Trusted only: the flags are always [`FLAGS_ONLY_TRUSTED`] (never `SIMULATE`,
//!   `ALLOW_REINSTALL`, `ALLOW_DOWNGRADE`, `ONLY_DOWNLOAD`); the ids are
//!   the prepared ones, checked against the resolution before anything is
//!   sent ([`check_prepared`]). `RepoSignatureRequired`, `EulaRequired`
//!   and `MediaChangeRequired` stop the update: no key is imported and no
//!   licence accepted. There is one `UpdatePackages` call per apply and no
//!   path that sends another, with or without `ONLY_TRUSTED`.
//! - No retry: if PackageKit's owner changes while the update runs, the apply
//!   stops with [`OWNER_CHANGED_DURING_APPLY`] and is not retried; the
//!   executor reads the package state again and rolls back.
//!
//! Every `Package` signal is checked against the resolution while the
//! update runs ([`check_signal`]): an untrusted package, a downgrade or
//! reinstall, a package outside the resolution or at another version
//! stops the update (a `Cancel` is asked for, best effort) and the
//! executor rolls back. Summaries, error details and the arguments of the
//! three "required" signals are never read.
//!
//! `Finished` is not the end of the work when the exit is anything other
//! than success: with the apt backend, a `Cancel` can be answered with
//! `Finished(cancelled)` while the dpkg it started is still unpacking or
//! configuring. So after such a `Finished` (or a `Destroy`) the update
//! counts as settled only once no package manager lock file is locked
//! ([`crate::pkg_lock::locked`] on [`crate::pkg_lock::PACKAGE_LOCKS`],
//! the same check the executor makes before a rollback), asked every
//! [`SETTLE_POLL`] for at most [`SETTLE_WAIT`]. A success is settled at
//! once, as before.
//!
//! The D-Bus side is behind [`Transaction`], so a fake can drive
//! [`apply`]; [`PkTransaction`] is the real one. Names were checked
//! against `/usr/share/dbus-1/interfaces/org.freedesktop.PackageKit.
//! Transaction.xml` (PackageKit 1.2.8): `SetHints(as)`, `Cancel()`,
//! `UpdatePackages(t, as)`, signals `RepoSignatureRequired`,
//! `EulaRequired`, `MediaChangeRequired`, `RequireRestart(u, s)`,
//! `ErrorCode(u, s)`, `Finished(u, u)`. Enum values were read from the
//! installed `PackageKitGlib-1.0` typelib.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use dbus::channel::MatchingReceiver;
use dbus::{Message, Path};
use pezate_exec::Resolution;

use crate::packagekit::{
    err, parse_package_id, same_version, PackageKit, PkError, Prepared, Subs, DBUS_NAME, DBUS_PATH,
    EXIT_SUCCESS, INFO_DOWNGRADING, INFO_INSTALLING, INFO_MASK, INFO_OBSOLETING, INFO_REINSTALLING,
    INFO_REMOVING, INFO_UPDATING, MAX_CHANGES, MAX_ID_LEN, NAME, ROOT, TIMEOUT, TX_IFACE,
};
use crate::pkg_lock::{PACKAGE_LOCKS, PROC_LOCKS};
use crate::unit_links::{self, LinkChange};

/// `PK_TRANSACTION_FLAG_ENUM_ONLY_TRUSTED` (1) as a bitfield. The only
/// flags the real update is ever sent with.
pub const FLAGS_ONLY_TRUSTED: u64 = 1 << 1;
/// Longest an update may run before it is cancelled.
pub const APPLY_DEADLINE: Duration = Duration::from_secs(30 * 60);
/// How long to wait for `Finished` after asking for a cancel.
pub const CANCEL_GRACE: Duration = Duration::from_secs(60);
/// The hints sent before the update: never ask questions.
pub const HINTS: &[&str] = &["interactive=false"];
/// The code when PackageKit's owner changed while the update ran (never retried).
pub const OWNER_CHANGED_DURING_APPLY: &str = pezate_exec::OWNER_CHANGED_DURING_APPLY;
/// Longest the package manager's locks are waited for after an update
/// that ended other than with success: the bound of the executor's wait
/// before a rollback ([`pezate_exec::ROLLBACK_WAIT_SECS`]).
pub const SETTLE_WAIT: Duration = Duration::from_secs(pezate_exec::ROLLBACK_WAIT_SECS);
/// How often the locks are asked during that wait
/// ([`pezate_exec::ROLLBACK_WAIT_POLL_SECS`]).
pub const SETTLE_POLL: Duration = Duration::from_secs(pezate_exec::ROLLBACK_WAIT_POLL_SECS);
/// [`Outcome::settle_wait`] when the locks were (or became) free.
pub const SETTLE_FREE: &str = pezate_exec::PACKAGE_MANAGER_FREE;
/// [`Outcome::settle_wait`] when a lock was still held (or could not be
/// told) at the end of [`SETTLE_WAIT`]: not settled.
pub const SETTLE_WAIT_TIMEOUT: &str = "apply_settle_timeout";

// PkInfoEnum values seen while a real update runs (typelib, 1.2.8).
const INFO_INSTALLED: u32 = 1;
const INFO_DOWNLOADING: u32 = 10;
const INFO_CLEANUP: u32 = 14;
const INFO_FINISHED: u32 = 18;
const INFO_PREPARING: u32 = 21;
const INFO_DECOMPRESSING: u32 = 22;
const INFO_UNTRUSTED: u32 = 23;
const INFO_TRUSTED: u32 = 24;

// PkExitEnum values (typelib, 1.2.8).
const EXIT_CANCELLED: u32 = 3;
const EXIT_KEY_REQUIRED: u32 = 4;
const EXIT_EULA_REQUIRED: u32 = 5;
const EXIT_KILLED: u32 = 6;
const EXIT_MEDIA_CHANGE_REQUIRED: u32 = 7;
const EXIT_NEED_UNTRUSTED: u32 = 8;
const EXIT_CANCELLED_PRIORITY: u32 = 9;

/// One thing PackageKit said about the running transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// `Package(info, package_id, summary)`; the summary is not read.
    Package {
        /// `info`, with the severity bits as sent.
        info: u32,
        /// The package_id.
        id: String,
    },
    /// `ErrorCode(code, details)`; the details are not read.
    ErrorCode(u32),
    /// `Finished(exit, runtime)`.
    Finished(u32),
    /// `RepoSignatureRequired(...)`; no argument is read.
    RepoSignatureRequired,
    /// `EulaRequired(...)`; no argument is read.
    EulaRequired,
    /// `MediaChangeRequired(...)`; no argument is read.
    MediaChangeRequired,
    /// `RequireRestart(type, package_id)`; only the type is kept.
    RequireRestart(u32),
    /// `NameOwnerChanged` for PackageKit's name.
    OwnerChanged,
    /// `Destroy()`.
    Destroy,
    /// A transaction signal not expected here (`Packages`).
    Unexpected,
}

/// One update transaction, as [`apply`] drives it.
pub trait Transaction {
    /// Create the transaction, subscribe to its signals, send [`HINTS`],
    /// then call `UpdatePackages(flags, package_ids)`. Called once.
    fn start(&mut self, flags: u64, package_ids: &[String]) -> Result<(), PkError>;
    /// The next event, waiting at most `wait`; `None` when none came.
    fn next_event(&mut self, wait: Duration) -> Result<Option<Event>, PkError>;
    /// Ask PackageKit to cancel the transaction.
    fn cancel(&mut self) -> Result<(), PkError>;
    /// Time since the transaction was made (monotonic).
    fn elapsed(&self) -> Duration;
    /// Whether a package manager lock file is locked now
    /// ([`crate::pkg_lock::locked`]). Reads only; never takes a lock.
    fn package_locked(&mut self) -> Result<bool, PkError>;
    /// Wait `d` before asking [`Transaction::package_locked`] again (the
    /// time counts in [`Transaction::elapsed`]).
    fn sleep(&mut self, d: Duration);
}

/// How one update ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// `Ok` when PackageKit finished with success and every signal matched
    /// the resolution; otherwise the stable code.
    pub result: Result<(), PkError>,
    /// `UpdatePackages` was sent (something may have changed).
    pub started: bool,
    /// PackageKit said `Finished` (or `Destroy`) and, unless that was a
    /// success, no package manager lock was held afterwards
    /// ([`Outcome::settle_wait`] is [`SETTLE_FREE`]): nothing is working
    /// on it any more. When false after `started`, something may still be.
    pub settled: bool,
    /// A cancel was asked for.
    pub cancel_asked: bool,
    /// `Package` signals received.
    pub packages_seen: u32,
    /// The strongest restart PackageKit said is needed, by name
    /// (`application`, `session`, `system`, `security-session`,
    /// `security-system`), if any.
    pub restart: Option<&'static str>,
    /// The wait for the package manager's locks after a `Finished` other
    /// than success (or a `Destroy`): [`SETTLE_FREE`] or
    /// [`SETTLE_WAIT_TIMEOUT`]. `None` when there was none (a success, or
    /// no `Finished` at all).
    pub settle_wait: Option<&'static str>,
}

/// Take the prepared simulation for `res`: there must be one, from the
/// check just before running, for exactly this resolution. Otherwise
/// `resolution_not_checked`.
pub fn take_matching(slot: &mut Option<Prepared>, res: &Resolution) -> Result<Prepared, PkError> {
    match slot.take() {
        Some(p) if p.resolution == *res => Ok(p),
        _ => Err(err("resolution_not_checked")),
    }
}

/// Check the prepared ids against its own resolution before anything is
/// sent: at least one, at most [`MAX_CHANGES`], no id twice, no package
/// twice, and each one an upgrade in the resolution (same name and arch,
/// its version the change's target, an installed version before).
/// Otherwise `package_id_mismatch` (or the id's parse error).
pub fn check_prepared(p: &Prepared) -> Result<(), PkError> {
    if p.package_ids.is_empty() || p.package_ids.len() > MAX_CHANGES {
        return Err(err("package_id_mismatch"));
    }
    let mut seen = BTreeSet::new();
    for id in &p.package_ids {
        let pid = parse_package_id(id)?;
        if !seen.insert((pid.name, pid.arch)) {
            return Err(err("package_id_mismatch"));
        }
        let ok = p.resolution.changes.iter().any(|c| {
            c.name == pid.name
                && c.arch == pid.arch
                && c.from.is_some()
                && c.to
                    .as_deref()
                    .is_some_and(|t| same_version(t, pid.version).unwrap_or(false))
        });
        if !ok {
            return Err(err("package_id_mismatch"));
        }
    }
    Ok(())
}

/// Check one `Package` signal of the running update against the
/// resolution. The package (name and arch) must be one of its changes,
/// at that change's target or installed version, and `info` one of the
/// progress values. `untrusted` is `untrusted_package`; `downgrading` and
/// `reinstalling` are `downgrade_in_apply`; another package is
/// `unexpected_package`; another version is `package_id_mismatch`; any
/// other info is `unexpected_info`.
pub fn check_signal(res: &Resolution, info: u32, id: &str) -> Result<(), PkError> {
    let p = parse_package_id(id)?;
    match info & INFO_MASK {
        INFO_UNTRUSTED => return Err(err("untrusted_package")),
        INFO_DOWNGRADING | INFO_REINSTALLING => return Err(err("downgrade_in_apply")),
        INFO_INSTALLED | INFO_DOWNLOADING | INFO_UPDATING | INFO_INSTALLING | INFO_REMOVING
        | INFO_CLEANUP | INFO_OBSOLETING | INFO_FINISHED | INFO_PREPARING | INFO_DECOMPRESSING
        | INFO_TRUSTED => {}
        _ => return Err(err("unexpected_info")),
    }
    let change = res
        .changes
        .iter()
        .find(|c| c.name == p.name && c.arch == p.arch)
        .ok_or(err("unexpected_package"))?;
    let matches = |v: Option<&str>| v.is_some_and(|v| same_version(v, p.version).unwrap_or(false));
    if matches(change.to.as_deref()) || matches(change.from.as_deref()) {
        Ok(())
    } else {
        Err(err("package_id_mismatch"))
    }
}

/// The stable code for a PackageKit `ErrorCode` value (PkErrorEnum).
pub fn error_code(code: u32) -> &'static str {
    match code {
        5 | 30 | 31 | 50 | 51 => "pk_signature_problem",
        2 | 10 | 37 | 43 | 55 | 64 => "pk_download_failed",
        13 => "pk_dependency_failed",
        26 | 67 => "pk_locked",
        17 | 65 => "apply_cancelled",
        46 => "pk_no_space",
        35 | 36 | 40 | 56 | 58 | 59 => "pk_install_failed",
        48 => "pk_not_authorized",
        47 => "media_change_required",
        34 => "eula_required",
        61 => "pk_database_changed",
        6 | 8 | 49 => "pk_package_not_found",
        66 => "pk_unfinished_transaction",
        60 => "pk_running_process",
        _ => "pk_error",
    }
}

/// The result for a `Finished(exit)` with the first `ErrorCode` seen.
pub fn exit_result(exit: u32, error: Option<u32>) -> Result<(), PkError> {
    match (exit, error) {
        (EXIT_SUCCESS, None) => Ok(()),
        // Success with an error said on the way is not trusted.
        (EXIT_SUCCESS, Some(e)) => Err(err(error_code(e))),
        (EXIT_KEY_REQUIRED, _) => Err(err("repo_signature_required")),
        (EXIT_EULA_REQUIRED, _) => Err(err("eula_required")),
        (EXIT_MEDIA_CHANGE_REQUIRED, _) => Err(err("media_change_required")),
        (EXIT_NEED_UNTRUSTED, _) => Err(err("untrusted_package")),
        (EXIT_CANCELLED | EXIT_CANCELLED_PRIORITY, _) => Err(err("apply_cancelled")),
        (EXIT_KILLED, _) => Err(err("packagekit_killed")),
        (_, Some(e)) => Err(err(error_code(e))),
        _ => Err(err("packagekit_failed")),
    }
}

fn restart_name(kind: u32) -> Option<&'static str> {
    match kind {
        2 => Some("application"),
        3 => Some("session"),
        4 => Some("system"),
        5 => Some("security-session"),
        6 => Some("security-system"),
        _ => None,
    }
}

/// Rank of a restart kind, for keeping the strongest.
fn restart_rank(name: &str) -> u8 {
    match name {
        "application" => 1,
        "session" => 2,
        "security-session" => 3,
        "system" => 4,
        "security-system" => 5,
        _ => 0,
    }
}

/// Run the update for `prepared` on `tx`, for at most `deadline`.
///
/// Nothing is sent unless [`check_prepared`] passes. `UpdatePackages` is
/// sent once, with [`FLAGS_ONLY_TRUSTED`]. The first stop condition (a
/// "required" signal, a signal not matching the resolution, the deadline)
/// asks for a cancel and then waits up to [`CANCEL_GRACE`] for `Finished`.
/// The stop's code is the result.
///
/// `Finished` (or `Destroy`) with any result other than success is not
/// taken as the end of the work: PackageKit can say it while the dpkg it
/// started still runs (seen with the apt backend after a `Cancel`). The
/// outcome is settled only once the package manager's locks are free
/// ([`settle`]); until then, or when they stay held past [`SETTLE_WAIT`],
/// it is not, and the executor waits again before it reads the package
/// state back or rolls back. A success is settled at once, with no wait.
pub fn apply<T: Transaction>(tx: &mut T, prepared: &Prepared, deadline: Duration) -> Outcome {
    if let Err(e) = check_prepared(prepared) {
        return not_started(e);
    }
    let mut out = not_started(err("apply_not_finished"));
    // The call may have reached PackageKit even when its reply is lost.
    out.started = true;
    if let Err(e) = tx.start(FLAGS_ONLY_TRUSTED, &prepared.package_ids) {
        out.result = Err(e);
        return out;
    }
    let mut stop: Option<PkError> = None;
    let mut until = deadline;
    let mut first_error: Option<u32> = None;
    loop {
        let now = tx.elapsed();
        let Some(left) = until.checked_sub(now).filter(|d| !d.is_zero()) else {
            if stop.is_none() {
                stop = Some(err("apply_timeout"));
                out.cancel_asked = true;
                let _ = tx.cancel();
                until = now + CANCEL_GRACE;
                continue;
            }
            // Cancelled and still not finished: it may still be running.
            out.result = Err(stop.unwrap_or(err("apply_timeout")));
            return out;
        };
        let got = tx.next_event(left.min(Duration::from_secs(1)));
        let mut halt = |code: &'static str, out: &mut Outcome, stop: &mut Option<PkError>| {
            if stop.is_none() {
                *stop = Some(err(code));
                out.cancel_asked = true;
                let _ = tx.cancel();
                until = tx.elapsed() + CANCEL_GRACE;
            }
        };
        let ev = match got {
            Ok(Some(ev)) => ev,
            Ok(None) => continue,
            // A malformed signal from PackageKit stops the update; the
            // transaction is still there to cancel.
            Err(e) if matches!(e.code, "bad_signal" | "bad_package_id") => {
                halt(e.code, &mut out, &mut stop);
                continue;
            }
            Err(e) => {
                out.result = Err(stop.unwrap_or(e));
                return out;
            }
        };
        match ev {
            Event::Package { info, id } => {
                out.packages_seen = out.packages_seen.saturating_add(1);
                if id.len() > MAX_ID_LEN {
                    halt("bad_package_id", &mut out, &mut stop);
                } else if let Err(e) = check_signal(&prepared.resolution, info, &id) {
                    halt(e.code, &mut out, &mut stop);
                }
            }
            Event::ErrorCode(c) => {
                first_error.get_or_insert(c);
            }
            Event::RepoSignatureRequired => halt("repo_signature_required", &mut out, &mut stop),
            Event::EulaRequired => halt("eula_required", &mut out, &mut stop),
            Event::MediaChangeRequired => halt("media_change_required", &mut out, &mut stop),
            Event::Unexpected => halt("unexpected_signal", &mut out, &mut stop),
            Event::RequireRestart(kind) => {
                if let Some(n) = restart_name(kind) {
                    if out
                        .restart
                        .is_none_or(|r| restart_rank(n) > restart_rank(r))
                    {
                        out.restart = Some(n);
                    }
                }
            }
            Event::OwnerChanged => {
                // No retry. The daemon that ran it is gone; what it did
                // is read back from the package database by the executor.
                out.result = Err(stop.unwrap_or(err(OWNER_CHANGED_DURING_APPLY)));
                return out;
            }
            Event::Destroy => {
                out.result = Err(stop.unwrap_or(err("transaction_destroyed")));
                settle(tx, &mut out);
                return out;
            }
            Event::Finished(exit) => {
                out.result = match stop {
                    Some(s) => Err(s),
                    None => exit_result(exit, first_error),
                };
                settle(tx, &mut out);
                return out;
            }
        }
    }
}

/// After PackageKit said the transaction ended: a success is settled at
/// once. Anything else is settled only once no package manager lock is
/// held, asked every [`SETTLE_POLL`] for at most [`SETTLE_WAIT`] (by
/// [`Transaction::elapsed`], and by the number of polls whatever the
/// clock says). A check that cannot tell counts as held. The result is
/// kept in [`Outcome::settle_wait`].
fn settle<T: Transaction>(tx: &mut T, out: &mut Outcome) {
    if out.result.is_ok() {
        out.settled = true;
        return;
    }
    let start = tx.elapsed();
    let rounds = SETTLE_WAIT.as_secs() / SETTLE_POLL.as_secs().max(1) + 1;
    let mut polls: u64 = 0;
    let free = loop {
        polls = polls.saturating_add(1);
        if matches!(tx.package_locked(), Ok(false)) {
            break true;
        }
        if polls >= rounds || tx.elapsed().saturating_sub(start) >= SETTLE_WAIT {
            break false;
        }
        tx.sleep(SETTLE_POLL);
    };
    out.settled = free;
    out.settle_wait = Some(if free {
        SETTLE_FREE
    } else {
        SETTLE_WAIT_TIMEOUT
    });
}

/// An apply and what it changed under the unit directories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyReport {
    /// How the update ended.
    pub outcome: Outcome,
    /// The walk after the update: `Ok` or its code. (A failed walk before
    /// stops the apply, so it is never this.)
    pub unit_scan: Result<(), &'static str>,
    /// The first [`unit_links::MAX_REPORTED`] paths that differ.
    pub unit_changes: Vec<LinkChange>,
    /// How many paths differ in all.
    pub unit_changes_total: usize,
}

fn not_started(e: PkError) -> Outcome {
    Outcome {
        result: Err(e),
        started: false,
        settled: false,
        cancel_asked: false,
        packages_seen: 0,
        restart: None,
        settle_wait: None,
    }
}

/// [`apply`], with the unit directories `roots` walked just before and
/// just after ([`crate::unit_links`]). If the walk before fails, nothing
/// is sent (the code is the walk's): the difference could not be told.
pub fn apply_with_links<T: Transaction>(
    tx: &mut T,
    prepared: &Prepared,
    deadline: Duration,
    roots: &[PathBuf],
) -> ApplyReport {
    let before = match unit_links::scan(roots) {
        Ok(t) => t,
        Err(e) => {
            return ApplyReport {
                outcome: not_started(err(e.code)),
                unit_scan: Err(e.code),
                unit_changes: vec![],
                unit_changes_total: 0,
            }
        }
    };
    let outcome = apply(tx, prepared, deadline);
    let (unit_scan, mut unit_changes) = match unit_links::scan(roots) {
        Ok(after) => (Ok(()), unit_links::diff(&before, &after)),
        Err(e) => (Err(e.code), vec![]),
    };
    let unit_changes_total = unit_changes.len();
    unit_changes.truncate(unit_links::MAX_REPORTED);
    ApplyReport {
        outcome,
        unit_scan,
        unit_changes,
        unit_changes_total,
    }
}

impl PackageKit {
    /// Apply `prepared` for real ([`apply_with_links`]), on a fresh
    /// connection to the current owner of PackageKit's name (it may have
    /// exited when idle since the simulation; nothing has been sent yet).
    /// Never retried.
    pub fn apply_prepared(
        prepared: &Prepared,
        deadline: Duration,
        roots: &[PathBuf],
    ) -> ApplyReport {
        match PackageKit::connect() {
            Ok(pk) => {
                let mut tx = PkTransaction::new(&pk);
                apply_with_links(&mut tx, prepared, deadline, roots)
            }
            Err(e) => ApplyReport {
                outcome: not_started(e),
                unit_scan: Ok(()),
                unit_changes: vec![],
                unit_changes_total: 0,
            },
        }
    }
}

/// The real [`Transaction`] on a [`PackageKit`] connection.
pub struct PkTransaction<'a> {
    pk: &'a PackageKit,
    made: Instant,
    path: Option<Path<'static>>,
    rx: Option<mpsc::Receiver<Message>>,
    subs: Subs,
}

impl std::fmt::Debug for PkTransaction<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PkTransaction")
    }
}

impl<'a> PkTransaction<'a> {
    /// A transaction not yet made.
    pub fn new(pk: &'a PackageKit) -> PkTransaction<'a> {
        PkTransaction {
            pk,
            made: Instant::now(),
            path: None,
            rx: None,
            subs: Vec::new(),
        }
    }

    /// One message as an event, if it is about this transaction.
    fn classify(&self, msg: &Message) -> Result<Option<Event>, PkError> {
        use dbus::message::MessageType;
        let Some(path) = &self.path else {
            return Ok(None);
        };
        if msg.msg_type() != MessageType::Signal {
            return Ok(None);
        }
        let sender = msg.sender();
        let member = msg.member();
        let member = member.as_deref().unwrap_or("");
        let interface = msg.interface();
        let interface = interface.as_deref().unwrap_or("");
        let msg_path = msg.path();
        let msg_path = msg_path.as_deref().unwrap_or("");
        if sender.as_deref() == Some(DBUS_NAME)
            && msg_path == DBUS_PATH
            && interface == DBUS_NAME
            && member == "NameOwnerChanged"
        {
            return Ok(match msg.read3::<&str, &str, &str>() {
                Ok((name, _, _)) if name == NAME => Some(Event::OwnerChanged),
                _ => None,
            });
        }
        if sender.as_deref() != Some(self.pk.owner.as_str())
            || msg_path != &**path
            || interface != TX_IFACE
        {
            return Ok(None);
        }
        let bad = |_| err("bad_signal");
        Ok(match member {
            "Package" => {
                let (info, id) = msg.read2::<u32, &str>().map_err(bad)?;
                if id.len() > MAX_ID_LEN {
                    return Err(err("bad_package_id"));
                }
                Some(Event::Package {
                    info,
                    id: id.to_string(),
                })
            }
            "ErrorCode" => Some(Event::ErrorCode(msg.read1::<u32>().map_err(bad)?)),
            "Finished" => Some(Event::Finished(msg.read1::<u32>().map_err(bad)?)),
            "RepoSignatureRequired" => Some(Event::RepoSignatureRequired),
            "EulaRequired" => Some(Event::EulaRequired),
            "MediaChangeRequired" => Some(Event::MediaChangeRequired),
            "RequireRestart" => Some(Event::RequireRestart(msg.read1::<u32>().map_err(bad)?)),
            "Destroy" => Some(Event::Destroy),
            "Packages" => Some(Event::Unexpected),
            _ => None,
        })
    }

    fn call_timeout(&self) -> Duration {
        TIMEOUT
    }
}

impl Transaction for PkTransaction<'_> {
    fn start(&mut self, flags: u64, package_ids: &[String]) -> Result<(), PkError> {
        if self.path.is_some() {
            return Err(err("transaction_already_started"));
        }
        let conn = &self.pk.conn;
        let root = conn.with_proxy(self.pk.owner.as_str(), ROOT, self.call_timeout());
        let (path,): (Path<'static>,) = root
            .method_call(NAME, "CreateTransaction", ())
            .map_err(|_| err("packagekit_call_failed"))?;
        if !path.starts_with('/') || path.len() > 255 {
            return Err(err("bad_transaction_path"));
        }
        let (rx, subs) = self.pk.subscribe(&path)?;
        self.path = Some(path.clone());
        self.rx = Some(rx);
        self.subs = subs;
        let tx = conn.with_proxy(self.pk.owner.as_str(), path, self.call_timeout());
        let _: () = tx
            .method_call(TX_IFACE, "SetHints", (HINTS.to_vec(),))
            .map_err(|_| err("packagekit_call_failed"))?;
        let refs: Vec<&str> = package_ids.iter().map(String::as_str).collect();
        let _: () = tx
            .method_call(TX_IFACE, "UpdatePackages", (flags, refs))
            .map_err(|e| match e.name() {
                Some(n) if n.ends_with(".RefusedByPolicy") || n.ends_with(".NotAuthorized") => {
                    err("pk_not_authorized")
                }
                _ => err("packagekit_call_failed"),
            })?;
        Ok(())
    }

    fn next_event(&mut self, wait: Duration) -> Result<Option<Event>, PkError> {
        let Some(rx) = &self.rx else {
            return Err(err("transaction_not_started"));
        };
        if let Ok(msg) = rx.try_recv() {
            return self.classify(&msg);
        }
        self.pk
            .conn
            .process(wait)
            .map_err(|_| err("bus_unavailable"))?;
        match rx.try_recv() {
            Ok(msg) => self.classify(&msg),
            Err(_) => Ok(None),
        }
    }

    fn cancel(&mut self) -> Result<(), PkError> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let tx = self
            .pk
            .conn
            .with_proxy(self.pk.owner.as_str(), path.clone(), self.call_timeout());
        tx.method_call::<(), _, _, _>(TX_IFACE, "Cancel", ())
            .map_err(|_| err("packagekit_call_failed"))
    }

    fn elapsed(&self) -> Duration {
        self.made.elapsed()
    }

    fn package_locked(&mut self) -> Result<bool, PkError> {
        let locks: Vec<PathBuf> = PACKAGE_LOCKS.iter().map(PathBuf::from).collect();
        crate::pkg_lock::locked(std::path::Path::new(PROC_LOCKS), &locks).map_err(|e| err(e.code))
    }

    fn sleep(&mut self, d: Duration) {
        std::thread::sleep(d);
    }
}

impl Drop for PkTransaction<'_> {
    fn drop(&mut self) {
        for (token, rule) in std::mem::take(&mut self.subs) {
            // Best effort: the bus forgets the rule when we disconnect anyway.
            let _ = self.pk.conn.stop_receive(token);
            let _ = self.pk.conn.remove_match_no_cb(&rule);
        }
    }
}

#[cfg(test)]
#[path = "pk_apply_tests.rs"]
mod tests;

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `pezate-hold`: the one-shot root helper that puts packages on hold, or
//! releases holds, for the hold steps of an approved plan.
//!
//! It runs only as the systemd unit `pezate-hold@<plan_id>.service`, which
//! the executor may start (and nothing else), once per plan, after the
//! snapshot and before any package is upgraded. It never stays running.
//! Debian and Ubuntu only (`apt-mark`); dnf's versionlock comes later.
//!
//! # What it reads
//!
//! - `argv[1]`, the plan id (systemd's `%i`, still escaped), and nothing
//!   else: it must pass [`pezate_plan_model::is_plan_id`], and a
//!   backslash is refused rather than unescaped (`bad_plan_id`). No
//!   environment variable is read.
//! - `/etc/passwd` and `/etc/group`, directly (no NSS), for the uid and
//!   gid of `pezate-exec`.
//! - `/etc/pezate/pezate.toml`, as the executor reads it, and the
//!   approvers' keys it names ([`signers`]).
//! - The host id the package wrote as root, `/var/lib/pezate-runner/host_id`,
//!   never the one the executor publishes.
//! - The executor's files for the plan, in
//!   `/var/lib/pezate-exec/hold-input/<plan_id>/` ([`Input`]): owned by
//!   `pezate-exec`, read once each, without following a link, with a size
//!   limit checked before reading. None is trusted: the approval record by
//!   its signature, the procedure by the hash the signed record names.
//!   The names and directions of the holds are read from those same
//!   bytes, after they were checked; nothing else of the procedure is
//!   used (no explanation, no CVE text).
//! - The runner's tombstone, the copies of the approvals used
//!   ([`used`]), snapper (read calls only), its own record ([`store`]),
//!   and `/var/lib/dpkg/status` ([`status`]).
//!
//! # The checks, in order
//!
//! The first that fails ends the run with its code; nothing is changed.
//!
//! 1. Root and the clock (in `main`); the argument (`bad_plan_id`).
//! 2. The accounts (`accounts_invalid`).
//! 3. The result directory (`result_dir_invalid`).
//! 4. The store `/var/lib/pezate-hold`: root:root 0700, on the same
//!    `st_dev` as `/var/lib/dpkg` and `/` (`hold_store_misplaced`).
//! 5. The lock in it (`busy`). From here on, every end writes the
//!    result file ([`result`]); no end before it does (`bad_plan_id`,
//!    `accounts_invalid`, `result_dir_invalid`, `hold_store_misplaced`,
//!    `busy`), so a run that cannot take the lock never replaces the
//!    result of the run that holds it: those codes are told by the exit
//!    status and the journal line only. Then an earlier result of the
//!    plan that says something may have changed (a running or stopped
//!    run's `hold_started`, too) ends the run (`outcome_unknown`).
//! 6. The configuration (`config_invalid`), the host id (`host_id_missing`).
//! 7. The input files (`input_unreadable`).
//! 8. The stage-1 signature over the raw bytes with the keys of now
//!    (`signers_unreadable`, `signature_invalid`), the record
//!    (`record_invalid`), its plan (`wrong_plan`), the procedure in
//!    canonical form (`plan_not_canonical`, `plan_invalid`), its hash
//!    (`plan_hash_mismatch`), the host (`wrong_host`), `not_after` by the
//!    helper's clock (`approval_expired`).
//! 9. The hold steps: one to [`MAX_HOLD_STEPS`] (`no_hold_steps`,
//!    `too_many_hold_steps`), all right after the snapshot step
//!    (`hold_steps_not_leading`), no name twice and no name both held and
//!    upgraded (`hold_step_conflict`). Whether a person asked for the plan
//!    is the executor's check, not this one.
//! 10. No tombstone (`approval_rolled_back`, `tombstone_unreadable`).
//! 11. No copy of the approval used (`approval_used`; `already_done` when
//!     the record also lists the plan as done;
//!     `approval_spent_after_failure` when the plan's earlier result is
//!     `apt_mark_failed`, so the copy was left by a run that changed
//!     nothing: a person makes a new plan, and the copy stays;
//!     `used_store_invalid`).
//! 12. The plan's snapshot: the newest snapshot of the executor's uid is
//!     labelled for this plan and not older than the approval allows
//!     (`snapshot_missing`, `snapshot_not_ours`). A host with the restore
//!     method `none` always ends here.
//! 13. The record (`ledger_invalid`); a plan it lists as done is
//!     `already_done` (exit 0, nothing run).
//! 14. The status file, read with a size limit (`status_unreadable`); a
//!     name to hold that it does not know, or one installed for several
//!     architectures, is `package_unknown`. Then, for every step before
//!     any call: a name to release that is on hold but not in the record
//!     is `hold_not_ours`. Last, the record as it would be after the
//!     plan must still be within its limits (`ledger_full`), so that it
//!     can always be written once a call changed the holds.
//! 15. When a step calls apt-mark: `apt-mark`'s place (root's regular
//!     file, not writable by group or others; `apt_mark_failed`, detail
//!     `program_unfit`), then dpkg's two locks, `lock-frontend` and
//!     `lock` in [`Options::dpkg_dir`], looked at without keeping a lock
//!     ([`dpkg_lock`]): one held by another program (an unattended
//!     upgrade, say) is `dpkg_busy` with the file's name as the detail,
//!     one that cannot be looked at is `status_unreadable` with the
//!     detail `<file>:<reason>` (`lock-frontend:owner`, `lock:link`, ...;
//!     [`dpkg_lock::detail`]), a missing one is free. apt-mark fails at once on a held
//!     lock ([`apt_mark`]), and the copy of the approval would already be
//!     left; this check stops first, so the plan can simply run again.
//!     Like every end after the lock, `dpkg_busy` is written as the
//!     result; no copy is left and the record is not touched.
//!
//! # The calls
//!
//! Then the result is written `hold_started`, the copy of the approval is
//! left ([`used`]), and the steps run in order ([`apt_mark`]; the table
//! below):
//!
//! | step | on hold | in the record | done | outcome |
//! |---|---|---|---|---|
//! | hold | no | any | `apt-mark hold`, check, add | `held` |
//! | hold | yes | no | nothing | `already_held_not_ours` |
//! | hold | yes | yes | nothing | `already_held_by_pezate` |
//! | unhold | yes | yes | `apt-mark unhold`, check, remove | `released` |
//! | unhold | yes | no | stop before any call | `hold_not_ours` |
//! | unhold | no | yes | remove | `already_released` |
//! | unhold | no | no | nothing | `already_released` |
//!
//! After each call the status is read again, and the set of names on hold
//! must differ from the one before by exactly that name, else
//! `hold_unverified` (never retried or undone: a person looks). A failed
//! call is `apt_mark_failed` when nothing was changed before it, else
//! `apt_mark_failed_partial`; a call over its time is `apt_mark_timeout`.
//! At the end the record lists the plan as done (`done`).

pub mod apt_mark;
pub mod codes;
pub mod dpkg_lock;
pub mod ledger;
pub mod result;
// The approvers' key reader, shared with the diff-backup helper.
pub use pezate_plan_input::signers;
pub mod status;
pub mod store;
pub mod used;

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use rustix::fs::{self as rfs, FileType};

use pezate_approval::record;
use pezate_config::SnapshotBackend;
use pezate_plan_model::{self as plan, PackageAction, Procedure, Step};
use pezate_rollback_host::bootfiles::ReadError;
use pezate_rollback_host::snapper::{self, Cleanup, RawSnapshot, SnapperSettings, SnapshotError};

use crate::apt_mark::{Limits, Runner, CHILD_ENV};
use crate::codes::{
    Group, ALREADY_DONE, APPROVAL_SPENT_AFTER_FAILURE, DONE, DPKG_BUSY, HOLD_STARTED, LEDGER_FULL,
    OUTCOME_UNKNOWN,
};
use crate::dpkg_lock::{DpkgLocks, Probe};
use crate::ledger::Held;
use crate::result::{ResultDir, ResultRecord, StepOutcome, FAILED, PENDING, RESULT_VERSION};
use crate::store::{HoldStore, StorePlace};
use crate::used::{UsedPlace, UsedStore};

/// Most hold steps in one plan (each call may take up to a minute).
pub const MAX_HOLD_STEPS: usize = 8;
/// The executor's user and group.
pub const EXEC_USER: &str = "pezate-exec";
/// The executor's directory of files for the helper.
pub const INPUT_DIR: &str = "/var/lib/pezate-exec/hold-input";
/// The result directory.
pub const RESULT_DIR: &str = "/var/lib/pezate-exec/hold";
/// The helper's own store.
pub const STORE_DIR: &str = "/var/lib/pezate-hold";
/// The dpkg database's directory.
pub const DPKG_DIR: &str = "/var/lib/dpkg";
/// The dpkg status file.
pub const DPKG_STATUS: &str = "/var/lib/dpkg/status";
/// The host id root's package writes.
pub use pezate_plan_input::HOST_ID_FILE;
/// Largest host id file: 32 hex digits and a newline.
const MAX_HOST_ID: usize = 33;
/// What a person is told when something may have changed.
pub const CHECK_ACTION: &str = "compare apt-mark showhold with /var/lib/pezate-hold/held.json";
/// What a person is told on `dpkg_busy`.
pub const DPKG_BUSY_ACTION: &str =
    "apt or dpkg is running; run this plan again when it has finished";

/// The fixed sentence the journal line carries for `code`, if any.
pub fn action(code: &str) -> Option<&'static str> {
    if code == DPKG_BUSY {
        Some(DPKG_BUSY_ACTION)
    } else if codes::group(code) == Group::MayHaveChanged {
        Some(CHECK_ACTION)
    } else {
        None
    }
}

/// A failure: a stable code and, for the journal and the result, the code
/// of the layer below.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fail {
    /// Stable code, one of [`codes::CODES`].
    pub code: &'static str,
    /// The underlying code, if any.
    pub detail: Option<&'static str>,
}

impl Fail {
    /// A failure without detail.
    pub fn new(code: &'static str) -> Fail {
        Fail { code, detail: None }
    }

    /// A failure with the underlying code.
    pub fn with(code: &'static str, detail: &'static str) -> Fail {
        Fail {
            code,
            detail: Some(detail),
        }
    }
}

/// Where everything is. Production values are [`Options::production`];
/// tests point every path at a temporary directory and every owner at
/// their own user.
#[derive(Debug, Clone)]
pub struct Options {
    /// `/etc/passwd`.
    pub passwd: PathBuf,
    /// `/etc/group`.
    pub group: PathBuf,
    /// `/etc/pezate`.
    pub config_dir: String,
    /// `pezate.toml`.
    pub config_name: String,
    /// Owner of the configuration and of the keys (root).
    pub config_owner: u32,
    /// Group of `pezate.toml` (root).
    pub config_group: u32,
    /// [`INPUT_DIR`].
    pub input_dir: PathBuf,
    /// [`RESULT_DIR`].
    pub result_dir: PathBuf,
    /// Owner of the result directory and files (root).
    pub result_owner: u32,
    /// [`STORE_DIR`].
    pub store_dir: PathBuf,
    /// Owner of the store, the copies and the tombstone directories
    /// (root).
    pub store_owner: u32,
    /// Group of the store and of the copies (root).
    pub store_group: u32,
    /// [`DPKG_DIR`].
    pub dpkg_dir: PathBuf,
    /// [`DPKG_STATUS`].
    pub dpkg_status: PathBuf,
    /// Owner of the status file (root).
    pub dpkg_owner: u32,
    /// Largest status file read.
    pub max_status: usize,
    /// `/`, whose `st_dev` the store's must equal.
    pub root: PathBuf,
    /// The runner's directory, `/var/lib/pezate-runner`: the tombstones
    /// and the copies of the approvals used.
    pub runner_dir: PathBuf,
    /// `/proc/self/mountinfo`.
    pub mountinfo: PathBuf,
    /// `/`, whose `st_dev` the tombstones' and the copies' directories
    /// must not have (the same `/` as [`Options::root`] in production).
    pub persist_root: PathBuf,
    /// [`HOST_ID_FILE`].
    pub host_id_file: PathBuf,
    /// Its owner (root).
    pub host_id_owner: u32,
    /// [`apt_mark::APT_MARK`].
    pub apt_mark: String,
    /// Its owner (root).
    pub apt_mark_owner: u32,
    /// Bounds on each call.
    pub limits: Limits,
}

impl Options {
    /// The fixed production paths.
    pub fn production() -> Options {
        Options {
            passwd: PathBuf::from("/etc/passwd"),
            group: PathBuf::from("/etc/group"),
            config_dir: pezate_rollback_host::config_file::CONFIG_DIR.to_string(),
            config_name: "pezate.toml".to_string(),
            config_owner: 0,
            config_group: 0,
            input_dir: PathBuf::from(INPUT_DIR),
            result_dir: PathBuf::from(RESULT_DIR),
            result_owner: 0,
            store_dir: PathBuf::from(STORE_DIR),
            store_owner: 0,
            store_group: 0,
            dpkg_dir: PathBuf::from(DPKG_DIR),
            dpkg_status: PathBuf::from(DPKG_STATUS),
            dpkg_owner: 0,
            max_status: status::MAX_STATUS,
            root: PathBuf::from("/"),
            runner_dir: PathBuf::from(pezate_rollback::tombstone::RUNNER_DIR),
            mountinfo: PathBuf::from(pezate_rollback_host::mountinfo::MOUNTINFO),
            persist_root: PathBuf::from("/"),
            host_id_file: PathBuf::from(HOST_ID_FILE),
            host_id_owner: 0,
            apt_mark: apt_mark::APT_MARK.to_string(),
            apt_mark_owner: 0,
            limits: apt_mark::LIMITS,
        }
    }
}

/// The executor's files for the plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Input {
    /// The procedure, canonical JSON.
    Procedure,
    /// The stage-1 approval record.
    Stage1,
    /// Its signature (armored sshsig).
    Stage1Sig,
}

impl Input {
    /// The file name in the plan's directory (the names the runner's
    /// input uses).
    pub fn name(self) -> &'static str {
        match self {
            Input::Procedure => "procedure.json",
            Input::Stage1 => "stage1.json",
            Input::Stage1Sig => "stage1.sig",
        }
    }

    /// The largest file accepted, checked before it is read.
    pub fn max(self) -> usize {
        match self {
            Input::Procedure => pezate_plan_model::MAX_BYTES,
            Input::Stage1 => record::MAX_RECORD,
            Input::Stage1Sig => pezate_approval::MAX_SIGNATURE,
        }
    }
}

/// The snapper read the helper needs.
pub trait Snapshots {
    /// All snapshots (`ListSnapshots`).
    fn list(&mut self) -> Result<Vec<RawSnapshot>, SnapshotError>;
}

impl Snapshots for snapper::Snapper {
    fn list(&mut self) -> Result<Vec<RawSnapshot>, SnapshotError> {
        self.list_raw()
    }
}

/// Connect to snapper with these settings.
pub type Connect<'a> = dyn FnMut(SnapperSettings) -> Result<Box<dyn Snapshots>, SnapshotError> + 'a;

/// The real connection: snapper over the system bus.
pub fn connect_snapper(s: SnapperSettings) -> Result<Box<dyn Snapshots>, SnapshotError> {
    Ok(Box::new(snapper::Snapper::connect(s)?))
}

// The checked absolute read, shared with the diff-backup helper.
pub use pezate_plan_input::read_abs;

/// How a run ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// Stable code, one of [`codes::CODES`].
    pub code: &'static str,
    /// The underlying code, if any.
    pub detail: Option<&'static str>,
    /// Whether the result file was written.
    pub wrote_result: bool,
}

impl Outcome {
    /// The process exit status.
    pub fn exit_code(&self) -> u8 {
        codes::exit_code(self.code)
    }

    /// The journal line: codes only (the plan id is in the unit's name).
    pub fn journal_line(&self) -> String {
        let prio = if codes::is_success(self.code) { 6 } else { 3 };
        let mut s = format!("<{prio}>pezate-hold code={}", self.code);
        if let Some(d) = self.detail {
            s.push_str(&format!(" detail={d}"));
        }
        if let Some(a) = action(self.code) {
            s.push_str(&format!(" action=\"{a}\""));
        }
        s
    }
}

/// The plan id from the arguments (`argv[0]` first): exactly one, of the
/// plan id's form, with no backslash.
pub fn parse_args(args: &[OsString]) -> Result<String, Fail> {
    let [_, id] = args else {
        return Err(Fail::with("bad_plan_id", "args"));
    };
    let id = id.to_str().ok_or(Fail::new("bad_plan_id"))?;
    if id.contains('\\') {
        return Err(Fail::with("bad_plan_id", "escaped"));
    }
    if !pezate_plan_model::is_plan_id(id) {
        return Err(Fail::new("bad_plan_id"));
    }
    Ok(id.to_string())
}

/// The executor's account.
#[derive(Debug, Clone, Copy)]
struct Accounts {
    exec_uid: u32,
    exec_gid: u32,
}

fn accounts(o: &Options) -> Result<Accounts, Fail> {
    let read = |p: &Path| {
        pezate_rollback_host::accounts::read_accounts(p)
            .map_err(|_| Fail::with("accounts_invalid", "unreadable"))
    };
    let passwd = read(&o.passwd)?;
    let groups = read(&o.group)?;
    let missing = || Fail::with("accounts_invalid", "missing");
    let (exec_uid, _) = pezate_rollback_core::accounts::user(&passwd, EXEC_USER).ok_or(missing())?;
    let exec_gid = pezate_rollback_core::accounts::group(&groups, EXEC_USER).ok_or(missing())?;
    if exec_uid == 0 {
        return Err(missing());
    }
    Ok(Accounts { exec_uid, exec_gid })
}

/// One hold step of the procedure.
#[derive(Debug, Clone, PartialEq, Eq)]
struct HoldStep {
    index: usize,
    hold: bool,
    name: String,
}

impl HoldStep {
    fn action(&self) -> &'static str {
        if self.hold {
            "hold"
        } else {
            "unhold"
        }
    }
}

/// Check 9: the hold steps, from the checked procedure.
fn hold_steps(proc: &Procedure) -> Result<Vec<HoldStep>, Fail> {
    let mut all = Vec::new();
    let mut upgraded = BTreeSet::new();
    for (index, s) in proc.steps.iter().enumerate() {
        if let Step::Package(p) = s {
            match p.action {
                PackageAction::Hold | PackageAction::Unhold => all.push(HoldStep {
                    index,
                    hold: p.action == PackageAction::Hold,
                    name: p.name.clone(),
                }),
                PackageAction::Upgrade => {
                    upgraded.insert(p.name.clone());
                }
            }
        }
    }
    if all.is_empty() {
        return Err(Fail::new("no_hold_steps"));
    }
    if all.len() > MAX_HOLD_STEPS {
        return Err(Fail::new("too_many_hold_steps"));
    }
    // Right after the snapshot step (step 0), one after the other.
    if all.iter().enumerate().any(|(i, s)| s.index != i + 1) {
        return Err(Fail::new("hold_steps_not_leading"));
    }
    let mut names = BTreeSet::new();
    for s in &all {
        if !names.insert(s.name.as_str()) {
            return Err(Fail::with("hold_step_conflict", "repeated"));
        }
        if s.hold && upgraded.contains(&s.name) {
            return Err(Fail::with("hold_step_conflict", "held_and_upgraded"));
        }
    }
    Ok(all)
}

/// Whether an earlier result `code` says the copy of the approval was
/// left by a run that then stopped before any change: `apt_mark_failed`
/// (the only code of [`Group::BeforeChange`] that can end a run after the
/// copy is left), or this same refusal from a later run. Any other code
/// (none, another before-change code that may have overwritten the
/// result of a run that stopped part way) stays `approval_used`.
fn spent_by_failure(code: &str) -> bool {
    code == "apt_mark_failed" || code == APPROVAL_SPENT_AFTER_FAILURE
}

/// What a step does, decided before any call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Plan {
    /// Call apt-mark.
    Call,
    /// Nothing to do: the outcome.
    Nothing(&'static str),
    /// Only remove the name from the record (a person released it).
    Forget,
}

/// Run every check and every step for the plan in `args` (`argv`: the
/// program and `%i`). `now` is seconds since 1970.
pub fn run(
    args: &[OsString],
    o: &Options,
    connect: &mut Connect<'_>,
    runner: &mut dyn Runner,
    locks: &mut dyn DpkgLocks,
    now: u64,
) -> Outcome {
    let end = |f: Fail| Outcome {
        code: f.code,
        detail: f.detail,
        wrote_result: false,
    };
    let plan_id = match parse_args(args) {
        Ok(p) => p,
        Err(f) => return end(f),
    };
    let acc = match accounts(o) {
        Ok(a) => a,
        Err(f) => return end(f),
    };
    let dir = match ResultDir::open(&o.result_dir, o.result_owner, acc.exec_gid) {
        Ok(d) => d,
        Err(f) => return end(f),
    };
    let mut rec = ResultRecord {
        v: RESULT_VERSION,
        plan_id: plan_id.clone(),
        code: String::new(),
        detail: None,
        started_at: pezate_plan_model::time::utc(now),
        approval_id: None,
        steps: Vec::new(),
        status_sha256_before: None,
        status_sha256_after: None,
    };
    let mut run = Run {
        plan_id: &plan_id,
        o,
        acc,
        dir: &dir,
        rec: &mut rec,
        now,
        locked: false,
    };
    let f = match run.go(connect, runner, locks) {
        Ok(code) => Fail::new(code),
        Err(f) => f,
    };
    // Before the lock, the result file may be another run's: never
    // written or replaced.
    if !run.locked {
        return end(f);
    }
    rec.code = f.code.to_string();
    rec.detail = f.detail.map(str::to_string);
    match dir.write(&rec) {
        Ok(()) => Outcome {
            code: f.code,
            detail: f.detail,
            wrote_result: true,
        },
        Err(w) => end(w),
    }
}

/// The state of a run as it goes.
struct Run<'a> {
    plan_id: &'a str,
    o: &'a Options,
    acc: Accounts,
    dir: &'a ResultDir,
    rec: &'a mut ResultRecord,
    now: u64,
    /// Whether this run holds the store's lock: only then is the result
    /// file written.
    locked: bool,
}

/// What check 8 gives.
struct Approved {
    proc: Procedure,
    first: record::Stage1,
    plan_hash: String,
    not_after: i64,
    snapshot_backend: SnapshotBackend,
    snapper_config: String,
}

impl Run<'_> {
    fn input(&self, what: Input) -> Result<Vec<u8>, Fail> {
        let path = self.o.input_dir.join(self.plan_id).join(what.name());
        match read_abs(&path, self.acc.exec_uid, what.max()) {
            Ok(Some(b)) => Ok(b),
            Ok(None) => Err(Fail::with("input_unreadable", "missing")),
            Err(ReadError::TooLarge) => Err(Fail::with("input_unreadable", "too_large")),
            Err(_) => Err(Fail::with("input_unreadable", "unreadable")),
        }
    }

    fn utc_now(&self) -> String {
        pezate_plan_model::time::utc(self.now)
    }

    /// Checks 4 to 15, then the calls. `Ok` is a success code.
    fn go(
        &mut self,
        connect: &mut Connect<'_>,
        runner: &mut dyn Runner,
        locks: &mut dyn DpkgLocks,
    ) -> Result<&'static str, Fail> {
        // 4. The store, on the subvolume of the dpkg database.
        let mut store = HoldStore::open(StorePlace {
            dir: &self.o.store_dir,
            owner: self.o.store_owner,
            group: self.o.store_group,
            dpkg_dir: &self.o.dpkg_dir,
            root: &self.o.root,
        })?;
        // 5. The lock, then an earlier result.
        store.lock()?;
        self.locked = true;
        let earlier = self.dir.read(self.plan_id)?;
        if let Some(e) = &earlier {
            if codes::group(&e.code) == Group::MayHaveChanged {
                self.rec.approval_id = e.approval_id.clone();
                self.rec.steps = e.steps.clone();
                self.rec.status_sha256_before = e.status_sha256_before.clone();
                self.rec.status_sha256_after = e.status_sha256_after.clone();
                let was = codes::known(&e.code).unwrap_or(OUTCOME_UNKNOWN);
                return Err(Fail::with(OUTCOME_UNKNOWN, was));
            }
        }
        let a = self.approved()?;
        // 9. The hold steps.
        let steps = hold_steps(&a.proc)?;
        self.rec.steps = steps
            .iter()
            .map(|s| StepOutcome {
                index: u32::try_from(s.index).unwrap_or(u32::MAX),
                name: s.name.clone(),
                action: s.action().to_string(),
                outcome: PENDING.to_string(),
            })
            .collect();
        // 10. The tombstone.
        let place = pezate_rollback::tombstone::Place {
            runner_dir: self.o.runner_dir.clone(),
            mountinfo: self.o.mountinfo.clone(),
            root: self.o.persist_root.clone(),
            owner: self.o.store_owner,
            // Not used by the reader.
            group: self.acc.exec_gid,
        };
        match pezate_rollback::tombstone::present(&place, self.plan_id) {
            Ok(false) => {}
            Ok(true) => return Err(Fail::new("approval_rolled_back")),
            Err(d) => return Err(Fail::with("tombstone_unreadable", d)),
        }
        // 11. The copy of the approval used.
        let used = UsedStore::open(&UsedPlace {
            runner_dir: self.o.runner_dir.clone(),
            mountinfo: self.o.mountinfo.clone(),
            root: self.o.persist_root.clone(),
            owner: self.o.store_owner,
            group: self.o.store_group,
        })?;
        if used.present(self.plan_id)? {
            if store.read_ledger()?.is_done(self.plan_id) {
                return Ok(self.already_done(earlier.as_ref()));
            }
            if earlier.as_ref().is_some_and(|e| spent_by_failure(&e.code)) {
                return Err(Fail::new(APPROVAL_SPENT_AFTER_FAILURE));
            }
            return Err(Fail::new("approval_used"));
        }
        // 12. The snapshot.
        self.snapshot(&a, connect)?;
        // 13. The record.
        let mut ledger = store.read_ledger()?;
        if ledger.is_done(self.plan_id) {
            return Ok(self.already_done(earlier.as_ref()));
        }
        // 14. The status, then what each step does.
        let before = status::read(&self.o.dpkg_status, self.o.dpkg_owner, self.o.max_status)
            .map_err(|d| Fail::with("status_unreadable", d))?;
        self.rec.status_sha256_before = Some(before.sha256.clone());
        self.rec.status_sha256_after = Some(before.sha256.clone());
        for (i, s) in steps.iter().enumerate() {
            let unknown = if s.hold && !before.knows(&s.name) {
                Some("not_in_status")
            } else if before.multiarch(&s.name) {
                Some("multiarch")
            } else {
                None
            };
            if let Some(d) = unknown {
                self.set(i, "package_unknown");
                return Err(Fail::with("package_unknown", d));
            }
        }
        let mut plans = Vec::with_capacity(steps.len());
        for s in &steps {
            let on_hold = before.held.contains(&s.name);
            let ours = ledger.held(&s.name).is_some();
            plans.push(match (s.hold, on_hold, ours) {
                (true, false, _) => Plan::Call,
                (true, true, false) => Plan::Nothing("already_held_not_ours"),
                (true, true, true) => Plan::Nothing("already_held_by_pezate"),
                (false, true, true) => Plan::Call,
                (false, true, false) => Plan::Nothing("hold_not_ours"),
                (false, false, true) => Plan::Forget,
                (false, false, false) => Plan::Nothing("already_released"),
            });
        }
        if let Some(i) = plans
            .iter()
            .position(|p| *p == Plan::Nothing("hold_not_ours"))
        {
            self.set(i, "hold_not_ours");
            return Err(Fail::new("hold_not_ours"));
        }
        // The record after this plan must still fit, so that it can be
        // written after a call has changed the holds.
        let mut after = ledger.clone();
        for (s, p) in steps.iter().zip(&plans) {
            match (*p, s.hold) {
                (Plan::Call, true) => after.add(Held {
                    name: s.name.clone(),
                    plan_id: self.plan_id.to_string(),
                    approval_id: a.first.approval_id.clone(),
                    at: self.utc_now(),
                }),
                (Plan::Call, false) | (Plan::Forget, _) => after.remove(&s.name),
                (Plan::Nothing(_), _) => {}
            }
        }
        after.finish(self.plan_id, &self.utc_now());
        if after.held.len() > crate::ledger::MAX_HELD {
            return Err(Fail::with(LEDGER_FULL, "held"));
        }
        if after.to_bytes().is_none() {
            return Err(Fail::with(LEDGER_FULL, "size"));
        }
        // 15. apt-mark's place, then dpkg's locks: last, so that the
        // window before apt-mark takes them is short.
        if plans.contains(&Plan::Call) {
            self.check_program()?;
            self.check_dpkg_locks(locks)?;
        }

        // The calls: first the record of the start, then the copy.
        self.rec.code = HOLD_STARTED.to_string();
        self.rec.detail = None;
        self.dir.write(self.rec)?;
        used.record(
            self.plan_id,
            &a.first.approval_id,
            &a.plan_hash,
            &self.utc_now(),
        )?;
        let mut held = before.held.clone();
        let mut changed = false;
        for (i, (s, p)) in steps.iter().zip(&plans).enumerate() {
            match *p {
                Plan::Nothing(outcome) => self.set(i, outcome),
                Plan::Forget => {
                    ledger.remove(&s.name);
                    store.write_ledger(&ledger)?;
                    self.set(i, "already_released");
                }
                Plan::Call => {
                    held = self.call(runner, s, i, &held, changed)?;
                    changed = true;
                    if s.hold {
                        ledger.add(Held {
                            name: s.name.clone(),
                            plan_id: self.plan_id.to_string(),
                            approval_id: a.first.approval_id.clone(),
                            at: self.utc_now(),
                        });
                        self.set(i, "held");
                    } else {
                        ledger.remove(&s.name);
                        self.set(i, "released");
                    }
                    store.write_ledger(&ledger)?;
                }
            }
        }
        ledger.finish(self.plan_id, &self.utc_now());
        store.write_ledger(&ledger)?;
        Ok(DONE)
    }

    fn set(&mut self, i: usize, outcome: &str) {
        if let Some(s) = self.rec.steps.get_mut(i) {
            s.outcome = outcome.to_string();
        }
    }

    /// `already_done`, with the steps of the earlier success when there is
    /// one.
    fn already_done(&mut self, earlier: Option<&ResultRecord>) -> &'static str {
        match earlier.filter(|e| codes::is_success(&e.code)) {
            Some(e) => {
                self.rec.steps = e.steps.clone();
                self.rec.approval_id = e.approval_id.clone();
                self.rec.status_sha256_before = e.status_sha256_before.clone();
                self.rec.status_sha256_after = e.status_sha256_after.clone();
            }
            None => self.rec.steps.clear(),
        }
        ALREADY_DONE
    }

    /// Checks 6 to 8.
    fn approved(&mut self) -> Result<Approved, Fail> {
        // 6. The configuration and the host id.
        let o = self.o;
        let cfg = match pezate_rollback_host::config_file::load(
            &o.config_dir,
            &o.config_name,
            o.config_owner,
            o.config_group,
        ) {
            Ok(c) => c,
            Err(e) if e.code == "not_found" => {
                pezate_config::parse(b"").map_err(|e| Fail::with("config_invalid", e.code))?
            }
            Err(e) => return Err(Fail::with("config_invalid", e.code)),
        };
        let host_id = match read_abs(&o.host_id_file, o.host_id_owner, MAX_HOST_ID) {
            Ok(Some(b)) => pezate_plan_model::host_id::parse(&b)
                .ok_or(Fail::with("host_id_missing", "invalid"))?,
            Ok(None) => return Err(Fail::with("host_id_missing", "missing")),
            Err(_) => return Err(Fail::with("host_id_missing", "unreadable")),
        };
        // 7. The input files.
        let p_raw = self.input(Input::Procedure)?;
        let s1_raw = self.input(Input::Stage1)?;
        let s1_sig = self.input(Input::Stage1Sig)?;
        // 8. The signature, the record, the procedure.
        let keys = signers::read(&o.config_dir, &cfg.approval.signers, o.config_owner)
            .map_err(|d| Fail::with("signers_unreadable", d))?;
        pezate_approval::verify(&keys, &s1_raw, &s1_sig)
            .map_err(|e| Fail::with("signature_invalid", e.code()))?;
        let first =
            record::parse_stage1(&s1_raw).map_err(|e| Fail::with("record_invalid", e.code))?;
        if first.plan_id != self.plan_id {
            return Err(Fail::new("wrong_plan"));
        }
        self.rec.approval_id = Some(first.approval_id.clone());
        let proc = plan::parse(&p_raw).map_err(|e| match e.code {
            "not_canonical" => Fail::new("plan_not_canonical"),
            c => Fail::with("plan_invalid", c),
        })?;
        plan::validate(
            &proc,
            &plan::Context {
                format: pezate_pkgver::Format::Deb,
            },
        )
        .map_err(|e| Fail::with("plan_invalid", e.code))?;
        let plan_hash = plan::hash(&proc).map_err(|_| Fail::new("plan_invalid"))?;
        if first.plan_hash != plan_hash
            || proc.plan_id != self.plan_id
            || first.not_after != proc.expires_at
            || first.inventory_hash != proc.inventory_hash
        {
            return Err(Fail::new("plan_hash_mismatch"));
        }
        if first.host_id != host_id || proc.host_id != host_id {
            return Err(Fail::new("wrong_host"));
        }
        let not_after = pezate_rollback::state::parse_utc(&first.not_after)
            .ok_or(Fail::with("record_invalid", "not_after"))?;
        let now = i64::try_from(self.now).map_err(|_| Fail::new("clock_invalid"))?;
        if now >= not_after {
            return Err(Fail::new("approval_expired"));
        }
        let snapshot_backend = match (cfg.snapshot.backend, first.restore_backend) {
            (SnapshotBackend::Snapper, record::RestoreBackend::Snapper) => SnapshotBackend::Snapper,
            _ => SnapshotBackend::None,
        };
        Ok(Approved {
            proc,
            first,
            plan_hash,
            not_after,
            snapshot_backend,
            snapper_config: cfg.snapshot.config,
        })
    }

    /// Check 12: the newest snapshot the executor's uid made (by number and
    /// by date) is a single snapshot labelled for this plan, made no
    /// earlier than the approval's `not_after` less the longest validity
    /// of a procedure.
    fn snapshot(&self, a: &Approved, connect: &mut Connect<'_>) -> Result<(), Fail> {
        let missing = |d| Fail::with("snapshot_missing", d);
        let not_ours = |d| Fail::with("snapshot_not_ours", d);
        if a.snapshot_backend == SnapshotBackend::None {
            return Err(missing("backend_none"));
        }
        snapper::check_config_name(&a.snapper_config)
            .map_err(|e| Fail::with("config_invalid", e.code))?;
        let exec_uid = self.acc.exec_uid;
        let mut s = connect(SnapperSettings {
            config: a.snapper_config.clone(),
            mount: PathBuf::from("/"),
            // Not used: the helper takes no snapshot.
            min_free_bytes: 1,
            cleanup: Cleanup::None,
            expected_uid: exec_uid,
        })
        .map_err(|_| missing("snapper_unavailable"))?;
        let raw = s.list().map_err(|_| missing("snapshots_unreadable"))?;
        let list = snapper::parse_list(&raw).map_err(|_| not_ours("list_invalid"))?;
        let mine: Vec<&snapper::SnapshotInfo> = list
            .iter()
            .filter(|s| s.uid == exec_uid && s.number != 0)
            .collect();
        let newest = mine
            .iter()
            .max_by_key(|s| s.number)
            .ok_or(missing("none"))?;
        if mine.iter().any(|s| s.date > newest.date) {
            return Err(not_ours("not_latest"));
        }
        let one = raw
            .iter()
            .find(|s| s.0 == newest.number)
            .ok_or(not_ours("list_invalid"))?;
        let n = snapper::SnapshotNumber::new(newest.number).map_err(|_| not_ours("number"))?;
        snapper::check_ours(one, self.plan_id, n, exec_uid).map_err(|e| not_ours(e.code))?;
        if newest.date < a.not_after - plan::MAX_VALIDITY_SECS {
            return Err(not_ours("too_old"));
        }
        Ok(())
    }

    /// `apt-mark` is root's regular file, not writable by group or others.
    fn check_program(&self) -> Result<(), Fail> {
        let unfit = || Fail::with("apt_mark_failed", "program_unfit");
        let st = rfs::lstat(self.o.apt_mark.as_str()).map_err(|_| unfit())?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
            || st.st_uid != self.o.apt_mark_owner
            || st.st_mode & 0o022 != 0
        {
            return Err(unfit());
        }
        Ok(())
    }

    /// Check 15: neither of dpkg's locks is held by another program
    /// (see [`dpkg_lock`]).
    fn check_dpkg_locks(&self, locks: &mut dyn DpkgLocks) -> Result<(), Fail> {
        for &name in dpkg_lock::LOCKS {
            match locks.probe(&self.o.dpkg_dir.join(name), self.o.dpkg_owner) {
                Probe::Free | Probe::Missing => {}
                Probe::Held => return Err(Fail::with(DPKG_BUSY, name)),
                Probe::Unreadable(why) => {
                    return Err(Fail::with(
                        "status_unreadable",
                        dpkg_lock::detail(name, why),
                    ))
                }
            }
        }
        Ok(())
    }

    /// The status after a call, for the comparison; the hash goes to the
    /// result.
    fn reread(&mut self) -> Option<BTreeSet<String>> {
        let v = status::read(&self.o.dpkg_status, self.o.dpkg_owner, self.o.max_status).ok()?;
        self.rec.status_sha256_after = Some(v.sha256);
        Some(v.held)
    }

    /// One call for step `s` (number `i` of the hold steps); `held` is the
    /// set of names on hold before it, `changed` whether an earlier call
    /// changed it. Returns the set after.
    fn call(
        &mut self,
        runner: &mut dyn Runner,
        s: &HoldStep,
        i: usize,
        held: &BTreeSet<String>,
        changed: bool,
    ) -> Result<BTreeSet<String>, Fail> {
        // `--` ends the options, so the name is never read as one
        // (see [`apt_mark`]).
        let args = [s.action().to_string(), "--".to_string(), s.name.clone()];
        let ran = runner.run(&self.o.apt_mark, &args, CHILD_ENV, self.o.limits);
        let mut want = held.clone();
        if s.hold {
            want.insert(s.name.clone());
        } else {
            want.remove(&s.name);
        }
        let failed = |d| {
            if changed {
                Fail::with("apt_mark_failed_partial", d)
            } else {
                Fail::with("apt_mark_failed", d)
            }
        };
        let out = match ran {
            Ok(out) => out,
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                self.set(i, FAILED);
                let _ = self.reread();
                return Err(Fail::new("apt_mark_timeout"));
            }
            Err(_) => {
                self.set(i, FAILED);
                return Err(failed("not_started"));
            }
        };
        let after = self.reread();
        if out.status != Some(0) {
            self.set(i, FAILED);
            return match after {
                None => Err(Fail::with("hold_unverified", "status_unreadable")),
                Some(a) if &a != held => Err(Fail::with("hold_unverified", "changed_on_failure")),
                Some(_) => Err(failed("exit_status")),
            };
        }
        match after {
            None => {
                self.set(i, FAILED);
                Err(Fail::with("hold_unverified", "status_unreadable"))
            }
            Some(a) if a == want => Ok(a),
            Some(a) => {
                self.set(i, FAILED);
                let d = if &a == held { "unchanged" } else { "diff" };
                Err(Fail::with("hold_unverified", d))
            }
        }
    }
}

#[cfg(test)]
mod tests;

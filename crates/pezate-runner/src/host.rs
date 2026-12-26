// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Everything the runner reads from or writes to the machine, behind one
//! trait, so that the checks can be tested with a fake. The production
//! implementation is [`crate::real::RealHost`].

use pezate_approval::Signer;
use pezate_config::Config;
use pezate_exec_host::snapper::RawSnapshot;

/// The files the executor leaves for the runner, in its directory for the
/// plan. None of them is trusted: each is checked against a signature or a
/// hash before it is used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Input {
    /// The procedure, canonical JSON.
    Procedure,
    /// The stage-1 approval record.
    Stage1,
    /// Its signature (armored sshsig).
    Stage1Sig,
    /// The stage-2 approval record.
    Stage2,
    /// Its signature.
    Stage2Sig,
    /// The trial record (`pezate-trial/1`).
    Trial,
    /// The scripts, in the executor's stored form.
    Scripts,
}

impl Input {
    /// The file name in the plan's directory.
    pub fn name(self) -> &'static str {
        match self {
            Input::Procedure => "procedure.json",
            Input::Stage1 => "stage1.json",
            Input::Stage1Sig => "stage1.sig",
            Input::Stage2 => "stage2.json",
            Input::Stage2Sig => "stage2.sig",
            Input::Trial => "trial.json",
            Input::Scripts => "scripts.json",
        }
    }

    /// The largest file accepted, in bytes, checked before it is read.
    pub fn max(self) -> usize {
        match self {
            Input::Procedure => pezate_plan_model::MAX_BYTES,
            Input::Stage1 | Input::Stage2 => pezate_approval::record::MAX_RECORD,
            Input::Stage1Sig | Input::Stage2Sig => pezate_approval::MAX_SIGNATURE,
            Input::Trial => pezate_plan_model::trial::MAX_TRIAL_BYTES,
            Input::Scripts => pezate_ipc::MAX_STORED_SCRIPTS,
        }
    }
}

/// A failure of the machine that the checks only refuse on: no detail
/// is ever acted on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Failed;

/// Why a file could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadFail {
    /// Over its limit.
    TooLarge,
    /// A link, not a regular file, another owner, writable by others, or
    /// any other failure.
    Unreadable,
}

/// What is at a path, looked at without following a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A regular file.
    File,
    /// A directory.
    Dir,
    /// A symbolic link.
    Symlink,
    /// Nothing.
    Absent,
    /// A FIFO, a socket or a device.
    Other,
}

/// The state of one path, from `lstat` and, for a regular file, its
/// content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Facts {
    /// What it is.
    pub kind: Kind,
    /// Permission bits (`st_mode & 0o7777`).
    pub mode: u32,
    /// Owner.
    pub uid: u32,
    /// Group.
    pub gid: u32,
    /// Link count.
    pub nlink: u64,
    /// `st_dev`.
    pub dev: u64,
    /// For a regular file, the sha256 of its content (`sha256:<hex>`).
    pub sha256: Option<String>,
    /// For a link, its target.
    pub target: Option<String>,
    /// It has a POSIX ACL (`system.posix_acl_access` or
    /// `system.posix_acl_default`).
    pub acl: bool,
    /// It has any other extended attribute.
    pub xattr: bool,
}

impl Facts {
    /// Nothing at the path.
    pub fn absent() -> Facts {
        Facts {
            kind: Kind::Absent,
            mode: 0,
            uid: 0,
            gid: 0,
            nlink: 0,
            dev: 0,
            sha256: None,
            target: None,
            acl: false,
            xattr: false,
        }
    }
}

/// How taking the runner's lock went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lock {
    /// Taken; held until the process ends.
    Held,
    /// Another runner holds it.
    Busy,
    /// The lock file cannot be opened with its checks (no link, a
    /// regular file of root's), or locking it failed for another reason
    /// than another holder.
    Failed,
}

/// The executor's account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Accounts {
    /// uid of `pezate-exec`.
    pub exec_uid: u32,
    /// gid of the group `pezate-exec`.
    pub exec_gid: u32,
}

/// A file of the runner's own store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreFile<'a> {
    /// `/var/lib/pezate-runner/<plan_id>/<step>.result`.
    Result {
        /// The plan.
        plan_id: &'a str,
        /// The step.
        step: usize,
    },
    /// `/var/lib/pezate-runner/approvals/<approval_id>`: outside what a
    /// rollback switches back.
    Outer {
        /// The approval.
        approval_id: &'a str,
    },
    /// `/var/lib/pezate-runner-root/<approval_id>`: on the subvolume of
    /// `/`, so a rollback takes it back.
    Inner {
        /// The approval.
        approval_id: &'a str,
    },
}

/// A unit as systemd loaded it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitFacts {
    /// `Id`.
    pub id: String,
    /// `Names`.
    pub names: Vec<String>,
    /// `RequiredBy`, `BoundBy`, `ConsistsOf` and `ConflictedBy`.
    pub dependents: Vec<String>,
}

/// The machine, as the runner sees it.
pub trait Host {
    /// The uid this process runs as.
    fn uid(&self) -> Option<u32>;
    /// The pid of this process, in its own PID namespace.
    fn pid(&self) -> u32;
    /// Every process id listed in `/proc`.
    fn proc_pids(&self) -> Option<Vec<u32>>;
    /// The placement rule (as for the executor's state directory) for
    /// `/var/lib/pezate-runner`: `Err` is its detail.
    fn store_placement(&self) -> Result<(), &'static str>;
    /// The whole `/proc/self/mountinfo`.
    fn mountinfo(&self) -> Option<Vec<u8>>;
    /// The state of `path`, without following a link at it or anywhere
    /// on the way (a link on the way is an error).
    fn facts(&self, path: &str) -> Result<Facts, Failed>;
    /// The names in the directory `path`, sorted; at most `max` of them
    /// (more is an error).
    fn dir_names(&self, path: &str, max: usize) -> Result<Vec<String>, Failed>;
    /// Take the runner's lock.
    fn lock(&mut self) -> Lock;
    /// Whether the plan has a tombstone; `Err` when the tombstone
    /// directory cannot be trusted either way.
    fn tombstone(&self, plan_id: &str) -> Result<bool, &'static str>;
    /// The configuration, read as the executor reads it.
    fn config(&self) -> Result<Config, &'static str>;
    /// The executor's account.
    fn accounts(&self) -> Result<Accounts, &'static str>;
    /// The host id the package wrote for the runner, root's file
    /// ([`pezate_exec_host::runner_host_id`]), never the executor's.
    fn host_id(&self) -> Result<String, &'static str>;
    /// The approvers' keys, in the configured directory `dir`.
    fn signers(&self, dir: &str) -> Result<Vec<Signer>, &'static str>;
    /// One input file of `plan_id` (owned by `exec_uid`); `None` when it
    /// is missing.
    fn input(&self, plan_id: &str, what: Input, exec_uid: u32)
        -> Result<Option<Vec<u8>>, ReadFail>;
    /// Seconds since 1970.
    fn now(&self) -> Option<i64>;
    /// snapper's list of snapshots of `config`, as read calls only.
    fn snapshots(&mut self, config: &str, exec_uid: u32) -> Result<Vec<RawSnapshot>, &'static str>;
    /// A unit as systemd loads it.
    fn unit(&mut self, name: &str) -> Result<UnitFacts, Failed>;
    /// Free bytes for root on the file system of `path`.
    fn free_bytes(&self, path: &str) -> Option<u64>;
    /// A file of the runner's store; `None` when it is missing.
    fn read_store(&self, f: StoreFile<'_>) -> Result<Option<Vec<u8>>, Failed>;
    /// Create a file of the store with these bytes, durably. Never
    /// replaces one: `Ok(false)` when it is already there.
    fn create_store(&mut self, f: StoreFile<'_>, bytes: &[u8]) -> Result<bool, Failed>;
    /// Replace a file of the store with these bytes, atomically and
    /// durably.
    fn replace_store(&mut self, f: StoreFile<'_>, bytes: &[u8]) -> Result<(), Failed>;
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The result file, `<result_dir>/<plan_id>.result`, and its strict parse.
//!
//! As for the rollback helper: the helper never writes the executor's
//! state or audit log. It writes one small JSON file per plan, atomically
//! (a temporary file, synced, renamed, then the directory synced), mode
//! 0640, owner root, group `pezate-exec`; the executor reads it.
//!
//! The directory (`/var/lib/pezate-exec/hold`, root:`pezate-exec` 0750)
//! is made by systemd-tmpfiles, never by the helper. It is opened without
//! following a link and must be owned by root, with group `pezate-exec`,
//! not writable by group or others; missing is `result_dir_invalid`
//! (detail `missing`). Everything inside is reached relative to its
//! descriptor.
//!
//! Only a run that holds the store's lock writes the file: a run that
//! ends before it (`bad_plan_id`, `accounts_invalid`,
//! `result_dir_invalid`, `hold_store_misplaced`, `busy`) leaves it as it
//! is, so it never hides the result of the run that holds the lock; the
//! executor takes those codes from the exit status. The record is
//! written `hold_started` just before the first `apt-mark` call, then
//! with the outcome. The format and [`ResultRecord::parse`]
//! are what the executor reads; they belong in a `pezate-hold-core` crate
//! without I/O (as `pezate-rollback-core` is for the rollback helper) once
//! the executor's side is written.

use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::path::Path;

use rustix::fs::{self as rfs, AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};

use crate::Fail;

/// Format version of the result record.
pub const RESULT_VERSION: u32 = 1;
/// Mode of a result file.
pub const FILE_MODE: u32 = 0o640;
/// Largest result file read. Eight steps with names of the longest
/// length ([`pezate_pkgver::MAX_NAME_LEN`]) fit.
pub const MAX_RESULT: usize = 4096;

/// Outcome of a step still to run (in a `hold_started` record, or after
/// the step that stopped the run).
pub const PENDING: &str = "pending";
/// The step that stopped the run.
pub const FAILED: &str = "failed";
/// Every outcome a step may have, a closed list.
pub const OUTCOMES: &[&str] = &[
    PENDING,
    FAILED,
    "held",
    "already_held_not_ours",
    "already_held_by_pezate",
    "released",
    "already_released",
    "hold_not_ours",
    "package_unknown",
];

/// One hold step as the result names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepOutcome {
    /// Index of the step in the procedure.
    pub index: u32,
    /// The package name (it passed the Debian name rule).
    pub name: String,
    /// `hold` or `unhold`.
    pub action: String,
    /// One of [`OUTCOMES`].
    pub outcome: String,
}

/// The result of one helper run for one plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResultRecord {
    /// [`RESULT_VERSION`].
    pub v: u32,
    /// The plan.
    pub plan_id: String,
    /// One of [`crate::codes::CODES`].
    pub code: String,
    /// The underlying code, if any.
    pub detail: Option<String>,
    /// When the run started, `YYYY-MM-DDTHH:MM:SSZ`.
    pub started_at: String,
    /// The approval used, once its signature was checked.
    pub approval_id: Option<String>,
    /// The hold steps, in the procedure's order, once they were read.
    pub steps: Vec<StepOutcome>,
    /// [`pezate_plan_model::hash_bytes`] of the dpkg status before the
    /// first call, once read.
    pub status_sha256_before: Option<String>,
    /// The same after the last call that ran.
    pub status_sha256_after: Option<String>,
}

/// A detail's shape: lowercase letters, `_`, `-` and `:`, at most 64
/// bytes. `-` is for the file names of dpkg's locks (`lock-frontend`),
/// `:` for a lock file with its reason (`lock-frontend:owner`,
/// [`crate::dpkg_lock::detail`]).
fn small_detail(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b == b'_' || b == b'-' || b == b':')
}

impl ResultRecord {
    /// Parse a result file for `plan_id` strictly: the version, the plan,
    /// a known code, a detail of the shape [`small_detail`] allows (only
    /// its shape is checked: the details come from many layers below, so
    /// there is no list of them per code), a time, and steps of known
    /// shape. `None` for anything else.
    pub fn parse(bytes: &[u8], plan_id: &str) -> Option<ResultRecord> {
        if bytes.len() > MAX_RESULT {
            return None;
        }
        let r: ResultRecord = serde_json::from_slice(bytes).ok()?;
        let hash_ok = |h: &Option<String>| h.as_deref().is_none_or(pezate_plan_model::is_sha256);
        let ok = r.v == RESULT_VERSION
            && r.plan_id == plan_id
            && crate::codes::known(&r.code).is_some()
            && r.detail.as_deref().is_none_or(small_detail)
            && pezate_rollback::state::parse_utc(&r.started_at).is_some()
            && r.approval_id
                .as_deref()
                .is_none_or(pezate_rollback::tombstone::is_approval_id)
            && r.steps.len() <= crate::MAX_HOLD_STEPS
            && r.steps.iter().all(|s| {
                pezate_pkgver::check_name(pezate_pkgver::Format::Deb, &s.name).is_ok()
                    && matches!(s.action.as_str(), "hold" | "unhold")
                    && OUTCOMES.contains(&s.outcome.as_str())
            })
            && hash_ok(&r.status_sha256_before)
            && hash_ok(&r.status_sha256_after);
        ok.then_some(r)
    }
}

/// The file name for `plan_id` (which passed `is_plan_id`).
pub fn file_name(plan_id: &str) -> String {
    format!("{plan_id}.result")
}

/// The result directory, open and checked.
#[derive(Debug)]
pub struct ResultDir {
    fd: OwnedFd,
    owner: u32,
    group: u32,
}

impl ResultDir {
    /// Open the directory at `path`, owned by `owner` with group `group`,
    /// not writable by group or others. Never made here.
    pub fn open(path: &Path, owner: u32, group: u32) -> Result<ResultDir, Fail> {
        let bad = || Fail::new("result_dir_invalid");
        let fd = rfs::open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| match e {
            Errno::NOENT => Fail::with("result_dir_invalid", "missing"),
            _ => bad(),
        })?;
        let st = rfs::fstat(&fd).map_err(|_| bad())?;
        if FileType::from_raw_mode(st.st_mode) != FileType::Directory
            || st.st_uid != owner
            || st.st_gid != group
            || st.st_mode & 0o022 != 0
        {
            return Err(bad());
        }
        Ok(ResultDir { fd, owner, group })
    }

    /// The earlier result for `plan_id`, if any; `result_invalid` when it
    /// cannot be trusted.
    pub fn read(&self, plan_id: &str) -> Result<Option<ResultRecord>, Fail> {
        let bad = |d| Fail::with("result_invalid", d);
        let fd = match rfs::openat(
            &self.fd,
            file_name(plan_id).as_str(),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(_) => return Err(bad("open")),
        };
        let st = rfs::fstat(&fd).map_err(|_| bad("stat"))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
            || st.st_uid != self.owner
            || st.st_mode & 0o022 != 0
        {
            return Err(bad("owner_or_mode"));
        }
        let mut buf = Vec::new();
        std::fs::File::from(fd)
            .take(MAX_RESULT as u64 + 1)
            .read_to_end(&mut buf)
            .map_err(|_| bad("read"))?;
        ResultRecord::parse(&buf, plan_id)
            .map(Some)
            .ok_or(bad("parse"))
    }

    /// Replace `rec.plan_id`'s result with `rec`, durably: root's,
    /// group `pezate-exec`, mode 0640.
    pub fn write(&self, rec: &ResultRecord) -> Result<(), Fail> {
        let failed = || Fail::new("result_write_failed");
        let name = file_name(&rec.plan_id);
        let tmp = format!(".{name}.tmp");
        match rfs::unlinkat(&self.fd, tmp.as_str(), AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => {}
            Err(_) => return Err(failed()),
        }
        let fd = rfs::openat(
            &self.fd,
            tmp.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|_| failed())?;
        std::os::unix::fs::fchown(&fd, Some(self.owner), Some(self.group)).map_err(|_| failed())?;
        rfs::fchmod(&fd, Mode::from_raw_mode(FILE_MODE)).map_err(|_| failed())?;
        let mut bytes = serde_json::to_vec(rec).map_err(|_| failed())?;
        bytes.push(b'\n');
        if bytes.len() > MAX_RESULT {
            return Err(failed());
        }
        let mut f = std::fs::File::from(fd);
        f.write_all(&bytes).map_err(|_| failed())?;
        f.sync_all().map_err(|_| failed())?;
        drop(f);
        rfs::renameat(&self.fd, tmp.as_str(), &self.fd, name.as_str()).map_err(|_| failed())?;
        rfs::fsync(&self.fd).map_err(|_| failed())
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The result file, `<result_dir>/<plan_id>.result`.
//!
//! The helper never writes the executor's state or audit log. It writes
//! one small JSON file per plan, atomically (a temporary file, synced,
//! renamed, then the directory synced), mode 0640, owner root, group
//! `pezate-exec`. The executor reads it and records the outcome in its own
//! audit log and state.
//!
//! The directory (`/var/lib/pezate-exec/rollback`, mode 0750,
//! root:`pezate-exec`) is made by systemd-tmpfiles at boot, never by the
//! helper: making it inside the executor's 0700 directory would need
//! `CAP_DAC_OVERRIDE`, which the unit is not to keep. A missing directory
//! is refused as `result_dir_invalid`, like any other bad one, right after
//! the arguments and the accounts are read: before the state, snapper, the
//! tombstone or anything else is touched, so nothing is changed and no
//! result file is written (the executor sees the job fail with no result,
//! `rollback_result_missing`). It sits inside the executor's own
//! directory, so the executor could replace it; it is therefore opened
//! without following links and must be owned by root, with group
//! `pezate-exec`, not writable by group or others. Everything inside is
//! reached relative to that directory's descriptor.
//!
//! The record is written twice: `rollback_started` just before `snapper
//! rollback` runs, then the outcome; after `snapper_failed` and
//! `switch_unverified` a third time, the same outcome with what the
//! snapshot list then showed (`left_behind`, `left_behind_unread`; see
//! the crate documentation). It is written in format version
//! [`RESULT_VERSION`] (2); a file of version 1, from before an update,
//! is read as before. A later run that finds
//! `rollback_started` (a crash, or the final write failed) or
//! `snapper_failed` (snapper may have stopped half way) does not switch
//! again but answers `outcome_unknown`: a person looks. A record of a
//! failure before the switch (a check that did not pass, or snapper could
//! not be started) allows a new attempt.

use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::path::Path;

use rustix::fs::{self as rfs, AtFlags, FileType, FlockOperation, Mode, OFlags};
use rustix::io::Errno;

use crate::Fail;

// The record's format is shared with the executor, which reads it
// (`pezate_rollback_core::result`): one definition for the writer and the
// reader.
pub use pezate_rollback_core::result::{
    file_name, ResultRecord, AFTER_SWITCH_BEGAN, DIR_MODE, FILE_MODE, RESULT_VERSION, STARTED,
};
use pezate_rollback_core::result::{version_read, MAX_RESULT};

/// The result directory, open and checked.
#[derive(Debug)]
pub struct ResultDir {
    fd: OwnedFd,
    owner: u32,
    group: u32,
}

fn bad_dir() -> Fail {
    Fail::new("result_dir_invalid")
}

fn open_nofollow(path: &Path) -> rustix::io::Result<OwnedFd> {
    rfs::open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

impl ResultDir {
    /// Open the directory at `path`, owned by `owner` with group `group`.
    /// Never made here: missing is `result_dir_invalid` with the detail
    /// `missing` (on the journal line).
    pub fn open(path: &Path, owner: u32, group: u32) -> Result<ResultDir, Fail> {
        let fd = open_nofollow(path).map_err(|e| match e {
            Errno::NOENT => Fail::with("result_dir_invalid", "missing"),
            _ => bad_dir(),
        })?;
        let st = rfs::fstat(&fd).map_err(|_| bad_dir())?;
        if FileType::from_raw_mode(st.st_mode) != FileType::Directory
            || st.st_uid != owner
            || st.st_gid != group
            || st.st_mode & 0o022 != 0
        {
            return Err(bad_dir());
        }
        Ok(ResultDir { fd, owner, group })
    }

    /// Wait for and take the lock on the directory: one helper at a time,
    /// whatever the plan.
    pub fn lock(&self) -> Result<(), Fail> {
        rfs::flock(&self.fd, FlockOperation::LockExclusive)
            .map_err(|_| Fail::new("result_lock_failed"))
    }

    /// The earlier result for `plan_id`, if any.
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
        if buf.len() > MAX_RESULT {
            return Err(bad("too_large"));
        }
        let rec: ResultRecord = serde_json::from_slice(&buf).map_err(|_| bad("json"))?;
        if !version_read(rec.v) || rec.plan_id != plan_id {
            return Err(bad("mismatch"));
        }
        Ok(Some(rec))
    }

    /// Replace `rec.plan_id`'s result with `rec`, durably.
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
        let mut f = std::fs::File::from(fd);
        f.write_all(&bytes).map_err(|_| failed())?;
        f.sync_all().map_err(|_| failed())?;
        drop(f);
        rfs::renameat(&self.fd, tmp.as_str(), &self.fd, name.as_str()).map_err(|_| failed())?;
        rfs::fsync(&self.fd).map_err(|_| failed())
    }
}

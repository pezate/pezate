// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The results the executor reads (their shapes are shared with it:
//! [`pezate_plan_input::diff::result`]) and the directory they are
//! written to.

use std::os::fd::OwnedFd;
use std::path::Path;

use rustix::fs::{self as rfs, FileType, Mode, OFlags};

use crate::Fail;

pub use pezate_plan_input::diff::result::{RestoreResult, SaveResult, MAX_RESULT, RESULT_VERSION};

/// The result directory, open and checked: root's, of the executor's
/// group, mode exactly 0750.
pub struct ResultDir {
    fd: OwnedFd,
    owner: u32,
    group: u32,
}

impl ResultDir {
    /// Open `dir`.
    pub fn open(dir: &Path, owner: u32, group: u32) -> Result<ResultDir, Fail> {
        let bad = |d| Fail::with("result_dir_invalid", d);
        let fd = rfs::open(
            dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| bad("open"))?;
        let st = rfs::fstat(&fd).map_err(|_| bad("stat"))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::Directory
            || st.st_uid != owner
            || st.st_gid != group
            || st.st_mode & 0o7777 != 0o750
        {
            return Err(bad("owner_or_mode"));
        }
        Ok(ResultDir { fd, owner, group })
    }

    /// Write `r` for its plan.
    pub fn write(&self, r: &SaveResult) -> Result<(), Fail> {
        let b = r.to_bytes().ok_or(Fail::new("result_write_failed"))?;
        self.write_named(&format!("{}.save.result", r.plan_id), &b)
    }

    /// Write `r` for its plan.
    pub fn write_restore(&self, r: &RestoreResult) -> Result<(), Fail> {
        let b = r.to_bytes().ok_or(Fail::new("result_write_failed"))?;
        self.write_named(&format!("{}.restore.result", r.plan_id), &b)
    }

    fn write_named(&self, name: &str, b: &[u8]) -> Result<(), Fail> {
        crate::store::write_atomic(&self.fd, name, b, self.owner, self.group, 0o640)
            .map_err(|_| Fail::new("result_write_failed"))
    }
}

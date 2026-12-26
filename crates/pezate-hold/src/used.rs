// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The copies of the approvals used, `/var/lib/pezate-runner/hold-used/`.
//!
//! `done` in `held.json` lives inside the snapshot, so a rollback takes it
//! back; after a rollback whose tombstone could not be written, the same
//! approval could put the holds back until its `not_after`. So, after
//! every check and before the first `apt-mark`, the helper leaves one
//! file named after the plan in a directory a rollback never switches
//! back, next to the runner's tombstones. It is created once and never
//! replaced or removed; a plan that has one is refused (`approval_used`,
//! or `already_done` when `done` also names it: the plan ran and was not
//! rolled back).
//!
//! # Checks
//!
//! The directory is made by systemd-tmpfiles, never here. Any failure
//! below is `used_store_invalid` (with a detail), before anything is
//! changed: unlike the tombstone, a copy that cannot be written stops the
//! run.
//!
//! - `/var/lib/pezate-runner`: a directory (not a link) owned by root,
//!   not writable by group or others;
//! - `hold-used` in it: a directory (not a link) owned by root, group
//!   root, mode exactly 0700;
//! - by `/proc/self/mountinfo`, `hold-used` is on a file system of its
//!   own: under a mount point other than `/`, not hidden by a later
//!   mount, btrfs, ext4 or XFS on a block device, and not the subvolume
//!   of `/` (by `st_dev` and the mount table), with the same tests as the
//!   tombstone ([`pezate_rollback::tombstone`]).
//!
//! # A copy
//!
//! `{"approval_id":...,"at":...,"plan_hash":...,"plan_id":...}`, canonical JSON,
//! at most [`MAX_COPY`] bytes, root:root 0600. Written to a temporary
//! file, synced, then renamed without replacing (`RENAME_NOREPLACE`): a
//! file already at the name is `approval_used`. Anything at the name, of
//! any type, counts as a copy.

use std::io::{Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};

use rustix::fs::{self as rfs, AtFlags, FileType, Mode, OFlags, RenameFlags};
use rustix::io::Errno;
use serde::Serialize;

use pezate_rollback_host::mountinfo::{self, MAX_MOUNTINFO};
use pezate_rollback_host::placement;

use crate::Fail;

/// The directory's name inside the runner's directory.
pub const USED_DIR: &str = "hold-used";
/// Mode of the directory.
pub const DIR_MODE: u32 = 0o700;
/// Mode of a copy.
pub const FILE_MODE: u32 = 0o600;
/// Largest copy written.
pub const MAX_COPY: usize = 1024;

/// Where the copies go and who owns them.
#[derive(Debug, Clone)]
pub struct UsedPlace {
    /// `/var/lib/pezate-runner`; [`USED_DIR`] is inside it.
    pub runner_dir: PathBuf,
    /// `/proc/self/mountinfo`.
    pub mountinfo: PathBuf,
    /// `/`, whose `st_dev` the directory must not have.
    pub root: PathBuf,
    /// Owner of both directories and of the copies (root).
    pub owner: u32,
    /// Group of [`USED_DIR`] and of the copies (root).
    pub group: u32,
}

/// The directory, open and checked.
#[derive(Debug)]
pub struct UsedStore {
    fd: OwnedFd,
    owner: u32,
    group: u32,
}

#[derive(Serialize)]
struct Copy<'a> {
    plan_id: &'a str,
    approval_id: &'a str,
    plan_hash: &'a str,
    at: &'a str,
}

fn bad(d: &'static str) -> Fail {
    Fail::with("used_store_invalid", d)
}

fn open_dir(parent: impl AsFd, name: &str) -> Result<(OwnedFd, rfs::Stat), Fail> {
    let fd = rfs::openat(
        &parent,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| match e {
        Errno::NOENT => bad("missing"),
        Errno::LOOP | Errno::NOTDIR => bad("not_directory"),
        _ => bad("unreadable"),
    })?;
    let st = rfs::fstat(&fd).map_err(|_| bad("unreadable"))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
        return Err(bad("not_directory"));
    }
    Ok((fd, st))
}

fn read_table(path: &Path) -> Result<Vec<u8>, Fail> {
    let mut buf = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_MOUNTINFO as u64 + 1).read_to_end(&mut buf))
        .map_err(|_| bad("mountinfo_unreadable"))?;
    if buf.len() > MAX_MOUNTINFO {
        return Err(bad("mountinfo_unreadable"));
    }
    Ok(buf)
}

impl UsedStore {
    /// Open [`USED_DIR`] after every check of the module documentation.
    pub fn open(p: &UsedPlace) -> Result<UsedStore, Fail> {
        let (Some(parent), Some(name)) = (
            p.runner_dir.parent(),
            p.runner_dir.file_name().and_then(|n| n.to_str()),
        ) else {
            return Err(bad("unreadable"));
        };
        let parent = rfs::open(
            parent,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| match e {
            Errno::NOENT => bad("missing"),
            _ => bad("unreadable"),
        })?;
        let (runner, st) = open_dir(&parent, name)?;
        if st.st_uid != p.owner || st.st_mode & 0o022 != 0 {
            return Err(bad("owner_or_mode"));
        }
        let (fd, st) = open_dir(&runner, USED_DIR)?;
        if st.st_uid != p.owner || st.st_gid != p.group || st.st_mode & 0o7777 != DIR_MODE {
            return Err(bad("owner_or_mode"));
        }
        let table = read_table(&p.mountinfo)?;
        let root_dev = rfs::stat(&p.root)
            .map_err(|_| bad("root_unreadable"))?
            .st_dev;
        let path = p.runner_dir.join(USED_DIR);
        let path = path.to_str().ok_or(bad("unreadable"))?;
        let held =
            mountinfo::holding_mount(&table, path).map_err(|_| bad("mountinfo_unreadable"))?;
        if held.is_root() {
            return Err(bad("not_separately_mounted"));
        }
        if held.covered {
            return Err(bad("mount_covered"));
        }
        placement::check_kind(&held.mount).map_err(|_| bad("not_persistent_fs"))?;
        if held.same_subvolume_as_root(st.st_dev, root_dev) {
            return Err(bad("same_subvolume"));
        }
        Ok(UsedStore {
            fd,
            owner: p.owner,
            group: p.group,
        })
    }

    /// Whether `plan_id` (which passed `is_plan_id`) has a copy.
    pub fn present(&self, plan_id: &str) -> Result<bool, Fail> {
        match rfs::statat(&self.fd, plan_id, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => Ok(true),
            Err(Errno::NOENT) => Ok(false),
            Err(_) => Err(bad("unreadable")),
        }
    }

    /// Leave the copy for `plan_id`, never replacing one.
    pub fn record(
        &self,
        plan_id: &str,
        approval_id: &str,
        plan_hash: &str,
        at: &str,
    ) -> Result<(), Fail> {
        let failed = || bad("write_failed");
        let copy = Copy {
            plan_id,
            approval_id,
            plan_hash,
            at,
        };
        let mut bytes = pezate_plan_model::canonical_of(&copy).map_err(|_| failed())?;
        bytes.push(b'\n');
        if bytes.len() > MAX_COPY {
            return Err(failed());
        }
        let tmp = format!(".{plan_id}.tmp");
        match rfs::unlinkat(&self.fd, tmp.as_str(), AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => {}
            Err(_) => return Err(failed()),
        }
        let fd = rfs::openat(
            &self.fd,
            tmp.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(FILE_MODE),
        )
        .map_err(|_| failed())?;
        std::os::unix::fs::fchown(&fd, Some(self.owner), Some(self.group)).map_err(|_| failed())?;
        rfs::fchmod(&fd, Mode::from_raw_mode(FILE_MODE)).map_err(|_| failed())?;
        let mut f = std::fs::File::from(fd);
        f.write_all(&bytes).map_err(|_| failed())?;
        f.sync_all().map_err(|_| failed())?;
        drop(f);
        match rfs::renameat_with(
            &self.fd,
            tmp.as_str(),
            &self.fd,
            plan_id,
            RenameFlags::NOREPLACE,
        ) {
            Ok(()) => {}
            Err(Errno::EXIST) => {
                let _ = rfs::unlinkat(&self.fd, tmp.as_str(), AtFlags::empty());
                return Err(Fail::new("approval_used"));
            }
            Err(_) => return Err(failed()),
        }
        rfs::fsync(&self.fd).map_err(|_| failed())
    }
}

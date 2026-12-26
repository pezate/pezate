// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The tombstone, `/var/lib/pezate-runner/rolled_back/<plan_id>`.
//!
//! Just before the switch, the helper leaves an empty-or-one-line file
//! named after the plan in the runner's `rolled_back` directory. The
//! directory is outside what the rollback switches back, so the file is
//! still there before the reboot, while the rollback waits for it, and
//! after; whoever runs a plan's script steps refuses every step of a plan
//! with a tombstone. It holds the plan's approval id and a newline when
//! the executor's state names one ([`crate::state::approval_id`]), and
//! nothing otherwise: its presence is what counts.
//!
//! The rollback never waits on it. When any check below fails, or the
//! write does, the helper records `tombstone_unwritten` with a reason of
//! [`TOMBSTONE_REASONS`] in its result file and on its journal line, and
//! switches all the same: a full, broken or missing runner directory must
//! never keep a host from getting back to its snapshot.
//!
//! # Checks
//!
//! The helper never makes either directory (packaging does, owned by
//! root, group `pezate-exec`, mode 0750). It opens `/var/lib`, then
//! `pezate-runner` and `rolled_back` each relative to the one before,
//! with `O_PATH | O_NOFOLLOW | O_DIRECTORY`, and requires each to be a
//! directory (not a link) owned by root, not writable by group or others.
//! Then, for both, the mount that holds it in `/proc/self/mountinfo`
//! ([`pezate_rollback_host::mountinfo::holding_mount`]) must not be `/` itself
//! ([`Holding::is_root`]), must not be hidden by a later mount, must be
//! btrfs, ext4 or XFS on a block device, by the placement rule's own test
//! ([`pezate_rollback_host::placement::check_kind`]; a tmpfs, an overlay or a
//! network file system would lose the tombstone at the next boot), and
//! must not be the subvolume of `/`
//! ([`Holding::same_subvolume_as_root`], with the `st_dev` of the open
//! directory and of `/`): a tombstone on `/` would be switched back with
//! it.
//!
//! # The write
//!
//! The name is the plan id, which passed
//! [`pezate_plan_model::is_plan_id`]. The file is created relative to the
//! checked directory's descriptor with `O_CREAT | O_EXCL | O_NOFOLLOW`,
//! mode 0600, then given owner root, group `pezate-exec` and mode 0640,
//! written, synced, and the directory synced. A file of that name already
//! there (an earlier attempt for the same plan) counts as written: the
//! directory is synced and nothing else is done. If the owner, the mode
//! or the write fails after the exclusive create, the file left behind
//! (empty, root's, 0600) still counts as a tombstone at the next attempt
//! and to its reader: it fails closed, which is the safe side.
//!
//! The approval id is written only when it is 32 lowercase hexadecimal
//! digits ([`is_approval_id`], checked again at the write); anything else
//! gives an empty file.
//!
//! [`Holding::is_root`]: pezate_rollback_host::mountinfo::Holding::is_root
//! [`Holding::same_subvolume_as_root`]: pezate_rollback_host::mountinfo::Holding::same_subvolume_as_root

use std::io::{Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};

use rustix::fs::{self as rfs, AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;

use pezate_rollback_host::mountinfo::{self, MAX_MOUNTINFO};
use pezate_rollback_host::placement;

pub use pezate_rollback_core::result::{TOMBSTONE_REASONS, TOMBSTONE_UNWRITTEN};

/// The runner's directory in production.
pub const RUNNER_DIR: &str = "/var/lib/pezate-runner";
/// The tombstones' directory, inside [`RUNNER_DIR`].
pub const ROLLED_BACK: &str = "rolled_back";
/// Mode of a tombstone.
pub const FILE_MODE: u32 = 0o640;

/// Where the tombstones go and who owns them.
#[derive(Debug, Clone)]
pub struct Place {
    /// [`RUNNER_DIR`]; [`ROLLED_BACK`] is looked for inside it.
    pub runner_dir: PathBuf,
    /// `/proc/self/mountinfo`.
    pub mountinfo: PathBuf,
    /// `/`, whose `st_dev` the directories are compared with.
    pub root: PathBuf,
    /// Owner of both directories and of the file (root).
    pub owner: u32,
    /// Group of the file (`pezate-exec`).
    pub group: u32,
}

/// How a tombstone came to be there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Written {
    /// Made by this run.
    New,
    /// Already there.
    Existing,
}

/// One checked directory: an `O_PATH` descriptor and its `st_dev`.
struct Checked {
    fd: OwnedFd,
    dev: u64,
}

/// Open `name` in `parent` without following a link, and check it.
fn open_dir(parent: impl AsFd, name: &str, owner: u32) -> Result<Checked, &'static str> {
    let fd = match rfs::openat(
        &parent,
        name,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Err("dir_missing"),
        Err(Errno::NOTDIR) | Err(Errno::LOOP) => {
            let st = rfs::statat(&parent, name, AtFlags::SYMLINK_NOFOLLOW)
                .map_err(|_| "dir_unreadable")?;
            return Err(
                if FileType::from_raw_mode(st.st_mode) == FileType::Symlink {
                    "dir_link"
                } else {
                    "dir_not_directory"
                },
            );
        }
        Err(_) => return Err("dir_unreadable"),
    };
    let st = rfs::fstat(&fd).map_err(|_| "dir_unreadable")?;
    match FileType::from_raw_mode(st.st_mode) {
        FileType::Directory => {}
        FileType::Symlink => return Err("dir_link"),
        _ => return Err("dir_not_directory"),
    }
    if st.st_uid != owner {
        return Err("dir_wrong_owner");
    }
    if st.st_mode & 0o022 != 0 {
        return Err("dir_too_open");
    }
    Ok(Checked { fd, dev: st.st_dev })
}

/// Whether `path`, open as `dir`, is somewhere a rollback of `/` leaves in
/// place, by the mount table `table`.
fn off_root(table: &[u8], path: &Path, dev: u64, root_dev: u64) -> Result<(), &'static str> {
    let path = path.to_str().ok_or("dir_unreadable")?;
    let held = mountinfo::holding_mount(table, path).map_err(|_| "mountinfo_unreadable")?;
    if held.is_root() {
        return Err("not_separately_mounted");
    }
    if held.covered {
        return Err("mount_covered");
    }
    placement::check_kind(&held.mount).map_err(|_| "not_persistent_fs")?;
    if held.same_subvolume_as_root(dev, root_dev) {
        return Err("same_subvolume");
    }
    Ok(())
}

/// The mount table, at most [`MAX_MOUNTINFO`] bytes.
fn read_table(path: &Path) -> Result<Vec<u8>, &'static str> {
    let mut buf = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_MOUNTINFO as u64 + 1).read_to_end(&mut buf))
        .map_err(|_| "mountinfo_unreadable")?;
    if buf.len() > MAX_MOUNTINFO {
        return Err("mountinfo_unreadable");
    }
    Ok(buf)
}

/// Sync the directory open as `dir` (an `O_PATH` descriptor cannot be
/// synced: it is opened again, as itself, for reading).
fn sync_dir(dir: &OwnedFd) -> Result<(), &'static str> {
    let fd = rfs::openat(
        dir,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| "write_failed")?;
    rfs::fsync(&fd).map_err(|_| "write_failed")
}

/// Whether `id` has the shape of an approval id: 32 lowercase
/// hexadecimal digits, as the executor makes them.
pub fn is_approval_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Open [`ROLLED_BACK`] in `p` after every check of the module
/// documentation: both directories, and where they are mounted. `Err` is
/// one of [`TOMBSTONE_REASONS`]. The writer ([`write()`]) and the reader
/// ([`present`]) both start here, so they cannot disagree about which
/// directory is fit to hold a tombstone.
fn open_checked(p: &Place) -> Result<Checked, &'static str> {
    let (Some(parent), Some(name)) = (
        p.runner_dir.parent(),
        p.runner_dir.file_name().and_then(|n| n.to_str()),
    ) else {
        return Err("dir_unreadable");
    };
    let parent = match rfs::open(
        parent,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Err("dir_missing"),
        Err(_) => return Err("dir_unreadable"),
    };
    let runner = open_dir(&parent, name, p.owner)?;
    let dir = open_dir(&runner.fd, ROLLED_BACK, p.owner)?;
    let table = read_table(&p.mountinfo)?;
    let root_dev = rfs::stat(&p.root).map_err(|_| "root_unreadable")?.st_dev;
    off_root(&table, &p.runner_dir, runner.dev, root_dev)?;
    off_root(&table, &p.runner_dir.join(ROLLED_BACK), dir.dev, root_dev)?;
    Ok(dir)
}

/// Whether `plan_id` has a tombstone in `p`, for whoever runs a plan's
/// script steps. The directories get the same checks as for [`write()`]
/// (`Err` is one of [`TOMBSTONE_REASONS`]: a directory that is missing,
/// unfit or unreadable says nothing either way, and the reader must
/// refuse). Anything at the name, of any type, counts as a tombstone; no
/// link is followed and nothing is opened for reading. A plan id that is
/// not one is `bad_plan_id`.
pub fn present(p: &Place, plan_id: &str) -> Result<bool, &'static str> {
    if !pezate_plan_model::is_plan_id(plan_id) {
        return Err("bad_plan_id");
    }
    let dir = open_checked(p)?;
    match rfs::statat(&dir.fd, plan_id, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => Ok(true),
        Err(Errno::NOENT) => Ok(false),
        Err(_) => Err("dir_unreadable"),
    }
}

/// Leave `plan_id`'s tombstone in `p`, holding `approval_id` when given.
/// `Err` is one of [`TOMBSTONE_REASONS`].
pub fn write(p: &Place, plan_id: &str, approval_id: Option<&str>) -> Result<Written, &'static str> {
    if !pezate_plan_model::is_plan_id(plan_id) {
        return Err("bad_plan_id");
    }
    let dir = open_checked(p)?;
    let fd = match rfs::openat(
        &dir.fd,
        plan_id,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    ) {
        Ok(fd) => fd,
        Err(Errno::EXIST) => {
            sync_dir(&dir.fd)?;
            return Ok(Written::Existing);
        }
        Err(_) => return Err("write_failed"),
    };
    // From here on, a failure leaves the file created above in place
    // (empty, 0600, owned by root): it still counts as the tombstone, the
    // safe side.
    let failed = |_| "write_failed";
    std::os::unix::fs::fchown(&fd, Some(p.owner), Some(p.group)).map_err(failed)?;
    rfs::fchmod(&fd, Mode::from_raw_mode(FILE_MODE)).map_err(|_| "write_failed")?;
    let mut f = std::fs::File::from(fd);
    if let Some(id) = approval_id.filter(|id| is_approval_id(id)) {
        f.write_all(format!("{id}\n").as_bytes()).map_err(failed)?;
    }
    f.sync_all().map_err(failed)?;
    drop(f);
    sync_dir(&dir.fd)?;
    Ok(Written::New)
}

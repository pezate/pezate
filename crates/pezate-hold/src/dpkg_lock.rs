// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! A look at dpkg's two locks just before the copy of the approval is
//! left, so that a run that would only meet a busy dpkg stops before it
//! spends the approval (`dpkg_busy`).
//!
//! Written from fcntl(2), dpkg(1) and apt-mark(8) only, and from what was
//! observed on a test VM (see [`crate::apt_mark`]); no source of apt or
//! dpkg was read. The locks are `/var/lib/dpkg/lock-frontend` and
//! `/var/lib/dpkg/lock`, and they are fcntl(2) record locks (a write lock
//! held by apt or dpkg). A flock(2) lock is a different kind on Linux and
//! never sees them, so flock(2) is never used here.
//!
//! # Why not `/proc/locks`
//!
//! The executor's check for a package manager at work
//! (`pezate-exec-host`'s `pkg_lock`) reads `/proc/locks` and takes no lock
//! at all. This helper cannot: its unit runs with `ProcSubset=pid`, so
//! `/proc/locks` is not there for it. fcntl(2) also describes `F_GETLK`
//! and `F_OFD_GETLK`, which only ask; rustix 0.38 offers neither as a
//! safe call, and this crate has no `unsafe`.
//!
//! # The call
//!
//! So the look takes a *read* lock and gives it back at once:
//!
//! - the file is opened `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY |
//!   O_CLOEXEC`, never for writing (fcntl(2): a read lock needs a
//!   descriptor open for reading);
//! - [`rustix::fs::fcntl_lock`] with
//!   [`FlockOperation::NonBlockingLockShared`], which is the syscall
//!   `fcntl(fd, F_SETLK, { F_RDLCK, SEEK_SET, 0, 0 })` (a read lock on the
//!   whole file, not waiting) in both of rustix's back ends;
//! - at once [`FlockOperation::NonBlockingUnlock`] (`F_SETLK` with
//!   `F_UNLCK`); closing the descriptor releases it in any case (a
//!   traditional record lock belongs to the process and goes with any
//!   close of the file).
//!
//! fcntl(2): a read lock conflicts only with another process's write
//! lock, and `F_SETLK` then fails with `EACCES` or `EAGAIN`; both are
//! "held". apt and dpkg hold write locks, so a held lock is always seen.
//!
//! The remaining risk is accepted: a writer (apt or dpkg) that tries to
//! take its lock during those two system calls meets our read lock and
//! may fail. The window is two system calls long.
//!
//! # The path
//!
//! The path is opened from `/` by [`pezate_safe_open::openat2`] with
//! `RESOLVE_NO_SYMLINKS`: a symbolic link in any component of the path,
//! not only the last, always stops the look (`link`). The file must be a
//! regular file owned by root (the dpkg database's owner). A missing file
//! is not held: dpkg and apt create it when they take it.
//!
//! # The window before apt-mark
//!
//! Between this look and apt-mark's own lock another program may take
//! dpkg's locks. That race is accepted: losing it gives what happened
//! before this check (`apt_mark_failed`, the copy left).

use std::path::Path;

use rustix::fs::{self as rfs, FileType, FlockOperation, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;

/// dpkg's front-end lock, taken first (by apt and by dpkg when no front
/// end holds it).
pub const LOCK_FRONTEND: &str = "lock-frontend";
/// dpkg's database lock.
pub const LOCK: &str = "lock";
/// Both, in the order they are looked at.
pub const LOCKS: &[&str] = &[LOCK_FRONTEND, LOCK];

/// Why a lock file could not be looked at: a closed list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// The path is not absolute or not UTF-8.
    Path,
    /// A symbolic link somewhere on the path.
    Link,
    /// Not a regular file.
    Type,
    /// Not owned by the dpkg database's owner.
    Owner,
    /// Any other failure to open or `fstat` it.
    Open,
    /// `fcntl` failed other than with a conflict.
    Lock,
}

/// Every reason, in a fixed order.
pub const WHYS: &[Why] = &[
    Why::Path,
    Why::Link,
    Why::Type,
    Why::Owner,
    Why::Open,
    Why::Lock,
];

/// The detail for `lock` (one of [`LOCKS`]) that could not be looked at:
/// `<file>:<reason>`. A name not in [`LOCKS`] is told as `lock`.
pub fn detail(lock: &str, why: Why) -> &'static str {
    let front = lock == LOCK_FRONTEND;
    match (front, why) {
        (true, Why::Path) => "lock-frontend:path",
        (true, Why::Link) => "lock-frontend:link",
        (true, Why::Type) => "lock-frontend:type",
        (true, Why::Owner) => "lock-frontend:owner",
        (true, Why::Open) => "lock-frontend:open",
        (true, Why::Lock) => "lock-frontend:lock",
        (false, Why::Path) => "lock:path",
        (false, Why::Link) => "lock:link",
        (false, Why::Type) => "lock:type",
        (false, Why::Owner) => "lock:owner",
        (false, Why::Open) => "lock:open",
        (false, Why::Lock) => "lock:lock",
    }
}

/// What one look at a lock file gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probe {
    /// No other process holds a write lock on it.
    Free,
    /// The file is not there: nobody holds it.
    Missing,
    /// Another process holds a write lock on it.
    Held,
    /// It could not be looked at.
    Unreadable(Why),
}

/// Looks at dpkg's locks.
pub trait DpkgLocks {
    /// Look at the lock file `path` (absolute), which must be owned by
    /// `owner`. Takes no lock that outlives the call.
    fn probe(&mut self, path: &Path, owner: u32) -> Probe;
}

/// The real look: `F_SETLK` with `F_RDLCK`, then `F_UNLCK` at once (see
/// the module documentation).
#[derive(Debug, Default)]
pub struct FcntlLocks;

impl DpkgLocks for FcntlLocks {
    fn probe(&mut self, path: &Path, owner: u32) -> Probe {
        let Some(rel) = path
            .to_str()
            .and_then(|p| p.strip_prefix('/'))
            .filter(|r| !r.is_empty())
        else {
            return Probe::Unreadable(Why::Path);
        };
        let Ok(root) = rfs::open(
            "/",
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            return Probe::Unreadable(Why::Open);
        };
        let fd = match pezate_safe_open::openat2(
            &root,
            rel,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Probe::Missing,
            Err(Errno::LOOP) => return Probe::Unreadable(Why::Link),
            Err(_) => return Probe::Unreadable(Why::Open),
        };
        match rfs::fstat(&fd) {
            Ok(st) if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile => {
                return Probe::Unreadable(Why::Type)
            }
            Ok(st) if st.st_uid != owner => return Probe::Unreadable(Why::Owner),
            Ok(_) => {}
            Err(_) => return Probe::Unreadable(Why::Open),
        }
        // fcntl(fd, F_SETLK, F_RDLCK over the whole file).
        match rfs::fcntl_lock(&fd, FlockOperation::NonBlockingLockShared) {
            Ok(()) => {
                // fcntl(fd, F_SETLK, F_UNLCK); the close below releases
                // it too.
                let _ = rfs::fcntl_lock(&fd, FlockOperation::NonBlockingUnlock);
                Probe::Free
            }
            Err(Errno::ACCESS | Errno::AGAIN) => Probe::Held,
            Err(_) => Probe::Unreadable(Why::Lock),
        }
    }
}

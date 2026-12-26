// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! dpkg's front-end lock, `/var/lib/dpkg/lock-frontend`, taken as an
//! fcntl(2) write lock and held for the whole copy, so that apt, an
//! unattended upgrade or dpkg cannot change the status file between the
//! checks and the record of every installed package.
//!
//! Written from fcntl(2) and dpkg(1) only (dpkg(1) names the file and its
//! role for front ends); no source of apt or dpkg was read. The call is
//! [`rustix::fs::fcntl_lock`] with
//! [`rustix::fs::FlockOperation::NonBlockingLockExclusive`], the syscall
//! `fcntl(fd, F_SETLK, { F_WRLCK, SEEK_SET, 0, 0 })`, which needs a
//! descriptor open for writing. It never waits: a held lock (`EACCES` or
//! `EAGAIN`) is tried again a few times, [`RETRY_DELAY`] apart, then is
//! `busy`. The lock goes with the descriptor (and with any close of the
//! file by this process), so [`Held`] must live until the copy is done.
//!
//! The path is opened from `/` with `RESOLVE_NO_SYMLINKS`; the file must
//! be a regular file of root's. A missing file is `busy` too: the helper
//! cannot create it under its unit (`/var/lib/dpkg` is read-only there),
//! and a front end could create and take it at any moment.

use std::os::fd::OwnedFd;
use std::path::Path;
use std::time::Duration;

use rustix::fs::{self as rfs, FileType, FlockOperation, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;

use crate::Fail;

/// How many times a held lock is tried.
pub const TRIES: u32 = 5;
/// The pause between two tries.
pub const RETRY_DELAY: Duration = Duration::from_millis(400);

/// A lock that is held while this value lives.
#[derive(Debug)]
pub struct Held(Option<OwnedFd>);

impl Held {
    /// A value that holds nothing, for this crate's tests only: outside
    /// them a [`Held`] comes from [`FcntlFrontend`] alone.
    #[cfg(test)]
    pub(crate) fn fake() -> Held {
        Held(None)
    }

    /// Whether a lock descriptor is held (never for [`Held::fake`]).
    pub fn is_real(&self) -> bool {
        self.0.is_some()
    }
}

/// Takes dpkg's front-end lock.
pub trait FrontendLock {
    /// Take the lock on `path` (absolute, below `root`), a file owned by
    /// `owner`.
    fn take(&mut self, root: &Path, path: &Path, owner: u32) -> Result<Held, Fail>;
}

/// The real lock (see the module documentation).
#[derive(Debug, Default)]
pub struct FcntlFrontend;

impl FrontendLock for FcntlFrontend {
    fn take(&mut self, root: &Path, path: &Path, owner: u32) -> Result<Held, Fail> {
        let busy = |d| Fail::with("busy", d);
        let unreadable = |d| Fail::with("status_unreadable", d);
        let rel = path
            .strip_prefix(root)
            .ok()
            .filter(|r| !r.as_os_str().is_empty())
            .ok_or(unreadable("lock-frontend:path"))?;
        let rootfd = rfs::open(
            root,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| unreadable("lock-frontend:open"))?;
        let fd = match pezate_safe_open::openat2(
            &rootfd,
            rel,
            OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Err(busy("lock-frontend:missing")),
            Err(Errno::LOOP) => return Err(unreadable("lock-frontend:link")),
            Err(_) => return Err(unreadable("lock-frontend:open")),
        };
        match rfs::fstat(&fd) {
            Ok(st) if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile => {
                return Err(unreadable("lock-frontend:type"))
            }
            Ok(st) if st.st_uid != owner => return Err(unreadable("lock-frontend:owner")),
            Ok(_) => {}
            Err(_) => return Err(unreadable("lock-frontend:open")),
        }
        for i in 0..TRIES {
            match rfs::fcntl_lock(&fd, FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => return Ok(Held(Some(fd))),
                Err(Errno::ACCESS | Errno::AGAIN) => {
                    if i + 1 < TRIES {
                        std::thread::sleep(RETRY_DELAY);
                    }
                }
                Err(_) => return Err(unreadable("lock-frontend:lock")),
            }
        }
        Err(busy("lock-frontend"))
    }
}

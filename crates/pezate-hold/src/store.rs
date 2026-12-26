// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The helper's own store, `/var/lib/pezate-hold/`: the record `held.json` and the lock.
//!
//! The directory is made by systemd-tmpfiles (root:root 0700), never by
//! the helper: missing is `hold_store_misplaced` with the detail
//! `missing`. It must be a real directory (not a link), owned by root,
//! group root, mode exactly 0700.
//!
//! It must sit on the same subvolume as the dpkg database, so that a
//! rollback of `/` takes the record back together with the holds in
//! `/var/lib/dpkg/status`: its `st_dev` must equal that of
//! `/var/lib/dpkg` and that of `/` (else `hold_store_misplaced`, detail
//! `dpkg_device` or `root_device`). Mount ids are never compared: the
//! unit's `ReadWritePaths=` makes each writable place a mount of its own,
//! so they always differ. On btrfs every subvolume has its own `st_dev`,
//! so an equal `st_dev` means the same subvolume.
//!
//! Only after that is the lock taken, in that same directory
//! (`busy` when another helper holds it).

use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::path::Path;

use rustix::fs::{self as rfs, AtFlags, FileType, FlockOperation, Mode, OFlags};
use rustix::io::Errno;

use crate::ledger::{Ledger, MAX_LEDGER};
use crate::Fail;

/// The record's file name.
pub const LEDGER_FILE: &str = "held.json";
/// The lock's file name.
pub const LOCK_FILE: &str = "lock";
/// Mode of the directory.
pub const DIR_MODE: u32 = 0o700;
/// Mode of the record and the lock.
pub const FILE_MODE: u32 = 0o600;

/// Where the store must be, and who owns it.
#[derive(Debug, Clone, Copy)]
pub struct StorePlace<'a> {
    /// `/var/lib/pezate-hold`.
    pub dir: &'a Path,
    /// Owner of the directory and its files (root).
    pub owner: u32,
    /// Group of the directory and its files (root).
    pub group: u32,
    /// `/var/lib/dpkg`, whose `st_dev` the store's must equal.
    pub dpkg_dir: &'a Path,
    /// `/`, whose `st_dev` the store's must equal.
    pub root: &'a Path,
}

/// The store, open and checked.
#[derive(Debug)]
pub struct HoldStore {
    fd: OwnedFd,
    owner: u32,
    group: u32,
    lock: Option<OwnedFd>,
}

fn misplaced(d: &'static str) -> Fail {
    Fail::with("hold_store_misplaced", d)
}

impl HoldStore {
    /// Open the store after every check of the module documentation.
    pub fn open(p: StorePlace<'_>) -> Result<HoldStore, Fail> {
        let fd = rfs::open(
            p.dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| match e {
            Errno::NOENT => misplaced("missing"),
            Errno::LOOP | Errno::NOTDIR => misplaced("not_directory"),
            _ => misplaced("unreadable"),
        })?;
        let st = rfs::fstat(&fd).map_err(|_| misplaced("unreadable"))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
            return Err(misplaced("not_directory"));
        }
        if st.st_uid != p.owner || st.st_gid != p.group || st.st_mode & 0o7777 != DIR_MODE {
            return Err(misplaced("owner_or_mode"));
        }
        let dpkg = rfs::stat(p.dpkg_dir).map_err(|_| misplaced("dpkg_unreadable"))?;
        if dpkg.st_dev != st.st_dev {
            return Err(misplaced("dpkg_device"));
        }
        let root = rfs::stat(p.root).map_err(|_| misplaced("root_unreadable"))?;
        if root.st_dev != st.st_dev {
            return Err(misplaced("root_device"));
        }
        Ok(HoldStore {
            fd,
            owner: p.owner,
            group: p.group,
            lock: None,
        })
    }

    /// Take the lock, without waiting: `busy` when another helper holds
    /// it. Held until the store is dropped (the process ends).
    pub fn lock(&mut self) -> Result<(), Fail> {
        let fd = rfs::openat(
            &self.fd,
            LOCK_FILE,
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::from_raw_mode(FILE_MODE),
        )
        .map_err(|_| misplaced("lock"))?;
        match rfs::fstat(&fd) {
            Ok(st)
                if FileType::from_raw_mode(st.st_mode) == FileType::RegularFile
                    && st.st_uid == self.owner => {}
            _ => return Err(misplaced("lock")),
        }
        match rfs::flock(&fd, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => {
                self.lock = Some(fd);
                Ok(())
            }
            Err(Errno::WOULDBLOCK) => Err(Fail::new("busy")),
            Err(_) => Err(misplaced("lock")),
        }
    }

    /// The record; an empty one when the file is not there yet.
    pub fn read_ledger(&self) -> Result<Ledger, Fail> {
        let bad = |d| Fail::with("ledger_invalid", d);
        let fd = match rfs::openat(
            &self.fd,
            LEDGER_FILE,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(Ledger::default()),
            Err(Errno::LOOP) => return Err(bad("link")),
            Err(_) => return Err(bad("open")),
        };
        let st = rfs::fstat(&fd).map_err(|_| bad("stat"))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            return Err(bad("not_file"));
        }
        if st.st_uid != self.owner || st.st_mode & 0o077 != 0 {
            return Err(bad("owner_or_mode"));
        }
        if u64::try_from(st.st_size).map_or(true, |n| n > MAX_LEDGER as u64) {
            return Err(bad("too_large"));
        }
        let mut buf = Vec::new();
        std::fs::File::from(fd)
            .take(MAX_LEDGER as u64 + 1)
            .read_to_end(&mut buf)
            .map_err(|_| bad("read"))?;
        if buf.len() > MAX_LEDGER {
            return Err(bad("too_large"));
        }
        Ledger::parse(&buf).ok_or(bad("parse"))
    }

    /// Replace the record, durably: a temporary file in the same
    /// directory, synced, renamed, then the directory synced.
    pub fn write_ledger(&self, l: &Ledger) -> Result<(), Fail> {
        let failed = || Fail::new("ledger_write_failed");
        let bytes = l.to_bytes().ok_or(failed())?;
        let tmp = format!(".{LEDGER_FILE}.tmp");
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
        rfs::renameat(&self.fd, tmp.as_str(), &self.fd, LEDGER_FILE).map_err(|_| failed())?;
        rfs::fsync(&self.fd).map_err(|_| failed())
    }
}

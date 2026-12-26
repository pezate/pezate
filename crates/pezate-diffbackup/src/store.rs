// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The helper's own store, `/var/lib/pezate-diffbackup/` (root:root 0700,
//! made by systemd-tmpfiles, never by the helper), and the descriptor
//! based file operations used inside it.
//!
//! Everything below the store is reached through descriptors opened from
//! the store's own descriptor, one name at a time and never following a
//! link; files are written to a fresh `O_EXCL` temporary name, given
//! their owner and mode on the descriptor, synced, then renamed into
//! place, and the directory is synced.

use std::io::{Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;

use rustix::fs::{self as rfs, AtFlags, FileType, FlockOperation, Mode, OFlags};
use rustix::io::Errno;
use sha2::{Digest, Sha256};

use crate::Fail;

/// The lock every run of the helper takes first.
pub const LOCK_FILE: &str = "lock";
/// The plan id of the newest complete copy.
pub const LATEST_FILE: &str = "latest";
/// The kept copies.
pub const KEPT_DIR: &str = "kept";
/// The mode of every directory below the store.
pub const DIR_MODE: u32 = 0o700;
/// The mode of every file below the store.
pub const FILE_MODE: u32 = 0o600;
/// `f_type` of tmpfs and ramfs (statfs(2)).
const VOLATILE_FS: &[u64] = &[0x0102_1994, 0x8584_58f6];
/// How deep [`remove_tree`] and [`usage`] go.
const MAX_DEPTH: usize = 4;

fn misplaced(d: &'static str) -> Fail {
    Fail::with("store_misplaced", d)
}

fn write_failed(d: &'static str) -> Fail {
    Fail::with("store_write_failed", d)
}

/// The store, open and checked.
#[derive(Debug)]
pub struct Store {
    /// The store's descriptor.
    pub fd: OwnedFd,
    /// Owner of everything in it.
    pub owner: u32,
    /// Group of everything in it.
    pub group: u32,
    lock: Option<OwnedFd>,
}

impl Store {
    /// Open `dir`: a real directory, owner and group as given, mode
    /// exactly 0700, on a file system that survives a reboot.
    pub fn open(dir: &Path, owner: u32, group: u32) -> Result<Store, Fail> {
        let fd = rfs::open(
            dir,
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
        if st.st_uid != owner || st.st_gid != group || st.st_mode & 0o7777 != DIR_MODE {
            return Err(misplaced("owner_or_mode"));
        }
        let fs = rfs::fstatfs(&fd).map_err(|_| misplaced("unreadable"))?;
        #[allow(clippy::unnecessary_fallible_conversions, clippy::useless_conversion)]
        let kind = u64::try_from(fs.f_type).unwrap_or(0);
        if VOLATILE_FS.contains(&kind) {
            return Err(misplaced("volatile"));
        }
        Ok(Store {
            fd,
            owner,
            group,
            lock: None,
        })
    }

    /// Take the store's lock (`busy` when another run holds it).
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
            Err(Errno::WOULDBLOCK) => Err(Fail::with("busy", "store")),
            Err(_) => Err(misplaced("lock")),
        }
    }

    /// The free bytes for an unprivileged writer on the store's file
    /// system.
    pub fn free_bytes(&self) -> Result<u64, Fail> {
        let s = rfs::fstatvfs(&self.fd).map_err(|_| misplaced("statvfs"))?;
        Ok(s.f_bavail.saturating_mul(s.f_frsize))
    }
}

/// Open the directory `name` in `dir`: no link, owner `owner`, mode
/// exactly 0700. `Ok(None)` when missing.
pub fn open_dir_in<Fd: AsFd>(dir: Fd, name: &str, owner: u32) -> Result<Option<OwnedFd>, Fail> {
    let fd = match rfs::openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(_) => return Err(misplaced("subdir")),
    };
    let st = rfs::fstat(&fd).map_err(|_| misplaced("subdir"))?;
    if st.st_uid != owner || st.st_mode & 0o7777 != DIR_MODE {
        return Err(misplaced("subdir_owner_or_mode"));
    }
    Ok(Some(fd))
}

/// Make the directory `name` in `dir` (0700) and open it.
pub fn make_dir_in<Fd: AsFd>(dir: Fd, name: &str, owner: u32) -> Result<OwnedFd, Fail> {
    let dir = dir.as_fd();
    rfs::mkdirat(dir, name, Mode::from_raw_mode(DIR_MODE)).map_err(|_| write_failed("mkdir"))?;
    let fd = rfs::openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| write_failed("mkdir"))?;
    rfs::fchmod(&fd, Mode::from_raw_mode(DIR_MODE)).map_err(|_| write_failed("mkdir"))?;
    let st = rfs::fstat(&fd).map_err(|_| write_failed("mkdir"))?;
    if st.st_uid != owner {
        return Err(write_failed("mkdir_owner"));
    }
    Ok(fd)
}

/// Read the regular file `name` in `dir`: no link, owner `owner`, not
/// readable or writable by group or others, at most `max` bytes.
/// `Ok(None)` when missing.
pub fn read_in<Fd: AsFd>(
    dir: Fd,
    name: &str,
    owner: u32,
    max: u64,
) -> Result<Option<Vec<u8>>, Fail> {
    let bad = |d| Fail::with("ledger_invalid", d);
    let fd = match rfs::openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(_) => return Err(bad("open")),
    };
    let st = rfs::fstat(&fd).map_err(|_| bad("stat"))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
        || st.st_uid != owner
        || st.st_mode & 0o077 != 0
    {
        return Err(bad("owner_or_mode"));
    }
    let mut buf = Vec::new();
    std::fs::File::from(fd)
        .take(max + 1)
        .read_to_end(&mut buf)
        .map_err(|_| bad("read"))?;
    if buf.len() as u64 > max {
        return Err(bad("too_large"));
    }
    Ok(Some(buf))
}

/// Write `bytes` as `name` in `dir`, replacing it atomically, with the
/// owner, group and `mode` given.
pub fn write_atomic<Fd: AsFd>(
    dir: Fd,
    name: &str,
    bytes: &[u8],
    owner: u32,
    group: u32,
    mode: u32,
) -> Result<(), Fail> {
    let dir = dir.as_fd();
    let tmp = format!(".{name}.tmp");
    match rfs::unlinkat(dir, tmp.as_str(), AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => {}
        Err(_) => return Err(write_failed("tmp")),
    }
    let fd = rfs::openat(
        dir,
        tmp.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(FILE_MODE),
    )
    .map_err(|_| write_failed("create"))?;
    std::os::unix::fs::fchown(&fd, Some(owner), Some(group)).map_err(|_| write_failed("chown"))?;
    rfs::fchmod(&fd, Mode::from_raw_mode(mode)).map_err(|_| write_failed("chmod"))?;
    let mut f = std::fs::File::from(fd);
    f.write_all(bytes).map_err(|_| write_failed("write"))?;
    f.sync_all().map_err(|_| write_failed("sync"))?;
    drop(f);
    rfs::renameat(dir, tmp.as_str(), dir, name).map_err(|_| write_failed("rename"))?;
    rfs::fsync(dir).map_err(|_| write_failed("sync_dir"))
}

/// A new file being copied into the store: created `O_EXCL`, hashed as
/// it is written.
pub struct CopyFile {
    file: std::fs::File,
    hash: Sha256,
    len: u64,
    max: u64,
}

impl CopyFile {
    /// Create `name` in `dir` (mode 0600). At most `max` bytes may be
    /// written.
    pub fn create<Fd: AsFd>(dir: Fd, name: &str, max: u64) -> Result<CopyFile, Fail> {
        let fd = rfs::openat(
            dir,
            name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(FILE_MODE),
        )
        .map_err(|_| write_failed("create"))?;
        Ok(CopyFile {
            file: std::fs::File::from(fd),
            hash: Sha256::new(),
            len: 0,
            max,
        })
    }

    /// Copy everything `r` gives (at most the cap; more is `too_large`).
    pub fn copy_from(&mut self, r: &mut dyn Read) -> Result<(), &'static str> {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = match r.read(&mut buf) {
                Ok(0) => return Ok(()),
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return Err("read"),
            };
            self.len += n as u64;
            if self.len > self.max {
                return Err("too_large");
            }
            self.hash.update(&buf[..n]);
            self.file.write_all(&buf[..n]).map_err(|_| "write")?;
        }
    }

    /// Sync and return (SHA-256 hex, size).
    pub fn finish(self) -> Result<(String, u64), &'static str> {
        self.file.sync_all().map_err(|_| "sync")?;
        Ok((crate::hex(&self.hash.finalize()), self.len))
    }
}

/// Remove `name` in `dir` and what is below it (at most a few levels),
/// never following a link. Missing is fine.
pub fn remove_tree<Fd: AsFd>(dir: Fd, name: &str) -> Result<(), Fail> {
    fn rm(dir: &rustix::fd::BorrowedFd<'_>, name: &std::ffi::CStr, depth: usize) -> bool {
        let Ok(st) = rfs::statat(*dir, name, AtFlags::SYMLINK_NOFOLLOW) else {
            return false;
        };
        if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
            return rfs::unlinkat(*dir, name, AtFlags::empty()).is_ok();
        }
        if depth >= MAX_DEPTH {
            return false;
        }
        let Ok(sub) = rfs::openat(
            *dir,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            return false;
        };
        let Ok(names) = names_of(&sub) else {
            return false;
        };
        let subfd = sub.as_fd();
        let all = names.iter().all(|n| rm(&subfd, n, depth + 1));
        all && rfs::unlinkat(*dir, name, AtFlags::REMOVEDIR).is_ok()
    }
    let dir = dir.as_fd();
    let Ok(c) = std::ffi::CString::new(name) else {
        return Err(write_failed("remove"));
    };
    match rfs::statat(dir, c.as_c_str(), AtFlags::SYMLINK_NOFOLLOW) {
        Err(Errno::NOENT) => return Ok(()),
        Err(_) => return Err(write_failed("remove")),
        Ok(_) => {}
    }
    if rm(&dir, &c, 0) {
        rfs::fsync(dir).map_err(|_| write_failed("sync_dir"))
    } else {
        Err(write_failed("remove"))
    }
}

/// The names in a directory, `.` and `..` left out.
pub fn names_of<Fd: AsFd>(dir: Fd) -> Result<Vec<std::ffi::CString>, Errno> {
    let mut out = Vec::new();
    let mut d = rfs::Dir::read_from(dir)?;
    while let Some(e) = d.read() {
        let e = e?;
        let n = e.file_name();
        if n.to_bytes() != b"." && n.to_bytes() != b".." {
            out.push(n.to_owned());
        }
    }
    out.sort();
    Ok(out)
}

/// The bytes of the regular files below `dir` (a few levels deep).
pub fn usage<Fd: AsFd>(dir: Fd) -> u64 {
    fn walk(dir: rustix::fd::BorrowedFd<'_>, depth: usize) -> u64 {
        let Ok(names) = names_of(dir) else {
            return 0;
        };
        let mut sum = 0u64;
        for n in names {
            let Ok(st) = rfs::statat(dir, n.as_c_str(), AtFlags::SYMLINK_NOFOLLOW) else {
                continue;
            };
            match FileType::from_raw_mode(st.st_mode) {
                FileType::RegularFile => {
                    sum = sum.saturating_add(u64::try_from(st.st_size).unwrap_or(0));
                }
                FileType::Directory if depth < MAX_DEPTH => {
                    if let Ok(sub) = rfs::openat(
                        dir,
                        n.as_c_str(),
                        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                        Mode::empty(),
                    ) {
                        sum = sum.saturating_add(walk(sub.as_fd(), depth + 1));
                    }
                }
                _ => {}
            }
        }
        sum
    }
    walk(dir.as_fd(), 0)
}

/// The SHA-256 (hex) and size of the regular file `name` in `dir`, read
/// once as it streams: no link, owner `owner`, not readable or writable
/// by group or others, at most `max` bytes. `Ok(None)` when missing.
pub fn hash_in<Fd: AsFd>(
    dir: Fd,
    name: &str,
    owner: u32,
    max: u64,
) -> Result<Option<(String, u64)>, Fail> {
    let bad = |d| Fail::with("ledger_invalid", d);
    let fd = match rfs::openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(_) => return Err(bad("open")),
    };
    let st = rfs::fstat(&fd).map_err(|_| bad("stat"))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
        || st.st_uid != owner
        || st.st_mode & 0o077 != 0
    {
        return Err(bad("owner_or_mode"));
    }
    let mut f = std::fs::File::from(fd);
    let mut hash = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut len = 0u64;
    loop {
        let n = match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(bad("read")),
        };
        len += n as u64;
        if len > max {
            return Err(bad("too_large"));
        }
        hash.update(&buf[..n]);
    }
    Ok(Some((crate::hex(&hash.finalize()), len)))
}

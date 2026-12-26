// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Copying one conffile, reached one component at a time.
//!
//! The path comes only from dpkg's conffiles list (deb-conffiles(5)).
//! From the root directory, each directory component is opened with
//! `openat2(O_PATH | O_DIRECTORY, RESOLVE_NO_SYMLINKS |
//! RESOLVE_NO_MAGICLINKS)` and checked on its own descriptor: it must be
//! owned by root and not writable by group or others (else a service's
//! user could swap what is restored). A link anywhere (a merged-`/usr`
//! link such as `/lib` among them) refuses the path. The file itself is
//! opened from the last directory without following a link and must be
//! a regular file with one link, at most [`MAX_CONFFILE`] bytes; it is
//! read once, written to the store while hashed. A missing file is
//! recorded as missing (a restore then leaves the path alone).
//!
//! The restore side measures a path the same way ([`measure`]) and writes
//! a file back from the last directory's descriptor ([`write_back`]): a
//! fresh `O_EXCL` temporary name, then `fchown`, `fchmod`, `fsync`,
//! `renameat` over the conffile and an `fsync` of the directory.

use std::os::fd::{AsFd, OwnedFd};

use rustix::fs::{self as rfs, FileType, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;

use crate::store::CopyFile;

/// The largest conffile copied (1 MiB).
pub const MAX_CONFFILE: u64 = 1024 * 1024;
/// The most conffiles in one plan.
pub const MAX_CONFFILES: usize = 4096;

const NO_LINKS: ResolveFlags = ResolveFlags::NO_SYMLINKS.union(ResolveFlags::NO_MAGICLINKS);

/// What was found at a conffile path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    /// No file there.
    Missing,
    /// Copied.
    Copied {
        /// Owner.
        owner: u32,
        /// Group.
        group: u32,
        /// Permission bits.
        mode: u32,
        /// SHA-256 of the bytes.
        sha256: String,
        /// Size.
        size: u64,
    },
}

fn dir_ok(fd: &OwnedFd, owner: u32) -> Result<(), &'static str> {
    let st = rfs::fstat(fd).map_err(|_| "stat")?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
        return Err("not_directory");
    }
    if st.st_uid != owner || st.st_mode & 0o022 != 0 {
        return Err("dir_writable");
    }
    Ok(())
}

/// Open the directory that holds `path` (absolute), one component at a
/// time from `root`, each owned by `owner` and not writable by group or
/// others. Returns it and the last component.
pub fn open_parent<'p>(
    root: &OwnedFd,
    path: &'p str,
    owner: u32,
) -> Result<(OwnedFd, &'p str), &'static str> {
    let rel = path.strip_prefix('/').ok_or("not_absolute")?;
    let parts: Vec<&str> = rel.split('/').collect();
    if parts
        .iter()
        .any(|p| p.is_empty() || *p == "." || *p == "..")
    {
        return Err("bad_path");
    }
    let (last, dirs) = parts.split_last().ok_or("bad_path")?;
    dir_ok(root, owner)?;
    let mut cur = rfs::openat(
        root,
        ".",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| "open")?;
    for d in dirs {
        let next = pezate_safe_open::openat2(
            &cur,
            *d,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            NO_LINKS,
        )
        .map_err(|e| match e {
            Errno::LOOP => "link",
            Errno::NOENT => "missing_dir",
            _ => "open",
        })?;
        dir_ok(&next, owner)?;
        cur = next;
    }
    Ok((cur, last))
}

/// Copy the conffile `path` from `root` into `conf_dir` as `copy_name`.
pub fn copy(
    root: &OwnedFd,
    path: &str,
    owner: u32,
    conf_dir: &OwnedFd,
    copy_name: &str,
) -> Result<Found, &'static str> {
    let (dir, last) = match open_parent(root, path, owner) {
        Ok(x) => x,
        // A directory that is not there holds no file: nothing to keep.
        Err("missing_dir") => return Ok(Found::Missing),
        Err(e) => return Err(e),
    };
    let fd = match pezate_safe_open::openat2(
        &dir,
        last,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
        NO_LINKS,
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(Found::Missing),
        Err(Errno::LOOP) => return Err("link"),
        Err(_) => return Err("open"),
    };
    let st = rfs::fstat(&fd).map_err(|_| "stat")?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err("not_regular");
    }
    if st.st_nlink != 1 {
        return Err("hard_links");
    }
    let size = u64::try_from(st.st_size).map_err(|_| "stat")?;
    if size > MAX_CONFFILE {
        return Err("too_large");
    }
    let mut out =
        CopyFile::create(conf_dir.as_fd(), copy_name, MAX_CONFFILE).map_err(|_| "store")?;
    let mut f = std::fs::File::from(fd);
    out.copy_from(&mut f)?;
    let (sha256, len) = out.finish()?;
    Ok(Found::Copied {
        owner: st.st_uid,
        group: st.st_gid,
        mode: st.st_mode & 0o7777,
        sha256,
        size: len,
    })
}

/// The SHA-256 of the conffile at `path` now, reached as [`copy`] does;
/// `Ok(None)` when no file is there.
pub fn measure(root: &OwnedFd, path: &str, owner: u32) -> Result<Option<String>, &'static str> {
    let (dir, last) = match open_parent(root, path, owner) {
        Ok(x) => x,
        Err("missing_dir") => return Ok(None),
        Err(e) => return Err(e),
    };
    let fd = match pezate_safe_open::openat2(
        &dir,
        last,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
        NO_LINKS,
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(Errno::LOOP) => return Err("link"),
        Err(_) => return Err("open"),
    };
    let st = rfs::fstat(&fd).map_err(|_| "stat")?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err("not_regular");
    }
    if st.st_nlink != 1 {
        return Err("hard_links");
    }
    let mut buf = Vec::new();
    std::io::Read::read_to_end(
        &mut std::io::Read::take(std::fs::File::from(fd), MAX_CONFFILE + 1),
        &mut buf,
    )
    .map_err(|_| "read")?;
    if buf.len() as u64 > MAX_CONFFILE {
        return Err("too_large");
    }
    Ok(Some(pezate_apt_index::sha256_hex(&buf)))
}

/// The file mode bits a conffile may be given back.
const MODE_BITS: u32 = 0o7777;

/// Write `bytes` back at `path` with `uid`, `gid` and `mode`, reached as
/// [`copy`] does (see the module documentation). Every directory must
/// still be there; nothing is created but the file.
pub fn write_back(
    root: &OwnedFd,
    path: &str,
    owner: u32,
    bytes: &[u8],
    uid: u32,
    gid: u32,
    mode: u32,
) -> Result<(), &'static str> {
    let (dir, last) = open_parent(root, path, owner)?;
    // A real descriptor of the same directory, for the final fsync.
    let sync = rfs::openat(
        &dir,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| "open")?;
    let (a, b) = (
        rfs::fstat(&dir).map_err(|_| "stat")?,
        rfs::fstat(&sync).map_err(|_| "stat")?,
    );
    if (a.st_dev, a.st_ino) != (b.st_dev, b.st_ino) {
        return Err("dir_changed");
    }
    // What is there now must be a regular file or nothing.
    match rfs::statat(&dir, last, rustix::fs::AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile => {
            return Err("not_regular")
        }
        Ok(_) | Err(Errno::NOENT) => {}
        Err(_) => return Err("stat"),
    }
    let tmp = format!(".{last}.pezate-diffbackup");
    let create = || {
        rfs::openat(
            &dir,
            tmp.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
    };
    let fd = match create() {
        Ok(fd) => fd,
        Err(Errno::EXIST) => {
            rfs::unlinkat(&dir, tmp.as_str(), rustix::fs::AtFlags::empty()).map_err(|_| "tmp")?;
            create().map_err(|_| "create")?
        }
        Err(_) => return Err("create"),
    };
    let done = (|| {
        std::os::unix::fs::fchown(&fd, Some(uid), Some(gid)).map_err(|_| "chown")?;
        rfs::fchmod(&fd, Mode::from_raw_mode(mode & MODE_BITS)).map_err(|_| "chmod")?;
        let mut f = std::fs::File::from(fd);
        std::io::Write::write_all(&mut f, bytes).map_err(|_| "write")?;
        f.sync_all().map_err(|_| "sync")?;
        drop(f);
        rfs::renameat(&dir, tmp.as_str(), &dir, last).map_err(|_| "rename")
    })();
    if let Err(e) = done {
        let _ = rfs::unlinkat(&dir, tmp.as_str(), rustix::fs::AtFlags::empty());
        return Err(e);
    }
    rfs::fsync(&sync).map_err(|_| "sync_dir")
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Opening the executor's log directory and its files for `pezate audit`,
//! and the planner's log for `pezate audit --planner`.
//!
//! Nothing here looks at a path and then opens it again by name:
//!
//! - the directory is opened through [`pezate_safe_open::openat2`] with
//!   `RESOLVE_NO_SYMLINKS` (no link in any component) and checked on that
//!   descriptor: a directory, owned by the executor's user, not writable
//!   by group or others, of the `pezate-admin` group with the setgid bit;
//! - its entries are listed from the same descriptor, with a limit on how
//!   many are looked at;
//! - each log file is opened below that descriptor with
//!   `O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC` (a link is refused, a
//!   FIFO or device put in its place cannot block or take the terminal),
//!   checked with `fstat` (a regular file, the owner, not writable by group
//!   or others, the size) and read from that descriptor, at most the limit
//!   plus one byte.

use std::ffi::OsStr;
use std::io::Read;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use rustix::fs::{FileType, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;

/// Who must own what: the executor's user owns the directory and the
/// files; the directory's group is `pezate-admin`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Owners {
    /// The executor's uid.
    pub uid: u32,
    /// The `pezate-admin` gid.
    pub gid: u32,
}

/// How a file below the directory is resolved: no link anywhere.
const NO_LINKS: ResolveFlags = ResolveFlags::NO_SYMLINKS
    .union(ResolveFlags::NO_MAGICLINKS)
    .union(ResolveFlags::BENEATH);

/// How the directory itself is resolved from `/` (or the working
/// directory): no link in any component.
const DIR_NO_LINKS: ResolveFlags = ResolveFlags::NO_SYMLINKS.union(ResolveFlags::NO_MAGICLINKS);

const S_ISGID: u32 = 0o2000;

fn errno_code(e: Errno, missing: &'static str) -> &'static str {
    match e {
        Errno::NOENT => missing,
        Errno::LOOP => "link",
        Errno::NOTDIR => "not_directory",
        Errno::ACCESS | Errno::PERM => "permission",
        _ => "unreadable",
    }
}

/// Open the log directory and check it on the descriptor. Gives the
/// descriptor and the directory's owner uid as `fstat` saw it.
pub(crate) fn open_dir(path: &Path, o: &Owners) -> Result<(OwnedFd, u32), &'static str> {
    let (fd, st) = open_owned_dir(path, o.uid)?;
    if st.st_gid != o.gid || st.st_mode & S_ISGID == 0 {
        return Err("wrong_group");
    }
    Ok((fd, st.st_uid))
}

/// Open a directory without following a link in any component, and check
/// on the descriptor that it is a directory owned by `uid` and not
/// writable by group or others. The planner's state directory, which
/// holds its log, is checked so; [`open_dir`] adds the group rule of the
/// executor's log directory.
pub(crate) fn open_owned_dir(
    path: &Path,
    uid: u32,
) -> Result<(OwnedFd, rustix::fs::Stat), &'static str> {
    // openat2's walk fallback refuses an absolute path, so start at `/`
    // (or `.`) and resolve the rest as a relative path.
    let (start, rel): (&str, PathBuf) = if path.is_absolute() {
        let rel: PathBuf = path
            .components()
            .filter(|c| !matches!(c, Component::RootDir))
            .collect();
        ("/", rel)
    } else {
        (".", path.to_path_buf())
    };
    let rel = if rel.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        rel
    };
    let base = rustix::fs::open(
        start,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| errno_code(e, "log_dir_missing"))?;
    let fd = pezate_safe_open::openat2(
        &base,
        &rel,
        // No O_NOFOLLOW here: with it a link at the last component is
        // ENOTDIR; without it RESOLVE_NO_SYMLINKS refuses it as ELOOP
        // (`link`), as it does a link in any other component.
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        DIR_NO_LINKS,
    )
    .map_err(|e| errno_code(e, "log_dir_missing"))?;
    let st = rustix::fs::fstat(&fd).map_err(|e| errno_code(e, "unreadable"))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
        return Err("not_directory");
    }
    if st.st_uid != uid {
        return Err("wrong_owner");
    }
    if st.st_mode & 0o022 != 0 {
        return Err("writable_by_others");
    }
    Ok((fd, st))
}

/// What the directory holds.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Listing {
    /// The rotation numbers of the log files, sorted (0 is `audit.jsonl`).
    pub gens: Vec<u32>,
    /// Entries whose name is not a log file's.
    pub unexpected: u64,
}

/// List the directory: at most `max_entries` entries are looked at, and
/// at most `max_files` log files kept.
pub(crate) fn list(
    dir: &OwnedFd,
    max_entries: usize,
    max_files: usize,
) -> Result<Listing, &'static str> {
    let d = rustix::fs::Dir::read_from(dir).map_err(|e| errno_code(e, "unreadable"))?;
    let mut out = Listing::default();
    let mut seen = 0usize;
    for e in d {
        let e = e.map_err(|e| errno_code(e, "unreadable"))?;
        let name = e.file_name().to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        seen += 1;
        if seen > max_entries {
            return Err("too_many_entries");
        }
        match std::str::from_utf8(name)
            .ok()
            .and_then(super::log_generation)
        {
            Some(g) => {
                if out.gens.len() >= max_files {
                    return Err("too_many_files");
                }
                out.gens.push(g);
            }
            None => out.unexpected += 1,
        }
    }
    out.gens.sort_unstable();
    Ok(out)
}

/// Read the log file `name` below `dir`, which `uid` must own: at most
/// `max` bytes.
pub(crate) fn read_file(
    dir: &OwnedFd,
    name: &str,
    uid: u32,
    max: u64,
) -> Result<Vec<u8>, &'static str> {
    let fd = pezate_safe_open::openat2(
        dir,
        OsStr::from_bytes(name.as_bytes()),
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
        NO_LINKS,
    )
    // Listed a moment ago and gone now: it was replaced.
    .map_err(|e| errno_code(e, "replaced"))?;
    let file = std::fs::File::from(fd);
    let m = file.metadata().map_err(|_| "unreadable")?;
    if !m.file_type().is_file() {
        return Err("not_regular_file");
    }
    if m.uid() != uid {
        return Err("wrong_owner");
    }
    if m.mode() & 0o022 != 0 {
        return Err("writable_by_others");
    }
    if m.len() > max {
        return Err("too_large");
    }
    let mut buf = Vec::new();
    file.take(max.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                "permission"
            } else {
                "unreadable"
            }
        })?;
    if buf.len() as u64 > max {
        return Err("too_large");
    }
    Ok(buf)
}

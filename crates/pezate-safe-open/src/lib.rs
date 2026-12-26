// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Opening a path without following links: `openat2`, and when it answers
//! `ENOSYS`, a walk one component at a time with the same protections.
//!
//! # Why the walk exists
//!
//! systemd's `RestrictSUIDSGID=yes` (and `DynamicUser=yes`, which implies
//! it) installs a seccomp filter that cannot look inside `openat2`'s
//! `open_how`, so it answers every `openat2` with `ENOSYS` and expects the
//! caller to use `openat` instead. Every pezate service keeps that line.
//! Dropping it, or falling back to a plain `openat` that follows links,
//! were both rejected by the security review; the walk below is the
//! fallback, and it is taken only on `ENOSYS`.
//!
//! # The walk
//!
//! From the given directory descriptor:
//!
//! - the path must be relative; every component must be a plain name (not
//!   empty, not `.`, not `..`). The only exception is the whole path `.`,
//!   which opens the starting directory itself;
//! - every component but the last is opened with
//!   `O_PATH | O_NOFOLLOW | O_CLOEXEC` and checked on the descriptor with
//!   `fstat`: a link is `ELOOP`, anything but a directory is `ENOTDIR`
//!   (the codes `openat2` gives for the same tree);
//! - the last component is opened with the caller's flags plus
//!   `O_NOFOLLOW`. When the caller did not ask for `O_NOFOLLOW` (so that
//!   `openat2` would have tried to follow a link there and refused it with
//!   `ELOOP`), a link there is `ELOOP` too.
//!
//! # The resolve flags
//!
//! | flag | in the walk |
//! |---|---|
//! | `RESOLVE_NO_SYMLINKS` | required: no link is followed in any component |
//! | `RESOLVE_NO_MAGICLINKS` | implied by the above (a magic link is a link) |
//! | `RESOLVE_BENEATH` | an absolute path and `..` are refused (`EXDEV`) |
//! | `RESOLVE_NO_XDEV` | not supported: the walk answers `ENOSYS` |
//! | `RESOLVE_IN_ROOT` | not supported: the walk answers `ENOSYS` |
//! | `RESOLVE_CACHED` | not supported: the walk answers `ENOSYS` |
//!
//! Without `RESOLVE_NO_SYMLINKS`, `openat2` would follow ordinary links
//! and the walk would be stricter than asked, so it is not used: the
//! caller gets the `ENOSYS` and refuses as before. `RESOLVE_NO_XDEV`
//! cannot be honoured exactly by comparing `st_dev` (a bind mount of the
//! same file system has the same device), so it is refused too.
//!
//! The walk is stricter than `openat2` in two places, never weaker: `..`
//! and empty or `.` components are refused even where `openat2` would
//! resolve them below the start, and an absolute path is refused even
//! without `RESOLVE_BENEATH`. pezate's callers never pass such paths.
//!
//! # os-release
//!
//! [`os_release::read_os_release`] reads `/etc/os-release`, or
//! `/usr/lib/os-release` when the first is a link or missing, with these
//! opens and root ownership checks; the planner and the collector share it.
//!
//! # Reporting
//!
//! [`fallback_used`] is true once any call in this process took the walk
//! because `openat2` answered `ENOSYS`; each component then tells
//! `openat2_fallback` once: the executor in its `status` warnings, the
//! planner, the collector and the notifier as an audit event, `pezate-config-apply` as a
//! note on stderr. `ENOSYS` is checked on every call (no cache): a
//! process that has `openat2` never walks. Nothing outside this crate's
//! own unit tests can force the walk.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use rustix::fs::{self as rfs, AtFlags, FileType, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;

pub mod os_release;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_os_release;

/// The code components report once [`fallback_used`] is true.
pub const FALLBACK_CODE: &str = "openat2_fallback";

static FALLBACK: AtomicBool = AtomicBool::new(false);

/// Whether any call in this process opened a path by the walk because
/// `openat2` answered `ENOSYS`.
pub fn fallback_used() -> bool {
    FALLBACK.load(Ordering::Relaxed)
}

/// How a path was opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// By `openat2`.
    Openat2,
    /// By the component walk ([`walk`]), after `openat2` answered `ENOSYS`.
    Walk,
}

/// The resolve flags the walk honours exactly.
const SUPPORTED: ResolveFlags = ResolveFlags::NO_SYMLINKS
    .union(ResolveFlags::NO_MAGICLINKS)
    .union(ResolveFlags::BENEATH);

/// Whether the walk can stand in for `openat2` with `resolve`.
pub fn walk_supports(resolve: ResolveFlags) -> bool {
    resolve.contains(ResolveFlags::NO_SYMLINKS) && SUPPORTED.contains(resolve)
}

#[cfg(test)]
thread_local! {
    /// Tests only: answer `ENOSYS` instead of calling `openat2`, as the
    /// seccomp filter of `RestrictSUIDSGID=yes` does.
    static FORCE_NOSYS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
fn force_nosys(on: bool) {
    FORCE_NOSYS.with(|f| f.set(on));
}

fn raw_openat2(
    dirfd: BorrowedFd<'_>,
    path: &Path,
    flags: OFlags,
    mode: Mode,
    resolve: ResolveFlags,
) -> Result<OwnedFd, Errno> {
    #[cfg(test)]
    if FORCE_NOSYS.with(|f| f.get()) {
        return Err(Errno::NOSYS);
    }
    rfs::openat2(dirfd, path, flags, mode, resolve)
}

/// `openat2(dirfd, path, flags, mode, resolve)`; on `ENOSYS` only, and only
/// when [`walk_supports`] `resolve`, the [`walk`] instead. Every other
/// error, and `ENOSYS` for flags the walk does not support, is returned
/// unchanged.
pub fn openat2<Fd: AsFd, P: AsRef<Path>>(
    dirfd: Fd,
    path: P,
    flags: OFlags,
    mode: Mode,
    resolve: ResolveFlags,
) -> Result<OwnedFd, Errno> {
    openat2_route(dirfd, path, flags, mode, resolve).map(|(fd, _)| fd)
}

/// [`openat2`], also telling which way the path was opened.
pub fn openat2_route<Fd: AsFd, P: AsRef<Path>>(
    dirfd: Fd,
    path: P,
    flags: OFlags,
    mode: Mode,
    resolve: ResolveFlags,
) -> Result<(OwnedFd, Route), Errno> {
    let (dirfd, path) = (dirfd.as_fd(), path.as_ref());
    match raw_openat2(dirfd, path, flags, mode, resolve) {
        Err(Errno::NOSYS) if walk_supports(resolve) => {
            FALLBACK.store(true, Ordering::Relaxed);
            walk(dirfd, path, flags, mode, resolve).map(|fd| (fd, Route::Walk))
        }
        r => r.map(|fd| (fd, Route::Openat2)),
    }
}

/// Open `path` under `dirfd` one component at a time, as described in the
/// crate documentation. `ENOSYS` when [`walk_supports`] is false for
/// `resolve`.
pub fn walk<Fd: AsFd, P: AsRef<Path>>(
    dirfd: Fd,
    path: P,
    flags: OFlags,
    mode: Mode,
    resolve: ResolveFlags,
) -> Result<OwnedFd, Errno> {
    if !walk_supports(resolve) {
        return Err(Errno::NOSYS);
    }
    let start = dirfd.as_fd();
    let bytes = path.as_ref().as_os_str().as_bytes();
    if bytes.is_empty() {
        // As openat2 and openat: an empty path names nothing.
        return Err(Errno::NOENT);
    }
    if bytes.starts_with(b"/") {
        // RESOLVE_BENEATH answers an absolute path with EXDEV; without it
        // the walk refuses all the same (it only goes down from dirfd).
        return Err(Errno::XDEV);
    }
    let parts: Vec<&[u8]> = if bytes == b"." {
        vec![b"."]
    } else {
        let parts: Vec<&[u8]> = bytes.split(|b| *b == b'/').collect();
        for p in &parts {
            if *p == b".." {
                return Err(Errno::XDEV);
            }
            if p.is_empty() || *p == b"." {
                return Err(Errno::INVAL);
            }
        }
        parts
    };
    let Some((last, dirs)) = parts.split_last() else {
        return Err(Errno::NOENT);
    };
    let mut cur: Option<OwnedFd> = None;
    for d in dirs {
        let at = cur.as_ref().map_or(start, |f| f.as_fd());
        // O_PATH with O_NOFOLLOW opens a link itself instead of following
        // it, so the type is checked on the descriptor (no race).
        let fd = rfs::openat(
            at,
            std::ffi::OsStr::from_bytes(d),
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        match FileType::from_raw_mode(rfs::fstat(&fd)?.st_mode) {
            FileType::Directory => {}
            FileType::Symlink => return Err(Errno::LOOP),
            _ => return Err(Errno::NOTDIR),
        }
        cur = Some(fd);
    }
    let at = cur.as_ref().map_or(start, |f| f.as_fd());
    open_last(at, std::ffi::OsStr::from_bytes(last), flags, mode)
}

/// The last component, with the caller's flags plus `O_NOFOLLOW`.
fn open_last(
    at: BorrowedFd<'_>,
    name: &std::ffi::OsStr,
    flags: OFlags,
    mode: Mode,
) -> Result<OwnedFd, Errno> {
    // O_CREAT | O_EXCL never follows a link, as O_NOFOLLOW.
    let no_follow_asked =
        flags.contains(OFlags::NOFOLLOW) || flags.contains(OFlags::CREATE | OFlags::EXCL);
    let is_link = |r: Result<rfs::Stat, Errno>| {
        r.is_ok_and(|st| FileType::from_raw_mode(st.st_mode) == FileType::Symlink)
    };
    match rfs::openat(at, name, flags | OFlags::NOFOLLOW, mode) {
        // O_PATH | O_NOFOLLOW gives the link itself; openat2 would have
        // tried to follow it and refused.
        Ok(fd) if !no_follow_asked && flags.contains(OFlags::PATH) => {
            if is_link(rfs::fstat(&fd)) {
                Err(Errno::LOOP)
            } else {
                Ok(fd)
            }
        }
        Ok(fd) => Ok(fd),
        // O_DIRECTORY | O_NOFOLLOW makes a link ENOTDIR; openat2 would
        // have refused it as a link. Only the code is chosen here: both
        // are refusals.
        Err(Errno::NOTDIR) if !no_follow_asked => {
            if is_link(rfs::statat(at, name, AtFlags::SYMLINK_NOFOLLOW)) {
                Err(Errno::LOOP)
            } else {
                Err(Errno::NOTDIR)
            }
        }
        Err(e) => Err(e),
    }
}

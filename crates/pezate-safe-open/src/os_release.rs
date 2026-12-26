// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Reading the `os-release` file as os-release(5) says to find it, without
//! following links, for every component that needs the running release
//! (the planner's `--feed-dir` and the collector's OS support fact).
//!
//! `etc/os-release` below `root` (`/` in production) is read; when it is a
//! symbolic link or missing, `usr/lib/os-release` is read instead. On
//! Debian, Ubuntu and Fedora `/etc/os-release` is a link to
//! `../usr/lib/os-release`: the link itself is never followed and its
//! target is never read, so no file other than these two is ever opened.
//!
//! Each candidate is opened with [`crate::openat2`] (so the component walk
//! is used where `openat2` answers `ENOSYS`):
//!
//! - its directory (`etc`, `usr/lib`) below `root` with
//!   `RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_BENEATH`, so no
//!   middle component may be a link;
//! - then, on that open directory: a directory, owned by `owner`, not
//!   writable by group or others (otherwise someone else could have put a
//!   hard link to another file there under the name `os-release`);
//! - the file below that directory with the same flags and `O_NOFOLLOW`
//!   (and `O_NONBLOCK`, so a FIFO cannot block the open);
//! - then, on the open descriptor: a regular file, owned by `owner` (root,
//!   uid 0, in production), not writable by group or others, at most `max`
//!   bytes.
//!
//! Anything else is refused with one of the stable codes below and nothing
//! further is looked at: only a link or nothing at `etc/os-release` sends
//! the reader on to `usr/lib/os-release`. `root` itself is opened as given
//! (it is a fixed path, `/`, outside tests). The values inside are checked
//! by each caller.

use std::io::Read;
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;

use rustix::fs::{self as rfs, FileType, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;

/// The first place looked at, below the root.
pub const ETC_OS_RELEASE: &str = "etc/os-release";
/// The place looked at when [`ETC_OS_RELEASE`] is a link or missing.
pub const USR_LIB_OS_RELEASE: &str = "usr/lib/os-release";
/// The size cap the callers use, in bytes.
pub const MAX_OS_RELEASE_BYTES: u64 = 64 * 1024;

/// Neither file exists.
pub const MISSING: &str = "os_release_missing";
/// `usr/lib/os-release` is a link, or a directory on the way to either
/// file is one.
pub const LINK: &str = "os_release_link";
/// The file read is not a regular file.
pub const NOT_FILE: &str = "os_release_not_file";
/// The file read, or the directory holding it, is not owned by the
/// expected owner (root).
pub const WRONG_OWNER: &str = "os_release_wrong_owner";
/// The file read, or the directory holding it, is writable by group or
/// others.
pub const WRITABLE: &str = "os_release_writable";
/// The file read is larger than the cap.
pub const TOO_LARGE: &str = "os_release_too_large";
/// Any other failure to open or read it (including a directory on the
/// way that is not one).
pub const UNREADABLE: &str = "os_release_unreadable";

/// Every code [`read_os_release`] returns.
pub const CODES: &[&str] = &[
    MISSING,
    LINK,
    NOT_FILE,
    WRONG_OWNER,
    WRITABLE,
    TOO_LARGE,
    UNREADABLE,
];

/// The file that was read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsReleaseFile {
    /// [`ETC_OS_RELEASE`] or [`USR_LIB_OS_RELEASE`], below the root.
    pub path: &'static str,
    /// Its bytes, at most the cap.
    pub bytes: Vec<u8>,
}

const NO_LINKS: ResolveFlags = ResolveFlags::NO_SYMLINKS
    .union(ResolveFlags::NO_MAGICLINKS)
    .union(ResolveFlags::BENEATH);

/// Why one candidate was not read.
enum Miss {
    Missing,
    Link,
    Refused(&'static str),
}

fn read_one<Fd: AsFd>(
    root: Fd,
    dir: &str,
    name: &str,
    owner: u32,
    max: u64,
) -> Result<Vec<u8>, Miss> {
    let parent: OwnedFd = crate::openat2(
        &root,
        dir,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        NO_LINKS,
    )
    .map_err(|e| match e {
        Errno::NOENT => Miss::Missing,
        Errno::LOOP => Miss::Refused(LINK),
        _ => Miss::Refused(UNREADABLE),
    })?;
    // The directory holding the file must be root's alone, checked on the
    // open descriptor before anything in it is opened.
    let dst = rfs::fstat(&parent).map_err(|_| Miss::Refused(UNREADABLE))?;
    if FileType::from_raw_mode(dst.st_mode) != FileType::Directory {
        return Err(Miss::Refused(UNREADABLE));
    }
    if dst.st_uid != owner {
        return Err(Miss::Refused(WRONG_OWNER));
    }
    if dst.st_mode & 0o022 != 0 {
        return Err(Miss::Refused(WRITABLE));
    }
    // One component with O_NOFOLLOW: ELOOP means the name is a link.
    let fd = crate::openat2(
        &parent,
        name,
        OFlags::RDONLY | OFlags::NOCTTY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        NO_LINKS,
    )
    .map_err(|e| match e {
        Errno::NOENT => Miss::Missing,
        Errno::LOOP => Miss::Link,
        _ => Miss::Refused(UNREADABLE),
    })?;
    let st = rfs::fstat(&fd).map_err(|_| Miss::Refused(UNREADABLE))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(Miss::Refused(NOT_FILE));
    }
    if st.st_uid != owner {
        return Err(Miss::Refused(WRONG_OWNER));
    }
    if st.st_mode & 0o022 != 0 {
        return Err(Miss::Refused(WRITABLE));
    }
    if u64::try_from(st.st_size).map_or(true, |n| n > max) {
        return Err(Miss::Refused(TOO_LARGE));
    }
    let mut buf = Vec::new();
    std::fs::File::from(fd)
        .take(max.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|_| Miss::Refused(UNREADABLE))?;
    if buf.len() as u64 > max {
        return Err(Miss::Refused(TOO_LARGE));
    }
    Ok(buf)
}

/// Read the `os-release` file below `root` (see the module
/// documentation): [`ETC_OS_RELEASE`], or [`USR_LIB_OS_RELEASE`] when the
/// first is a link or missing. `owner` is the uid both must belong to
/// (0 in production; tests give their own). `Err` is one of [`CODES`].
pub fn read_os_release(root: &Path, owner: u32, max: u64) -> Result<OsReleaseFile, &'static str> {
    let root = rfs::open(
        root,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| match e {
        Errno::NOENT => MISSING,
        _ => UNREADABLE,
    })?;
    match read_one(&root, "etc", "os-release", owner, max) {
        Ok(bytes) => {
            return Ok(OsReleaseFile {
                path: ETC_OS_RELEASE,
                bytes,
            })
        }
        Err(Miss::Missing | Miss::Link) => {}
        Err(Miss::Refused(code)) => return Err(code),
    }
    match read_one(&root, "usr/lib", "os-release", owner, max) {
        Ok(bytes) => Ok(OsReleaseFile {
            path: USR_LIB_OS_RELEASE,
            bytes,
        }),
        Err(Miss::Missing) => Err(MISSING),
        Err(Miss::Link) => Err(LINK),
        Err(Miss::Refused(code)) => Err(code),
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Read a file once, with these checks: opened without following a link
//! in any component (`openat2` with `RESOLVE_NO_SYMLINKS`, or the equally
//! strict walk of `pezate-safe-open`), and with `O_NOFOLLOW` on the last one;
//! checked on the open descriptor to be a regular file of the expected
//! owner that group and others cannot write; read to the end under a size
//! cap. The returned bytes are the only copy the caller uses.

use std::io::Read;
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;

use rustix::fs::{self as rfs, FileType, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;

const NO_LINKS: ResolveFlags = ResolveFlags::NO_SYMLINKS.union(ResolveFlags::NO_MAGICLINKS);

/// Why a file was not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Problem {
    /// It does not exist.
    Missing,
    /// It, or a directory above it, is a symbolic link.
    Link,
    /// Not a regular file (or, for a directory, not a directory).
    NotRegular,
    /// Not owned by the expected user.
    WrongOwner,
    /// Not of the expected group (only when a group is asked for).
    WrongGroup,
    /// Writable by group or others.
    Writable,
    /// Not the exact permission set asked for.
    WrongMode,
    /// Larger than the cap.
    TooLarge,
    /// Any other error.
    Io,
}

impl Problem {
    /// A fixed word.
    pub fn word(self) -> &'static str {
        match self {
            Problem::Missing => "missing",
            Problem::Link => "link",
            Problem::NotRegular => "not_regular",
            Problem::WrongOwner => "wrong_owner",
            Problem::WrongGroup => "wrong_group",
            Problem::Writable => "writable",
            Problem::WrongMode => "wrong_mode",
            Problem::TooLarge => "too_large",
            Problem::Io => "unreadable",
        }
    }
}

fn map_open(e: Errno) -> Problem {
    match e {
        Errno::NOENT => Problem::Missing,
        Errno::LOOP => Problem::Link,
        Errno::NOTDIR => Problem::NotRegular,
        _ => Problem::Io,
    }
}

fn relative(path: &Path) -> Result<&Path, Problem> {
    path.strip_prefix("/").map_err(|_| Problem::Io)
}

fn open_root() -> Result<OwnedFd, Problem> {
    rfs::open(
        "/",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| Problem::Io)
}

/// Open the directory at the absolute `path` for reading its entries,
/// with no link in any component, and check that it is a directory of
/// `owner` that group and others cannot write. `exact_mode`, when given,
/// is the whole permission set it must have (as `0o700`).
pub fn open_dir(path: &Path, owner: u32, exact_mode: Option<u32>) -> Result<OwnedFd, Problem> {
    open_dir_of(path, owner, None, exact_mode)
}

/// [`open_dir`], and when `group` is given, the directory's group must
/// be that gid too ([`Problem::WrongGroup`] otherwise).
pub fn open_dir_of(
    path: &Path,
    owner: u32,
    group: Option<u32>,
    exact_mode: Option<u32>,
) -> Result<OwnedFd, Problem> {
    let root = open_root()?;
    let rel = relative(path)?;
    let fd = if rel.as_os_str().is_empty() {
        rfs::open(
            "/",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(map_open)?
    } else {
        pezate_safe_open::openat2(
            &root,
            rel,
            // No O_DIRECTORY: with it a link at the end answers ENOTDIR
            // instead of ELOOP. The type is checked on the descriptor.
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
            NO_LINKS,
        )
        .map_err(map_open)?
    };
    check_dir(fd, owner, group, exact_mode)
}

/// Open `name` (one component) in directory `dir` as a directory, with
/// no link, and check it as [`open_dir`] does.
pub fn open_dir_in<Fd: AsFd>(
    dir: Fd,
    name: &[u8],
    owner: u32,
    exact_mode: Option<u32>,
) -> Result<OwnedFd, Problem> {
    open_dir_in_of(dir, name, owner, None, exact_mode)
}

/// [`open_dir_in`] with the group check of [`open_dir_of`].
pub fn open_dir_in_of<Fd: AsFd>(
    dir: Fd,
    name: &[u8],
    owner: u32,
    group: Option<u32>,
    exact_mode: Option<u32>,
) -> Result<OwnedFd, Problem> {
    use std::os::unix::ffi::OsStrExt;
    if name.is_empty() || name.contains(&b'/') || name == b"." || name == b".." {
        return Err(Problem::Io);
    }
    let fd = pezate_safe_open::openat2(
        dir,
        std::ffi::OsStr::from_bytes(name),
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        NO_LINKS,
    )
    .map_err(map_open)?;
    check_dir(fd, owner, group, exact_mode)
}

fn check_dir(
    fd: OwnedFd,
    owner: u32,
    group: Option<u32>,
    exact_mode: Option<u32>,
) -> Result<OwnedFd, Problem> {
    let st = rfs::fstat(&fd).map_err(|_| Problem::Io)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
        return Err(Problem::NotRegular);
    }
    if st.st_uid != owner {
        return Err(Problem::WrongOwner);
    }
    if group.is_some_and(|g| st.st_gid != g) {
        return Err(Problem::WrongGroup);
    }
    if st.st_mode & 0o022 != 0 {
        return Err(Problem::Writable);
    }
    if let Some(m) = exact_mode {
        if st.st_mode & 0o7777 != m {
            return Err(Problem::WrongMode);
        }
    }
    Ok(fd)
}

/// Whether the directory `dir` has no entry but `.` and `..`. At most a
/// few entries are read.
pub fn dir_is_empty<Fd: AsFd>(dir: Fd) -> Result<bool, Problem> {
    let mut d = rfs::Dir::read_from(dir).map_err(|_| Problem::Io)?;
    while let Some(e) = d.read() {
        let e = e.map_err(|_| Problem::Io)?;
        let n = e.file_name().to_bytes();
        if n != b"." && n != b".." {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The names in directory `dir` (not `.` and `..`), at most `max`;
/// more is [`Problem::TooLarge`]. Names are raw bytes.
pub fn dir_names<Fd: AsFd>(dir: Fd, max: usize) -> Result<Vec<Vec<u8>>, Problem> {
    let mut d = rfs::Dir::read_from(dir).map_err(|_| Problem::Io)?;
    let mut out = Vec::new();
    while let Some(e) = d.read() {
        let e = e.map_err(|_| Problem::Io)?;
        let n = e.file_name().to_bytes();
        if n == b"." || n == b".." {
            continue;
        }
        if out.len() >= max {
            return Err(Problem::TooLarge);
        }
        out.push(n.to_vec());
    }
    out.sort();
    Ok(out)
}

/// Read `name` (one component) in directory `dir` as described in the
/// module documentation, at most `max` bytes.
pub fn read_in<Fd: AsFd>(dir: Fd, name: &[u8], owner: u32, max: u64) -> Result<Vec<u8>, Problem> {
    use std::os::unix::ffi::OsStrExt;
    if name.is_empty() || name.contains(&b'/') || name == b"." || name == b".." {
        return Err(Problem::Io);
    }
    let fd = pezate_safe_open::openat2(
        dir,
        std::ffi::OsStr::from_bytes(name),
        OFlags::RDONLY | OFlags::NOCTTY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        NO_LINKS,
    )
    .map_err(map_open)?;
    read_fd(fd, owner, max)
}

/// Read the file at the absolute `path` as described in the module
/// documentation, at most `max` bytes.
pub fn read_path(path: &Path, owner: u32, max: u64) -> Result<Vec<u8>, Problem> {
    let root = open_root()?;
    let rel = relative(path)?;
    let fd = pezate_safe_open::openat2(
        &root,
        rel,
        OFlags::RDONLY | OFlags::NOCTTY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        NO_LINKS,
    )
    .map_err(map_open)?;
    read_fd(fd, owner, max)
}

/// Check, without reading it, the file at the absolute `path` as the
/// module documentation describes (no link in any component, a regular
/// file of `owner` that group and others cannot write).
pub fn check_path(path: &Path, owner: u32) -> Result<(), Problem> {
    let root = open_root()?;
    let rel = relative(path)?;
    let fd = pezate_safe_open::openat2(
        &root,
        rel,
        OFlags::PATH | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        NO_LINKS,
    )
    .map_err(map_open)?;
    let st = rfs::fstat(&fd).map_err(|_| Problem::Io)?;
    // `O_PATH | O_NOFOLLOW` opens a link at the end as the link itself.
    match FileType::from_raw_mode(st.st_mode) {
        FileType::RegularFile => {}
        FileType::Symlink => return Err(Problem::Link),
        _ => return Err(Problem::NotRegular),
    }
    if st.st_uid != owner {
        return Err(Problem::WrongOwner);
    }
    if st.st_mode & 0o022 != 0 {
        return Err(Problem::Writable);
    }
    Ok(())
}

fn read_fd(fd: OwnedFd, owner: u32, max: u64) -> Result<Vec<u8>, Problem> {
    let st = rfs::fstat(&fd).map_err(|_| Problem::Io)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(Problem::NotRegular);
    }
    if st.st_uid != owner {
        return Err(Problem::WrongOwner);
    }
    if st.st_mode & 0o022 != 0 {
        return Err(Problem::Writable);
    }
    if u64::try_from(st.st_size).map_or(true, |n| n > max) {
        return Err(Problem::TooLarge);
    }
    let mut buf = Vec::new();
    std::fs::File::from(fd)
        .take(max.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|_| Problem::Io)?;
    if buf.len() as u64 > max {
        return Err(Problem::TooLarge);
    }
    Ok(buf)
}

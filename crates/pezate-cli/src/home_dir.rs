// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The way from a uid to its `~/.config/pezate`, walked without
//! following a link. The default approval key ([`crate::default_key`])
//! is found this way.
//!
//! The home directory is the `pw_dir` of the uid's entry in
//! `/etc/passwd` (what getpwuid(3) would give; passwd(5):
//! `name:password:UID:GID:GECOS:directory:shell`). The `HOME` variable is
//! never read: a variable set by whoever started the command does not
//! choose the directory. Users known only through another name service
//! (no line in `/etc/passwd`) have no directory here.
//!
//! The directories are opened one at a time: `pw_dir` itself with
//! `O_PATH | O_NOFOLLOW` (open(2); a link there is refused), then each
//! directory below it from the one before with `openat2(2)` and
//! `RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_BENEATH`. Each
//! directory descriptor is checked with fstat(2): a directory owned by
//! the uid or by root, not writable by group or others. So nobody but
//! that person and root can replace what is below the last descriptor.

use std::ffi::OsStr;
use std::io::Read;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use rustix::fs::{FileType, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;

/// The user database read for `pw_dir`.
pub const PASSWD: &str = "/etc/passwd";
/// Most bytes of [`PASSWD`] read.
pub const MAX_PASSWD: u64 = 1 << 20;

/// The resolve flags of every open below a directory descriptor.
pub const NO_LINKS: ResolveFlags = ResolveFlags::NO_SYMLINKS
    .union(ResolveFlags::NO_MAGICLINKS)
    .union(ResolveFlags::BENEATH);

/// Whose directories, and who else may own them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Owner {
    /// The person's uid.
    pub uid: u32,
    /// Root's uid: the one other owner allowed for a directory on the
    /// way.
    pub root: u32,
}

/// Why a directory on the way was not opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// It is not there.
    Missing,
    /// A link is in its place.
    Link,
    /// It is not a directory owned by the person or root and closed to
    /// writes by group and others.
    Untrusted,
    /// It could not be opened or looked at for another reason.
    Unreadable,
}

/// The home directory of the first entry of `uid` in the passwd file at
/// `path`, read up to [`MAX_PASSWD`] bytes. `None` when the file cannot
/// be read, has no well-formed entry for `uid`, or its directory is not
/// an absolute path.
///
/// The file is opened once, as any program reads `/etc/passwd`, and not
/// looked at first through an `O_PATH` descriptor the way the language
/// file is ([`crate::language`]). That is accepted here: in use the
/// path is the constant [`PASSWD`], never a value from the command line
/// or the environment, and both `/etc` and the file belong to root, so
/// only root could put a link, a FIFO or a device node there, and root
/// needs no such trick. Looking first would mean opening the checked
/// file through `/proc/self/fd`, and a host or a chroot without `/proc`
/// would then find no home directory and so no default approval key;
/// for the language file the same miss only falls back to the locale.
pub fn pw_dir(path: &Path, uid: u32) -> Option<PathBuf> {
    let f = std::fs::File::open(path).ok()?;
    let mut bytes = Vec::new();
    f.take(MAX_PASSWD).read_to_end(&mut bytes).ok()?;
    pw_dir_in(&bytes, uid)
}

/// [`pw_dir`] from the passwd text `bytes`.
pub fn pw_dir_in(bytes: &[u8], uid: u32) -> Option<PathBuf> {
    let want = uid.to_string();
    bytes
        .split(|b| *b == b'\n')
        .filter(|l| !l.is_empty() && !l.starts_with(b"#") && !l.starts_with(b"+"))
        .map(|l| l.split(|b| *b == b':').collect::<Vec<_>>())
        .find(|f| f.len() == 7 && f[2] == want.as_bytes())
        .map(|f| f[5])
        .filter(|d| d.starts_with(b"/"))
        .map(|d| PathBuf::from(OsStr::from_bytes(d)))
}

/// Open the home directory `home` itself, not followed if it is a link,
/// and check it as [`check_dir_stat`] does.
pub fn open_home(home: &Path, who: Owner) -> Result<OwnedFd, Refusal> {
    let fd = rustix::fs::open(
        home,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| match e {
        Errno::NOENT => Refusal::Missing,
        _ => Refusal::Unreadable,
    })?;
    check_dir(&fd, who)?;
    Ok(fd)
}

/// Open the directory `part` (one name) below the directory `dir`,
/// following no link, and check it as [`check_dir_stat`] does.
pub fn open_below(dir: &OwnedFd, part: &str, who: Owner) -> Result<OwnedFd, Refusal> {
    let next = pezate_safe_open::openat2(
        dir,
        part,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        NO_LINKS,
    )
    .map_err(|e| match e {
        Errno::NOENT => Refusal::Missing,
        Errno::LOOP | Errno::XDEV => Refusal::Link,
        Errno::NOTDIR => Refusal::Untrusted,
        _ => Refusal::Unreadable,
    })?;
    check_dir(&next, who)?;
    Ok(next)
}

/// Open `home`, then each directory of `below` (names separated by `/`)
/// from the one before: [`open_home`], then [`open_below`] for each. The
/// descriptor of the last one.
pub fn walk(home: &Path, below: &str, who: Owner) -> Result<OwnedFd, Refusal> {
    let mut dir = open_home(home, who)?;
    for part in below.split('/') {
        dir = open_below(&dir, part, who)?;
    }
    Ok(dir)
}

/// fstat the directory descriptor `fd` and check it with
/// [`check_dir_stat`].
fn check_dir(fd: &OwnedFd, who: Owner) -> Result<(), Refusal> {
    let st = rustix::fs::fstat(fd).map_err(|_| Refusal::Unreadable)?;
    check_dir_stat(st.st_mode, st.st_uid, who)
}

/// The check of a directory on the values fstat gave: [`Refusal::Link`]
/// for a link, else [`Refusal::Untrusted`] unless it is a directory
/// owned by `who.uid` or `who.root` and not writable by group or others.
pub fn check_dir_stat(mode: u32, owner: u32, who: Owner) -> Result<(), Refusal> {
    match FileType::from_raw_mode(mode) {
        FileType::Symlink => Err(Refusal::Link),
        FileType::Directory if (owner == who.uid || owner == who.root) && mode & 0o022 == 0 => {
            Ok(())
        }
        _ => Err(Refusal::Untrusted),
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Reading the inputs and writing the outputs without following links.
//!
//! Every directory is opened from `/` with `openat2` and
//! `RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS` (no link in any
//! component; where `openat2` answers `ENOSYS`, [`pezate_safe_open`] walks
//! the path one component at a time with the same checks, never with an
//! `openat` that follows links), must be a
//! directory owned by the configured owner (root in production) and must
//! not be writable by group or others. Files are then opened through that
//! descriptor only, with `O_NOFOLLOW`.
//!
//! Writes are atomic: a temporary file in the same directory (created
//! 0600), `fchown`, `fchmod` (0644 for every file of the hand-written
//! apply, [`write_atomic`]; 0600 for the AI key written by `--from-setup`,
//! [`write_atomic_mode`] with [`KEY_FILE_MODE`]), `fsync`, `renameat` over
//! the target, then `fsync` of the directory. A crash before the rename
//! leaves the old file as it was.
//!
//! A new file that must never replace one, in a directory whose every
//! name is read ([`write_new`], the approver's key in `signers.d`), gets
//! no temporary name there: it is made unnamed (`O_TMPFILE`) and named
//! with `linkat(2)`, or, where `O_TMPFILE` is missing, written in another
//! directory and moved in with `renameat2(2)` and `RENAME_NOREPLACE`.
//! Taken from the manual pages open(2), linkat(2) and renameat2(2).

use std::io::{Read, Write};
use std::os::fd::OwnedFd;

use rustix::fs::{self as rfs, AtFlags, FileType, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;

use crate::Error;

const NO_LINKS: ResolveFlags = ResolveFlags::NO_SYMLINKS.union(ResolveFlags::NO_MAGICLINKS);
const BELOW: ResolveFlags = NO_LINKS.union(ResolveFlags::BENEATH);

/// Mode of every file written by the hand-written apply.
pub const FILE_MODE: u32 = 0o644;

/// Mode of the AI key file written by `--from-setup`.
pub const KEY_FILE_MODE: u32 = 0o600;

fn from_errno(e: Errno) -> Error {
    match e {
        Errno::NOSYS => Error::new("openat2_unavailable"),
        Errno::LOOP | Errno::XDEV => Error::new("link_in_path"),
        Errno::NOENT => Error::new("not_found"),
        Errno::NOTDIR => Error::new("not_directory"),
        Errno::ACCESS | Errno::PERM => Error::new("permission"),
        _ => Error::new("io"),
    }
}

/// One path component: `[A-Za-z0-9._-]`, not `.` or `..`.
pub fn is_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 255
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

fn relative(path: &str) -> Result<String, Error> {
    let rest = path.strip_prefix('/').ok_or(Error::new("bad_path"))?;
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    if rest.is_empty() {
        return Ok(".".to_string());
    }
    if rest.split('/').all(is_name) {
        Ok(rest.to_string())
    } else {
        Err(Error::new("bad_path"))
    }
}

fn check_owner(st: &rfs::Stat, owner: u32) -> Result<(), Error> {
    if st.st_uid != owner {
        return Err(Error::new("wrong_owner"));
    }
    if st.st_mode & 0o022 != 0 {
        return Err(Error::new("writable_by_others"));
    }
    Ok(())
}

fn is_type(st: &rfs::Stat, t: FileType) -> bool {
    FileType::from_raw_mode(st.st_mode) == t
}

/// Open the absolute directory `path` with no link in any component and
/// check its type, owner and mode. A missing directory is `not_found`.
pub fn open_dir(path: &str, owner: u32) -> Result<OwnedFd, Error> {
    let (fd, st) = open_dir_stat(path)?;
    check_owner(&st, owner)?;
    Ok(fd)
}

/// The owner, group and mode bits (`st_mode & 0o7777`) of a directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirMeta {
    /// `st_uid`.
    pub uid: u32,
    /// `st_gid`.
    pub gid: u32,
    /// The permission bits with set-user-ID, set-group-ID and sticky.
    pub mode: u32,
}

impl DirMeta {
    fn of(st: &rfs::Stat) -> DirMeta {
        DirMeta {
            uid: st.st_uid,
            gid: st.st_gid,
            mode: st.st_mode & 0o7777,
        }
    }
}

/// Open the absolute directory `path` as [`open_dir`] does (no link in
/// any component, `O_DIRECTORY`, a directory), but leave its owner and
/// mode to the caller: they are returned.
pub fn open_dir_meta(path: &str) -> Result<(OwnedFd, DirMeta), Error> {
    let (fd, st) = open_dir_stat(path)?;
    Ok((fd, DirMeta::of(&st)))
}

/// Open the directory `name` in `dir` as [`open_dir`] opens its path: no
/// link (`RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`, which refuses a
/// link in the last component too, as `link_in_path`; `RESOLVE_BENEATH`),
/// `O_DIRECTORY`, a directory. Its owner and mode are returned, not
/// checked.
pub fn open_subdir(dir: &OwnedFd, name: &str) -> Result<(OwnedFd, DirMeta), Error> {
    if !is_name(name) {
        return Err(Error::new("bad_path"));
    }
    let fd = pezate_safe_open::openat2(
        dir,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        BELOW,
    )
    .map_err(from_errno)?;
    let st = rfs::fstat(&fd).map_err(from_errno)?;
    if !is_type(&st, FileType::Directory) {
        return Err(Error::new("not_directory"));
    }
    Ok((fd, DirMeta::of(&st)))
}

fn open_dir_stat(path: &str) -> Result<(OwnedFd, rfs::Stat), Error> {
    let rel = relative(path)?;
    let root = rfs::open(
        "/",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(from_errno)?;
    let fd = pezate_safe_open::openat2(
        &root,
        rel.as_str(),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        NO_LINKS,
    )
    .map_err(from_errno)?;
    let st = rfs::fstat(&fd).map_err(from_errno)?;
    if !is_type(&st, FileType::Directory) {
        return Err(Error::new("not_directory"));
    }
    Ok((fd, st))
}

/// Read the regular file `name` in `dir`: no link, owned by `owner`, not
/// writable by group or others, at most `max` bytes. Returns the bytes and
/// the file's mode.
pub fn read_file(
    dir: &OwnedFd,
    name: &str,
    owner: u32,
    max: usize,
) -> Result<(Vec<u8>, u32), Error> {
    let (file, mode) = open_regular(dir, name, owner, max)?;
    let max = max as u64;
    let mut buf = Vec::new();
    file.take(max + 1)
        .read_to_end(&mut buf)
        .map_err(|_| Error::new("io"))?;
    if buf.len() as u64 > max {
        return Err(Error::new("too_large"));
    }
    Ok((buf, mode))
}

/// Read the regular file `name` in `dir` as [`read_file`] does, into
/// `buf`, which the caller allocated before: at most `buf.len() - 1`
/// bytes (`too_large` otherwise). Nothing else is allocated for the
/// bytes and the buffer is never grown, so no copy of them is left in a
/// freed allocation; for a key, `buf` is a buffer wiped when dropped.
/// Returns the number of bytes read and the file's mode.
pub fn read_file_into(
    dir: &OwnedFd,
    name: &str,
    owner: u32,
    buf: &mut [u8],
) -> Result<(usize, u32), Error> {
    let Some(max) = buf.len().checked_sub(1) else {
        return Err(Error::new("too_large"));
    };
    let (mut file, mode) = open_regular(dir, name, owner, max)?;
    let mut n = 0;
    while n < buf.len() {
        match file.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err(Error::new("io")),
        }
    }
    if n > max {
        return Err(Error::new("too_large"));
    }
    Ok((n, mode))
}

/// Open the regular file `name` in `dir` for reading: no link, owned by
/// `owner`, not writable by group or others, its size at most `max`.
fn open_regular(
    dir: &OwnedFd,
    name: &str,
    owner: u32,
    max: usize,
) -> Result<(std::fs::File, u32), Error> {
    if !is_name(name) {
        return Err(Error::new("bad_path"));
    }
    let fd = pezate_safe_open::openat2(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOCTTY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        BELOW,
    )
    .map_err(from_errno)?;
    let st = rfs::fstat(&fd).map_err(from_errno)?;
    if !is_type(&st, FileType::RegularFile) {
        return Err(Error::new("not_regular"));
    }
    check_owner(&st, owner)?;
    if u64::try_from(st.st_size).map_or(true, |n| n > max as u64) {
        return Err(Error::new("too_large"));
    }
    Ok((std::fs::File::from(fd), st.st_mode))
}

/// Check what is at `name` in `dir` now, without following a link:
/// nothing, or a regular file, is fine; a link is `target_is_symlink`;
/// anything else is `target_not_regular`.
pub fn check_target(dir: &OwnedFd, name: &str) -> Result<(), Error> {
    if !is_name(name) {
        return Err(Error::new("bad_path"));
    }
    match rfs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Err(Errno::NOENT) => Ok(()),
        Err(e) => Err(from_errno(e)),
        Ok(st) if is_type(&st, FileType::Symlink) => Err(Error::new("target_is_symlink")),
        Ok(st) if !is_type(&st, FileType::RegularFile) => Err(Error::new("target_not_regular")),
        Ok(_) => Ok(()),
    }
}

/// Write `bytes` to `name` in `dir` atomically, owned by `uid:gid`, mode
/// [`FILE_MODE`]. `before_rename` runs after the temporary file is
/// complete and synced and before the rename; tests use it to stand for a
/// crash. On any error the temporary file is removed and the target is
/// left as it was.
pub fn write_atomic(
    dir: &OwnedFd,
    name: &str,
    bytes: &[u8],
    uid: u32,
    gid: u32,
    before_rename: &mut dyn FnMut() -> Result<(), Error>,
) -> Result<(), Error> {
    write_atomic_mode(dir, name, bytes, uid, gid, FILE_MODE, before_rename)
}

/// [`write_atomic`] with the file mode `mode` (only its permission bits,
/// `0o777`; [`KEY_FILE_MODE`] for the AI key). The temporary file is
/// created 0600, so the bytes are never readable by others while it is
/// written, whatever `mode` is.
pub fn write_atomic_mode(
    dir: &OwnedFd,
    name: &str,
    bytes: &[u8],
    uid: u32,
    gid: u32,
    mode: u32,
    before_rename: &mut dyn FnMut() -> Result<(), Error>,
) -> Result<(), Error> {
    write_atomic_renamed(dir, name, bytes, uid, gid, mode, before_rename, &mut false)
}

/// [`write_atomic_mode`], setting `renamed` once the rename over the
/// target succeeded. Only then is the target replaced: an error with
/// `renamed` still `false` left the target as it was (the temporary file,
/// if one was created, is removed); an error with `renamed` set (the
/// directory's `fsync` failed) came after the new file took its place.
#[allow(clippy::too_many_arguments)]
pub fn write_atomic_renamed(
    dir: &OwnedFd,
    name: &str,
    bytes: &[u8],
    uid: u32,
    gid: u32,
    mode: u32,
    before_rename: &mut dyn FnMut() -> Result<(), Error>,
    renamed: &mut bool,
) -> Result<(), Error> {
    *renamed = false;
    if mode & !0o777 != 0 {
        return Err(Error::new("bad_value"));
    }
    check_target(dir, name)?;
    let tmp = format!(".{name}.tmp-{}", std::process::id());
    if !is_name(&tmp) {
        return Err(Error::new("bad_path"));
    }
    let fd = rfs::openat(
        dir,
        tmp.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|e| match e {
        Errno::EXIST => Error::new("temp_file_exists"),
        e => from_errno(e),
    })?;
    let result = finish(
        dir,
        fd,
        &tmp,
        name,
        bytes,
        uid,
        gid,
        mode,
        before_rename,
        renamed,
    );
    if result.is_err() && !*renamed {
        let _ = rfs::unlinkat(dir, tmp.as_str(), AtFlags::empty());
    }
    result
}

#[allow(clippy::too_many_arguments)]
fn finish(
    dir: &OwnedFd,
    fd: OwnedFd,
    tmp: &str,
    name: &str,
    bytes: &[u8],
    uid: u32,
    gid: u32,
    mode: u32,
    before_rename: &mut dyn FnMut() -> Result<(), Error>,
    renamed: &mut bool,
) -> Result<(), Error> {
    let mut file = std::fs::File::from(fd);
    file.write_all(bytes).map_err(|_| Error::new("io"))?;
    std::os::unix::fs::fchown(&file, Some(uid), Some(gid)).map_err(|_| Error::new("permission"))?;
    rfs::fchmod(&file, Mode::from_raw_mode(mode)).map_err(from_errno)?;
    file.sync_all().map_err(|_| Error::new("io"))?;
    drop(file);
    before_rename()?;
    // Checked again just before the rename: a link or a directory put
    // there meanwhile is refused rather than replaced.
    check_target(dir, name)?;
    rfs::renameat(dir, tmp, dir, name).map_err(from_errno)?;
    *renamed = true;
    rfs::fsync(dir).map_err(from_errno)?;
    Ok(())
}

/// The names in `dir` of the form of the temporary files of
/// [`write_atomic`] and [`write_new_moved`], `.<name>.tmp-<pid>`
/// (`<name>` a name of [`is_name`], `<pid>` decimal digits), sorted;
/// with `only`, those whose `<name>` is `only`. A process killed between
/// creating one and its rename or removal leaves it behind. Nothing is
/// removed: the caller only reports them. A directory that cannot be
/// listed gives no names (the report is a warning, never a refusal).
pub fn leftover_temps(dir: &OwnedFd, only: Option<&str>) -> Vec<String> {
    let Ok(listed) = dir.try_clone() else {
        return Vec::new();
    };
    let Ok(entries) = rfs::Dir::read_from(&listed) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for entry in entries {
        let Ok(entry) = entry else {
            break;
        };
        let Ok(n) = std::str::from_utf8(entry.file_name().to_bytes()) else {
            continue;
        };
        let Some((target, pid)) = n
            .strip_prefix('.')
            .and_then(|rest| rest.rsplit_once(".tmp-"))
        else {
            continue;
        };
        if is_name(n)
            && is_name(target)
            && !pid.is_empty()
            && pid.bytes().all(|c| c.is_ascii_digit())
            && (only.is_none() || only == Some(target))
        {
            found.push(n.to_string());
        }
    }
    found.sort_unstable();
    found
}

/// How [`write_new`] puts a new file in place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NewFile {
    /// An unnamed file made with `O_TMPFILE` in the directory itself,
    /// then given its name with `linkat(2)`.
    Unnamed,
    /// A temporary file in another directory of the same file system,
    /// moved in with `renameat2(2)` and `RENAME_NOREPLACE`.
    MovedIn,
}

/// Write `bytes` as the new file `name` in `dir`, owned by `uid:gid`,
/// mode `mode` (permission bits only), and never over anything that is
/// there: `target_exists` when the name is taken, also when it was taken
/// a moment before the file was named. No temporary name ever appears in
/// `dir`, so a reader of `dir` (the executor reads every name in
/// `signers.d`, including names that start with a dot) never sees a
/// half-written file, and a crash leaves nothing behind in it.
///
/// First the way of open(2) for `O_TMPFILE`: an unnamed file in `dir`
/// (created 0600), written, `fchown`, `fchmod`, `fsync`, then
/// `linkat(fd, "", dir, name, AT_EMPTY_PATH)` (linkat(2): this needs
/// `CAP_DAC_READ_SEARCH`, which root has; without it the kernel answers
/// `ENOENT`), and only when that answers `ENOENT` or `EINVAL` (a kernel
/// that does not know the flag) the way that needs `/proc`:
/// `linkat(AT_FDCWD, "/proc/self/fd/<n>", dir, name, AT_SYMLINK_FOLLOW)`.
/// Both fail with `EEXIST` rather than replace (linkat(2)). When the
/// file system or the kernel has no `O_TMPFILE` (`EOPNOTSUPP`, or
/// `EISDIR` from a kernel that does not know the flag, open(2)), the
/// file is written as `.<name>.tmp-<pid>` in `spare` (created with
/// `O_EXCL`, removed again on any error) and moved in with
/// `renameat2(spare, tmp, dir, name, RENAME_NOREPLACE)` (renameat2(2):
/// `EEXIST` rather than replace; `spare` must be on the same file
/// system). Then `dir` is synced.
///
/// `before_link` runs after the file is complete and synced and before
/// it gets its name; tests use it. `named` is set once the file has its
/// name: an error with `named` still `false` left `dir` as it was.
#[allow(clippy::too_many_arguments)]
pub fn write_new(
    dir: &OwnedFd,
    spare: &OwnedFd,
    name: &str,
    bytes: &[u8],
    uid: u32,
    gid: u32,
    mode: u32,
    before_link: &mut dyn FnMut() -> Result<(), Error>,
    named: &mut bool,
) -> Result<NewFile, Error> {
    match write_new_unnamed(dir, name, bytes, uid, gid, mode, before_link, named) {
        Err(Unnamed::NotSupported) => {
            write_new_moved(dir, spare, name, bytes, uid, gid, mode, before_link, named)?;
            Ok(NewFile::MovedIn)
        }
        Err(Unnamed::Failed(e)) => Err(e),
        Ok(()) => Ok(NewFile::Unnamed),
    }
}

/// Why [`write_new_unnamed`] did not write.
#[derive(Debug)]
pub enum Unnamed {
    /// No `O_TMPFILE` here: nothing was done.
    NotSupported,
    /// Any other failure.
    Failed(Error),
}

fn not_replaced(e: Errno) -> Error {
    match e {
        Errno::EXIST => Error::new("target_exists"),
        e => from_errno(e),
    }
}

/// The `O_TMPFILE` way of [`write_new`] alone.
#[allow(clippy::too_many_arguments)]
pub fn write_new_unnamed(
    dir: &OwnedFd,
    name: &str,
    bytes: &[u8],
    uid: u32,
    gid: u32,
    mode: u32,
    before_link: &mut dyn FnMut() -> Result<(), Error>,
    named: &mut bool,
) -> Result<(), Unnamed> {
    *named = false;
    if mode & !0o777 != 0 {
        return Err(Unnamed::Failed(Error::new("bad_value")));
    }
    if !is_name(name) {
        return Err(Unnamed::Failed(Error::new("bad_path")));
    }
    let fd = match rfs::openat(
        dir,
        ".",
        OFlags::TMPFILE | OFlags::WRONLY | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    ) {
        Ok(fd) => fd,
        Err(Errno::OPNOTSUPP | Errno::ISDIR) => return Err(Unnamed::NotSupported),
        Err(e) => return Err(Unnamed::Failed(from_errno(e))),
    };
    let fail = Unnamed::Failed;
    let proc_path = format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&fd));
    let mut file = std::fs::File::from(fd);
    file.write_all(bytes).map_err(|_| fail(Error::new("io")))?;
    std::os::unix::fs::fchown(&file, Some(uid), Some(gid))
        .map_err(|_| fail(Error::new("permission")))?;
    rfs::fchmod(&file, Mode::from_raw_mode(mode)).map_err(|e| fail(from_errno(e)))?;
    file.sync_all().map_err(|_| fail(Error::new("io")))?;
    before_link().map_err(fail)?;
    // The file's own descriptor first: no path to it is looked up, so
    // nothing in /proc can stand in for it.
    match rfs::linkat(&file, "", dir, name, AtFlags::EMPTY_PATH) {
        Ok(()) => {}
        Err(Errno::NOENT | Errno::INVAL) => rfs::linkat(
            rfs::CWD,
            proc_path.as_str(),
            dir,
            name,
            AtFlags::SYMLINK_FOLLOW,
        )
        .map_err(|e| match e {
            // No /proc to name the file by: nothing was named, the file goes
            // with its descriptor, and the other way is taken.
            Errno::NOENT => Unnamed::NotSupported,
            e => fail(not_replaced(e)),
        })?,
        Err(e) => return Err(fail(not_replaced(e))),
    }
    *named = true;
    drop(file);
    rfs::fsync(dir).map_err(|e| fail(from_errno(e)))?;
    Ok(())
}

/// The `renameat2(RENAME_NOREPLACE)` way of [`write_new`] alone: the
/// temporary file is in `spare`, never in `dir`.
#[allow(clippy::too_many_arguments)]
pub fn write_new_moved(
    dir: &OwnedFd,
    spare: &OwnedFd,
    name: &str,
    bytes: &[u8],
    uid: u32,
    gid: u32,
    mode: u32,
    before_link: &mut dyn FnMut() -> Result<(), Error>,
    named: &mut bool,
) -> Result<(), Error> {
    *named = false;
    if mode & !0o777 != 0 {
        return Err(Error::new("bad_value"));
    }
    let tmp = format!(".{name}.tmp-{}", std::process::id());
    if !is_name(name) || !is_name(&tmp) {
        return Err(Error::new("bad_path"));
    }
    let fd = rfs::openat(
        spare,
        tmp.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|e| match e {
        Errno::EXIST => Error::new("temp_file_exists"),
        e => from_errno(e),
    })?;
    let result = (|| {
        let mut file = std::fs::File::from(fd);
        file.write_all(bytes).map_err(|_| Error::new("io"))?;
        std::os::unix::fs::fchown(&file, Some(uid), Some(gid))
            .map_err(|_| Error::new("permission"))?;
        rfs::fchmod(&file, Mode::from_raw_mode(mode)).map_err(from_errno)?;
        file.sync_all().map_err(|_| Error::new("io"))?;
        drop(file);
        before_link()?;
        rfs::renameat_with(spare, tmp.as_str(), dir, name, rfs::RenameFlags::NOREPLACE)
            .map_err(not_replaced)?;
        *named = true;
        rfs::fsync(dir).map_err(from_errno)?;
        rfs::fsync(spare).map_err(from_errno)
    })();
    if result.is_err() && !*named {
        let _ = rfs::unlinkat(spare, tmp.as_str(), AtFlags::empty());
    }
    result
}

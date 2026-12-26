// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Reading the configuration file (`/etc/pezate/pezate.toml`) from disk,
//! and the checked opens the executor's trust material is read with too.
//!
//! The configuration decides what pezate trusts. Anyone who could change
//! it, or redirect it with a symbolic link, could approve procedures. So
//! everything here is opened:
//!
//! - with `openat2` and `RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`, so
//!   no link is followed anywhere in the path. Where `openat2` answers
//!   `ENOSYS` (a kernel before 5.6, or systemd's `RestrictSUIDSGID=yes`
//!   filter), [`pezate_safe_open`] walks the path one component at a time
//!   with the same checks; there is no fallback to an `openat` that
//!   follows links, and any other error of `openat2` refuses the read;
//! - one component at a time below a base directory (`/etc/pezate` in
//!   production), through the descriptor of the directory above, and each
//!   directory and the target must belong to the configured owner (root in
//!   production) and not be writable by group or others.
//!
//! The directories above the base (`/` and `/etc` in production) are not
//! checked for owner or mode: tests cannot own them, and on a real host
//! only root can change them anyway. They are still resolved without
//! following links.
//!
//! The executor's host crate reads its trust material (the approvers'
//! keys, the trusted sources, the AI CA) and the polkit record with the
//! opens of this module, and re-exports the configuration readers under
//! their old names.
//!
//! Errors carry a stable code only (and, for a parse error, the field);
//! never file contents or the names of entries.

use std::fmt;
use std::io::Read;
use std::os::fd::OwnedFd;

use rustix::fs::{self as rfs, FileType, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;

/// The base directory of the configuration and the trust material in
/// production.
pub const CONFIG_DIR: &str = "/etc/pezate";

/// Why a configuration or trust file was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigFileError {
    /// Stable code. For a parse error, the code of
    /// [`pezate_config::Error`], unchanged.
    pub code: &'static str,
    /// For a parse error, the field it is about, if known.
    pub field: Option<&'static str>,
}

impl fmt::Display for ConfigFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.field {
            Some(field) => write!(f, "{} ({})", self.code, field),
            None => f.write_str(self.code),
        }
    }
}

impl std::error::Error for ConfigFileError {}

impl From<pezate_config::Error> for ConfigFileError {
    fn from(e: pezate_config::Error) -> Self {
        ConfigFileError {
            code: e.code,
            field: e.field,
        }
    }
}

fn err(code: &'static str) -> ConfigFileError {
    ConfigFileError { code, field: None }
}

/// The code of an error from opening or reading.
pub fn from_errno(e: Errno) -> ConfigFileError {
    match e {
        Errno::NOSYS => err("openat2_unavailable"),
        Errno::LOOP | Errno::XDEV => err("link_in_path"),
        Errno::NOENT => err("not_found"),
        Errno::NOTDIR => err("not_directory"),
        Errno::ACCESS | Errno::PERM => err("permission"),
        _ => err("io"),
    }
}

/// No link anywhere; for paths resolved from `/`.
const NO_LINKS: ResolveFlags = ResolveFlags::NO_SYMLINKS.union(ResolveFlags::NO_MAGICLINKS);
/// No link and nothing outside the starting directory.
pub const BELOW: ResolveFlags = NO_LINKS.union(ResolveFlags::BENEATH);

const READ_FILE: OFlags = OFlags::RDONLY
    .union(OFlags::NOCTTY)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);

/// One path component: `[A-Za-z0-9._-]`, not `.` or `..`, at most 255
/// bytes.
pub fn is_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 255
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

/// The components of an absolute, normalised path; one trailing `/` is
/// allowed. Each component must be a [`is_name`] name.
pub fn components(path: &str) -> Result<Vec<&str>, ConfigFileError> {
    let rest = path.strip_prefix('/').ok_or(err("bad_path"))?;
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    if rest.is_empty() {
        return Ok(vec![]);
    }
    let parts: Vec<&str> = rest.split('/').collect();
    if parts.iter().all(|p| is_name(p)) {
        Ok(parts)
    } else {
        Err(err("bad_path"))
    }
}

/// Owner and mode of something that decides trust.
pub fn check_owner(st: &rfs::Stat, owner: u32) -> Result<(), ConfigFileError> {
    if st.st_uid != owner {
        return Err(err("wrong_owner"));
    }
    if st.st_mode & 0o022 != 0 {
        return Err(err("writable_by_others"));
    }
    Ok(())
}

/// Whether `st` is of type `t`.
pub fn is_type(st: &rfs::Stat, t: FileType) -> bool {
    FileType::from_raw_mode(st.st_mode) == t
}

/// Open the absolute directory `path` from `/` without following a link
/// anywhere, and check that it is a directory with the right owner and
/// mode. Opened for reading, so it can also be listed.
pub fn open_dir_from_root(path: &str, owner: u32) -> Result<OwnedFd, ConfigFileError> {
    let parts = components(path)?;
    let rel = if parts.is_empty() {
        ".".to_string()
    } else {
        parts.join("/")
    };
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
        return Err(err("not_directory"));
    }
    check_owner(&st, owner)?;
    Ok(fd)
}

/// Open `name` in `dir` as a regular file with the right owner and mode.
pub fn open_file_in(
    dir: &OwnedFd,
    name: &str,
    owner: u32,
) -> Result<(OwnedFd, rfs::Stat), ConfigFileError> {
    // O_NOFOLLOW as well, so a link at the last component is refused even
    // before the resolve flags are looked at.
    let fd = pezate_safe_open::openat2(
        dir,
        name,
        READ_FILE | OFlags::NOFOLLOW,
        Mode::empty(),
        BELOW,
    )
    .map_err(from_errno)?;
    let st = rfs::fstat(&fd).map_err(from_errno)?;
    if !is_type(&st, FileType::RegularFile) {
        return Err(err("not_regular"));
    }
    check_owner(&st, owner)?;
    Ok((fd, st))
}

/// Read at most `max` bytes; more is `too_large`. `size` is the size from
/// `fstat`, checked first.
pub fn read_limited(fd: OwnedFd, size: i64, max: u64) -> Result<Vec<u8>, ConfigFileError> {
    if u64::try_from(size).map_or(true, |n| n > max) {
        return Err(err("too_large"));
    }
    let mut buf = Vec::new();
    std::fs::File::from(fd)
        .take(max + 1)
        .read_to_end(&mut buf)
        .map_err(|_| err("io"))?;
    // The file may have grown between fstat and read.
    if buf.len() as u64 > max {
        return Err(err("too_large"));
    }
    Ok(buf)
}

/// The code of a configuration file that group or others cannot read
/// (`mode & 0o044 != 0o044`, such as 0640 or 0600). `pezate.toml` is read
/// by the executor, the planner and the notifier, each as its own user, so
/// such a mode would silently break the planner and the notifier.
pub const CONFIG_NOT_WORLD_READABLE: &str = "config_not_world_readable";

/// The code of a configuration file whose group is not the expected one
/// (root in production).
pub const CONFIG_WRONG_GROUP: &str = "config_wrong_group";

/// Read and parse the configuration file `name` in the directory `dir`:
/// [`load_bytes`], parsed.
pub fn load(
    dir: &str,
    name: &str,
    owner: u32,
    group: u32,
) -> Result<pezate_config::Config, ConfigFileError> {
    let (cfg, _) = load_bytes(dir, name, owner, group)?;
    Ok(cfg)
}

/// Read and parse the configuration file `name` in the directory `dir`,
/// and return the bytes read with it.
///
/// In production: `load_bytes("/etc/pezate", "pezate.toml", 0, 0)`.
/// `pezate.toml` is `root:root 0644` and never holds a secret
/// ([`pezate_config::SECRET_IN_CONFIG`] refuses the one old key that did);
/// each secret lives in its own file, `root:<the component's group> 0640`.
/// So: `dir` is resolved from `/` without following a link in any
/// component; it must be a directory owned by `owner` and not writable by
/// group or others. The file must be a regular file with the same owner
/// and mode rules, of group `group` ([`CONFIG_WRONG_GROUP`]), readable by
/// group and others ([`CONFIG_NOT_WORLD_READABLE`]), and at most
/// [`pezate_config::MAX_BYTES`] bytes.
///
/// A missing file is `not_found`; the caller decides what to do, nothing
/// is substituted here.
pub fn load_bytes(
    dir: &str,
    name: &str,
    owner: u32,
    group: u32,
) -> Result<(pezate_config::Config, Vec<u8>), ConfigFileError> {
    let bytes = read_config(dir, name, owner, group)?;
    let cfg = pezate_config::parse(&bytes)?;
    Ok((cfg, bytes))
}

/// Like [`load`], with the same checks and one read of the file, but a key
/// that another key replaced ([`pezate_config::REPLACED_KEYS`]), an
/// approval setting this version does not support
/// ([`pezate_config::NOT_SUPPORTED_SETTINGS`]) and a `[host]` table that
/// cannot be read are dropped instead of refused
/// ([`pezate_config::parse_dropping_replaced`]). Returns the configuration
/// and the keys dropped, as `table.key` (or `host`); each one's reason is
/// [`pezate_config::dropped_reason`]. Every other problem is still an
/// error, as in [`load`].
///
/// Only for the protective components (the root rollback helper): a key
/// that means nothing any more, or a setting the helper never uses, must
/// not stop a rollback. The caller records the keys it dropped, under
/// their reason: only a key of [`pezate_config::REPLACED_KEYS`] is a
/// replaced key.
pub fn load_dropping_replaced(
    dir: &str,
    name: &str,
    owner: u32,
    group: u32,
) -> Result<(pezate_config::Config, Vec<&'static str>), ConfigFileError> {
    let bytes = read_config(dir, name, owner, group)?;
    Ok(pezate_config::parse_dropping_replaced(&bytes)?)
}

/// The checks and the read of [`load_bytes`], without the parse.
fn read_config(dir: &str, name: &str, owner: u32, group: u32) -> Result<Vec<u8>, ConfigFileError> {
    if !is_name(name) {
        return Err(err("bad_name"));
    }
    let d = open_dir_from_root(dir, owner)?;
    let (fd, st) = open_file_in(&d, name, owner)?;
    if st.st_gid != group {
        return Err(err(CONFIG_WRONG_GROUP));
    }
    if st.st_mode & 0o044 != 0o044 {
        return Err(err(CONFIG_NOT_WORLD_READABLE));
    }
    read_limited(fd, st.st_size, pezate_config::MAX_BYTES as u64)
}

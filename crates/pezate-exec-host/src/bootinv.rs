// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The executor's look at the boot files ([`pezate_exec::Host::boot_inventory`]):
//! a summary of `/boot` and of the module directories, taken at step 0,
//! at the end of the steps, right after a rollback switched, and from time
//! to time while the rollback waits for the reboot.
//!
//! It is a notice for a person, never a decision: the root helper compares
//! `/boot` itself before it switches. A compromised executor could make it
//! say anything.
//!
//! # What is read
//!
//! Only metadata (`fstatat` with `AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT`),
//! never a file's content, so a file only root can read (as `grub.cfg`
//! and the kernel images on Ubuntu) is looked at the same way.
//!
//! - `boot` below the root, opened with no link in any component
//!   ([`crate::bootfiles::open_dir`]), and every entry below it, each
//!   directory opened from its parent's descriptor with `O_NOFOLLOW`: for
//!   each entry its path from the root (bytes), its type (regular file,
//!   directory, link, other), and for anything but a directory its size,
//!   modification time and change time. A directory's own times and size
//!   are left out: they change with its entries, which are already
//!   listed, and with temporary files renamed in place.
//! - `boot/efi`: only that it is there and its type; never entered (the
//!   ESP mounted there is outside the snapshot, and stat'ing below it
//!   could trigger an automount).
//! - GRUB's environment block, [`GRUBENV`] (`boot/grub/grubenv`, and
//!   `boot/grub2/grubenv` where GRUB is installed as `grub2`, as on Fedora
//!   and openSUSE): left out, each as that exact path. GRUB and the boot
//!   scripts rewrite it on their own (`recordfail`); the root helper
//!   compares its keys.
//! - A directory on another device than `boot` (a mount, or another btrfs
//!   subvolume): only its type, never entered.
//! - A directory that may not be opened or read (`EACCES`, `EPERM`): its
//!   type and a fixed mark, so the same look gives the same summary. An
//!   entry listed whose metadata may not be read (`fstatat` fails with
//!   `EACCES` or `EPERM`): the same fixed mark alone, its type unknown.
//!   The look goes on, and tells beside the summary that it holds such a
//!   mark below `boot` ([`pezate_exec::BootInventory::partial`]): a
//!   change there would not be seen, so an equal summary then means only
//!   that the parts looked at did not change. Any other failure of the
//!   stat fails the look.
//! - `boot/lost+found`, the directory `mke2fs` makes at the top of an
//!   ext4 `/boot` (root's, closed to others): when it is a directory on
//!   the same device as `boot`, owned by uid 0, with no permission for
//!   group or others, it is never entered and is no mark: its entry holds
//!   the fixed word `lostfound` and its mode, owner, group and both times
//!   (an entry added or removed inside changes them). Otherwise it is
//!   walked as any directory.
//! - `lib/modules` and `usr/lib/modules`, one level only: each name, its
//!   type, size and times. Under the executor's unit these are hidden
//!   (`ProtectKernelModules=yes` makes them inaccessible), and on a
//!   merged `/usr` `lib` is a link: then a fixed mark for the directory
//!   (missing, link or unreadable) stands for it, and only `/boot` tells.
//!   A mark for such a directory never makes the look partial. An entry
//!   listed there whose metadata may not be read gets the fixed mark and
//!   makes the look partial, as elsewhere.
//!
//! Each entry is encoded as its fields, each preceded by its length in
//! decimal and `:` (`<len>:<path><len>:<type>...`), so that a path with
//! any byte in it has one reading. The entries are sorted by path; the
//! summary is the sha256 of them all, `sha256:<64 hex>`.
//!
//! Bounds: at most [`LIMITS`] entries and depth; past them the look fails
//! (and tells nothing).

use std::collections::BTreeMap;
use std::ffi::CStr;
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;

use pezate_exec::{BootInventory, HostError};
use rustix::fs::{self as rfs, AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;

use crate::bootfiles::{self, ReadError};

/// The look's bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Entries in all.
    pub entries: usize,
    /// Directories below `boot`.
    pub depth: usize,
}

/// The bounds in production (those of the root helper's comparison of
/// `/boot`).
pub const LIMITS: Limits = Limits {
    entries: 20_000,
    depth: 16,
};

/// The module directories looked at, one level each.
pub const MODULE_DIRS: &[&str] = &["lib/modules", "usr/lib/modules"];

/// GRUB's environment block, left out of the look as these exact paths
/// from the root. `grub2/grubenv` follows the GRUB manual's naming for a
/// GRUB installed as `grub2` (Fedora, openSUSE); not yet confirmed on a
/// VM of those distributions.
pub const GRUBENV: &[&[u8]] = &[b"boot/grub/grubenv", b"boot/grub2/grubenv"];

/// `/boot` is missing or not a directory.
pub const BOOT_MISSING: &str = "boot_inventory_boot_missing";
/// `/boot` could not be opened or read.
pub const UNREADABLE: &str = "boot_inventory_unreadable";
/// Past [`Limits`].
pub const LIMITS_REACHED: &str = "boot_inventory_limits";
/// A directory changed between its stat and its open.
pub const UNSTABLE: &str = "boot_inventory_unstable";

const STAT: AtFlags = AtFlags::SYMLINK_NOFOLLOW.union(AtFlags::NO_AUTOMOUNT);

fn err(code: &'static str) -> HostError {
    HostError { code }
}

/// The summary of the boot files below `root` (`/` in production), and
/// whether an entry below `boot` holds the fixed mark of one that
/// could not be read (the marks of the module directories do not count:
/// the executor's unit hides them).
pub fn inventory(root: &Path, limits: Limits) -> Result<BootInventory, HostError> {
    let root = bootfiles::open_root(root).map_err(|_| err(UNREADABLE))?;
    let mut walk = Walk {
        limits,
        entries: BTreeMap::new(),
        partial: false,
    };
    let boot = match bootfiles::open_dir(&root, "boot") {
        Ok(Some(fd)) => fd,
        Ok(None) | Err(ReadError::NotFile | ReadError::Link) => return Err(err(BOOT_MISSING)),
        Err(_) => return Err(err(UNREADABLE)),
    };
    let dev = rfs::fstat(&boot).map_err(|_| err(UNREADABLE))?.st_dev;
    walk.add(b"boot".to_vec(), vec![b"d".to_vec()])?;
    walk.dir(&boot, b"boot", dev, 0)?;
    for rel in MODULE_DIRS {
        walk.modules(&root, rel)?;
    }
    let mut h = pezate_plan_model::StreamHash::new();
    for (path, fields) in &walk.entries {
        let mut out = Vec::new();
        field(&mut out, path);
        for f in fields {
            field(&mut out, f);
        }
        h.update(&out);
    }
    Ok(BootInventory {
        summary: h.finish(),
        partial: walk.partial,
    })
}

fn field(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(bytes.len().to_string().as_bytes());
    out.push(b':');
    out.extend_from_slice(bytes);
}

fn tag(t: FileType) -> &'static [u8] {
    match t {
        FileType::RegularFile => b"f",
        FileType::Directory => b"d",
        FileType::Symlink => b"l",
        _ => b"o",
    }
}

/// Type, size and the two times of a non-directory entry.
fn meta(st: &rfs::Stat) -> Vec<Vec<u8>> {
    let t = FileType::from_raw_mode(st.st_mode);
    vec![
        tag(t).to_vec(),
        st.st_size.to_string().into_bytes(),
        format!("{}.{}", st.st_mtime, st.st_mtime_nsec).into_bytes(),
        format!("{}.{}", st.st_ctime, st.st_ctime_nsec).into_bytes(),
    ]
}

/// Whether a directory entry right below `boot` is the file system's
/// `lost+found`, left unentered: exactly that name, a directory on `boot`'s
/// device `boot_dev`, owned by uid 0, and closed to group and others. It
/// may not be listed by the executor, and a mark for it would show on
/// every look of an ext4 `/boot` and so mean nothing.
fn skip_lost_found(name: &[u8], st: &rfs::Stat, boot_dev: u64) -> bool {
    name == b"lost+found"
        && FileType::from_raw_mode(st.st_mode) == FileType::Directory
        && st.st_dev == boot_dev
        && st.st_uid == 0
        && st.st_mode & 0o077 == 0
}

/// The entry of a `lost+found` left unentered: a fixed word, then its
/// mode, owner, group and both times, so that a change inside (which
/// changes its times) changes the summary.
fn lost_found_fields(st: &rfs::Stat) -> Vec<Vec<u8>> {
    vec![
        b"d".to_vec(),
        b"lostfound".to_vec(),
        format!("{:o}", st.st_mode).into_bytes(),
        st.st_uid.to_string().into_bytes(),
        st.st_gid.to_string().into_bytes(),
        format!("{}.{}", st.st_mtime, st.st_mtime_nsec).into_bytes(),
        format!("{}.{}", st.st_ctime, st.st_ctime_nsec).into_bytes(),
    ]
}

fn join(prefix: &[u8], name: &[u8]) -> Vec<u8> {
    let mut p = prefix.to_vec();
    p.push(b'/');
    p.extend_from_slice(name);
    p
}

struct Walk {
    limits: Limits,
    entries: BTreeMap<Vec<u8>, Vec<Vec<u8>>>,
    /// An entry below `boot` got the fixed mark of one that could not be
    /// read.
    partial: bool,
}

impl Walk {
    fn add(&mut self, path: Vec<u8>, fields: Vec<Vec<u8>>) -> Result<(), HostError> {
        if self.entries.len() >= self.limits.entries {
            return Err(err(LIMITS_REACHED));
        }
        self.entries.insert(path, fields);
        Ok(())
    }

    /// The names in `fd`, without `.` and `..`; `None` when it cannot be
    /// read for lack of permission.
    fn names(fd: &OwnedFd) -> Result<Option<Vec<Vec<u8>>>, HostError> {
        let dir = match rfs::Dir::read_from(fd) {
            Ok(d) => d,
            Err(Errno::ACCESS | Errno::PERM) => return Ok(None),
            Err(_) => return Err(err(UNREADABLE)),
        };
        let mut names = Vec::new();
        for entry in dir {
            let entry = entry.map_err(|_| err(UNREADABLE))?;
            let name = entry.file_name().to_bytes();
            if name != b"." && name != b".." {
                names.push(name.to_vec());
            }
        }
        Ok(Some(names))
    }

    fn stat(dir: &OwnedFd, name: &[u8]) -> Result<Looked, HostError> {
        let c = std::ffi::CString::new(name).map_err(|_| err(UNREADABLE))?;
        match rfs::statat(dir, c.as_c_str(), STAT) {
            Ok(st) => Ok(Looked::Stat(st)),
            Err(e) => stat_failed(e),
        }
    }

    fn dir(
        &mut self,
        fd: &OwnedFd,
        prefix: &[u8],
        dev: u64,
        depth: usize,
    ) -> Result<(), HostError> {
        if depth >= self.limits.depth {
            return Err(err(LIMITS_REACHED));
        }
        let Some(names) = Self::names(fd)? else {
            self.partial = true;
            return self.add(join(prefix, b"."), vec![b"unreadable".to_vec()]);
        };
        for name in names {
            let path = join(prefix, &name);
            if depth == 0 && name == b"efi" {
                let st = match Self::stat(fd, &name)? {
                    Looked::Stat(st) => st,
                    Looked::Gone => continue,
                    Looked::Denied => {
                        self.partial = true;
                        self.add(path, vec![b"unreadable".to_vec()])?;
                        continue;
                    }
                };
                self.add(
                    path,
                    vec![tag(FileType::from_raw_mode(st.st_mode)).to_vec()],
                )?;
                continue;
            }
            if GRUBENV.contains(&path.as_slice()) {
                continue;
            }
            let st = match Self::stat(fd, &name)? {
                Looked::Stat(st) => st,
                Looked::Gone => continue,
                Looked::Denied => {
                    self.partial = true;
                    self.add(path, vec![b"unreadable".to_vec()])?;
                    continue;
                }
            };
            if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
                self.add(path, meta(&st))?;
                continue;
            }
            if st.st_dev != dev {
                self.add(path, vec![b"d".to_vec(), b"mount".to_vec()])?;
                continue;
            }
            if depth == 0 && skip_lost_found(&name, &st, dev) {
                self.add(path, lost_found_fields(&st))?;
                continue;
            }
            let Some(child) = open_child(fd, &name)? else {
                self.partial = true;
                self.add(path, vec![b"d".to_vec(), b"unreadable".to_vec()])?;
                continue;
            };
            self.add(path.clone(), vec![b"d".to_vec()])?;
            let again = rfs::fstat(&child).map_err(|_| err(UNREADABLE))?;
            if (again.st_dev, again.st_ino) != (st.st_dev, st.st_ino) {
                return Err(err(UNSTABLE));
            }
            self.dir(&child, &path, dev, depth + 1)?;
        }
        Ok(())
    }

    /// One module directory. A mark for the directory itself never sets
    /// `partial`: under the executor's unit these directories are always
    /// hidden, so that mark is the usual look, not a part of `/boot` left
    /// unseen, and telling it would make every look partial. An entry
    /// listed whose metadata may not be read is not the usual look and
    /// sets `partial` as elsewhere.
    fn modules<Fd: AsFd>(&mut self, root: Fd, rel: &str) -> Result<(), HostError> {
        let prefix = rel.as_bytes();
        let fd = match bootfiles::open_dir(root, rel) {
            Ok(Some(fd)) => fd,
            Ok(None) => return self.add(prefix.to_vec(), vec![b"missing".to_vec()]),
            Err(ReadError::Link) => return self.add(prefix.to_vec(), vec![b"link".to_vec()]),
            Err(ReadError::NotFile) => return self.add(prefix.to_vec(), vec![b"o".to_vec()]),
            Err(_) => return self.add(prefix.to_vec(), vec![b"unreadable".to_vec()]),
        };
        self.add(prefix.to_vec(), vec![b"d".to_vec()])?;
        let Some(names) = Self::names(&fd)? else {
            return self.add(join(prefix, b"."), vec![b"unreadable".to_vec()]);
        };
        for name in names {
            match Self::stat(&fd, &name)? {
                Looked::Stat(st) => self.add(join(prefix, &name), meta(&st))?,
                Looked::Gone => {}
                Looked::Denied => {
                    // Not the usual hidden look: the listing was read and
                    // only this entry refused, so part of it went unseen.
                    self.partial = true;
                    self.add(join(prefix, &name), vec![b"unreadable".to_vec()])?
                }
            }
        }
        Ok(())
    }
}

/// What the stat of a listed entry found.
enum Looked {
    Stat(rfs::Stat),
    /// Removed between the listing and the stat.
    Gone,
    /// Its metadata may not be read (`EACCES`, `EPERM`).
    Denied,
}

/// What a failed stat of a listed entry means. Any error but a missing
/// entry or a lack of permission fails the look.
fn stat_failed(e: Errno) -> Result<Looked, HostError> {
    match e {
        Errno::NOENT => Ok(Looked::Gone),
        Errno::ACCESS | Errno::PERM => Ok(Looked::Denied),
        _ => Err(err(UNREADABLE)),
    }
}

/// The directory `name` in `dir`, for reading its entries; `None` when
/// it may not be read.
fn open_child(dir: &OwnedFd, name: &[u8]) -> Result<Option<OwnedFd>, HostError> {
    let c = std::ffi::CString::new(name).map_err(|_| err(UNREADABLE))?;
    let c: &CStr = c.as_c_str();
    match rfs::openat(
        dir,
        c,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => Ok(Some(fd)),
        Err(Errno::ACCESS | Errno::PERM) => Ok(None),
        // Replaced by something else between the stat and the open.
        Err(_) => Err(err(UNSTABLE)),
    }
}

#[cfg(test)]
#[path = "bootinv_tests.rs"]
mod tests;

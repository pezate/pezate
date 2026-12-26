// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! File steps on the real machine.
//!
//! Every path is resolved with `openat2` and `RESOLVE_NO_SYMLINKS |
//! RESOLVE_NO_MAGICLINKS | RESOLVE_BENEATH` from a directory opened once
//! (`/` in production), so no link anywhere in the path is followed and
//! nothing outside that directory is reached. Where `openat2` answers
//! `ENOSYS` (a kernel before 5.6, or systemd's `RestrictSUIDSGID=yes`
//! filter), [`pezate_safe_open`] walks the path one component at a time
//! with the same checks; there is no fallback to a plain `open` that
//! follows links, and every other error of `openat2` refuses the step.
//!
//! The directory of a written file is opened once; the same descriptor is
//! used to check it and to write in it. It must belong to the configured
//! owner (root in production) and not be writable by group or others, so
//! between the checks and the rename only root can change what is there.
//!
//! A current file with extended attributes other than its SELinux label
//! (ACLs included) is not replaced in v1; the SELinux label is copied.
//!
//! [`Fs::writable`] asks, before anything is written, whether this
//! process could write a path as [`Fs::write`] does (see there). A write
//! the kernel refuses all the same (`EROFS`, `EACCES`) fails with
//! [`pezate_exec::FILE_STEP_NEEDS_HELPER`], not `io` or `permission`.
//!
//! A write goes to a new temporary file (random name, `O_EXCL`) in the same directory, which gets
//! the old file's owner and permission bits without setuid, setgid or
//! sticky, is synced and renamed into place; then the directory is synced.
//! A file that is executable now is never overwritten (it may be code root
//! runs). A new file is put in place with `RENAME_NOREPLACE`, so it never
//! replaces something that appeared meanwhile.
//!
//! # Where a directory lies against the root subvolume
//!
//! [`Fs::same_subvolume_as_root`] tells whether a directory is in the btrfs
//! subvolume mounted as the root (`/` in production), which is what a
//! snapper root snapshot holds and what `snapper rollback` replaces. It
//! compares `st_dev` from `fstat`: btrfs gives every subvolume its own
//! anonymous device number, reported by `stat` for every file in it, so two
//! directories on btrfs have the same `st_dev` exactly when they are in the
//! same subvolume of the same file system. A nested subvolume that is not
//! mounted separately (created with `btrfs subvolume create` inside the
//! root) is told apart too, which reading `/proc/self/mountinfo` (the
//! `subvolid=` of the mount that holds the path) would miss. Being apart
//! is not enough for the executor's own directories: such a subvolume
//! shows empty after a default-subvolume rollback, so they must also pass
//! the placement rule ([`crate::placement`], mounted through fstab).
//!
//! - The root must be btrfs (`fstatfs` magic `BTRFS_SUPER_MAGIC`), else
//!   the answer is `Unknown("root_not_btrfs")` for a directory on btrfs,
//!   ext2/3/4 or XFS: snapper on btrfs is the only snapshot backend in
//!   this version. A directory on any other file system is still told
//!   apart then (`Unknown(`[`FS_OWN_STORAGE`]`)` or
//!   `Unknown(`[`FS_TYPE_UNKNOWN`]`)`, as below), so that a host with
//!   `snapshot.backend = "none"`, which lifts the `root_not_btrfs` block,
//!   still refuses state kept in memory or on a share.
//! - Same `st_dev` as the root: `InsideRoot`.
//! - Another `st_dev` on btrfs, ext2/3/4 or XFS: `Separate` (another
//!   subvolume, or another file system on its own device).
//! - Another `st_dev` on a file system that keeps its data elsewhere than
//!   any local block device ([`OWN_STORAGE_MAGICS`]: NFS, SMB/CIFS, Ceph,
//!   9p on another machine; ZFS in its own pool; tmpfs and ramfs in
//!   memory): `Unknown(`[`FS_OWN_STORAGE`]`)`. The snapshot of the root
//!   subvolume cannot hold that data, so the approval screen lists it as
//!   outside; the state and audit log directories still may not be there
//!   (memory is lost at a reboot, and a network share may not be ours).
//! - Another `st_dev` on anything else (overlayfs, FUSE, an unknown
//!   magic): `Unknown(`[`FS_TYPE_UNKNOWN`]`)`. A stacked or user-space
//!   file system has its own device number but may keep its data in the
//!   root subvolume, so the approval screen lists it as not checked,
//!   never as outside.
//! - The directory is opened like every other path here (no link
//!   followed, never outside the root); nothing there is `Missing`, and
//!   any other error is `Unknown` with its code.
//!
//! - Under a directory the executor's unit hides ([`SANDBOX_HIDDEN_DIRS`],
//!   `/home` and `/root` by `ProtectHome=`), when that directory is
//!   `tmpfs` or `ramfs` here (`fstatfs` magic): `Unknown(`
//!   [`SANDBOX_HIDDEN`]`)`. systemd puts an empty tmpfs (or a bind of its
//!   inaccessible directory on `/run`) there, so the host's directory, and
//!   whether it is its own subvolume, cannot be seen; it is probably
//!   outside the rollback, and the caller lists it so. Only the magic of
//!   the hidden directory itself is read: never `/proc/1`, and never the
//!   mount flags of this namespace, which are the sandbox's (`/` is `ro`
//!   under `ProtectSystem=strict`), not the host's. A host that really
//!   has a tmpfs there gets the same answer, which is still right: tmpfs
//!   is not in the snapshot. `PrivateTmp=` needs no such rule: the
//!   private `/tmp` and `/var/tmp` are directories inside the host's, on
//!   the same file system, so `st_dev` still tells the host's subvolume.
//!
//! Limits: it says where the directory is now, as this process's mount
//! namespace sees it; it does not read snapper's configuration (the
//! executor checks separately that the snapper config snapshots `/`). The
//! btrfs ioctl that returns a subvolume id (`BTRFS_IOC_INO_LOOKUP`) would
//! need `unsafe`, which this workspace forbids, and is not needed for
//! "same or not".

use std::io::{Read, Write};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};

use pezate_exec::Placement;
use rustix::fs::{self as rfs, Mode, OFlags, RenameFlags, ResolveFlags};
use rustix::io::Errno;

/// Largest current file read for its hash.
pub const MAX_READ: u64 = 4 * 1024 * 1024;

/// Why a file operation was refused. Stable codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsError {
    /// Stable code.
    pub code: &'static str,
}

fn err(code: &'static str) -> FsError {
    FsError { code }
}

fn from_errno(e: Errno) -> FsError {
    match e {
        Errno::NOSYS => err("openat2_unavailable"),
        Errno::LOOP | Errno::XDEV => err("link_in_path"),
        Errno::NOENT => err("not_found"),
        Errno::ACCESS | Errno::PERM => err("permission"),
        _ => err("io"),
    }
}

/// [`from_errno`] for the calls that write (the temporary file, its
/// mode, the rename): a read-only file system or a refused permission
/// means this process cannot write there at all, and a file step there
/// needs the root helper ([`pezate_exec::FILE_STEP_NEEDS_HELPER`]).
fn write_errno(e: Errno) -> FsError {
    match e {
        Errno::ROFS | Errno::ACCESS => err(pezate_exec::FILE_STEP_NEEDS_HELPER),
        _ => from_errno(e),
    }
}

/// Whether `access` on `name` in `dir` is allowed for this process:
/// `Ok(false)` when the kernel refuses it (read-only, not permitted),
/// `Ok(true)` when nothing is there and `missing_ok`.
fn may(dir: &OwnedFd, name: &str, access: rfs::Access, missing_ok: bool) -> Result<bool, FsError> {
    // No flags: plain `faccessat`, with the real ids, which are this
    // process's own (the executor is not setuid). `faccessat2` may be
    // missing, or refused by a seccomp filter.
    match rfs::accessat(dir, name, access, rfs::AtFlags::empty()) {
        Ok(()) => Ok(true),
        Err(Errno::NOENT) if missing_ok => Ok(true),
        Err(Errno::ROFS | Errno::ACCESS | Errno::PERM) => Ok(false),
        Err(e) => Err(from_errno(e)),
    }
}

/// What is at a path now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Info {
    /// Something is there.
    pub exists: bool,
    /// It is a regular file.
    pub regular: bool,
    /// It is a regular file with an execute bit.
    pub executable: bool,
    /// Its directory is on the same file system as the snapshot root that
    /// covers it (so the snapshot holds it).
    pub in_snapshot: bool,
    /// It is a regular file with an extended attribute other than its
    /// SELinux label, or one whose names could not be listed
    /// ([`other_xattr`]). `false` when nothing is there or it is not a
    /// regular file.
    pub other_xattr: bool,
}

/// Files under one directory.
#[derive(Debug)]
pub struct Fs {
    root: OwnedFd,
    /// Directories a snapshot covers, e.g. `/` for a snapper root config.
    snapshot_roots: Vec<String>,
    /// The uid every written-in directory must belong to (0 in production).
    dir_owner: u32,
}

const SELINUX: &str = "security.selinux";

/// Most bytes of the list of extended attribute names read.
const XATTR_LIST_MAX: usize = 64 * 1024;

/// The names in a list as `listxattr(2)` gives it (each name ends with a
/// NUL), from the first `n` elements of `buf`.
fn names_of<C: Copy + Into<i64>>(buf: &[C], n: usize) -> Vec<String> {
    // c_char is i8 or u8 depending on the CPU; both convert to i64, and
    // the low byte is the byte.
    let bytes: Vec<u8> = buf
        .iter()
        .take(n)
        .map(|c| {
            let v: i64 = (*c).into();
            (v & 0xff) as u8
        })
        .collect();
    bytes
        .split(|b| *b == 0)
        .filter(|b| !b.is_empty())
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .collect()
}

/// Names of the extended attributes on `fd`.
fn xattr_names(fd: &OwnedFd) -> Result<Vec<String>, FsError> {
    // The element type is whatever rustix uses for c_char on this CPU.
    let mut buf = vec![Default::default(); XATTR_LIST_MAX];
    let n = match rfs::flistxattr(fd, &mut buf) {
        Ok(n) => n,
        Err(Errno::NOTSUP) => return Ok(vec![]),
        Err(_) => return Err(err("has_xattr")),
    };
    Ok(names_of(&buf, n))
}

/// The extended attribute names of `fd`, a descriptor opened with
/// `O_PATH` (no link followed, no permission on the file needed). They are
/// listed from that descriptor with `flistxattr`; a kernel that does not
/// take an `O_PATH` descriptor there answers `EBADF`, and then they are
/// listed with `listxattr` through the descriptor's `/proc/self/fd` entry,
/// which names the same open file (listxattr(2)). A file system without
/// extended attributes (`ENOTSUP`) has none. `None` when they could not
/// be listed. xattr(7): the names can be listed by a user who can search
/// the file's directory (`trusted.*` names only with `CAP_SYS_ADMIN`,
/// which the executor does not have). Reads only.
fn path_fd_names(fd: &OwnedFd) -> Option<Vec<String>> {
    let mut buf = vec![Default::default(); XATTR_LIST_MAX];
    let n = match rfs::flistxattr(fd, &mut buf) {
        Ok(n) => n,
        Err(Errno::NOTSUP) => return Some(vec![]),
        Err(Errno::BADF) => {
            let path = format!("/proc/self/fd/{}", fd.as_raw_fd());
            match rfs::listxattr(path.as_str(), &mut buf) {
                Ok(n) => n,
                Err(Errno::NOTSUP) => return Some(vec![]),
                Err(_) => return None,
            }
        }
        Err(_) => return None,
    };
    Some(names_of(&buf, n))
}

/// Whether listed names hold the SELinux label: names that could not be
/// listed count as holding it.
fn has_label(names: Option<Vec<String>>) -> bool {
    names.is_none_or(|n| n.iter().any(|n| n == SELINUX))
}

/// Whether the regular file `name` in `dir` has an extended attribute
/// other than its SELinux label, or its names cannot be listed: a file
/// whose attributes are not known counts as one that has some. Asked for
/// a file the executor may not be able to read, so it is opened with
/// `O_PATH` and its names listed as [`path_fd_names`] does.
fn other_xattr(dir: &OwnedFd, name: &str) -> bool {
    let Ok(fd) = pezate_safe_open::openat2(
        dir,
        name,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        RESOLVE,
    ) else {
        return true;
    };
    match rfs::fstat(&fd) {
        Ok(st) if rfs::FileType::from_raw_mode(st.st_mode) == rfs::FileType::RegularFile => {}
        _ => return true,
    }
    path_fd_names(&fd).is_none_or(|names| names.iter().any(|n| n != SELINUX))
}

/// 32 hex characters from the kernel's random source.
fn random_name() -> Result<String, FsError> {
    let mut b = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .map_err(|_| err("random"))?;
    use std::fmt::Write;
    Ok(b.iter().fold(String::with_capacity(32), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    }))
}

const RESOLVE: ResolveFlags = ResolveFlags::NO_SYMLINKS
    .union(ResolveFlags::NO_MAGICLINKS)
    .union(ResolveFlags::BENEATH);

// `statfs` magic numbers: constants from the Linux UAPI header
// `linux/magic.h`, as documented in statfs(2), unless noted.

/// `statfs` magic of btrfs.
pub const BTRFS_SUPER_MAGIC: u32 = 0x9123_683e;
/// `statfs` magic of ext2, ext3 and ext4.
pub const EXT4_SUPER_MAGIC: u32 = 0xef53;
/// `statfs` magic of XFS.
pub const XFS_SUPER_MAGIC: u32 = 0x5846_5342;

/// `statfs` magic of tmpfs.
pub const TMPFS_MAGIC: u32 = 0x0102_1994;
/// `statfs` magic of ramfs.
pub const RAMFS_MAGIC: u32 = 0x8584_58f6;
/// `statfs` magic of NFS (also `rustix::fs::NFS_SUPER_MAGIC`).
pub const NFS_SUPER_MAGIC: u32 = 0x6969;
/// `statfs` magic of the old smbfs.
pub const SMB_SUPER_MAGIC: u32 = 0x517b;
/// `statfs` magic of cifs.
pub const CIFS_SUPER_MAGIC: u32 = 0xff53_4d42;
/// `statfs` magic of cifs mounted as SMB2 and later.
pub const SMB2_SUPER_MAGIC: u32 = 0xfe53_4d42;
/// `statfs` magic of CephFS.
pub const CEPH_SUPER_MAGIC: u32 = 0x00c3_6400;
/// `statfs` magic of 9p (`V9FS_MAGIC`).
pub const V9FS_MAGIC: u32 = 0x0102_1997;
/// `statfs` magic of ZFS on Linux (`ZFS_SUPER_MAGIC` of OpenZFS; it is
/// not in the UAPI `linux/magic.h`, since ZFS is out of tree).
pub const ZFS_SUPER_MAGIC: u32 = 0x2fc1_2fc1;
/// `statfs` magic of overlayfs: stacked, its upper
/// directory may be in the root subvolume.
pub const OVERLAYFS_SUPER_MAGIC: u32 = 0x794c_7630;
/// `statfs` magic of FUSE: its data may be anywhere,
/// the root subvolume included.
pub const FUSE_SUPER_MAGIC: u32 = 0x6573_5546;

/// File systems that keep their data apart from every local block device
/// the snapshot could hold: on another machine (NFS, SMB/CIFS, Ceph, 9p),
/// in a ZFS pool, or in memory (tmpfs, ramfs). On another device than the
/// root they are `Unknown(`[`FS_OWN_STORAGE`]`)`: listed as outside.
/// Overlayfs and FUSE are deliberately not here.
pub const OWN_STORAGE_MAGICS: &[u32] = &[
    NFS_SUPER_MAGIC,
    SMB_SUPER_MAGIC,
    CIFS_SUPER_MAGIC,
    SMB2_SUPER_MAGIC,
    CEPH_SUPER_MAGIC,
    V9FS_MAGIC,
    ZFS_SUPER_MAGIC,
    TMPFS_MAGIC,
    RAMFS_MAGIC,
];

/// The directories the executor's systemd unit hides with
/// `ProtectHome=yes` that are among the measured places
/// ([`pezate_exec::SEPARATE_CANDIDATES`]); see the module documentation.
pub const SANDBOX_HIDDEN_DIRS: &[&str] = &["/home", "/root"];

/// The [`Placement::Unknown`] code of a path the sandbox hides: it cannot
/// be checked and is probably outside the rollback. The executor lists
/// such places apart, as likely outside
/// ([`pezate_exec::PlacementReport::outside_sandbox_hidden`]).
pub const SANDBOX_HIDDEN: &str = pezate_exec::SANDBOX_HIDDEN;

/// The [`Placement::Unknown`] code of another device than the root's on a
/// file system of [`OWN_STORAGE_MAGICS`]; see the module documentation.
pub const FS_OWN_STORAGE: &str = pezate_exec::FS_OWN_STORAGE;

/// The [`Placement::Unknown`] code of another device than the root's on
/// any other file system than btrfs, ext2/3/4, XFS and
/// [`OWN_STORAGE_MAGICS`]; see the module documentation.
pub const FS_TYPE_UNKNOWN: &str = pezate_exec::FS_TYPE_UNKNOWN;

/// Whether a hidden directory ([`SANDBOX_HIDDEN_DIRS`]) whose `fstatfs`
/// magic is `magic` is the sandbox's cover rather than the host's.
pub fn covered_by_sandbox(magic: u32) -> bool {
    magic == TMPFS_MAGIC || magic == RAMFS_MAGIC
}

/// The answer for a path under a [`SANDBOX_HIDDEN_DIRS`] entry whose magic
/// is `cover_magic`, before the path itself is looked at:
/// `Unknown(SANDBOX_HIDDEN)` when the root is btrfs and the entry is the
/// sandbox's cover, else `None` (the usual rules of [`placement`] apply).
pub fn hidden_placement(root_magic: u32, cover_magic: Option<u32>) -> Option<Placement> {
    (root_magic == BTRFS_SUPER_MAGIC && cover_magic.is_some_and(covered_by_sandbox))
        .then_some(Placement::Unknown(SANDBOX_HIDDEN))
}

/// The file system type of `fd`, as the low 32 bits of `f_type` (its C
/// type is signed on some architectures).
pub(crate) fn fs_magic<Fd: AsFd>(fd: Fd) -> Result<u32, Errno> {
    let st = rfs::fstatfs(fd)?;
    Ok(u32::try_from(i128::from(st.f_type) & 0xffff_ffff).unwrap_or(0))
}

/// The answer for a directory on a local file system (btrfs, ext2/3/4,
/// XFS) when the root is not btrfs.
pub const ROOT_NOT_BTRFS: &str = pezate_exec::ROOT_NOT_BTRFS;

/// The decision of [`Fs::same_subvolume_as_root`] from what `fstat` and
/// `fstatfs` said about the root and the directory.
pub fn placement(root_dev: u64, root_magic: u32, dev: u64, magic: u32) -> Placement {
    let local = [BTRFS_SUPER_MAGIC, EXT4_SUPER_MAGIC, XFS_SUPER_MAGIC].contains(&magic);
    if root_magic != BTRFS_SUPER_MAGIC {
        // No snapper rollback of `/` here, but the directory's own file
        // system still counts: a `none` host lifts only the "same as /"
        // block, never the one for state kept in memory, on a share, or
        // on a stacked file system.
        if local {
            Placement::Unknown(ROOT_NOT_BTRFS)
        } else if OWN_STORAGE_MAGICS.contains(&magic) {
            Placement::Unknown(FS_OWN_STORAGE)
        } else {
            Placement::Unknown(FS_TYPE_UNKNOWN)
        }
    } else if dev == root_dev {
        Placement::InsideRoot
    } else if local {
        Placement::Separate
    } else if OWN_STORAGE_MAGICS.contains(&magic) {
        Placement::Unknown(FS_OWN_STORAGE)
    } else {
        Placement::Unknown(FS_TYPE_UNKNOWN)
    }
}

/// Split an absolute path into its directory and last component, both
/// relative to the root. Refuses `.`, `..`, empty components and NUL.
fn split(path: &str) -> Result<(String, String), FsError> {
    let rest = path.strip_prefix('/').ok_or(err("not_absolute"))?;
    let parts: Vec<&str> = rest.split('/').collect();
    if parts
        .iter()
        .any(|p| p.is_empty() || *p == "." || *p == ".." || p.contains('\0'))
    {
        return Err(err("bad_path"));
    }
    let (name, dir) = parts.split_last().ok_or(err("bad_path"))?;
    let dir = if dir.is_empty() {
        ".".to_string()
    } else {
        dir.join("/")
    };
    Ok((dir, (*name).to_string()))
}

/// `dir` is `root` or under it, by whole components.
fn covers(root: &str, path: &str) -> bool {
    let root = root.trim_end_matches('/');
    root.is_empty()
        || path == root
        || path
            .strip_prefix(root)
            .is_some_and(|rest| rest.starts_with('/'))
}

impl Fs {
    /// Work under `root` (`/` in production).
    pub fn open(root: &str, snapshot_roots: Vec<String>, dir_owner: u32) -> Result<Fs, FsError> {
        let fd = rfs::open(
            root,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(from_errno)?;
        Ok(Fs {
            root: fd,
            snapshot_roots,
            dir_owner,
        })
    }

    fn at(&self, rel: &str, flags: OFlags, mode: Mode) -> Result<OwnedFd, FsError> {
        pezate_safe_open::openat2(&self.root, rel, flags | OFlags::CLOEXEC, mode, RESOLVE)
            .map_err(from_errno)
    }

    fn dir(&self, rel: &str) -> Result<OwnedFd, FsError> {
        self.at(rel, OFlags::PATH | OFlags::DIRECTORY, Mode::empty())
    }

    /// Open the file at `name` in `dir` for reading, without following a
    /// link or blocking on a FIFO. `None` if nothing is there.
    fn existing(&self, dir: &OwnedFd, name: &str) -> Result<Option<(OwnedFd, rfs::Stat)>, FsError> {
        let fd = match pezate_safe_open::openat2(
            dir,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
            RESOLVE,
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(e) => return Err(from_errno(e)),
        };
        let st = rfs::fstat(&fd).map_err(from_errno)?;
        Ok(Some((fd, st)))
    }

    /// Whether the directory at `path` (absolute, from this view's root) is
    /// in the same btrfs subvolume as the root; see the module
    /// documentation for the method and its limits.
    pub fn same_subvolume_as_root(&self, path: &str) -> Placement {
        if !path.starts_with('/')
            || path.len() > 4096
            || path.contains('\0')
            || path
                .split('/')
                .skip(1)
                .any(|c| c == "." || c == ".." || (c.is_empty() && path != "/"))
        {
            return Placement::Unknown("bad_path");
        }
        let (Ok(root), Ok(root_magic)) = (rfs::fstat(&self.root), fs_magic(&self.root)) else {
            return Placement::Unknown("root_unreadable");
        };
        if let Some(p) = hidden_placement(root_magic, self.cover_magic(path)) {
            return p;
        }
        let rel = path.trim_start_matches('/');
        let rel = if rel.is_empty() { "." } else { rel };
        let fd = match self.at(rel, OFlags::PATH | OFlags::DIRECTORY, Mode::empty()) {
            Ok(fd) => fd,
            Err(e) if e.code == "not_found" => return Placement::Missing,
            Err(e) => return Placement::Unknown(e.code),
        };
        let (Ok(st), Ok(magic)) = (rfs::fstat(&fd), fs_magic(&fd)) else {
            return Placement::Unknown("stat_failed");
        };
        placement(root.st_dev, root_magic, st.st_dev, magic)
    }

    /// The `fstatfs` magic of the [`SANDBOX_HIDDEN_DIRS`] entry `path` is
    /// at or under, if any and if it opens (no link followed). Nothing
    /// else is read.
    fn cover_magic(&self, path: &str) -> Option<u32> {
        let dir = SANDBOX_HIDDEN_DIRS.iter().find(|d| covers(d, path))?;
        let fd = self.dir(dir.trim_start_matches('/')).ok()?;
        fs_magic(&fd).ok()
    }

    /// What is at `path` now.
    pub fn info(&self, path: &str) -> Result<Info, FsError> {
        let (dir_rel, name) = split(path)?;
        let dir = self.dir(&dir_rel)?;
        let dir_dev = rfs::fstat(&dir).map_err(from_errno)?.st_dev;
        let in_snapshot = self
            .snapshot_roots
            .iter()
            .filter(|r| covers(r, path))
            .max_by_key(|r| r.len())
            .map(|r| -> Result<bool, FsError> {
                let rel = r.trim_start_matches('/');
                let rel = if rel.is_empty() { "." } else { rel };
                let root_dev = rfs::fstat(&self.dir(rel)?).map_err(from_errno)?.st_dev;
                Ok(root_dev == dir_dev)
            })
            .transpose()?
            .unwrap_or(false);
        let (exists, regular, executable) =
            match rfs::statat(&dir, name.as_str(), rfs::AtFlags::SYMLINK_NOFOLLOW) {
                Ok(st) => {
                    let regular =
                        rfs::FileType::from_raw_mode(st.st_mode) == rfs::FileType::RegularFile;
                    (true, regular, regular && st.st_mode & 0o111 != 0)
                }
                Err(Errno::NOENT) => (false, false, false),
                Err(e) => return Err(from_errno(e)),
            };
        let other_xattr = regular && other_xattr(&dir, &name);
        Ok(Info {
            exists,
            regular,
            executable,
            in_snapshot,
            other_xattr,
        })
    }

    /// Whether the folder of `path` or the file at `path` has an SELinux
    /// label (`security.selinux`, xattr(7)), or one whose names cannot be
    /// listed: such a label counts as there. The folder is opened with
    /// `O_PATH | O_DIRECTORY | O_NOFOLLOW` as every path here (no link
    /// followed anywhere on the way), the file with `O_PATH | O_NOFOLLOW`
    /// in it, and their names are listed as [`path_fd_names`] does. No
    /// file there: only the folder counts. Something there that is not a
    /// regular file counts as labelled (the executor refuses it before).
    /// A folder that cannot be opened is an error. Reads only.
    pub fn selinux_labelled(&self, path: &str) -> Result<bool, FsError> {
        let (dir_rel, name) = split(path)?;
        let dir = self.at(
            &dir_rel,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW,
            Mode::empty(),
        )?;
        if has_label(path_fd_names(&dir)) {
            return Ok(true);
        }
        let fd = match pezate_safe_open::openat2(
            &dir,
            name.as_str(),
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            RESOLVE,
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(false),
            Err(_) => return Ok(true),
        };
        match rfs::fstat(&fd) {
            Ok(st) if rfs::FileType::from_raw_mode(st.st_mode) == rfs::FileType::RegularFile => {}
            _ => return Ok(true),
        }
        Ok(has_label(path_fd_names(&fd)))
    }

    /// Whether this process, with its own user and in its own mount
    /// namespace, could write `path` as [`Fs::write`] does: its directory
    /// must allow writing and searching (the temporary file is created
    /// there and renamed into place), and a file already there must allow
    /// writing. Asked with `faccessat` (`W_OK`), which also says `EROFS`
    /// for a read-only mount, such as systemd's `ProtectSystem=strict`.
    /// The directory is opened as for every path here (no link followed);
    /// the last component is not a link by the time this is asked (the
    /// executor refuses anything but a regular file first), and the write
    /// refuses one anyway. Reads only.
    pub fn writable(&self, path: &str) -> Result<bool, FsError> {
        let (dir_rel, name) = split(path)?;
        let dir = self.dir(&dir_rel)?;
        if !may(
            &dir,
            ".",
            rfs::Access::WRITE_OK | rfs::Access::EXEC_OK,
            false,
        )? {
            return Ok(false);
        }
        may(&dir, &name, rfs::Access::WRITE_OK, true)
    }

    /// Write `content` to `path`. `before_sha256` is the hash the current
    /// file must have, or `None` if there must be no file.
    pub fn write(
        &self,
        path: &str,
        before_sha256: Option<&str>,
        content: &str,
    ) -> Result<(), FsError> {
        let (dir_rel, name) = split(path)?;
        // Opened once: checked and written in through the same descriptor.
        let dir = self.at(&dir_rel, OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty())?;
        let dst = rfs::fstat(&dir).map_err(from_errno)?;
        if dst.st_uid != self.dir_owner || dst.st_mode & 0o022 != 0 {
            return Err(err("dir_writable_by_others"));
        }
        let mut label = None;
        let (mode, owner) = match (self.existing(&dir, &name)?, before_sha256) {
            (None, None) => (0o644, None),
            (Some(_), None) => return Err(err("exists")),
            (None, Some(_)) => return Err(err("before_differs")),
            (Some((fd, st)), Some(want)) => {
                if rfs::FileType::from_raw_mode(st.st_mode) != rfs::FileType::RegularFile {
                    return Err(err("not_regular"));
                }
                if st.st_mode & 0o111 != 0 {
                    return Err(err("executable_target"));
                }
                for n in xattr_names(&fd)? {
                    if n != SELINUX {
                        return Err(err("has_xattr"));
                    }
                    let mut v = vec![0u8; 4096];
                    let len = rfs::fgetxattr(&fd, SELINUX, &mut v).map_err(|_| err("has_xattr"))?;
                    v.truncate(len);
                    label = Some(v);
                }
                let mut buf = Vec::new();
                std::fs::File::from(fd)
                    .take(MAX_READ + 1)
                    .read_to_end(&mut buf)
                    .map_err(|_| err("io"))?;
                if buf.len() as u64 > MAX_READ || pezate_plan_model::hash_bytes(&buf) != want {
                    return Err(err("before_differs"));
                }
                // Permission bits only: no setuid, setgid or sticky.
                (st.st_mode & 0o777, Some((st.st_uid, st.st_gid)))
            }
        };
        let tmp = format!(".pezate-{}.tmp", random_name()?);
        let fd = pezate_safe_open::openat2(
            &dir,
            tmp.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
            RESOLVE,
        )
        .map_err(write_errno)?;
        let result = (|| {
            if let Some((uid, gid)) = owner {
                std::os::unix::fs::fchown(&fd, Some(uid), Some(gid)).map_err(|_| err("io"))?;
            }
            if let Some(v) = &label {
                rfs::fsetxattr(&fd, SELINUX, v, rfs::XattrFlags::empty())
                    .map_err(|_| err("label"))?;
            }
            rfs::fchmod(&fd, Mode::from_raw_mode(mode)).map_err(write_errno)?;
            let mut f = std::fs::File::from(fd);
            f.write_all(content.as_bytes()).map_err(|_| err("io"))?;
            f.sync_all().map_err(|_| err("io"))?;
            drop(f);
            let flags = if owner.is_none() {
                RenameFlags::NOREPLACE
            } else {
                RenameFlags::empty()
            };
            rfs::renameat_with(&dir, tmp.as_str(), &dir, name.as_str(), flags).map_err(|e| {
                if e == Errno::EXIST {
                    err("exists")
                } else {
                    write_errno(e)
                }
            })
        })();
        if result.is_err() {
            let _ = rfs::unlinkat(&dir, tmp.as_str(), rfs::AtFlags::empty());
            return result;
        }
        rfs::fsync(dir.as_fd()).map_err(from_errno)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// A temporary directory, removed with its contents on drop, also when
    /// the test panics.
    struct TmpDir(std::path::PathBuf);

    impl Drop for TmpDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    impl std::ops::Deref for TmpDir {
        type Target = std::path::Path;
        fn deref(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl AsRef<std::path::Path> for TmpDir {
        fn as_ref(&self) -> &std::path::Path {
            &self.0
        }
    }

    fn tmp(tag: &str) -> TmpDir {
        let d = std::env::temp_dir().join(format!("pezate-fs-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("etc/app")).unwrap();
        TmpDir(d)
    }

    fn me() -> u32 {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata("/proc/self").unwrap().uid()
    }

    fn fs(d: &std::path::Path) -> Fs {
        Fs::open(d.to_str().unwrap(), vec!["/".into()], me()).unwrap()
    }

    #[test]
    fn create_and_replace() {
        let d = tmp("a");
        let f = fs(&d);
        f.write("/etc/app/a.conf", None, "one\n").unwrap();
        assert_eq!(std::fs::read(d.join("etc/app/a.conf")).unwrap(), b"one\n");
        assert_eq!(
            f.write("/etc/app/a.conf", None, "x").unwrap_err().code,
            "exists"
        );
        let h = pezate_plan_model::hash_bytes(b"one\n");
        std::fs::set_permissions(
            d.join("etc/app/a.conf"),
            std::fs::Permissions::from_mode(0o640),
        )
        .unwrap();
        f.write("/etc/app/a.conf", Some(&h), "two\n").unwrap();
        assert_eq!(std::fs::read(d.join("etc/app/a.conf")).unwrap(), b"two\n");
        let mode = std::fs::metadata(d.join("etc/app/a.conf"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o7777, 0o640, "keeps the permission bits");
        // The old hash no longer matches.
        assert_eq!(
            f.write("/etc/app/a.conf", Some(&h), "three\n")
                .unwrap_err()
                .code,
            "before_differs"
        );
        assert_eq!(
            std::fs::read_dir(d.join("etc/app")).unwrap().count(),
            1,
            "no temp left"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn links_executables_and_escapes_are_refused() {
        let d = tmp("b");
        let f = fs(&d);
        // A link in the directory part.
        std::os::unix::fs::symlink(d.join("etc/app"), d.join("etc/link")).unwrap();
        assert_eq!(
            f.write("/etc/link/x", None, "x").unwrap_err().code,
            "link_in_path"
        );
        // A link as the last component.
        std::fs::write(d.join("etc/app/real"), b"r").unwrap();
        std::os::unix::fs::symlink(d.join("etc/app/real"), d.join("etc/app/l")).unwrap();
        let h = pezate_plan_model::hash_bytes(b"r");
        assert!(f.write("/etc/app/l", Some(&h), "x").is_err());
        assert_eq!(
            f.write("/etc/app/l", None, "x").unwrap_err().code,
            "link_in_path"
        );
        assert_eq!(std::fs::read(d.join("etc/app/real")).unwrap(), b"r");
        // An executable file, even with the right hash.
        std::fs::write(d.join("etc/app/run"), b"r").unwrap();
        std::fs::set_permissions(
            d.join("etc/app/run"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        assert_eq!(
            f.write("/etc/app/run", Some(&h), "x").unwrap_err().code,
            "executable_target"
        );
        assert!(f.info("/etc/app/run").unwrap().executable);
        // Setuid is dropped on replace.
        std::fs::write(d.join("etc/app/s"), b"r").unwrap();
        std::fs::set_permissions(d.join("etc/app/s"), std::fs::Permissions::from_mode(0o4644))
            .unwrap();
        f.write("/etc/app/s", Some(&h), "x").unwrap();
        let mode = std::fs::metadata(d.join("etc/app/s"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o7777, 0o644);
        // Extended attributes other than the SELinux label block a replace.
        std::fs::write(d.join("etc/app/x"), b"r").unwrap();
        let tagged = {
            let fd = rfs::open(
                d.join("etc/app/x").as_path(),
                OFlags::RDONLY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .unwrap();
            rfs::fsetxattr(&fd, "user.pezate-test", b"1", rfs::XattrFlags::empty()).is_ok()
        };
        if !tagged && std::env::var_os("PEZATE_REQUIRE_XATTR").is_some() {
            panic!("user xattrs are required (PEZATE_REQUIRE_XATTR)");
        }
        if tagged {
            assert_eq!(
                f.write("/etc/app/x", Some(&h), "y").unwrap_err().code,
                "has_xattr"
            );
        } else {
            eprintln!("skipped the xattr case: this file system has no user xattrs");
        }
        for bad in ["etc/x", "/etc/../x", "/etc//x", "/etc/./x", "/"] {
            assert!(f.write(bad, None, "x").is_err(), "{bad}");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn read_only_and_refused_writes_need_the_helper() {
        use pezate_exec::FILE_STEP_NEEDS_HELPER;
        // EROFS (systemd's ProtectSystem=strict) and EACCES, as the
        // kernel answers a write: the new code, never `io`.
        assert_eq!(write_errno(Errno::ROFS).code, FILE_STEP_NEEDS_HELPER);
        assert_eq!(write_errno(Errno::ACCESS).code, FILE_STEP_NEEDS_HELPER);
        assert_eq!(write_errno(Errno::IO).code, "io");
        assert_eq!(write_errno(Errno::NOSPC).code, "io");
        assert_eq!(write_errno(Errno::LOOP).code, "link_in_path");
    }

    #[test]
    fn writable_asks_for_the_directory_and_the_file() {
        let d = tmp("w");
        let f = fs(&d);
        let app = d.join("etc/app");
        std::fs::set_permissions(&app, std::fs::Permissions::from_mode(0o755)).unwrap();
        // A new file and an existing one, in a directory this process owns.
        assert!(f.writable("/etc/app/new.conf").unwrap());
        std::fs::write(app.join("old.conf"), b"one\n").unwrap();
        assert!(f.writable("/etc/app/old.conf").unwrap());
        // Links and bad paths are refused as everywhere here.
        std::os::unix::fs::symlink(&app, d.join("etc/link")).unwrap();
        assert_eq!(f.writable("/etc/link/x").unwrap_err().code, "link_in_path");
        assert_eq!(f.writable("etc/x").unwrap_err().code, "not_absolute");
        assert_eq!(f.writable("/none/x").unwrap_err().code, "not_found");
        if me() == 0 {
            // Root passes every permission check; only EROFS would stop it.
            eprintln!("skipped the permission cases: running as root");
            let _ = std::fs::remove_dir_all(&d);
            return;
        }
        // The file itself read-only: not writable, though a rename would
        // replace it (the executor asks for both).
        std::fs::set_permissions(app.join("old.conf"), std::fs::Permissions::from_mode(0o444))
            .unwrap();
        assert!(!f.writable("/etc/app/old.conf").unwrap());
        // The directory read-only: nothing in it is writable, new or not.
        std::fs::set_permissions(app.join("old.conf"), std::fs::Permissions::from_mode(0o644))
            .unwrap();
        std::fs::set_permissions(&app, std::fs::Permissions::from_mode(0o555)).unwrap();
        assert!(!f.writable("/etc/app/new.conf").unwrap());
        assert!(!f.writable("/etc/app/old.conf").unwrap());
        // And the write itself, should it be tried all the same: EACCES on
        // the temporary file, mapped to the same code, nothing left.
        let h = pezate_plan_model::hash_bytes(b"one\n");
        assert_eq!(
            f.write("/etc/app/new.conf", None, "x").unwrap_err().code,
            pezate_exec::FILE_STEP_NEEDS_HELPER
        );
        assert_eq!(
            f.write("/etc/app/old.conf", Some(&h), "x")
                .unwrap_err()
                .code,
            pezate_exec::FILE_STEP_NEEDS_HELPER
        );
        assert_eq!(std::fs::read(app.join("old.conf")).unwrap(), b"one\n");
        assert_eq!(std::fs::read_dir(&app).unwrap().count(), 1, "no temp left");
        std::fs::set_permissions(&app, std::fs::Permissions::from_mode(0o755)).unwrap();
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn placement_rules() {
        let b = BTRFS_SUPER_MAGIC;
        assert_eq!(placement(1, b, 1, b), Placement::InsideRoot);
        assert_eq!(placement(1, b, 2, b), Placement::Separate);
        assert_eq!(placement(1, b, 2, EXT4_SUPER_MAGIC), Placement::Separate);
        assert_eq!(placement(1, b, 2, XFS_SUPER_MAGIC), Placement::Separate);
        // NFS and the other file systems with their own storage: outside.
        for m in OWN_STORAGE_MAGICS {
            assert_eq!(
                placement(1, b, 2, *m),
                Placement::Unknown(FS_OWN_STORAGE),
                "{m:x}"
            );
        }
        assert_eq!(
            placement(1, b, 2, 0x6969),
            Placement::Unknown(FS_OWN_STORAGE)
        );
        // overlayfs, FUSE, an unknown magic: their own device, data maybe in
        // the root.
        for m in [OVERLAYFS_SUPER_MAGIC, FUSE_SUPER_MAGIC, 0x1234_5678] {
            assert!(!OWN_STORAGE_MAGICS.contains(&m));
            assert_eq!(
                placement(1, b, 2, m),
                Placement::Unknown(FS_TYPE_UNKNOWN),
                "{m:x}"
            );
        }
        // The same device as the root is inside, whatever the type says.
        assert_eq!(placement(1, b, 1, NFS_SUPER_MAGIC), Placement::InsideRoot);
        // The constants from the Linux UAPI header linux/magic.h, as documented
        // in statfs(2) (and rustix, for NFS).
        assert_eq!(u64::from(NFS_SUPER_MAGIC), rfs::NFS_SUPER_MAGIC as u64);
        assert_eq!(
            [
                OVERLAYFS_SUPER_MAGIC,
                FUSE_SUPER_MAGIC,
                TMPFS_MAGIC,
                V9FS_MAGIC
            ],
            [0x794c7630, 0x65735546, 0x01021994, 0x01021997]
        );
        assert_eq!(
            placement(1, EXT4_SUPER_MAGIC, 1, EXT4_SUPER_MAGIC),
            Placement::Unknown("root_not_btrfs")
        );
    }

    /// With a root that is not btrfs, a directory on a local
    /// file system is `root_not_btrfs` (the one block a `none` host may
    /// lift); one kept in memory, on a share or on a stacked or unknown
    /// file system keeps its own answer, whatever the device numbers.
    #[test]
    fn a_root_not_btrfs_still_tells_the_directory_file_system() {
        for root in [EXT4_SUPER_MAGIC, XFS_SUPER_MAGIC, TMPFS_MAGIC, 0x1234] {
            for dir in [BTRFS_SUPER_MAGIC, EXT4_SUPER_MAGIC, XFS_SUPER_MAGIC] {
                for dev in [1, 2] {
                    assert_eq!(
                        placement(1, root, dev, dir),
                        Placement::Unknown(ROOT_NOT_BTRFS),
                        "{root:x} {dir:x} {dev}"
                    );
                }
            }
            for dir in OWN_STORAGE_MAGICS {
                for dev in [1, 2] {
                    assert_eq!(
                        placement(1, root, dev, *dir),
                        Placement::Unknown(FS_OWN_STORAGE),
                        "{root:x} {dir:x}"
                    );
                }
            }
            for dir in [OVERLAYFS_SUPER_MAGIC, FUSE_SUPER_MAGIC, 0x1234] {
                assert_eq!(
                    placement(1, root, 2, dir),
                    Placement::Unknown(FS_TYPE_UNKNOWN),
                    "{root:x} {dir:x}"
                );
            }
        }
        assert_eq!(ROOT_NOT_BTRFS, "root_not_btrfs");
    }

    #[test]
    fn a_home_the_sandbox_covers_is_reported_not_dropped() {
        let b = BTRFS_SUPER_MAGIC;
        // The full decision for one path: the cover first, then the path.
        let decide = |cover: Option<u32>, dev: u64, magic: u32| {
            hidden_placement(b, cover).unwrap_or_else(|| placement(1, b, dev, magic))
        };
        // ProtectHome=yes or =tmpfs: /home is tmpfs here (or ramfs).
        for m in [TMPFS_MAGIC, RAMFS_MAGIC] {
            assert_eq!(
                decide(Some(m), 2, m),
                Placement::Unknown(SANDBOX_HIDDEN),
                "{m:x}"
            );
        }
        // A real /home in the root subvolume stays inside.
        assert_eq!(decide(Some(b), 1, b), Placement::InsideRoot);
        // A real /home that is its own subvolume or file system stays out.
        assert_eq!(decide(Some(b), 2, b), Placement::Separate);
        assert_eq!(
            decide(Some(EXT4_SUPER_MAGIC), 2, EXT4_SUPER_MAGIC),
            Placement::Separate
        );
        // Not under a hidden directory: tmpfs is the host's, in memory.
        assert_eq!(
            decide(None, 2, TMPFS_MAGIC),
            Placement::Unknown(FS_OWN_STORAGE)
        );
        // Without btrfs at the root nothing is snapshotted at all.
        assert_eq!(hidden_placement(EXT4_SUPER_MAGIC, Some(TMPFS_MAGIC)), None);
        assert_eq!(hidden_placement(b, None), None);
    }

    #[test]
    fn the_hidden_directories() {
        for d in SANDBOX_HIDDEN_DIRS {
            assert!(pezate_exec::SEPARATE_CANDIDATES.contains(d), "{d}");
        }
        for p in ["/home", "/home/alice", "/root", "/root/.cache"] {
            assert!(SANDBOX_HIDDEN_DIRS.iter().any(|d| covers(d, p)), "{p}");
        }
        for p in ["/homes", "/rootfs", "/var/tmp", "/tmp", "/", "/srv"] {
            assert!(!SANDBOX_HIDDEN_DIRS.iter().any(|d| covers(d, p)), "{p}");
        }
    }

    #[test]
    fn no_source_file_names_another_process_in_proc() {
        // Structural: what the sandbox hides is told from this process's
        // own view, never from `/proc/1` or any other pid.
        assert!(crate::mountinfo::MOUNTINFO.starts_with("/proc/self/"));
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let pat = ["/proc", "/"].concat();
        for e in std::fs::read_dir(src).unwrap() {
            let path = e.unwrap().path();
            let text = std::fs::read_to_string(&path).unwrap();
            // Code only; comments may say what is not read.
            for line in text.lines().filter(|l| !l.trim_start().starts_with("//")) {
                for (i, _) in line.match_indices(&pat) {
                    let next = line[i + pat.len()..].chars().next();
                    assert!(
                        !next.is_some_and(|c| c.is_ascii_digit() || c == '{'),
                        "{}: a /proc entry of another process: {line}",
                        path.display()
                    );
                }
            }
        }
    }

    #[test]
    fn same_subvolume_as_root_here() {
        // Whatever this machine's file system: the answer must agree with
        // fstatfs and fstat, and nothing is guessed.
        let d = tmp("p");
        let f = fs(&d);
        let root_btrfs = fs_magic(&f.root).unwrap() == BTRFS_SUPER_MAGIC;
        // Real (uncovered) /home and /root keep the usual answer.
        std::fs::create_dir_all(d.join("home/alice")).unwrap();
        std::fs::create_dir_all(d.join("root")).unwrap();
        for p in ["/", "/etc", "/etc/app", "/home", "/home/alice", "/root"] {
            let got = f.same_subvolume_as_root(p);
            if root_btrfs {
                assert_eq!(got, Placement::InsideRoot, "{p}");
            } else {
                // The directory's own file system, as the root's.
                let m = fs_magic(&f.root).unwrap();
                assert_eq!(got, placement(0, m, 0, m), "{p}");
                assert!(matches!(got, Placement::Unknown(_)), "{p}");
            }
        }
        if root_btrfs {
            assert_eq!(f.same_subvolume_as_root("/none"), Placement::Missing);
            std::os::unix::fs::symlink("/etc", d.join("l")).unwrap();
            assert_eq!(
                f.same_subvolume_as_root("/l"),
                Placement::Unknown("link_in_path")
            );
        }
        for bad in ["etc", "/etc/../etc", "/etc//app", "/etc/./app", "/etc/"] {
            assert_eq!(
                f.same_subvolume_as_root(bad),
                Placement::Unknown("bad_path"),
                "{bad}"
            );
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_label_is_found_in_the_names_or_assumed_when_unlisted() {
        let n = |v: &[&str]| Some(v.iter().map(|s| (*s).to_string()).collect::<Vec<_>>());
        assert!(!has_label(n(&[])));
        assert!(!has_label(n(&["user.a", "security.capability"])));
        assert!(has_label(n(&["user.a", SELINUX])));
        assert!(has_label(None));
        assert_eq!(SELINUX, "security.selinux");
    }

    /// The SELinux label of the file and of its folder, as this host
    /// has them: setting `security.selinux` needs privileges, so the
    /// expected answer is what this process reads itself. Other names
    /// (`user.*`) never count.
    #[test]
    fn selinux_labelled_measures_the_file_and_its_folder() {
        let d = tmp("se");
        let f = fs(&d);
        let labelled = |p: &std::path::Path| {
            let mut buf = vec![0u8; XATTR_LIST_MAX];
            match rfs::listxattr(p, &mut buf) {
                Ok(n) => buf[..n].split(|b| *b == 0).any(|b| b == SELINUX.as_bytes()),
                Err(Errno::NOTSUP) => false,
                Err(e) => panic!("{e}"),
            }
        };
        let dir = d.join("etc/app");
        let p = dir.join("plain");
        std::fs::write(&p, b"r").unwrap();
        let tagged = {
            let fd =
                rfs::open(p.as_path(), OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()).unwrap();
            rfs::fsetxattr(&fd, "user.pezate-test", b"1", rfs::XattrFlags::empty()).is_ok()
        };
        let want = labelled(&dir) || labelled(&p);
        assert_eq!(
            f.selinux_labelled("/etc/app/plain").unwrap(),
            want,
            "{tagged}"
        );
        // Nothing there: the folder alone.
        assert_eq!(f.selinux_labelled("/etc/app/none").unwrap(), labelled(&dir));
        // Not a regular file, or a link: counted as labelled.
        std::os::unix::fs::symlink(&p, dir.join("l")).unwrap();
        assert!(f.selinux_labelled("/etc/app/l").unwrap());
        std::fs::create_dir(dir.join("sub")).unwrap();
        assert!(f.selinux_labelled("/etc/app/sub").unwrap());
        // A folder that is a link, or not there: an error, never "none".
        std::os::unix::fs::symlink(&dir, d.join("etc/ln")).unwrap();
        assert!(f.selinux_labelled("/etc/ln/plain").is_err());
        assert!(f.selinux_labelled("/etc/missing/plain").is_err());
        assert!(f.selinux_labelled("relative").is_err());
        // A file this process cannot read: still measured through O_PATH.
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o000)).unwrap();
        assert_eq!(f.selinux_labelled("/etc/app/plain").unwrap(), want);
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn info_lists_xattr_names_also_of_a_file_it_cannot_read() {
        let d = tmp("xa");
        let f = fs(&d);
        let p = d.join("etc/app/plain");
        std::fs::write(&p, b"r").unwrap();
        // No attribute, or the file system has none: nothing other.
        let plain = f.info("/etc/app/plain").unwrap();
        assert!(plain.exists && plain.regular && !plain.other_xattr);
        // Nothing there, or not a regular file: not measured.
        assert!(!f.info("/etc/app/none").unwrap().other_xattr);
        std::os::unix::fs::symlink(&p, d.join("etc/app/l")).unwrap();
        assert!(!f.info("/etc/app/l").unwrap().other_xattr);
        let x = d.join("etc/app/x");
        std::fs::write(&x, b"r").unwrap();
        let tagged = {
            let fd =
                rfs::open(x.as_path(), OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()).unwrap();
            rfs::fsetxattr(&fd, "user.pezate-test", b"1", rfs::XattrFlags::empty()).is_ok()
        };
        if !tagged && std::env::var_os("PEZATE_REQUIRE_XATTR").is_some() {
            panic!("user xattrs are required (PEZATE_REQUIRE_XATTR)");
        }
        if tagged {
            assert!(f.info("/etc/app/x").unwrap().other_xattr);
            // A file this process cannot read: its names are listed all
            // the same (O_PATH), or it counts as having some. Either way
            // it is never taken as having none.
            std::fs::set_permissions(&x, std::fs::Permissions::from_mode(0o000)).unwrap();
            assert!(f.info("/etc/app/x").unwrap().other_xattr);
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o000)).unwrap();
            let unreadable = f.info("/etc/app/plain").unwrap();
            if std::fs::read(&p).is_err() {
                // Not root: the names of a file with none are still read
                // through O_PATH, so it is not taken as having some.
                assert!(!unreadable.other_xattr);
            }
        } else {
            eprintln!("skipped the xattr case: this file system has no user xattrs");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn info_and_snapshot_scope() {
        let d = tmp("c");
        let f = fs(&d);
        let i = f.info("/etc/app/none").unwrap();
        assert_eq!(
            (i.exists, i.executable, i.in_snapshot),
            (false, false, true)
        );
        let none = Fs::open(d.to_str().unwrap(), vec!["/srv".into()], me()).unwrap();
        assert!(!none.info("/etc/app/none").unwrap().in_snapshot);
        std::os::unix::fs::symlink("/x", d.join("etc/app/l")).unwrap();
        let l = f.info("/etc/app/l").unwrap();
        assert!(l.exists && !l.regular);
        // A directory others may write in is refused, as is one owned by
        // someone else.
        let app = d.join("etc/app");
        std::fs::set_permissions(&app, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(
            f.write("/etc/app/n", None, "x").unwrap_err().code,
            "dir_writable_by_others"
        );
        std::fs::set_permissions(&app, std::fs::Permissions::from_mode(0o755)).unwrap();
        let other = Fs::open(d.to_str().unwrap(), vec![], me().wrapping_add(1)).unwrap();
        assert_eq!(
            other.write("/etc/app/n", None, "x").unwrap_err().code,
            "dir_writable_by_others"
        );
        f.write("/etc/app/n", None, "x").unwrap();
        assert!(covers("/srv", "/srv/a") && !covers("/srv", "/srvx/a") && covers("/", "/a"));
        let _ = std::fs::remove_dir_all(&d);
    }
}

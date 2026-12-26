// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Gate 3: just before the switch, the helper compares the `/boot` of the
//! snapshot it switches to with the `/boot` in use now, and switches
//! nothing when they differ or cannot be compared.
//!
//! # Why
//!
//! On the one boot shape gate 2 accepts (`/` the btrfs top level, `/boot`
//! a plain directory in it, GRUB reading `/boot/grub` of that file
//! system), GRUB reads the kernels, the initrds and `grub.cfg` from the
//! top level's `/boot`. Switching the default subvolume does not roll
//! that `/boot` back, so `/boot` is always outside the rollback there,
//! and gate 3 always runs once gate 2 has passed. If `/boot` changed after
//! the snapshot (a boot part the executor's gate 1 did not see, a
//! compromised executor, an update made outside pezate), switching could
//! start the old system with new boot files.
//!
//! # What is compared
//!
//! - Before: `.snapshots/<N>/snapshot/boot` below `/`, the snapper
//!   config's subvolume (`/`, checked by check 2) with the snapshot
//!   number from the executor's state (checked by checks 3 to 6).
//!   `.snapshots` is opened first, then `<N>/snapshot` below it, each
//!   with no link in any component. The snapshot's mount is checked
//!   against the mount of `.snapshots`, never against the mount of `/`:
//!   in the unit, `ProtectSystem=strict` mounts `/` read-only and
//!   `ReadWritePaths=/.snapshots` mounts `.snapshots` again, writable, on
//!   itself ([`check_place`]):
//!   - the snapshot must be on the same mount as `.snapshots` (`statx`'s
//!     mount ID, which also stands in for `RESOLVE_NO_XDEV`, unavailable
//!     in the walk taken under the unit's seccomp filter): no other mount
//!     below `.snapshots` on the way; else `snapshot_boot_missing`;
//!   - when `.snapshots` is on the mount of `/` itself (no mount of its
//!     own), that is all, as before;
//!   - when it is a mount of its own, that mount must show the
//!     `.snapshots` subvolume of the btrfs of `/`. It is found in
//!     `proc/self/mountinfo` below the root (proc(5)) by its mount ID
//!     (statx(2): `stx_mnt_id` is the number in the first field of a
//!     mountinfo line), with the same reading as every other mount check
//!     ([`pezate_rollback_host::mountinfo::holding_mount`]), and must be:
//!     the mount at `/.snapshots`, not hidden by a later mount; btrfs,
//!     as `/` is; of the `major:minor` of `/` (proc(5): the `st_dev` of
//!     the file system; for btrfs the file system's device, the same for
//!     all its subvolumes, whereas `stat`'s `st_dev` differs from one
//!     subvolume to the next, so the descriptors' own `st_dev` cannot be
//!     compared); of the source of `/`; of the btrfs fsid that gate 2
//!     accepted for `/` (the `sys/fs/btrfs/<fsid>` whose `devices` holds
//!     the source, found again now for the source of this mount and
//!     compared with the value gate 2 found, so the mount is tied to the
//!     file system gate 2 checked; with no value from gate 2 the mount is
//!     refused); with as its root (the path from the top level) the
//!     subvolume of `/` followed by `.snapshots`; and mounted on the mount
//!     of the `/` descriptor (its parent ID, the second field of the line,
//!     is the `stx_mnt_id` of `/`: the mount `.snapshots` was reached
//!     from). The line for `/` it is compared with is the one the table
//!     holds `/` on, self-binds passed over as for every mount check, so
//!     its own ID may be that of a lower bind of the same mount. In
//!     production `.snapshots` must also be a btrfs subvolume root (inode
//!     256, on btrfs) and `/` btrfs. Else `snapshot_not_n`.
//!
//!   In production the snapshot must be the root of a btrfs subvolume
//!   (inode 256, on btrfs) that cannot be written although its mount can:
//!   `fstatvfs` must not say `ST_RDONLY` (on a read-only mount every
//!   write is refused and a writable subvolume could not be told apart),
//!   and `access(W_OK)` must answer `EROFS` (assumed for a read-only btrfs
//!   subvolume on a writable mount, to be confirmed on a test VM; the
//!   subvolume flag itself needs an ioctl with no safe wrapper). Else
//!   `snapshot_not_n`. Both are asked of the snapshot's own descriptor,
//!   so of the mount of `.snapshots` (writable in the unit), never of the
//!   read-only `/`. snapper's D-Bus interface gives no subvolume ID to
//!   compare with.
//! - Now: `boot` below `/`. It must be on the device and mount of `/` (no
//!   subvolume of its own, and in production not a subvolume root);
//!   else `boot_is_subvolume`.
//!
//! Each tree is read from its directory descriptor, one name at a time,
//! opened without following links. For each entry: its path from the
//! tree's root (bytes), its type (regular file, directory or link; any
//! other type is `unknown_type`), the low 12 bits of its mode, its owner
//! and group, and for a regular file its size and the sha256 of its
//! content (read in pieces, from a descriptor whose `fstat` is checked
//! again: a regular file of the same inode, and as many bytes read as it
//! said, else `unreadable`), for a link its target (never followed).
//! Times and inode numbers are not compared; nor is a directory's size,
//! which depends on the file system's own layout. The tree's root is an
//! entry too (with an empty path).
//!
//! - `efi` directly in `/boot`: only that it is there and a directory.
//!   The ESP mounted there now and the empty directory in the snapshot
//!   differ in mode and owner, and the ESP is outside the snapshot
//!   anyway; gate 2 has checked what GRUB reads from it. It is stat'ed
//!   without triggering an automount and never entered.
//! - Any other entry on another device or mount than its tree's root (a
//!   mount, or another btrfs subvolume, inside `/boot`), or in production
//!   a directory with inode 2 (what a subvolume nested in the snapshot is
//!   assumed to leave behind): `nested_mount`, never entered.
//! - `grub/grubenv`, as a regular file: GRUB's environment block, parsed
//!   as gate 2 reads it, without the `recordfail` key (GRUB sets it at
//!   boot and it does not choose what is booted). A block that holds
//!   nothing else counts as no block. One that cannot be parsed, or that
//!   has a key twice (which one GRUB uses would be lost by sorting), a
//!   backslash (GRUB's escape, which can carry a line into a value) or a
//!   control character, is compared by its bytes.
//! - A link is compared by its target, never followed. A target that may
//!   leave the tree (absolute and not `/boot` or below it, climbing above
//!   the tree's root, or `..` after another component, which a link in
//!   that component could move) is `link_outside`: GRUB would follow it
//!   to something not compared.
//!
//! Each entry is encoded as its fields, each preceded by its length in
//! decimal and `:`, so that no two trees encode alike; the entries are
//! sorted by path bytes, and the tree's summary is the sha256 of them
//! all. The same summaries pass. Otherwise the entries that differ say
//! what changed (one or more of [`BOOT_CHANGE_KINDS`]), and the code is
//! `boot_changed_since_snapshot` with the first of them as the detail:
//! v1 stops for any change.
//!
//! # Bounds
//!
//! [`LIMITS`]: at most 20000 entries in each tree, 16 levels deep, 4 GiB
//! of file content in both, 120 seconds in all (checked between pieces).
//! Beyond them: `limits` or `timeout`. Every failure to compare is
//! `boot_compare_failed`: nothing is switched.
//!
//! Only names, types, attributes and hashes are read into memory (and
//! the 1024 bytes of `grubenv`, and the mount table when `.snapshots` is
//! a mount of its own); only the two summaries, the counts and the kinds
//! leave this module. Nothing is written, and no program is started.

use std::collections::BTreeMap;
use std::ffi::CStr;
use std::io::Read;
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;
use std::time::{Duration, Instant};

use pezate_plan_model::StreamHash;
use pezate_rollback_core::boot::BOOT_CHANGE_KINDS;
use pezate_rollback_host::bootcfg::{GRUBENV_HEADER, GRUBENV_SIZE, GRUBENV_WARNING};
use pezate_rollback_host::bootfiles::{self, ReadError};
use rustix::fs::{
    self as rfs, Access, AtFlags, FileType, Mode, OFlags, StatVfsMountFlags, Statx, StatxFlags,
};
use rustix::io::Errno;

/// The bounds of one comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Most entries in each tree.
    pub entries: usize,
    /// Most path components of an entry.
    pub depth: usize,
    /// Most bytes of file content read in both trees.
    pub bytes: u64,
    /// Longest the whole comparison may take.
    pub time: Duration,
}

/// The production bounds.
pub const LIMITS: Limits = Limits {
    entries: 20_000,
    depth: 16,
    bytes: 4 << 30,
    time: Duration::from_secs(120),
};

/// `fstatfs`'s `f_type` for btrfs (statfs(2)).
pub const BTRFS_SUPER_MAGIC: u64 = 0x9123_683e;
/// The inode number of a btrfs subvolume's root directory.
const SUBVOL_ROOT_INO: u64 = 256;
/// The inode number assumed for the empty directory a nested subvolume
/// leaves in a snapshot.
const NESTED_SUBVOL_INO: u64 = 2;
/// The piece size of a file read.
const PIECE: usize = 64 * 1024;

/// A tree's summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    /// `sha256:<hex>` of the sorted, encoded entries.
    pub hash: String,
    /// The number of entries.
    pub entries: u32,
}

/// Both trees compared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Compared {
    /// The snapshot's `/boot`.
    pub before: Summary,
    /// The `/boot` in use.
    pub now: Summary,
    /// What differs, in the order of [`BOOT_CHANGE_KINDS`]; empty when
    /// the summaries are the same.
    pub changed: Vec<&'static str>,
}

/// Where and how to compare.
#[derive(Debug, Clone)]
pub struct Options<'a> {
    /// `/` in production.
    pub root: &'a Path,
    /// Whether the snapshot must be a read-only btrfs subvolume root and
    /// the inode numbers are looked at (production; a test tree is no
    /// btrfs).
    pub subvolume_checks: bool,
    /// [`LIMITS`] in production.
    pub limits: Limits,
    /// The btrfs fsid of `/` that gate 2 accepted; needed only when
    /// `.snapshots` is a mount of its own (refused without it).
    pub root_fsid: Option<&'a str>,
}

type Detail = &'static str;

/// What an entry's type is in the encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    File,
    Dir,
    Link,
    /// `efi` in `/boot`: present and a directory, nothing else.
    Efi,
    /// `grub/grubenv`, as its keys and values.
    Env,
}

impl Kind {
    fn tag(self) -> &'static [u8] {
        match self {
            Kind::File => b"f",
            Kind::Dir => b"d",
            Kind::Link => b"l",
            Kind::Efi => b"efi",
            Kind::Env => b"env",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    kind: Kind,
    /// Mode (low 12 bits), owner, group; none for [`Kind::Efi`] and
    /// [`Kind::Env`].
    attrs: Option<(u32, u32, u32)>,
    /// A file's size, a link's target length.
    size: Option<u64>,
    /// A file's hash, a link's target, an environment block's digest.
    data: Vec<u8>,
}

/// Compare `.snapshots/<snapshot>/snapshot/boot` with `boot`, below
/// `o.root`; the failure's detail ([`pezate_rollback_core::boot::BOOT_COMPARE_DETAILS`])
/// otherwise.
pub fn compare(o: &Options<'_>, snapshot: u32) -> Result<Compared, Detail> {
    let mut budget = Budget {
        limits: o.limits,
        deadline: Instant::now() + o.limits.time,
        bytes: 0,
    };
    let root = bootfiles::open_root(o.root).map_err(|_| "unreadable")?;
    let root_st = stat_fd(&root)?;
    let mut host = HostMounts { root: o.root };
    let snap = open_snapshot_boot(
        &root,
        &root_st,
        snapshot,
        o.subvolume_checks,
        o.root_fsid,
        &mut host,
    )?;
    let now = open_boot_now(&root, &root_st, o.subvolume_checks)?;
    let before = read_tree(&snap, o.subvolume_checks, &mut budget)?;
    let now = read_tree(&now, o.subvolume_checks, &mut budget)?;
    let (sb, sn) = (summary(&before), summary(&now));
    let changed = if sb.hash == sn.hash {
        Vec::new()
    } else {
        changes(&before, &now)
    };
    Ok(Compared {
        before: sb,
        now: sn,
        changed,
    })
}

struct Budget {
    limits: Limits,
    deadline: Instant,
    bytes: u64,
}

impl Budget {
    fn tick(&self) -> Result<(), Detail> {
        if Instant::now() > self.deadline {
            return Err("timeout");
        }
        Ok(())
    }
}

const NEEDED: StatxFlags = StatxFlags::TYPE
    .union(StatxFlags::MODE)
    .union(StatxFlags::UID)
    .union(StatxFlags::GID)
    .union(StatxFlags::INO)
    .union(StatxFlags::SIZE)
    .union(StatxFlags::MNT_ID);

fn checked(st: Statx) -> Result<Statx, Detail> {
    if StatxFlags::from_bits_retain(st.stx_mask).contains(NEEDED) {
        Ok(st)
    } else {
        Err("unreadable")
    }
}

/// `statx` of an open descriptor.
fn stat_fd<Fd: AsFd>(fd: Fd) -> Result<Statx, Detail> {
    checked(rfs::statx(fd, "", AtFlags::EMPTY_PATH, NEEDED).map_err(|_| "unreadable")?)
}

/// `statx` of `name` in `dir`, without following a link or triggering an
/// automount.
fn stat_at<Fd: AsFd>(dir: Fd, name: &CStr) -> Result<Statx, Detail> {
    let flags = AtFlags::SYMLINK_NOFOLLOW | AtFlags::NO_AUTOMOUNT;
    checked(rfs::statx(dir, name, flags, NEEDED).map_err(|_| "unreadable")?)
}

fn dev(st: &Statx) -> (u32, u32, u64) {
    (st.stx_dev_major, st.stx_dev_minor, st.stx_mnt_id)
}

fn file_type(st: &Statx) -> FileType {
    FileType::from_raw_mode(u32::from(st.stx_mode))
}

/// The snapshot's `boot` directory, checked as described in the module
/// documentation.
fn open_snapshot_boot(
    root: &OwnedFd,
    root_st: &Statx,
    snapshot: u32,
    subvolume_checks: bool,
    root_fsid: Option<&str>,
    host: &mut dyn MountFacts,
) -> Result<OwnedFd, Detail> {
    let missing = "snapshot_boot_missing";
    let open = |dir: &OwnedFd, rel: &str| match bootfiles::open_dir(dir, rel) {
        Ok(Some(fd)) => Ok(fd),
        Ok(None) | Err(ReadError::Link | ReadError::NotFile) => Err(missing),
        Err(_) => Err("unreadable"),
    };
    let fs_type = |fd: &OwnedFd| -> Result<u64, Detail> {
        Ok(bootfiles::place(fd).map_err(|_| "unreadable")?.fs_type)
    };
    // `.snapshots` first (on the mount of `/`, or a mount of its own),
    // then the snapshot below it. Both stay open until the checks are
    // done, so their mounts stay mounted and keep their IDs.
    let snapshots = open(root, SNAPSHOTS)?;
    let snapshots_st = stat_fd(&snapshots)?;
    let snap = open(&snapshots, &format!("{snapshot}/snapshot"))?;
    let snap_st = stat_fd(&snap)?;
    let placed = Placed {
        root_mnt: root_st.stx_mnt_id,
        root_fs_type: if subvolume_checks { fs_type(root)? } else { 0 },
        snapshots: SnapshotsDir {
            mnt_id: snapshots_st.stx_mnt_id,
            ino: snapshots_st.stx_ino,
            fs_type: if subvolume_checks {
                fs_type(&snapshots)?
            } else {
                0
            },
        },
        snapshot_mnt: snap_st.stx_mnt_id,
    };
    check_place(&placed, host, subvolume_checks, root_fsid)?;
    if subvolume_checks {
        if snap_st.stx_ino != SUBVOL_ROOT_INO || fs_type(&snap)? != BTRFS_SUPER_MAGIC {
            return Err("snapshot_not_n");
        }
        if !read_only_snapshot(&snap)? {
            return Err("snapshot_not_n");
        }
    }
    let boot = open(&snap, "boot")?;
    let boot_st = stat_fd(&boot)?;
    if dev(&boot_st) != dev(&snap_st) {
        return Err("nested_mount");
    }
    Ok(boot)
}

/// The snapshots directory, below the root.
const SNAPSHOTS: &str = ".snapshots";

/// What the descriptor of `.snapshots` says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SnapshotsDir {
    /// `statx`'s mount ID.
    mnt_id: u64,
    /// Its inode number.
    ino: u64,
    /// `fstatfs`'s `f_type` (0 when not read: no subvolume checks).
    fs_type: u64,
}

/// Where the snapshot was found, from the descriptors of `/`,
/// `.snapshots` and the snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Placed {
    /// The mount ID of `/`.
    root_mnt: u64,
    /// `fstatfs`'s `f_type` of `/` (0 when not read).
    root_fs_type: u64,
    /// `.snapshots`.
    snapshots: SnapshotsDir,
    /// The mount ID of the snapshot.
    snapshot_mnt: u64,
}

/// The host facts read only when `.snapshots` is a mount of its own.
trait MountFacts {
    /// The whole mount table (`proc/self/mountinfo` below the root).
    fn mountinfo(&mut self) -> Result<Vec<u8>, Detail>;
    /// The btrfs fsid of the file system on the device `source` (a
    /// mountinfo source); `None` when it cannot be told.
    fn fsid(&mut self, source: &str) -> Option<String>;
}

/// The real facts, below the root.
struct HostMounts<'a> {
    root: &'a Path,
}

impl MountFacts for HostMounts<'_> {
    fn mountinfo(&mut self) -> Result<Vec<u8>, Detail> {
        crate::boot::read_mountinfo(self.root).map_err(|_| "unreadable")
    }
    fn fsid(&mut self, source: &str) -> Option<String> {
        crate::boot::root_uuid(self.root, source).ok()
    }
}

/// Whether the snapshot is where it must be, as described in the module
/// documentation: on the mount of `.snapshots` (else
/// `snapshot_boot_missing`); and when `.snapshots` is a mount of its own,
/// that mount shows the `.snapshots` subvolume of the btrfs of `/` (else
/// `snapshot_not_n`, or `unreadable` when the mount table cannot be
/// read). `root_fsid` is the btrfs fsid gate 2 accepted for `/`.
fn check_place(
    p: &Placed,
    host: &mut dyn MountFacts,
    subvolume_checks: bool,
    root_fsid: Option<&str>,
) -> Result<(), Detail> {
    // Below another mount inside `.snapshots`, the mount differs: a mount
    // ID is never reached again below another mount.
    if p.snapshot_mnt != p.snapshots.mnt_id {
        return Err("snapshot_boot_missing");
    }
    if p.snapshots.mnt_id == p.root_mnt {
        return Ok(());
    }
    if subvolume_checks
        && (p.snapshots.ino != SUBVOL_ROOT_INO
            || p.snapshots.fs_type != BTRFS_SUPER_MAGIC
            || p.root_fs_type != BTRFS_SUPER_MAGIC)
    {
        return Err("snapshot_not_n");
    }
    let table = host.mountinfo()?;
    if snapshots_mount_ok(&table, p, root_fsid, host)? {
        Ok(())
    } else {
        Err("snapshot_not_n")
    }
}

/// Whether the mount of `.snapshots` in `table`, a whole mountinfo file,
/// shows the `.snapshots` subvolume of the btrfs of `/`: the mount at
/// `/.snapshots` (not hidden) with the descriptor's mount ID, mounted on
/// the mount of the `/` descriptor (its parent ID), btrfs as `/` is,
/// with the `major:minor` and the source of `/`, a source whose btrfs
/// fsid is `root_fsid` (gate 2's), and as its root the subvolume of `/`
/// followed by `.snapshots`. `Err` when the table cannot be read.
fn snapshots_mount_ok(
    table: &[u8],
    p: &Placed,
    root_fsid: Option<&str>,
    host: &mut dyn MountFacts,
) -> Result<bool, Detail> {
    use pezate_rollback_host::mountinfo::{holding_mount, subvol_name};
    let at = holding_mount(table, "/.snapshots").map_err(|_| "unreadable")?;
    let root = holding_mount(table, "/").map_err(|_| "unreadable")?;
    let (m, r) = (&at.mount, &root.mount);
    let wanted = subvol_name(&format!("{}/{SNAPSHOTS}", at.root.path()));
    let shape = !at.covered
        && m.id == p.snapshots.mnt_id
        && m.point == "/.snapshots"
        && m.parent == p.root_mnt
        && m.fstype == "btrfs"
        && r.fstype == "btrfs"
        && m.dev == at.root_dev
        && m.dev == r.dev
        && m.source == r.source
        && subvol_name(&m.root) == wanted;
    if !shape {
        return Ok(false);
    }
    // Found again for the source of this mount, and compared with what
    // gate 2 found for `/`, not with a second reading of the same source.
    let Some(want) = root_fsid else {
        return Ok(false);
    };
    Ok(host.fsid(&m.source).as_deref() == Some(want))
}

/// Whether the snapshot `fd` is a read-only subvolume on a writable
/// mount ([`read_only_subvolume`]), asked of its own descriptor, so of
/// the mount it is on.
fn read_only_snapshot(fd: &OwnedFd) -> Result<bool, Detail> {
    let mount = rfs::fstatvfs(fd).map_err(|_| "unreadable")?;
    let access = rfs::accessat(fd, ".", Access::WRITE_OK, AtFlags::empty());
    Ok(read_only_subvolume(mount.f_flag, access))
}

/// Whether a snapshot whose mount has `mount` flags and which answered
/// `access` to `access(W_OK)` is read-only by itself: `EROFS` on a
/// writable mount. On a read-only mount `EROFS` says nothing of the
/// subvolume.
fn read_only_subvolume(mount: StatVfsMountFlags, access: rustix::io::Result<()>) -> bool {
    !mount.contains(StatVfsMountFlags::RDONLY) && access == Err(Errno::ROFS)
}

/// The `boot` directory in use: in `/`'s subvolume, on its mount.
fn open_boot_now(
    root: &OwnedFd,
    root_st: &Statx,
    subvolume_checks: bool,
) -> Result<OwnedFd, Detail> {
    let boot = match bootfiles::open_dir(root, "boot") {
        Ok(Some(fd)) => fd,
        _ => return Err("unreadable"),
    };
    let st = stat_fd(&boot)?;
    if dev(&st) != dev(root_st) || (subvolume_checks && st.stx_ino == SUBVOL_ROOT_INO) {
        return Err("boot_is_subvolume");
    }
    Ok(boot)
}

/// Every entry of the tree at `top`, by path.
fn read_tree(
    top: &OwnedFd,
    subvolume_checks: bool,
    budget: &mut Budget,
) -> Result<BTreeMap<Vec<u8>, Entry>, Detail> {
    let st = stat_fd(top)?;
    if subvolume_checks && st.stx_ino == NESTED_SUBVOL_INO {
        return Err("nested_mount");
    }
    let mut w = Walk {
        root: dev(&st),
        subvolume_checks,
        budget,
        entries: BTreeMap::new(),
    };
    w.add(Vec::new(), dir_entry(&st))?;
    w.dir(top, &[], 0)?;
    Ok(w.entries)
}

fn attrs(st: &Statx) -> Option<(u32, u32, u32)> {
    Some((u32::from(st.stx_mode) & 0o7777, st.stx_uid, st.stx_gid))
}

fn dir_entry(st: &Statx) -> Entry {
    Entry {
        kind: Kind::Dir,
        attrs: attrs(st),
        size: None,
        data: Vec::new(),
    }
}

struct Walk<'a> {
    /// The device and mount of the tree's root.
    root: (u32, u32, u64),
    subvolume_checks: bool,
    budget: &'a mut Budget,
    entries: BTreeMap<Vec<u8>, Entry>,
}

impl Walk<'_> {
    fn add(&mut self, path: Vec<u8>, e: Entry) -> Result<(), Detail> {
        if self.entries.len() >= self.budget.limits.entries {
            return Err("limits");
        }
        self.entries.insert(path, e);
        Ok(())
    }

    /// The entries of the directory `fd`, at `prefix` (`depth`
    /// components).
    fn dir(&mut self, fd: &OwnedFd, prefix: &[u8], depth: usize) -> Result<(), Detail> {
        let mut names = Vec::new();
        for entry in rfs::Dir::read_from(fd).map_err(|_| "unreadable")? {
            let entry = entry.map_err(|_| "unreadable")?;
            let name = entry.file_name();
            if name.to_bytes() != b"." && name.to_bytes() != b".." {
                names.push(name.to_owned());
            }
            if names.len() > self.budget.limits.entries {
                return Err("limits");
            }
        }
        if !names.is_empty() && depth + 1 > self.budget.limits.depth {
            return Err("limits");
        }
        for name in names {
            self.budget.tick()?;
            let mut path = prefix.to_vec();
            if !path.is_empty() {
                path.push(b'/');
            }
            path.extend_from_slice(name.to_bytes());
            let st = stat_at(fd, &name)?;
            let ty = file_type(&st);
            if depth == 0 && name.to_bytes() == b"efi" && ty == FileType::Directory {
                let efi = Entry {
                    kind: Kind::Efi,
                    attrs: None,
                    size: None,
                    data: Vec::new(),
                };
                self.add(path, efi)?;
                continue;
            }
            let nested = self.subvolume_checks
                && ty == FileType::Directory
                && st.stx_ino == NESTED_SUBVOL_INO;
            if dev(&st) != self.root || nested {
                return Err("nested_mount");
            }
            match ty {
                FileType::RegularFile => self.file(fd, &name, &st, path)?,
                FileType::Directory => {
                    let sub = open_child(fd, &name, OFlags::DIRECTORY)?;
                    same(&sub, &st)?;
                    self.add(path.clone(), dir_entry(&st))?;
                    self.dir(&sub, &path, depth + 1)?;
                }
                FileType::Symlink => {
                    let target = rfs::readlinkat(fd, name.as_c_str(), Vec::new())
                        .map_err(|_| "unreadable")?
                        .into_bytes();
                    if !link_inside(&path, &target) {
                        return Err("link_outside");
                    }
                    let link = Entry {
                        kind: Kind::Link,
                        attrs: attrs(&st),
                        size: Some(target.len() as u64),
                        data: target,
                    };
                    self.add(path, link)?;
                }
                _ => return Err("unknown_type"),
            }
        }
        Ok(())
    }

    /// A regular file: its hash, read whole; `grub/grubenv` as its keys.
    fn file(
        &mut self,
        dir: &OwnedFd,
        name: &CStr,
        st: &Statx,
        path: Vec<u8>,
    ) -> Result<(), Detail> {
        let fd = open_child(dir, name, OFlags::NONBLOCK | OFlags::NOCTTY)?;
        let size = same(&fd, st)?;
        self.budget.bytes = self.budget.bytes.saturating_add(size);
        if self.budget.bytes > self.budget.limits.bytes {
            return Err("limits");
        }
        let env = path == b"grub/grubenv";
        let mut keep = Vec::new();
        let mut h = StreamHash::new();
        let mut f = std::fs::File::from(fd);
        let mut buf = vec![0u8; PIECE];
        let mut read = 0u64;
        loop {
            self.budget.tick()?;
            let n = match f.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return Err("unreadable"),
            };
            read += n as u64;
            if read > size {
                return Err("unreadable");
            }
            h.update(&buf[..n]);
            if env && keep.len() + n <= GRUBENV_SIZE {
                keep.extend_from_slice(&buf[..n]);
            }
        }
        if read != size {
            return Err("unreadable");
        }
        let hash = h.finish();
        if env {
            let keys = (read == GRUBENV_SIZE as u64)
                .then(|| grubenv_keys(&keep))
                .flatten();
            let data = match keys {
                Some(k) if k.is_empty() => return Ok(()),
                Some(k) => k,
                None => [b"raw:".as_slice(), hash.as_bytes()].concat(),
            };
            let e = Entry {
                kind: Kind::Env,
                attrs: None,
                size: None,
                data,
            };
            return self.add(path, e);
        }
        let e = Entry {
            kind: Kind::File,
            attrs: attrs(st),
            size: Some(size),
            data: hash.into_bytes(),
        };
        self.add(path, e)
    }
}

/// `name` in `dir`, opened read-only without following a link.
fn open_child(dir: &OwnedFd, name: &CStr, extra: OFlags) -> Result<OwnedFd, Detail> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | extra;
    rfs::openat(dir, name, flags, Mode::empty()).map_err(|_| "unreadable")
}

/// `fd` is what `st` described (the same inode, device and type); its
/// size.
fn same(fd: &OwnedFd, st: &Statx) -> Result<u64, Detail> {
    let now = stat_fd(fd)?;
    if now.stx_ino != st.stx_ino || dev(&now) != dev(st) || file_type(&now) != file_type(st) {
        return Err("unreadable");
    }
    Ok(now.stx_size)
}

/// Whether a link at `path` (from the tree's root) to `target` stays in
/// the tree, read by its components alone: an absolute target names
/// `/boot` or below with no `..`; a relative one has its `..` only
/// first, no more of them than the link's directory is deep.
fn link_inside(path: &[u8], target: &[u8]) -> bool {
    let mut parts = target
        .split(|c| *c == b'/')
        .filter(|p| !p.is_empty() && *p != b".");
    let mut up_allowed = if target.starts_with(b"/") {
        if parts.next() != Some(b"boot".as_slice()) {
            return false;
        }
        0
    } else {
        path.iter().filter(|c| **c == b'/').count()
    };
    let mut leading = true;
    for p in parts {
        if p == b".." {
            if !leading || up_allowed == 0 {
                return false;
            }
            up_allowed -= 1;
        } else {
            leading = false;
        }
    }
    true
}

/// The keys and values of an environment block, `recordfail` left out,
/// sorted and encoded; `None` when it cannot be parsed (gate 2's reading:
/// the header, the optional warning line, `key=value` lines, `#` to the
/// end), or when a key comes twice or a line has a backslash or a
/// control character: then the order or GRUB's escapes could matter, and
/// the bytes are compared instead.
fn grubenv_keys(bytes: &[u8]) -> Option<Vec<u8>> {
    let s = std::str::from_utf8(bytes).ok()?;
    let body = s.strip_prefix(GRUBENV_HEADER)?;
    let mut rest = body.strip_prefix(GRUBENV_WARNING).unwrap_or(body);
    let mut pairs = Vec::new();
    let mut keys = Vec::new();
    while !rest.bytes().all(|b| b == b'#') {
        let (line, after) = rest.split_once('\n')?;
        if line.contains('\\') || line.chars().any(char::is_control) {
            return None;
        }
        let (key, value) = line.split_once('=')?;
        if keys.contains(&key) {
            return None;
        }
        keys.push(key);
        if key != "recordfail" {
            pairs.push((key, value));
        }
        rest = after;
    }
    pairs.sort_unstable();
    let mut out = Vec::new();
    for (k, v) in pairs {
        field(&mut out, k.as_bytes());
        field(&mut out, v.as_bytes());
    }
    Some(out)
}

/// `<length>:<bytes>`.
fn field(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(bytes.len().to_string().as_bytes());
    out.push(b':');
    out.extend_from_slice(bytes);
}

fn encode(path: &[u8], e: &Entry) -> Vec<u8> {
    let num = |n: Option<u64>| n.map(|n| n.to_string()).unwrap_or_default();
    let (mode, uid, gid) = match e.attrs {
        Some((m, u, g)) => (format!("{m:o}"), u.to_string(), g.to_string()),
        None => Default::default(),
    };
    let mut out = Vec::new();
    for f in [
        path,
        e.kind.tag(),
        mode.as_bytes(),
        uid.as_bytes(),
        gid.as_bytes(),
        num(e.size).as_bytes(),
        &e.data,
    ] {
        field(&mut out, f);
    }
    out
}

fn summary(tree: &BTreeMap<Vec<u8>, Entry>) -> Summary {
    let mut h = StreamHash::new();
    for (path, e) in tree {
        h.update(&encode(path, e));
    }
    Summary {
        hash: h.finish(),
        entries: u32::try_from(tree.len()).unwrap_or(u32::MAX),
    }
}

/// The kinds of the entries that differ, in the order of
/// [`BOOT_CHANGE_KINDS`].
fn changes(before: &BTreeMap<Vec<u8>, Entry>, now: &BTreeMap<Vec<u8>, Entry>) -> Vec<&'static str> {
    let mut found = Vec::new();
    for path in before.keys().chain(now.keys()) {
        let (b, n) = (before.get(path), now.get(path));
        if b != n {
            if let Some(e) = n.or(b) {
                found.push(kind_of(path, e));
            }
        }
    }
    if found.is_empty() {
        // Unreachable with an exact encoding; still a change.
        found.push("boot_other");
    }
    BOOT_CHANGE_KINDS
        .iter()
        .copied()
        .filter(|k| found.contains(k))
        .collect()
}

/// What an entry at `path` is, for [`BOOT_CHANGE_KINDS`].
fn kind_of(path: &[u8], e: &Entry) -> &'static str {
    match path {
        b"grub/grubenv" => return "grubenv",
        b"grub/grub.cfg" => return "grub_cfg",
        b"grub" => return "grub_files",
        p if p.starts_with(b"grub/") => return "grub_files",
        p if p.contains(&b'/') => return "boot_other",
        _ => {}
    }
    let base = |p: &[u8]| -> Vec<u8> { p.rsplit(|c| *c == b'/').next().unwrap_or(p).to_vec() };
    let mut names = vec![path.to_vec()];
    if e.kind == Kind::Link {
        names.push(base(&e.data));
    }
    const KERNEL: &[&[u8]] = &[
        b"vmlinuz",
        b"System.map",
        b"config-",
        b"abi-",
        b"retpoline-",
        b"memtest86+",
    ];
    if names
        .iter()
        .any(|n| KERNEL.iter().any(|k| n.starts_with(k)))
    {
        return "kernel";
    }
    if names.iter().any(|n| n.starts_with(b"initrd.img")) {
        return "initrd";
    }
    "boot_other"
}

#[cfg(test)]
#[path = "boot_compare_tests.rs"]
mod tests;

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The placement rule: whether a path is somewhere a default-subvolume
//! rollback of `/` leaves in place, for the executor's state directory,
//! its audit log directory ([`pezate_exec::Host::placement_rule`]) and
//! every active swap file (gate 1, [`crate::bootgate`]).
//!
//! Comparing `st_dev` with `/` alone is not enough: a nested btrfs
//! subvolume that was only created below `/` (`btrfs subvolume create
//! /var/lib/pezate-exec`) has a device number of its own, but after the
//! rollback the new `/` (a snapshot) shows an empty directory there, and
//! what was in it is gone from view. Only a subvolume that `/etc/fstab`
//! mounts by name comes back at the next boot.
//!
//! # The rule
//!
//! It applies only when `/` is btrfs (`fstatfs` of the root); elsewhere
//! [`measure_dir`] answers `Ok` and the `st_dev` measurement alone
//! decides, as before. A path passes when all of these hold:
//!
//! 1. In `/proc/self/mountinfo` (read by [`mountinfo::holding_mount`]),
//!    the path or one of its ancestors is a mount point other than `/`.
//!    The longest one is taken, the last line of that mount point (the
//!    one on top). A mount that only shows what is under it anyway is
//!    passed over for the mount it is on (its parent ID): the same
//!    device, type and source, and its root is the parent's root joined
//!    with its place below the parent's mount point, and the same
//!    `subvolid=`. systemd's `ReadWritePaths=` binds each
//!    such directory on itself in the executor's namespace, and such a
//!    bind says nothing. (A nested subvolume only created below `/` is
//!    bound there too, and that bind shows its own `subvolid=`, as an
//!    fstab mount of it would: it is then told by rule 3, as
//!    [`NOT_IN_FSTAB`]. One that fstab lists but that is not mounted now
//!    passes: what fstab names is that nested subvolume itself, and after
//!    a rollback fstab mounts the same subvolume by that name, so no data
//!    is lost; if it does not mount, the next start exits 7.)
//!
//!    The mount taken must still be what the path shows: a mount listed
//!    after it whose mount point is the path or one of its ancestors, and
//!    that is neither a bind passed over above nor one of the mounts it is
//!    on, hides it ([`MOUNT_COVERED`]).
//! 2. That mount is
//!    - btrfs of the same file system as `/` (the same `major:minor` in
//!      mountinfo): the path's `st_dev` differs from `/`'s (a separate
//!      subvolume), and its mountinfo root and `subvolid=` are not those
//!      of `/` (a bind of a directory of `/` is refused); or
//!    - ext4, XFS or btrfs on another device, whose source is a block
//!      device (`/dev/...`), the `st_dev` differing from `/`'s.
//!
//!    Any other type (tmpfs, ramfs, NFS, CIFS/SMB, Ceph, 9p, overlay,
//!    FUSE, unknown) is [`FS_TYPE_NOT_ALLOWED`], except `autofs` at a
//!    mount point that `/etc/fstab` gives an automount line (rule 3):
//!    systemd's automount point, not used yet, is [`FSTAB_AUTOMOUNT`].
//! 3. `/etc/fstab`, read as strictly as gate 1 reads it
//!    ([`bootcfg::parse_fstab`]; owned by root, not writable by others),
//!    has exactly one line for that mount point, of the same type, whose
//!    device names the mount's: `/dev/...` equal to the mountinfo source,
//!    or `UUID=` (`/dev/disk/by-uuid/`) and `LABEL=`
//!    (`/dev/disk/by-label/`) equal to the file system's. For btrfs it
//!    has `subvol=` or `subvolid=` (else [`FSTAB_SUBVOL_MISSING`]: the
//!    default subvolume, which the rollback switches); `subvol=` is a
//!    name from the top level (a leading `/` or not) and must equal the
//!    mountinfo root; `subvolid=` must equal the mountinfo `subvolid=`.
//!    An fstab that cannot be read is [`PLACE_FSTAB_UNREADABLE`]. A line
//!    with `x-systemd.automount` (or its old spelling
//!    `comment=systemd.automount`, refused although unverified that
//!    systemd still honours it) is [`FSTAB_AUTOMOUNT`], with or without
//!    `noauto`: systemd mounts it on first access only, so nothing holds
//!    it mounted at the boot after a rollback when it is first needed.
//!    This is looked at before `noauto`, so a line with both always gives
//!    [`FSTAB_AUTOMOUNT`] (one fixed answer, whatever the option order).
//!    Else a line with `noauto` is [`FSTAB_NOAUTO`]: mounted by hand now,
//!    it is not mounted at the boot after a rollback. `nofail` is fine.
//!
//! On form A (`/` the top level) every subvolume's path is below `/`, and
//! that is fine: `subvol=` names resolve from the top level, so the
//! fstab mount finds the same subvolume after the default switches.
//!
//! # The file system's UUID and label
//!
//! For btrfs, `sys/fs/btrfs/<uuid>/devices` lists the devices of each
//! file system (the source's name, or a `dm-N` whose `dm/name` is the
//! mapper name), and `label` its label. For ext4 and XFS, udev's database
//! `run/udev/data/b<major>:<minor>` (`E:ID_FS_UUID=`, `E:ID_FS_LABEL=`):
//! `/dev/disk` is not visible under `PrivateDevices=yes`. Neither says
//! which: [`FSTAB_DEVICE_UNCHECKED`]. Only names are compared; contents
//! never leave this module.
//!
//! [`FS_TYPE_NOT_ALLOWED`]: pezate_exec::FS_TYPE_NOT_ALLOWED

use std::io::Read;
use std::os::fd::AsFd;
use std::path::Path;

use pezate_exec::boot::FSTAB_AUTOMOUNT;
use pezate_exec::{
    FSTAB_DEVICE_UNCHECKED, FSTAB_MISMATCH, FSTAB_NOAUTO, FSTAB_SUBVOL_MISSING, MOUNT_COVERED,
    NOT_IN_FSTAB, NOT_SEPARATELY_MOUNTED, PLACE_FSTAB_UNREADABLE, PLACE_MISSING,
    PLACE_MOUNTINFO_UNREADABLE, PLACE_STAT_FAILED, SAME_SUBVOLUME,
};
// Rule 2's words, which `check_kind` gives, for the tests of this module.
#[cfg(test)]
use pezate_exec::{FS_TYPE_NOT_ALLOWED, NOT_BLOCK_DEVICE};

use crate::mountinfo::subvol_name;
pub use crate::mountinfo::Mount;
use crate::{bootcfg, bootfiles, mountinfo};

/// The file system types a place may be on, and rule 2's kind of a mount
/// on its own, shared with the root rollback helper.
pub use pezate_rollback_host::placement::{check_kind, ALLOWED_TYPES};

/// What names the file system of a mount is known by.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceIds {
    /// Its UUID.
    pub uuid: Option<String>,
    /// Its label.
    pub label: Option<String>,
}

/// What [`decide`] looks at, read by the caller.
#[derive(Debug, Clone, Copy)]
pub struct Facts<'a> {
    /// The whole `/proc/self/mountinfo`.
    pub mountinfo: &'a [u8],
    /// The whole `/etc/fstab`; `None` when it could not be read.
    pub fstab: Option<&'a [u8]>,
    /// `st_dev` of `/`.
    pub root_dev: u64,
    /// `st_dev` of the path.
    pub path_dev: u64,
}

/// Whether the fstab line's options hold `noauto`: the line is not
/// mounted at boot.
fn is_noauto(options: &str) -> bool {
    options.split(',').any(|o| o == "noauto")
}

/// Whether the fstab line's options hold `x-systemd.automount`, or its
/// old spelling `comment=systemd.automount`: systemd makes an automount
/// point and mounts the line on first access only.
///
/// Source: systemd.mount(5) documents `x-systemd.automount` as the fstab
/// option that makes an automount unit for the line, and
/// systemd.automount(5) says the matching mount unit is activated when
/// the automount path is accessed. The old spelling
/// `comment=systemd.automount` is not in the current man page; it is
/// assumed that some systemd releases may still honour it, and it is
/// refused either way, the closed side: if systemd does not honour it,
/// the line is mounted at boot and refusing it only asks for the option
/// to be removed.
///
/// Each is matched by its name alone or followed by `=` (a value, which
/// systemd ignores for this option but a person may write); a longer
/// name such as `x-systemd.automount-timeout` is another option (it only
/// matters with automount) and does not refuse alone.
fn is_automount(options: &str) -> bool {
    options.split(',').any(|o| {
        ["x-systemd.automount", "comment=systemd.automount"]
            .iter()
            .any(|name| {
                o.strip_prefix(name)
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('='))
            })
    })
}

/// Whether `/etc/fstab` has an automount line ([`is_automount`]) for
/// `point`: then an `autofs` mount there is systemd's automount point
/// not used yet, and the answer is [`FSTAB_AUTOMOUNT`] rather than
/// [`FS_TYPE_NOT_ALLOWED`]. An fstab that cannot be read says nothing.
///
/// [`FS_TYPE_NOT_ALLOWED`]: pezate_exec::FS_TYPE_NOT_ALLOWED
fn fstab_automounts(fstab: Option<&[u8]>, point: &str) -> bool {
    let Some(entries) = fstab.and_then(|b| bootcfg::parse_fstab(b).ok()) else {
        return false;
    };
    entries
        .iter()
        .any(|e| e.point == point && is_automount(&e.options))
}

/// A value of `UUID=` or `LABEL=`, without one pair of double quotes.
fn unquote(v: &str) -> &str {
    v.strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .unwrap_or(v)
}

/// The fstab line's device against the mount (rule 3).
fn device_matches(
    spec: &str,
    m: &Mount,
    ids: &dyn Fn(&Mount) -> Option<DeviceIds>,
) -> Result<(), &'static str> {
    let spec = bootcfg::fstab_unescape(spec).ok_or(FSTAB_MISMATCH)?;
    let by = |want: &str, uuid: bool| {
        let ids = ids(m).ok_or(FSTAB_DEVICE_UNCHECKED)?;
        let have = if uuid { ids.uuid } else { ids.label };
        let have = have.ok_or(FSTAB_DEVICE_UNCHECKED)?;
        let same = if uuid {
            have.eq_ignore_ascii_case(want)
        } else {
            have == want
        };
        if same {
            Ok(())
        } else {
            Err(FSTAB_MISMATCH)
        }
    };
    if let Some(u) = spec
        .strip_prefix("UUID=")
        .map(unquote)
        .or_else(|| spec.strip_prefix("/dev/disk/by-uuid/"))
    {
        return by(u, true);
    }
    if let Some(l) = spec
        .strip_prefix("LABEL=")
        .map(unquote)
        .or_else(|| spec.strip_prefix("/dev/disk/by-label/"))
    {
        return by(l, false);
    }
    if ["PARTUUID=", "PARTLABEL=", "/dev/disk/"]
        .iter()
        .any(|p| spec.starts_with(p))
    {
        return Err(FSTAB_DEVICE_UNCHECKED);
    }
    if spec.starts_with("/dev/") && spec == m.source {
        return Ok(());
    }
    Err(FSTAB_MISMATCH)
}

/// The fstab line's btrfs subvolume against the mount (rule 3).
fn subvol_matches(options: &str, m: &Mount) -> Result<(), &'static str> {
    let mut name = None;
    let mut id = None;
    for opt in options.split(',') {
        if let Some(v) = opt.strip_prefix("subvol=") {
            let v = bootcfg::fstab_unescape(v).ok_or(FSTAB_MISMATCH)?;
            if name.replace(subvol_name(&v)).is_some() {
                return Err(FSTAB_MISMATCH);
            }
        } else if let Some(v) = opt.strip_prefix("subvolid=") {
            let v = mountinfo::decimal(v.as_bytes()).ok_or(FSTAB_MISMATCH)?;
            if id.replace(v).is_some() {
                return Err(FSTAB_MISMATCH);
            }
        }
    }
    if name.is_none() && id.is_none() {
        return Err(FSTAB_SUBVOL_MISSING);
    }
    if name.as_ref().is_some_and(|n| *n != subvol_name(&m.root)) {
        return Err(FSTAB_MISMATCH);
    }
    match (id, m.subvolid) {
        (Some(a), Some(b)) if a != b => Err(FSTAB_MISMATCH),
        // Only the ID given, and mountinfo does not show one.
        (Some(_), None) if name.is_none() => Err(FSTAB_DEVICE_UNCHECKED),
        _ => Ok(()),
    }
}

/// The rule of the module documentation for `path` (absolute), on a
/// host whose `/` is btrfs. `Err` is a detail of
/// [`pezate_exec::PLACEMENT_DETAILS`] or
/// [`pezate_exec::PLACEMENT_UNKNOWN_DETAILS`], or [`FSTAB_AUTOMOUNT`].
pub fn decide(
    path: &str,
    f: &Facts<'_>,
    ids: &dyn Fn(&Mount) -> Option<DeviceIds>,
) -> Result<(), &'static str> {
    // 1. A mount point other than `/` ([`mountinfo::holding_mount`]).
    let held = mountinfo::holding_mount(f.mountinfo, path)?;
    let m = &held.mount;
    if held.is_root() {
        return Err(NOT_SEPARATELY_MOUNTED);
    }
    if held.covered {
        return Err(MOUNT_COVERED);
    }
    // 2. Its kind. An automount point not used yet shows as `autofs`:
    // told as the fstab line's automount, the cause to fix.
    if m.fstype == "autofs" && fstab_automounts(f.fstab, &m.point) {
        return Err(FSTAB_AUTOMOUNT);
    }
    check_kind(m)?;
    if held.same_subvolume_as_root(f.path_dev, f.root_dev) {
        return Err(SAME_SUBVOLUME);
    }
    // 3. Mounted by fstab.
    let fstab = f.fstab.ok_or(PLACE_FSTAB_UNREADABLE)?;
    let entries = bootcfg::parse_fstab(fstab).map_err(|_| PLACE_FSTAB_UNREADABLE)?;
    let mut lines = entries.iter().filter(|e| e.point == m.point);
    let line = lines.next().ok_or(NOT_IN_FSTAB)?;
    if lines.next().is_some() || line.fstype != m.fstype {
        return Err(FSTAB_MISMATCH);
    }
    // Automount first: a line with both options is FSTAB_AUTOMOUNT.
    if is_automount(&line.options) {
        return Err(FSTAB_AUTOMOUNT);
    }
    if is_noauto(&line.options) {
        return Err(FSTAB_NOAUTO);
    }
    if m.fstype == "btrfs" {
        subvol_matches(&line.options, m)?;
    }
    device_matches(&line.spec, m, ids)
}

/// Read at most `max` bytes of `rel` below `root`.
fn read_capped(root: &Path, rel: &str, max: u64) -> Option<Vec<u8>> {
    let mut buf = Vec::new();
    std::fs::File::open(root.join(rel))
        .and_then(|f| f.take(max + 1).read_to_end(&mut buf))
        .ok()?;
    (buf.len() as u64 <= max).then_some(buf)
}

/// One line of a small text file below `root`, without its newline.
fn read_name(root: &Path, rel: &str) -> Option<String> {
    let b = read_capped(root, rel, 1024)?;
    let s = String::from_utf8(b).ok()?;
    let s = s.strip_suffix('\n').unwrap_or(&s).to_string();
    (!s.is_empty() && !s.contains('\n')).then_some(s)
}

fn names(dir: &Path) -> Option<Vec<String>> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).ok()? {
        out.push(e.ok()?.file_name().into_string().ok()?);
    }
    out.sort();
    Some(out)
}

/// The UUID and label of a btrfs mount's file system, from
/// `sys/fs/btrfs` below `root`.
fn btrfs_ids(root: &Path, m: &Mount) -> Option<DeviceIds> {
    let dev = bootcfg::source_device(&m.source)?;
    let base = root.join("sys/fs/btrfs");
    for u in names(&base)? {
        if !bootcfg::is_uuid(&u) {
            continue;
        }
        let devices = names(&base.join(&u).join("devices")).unwrap_or_default();
        let found = devices.iter().any(|d| match &dev {
            bootcfg::SourceDevice::Block(n) => d == n,
            bootcfg::SourceDevice::Mapper(n) => {
                d.starts_with("dm-")
                    && read_name(root, &format!("sys/block/{d}/dm/name")).as_deref()
                        == Some(n.as_str())
            }
        });
        if found {
            let label = read_name(root, &format!("sys/fs/btrfs/{u}/label"));
            return Some(DeviceIds {
                uuid: Some(u),
                label,
            });
        }
    }
    None
}

/// The UUID and label of an ext4 or XFS mount's file system, from udev's
/// database below `root`.
fn udev_ids(root: &Path, m: &Mount) -> Option<DeviceIds> {
    let (major, minor) = m.dev.split_once(':')?;
    mountinfo::decimal(major.as_bytes())?;
    mountinfo::decimal(minor.as_bytes())?;
    let b = read_capped(root, &format!("run/udev/data/b{major}:{minor}"), 64 * 1024)?;
    let s = String::from_utf8(b).ok()?;
    let mut ids = DeviceIds::default();
    for line in s.lines() {
        if let Some(v) = line.strip_prefix("E:ID_FS_UUID=") {
            ids.uuid = Some(v.to_string());
        } else if let Some(v) = line.strip_prefix("E:ID_FS_LABEL=") {
            ids.label = Some(v.to_string());
        }
    }
    Some(ids)
}

/// The names of a mount's file system, read below `root`.
pub fn system_ids(root: &Path, m: &Mount) -> Option<DeviceIds> {
    if m.fstype == "btrfs" {
        btrfs_ids(root, m)
    } else {
        udev_ids(root, m)
    }
}

/// `path` relative to the root (`.` for `/`), if it is a plain absolute
/// path.
fn relative(path: &str) -> Option<&str> {
    let rest = path.strip_prefix('/')?;
    if path.len() > 4096
        || path.contains('\0')
        || (!rest.is_empty()
            && rest
                .split('/')
                .any(|c| c.is_empty() || c == "." || c == ".."))
    {
        return None;
    }
    Some(if rest.is_empty() { "." } else { rest })
}

/// Read `/proc/self/mountinfo` below `root`.
pub fn read_mountinfo(root: &Path) -> Option<Vec<u8>> {
    read_capped(root, "proc/self/mountinfo", mountinfo::MAX_MOUNTINFO as u64)
}

/// `/etc/fstab` below `root` (the root opened as `fd`), as gate 1 reads
/// it: owned by `owner`, not writable by others, at most
/// [`bootcfg::MAX_FSTAB`] bytes. `None` when it cannot be read.
pub fn read_fstab<Fd: AsFd>(fd: Fd, owner: u32) -> Option<Vec<u8>> {
    bootfiles::read_file(fd, "etc/fstab", owner, bootcfg::MAX_FSTAB)
        .ok()
        .flatten()
}

/// The rule for the directory `path` on the machine below `root` (`/` in
/// production), the boot configuration's files owned by `owner` (root).
/// `Ok` when it passes or when the root is not btrfs.
pub fn measure_dir(root: &Path, path: &str, owner: u32) -> Result<(), &'static str> {
    let fd = bootfiles::open_root(root).map_err(|_| PLACE_STAT_FAILED)?;
    let at = bootfiles::place(&fd).map_err(|_| PLACE_STAT_FAILED)?;
    if at.fs_type != u64::from(crate::fs::BTRFS_SUPER_MAGIC) {
        return Ok(());
    }
    let rel = relative(path).ok_or(PLACE_STAT_FAILED)?;
    let path_dev = match bootfiles::dir_dev(&fd, rel) {
        Ok(Some(d)) => d,
        Ok(None) => return Err(PLACE_MISSING),
        Err(_) => return Err(PLACE_STAT_FAILED),
    };
    let mounts = read_mountinfo(root).ok_or(PLACE_MOUNTINFO_UNREADABLE)?;
    let fstab = read_fstab(&fd, owner);
    let facts = Facts {
        mountinfo: &mounts,
        fstab: fstab.as_deref(),
        root_dev: at.dev,
        path_dev,
    };
    decide(path, &facts, &|m| system_ids(root, m))
}

#[cfg(test)]
#[path = "placement_tests.rs"]
pub(crate) mod tests;

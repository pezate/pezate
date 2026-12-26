// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Gate 1 of the boot-pin check on the real machine: the executor, as its own user and
//! in its own sandbox, reads the boot configuration before a plan (V1)
//! and just before step 0 (V2), and the running kernel after the reboot
//! of a rollback (the boot-part check).
//!
//! # What gate 1 reads (all of it)
//!
//! Below a root directory (`/` in production, a test tree in tests):
//!
//! 1. `proc/self/mountinfo`: `/` must be the btrfs top level (ID 5,
//!    `subvol=/`; otherwise the next `update-grub` pins it:
//!    `next_update_pins`), `/boot` not a mount of its own
//!    (`separate_boot`), and nothing mounted below `/boot` but at
//!    `/boot/efi` (`boot_mount`).
//! 2. `etc/os-release` (read as the security-update gate reads it, then
//!    [`bootcfg::distro_of_os_release`]: its `ID` and `VERSION_ID` a
//!    row of [`bootcfg::DISTROS`] and one of that row's measured
//!    releases, `ubuntu` 24.04, or `debian` 12 or 13; `ID_LIKE` is not
//!    used; a known release no row lists is `release_not_measured`),
//!    the build's machine, `sys/firmware/efi` (UEFI), the efivars and
//!    the value of `LoaderInfo` if present (only the distribution's GRUB
//!    value), and the traces of another boot loader outside the ESP
//!    ([`bootcfg::OTHER_LOADER_TRACES`]). Every value the checks below
//!    compare with comes from that row; one not measured on the
//!    distribution's images yet refuses with a `*_not_measured` detail.
//!    Debian's row has none measured, so a Debian host is refused
//!    (`grub_d_not_measured` at the latest).
//! 3. `proc/cmdline`: it starts with `BOOT_IMAGE=` (booted by GRUB) and
//!    no `rootflags` names a subvolume.
//! 4. `boot/grub/grubenv` (absent is accepted) with only the known keys,
//!    and no `boot/grub/custom.cfg`.
//! 5. `etc/fstab` (one line for `/`, of type btrfs, without `subvol`),
//!    `etc/default/grub` and `etc/default/grub.d/*.cfg`, `etc/grub.d`
//!    (only the distribution's stock names, `40_custom` as shipped) and initramfs-tools'
//!    `initramfs.conf` and `conf.d/*`, searched for `subvol` as text.
//!    A host that has dracut (`etc/dracut.conf` or the program `dracut`
//!    in `usr/bin`, `usr/sbin` or `usr/local` exists, `etc/dracut.conf.d`
//!    has an entry, or `var/lib/dpkg/info` has the list of
//!    `dracut` or a `dracut-*` package but `dracut-install`) is `dracut`:
//!    its
//!    configuration is not read yet, so the plan is not applied.
//!
//! 6. `proc/swaps`: no active swap file in the subvolume of `/` (see
//!    below).
//!
//! It never reads `boot/grub/grub.cfg` or the ESP (`boot/efi`): on Ubuntu
//! both are root's alone (0600, and a vfat `umask=0077`), so the executor
//! cannot read them, and that is not taken as "unknown" either. The root
//! rollback helper reads them just before the switch (gate 2,
//! `pezate-rollback`). The default subvolume needs root too and is
//! checked there. Files under `etc` and `boot` are opened without
//! following links, must be regular, owned by root, not writable by group
//! or others, and within a size ([`crate::bootfiles`]). Contents never
//! leave this module: only a code and a fixed detail do.
//!
//! # An active swap file in `/`
//!
//! btrfs does not snapshot a subvolume that holds an active swap file
//! ("source subvolume contains an active swapfile"), so step 0's snapshot
//! of `/` cannot be taken on such a host. Stock Ubuntu 24.04 server has
//! one (`/swap.img`, in the top level). Every swap of type `file` in
//! `proc/swaps` (paths decoded from the kernel's octal escapes, `\040`
//! for a space) is opened below the root with `O_PATH | O_NOFOLLOW` and
//! no link in any component, and its `st_dev` compared with the root's:
//! btrfs gives every subvolume a device number of its own, so one in the
//! subvolume of `/` is detail `swapfile_in_root`. Another device number
//! is not enough: a nested subvolume only created below `/` shows empty
//! after a default-subvolume rollback, so the swap file must also pass
//! the placement rule ([`crate::placement`]: under a mount point other
//! than `/`, of a separate subvolume or a local ext4, XFS or btrfs
//! device, that `/etc/fstab` mounts by the same subvolume and device).
//! Its details become `swapfile_not_separately_mounted`,
//! `swapfile_not_in_fstab`, `swapfile_fstab_mismatch`,
//! `swapfile_fstab_noauto`, `swapfile_fstab_automount` and
//! `swapfile_fs_type_not_allowed`, and `swap_unchecked` when it cannot be
//! told ([`pezate_exec::boot::swap_detail`]). A `proc/swaps` that cannot be read or parsed is
//! `swaps_unreadable`; a swap file that cannot be opened (missing, a
//! link, not regular, a path that is not absolute UTF-8) or a type other
//! than `file` and `partition` is `swap_unchecked`. pezate never turns a
//! swap off or moves it: a person does.
//!
//! # The running kernel
//!
//! [`running_kernel`] reads `proc/sys/kernel/osrelease` and looks for
//! `lib/modules/<release>` and `usr/lib/modules/<release>` as
//! directories. On Ubuntu `/lib` is a link to `usr/lib` (the `/usr`
//! merge): that link is root's and part of the restored root, so it is
//! followed here, and `usr/lib/modules` is looked at too.

use std::io::Read;
use std::os::fd::AsFd;
use std::path::Path;

use pezate_exec::{HostError, RunningKernel};

use crate::bootcfg::{self, Finding};
use crate::bootfiles;

/// Most bytes of the `LoaderInfo` efivar read (header and value).
const MAX_EFIVAR: u64 = 4 + bootcfg::MAX_LOADER_INFO_VALUE as u64 + 2;
/// Most bytes of `proc/swaps` read (the kernel allows at most 32 swaps,
/// each a line of a path and four numbers).
pub const MAX_SWAPS: u64 = 64 * 1024;
/// Most bytes of `osrelease` read (the release and its newline).
const MAX_OSRELEASE: u64 = pezate_exec::boot::MAX_RELEASE as u64 + 2;

fn unknown(detail: &'static str) -> Finding {
    Finding::unknown(detail)
}

/// Read at most `max` bytes of a kernel file below `root` (one more, so
/// that a larger one is seen).
fn read_proc(root: &Path, rel: &str, max: u64) -> Result<Vec<u8>, ()> {
    let mut buf = Vec::new();
    std::fs::File::open(root.join(rel))
        .and_then(|f| f.take(max + 1).read_to_end(&mut buf))
        .map_err(|_| ())?;
    Ok(buf)
}

/// The mounts gate 1 looks at, from `proc/self/mountinfo` below `root`.
pub fn read_mounts(root: &Path) -> Result<bootcfg::BootMounts, Finding> {
    bootcfg::parse_boot_mounts(&read_mountinfo(root)?)
}

/// The bytes of `proc/self/mountinfo` below `root`.
fn read_mountinfo(root: &Path) -> Result<Vec<u8>, Finding> {
    let max = crate::mountinfo::MAX_MOUNTINFO as u64;
    read_proc(root, "proc/self/mountinfo", max).map_err(|()| unknown("mountinfo"))
}

/// Gate 1: `Ok` when nothing the executor can read stops a rollback by
/// switching the default from taking effect at the next boot. `owner` is
/// the owner of the files read (root).
pub fn gate1(root: &Path, owner: u32) -> Result<(), Finding> {
    // 1. The mounts.
    let mountinfo = read_mountinfo(root)?;
    let mounts = bootcfg::parse_boot_mounts(&mountinfo)?;
    let top = mounts.root.id() == bootcfg::TOP_LEVEL_ID && mounts.root.path() == "/";
    if !top {
        return Err(Finding::pinned(pezate_exec::boot::NEXT_UPDATE_PINS));
    }
    if mounts.boot_mounted {
        return Err(unknown("separate_boot"));
    }
    if mounts.other_boot_mount {
        return Err(unknown("boot_mount"));
    }
    // 2. The system and the loader.
    let os = bootfiles::read_os_release(root, owner).map_err(|_| unknown("os"))?;
    let distro = bootcfg::distro_of_os_release(&os)?;
    if !bootcfg::ARCHES.contains(&std::env::consts::ARCH) {
        return Err(unknown("arch"));
    }
    check_efi(root, distro)?;
    let fd = bootfiles::open_root(root).map_err(|_| unknown("mountinfo"))?;
    let root_dev = bootfiles::place(&fd).map_err(|_| unknown("mountinfo"))?.dev;
    for trace in bootcfg::OTHER_LOADER_TRACES {
        if bootfiles::exists(&fd, trace) != Ok(false) {
            return Err(unknown("other_loader"));
        }
    }
    // 3. The running boot's arguments.
    let cmdline = read_proc(root, "proc/cmdline", bootcfg::MAX_CMDLINE as u64)
        .map_err(|()| unknown("cmdline_unparsable"))?;
    bootcfg::check_cmdline(&cmdline)?;
    // 4. GRUB's environment block and custom.cfg (never grub.cfg).
    let env = bootfiles::read_file_on(&fd, "boot/grub/grubenv", owner, bootcfg::GRUBENV_SIZE)
        .map_err(|_| unknown("grubenv"))?;
    if let Some((env, at)) = env {
        if at.dev != root_dev {
            return Err(unknown("boot_mount"));
        }
        bootcfg::check_grubenv(distro, &env)?;
    }
    if bootfiles::exists(&fd, "boot/grub/custom.cfg") != Ok(false) {
        return Err(unknown("custom_cfg"));
    }
    // 5. The files the next `update-grub` reads.
    let fstab = bootfiles::read_file(&fd, "etc/fstab", owner, bootcfg::MAX_FSTAB)
        .map_err(|_| unknown("fstab_unreadable"))?
        .ok_or(unknown("fstab_unreadable"))?;
    bootcfg::check_fstab(&fstab)?;
    check_default_grub(&fd, owner)?;
    check_grub_d(&fd, owner, distro)?;
    check_initramfs(&fd, owner)?;
    check_dracut(&fd)?;
    // 6. No active swap file in the subvolume of `/` (step 0's snapshot),
    // and every other one mounted by fstab.
    check_swaps(root, &fd, root_dev, &mountinfo, &fstab)
}

#[cfg(test)]
thread_local! {
    /// In this crate's tests only: a fake root without `proc/swaps` has no
    /// swaps (the gate-1 trees of `bootgate_tests` have none). The swap
    /// tests clear it to see the production answer, `swaps_unreadable`.
    pub(crate) static MISSING_SWAPS_ARE_NONE: std::cell::Cell<bool> =
        const { std::cell::Cell::new(true) };
}

/// Whether a missing `proc/swaps` means no swaps: never in production.
#[cfg(not(test))]
const fn missing_swaps_are_none() -> bool {
    false
}

#[cfg(test)]
fn missing_swaps_are_none() -> bool {
    MISSING_SWAPS_ARE_NONE.with(std::cell::Cell::get)
}

/// The kind of a swap in `proc/swaps`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SwapKind {
    /// A block device.
    Partition,
    /// A regular file.
    File,
    /// Any other type the kernel names.
    Other,
}

/// One swap of `proc/swaps`: its path, decoded, and its kind.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Swap {
    /// The path (the kernel's octal escapes decoded).
    path: Vec<u8>,
    /// The type.
    kind: SwapKind,
}

/// Decode the kernel's octal escapes of a path in `proc/swaps` (`\040`
/// for a space, `\011`, `\012`, `\134`); `Err` on a lone or bad escape.
fn decode_swap_path(field: &[u8]) -> Result<Vec<u8>, ()> {
    let mut out = Vec::with_capacity(field.len());
    let mut i = 0;
    while let Some(&b) = field.get(i) {
        if b != b'\\' {
            out.push(b);
            i += 1;
            continue;
        }
        let digits = field.get(i + 1..i + 4).ok_or(())?;
        let mut v: u32 = 0;
        for &d in digits {
            if !(b'0'..=b'7').contains(&d) {
                return Err(());
            }
            v = v * 8 + u32::from(d - b'0');
        }
        out.push(u8::try_from(v).map_err(|_| ())?);
        i += 4;
    }
    Ok(out)
}

/// The swaps of `proc/swaps`: a header line starting with `Filename`,
/// then one line per swap, its path and type the first two fields. `Err`
/// when it is not that shape.
fn parse_swaps(buf: &[u8]) -> Result<Vec<Swap>, ()> {
    let mut lines = buf.split(|&b| b == b'\n');
    if !lines.next().ok_or(())?.starts_with(b"Filename") {
        return Err(());
    }
    let mut swaps = Vec::new();
    for line in lines {
        let mut fields = line
            .split(|b| b.is_ascii_whitespace())
            .filter(|f| !f.is_empty());
        let Some(path) = fields.next() else {
            continue;
        };
        let kind = match fields.next().ok_or(())? {
            b"partition" => SwapKind::Partition,
            b"file" => SwapKind::File,
            _ => SwapKind::Other,
        };
        swaps.push(Swap {
            path: decode_swap_path(path)?,
            kind,
        });
    }
    Ok(swaps)
}

/// Whether a swap file whose descriptor has `st_dev` `swap_dev` is in the
/// same subvolume as `/` (`st_dev` `root_dev`). On btrfs every subvolume
/// has an anonymous device number of its own, and a file on another file
/// system has that file system's, so equal numbers mean the same
/// subvolume.
pub const fn swap_in_root(swap_dev: u64, root_dev: u64) -> bool {
    swap_dev == root_dev
}

/// Step 6 of gate 1: no active swap file in the subvolume of `/`, and
/// every other one where the placement rule ([`crate::placement`])
/// passes. `fd` is the root opened by [`bootfiles::open_root`],
/// `root_dev` its `st_dev`; `mountinfo` and `fstab` are the bytes gate 1
/// read.
pub fn check_swaps<Fd: AsFd>(
    root: &Path,
    fd: Fd,
    root_dev: u64,
    mountinfo: &[u8],
    fstab: &[u8],
) -> Result<(), Finding> {
    use pezate_exec::boot::SWAPS_UNREADABLE;
    let mut buf = Vec::new();
    let read = std::fs::File::open(root.join("proc/swaps"))
        .and_then(|f| f.take(MAX_SWAPS + 1).read_to_end(&mut buf));
    if let Err(e) = read {
        if e.kind() == std::io::ErrorKind::NotFound && missing_swaps_are_none() {
            return Ok(());
        }
        return Err(unknown(SWAPS_UNREADABLE));
    }
    let place = Swaps {
        root_dev,
        mountinfo,
        fstab,
    };
    place.check(
        &buf,
        &|rel| bootfiles::file_dev(fd.as_fd(), rel).map_err(|_| ()),
        &|m| crate::placement::system_ids(root, m),
    )
}

/// What step 6 compares every swap file with.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Swaps<'a> {
    /// `st_dev` of `/`.
    pub(crate) root_dev: u64,
    /// The whole mountinfo.
    pub(crate) mountinfo: &'a [u8],
    /// The whole fstab.
    pub(crate) fstab: &'a [u8],
}

/// How a swap file's `st_dev` is found (relative path; `Ok(None)` when
/// missing).
pub(crate) type DevOf<'a> = dyn Fn(&str) -> Result<Option<u64>, ()> + 'a;

impl Swaps<'_> {
    /// Step 6 on the bytes of `proc/swaps`.
    pub(crate) fn check(
        &self,
        swaps: &[u8],
        dev_of: &DevOf<'_>,
        ids: &dyn Fn(&crate::placement::Mount) -> Option<crate::placement::DeviceIds>,
    ) -> Result<(), Finding> {
        use pezate_exec::boot::{swap_detail, SWAPFILE_IN_ROOT, SWAPS_UNREADABLE, SWAP_UNCHECKED};
        if swaps.len() as u64 > MAX_SWAPS {
            return Err(unknown(SWAPS_UNREADABLE));
        }
        let swaps = parse_swaps(swaps).map_err(|()| unknown(SWAPS_UNREADABLE))?;
        for swap in swaps {
            match swap.kind {
                SwapKind::Partition => continue,
                SwapKind::Other => return Err(unknown(SWAP_UNCHECKED)),
                SwapKind::File => {}
            }
            let path = std::str::from_utf8(&swap.path)
                .ok()
                .filter(|p| p.len() > 1 && p.starts_with('/'))
                .ok_or(unknown(SWAP_UNCHECKED))?;
            let rel = &path[1..];
            let dev = match dev_of(rel) {
                Ok(Some(dev)) => dev,
                Ok(None) | Err(()) => return Err(unknown(SWAP_UNCHECKED)),
            };
            if swap_in_root(dev, self.root_dev) {
                return Err(unknown(SWAPFILE_IN_ROOT));
            }
            let facts = crate::placement::Facts {
                mountinfo: self.mountinfo,
                fstab: Some(self.fstab),
                root_dev: self.root_dev,
                path_dev: dev,
            };
            crate::placement::decide(path, &facts, ids).map_err(|d| unknown(swap_detail(d)))?;
        }
        Ok(())
    }
}

/// UEFI, readable efivars, and a `LoaderInfo` (if any) that the
/// distribution's GRUB wrote.
pub fn check_efi(root: &Path, distro: &bootcfg::Distro) -> Result<(), Finding> {
    if !root.join("sys/firmware/efi").is_dir() {
        return Err(unknown("bios"));
    }
    let vars = root.join("sys/firmware/efi/efivars");
    let names: Vec<String> = std::fs::read_dir(&vars)
        .map_err(|_| unknown("efivars_unreadable"))?
        .map(|e| e.map(|e| e.file_name().to_string_lossy().into_owned()))
        .collect::<Result<_, _>>()
        .map_err(|_| unknown("efivars_unreadable"))?;
    // efivarfs not mounted shows an empty directory.
    if names.is_empty() {
        return Err(unknown("efivars_unreadable"));
    }
    if names.iter().any(|n| n == bootcfg::LOADER_INFO) {
        let mut buf = Vec::new();
        std::fs::File::open(vars.join(bootcfg::LOADER_INFO))
            .and_then(|f| f.take(MAX_EFIVAR).read_to_end(&mut buf))
            .map_err(|_| unknown("efivars_unreadable"))?;
        bootcfg::check_loader_info(distro, &buf)?;
    }
    Ok(())
}

/// `etc/default/grub` and every `etc/default/grub.d/*.cfg` (at most
/// [`bootcfg::MAX_DEFAULT_GRUB_FILES`]).
pub fn check_default_grub<Fd: AsFd>(fd: Fd, owner: u32) -> Result<(), Finding> {
    let bad = unknown("default_grub_unreadable");
    let read = |rel: &str| {
        bootfiles::read_file(fd.as_fd(), rel, owner, bootcfg::MAX_DEFAULT_GRUB).map_err(|_| bad)
    };
    if let Some(b) = read("etc/default/grub")? {
        bootcfg::check_default_grub(&b)?;
    }
    let names = bootfiles::list_dir(fd.as_fd(), "etc/default/grub.d")
        .map_err(|_| bad)?
        .unwrap_or_default();
    let cfgs: Vec<&String> = names.iter().filter(|n| n.ends_with(".cfg")).collect();
    if cfgs.len() > bootcfg::MAX_DEFAULT_GRUB_FILES {
        return Err(bad);
    }
    for n in cfgs {
        if let Some(b) = read(&format!("etc/default/grub.d/{n}"))? {
            bootcfg::check_default_grub(&b)?;
        }
    }
    Ok(())
}

/// `etc/grub.d`: only the distribution's stock names, `40_custom` as
/// shipped, no `subvol` in `41_custom`, the scripts no package owns
/// (Ubuntu's `01_track_initrdless_boot_fallback`) exactly as known. A
/// missing directory has nothing to run, where the distribution's names
/// are measured; where they are not, it is
/// [`bootcfg::GRUB_D_NOT_MEASURED`] like any other.
pub fn check_grub_d<Fd: AsFd>(fd: Fd, owner: u32, distro: &bootcfg::Distro) -> Result<(), Finding> {
    let bad = unknown("grub_d_custom");
    if distro.grub_d_names.is_none() {
        return Err(unknown(bootcfg::GRUB_D_NOT_MEASURED));
    }
    let Some(names) =
        bootfiles::list_dir(fd.as_fd(), "etc/grub.d").map_err(|_| unknown("grub_d_unknown"))?
    else {
        return Ok(());
    };
    bootcfg::check_grub_d_names(distro, &names)?;
    let read = |rel: &str| {
        bootfiles::read_file(fd.as_fd(), rel, owner, bootcfg::MAX_DEFAULT_GRUB).map_err(|_| bad)
    };
    if let Some(b) = read("etc/grub.d/40_custom")? {
        bootcfg::check_40_custom(distro, &b)?;
    }
    if let Some(b) = read("etc/grub.d/41_custom")? {
        bootcfg::check_41_custom(&b)?;
    }
    // Listed by name, but no package owns them: their bytes decide. A
    // read that fails is grub_d_custom, as for the two above.
    for (name, known) in distro.known_grub_d_scripts {
        if let Some(b) = read(&format!("etc/grub.d/{name}"))? {
            bootcfg::check_known_script(&b, known)?;
        }
    }
    Ok(())
}

/// A host that has dracut ([`bootfiles::dracut_host`]) is
/// [`bootcfg::DRACUT`]: its configuration is not read for a pin yet, so a
/// rollback could not be told to take effect, and pezate does not apply
/// what it cannot roll back. A check that fails is the same detail.
pub fn check_dracut<Fd: AsFd>(fd: Fd) -> Result<(), Finding> {
    match bootfiles::dracut_host(fd) {
        Ok(false) => Ok(()),
        _ => Err(unknown(bootcfg::DRACUT)),
    }
}

/// initramfs-tools' `initramfs.conf` and every file of its `conf.d`
/// directories (at most [`bootcfg::MAX_DEFAULT_GRUB_FILES`] each).
pub fn check_initramfs<Fd: AsFd>(fd: Fd, owner: u32) -> Result<(), Finding> {
    let bad = unknown("initramfs_unreadable");
    let read = |rel: &str| {
        bootfiles::read_file(fd.as_fd(), rel, owner, bootcfg::MAX_DEFAULT_GRUB).map_err(|_| bad)
    };
    if let Some(b) = read(bootcfg::INITRAMFS_CONF)? {
        bootcfg::check_initramfs_conf(&b)?;
    }
    for dir in bootcfg::INITRAMFS_CONF_DIRS {
        let names = bootfiles::list_dir(fd.as_fd(), dir)
            .map_err(|_| bad)?
            .unwrap_or_default();
        if names.len() > bootcfg::MAX_DEFAULT_GRUB_FILES {
            return Err(bad);
        }
        for n in names {
            match read(&format!("{dir}/{n}"))? {
                Some(b) => bootcfg::check_initramfs_conf(&b)?,
                None => return Err(bad),
            }
        }
    }
    Ok(())
}

fn no(code: &'static str) -> HostError {
    HostError { code }
}

/// The running kernel's release (`proc/sys/kernel/osrelease` below
/// `root`) and whether the restored system has its modules. A release
/// that is not plain ([`pezate_exec::boot::release_ok`]: `/`, `..`, a
/// control character, too long) is an error, so no path is ever built
/// from it.
///
/// The modules are present when dpkg's file list of
/// `linux-modules-<release>` or `linux-image-<release>` is a regular file
/// in `var/lib/dpkg/info` (the package is installed in the restored
/// root), or else when `lib/modules/<release>` or
/// `usr/lib/modules/<release>` is a directory. dpkg's lists come first:
/// the executor's unit sets `ProtectKernelModules=yes`, which may hide
/// the module directories from it.
/// Only "no such file" (`ENOENT`, `ENOTDIR`) counts as missing; any other
/// error (`EACCES`, `EPERM`, ...) on a path that would decide is
/// `kernel_modules_unreadable`, which the executor takes as unverified,
/// never as a mismatch.
pub fn running_kernel(root: &Path) -> Result<RunningKernel, HostError> {
    let buf = read_proc(root, "proc/sys/kernel/osrelease", MAX_OSRELEASE)
        .map_err(|()| no("osrelease_unreadable"))?;
    let text = std::str::from_utf8(&buf).map_err(|_| no("osrelease_unparsable"))?;
    let release = text.strip_suffix('\n').unwrap_or(text);
    if !pezate_exec::boot::release_ok(release) {
        return Err(no("osrelease_unparsable"));
    }
    let found = |modules| {
        Ok(RunningKernel {
            release: release.to_string(),
            modules,
        })
    };
    let info = root.join("var/lib/dpkg/info");
    let lists = [
        info.join(format!("linux-modules-{release}.list")),
        info.join(format!("linux-image-{release}.list")),
    ];
    let dirs = [
        root.join("lib/modules").join(release),
        root.join("usr/lib/modules").join(release),
    ];
    let mut unreadable = false;
    for (p, dir) in lists
        .iter()
        .map(|p| (p, false))
        .chain(dirs.iter().map(|p| (p, true)))
    {
        match present(p, dir) {
            Ok(true) => return found(true),
            Ok(false) => {}
            Err(()) => unreadable = true,
        }
    }
    if unreadable {
        return Err(no("kernel_modules_unreadable"));
    }
    found(false)
}

/// Whether `p` is a directory (`dir`) or a regular file, following links:
/// `Ok(false)` when it does not exist (`ENOENT`, `ENOTDIR`) or is of
/// another kind, `Err` when that cannot be told.
fn present(p: &Path, dir: bool) -> Result<bool, ()> {
    match std::fs::metadata(p) {
        Ok(m) => Ok(if dir { m.is_dir() } else { m.is_file() }),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(false)
        }
        Err(_) => Err(()),
    }
}

#[cfg(test)]
#[path = "bootgate_swap_tests.rs"]
mod swap_tests;
#[cfg(test)]
#[path = "bootgate_tests.rs"]
pub(crate) mod tests;

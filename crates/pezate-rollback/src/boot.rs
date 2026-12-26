// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Gate 2 of the boot-pin check: just before the switch, the helper reads the boot
//! configuration again, as root, and switches nothing unless the next
//! boot would start the default subvolume.
//!
//! The rollback switches the btrfs default subvolume. That takes effect
//! only when nothing pins the subvolume of `/`: GRUB's `10_linux` adds
//! `rootflags=subvol=<path>` whenever `/` is not the top level, and the
//! next boot then opens that path whatever the default is. v1 accepts one
//! shape only: a distribution and release of [`bootcfg::DISTROS`] whose
//! values were measured on its images (Ubuntu 24.04; any other Ubuntu
//! release is refused, and Debian's values are not measured yet, so a
//! Debian host is refused with a `*_not_measured` detail) on x86_64 or
//! aarch64, booted by GRUB with UEFI, `/` the btrfs top level (ID 5) and the default too, `/boot` on the same
//! file system, the ESP's `grub.cfg` pointing at `/boot/grub` of that file
//! system, and no `subvol` pin anywhere. So a rollback by switching the
//! default is possible once on such a host; after it `/` is a snapshot,
//! and the next plan is refused (`next_update_pins`).
//!
//! # What it reads (all of it)
//!
//! Below [`BootFiles::root`] (`/` in production):
//!
//! 1. `proc/self/mountinfo`: `/` (its subvolume and source), whether
//!    `/boot` is a mount of its own, and later what is mounted at
//!    `/boot/efi`. With the default subvolume's ID read before
//!    (`btrfs subvolume get-default /`): `/` is the default, is the top
//!    level, and the default is 5.
//! 2. `os-release` (read as the security-update gate reads it, then
//!    [`bootcfg::distro_of_os_release`]: its `ID` and `VERSION_ID` a
//!    row of [`bootcfg::DISTROS`] and one of that row's measured
//!    releases, `ubuntu` 24.04, or `debian` 12 or 13; `ID_LIKE` is not
//!    used; a known release no row lists is `release_not_measured`), the
//!    build's machine, `sys/firmware/efi` (UEFI), the efivars and the
//!    value of `LoaderInfo` if present (only the distribution's GRUB value is
//!    accepted; absent is accepted, the other checks confirm GRUB), and
//!    the traces of another boot loader ([`bootcfg::OTHER_LOADER_TRACES`]).
//! 3. The ESP, within [`ESP_TIMEOUT`] (an automounted `/boot/efi` may
//!    wait): every `boot/efi/EFI/*/grub.cfg`, the traces of another loader
//!    there (`boot/efi/loader`, `EFI/Linux/*.efi`). Then mountinfo again:
//!    `/boot/efi` must now be vfat. The distribution's directory is
//!    `EFI/<esp_dir>` of its row (`EFI/ubuntu`, `EFI/debian`); another
//!    distribution's directory is read like any other directory. A
//!    directory with a `grub*.efi` must have a `grub.cfg`, but for an
//!    `EFI/BOOT` copy of the distribution's shim and GRUB
//!    ([`ACCEPT_FALLBACK_GRUB_WITHOUT_CFG`], on a distribution where that
//!    layout was measured); any `EFI/BOOT`, with or without `grub.cfg`,
//!    must hold only known images identical to the distribution's
//!    ([`fallback_pairs`]). Each ESP `grub.cfg` must name the
//!    UUID of the btrfs of `/` (found under `sys/fs/btrfs/<uuid>/devices`
//!    from the source of `/`) and the prefix `/boot/grub`.
//! 4. The `grub.cfg` that prefix names, the absence of `custom.cfg` there,
//!    and its `grubenv` (absent is accepted: nothing to read).
//! 5. `etc/fstab`, `etc/default/grub` and `etc/default/grub.d/*.cfg`,
//!    `etc/grub.d` (only the stock names, `40_custom` as shipped), and
//!    initramfs-tools' `initramfs.conf` and `conf.d/*` (in `etc` and
//!    `usr/share`), searched for `subvol` as text.
//! 6. Whether the host has dracut (`etc/dracut.conf` or the program
//!    `dracut`, also in `usr/local`, an entry in `etc/dracut.conf.d`, or
//!    the list of `dracut`
//!    or a `dracut-*` package but `dracut-install` in
//!    `var/lib/dpkg/info`): its
//!    configuration is not read yet, so such a host is `dracut`.
//!
//! Any mount below `/boot` but the ESP is refused (`boot_mount`), and
//! the `grub.cfg` and `grubenv` read must be on the device of `/` and the
//! ESP's files on vfat, checked on the descriptors read from. A thread
//! left behind by the ESP timeout keeps reading only; if it blocks, the
//! helper's end may be delayed and the executor reads `rollback_timeout`,
//! which leaves the plan to a person.
//!
//! `/proc/cmdline` is not read: the unit's `ProcSubset=pid` hides it, and
//! the checks above cover the next boot. Nothing of the executor's state,
//! the plan or any AI output is read. Files under `etc` and `boot` are
//! opened without following links, must be regular, owned by root, not
//! writable by group or others, and within a size
//! ([`pezate_rollback_host::bootfiles`]). The contents never reach the journal
//! or the result: only the code and a fixed detail do.
//!
//! # The result
//!
//! The first check that fails ends the run before `rollback_started` is
//! written, so nothing was switched: [`bootcfg::PINNED`] (47),
//! [`bootcfg::UNKNOWN`] (48) or [`bootcfg::ROOT_NOT_DEFAULT`] (49), with
//! the detail in the journal line only. These are retryable codes: a
//! person fixes the host, or rolls back by hand, and a later manual
//! `pezate rollback` runs every check again.

use std::path::{Path, PathBuf};
use std::time::Duration;

use pezate_rollback_host::bootcfg::{self, Finding, SourceDevice};
use pezate_rollback_host::bootfiles::{self, ReadError};

use crate::boot_compare::{self, Compared};
use crate::Fail;

/// The longest the ESP may take to read.
pub const ESP_TIMEOUT: Duration = Duration::from_secs(10);
/// Most bytes of the `LoaderInfo` efivar read (header and value).
const MAX_EFIVAR: u64 = 4 + bootcfg::MAX_LOADER_INFO_VALUE as u64 + 2;
/// Most bytes of an EFI image (`grub*.efi`, shim, MokManager) read to
/// compare a removable path copy with the one in the distribution's
/// directory (`EFI/ubuntu`). Ubuntu's
/// signed images are a few MiB at most (GRUB about 2.5 MiB, shim and
/// MokManager under 1 MiB), so 16 MiB leaves room for growth while
/// bounding the memory and the time the ESP thread spends on one file. A
/// file over it is `esp_image_too_large`, told apart from a copy that
/// differs.
const MAX_ESP_IMAGE: usize = 16 << 20;

/// Whether an `EFI/BOOT` directory with GRUB images but no `grub.cfg` is
/// accepted when its shim, MokManager and `grub*.efi` are byte-identical
/// to their counterparts in `EFI/ubuntu` (the Ubuntu cloud image's ESP).
///
/// On: a VM check confirmed that such an ESP boots through
/// `EFI/ubuntu/grub.cfg`. With no Ubuntu boot entry, the firmware boots
/// `EFI/BOOT/BOOTX64.EFI`; that file is byte-identical to
/// `EFI/ubuntu/shimx64.efi`, `EFI/BOOT/grubx64.efi` to
/// `EFI/ubuntu/grubx64.efi`, and there is no `fbx64.efi`; GRUB then read
/// `EFI/ubuntu/grub.cfg` (its built-in prefix), shown by a marker from
/// that file in `/proc/cmdline`. Checked once on one image version: an
/// Ubuntu 24.04 cloud image VM, without Secure Boot. Turning it off again
/// is this line (such an ESP is then `esp_fallback_grub_without_cfg`) and
/// the tests: a const assert in `boot_tests.rs`
/// (`cloud_esp_fallback_grub_is_accepted`) stops them from building while
/// it is off, and the tests that run the whole gate on the cloud image's
/// ESP expect it on.
///
/// It applies only where [`bootcfg::Distro::fallback_grub_measured`]:
/// on Debian, not checked on an image yet, such an ESP is
/// [`bootcfg::ESP_FALLBACK_GRUB_NOT_MEASURED`] whatever this says.
const ACCEPT_FALLBACK_GRUB_WITHOUT_CFG: bool = true;

/// Gate 2, given the btrfs ID of the current default subvolume, and gate
/// 3 ([`crate::boot_compare`]), given the snapshot number.
pub trait BootGate {
    /// `Ok` when switching the default would change what the next boot
    /// opens; the failure to end with otherwise.
    fn check(&mut self, default_id: u64) -> Result<(), Fail>;
    /// The snapshot's `/boot` compared with the one in use; the detail of
    /// `boot_compare_failed` when they cannot be compared.
    fn compare(&mut self, snapshot: u32) -> Result<Compared, &'static str>;
}

/// The real gate: the files below `root`.
#[derive(Debug, Clone)]
pub struct BootFiles {
    /// `/` in production.
    pub root: PathBuf,
    /// The owner of the files read (root).
    pub owner: u32,
    /// [`ESP_TIMEOUT`] in production.
    pub esp_timeout: Duration,
    /// The `fstatfs` type the ESP's files must be on:
    /// [`bootfiles::MSDOS_SUPER_MAGIC`] (vfat) in production.
    pub esp_fs_type: u64,
    /// Gate 3's bounds: [`boot_compare::LIMITS`] in production.
    pub compare_limits: boot_compare::Limits,
    /// Gate 3's checks of btrfs itself (the snapshot a read-only
    /// subvolume root, the inode numbers): on in production; a test tree
    /// is not btrfs.
    pub subvolume_checks: bool,
    /// The btrfs fsid of `/` that gate 2 accepted (the one
    /// `sys/fs/btrfs/<fsid>` whose `devices` holds the source of `/`, the
    /// UUID the ESP's `grub.cfg` must name): set when [`BootGate::check`]
    /// passes, cleared when it starts. Gate 3 ties a `.snapshots` mount
    /// of its own to it; with none, such a mount is refused.
    root_fsid: Option<String>,
}

impl BootFiles {
    /// The production values.
    pub fn production() -> BootFiles {
        BootFiles {
            root: PathBuf::from("/"),
            owner: 0,
            esp_timeout: ESP_TIMEOUT,
            esp_fs_type: bootfiles::MSDOS_SUPER_MAGIC,
            compare_limits: boot_compare::LIMITS,
            subvolume_checks: true,
            root_fsid: None,
        }
    }
}

impl BootGate for BootFiles {
    fn check(&mut self, default_id: u64) -> Result<(), Fail> {
        self.root_fsid = None;
        let fsid = check(self, default_id).map_err(|f| Fail::with(f.code, f.detail))?;
        self.root_fsid = Some(fsid);
        Ok(())
    }
    fn compare(&mut self, snapshot: u32) -> Result<Compared, &'static str> {
        let o = boot_compare::Options {
            root: &self.root,
            subvolume_checks: self.subvolume_checks,
            limits: self.compare_limits,
            root_fsid: self.root_fsid.as_deref(),
        };
        boot_compare::compare(&o, snapshot)
    }
}

fn unknown(detail: &'static str) -> Finding {
    Finding::unknown(detail)
}

/// Run `f` on a thread of its own; `None` when it has not answered within
/// `timeout` (it is then left behind: the helper exits soon after) or the
/// thread could not start.
pub fn with_timeout<T: Send + 'static>(
    timeout: Duration,
    f: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("esp".into())
        .spawn(move || {
            let _ = tx.send(f());
        })
        .ok()?;
    rx.recv_timeout(timeout).ok()
}

/// `proc/self/mountinfo` below `root`, at most one byte more than
/// [`pezate_rollback_host::mountinfo::MAX_MOUNTINFO`] (so that a larger
/// one is refused by the parser). Also read by gate 3
/// ([`crate::boot_compare`]) when `.snapshots` is a mount of its own.
pub(crate) fn read_mountinfo(root: &Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let max = pezate_rollback_host::mountinfo::MAX_MOUNTINFO;
    let mut buf = Vec::new();
    std::fs::File::open(root.join("proc/self/mountinfo"))
        .and_then(|f| f.take(max as u64 + 1).read_to_end(&mut buf))?;
    Ok(buf)
}

fn read_mounts(root: &Path) -> Result<bootcfg::BootMounts, Finding> {
    let buf = read_mountinfo(root).map_err(|_| unknown("mountinfo"))?;
    bootcfg::parse_boot_mounts(&buf)
}

/// Gate 2; the btrfs fsid of `/` it accepted.
fn check(g: &BootFiles, default_id: u64) -> Result<String, Finding> {
    let root = g.root.as_path();
    // 1. The mounts and the default.
    let mounts = read_mounts(root)?;
    bootcfg::check_subvolumes(&mounts.root, default_id)?;
    if mounts.boot_mounted {
        return Err(unknown("separate_boot"));
    }
    if mounts.other_boot_mount {
        return Err(unknown("boot_mount"));
    }
    // 2. The system and the loader.
    let os = bootfiles::read_os_release(root, g.owner).map_err(|_| unknown("os"))?;
    let distro = bootcfg::distro_of_os_release(&os)?;
    if !bootcfg::ARCHES.contains(&std::env::consts::ARCH) {
        return Err(unknown("arch"));
    }
    check_efi(root, distro)?;
    let fd = bootfiles::open_root(root).map_err(|_| unknown("mountinfo"))?;
    // The device of `/`: what GRUB reads must be on it, not on a mount.
    let root_dev = bootfiles::place(&fd).map_err(|_| unknown("mountinfo"))?.dev;
    for trace in bootcfg::OTHER_LOADER_TRACES {
        if bootfiles::exists(&fd, trace) != Ok(false) {
            return Err(unknown("other_loader"));
        }
    }
    // 3. The ESP, then what is mounted there.
    let (esp_root, owner, esp_fs) = (g.root.clone(), g.owner, g.esp_fs_type);
    let cfgs = with_timeout(g.esp_timeout, move || {
        read_esp(
            &esp_root,
            owner,
            esp_fs,
            distro,
            ACCEPT_FALLBACK_GRUB_WITHOUT_CFG,
        )
    })
    .ok_or(unknown("esp_timeout"))??;
    let after = read_mounts(root)?;
    if after.root != mounts.root || after.root_source != mounts.root_source {
        return Err(unknown("mountinfo"));
    }
    if after.esp_types.last().map(String::as_str) != Some("vfat")
        || after.esp_types.iter().any(|t| t != "vfat" && t != "autofs")
    {
        return Err(unknown("esp_not_mounted"));
    }
    let uuid = root_uuid(root, &mounts.root_source)?;
    let prefix = bootcfg::expected_prefix(mounts.root.path());
    for cfg in &cfgs {
        let esp = bootcfg::parse_esp_grub_cfg(cfg)?;
        if esp.uuid != uuid {
            return Err(unknown("grub_prefix_uuid"));
        }
        if esp.prefix != prefix {
            return Err(unknown("grub_prefix_path"));
        }
    }
    // 4. What GRUB reads there. `/` is the top level (checked above), so
    // the prefix is a path below `root` as it is.
    let dir = prefix.trim_start_matches('/');
    let (grub_cfg, at) = bootfiles::read_file_on(
        &fd,
        &format!("{dir}/grub.cfg"),
        g.owner,
        bootcfg::MAX_GRUB_CFG,
    )
    .map_err(|e| match e {
        ReadError::TooLarge => unknown("grub_cfg_too_large"),
        _ => unknown("grub_cfg_unreadable"),
    })?
    .ok_or(unknown("grub_cfg_unreadable"))?;
    if at.dev != root_dev {
        return Err(unknown("boot_mount"));
    }
    bootcfg::check_grub_cfg(&grub_cfg)?;
    if bootfiles::exists(&fd, &format!("{dir}/custom.cfg")) != Ok(false) {
        return Err(unknown("custom_cfg"));
    }
    let env = bootfiles::read_file_on(
        &fd,
        &format!("{dir}/grubenv"),
        g.owner,
        bootcfg::GRUBENV_SIZE,
    )
    .map_err(|_| unknown("grubenv"))?;
    if let Some((env, at)) = env {
        if at.dev != root_dev {
            return Err(unknown("boot_mount"));
        }
        bootcfg::check_grubenv(distro, &env)?;
    }
    // 5. The files the next `update-grub` reads.
    let fstab = bootfiles::read_file(&fd, "etc/fstab", g.owner, bootcfg::MAX_FSTAB)
        .map_err(|_| unknown("fstab_unreadable"))?
        .ok_or(unknown("fstab_unreadable"))?;
    bootcfg::check_fstab(&fstab)?;
    check_default_grub(&fd, g.owner)?;
    check_grub_d(&fd, g.owner, distro)?;
    check_initramfs(&fd, g.owner)?;
    // dracut may have been installed after the apply (gate 1 refuses a
    // dracut host before it): its configuration is not read yet.
    match bootfiles::dracut_host(&fd) {
        Ok(false) => Ok(uuid),
        _ => Err(unknown(bootcfg::DRACUT)),
    }
}

/// UEFI, readable efivars, and a `LoaderInfo` (if any) that the
/// distribution's GRUB wrote.
fn check_efi(root: &Path, distro: &bootcfg::Distro) -> Result<(), Finding> {
    use std::io::Read;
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

/// The removable path's names for this machine.
struct Removable {
    /// The loader the firmware boots: `BOOTX64.EFI`.
    boot: &'static str,
    /// Its counterpart in the distribution's directory: `shimx64.efi`.
    shim: &'static str,
    /// MokManager: `mmx64.efi`.
    mm: &'static str,
    /// shim's fallback loader: `fbx64.efi`.
    fb: &'static str,
    /// The boot entries the fallback loader rebuilds: `BOOTX64.CSV`.
    csv: &'static str,
}

/// [`Removable`] with the `x64` names, or the `aa64` ones on arm64. The
/// gate refuses any other machine before the ESP is read.
fn removable_names() -> Removable {
    if std::env::consts::ARCH == "aarch64" {
        Removable {
            boot: "BOOTAA64.EFI",
            shim: "shimaa64.efi",
            mm: "mmaa64.efi",
            fb: "fbaa64.efi",
            csv: "BOOTAA64.CSV",
        }
    } else {
        Removable {
            boot: "BOOTX64.EFI",
            shim: "shimx64.efi",
            mm: "mmx64.efi",
            fb: "fbx64.efi",
            csv: "BOOTX64.CSV",
        }
    }
}

/// What [`fallback_pairs`] found in an `EFI/BOOT` directory.
struct RemovableCheck {
    /// Each image, paired with the name in the distribution's directory
    /// it must be byte-identical to.
    pairs: Vec<(String, String)>,
    /// Without `grub.cfg` and with an image: the distribution's
    /// `grub.cfg` must be read.
    needs_distro_cfg: bool,
    /// Without `grub.cfg` and without a GRUB image: the distribution's
    /// directory must hold `BOOTX64.CSV`.
    needs_csv: bool,
    /// The installer's layout (no GRUB image, `fbx64.efi`; with or without
    /// `grub.cfg`): no other directory may hold a `BOOTX64.CSV` or a
    /// `BOOT.CSV`.
    fallback_loader: bool,
}

/// The files of an `EFI/BOOT` directory (`dir`, as listed; `has_cfg` when
/// its `grub.cfg` was read), each paired with the name in the
/// distribution's directory (`EFI/<esp_dir>`, below `EFI/ubuntu` as the
/// example) it must be byte-identical to, and what else [`read_esp`] must
/// check ([`RemovableCheck`]).
///
/// Every such directory is checked, with or without a GRUB image or a
/// `grub.cfg`: the firmware boots its loader when no boot entry does.
/// Only these names may be there:
///
/// - the loader, paired with `EFI/ubuntu`'s shim (a GRUB or another
///   loader there differs from shim);
/// - MokManager, if present, with itself;
/// - every `grub*.efi` with itself; without `grub.cfg`, only where the
///   distribution's row has `fallback_grub_measured` (else
///   [`bootcfg::ESP_FALLBACK_GRUB_NOT_MEASURED`]) and with `accept_grub`
///   ([`ACCEPT_FALLBACK_GRUB_WITHOUT_CFG`]): shim then starts that copy,
///   which reads `EFI/ubuntu/grub.cfg` (the cloud image);
/// - `fbx64.efi`, only without a GRUB image: shim then starts the
///   fallback loader, which rebuilds the boot entries from
///   `EFI/ubuntu/BOOTX64.CSV` and boots `EFI/ubuntu`'s shim, so
///   `EFI/ubuntu/grub.cfg` is the one read (the installer's layout; an
///   inference from shim's fallback, not checked on a VM). `EFI/ubuntu`
///   has no copy to compare it with;
/// - `grub.cfg`, when `has_cfg` (its UUID and prefix are checked with the
///   others).
///
/// Without `grub.cfg`, the loader must be there (an empty directory boots
/// nothing and is accepted), and without a GRUB image (with or without
/// `fbx64.efi`; the loader alone is shim with no GRUB beside it)
/// `EFI/ubuntu` must hold `BOOTX64.CSV` too. With `grub.cfg`, the images
/// present are compared and none is required. Anything else is
/// `esp_fallback_grub_without_cfg`.
///
/// Names are compared without case, as vfat does. The reads use the name
/// in `EFI/ubuntu` as written here and leave matching its case to vfat's
/// lookup (on the ESP, `EFI/ubuntu/SHIMX64.EFI` is the same file).
fn fallback_pairs(
    dir: &str,
    files: &[String],
    distro: &bootcfg::Distro,
    accept_grub: bool,
    has_cfg: bool,
) -> Result<RemovableCheck, Finding> {
    let refuse = unknown("esp_fallback_grub_without_cfg");
    let names = removable_names();
    let mut pairs = Vec::new();
    let (mut loader, mut grub, mut fb) = (false, false, false);
    for f in files {
        let counterpart = if f.eq_ignore_ascii_case(names.boot) {
            loader = true;
            names.shim.to_string()
        } else if f.eq_ignore_ascii_case(names.mm) {
            names.mm.to_string()
        } else if f.eq_ignore_ascii_case(names.fb) {
            fb = true;
            continue;
        } else if has_cfg && f.eq_ignore_ascii_case("grub.cfg") {
            continue;
        } else if is_grub_image(f) {
            grub = true;
            f.clone()
        } else {
            return Err(refuse);
        };
        pairs.push((format!("{dir}/{f}"), counterpart));
    }
    if grub && fb {
        return Err(refuse);
    }
    // With grub.cfg, nothing is required; empty, nothing is booted.
    if has_cfg || files.is_empty() {
        return Ok(RemovableCheck {
            pairs,
            needs_distro_cfg: false,
            needs_csv: false,
            fallback_loader: !grub && fb,
        });
    }
    if !loader {
        return Err(refuse);
    }
    if grub && !distro.fallback_grub_measured {
        return Err(unknown(bootcfg::ESP_FALLBACK_GRUB_NOT_MEASURED));
    }
    if grub && !accept_grub {
        return Err(refuse);
    }
    Ok(RemovableCheck {
        pairs,
        needs_distro_cfg: true,
        needs_csv: !grub,
        fallback_loader: !grub && fb,
    })
}

/// A GRUB image's name (`grub*.efi`, any case).
fn is_grub_image(f: &str) -> bool {
    let f = f.to_ascii_lowercase();
    f.starts_with("grub") && f.ends_with(".efi")
}

/// Every `boot/efi/EFI/*/grub.cfg` (at least one, else
/// `esp_grub_cfg_missing`), after the traces of another loader on the
/// ESP. The distribution's directory is `EFI/<esp_dir>` of `distro`
/// (`EFI/ubuntu` below as the example; the name compared without case,
/// as vfat does); where its row has `esp_dir_cfg_required`, that
/// directory's `grub.cfg` must be read, and one in another distribution's
/// directory does not count ([`bootcfg::ESP_DISTRO_CFG_MISSING`]). A
/// directory with a GRUB image (`grub*.efi`) must have one: that
/// GRUB's prefix is otherwise not seen (`esp_grub_cfg_missing`). The one
/// exception: `EFI/BOOT`. It is checked whatever it holds
/// ([`fallback_pairs`]; without `grub.cfg`, GRUB images only with
/// `fallback`: [`ACCEPT_FALLBACK_GRUB_WITHOUT_CFG`]): only known names,
/// each image byte-identical to its counterpart in `EFI/ubuntu`; without
/// `grub.cfg`, `EFI/ubuntu/grub.cfg` read, and without a GRUB image an
/// `EFI/ubuntu/BOOTX64.CSV`; with the fallback loader and no GRUB image,
/// no `BOOTX64.CSV` or `BOOT.CSV` in any directory but `EFI/ubuntu` and
/// `EFI/BOOT`, which the fallback loader could follow (by name only).
/// Otherwise
/// `esp_fallback_grub_without_cfg`; an image over [`MAX_ESP_IMAGE`] is
/// `esp_image_too_large`. Each file must be on a file system of type
/// `fs_type` (vfat), checked on the descriptor it was read from.
fn read_esp(
    root: &Path,
    owner: u32,
    fs_type: u64,
    distro: &bootcfg::Distro,
    fallback: bool,
) -> Result<Vec<Vec<u8>>, Finding> {
    let fd = bootfiles::open_root(root).map_err(|_| unknown("esp_unreadable"))?;
    for trace in bootcfg::OTHER_LOADER_TRACES_ESP {
        if bootfiles::exists(&fd, trace) != Ok(false) {
            return Err(unknown("other_loader"));
        }
    }
    let dirs = bootfiles::list_dir(&fd, "boot/efi/EFI")
        .map_err(|_| unknown("esp_unreadable"))?
        .ok_or(unknown("esp_unreadable"))?;
    let mut cfgs = Vec::new();
    // The images of `EFI/BOOT` with their counterparts in the
    // distribution's directory; what `EFI/BOOT` needs (its `grub.cfg`, its
    // CSV, no CSV elsewhere); whether the distribution's directory has
    // `grub.cfg` (read) and the boot entries' CSV, and whether another
    // directory has a CSV.
    let mut fallback_pairs_found: Vec<(String, String)> = Vec::new();
    let (mut needs_distro_cfg, mut needs_csv, mut fallback_loader) = (false, false, false);
    let mut distro_cfg = false;
    let mut distro_csv = false;
    let mut other_csv = false;
    let csv = removable_names().csv;
    for name in dirs {
        let dir = format!("boot/efi/EFI/{name}");
        let files = match bootfiles::list_dir(&fd, &dir) {
            Ok(f) => f.unwrap_or_default(),
            // A file directly under EFI/ is no loader's directory.
            Err(ReadError::NotFile) => continue,
            Err(_) => return Err(unknown("esp_unreadable")),
        };
        let lower: Vec<String> = files.iter().map(|f| f.to_ascii_lowercase()).collect();
        if name.eq_ignore_ascii_case("linux") && lower.iter().any(|f| f.ends_with(".efi")) {
            return Err(unknown("other_loader"));
        }
        let grub_image = lower.iter().any(|f| is_grub_image(f));
        let has_csv = files.iter().any(|f| f.eq_ignore_ascii_case(csv));
        let is_boot = name.eq_ignore_ascii_case("boot");
        // Only the one directory the row names; any other distribution's
        // is one more directory.
        let is_distro = name.eq_ignore_ascii_case(distro.esp_dir);
        if is_distro {
            distro_csv |= has_csv;
        } else if !is_boot {
            // The fallback loader also reads `BOOT.CSV` when a directory
            // has no `BOOTX64.CSV` (an inference from shim's fallback).
            other_csv |= has_csv || files.iter().any(|f| f.eq_ignore_ascii_case("BOOT.CSV"));
        }
        match bootfiles::read_file_on(
            &fd,
            &format!("{dir}/grub.cfg"),
            owner,
            bootcfg::MAX_ESP_GRUB_CFG,
        ) {
            Ok(Some((b, at))) => {
                if at.fs_type != fs_type {
                    return Err(unknown("esp_not_mounted"));
                }
                cfgs.push(b);
                distro_cfg |= is_distro;
                if is_boot {
                    let r = fallback_pairs(&dir, &files, distro, fallback, true)?;
                    fallback_pairs_found.extend(r.pairs);
                    fallback_loader |= r.fallback_loader;
                }
            }
            Ok(None) if is_boot => {
                let r = fallback_pairs(&dir, &files, distro, fallback, false)?;
                fallback_pairs_found.extend(r.pairs);
                needs_distro_cfg |= r.needs_distro_cfg;
                needs_csv |= r.needs_csv;
                fallback_loader |= r.fallback_loader;
            }
            Ok(None) if grub_image => return Err(unknown("esp_grub_cfg_missing")),
            Ok(None) => {}
            Err(_) => return Err(unknown("esp_unreadable")),
        }
    }
    if cfgs.is_empty() {
        return Err(unknown("esp_grub_cfg_missing"));
    }
    if distro.esp_dir_cfg_required && !distro_cfg {
        return Err(unknown(bootcfg::ESP_DISTRO_CFG_MISSING));
    }
    if (needs_distro_cfg && !distro_cfg)
        || (needs_csv && !distro_csv)
        || (fallback_loader && other_csv)
    {
        return Err(unknown("esp_fallback_grub_without_cfg"));
    }
    for (copy, name) in &fallback_pairs_found {
        same_as_distro(&fd, copy, distro.esp_dir, name, owner, fs_type)?;
    }
    Ok(cfgs)
}

/// `copy` (`boot/efi/EFI/BOOT/<name>`) is byte-identical to
/// `EFI/<esp_dir>/<name>` (`esp_dir` the distribution's directory, as its
/// row writes it): both read with the bounded reader (owner, mode,
/// no link), on `fs_type`. The copy's size (`st_size` of the descriptor it
/// is read from) is compared before its bytes are read. Missing, another
/// size or other bytes is `esp_fallback_grub_without_cfg`; either file
/// over [`MAX_ESP_IMAGE`] is `esp_image_too_large`.
fn same_as_distro<Fd: std::os::fd::AsFd>(
    fd: Fd,
    copy: &str,
    esp_dir: &str,
    name: &str,
    owner: u32,
    fs_type: u64,
) -> Result<(), Finding> {
    let differs = unknown("esp_fallback_grub_without_cfg");
    let read = |rel: &str, size: Option<usize>| {
        let got = match size {
            None => bootfiles::read_file_on(fd.as_fd(), rel, owner, MAX_ESP_IMAGE),
            Some(n) => bootfiles::read_file_sized(fd.as_fd(), rel, owner, MAX_ESP_IMAGE, n),
        };
        match got {
            Ok(Some((b, at))) if at.fs_type == fs_type => Ok(b),
            Ok(Some(_)) => Err(unknown("esp_not_mounted")),
            Err(ReadError::TooLarge) => Err(unknown("esp_image_too_large")),
            Ok(None) | Err(ReadError::SizeDiffers) => Err(differs),
            Err(_) => Err(unknown("esp_unreadable")),
        }
    };
    let original = read(&format!("boot/efi/EFI/{esp_dir}/{name}"), None)?;
    let copy = read(copy, Some(original.len()))?;
    if copy != original {
        return Err(differs);
    }
    Ok(())
}

/// The UUID of the btrfs mounted from `source`: the one directory
/// `sys/fs/btrfs/<uuid>` whose `devices` lists that device.
pub(crate) fn root_uuid(root: &Path, source: &str) -> Result<String, Finding> {
    let bad = unknown("root_uuid");
    let dev = bootcfg::source_device(source).ok_or(bad)?;
    let names = |p: PathBuf| -> Result<Vec<String>, Finding> {
        std::fs::read_dir(p)
            .map_err(|_| bad)?
            .map(|e| {
                e.map_err(|_| bad)
                    .and_then(|e| e.file_name().into_string().map_err(|_| bad))
            })
            .collect()
    };
    let wanted = match dev {
        SourceDevice::Block(n) => n,
        SourceDevice::Mapper(m) => {
            // The `dm-N` whose device-mapper name is `m`.
            let mut found = None;
            for n in names(root.join("sys/block"))? {
                if !n.starts_with("dm-") {
                    continue;
                }
                let name = std::fs::read_to_string(root.join(format!("sys/block/{n}/dm/name")))
                    .map_err(|_| bad)?;
                if name.trim_end_matches('\n') == m && found.replace(n).is_some() {
                    return Err(bad);
                }
            }
            found.ok_or(bad)?
        }
    };
    let mut uuid = None;
    for u in names(root.join("sys/fs/btrfs"))? {
        if !bootcfg::is_uuid(&u) {
            continue;
        }
        let devices = names(root.join(format!("sys/fs/btrfs/{u}/devices")))?;
        if devices.contains(&wanted) && uuid.replace(u).is_some() {
            return Err(bad);
        }
    }
    uuid.ok_or(bad)
}

/// `etc/grub.d`: only the distribution's stock names, `40_custom` as
/// shipped, no `subvol` in `41_custom`, the scripts no package owns
/// (Ubuntu's cloud image's tracking script) only as known. A missing
/// directory has nothing to run, where the distribution's names are
/// measured; where they are not, it is
/// [`bootcfg::GRUB_D_NOT_MEASURED`] like any other.
fn check_grub_d<Fd: std::os::fd::AsFd>(
    fd: Fd,
    owner: u32,
    distro: &bootcfg::Distro,
) -> Result<(), Finding> {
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
    // Not owned by a package (Ubuntu cloud images): only the known
    // content, by size and digest, as in gate 1.
    for (name, known) in distro.known_grub_d_scripts {
        if let Some(b) = read(&format!("etc/grub.d/{name}"))? {
            bootcfg::check_known_script(&b, known)?;
        }
    }
    Ok(())
}

/// initramfs-tools' `initramfs.conf` and every file of its `conf.d`
/// directories (at most [`bootcfg::MAX_DEFAULT_GRUB_FILES`] each).
fn check_initramfs<Fd: std::os::fd::AsFd>(fd: Fd, owner: u32) -> Result<(), Finding> {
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

/// `etc/default/grub` and every `etc/default/grub.d/*.cfg` (at most
/// [`bootcfg::MAX_DEFAULT_GRUB_FILES`]).
fn check_default_grub<Fd: std::os::fd::AsFd>(fd: Fd, owner: u32) -> Result<(), Finding> {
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

#[cfg(test)]
#[path = "boot_tests.rs"]
pub(crate) mod tests;

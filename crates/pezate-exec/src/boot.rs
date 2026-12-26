// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Gate 1 of the boot-pin and boot-part checks in the executor, without I/O: the codes, the
//! rules that refuse a plan touching the boot parts, and the check of the
//! running kernel after the reboot of a rollback.
//!
//! # Gate 1
//!
//! The rollback switches the btrfs default subvolume. On the one boot
//! shape v1 accepts (Ubuntu 24.04, UEFI, GRUB, `/` the btrfs top level,
//! `/boot` on the same file system, no `subvol` pin anywhere), GRUB reads
//! the kernels and initrds from the top level's `/boot`, which the switch does
//! not roll back. So on every host that passes, a plan must not change the
//! kernel, the boot loader, the firmware or the initramfs, and must not
//! install a package that is not installed yet (its files cannot be read
//! before it is installed).
//!
//! At V1 (a plan submitted), `show` and V2 (just before step 0) the
//! executor asks
//! the host ([`crate::Host::boot_config`]); a refusal is
//! [`ROLLBACK_INEFFECTIVE_SUBVOL_PINNED`] or
//! [`ROLLBACK_BOOT_CONFIG_UNKNOWN`] with a detail. Then every package
//! change: V1 looks at the procedure's package steps, `show` and V2 at
//! the whole resolution (pulled-in packages included). In this order:
//!
//! 1. a change with no installed version ([`crate::Change::from`] empty):
//!    [`NEW_PACKAGE_ON_BOOT_ELIGIBLE_HOST`];
//! 2. the name ([`name_class`]): [`BOOT_OUTSIDE_SNAPSHOT`], detail
//!    [`TOP_LEVEL_BOOT`], with the class;
//! 3. the installed version's files and triggers, read by the host
//!    ([`crate::Host::package_boot_class`]; the classes of [`path_class`]
//!    and [`INITRAMFS_HOOK`]): the same code and detail; a list that
//!    cannot be read is detail [`FILES_UNKNOWN`].
//!
//! At V1 none of these refuses: each is a finding, and a procedure with
//! any is stored as a hand-off (stage 2). On a host that passes the boot
//! check, V1 also resolves the procedure as the host would, and a package
//! not installed yet that the update pulls in is a finding of
//! [`NEW_PACKAGE_ON_BOOT_ELIGIBLE_HOST`] too, with its name and version
//! from that resolution. `show` and V2 refuse at the first, for what
//! changed since V1.
//!
//! V1 applies the same rules to every package step, `hold` and `unhold`
//! included, although those change no file: a plan that holds a kernel
//! package is refused too. That is the closing side and kept on purpose.
//!
//! What remains open: dpkg keeps the files and triggers of the version
//! installed now only. A hook that only the version being installed
//! brings, and a maintainer script that runs `update-initramfs` directly,
//! are not seen here. They are left to gate 3: just before switching,
//! the root helper compares the snapshot's `/boot` with the current one
//! and switches nothing when they differ ([`BOOT_CHANGED_SINCE_SNAPSHOT`])
//! or cannot be compared ([`BOOT_COMPARE_FAILED`]).
//!
//! The host's shape is read from `os-release` by its `ID` and
//! `VERSION_ID`: the boot gates accept only the releases whose boot
//! files were measured (Ubuntu 24.04) and refuse any other release the
//! security-update gate knows with `release_not_measured`. dracut's hook
//! and configuration directories are listed as well as initramfs-tools'
//! (a host may have dracut installed, and newer releases build the
//! initramfs with it); tested on Ubuntu 24.04 only.
//!
//! The names exempt from `linux-*` (`linux-libc-dev`, `linux-tools-*`
//! and others) are candidates only: until it is confirmed on real
//! packages that they touch no boot part, none is exempt. When some are,
//! they will be exact names, and their files will
//! still be checked.
//!
//! # After the reboot
//!
//! [`crate::check_landing`] is the last check of a rollback. Then the
//! running kernel's release (`/proc/sys/kernel/osrelease`) must be a plain
//! release string ([`release_ok`]), and its modules must be in the
//! restored root: dpkg's list of `linux-modules-<release>` or
//! `linux-image-<release>`, or else `lib/modules/<release>` or
//! `usr/lib/modules/<release>` ([`crate::Host::running_kernel`]; a path
//! that cannot be looked at is not taken as missing); otherwise the
//! rollback is not
//! reported as done ([`ROLLBACK_KERNEL_MISMATCH`], or
//! [`crate::ROLLBACK_UNVERIFIED`] when it cannot be told).

pub use pezate_rollback_core::boot::{
    BootFinding, BOOT_CHANGED_SINCE_SNAPSHOT, BOOT_CHANGE_KINDS, BOOT_COMPARE_DETAILS,
    BOOT_COMPARE_FAILED, ROLLBACK_BOOT_CONFIG_UNKNOWN, ROLLBACK_INEFFECTIVE_SUBVOL_PINNED,
};
// The tables and rules without I/O, shared with the diff-backup helper.
pub use pezate_plan_input::boot::{
    name_class, parse_triggers, path_class, under, usr_form, Triggers, TriggersMalformed,
    BOOT_CONFIG, BOOT_CONFIG_DIRS, BOOT_DIRS, BOOT_LOADER, BOOT_PATH, FIRMWARE, INITRAMFS_DIRS,
    INITRAMFS_GENERATOR, INITRAMFS_HOOK, INITRAMFS_TRIGGER, KERNEL, MAX_TRIGGERS, MERGED_TOPS,
    MICROCODE, SHIM,
};
use serde::{Deserialize, Serialize};

/// Gate 1: the plan changes a boot part (kernel, boot loader, shim,
/// microcode, firmware, initramfs) that a rollback does not restore on
/// this host.
pub const BOOT_OUTSIDE_SNAPSHOT: &str = "boot_outside_snapshot";
/// Gate 1: the plan installs a package that is not installed yet; on a
/// host that passes the boot check, pezate only upgrades installed
/// packages.
pub const NEW_PACKAGE_ON_BOOT_ELIGIBLE_HOST: &str = "new_package_on_boot_eligible_host";
/// After the reboot of a rollback: the running kernel has no modules in
/// the restored root (`/lib/modules/<release>` is missing): boot parts
/// changed after the rollback. Saved with the release
/// ([`crate::Executor::kernel_release`]).
pub const ROLLBACK_KERNEL_MISMATCH: &str = "rollback_kernel_mismatch";

/// The detail of [`BOOT_OUTSIDE_SNAPSHOT`] when a boot part matched: GRUB
/// reads `/boot` from the top level, outside the snapshot.
pub const TOP_LEVEL_BOOT: &str = "top_level_boot";
/// The detail of [`BOOT_OUTSIDE_SNAPSHOT`] when a package's file list or
/// triggers could not be read.
pub const FILES_UNKNOWN: &str = "files_unknown";
/// The detail of [`ROLLBACK_BOOT_CONFIG_UNKNOWN`] given by a host that
/// does not check the boot configuration (the trait's default).
pub const NOT_CHECKED: &str = "not_checked";

/// The detail of [`ROLLBACK_BOOT_CONFIG_UNKNOWN`] when an active swap
/// file is in the same subvolume as `/`: btrfs refuses to snapshot it, so
/// step 0's snapshot cannot be taken. Gate 1 only (gate 2 runs after the
/// snapshot exists).
pub const SWAPFILE_IN_ROOT: &str = "swapfile_in_root";
/// The detail of [`ROLLBACK_BOOT_CONFIG_UNKNOWN`] when `/proc/swaps`
/// cannot be read or parsed.
pub const SWAPS_UNREADABLE: &str = "swaps_unreadable";
/// The detail of [`ROLLBACK_BOOT_CONFIG_UNKNOWN`] when an active swap
/// cannot be placed: a swap file that cannot be opened without links, or
/// a type other than `file` and `partition`.
pub const SWAP_UNCHECKED: &str = "swap_unchecked";
/// The detail of [`ROLLBACK_BOOT_CONFIG_UNKNOWN`] when an active swap
/// file is in another subvolume than `/` that is not mounted by itself
/// (no mount point but `/` above it, a bind of `/`, or a mount hidden
/// by one mounted later on its path): after a default-subvolume rollback
/// its directory shows empty.
pub const SWAPFILE_NOT_SEPARATELY_MOUNTED: &str = "swapfile_not_separately_mounted";
/// The detail of [`ROLLBACK_BOOT_CONFIG_UNKNOWN`] when the mount that
/// holds an active swap file has no line in `/etc/fstab`.
pub const SWAPFILE_NOT_IN_FSTAB: &str = "swapfile_not_in_fstab";
/// The detail of [`ROLLBACK_BOOT_CONFIG_UNKNOWN`] when the fstab line of
/// the mount that holds an active swap file names another device, type
/// or subvolume than mountinfo shows, or no subvolume.
pub const SWAPFILE_FSTAB_MISMATCH: &str = "swapfile_fstab_mismatch";
/// The detail of [`ROLLBACK_BOOT_CONFIG_UNKNOWN`] when the fstab line of
/// the mount that holds an active swap file has `noauto`: it is not
/// mounted at the boot after a rollback.
pub const SWAPFILE_FSTAB_NOAUTO: &str = "swapfile_fstab_noauto";
/// The detail of [`ROLLBACK_BOOT_CONFIG_UNKNOWN`] when the fstab line of
/// the mount that holds an active swap file has `x-systemd.automount`:
/// it is mounted on first access, not before swap is activated at boot.
pub const SWAPFILE_FSTAB_AUTOMOUNT: &str = "swapfile_fstab_automount";
/// The placement rule's detail when the fstab line for the mount point
/// has `x-systemd.automount` (with or without `noauto`): systemd mounts
/// it on first access, so after a rollback nothing holds it mounted
/// when the executor's state or a swap file is first needed, and an
/// automount point is not a mount the rule can check now.
///
/// It is listed in `crate::PLACEMENT_DETAILS` (next to
/// `crate::FSTAB_NOAUTO`), so `crate::placement_code` gives it
/// `state_inside_snapshot`.
pub const FSTAB_AUTOMOUNT: &str = "fstab_automount";
/// The detail of [`ROLLBACK_BOOT_CONFIG_UNKNOWN`] when an active swap
/// file is on a file system other than a local btrfs, ext4 or XFS.
pub const SWAPFILE_FS_TYPE_NOT_ALLOWED: &str = "swapfile_fs_type_not_allowed";

/// Every class [`BootRefusal::class`] can carry.
pub const CLASSES: &[&str] = &[
    KERNEL,
    BOOT_LOADER,
    SHIM,
    MICROCODE,
    FIRMWARE,
    INITRAMFS_GENERATOR,
    INITRAMFS_HOOK,
    BOOT_PATH,
    BOOT_CONFIG,
];

/// Every detail of [`ROLLBACK_INEFFECTIVE_SUBVOL_PINNED`] gate 1 gives.
pub const PINNED_DETAILS: &[&str] = &[
    "cmdline",
    "fstab",
    "grubenv",
    "default_grub",
    "initramfs",
    "grub_d",
    NEXT_UPDATE_PINS,
];
/// The detail of [`ROLLBACK_INEFFECTIVE_SUBVOL_PINNED`] gate 1 gives
/// when `/` is not mounted from the top level of its btrfs file system
/// (usually a host set up with `/` at the top level that now runs from a
/// snapshot after a rollback; the next `update-grub` would pin the boot
/// to it).
pub use pezate_rollback_core::boot::NEXT_UPDATE_PINS;

/// Whether gate 1's finding says `/` is not the top level
/// ([`NEXT_UPDATE_PINS`]): `status` then warns
/// [`pezate_ipc::warning::HOST_ROLLED_BACK_NOT_APPLYING`].
pub fn root_not_top_level(f: &BootFinding) -> bool {
    f.code == ROLLBACK_INEFFECTIVE_SUBVOL_PINNED && f.detail == NEXT_UPDATE_PINS
}

/// Every detail of [`ROLLBACK_BOOT_CONFIG_UNKNOWN`] gate 1 gives about
/// the boot configuration (gate 2 knows each of them too), besides
/// [`SWAP_DETAILS`]. Gate 1 never reads `grub.cfg` or the ESP, so none of
/// their details is here.
pub const UNKNOWN_DETAILS: &[&str] = &[
    "os",
    "arch",
    "bios",
    "not_grub",
    "systemd_boot",
    "efivars_unreadable",
    "other_loader",
    "separate_boot",
    "boot_mount",
    "mountinfo",
    "custom_cfg",
    "grubenv",
    "fstab_root",
    "fstab_unreadable",
    "default_grub_unreadable",
    "force_partuuid",
    "initramfs_unreadable",
    "dracut",
    "grub_d_unknown",
    "grub_d_custom",
    "cmdline_unparsable",
    // A value of the distribution's row not measured on its images yet
    // (Debian's): gate 1 refuses rather than compare with nothing.
    "grub_d_not_measured",
    "grub_d_custom_not_measured",
    "grubenv_not_measured",
    "loader_info_not_measured",
    // A release of a known distribution whose boot files were not
    // measured (Ubuntu 26.04).
    "release_not_measured",
    NOT_CHECKED,
];

/// Every detail of [`ROLLBACK_BOOT_CONFIG_UNKNOWN`] gate 1 gives about an
/// active swap file in `/` (gate 1 only).
pub const SWAP_DETAILS: &[&str] = &[
    SWAPFILE_IN_ROOT,
    SWAPS_UNREADABLE,
    SWAP_UNCHECKED,
    SWAPFILE_NOT_SEPARATELY_MOUNTED,
    SWAPFILE_NOT_IN_FSTAB,
    SWAPFILE_FSTAB_MISMATCH,
    SWAPFILE_FSTAB_NOAUTO,
    SWAPFILE_FSTAB_AUTOMOUNT,
    SWAPFILE_FS_TYPE_NOT_ALLOWED,
];

/// Whether `detail` may be kept beside `cause` in a stored hand-off: a
/// detail of [`PINNED_DETAILS`] for [`ROLLBACK_INEFFECTIVE_SUBVOL_PINNED`],
/// of [`UNKNOWN_DETAILS`] or [`SWAP_DETAILS`] for
/// [`ROLLBACK_BOOT_CONFIG_UNKNOWN`]. Nothing else: a closed list, so no
/// path or other outside text is ever kept or shown as a detail.
pub fn hand_off_detail_ok(cause: &str, detail: &str) -> bool {
    match cause {
        ROLLBACK_INEFFECTIVE_SUBVOL_PINNED => PINNED_DETAILS.contains(&detail),
        ROLLBACK_BOOT_CONFIG_UNKNOWN => {
            UNKNOWN_DETAILS.contains(&detail) || SWAP_DETAILS.contains(&detail)
        }
        _ => false,
    }
}

/// The swap detail for a detail of the placement rule
/// ([`crate::PLACEMENT_DETAILS`], [`crate::PLACEMENT_UNKNOWN_DETAILS`],
/// [`FSTAB_AUTOMOUNT`]).
/// One that says nothing was told is [`SWAP_UNCHECKED`].
pub fn swap_detail(placement: &str) -> &'static str {
    match placement {
        crate::NOT_SEPARATELY_MOUNTED | crate::MOUNT_COVERED => SWAPFILE_NOT_SEPARATELY_MOUNTED,
        crate::SAME_SUBVOLUME => SWAPFILE_IN_ROOT,
        crate::NOT_IN_FSTAB => SWAPFILE_NOT_IN_FSTAB,
        crate::FSTAB_MISMATCH | crate::FSTAB_SUBVOL_MISSING => SWAPFILE_FSTAB_MISMATCH,
        crate::FSTAB_NOAUTO => SWAPFILE_FSTAB_NOAUTO,
        FSTAB_AUTOMOUNT => SWAPFILE_FSTAB_AUTOMOUNT,
        crate::FS_TYPE_NOT_ALLOWED | crate::NOT_BLOCK_DEVICE => SWAPFILE_FS_TYPE_NOT_ALLOWED,
        _ => SWAP_UNCHECKED,
    }
}

/// Why gate 1 refused a plan: the code, its detail, and for a package the
/// class and the package's name (for the audit record and the refusal's
/// sentence).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootRefusal {
    /// The code.
    pub code: &'static str,
    /// The detail: a [`BootFinding`]'s, [`TOP_LEVEL_BOOT`] or
    /// [`FILES_UNKNOWN`]; `None` for [`NEW_PACKAGE_ON_BOOT_ELIGIBLE_HOST`].
    pub detail: Option<&'static str>,
    /// The class of [`CLASSES`] that matched.
    pub class: Option<&'static str>,
    /// The package.
    pub package: Option<String>,
}

impl From<BootFinding> for BootRefusal {
    fn from(f: BootFinding) -> BootRefusal {
        BootRefusal {
            code: f.code,
            detail: Some(f.detail),
            class: None,
            package: None,
        }
    }
}

/// The running kernel after a reboot ([`crate::Host::running_kernel`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunningKernel {
    /// The release, as [`release_ok`] accepts it.
    pub release: String,
    /// Whether `lib/modules/<release>` or `usr/lib/modules/<release>` is a
    /// directory in the root now.
    pub modules: bool,
}

/// Longest kernel release accepted (the kernel's own field is 64 bytes).
pub const MAX_RELEASE: usize = 64;

/// Whether `s` is a plain kernel release (`6.8.0-48-generic`): 1 to
/// [`MAX_RELEASE`] bytes of ASCII letters, digits, `.`, `-`, `_`, `+` and
/// `~`, starting with a letter or digit, with no `..` (so never a path
/// component that leaves `lib/modules`).
///
/// Not [`pezate_pkgver::kernel::release_ok`], on purpose: that one is
/// stricter (a leading digit, no `~`) because the planner matches the
/// release against Debian package names. The check after the reboot of a
/// rollback must take any plain release a kernel reports, a local build
/// included; refusing one here would turn a verified rollback into
/// `rollback_unverified`. This one only has to keep the release safe as a
/// path component.
pub fn release_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_RELEASE
        && s.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+~-".contains(&b))
}

/// The verdict on the running kernel after the reboot of a rollback:
/// `Ok` when its modules are in the restored root;
/// [`ROLLBACK_KERNEL_MISMATCH`] when they are not;
/// [`crate::ROLLBACK_UNVERIFIED`] when it could not be read, or the
/// release is not a plain one.
pub fn check_kernel(k: Result<&RunningKernel, ()>) -> Result<(), &'static str> {
    match k {
        Ok(k) if release_ok(&k.release) => {
            if k.modules {
                Ok(())
            } else {
                Err(ROLLBACK_KERNEL_MISMATCH)
            }
        }
        _ => Err(crate::ROLLBACK_UNVERIFIED),
    }
}

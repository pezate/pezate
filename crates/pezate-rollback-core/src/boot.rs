// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The words and tables of gates 2 and 3 that the executor and the root
//! helper share, and gate 1's finding.

/// Gate 1: the boot configuration pins the subvolume of `/`, or `/` is not
/// the top level (the next `update-grub` pins it): switching the default
/// would not change what the next boot opens.
pub const ROLLBACK_INEFFECTIVE_SUBVOL_PINNED: &str = "rollback_ineffective_subvol_pinned";
/// Gate 1: the boot configuration is not the one shape accepted, or could
/// not be read.
pub const ROLLBACK_BOOT_CONFIG_UNKNOWN: &str = "rollback_boot_config_unknown";
/// Gate 1's detail when `/` is not the top level of its btrfs file system
/// (usually a host that was rolled back and now runs from a snapshot).
/// The one place this string is defined: the executor's gate gives it, and
/// a `submit` refused for `rollback_ineffective_subvol_pinned` with it
/// carries it as the `pezate_ipc::ErrorBody::detail` (every other refusal's detail
/// is `pezate_ipc::REFUSED_DETAIL`), so the planner can tell that case by byte
/// equality without the detail ever being shown.
pub const NEXT_UPDATE_PINS: &str = "next_update_pins";

/// Gate 3, in the root helper just before the switch: the snapshot's
/// `/boot` differs from the `/boot` in use now (the top level's, which
/// the switch does not roll back). Switching could start the old system
/// with new boot files, so nothing was switched. Exit status 50.
pub const BOOT_CHANGED_SINCE_SNAPSHOT: &str = "boot_changed_since_snapshot";
/// Gate 3: the two `/boot` trees could not be compared (a detail of
/// [`BOOT_COMPARE_DETAILS`]). Nothing was switched. Exit status 51.
pub const BOOT_COMPARE_FAILED: &str = "boot_compare_failed";
/// What gate 3 found changed, in the order of precedence of the detail of
/// [`BOOT_CHANGED_SINCE_SNAPSHOT`] (the first one that changed): a kernel
/// file (`vmlinuz*`, `System.map*`, `config-*`, `abi-*`, `retpoline-*`,
/// `memtest86+*`, or a link to one), `grub/grub.cfg`, GRUB's environment
/// block (`recordfail` aside), the rest of `grub/`, an initrd
/// (`initrd.img*`, or a link to one), anything else.
pub const BOOT_CHANGE_KINDS: &[&str] = &[
    "kernel",
    "grub_cfg",
    "grubenv",
    "grub_files",
    "initrd",
    "boot_other",
];
/// Every detail of [`BOOT_COMPARE_FAILED`]: the snapshot has no `/boot`
/// directory on the mount of `/.snapshots` (missing, or below another
/// mount inside `/.snapshots`); the snapshot is not a read-only btrfs
/// subvolume, or `/.snapshots`, when it is a mount of its own, is not the
/// `.snapshots` subvolume of the file system of `/`; the current `/boot` is a
/// subvolume of its own; a mount or another subvolume inside `/boot`;
/// a file that is not a regular file, a directory or a link; a link
/// whose target may leave `/boot`; a bound on
/// the entries, the depth or the bytes; the time bound; a file that could
/// not be read whole.
pub const BOOT_COMPARE_DETAILS: &[&str] = &[
    "snapshot_boot_missing",
    "snapshot_not_n",
    "boot_is_subvolume",
    "nested_mount",
    "unknown_type",
    "link_outside",
    "limits",
    "timeout",
    "unreadable",
];

/// Why the host's boot configuration fails gate 1: one of
/// [`ROLLBACK_INEFFECTIVE_SUBVOL_PINNED`] and
/// [`ROLLBACK_BOOT_CONFIG_UNKNOWN`], and a fixed detail (never a file's
/// content).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootFinding {
    /// The code.
    pub code: &'static str,
    /// The detail.
    pub detail: &'static str,
}

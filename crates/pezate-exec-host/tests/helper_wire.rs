// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Golden tests for the words and bounds of this crate that the root
//! rollback helper (`pezate-rollback`) writes or relies on: gate 2's codes
//! and details, the file system types a tombstone may be kept on, and the
//! largest state file read.
//!
//! Every expected value is written out literally, so that any change
//! shows as a change to this file. Moving the definitions elsewhere must
//! leave every test here passing unchanged.

#![allow(clippy::unwrap_used)]

use pezate_exec_host::{bootcfg, placement, state};

#[test]
fn helper_wire_gate2_codes() {
    assert_eq!(bootcfg::PINNED, "rollback_ineffective_subvol_pinned");
    assert_eq!(bootcfg::UNKNOWN, "rollback_boot_config_unknown");
    assert_eq!(bootcfg::ROOT_NOT_DEFAULT, "root_not_default");
}

#[test]
fn helper_wire_gate2_pin_words() {
    assert_eq!(
        bootcfg::PINNED_DETAILS,
        &[
            "cmdline",
            "fstab",
            "grub_cfg",
            "grubenv",
            "default_grub",
            "initramfs",
            "grub_d",
            "next_update_pins",
        ]
    );
    assert_eq!(bootcfg::ROOT_NOT_DEFAULT_DETAILS, &["id"]);
}

#[test]
fn helper_wire_gate2_unknown_words() {
    assert_eq!(
        bootcfg::UNKNOWN_DETAILS,
        &[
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
            "root_uuid",
            "esp_not_mounted",
            "esp_unreadable",
            "esp_timeout",
            "esp_grub_cfg_missing",
            "esp_fallback_grub_without_cfg",
            "esp_image_too_large",
            "grub_prefix",
            "grub_prefix_uuid",
            "grub_prefix_path",
            "grub_cfg_unreadable",
            "grub_cfg_too_large",
            "grub_cfg_variable",
            "grub_cfg_quoting",
            "grub_cfg_include",
            "grub_cfg_unknown_command",
            "grub_cfg_no_linux",
            "blscfg",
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
            "grub_d_not_measured",
            "grub_d_custom_not_measured",
            "grubenv_not_measured",
            "loader_info_not_measured",
            "esp_distro_cfg_missing",
            "esp_fallback_grub_not_measured",
            "release_not_measured",
        ]
    );
}

#[test]
fn helper_wire_placement_types() {
    assert_eq!(placement::ALLOWED_TYPES, &["btrfs", "ext4", "xfs"]);
}

#[test]
fn helper_wire_max_state() {
    assert_eq!(state::MAX_STATE, 67_108_864);
}

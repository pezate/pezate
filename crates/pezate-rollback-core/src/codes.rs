// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Every code the root helper can end with, and its exit status.

/// Every code the helper can end with, and its exit status. Only
/// `rolled_back` and `already_rolled_back` exit 0.
pub const HELPER_CODES: &[(&str, u8)] = &[
    // Done.
    ("rolled_back", 0),
    ("already_rolled_back", 0),
    // Input.
    ("bad_args", 2),
    ("bad_plan_id", 3),
    ("escaped_plan_id", 4),
    ("not_root", 5),
    // Accounts.
    ("users_unreadable", 6),
    ("user_missing", 7),
    // The result directory and the earlier result.
    ("result_dir_invalid", 8),
    ("result_lock_failed", 9),
    ("result_invalid", 10),
    ("outcome_unknown", 11),
    // The executor's state.
    ("state_dir_invalid", 12),
    ("state_missing", 13),
    ("state_link", 14),
    ("state_wrong_owner", 15),
    ("state_too_open", 16),
    ("state_unreadable", 17),
    ("state_invalid", 18),
    ("no_rollback_record", 19),
    ("plan_running", 20),
    // The configuration.
    ("config_invalid", 21),
    // snapper, read over D-Bus.
    ("snapper_unavailable", 22),
    ("snapper_config_unreadable", 23),
    ("snapper_not_btrfs", 24),
    ("snapper_not_root_subvolume", 25),
    ("snapshot_unreadable", 26),
    ("snapshot_invalid", 27),
    ("snapshot_number_mismatch", 28),
    ("not_single_snapshot", 29),
    ("description_mismatch", 30),
    ("userdata_mismatch", 31),
    ("creator_mismatch", 32),
    ("snapshot_too_old", 33),
    // The switch.
    ("snapper_not_started", 34),
    ("snapper_failed", 35),
    ("result_write_failed", 36),
    ("clock_invalid", 37),
    // Newest snapshot, default subvolume, build.
    ("not_latest", 38),
    ("snapshots_unreadable", 39),
    ("default_unknown", 40),
    ("rollback_unavailable", 41),
    // A state written by a newer executor than this helper knows.
    ("state_newer_version", 42),
    // The default subvolume, checked against the one the executor
    // recorded at step 0 and read back after the switch.
    ("default_changed", 43),
    ("default_not_recorded", 44),
    ("switch_unverified", 45),
    ("btrfs_not_found", 46),
    // Gate 2 (the boot pin): the boot configuration, checked just before the switch.
    ("rollback_ineffective_subvol_pinned", 47),
    ("rollback_boot_config_unknown", 48),
    ("root_not_default", 49),
    // Gate 3 (`/boot` outside the snapshot): the snapshot's `/boot`
    // compared with the one in use, just before the switch.
    (crate::boot::BOOT_CHANGED_SINCE_SNAPSHOT, 50),
    (crate::boot::BOOT_COMPARE_FAILED, 51),
];

/// The helper's failures before the switch that it records in the result
/// file: nothing was switched, and a later start may try again.
pub const RETRYABLE: &[&str] = &[
    "state_dir_invalid",
    "state_missing",
    "state_link",
    "state_wrong_owner",
    "state_too_open",
    "state_unreadable",
    "state_invalid",
    "no_rollback_record",
    "plan_running",
    "config_invalid",
    "snapper_unavailable",
    "snapper_config_unreadable",
    "snapper_not_btrfs",
    "snapper_not_root_subvolume",
    "snapshot_unreadable",
    "snapshot_invalid",
    "snapshot_number_mismatch",
    "not_single_snapshot",
    "description_mismatch",
    "userdata_mismatch",
    "creator_mismatch",
    "snapshot_too_old",
    "snapper_not_started",
    "clock_invalid",
    "not_latest",
    "snapshots_unreadable",
    "default_unknown",
    "rollback_unavailable",
    "state_newer_version",
    "default_changed",
    "default_not_recorded",
    "btrfs_not_found",
    "rollback_ineffective_subvol_pinned",
    "rollback_boot_config_unknown",
    "root_not_default",
    crate::boot::BOOT_CHANGED_SINCE_SNAPSHOT,
    crate::boot::BOOT_COMPARE_FAILED,
];

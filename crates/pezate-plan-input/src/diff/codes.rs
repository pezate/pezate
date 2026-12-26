// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The words of the helper: result codes with their exit status and group,
//! and the fixed words of the plans it will not save.
//!
//! Every code has its own exit status. Only [`SAVED`],
//! [`NOTHING_CHANGED`] and [`RESTORED`] exit 0. The numbers are fixed by the tests: never
//! reuse or move one.

/// The copy and the record were written; `latest` names this plan.
pub const SAVED: &str = "saved";
/// Restore only: every package is already at its previous version.
pub const NOTHING_CHANGED: &str = "nothing_changed";
/// Restore only: the previous versions were installed again.
pub const RESTORED: &str = "restored";

/// Restore: the copy is not the newest, not open, expired, or the
/// installed state is not one the record covers. Nothing was changed.
pub const DIFF_STATE_MOVED: &str = "diff_state_moved";
/// Restore: a package of the record is one this method never takes.
pub const DIFF_LEDGER_REJECTED: &str = "diff_ledger_rejected";
/// Restore: a stored copy no longer has the digest of the record.
pub const DIFF_COPY_MISMATCH: &str = "diff_copy_mismatch";
/// Restore: a conffile path is no longer safe to measure or write.
pub const CONFFILE_PATH_CHANGED: &str = "conffile_path_changed";
/// Restore by hand: not run by root from a terminal outside a unit.
pub const BY_HAND_REFUSED: &str = "by_hand_refused";
/// Restore: an earlier restore stopped in the middle, or the state after
/// the re-install is not the record's previous one.
pub const DIFF_RESTORE_INCOMPLETE: &str = "diff_restore_incomplete";
/// Restore: dpkg ended with a failure.
pub const DPKG_FAILED: &str = "dpkg_failed";
/// Restore: dpkg did not end within its time limit and was killed.
pub const TIMEOUT: &str = "timeout";
/// Restore, a word only: conffiles left as they are because they were
/// changed after the copy (neither the copied nor the shipped bytes).
pub const CONFFILE_EDITED_AFTER_SAVE: &str = "conffile_edited_after_save";

/// A plan pezate does not cover with this method: the resolution adds or
/// removes a package.
pub const DIFF_ADDED_REMOVED: &str = "diff_added_removed";
/// A kernel or boot part, now or in the new version (or not measurable).
pub const DIFF_KERNEL_BOOT: &str = "diff_kernel_boot";
/// A package that keeps data whose format may change.
pub const DIFF_DATA_PACKAGE: &str = "diff_data_package";
/// A package the login, the recovery or the re-install itself needs.
pub const DIFF_CORE_PACKAGE: &str = "diff_core_package";
/// No previous `.deb` whose bytes match a signed index.
pub const DIFF_PREVIOUS_DEB_MISSING: &str = "diff_previous_deb_missing";
/// The copy would not fit its limits or the free space.
pub const DIFF_STORE_FULL: &str = "diff_store_full";
/// A conffile that cannot be copied and put back byte for byte.
pub const DIFF_CONFFILE_UNSUPPORTED: &str = "diff_conffile_unsupported";

/// The words of the plans this method does not take, in the order they
/// are reported. Each one that applies is reported, one by one.
pub const NOT_COVERED: &[&str] = &[
    DIFF_ADDED_REMOVED,
    DIFF_KERNEL_BOOT,
    DIFF_DATA_PACKAGE,
    DIFF_CORE_PACKAGE,
    DIFF_PREVIOUS_DEB_MISSING,
    DIFF_STORE_FULL,
    DIFF_CONFFILE_UNSUPPORTED,
];

/// What the executor does with a code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Group {
    /// Done.
    Success,
    /// Refused before anything was copied, for a reason of the host
    /// (busy, a file that cannot be read): the same plan may run again.
    BeforeChange,
    /// The plan is not one this method covers: it goes to the manual path
    /// with the words of [`NOT_COVERED`].
    NotCovered,
    /// Refused: the executor's own checks were passed by, or its input
    /// was changed.
    CheckBypassed,
    /// One of the helper's own places cannot be trusted. A person looks.
    StoreUnhealthy,
    /// Restore only: refused before anything was changed; a person
    /// restores by the manual path.
    Refused,
    /// Restore only: the system may have been changed and is not known
    /// to be at the previous versions. pezate does not roll it back again
    /// by itself.
    MaybeChanged,
}

/// Every code with its exit status and group.
pub const CODES: &[(&str, u8, Group)] = &[
    (SAVED, 0, Group::Success),
    (NOTHING_CHANGED, 0, Group::Success),
    (RESTORED, 0, Group::Success),
    ("not_root", 10, Group::BeforeChange),
    ("clock_invalid", 11, Group::BeforeChange),
    ("accounts_invalid", 12, Group::BeforeChange),
    ("result_dir_invalid", 13, Group::BeforeChange),
    ("busy", 14, Group::BeforeChange),
    ("config_invalid", 15, Group::BeforeChange),
    ("host_id_missing", 16, Group::BeforeChange),
    ("status_unreadable", 17, Group::BeforeChange),
    ("not_implemented", 18, Group::BeforeChange),
    (DIFF_ADDED_REMOVED, 30, Group::NotCovered),
    (DIFF_KERNEL_BOOT, 31, Group::NotCovered),
    (DIFF_DATA_PACKAGE, 32, Group::NotCovered),
    (DIFF_CORE_PACKAGE, 33, Group::NotCovered),
    (DIFF_PREVIOUS_DEB_MISSING, 34, Group::NotCovered),
    (DIFF_STORE_FULL, 35, Group::NotCovered),
    (DIFF_CONFFILE_UNSUPPORTED, 36, Group::NotCovered),
    ("bad_args", 40, Group::CheckBypassed),
    ("input_mismatch", 41, Group::CheckBypassed),
    (DIFF_STATE_MOVED, 50, Group::Refused),
    (DIFF_LEDGER_REJECTED, 51, Group::Refused),
    (DIFF_COPY_MISMATCH, 52, Group::Refused),
    (CONFFILE_PATH_CHANGED, 53, Group::Refused),
    (BY_HAND_REFUSED, 54, Group::Refused),
    ("store_misplaced", 60, Group::StoreUnhealthy),
    ("ledger_invalid", 61, Group::StoreUnhealthy),
    ("store_write_failed", 62, Group::StoreUnhealthy),
    ("result_write_failed", 63, Group::StoreUnhealthy),
    (DIFF_RESTORE_INCOMPLETE, 70, Group::MaybeChanged),
    (DPKG_FAILED, 71, Group::MaybeChanged),
    (TIMEOUT, 72, Group::MaybeChanged),
];

/// The exit status for `code`; 1 for a code not in [`CODES`].
pub fn exit_code(code: &str) -> u8 {
    CODES
        .iter()
        .find(|(c, _, _)| *c == code)
        .map_or(1, |(_, n, _)| *n)
}

/// The group of `code`; [`Group::StoreUnhealthy`] for an unknown code.
pub fn group(code: &str) -> Group {
    CODES
        .iter()
        .find(|(c, _, _)| *c == code)
        .map_or(Group::StoreUnhealthy, |(_, _, g)| *g)
}

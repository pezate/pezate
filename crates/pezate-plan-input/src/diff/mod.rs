// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! What the `diff-backup` restore method's root helper and the executor
//! share: the fixed sentences, the helper's codes and their groups
//! ([`codes`]), the fixed rules of what the method covers ([`classify`]),
//! the result files' shapes ([`result`]) and the two units' names.
//! Nothing here reads or writes a file.

pub mod classify;
pub mod codes;
pub mod result;

/// The sentence shown before approval, wherever the method is named
/// (`show`, the approval screen, `status`, the notifications), and bound
/// by its SHA-256 ([`notice_sha256`]) in the stage-1 approval record and
/// the helper's record: another sentence needs another approval.
pub const NOTICE: &str = "Diff backup (experimental): pezate saves the configuration files and the previous packages that this procedure changes. Other files changed by package scripts, data and other state are not saved, so a rollback may not put the system back completely.";

/// The sentence added after [`NOTICE`] on a host where a snapshot
/// method is available (`/` is btrfs) and the administrator still set
/// the diff backup in the configuration ([`notice_text`]).
pub const SNAPSHOT_AVAILABLE_NOTICE: &str = "A snapshot method is available on this host, but the administrator chose the diff backup in the configuration. The diff backup cannot restore everything, and it does not undo changes made by hand.";

/// The line added after a restore, whatever the landing check says:
/// pezate never claims that a restore put everything back.
pub const ROLLED_BACK: &str =
    "Rolled back to the previous versions: the updates still need to be applied again.";

/// The fixed word a notification about a plan with a diff backup
/// carries among its codes: what is sent about it adds the fixed
/// sentences ([`NOTICE`], [`ROLLED_BACK`]) as they are.
pub const DIFF_BACKUP_PARTIAL: &str = "diff_backup_partial";

/// The fixed word of a plan pezate will not roll back by itself, which a
/// person restores by hand ([`by_hand_command`]). A notification about
/// such a plan carries it among its codes.
pub const MANUAL_RESTORE_NEEDED: &str = "diff_manual_restore_needed";

/// The line before the command of [`by_hand_command`].
pub const MANUAL_RESTORE_LINE: &str = "Restore: diff_manual_restore_needed. pezate will not roll back this plan by itself. To restore from the diff backup by hand, run as root on a terminal:";

/// The line shown when a restore stopped while the package manager was
/// at work.
pub const DPKG_STOPPED_LINE: &str = "Restore: the package manager was stopped in the middle; \"dpkg --audit\" lists the packages. Read the Recovery section of the README before running apt.";

/// How long a copy may be restored after it was saved: baked into the
/// helper (by root's clock) and used by `status` for the day it is kept
/// until; never read from the configuration (`[snapshot] retain_days`
/// is the snapshot method's).
pub const RETAIN_SECS: u64 = 7 * 86_400;

/// The helper's path.
pub const HELPER: &str = "/usr/libexec/pezate/pezate-diffbackup";

/// The save unit's name prefix: `pezate-diffbackup-save@<plan_id>.service`.
pub const SAVE_UNIT_PREFIX: &str = "pezate-diffbackup-save@";
/// The restore unit's name prefix.
pub const RESTORE_UNIT_PREFIX: &str = "pezate-diffbackup-restore@";

/// The words of the restore scope a probe gives: everything a snapshot
/// holds (`full`) or only what the diff backup saves (`partial`).
pub const SCOPE_PARTIAL: &str = "partial";

/// The text a person approves: [`NOTICE`], then, when a snapshot method
/// is available on the host, a space and [`SNAPSHOT_AVAILABLE_NOTICE`].
pub fn notice_text(snapshot_available: bool) -> String {
    if snapshot_available {
        format!("{NOTICE} {SNAPSHOT_AVAILABLE_NOTICE}")
    } else {
        NOTICE.to_string()
    }
}

/// The SHA-256 of [`notice_text`], as `sha256:<hex>` (the form of every
/// hash in an approval record).
pub fn notice_sha256_for(snapshot_available: bool) -> String {
    pezate_plan_model::hash_bytes(notice_text(snapshot_available).as_bytes())
}

/// The SHA-256 of [`NOTICE`] alone ([`notice_sha256_for`] where no
/// snapshot method is available).
pub fn notice_sha256() -> String {
    notice_sha256_for(false)
}

/// The command a person runs to restore `plan_id` by hand, alone on its
/// line so that it can be copied as it is. `None` for a value that is
/// not a plan id.
pub fn by_hand_command(plan_id: &str) -> Option<String> {
    if plan_id.contains('\\') || !pezate_plan_model::is_plan_id(plan_id) {
        return None;
    }
    Some(format!("sudo {HELPER} restore --by-hand {plan_id}"))
}

/// The unit of `prefix` for `plan_id`, `None` for a value that is not a
/// plan id.
pub fn unit_name(prefix: &str, plan_id: &str) -> Option<String> {
    if plan_id.contains('\\') || !pezate_plan_model::is_plan_id(plan_id) {
        return None;
    }
    Some(format!("{prefix}{plan_id}.service"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod notice_tests {
    use super::*;

    /// The approved text, and so its digest, changes with the sentence.
    #[test]
    fn the_digest_changes_with_the_snapshot_sentence() {
        assert_eq!(notice_text(false), NOTICE);
        let with = notice_text(true);
        assert!(with.starts_with(NOTICE) && with.ends_with(SNAPSHOT_AVAILABLE_NOTICE));
        assert_ne!(notice_sha256_for(true), notice_sha256_for(false));
        assert_eq!(notice_sha256(), notice_sha256_for(false));
        assert!(SNAPSHOT_AVAILABLE_NOTICE.is_ascii());
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The rollback result file the root helper writes and the executor reads,
//! without I/O: its format and the strict parse.

use serde::{Deserialize, Serialize};

use crate::codes::HELPER_CODES;
use crate::subvol::{FIRST_SUBVOL_ID, LAST_SUBVOL_ID};

/// Format version of the result record, the one the helper writes.
///
/// - 1: the first format.
/// - 2: [`ResultRecord::left_behind`] and
///   [`ResultRecord::left_behind_unread`]. Readers take 1 and 2
///   ([`OLDEST_RESULT_VERSION`]), so a result written before an update
///   still allows (or still stops) the next run as before. A reader of
///   version 1 only refuses a file of version 2 on its version number.
pub const RESULT_VERSION: u32 = 2;
/// The oldest format version read.
pub const OLDEST_RESULT_VERSION: u32 = 1;
/// Mode of the result directory.
pub const DIR_MODE: u32 = 0o750;
/// Mode of a result file.
pub const FILE_MODE: u32 = 0o640;
/// Largest result file read.
pub const MAX_RESULT: usize = 4096;
/// The result directory in production.
pub const RESULT_DIR: &str = "/var/lib/pezate-exec/rollback";

/// Written by the helper just before `snapper rollback` runs.
pub const STARTED: &str = "rollback_started";

/// The key, in the result file, the journal line and the audit event,
/// that says the helper could not leave the tombstone
/// `/var/lib/pezate-runner/rolled_back/<plan_id>` before the switch. The
/// rollback goes on all the same; its value is one of
/// [`TOMBSTONE_REASONS`].
pub const TOMBSTONE_UNWRITTEN: &str = "tombstone_unwritten";

/// Why the tombstone was not written, a closed list:
/// - `bad_plan_id`: the plan id does not pass `is_plan_id` (never, as the
///   helper checks it first);
/// - `dir_missing`: `/var/lib/pezate-runner` or its `rolled_back` is not
///   there (the helper never makes them);
/// - `dir_link`: one of them is a symbolic link;
/// - `dir_not_directory`: one of them is something else than a directory;
/// - `dir_wrong_owner`: one of them is not owned by root;
/// - `dir_too_open`: one of them is writable by group or others;
/// - `dir_unreadable`: one of them could not be opened or examined;
/// - `mountinfo_unreadable`: the mount table could not be read or parsed;
/// - `root_unreadable`: `/` could not be examined;
/// - `not_separately_mounted`: the directory is under no mount point but
///   `/`, so it would be rolled back with `/`;
/// - `same_subvolume`: it is on a mount of the subvolume of `/`;
/// - `mount_covered`: another mount hides the one that holds it;
/// - `not_persistent_fs`: the mount that holds it is not btrfs, ext4 or
///   XFS on a block device (a tmpfs, an overlay, a network file system),
///   so the tombstone would not survive a reboot;
/// - `write_failed`: creating, writing or syncing the file failed.
pub const TOMBSTONE_REASONS: &[&str] = &[
    "bad_plan_id",
    "dir_missing",
    "dir_link",
    "dir_not_directory",
    "dir_wrong_owner",
    "dir_too_open",
    "dir_unreadable",
    "mountinfo_unreadable",
    "root_unreadable",
    "not_separately_mounted",
    "same_subvolume",
    "mount_covered",
    "not_persistent_fs",
    "write_failed",
];

/// Whether a result file of format version `v` is read: 1 to
/// [`RESULT_VERSION`].
pub fn version_read(v: u32) -> bool {
    (OLDEST_RESULT_VERSION..=RESULT_VERSION).contains(&v)
}

/// The key of [`ResultRecord::left_behind`], in the result file, the audit
/// event and `status`.
pub const LEFT_BEHIND: &str = "left_behind";
/// The key of [`ResultRecord::left_behind_unread`].
pub const LEFT_BEHIND_UNREAD: &str = "left_behind_unread";
/// Most snapshot numbers kept in [`ResultRecord::left_behind`].
pub const MAX_LEFT_BEHIND: usize = 8;
/// Highest snapper snapshot number taken (snapper counts up from 1; 0 is
/// the running system).
pub const MAX_SNAPSHOT_NUMBER: u32 = 2_147_483_647;
/// [`LEFT_BEHIND_UNREAD`]: the second snapshot list failed.
pub const LIST_FAILED: &str = "list_failed";
/// [`LEFT_BEHIND_UNREAD`]: the second snapshot list got no answer in time.
pub const LIST_TIMEOUT: &str = "timeout";
/// [`LEFT_BEHIND_UNREAD`]: more than [`MAX_LEFT_BEHIND`] newer snapshots;
/// [`ResultRecord::left_behind`] holds the lowest ones.
pub const TOO_MANY: &str = "too_many";
/// Every value of [`ResultRecord::left_behind_unread`], a closed list.
pub const LEFT_BEHIND_REASONS: &[&str] = &[LIST_FAILED, LIST_TIMEOUT, TOO_MANY];
/// The codes after which the helper lists the snapshots again: `snapper
/// rollback` ran and the switch was not verified, so snapper may have
/// left a read-write copy or a read-only backup.
pub const LEFT_BEHIND_AFTER: &[&str] = &["snapper_failed", "switch_unverified"];

/// Check [`ResultRecord::left_behind`] and
/// [`ResultRecord::left_behind_unread`] of a record with `code` and
/// `snapshot`: both absent; or, only with a code of [`LEFT_BEHIND_AFTER`]
/// and a snapshot, the numbers (at most [`MAX_LEFT_BEHIND`], strictly
/// ascending, each above `snapshot` and at most [`MAX_SNAPSHOT_NUMBER`])
/// with no reason or with [`TOO_MANY`] (then exactly
/// [`MAX_LEFT_BEHIND`] of them), or no numbers with [`LIST_FAILED`] or
/// [`LIST_TIMEOUT`]. Else `bad_left_behind`.
pub fn check_left_behind(
    code: &str,
    snapshot: Option<u32>,
    numbers: Option<&[u32]>,
    unread: Option<&str>,
) -> Result<(), &'static str> {
    let bad = Err("bad_left_behind");
    if numbers.is_none() && unread.is_none() {
        return Ok(());
    }
    let Some(target) = snapshot else {
        return bad;
    };
    if !LEFT_BEHIND_AFTER.contains(&code) {
        return bad;
    }
    if let Some(ns) = numbers {
        if ns.len() > MAX_LEFT_BEHIND {
            return bad;
        }
        let mut last = target;
        for &n in ns {
            if n <= last || n > MAX_SNAPSHOT_NUMBER {
                return bad;
            }
            last = n;
        }
    }
    match (numbers, unread) {
        (Some(_), None) => Ok(()),
        (Some(ns), Some(TOO_MANY)) if ns.len() == MAX_LEFT_BEHIND => Ok(()),
        (None, Some(LIST_FAILED | LIST_TIMEOUT)) => Ok(()),
        _ => bad,
    }
}

/// The shape of a pair kept from a result after a failed switch (in the
/// executor's state and `status`), where the code and the target are no
/// longer beside it: what [`check_left_behind`] accepts after
/// `snapper_failed` for a target below every snapshot.
pub fn left_behind_shape(numbers: Option<&[u32]>, unread: Option<&str>) -> bool {
    check_left_behind(LEFT_BEHIND_AFTER[0], Some(0), numbers, unread).is_ok()
}

/// Codes after which the switch may have happened: never switch again.
/// `switch_unverified`: `snapper rollback` exited 0 but the default the
/// helper read back is not a new snapshot with a new subvolume ID.
pub const AFTER_SWITCH_BEGAN: &[&str] = &[STARTED, "snapper_failed", "switch_unverified"];

/// The result of one helper run for one plan, as the helper writes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResultRecord {
    /// The format version: [`RESULT_VERSION`] when written, 1 or 2 when
    /// read ([`version_read`]).
    pub v: u32,
    /// The plan.
    pub plan_id: String,
    /// The code ([`HELPER_CODES`] or [`STARTED`]).
    pub code: String,
    /// The snapshot switched to (or checked), once known.
    pub snapshot: Option<u32>,
    /// When, `YYYY-MM-DDTHH:MM:SSZ`.
    pub at: String,
    /// `snapper`'s exit status, once it ran; `None` if killed by a signal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_status: Option<i32>,
    /// Hash of `snapper`'s output (stdout, a NUL byte, stderr); the output
    /// itself is never kept or passed on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_hash: Option<String>,
    /// After a successful switch: the snapshot snapper made the default
    /// subvolume, read by the helper with `GetDefaultSnapshot` right after
    /// `snapper rollback` exited 0. In the classic ambit this is the new
    /// read-write copy of [`ResultRecord::snapshot`], not that snapshot
    /// itself. Absent when it could not be read, or did not change, and
    /// in files written before it existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_default: Option<u32>,
    /// With [`ResultRecord::new_default`]: that snapshot's btrfs subvolume
    /// ID, as the helper read it with `btrfs subvolume get-default` right
    /// after the switch. After the reboot the executor compares it with the
    /// `subvolid=` of `/` in its own mountinfo (a subvolume ID is never
    /// used again on the same filesystem). Absent when `new_default` is,
    /// and in files written before it existed. With `new_default` absent,
    /// or outside 256..=2^64-256 (the top level and the reserved IDs), the
    /// file is refused as malformed ([`parse_result`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_default_id: Option<u64>,
    /// Gate 3: the summary (`sha256:<hex>`) of the snapshot's `/boot`,
    /// written with [`ResultRecord::boot_now`] once both trees were read,
    /// whether they matched or not. Absent when gate 3 did not finish,
    /// and in files written before it existed. Never a file name or
    /// content.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_before: Option<String>,
    /// Gate 3: the summary of the `/boot` in use (the top level's).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_now: Option<String>,
    /// Gate 3: what changed, a subset of
    /// [`crate::boot::BOOT_CHANGE_KINDS`] in that order; only with
    /// [`crate::boot::BOOT_CHANGED_SINCE_SNAPSHOT`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub boot_changed: Vec<String>,
    /// Gate 3: the number of entries of each tree, `[snapshot, now]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_entries: Option<[u32; 2]>,
    /// Gate 3's detail: with `boot_changed_since_snapshot` the first of
    /// [`ResultRecord::boot_changed`], with `boot_compare_failed` one of
    /// [`crate::boot::BOOT_COMPARE_DETAILS`]; absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_detail: Option<String>,
    /// Set when the tombstone could not be written before the switch: one
    /// of [`TOMBSTONE_REASONS`] ([`TOMBSTONE_UNWRITTEN`]). Absent when it
    /// was written (or was already there), before the helper tried, and
    /// in files written before it existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tombstone_unwritten: Option<String>,
    /// After `snapper_failed` or `switch_unverified` ([`LEFT_BEHIND_AFTER`],
    /// format version 2): the numbers of the snapshots of the config
    /// that are newer than every snapshot the helper listed before the
    /// switch, read with one more list after the outcome was written.
    /// `snapper rollback` may have left a read-only backup or a read-write
    /// copy there, which nothing else reports and the helper never
    /// deletes. Numbers only, ascending, at most [`MAX_LEFT_BEHIND`] (the
    /// lowest ones). A snapshot made by anyone else in that window (a
    /// person, a timer) is in the list too. Absent when the list was not
    /// read ([`ResultRecord::left_behind_unread`] says why), for every
    /// other code, and in files of version 1; present and empty when it
    /// was read and there was none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub left_behind: Option<Vec<u32>>,
    /// Why [`ResultRecord::left_behind`] is absent or not complete, one of
    /// [`LEFT_BEHIND_REASONS`]. Absent when it is complete.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub left_behind_unread: Option<String>,
}

/// The file name of `plan_id`'s result.
pub fn file_name(plan_id: &str) -> String {
    format!("{plan_id}.result")
}

/// The helper's code as a static string, if it is one it may write.
pub fn helper_code(code: &str) -> Option<&'static str> {
    if code == STARTED {
        return Some(STARTED);
    }
    HELPER_CODES.iter().map(|(c, _)| *c).find(|c| *c == code)
}

/// Parse a result file's bytes strictly, for `plan_id`.
pub fn parse_result(bytes: &[u8], plan_id: &str) -> Result<ResultRecord, &'static str> {
    let rec: ResultRecord = serde_json::from_slice(bytes).map_err(|_| "json")?;
    if !version_read(rec.v) {
        return Err("version");
    }
    if rec.plan_id != plan_id {
        return Err("plan_mismatch");
    }
    if helper_code(&rec.code).is_none() {
        return Err("unknown_code");
    }
    if !pezate_plan_model::time::is_timestamp(&rec.at) {
        return Err("bad_time");
    }
    if let Some(h) = &rec.output_hash {
        if !pezate_plan_model::is_sha256(h) {
            return Err("bad_output_hash");
        }
    }
    if let Some(id) = rec.new_default_id {
        // Only with the snapshot it is the ID of, and only a created
        // subvolume's (never the top level, 5, nor a reserved one).
        if rec.new_default.is_none() || !(FIRST_SUBVOL_ID..=LAST_SUBVOL_ID).contains(&id) {
            return Err("bad_new_default_id");
        }
    }
    check_boot_fields(&rec)?;
    if let Some(r) = &rec.tombstone_unwritten {
        if known(TOMBSTONE_REASONS, r).is_none() {
            return Err("bad_tombstone_reason");
        }
    }
    let unread = rec.left_behind_unread.as_deref();
    if rec.v < 2 && (rec.left_behind.is_some() || unread.is_some()) {
        return Err("bad_left_behind");
    }
    check_left_behind(&rec.code, rec.snapshot, rec.left_behind.as_deref(), unread)?;
    Ok(rec)
}

/// Gate 3's fields of a result: the two summaries together, as hashes,
/// with the entry counts only beside them; `boot_changed` (known kinds,
/// in their order, once each) and a detail exactly with the gate's two
/// codes; no summary with `boot_compare_failed`.
fn check_boot_fields(rec: &ResultRecord) -> Result<(), &'static str> {
    use crate::boot::{
        BOOT_CHANGED_SINCE_SNAPSHOT, BOOT_CHANGE_KINDS, BOOT_COMPARE_DETAILS, BOOT_COMPARE_FAILED,
    };
    let bad = Err("bad_boot");
    let hashes = match (&rec.boot_before, &rec.boot_now) {
        (None, None) => false,
        (Some(a), Some(b))
            if pezate_plan_model::is_sha256(a) && pezate_plan_model::is_sha256(b) =>
        {
            true
        }
        _ => return bad,
    };
    if rec.boot_entries.is_some() && !hashes {
        return bad;
    }
    let mut last = None;
    for k in &rec.boot_changed {
        let Some(i) = BOOT_CHANGE_KINDS.iter().position(|c| c == k) else {
            return bad;
        };
        if last.is_some_and(|l| i <= l) {
            return bad;
        }
        last = Some(i);
    }
    let detail = rec.boot_detail.as_deref();
    match rec.code.as_str() {
        BOOT_CHANGED_SINCE_SNAPSHOT => {
            let first = rec.boot_changed.first().map(String::as_str);
            if !hashes || rec.boot_before == rec.boot_now || first.is_none() || detail != first {
                return bad;
            }
        }
        BOOT_COMPARE_FAILED => {
            if hashes
                || !rec.boot_changed.is_empty()
                || !detail.is_some_and(|d| BOOT_COMPARE_DETAILS.contains(&d))
            {
                return bad;
            }
        }
        _ => {
            if !rec.boot_changed.is_empty() || detail.is_some() {
                return bad;
            }
        }
    }
    Ok(())
}

/// `s` as the entry of the closed list `list`, if it is one.
pub fn known(list: &[&'static str], s: &str) -> Option<&'static str> {
    list.iter().copied().find(|c| *c == s)
}

#[cfg(test)]
#[path = "result_tests.rs"]
mod tests;

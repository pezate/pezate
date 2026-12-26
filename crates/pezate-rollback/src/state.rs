// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Reading the executor's state file, read-only.
//!
//! The file is `state.json` in the executor's state directory, written by
//! `pezated-exec` (`pezate_rollback_core::state::Saved`, whose `exec` field
//! holds the executor's own state as a JSON string). The outer format is
//! read with that type, the one the daemon writes. The executor's inner
//! state type is private to `pezate-exec`, so this module has a small
//! parser of its own
//! that reads only what a rollback needs: for each procedure its plan id,
//! `created_at`, `approved_at`, state, recorded snapshot and recorded
//! default subvolume (`default_subvol_id`, `default_subvol_path`). Every
//! other field (the steps,
//! the explanation, the signatures) is skipped unread.
//!
//! The directory and the file are opened without following links and must
//! be owned by the executor's uid and not writable by group or others.

use std::io::Read;
use std::os::fd::OwnedFd;
use std::path::Path;

use pezate_rollback_core::state::State;
use pezate_rollback_host::snapper::SnapshotNumber;
use rustix::fs::{self as rfs, FileType, Mode, OFlags};
use rustix::io::Errno;
use serde::Deserialize;

use crate::Fail;

/// The state file's name in the state directory.
pub const STATE_NAME: &str = pezate_rollback_core::state::STATE_NAME;
/// Largest state file read.
pub const MAX_STATE: u64 = pezate_rollback_core::state::MAX_STATE;
/// The newest outer format version this helper reads: the daemon's own
/// ([`pezate_rollback_core::state::SAVED_VERSION`]), so the two cannot drift. The
/// daemon accepts 1 to this, and so does this helper.
const SAVED_VERSION: u32 = pezate_rollback_core::state::SAVED_VERSION;
/// The executor's newest inner state version, which `pezate-exec` writes:
/// its own constant, so the two cannot drift. The outer version covers
/// it: a change to the inner state raises the outer version too.
const EXEC_VERSION: u32 = pezate_rollback_core::state::EXEC_STATE_VERSION;
/// The oldest inner version read. Versions 2 and 3 only changed the list
/// of hand-offs (added it, then a reason and a field in it), which are
/// never rolled back, and version 4 added the procedure state
/// `superseded` and fields this helper does not read: a state of version
/// 1, 2 or 3 (written before the daemon's first start after an update)
/// has the same procedures and is read the same way, so a rollback is
/// not stopped by the update.
const EXEC_OLDEST: u32 = 1;

#[derive(Deserialize)]
struct ExecState {
    v: u32,
    plans: Vec<PlanRec>,
}

#[derive(Deserialize)]
struct PlanRec {
    proc: ProcRec,
    state: State,
    #[serde(default)]
    snapshot: Option<String>,
    /// Written by the executor once, from its own clock, when the plan
    /// becomes approved (null before); preferred over the procedure's
    /// `created_at`, which a state saved before this field existed falls
    /// back to. It is still the executor's file, so this bound is not a
    /// substitute for the newest-snapshot and maximum-age checks, which
    /// rest on snapper's own records.
    #[serde(default)]
    approved_at: Option<String>,
    /// The btrfs subvolume ID of the default subvolume when the snapshot
    /// was taken (step 0), as a JSON number; absent or null in a state
    /// written before the executor recorded it. Checked against the
    /// default read just before the switch.
    #[serde(default)]
    default_subvol_id: Option<u64>,
    /// The same subvolume's path, the `subvol=` option of `/` in
    /// `/proc/self/mountinfo` with its octal escapes decoded (`/@` on a
    /// stock Ubuntu, `/` for the top level). Recorded together with
    /// `default_subvol_id`: both or neither.
    #[serde(default)]
    default_subvol_path: Option<String>,
    /// The approved stage-1 record and its signature, as the executor
    /// stores them (`[record, signature]`). Read loosely, only for the
    /// approval id written into the tombstone ([`approval_id`]): whatever
    /// its shape, it never stops the rollback.
    #[serde(default)]
    stage1: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct ProcRec {
    plan_id: String,
    created_at: String,
}

/// The default subvolume the executor recorded at step 0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recorded {
    /// Its btrfs ID.
    pub id: u64,
    /// Its path from the top level, without the leading `/` (empty for
    /// the top level itself), as `btrfs subvolume get-default` prints it.
    pub path: String,
}

/// Most bytes of a recorded subvolume path (`PATH_MAX`).
const MAX_SUBVOL_PATH: usize = 4096;

/// What the state says about one plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    /// Applied (or stopped after changing something) with this snapshot
    /// taken before; not rolled back. `not_before` is the earliest time,
    /// in seconds since the epoch, the snapshot may have been taken.
    Ready {
        /// The pre-apply snapshot.
        snapshot: SnapshotNumber,
        /// Lower bound on the snapshot's date.
        not_before: i64,
        /// The default subvolume recorded at step 0, if the executor
        /// recorded it.
        default_subvol: Option<Recorded>,
        /// The id of the approval of this plan, when the state holds one
        /// that looks right ([`approval_id`]). Only written into the
        /// tombstone; never used to decide anything.
        approval_id: Option<String>,
    },
    /// Already rolled back, or waiting for the reboot after one.
    AlreadyRolledBack,
}

/// Check what `fstat` says about the state file: a regular file owned by
/// `owner`, not writable by group or others.
pub fn check_file(st: &rfs::Stat, owner: u32) -> Result<(), Fail> {
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(Fail::new("state_unreadable"));
    }
    if st.st_uid != owner {
        return Err(Fail::new("state_wrong_owner"));
    }
    if st.st_mode & 0o022 != 0 {
        return Err(Fail::new("state_too_open"));
    }
    if u64::try_from(st.st_size).map_or(true, |n| n > MAX_STATE) {
        return Err(Fail::new("state_unreadable"));
    }
    Ok(())
}

fn open_dir(dir: &Path, owner: u32) -> Result<OwnedFd, Fail> {
    let fd = rfs::open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| Fail::new("state_dir_invalid"))?;
    let st = rfs::fstat(&fd).map_err(|_| Fail::new("state_dir_invalid"))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory
        || st.st_uid != owner
        || st.st_mode & 0o022 != 0
    {
        return Err(Fail::new("state_dir_invalid"));
    }
    Ok(fd)
}

/// Read the state file in `dir`, owned by `owner` (the executor's uid).
pub fn read(dir: &Path, owner: u32) -> Result<Vec<u8>, Fail> {
    let d = open_dir(dir, owner)?;
    let fd = rfs::openat(
        &d,
        STATE_NAME,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| match e {
        Errno::NOENT => Fail::new("state_missing"),
        Errno::LOOP => Fail::new("state_link"),
        _ => Fail::new("state_unreadable"),
    })?;
    let st = rfs::fstat(&fd).map_err(|_| Fail::new("state_unreadable"))?;
    check_file(&st, owner)?;
    let mut buf = Vec::new();
    std::fs::File::from(fd)
        .take(MAX_STATE + 1)
        .read_to_end(&mut buf)
        .map_err(|_| Fail::new("state_unreadable"))?;
    if buf.len() as u64 > MAX_STATE {
        return Err(Fail::new("state_unreadable"));
    }
    Ok(buf)
}

/// Find what the state file `bytes` records for `plan_id`.
///
/// The versions accepted are the daemon's: the outer file 1 to
/// [`pezate_rollback_core::state::SAVED_VERSION`], the inner state
/// [`EXEC_OLDEST`] to [`EXEC_VERSION`]. A state written by a newer executor is
/// `state_newer_version` (detail `saved` or `exec`), checked as the daemon
/// does with [`pezate_rollback_core::state::newer_version`] before the strict
/// parse, which would refuse the newer fields as unknown.
pub fn find(bytes: &[u8], plan_id: &str) -> Result<Found, Fail> {
    let invalid = |d| Fail::with("state_invalid", d);
    if pezate_rollback_core::state::newer_version(bytes).is_some() {
        return Err(Fail::with("state_newer_version", "saved"));
    }
    let saved: pezate_rollback_core::state::Saved =
        serde_json::from_slice(bytes).map_err(|_| invalid("bad_json"))?;
    if !(1..=SAVED_VERSION).contains(&saved.v) {
        return Err(invalid("bad_version"));
    }
    let Some(exec) = saved.exec else {
        return Err(Fail::new("no_rollback_record"));
    };
    let exec: ExecState = serde_json::from_str(&exec).map_err(|_| invalid("bad_exec_json"))?;
    if exec.v > EXEC_VERSION {
        return Err(Fail::with("state_newer_version", "exec"));
    }
    if !(EXEC_OLDEST..=EXEC_VERSION).contains(&exec.v) {
        return Err(invalid("bad_exec_version"));
    }
    let mut found = exec.plans.iter().filter(|p| p.proc.plan_id == plan_id);
    let Some(p) = found.next() else {
        return Err(Fail::new("no_rollback_record"));
    };
    if found.next().is_some() {
        return Err(invalid("duplicate_plan"));
    }
    match p.state {
        State::RolledBack | State::AwaitingReboot => return Ok(Found::AlreadyRolledBack),
        State::Running => return Err(Fail::new("plan_running")),
        // Applied; stopped after a failed step and a failed rollback; or
        // rolling back now (the executor started this unit).
        State::Done | State::NeedsAttention | State::RollingBack => {}
        // Nothing to roll back: not applied yet, never applied, or still
        // being checked. Every state is named, with no catch-all arm, so
        // that a state added later does not compile until someone decides
        // here what the helper does with it. A superseded procedure was
        // replaced while it waited for approval: nothing of it ran, and it
        // is never read as rolled back or as ready to roll back.
        State::Pending
        | State::AwaitingSecond
        | State::Approved
        | State::Verifying
        | State::Rejected
        | State::Expired
        | State::Invalid
        | State::Superseded => return Err(Fail::new("no_rollback_record")),
    }
    let Some(snap) = p.snapshot.as_deref() else {
        return Err(Fail::new("no_rollback_record"));
    };
    let snapshot = SnapshotNumber::parse(snap).map_err(|_| invalid("bad_snapshot_number"))?;
    let bound = p.approved_at.as_deref().unwrap_or(&p.proc.created_at);
    let not_before = parse_utc(bound).ok_or(invalid("bad_time"))?;
    let default_subvol = match (p.default_subvol_id, p.default_subvol_path.as_deref()) {
        (None, None) => None,
        (Some(id), Some(path)) => {
            if !crate::is_subvol_id(id) {
                return Err(invalid("bad_default_subvol_id"));
            }
            let rel = path
                .strip_prefix('/')
                .filter(|r| path.len() <= MAX_SUBVOL_PATH && !r.contains('\0'))
                .ok_or(invalid("bad_default_subvol_path"))?;
            // The top level is ID 5 with the path `/`, and only it.
            if (id == crate::FS_TREE_ID) != rel.is_empty() {
                return Err(invalid("bad_default_subvol_path"));
            }
            Some(Recorded {
                id,
                path: rel.to_string(),
            })
        }
        _ => return Err(invalid("partial_default_subvol")),
    };
    Ok(Found::Ready {
        snapshot,
        not_before,
        default_subvol,
        approval_id: p.stage1.as_ref().and_then(|v| approval_id(v, plan_id)),
    })
}

/// The approval id of a stored stage-1 approval (`[record, signature]`)
/// whose record names `plan_id`: 32 lowercase hexadecimal digits, as the
/// executor makes them. `None` for anything else.
pub fn approval_id(stage1: &serde_json::Value, plan_id: &str) -> Option<String> {
    let rec = stage1.get(0)?;
    if rec.get("plan_id")?.as_str()? != plan_id {
        return None;
    }
    let id = rec.get("approval_id")?.as_str()?;
    crate::tombstone::is_approval_id(id).then(|| id.to_string())
}

fn digits(s: &str) -> Option<i64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// Days from 1970-01-01 to the given civil date (proleptic Gregorian).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        2 if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Parse `YYYY-MM-DDTHH:MM:SSZ` into seconds since the epoch.
pub fn parse_utc(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return None;
    }
    let y = digits(s.get(0..4)?)?;
    let mo = digits(s.get(5..7)?)?;
    let d = digits(s.get(8..10)?)?;
    let h = digits(s.get(11..13)?)?;
    let mi = digits(s.get(14..16)?)?;
    let se = digits(s.get(17..19)?)?;
    if !(1..=12).contains(&mo) || d < 1 || d > days_in_month(y, mo) || h > 23 || mi > 59 || se > 59
    {
        return None;
    }
    Some(days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + se)
}

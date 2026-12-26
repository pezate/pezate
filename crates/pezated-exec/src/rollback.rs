// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The executor's side of a rollback: start the root helper
//! `pezate-rollback@<plan_id>.service`, wait for its job, read the result
//! file it wrote and turn it into a state and a code.
//!
//! The result file's format ([`ResultRecord`]) and the helper's codes
//! ([`HELPER_CODES`]) are defined in the `pezate-rollback-core` crate and
//! re-exported here, so the writer (the `pezate-rollback` helper) and the
//! reader share one definition.
//!
//! # Starting
//!
//! Only the unit built by
//! [`pezate_exec_host::systemd_actions::RollbackUnit::for_plan`] is started,
//! with `StartUnit` mode `replace`, and its job is awaited through
//! `JobRemoved` for at most
//! [`pezate_exec_host::systemd_actions::ROLLBACK_DEADLINE`] (16 minutes,
//! longer than the unit's `TimeoutStartSec=15min`). A start that timed out
//! is never sent again: the helper may be running.
//!
//! # Reading the result
//!
//! The file is `<result_dir>/<plan_id>.result`, opened without following
//! links (the directory too); the directory must be owned by root with
//! the executor's group and not writable by group or others; the file must
//! be a regular file owned by root, group the executor's gid, mode exactly
//! 0640, at most [`MAX_RESULT`] bytes, and parse strictly as a
//! [`ResultRecord`] for this plan, of format version 1 or 2
//! ([`RESULT_VERSION`]; an executor from before version 2 refuses a file
//! of version 2 as `rollback_result_invalid`, which a person checks).
//!
//! After a failed switch the record may say which snapshots the helper
//! listed as newer than before its switch (`left_behind`) or why it could
//! not (`left_behind_unread`). They are checked again, kept in the
//! report, the audit event and the procedure, and change nothing else.
//!
//! # From the result to the state
//!
//! - `rolled_back` (or `already_rolled_back`), with the job `done` and the
//!   snapshot the executor recorded: the switch is made and takes effect
//!   at the next boot, so the procedure is `awaiting_reboot`.
//! - A failure before the switch ([`RETRYABLE`]), written by this run: the
//!   procedure is `needs_attention` with the helper's code. Nothing was
//!   switched; a later start may try again (never automatically).
//! - Everything else is `needs_attention` with one of [`CHECK_BY_PERSON`]:
//!   the switch may or may not have happened, or the result cannot be
//!   trusted, so a person must look; it is never retried automatically.

use std::io::Read;
use std::path::{Path, PathBuf};

use pezate_exec::{HostError, Rollback};
use pezate_exec_host::systemd::SystemdError;
use pezate_exec_host::systemd_actions::{JobResult, RollbackUnit};
use rustix::fs::{self as rfs, FileType, Mode, OFlags};
use rustix::io::Errno;
use serde_json::{json, Map, Value};

pub use pezate_rollback_core::codes::{HELPER_CODES, RETRYABLE};
use pezate_rollback_core::result::{
    check_left_behind, helper_code, known, LEFT_BEHIND, LEFT_BEHIND_REASONS, LEFT_BEHIND_UNREAD,
};
pub use pezate_rollback_core::result::{
    file_name, parse_result, ResultRecord, AFTER_SWITCH_BEGAN, DIR_MODE, FILE_MODE, MAX_RESULT,
    RESULT_DIR, RESULT_VERSION, STARTED, TOMBSTONE_REASONS, TOMBSTONE_UNWRITTEN,
};

/// The switch may have begun (`rollback_started`, `snapper_failed`,
/// `switch_unverified`, `outcome_unknown`): a person checks the default
/// subvolume before rebooting ([`pezate_exec::ROLLBACK_OUTCOME_UNKNOWN_ACTION`],
/// in `status` as the warning `rollback_outcome_unknown` and in the
/// notification's journal line).
pub const OUTCOME_UNKNOWN: &str = pezate_exec::ROLLBACK_OUTCOME_UNKNOWN;
/// No `JobRemoved` within the deadline, or systemd's job timed out.
pub const TIMEOUT: &str = "rollback_timeout";
/// The start failed or the wait broke off (D-Bus, polkit, the unit).
pub const START_FAILED: &str = "rollback_start_failed";
/// The job ended `canceled`, `dependency` or `skipped`.
pub const JOB_INCOMPLETE: &str = "rollback_job_incomplete";
/// The job ended but there is no result file. Also when the result
/// directory is missing: the helper never makes it (systemd-tmpfiles
/// does) and refuses with `result_dir_invalid` before any change.
pub const RESULT_MISSING: &str = "rollback_result_missing";
/// The result file failed a check (link, owner, mode, size, content).
pub const RESULT_INVALID: &str = "rollback_result_invalid";
/// The job failed and the file is older than this start: the helper
/// stopped before writing (accounts, its directory, its lock).
pub const RESULT_STALE: &str = "rollback_result_stale";
/// The job result, the record and the recorded snapshot disagree.
pub const RESULT_MISMATCH: &str = "rollback_result_mismatch";
/// The plan id or snapshot recorded by the executor is not usable.
pub const BAD_INPUT: &str = "rollback_bad_input";

/// Found `rolling_back` at start-up: not started again
/// ([`pezate_exec::ROLLBACK_INTERRUPTED`]).
pub const INTERRUPTED: &str = pezate_exec::ROLLBACK_INTERRUPTED;

/// The executor's codes meaning: a person must check; never retried
/// automatically.
pub const CHECK_BY_PERSON: &[&str] = &[
    INTERRUPTED,
    OUTCOME_UNKNOWN,
    TIMEOUT,
    START_FAILED,
    JOB_INCOMPLETE,
    RESULT_MISSING,
    RESULT_INVALID,
    RESULT_STALE,
    RESULT_MISMATCH,
    BAD_INPUT,
];

/// Where the result files are and who must own them.
#[derive(Debug, Clone)]
pub struct ResultPlace {
    /// The result directory ([`RESULT_DIR`]).
    pub dir: PathBuf,
    /// Owner of the directory and the files (root).
    pub owner: u32,
    /// Their group: the executor's gid.
    pub group: u32,
}

fn open_dir(p: &ResultPlace) -> Result<Option<std::os::fd::OwnedFd>, &'static str> {
    let fd = match rfs::open(
        &p.dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(_) => return Err("dir_invalid"),
    };
    let st = rfs::fstat(&fd).map_err(|_| "dir_invalid")?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory
        || st.st_uid != p.owner
        || st.st_gid != p.group
        || st.st_mode & 0o022 != 0
    {
        return Err("dir_invalid");
    }
    Ok(Some(fd))
}

/// What `fstat` said about a result file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Meta {
    /// A regular file.
    pub regular: bool,
    /// Owner.
    pub uid: u32,
    /// Group.
    pub gid: u32,
    /// `st_mode`.
    pub mode: u32,
    /// Size in bytes.
    pub size: u64,
}

/// A regular file owned by `p.owner`, group `p.group`, mode exactly
/// [`FILE_MODE`] (no setuid, setgid or sticky bit), at most [`MAX_RESULT`]
/// bytes.
pub fn check_meta(m: &Meta, p: &ResultPlace) -> Result<(), &'static str> {
    if !m.regular {
        return Err("not_regular");
    }
    if m.uid != p.owner {
        return Err("wrong_owner");
    }
    if m.gid != p.group {
        return Err("wrong_group");
    }
    if m.mode & 0o7777 != FILE_MODE {
        return Err("bad_mode");
    }
    if m.size > MAX_RESULT as u64 {
        return Err("too_large");
    }
    Ok(())
}

/// Read and check `plan_id`'s result. `Ok(None)` when there is none; the
/// error is a detail code for the audit log.
pub fn read_result(p: &ResultPlace, plan_id: &str) -> Result<Option<ResultRecord>, &'static str> {
    if !pezate_plan_model::is_plan_id(plan_id) {
        return Err("bad_plan_id");
    }
    let Some(dir) = open_dir(p)? else {
        return Ok(None);
    };
    let fd = match rfs::openat(
        &dir,
        file_name(plan_id).as_str(),
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(Errno::LOOP) => return Err("link"),
        Err(_) => return Err("open"),
    };
    let st = rfs::fstat(&fd).map_err(|_| "stat")?;
    check_meta(
        &Meta {
            regular: FileType::from_raw_mode(st.st_mode) == FileType::RegularFile,
            uid: st.st_uid,
            gid: st.st_gid,
            mode: st.st_mode,
            size: u64::try_from(st.st_size).unwrap_or(u64::MAX),
        },
        p,
    )?;
    let mut buf = Vec::new();
    std::fs::File::from(fd)
        .take(MAX_RESULT as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|_| "read")?;
    if buf.len() > MAX_RESULT {
        return Err("too_large");
    }
    parse_result(&buf, plan_id).map(Some)
}

/// Starts the helper unit and waits for its job.
pub trait Starter {
    /// `StartUnit(unit, "replace")` and the job's end.
    fn start(&mut self, unit: &RollbackUnit) -> Result<JobResult, SystemdError>;
}

/// What one rollback attempt gave, for the audit event `rollback_result`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// The executor's code: `rolled_back`, a [`RETRYABLE`] helper code, or
    /// one of [`CHECK_BY_PERSON`].
    pub code: &'static str,
    /// The layer below: a systemd code or a result-file check.
    pub detail: Option<&'static str>,
    /// The job's end (`done`, `job_failed`, ...), if it ended.
    pub job: Option<&'static str>,
    /// The code in the result file, if one was read.
    pub helper_code: Option<&'static str>,
    /// The snapshot in the result file.
    pub snapshot: Option<u32>,
    /// Hash of snapper's output, if it ran.
    pub output_hash: Option<String>,
    /// The new default snapshot the helper recorded.
    pub new_default: Option<u32>,
    /// Its btrfs subvolume ID, as the helper recorded it.
    pub new_default_id: Option<u64>,
    /// Gate 3: the summary of the snapshot's `/boot`, as recorded.
    pub boot_before: Option<String>,
    /// Gate 3: the summary of the `/boot` in use, as recorded.
    pub boot_now: Option<String>,
    /// Gate 3: what changed ([`pezate_exec::boot::BOOT_CHANGE_KINDS`]).
    pub boot_changed: Vec<&'static str>,
    /// Gate 3: the entry counts, `[snapshot, now]`.
    pub boot_entries: Option<[u32; 2]>,
    /// Gate 3's detail.
    pub boot_detail: Option<&'static str>,
    /// Why the helper could not write the tombstone
    /// ([`TOMBSTONE_REASONS`]), as recorded.
    pub tombstone_unwritten: Option<&'static str>,
    /// After a failed switch: the snapshot numbers the helper listed as
    /// newer than before it, as recorded and checked again.
    pub left_behind: Option<Vec<u32>>,
    /// Why they are absent or not all there
    /// ([`pezate_rollback_core::result::LEFT_BEHIND_REASONS`]).
    pub left_behind_unread: Option<&'static str>,
}

impl Report {
    fn new(code: &'static str) -> Report {
        Report {
            code,
            detail: None,
            job: None,
            helper_code: None,
            snapshot: None,
            output_hash: None,
            new_default: None,
            new_default_id: None,
            boot_before: None,
            boot_now: None,
            boot_changed: Vec::new(),
            boot_entries: None,
            boot_detail: None,
            tombstone_unwritten: None,
            left_behind: None,
            left_behind_unread: None,
        }
    }

    /// Whether the switch was made.
    pub fn rolled_back(&self) -> bool {
        self.code == "rolled_back"
    }

    /// The event's data (codes, numbers and hashes only).
    pub fn fields(&self) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("code".into(), json!(self.code));
        if let Some(d) = self.detail {
            m.insert("detail".into(), json!(d));
        }
        if let Some(j) = self.job {
            m.insert("job".into(), json!(j));
        }
        if let Some(c) = self.helper_code {
            m.insert("helper_code".into(), json!(c));
        }
        if let Some(n) = self.snapshot {
            m.insert("snapshot".into(), json!(n));
        }
        if let Some(h) = &self.output_hash {
            m.insert("output_hash".into(), json!(h));
        }
        if let Some(n) = self.new_default {
            m.insert("new_default".into(), json!(n));
        }
        if let Some(n) = self.new_default_id {
            m.insert("new_default_id".into(), json!(n));
        }
        if let Some(h) = &self.boot_before {
            m.insert("boot_before".into(), json!(h));
        }
        if let Some(h) = &self.boot_now {
            m.insert("boot_now".into(), json!(h));
        }
        if !self.boot_changed.is_empty() {
            m.insert("boot_changed".into(), json!(self.boot_changed));
        }
        if let Some(n) = self.boot_entries {
            m.insert("boot_entries".into(), json!(n));
        }
        if let Some(d) = self.boot_detail {
            m.insert("boot_detail".into(), json!(d));
        }
        if let Some(r) = self.tombstone_unwritten {
            m.insert(TOMBSTONE_UNWRITTEN.into(), json!(r));
        }
        if let Some(n) = &self.left_behind {
            m.insert(LEFT_BEHIND.into(), json!(n));
        }
        if let Some(r) = self.left_behind_unread {
            m.insert(LEFT_BEHIND_UNREAD.into(), json!(r));
        }
        m
    }

    /// What [`pezate_exec::Host::rollback`] answers.
    pub fn answer(&self) -> Result<Rollback, HostError> {
        if self.rolled_back() {
            Ok(Rollback::NeedsReboot)
        } else {
            Err(HostError { code: self.code })
        }
    }
}

/// Turn the job's end and the result file into a report. `snapshot` is the
/// number the executor recorded; `started_at` is the executor's time just
/// before the start (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn decide(
    job: JobResult,
    read: Result<Option<ResultRecord>, &'static str>,
    snapshot: u32,
    started_at: &str,
) -> Report {
    let mut r = Report::new(RESULT_MISMATCH);
    r.job = Some(job.code());
    let rec = match read {
        Err(d) => {
            r.code = RESULT_INVALID;
            r.detail = Some(d);
            return r;
        }
        Ok(None) => {
            r.code = RESULT_MISSING;
            return r;
        }
        Ok(Some(rec)) => rec,
    };
    let Some(code) = helper_code(&rec.code) else {
        r.code = RESULT_INVALID;
        r.detail = Some("unknown_code");
        return r;
    };
    r.helper_code = Some(code);
    r.snapshot = rec.snapshot;
    r.output_hash = rec.output_hash.clone();
    r.new_default = rec.new_default;
    r.new_default_id = rec.new_default_id;
    r.boot_before = rec.boot_before.clone();
    r.boot_now = rec.boot_now.clone();
    r.boot_changed = rec
        .boot_changed
        .iter()
        .filter_map(|k| known(pezate_exec::boot::BOOT_CHANGE_KINDS, k))
        .collect();
    r.boot_entries = rec.boot_entries;
    r.boot_detail = rec.boot_detail.as_deref().and_then(|d| {
        known(pezate_exec::boot::BOOT_CHANGE_KINDS, d)
            .or_else(|| known(pezate_exec::boot::BOOT_COMPARE_DETAILS, d))
    });
    r.tombstone_unwritten = rec
        .tombstone_unwritten
        .as_deref()
        .and_then(|t| known(TOMBSTONE_REASONS, t));
    // Numbers and a closed word only, checked again as the parse did.
    let unread = rec.left_behind_unread.as_deref();
    if check_left_behind(code, rec.snapshot, rec.left_behind.as_deref(), unread).is_ok() {
        r.left_behind = rec.left_behind.clone();
        r.left_behind_unread = unread.and_then(|u| known(LEFT_BEHIND_REASONS, u));
    }
    let done = job == JobResult::Done;
    r.code = if AFTER_SWITCH_BEGAN.contains(&code) || code == "outcome_unknown" {
        // The switch may have begun; whatever the job says.
        OUTCOME_UNKNOWN
    } else if matches!(code, "rolled_back" | "already_rolled_back") {
        // An earlier record of success is fine (`already_rolled_back`
        // leaves it in place), but only with exit 0 and our snapshot.
        if done && rec.snapshot == Some(snapshot) {
            "rolled_back"
        } else {
            RESULT_MISMATCH
        }
    } else if done {
        // Exit 0 with a failure recorded.
        RESULT_MISMATCH
    } else if rec.at.as_str() < started_at {
        // Not written by this run.
        RESULT_STALE
    } else if let Some(c) = RETRYABLE.iter().copied().find(|c| *c == code) {
        c
    } else {
        // A code the helper never writes to the file.
        r.detail = Some("unexpected_code");
        RESULT_INVALID
    };
    r
}

/// One rollback of `plan_id` to the executor's recorded `snapshot`: build
/// the unit name, start it once, wait, read the result and decide.
pub fn run(
    starter: &mut dyn Starter,
    place: &ResultPlace,
    plan_id: &str,
    snapshot: &str,
    started_at: &str,
) -> Report {
    let bad = |d| Report {
        detail: Some(d),
        ..Report::new(BAD_INPUT)
    };
    // The helper takes the number from the state itself; this one is only
    // compared with the result.
    let Some(number) = parse_snapshot(snapshot) else {
        return bad("bad_snapshot");
    };
    // Checked here and again when the name is built.
    if !pezate_plan_model::is_plan_id(plan_id) {
        return bad("bad_plan_id");
    }
    let unit = match RollbackUnit::for_plan(plan_id) {
        Ok(u) => u,
        Err(e) => return bad(e.code),
    };
    let job = match starter.start(&unit) {
        Ok(j) => j,
        Err(e) => {
            let code = match e.code {
                // The job may still be queued or running: never sent again.
                "deadline_exceeded" | "no_reply" => TIMEOUT,
                _ => START_FAILED,
            };
            return Report {
                detail: Some(e.code),
                ..Report::new(code)
            };
        }
    };
    match job {
        JobResult::Done | JobResult::Failed => {
            decide(job, read_result(place, plan_id), number, started_at)
        }
        JobResult::Timeout => Report {
            job: Some(job.code()),
            ..Report::new(TIMEOUT)
        },
        JobResult::Canceled | JobResult::Dependency | JobResult::Skipped => Report {
            job: Some(job.code()),
            ..Report::new(JOB_INCOMPLETE)
        },
    }
}

/// A snapper snapshot number as the executor records it: decimal, 1 or
/// more (0 is the running system).
fn parse_snapshot(s: &str) -> Option<u32> {
    if s.is_empty() || s.len() > 10 || !s.bytes().all(|b| b.is_ascii_digit()) || s.starts_with('0')
    {
        return None;
    }
    s.parse().ok()
}

/// The real starter: systemd over the system bus.
#[derive(Debug, Default)]
pub struct SystemdStarter {
    conn: Option<pezate_exec_host::systemd::Systemd>,
}

impl Starter for SystemdStarter {
    fn start(&mut self, unit: &RollbackUnit) -> Result<JobResult, SystemdError> {
        if self.conn.is_none() {
            self.conn = Some(pezate_exec_host::systemd::Systemd::connect()?);
        }
        let s = self.conn.as_mut().ok_or(SystemdError {
            code: "bus_unavailable",
        })?;
        s.start_rollback(unit, pezate_exec_host::systemd_actions::ROLLBACK_DEADLINE)
    }
}

/// The result directory below the executor's state directory.
pub fn result_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("rollback")
}

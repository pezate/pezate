// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The executor's side of the diff backup's two root units: the input it
//! hands the helper, the start of
//! `pezate-diffbackup-save@<plan_id>.service` and
//! `pezate-diffbackup-restore@<plan_id>.service`, and the strict read of
//! the result file each writes.
//!
//! # The input
//!
//! `<input_dir>/<plan_id>/` (`/var/lib/pezate-exec/diff-input/`), made by
//! the executor, mode 0700, holding exactly `procedure.json`,
//! `stage1.json`, `stage1.sig` and `resolution.json`, each mode 0600,
//! written through a temporary file, `fsync` and a rename, never
//! following a link. The helper trusts none of them: it checks the
//! signature, the plan hash, the host and the resolution's binding
//! again.
//!
//! # The result
//!
//! `<result_dir>/<plan_id>.save.result` or `.restore.result`
//! (`/var/lib/pezate-exec/diff/`), opened without following links: the
//! directory owned by root with the executor's group and not writable by
//! group or others; the file regular, owned by root, group the
//! executor's gid, mode exactly 0640, at most
//! [`pezate_exec::diff::result::MAX_RESULT`] bytes, parsed strictly for
//! this plan, and written by this run (its time not before the start).
//!
//! A start that timed out is never sent again (the helper may still be
//! running); a job that did not end `done` or `failed`, a missing, bad
//! or stale result are errors with a fixed code, which the executor
//! takes as "not known": a save stops the run, a restore marks it.

use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use pezate_exec::diff::{result, RestoreResult, SaveInput, SaveResult};
use pezate_exec::HostError;
use pezate_exec_host::systemd::SystemdError;
use pezate_exec_host::systemd_actions::{DiffUnit, JobResult};
use rustix::fs::{self as rfs, FileType, Mode, OFlags};
use rustix::io::Errno;

/// The result file's mode.
pub const FILE_MODE: u32 = 0o640;
/// The input files' mode.
pub const INPUT_MODE: u32 = 0o600;
/// The plan's input directory's mode.
pub const INPUT_DIR_MODE: u32 = 0o700;

/// The job did not end in time; never started again.
pub const TIMEOUT: &str = "diff_timeout";
/// The start was refused or failed.
pub const START_FAILED: &str = "diff_start_failed";
/// The job was cancelled, skipped or failed a dependency.
pub const JOB_INCOMPLETE: &str = "diff_job_incomplete";
/// No result file.
pub const RESULT_MISSING: &str = "diff_result_missing";
/// A result file that is not one this executor accepts.
pub const RESULT_INVALID: &str = "diff_result_invalid";
/// A result older than this run.
pub const RESULT_STALE: &str = "diff_result_stale";
/// The input could not be written.
pub const INPUT_FAILED: &str = "diff_input_failed";

fn no(code: &'static str) -> HostError {
    HostError { code }
}

/// Where the input goes and where the results are, and who owns them.
#[derive(Debug, Clone)]
pub struct DiffPlace {
    /// The input directory (`diff-input` in the state directory).
    pub input_dir: PathBuf,
    /// The result directory (`diff` in the state directory).
    pub result_dir: PathBuf,
    /// Owner of the result directory and files (root).
    pub owner: u32,
    /// Their group: the executor's gid.
    pub group: u32,
}

impl DiffPlace {
    /// The places below the executor's state directory.
    pub fn below(state_dir: &Path, group: u32) -> DiffPlace {
        DiffPlace {
            input_dir: state_dir.join("diff-input"),
            result_dir: state_dir.join("diff"),
            owner: 0,
            group,
        }
    }
}

/// Starts a diff unit and waits for its job.
pub trait DiffStarter {
    /// `StartUnit(unit, "replace")` and the job's end.
    fn start(&mut self, unit: &DiffUnit) -> Result<JobResult, SystemdError>;
}

/// The real starter: systemd over the system bus.
#[derive(Debug, Default)]
pub struct SystemdDiffStarter {
    conn: Option<pezate_exec_host::systemd::Systemd>,
}

impl DiffStarter for SystemdDiffStarter {
    fn start(&mut self, unit: &DiffUnit) -> Result<JobResult, SystemdError> {
        if self.conn.is_none() {
            self.conn = Some(pezate_exec_host::systemd::Systemd::connect()?);
        }
        let s = self.conn.as_mut().ok_or(SystemdError {
            code: "bus_unavailable",
        })?;
        s.start_diff(unit)
    }
}

fn open_dir_nofollow(dir: &Path) -> Result<OwnedFd, Errno> {
    rfs::open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

fn write_one(dir: &OwnedFd, name: &str, bytes: &[u8]) -> Result<(), Errno> {
    let tmp = format!(".{name}.tmp");
    match rfs::unlinkat(dir, tmp.as_str(), rfs::AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => {}
        Err(e) => return Err(e),
    }
    let fd = rfs::openat(
        dir,
        tmp.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(INPUT_MODE),
    )?;
    rfs::fchmod(&fd, Mode::from_raw_mode(INPUT_MODE))?;
    let mut f = std::fs::File::from(fd);
    f.write_all(bytes).map_err(|_| Errno::IO)?;
    f.sync_all().map_err(|_| Errno::IO)?;
    rfs::renameat(dir, tmp.as_str(), dir, name)
}

/// Write `input` for its plan below `place.input_dir`, as described in
/// the module documentation. The plan's directory is made when missing
/// and must then be a directory of this process's uid, not a link.
pub fn write_input(place: &DiffPlace, input: &SaveInput) -> Result<(), HostError> {
    let bad = |_| no(INPUT_FAILED);
    if !pezate_plan_model::is_plan_id(&input.plan_id) {
        return Err(no("bad_plan_id"));
    }
    let base = open_dir_nofollow(&place.input_dir).map_err(bad)?;
    let id = input.plan_id.as_str();
    match rfs::mkdirat(&base, id, Mode::from_raw_mode(INPUT_DIR_MODE)) {
        Ok(()) | Err(Errno::EXIST) => {}
        Err(_) => return Err(no(INPUT_FAILED)),
    }
    let dir = rfs::openat(
        &base,
        id,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(bad)?;
    let st = rfs::fstat(&dir).map_err(bad)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory
        || st.st_uid != rustix::process::geteuid().as_raw()
    {
        return Err(no(INPUT_FAILED));
    }
    rfs::fchmod(&dir, Mode::from_raw_mode(INPUT_DIR_MODE)).map_err(bad)?;
    for (name, bytes) in [
        ("procedure.json", &input.procedure),
        ("stage1.json", &input.stage1),
        ("stage1.sig", &input.stage1_sig),
        ("resolution.json", &input.resolution),
    ] {
        write_one(&dir, name, bytes).map_err(bad)?;
    }
    rfs::fsync(&dir).map_err(bad)?;
    Ok(())
}

/// Read `<plan_id>.<kind>.result` as described in the module
/// documentation: `Ok(None)` when there is none, the error a detail.
pub fn read_result_bytes(
    place: &DiffPlace,
    plan_id: &str,
    kind: &str,
) -> Result<Option<Vec<u8>>, &'static str> {
    if !pezate_plan_model::is_plan_id(plan_id) {
        return Err("bad_plan_id");
    }
    let dir = match open_dir_nofollow(&place.result_dir) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(_) => return Err("dir_invalid"),
    };
    let st = rfs::fstat(&dir).map_err(|_| "dir_invalid")?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory
        || st.st_uid != place.owner
        || st.st_gid != place.group
        || st.st_mode & 0o022 != 0
    {
        return Err("dir_invalid");
    }
    let name = format!("{plan_id}.{kind}.result");
    let fd = match rfs::openat(
        &dir,
        name.as_str(),
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(Errno::LOOP) => return Err("link"),
        Err(_) => return Err("open"),
    };
    let st = rfs::fstat(&fd).map_err(|_| "stat")?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err("not_regular");
    }
    if st.st_uid != place.owner {
        return Err("wrong_owner");
    }
    if st.st_gid != place.group {
        return Err("wrong_group");
    }
    if st.st_mode & 0o7777 != FILE_MODE {
        return Err("bad_mode");
    }
    let max = result::MAX_RESULT as u64;
    if u64::try_from(st.st_size).unwrap_or(u64::MAX) > max {
        return Err("too_large");
    }
    let mut buf = Vec::new();
    std::fs::File::from(fd)
        .take(max + 1)
        .read_to_end(&mut buf)
        .map_err(|_| "read")?;
    if buf.len() > result::MAX_RESULT {
        return Err("too_large");
    }
    Ok(Some(buf))
}

/// Start `unit` and wait for it; then the result file of `kind`.
fn run(
    starter: &mut dyn DiffStarter,
    place: &DiffPlace,
    unit: &DiffUnit,
    plan_id: &str,
    kind: &str,
) -> Result<Vec<u8>, HostError> {
    let job = starter.start(unit).map_err(|e| match e.code {
        "deadline_exceeded" | "no_reply" => no(TIMEOUT),
        _ => no(START_FAILED),
    })?;
    match job {
        JobResult::Done | JobResult::Failed => {}
        JobResult::Timeout => return Err(no(TIMEOUT)),
        JobResult::Canceled | JobResult::Dependency | JobResult::Skipped => {
            return Err(no(JOB_INCOMPLETE))
        }
    }
    match read_result_bytes(place, plan_id, kind) {
        Ok(Some(b)) => Ok(b),
        Ok(None) => Err(no(RESULT_MISSING)),
        Err(_) => Err(no(RESULT_INVALID)),
    }
}

/// The save: write the input, start the save unit, read its result.
/// `started_at` is the executor's clock just before; an older result is
/// stale.
pub fn save(
    starter: &mut dyn DiffStarter,
    place: &DiffPlace,
    input: &SaveInput,
    started_at: &str,
) -> Result<SaveResult, HostError> {
    let unit = DiffUnit::save(&input.plan_id).map_err(|e| no(e.code))?;
    write_input(place, input)?;
    let bytes = run(starter, place, &unit, &input.plan_id, "save")?;
    let r = result::parse_save(&bytes, &input.plan_id).map_err(|_| no(RESULT_INVALID))?;
    if r.at.as_str() < started_at {
        return Err(no(RESULT_STALE));
    }
    Ok(r)
}

/// The restore: start the restore unit of `plan_id` (its input is the one
/// the save had), read its result.
pub fn restore(
    starter: &mut dyn DiffStarter,
    place: &DiffPlace,
    plan_id: &str,
    started_at: &str,
) -> Result<RestoreResult, HostError> {
    let unit = DiffUnit::restore(plan_id).map_err(|e| no(e.code))?;
    let bytes = run(starter, place, &unit, plan_id, "restore")?;
    let r = result::parse_restore(&bytes, plan_id).map_err(|_| no(RESULT_INVALID))?;
    if r.at.as_str() < started_at {
        return Err(no(RESULT_STALE));
    }
    Ok(r)
}

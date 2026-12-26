// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! How many model calls the analyzer may make.
//!
//! A call is one HTTP exchange that was started: the first request, a
//! follow-up after scripts were turned away, and every transport retry
//! all count, whether they succeed or not. Two fixed limits, not settings:
//!
//! - [`RUN_LIMIT`] calls in one run of the analyzer (counted in memory by
//!   the backend);
//! - [`DAY_LIMIT`] calls in any [`WINDOW_SECS`] window, counted in a small
//!   file ([`DayBudget`], default [`CALLS_FILE`]) that records the time of
//!   each call.
//!
//! The file is `{"schema":"pezate-ai-calls/1","calls":[...]}`, the times
//! `YYYY-MM-DDTHH:MM:SSZ` newest first, at most [`KEEP`] of them. A call
//! is written to the file before it is made; when the file cannot be
//! read or written, no call is made (there is no way to call without
//! counting).
//!
//! Reading the file:
//!
//! - no file is no calls (a freshly installed host);
//! - a link, a file that is not regular, owned by another user, writable
//!   by group or others, over [`MAX_CALLS_FILE`] bytes, or not one strict
//!   `pezate-ai-calls/1` document: [`AI_BUDGET_STATE_BAD`], and no call
//!   (the person deletes the file; it is never repaired here);
//! - a time that cannot be read, or a time after now (the clock went
//!   back), counts as now, and is written back as now: it stays in the
//!   window and leaves it one window later, instead of blocking calls
//!   until the file is deleted.
//!
//! Two runs at once (one started by hand) cannot lose a count: the read,
//! the check and the write happen under an exclusive `flock(2)` on a
//! lock file beside it (`.<name>.lock`, never renamed), and the file is
//! replaced atomically.

use std::fs;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use rustix::fs::{FileType, FlockOperation, Mode, OFlags};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};

/// Most calls in one run.
pub const RUN_LIMIT: u32 = 6;
/// Most calls in one window of [`WINDOW_SECS`].
pub const DAY_LIMIT: usize = 48;
/// The window of [`DAY_LIMIT`], in seconds.
pub const WINDOW_SECS: i64 = 24 * 3600;
/// Most call times kept in the file (enough to count [`DAY_LIMIT`]).
pub const KEEP: usize = 64;
/// The schema of the file.
pub const CALLS_SCHEMA: &str = "pezate-ai-calls/1";
/// The default file.
pub const CALLS_FILE: &str = "/var/lib/pezate/ai-calls.json";
/// Largest file accepted, in bytes.
pub const MAX_CALLS_FILE: u64 = 8 * 1024;
/// Mode of the file and of its lock file.
pub const CALLS_MODE: u32 = 0o600;

/// The run has made [`RUN_LIMIT`] calls.
pub const AI_BUDGET_RUN: &str = "ai_budget_run";
/// [`DAY_LIMIT`] calls were made within the window.
pub const AI_BUDGET_DAY: &str = "ai_budget_day";
/// The file of calls cannot be used (see the module documentation).
pub const AI_BUDGET_STATE_BAD: &str = "ai_budget_state_bad";
/// The file of calls, or its lock, could not be written.
pub const AI_BUDGET_WRITE_FAILED: &str = "ai_budget_write_failed";

/// Why no call may be made now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// [`DAY_LIMIT`] calls in the window; the window has room again at
    /// `reopens_at` (seconds since 1970).
    Day {
        /// Calls in the window.
        used: usize,
        /// [`DAY_LIMIT`].
        limit: usize,
        /// When the oldest call in the window leaves it.
        reopens_at: i64,
    },
    /// The file cannot be used: [`AI_BUDGET_STATE_BAD`] or
    /// [`AI_BUDGET_WRITE_FAILED`].
    State(&'static str),
}

impl Refusal {
    /// The stable code.
    pub fn code(&self) -> &'static str {
        match self {
            Refusal::Day { .. } => AI_BUDGET_DAY,
            Refusal::State(c) => c,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Calls {
    schema: String,
    calls: Vec<String>,
}

/// The file of calls: its path and the uid that must own it (the
/// analyzer's own).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DayBudget {
    path: PathBuf,
    owner: u32,
}

impl DayBudget {
    /// The file at `path`, owned by `owner`.
    pub fn new(path: impl Into<PathBuf>, owner: u32) -> Self {
        DayBudget {
            path: path.into(),
            owner,
        }
    }

    /// The path of the file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Take one call at `now` (seconds since 1970): `Ok` when it may be
    /// made, after its time is written to the file.
    pub fn take(&self, now: i64) -> Result<(), Refusal> {
        let (dir, name) = split(&self.path).ok_or(Refusal::State(AI_BUDGET_STATE_BAD))?;
        let lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(CALLS_MODE)
            .custom_flags(libc_flags())
            .open(dir.join(format!(".{name}.lock")))
            .map_err(|_| Refusal::State(AI_BUDGET_WRITE_FAILED))?;
        let st = rustix::fs::fstat(&lock).map_err(|_| Refusal::State(AI_BUDGET_STATE_BAD))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile || st.st_uid != self.owner {
            return Err(Refusal::State(AI_BUDGET_STATE_BAD));
        }
        rustix::fs::flock(&lock, FlockOperation::LockExclusive)
            .map_err(|_| Refusal::State(AI_BUDGET_WRITE_FAILED))?;
        // The lock is released when `lock` is closed, on every path.
        let (mut times, moved) = self.read(now)?;
        let since = now - WINDOW_SECS;
        let in_window: Vec<i64> = times.iter().copied().filter(|&t| t > since).collect();
        if in_window.len() >= DAY_LIMIT {
            let oldest = in_window.iter().copied().min().unwrap_or(now);
            // Times read as now are written as now, so that they leave
            // the window one window from now even when no call is made
            // in between. Best effort: the call is refused either way.
            if moved {
                let _ = write(dir, name, &times);
            }
            return Err(Refusal::Day {
                used: in_window.len(),
                limit: DAY_LIMIT,
                reopens_at: oldest + WINDOW_SECS,
            });
        }
        times.push(now);
        write(dir, name, &times)?;
        drop(lock);
        Ok(())
    }

    /// The call times in the file, a time that cannot be read or is after
    /// `now` read as `now`; and whether any was read so.
    fn read(&self, now: i64) -> Result<(Vec<i64>, bool), Refusal> {
        let bad = Refusal::State(AI_BUDGET_STATE_BAD);
        let fd = match rustix::fs::open(
            &self.path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok((Vec::new(), false)),
            Err(_) => return Err(bad),
        };
        let st = rustix::fs::fstat(&fd).map_err(|_| bad)?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
            || st.st_uid != self.owner
            || st.st_mode & 0o022 != 0
            || u64::try_from(st.st_size).map_or(true, |n| n > MAX_CALLS_FILE)
        {
            return Err(bad);
        }
        let mut buf = Vec::new();
        fs::File::from(fd)
            .take(MAX_CALLS_FILE + 1)
            .read_to_end(&mut buf)
            .map_err(|_| bad)?;
        if buf.len() as u64 > MAX_CALLS_FILE {
            return Err(bad);
        }
        let text = std::str::from_utf8(&buf).map_err(|_| bad)?;
        crate::json::check(text, 4).map_err(|_| bad)?;
        let doc: Calls = serde_json::from_str(text).map_err(|_| bad)?;
        if doc.schema != CALLS_SCHEMA || doc.calls.len() > KEEP {
            return Err(bad);
        }
        let mut moved = false;
        let times = doc
            .calls
            .iter()
            .map(|s| match crate::run::parse_time(s) {
                Some(t) if t <= now => t,
                _ => {
                    moved = true;
                    now
                }
            })
            .collect();
        Ok((times, moved))
    }
}

/// Write `times`, newest first and at most [`KEEP`], as `dir/name`,
/// atomically, mode [`CALLS_MODE`].
fn write(dir: &Path, name: &str, times: &[i64]) -> Result<(), Refusal> {
    let mut times = times.to_vec();
    times.sort_unstable_by(|a, b| b.cmp(a));
    times.truncate(KEEP);
    let doc = Calls {
        schema: CALLS_SCHEMA.to_string(),
        calls: times.iter().map(|&t| crate::run::format_time(t)).collect(),
    };
    let bytes = serde_json::to_vec(&doc).map_err(|_| Refusal::State(AI_BUDGET_WRITE_FAILED))?;
    crate::status_file::write_atomic_mode(dir, name, &bytes, CALLS_MODE)
        .map_err(|_| Refusal::State(AI_BUDGET_WRITE_FAILED))
}

/// `O_NOFOLLOW | O_CLOEXEC` for the lock file: a link there is refused.
fn libc_flags() -> i32 {
    (OFlags::NOFOLLOW | OFlags::CLOEXEC).bits() as i32
}

/// The directory and the file name of `path`.
fn split(path: &Path) -> Option<(&Path, &str)> {
    let name = path.file_name()?.to_str()?;
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    Some((dir, name))
}

#[cfg(test)]
#[path = "ai_budget_tests.rs"]
mod tests;

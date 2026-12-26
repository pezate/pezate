// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `pezated-exec --busy`: whether a procedure is in progress, read from the
//! executor's state file alone; and the marker file the daemon keeps
//! beside it for the package's prerm (which refuses to remove the
//! package in the middle of a run).
//!
//! It works the same with the daemon stopped or running, as the
//! executor's user; it refuses to run as root ([`may_run`]: root, as the
//! package's prerm, reads the marker file [`MARKER_NAME`] instead, so it
//! never parses what the executor's user writes). It reads `/etc/passwd` for the uid of
//! [`EXEC_USER`] and the state file, and nothing else. It writes nothing,
//! opens no socket, connects to no bus and takes no lock. The daemon
//! writes the state by renaming a complete new file over the old one, so
//! a read while it runs sees one whole state.
//!
//! The state file is read as the daemon would accept it: the directory
//! and the file are opened without following a link; the directory must
//! be a directory owned by the executor's uid with no access for group or
//! others (as `pezate_exec_host::state::StateFile::new` checks), the file
//! a regular file owned by that uid, not writable by group or others, and
//! at most [`MAX_STATE`] bytes. The outer format is parsed strictly with
//! the daemon's own type ([`crate::audit::Saved`]); a state written by a
//! newer executor is not understood. The executor's state inside is read
//! with the daemon's [`View`].
//!
//! One line goes to stdout, and the exit status says the same:
//!
//! | Line | Exit | When |
//! |---|---|---|
//! | `idle` | 0 | no procedure is in a [`BUSY_STATES`] state; also when the state directory or file does not exist (a fresh install, before the daemon's first start: nothing can be in progress, since a procedure is saved as `running` before it starts and never runs otherwise) |
//! | `busy <plan_id> <state>` | 1 | the first procedure in a busy state, in the file's order |
//! | `unreadable <code>` | 2 | the state cannot be read or trusted (codes below) |
//!
//! Codes: `users_unreadable` and `user_missing` (`/etc/passwd`),
//! `state_dir_invalid` (a link, not a directory, another owner, open to
//! group or others, or not readable), `state_link`, `state_wrong_owner`,
//! `state_too_open`, `state_unreadable` (not a regular file, too large, a
//! read error), `state_newer_version`, `state_invalid` (not the daemon's
//! format, or a busy procedure whose plan id is not of the plan id form).

use std::io::Read;
use std::os::fd::OwnedFd;
use std::path::Path;

use pezate_exec_host::state::MAX_STATE;
use pezate_ipc::State;
use rustix::fs::{self as rfs, FileType, Mode, OFlags};
use rustix::io::Errno;

use crate::audit::{Saved, STATE_NAME};
use crate::view::View;

/// The executor's user, owner of its state directory and file.
pub const EXEC_USER: &str = "pezate-exec";

/// The states in which removing the package would strand work:
///
/// - `running`: steps are being applied (dpkg may be at work under it);
/// - `verifying`: applied, waiting for the second health check, which
///   rolls back on failure; without the executor it never runs and the
///   procedure is never `done`;
/// - `rolling_back`: the rollback helper was started and its result is
///   awaited; it is read back by the executor;
/// - `awaiting_reboot`: the rollback switched the default subvolume and
///   is set to take effect at the next boot (checked after the boot),
///   where the executor checks that the machine booted the recorded
///   snapshot, with its kernel's modules, before `rolled_back`.
///   Without the executor that check never happens, and nothing records
///   whether the rollback took effect. So it counts as busy.
///
/// Not busy: `pending`, `awaiting_second` and `approved` (nothing has
/// started; with the daemon stopped they never start); the ends `done`,
/// `rejected`, `expired`, `invalid` and `rolled_back`; and
/// `needs_attention`: no work of the executor is in flight, the procedure
/// waits for a person, and that person is the one deciding to remove the
/// package (refusing would keep it installed for as long as nobody acts).
pub const BUSY_STATES: &[State] = &[
    State::Running,
    State::Verifying,
    State::RollingBack,
    State::AwaitingReboot,
];

/// What `--busy` found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// Nothing in progress.
    Idle,
    /// A procedure in progress.
    Busy {
        /// Its plan id (checked for the plan id form).
        plan_id: String,
        /// Its state.
        state: State,
    },
    /// The state could not be read; the code says why.
    Unreadable(&'static str),
}

impl Answer {
    /// The line printed (without the newline).
    pub fn line(&self) -> String {
        match self {
            Answer::Idle => "idle".to_string(),
            Answer::Busy { plan_id, state } => format!("busy {plan_id} {}", state_name(*state)),
            Answer::Unreadable(code) => format!("unreadable {code}"),
        }
    }

    /// The exit status: 0 idle, 1 busy, 2 unreadable.
    pub fn exit_code(&self) -> u8 {
        match self {
            Answer::Idle => 0,
            Answer::Busy { .. } => 1,
            Answer::Unreadable(_) => 2,
        }
    }
}

/// A state's name as in the state file (`snake_case`).
pub fn state_name(s: State) -> String {
    serde_json::to_value(s)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default()
}

/// Whether removing the package in state `s` would strand work.
pub fn is_busy(s: State) -> bool {
    BUSY_STATES.contains(&s)
}

/// Check what `fstat` says about the state directory.
pub fn check_dir(st: &rfs::Stat, owner: u32) -> Result<(), &'static str> {
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory
        || st.st_uid != owner
        || st.st_mode & 0o077 != 0
    {
        return Err("state_dir_invalid");
    }
    Ok(())
}

/// Check what `fstat` says about the state file: a regular file owned by
/// `owner`, not writable by group or others, not too large.
pub fn check_file(st: &rfs::Stat, owner: u32) -> Result<(), &'static str> {
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err("state_unreadable");
    }
    if st.st_uid != owner {
        return Err("state_wrong_owner");
    }
    if st.st_mode & 0o022 != 0 {
        return Err("state_too_open");
    }
    if u64::try_from(st.st_size).map_or(true, |n| n > MAX_STATE) {
        return Err("state_unreadable");
    }
    Ok(())
}

/// Read the state file in `dir`. `owner` gives the executor's uid; it is
/// asked only once the directory exists. `Ok(None)` when the directory or
/// the file does not exist.
pub fn read(
    dir: &Path,
    owner: impl FnOnce() -> Result<u32, &'static str>,
) -> Result<Option<Vec<u8>>, &'static str> {
    let d: OwnedFd = match rfs::open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(_) => return Err("state_dir_invalid"),
    };
    let owner = owner()?;
    let st = rfs::fstat(&d).map_err(|_| "state_dir_invalid")?;
    check_dir(&st, owner)?;
    let fd = match rfs::openat(
        &d,
        STATE_NAME,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(Errno::LOOP) => return Err("state_link"),
        Err(_) => return Err("state_unreadable"),
    };
    let st = rfs::fstat(&fd).map_err(|_| "state_unreadable")?;
    check_file(&st, owner)?;
    let mut buf = Vec::new();
    std::fs::File::from(fd)
        .take(MAX_STATE + 1)
        .read_to_end(&mut buf)
        .map_err(|_| "state_unreadable")?;
    if buf.len() as u64 > MAX_STATE {
        return Err("state_unreadable");
    }
    Ok(Some(buf))
}

/// What the state file `bytes` says.
pub fn answer(bytes: &[u8]) -> Answer {
    if crate::audit::newer_version(bytes).is_some() {
        return Answer::Unreadable("state_newer_version");
    }
    let saved: Saved = match serde_json::from_slice(bytes) {
        Ok(s) => s,
        Err(_) => return Answer::Unreadable("state_invalid"),
    };
    if !crate::audit::check_saved(&saved) {
        return Answer::Unreadable("state_invalid");
    }
    // Before the executor's first save there is no procedure.
    let Some(exec) = saved.exec else {
        return Answer::Idle;
    };
    let Some(view) = View::parse(exec.as_bytes()) else {
        return Answer::Unreadable("state_invalid");
    };
    match view.plans.iter().find(|p| is_busy(p.state)) {
        None => Answer::Idle,
        Some(p) if pezate_plan_model::is_plan_id(&p.proc.plan_id) => Answer::Busy {
            plan_id: p.proc.plan_id.clone(),
            state: p.state,
        },
        Some(_) => Answer::Unreadable("state_invalid"),
    }
}

/// The uid of [`EXEC_USER`] in the passwd file at `passwd`.
pub fn exec_uid(passwd: &Path) -> Result<u32, &'static str> {
    let bytes = crate::env::read_accounts(passwd).map_err(|e| e.code)?;
    crate::env::user(&bytes, EXEC_USER)
        .map(|(uid, _)| uid)
        .ok_or("user_missing")
}

/// Whether a procedure is in progress, by the state file in `state_dir`
/// owned by [`EXEC_USER`] as `passwd` gives it.
pub fn check(state_dir: &Path, passwd: &Path) -> Answer {
    match read(state_dir, || exec_uid(passwd)) {
        Ok(None) => Answer::Idle,
        Ok(Some(bytes)) => answer(&bytes),
        Err(code) => Answer::Unreadable(code),
    }
}

/// The marker file's name in the state directory, beside
/// [`STATE_NAME`]: `/var/lib/pezate-exec/busy`.
///
/// The package's prerm reads it with plain shell instead of running this
/// binary as root. It holds exactly one of the fixed lines of
/// [`Marker::bytes`] (at most [`MAX_MARKER`] bytes, no plan id, nothing
/// else), is owned by the executor's user and is mode 0644. The daemon
/// writes it the way it writes the state file (a new file in the same
/// directory, synced, renamed over the old one, the directory synced),
/// in this order at every commit ([`crate::audit::Audit::commit`]):
///
/// 1. when the new state is busy, the marker first (skipped when it
///    already says the same);
/// 2. the state file;
/// 3. the marker again, always, even when unchanged.
///
/// So a crash or a failed write can leave a stale `busy` beside an idle
/// state, never `idle` beside a busy one; and after every complete
/// commit the marker's mtime is at or after the state file's. A state
/// file newer than the marker means the marker cannot be trusted (an
/// older executor that does not know it, or a failed step 3), and a
/// reader treats that as unknown.
pub const MARKER_NAME: &str = "busy";

/// The largest marker file.
pub const MAX_MARKER: usize = 32;

/// What the marker says. `Busy` only ever holds one of [`BUSY_STATES`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Marker {
    /// No procedure in a busy state.
    Idle,
    /// The first procedure in a busy state, in the state's order.
    Busy(State),
}

impl Marker {
    /// The marker for the executor's state `view`: the state of its first
    /// procedure in a [`BUSY_STATES`] state, as [`answer`] picks it.
    pub fn of(view: &View) -> Marker {
        match view.plans.iter().find(|p| is_busy(p.state)) {
            Some(p) => Marker::Busy(p.state),
            None => Marker::Idle,
        }
    }

    /// The marker for the executor's state as saved (`None` before its
    /// first save, which is idle). `None` when it cannot be read.
    pub fn of_exec(exec: Option<&str>) -> Option<Marker> {
        match exec {
            None => Some(Marker::Idle),
            Some(s) => View::parse(s.as_bytes()).map(|v| Marker::of(&v)),
        }
    }

    /// The file's exact bytes, from a fixed table.
    pub fn bytes(self) -> &'static [u8] {
        match self {
            Marker::Busy(State::Running) => b"busy running\n",
            Marker::Busy(State::Verifying) => b"busy verifying\n",
            Marker::Busy(State::RollingBack) => b"busy rolling_back\n",
            Marker::Busy(State::AwaitingReboot) => b"busy awaiting_reboot\n",
            // Not a busy state; never built by `of`.
            Marker::Busy(_) | Marker::Idle => b"idle\n",
        }
    }

    /// Whether the marker says busy.
    pub fn is_busy(self) -> bool {
        matches!(self, Marker::Busy(s) if is_busy(s))
    }
}

/// The code when `--busy` is run as root, or when the effective uid
/// cannot be read.
pub const AS_ROOT: &str = "busy_as_root";

/// The fixed line written to stderr then (after the `pezated-exec: `
/// prefix).
pub const AS_ROOT_LINE: &str =
    "busy_as_root: refused: --busy must not run as root; read /var/lib/pezate-exec/busy";

/// The exit status then: `--busy`'s own, after 0 (idle), 1 (busy) and 2
/// (unreadable). Not a daemon start code ([`crate::codes::CODES`]): the
/// daemon never runs in this mode.
pub const AS_ROOT_EXIT: u8 = 3;

/// Whether `--busy` may run with effective uid `euid` (`None` when it
/// could not be read): never as root, so that root never parses the state
/// file the executor's user writes. Root reads the marker instead.
pub fn may_run(euid: Option<u32>) -> Result<(), &'static str> {
    match euid {
        Some(uid) if uid != 0 => Ok(()),
        _ => Err(AS_ROOT),
    }
}

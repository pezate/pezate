// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The one re-install of a restore: dpkg with fixed arguments on the
//! helper's own copies.
//!
//! Written from dpkg(1) only (no source of dpkg or apt was read):
//!
//! - `-i` installs the given package files; dpkg resolves no dependency
//!   and fetches nothing, so no package outside the record is added or
//!   removed.
//! - `--force-downgrade` is given although dpkg(1) lists it among the
//!   forces on by default, so that no configuration can turn it off.
//! - `--force-confdef --force-confold`: for a conffile changed on disk,
//!   take the default action when there is one, else keep the file on
//!   disk; standard input is closed, so dpkg never asks.
//! - `DPKG_FRONTEND_LOCKED=1` tells dpkg that the caller already holds
//!   the front-end lock. dpkg believes it without a check, so it is set
//!   only here, only for this child, and [`Installer::install`] needs the
//!   [`Held`] lock to be called at all.
//!
//! The program is an absolute path, the environment is cleared and only
//! the variables of [`DPKG_ENV`] are set, no shell is involved, the
//! working directory is `/`, and the wait is bounded by [`TIMEOUT`].
//! dpkg runs in a process group of its own ([`crate::child`]): at the
//! time limit the whole group (the maintainer scripts and what they
//! started, which inherit `DPKG_FRONTEND_LOCKED`) gets `SIGTERM`, then
//! after [`TERM_GRACE`] `SIGKILL`, and the call returns only once the
//! group is gone or [`GONE_WAIT`] passed, so the caller releases the
//! front-end lock after the group. Its output goes where the helper's
//! goes (the journal under the unit, the terminal by hand).
//!
//! [`SystemDpkg`] refuses to start (`Spawn`) unless `held` holds a real
//! lock descriptor; only tests can make a [`Held`] without one.

use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::child;
use crate::frontend::Held;

/// dpkg, a constant.
pub const DPKG: &str = "/usr/bin/dpkg";
/// The arguments before the package files.
pub const DPKG_ARGS: &[&str] = &[
    "--force-downgrade",
    "--force-confold",
    "--force-confdef",
    "-i",
];
/// The whole environment of the child.
pub const DPKG_ENV: &[(&str, &str)] = &[
    ("PATH", "/usr/sbin:/usr/bin"),
    ("LANG", "C"),
    ("DEBIAN_FRONTEND", "noninteractive"),
    ("DPKG_FRONTEND_LOCKED", "1"),
];
/// The time limit of the re-install (the unit's own limit is longer).
pub const TIMEOUT: Duration = Duration::from_secs(25 * 60);
/// After `SIGTERM` to the group, how long dpkg has to end.
pub const TERM_GRACE: Duration = Duration::from_secs(5);
/// After `SIGKILL` to the group, how long its members have to be gone.
pub const GONE_WAIT: Duration = Duration::from_secs(10);

/// Why the re-install did not succeed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallError {
    /// It could not be started (nothing ran).
    Spawn,
    /// It ended with a failure.
    Failed,
    /// It did not end within [`TIMEOUT`] and was killed.
    Timeout,
    /// It ended, but a member of its process group was still there and
    /// was stopped ([`crate::child::left_behind`]).
    GroupLeft,
}

/// Runs the re-install.
pub trait Installer {
    /// Install the package files `debs` (absolute paths in the store)
    /// with dpkg's front-end lock `held` by the caller.
    fn install(&self, held: &Held, debs: &[PathBuf]) -> Result<(), InstallError>;
}

/// The program and the arguments for `debs`.
pub fn dpkg_command(debs: &[PathBuf]) -> (&'static str, Vec<std::ffi::OsString>) {
    let mut args: Vec<std::ffi::OsString> = DPKG_ARGS.iter().map(|a| (*a).into()).collect();
    args.extend(debs.iter().map(|d| d.as_os_str().to_owned()));
    (DPKG, args)
}

/// The real dpkg (see the module documentation).
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemDpkg;

impl Installer for SystemDpkg {
    fn install(&self, held: &Held, debs: &[PathBuf]) -> Result<(), InstallError> {
        if !held.is_real() {
            return Err(InstallError::Spawn);
        }
        let (prog, args) = dpkg_command(debs);
        let mut cmd = Command::new(prog);
        cmd.args(args)
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        for (k, v) in DPKG_ENV {
            cmd.env(k, v);
        }
        run_bounded(cmd, TIMEOUT, TERM_GRACE, GONE_WAIT)
    }
}

/// Start `cmd` in a process group of its own and wait for it at most
/// `timeout`; then stop the group ([`crate::child::stop_group`]). When it
/// ended in time, a member of its group still there is stopped too and
/// the run is [`InstallError::GroupLeft`], whatever the exit status.
pub fn run_bounded(
    mut cmd: Command,
    timeout: Duration,
    grace: Duration,
    gone: Duration,
) -> Result<(), InstallError> {
    let mut child = cmd
        .process_group(0)
        .spawn()
        .map_err(|_| InstallError::Spawn)?;
    match child::wait_until(&mut child, Instant::now() + timeout) {
        Ok(Some(_)) if child::left_behind(&mut child, gone) => Err(InstallError::GroupLeft),
        Ok(Some(st)) if st.success() => Ok(()),
        Ok(Some(_)) => Err(InstallError::Failed),
        Ok(None) => {
            child::stop_group(&mut child, grace, gone);
            Err(InstallError::Timeout)
        }
        Err(_) => {
            child::stop_group(&mut child, grace, gone);
            Err(InstallError::Failed)
        }
    }
}

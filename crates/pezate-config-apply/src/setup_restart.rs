// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `--from-setup`: the executor's restart.
//!
//! The executor reads its configuration only when it starts, so the
//! setup restarts it itself, a marked line [`RESTART_LINE`] asked with
//! its own `y`, and waits until it is active again.
//!
//! The restart comes after every file but the polkit rules and the
//! marker (`/etc/pezate/polkit-applied`), and before them. Until the
//! marker exists the executor refuses every approval and starts nothing
//! (`polkit_rules_not_applied`), and the setup is refused when the marker
//! is there before it starts; so the executor that started before the
//! setup never sees a marker, and the one that sees the marker is the
//! one started on the new configuration. When the restart fails, an
//! executor still running the older configuration may accept approvals
//! once the marker exists, until it is restarted by hand; it still starts
//! nothing, as the configuration on disk is not the one it loaded
//! (`executor_config_stale`).
//!
//! A restart that fails, or an executor that is not active after
//! [`WAIT_SECONDS`], undoes nothing: the files are written as they are
//! valid, the setup goes on to the rules and the marker, and it ends with
//! [`RESTART_FAILED`] and [`RESTART_FAILED_LINE`].
//!
//! Every argument is a constant ([`restart_args`], [`is_active_args`]).
//! systemctl runs with no shell, an environment of `PATH` only and no
//! input (`from_setup::real::run_checked`), after [`SYSTEMCTL`] and every
//! directory above it are checked as a program root may run
//! (`from_setup::real::program_ok`).
//!
//! # The first download
//!
//! After a setup that succeeded, and only then, the setup asks systemd
//! once to start [`FETCH_UNIT`], the unit `pezate-fetch.timer` starts
//! every hour, so that the first download begins now and not at the next
//! full hour ([`start_first_fetch`]). The collector and the planner
//! follow the fetch on their own, as after the timer. It gives the unit
//! nothing: [`start_fetch_args`] is constants, run as the restart is
//! (the same checks of [`SYSTEMCTL`], no shell, `PATH` only, no input).
//! `--no-block` only queues the job, so the setup does not wait for the
//! download. No unit is enabled or changed. A start that fails changes
//! nothing of the setup's result: it prints [`FETCH_NOT_STARTED_LINE`]
//! and the timer starts the unit as before.
//!
//! Written from the manual page systemctl(1) only (`restart`, `start`,
//! `--no-block`, `is-active`, `--quiet` and the exit status of
//! `is-active`).

use std::io::Write;

use crate::from_setup::SetupSystem;

/// The program run.
pub const SYSTEMCTL: &str = "/usr/bin/systemctl";

/// The executor's unit.
pub const EXEC_UNIT: &str = "pezated-exec.service";

/// The longest wait, in seconds, for the executor to be active after
/// the restart; `is-active` is asked once a second.
pub const WAIT_SECONDS: u32 = 10;

/// The code of a restart that failed or of an executor that is not
/// active in time.
pub const RESTART_FAILED: &str = "executor_restart_failed";

/// The marked line of the restart.
pub const RESTART_LINE: &str = "+ restart pezated-exec.service [RESTART]";

/// The note under [`RESTART_LINE`].
pub const RESTART_NOTE: &str = "Restarts pezate's executor so that it uses this \
     configuration. No procedure can be running now: none starts before the setup is finished.";

/// Printed after a restart that succeeded.
pub const RESTARTED_LINE: &str = "restarted pezated-exec.service";

/// Printed last when the restart failed: nothing is undone.
pub const RESTART_FAILED_LINE: &str = "pezate setup wrote the configuration, but pezated-exec \
     did not start again. See: journalctl -u pezated-exec.service. When it is fixed: sudo \
     systemctl restart pezated-exec.service";

/// The fetcher's unit: one run that downloads the vulnerability
/// information (the one `pezate-fetch.timer` starts).
pub const FETCH_UNIT: &str = "pezate-fetch.service";

/// Printed, before the final screen, when the first download could not
/// be started: the timer does it. The setup's result is unchanged.
pub const FETCH_NOT_STARTED_LINE: &str = "pezate could not start the first download now. The \
     timer pezate-fetch.timer starts it within an hour.";

/// systemctl's arguments to queue one start of the fetcher without
/// waiting for it.
pub fn start_fetch_args() -> [&'static str; 3] {
    ["start", "--no-block", FETCH_UNIT]
}

/// Ask systemd, once, to start the first download: called only at the
/// end of a setup that succeeded. `false`, after printing
/// [`FETCH_NOT_STARTED_LINE`], when systemctl could not be run or did
/// not exit 0; the caller's result does not depend on it.
pub fn start_first_fetch(sys: &dyn SetupSystem, out: &mut dyn Write) -> bool {
    let started = sys.systemctl_run(&start_fetch_args()).is_ok();
    if !started {
        let _ = writeln!(out, "{FETCH_NOT_STARTED_LINE}");
    }
    started
}

/// systemctl's arguments to restart the executor.
pub fn restart_args() -> [&'static str; 2] {
    ["restart", EXEC_UNIT]
}

/// systemctl's arguments to ask whether the executor is active (exit
/// status 0 when it is; nothing printed).
pub fn is_active_args() -> [&'static str; 3] {
    ["is-active", "--quiet", EXEC_UNIT]
}

/// Restart the executor and wait until it is active: `restart`, then
/// `is-active` at once and after each pause of a second, at most
/// [`WAIT_SECONDS`] pauses. Prints [`RESTARTED_LINE`] on success.
/// `false` when `restart` failed or the executor was not active in time.
pub fn restart(sys: &dyn SetupSystem, out: &mut dyn Write) -> bool {
    if sys.systemctl_run(&restart_args()).is_err() {
        return false;
    }
    for waited in 0..=WAIT_SECONDS {
        if sys.systemctl_run(&is_active_args()).is_ok() {
            let _ = writeln!(out, "{RESTARTED_LINE}");
            return true;
        }
        if waited < WAIT_SECONDS {
            sys.pause();
        }
    }
    false
}

/// The record's words: ` executor_restarted=yes|failed`.
pub fn record_words(restarted: bool) -> String {
    format!(
        " executor_restarted={}",
        if restarted { "yes" } else { "failed" }
    )
}

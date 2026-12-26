// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The helper's children (dpkg, dpkg-deb) run in a process group of
//! their own, so that a stop reaches what they started too.
//!
//! Written from setpgid(2) and kill(2) only: the child is started with
//! `process_group(0)` (it calls `setpgid(0, 0)` before `exec`, so its
//! group id is its pid); a signal sent to the negative pid reaches every
//! member of the group; signal 0 to the group checks only whether a
//! member is left (`ESRCH` when none is). A member that makes a session
//! or a group of its own leaves this one; under a unit the cgroup still
//! holds it.

use std::process::{Child, ExitStatus};
use std::time::{Duration, Instant};

use rustix::process::{kill_process_group, test_kill_process_group, Pid, Signal};

/// How often a child or its group is looked at while waiting.
pub const POLL: Duration = Duration::from_millis(50);

/// The group of `child` (its pid, as it was started with
/// `process_group(0)`).
fn group_of(child: &Child) -> Option<Pid> {
    i32::try_from(child.id()).ok().and_then(Pid::from_raw)
}

/// Whether a member of the group `pgid` is left. An error other than
/// `ESRCH` counts as one left (closing side).
pub fn group_alive(pgid: Pid) -> bool {
    !matches!(test_kill_process_group(pgid), Err(rustix::io::Errno::SRCH))
}

/// Wait for `child` to end, at most until `deadline`. `Ok(None)` when it
/// is still running then.
pub fn wait_until(child: &mut Child, deadline: Instant) -> std::io::Result<Option<ExitStatus>> {
    loop {
        if let Some(st) = child.try_wait()? {
            return Ok(Some(st));
        }
        let now = Instant::now();
        if now >= deadline {
            return Ok(None);
        }
        std::thread::sleep(POLL.min(deadline - now));
    }
}

/// After `child` ended (reaped): whether a member of its group was
/// still there. If so the group is stopped as [`stop_group`] does (no
/// grace, up to `gone` for it to be gone); the caller then fails with a
/// word of its own, as something the child started outlived it.
pub fn left_behind(child: &mut Child, gone: Duration) -> bool {
    let Some(g) = group_of(child) else {
        return false;
    };
    if !group_alive(g) {
        return false;
    }
    stop_group(child, Duration::ZERO, gone);
    true
}

/// Stop `child` and its process group: `SIGTERM` to the group, up to
/// `grace` for the child to end, then `SIGKILL` to the group, the child
/// reaped, and up to `gone` for every member of the group to be gone.
/// Returns whether the group is gone (`false`: a member was still there
/// at the end of the bounded wait). A zero `grace` sends `SIGKILL` at
/// once.
pub fn stop_group(child: &mut Child, grace: Duration, gone: Duration) -> bool {
    let pgid = group_of(child);
    if let Some(g) = pgid {
        if !grace.is_zero() {
            let _ = kill_process_group(g, Signal::Term);
            let _ = wait_until(child, Instant::now() + grace);
        }
        let _ = kill_process_group(g, Signal::Kill);
    }
    // The child itself, in case the group could not be named.
    let _ = child.kill();
    let _ = wait_until(child, Instant::now() + gone);
    let Some(g) = pgid else {
        return false;
    };
    let deadline = Instant::now() + gone;
    loop {
        if !group_alive(g) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        let _ = kill_process_group(g, Signal::Kill);
        std::thread::sleep(POLL);
    }
}

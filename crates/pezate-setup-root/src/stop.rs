// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Stopping every unprivileged child before the root screen, so that no
//! unprivileged process can draw on the terminal while root asks.
//!
//! There is no PID namespace in v0.5.0, so one round is: SIGKILL every
//! child the launcher started; run the sweeper (`pezate-setup-lower
//! sweep`, lowered to `pezate-setup`, which sends `kill(-1, SIGKILL)`:
//! kill(2) sends it to every process the caller may signal, that is of
//! its own uid, except itself and init); wait
//! with `waitpid` until `ECHILD` (the launcher is the child subreaper, so
//! descendants whose parent died were handed to it and are waited for
//! too); then count the `pezate-setup` processes in `/proc`. Up to
//! [`crate::STOP_ROUNDS`] rounds; if one is still there, the answer is
//! `setup_child_survived` and the caller writes nothing.

use crate::account::SetupUser;

/// The steps of one round, so that tests can fake them.
pub trait Stopper {
    /// SIGKILL every child this launcher started (errors ignored).
    fn kill_known(&mut self);
    /// Run the sweeper, lowered to the already checked `user`, to its
    /// end. Errors are ignored: the count decides.
    fn sweep(&mut self, user: SetupUser);
    /// Wait for children until `ECHILD`, for at most
    /// [`crate::REAP_TIMEOUT`]. `Err` when the time ran out or `waitpid`
    /// failed otherwise.
    fn reap_all(&mut self) -> Result<(), ()>;
    /// The number of processes with `uid` as any of their user ids.
    /// `Err` when `/proc` could not be read.
    fn remaining(&mut self, uid: u32) -> Result<usize, ()>;
}

/// Kill, sweep, wait and count until nothing is left.
pub fn stop_all<S: Stopper + ?Sized>(s: &mut S, user: SetupUser) -> Result<(), &'static str> {
    for _ in 0..crate::STOP_ROUNDS {
        s.kill_known();
        s.sweep(user);
        let reaped = s.reap_all();
        if reaped.is_ok() && s.remaining(user.uid) == Ok(0) {
            return Ok(());
        }
    }
    Err("setup_child_survived")
}

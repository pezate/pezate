// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The real [`Exec`] of the setup entry: execve(2) through
//! `std::os::unix::process::CommandExt::exec`, which replaces this
//! process (nothing waits for sudo). Standard input, output and error are
//! inherited; std opens every other descriptor close-on-exec, and sudo
//! closes descriptors above 2 by default (sudo(8), `-C`).

use std::ffi::OsString;
use std::os::unix::process::CommandExt;
use std::path::Path;

use crate::setup::Exec;

/// Executes for real. Used only by `main`.
#[derive(Debug, Default)]
pub struct RealExec;

impl Exec for RealExec {
    fn exec(
        &mut self,
        program: &Path,
        args: &[&str],
        env: &[(&'static str, OsString)],
    ) -> std::io::Error {
        std::process::Command::new(program)
            .args(args)
            .env_clear()
            .envs(env.iter().map(|(k, v)| (k, v)))
            .exec()
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `/usr/libexec/pezate/pezate-setup-draw`: started by
//! `pezate-setup-root` only, after every other part of the setup was
//! stopped. See the library documentation. It writes to the launcher
//! only. The exit status is 0 (it was ready until the launcher closed
//! the socket), 1 (it said why it cannot draw) or 2 (anything else).

use std::io;
use std::os::fd::AsFd;
use std::path::Path;
use std::process::ExitCode;

fn main() -> ExitCode {
    // First, before anything is read: not dumpable, no core file. The
    // launcher sends the terminal only after /proc agrees.
    if pezate_setup_draw::harden().is_err() {
        return ExitCode::from(2);
    }
    let names: Vec<std::ffi::OsString> = std::env::vars_os().map(|(n, _)| n).collect();
    let term = std::env::var("TERM").ok();
    let stdin = io::stdin();
    let stdout = io::stdout();
    ExitCode::from(pezate_setup_draw::run(
        std::env::args_os().len().saturating_sub(1),
        &names,
        term.as_deref(),
        Path::new("/proc"),
        stdin.as_fd(),
        stdout.as_fd(),
    ))
}

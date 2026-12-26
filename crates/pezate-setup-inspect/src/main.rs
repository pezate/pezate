// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `/usr/libexec/pezate/pezate-setup-inspect`: started by
//! `pezate-setup-root` (through `pezate-setup-lower`) only. Takes no
//! argument, reads no environment variable, prints the facts
//! (`pezate-setup-facts/1`, see the library documentation) on stdout and
//! nothing else. Exit status: 0 written, 1 the write failed, 2 bad usage
//! (an argument, or stdout a terminal), 3 hardening failed, 4 the
//! document could not be rendered.

use std::io::{IsTerminal, Write};
use std::path::Path;
use std::process::ExitCode;

fn harden() -> Result<(), ()> {
    use rustix::process::DumpableBehavior;
    // execve(2) set the dumpable attribute back to 1; the other parts of
    // the setup run as the same user.
    rustix::process::set_dumpable_behavior(DumpableBehavior::NotDumpable).map_err(|_| ())?;
    match rustix::process::dumpable_behavior() {
        Ok(DumpableBehavior::NotDumpable) => Ok(()),
        _ => Err(()),
    }
}

fn main() -> ExitCode {
    if harden().is_err() {
        return ExitCode::from(3);
    }
    if std::env::args_os().nth(1).is_some() || std::io::stdout().is_terminal() {
        return ExitCode::from(2);
    }
    let facts = pezate_setup_inspect::collect(Path::new("/"));
    let Ok(bytes) = pezate_setup_inspect::render(&facts) else {
        return ExitCode::from(4);
    };
    let mut out = std::io::stdout().lock();
    if out.write_all(&bytes).and_then(|()| out.flush()).is_err() {
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

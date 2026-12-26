// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `pezate-runner <plan_id>_<N>`: started only by the unit
//! `pezate-runner@<plan_id>_<N>.service` (see the library documentation).
//! Reads no environment variable. Prints one journal line to stderr;
//! exits with the status of its code.

use std::io::Write;
use std::process::ExitCode;

use pezate_runner::codes;
use pezate_runner::real::RealHost;

fn main() -> ExitCode {
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    let Some(mut host) = RealHost::new() else {
        let _ = writeln!(
            std::io::stderr(),
            "<3>pezate-runner code={}",
            codes::RUNNER_STORE_UNHEALTHY
        );
        return ExitCode::from(codes::exit_code(codes::RUNNER_STORE_UNHEALTHY));
    };
    // The executor's package format, as the executor itself sets it.
    let out = pezate_runner::run(&args, &mut host, pezate_pkgver::Format::Deb);
    let _ = writeln!(std::io::stderr(), "{}", out.journal_line());
    ExitCode::from(out.exit_code())
}

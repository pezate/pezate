// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `pezate-healthcheck <profile>`: run one health-check profile and exit
//! 0 (passed), 1 (the check failed) or 2 (bad profile or setup). Started
//! only by `pezate-healthcheck@<profile>.service` or
//! `pezate-healthcheck-net@<profile>.service`; see the library
//! documentation for the profile format.

use std::process::ExitCode;

use pezate_healthcheck::{EXIT_SETUP, HTTP_TIMEOUT, NET_ENV, PROFILE_DIR};

mod http;
mod https;
mod launch;

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let (Some(profile), None) = (args.next(), args.next()) else {
        eprintln!("usage: pezate-healthcheck <profile>");
        return ExitCode::from(EXIT_SETUP);
    };
    let Some(profile) = profile.to_str() else {
        eprintln!("pezate-healthcheck: refused: bad_profile_name");
        return ExitCode::from(EXIT_SETUP);
    };
    let setup = launch::Setup {
        dir: PROFILE_DIR.into(),
        owner: 0,
        unit_net: std::env::var_os(NET_ENV),
        euid: rustix::process::geteuid().as_raw(),
        timeout: HTTP_TIMEOUT,
    };
    ExitCode::from(launch::run(&setup, profile))
}

#[cfg(test)]
mod https_tests;
#[cfg(test)]
mod launch_tests;

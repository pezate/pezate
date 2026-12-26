// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Running one profile: the checks on where the launcher runs, then the
//! command, the HTTP check or the HTTPS check.
//!
//! A failed check prints [`fail_line`]: one reason of
//! [`pezate_healthcheck::reason::FAIL_REASONS`] and, at most, numbers the
//! launcher chose (an HTTP status, an exit status or signal number). The
//! command's own output goes to the journal as the command wrote it; it is
//! never part of that line.

use std::ffi::OsString;
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use pezate_healthcheck::reason::fail_line;
use pezate_healthcheck::{
    is_profile_name, load, read_ca_file, Check, HttpCheck, Tls, COMMAND_PATH, EXIT_FAIL, EXIT_PASS,
    EXIT_SETUP,
};

use crate::{http, https};

/// Where the launcher runs, read by `main` and injected by the tests.
#[derive(Debug, Clone)]
pub struct Setup {
    /// The profile directory (`PROFILE_DIR`).
    pub dir: PathBuf,
    /// Who must own the directory and the profile (root, 0).
    pub owner: u32,
    /// The value of `NET_ENV`.
    pub unit_net: Option<OsString>,
    /// The effective user id.
    pub euid: u32,
    /// The deadline of an HTTP or HTTPS check (`HTTP_TIMEOUT`).
    pub timeout: std::time::Duration,
}

fn setup_error(profile: &str, code: &str) -> u8 {
    eprintln!("pezate-healthcheck: {profile}: refused: {code}");
    EXIT_SETUP
}

/// Run `profile` and return the exit status.
pub fn run(setup: &Setup, profile: &str) -> u8 {
    if !is_profile_name(profile) {
        return setup_error("-", "bad_profile_name");
    }
    // Under DynamicUser this is never root; as root a command would run
    // with every right.
    if setup.euid == 0 {
        return setup_error(profile, "running_as_root");
    }
    let unit_net = match setup.unit_net.as_ref().and_then(|v| v.to_str()) {
        Some("1") => true,
        Some("0") => false,
        _ => return setup_error(profile, "unit_net_unset"),
    };
    let check = match load(&setup.dir, setup.owner, profile) {
        Ok(c) => c,
        Err(code) => return setup_error(profile, code),
    };
    if check.net() != unit_net {
        return setup_error(profile, "net_does_not_match_unit");
    }
    match check {
        Check::Command(argv) => run_command(profile, &argv),
        Check::Http(h) => match &h.tls {
            None => report_http(profile, &h, http::status(&h, setup.timeout)),
            Some(tls) => run_https(setup, profile, &h, tls),
        },
    }
}

fn run_command(profile: &str, argv: &[String]) -> u8 {
    let Some((program, args)) = argv.split_first() else {
        return setup_error(profile, "empty_command");
    };
    let status = Command::new(program)
        .args(args)
        .env_clear()
        .env("PATH", COMMAND_PATH)
        .current_dir("/")
        .stdin(Stdio::null())
        .status();
    match status {
        Ok(s) if s.success() => {
            eprintln!("pezate-healthcheck: {profile}: passed");
            EXIT_PASS
        }
        Ok(s) => {
            eprintln!(
                "{}",
                fail_line(profile, "command_failed", Some(&command_detail(s)))
            );
            EXIT_FAIL
        }
        Err(_) => setup_error(profile, "command_not_started"),
    }
}

/// The detail of a command that failed: its exit status or the signal
/// that ended it, as numbers.
pub(crate) fn command_detail(s: std::process::ExitStatus) -> String {
    match (s.code(), s.signal()) {
        (Some(c), _) => format!("exit status {c}"),
        (None, Some(n)) => format!("signal {n}"),
        (None, None) => "no exit status".to_string(),
    }
}

/// The CA file, if any, read by the profile's rules (owned by `owner`),
/// then one GET over TLS. A bad CA file is a setup error, not a failed
/// check.
fn run_https(setup: &Setup, profile: &str, h: &HttpCheck, tls: &Tls) -> u8 {
    let pem = match tls {
        Tls::Name {
            ca_file: Some(p), ..
        } => match read_ca_file(&setup.dir, p, setup.owner) {
            Ok(pem) => Some(pem),
            Err(code) => return setup_error(profile, code),
        },
        _ => None,
    };
    let v = match https::verifier(tls, pem.as_deref()) {
        Ok(v) => v,
        Err(code) => return setup_error(profile, code),
    };
    report_http(profile, h, https::status(h, &v, setup.timeout))
}

fn report_http(profile: &str, h: &HttpCheck, result: Result<u16, &'static str>) -> u8 {
    match result {
        Ok(code) if code == h.expect_status => {
            eprintln!("pezate-healthcheck: {profile}: passed: HTTP {code}");
            EXIT_PASS
        }
        Ok(code) => {
            let detail = format!("HTTP {code}, expected {}", h.expect_status);
            eprintln!("{}", fail_line(profile, "unexpected_status", Some(&detail)));
            EXIT_FAIL
        }
        Err(code) => {
            // Only a code of the fixed list is printed (`check_failed`
            // otherwise), never an error's own text.
            eprintln!("{}", fail_line(profile, code, None));
            EXIT_FAIL
        }
    }
}

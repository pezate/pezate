// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `pezate dashboard` without a terminal: the line form once, the exit
//! status of `pezate status`, no wait and no full screen.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use pezate_render::heading::STATUS_PREVIEW;

/// A socket path that does not exist, so the executor cannot be reached.
fn no_socket() -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "pezate-dashboard-no-such-socket-{}",
        std::process::id()
    ))
}

fn pezate(args: &[&str], socket: &std::path::Path, term: Option<&str>) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_pezate"));
    match term {
        Some(t) => command.env("TERM", t),
        None => command.env_remove("TERM"),
    };
    command
        .args(args)
        .arg("--socket")
        .arg(socket)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

#[test]
fn piped_it_prints_the_line_form_once_with_the_status_exit() {
    let socket = no_socket();
    let status = pezate(&["status"], &socket, Some("xterm"));
    for args in [
        &["dashboard"][..],
        &["dashboard", "--plain"],
        &["dashboard", "--interval", "2"],
    ] {
        let start = Instant::now();
        let out = pezate(args, &socket, Some("xterm"));
        // It does not wait for a key nor for a second read.
        assert!(start.elapsed() < Duration::from_secs(60), "{args:?}");
        assert_eq!(out.status.code(), status.status.code(), "{args:?}");
        assert!(!out.status.success());
        let text = String::from_utf8(out.stdout).unwrap();
        assert_eq!(text.lines().next(), Some(STATUS_PREVIEW), "{text}");
        // Never the full screen: no control sequence at all.
        assert!(!text.contains('\x1b'), "{text}");
        assert!(!text.contains("q Quit"), "{text}");
        assert!(!text.contains("80x24"), "{text}");
        let err = String::from_utf8(out.stderr).unwrap();
        assert!(err.contains("cannot connect to the executor"), "{err}");
    }
}

#[test]
fn a_dumb_terminal_type_gives_the_line_form_too() {
    let socket = no_socket();
    for term in [None, Some("dumb"), Some("")] {
        let out = pezate(&["dashboard"], &socket, term);
        let text = String::from_utf8(out.stdout).unwrap();
        assert_eq!(text.lines().next(), Some(STATUS_PREVIEW), "{term:?}");
        assert!(!text.contains('\x1b'));
    }
}

#[test]
fn a_wrong_command_line_is_refused_with_the_usage() {
    let socket = no_socket();
    for args in [
        &["dashboard", "--interval", "1"][..],
        &["dashboard", "--interval", "61"],
        &["dashboard", "--interval"],
        &["dashboard", "--json"],
        &["dashboard", "pp-1"],
        &["dashboard", "--plain", "--plain"],
    ] {
        let out = pezate(args, &socket, Some("xterm"));
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
        let err = String::from_utf8(out.stderr).unwrap();
        assert!(
            err.ends_with(&format!("{}\n", pezate_cli::dashboard::USAGE)),
            "{err}"
        );
    }
}

#[test]
fn a_user_the_socket_refuses_gets_the_status_refusal() {
    // A socket nobody may connect to: connect(2) fails with EACCES, as
    // for a user outside the pezate-admin group. Root is let in anyway.
    if rustix::process::geteuid().is_root() {
        return;
    }
    let dir = std::env::temp_dir().join(format!("pezate-dashboard-refused-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let socket = dir.join("admin.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o000)).unwrap();
    let status = pezate(&["status"], &socket, Some("xterm"));
    let out = pezate(&["dashboard"], &socket, Some("xterm"));
    assert_eq!(out.status.code(), status.status.code());
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(err.contains("permission denied"), "{err}");
    assert!(
        err.contains("is this user in the pezate-admin group?"),
        "{err}"
    );
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(!text.contains("== Waiting for approval =="), "{text}");
    drop(_listener);
    let _ = std::fs::remove_dir_all(&dir);
}

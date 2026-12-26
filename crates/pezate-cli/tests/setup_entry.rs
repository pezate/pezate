// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The setup entry against the root launcher it executes, and the
//! command run without a terminal (so it never reaches sudo).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::ffi::OsString;
use std::process::{Command, Stdio};

use pezate_cli::setup;

#[test]
fn the_language_values_are_the_launchers() {
    assert_eq!(setup::LANGS, pezate_setup_root::args::LANGS);
    for l in setup::LANGS {
        // What the launcher receives after sudo's `--`: its own path is
        // argv[0], the language the one argument.
        let args = setup::sudo_args(l);
        assert_eq!(args[2], setup::SETUP_ROOT);
        let after: Vec<OsString> = args[3..].iter().map(OsString::from).collect();
        assert_eq!(pezate_setup_root::args::parse(&after), Ok(*l));
    }
}

#[test]
fn the_fixed_line_and_term_rule_are_the_launchers() {
    assert_eq!(
        setup::ALREADY_DONE_LINE,
        pezate_setup_root::ALREADY_DONE_LINE
    );
    for t in [
        "",
        "xterm",
        "a b",
        "x\u{1b}",
        "vt100+x",
        &"x".repeat(64),
        &"x".repeat(65),
    ] {
        assert_eq!(
            setup::term_ok(t),
            pezate_setup_root::args::term_ok(t),
            "{t:?}"
        );
    }
    assert_eq!(setup::MARKER, pezate_setup_root::Paths::production().marker);
}

#[test]
fn the_entry_statuses_are_not_the_launchers() {
    for (_, n) in pezate_setup_root::CODES {
        assert_ne!(*n, setup::EXIT_SETUP_NEEDED);
        assert_ne!(*n, setup::EXIT_SETUP_ALREADY_DONE);
    }
    assert_eq!(pezate_setup_root::exit_code("setup_already_done"), 24);
}

fn run(args: &[&str]) -> (Option<i32>, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_pezate"))
        .args(args)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    (
        out.status.code(),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

/// Whether this test host has the done mark (the entry looks at the real
/// path).
fn done() -> bool {
    setup::marker(std::path::Path::new(setup::MARKER), 0) == setup::Mark::Done
}

#[test]
fn without_a_terminal_sudo_is_never_run() {
    let (code, out, err) = run(&[]);
    if done() {
        assert_eq!(code, Some(2));
        assert!(err.starts_with("pezate: no command\nusage:"), "{err}");
    } else {
        assert_eq!(code, Some(i32::from(setup::EXIT_SETUP_NEEDED)));
        assert_eq!(err, format!("{}\n", setup::NOT_A_TERMINAL_LINE));
        assert_eq!(out, "");
    }
    let (code, out, err) = run(&["setup"]);
    if done() {
        assert_eq!(code, Some(i32::from(setup::EXIT_SETUP_ALREADY_DONE)));
        assert_eq!(out, format!("{}\n", setup::ALREADY_DONE_LINE));
    } else {
        assert_eq!(code, Some(i32::from(setup::EXIT_SETUP_NEEDED)));
        assert_eq!(err, format!("{}\n", setup::NOT_A_TERMINAL_LINE));
    }
}

#[test]
fn setup_takes_no_arguments() {
    for args in [&["setup", "en"][..], &["setup", "--socket", "x"][..]] {
        let (code, _, err) = run(args);
        assert_eq!(code, Some(2), "{args:?}");
        assert!(
            err.starts_with("pezate: setup takes no arguments\nusage:"),
            "{err}"
        );
    }
}

#[test]
fn setup_after_an_option_exits_2_with_the_usage() {
    for args in [&["--socket", "x", "setup"][..], &["--json", "setup"][..]] {
        let (code, out, err) = run(args);
        assert_eq!(code, Some(2), "{args:?}");
        assert_eq!(out, "");
        assert!(
            err.starts_with("pezate: setup takes no arguments\nusage:"),
            "{err}"
        );
    }
}

#[test]
fn other_arguments_are_as_before() {
    // `--help` is an unknown command: the usage text and status 1.
    let (code, _, err) = run(&["--help"]);
    assert_eq!(code, Some(1));
    assert!(err.starts_with("pezate: usage:"), "{err}");
    assert!(err.contains("\n  pezate setup\n"), "{err}");
}

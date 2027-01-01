// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `pezate help`: the usage text, a blank line, then how to set up,
//! upgrade and remove pezate; `pezate --help` stays the usage alone.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::process::Command;

fn pezate(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_pezate"))
        .args(args)
        .env_clear()
        // English whatever language file the person running the tests
        // has.
        .env("LC_ALL", "C")
        .output()
        .unwrap()
}

#[test]
fn help_prints_the_usage_then_the_three_parts_and_succeeds() {
    // As a normal user, with no executor socket anywhere.
    let out = pezate(&["help"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stderr.is_empty());
    let text = String::from_utf8(out.stdout).unwrap();
    let more = format!("\n\n{}\n", pezate_cli::help::MORE);
    let usage = text.strip_suffix(&more).expect("ends with the three parts");
    assert!(usage.starts_with("usage:\n"), "{usage}");
    assert!(usage.lines().any(|l| l == "  pezate help"), "{usage}");
    assert_eq!(text, pezate_cli::help::text(usage));
    // --help is the usage alone, on standard error, as before (an unknown
    // command: not a success).
    let dash = pezate(&["--help"]);
    assert!(!dash.status.success());
    let err = String::from_utf8(dash.stderr).unwrap();
    assert!(err.ends_with(&format!("{usage}\n")), "{err}");
    assert!(!err.contains("Set up:"));
    assert!(dash.stdout.is_empty());
}

#[test]
fn help_with_arguments_is_refused() {
    for args in [&["help", "x"][..], &["help", "--json"]] {
        let out = pezate(args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty());
    }
}

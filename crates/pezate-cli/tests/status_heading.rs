// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `pezate status` for a person starts with the fixed preview heading,
//! also when the executor cannot be reached; `--json` never has it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::process::Command;

use pezate_render::heading::STATUS_PREVIEW;

/// A socket path that does not exist, so the executor cannot be reached.
fn no_socket() -> std::path::PathBuf {
    std::env::temp_dir().join(format!("pezate-no-such-socket-{}", std::process::id()))
}

fn status(args: &[&str]) -> std::process::Output {
    let socket = no_socket();
    Command::new(env!("CARGO_BIN_EXE_pezate"))
        .arg("status")
        .args(args)
        .arg("--socket")
        .arg(&socket)
        .output()
        .unwrap()
}

#[test]
fn the_heading_is_first_while_the_executor_is_unreachable() {
    for args in [&[][..], &["pp-1"][..]] {
        let out = status(args);
        assert!(!out.status.success());
        let text = String::from_utf8(out.stdout).unwrap();
        assert_eq!(text.lines().next(), Some(STATUS_PREVIEW), "{text}");
        assert_eq!(text.matches(STATUS_PREVIEW).count(), 1);
        let err = String::from_utf8(out.stderr).unwrap();
        assert!(!err.contains(STATUS_PREVIEW));
    }
}

#[test]
fn the_json_has_no_heading() {
    let out = status(&["--json"]);
    let text = String::from_utf8(out.stdout).unwrap();
    assert_eq!(text.lines().count(), 1, "{text}");
    assert!(text.starts_with('{') && !text.contains("Preview"), "{text}");
    let out = status(&["pp-1", "--json"]);
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(!text.contains("Preview"), "{text}");
}

#[test]
fn an_invalid_plan_id_prints_nothing() {
    let out = status(&["bad id"]);
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `pezate --version`: one line, the version and the commit only.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::process::Command;

#[test]
fn version_prints_one_line_and_succeeds() {
    let out = Command::new(env!("CARGO_BIN_EXE_pezate"))
        .arg("--version")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(out.stderr.is_empty());
    let text = String::from_utf8(out.stdout).unwrap();
    assert_eq!(text, format!("{}\n", pezate_cli::version()));
    let line = text.trim_end();
    let base = format!("pezate {}", env!("CARGO_PKG_VERSION"));
    let ok = line == base
        || line
            .strip_prefix(&format!("{base} (preview, "))
            .is_some_and(|r| {
                r.len() == 13 && r.ends_with(')') && r[..12].bytes().all(|b| b.is_ascii_hexdigit())
            });
    assert!(ok, "{line}");
}

#[test]
fn version_with_more_arguments_is_refused() {
    let out = Command::new(env!("CARGO_BIN_EXE_pezate"))
        .args(["--version", "status"])
        .output()
        .unwrap();
    assert!(!out.status.success());
}

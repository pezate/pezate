// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The binary's arguments: `--busy` alone gives one line and a matching
//! exit status, on whatever this machine has at the fixed path (refused
//! as root); anything else is refused before the daemon starts.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_pezated-exec");

/// The effective uid, as the binary reads it (the owner of /proc/self).
fn euid() -> u32 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self").unwrap().uid()
}

#[test]
fn busy_prints_one_line_with_its_exit_status() {
    let out = Command::new(BIN)
        .arg("--busy")
        .env_clear()
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    if euid() == 0 {
        // Refused before anything is read: root reads the marker.
        assert_eq!(out.status.code(), Some(3));
        assert!(text.is_empty(), "{text:?}");
        let err = String::from_utf8(out.stderr).unwrap();
        assert!(err.contains("busy_as_root: refused"), "{err}");
        return;
    }
    assert!(
        text.ends_with('\n') && text.lines().count() == 1,
        "{text:?}"
    );
    let line = text.trim_end();
    let want = if line == "idle" {
        0
    } else if line.starts_with("busy pp-") && line.split(' ').count() == 3 {
        1
    } else if line.starts_with("unreadable ") && line.split(' ').count() == 2 {
        2
    } else {
        panic!("unexpected line {line:?}")
    };
    assert_eq!(out.status.code(), Some(want), "{line}");
}

#[test]
fn other_arguments_are_refused() {
    for args in [
        &["--bsuy"][..],
        &["--busy", "x"],
        &["busy"],
        &["--busy", "--busy"],
    ] {
        let out = Command::new(BIN).args(args).env_clear().output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
        let err = String::from_utf8(out.stderr).unwrap();
        assert!(err.contains("bad_arguments"), "{err}");
    }
}

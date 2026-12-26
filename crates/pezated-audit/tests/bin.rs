// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The binary: arguments, the audit log, and the exit status when the
//! executor cannot be reached.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tmp(name: &str) -> Dir {
    let d = std::env::temp_dir().join(format!("pezated-audit-bin-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
    Dir(d)
}

fn audit(dir: &Path, args: &[&str]) -> Output {
    let log = dir.join("audit.jsonl");
    let genesis = dir.join("audit.genesis");
    let socket = dir.join("missing.sock");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_pezated-audit"));
    cmd.arg("--audit-log")
        .arg(&log)
        .arg("--audit-genesis")
        .arg(&genesis)
        .arg("--socket")
        .arg(&socket)
        .args(args)
        .env_remove("PEZATE_AUDIT_AI")
        .env_remove("PEZATE_AUDIT_RECORDINGS")
        .env_remove("PEZATE_AUDIT_RECORDINGS_OWNER");
    cmd.output().unwrap()
}

fn events(dir: &Path) -> Vec<String> {
    std::fs::read_to_string(dir.join("audit.jsonl"))
        .unwrap_or_default()
        .lines()
        .map(|l| {
            let v: serde_json::Value = serde_json::from_str(l).unwrap();
            v["event"].as_str().unwrap().to_string()
        })
        .collect()
}

#[test]
fn bad_setup_is_exit_1_and_writes_no_log() {
    let d = tmp("setup");
    let rec = d.0.join("rec");
    std::fs::create_dir(&rec).unwrap();
    let rec = rec.to_str().unwrap();
    for args in [
        vec!["--ai", "model"],
        vec!["--ai", "recorded"],
        vec!["--ai", "none", "--recordings", rec],
        vec!["--recordings", rec],
        vec![
            "--ai",
            "recorded",
            "--recordings",
            rec,
            "--recordings-owner",
            "-1",
        ],
        vec![
            "--ai",
            "recorded",
            "--recordings",
            rec,
            "--recordings-owner",
            "x",
        ],
        vec!["--bogus", "1"],
        vec!["--ai"],
        vec!["none"],
    ] {
        let out = audit(&d.0, &args);
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        assert!(!d.0.join("audit.jsonl").exists(), "{args:?}");
    }
}

#[test]
fn an_unreachable_executor_is_exit_3_and_logged() {
    let d = tmp("down");
    let out = audit(&d.0, &[]);
    assert_eq!(out.status.code(), Some(3));
    assert_eq!(
        events(&d.0),
        ["audit_genesis_created", "audit_started", "send_failed"]
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!err.contains("recorded answers"), "{err}");
    // A second run continues the same log.
    let out = audit(&d.0, &["--ai", "none"]);
    assert_eq!(out.status.code(), Some(3));
    assert_eq!(events(&d.0).len(), 5);
}

#[test]
fn recorded_answers_are_announced_once() {
    let d = tmp("recorded");
    let rec = d.0.join("rec");
    std::fs::create_dir(&rec).unwrap();
    let out = audit(
        &d.0,
        &["--ai", "recorded", "--recordings", rec.to_str().unwrap()],
    );
    assert_eq!(out.status.code(), Some(3));
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        err.matches("recorded answers are in use").count(),
        1,
        "{err}"
    );
    assert_eq!(
        events(&d.0),
        [
            "audit_genesis_created",
            "audit_started",
            "recorded_answers_in_use",
            "send_failed"
        ]
    );
}

#[test]
fn a_log_without_its_genesis_is_exit_1() {
    let d = tmp("genesis");
    assert_eq!(audit(&d.0, &[]).status.code(), Some(3));
    std::fs::remove_file(d.0.join("audit.genesis")).unwrap();
    let out = audit(&d.0, &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("genesis_missing"));
}

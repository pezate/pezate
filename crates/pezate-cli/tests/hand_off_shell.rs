// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The shell files `pezate hand-off` writes for file steps parse as bash
//! (`bash -n`, bash(1): read commands but do not execute them). Nothing
//! is run: the files hard-code root as the owner of what they write, so
//! they are only parsed here. Skipped where there is no bash.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::Write as _;
use std::process::{Command, Stdio};

use pezate_ipc::hand_off::HandOffFetched;
use pezate_plan_model::{self as plan, FileStep, Procedure, Step, UnitAction, UnitStep};

const CFG: &[u8] = b"[allow]\nfile_paths = [\"/etc/app\"]\n";

fn fetched() -> HandOffFetched {
    let p = Procedure {
        schema: plan::SCHEMA.into(),
        plan_id: "pp-1".into(),
        host_id: "0123456789abcdef0123456789abcdef".into(),
        created_at: "2026-11-21T03:00:00Z".into(),
        expires_at: "2026-11-22T03:00:00Z".into(),
        inventory_hash: format!("sha256:{}", "a".repeat(64)),
        steps: vec![
            Step::Snapshot {},
            Step::File(FileStep {
                path: "/etc/app/app.conf".into(),
                before_sha256: Some(plan::hash_bytes(b"old\n")),
                content: "new\n".into(),
            }),
            Step::File(FileStep {
                path: "/etc/app/new.conf".into(),
                before_sha256: None,
                content: "fresh".into(),
            }),
            Step::Unit(UnitStep {
                action: UnitAction::Restart,
                name: "nginx.service".into(),
            }),
        ],
        explain: None,
        notices_incomplete: false,
        osv_upstream_old_hours: None,
        affected_not_planned: None,
        fixed_unverified: Vec::new(),
        to_replaced: Vec::new(),
    };
    let bytes = String::from_utf8(plan::canonical(&p).unwrap()).unwrap();
    HandOffFetched {
        plan_id: p.plan_id.clone(),
        plan_hash: plan::hash_bytes(bytes.as_bytes()),
        plan: bytes,
        scripts: vec![],
        format: "deb".into(),
        reasons: vec!["executor_cannot_write".into()],
        causes: vec!["file_step_needs_helper".into()],
        details: vec![],
        outside_scope: vec![],
        new_packages: vec![],
        config_sha256: Some(plan::config_hash::sha256(CFG)),
        stored_at: "2026-11-21T03:00:05Z".into(),
        expires_at: p.expires_at.clone(),
    }
}

#[test]
fn the_file_step_files_parse_as_bash() {
    let files = pezate_cli::hand_off::build(&fetched(), "pp-1", Some(CFG)).unwrap();
    for f in ["run.sh", "step-1.sh", "step-2.sh", "undo-1.sh", "undo-2.sh"] {
        let child = Command::new("bash")
            .arg("-n")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn();
        let Ok(mut child) = child else {
            eprintln!("skipped: no bash here");
            return;
        };
        child
            .stdin
            .take()
            .unwrap()
            .write_all(files.file(f).unwrap())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "{f}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

/// What a person sees on the screen when a file step reaches its
/// question: the line that prints the notice, run by bash alone, gives
/// the sentence word for word (its apostrophe included).
#[test]
fn a_file_step_prints_the_notice_word_for_word() {
    use pezate_render::heading::HAND_OFF_FILE_STEP_NOTICE as NOTICE;
    let files = pezate_cli::hand_off::build(&fetched(), "pp-1", Some(CFG)).unwrap();
    for f in ["step-1.sh", "step-2.sh"] {
        let text = String::from_utf8(files.file(f).unwrap().to_vec()).unwrap();
        let printed: Vec<&str> = text
            .lines()
            .filter(|l| l.starts_with("printf") && l.contains(NOTICE))
            .collect();
        assert_eq!(printed.len(), 1, "{f}");
        let out = Command::new("bash")
            .args(["--norc", "--noprofile", "-c", printed[0]])
            .env_remove("BASH_ENV")
            .env_remove("ENV")
            .output();
        let Ok(out) = out else {
            eprintln!("skipped: no bash here");
            return;
        };
        assert!(out.status.success(), "{f}");
        assert_eq!(
            String::from_utf8(out.stdout).unwrap(),
            format!("{NOTICE}\n")
        );
    }
    // The unit step's file never holds it.
    let unit = String::from_utf8(files.file("step-3.sh").unwrap().to_vec()).unwrap();
    assert!(!unit.contains(NOTICE));
}

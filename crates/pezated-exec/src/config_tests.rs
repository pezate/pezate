// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The configuration file as the daemon reads it: the rule
//! `root:root 0644`, never a secret; the hash and time of the
//! configuration loaded, in `status`; a `submit` made from another
//! configuration (`config_stale`); and the file read again just before a
//! run, which only narrows.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use pezate_ipc::{AdminRequest, AuditRequest, ErrorBody, PlanRequest, State};
use pezate_plan_model::{self as plan, FileStep, Step};

use crate::server::Kind;
use crate::tests::{
    approve, call, env, procedure, procedure_with, state_of, status, submit, wait_for, Env, CLOCK,
    HEAD,
};

fn config(e: &Env) -> std::path::PathBuf {
    e.root.join("etc/pezate.toml")
}

/// Replace the configuration, keeping it `0644` (as `put` in an editor
/// that writes in place would).
/// The `[host]` table of the fixtures (a host declared PL1, where
/// procedures apply) is put first.
fn write_config(e: &Env, bytes: &[u8]) {
    write_raw_config(e, &with_host(bytes));
}

/// `bytes` after the fixtures' `[host]` table.
fn with_host(bytes: &[u8]) -> Vec<u8> {
    crate::tests::with_host_pl1(bytes)
}

/// Replace the configuration with exactly `bytes`, keeping it `0644`.
fn write_raw_config(e: &Env, bytes: &[u8]) {
    std::fs::write(config(e), bytes).unwrap();
    chmod(&config(e), 0o644);
}

fn chmod(p: &Path, mode: u32) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn status_reports_the_configuration_loaded_at_start() {
    let e = env("cfg-status");
    let bytes = b"[allow]\nfile_paths = [\"/etc/app\"]\n";
    write_config(&e, bytes);
    let d = e.start();
    let s = status(&d);
    let want = pezate_plan_model::config_hash::sha256(&with_host(bytes));
    assert_eq!(s.config_sha256.as_deref(), Some(want.as_str()));
    assert_eq!(s.config_loaded_at.as_deref(), Some(CLOCK));
    // A change on disk is not loaded: status still gives the start's, so
    // a client can tell (executor_config_stale).
    write_config(&e, b"[allow]\nfile_paths = [\"/etc/other\"]\n");
    assert_eq!(status(&d).config_sha256.as_deref(), Some(want.as_str()));
    // In the log too.
    let start = e
        .log_lines()
        .into_iter()
        .find(|l| l["event"] == "daemon_start")
        .unwrap();
    assert_eq!(start["data"]["config_sha256"], want);
    d.stop().unwrap();
    // A missing file: the defaults, hashed as empty bytes.
    std::fs::remove_file(config(&e)).unwrap();
    let d = e.start();
    assert_eq!(
        status(&d).config_sha256,
        Some(pezate_plan_model::hash_bytes(b""))
    );
    d.stop().unwrap();
}

/// An `[ai]` table that an older version accepted and the analyzer's
/// rules refuse on every line. One file, shared by the tests of
/// pezate-config (which check that each line is refused), the executor,
/// the root rollback helper and the notifier (which must still load it).
const ODD_AI: &str = include_str!("../../pezate-config/tests/fixtures/odd-ai.toml");

/// The executor never reads `[ai]`: an old or odd value there never
/// stops it, so a restart still rolls back a running plan.
#[test]
fn start_accepts_old_and_odd_ai_values() {
    let e = env("cfg-odd-ai");
    let text = format!("{ODD_AI}[allow]\nfile_paths = [\"/etc/app\"]\n");
    write_config(&e, text.as_bytes());
    let d = e.start();
    let want = pezate_plan_model::config_hash::sha256(&with_host(text.as_bytes()));
    assert_eq!(status(&d).config_sha256.as_deref(), Some(want.as_str()));
    d.stop().unwrap();
}

#[test]
fn start_refuses_a_configuration_others_cannot_read() {
    for mode in [0o640, 0o600, 0o604] {
        let e = env("cfg-mode");
        chmod(&config(&e), mode);
        let err = e.try_start().err().unwrap();
        assert_eq!(err.code, "config_not_world_readable", "{mode:o}");
        assert_eq!(err.exit_code(), 4);
    }
    // 0644 and 0444 start.
    for mode in [0o644, 0o444] {
        let e = env("cfg-mode-ok");
        chmod(&config(&e), mode);
        e.start().stop().unwrap();
    }
}

#[test]
fn start_refuses_a_group_other_than_the_configured_one() {
    let mut e = env("cfg-group");
    // In production the group is root's; any other is refused, the
    // executor's own group (the old way for a secret) included.
    e.opts.config_group = e.opts.config_group.wrapping_add(1);
    let err = e.try_start().err().unwrap();
    assert_eq!(
        (err.code, err.detail),
        ("config_invalid", Some("config_wrong_group"))
    );
}

#[test]
fn start_refuses_a_secret_in_the_configuration() {
    let e = env("cfg-secret");
    write_config(
        &e,
        b"[notify]\nslack_webhook = \"https://hooks.example.invalid/x\"\n",
    );
    let err = e.try_start().err().unwrap();
    assert_eq!(
        (err.code, err.detail),
        ("config_invalid", Some("secret_in_config"))
    );
    // Not even as root:<group> 0640, the old way.
    chmod(&config(&e), 0o640);
    assert_eq!(
        e.try_start().err().unwrap().code,
        "config_not_world_readable"
    );
}

fn submit_line(bytes: &[u8], config_sha256: Option<String>) -> PlanRequest {
    PlanRequest::Submit {
        plan: String::from_utf8(bytes.to_vec()).unwrap(),
        planner_audit_head: HEAD.into(),
        scripts: vec![],
        config_sha256,
        planner_audit_genesis: None,
    }
}

#[test]
fn a_submit_made_from_another_configuration_is_config_stale() {
    let e = env("cfg-stale");
    let d = e.start();
    let host_id = status(&d).host_id;
    let ours = status(&d).config_sha256.unwrap();
    let theirs = pezate_plan_model::config_hash::sha256(b"[allow]\nfile_paths = [\"/etc/app\"]\n");
    // A file step the executor's (empty) allow list refuses: with
    // another hash the reason is config_stale, not path_not_allowed.
    let file = Step::File(FileStep {
        path: "/etc/app/x.conf".into(),
        before_sha256: None,
        content: "x".into(),
    });
    let bytes = procedure_with(&host_id, "pp-1", "openssl", vec![file]);
    let r: Result<pezate_ipc::Empty, ErrorBody> =
        call(&d, Kind::Plan, &submit_line(&bytes, Some(theirs.clone())));
    assert_eq!(r.unwrap_err().code, "config_stale");
    let r: Result<pezate_ipc::Empty, ErrorBody> =
        call(&d, Kind::Plan, &submit_line(&bytes, Some(ours.clone())));
    assert_eq!(r.unwrap_err().code, "path_not_allowed");
    let r: Result<pezate_ipc::Empty, ErrorBody> = call(&d, Kind::Plan, &submit_line(&bytes, None));
    assert_eq!(r.unwrap_err().code, "path_not_allowed");
    assert_eq!(state_of(&d, "pp-1"), None);
    // The log names both hashes for config_stale only.
    let refused: Vec<serde_json::Value> = e
        .log_lines()
        .into_iter()
        .filter(|l| l["event"] == "plan_refused")
        .collect();
    assert_eq!(refused.len(), 3);
    assert_eq!(refused[0]["data"]["code"], "config_stale");
    assert_eq!(refused[0]["data"]["config_sha256"], theirs);
    assert_eq!(refused[0]["data"]["executor_config_sha256"], ours);
    assert_eq!(refused[1]["data"]["code"], "path_not_allowed");
    assert!(refused[1]["data"].get("config_sha256").is_none());
    // A plan it allows, with its own hash, is accepted.
    let ok = procedure(&host_id, "pp-2", "openssl");
    let _: pezate_ipc::Empty = call(&d, Kind::Plan, &submit_line(&ok, Some(ours))).unwrap();
    assert_eq!(state_of(&d, "pp-2"), Some(State::Pending));
    d.stop().unwrap();
}

/// Submit a file step under `/etc/app`, give the auditor's result and
/// approve it while paused; the configuration allows `/etc/app`.
fn approved_file_step(tag: &str) -> (Env, crate::Daemon) {
    let e = env(tag);
    write_config(&e, b"[allow]\nfile_paths = [\"/etc/app\", \"/srv\"]\n");
    let d = e.start();
    let _: pezate_ipc::Empty = call(&d, Kind::Admin, &AdminRequest::Pause {}).unwrap();
    let host_id = status(&d).host_id;
    let file = Step::File(FileStep {
        path: "/etc/app/x.conf".into(),
        before_sha256: None,
        content: "x".into(),
    });
    let bytes = procedure_with(&host_id, "pp-1", "openssl", vec![file]);
    let _: pezate_ipc::Empty = call(&d, Kind::Plan, &submit_line(&bytes, None)).unwrap();
    let _: pezate_ipc::Empty = call(
        &d,
        Kind::Audit,
        &AuditRequest::Result {
            plan_id: "pp-1".into(),
            plan_hash: plan::hash_bytes(&bytes),
            outcome: pezate_ipc::AuditOutcome::NoLevelBSteps,
            reason: None,
            marks: vec![],
            request_sha256: None,
            answer_sha256: None,
        },
    )
    .unwrap();
    assert_eq!(approve(&d, &e.key, "pp-1"), State::Approved);
    (e, d)
}

fn resume_and_wait(e: &Env, d: &crate::Daemon) -> pezate_ipc::PlanStatus {
    let _: pezate_ipc::Empty = call(d, Kind::Admin, &AdminRequest::Resume {}).unwrap();
    wait_for("invalid", || state_of(d, "pp-1") == Some(State::Invalid));
    assert!(e.seen.lock().unwrap().log.is_empty(), "nothing ran");
    crate::tests::list(d).into_iter().next().unwrap()
}

#[test]
fn narrowing_on_disk_stops_an_approved_run_without_a_restart() {
    let (e, d) = approved_file_step("cfg-narrow");
    // The administrator narrows the list; the executor is not restarted.
    // Another file than the one loaded: refused as stale, before
    // the intersection is reached.
    write_config(&e, b"[allow]\nfile_paths = [\"/srv\"]\n");
    let p = resume_and_wait(&e, &d);
    assert_eq!(p.reason.as_deref(), Some("executor_config_stale"));
    // The status still shows the start's configuration.
    let s = status(&d);
    assert_ne!(
        s.config_sha256,
        Some(pezate_plan_model::config_hash::sha256(
            b"[allow]\nfile_paths = [\"/srv\"]\n"
        ))
    );
    d.stop().unwrap();
}

#[test]
fn a_configuration_unreadable_at_run_refuses_the_run() {
    type Break = fn(&Env);
    let cases: [(&str, Break); 3] = [
        ("cfg-gone", |e| std::fs::remove_file(config(e)).unwrap()),
        ("cfg-0640", |e| chmod(&config(e), 0o640)),
        ("cfg-bad", |e| write_config(e, b"[nope]\n")),
    ];
    for (tag, broken) in cases {
        let (e, d) = approved_file_step(tag);
        broken(&e);
        let p = resume_and_wait(&e, &d);
        assert_eq!(
            p.reason.as_deref(),
            Some("config_unreadable_at_run"),
            "{tag}"
        );
        d.stop().unwrap();
    }
}

#[test]
fn widening_on_disk_is_not_taken_without_a_restart() {
    let e = env("cfg-widen");
    let d = e.start();
    // Allowed only after the start: still refused at V1.
    write_config(&e, b"[allow]\nfile_paths = [\"/etc/app\"]\n");
    let host_id = status(&d).host_id;
    let file = Step::File(FileStep {
        path: "/etc/app/x.conf".into(),
        before_sha256: None,
        content: "x".into(),
    });
    let bytes = procedure_with(&host_id, "pp-1", "openssl", vec![file]);
    let r: Result<pezate_ipc::Empty, ErrorBody> = call(&d, Kind::Plan, &submit_line(&bytes, None));
    assert_eq!(r.unwrap_err().code, "path_not_allowed");
    d.stop().unwrap();
    // The package-only plans of the other tests run with the file read
    // again (the defaults allow them): see `submit`.
    let e = env("cfg-plain");
    let d = e.start();
    submit(&d, "pp-1", "openssl");
    assert_eq!(state_of(&d, "pp-1"), Some(State::Pending));
    d.stop().unwrap();
}

/// `allow.packages` is read from the file: a package step outside it is
/// refused when it arrives, and a package taken out of it before a
/// restart stops the approved run before step 0.
#[test]
fn the_package_allow_list_is_read_from_the_file() {
    let e = env("cfg-pkg");
    let only =
        |p: &str| format!("[host]\nprotection_level = \"PL1\"\n[allow]\npackages = [\"{p}\"]\n");
    write_raw_config(&e, only("openssl").as_bytes());
    let d = e.start();
    let _: pezate_ipc::Empty = call(&d, Kind::Admin, &AdminRequest::Pause {}).unwrap();
    let host_id = status(&d).host_id;
    let other = procedure(&host_id, "pp-2", "zlib1g");
    let r: Result<pezate_ipc::Empty, ErrorBody> = call(&d, Kind::Plan, &submit_line(&other, None));
    assert_eq!(r.unwrap_err().code, "package_not_allowed");
    assert_eq!(state_of(&d, "pp-2"), None);
    let bytes = procedure(&host_id, "pp-1", "openssl");
    let _: pezate_ipc::Empty = call(&d, Kind::Plan, &submit_line(&bytes, None)).unwrap();
    let _: pezate_ipc::Empty = call(
        &d,
        Kind::Audit,
        &AuditRequest::Result {
            plan_id: "pp-1".into(),
            plan_hash: plan::hash_bytes(&bytes),
            outcome: pezate_ipc::AuditOutcome::NoLevelBSteps,
            reason: None,
            marks: vec![],
            request_sha256: None,
            answer_sha256: None,
        },
    )
    .unwrap();
    assert_eq!(approve(&d, &e.key, "pp-1"), State::Approved);
    d.stop().unwrap();
    // Started again with a list that no longer names openssl.
    write_raw_config(&e, only("zlib1g").as_bytes());
    let d = e.start();
    let p = resume_and_wait(&e, &d);
    assert_eq!(p.reason.as_deref(), Some("package_not_allowed"));
    d.stop().unwrap();
}

/// The old key `snapshot.allow_without_snapshot` refuses
/// the start as `replaced_key`, whatever its value, with the hint that
/// names `backend = "none"`; it is never read as `none`.
#[test]
fn start_refuses_the_replaced_key() {
    let e = env("cfg-replaced");
    for v in ["true", "false"] {
        write_config(
            &e,
            format!("[snapshot]\nallow_without_snapshot = {v}\n").as_bytes(),
        );
        let err = e.try_start().err().unwrap();
        assert_eq!(
            (err.code, err.detail, err.field),
            (
                "config_invalid",
                Some(pezate_config::REPLACED_KEY),
                Some("snapshot.allow_without_snapshot")
            ),
            "{v}"
        );
        let line = err.to_string();
        assert!(
            line.starts_with(
                "config_invalid (replaced_key, field snapshot.allow_without_snapshot): "
            ),
            "{line}"
        );
        assert!(line.ends_with(pezate_config::REPLACED_KEYS[0].1), "{line}");
    }
}

/// The start refuses an approval setting this version does not support
/// as `not_supported`, naming the field and giving its hint; the daemon
/// never drops it and runs as `manual`.
fn assert_start_refuses_not_supported(name: &str, text: &str, field: &'static str) {
    let e = env(name);
    write_config(&e, text.as_bytes());
    let err = e.try_start().err().unwrap();
    assert_eq!(
        (err.code, err.detail, err.field),
        (
            "config_invalid",
            Some(pezate_config::NOT_SUPPORTED),
            Some(field)
        ),
        "{text}"
    );
    let hint = pezate_config::NOT_SUPPORTED_SETTINGS
        .iter()
        .find(|s| s.field == field)
        .expect("listed")
        .hint;
    assert_eq!(err.hint, Some(hint));
    let line = err.to_string();
    assert_eq!(
        line,
        format!("config_invalid (not_supported, field {field}): {hint}")
    );
}

#[test]
fn start_refuses_the_dry_run_mode() {
    assert_start_refuses_not_supported(
        "cfg-dry-run",
        "[approval]\nmode = \"dry-run\"\n",
        "approval.mode",
    );
}

#[test]
fn start_refuses_a_maintenance_window() {
    assert_start_refuses_not_supported(
        "cfg-window",
        "[approval]\nmaintenance_window = \"Sun 03:00-05:00\"\n",
        "approval.maintenance_window",
    );
}

#[test]
fn the_start_error_names_the_field_and_the_hint() {
    let e = env("cfg-hint");
    write_config(
        &e,
        b"[notify]\nslack_webhook = \"https://hooks.example.invalid/x\"\n",
    );
    let err = e.try_start().err().unwrap();
    let line = err.to_string();
    assert!(
        line.starts_with("config_invalid (secret_in_config"),
        "{line}"
    );
    let field = err.field.expect("a field");
    assert!(line.contains(field), "{line}");
    assert!(
        line.ends_with(&format!(": {}", pezate_config::SECRET_IN_CONFIG_HINT)),
        "{line}"
    );
    assert!(line.is_ascii());
    // A field without a hint: no colon part.
    write_config(&e, b"[notify]\njournal = 3\n");
    let err = e.try_start().err().unwrap();
    let line = err.to_string();
    assert_eq!(err.code, "config_invalid");
    assert!(line.starts_with("config_invalid ("), "{line}");
    assert_eq!(err.hint, None);
    if let Some(field) = err.field {
        assert!(line.contains(&format!("field {field})")), "{line}");
    }
    assert!(!line.contains(": "), "{line}");
}

/// The file on disk is compared with the one
/// loaded at start, by its sha256, just before step 0. Writing
/// `backend = "none"`, or any unrelated line, without a restart refuses
/// the approved run before its snapshot; the same bytes written again
/// run.
#[test]
fn a_configuration_changed_on_disk_is_executor_config_stale_at_run() {
    let start = b"[allow]\nfile_paths = [\"/etc/app\", \"/srv\"]\n";
    let cases: [(&str, &[u8]); 3] = [
        (
            "cfg-none",
            b"[allow]\nfile_paths = [\"/etc/app\", \"/srv\"]\n[snapshot]\nbackend = \"none\"\n",
        ),
        (
            "cfg-unrelated",
            b"[allow]\nfile_paths = [\"/etc/app\", \"/srv\"]\n[notify]\njournal = false\n",
        ),
        (
            "cfg-comment",
            b"# edited\n[allow]\nfile_paths = [\"/etc/app\", \"/srv\"]\n",
        ),
    ];
    for (tag, bytes) in cases {
        let (e, d) = approved_file_step(tag);
        write_config(&e, bytes);
        let p = resume_and_wait(&e, &d);
        assert_eq!(p.reason.as_deref(), Some("executor_config_stale"), "{tag}");
        assert!(
            !e.seen.lock().unwrap().log.iter().any(|l| l == "snapshot"),
            "{tag}: no snapshot"
        );
        d.stop().unwrap();
    }
    // The very bytes loaded, written again: not stale.
    let (e, d) = approved_file_step("cfg-same");
    write_config(&e, start);
    let _: pezate_ipc::Empty = call(&d, Kind::Admin, &AdminRequest::Resume {}).unwrap();
    wait_for("ran", || state_of(&d, "pp-1") != Some(State::Approved));
    let p = crate::tests::list(&d).into_iter().next().unwrap();
    assert_ne!(p.reason.as_deref(), Some("executor_config_stale"));
    d.stop().unwrap();
}

#[test]
fn a_refused_stop_of_a_protected_unit_names_the_unit_in_the_log() {
    let e = env("protected-stop");
    write_config(&e, b"[allow]\nunits = [\"ssh.service\"]\n");
    let d = e.start();
    let host_id = status(&d).host_id;
    let stop = Step::Unit(plan::UnitStep {
        action: plan::UnitAction::Stop,
        name: "ssh.service".into(),
    });
    let bytes = procedure_with(&host_id, "pp-1", "openssl", vec![stop]);
    let r: Result<pezate_ipc::Empty, ErrorBody> = call(&d, Kind::Plan, &submit_line(&bytes, None));
    assert_eq!(r.unwrap_err().code, pezate_exec::STOP_OF_PROTECTED_UNIT);
    assert_eq!(state_of(&d, "pp-1"), None);
    let refused: Vec<serde_json::Value> = e
        .log_lines()
        .into_iter()
        .filter(|l| l["event"] == "plan_refused")
        .collect();
    assert_eq!(refused.len(), 1);
    assert_eq!(refused[0]["data"]["code"], "stop_of_protected_unit");
    assert_eq!(refused[0]["data"]["unit"], "ssh.service");
    d.stop().unwrap();
}

/// `[host] protection_level` in the daemon: pezate applies only on hosts
/// declared PL0 or PL1. Not declared, PL2, PL3, or a value that is not a
/// level (the daemon still starts: no reader stops on it): every submit
/// is refused with `protection_level_not_preview`, logged with the fixed
/// code and the level it is treated as, and `status` says so.
#[test]
fn a_host_not_declared_pl0_or_pl1_refuses_every_submit() {
    for (tag, bytes, code, declared) in [
        ("pl-none", &b""[..], "not_declared", false),
        (
            "pl-2",
            &b"[host]\nprotection_level = \"PL2\"\n"[..],
            "PL2",
            true,
        ),
        (
            "pl-3",
            &b"[host]\nprotection_level = \"PL3\"\n"[..],
            "PL3",
            true,
        ),
        (
            "pl-4",
            &b"[host]\nprotection_level = \"PL4\"\n"[..],
            "invalid",
            false,
        ),
        (
            "pl-low",
            &b"[host]\nprotection_level = \"pl1\"\n"[..],
            "invalid",
            false,
        ),
        (
            "pl-int",
            &b"[host]\nprotection_level = 1\n"[..],
            "invalid",
            false,
        ),
    ] {
        let e = env(tag);
        write_raw_config(&e, bytes);
        let d = e.start();
        let s = status(&d);
        assert_eq!(s.protection_level.as_deref(), Some(code), "{tag}");
        assert!(
            s.warnings
                .contains(&pezate_ipc::warning::PROTECTION_LEVEL_NOT_PREVIEW.to_string()),
            "{tag}"
        );
        let bytes = procedure_with(&s.host_id, "pp-1", "openssl", vec![]);
        let r: Result<pezate_ipc::Empty, ErrorBody> =
            call(&d, Kind::Plan, &submit_line(&bytes, None));
        assert_eq!(
            r.unwrap_err().code,
            pezate_exec::PROTECTION_LEVEL_NOT_PREVIEW,
            "{tag}"
        );
        assert_eq!(state_of(&d, "pp-1"), None);
        let lines = e.log_lines();
        let refused: Vec<&serde_json::Value> = lines
            .iter()
            .filter(|l| l["event"] == "plan_refused")
            .collect();
        assert_eq!(refused.len(), 1, "{tag}");
        let data = &refused[0]["data"];
        assert_eq!(data["protection_level"], code, "{tag}");
        assert_eq!(data["protection_level_declared"], declared, "{tag}");
        let effective = if declared { code } else { "PL2" };
        assert_eq!(data["effective_protection_level"], effective, "{tag}");
        let start = lines.iter().find(|l| l["event"] == "daemon_start").unwrap();
        assert_eq!(start["data"]["protection_level"], code, "{tag}");
        assert!(e.seen.lock().unwrap().log.is_empty(), "{tag}: nothing ran");
        d.stop().unwrap();
    }
}

/// PL0 applies like PL1 (the fixtures' level).
#[test]
fn a_host_declared_pl0_applies() {
    let e = env("pl-0");
    write_raw_config(
        &e,
        b"[host]\nprotection_level = \"PL0\"\n[allow]\npackages = [\"openssl\"]\n",
    );
    let d = e.start();
    let s = status(&d);
    assert_eq!(s.protection_level.as_deref(), Some("PL0"));
    assert!(s.warnings.is_empty(), "{:?}", s.warnings);
    submit(&d, "pp-1", "openssl");
    assert_eq!(approve(&d, &e.key, "pp-1"), State::Approved);
    crate::tests::wait_done(&e, &d, &["pp-1"]);
    d.stop().unwrap();
}

/// The declaration rewritten after approval (PL1 to PL3, no restart) is
/// stopped at V2 by the start-time configuration hash
/// (`executor_config_stale`) before the snapshot.
#[test]
fn a_declaration_rewritten_after_approval_is_executor_config_stale() {
    let (e, d) = approved_file_step("pl-rewrite");
    let loaded = std::fs::read(config(&e)).unwrap();
    let text = String::from_utf8(loaded).unwrap();
    assert!(text.contains("protection_level = \"PL1\""));
    write_raw_config(&e, text.replace("\"PL1\"", "\"PL3\"").as_bytes());
    let p = resume_and_wait(&e, &d);
    assert_eq!(p.reason.as_deref(), Some("executor_config_stale"));
    assert!(
        !e.seen.lock().unwrap().log.iter().any(|l| l == "snapshot"),
        "no snapshot"
    );
    // The status still shows what was loaded at start.
    assert_eq!(status(&d).protection_level.as_deref(), Some("PL1"));
    d.stop().unwrap();
}

/// A stop whose unit was seen, in its own signals, to end `failed` (and
/// was released at once, so the check after it reads a plain pass): the
/// step passes as before, the unit is marked `unit_stopped_failed` in
/// `status`, and both the stop and the check after it are logged as
/// `check_marks` with the mark. Without the signal: no mark, no event.
#[test]
fn a_stop_seen_to_end_failed_is_marked_and_logged() {
    use pezate_exec_host::systemd_actions::StopEnd;
    for seen in [true, false] {
        let e = env(if seen { "stop-failed" } else { "stop-plain" });
        let text = with_host(b"[allow]\nunits = [\"legacy-ftp.service\"]\n");
        write_raw_config(&e, &text);
        crate::tests::write_polkit_applied(&e.opts.config_dir, &text);
        {
            let mut s = e.seen.lock().unwrap();
            s.units_pass = true;
            s.stop_end = seen.then_some(StopEnd {
                active_state: "failed",
                result: Some("exit-code"),
            });
        }
        let d = e.start();
        let steps = vec![
            Step::Unit(plan::UnitStep {
                action: plan::UnitAction::Stop,
                name: "legacy-ftp.service".into(),
            }),
            Step::Check(plan::CheckStep {
                kind: plan::CheckKind::UnitInactive,
                name: Some("legacy-ftp.service".into()),
                port: None,
                url: None,
                expect: None,
                profile: None,
            }),
        ];
        crate::tests::submit_with(&d, "pp-1", "openssl", steps);
        assert_eq!(approve(&d, &e.key, "pp-1"), State::Approved);
        wait_for("verifying", || {
            state_of(&d, "pp-1") == Some(State::Verifying)
        });
        let p = crate::tests::list(&d).into_iter().next().unwrap();
        assert_eq!(p.reason, None);
        let marks: Vec<_> = status(&d)
            .plans
            .into_iter()
            .find(|p| p.plan_id == "pp-1")
            .unwrap()
            .check_marks;
        d.stop().unwrap();
        let lines = e.log_lines();
        let got = crate::verify_tests::events(&lines, crate::event_kind::CHECK_MARKS);
        if !seen {
            assert!(marks.is_empty());
            assert!(got.is_empty());
            continue;
        }
        assert_eq!(
            marks,
            [pezate_ipc::CheckMarks {
                unit: "legacy-ftp.service".into(),
                marks: vec!["unit_stopped_failed".into()],
                processes_read: None,
            }]
        );
        assert_eq!(got.len(), 2);
        let stop = &got[0]["data"];
        assert_eq!(stop["check"], "unit_stop");
        assert_eq!(stop["unit"], "legacy-ftp.service");
        assert_eq!(stop["marks"], serde_json::json!(["unit_stopped_failed"]));
        assert_eq!(stop["active_state"], "failed");
        assert_eq!(stop["result"], "exit-code");
        assert!(plan::is_sha256(stop["plan_hash"].as_str().unwrap()));
        let check = &got[1]["data"];
        assert_eq!(check["check"], "unit_inactive");
        assert_eq!(check["marks"], serde_json::json!(["unit_stopped_failed"]));
        assert!(check.get("active_state").is_none());
    }
}

/// The stop mark needs no `unit_inactive` check of the unit: a stop seen
/// to end `failed` is marked and logged by itself.
#[test]
fn a_stop_seen_to_end_failed_is_marked_without_a_unit_inactive_check() {
    use pezate_exec_host::systemd_actions::StopEnd;
    let e = env("stop-failed-unchecked");
    let text = with_host(b"[allow]\nunits = [\"legacy-ftp.service\"]\n");
    write_raw_config(&e, &text);
    crate::tests::write_polkit_applied(&e.opts.config_dir, &text);
    {
        let mut s = e.seen.lock().unwrap();
        s.units_pass = true;
        s.stop_end = Some(StopEnd {
            active_state: "failed",
            result: Some("exit-code"),
        });
    }
    let d = e.start();
    let steps = vec![Step::Unit(plan::UnitStep {
        action: plan::UnitAction::Stop,
        name: "legacy-ftp.service".into(),
    })];
    crate::tests::submit_with(&d, "pp-1", "openssl", steps);
    assert_eq!(approve(&d, &e.key, "pp-1"), State::Approved);
    wait_for("verifying", || {
        state_of(&d, "pp-1") == Some(State::Verifying)
    });
    let marks = status(&d)
        .plans
        .into_iter()
        .find(|p| p.plan_id == "pp-1")
        .unwrap()
        .check_marks;
    d.stop().unwrap();
    assert_eq!(
        marks,
        [pezate_ipc::CheckMarks {
            unit: "legacy-ftp.service".into(),
            marks: vec!["unit_stopped_failed".into()],
            processes_read: None,
        }]
    );
    let lines = e.log_lines();
    let got = crate::verify_tests::events(&lines, crate::event_kind::CHECK_MARKS);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0]["data"]["check"], "unit_stop");
}

/// The marks the executor keeps and the inner host's are merged in the
/// fixed order; a word outside the list is dropped.
#[test]
fn kept_marks_are_merged_in_order() {
    use crate::dhost::merge_marks;
    assert_eq!(
        merge_marks(&["unit_can_be_triggered"], &["unit_stopped_failed"]),
        ["unit_stopped_failed", "unit_can_be_triggered"]
    );
    assert_eq!(
        merge_marks(&["unit_stopped_failed", "x"], &["unit_stopped_failed"]),
        ["unit_stopped_failed"]
    );
    assert!(merge_marks(&[], &[]).is_empty());
}

/// The audit lines of `kind`.
fn events(e: &Env, kind: &str) -> Vec<serde_json::Value> {
    e.log_lines()
        .into_iter()
        .filter(|l| l["event"] == kind)
        .collect()
}

/// The protective settings at each start: the first start records them
/// only; a lowered protection level is logged and serious; a raised one is
/// logged only; an unchanged one gives nothing; other settings lowered
/// give one `config_lowered`. Each change is logged once.
#[test]
fn protective_settings_are_compared_with_the_previous_start() {
    let pl = |l: &str| format!("[host]\nprotection_level = \"{l}\"\n").into_bytes();
    let e = env("cfg-watch");
    write_raw_config(&e, &pl("PL1"));
    // First start: a baseline only.
    let d = e.start();
    d.stop().unwrap();
    assert!(events(&e, "protection_level_changed").is_empty());
    assert!(events(&e, "config_lowered").is_empty());
    // Unchanged: nothing. The plain restart writes only what every start
    // with a saved state writes (restore_started proves the log and the
    // state can be written before a restore, here with no plan).
    let before = e.log_lines().len();
    let d = e.start();
    d.stop().unwrap();
    let restart: Vec<String> = e.log_lines()[before..]
        .iter()
        .map(|l| l["event"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        restart,
        [
            "restore_started",
            "daemon_start",
            "state_placement",
            "polkit_applied_check",
            "daemon_stop"
        ]
    );
    assert_eq!(e.log_lines()[before]["data"]["plans"], 0);
    assert!(events(&e, "protection_level_changed").is_empty());
    // Lowered: the event, lowered.
    write_raw_config(&e, &pl("PL0"));
    let d = e.start();
    d.stop().unwrap();
    let got = events(&e, "protection_level_changed");
    assert_eq!(got.len(), 1);
    let data = &got[0]["data"];
    assert_eq!(data["before"], "PL1");
    assert_eq!(data["after"], "PL0");
    assert_eq!(data["lowered"], true);
    assert_eq!(
        data["config_sha256"],
        pezate_plan_model::config_hash::sha256(&pl("PL0"))
    );
    // After daemon_start, as the table says.
    let lines = e.log_lines();
    let pos = |k: &str| lines.iter().rposition(|l| l["event"] == k).unwrap();
    assert!(pos("daemon_start") < pos("protection_level_changed"));
    // Recorded: the next start with the same file logs nothing more.
    let d = e.start();
    d.stop().unwrap();
    assert_eq!(events(&e, "protection_level_changed").len(), 1);
    // Raised: the event, not lowered.
    write_raw_config(&e, &pl("PL2"));
    let d = e.start();
    d.stop().unwrap();
    let got = events(&e, "protection_level_changed");
    assert_eq!(got.len(), 2);
    assert_eq!(got[1]["data"]["before"], "PL0");
    assert_eq!(got[1]["data"]["after"], "PL2");
    assert_eq!(got[1]["data"]["lowered"], false);
    assert!(events(&e, "config_lowered").is_empty());
    // Other settings lowered, the level unchanged.
    let mut bytes = pl("PL2");
    bytes.extend_from_slice(b"[rollback]\nmode = \"manual\"\n");
    write_raw_config(&e, &bytes);
    let d = e.start();
    d.stop().unwrap();
    assert_eq!(events(&e, "protection_level_changed").len(), 2);
    let got = events(&e, "config_lowered");
    assert_eq!(got.len(), 1);
    assert_eq!(
        got[0]["data"]["changes"],
        serde_json::json!([{"field": "rollback.mode", "before": "auto", "after": "manual"}])
    );
}

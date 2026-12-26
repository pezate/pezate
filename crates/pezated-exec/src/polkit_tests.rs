// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The polkit rules check: `/etc/pezate/polkit-applied` against the
//! configuration the daemon loaded.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use pezate_ipc::{warning, AdminRequest, Empty, State};
use serde_json::Value;

use crate::server::Kind;
use crate::tests::{
    approve, call, env, list, state_of, status, submit, try_approve, wait_done, wait_for,
    write_polkit_applied, Env,
};

const NOT_APPLIED: &str = warning::POLKIT_RULES_NOT_APPLIED;
const OUTDATED: &str = warning::POLKIT_RULES_OUTDATED;

fn record(e: &Env) -> std::path::PathBuf {
    e.root
        .join("etc")
        .join(pezate_config::applied::APPLIED_NAME)
}

fn put(p: &Path, bytes: &[u8]) {
    std::fs::write(p, bytes).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o644)).unwrap();
}

/// The `polkit_applied_check` events, in order.
fn checks(e: &Env) -> Vec<Value> {
    e.log_lines()
        .into_iter()
        .filter(|l| l["event"] == crate::event_kind::POLKIT_APPLIED_CHECK)
        .map(|l| l["data"].clone())
        .collect()
}

/// Refused approvals, by code.
fn refusals(e: &Env) -> Vec<String> {
    e.log_lines()
        .into_iter()
        .filter(|l| l["event"] == crate::event_kind::REQUEST_REFUSED)
        .map(|l| l["data"]["code"].as_str().unwrap().to_string())
        .collect()
}

/// The daemon is up and answers; approvals are refused with `code`.
fn refuses_approvals(e: &Env, code: &str, detail: &str) {
    let d = e.start();
    let s = status(&d);
    assert_eq!(s.warnings, [code]);
    submit(&d, "pp-1", "openssl");
    submit(&d, "pp-2", "zlib1g");
    assert_eq!(list(&d).len(), 2);
    let err = try_approve(&d, &e.key, "pp-1").unwrap_err();
    assert_eq!(err.code, code);
    assert_eq!(state_of(&d, "pp-1"), Some(State::Pending));
    // Reject still works.
    let _: Empty = call(
        &d,
        Kind::Admin,
        &AdminRequest::Reject {
            plan_id: "pp-2".into(),
            reason: "no".into(),
        },
    )
    .unwrap();
    assert_eq!(state_of(&d, "pp-2"), Some(State::Rejected));
    d.stop().unwrap();
    assert_eq!(refusals(e), [code]);
    let c = checks(e);
    assert_eq!(c.len(), 1, "{c:?}");
    assert_eq!(c[0]["op"], "start");
    assert_eq!(c[0]["applied"], false);
    assert_eq!(c[0]["blocked"], code);
    assert_eq!(c[0]["detail"], detail);
}

#[test]
fn a_missing_record_refuses_approvals_and_the_daemon_still_answers() {
    let e = env("pk-missing");
    std::fs::remove_file(record(&e)).unwrap();
    refuses_approvals(&e, NOT_APPLIED, "not_found");
}

#[test]
fn an_invalid_record_refuses_approvals() {
    let e = env("pk-invalid");
    put(&record(&e), b"pezate-polkit-applied: 1\n");
    refuses_approvals(&e, NOT_APPLIED, "bad_polkit_applied");
}

#[test]
fn a_record_others_can_write_is_not_read() {
    let e = env("pk-mode");
    std::fs::set_permissions(record(&e), std::fs::Permissions::from_mode(0o666)).unwrap();
    refuses_approvals(&e, NOT_APPLIED, "writable_by_others");
}

#[test]
fn a_unit_added_to_the_configuration_is_a_mismatch() {
    let e = env("pk-unit");
    // The record is for the empty configuration; the daemon loads one
    // more unit.
    put(
        &e.root.join("etc/pezate.toml"),
        b"[host]\nprotection_level = \"PL1\"\n[allow]\nunits = [\"nginx.service\"]\npackages = [\"openssl\", \"zlib1g\", \"libfoo\"]\n",
    );
    refuses_approvals(&e, OUTDATED, "rules_input_mismatch");
}

#[test]
fn another_template_version_is_a_mismatch() {
    let e = env("pk-template");
    let text = std::fs::read_to_string(record(&e)).unwrap();
    let other = format!(
        "template-version: {}",
        pezate_config::applied::TEMPLATE_VERSION + 1
    );
    let text = text.replace(
        &format!(
            "template-version: {}",
            pezate_config::applied::TEMPLATE_VERSION
        ),
        &other,
    );
    put(&record(&e), text.as_bytes());
    refuses_approvals(&e, OUTDATED, "template_version_mismatch");
}

/// The record an older build left (format 1, template version 2) when
/// the upgrade's `pezate-config-apply --only-if-unchanged` declined to
/// rewrite it (the configuration was edited and not applied): the
/// executor of the new build treats the rules as outdated and refuses
/// approvals.
#[test]
fn a_record_left_by_an_older_build_is_outdated() {
    let e = env("pk-format1");
    let cfg = pezate_config::parse(b"").unwrap();
    let old_input = pezate_config::applied::config_input_sha256(&cfg).unwrap();
    let text = format!(
        "pezate-polkit-applied: 1\ntemplate-version: 2\nrules-input-sha256: {old_input}\n\
         rules-sha256: {}\napplied-at: 1700000000\n",
        pezate_plan_model::hash_bytes(b"old rules")
    );
    put(&record(&e), text.as_bytes());
    refuses_approvals(&e, OUTDATED, "template_version_mismatch");
}

/// Same configuration and template version, but rules filled with
/// another stop list (as a build with another protected-stop list would
/// have): outdated.
#[test]
fn another_stop_list_is_a_mismatch() {
    let e = env("pk-stop");
    let toml = b"[host]\nprotection_level = \"PL1\"\n[allow]\nunits = [\"nginx.service\"]\npackages = [\"openssl\", \"zlib1g\", \"libfoo\"]\n";
    put(&e.root.join("etc/pezate.toml"), toml);
    let cfg = pezate_config::parse(toml).unwrap();
    let units = &cfg.allow.units;
    assert_eq!(pezate_config::applied::stop_units(units), *units);
    let other = pezate_config::applied::rules_input(units, &[], &[]).unwrap();
    let rec = pezate_config::applied::PolkitApplied {
        template_version: pezate_config::applied::TEMPLATE_VERSION,
        rules_input_sha256: pezate_plan_model::hash_bytes(other.as_bytes()),
        config_input_sha256: pezate_config::applied::config_input_sha256(&cfg).unwrap(),
        rules_sha256: pezate_plan_model::hash_bytes(b"rules"),
        applied_at: 1_795_000_000,
        rules_dir_owner: None,
    };
    put(&record(&e), rec.render().as_bytes());
    refuses_approvals(&e, OUTDATED, "rules_input_mismatch");
}

#[test]
fn a_comment_only_change_still_matches() {
    let e = env("pk-comment");
    put(
        &e.root.join("etc/pezate.toml"),
        b"# edited by hand\n[host]\nprotection_level = \"PL1\"\n[approval]\nmode = \"manual\"\n[allow]\npackages = [\"openssl\", \"zlib1g\", \"libfoo\"]\n",
    );
    let d = e.start();
    assert!(status(&d).warnings.is_empty());
    submit(&d, "pp-1", "openssl");
    assert_eq!(approve(&d, &e.key, "pp-1"), State::Approved);
    wait_done(&e, &d, &["pp-1"]);
    d.stop().unwrap();
    let c = checks(&e);
    assert_eq!(c.len(), 1, "{c:?}");
    assert_eq!(c[0]["applied"], true);
    assert_eq!(c[0]["blocked"], Value::Null);
    assert_eq!(c[0]["detail"], Value::Null);
}

#[test]
fn applying_later_needs_no_restart_and_is_logged_on_change_only() {
    let e = env("pk-later");
    std::fs::remove_file(record(&e)).unwrap();
    let d = e.start();
    submit(&d, "pp-1", "openssl");
    for _ in 0..3 {
        assert_eq!(
            try_approve(&d, &e.key, "pp-1").unwrap_err().code,
            NOT_APPLIED
        );
    }
    // Root runs pezate-config-apply.
    write_polkit_applied(&e.root.join("etc"), b"");
    assert_eq!(approve(&d, &e.key, "pp-1"), State::Approved);
    wait_done(&e, &d, &["pp-1"]);
    assert!(status(&d).warnings.is_empty());
    d.stop().unwrap();
    // The start, then the one change; the repeated refusals log no check.
    let c = checks(&e);
    assert_eq!(c.len(), 2, "{c:?}");
    assert_eq!(
        (c[0]["op"].as_str(), c[0]["applied"].as_bool()),
        (Some("start"), Some(false))
    );
    assert_eq!(
        (c[1]["op"].as_str(), c[1]["applied"].as_bool()),
        (Some("request"), Some(true))
    );
    // The same refusal again within the minute is only counted.
    assert_eq!(refusals(&e), [NOT_APPLIED]);
}

#[test]
fn an_approved_plan_does_not_start_while_not_applied() {
    let mut e = env("pk-waits");
    e.opts.rules_recheck = Duration::from_millis(50);
    let d = e.start();
    let _: Empty = call(&d, Kind::Admin, &AdminRequest::Pause {}).unwrap();
    submit(&d, "pp-1", "openssl");
    assert_eq!(approve(&d, &e.key, "pp-1"), State::Approved);
    // The record goes away while the approved plan waits.
    std::fs::remove_file(record(&e)).unwrap();
    let _: Empty = call(&d, Kind::Admin, &AdminRequest::Resume {}).unwrap();
    wait_for("warning", || status(&d).warnings == [NOT_APPLIED]);
    // Several idle rechecks: still approved, nothing logged again.
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(state_of(&d, "pp-1"), Some(State::Approved));
    assert_eq!(checks(&e).len(), 2);
    // Applied again: it runs with no request and no restart.
    write_polkit_applied(&e.root.join("etc"), b"");
    wait_done(&e, &d, &["pp-1"]);
    wait_for("no warning", || status(&d).warnings.is_empty());
    d.stop().unwrap();
    let c = checks(&e);
    assert_eq!(c.len(), 3, "{c:?}");
    assert_eq!(c[1]["op"], "run");
    assert_eq!(c[1]["applied"], false);
    // Found by the idle recheck, or by the look before a run that follows
    // it at once when the record lands between the two: either way with
    // no request (`list` and `status` are answered from the cache).
    assert!(c[2]["op"] == "recheck" || c[2]["op"] == "run", "{c:?}");
    assert_eq!(c[2]["applied"], true);
}

/// The idle recheck while blocked is not put off by a shorter periodic
/// wait: with automatic approval asked for, the policy is read again on
/// every short poll, and the rules applied later are still found within
/// the recheck interval, with no request and no restart.
#[test]
fn the_recheck_runs_although_a_shorter_wait_is_active() {
    let mut e = env("pk-short-wait");
    e.opts.rules_recheck = Duration::from_millis(200);
    let etc = e.root.join("etc");
    let toml = b"[host]\nprotection_level = \"PL0\"\n\n[approval]\nmode = \"auto-low-risk\"\n";
    put(&etc.join("pezate.toml"), toml);
    std::fs::remove_file(record(&e)).unwrap();
    let d = e.start();
    assert!(status(&d).warnings.contains(&NOT_APPLIED.to_string()));
    write_polkit_applied(&etc, toml);
    let t = std::time::Instant::now();
    while status(&d).warnings.contains(&NOT_APPLIED.to_string()) {
        assert!(
            t.elapsed() < Duration::from_secs(10),
            "the rules were not looked at again"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    d.stop().unwrap();
    let c = checks(&e);
    assert_eq!(c.len(), 2, "{c:?}");
    assert_eq!(c[1]["op"], "recheck");
    assert_eq!(c[1]["applied"], true);
}

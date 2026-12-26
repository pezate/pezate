// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `signers.d` read again before each signature is verified, without a
//! restart: a key removed is refused at once, a key
//! added is accepted at once, an unreadable directory refuses, and the
//! audit log names the fingerprints that changed (never the keys).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use pezate_ipc::State;
use serde_json::Value;

use crate::tests::{approve, env, state_of, status, submit, try_approve, wait_done, Env, Key};

fn key_file(e: &Env, name: &str) -> PathBuf {
    e.root.join("etc/signers.d").join(name)
}

fn put_key(e: &Env, name: &str, k: &Key) {
    let p = key_file(e, name);
    std::fs::write(&p, k.public()).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
}

fn changes(e: &Env) -> Vec<Value> {
    e.log_lines()
        .into_iter()
        .filter(|l| l["event"] == "signers_changed")
        .collect()
}

#[test]
fn a_key_removed_without_a_restart_is_refused() {
    let e = env("signers-removed");
    let d = e.start();
    submit(&d, "pp-1", "openssl");
    std::fs::remove_file(key_file(&e, "k0.pub")).unwrap();
    let err = try_approve(&d, &e.key, "pp-1").unwrap_err();
    assert_eq!(err.code, "unknown_signer");
    assert_eq!(state_of(&d, "pp-1"), Some(State::Pending));
    let c = changes(&e);
    assert_eq!(c.len(), 1, "{c:?}");
    assert_eq!(c[0]["data"]["added"], serde_json::json!([]));
    assert_eq!(
        c[0]["data"]["removed"],
        serde_json::json!([e.key.fingerprint()])
    );
    assert_eq!(c[0]["data"]["op"], "request");
    // Fingerprints only: no key material in the line.
    let line = c[0].to_string();
    let b64 = e.key.public();
    let b64 = b64.split_whitespace().nth(1).unwrap();
    assert!(!line.contains(b64));
    d.stop().unwrap();
}

#[test]
fn a_key_added_without_a_restart_is_accepted() {
    let e = env("signers-added");
    let d = e.start();
    submit(&d, "pp-1", "openssl");
    let k = Key::new(9);
    // Not yet in signers.d: refused.
    assert_eq!(
        try_approve(&d, &k, "pp-1").unwrap_err().code,
        "unknown_signer"
    );
    assert!(changes(&e).is_empty());
    put_key(&e, "k1.pub", &k);
    assert_ne!(
        try_approve(&d, &k, "pp-1").unwrap(),
        State::Pending,
        "accepted"
    );
    let c = changes(&e);
    assert_eq!(c.len(), 1, "{c:?}");
    assert_eq!(c[0]["data"]["added"], serde_json::json!([k.fingerprint()]));
    assert_eq!(c[0]["data"]["removed"], serde_json::json!([]));
    assert!(pezate_plan_model::is_sha256(
        c[0]["data"]["signers_hash"].as_str().unwrap()
    ));
    d.stop().unwrap();
}

#[test]
fn an_added_key_is_still_checked() {
    let e = env("signers-checked");
    let d = e.start();
    submit(&d, "pp-1", "openssl");
    let k = Key::new(9);
    put_key(&e, "k1.pub", &k);
    // Writable by others: the whole directory is refused, the old key too.
    std::fs::set_permissions(
        key_file(&e, "k1.pub"),
        std::fs::Permissions::from_mode(0o666),
    )
    .unwrap();
    for key in [&k, &e.key] {
        assert_eq!(
            try_approve(&d, key, "pp-1").unwrap_err().code,
            pezate_exec::SIGNERS_UNREADABLE
        );
    }
    assert_eq!(state_of(&d, "pp-1"), Some(State::Pending));
    assert!(changes(&e).is_empty());
    d.stop().unwrap();
}

#[test]
fn an_unreadable_signers_dir_refuses() {
    let e = env("signers-unreadable");
    let d = e.start();
    submit(&d, "pp-1", "openssl");
    let dir = e.root.join("etc/signers.d");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
    let err = try_approve(&d, &e.key, "pp-1").unwrap_err();
    assert_eq!(err.code, "signers_unreadable");
    assert_eq!(state_of(&d, "pp-1"), Some(State::Pending));
    // Replaced by a link: refused too.
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let moved = e.root.join("etc/signers.real");
    std::fs::rename(&dir, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &dir).unwrap();
    let err = try_approve(&d, &e.key, "pp-1").unwrap_err();
    assert_eq!(err.code, "signers_unreadable");
    // Back as it was: accepted, and no change of keys was logged.
    std::fs::remove_file(&dir).unwrap();
    std::fs::rename(&moved, &dir).unwrap();
    assert_ne!(try_approve(&d, &e.key, "pp-1").unwrap(), State::Pending);
    assert!(changes(&e).is_empty());
    d.stop().unwrap();
}

#[test]
fn a_change_of_keys_is_logged_exactly_once() {
    let e = env("signers-once");
    let d = e.start();
    submit(&d, "pp-1", "openssl");
    let k = Key::new(9);
    put_key(&e, "k1.pub", &k);
    // Several reads of the same new set: one event.
    for _ in 0..3 {
        let err = try_approve(&d, &Key::new(5), "pp-1").unwrap_err();
        assert_eq!(err.code, "unknown_signer");
    }
    let c = changes(&e);
    assert_eq!(c.len(), 1, "{c:?}");
    assert_eq!(c[0]["data"]["added"], serde_json::json!([k.fingerprint()]));
    // A file renamed, same keys: the hash changes, the set does not, and
    // nothing more is logged.
    std::fs::rename(key_file(&e, "k1.pub"), key_file(&e, "k2.pub")).unwrap();
    let err = try_approve(&d, &Key::new(5), "pp-1").unwrap_err();
    assert_eq!(err.code, "unknown_signer");
    assert_ne!(try_approve(&d, &k, "pp-1").unwrap(), State::Pending);
    assert_eq!(changes(&e).len(), 1);
    d.stop().unwrap();
}

#[test]
fn the_snapshot_names_the_key_set_read_just_before_it() {
    let e = env("signers-at-snapshot");
    let d = e.start();
    let start_hash = e
        .log_lines()
        .iter()
        .find(|l| l["event"] == "daemon_start")
        .unwrap()["data"]["signers_hash"]
        .clone();
    // A key added without a restart approves; the run reads the keys
    // again before its snapshot and records the hash of what it read.
    let k = Key::new(9);
    put_key(&e, "k1.pub", &k);
    submit(&d, "pp-1", "openssl");
    assert_eq!(approve(&d, &k, "pp-1"), State::Approved);
    wait_done(&e, &d, &["pp-1"]);
    let lines = e.log_lines();
    let now_hash = changes(&e)[0]["data"]["signers_hash"].clone();
    assert_ne!(now_hash, start_hash);
    let snap = lines
        .iter()
        .find(|l| l["event"] == "snapshot_recorded")
        .unwrap();
    assert_eq!(snap["data"]["signers_hash"], now_hash);
    // A hash only, never a key.
    let b64 = k.public();
    let b64 = b64.split_whitespace().nth(1).unwrap();
    assert!(!snap.to_string().contains(b64));
    d.stop().unwrap();
}

#[test]
fn no_keys_is_a_status_warning_and_a_count_of_0_in_the_audit_log() {
    use pezate_ipc::warning::NO_APPROVER_KEYS;
    let e = env("signers-none");
    // signers.d missing at start: the executor starts, warns, and says 0.
    let dir = e.root.join("etc/signers.d");
    std::fs::remove_file(key_file(&e, "k0.pub")).unwrap();
    std::fs::remove_dir(&dir).unwrap();
    let d = e.start();
    let start: Vec<Value> = e
        .log_lines()
        .into_iter()
        .filter(|l| l["event"] == "daemon_start")
        .collect();
    assert_eq!(start.len(), 1, "{start:?}");
    assert_eq!(start[0]["data"]["key_count"], 0);
    assert!(status(&d).warnings.iter().any(|w| w == NO_APPROVER_KEYS));
    submit(&d, "pp-1", "openssl");
    assert_eq!(
        try_approve(&d, &e.key, "pp-1").unwrap_err().code,
        "unknown_signer"
    );
    assert!(status(&d).warnings.iter().any(|w| w == NO_APPROVER_KEYS));
    // A key placed: read at the next approval, the warning clears.
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    put_key(&e, "k0.pub", &e.key);
    assert_ne!(try_approve(&d, &e.key, "pp-1").unwrap(), State::Pending);
    assert!(!status(&d).warnings.iter().any(|w| w == NO_APPROVER_KEYS));
    let c = changes(&e);
    assert_eq!(c.len(), 1, "{c:?}");
    assert_eq!(c[0]["data"]["key_count"], 1);
    d.stop().unwrap();
}

#[test]
fn the_last_key_removed_logs_a_count_of_0_and_warns() {
    use pezate_ipc::warning::NO_APPROVER_KEYS;
    let e = env("signers-last");
    let d = e.start();
    let start = e
        .log_lines()
        .into_iter()
        .find(|l| l["event"] == "daemon_start")
        .unwrap();
    assert_eq!(start["data"]["key_count"], 1);
    assert!(!status(&d).warnings.iter().any(|w| w == NO_APPROVER_KEYS));
    submit(&d, "pp-1", "openssl");
    std::fs::remove_file(key_file(&e, "k0.pub")).unwrap();
    assert_eq!(
        try_approve(&d, &e.key, "pp-1").unwrap_err().code,
        "unknown_signer"
    );
    let c = changes(&e);
    assert_eq!(c.len(), 1, "{c:?}");
    assert_eq!(c[0]["data"]["key_count"], 0);
    assert!(status(&d).warnings.iter().any(|w| w == NO_APPROVER_KEYS));
    d.stop().unwrap();
}

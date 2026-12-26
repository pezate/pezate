// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The placement rule at start (nothing written when it fails), a first
//! start made visible, and a gap in the rotated log files.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::Path;

use pezate_exec_host::placement::{decide, Facts};
use pezate_ipc::State;
use serde_json::Value;

use crate::tests::{env, status, submit, try_approve, Env};

const SERVER_MOUNTINFO: &[u8] =
    include_bytes!("../../pezate-exec-host/tests/fixtures/ub24-installer/server/mountinfo");
const SERVER_FSTAB: &[u8] =
    include_bytes!("../../pezate-exec-host/tests/fixtures/ub24-installer/server/fstab");

/// The production path a test directory stands for.
fn real_path(dir: &Path) -> &'static str {
    match dir.file_name().and_then(|n| n.to_str()) {
        Some("state") => "/var/lib/pezate-exec",
        _ => "/var/log/pezate-exec",
    }
}

/// The placement rule on a stock Ubuntu 24.04 server (installer
/// fixtures): both directories in `/`, the same `st_dev`.
fn stock_server(dir: &Path) -> Result<(), &'static str> {
    let f = Facts {
        mountinfo: SERVER_MOUNTINFO,
        fstab: Some(SERVER_FSTAB),
        root_dev: 1,
        path_dev: 1,
    };
    decide(real_path(dir), &f, &|_| None)
}

/// A nested subvolume only created below `/`, not mounted.
fn nested_not_mounted(_: &Path) -> Result<(), &'static str> {
    Err(pezate_exec::NOT_SEPARATELY_MOUNTED)
}

/// fstab could not be read.
fn fstab_unreadable(dir: &Path) -> Result<(), &'static str> {
    if real_path(dir) == "/var/log/pezate-exec" {
        Err(pezate_exec::PLACE_FSTAB_UNREADABLE)
    } else {
        Ok(())
    }
}

fn passes(_: &Path) -> Result<(), &'static str> {
    Ok(())
}

fn entries(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

fn refused_at_start(e: &mut Env, probe: crate::server::PlacementProbe) -> crate::StartError {
    e.opts.placement_probe = Some(probe);
    let err = e.try_start().err().expect("refused");
    assert_eq!(err.exit_code(), 7, "{err}");
    // Nothing at all: no lock, no state, no log, no genesis.
    assert!(entries(&e.opts.state_dir).is_empty(), "{err}");
    assert!(entries(&e.opts.log_dir).is_empty(), "{err}");
    assert!(!e.opts.host_id_file.exists(), "{err}");
    err
}

#[test]
fn a_failed_placement_stops_the_start_and_writes_nothing() {
    for (probe, code, detail) in [
        (
            nested_not_mounted as crate::server::PlacementProbe,
            pezate_exec::STATE_INSIDE_SNAPSHOT,
            "not_separately_mounted",
        ),
        (
            fstab_unreadable,
            pezate_exec::STATE_LOCATION_UNKNOWN,
            "fstab_unreadable",
        ),
    ] {
        let mut e = env("place-start");
        let err = refused_at_start(&mut e, probe);
        assert_eq!((err.code, err.detail), (code, Some(detail)));
        // The journal line main writes: the code and the detail.
        assert_eq!(err.to_string(), format!("{code} ({detail})"));
    }
}

#[test]
fn a_failed_placement_keeps_an_existing_state_untouched() {
    let mut e = env("place-start-kept");
    let d = e.start();
    submit(&d, "pp-1", "openssl");
    d.stop().unwrap();
    let state = std::fs::read(e.state_path()).unwrap();
    let log = std::fs::read(e.log_path()).unwrap();
    e.opts.placement_probe = Some(nested_not_mounted);
    let err = e.try_start().err().unwrap();
    assert_eq!(err.code, pezate_exec::STATE_INSIDE_SNAPSHOT);
    assert_eq!(std::fs::read(e.state_path()).unwrap(), state);
    assert_eq!(std::fs::read(e.log_path()).unwrap(), log);
    // It passes again: the daemon starts on what was there.
    e.opts.placement_probe = Some(passes);
    let d = e.start();
    assert_eq!(crate::tests::state_of(&d, "pp-1"), Some(State::Pending));
    d.stop().unwrap();
}

/// A stock Ubuntu 24.04 server keeps both directories in `/`: refused at
/// start, and (with the start not measured) at the approval.
#[test]
fn stock_server_state_inside_root_is_refused_at_start_and_at_approval() {
    let mut e = env("place-stock");
    let err = refused_at_start(&mut e, stock_server);
    assert_eq!(err.code, pezate_exec::STATE_INSIDE_SNAPSHOT);
    assert_eq!(err.detail, Some("not_separately_mounted"));
    // At the approval: the host's rule (the same fixture), while `st_dev`
    // alone would have passed.
    e.opts.placement_probe = None;
    {
        let mut s = e.seen.lock().unwrap();
        for dir in [e.opts.state_dir.clone(), e.opts.log_dir.clone()] {
            let why = stock_server(&dir).unwrap_err();
            s.rule.push((dir, why));
        }
    }
    let d = e.start();
    submit(&d, "pp-1", "openssl");
    let err = try_approve(&d, &e.key, "pp-1").unwrap_err();
    assert_eq!(err.code, pezate_exec::STATE_INSIDE_SNAPSHOT);
    assert_eq!(crate::tests::state_of(&d, "pp-1"), Some(State::Pending));
    assert_eq!(status(&d).warnings, [pezate_exec::STATE_INSIDE_SNAPSHOT]);
    let ev = e
        .log_lines()
        .into_iter()
        .rev()
        .find(|l| l["event"] == crate::event_kind::STATE_PLACEMENT)
        .unwrap();
    assert_eq!(ev["data"]["state"], "separate");
    assert_eq!(ev["data"]["blocked"], "state_inside_snapshot");
    assert_eq!(ev["data"]["detail"], "not_separately_mounted");
    d.stop().unwrap();
}

#[test]
fn a_first_start_is_marked_and_a_later_one_is_not() {
    let mut e = env("place-first");
    e.opts.placement_probe = Some(passes);
    let d = e.start();
    let s = status(&d);
    d.stop().unwrap();
    let saved = e.saved();
    let lines = e.log_lines();
    let first = lines.first().unwrap();
    assert_eq!(first["event"], crate::event_kind::DAEMON_START);
    assert_eq!(first["data"]["new_chain"], true);
    assert_eq!(
        first["data"]["genesis"],
        Value::from(saved.log.genesis.clone())
    );
    assert_eq!(s.log.genesis.as_deref(), Some(saved.log.genesis.as_str()));
    let d = e.start();
    d.stop().unwrap();
    let again: Vec<Value> = e
        .log_lines()
        .into_iter()
        .filter(|l| l["event"] == crate::event_kind::DAEMON_START)
        .collect();
    assert_eq!(again.len(), 2);
    assert!(again[1]["data"].get("new_chain").is_none());
    assert!(again[1]["data"].get("genesis").is_none());
    assert_eq!(
        crate::server::new_chain_line("audit.jsonl", "sha256:ab"),
        "<5>pezated-exec: new audit chain started: file=audit.jsonl genesis=sha256:ab"
    );
}

#[test]
fn a_gap_in_the_rotated_files_is_refused() {
    let e = env("place-gap");
    let d = e.start();
    d.stop().unwrap();
    // The state bound to an empty audit.2.jsonl, which is gone, and
    // audit.1.jsonl before it gone too.
    let mut saved = e.saved();
    saved.log.file = "audit.2.jsonl".into();
    saved.log.genesis = saved.log.head.clone();
    saved.log.last_seq = None;
    std::fs::write(e.state_path(), serde_json::to_vec(&saved).unwrap()).unwrap();
    let err = e.try_start().err().unwrap();
    assert_eq!(
        (err.code, err.detail),
        ("log_truncated", Some("log_missing"))
    );
    assert!(!e.root.join("log/audit.2.jsonl").exists());
    // With the file before it there, ending at the recorded genesis, the
    // empty file is made again.
    std::fs::copy(e.log_path(), e.root.join("log/audit.1.jsonl")).unwrap();
    let d = e.start();
    d.stop().unwrap();
    assert!(e.root.join("log/audit.2.jsonl").exists());
}

/// A state bound to an empty `audit.2.jsonl` that is gone, with
/// `audit.1.jsonl` made by `prev`.
fn gap_env(name: &str, prev: impl Fn(&Env, &Path)) -> (Env, crate::StartError) {
    let e = env(name);
    let d = e.start();
    d.stop().unwrap();
    let mut saved = e.saved();
    saved.log.file = "audit.2.jsonl".into();
    saved.log.genesis = saved.log.head.clone();
    saved.log.last_seq = None;
    std::fs::write(e.state_path(), serde_json::to_vec(&saved).unwrap()).unwrap();
    prev(&e, &e.root.join("log/audit.1.jsonl"));
    let err = e.try_start().err().expect("refused");
    assert!(!e.root.join("log/audit.2.jsonl").exists(), "{err}");
    (e, err)
}

#[test]
fn a_previous_file_that_is_not_a_regular_file_is_a_gap() {
    let dir = |_: &Env, p: &Path| std::fs::create_dir(p).unwrap();
    let link = |e: &Env, p: &Path| std::os::unix::fs::symlink(e.log_path(), p).unwrap();
    let dangling = |_: &Env, p: &Path| std::os::unix::fs::symlink("none", p).unwrap();
    for (i, prev) in [&dir as &dyn Fn(&Env, &Path), &link, &dangling]
        .into_iter()
        .enumerate()
    {
        let (_, err) = gap_env(&format!("place-gap-type-{i}"), prev);
        assert_eq!(
            (err.code, err.detail),
            ("log_truncated", Some("log_missing")),
            "{i}"
        );
        assert_eq!(err.exit_code(), 8);
    }
}

#[test]
fn a_previous_file_that_does_not_end_at_the_genesis_is_refused() {
    let empty = |_: &Env, p: &Path| std::fs::write(p, b"").unwrap();
    let other = |e: &Env, p: &Path| {
        // The log's first line only: its hash is not the head.
        let bytes = std::fs::read(e.log_path()).unwrap();
        let first = bytes.split_inclusive(|b| *b == b'\n').next().unwrap();
        std::fs::write(p, first).unwrap();
    };
    let garbage = |_: &Env, p: &Path| std::fs::write(p, b"not json\n").unwrap();
    for (i, prev) in [&empty as &dyn Fn(&Env, &Path), &other, &garbage]
        .into_iter()
        .enumerate()
    {
        let (_, err) = gap_env(&format!("place-gap-head-{i}"), prev);
        assert_eq!(
            (err.code, err.detail),
            ("log_mismatch", Some("previous_head")),
            "{i}"
        );
    }
}

#[test]
fn rotated_files_without_a_state_or_a_first_file_are_state_missing() {
    // Rotated once: the state and audit.jsonl deleted, audit.1.jsonl left.
    let e = env("place-rotated-left");
    let d = e.start();
    d.stop().unwrap();
    std::fs::rename(e.log_path(), e.root.join("log/audit.1.jsonl")).unwrap();
    std::fs::remove_file(e.state_path()).unwrap();
    let err = e.try_start().err().expect("refused");
    assert_eq!((err.code, err.exit_code()), ("state_missing", 7));
    // No new chain was started.
    assert!(!e.log_path().exists());
    assert!(!e.state_path().exists());
    // Any other `audit*.jsonl` counts too, whatever its type.
    std::fs::remove_file(e.root.join("log/audit.1.jsonl")).unwrap();
    std::fs::create_dir(e.root.join("log/audit.7.jsonl")).unwrap();
    let err = e.try_start().err().expect("refused");
    assert_eq!(err.code, "state_missing");
    // With the directory empty again, the first start goes ahead.
    std::fs::remove_dir(e.root.join("log/audit.7.jsonl")).unwrap();
    let d = e.start();
    d.stop().unwrap();
    assert!(e.log_path().exists());
}

#[test]
fn a_genuine_first_file_is_made_again_when_empty() {
    // The first file, bound with no line and missing: nothing is before
    // it, so it is made again (a crash right after the first start).
    let e = env("place-first-file");
    let d = e.start();
    d.stop().unwrap();
    let mut saved = e.saved();
    saved.log.last_seq = None;
    saved.log.head = saved.log.genesis.clone();
    std::fs::write(e.state_path(), serde_json::to_vec(&saved).unwrap()).unwrap();
    std::fs::remove_file(e.log_path()).unwrap();
    let d = e.start();
    d.stop().unwrap();
    assert!(e.log_path().exists());
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The binary end to end, without the network: the state file says no
//! source is due, so the run makes no request. Every source of the table
//! must be in that state file, or the run would reach the real source.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let p = std::env::temp_dir().join(format!("pezate-fetch-bin-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        for d in ["input", "fetch"] {
            fs::create_dir_all(p.join(d)).unwrap();
            fs::set_permissions(p.join(d), fs::Permissions::from_mode(0o700)).unwrap();
        }
        // The host's os-release is never read: an Ubuntu one, and a
        // Debian one for the tests that ask for it.
        for (root, text) in [
            (
                "os-ubuntu",
                "ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n",
            ),
            (
                "os-debian",
                "ID=debian\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\n",
            ),
        ] {
            fs::create_dir_all(p.join(root).join("etc")).unwrap();
            fs::create_dir_all(p.join(root).join("usr/lib")).unwrap();
            let f = p.join(root).join("etc/os-release");
            fs::write(&f, text).unwrap();
            fs::set_permissions(&f, fs::Permissions::from_mode(0o644)).unwrap();
        }
        Dir(p)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn command(d: &Dir) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_pezate-fetch"));
    c.env_clear()
        .arg("--input-dir")
        .arg(d.0.join("input"))
        .arg("--state-dir")
        .arg(d.0.join("fetch"))
        .arg("--audit-log")
        .arg(d.0.join("fetch/audit.jsonl"))
        .arg("--audit-genesis")
        .arg(d.0.join("fetch/audit.genesis"))
        .arg("--machine-id")
        .arg(d.0.join("machine-id"))
        .arg("--jitter-max-secs")
        .arg("0")
        .arg("--os-release-root")
        .arg(d.0.join("os-ubuntu"))
        .arg("--os-release-owner")
        .arg(uid().to_string());
    c
}

fn uid() -> u32 {
    std::os::unix::fs::MetadataExt::uid(&fs::metadata("/proc/self").unwrap())
}

/// [`command`] on a Debian 12 host.
fn debian(d: &Dir) -> Command {
    let mut c = command(d);
    c.arg("--os-release-root").arg(d.0.join("os-debian"));
    c
}

/// A state file in which `sources` are not due.
fn not_due(d: &Dir, sources: &[&str]) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let rows: Vec<String> = sources
        .iter()
        .map(|s| {
            format!(
                "\"{s}\":{{\"last_attempt\":{now},\"last_success\":null,\"etag\":null,\
                 \"last_modified\":null,\"failures\":0,\"not_before\":null}}"
            )
        })
        .collect();
    let state = d.0.join("fetch/fetch-state.json");
    fs::write(
        &state,
        format!(
            "{{\"schema\":\"pezate-fetch-state/1\",\"sources\":{{{}}}}}\n",
            rows.join(",")
        ),
    )
    .unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o600)).unwrap();
}

/// A state file in which no source is due.
fn nothing_due(d: &Dir) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let state = d.0.join("fetch/fetch-state.json");
    fs::write(
        &state,
        format!(
            "{{\"schema\":\"pezate-fetch-state/1\",\"sources\":{{\"ubuntu-osv\":\
             {{\"last_attempt\":{now},\"last_success\":null,\"etag\":null,\
             \"last_modified\":null,\"failures\":0,\"not_before\":null}},\"crates-io-osv\":\
             {{\"last_attempt\":{now},\"last_success\":null,\"etag\":null,\
             \"last_modified\":null,\"failures\":0,\"not_before\":null}},\"ubuntu-usn\":\
             {{\"last_attempt\":{now},\"last_success\":null,\"etag\":null,\
             \"last_modified\":null,\"failures\":0,\"not_before\":null}}}}}}\n"
        ),
    )
    .unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o600)).unwrap();
}

fn audit_events(d: &Dir) -> Vec<serde_json::Value> {
    let log = fs::read_to_string(d.0.join("fetch/audit.jsonl")).unwrap();
    log.lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

#[test]
fn a_run_with_nothing_due_makes_no_request() {
    let d = Dir::new("skip");
    nothing_due(&d);
    // Both sources, so the USN database is switched on explicitly.
    let out = command(&d).arg("--usn-db").arg("on").output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "ubuntu-usn: not due\nubuntu-osv: not due\ncrates-io-osv: not due\n"
    );
    let log = fs::read_to_string(d.0.join("fetch/audit.jsonl")).unwrap();
    let events: Vec<String> = log
        .lines()
        .map(|l| {
            let v: serde_json::Value = serde_json::from_str(l).unwrap();
            v["event"].as_str().unwrap().to_string()
        })
        .collect();
    assert_eq!(
        events,
        [
            "audit_genesis_created",
            "fetch_started",
            "fetch_skipped_interval",
            "fetch_skipped_interval",
            "fetch_skipped_interval"
        ]
    );
    // Only the lock file: nothing fetched.
    let input: Vec<_> = fs::read_dir(d.0.join("input"))
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(input, [std::ffi::OsString::from("fetch.lock")]);
}

/// While another run holds `fetch.lock`, a run prints the fixed line,
/// ends with 0, and touches nothing: no audit log, no state change, no
/// request (the state says every source is due).
#[test]
fn a_second_run_at_once_does_nothing() {
    let d = Dir::new("locked");
    let held = pezate_fetch::lock::take(
        &d.0.join("fetch"),
        std::os::unix::fs::MetadataExt::uid(&fs::metadata("/proc/self").unwrap()),
    )
    .unwrap();
    assert!(matches!(held, pezate_fetch::lock::Lock::Held(_)));
    let out = command(&d).output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        format!("{}\n", pezate_fetch::lock::BUSY_LINE)
    );
    assert!(out.stdout.is_empty());
    assert!(!d.0.join("fetch/audit.jsonl").exists());
    assert!(!d.0.join("fetch/fetch-state.json").exists());
    assert!(fs::read_dir(d.0.join("input")).unwrap().next().is_none());
    // Released: the next run goes on.
    drop(held);
    nothing_due(&d);
    // Another test of this file may have been spawning a child while the
    // lock was held: until that child's exec closes it, its copy of the
    // descriptor keeps the flock. So a busy answer right after the drop
    // is retried for a short while; any other answer is checked at once.
    let busy = format!("{}\n", pezate_fetch::lock::BUSY_LINE);
    let mut out = command(&d).output().unwrap();
    for _ in 0..100 {
        if String::from_utf8_lossy(&out.stderr) != busy {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
        out = command(&d).output().unwrap();
    }
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(d.0.join("fetch/audit.jsonl").exists(), "{out:?}");
}

/// A run started by hand with another state directory still finds the
/// input directory's `fetch.lock` held by the timer's run: the same
/// fixed line and 0, and neither its own state directory nor the input
/// directory is written.
#[test]
fn another_state_directory_does_not_share_the_input() {
    let d = Dir::new("locked-input");
    let uid = std::os::unix::fs::MetadataExt::uid(&fs::metadata("/proc/self").unwrap());
    let held = pezate_fetch::lock::take(&d.0.join("input"), uid).unwrap();
    assert!(matches!(held, pezate_fetch::lock::Lock::Held(_)));
    let other = d.0.join("fetch2");
    fs::create_dir_all(&other).unwrap();
    fs::set_permissions(&other, fs::Permissions::from_mode(0o700)).unwrap();
    let out = command(&d)
        .arg("--state-dir")
        .arg(&other)
        .arg("--audit-log")
        .arg(other.join("audit.jsonl"))
        .arg("--audit-genesis")
        .arg(other.join("audit.genesis"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        format!("{}\n", pezate_fetch::lock::BUSY_LINE)
    );
    assert!(out.stdout.is_empty());
    let left: Vec<_> = fs::read_dir(&other)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(left, [std::ffi::OsString::from("fetch.lock")]);
    let input: Vec<_> = fs::read_dir(d.0.join("input"))
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(input, [std::ffi::OsString::from("fetch.lock")]);
    drop(held);
}

/// An input directory others can write is refused before any lock file
/// is made in it.
#[test]
fn a_refused_input_directory_gets_no_lock_file() {
    let d = Dir::new("open-input");
    fs::set_permissions(d.0.join("input"), fs::Permissions::from_mode(0o777)).unwrap();
    let out = command(&d).output().unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("dir_writable"));
    assert!(fs::read_dir(d.0.join("input")).unwrap().next().is_none());
    assert!(!d.0.join("fetch/fetch.lock").exists());
}

#[test]
fn a_bad_setting_is_refused() {
    let d = Dir::new("bad");
    let out = command(&d).arg("--timeout-secs").arg("5").output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("--timeout-secs must be"));
    for hours in ["23", "169", "x"] {
        let out = command(&d)
            .arg("--upstream-old-hours")
            .arg(hours)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&out.stderr)
            .contains("--upstream-old-hours must be a whole number from 24 to 168"));
    }
    for v in ["", "On", "yes", "0", "off "] {
        let out = command(&d).arg("--usn-db").arg(v).output().unwrap();
        assert_eq!(out.status.code(), Some(1), "{v:?}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("--usn-db must be on or off"));
    }
    let out = command(&d).arg("stray").output().unwrap();
    assert_eq!(out.status.code(), Some(1));
}

/// With `--usn-db off` the USN database is left out of the run: not
/// skipped, not listed, never requested. Its state row is kept as it
/// was; only the run's own record (`last_run`, no source due) is new.
/// (No row is due, so a mistake would not reach the network either.)
/// `off` is the default; `on` must be set.
#[test]
fn usn_db_off_leaves_the_usn_source_out() {
    let d = Dir::new("usn-off");
    nothing_due(&d);
    let state = d.0.join("fetch/fetch-state.json");
    let rows = |p: &PathBuf| {
        serde_json::from_slice::<pezate_fetch::state::State>(&fs::read(p).unwrap())
            .unwrap()
            .sources
    };
    let before = rows(&state);
    let out = command(&d).arg("--usn-db").arg("off").output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "ubuntu-osv: not due\ncrates-io-osv: not due\n"
    );
    let events = audit_events(&d);
    assert_eq!(events[1]["event"], "fetch_started");
    assert_eq!(
        events[1]["data"]["sources"],
        serde_json::json!(["ubuntu-osv", "crates-io-osv"])
    );
    assert_eq!(events.len(), 4);
    assert_eq!(events[2]["data"]["source"], "ubuntu-osv");
    assert_eq!(events[3]["data"]["source"], "crates-io-osv");
    assert_eq!(rows(&state), before);
    let run: serde_json::Value = serde_json::from_slice(&fs::read(&state).unwrap()).unwrap();
    assert_eq!(run["last_run"]["due"], 0);
    assert_eq!(run["last_run"]["failing"], 0);
    // The environment variable works the same, and `off` is the
    // default: no setting fetches the OSV source alone.
    let out = command(&d)
        .env("PEZATE_FETCH_USN_DB", "off")
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "ubuntu-osv: not due\ncrates-io-osv: not due\n"
    );
    let out = command(&d).output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "ubuntu-osv: not due\ncrates-io-osv: not due\n"
    );
    let events = audit_events(&d);
    assert_eq!(
        events[events.len() - 3]["data"]["sources"],
        serde_json::json!(["ubuntu-osv", "crates-io-osv"])
    );
    let out = command(&d).arg("--usn-db").arg("on").output().unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "ubuntu-usn: not due\nubuntu-osv: not due\ncrates-io-osv: not due\n"
    );
}

/// On a Debian host (os-release `ID=debian`) the run lists the Debian
/// tracker and the crates.io records, and never an Ubuntu source, even
/// with `usn-db on`. Nothing is due, so nothing is requested.
#[test]
fn a_debian_host_fetches_the_tracker_only() {
    let d = Dir::new("debian");
    not_due(&d, &["debian-tracker", "crates-io-osv"]);
    let out = debian(&d).arg("--usn-db").arg("on").output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "debian-tracker: not due\ncrates-io-osv: not due\n"
    );
    let events = audit_events(&d);
    assert_eq!(
        events[1]["data"]["sources"],
        serde_json::json!(["debian-tracker", "crates-io-osv"])
    );
    // An Ubuntu host with the same directories: the Ubuntu sources only.
    not_due(&d, &["ubuntu-osv", "crates-io-osv"]);
    let out = command(&d).output().unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "ubuntu-osv: not due\ncrates-io-osv: not due\n"
    );
}

/// `--debian-tracker off` (an argument, from root's unit) leaves the
/// tracker out, logs `fetch_source_off` and marks the state row. The
/// environment does nothing: neither turns it off nor picks the
/// os-release.
#[test]
fn only_the_argument_turns_the_tracker_off() {
    let d = Dir::new("debian-off");
    not_due(&d, &["debian-tracker", "crates-io-osv"]);
    let out = debian(&d)
        .arg("--debian-tracker")
        .arg("off")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "crates-io-osv: not due\n"
    );
    let events = audit_events(&d);
    assert_eq!(
        events[1]["data"]["sources"],
        serde_json::json!(["crates-io-osv"])
    );
    assert_eq!(events[2]["event"], "fetch_source_off");
    assert_eq!(events[2]["data"]["source"], "debian-tracker");
    let state = fs::read_to_string(d.0.join("fetch/fetch-state.json")).unwrap();
    assert!(state.contains(r#""off":true"#), "{state}");
    let out = debian(&d)
        .env("PEZATE_FETCH_DEBIAN_TRACKER", "off")
        .env("PEZATE_FETCH_OS_RELEASE_ROOT", d.0.join("os-ubuntu"))
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "debian-tracker: not due\ncrates-io-osv: not due\n"
    );
    let state = fs::read_to_string(d.0.join("fetch/fetch-state.json")).unwrap();
    assert!(!state.contains("off"), "{state}");
    for v in ["", "On", "no", "off "] {
        let out = debian(&d).arg("--debian-tracker").arg(v).output().unwrap();
        assert_eq!(out.status.code(), Some(1), "{v:?}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("--debian-tracker must be on or off"));
    }
}

/// An interval under an hour is raised to an hour, with a notice on
/// stderr and in the audit log; over 7 days is a setup error.
#[test]
fn a_short_tracker_interval_is_raised() {
    let d = Dir::new("debian-interval");
    not_due(&d, &["debian-tracker", "crates-io-osv"]);
    let out = debian(&d)
        .arg("--debian-tracker-interval-minutes")
        .arg("30")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr)
        .contains("debian-tracker-interval-minutes is below 60; 60 is used"));
    let events = audit_events(&d);
    let raised = events
        .iter()
        .find(|e| e["event"] == "fetch_interval_raised")
        .unwrap();
    assert_eq!(
        raised["data"],
        serde_json::json!({"source": "debian-tracker",
            "setting": "debian-tracker-interval-minutes",
            "asked_secs": 1800, "used_secs": 3600})
    );
    let out = debian(&d)
        .arg("--debian-tracker-interval-minutes")
        .arg("10081")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The file of model calls: the window, the clock and refused files.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::fs::{MetadataExt, PermissionsExt};

use super::*;
use crate::run::format_time;

const NOW: i64 = 1_795_489_200; // 2026-11-24T03:00:00Z

/// A temporary directory, removed with its contents on drop, also when
/// the test panics.
struct TmpDir(std::path::PathBuf);

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl std::ops::Deref for TmpDir {
    type Target = std::path::Path;
    fn deref(&self) -> &std::path::Path {
        &self.0
    }
}

impl AsRef<std::path::Path> for TmpDir {
    fn as_ref(&self) -> &std::path::Path {
        &self.0
    }
}

fn tmp(tag: &str) -> TmpDir {
    let d = std::env::temp_dir().join(format!("pezated-plan-budget-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    fs::set_permissions(&d, fs::Permissions::from_mode(0o755)).unwrap();
    TmpDir(d)
}

fn uid() -> u32 {
    fs::metadata("/proc/self").unwrap().uid()
}

fn write_calls(path: &Path, calls: &[String]) {
    let doc = serde_json::json!({"schema": CALLS_SCHEMA, "calls": calls});
    fs::write(path, serde_json::to_vec(&doc).unwrap()).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

fn read_calls(path: &Path) -> Vec<String> {
    let v: serde_json::Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    v["calls"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t.as_str().unwrap().to_string())
        .collect()
}

#[test]
fn counts_up_to_the_day_limit_and_writes_before_the_call() {
    let d = tmp("limit");
    let p = d.join("ai-calls.json");
    let b = DayBudget::new(&p, uid());
    for i in 0..DAY_LIMIT {
        b.take(NOW + i as i64).unwrap();
    }
    assert_eq!(read_calls(&p).len(), DAY_LIMIT);
    // Newest first.
    assert_eq!(read_calls(&p)[0], format_time(NOW + DAY_LIMIT as i64 - 1));
    let r = b.take(NOW + 100).unwrap_err();
    assert_eq!(
        r,
        Refusal::Day {
            used: DAY_LIMIT,
            limit: DAY_LIMIT,
            reopens_at: NOW + WINDOW_SECS
        }
    );
    assert_eq!(r.code(), AI_BUDGET_DAY);
    // Refused: nothing written.
    assert_eq!(read_calls(&p).len(), DAY_LIMIT);
    // At the end of the window the oldest call leaves it.
    b.take(NOW + WINDOW_SECS).unwrap();
    let mode = fs::metadata(&p).unwrap().mode();
    assert_eq!(mode & 0o777, CALLS_MODE);
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn keeps_at_most_keep_times() {
    let d = tmp("keep");
    let p = d.join("ai-calls.json");
    let old: Vec<String> = (0..KEEP)
        .map(|i| format_time(NOW - 2 * WINDOW_SECS - i as i64))
        .collect();
    write_calls(&p, &old);
    DayBudget::new(&p, uid()).take(NOW).unwrap();
    let got = read_calls(&p);
    assert_eq!(got.len(), KEEP);
    assert_eq!(got[0], format_time(NOW));
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn a_time_in_the_future_or_unreadable_counts_as_now() {
    let d = tmp("future");
    let p = d.join("ai-calls.json");
    // 48 calls a year ahead (the clock was set forward, then back): read
    // as now, so they block for one window only, not for a year.
    let ahead: Vec<String> = (0..DAY_LIMIT)
        .map(|i| format_time(NOW + 365 * 86_400 + i as i64))
        .collect();
    write_calls(&p, &ahead);
    let b = DayBudget::new(&p, uid());
    assert_eq!(b.take(NOW).unwrap_err().code(), AI_BUDGET_DAY);
    assert_eq!(
        b.take(NOW).unwrap_err(),
        Refusal::Day {
            used: DAY_LIMIT,
            limit: DAY_LIMIT,
            reopens_at: NOW + WINDOW_SECS
        }
    );
    // One window later the same file has room again.
    b.take(NOW + WINDOW_SECS).unwrap();
    // A time that cannot be read counts, as now.
    let mut odd: Vec<String> = (0..DAY_LIMIT - 1).map(|_| "garbage".to_string()).collect();
    odd.push("2026-02-30T99:00:00Z".into());
    write_calls(&p, &odd);
    assert_eq!(b.take(NOW).unwrap_err().code(), AI_BUDGET_DAY);
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn a_file_that_cannot_be_used_stops_the_call() {
    let d = tmp("bad");
    let p = d.join("ai-calls.json");
    let b = DayBudget::new(&p, uid());
    for bad in [
        &b"not json"[..],
        b"{}",
        br#"{"schema":"pezate-ai-calls/2","calls":[]}"#,
        br#"{"schema":"pezate-ai-calls/1","calls":[],"x":1}"#,
        br#"{"schema":"pezate-ai-calls/1","schema":"pezate-ai-calls/1","calls":[]}"#,
        br#"{"schema":"pezate-ai-calls/1","calls":[1]}"#,
    ] {
        fs::write(&p, bad).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            b.take(NOW),
            Err(Refusal::State(AI_BUDGET_STATE_BAD)),
            "{}",
            String::from_utf8_lossy(bad)
        );
        // Never repaired here.
        assert_eq!(fs::read(&p).unwrap(), bad);
    }
    let too_many: Vec<String> = (0..=KEEP).map(|_| format_time(NOW)).collect();
    write_calls(&p, &too_many);
    assert_eq!(b.take(NOW), Err(Refusal::State(AI_BUDGET_STATE_BAD)));
    fs::write(&p, vec![b' '; MAX_CALLS_FILE as usize + 1]).unwrap();
    assert_eq!(b.take(NOW), Err(Refusal::State(AI_BUDGET_STATE_BAD)));
    // Writable by others.
    write_calls(&p, &[]);
    fs::set_permissions(&p, fs::Permissions::from_mode(0o622)).unwrap();
    assert_eq!(b.take(NOW), Err(Refusal::State(AI_BUDGET_STATE_BAD)));
    // Another owner.
    write_calls(&p, &[]);
    assert_eq!(
        DayBudget::new(&p, uid().wrapping_add(1)).take(NOW),
        Err(Refusal::State(AI_BUDGET_STATE_BAD))
    );
    // A link, and a directory.
    fs::remove_file(&p).unwrap();
    let target = d.join("target.json");
    write_calls(&target, &[]);
    std::os::unix::fs::symlink(&target, &p).unwrap();
    assert_eq!(b.take(NOW), Err(Refusal::State(AI_BUDGET_STATE_BAD)));
    fs::remove_file(&p).unwrap();
    fs::create_dir(&p).unwrap();
    assert_eq!(b.take(NOW), Err(Refusal::State(AI_BUDGET_STATE_BAD)));
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn a_file_that_cannot_be_written_stops_the_call() {
    let d = tmp("nowrite");
    let b = DayBudget::new(d.join("missing").join("ai-calls.json"), uid());
    assert_eq!(b.take(NOW), Err(Refusal::State(AI_BUDGET_WRITE_FAILED)));
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn two_runs_at_once_lose_no_count() {
    let d = tmp("race");
    let p = d.join("ai-calls.json");
    let threads: Vec<_> = (0..4)
        .map(|_| {
            let p = p.clone();
            std::thread::spawn(move || {
                let b = DayBudget::new(&p, uid());
                for _ in 0..10 {
                    b.take(NOW).unwrap();
                }
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
    assert_eq!(read_calls(&p).len(), 40);
    let _ = fs::remove_dir_all(&d);
}

/// `pezate status` reads these result codes and backend names from
/// `plan-status.json` (it does not link this crate), and its sentence
/// about the limits names these numbers: a change here must be made there
/// too.
#[test]
fn the_codes_and_limits_pezate_status_reads_are_these() {
    assert_eq!(AI_BUDGET_RUN, "ai_budget_run");
    assert_eq!(AI_BUDGET_DAY, "ai_budget_day");
    assert_eq!(AI_BUDGET_STATE_BAD, "ai_budget_state_bad");
    assert_eq!(CALLS_FILE, "/var/lib/pezate/ai-calls.json");
    assert_eq!(crate::run::RECORDED_BACKEND, "recorded");
    assert_eq!(crate::ai_backend::BACKEND_NAME, "chat_completions");
    let text = pezate_render::heading::STATUS_WARNINGS
        .iter()
        .find(|(c, _)| *c == "ai_budget_exceeded")
        .unwrap()
        .1;
    assert!(text.contains(&format!("{RUN_LIMIT} in one run")), "{text}");
    assert!(
        text.contains(&format!("{DAY_LIMIT} in {} hours", WINDOW_SECS / 3600)),
        "{text}"
    );
    let bad = pezate_render::heading::STATUS_WARNINGS
        .iter()
        .find(|(c, _)| *c == "ai_budget_state_bad")
        .unwrap()
        .1;
    assert!(bad.contains(CALLS_FILE));
    let key = pezate_render::heading::STATUS_WARNINGS
        .iter()
        .find(|(c, _)| *c == "ai_key_refused")
        .unwrap()
        .1;
    assert!(key.contains(&format!("at most {} bytes", crate::ai_key::MAX_KEY_BYTES)));
}

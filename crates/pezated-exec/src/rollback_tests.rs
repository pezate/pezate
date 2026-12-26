// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The executor's side of a rollback, with a fake systemd and result files
//! in a temporary directory. Nothing here reaches the system bus.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use pezate_exec::Rollback;
use pezate_exec_host::systemd::SystemdError;
use pezate_exec_host::systemd_actions::{JobResult, RollbackUnit};

use crate::rollback::*;

const PLAN: &str = "pp-1";
const STARTED_AT: &str = "2026-11-22T10:00:00Z";
const HASH: &str = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

static COUNTER: AtomicU32 = AtomicU32::new(0);

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A result directory owned by this test process (standing in for root).
fn place() -> (Dir, ResultPlace) {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let root = std::env::temp_dir().join(format!("pezated-rb-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let dir = root.join("rollback");
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(DIR_MODE)).unwrap();
    let md = std::fs::metadata(&dir).unwrap();
    let p = ResultPlace {
        dir,
        owner: md.uid(),
        group: md.gid(),
    };
    (Dir(root), p)
}

fn record(code: &str, snapshot: Option<u32>, at: &str) -> Vec<u8> {
    let rec = ResultRecord {
        v: RESULT_VERSION,
        plan_id: PLAN.into(),
        code: code.into(),
        snapshot,
        at: at.into(),
        exit_status: (code == "rolled_back").then_some(0),
        output_hash: (code == "rolled_back").then(|| HASH.to_string()),
        new_default: (code == "rolled_back").then_some(43),
        new_default_id: (code == "rolled_back").then_some(301),
        boot_before: None,
        boot_now: None,
        boot_changed: Vec::new(),
        boot_entries: None,
        boot_detail: None,
        tombstone_unwritten: None,
        left_behind: None,
        left_behind_unread: None,
    };
    // Gate 3's codes carry their fields, as the helper writes them.
    let rec = match code {
        BOOT_CHANGED => ResultRecord {
            boot_before: Some(BOOT_A.into()),
            boot_now: Some(BOOT_B.into()),
            boot_changed: vec!["kernel".into(), "initrd".into()],
            boot_entries: Some([12, 14]),
            boot_detail: Some("kernel".into()),
            ..rec
        },
        BOOT_FAILED => ResultRecord {
            boot_detail: Some("limits".into()),
            ..rec
        },
        _ => rec,
    };
    serde_json::to_vec(&rec).unwrap()
}

const BOOT_CHANGED: &str = pezate_exec::boot::BOOT_CHANGED_SINCE_SNAPSHOT;
const BOOT_FAILED: &str = pezate_exec::boot::BOOT_COMPARE_FAILED;
const BOOT_A: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const BOOT_B: &str = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn write(p: &ResultPlace, bytes: &[u8], mode: u32) -> PathBuf {
    let f = p.dir.join(file_name(PLAN));
    let _ = std::fs::remove_file(&f);
    std::fs::write(&f, bytes).unwrap();
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(mode)).unwrap();
    f
}

/// A fake systemd: records each start, writes the result as the helper
/// would, and ends the job as told.
struct FakeSystemd {
    units: Vec<String>,
    end: Result<JobResult, SystemdError>,
    writes: Option<(ResultPlace, Vec<u8>)>,
}

impl FakeSystemd {
    fn new(end: Result<JobResult, SystemdError>) -> FakeSystemd {
        FakeSystemd {
            units: Vec::new(),
            end,
            writes: None,
        }
    }
    fn writing(mut self, p: &ResultPlace, bytes: Vec<u8>) -> FakeSystemd {
        self.writes = Some((p.clone(), bytes));
        self
    }
}

impl Starter for FakeSystemd {
    fn start(&mut self, unit: &RollbackUnit) -> Result<JobResult, SystemdError> {
        self.units.push(unit.as_str().to_string());
        if let Some((p, bytes)) = &self.writes {
            write(p, bytes, FILE_MODE);
        }
        self.end
    }
}

fn sd_err(code: &'static str) -> Result<JobResult, SystemdError> {
    Err(SystemdError { code })
}

#[test]
fn success_is_awaiting_reboot() {
    let (_d, p) = place();
    let mut sd = FakeSystemd::new(Ok(JobResult::Done))
        .writing(&p, record("rolled_back", Some(42), "2026-11-22T10:00:05Z"));
    let r = run(&mut sd, &p, PLAN, "42", STARTED_AT);
    assert_eq!(sd.units, ["pezate-rollback@pp-1.service"]);
    assert_eq!(r.code, "rolled_back");
    assert!(r.rolled_back());
    assert_eq!(r.answer(), Ok(Rollback::NeedsReboot));
    assert_eq!(r.job, Some("done"));
    assert_eq!(r.helper_code, Some("rolled_back"));
    assert_eq!(r.snapshot, Some(42));
    assert_eq!(r.output_hash.as_deref(), Some(HASH));
    let f = r.fields();
    assert_eq!(f["code"], "rolled_back");
    assert_eq!(f["snapshot"], 42);
    assert_eq!(f["output_hash"], HASH);
    assert_eq!(r.new_default, Some(43));
    assert_eq!(f["new_default"], 43);
    assert_eq!(r.new_default_id, Some(301));
    assert_eq!(f["new_default_id"], 301);
    assert!(!f.contains_key("plan_id"));

    // A run that answered `already_rolled_back` leaves the earlier record
    // in place, older than this start: still a success.
    let mut sd = FakeSystemd::new(Ok(JobResult::Done));
    let r = run(&mut sd, &p, PLAN, "42", "2026-11-22T11:00:00Z");
    assert_eq!(r.code, "rolled_back");
}

#[test]
fn unit_name_is_built_exactly() {
    let (_d, p) = place();
    for id in [
        "pp-1",
        "pp-2026-11-22-abc",
        &format!("pp-{}", "z".repeat(61)),
    ] {
        let mut sd = FakeSystemd::new(Ok(JobResult::Done));
        let _ = run(&mut sd, &p, id, "42", STARTED_AT);
        assert_eq!(sd.units, [format!("pezate-rollback@{id}.service")]);
    }
}

#[test]
fn plan_id_is_checked_again() {
    let (_d, p) = place();
    for bad in [
        "",
        "pp-",
        "pp-A",
        "pp-1.service",
        "pp-1/../x",
        "pp-1 x",
        "pp-\\x2d",
        "pp-1@x",
        "pezate-healthcheck@nginx",
        "x",
    ] {
        let mut sd = FakeSystemd::new(Ok(JobResult::Done));
        let r = run(&mut sd, &p, bad, "42", STARTED_AT);
        assert_eq!(
            (r.code, r.detail),
            (BAD_INPUT, Some("bad_plan_id")),
            "{bad:?}"
        );
        assert!(sd.units.is_empty(), "{bad:?}: nothing started");
        assert!(CHECK_BY_PERSON.contains(&r.code));
        assert_eq!(read_result(&p, bad).unwrap_err(), "bad_plan_id");
    }
    for snap in ["", "0", "042", "x", "4294967296", "1 "] {
        let mut sd = FakeSystemd::new(Ok(JobResult::Done));
        let r = run(&mut sd, &p, PLAN, snap, STARTED_AT);
        assert_eq!(
            (r.code, r.detail),
            (BAD_INPUT, Some("bad_snapshot")),
            "{snap:?}"
        );
        assert!(sd.units.is_empty());
    }
}

#[test]
fn failures_before_the_switch_keep_the_helper_code() {
    let (_d, p) = place();
    for code in RETRYABLE {
        let mut sd =
            FakeSystemd::new(Ok(JobResult::Failed)).writing(&p, record(code, Some(42), STARTED_AT));
        let r = run(&mut sd, &p, PLAN, "42", STARTED_AT);
        assert_eq!(r.code, *code);
        assert_eq!(r.helper_code, Some(*code));
        assert_eq!(r.job, Some("job_failed"));
        assert_eq!(r.answer().unwrap_err().code, *code);
        assert!(!CHECK_BY_PERSON.contains(code));
    }
    // Every helper code is either retryable, a success, or handled below.
    for (c, _) in HELPER_CODES {
        let other = [
            "rolled_back",
            "already_rolled_back",
            "outcome_unknown",
            "snapper_failed",
            "switch_unverified",
            "bad_args",
            "bad_plan_id",
            "escaped_plan_id",
            "not_root",
            "users_unreadable",
            "user_missing",
            "result_dir_invalid",
            "result_lock_failed",
            "result_invalid",
            "result_write_failed",
        ];
        assert!(RETRYABLE.contains(c) ^ other.contains(c), "{c}");
    }
}

#[test]
fn failures_a_person_must_check() {
    let (_d, p) = place();
    let fresh = "2026-11-22T10:00:01Z";
    let old = "2026-11-22T09:59:59Z";
    let cases: Vec<(&str, JobResult, Option<Vec<u8>>, &str)> = vec![
        // The switch may have begun.
        (
            "started",
            JobResult::Failed,
            Some(record(STARTED, Some(42), old)),
            OUTCOME_UNKNOWN,
        ),
        (
            "started done",
            JobResult::Done,
            Some(record(STARTED, Some(42), fresh)),
            OUTCOME_UNKNOWN,
        ),
        (
            "snapper_failed",
            JobResult::Failed,
            Some(record("snapper_failed", Some(42), fresh)),
            OUTCOME_UNKNOWN,
        ),
        (
            "outcome_unknown",
            JobResult::Failed,
            Some(record("outcome_unknown", Some(42), fresh)),
            OUTCOME_UNKNOWN,
        ),
        // Snapper exited 0 but the new default could not be verified.
        (
            "switch_unverified",
            JobResult::Failed,
            Some(record("switch_unverified", Some(42), fresh)),
            OUTCOME_UNKNOWN,
        ),
        (
            "switch_unverified stale",
            JobResult::Failed,
            Some(record("switch_unverified", Some(42), old)),
            OUTCOME_UNKNOWN,
        ),
        // No result.
        ("missing", JobResult::Failed, None, RESULT_MISSING),
        ("missing done", JobResult::Done, None, RESULT_MISSING),
        // Not written by this run (the helper stopped before writing).
        (
            "stale",
            JobResult::Failed,
            Some(record("not_latest", Some(42), old)),
            RESULT_STALE,
        ),
        // Disagreements.
        (
            "failure with exit 0",
            JobResult::Done,
            Some(record("not_latest", Some(42), fresh)),
            RESULT_MISMATCH,
        ),
        (
            "success with failure",
            JobResult::Failed,
            Some(record("rolled_back", Some(42), fresh)),
            RESULT_MISMATCH,
        ),
        (
            "other snapshot",
            JobResult::Done,
            Some(record("rolled_back", Some(41), fresh)),
            RESULT_MISMATCH,
        ),
        (
            "no snapshot",
            JobResult::Done,
            Some(record("rolled_back", None, fresh)),
            RESULT_MISMATCH,
        ),
        // A code the helper never writes to the file.
        (
            "unwritten code",
            JobResult::Failed,
            Some(record("not_root", None, fresh)),
            RESULT_INVALID,
        ),
    ];
    for (what, job, file, want) in cases {
        let f = p.dir.join(file_name(PLAN));
        let _ = std::fs::remove_file(&f);
        let mut sd = FakeSystemd::new(Ok(job));
        if let Some(bytes) = file {
            sd = sd.writing(&p, bytes);
        }
        let r = run(&mut sd, &p, PLAN, "42", STARTED_AT);
        assert_eq!(r.code, want, "{what}");
        assert!(CHECK_BY_PERSON.contains(&r.code), "{what}");
        assert_eq!(sd.units.len(), 1, "{what}: started once");
        assert_eq!(r.answer().unwrap_err().code, want, "{what}");
    }
    // Jobs that did not run to the end.
    for (end, want, job) in [
        (JobResult::Timeout, TIMEOUT, "job_timeout"),
        (JobResult::Canceled, JOB_INCOMPLETE, "job_canceled"),
        (JobResult::Dependency, JOB_INCOMPLETE, "job_dependency"),
        (JobResult::Skipped, JOB_INCOMPLETE, "job_skipped"),
    ] {
        let mut sd = FakeSystemd::new(Ok(end)).writing(&p, record("rolled_back", Some(42), fresh));
        let r = run(&mut sd, &p, PLAN, "42", STARTED_AT);
        assert_eq!((r.code, r.job), (want, Some(job)));
        assert_eq!(r.helper_code, None, "the file is not read");
    }
    // The start or the wait failed.
    for (e, want) in [
        ("access_denied", START_FAILED),
        ("no_such_unit", START_FAILED),
        ("bus_unavailable", START_FAILED),
        ("owner_changed", START_FAILED),
    ] {
        let mut sd = FakeSystemd::new(sd_err(e));
        let r = run(&mut sd, &p, PLAN, "42", STARTED_AT);
        assert_eq!((r.code, r.detail), (want, Some(e)));
    }
}

/// The helper refused because its result directory was missing
/// (`result_dir_invalid`, before any change): the job failed and there is
/// neither a directory nor a file. A fixed code a person must check, and
/// the answer is an error, never a success.
#[test]
fn missing_result_directory_is_a_missing_result() {
    let (_d, p) = place();
    std::fs::remove_dir(&p.dir).unwrap();
    assert_eq!(read_result(&p, PLAN), Ok(None));
    let mut sd = FakeSystemd::new(Ok(JobResult::Failed));
    let r = run(&mut sd, &p, PLAN, "42", STARTED_AT);
    assert_eq!((r.code, r.job), (RESULT_MISSING, Some("job_failed")));
    assert_eq!(r.helper_code, None);
    assert!(CHECK_BY_PERSON.contains(&r.code));
    assert_eq!(sd.units.len(), 1);
    assert_eq!(r.answer().unwrap_err().code, RESULT_MISSING);
    assert!(!p.dir.exists(), "the executor does not make it either");
}

#[test]
fn timeout_is_never_started_again() {
    let (_d, p) = place();
    for e in ["deadline_exceeded", "no_reply"] {
        let mut sd =
            FakeSystemd::new(sd_err(e)).writing(&p, record("rolled_back", Some(42), STARTED_AT));
        let r = run(&mut sd, &p, PLAN, "42", STARTED_AT);
        assert_eq!((r.code, r.detail), (TIMEOUT, Some(e)));
        assert_eq!(sd.units.len(), 1, "one start, no second");
        assert_eq!(r.helper_code, None, "the helper may still run: not read");
        assert!(CHECK_BY_PERSON.contains(&r.code));
    }
}

fn read(p: &ResultPlace) -> Result<Option<ResultRecord>, &'static str> {
    read_result(p, PLAN)
}

#[test]
fn bad_result_files_are_refused() {
    let (_d, p) = place();
    let good = record("rolled_back", Some(42), STARTED_AT);
    write(&p, &good, FILE_MODE);
    assert_eq!(read(&p).unwrap().unwrap().code, "rolled_back");

    // Too open, or not exactly 0640.
    for mode in [0o644, 0o660, 0o666, 0o600, 0o440, 0o2640, 0o4640] {
        write(&p, &good, mode);
        assert_eq!(read(&p).unwrap_err(), "bad_mode", "{mode:o}");
    }
    // Owner and group (the test cannot chown, so these are checked on
    // what fstat would say).
    let m = Meta {
        regular: true,
        uid: p.owner,
        gid: p.group,
        mode: 0o100_640,
        size: 10,
    };
    assert_eq!(check_meta(&m, &p), Ok(()));
    let bad = |f: &dyn Fn(&mut Meta)| {
        let mut x = m;
        f(&mut x);
        check_meta(&x, &p).unwrap_err()
    };
    assert_eq!(bad(&|x| x.uid = p.owner.wrapping_add(1)), "wrong_owner");
    assert_eq!(bad(&|x| x.gid = p.group.wrapping_add(1)), "wrong_group");
    assert_eq!(bad(&|x| x.regular = false), "not_regular");
    assert_eq!(bad(&|x| x.size = MAX_RESULT as u64 + 1), "too_large");
    // A directory owned by someone else is refused before any file.
    let other = ResultPlace {
        owner: p.owner.wrapping_add(1),
        ..p.clone()
    };
    write(&p, &good, FILE_MODE);
    assert_eq!(read(&other).unwrap_err(), "dir_invalid");
    let other = ResultPlace {
        group: p.group.wrapping_add(1),
        ..p.clone()
    };
    assert_eq!(read(&other).unwrap_err(), "dir_invalid");

    // A symbolic link, even to a good file.
    let f = p.dir.join(file_name(PLAN));
    let real = p.dir.join("real");
    std::fs::write(&real, &good).unwrap();
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(FILE_MODE)).unwrap();
    let _ = std::fs::remove_file(&f);
    std::os::unix::fs::symlink(&real, &f).unwrap();
    assert_eq!(read(&p).unwrap_err(), "link");
    std::fs::remove_file(&f).unwrap();
    // Not a regular file.
    std::fs::create_dir(&f).unwrap();
    assert_eq!(read(&p).unwrap_err(), "not_regular");
    std::fs::remove_dir(&f).unwrap();

    // Garbage.
    let with = |k: &str, v: serde_json::Value| {
        let mut j: serde_json::Value = serde_json::from_slice(&good).unwrap();
        j[k] = v;
        serde_json::to_vec(&j).unwrap()
    };
    let big = format!(
        "{{\"v\":1,\"plan_id\":\"pp-1\",\"code\":\"rolled_back\",\"snapshot\":42,\"at\":\"{STARTED_AT}\",\"output_hash\":\"{}\"}}",
        "x".repeat(MAX_RESULT)
    );
    let mut dup = good.clone();
    dup.pop();
    dup.extend_from_slice(b",\"code\":\"rolled_back\"}");
    for (what, bytes, want) in [
        ("empty", Vec::new(), "json"),
        ("text", b"rolled_back\n".to_vec(), "json"),
        ("not utf-8", b"\xff\xfe".to_vec(), "json"),
        ("extra field", with("extra", 1.into()), "json"),
        ("duplicate field", dup, "json"),
        ("snapshot as text", with("snapshot", "42".into()), "json"),
        ("negative snapshot", with("snapshot", (-1).into()), "json"),
        ("version", with("v", 3.into()), "version"),
        (
            "other plan",
            with("plan_id", "pp-2".into()),
            "plan_mismatch",
        ),
        (
            "unknown code",
            with("code", "switched".into()),
            "unknown_code",
        ),
        (
            "bad time",
            with("at", "2026-11-22 10:00:00".into()),
            "bad_time",
        ),
        (
            "bad hash",
            with("output_hash", "sha256:xyz".into()),
            "bad_output_hash",
        ),
        (
            "id of the top level",
            with("new_default_id", 5.into()),
            "bad_new_default_id",
        ),
        (
            "id below the first subvolume",
            with("new_default_id", 255.into()),
            "bad_new_default_id",
        ),
        (
            "id above the last subvolume",
            with("new_default_id", u64::MAX.into()),
            "bad_new_default_id",
        ),
        (
            "id without the snapshot",
            with("new_default", serde_json::Value::Null),
            "bad_new_default_id",
        ),
        ("too large", big.into_bytes(), "too_large"),
    ] {
        write(&p, &bytes, FILE_MODE);
        assert_eq!(read(&p).unwrap_err(), want, "{what}");
        // Through the whole path: a person checks.
        let mut sd = FakeSystemd::new(Ok(JobResult::Done));
        let r = run(&mut sd, &p, PLAN, "42", STARTED_AT);
        assert_eq!((r.code, r.detail), (RESULT_INVALID, Some(want)), "{what}");
    }

    // The directory: missing is "no result", a link or too open is refused.
    let (_d2, q) = place();
    std::fs::remove_dir(&q.dir).unwrap();
    assert_eq!(read(&q), Ok(None));
    std::os::unix::fs::symlink(&p.dir, &q.dir).unwrap();
    assert_eq!(read(&q).unwrap_err(), "dir_invalid");
    std::fs::remove_file(&q.dir).unwrap();
    std::fs::create_dir(&q.dir).unwrap();
    std::fs::set_permissions(&q.dir, std::fs::Permissions::from_mode(0o770)).unwrap();
    assert_eq!(read(&q).unwrap_err(), "dir_invalid");
}

#[test]
fn record_round_trips_with_the_helper_format() {
    let bytes = record("rolled_back", Some(7), STARTED_AT);
    let rec = parse_result(&bytes, PLAN).unwrap();
    assert_eq!(rec.snapshot, Some(7));
    assert_eq!(rec.exit_status, Some(0));
    // Optional fields may be absent, as the helper writes them.
    let rec = parse_result(
        br#"{"v":1,"plan_id":"pp-1","code":"not_latest","snapshot":null,"at":"2026-11-22T10:00:00Z"}"#,
        PLAN,
    )
    .unwrap();
    assert_eq!(rec.output_hash, None);
    assert_eq!(
        result_dir(Path::new("/var/lib/pezate-exec")),
        Path::new(RESULT_DIR)
    );
    let mut seen = std::collections::BTreeSet::new();
    for c in CHECK_BY_PERSON.iter().chain(RETRYABLE) {
        assert!(seen.insert(*c), "{c}");
        assert!(crate::view::is_code(c), "{c}");
    }
}

/// The four helper codes for the default subvolume, as listed: three
/// failures before the switch kept as they are, and `switch_unverified`
/// after which the switch may have happened.
#[test]
fn the_default_subvolume_codes() {
    for (code, n) in [
        ("default_changed", 43),
        ("default_not_recorded", 44),
        ("switch_unverified", 45),
        ("btrfs_not_found", 46),
    ] {
        assert!(HELPER_CODES.contains(&(code, n)), "{code}");
        assert!(crate::view::is_code(code), "{code}");
    }
    for code in ["default_changed", "default_not_recorded", "btrfs_not_found"] {
        assert!(RETRYABLE.contains(&code), "{code}");
        assert!(!AFTER_SWITCH_BEGAN.contains(&code), "{code}");
    }
    assert!(AFTER_SWITCH_BEGAN.contains(&"switch_unverified"));
    assert!(!RETRYABLE.contains(&"switch_unverified"));
    // Whatever the job says, and never `rolled_back`.
    let (_d, p) = place();
    for job in [JobResult::Done, JobResult::Failed] {
        let mut sd = FakeSystemd::new(Ok(job))
            .writing(&p, record("switch_unverified", Some(42), STARTED_AT));
        let r = run(&mut sd, &p, PLAN, "42", STARTED_AT);
        assert_eq!(r.code, OUTCOME_UNKNOWN);
        assert_eq!(r.helper_code, Some("switch_unverified"));
        assert!(!r.rolled_back());
        assert_eq!(r.answer().unwrap_err().code, OUTCOME_UNKNOWN);
    }
    assert_eq!(OUTCOME_UNKNOWN, pezate_exec::ROLLBACK_OUTCOME_UNKNOWN);
    assert_eq!(
        OUTCOME_UNKNOWN,
        pezate_ipc::warning::ROLLBACK_OUTCOME_UNKNOWN
    );
}

/// Gate 3's two codes: failures before the switch, kept as they are, with
/// their exit statuses.
#[test]
fn the_boot_compare_codes() {
    for (code, n) in [(BOOT_CHANGED, 50), (BOOT_FAILED, 51)] {
        assert!(HELPER_CODES.contains(&(code, n)), "{code}");
        assert!(RETRYABLE.contains(&code), "{code}");
        assert!(!AFTER_SWITCH_BEGAN.contains(&code), "{code}");
        assert!(crate::view::is_code(code), "{code}");
    }
    assert_eq!(BOOT_CHANGED, "boot_changed_since_snapshot");
    assert_eq!(BOOT_FAILED, "boot_compare_failed");
    // No exit status is used twice (but the two successes' 0).
    let mut seen = std::collections::BTreeSet::new();
    for (c, n) in HELPER_CODES.iter().filter(|(_, n)| *n != 0) {
        assert!(seen.insert(*n), "{c} {n}");
    }
}

/// The helper's gate 3 fields reach the report and the `rollback_result`
/// event as they are: the two summaries, what changed, the counts, the
/// detail. Never a file name.
#[test]
fn boot_compare_results_reach_the_event() {
    let (_d, p) = place();
    let mut sd = FakeSystemd::new(Ok(JobResult::Failed))
        .writing(&p, record(BOOT_CHANGED, Some(42), STARTED_AT));
    let r = run(&mut sd, &p, PLAN, "42", STARTED_AT);
    assert_eq!(r.code, BOOT_CHANGED);
    assert_eq!(r.answer().unwrap_err().code, BOOT_CHANGED);
    assert_eq!(r.boot_before.as_deref(), Some(BOOT_A));
    assert_eq!(r.boot_now.as_deref(), Some(BOOT_B));
    assert_eq!(r.boot_changed, ["kernel", "initrd"]);
    assert_eq!(r.boot_entries, Some([12, 14]));
    assert_eq!(r.boot_detail, Some("kernel"));
    let f = r.fields();
    assert_eq!(f["code"], BOOT_CHANGED);
    assert_eq!(f["helper_code"], BOOT_CHANGED);
    assert_eq!(f["boot_before"], BOOT_A);
    assert_eq!(f["boot_now"], BOOT_B);
    assert_eq!(f["boot_changed"], serde_json::json!(["kernel", "initrd"]));
    assert_eq!(f["boot_entries"], serde_json::json!([12, 14]));
    assert_eq!(f["boot_detail"], "kernel");

    let mut sd = FakeSystemd::new(Ok(JobResult::Failed))
        .writing(&p, record(BOOT_FAILED, Some(42), STARTED_AT));
    let r = run(&mut sd, &p, PLAN, "42", STARTED_AT);
    assert_eq!(r.code, BOOT_FAILED);
    let f = r.fields();
    assert_eq!(f["boot_detail"], "limits");
    for k in ["boot_before", "boot_now", "boot_changed", "boot_entries"] {
        assert!(!f.contains_key(k), "{k}");
    }

    // A success after gate 3 passed: both summaries, the same, recorded.
    let mut j: serde_json::Value =
        serde_json::from_slice(&record("rolled_back", Some(42), STARTED_AT)).unwrap();
    j["boot_before"] = BOOT_A.into();
    j["boot_now"] = BOOT_A.into();
    j["boot_entries"] = serde_json::json!([12, 12]);
    let mut sd = FakeSystemd::new(Ok(JobResult::Done)).writing(&p, serde_json::to_vec(&j).unwrap());
    let r = run(&mut sd, &p, PLAN, "42", STARTED_AT);
    assert_eq!(r.code, "rolled_back");
    let f = r.fields();
    assert_eq!(f["boot_before"], BOOT_A);
    assert_eq!(f["boot_now"], BOOT_A);
    assert_eq!(f["boot_entries"], serde_json::json!([12, 12]));
    assert!(!f.contains_key("boot_changed") && !f.contains_key("boot_detail"));

    // Without gate 3's fields (an older helper, or a failure before it),
    // none of them is in the event.
    let mut sd = FakeSystemd::new(Ok(JobResult::Failed))
        .writing(&p, record("not_latest", Some(42), STARTED_AT));
    let f = run(&mut sd, &p, PLAN, "42", STARTED_AT).fields();
    for k in [
        "boot_before",
        "boot_now",
        "boot_changed",
        "boot_entries",
        "boot_detail",
    ] {
        assert!(!f.contains_key(k), "{k}");
    }
}

/// `tombstone_unwritten` is optional, one of the closed list when there,
/// and goes to the audit event as recorded.
#[test]
fn tombstone_unwritten_is_optional_and_closed() {
    let old = format!(
        "{{\"v\":1,\"plan_id\":\"{PLAN}\",\"code\":\"rolled_back\",\"snapshot\":42,\"at\":\"{STARTED_AT}\",\"exit_status\":0}}"
    );
    let rec = parse_result(old.as_bytes(), PLAN).unwrap();
    assert_eq!(rec.tombstone_unwritten, None);
    let v = serde_json::to_value(&rec).unwrap();
    assert!(v.get(TOMBSTONE_UNWRITTEN).is_none());
    let mut j: serde_json::Value = serde_json::from_str(&old).unwrap();
    for r in TOMBSTONE_REASONS {
        j[TOMBSTONE_UNWRITTEN] = (*r).into();
        let rec = parse_result(&serde_json::to_vec(&j).unwrap(), PLAN).unwrap();
        assert_eq!(rec.tombstone_unwritten.as_deref(), Some(*r));
    }
    for bad in ["", "other", "write_failed "] {
        j[TOMBSTONE_UNWRITTEN] = bad.into();
        assert_eq!(
            parse_result(&serde_json::to_vec(&j).unwrap(), PLAN).unwrap_err(),
            "bad_tombstone_reason",
            "{bad:?}"
        );
    }
    j[TOMBSTONE_UNWRITTEN] = 1.into();
    assert_eq!(
        parse_result(&serde_json::to_vec(&j).unwrap(), PLAN).unwrap_err(),
        "json"
    );

    // Carried to the report and the event; absent when not recorded.
    let (_d, p) = place();
    let mut rec: ResultRecord =
        serde_json::from_slice(&record("rolled_back", Some(42), "2026-11-22T10:00:05Z")).unwrap();
    rec.tombstone_unwritten = Some("same_subvolume".into());
    let mut sd =
        FakeSystemd::new(Ok(JobResult::Done)).writing(&p, serde_json::to_vec(&rec).unwrap());
    let r = run(&mut sd, &p, PLAN, "42", STARTED_AT);
    assert_eq!(r.code, "rolled_back");
    assert_eq!(r.tombstone_unwritten, Some("same_subvolume"));
    assert_eq!(r.fields()[TOMBSTONE_UNWRITTEN], "same_subvolume");
    let mut sd = FakeSystemd::new(Ok(JobResult::Done))
        .writing(&p, record("rolled_back", Some(42), "2026-11-22T10:00:05Z"));
    let r = run(&mut sd, &p, PLAN, "42", STARTED_AT);
    assert_eq!(r.tombstone_unwritten, None);
    assert!(!r.fields().contains_key(TOMBSTONE_UNWRITTEN));
}

/// No code of the rollback path is class B: a plan stopped there may or
/// may not have been switched, so it is class C (the machine's state is
/// not known). The helper's codes, the retryable ones and the executor's
/// own, all of them.
#[test]
fn no_rollback_code_is_class_b() {
    use pezate_exec::{attention_class, AttentionClass};
    let codes = HELPER_CODES
        .iter()
        .map(|(c, _)| *c)
        .chain(RETRYABLE.iter().copied())
        .chain(CHECK_BY_PERSON.iter().copied());
    for c in codes {
        assert_eq!(attention_class(Some(c)), AttentionClass::SafetyLost, "{c}");
    }
}

/// Every code this crate can leave a `needs_attention` plan with is placed
/// in the executor's display-class table on purpose (none is
/// `state_unknown` only by default): the rollback codes, the helper's
/// refusals before the switch, the diff restore unit's codes, and a
/// failed save of the daemon.
#[test]
fn every_daemon_code_has_a_display_class() {
    use pezate_exec::{restore_class, RestoreClass, RESTORE_CLASSES};
    let diff_io = [
        crate::diff_io::TIMEOUT,
        crate::diff_io::START_FAILED,
        crate::diff_io::JOB_INCOMPLETE,
        crate::diff_io::RESULT_MISSING,
        crate::diff_io::RESULT_INVALID,
        crate::diff_io::RESULT_STALE,
        crate::diff_io::INPUT_FAILED,
    ];
    let all = CHECK_BY_PERSON
        .iter()
        .chain(RETRYABLE)
        .chain(&diff_io)
        .chain(&[BAD_INPUT, "persist_failed"]);
    for c in all {
        assert!(
            RESTORE_CLASSES.iter().any(|(k, _)| k == c),
            "{c} has no display class"
        );
    }
    // Where a person cannot tell whether the switch happened.
    for c in CHECK_BY_PERSON.iter().filter(|c| **c != BAD_INPUT) {
        assert_eq!(restore_class(Some(c)), RestoreClass::StateUnknown, "{c}");
    }
    for c in diff_io {
        assert_eq!(restore_class(Some(c)), RestoreClass::StateUnknown, "{c}");
    }
    // Refused before anything was changed.
    assert_eq!(restore_class(Some(BAD_INPUT)), RestoreClass::RollbackFailed);
    for c in RETRYABLE {
        assert_eq!(restore_class(Some(c)), RestoreClass::RollbackFailed, "{c}");
    }
}

/// A failed switch's result carrying what the helper listed after it.
fn with_left_behind(code: &str, numbers: Option<Vec<u32>>, unread: Option<&str>) -> ResultRecord {
    let mut rec = parse_result(&record(code, Some(42), STARTED_AT), PLAN).unwrap();
    rec.left_behind = numbers;
    rec.left_behind_unread = unread.map(str::to_string);
    rec
}

#[test]
fn left_behind_goes_to_the_report_and_the_event() {
    for code in ["snapper_failed", "switch_unverified"] {
        let rec = with_left_behind(code, Some(vec![45, 46]), None);
        let r = decide(JobResult::Failed, Ok(Some(rec)), 42, STARTED_AT);
        assert_eq!(r.code, OUTCOME_UNKNOWN, "{code}");
        assert_eq!(r.left_behind, Some(vec![45, 46]), "{code}");
        assert_eq!(r.left_behind_unread, None, "{code}");
        let f = r.fields();
        assert_eq!(f["left_behind"], serde_json::json!([45, 46]), "{code}");
        assert!(f.get("left_behind_unread").is_none(), "{code}");
        // The code and the answer are those of the same file without it.
        let plain = decide(
            JobResult::Failed,
            parse_result(&record(code, Some(42), STARTED_AT), PLAN).map(Some),
            42,
            STARTED_AT,
        );
        assert_eq!((r.code, r.detail), (plain.code, plain.detail), "{code}");
        assert_eq!(r.answer(), plain.answer(), "{code}");
    }
    for (numbers, unread) in [
        (None, "timeout"),
        (None, "list_failed"),
        (Some((43..=50).collect::<Vec<u32>>()), "too_many"),
    ] {
        let rec = with_left_behind("snapper_failed", numbers.clone(), Some(unread));
        let r = decide(JobResult::Failed, Ok(Some(rec)), 42, STARTED_AT);
        assert_eq!(r.left_behind, numbers);
        assert_eq!(r.left_behind_unread, Some(unread));
        assert_eq!(r.fields()["left_behind_unread"], unread);
    }
    // Not of the shape (a record not from the parse): neither is kept.
    let rec = with_left_behind("snapper_failed", Some(vec![46, 45]), None);
    let r = decide(JobResult::Failed, Ok(Some(rec)), 42, STARTED_AT);
    assert_eq!(r.code, OUTCOME_UNKNOWN);
    assert_eq!((r.left_behind, r.left_behind_unread), (None, None));
    let rec = with_left_behind("snapper_failed", None, Some("deleted"));
    let r = decide(JobResult::Failed, Ok(Some(rec)), 42, STARTED_AT);
    assert_eq!((r.left_behind, r.left_behind_unread), (None, None));
}

#[test]
fn a_result_of_another_version_needs_a_person() {
    // What an executor that reads only version 1 says of a file of
    // version 2 (`version`), and this one of a later version: a person
    // checks, nothing is retried.
    let r = decide(JobResult::Failed, Err("version"), 42, STARTED_AT);
    assert_eq!(r.code, RESULT_INVALID);
    assert_eq!(r.detail, Some("version"));
    assert!(CHECK_BY_PERSON.contains(&r.code));
    assert!(!RETRYABLE.contains(&r.code));
    let mut j: serde_json::Value =
        serde_json::from_slice(&record("snapper_failed", Some(42), STARTED_AT)).unwrap();
    j["v"] = 3.into();
    assert_eq!(
        parse_result(&serde_json::to_vec(&j).unwrap(), PLAN),
        Err("version")
    );
    // A file of version 1 is still read.
    j["v"] = 1.into();
    let rec = parse_result(&serde_json::to_vec(&j).unwrap(), PLAN).unwrap();
    let r = decide(JobResult::Failed, Ok(Some(rec)), 42, STARTED_AT);
    assert_eq!(r.code, OUTCOME_UNKNOWN);
    assert_eq!(r.left_behind, None);
}

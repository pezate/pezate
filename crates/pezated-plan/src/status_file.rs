// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The planner's status file `plan-status.json` (`pezate-plan-status/1`,
//! see [`pezate_plan_model::plan_status`]).
//!
//! After every run that asked a model, and after a run that did not
//! because the host is not declared `PL0` or `PL1`
//! ([`NOT_ATTEMPTED`](pezate_plan_model::plan_status::NOT_ATTEMPTED), not
//! a failure), the binary writes one small file
//! into its status directory (default
//! [`PLAN_STATUS_DIR`](pezate_plan_model::plan_status::PLAN_STATUS_DIR),
//! mode 0755), with mode 0644, atomically: the time of the attempt, the
//! last success, the result code ([`ACCEPTED`](pezate_plan_model::plan_status::ACCEPTED),
//! the model call's error code, or `answer_refused`) and how many attempts
//! failed in a row. The notifier reads it to tell `ai_unavailable`. It
//! holds no text: no model output, no advisory text, no plan id.
//!
//! The previous file is read strictly
//! ([`pezate_plan_model::plan_status::read_file`], owned by the planner's
//! own uid); one that cannot be used is logged as `plan_status_reset` with
//! its code and the count starts again.
//!
//! Nothing here fails the run:
//!
//! - a missing status directory (the lookup fails with ENOENT, as before
//!   the package's tmpfiles ran): nothing is written and
//!   `plan_status_skipped` is logged with the directory and the code
//!   [`STATUS_DIR_MISSING`];
//! - any other failure (a status path that is not a directory, a write
//!   that fails): `plan_status_failed` with the code;
//! - a written file: `plan_status_written` with its SHA-256, the result and
//!   the count.
//!
//! Only a failure to write the audit log itself is an error, as for every
//! event.

use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use pezate_plan_model::plan_status::{read_file, PlanStatus, PLAN_STATUS_FILE, PLAN_STATUS_MODE};
use serde_json::{json, Value};

use crate::event_kind;

/// `code` of `plan_status_skipped`: the status directory does not exist.
pub const STATUS_DIR_MISSING: &str = "status_dir_missing";

/// Write `bytes` as `dir/name`, atomically, with `mode` (set on the open
/// temporary file before any byte is written): `.<name>.tmp`, created new,
/// flushed, renamed over `name`, then the directory synced. A temporary
/// file left by a crashed run is removed first (the planner is the only
/// writer of its status directory). Error codes: `dir_not_dir`,
/// `tmp_failed`, `write_failed`, `rename_failed`, `sync_dir_failed`.
pub(crate) fn write_atomic_mode(
    dir: &Path,
    name: &str,
    bytes: &[u8],
    mode: u32,
) -> Result<(), &'static str> {
    let meta = fs::symlink_metadata(dir).map_err(|_| "dir_not_dir")?;
    if !meta.file_type().is_dir() {
        return Err("dir_not_dir");
    }
    let tmp = dir.join(format!(".{name}.tmp"));
    match fs::symlink_metadata(&tmp) {
        Ok(m) if m.file_type().is_dir() => return Err("tmp_failed"),
        Ok(_) => fs::remove_file(&tmp).map_err(|_| "tmp_failed")?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err("tmp_failed"),
    }
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|_| "tmp_failed")?;
    let written = file
        .set_permissions(fs::Permissions::from_mode(mode))
        .and_then(|()| file.write_all(bytes))
        .and_then(|()| file.sync_all());
    drop(file);
    if written.is_err() {
        let _ = fs::remove_file(&tmp);
        return Err("write_failed");
    }
    if fs::rename(&tmp, dir.join(name)).is_err() {
        let _ = fs::remove_file(&tmp);
        return Err("rename_failed");
    }
    fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|_| "sync_dir_failed")
}

/// Record one AI attempt at `now` (`YYYY-MM-DDTHH:MM:SSZ`) that gave
/// `result` in `dir`, with the name of the model backend used (`backend`,
/// such as `chat_completions` or `recorded`); `uid` is the planner's own,
/// which must own the previous file. `Err` only when `audit` fails.
/// Returns the status written, if any.
pub fn record(
    dir: &Path,
    uid: u32,
    now: &str,
    result: &str,
    backend: Option<&str>,
    audit: &mut dyn FnMut(&'static str, Value) -> Result<String, String>,
) -> Result<Option<PlanStatus>, String> {
    if let Err(e) = fs::symlink_metadata(dir) {
        if e.kind() == std::io::ErrorKind::NotFound {
            audit(
                event_kind::PLAN_STATUS_SKIPPED,
                json!({"dir": dir.display().to_string(), "code": STATUS_DIR_MISSING}),
            )?;
            return Ok(None);
        }
    }
    let previous = match read_file(&dir.join(PLAN_STATUS_FILE), uid) {
        Ok(p) => p,
        Err(code) => {
            audit(
                event_kind::PLAN_STATUS_RESET,
                json!({"file": PLAN_STATUS_FILE, "code": code}),
            )?;
            None
        }
    };
    let next = PlanStatus::next(previous.as_ref(), now, result).with_backend(backend);
    let written = next
        .encode()
        .map_err(|e| e.code)
        .and_then(|b| write_atomic_mode(dir, PLAN_STATUS_FILE, &b, PLAN_STATUS_MODE).map(|()| b));
    match written {
        Ok(bytes) => {
            audit(
                event_kind::PLAN_STATUS_WRITTEN,
                json!({"file": PLAN_STATUS_FILE,
                       "sha256": pezate_plan_model::hash_bytes(&bytes),
                       "result": next.last_result,
                       "consecutive_ai_failures": next.consecutive_ai_failures}),
            )?;
            Ok(Some(next))
        }
        Err(code) => {
            audit(
                event_kind::PLAN_STATUS_FAILED,
                json!({"file": PLAN_STATUS_FILE, "code": code}),
            )?;
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use pezate_plan_model::plan_status::{ACCEPTED, ANSWER_REFUSED};
    use std::os::unix::fs::MetadataExt;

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
        let d =
            std::env::temp_dir().join(format!("pezated-plan-status-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        TmpDir(d)
    }

    struct Log(Vec<(&'static str, Value)>);

    impl Log {
        fn run(&mut self, dir: &Path, uid: u32, now: &str, result: &str) -> Option<PlanStatus> {
            let mut f = |e: &'static str, v: Value| -> Result<String, String> {
                self.0.push((e, v));
                Ok(String::new())
            };
            record(dir, uid, now, result, Some("recorded"), &mut f).unwrap()
        }

        fn last(&self) -> (&'static str, Value) {
            self.0.last().cloned().unwrap()
        }
    }

    #[test]
    fn written_counted_and_read_back() {
        let root = tmp("write");
        let dir = root.join("status");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        let uid = fs::metadata(&dir).unwrap().uid();
        let mut log = Log(Vec::new());
        let s = log
            .run(&dir, uid, "2026-11-24T01:00:00Z", ACCEPTED)
            .unwrap();
        assert_eq!(s.consecutive_ai_failures, 0);
        let s = log
            .run(&dir, uid, "2026-11-24T02:00:00Z", "no_recording")
            .unwrap();
        assert_eq!(s.consecutive_ai_failures, 1);
        let s = log
            .run(&dir, uid, "2026-11-24T03:00:00Z", ANSWER_REFUSED)
            .unwrap();
        assert_eq!(s.consecutive_ai_failures, 2);
        assert_eq!(s.last_success.as_deref(), Some("2026-11-24T01:00:00Z"));
        let p = dir.join(PLAN_STATUS_FILE);
        assert_eq!(fs::metadata(&p).unwrap().mode() & 0o777, 0o644);
        assert_eq!(read_file(&p, uid), Ok(Some(s)));
        let (event, data) = log.last();
        assert_eq!(event, event_kind::PLAN_STATUS_WRITTEN);
        assert_eq!(data["result"], ANSWER_REFUSED);
        assert_eq!(data["consecutive_ai_failures"], 2);
        assert_eq!(
            data["sha256"],
            pezate_plan_model::hash_bytes(&fs::read(&p).unwrap())
        );
        // No temporary file is left.
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_missing_directory_is_skipped() {
        let root = tmp("skip");
        let dir = root.join("status");
        let mut log = Log(Vec::new());
        assert_eq!(
            log.run(&dir, 0, "2026-11-24T03:00:00Z", "no_recording"),
            None
        );
        assert_eq!(
            log.0,
            vec![(
                event_kind::PLAN_STATUS_SKIPPED,
                json!({"dir": dir.display().to_string(), "code": STATUS_DIR_MISSING})
            )]
        );
        assert!(!dir.exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_bad_previous_file_is_reset_and_a_failed_write_is_logged() {
        let root = tmp("reset");
        let dir = root.join("status");
        fs::create_dir(&dir).unwrap();
        let uid = fs::metadata(&dir).unwrap().uid();
        let p = dir.join(PLAN_STATUS_FILE);
        let mut log = Log(Vec::new());
        // Writable by others: not used, counted afresh.
        log.run(&dir, uid, "2026-11-24T01:00:00Z", "no_recording");
        log.run(&dir, uid, "2026-11-24T02:00:00Z", "no_recording");
        fs::set_permissions(&p, fs::Permissions::from_mode(0o666)).unwrap();
        let s = log
            .run(&dir, uid, "2026-11-24T03:00:00Z", "no_recording")
            .unwrap();
        assert_eq!(s.consecutive_ai_failures, 1);
        assert!(log.0.contains(&(
            event_kind::PLAN_STATUS_RESET,
            json!({"file": PLAN_STATUS_FILE, "code": "writable_by_others"})
        )));
        // Another owner's file.
        let s = log.run(
            &dir,
            uid.wrapping_add(1),
            "2026-11-24T04:00:00Z",
            "no_recording",
        );
        assert_eq!(s.map(|s| s.consecutive_ai_failures), Some(1));
        assert!(log.0.contains(&(
            event_kind::PLAN_STATUS_RESET,
            json!({"file": PLAN_STATUS_FILE, "code": "wrong_owner"})
        )));
        // A status path that is a file: logged, not an error.
        let file = root.join("not-a-dir");
        fs::write(&file, b"x").unwrap();
        assert_eq!(log.run(&file, uid, "2026-11-24T05:00:00Z", ACCEPTED), None);
        assert_eq!(
            log.last(),
            (
                event_kind::PLAN_STATUS_FAILED,
                json!({"file": PLAN_STATUS_FILE, "code": "dir_not_dir"})
            )
        );
        let _ = fs::remove_dir_all(&root);
    }
}

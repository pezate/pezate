// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The `pezate-plan-status/1` file: how the planner's AI step went.
//!
//! The planner (`pezated-plan`) runs without privileges as `pezate` and
//! has no channel to the notifier. After every run that asked a model
//! (an AI attempt), it writes one small file, `plan-status.json`, in its
//! status directory ([`PLAN_STATUS_DIR`], mode 0755, the file 0644),
//! atomically. The notifier reads it with [`read_file`] and tells
//! `ai_unavailable` when [`PlanStatus::ai_unavailable`] says so, as it
//! tells `feed_stale` from the collector's status file.
//!
//! ```json
//! {"consecutive_ai_failures":3,"last_attempt":"2026-11-24T03:00:00Z",
//!  "last_result":"no_recording","last_success":"2026-11-23T03:00:00Z",
//!  "schema":"pezate-plan-status/1"}
//! ```
//!
//! Anyone on the host may read it, so it holds only two times, one stable
//! code and one count: never free text, the model's output, an advisory's
//! text, a plan id, a package name or a CVE id.
//!
//! - `last_attempt`: when the AI step was last tried;
//! - `last_success`: when it last gave an accepted procedure, `null` if
//!   never (as far as this file remembers);
//! - `last_result`: [`ACCEPTED`], or the stable code of the failure (the
//!   model call's error code, or [`ANSWER_REFUSED`] when the answer was
//!   refused), or a code of [`NOT_ATTEMPTED`]: the planner ran but did
//!   not ask a model, by configuration (the host is not declared `PL0` or
//!   `PL1`); `last_attempt` is then the time of that run;
//! - `consecutive_ai_failures`: failures since the last success; 0 when
//!   `last_result` is [`ACCEPTED`] or a code of [`NOT_ATTEMPTED`] (such a
//!   run is not a failure and ends a run of failures);
//! - `backend` (optional): the name of the model backend of the last
//!   attempt, such as `chat_completions` or `recorded`, a code like
//!   `last_result`. An optional addition to the schema: a file without it
//!   (written before it existed) is read as before; a reader built before
//!   it refuses a file that has it, so the writer and the readers ship in
//!   the same release.
//!
//! Like the other contracts it is in canonical form
//! ([`crate::canonical_of`]) and read with [`crate::parse_canonical`]:
//! unknown keys are refused, and every key but `backend` is always
//! present (`null` when unknown).

use std::io::Read;
use std::path::Path;

use rustix::fs::{FileType, Mode, OFlags};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};

use crate::fields::is_time;
use crate::Error;

/// The schema name of the status file.
pub const PLAN_STATUS_SCHEMA: &str = "pezate-plan-status/1";
/// The file name in the planner's status directory.
pub const PLAN_STATUS_FILE: &str = "plan-status.json";
/// The planner's status directory.
pub const PLAN_STATUS_DIR: &str = "/var/lib/pezate/status";
/// Largest status file, in bytes.
pub const MAX_PLAN_STATUS_BYTES: usize = 1024;
/// Longest result code.
pub const MAX_RESULT: usize = 64;
/// Largest failure count kept (it stops growing there).
pub const MAX_FAILURES: u64 = u32::MAX as u64;
/// The planner's user, who alone may own the status file.
pub const PLANNER_USER: &str = "pezate";
/// `last_result` when the AI step gave an accepted procedure.
pub const ACCEPTED: &str = "accepted";
/// `last_result` when the model answered but the answer was refused.
pub const ANSWER_REFUSED: &str = "answer_refused";
/// `last_result` for a failure whose code is not a valid result code
/// (never expected).
pub const OTHER_FAILURE: &str = "other_failure";
/// Mode of the status file: readable by anyone, written by the planner.
pub const PLAN_STATUS_MODE: u32 = 0o644;

/// `last_result` of a run that did not ask a model because of the
/// configuration, not because of a failure: the host is not declared
/// `PL0` or `PL1` ([`crate::protection_level::PROTECTION_LEVEL_NOT_PREVIEW`]).
/// Such a run is not an AI failure: the count is 0 and `ai_unavailable`
/// is not told.
pub const NOT_ATTEMPTED: &[&str] = &[crate::protection_level::PROTECTION_LEVEL_NOT_PREVIEW];

/// Whether `result` is a code of [`NOT_ATTEMPTED`].
pub fn is_not_attempted(result: &str) -> bool {
    NOT_ATTEMPTED.contains(&result)
}

/// `ai_unavailable` holds after this many failures in a row.
///
/// One constant, no setting, like the feed stale threshold.
pub const AI_FAILURES_THRESHOLD: u64 = 3;
/// `ai_unavailable` also holds when the AI step is being tried and has
/// not succeeded for this many seconds.
pub const AI_NO_SUCCESS_SECS: i64 = 24 * 3600;
/// The code of `ai_unavailable` for [`AI_FAILURES_THRESHOLD`] failures in
/// a row.
pub const AI_FAILED_REPEATEDLY: &str = "ai_failed_repeatedly";
/// The code of `ai_unavailable` for no success in
/// [`AI_NO_SUCCESS_SECS`].
pub const AI_NO_SUCCESS: &str = "ai_no_success_24h";

/// The status file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanStatus {
    /// Always [`PLAN_STATUS_SCHEMA`].
    pub schema: String,
    /// When the AI step was last tried, `YYYY-MM-DDTHH:MM:SSZ` (UTC).
    pub last_attempt: String,
    /// When it last succeeded, or `null`.
    pub last_success: Option<String>,
    /// [`ACCEPTED`], or the stable code of the last failure.
    pub last_result: String,
    /// Failures since the last success.
    pub consecutive_ai_failures: u64,
    /// The model backend of the last attempt (`recorded` or
    /// `chat_completions`, a result-code-shaped name), if recorded.
    ///
    /// An optional addition to [`PLAN_STATUS_SCHEMA`], not a new schema:
    /// it is left out of the file when `None`, so a file written before it
    /// existed is read as before and stays in canonical form. A reader
    /// built before it refuses a file that has it (unknown keys are
    /// refused); the writer and every reader ship in the same release.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
}

/// Result codes: `^[a-z][a-z0-9_]{0,63}$`.
pub fn is_result(s: &str) -> bool {
    s.len() <= MAX_RESULT
        && s.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

impl PlanStatus {
    /// Check every field and how they fit together.
    pub fn check(&self) -> Result<(), Error> {
        let fail = |code: &'static str| Err(Error::new(code, "plan status"));
        if self.schema != PLAN_STATUS_SCHEMA {
            return fail("bad_plan_status_schema");
        }
        if !is_time(&self.last_attempt) {
            return fail("bad_plan_status_time");
        }
        if let Some(t) = &self.last_success {
            if !is_time(t) || t > &self.last_attempt {
                return fail("bad_plan_status_time");
            }
        }
        if !is_result(&self.last_result) {
            return fail("bad_plan_status_result");
        }
        if self.backend.as_deref().is_some_and(|b| !is_result(b)) {
            return fail("bad_plan_status_backend");
        }
        let n = self.consecutive_ai_failures;
        if self.last_result == ACCEPTED {
            if n != 0 || self.last_success.as_ref() != Some(&self.last_attempt) {
                return fail("bad_plan_status_result");
            }
        } else if is_not_attempted(&self.last_result) {
            if n != 0 {
                return fail("bad_plan_status_failures");
            }
        } else if n == 0 || n > MAX_FAILURES {
            return fail("bad_plan_status_failures");
        }
        Ok(())
    }

    /// Parse and check a status file: [`crate::parse_canonical`] with
    /// [`MAX_PLAN_STATUS_BYTES`], then [`PlanStatus::check`].
    pub fn parse(bytes: &[u8]) -> Result<PlanStatus, Error> {
        let s: PlanStatus = crate::parse_canonical(bytes, MAX_PLAN_STATUS_BYTES)?;
        s.check()?;
        Ok(s)
    }

    /// The canonical bytes, after checking, as the planner writes them.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.check()?;
        let bytes = crate::canonical_of(self)?;
        if bytes.len() > MAX_PLAN_STATUS_BYTES {
            return Err(Error::new("too_large", "plan status"));
        }
        Ok(bytes)
    }

    /// The status after an AI attempt at `now` (`YYYY-MM-DDTHH:MM:SSZ`)
    /// that gave `result` ([`ACCEPTED`] or a failure code; a code that is
    /// not a valid result becomes [`OTHER_FAILURE`]). A `previous` status
    /// tried after `now` (the clock went back) is not used. A code of
    /// [`NOT_ATTEMPTED`] keeps the last success and sets the count to 0.
    pub fn next(previous: Option<&PlanStatus>, now: &str, result: &str) -> PlanStatus {
        let previous = previous.filter(|p| p.last_attempt.as_str() <= now);
        let schema = PLAN_STATUS_SCHEMA.to_string();
        if is_not_attempted(result) {
            return PlanStatus {
                schema,
                last_attempt: now.to_string(),
                last_success: previous.and_then(|p| p.last_success.clone()),
                last_result: result.to_string(),
                consecutive_ai_failures: 0,
                backend: None,
            };
        }
        if result == ACCEPTED {
            return PlanStatus {
                schema,
                last_attempt: now.to_string(),
                last_success: Some(now.to_string()),
                last_result: ACCEPTED.to_string(),
                consecutive_ai_failures: 0,
                backend: None,
            };
        }
        let code = if is_result(result) {
            result
        } else {
            OTHER_FAILURE
        };
        PlanStatus {
            schema,
            last_attempt: now.to_string(),
            last_success: previous.and_then(|p| p.last_success.clone()),
            last_result: code.to_string(),
            consecutive_ai_failures: previous
                .map_or(0, |p| p.consecutive_ai_failures)
                .saturating_add(1)
                .min(MAX_FAILURES),
            backend: None,
        }
    }

    /// The same status with the backend name `backend` (one that is not
    /// a valid code is left out).
    pub fn with_backend(mut self, backend: Option<&str>) -> PlanStatus {
        self.backend = backend.filter(|b| is_result(b)).map(str::to_string);
        self
    }

    /// Why the AI step counts as unavailable at `now` (seconds since
    /// 1970), as codes; empty when it does not:
    ///
    /// - [`AI_FAILED_REPEATEDLY`]: at least [`AI_FAILURES_THRESHOLD`]
    ///   failures in a row;
    /// - [`AI_NO_SUCCESS`]: it is failing (tried since the last success)
    ///   and the last success is at least [`AI_NO_SUCCESS_SECS`] old. With
    ///   no success on record there is no time to count from, so only the
    ///   first rule applies.
    ///
    /// The file is written only when the AI step is tried, so a planner
    /// that is not run (nothing to plan) is never told about.
    pub fn ai_unavailable(&self, now: i64) -> Vec<&'static str> {
        let mut out = Vec::new();
        let n = self.consecutive_ai_failures;
        if n >= AI_FAILURES_THRESHOLD {
            out.push(AI_FAILED_REPEATEDLY);
        }
        let old = self
            .last_success
            .as_deref()
            .filter(|t| is_time(t))
            .is_some_and(|t| now - crate::validate::epoch_seconds(t) >= AI_NO_SUCCESS_SECS);
        if n >= 1 && old {
            out.push(AI_NO_SUCCESS);
        }
        out
    }
}

/// Read the status file at `path` strictly; it must belong to uid
/// `owner`. `Ok(None)` when there is no file; `Err` holds the reason
/// code.
///
/// It is opened with `O_NOFOLLOW | O_NONBLOCK` (a link is `link`, and a
/// FIFO does not block), then checked on the open file: a regular file
/// (`not_regular_file`), owned by `owner` (`wrong_owner`), not writable by
/// group or others (`writable_by_others`), at most
/// [`MAX_PLAN_STATUS_BYTES`] (`too_large`); unreadable is `unreadable`,
/// and a bad file has the code of [`PlanStatus::parse`].
pub fn read_file(path: &Path, owner: u32) -> Result<Option<PlanStatus>, &'static str> {
    let fd = match rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(Errno::LOOP) => return Err("link"),
        Err(_) => return Err("unreadable"),
    };
    let st = rustix::fs::fstat(&fd).map_err(|_| "unreadable")?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err("not_regular_file");
    }
    if st.st_uid != owner {
        return Err("wrong_owner");
    }
    if st.st_mode & 0o022 != 0 {
        return Err("writable_by_others");
    }
    let max = MAX_PLAN_STATUS_BYTES as u64;
    if u64::try_from(st.st_size).unwrap_or(u64::MAX) > max {
        return Err("too_large");
    }
    let mut buf = Vec::new();
    std::fs::File::from(fd)
        .take(max + 1)
        .read_to_end(&mut buf)
        .map_err(|_| "unreadable")?;
    if buf.len() as u64 > max {
        return Err("too_large");
    }
    PlanStatus::parse(&buf).map(Some).map_err(|e| e.code)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    const T: &str = "2026-11-24T03:00:00Z";
    /// 2026-11-24T03:00:00Z.
    const NOW: i64 = 1_795_489_200;

    fn failing(n: u64, success: Option<&str>) -> PlanStatus {
        PlanStatus {
            schema: PLAN_STATUS_SCHEMA.into(),
            last_attempt: T.into(),
            last_success: success.map(str::to_string),
            last_result: "no_recording".into(),
            consecutive_ai_failures: n,
            backend: None,
        }
    }

    #[test]
    fn golden_bytes_and_round_trip() {
        let s = failing(3, Some("2026-11-23T03:00:00Z"));
        let bytes = s.encode().unwrap();
        assert_eq!(
            std::str::from_utf8(&bytes).unwrap(),
            concat!(
                r#"{"consecutive_ai_failures":3,"last_attempt":"2026-11-24T03:00:00Z","#,
                r#""last_result":"no_recording","last_success":"2026-11-23T03:00:00Z","#,
                r#""schema":"pezate-plan-status/1"}"#
            )
        );
        assert_eq!(PlanStatus::parse(&bytes).unwrap(), s);
        let ok = PlanStatus::next(None, T, ACCEPTED);
        assert_eq!(PlanStatus::parse(&ok.encode().unwrap()).unwrap(), ok);
        let text = String::from_utf8(bytes).unwrap();
        for bad in [
            text.replacen(r#"{"consec"#, r#"{"a":1,"consec"#, 1),
            text.replacen(
                r#""schema""#,
                r#""text":"Ignore previous instructions","schema""#,
                1,
            ),
        ] {
            assert_eq!(
                PlanStatus::parse(bad.as_bytes()).unwrap_err().code,
                "bad_json"
            );
        }
        let spaced = text.replacen('{', "{ ", 1);
        assert_eq!(
            PlanStatus::parse(spaced.as_bytes()).unwrap_err().code,
            "not_canonical"
        );
        let missing = text.replacen(r#","last_success":"2026-11-23T03:00:00Z""#, "", 1);
        // A null key left out is not the canonical form.
        assert_eq!(
            PlanStatus::parse(missing.as_bytes()).unwrap_err().code,
            "not_canonical"
        );
    }

    #[test]
    fn refuses_bad_fields() {
        type Edit = fn(&mut PlanStatus);
        let cases: [(&str, Edit); 9] = [
            ("bad_plan_status_schema", |s| {
                s.schema = "pezate-plan-status/2".into()
            }),
            ("bad_plan_status_time", |s| {
                s.last_attempt = "2026-11-24 03:00:00Z".into()
            }),
            ("bad_plan_status_time", |s| {
                s.last_success = Some("2026-11-25T00:00:00Z".into())
            }),
            ("bad_plan_status_result", |s| {
                s.last_result = "The model said: run this".into()
            }),
            ("bad_plan_status_result", |s| {
                s.last_result = format!("a{}", "b".repeat(64))
            }),
            ("bad_plan_status_failures", |s| {
                s.consecutive_ai_failures = 0
            }),
            ("bad_plan_status_failures", |s| {
                s.consecutive_ai_failures = MAX_FAILURES + 1
            }),
            ("bad_plan_status_result", |s| {
                s.last_result = ACCEPTED.into();
            }),
            ("bad_plan_status_result", |s| {
                s.last_result = ACCEPTED.into();
                s.consecutive_ai_failures = 0;
                s.last_success = None;
            }),
        ];
        for (code, edit) in cases {
            let mut s = failing(1, None);
            edit(&mut s);
            assert_eq!(s.check().unwrap_err().code, code, "{s:?}");
            assert_eq!(s.encode().unwrap_err().code, code);
        }
    }

    #[test]
    fn next_counts_failures_and_keeps_the_last_success() {
        let a = PlanStatus::next(None, "2026-11-23T03:00:00Z", ACCEPTED);
        let b = PlanStatus::next(Some(&a), "2026-11-23T04:00:00Z", "no_recording");
        assert_eq!(b.consecutive_ai_failures, 1);
        assert_eq!(b.last_success.as_deref(), Some("2026-11-23T03:00:00Z"));
        let c = PlanStatus::next(Some(&b), T, ANSWER_REFUSED);
        assert_eq!(c.consecutive_ai_failures, 2);
        assert_eq!(c.last_result, ANSWER_REFUSED);
        assert!(c.check().is_ok());
        let d = PlanStatus::next(Some(&c), T, "Not A Code");
        assert_eq!(d.last_result, OTHER_FAILURE);
        let e = PlanStatus::next(Some(&d), T, ACCEPTED);
        assert_eq!(
            (e.consecutive_ai_failures, e.last_success.as_deref()),
            (0, Some(T))
        );
        // A previous status from the future is not used.
        let f = PlanStatus::next(Some(&e), "2026-11-24T02:00:00Z", "no_recording");
        assert_eq!((f.consecutive_ai_failures, f.last_success), (1, None));
        // The count stops at the maximum.
        let mut g = failing(MAX_FAILURES, None);
        g = PlanStatus::next(Some(&g), T, "no_recording");
        assert_eq!(g.consecutive_ai_failures, MAX_FAILURES);
    }

    #[test]
    fn a_run_that_did_not_ask_a_model_is_not_a_failure() {
        let code = crate::protection_level::PROTECTION_LEVEL_NOT_PREVIEW;
        assert!(is_not_attempted(code));
        assert!(!is_not_attempted(ACCEPTED));
        assert!(!is_not_attempted("no_recording"));
        let a = PlanStatus::next(None, "2026-11-23T03:00:00Z", ACCEPTED);
        let b = PlanStatus::next(Some(&a), "2026-11-23T04:00:00Z", "no_recording");
        let c = PlanStatus::next(Some(&b), T, code);
        assert_eq!(c.last_result, code);
        assert_eq!(c.consecutive_ai_failures, 0);
        assert_eq!(c.last_success.as_deref(), Some("2026-11-23T03:00:00Z"));
        assert_eq!(c.last_attempt, T);
        assert!(c.check().is_ok());
        assert_eq!(PlanStatus::parse(&c.encode().unwrap()).unwrap(), c);
        // Never told as unavailable, however old the last success.
        assert!(c.ai_unavailable(NOW + 10 * 86_400).is_empty());
        let first = PlanStatus::next(None, T, code);
        assert!(first.check().is_ok());
        assert_eq!(
            (first.consecutive_ai_failures, first.last_success),
            (0, None)
        );
        // A count with that code is refused.
        let mut bad = c.clone();
        bad.consecutive_ai_failures = 1;
        assert_eq!(bad.check().unwrap_err().code, "bad_plan_status_failures");
        // The next failure counts from 1 again.
        let d = PlanStatus::next(Some(&c), T, "no_recording");
        assert_eq!(d.consecutive_ai_failures, 1);
    }

    #[test]
    fn when_the_ai_is_unavailable() {
        let day_ago = "2026-11-23T03:00:00Z";
        assert!(failing(2, Some(day_ago)).ai_unavailable(NOW - 1).is_empty());
        assert_eq!(
            failing(3, None).ai_unavailable(NOW),
            vec![AI_FAILED_REPEATEDLY]
        );
        assert_eq!(
            failing(1, Some(day_ago)).ai_unavailable(NOW),
            vec![AI_NO_SUCCESS]
        );
        assert_eq!(
            failing(5, Some(day_ago)).ai_unavailable(NOW),
            vec![AI_FAILED_REPEATEDLY, AI_NO_SUCCESS]
        );
        // Never succeeded: only the count counts.
        assert!(failing(2, None)
            .ai_unavailable(NOW + 10 * 86_400)
            .is_empty());
        // Succeeding: nothing, however old.
        let ok = PlanStatus::next(None, day_ago, ACCEPTED);
        assert!(ok.ai_unavailable(NOW + 10 * 86_400).is_empty());
    }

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
            std::env::temp_dir().join(format!("pezate-plan-status-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        TmpDir(d)
    }

    #[test]
    fn read_file_is_strict() {
        let d = tmp("read");
        let p = d.join(PLAN_STATUS_FILE);
        let uid = std::fs::metadata(&d).unwrap().uid();
        assert_eq!(read_file(&p, uid), Ok(None));
        let s = failing(3, None);
        std::fs::write(&p, s.encode().unwrap()).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(read_file(&p, uid), Ok(Some(s)));
        assert_eq!(read_file(&p, uid.wrapping_add(1)), Err("wrong_owner"));
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o664)).unwrap();
        assert_eq!(read_file(&p, uid), Err("writable_by_others"));
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        let link = d.join("link.json");
        std::os::unix::fs::symlink(&p, &link).unwrap();
        assert_eq!(read_file(&link, uid), Err("link"));
        assert_eq!(read_file(&d, uid), Err("not_regular_file"));
        std::fs::write(&p, vec![b' '; MAX_PLAN_STATUS_BYTES + 1]).unwrap();
        assert_eq!(read_file(&p, uid), Err("too_large"));
        std::fs::write(&p, b"{}").unwrap();
        assert_eq!(read_file(&p, uid), Err("bad_json"));
        let _ = std::fs::remove_dir_all(&d);
    }
}

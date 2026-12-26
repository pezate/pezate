// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! How fresh a source is: the time the fetcher last got it (a 200 or a
//! 304), vouched for by the fetcher's files ([`crate::fetch_files`]).
//!
//! The fetcher starts the collector after every attempt, failed ones
//! included, and the collector then reads the old input file again. So
//! a feed written in this run says nothing about how new its data is:
//! `last_success` in `collect-status.json` is the fetcher's last success
//! for the source, never the time of the collector's run.
//!
//! It fails closed. A source whose feed was written is fresh as of the
//! fetcher's `last_success` only when all of these hold; otherwise it is
//! stale (this run gives no fresh success) with the first code that
//! fails:
//!
//! | code | when |
//! |---|---|
//! | `fetch_state_missing` | there is no `fetch-state.json` |
//! | `fetch_state_unusable` | it cannot be read or is malformed (the reader's code is the detail) |
//! | `fetch_no_success` | it has no row for the source, or the row has no `last_success` |
//! | `fetch_time_future` | that `last_success`, or the record's `fetched`, is later than now plus [`FUTURE_SLACK_SECS`] |
//! | `fetch_record_missing` | there is no record `<name>.fetch.json` |
//! | `fetch_record_unusable` | it cannot be read or is malformed (the reader's code is the detail) |
//! | `fetch_record_mismatch` | it names another source or file, or its `sha256` is not the `sha256` of the input file the collector read |
//!
//! An OSV source ([`crate::osv`]) has three more, found while its input
//! is read, before this check: the source is then not used in this run
//! (the last good feed stays, or the USN input is used instead,
//! [`crate::collect::run_at`]):
//!
//! | code | when |
//! |---|---|
//! | `fetch_manifest_unusable` | its manifest cannot be read, is malformed, or names another source (the reader's code is the detail) |
//! | `fetch_manifest_incomplete` | its manifest says `complete: false` (the first fill goes on, or a fetch stopped part way) |
//! | `fetch_file_mismatch` | a file the manifest lists is missing, not a regular file of the collector's user, writable by others, or of another size or SHA-256 than listed (which check is the detail) |
//!
//! The state file does not say whether the last success was a 200 or a
//! 304. A 304 counts only when the input file matches its record; a 200
//! writes the file and then its record, so it matches too unless the
//! fetcher stopped between the two. The check is therefore made for
//! both, which never trusts a 304 that does not match.
//!
//! A time within [`FUTURE_SLACK_SECS`] ahead of now is taken as now.

use std::path::Path;

use crate::fetch_files::{self, State};
use crate::time::format_time;

/// A time more than this, in seconds, ahead of the collector's clock is
/// in the future (as `pezate status` judges it).
pub const FUTURE_SLACK_SECS: i64 = 10 * 60;

/// No fetch state file.
pub const FETCH_STATE_MISSING: &str = "fetch_state_missing";
/// The fetch state file cannot be read or is malformed.
pub const FETCH_STATE_UNUSABLE: &str = "fetch_state_unusable";
/// No row, or no success, for the source in the fetch state.
pub const FETCH_NO_SUCCESS: &str = "fetch_no_success";
/// A fetch time is in the future.
pub const FETCH_TIME_FUTURE: &str = "fetch_time_future";
/// No record next to the input file.
pub const FETCH_RECORD_MISSING: &str = "fetch_record_missing";
/// The record cannot be read or is malformed.
pub const FETCH_RECORD_UNUSABLE: &str = "fetch_record_unusable";
/// The record does not match the input file read.
pub const FETCH_RECORD_MISMATCH: &str = "fetch_record_mismatch";

/// An OSV manifest cannot be read or is malformed.
pub const FETCH_MANIFEST_UNUSABLE: &str = "fetch_manifest_unusable";
/// An OSV manifest is not complete.
pub const FETCH_MANIFEST_INCOMPLETE: &str = "fetch_manifest_incomplete";
/// A file an OSV manifest lists does not match it.
pub const FETCH_FILE_MISMATCH: &str = "fetch_file_mismatch";

/// Every code, in the order of the tables above.
pub const ALL: &[&str] = &[
    FETCH_STATE_MISSING,
    FETCH_STATE_UNUSABLE,
    FETCH_NO_SUCCESS,
    FETCH_TIME_FUTURE,
    FETCH_RECORD_MISSING,
    FETCH_RECORD_UNUSABLE,
    FETCH_RECORD_MISMATCH,
    FETCH_MANIFEST_UNUSABLE,
    FETCH_MANIFEST_INCOMPLETE,
    FETCH_FILE_MISMATCH,
];

/// Why a source is stale.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stale {
    /// One of [`ALL`].
    pub code: &'static str,
    /// The reader's code, for the `_unusable` codes.
    pub detail: Option<&'static str>,
}

fn stale(code: &'static str) -> Stale {
    Stale { code, detail: None }
}

/// How fresh one written source is: its name, and its fetcher's last
/// success or why it is stale.
pub type Fresh = (&'static str, Result<String, Stale>);

/// The fetch state as read once per run: `Ok(None)` when missing.
pub type StateRead = Result<Option<State>, &'static str>;

/// One input file the collector read.
#[derive(Debug, Clone, Copy)]
pub struct Input<'a> {
    /// The source name.
    pub source: &'a str,
    /// The input file in the input directory.
    pub file: &'a str,
    /// The fetcher's record beside it.
    pub record: &'a str,
    /// The SHA-256 of the input file as the collector read it.
    pub sha256: &'a str,
}

/// How fresh `input` is at `now` (seconds since 1970). `state` is the
/// fetch state as read; the record is read from `input_dir` and must
/// belong to `uid`. `Ok` is the fetcher's last success,
/// `YYYY-MM-DDTHH:MM:SSZ`, never after `now`.
pub fn check(
    state: &StateRead,
    input_dir: &Path,
    uid: u32,
    input: &Input<'_>,
    now: i64,
) -> Result<String, Stale> {
    let Input {
        source,
        file,
        record,
        sha256: input_sha256,
    } = *input;
    let state = match state {
        Ok(Some(s)) => s,
        Ok(None) => return Err(stale(FETCH_STATE_MISSING)),
        Err(code) => {
            return Err(Stale {
                code: FETCH_STATE_UNUSABLE,
                detail: Some(code),
            })
        }
    };
    let ok = state
        .sources
        .get(source)
        .and_then(|s| s.last_success)
        .ok_or(stale(FETCH_NO_SUCCESS))?;
    let limit = now.saturating_add(FUTURE_SLACK_SECS);
    let ok = i64::try_from(ok)
        .ok()
        .filter(|t| *t <= limit)
        .ok_or(stale(FETCH_TIME_FUTURE))?;
    let rec = match fetch_files::read_record(input_dir, record, uid) {
        Ok(Some(r)) => r,
        Ok(None) => return Err(stale(FETCH_RECORD_MISSING)),
        Err(code) => {
            return Err(Stale {
                code: FETCH_RECORD_UNUSABLE,
                detail: Some(code),
            })
        }
    };
    if crate::time::parse_time(&rec.fetched).is_none_or(|t| t > limit) {
        return Err(stale(FETCH_TIME_FUTURE));
    }
    if rec.source != source || rec.file != file || rec.sha256 != input_sha256 {
        return Err(stale(FETCH_RECORD_MISMATCH));
    }
    Ok(format_time(ok.min(now)))
}

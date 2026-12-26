// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The kinds of event the fetcher writes to its audit log.
//!
//! The names are stable: tests, scenario checks and log readers may match
//! on them, and they are never renamed. New kinds may be added.
//!
//! | Kind | Written when |
//! |---|---|
//! | `audit_genesis_created` | the first start made the genesis value (`genesis`); always the log's first line |
//! | `fetch_state_reset` | the state file could not be used (`file`, `code`); the run goes on as a first run |
//! | `fetch_started` | a run starts (`sources`, the source names; `delay_secs`, the delay before the first request, 0 when nothing is due) |
//! | `fetch_skipped_interval` | a source is not due (`source`, `reason` `interval` or `backoff`, or for a source that waits when its last attempt is not known `state_reset` or `clock_back`, or for a source whose first attempt is spread over hosts `first_spread`; `next`, the time it is due) |
//! | `fetch_source_off` | root turned the source off (`source`; the setting `debian-tracker` is `off`): it is not requested, and its state row says `off` |
//! | `fetch_interval_raised` | the setting of a source's interval was below its floor and the floor is used (`source`, `setting`, `asked_secs`, `used_secs`) |
//! | `fetch_not_modified` | the source answered 304 to a conditional request (`source`); nothing is written |
//! | `fetch_older_copy` | a 200's `Last-Modified` (`last_modified`) is older than that of the file held (`kept_last_modified`): the body was dropped and the file held stays (`source`); not a failure |
//! | `fetch_written` | a new file was written (`source`, `file`, `bytes`, `sha256` of the file, `record`, the record file) |
//! | `fetch_manifest_reset` | an OSV source's manifest could not be used (`source`, `file`, `code`); the attempt starts from an empty one |
//! | `fetch_upstream_old` | the newest time in an OSV source's index (`index_modified`), or the `Last-Modified` time of a source of one file such as `ubuntu-usn` (`last_modified`), is older than the setting (`source`, that time, `age_hours`, `limit_hours`); not a failure |
//! | `fetch_record_oversized` | one record of an OSV source was over the cap and was not fetched (`source`, `id`, `modified` the index's time, `max_bytes` the cap, `kept_old` whether a copy fetched before stays listed and used); the next record is fetched; see [`crate::osv`] |
//! | `fetch_files_written` | an OSV source's index was read and its records fetched as far as the attempt went (`source`, `file` the manifest, `sha256` of the manifest, `record`, `manifest_written`, `files` written, `not_found`, `deleted`, `swept` (unlisted files and temporary files removed at the start, step 2 of [`crate::osv`]), `remaining`, `complete`, `index_ids` kept, `other_ids` skipped, `oversized` the IDs over the cap in the manifest, `oversized_new` those of this attempt, `oversized_ids` the first 16 in the manifest in ID order); also before a `fetch_failed` of the same attempt |
//! | `fetch_failed` | the fetch failed (`source`, `code`, `failures` in a row, `next`, the time it may be tried again); nothing is written (an OSV source keeps what its `fetch_files_written` says) |
//!
//! No line carries a byte of the fetched data: only names fixed by this
//! crate, counts, hashes, times and codes.

/// The first start created the audit log's genesis value.
pub const AUDIT_GENESIS_CREATED: &str = "audit_genesis_created";
/// The state file could not be used.
pub const FETCH_STATE_RESET: &str = "fetch_state_reset";
/// A run starts.
pub const FETCH_STARTED: &str = "fetch_started";
/// A source is not due.
pub const FETCH_SKIPPED_INTERVAL: &str = "fetch_skipped_interval";
/// A source answered 304.
pub const FETCH_NOT_MODIFIED: &str = "fetch_not_modified";
/// Root turned a source off.
pub const FETCH_SOURCE_OFF: &str = "fetch_source_off";
/// A source's interval setting was raised to its floor.
pub const FETCH_INTERVAL_RAISED: &str = "fetch_interval_raised";
/// A 200 older than the file held was dropped.
pub const FETCH_OLDER_COPY: &str = "fetch_older_copy";
/// A new file was written.
pub const FETCH_WRITTEN: &str = "fetch_written";
/// An OSV source's manifest could not be used.
pub const FETCH_MANIFEST_RESET: &str = "fetch_manifest_reset";
/// A source's data has not moved for longer than the setting.
pub const FETCH_UPSTREAM_OLD: &str = "fetch_upstream_old";
/// One record of an OSV source was over the cap and was not fetched.
pub const FETCH_RECORD_OVERSIZED: &str = "fetch_record_oversized";
/// An OSV source's records were fetched and its manifest written.
pub const FETCH_FILES_WRITTEN: &str = "fetch_files_written";
/// A fetch failed.
pub const FETCH_FAILED: &str = "fetch_failed";

/// Every kind, in the order of the table above.
pub const ALL: &[&str] = &[
    AUDIT_GENESIS_CREATED,
    FETCH_STATE_RESET,
    FETCH_STARTED,
    FETCH_SKIPPED_INTERVAL,
    FETCH_SOURCE_OFF,
    FETCH_INTERVAL_RAISED,
    FETCH_NOT_MODIFIED,
    FETCH_OLDER_COPY,
    FETCH_WRITTEN,
    FETCH_MANIFEST_RESET,
    FETCH_UPSTREAM_OLD,
    FETCH_RECORD_OVERSIZED,
    FETCH_FILES_WRITTEN,
    FETCH_FAILED,
];

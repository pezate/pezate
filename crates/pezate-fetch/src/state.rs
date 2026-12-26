// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The fetcher's small state file, `fetch-state.json` in its state
//! directory (`pezate-fetch-state/1`).
//!
//! Per source: the time of the last attempt and the last success (a 200
//! or a 304), the validators of the file last written (`ETag`,
//! `Last-Modified`) for the next conditional request, the number of
//! failures in a row, the code of the last failure while failing
//! (`last_failure`, from the fixed set only, cleared on a success), and
//! the time before which the source is not tried
//! (`not_before`, from the backoff or `Retry-After`). For the whole
//! file, `last_run`: when the last run started and how many sources were
//! due in it, written once every run after the run has decided which
//! sources it fetches (0 when none was due, so the run fetches nothing).
//! Times are seconds since 1970.
//!
//! The format and its strict reader are defined once in the collector
//! ([`pezated_collect::fetch_files`]), which reads this file to know how
//! fresh each source is. The file is read strictly: opened without
//! following links, a regular file owned by the fetcher, not writable by
//! group or others, at most [`MAX_STATE_BYTES`], only known keys,
//! validators of printable ASCII within [`MAX_VALIDATOR`], a last
//! failure from the fetcher's codes ([`is_fetch_failure`]). A file that
//! cannot be used is not an error: the run logs `fetch_state_reset` with
//! the code and goes on as a first run. It is written atomically with
//! mode 0600.

use std::path::Path;

pub use pezated_collect::fetch_files::{
    is_fetch_failure, is_validator, LastRun, SourceState, State, MAX_STATE_BYTES,
    MAX_STATE_SOURCES, MAX_VALIDATOR, STATE_FILE, STATE_MODE, STATE_SCHEMA,
};

/// Read the state file in `dir`, which must belong to `uid`. `Ok(None)`
/// when there is none. `Err` is a stable code
/// ([`pezated_collect::fetch_files::read_state`]).
pub fn read(dir: &Path, uid: u32) -> Result<Option<State>, &'static str> {
    pezated_collect::fetch_files::read_state(dir, uid)
}

/// Write the state file in `dir` atomically, mode [`STATE_MODE`].
pub fn write(dir: &Path, state: &State) -> Result<(), &'static str> {
    let bytes = state.encode()?;
    pezated_collect::write::write_atomic_mode(dir, STATE_FILE, &bytes, STATE_MODE)
}

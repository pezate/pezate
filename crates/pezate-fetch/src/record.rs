// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The record written next to each fetched file
//! (`pezate-fetch-record/1`): one JSON object on one line, with the
//! source, the URL, the time it was fetched, its size and its SHA-256.
//!
//! The format is defined once in the collector
//! ([`pezated_collect::fetch_files`]), which compares the record's
//! `sha256` with the input file it reads: a source counts as fresh only
//! when they match. The fetched file is renamed into place first and the
//! record second: between the two (or after a crash) the record names
//! another hash, which shows.

use std::path::Path;

pub use pezated_collect::fetch_files::{Record, RECORD_MODE, RECORD_SCHEMA};

use crate::sources::Source;

/// The record of `bytes` bytes with `sha256` fetched from `src` at
/// `fetched`.
pub fn new(src: &Source, fetched: &str, bytes: u64, sha256: &str) -> Record {
    Record {
        schema: RECORD_SCHEMA.to_string(),
        source: src.name().to_string(),
        url: src.url(),
        file: src.file().to_string(),
        fetched: fetched.to_string(),
        bytes,
        sha256: sha256.to_string(),
    }
}

/// Write the record file `name` in `dir` atomically, mode
/// [`RECORD_MODE`].
pub fn write(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), &'static str> {
    pezated_collect::write::write_atomic_mode(dir, name, bytes, RECORD_MODE)
}

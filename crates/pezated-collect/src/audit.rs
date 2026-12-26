// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Opening the collector's audit log, and its genesis value.
//!
//! The collector keeps no state file; its audit log and the genesis file
//! (one line `sha256:<64 hex>`, the first line's `prev`) are its state.
//! The first-start rule, the error codes and the creation of the genesis
//! file are shared with the fetcher, the notifier and the planner:
//! [`pezate_auditlog::start`]. In short:
//!
//! - neither the genesis file nor the log exists: the first start. A new
//!   genesis value is written (in a directory owned by the collector and
//!   not writable by others, never replacing a name), the empty log is
//!   created with it, and the first line is `audit_genesis_created`;
//! - both exist: the log is opened and verified against the genesis;
//! - only the genesis exists, or the log is empty: refused,
//!   `log_missing`. A deleted log must never start a new chain silently;
//! - only the log exists: refused, `genesis_missing`.
//!
//! Every append is followed, when stderr is the journal, by
//! [`journal_line`]: a copy of the log head outside the log, so a later
//! rewrite of the whole log shows.

use std::path::Path;

use pezate_auditlog::Log;
use serde_json::Value;

use crate::event_kind;

pub use pezate_auditlog::start::{open, Opened, StartError, AUDIT_FILE_MODE, LOG_MISSING_HINT};

/// Read a genesis file: a regular file, at most 256 bytes, one digest.
pub fn read_genesis(path: &Path) -> Result<String, StartError> {
    pezate_auditlog::start::read_genesis_file(path)
}

/// Log the creation of the genesis value: the first line of a new log.
pub fn record_created(
    genesis: &str,
    audit: &mut dyn FnMut(&'static str, Value) -> Result<(), String>,
) -> Result<(), String> {
    audit(
        event_kind::AUDIT_GENESIS_CREATED,
        pezate_auditlog::start::genesis_created_data(genesis),
    )
}

/// The journal line after an append: the log file's name, the `seq` and
/// `hash` of its last line, and the event. The same fields, in the same
/// order, as the executor's `audit_head` line. `<6>` is the info priority.
pub fn journal_line(file: &str, log: &Log, event: &str) -> String {
    pezate_auditlog::journal_line(
        "pezated-collect",
        file,
        log.next_seq().checked_sub(1),
        log.head(),
        event,
    )
}

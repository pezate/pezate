// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Opening the notifier's audit log, and its genesis value.
//!
//! The same first-start rules, codes and genesis creation as the
//! collector and the planner ([`pezate_auditlog::start`]), for the
//! notifier's own log
//! `/var/lib/pezate-notify/audit.jsonl` and genesis file
//! `/var/lib/pezate-notify/audit.genesis` (one line `sha256:<64 hex>`,
//! the first line's `prev`):
//!
//! - neither the genesis file nor the log exists: the first start. A new
//!   genesis value is written atomically, the empty log is created with
//!   it, and the first line is `audit_genesis_created`;
//! - both exist: the log is opened and verified against the genesis;
//! - only the genesis exists, or the log is empty: refused,
//!   `log_missing`. A deleted log must never start a new chain silently;
//! - only the log exists: refused, `genesis_missing`.
//!
//! Every append is followed, when stderr is the journal, by an
//! `audit_head` line there ([`pezate_auditlog::journal_line`]): a copy of
//! the log head outside the log, so a later rewrite of the whole log
//! shows.

use std::io::Write;
use std::path::Path;

use pezate_auditlog::Log;
use pezate_plan_model::notify::{is_audit_log_name, AuditRef};
use serde_json::Value;

use crate::event_kind;

/// A refusal at start, with a stable code and a short explanation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartError {
    /// Stable code: `log_missing`, `genesis_missing`, `genesis_invalid`,
    /// `genesis_dir_unsafe`, `genesis_write_failed`, `random_failed`,
    /// `stat_failed`, `log_invalid`, or `bad_log_name`.
    pub code: &'static str,
    /// What was refused, for the operator.
    pub detail: String,
}

impl std::fmt::Display for StartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.detail)
    }
}

fn err(code: &'static str, detail: impl Into<String>) -> StartError {
    StartError {
        code,
        detail: detail.into(),
    }
}

/// Mode of the genesis file and the audit log: the notifier's alone.
pub use pezate_auditlog::start::AUDIT_FILE_MODE;

/// Shown with `log_missing` (the shared text).
pub use pezate_auditlog::start::LOG_MISSING_HINT;

/// The notifier's open audit log: appends with one time for the run, and
/// the journal copy of the head.
#[derive(Debug)]
pub struct Auditor {
    log: Log,
    name: String,
    ts: String,
    journal: bool,
    /// `Some(genesis)` when this start created the log.
    created: Option<String>,
}

/// Open the audit log at `log_path` with the genesis at `genesis_path`,
/// creating both on the first start (see the module documentation).
/// `owner` is the uid the log must belong to, `ts` the time of every line
/// of this run, and `journal` whether stderr is the journal. The log's
/// file name must be one a payload may point at
/// ([`is_audit_log_name`]).
pub fn open(
    genesis_path: &Path,
    log_path: &Path,
    owner: u32,
    ts: &str,
    journal: bool,
) -> Result<Auditor, StartError> {
    let name = log_path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| is_audit_log_name(n))
        .ok_or_else(|| err("bad_log_name", "the audit log must be named audit.jsonl"))?
        .to_string();
    let opened =
        pezate_auditlog::start::open(genesis_path, log_path, owner).map_err(|e| StartError {
            code: e.code,
            detail: e.detail,
        })?;
    let (log, created) = (opened.log, opened.created);
    let mut a = Auditor {
        log,
        name,
        ts: ts.to_string(),
        journal,
        created,
    };
    if let Some(g) = a.created.clone() {
        a.record(
            event_kind::AUDIT_GENESIS_CREATED,
            pezate_auditlog::start::genesis_created_data(&g),
        )
        .map_err(|e| err("log_invalid", e))?;
    }
    Ok(a)
}

impl Auditor {
    /// Whether this start created the log (the first run).
    pub fn created(&self) -> bool {
        self.created.is_some()
    }

    /// Append one line; returns where it is, for a payload's `audit`.
    pub fn record(&mut self, event: &'static str, data: Value) -> Result<AuditRef, String> {
        let hash = self
            .log
            .append(&self.ts, event, data)
            .map_err(|e| format!("audit log: {e}"))?;
        let seq = self.log.next_seq().saturating_sub(1);
        if self.journal {
            let _ = writeln!(
                std::io::stderr(),
                "{}",
                pezate_auditlog::journal_line("pezate-notify", &self.name, Some(seq), &hash, event)
            );
        }
        Ok(AuditRef {
            log: self.name.clone(),
            seq,
            hash,
        })
    }
}

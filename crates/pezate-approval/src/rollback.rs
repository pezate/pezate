// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Rollback records: the bytes a person signs to roll an applied procedure
//! back by hand (`pezate rollback`).
//!
//! The executor issues the record (`show_rollback`), the CLI rebuilds and
//! checks it against what it was shown, and the person signs it with the
//! sshsig namespace [`crate::ROLLBACK_NAMESPACE`], never the approval
//! namespace. The record has its own schema and a `kind` field, so a
//! rollback record never parses as a stage-1 or stage-2 approval record and
//! an approval record never parses as a rollback record (both are read with
//! unknown fields refused).
//!
//! A record binds the host, the procedure and its hash, the snapshot the
//! executor recorded before applying it, and the procedure's state when the
//! record was issued; it is void after `not_after`, [`VALID_SECS`] after
//! the issue by the executor's clock. Its `approval_id` is accepted once.

use serde::{Deserialize, Serialize};

use crate::record::RecordError;
use crate::{Error, Signer, Verified};

/// The schema name in every rollback record. Also its sshsig namespace.
pub const SCHEMA: &str = crate::ROLLBACK_NAMESPACE;
/// The `kind` of a manual rollback record.
pub const KIND: &str = "rollback";
/// How long a record is valid after it was issued, in seconds, by the
/// executor's clock.
pub const VALID_SECS: i64 = 600;
/// Largest record accepted.
pub const MAX_RECORD: usize = 4 * 1024;
/// Longest snapshot id accepted.
pub const MAX_SNAPSHOT: usize = 64;
/// The procedure states a manual rollback may start from, as the socket
/// protocol names them.
pub const STATES: &[&str] = &["verifying", "done", "needs_attention"];

/// A signed request to roll a procedure back to its pre-apply snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rollback {
    /// Must be [`SCHEMA`].
    pub schema: String,
    /// Must be [`KIND`].
    pub kind: String,
    /// Random id chosen by the executor; each id is accepted once.
    pub approval_id: String,
    /// The host this record is for.
    pub host_id: String,
    /// The procedure.
    pub plan_id: String,
    /// Hash of the canonical procedure.
    pub plan_hash: String,
    /// The snapshot the executor recorded before applying the procedure.
    pub snapshot: String,
    /// The procedure's state when the record was issued (one of
    /// [`STATES`]).
    pub state: String,
    /// The record is void at and after this time, by the executor's clock
    /// (`YYYY-MM-DDTHH:MM:SSZ`).
    pub not_after: String,
}

/// The values a record is built from.
#[derive(Debug, Clone, Copy)]
pub struct Fields<'a> {
    /// See [`Rollback::approval_id`].
    pub approval_id: &'a str,
    /// See [`Rollback::host_id`].
    pub host_id: &'a str,
    /// See [`Rollback::plan_id`].
    pub plan_id: &'a str,
    /// See [`Rollback::plan_hash`].
    pub plan_hash: &'a str,
    /// See [`Rollback::snapshot`].
    pub snapshot: &'a str,
    /// See [`Rollback::state`].
    pub state: &'a str,
    /// See [`Rollback::not_after`].
    pub not_after: &'a str,
}

fn err(code: &'static str) -> RecordError {
    RecordError { code }
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// A snapshot id as the executor records it: 1 to [`MAX_SNAPSHOT`] bytes of
/// ASCII letters, digits, `.`, `_` and `-` (snapper's are numbers).
pub fn is_snapshot(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_SNAPSHOT
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

/// `YYYY-MM-DDTHH:MM:SSZ`, digits where digits belong. Fixed width, so the
/// text order is the time order.
pub fn is_time(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 20
        && b.iter().enumerate().all(|(i, &c)| match i {
            4 | 7 => c == b'-',
            10 => c == b'T',
            13 | 16 => c == b':',
            19 => c == b'Z',
            _ => c.is_ascii_digit(),
        })
}

fn check_fields(r: &Rollback) -> Result<(), RecordError> {
    if r.schema != SCHEMA || r.kind != KIND {
        return Err(err("bad_record"));
    }
    if !is_hex(&r.approval_id, 32) {
        return Err(err("bad_approval_id"));
    }
    if !is_hex(&r.host_id, 32)
        || !pezate_plan_model::is_plan_id(&r.plan_id)
        || !pezate_plan_model::is_sha256(&r.plan_hash)
        || !is_snapshot(&r.snapshot)
        || !STATES.contains(&r.state.as_str())
        || !is_time(&r.not_after)
    {
        return Err(err("bad_record"));
    }
    Ok(())
}

/// Build a record, checking every field.
pub fn build(f: &Fields<'_>) -> Result<Rollback, RecordError> {
    let r = Rollback {
        schema: SCHEMA.to_string(),
        kind: KIND.to_string(),
        approval_id: f.approval_id.to_string(),
        host_id: f.host_id.to_string(),
        plan_id: f.plan_id.to_string(),
        plan_hash: f.plan_hash.to_string(),
        snapshot: f.snapshot.to_string(),
        state: f.state.to_string(),
        not_after: f.not_after.to_string(),
    };
    check_fields(&r)?;
    Ok(r)
}

/// Canonical bytes of a record: what is signed.
pub fn to_bytes(record: &Rollback) -> Result<Vec<u8>, RecordError> {
    crate::record::to_bytes(record)
}

/// Parse a rollback record strictly: canonical JSON, no unknown field,
/// every field in its shape.
pub fn parse(bytes: &[u8]) -> Result<Rollback, RecordError> {
    let r: Rollback =
        pezate_plan_model::parse_canonical(bytes, MAX_RECORD).map_err(|e| err(e.code))?;
    check_fields(&r)?;
    Ok(r)
}

/// Check that `record` is exactly the record `expected` describes (its id
/// and `not_after` included), and that it is still valid at `now`, a time
/// from the executor's clock. An unreadable `now` fails, never passes.
pub fn check(record: &Rollback, expected: &Fields<'_>, now: &str) -> Result<(), RecordError> {
    if *record != build(expected)? {
        return Err(err("record_mismatch"));
    }
    if !is_time(now) {
        return Err(err("clock_invalid"));
    }
    if now >= record.not_after.as_str() {
        return Err(err("rollback_record_expired"));
    }
    Ok(())
}

/// Check an armoured sshsig signature over a record's canonical bytes,
/// in the namespace [`crate::ROLLBACK_NAMESPACE`] only. One configured
/// signer is enough.
pub fn verify(signers: &[Signer], bytes: &[u8], armored: &[u8]) -> Result<Verified, Error> {
    crate::verify_in(crate::ROLLBACK_NAMESPACE, signers, bytes, armored)
}

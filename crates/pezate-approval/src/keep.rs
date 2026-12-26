// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Keep records: the bytes a person signs to close a procedure stuck in
//! `needs_attention` as it is (`pezate keep`), without rolling it back.
//!
//! The executor issues the record (`show_keep`) and keeps it; the CLI
//! rebuilds and checks it against what it was shown, and the person signs
//! it with the sshsig namespace [`crate::KEEP_NAMESPACE`], never the
//! approval or the rollback namespace. The record has its own schema and
//! a `kind` field, so it never parses as an approval or a rollback record,
//! nor they as a keep record (all are read with unknown fields refused).
//!
//! A record binds the host, the procedure and its hash, its state (always
//! `needs_attention`) and the reason it stopped for, which the executor
//! writes from its state, and the one thing the person chooses: why the
//! procedure may be kept ([`PERSON_REASONS`], never free text). It is void
//! after `not_after`, [`VALID_SECS`] after the issue by the executor's
//! clock. Its `approval_id` is accepted once.

use serde::{Deserialize, Serialize};

use crate::record::RecordError;
use crate::rollback::is_time;
use crate::{Error, Signer, Verified};

/// The schema name in every keep record. Also its sshsig namespace.
pub const SCHEMA: &str = crate::KEEP_NAMESPACE;
/// The `kind` of a keep record.
pub const KIND: &str = "keep_as_is";
/// How long a record is valid after it was issued, in seconds, by the
/// executor's clock.
pub const VALID_SECS: i64 = 600;
/// Largest record accepted.
pub const MAX_RECORD: usize = 4 * 1024;
/// Longest stop reason accepted.
pub const MAX_REASON: usize = 64;
/// The only state a procedure may be kept from, as the socket protocol
/// names it.
pub const STATE: &str = "needs_attention";
/// The person repaired the machine by hand.
pub const FIXED_BY_HAND: &str = "fixed_by_hand";
/// The person checked the machine and accepts it as it is.
pub const ACCEPTED_AS_IS: &str = "accepted_as_is";
/// Every `person_reason` a record may carry.
pub const PERSON_REASONS: &[&str] = &[FIXED_BY_HAND, ACCEPTED_AS_IS];

/// A signed request to close a stuck procedure as it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Keep {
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
    /// The procedure's state when the record was issued ([`STATE`]).
    pub state: String,
    /// The code the procedure stopped for, as the executor saved it.
    pub reason: String,
    /// Why the person keeps it, one of [`PERSON_REASONS`].
    pub person_reason: String,
    /// The record is void at and after this time, by the executor's clock
    /// (`YYYY-MM-DDTHH:MM:SSZ`).
    pub not_after: String,
}

/// The values a record is built from.
#[derive(Debug, Clone, Copy)]
pub struct Fields<'a> {
    /// See [`Keep::approval_id`].
    pub approval_id: &'a str,
    /// See [`Keep::host_id`].
    pub host_id: &'a str,
    /// See [`Keep::plan_id`].
    pub plan_id: &'a str,
    /// See [`Keep::plan_hash`].
    pub plan_hash: &'a str,
    /// See [`Keep::state`].
    pub state: &'a str,
    /// See [`Keep::reason`].
    pub reason: &'a str,
    /// See [`Keep::person_reason`].
    pub person_reason: &'a str,
    /// See [`Keep::not_after`].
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

/// A stop reason as the executor writes one: 1 to [`MAX_REASON`] bytes of
/// lowercase ASCII letters, digits and `_`, starting with a letter.
pub fn is_reason(s: &str) -> bool {
    s.len() <= MAX_REASON
        && s.bytes().next().is_some_and(|c| c.is_ascii_lowercase())
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

/// Whether `s` is one of [`PERSON_REASONS`].
pub fn is_person_reason(s: &str) -> bool {
    PERSON_REASONS.contains(&s)
}

fn check_fields(r: &Keep) -> Result<(), RecordError> {
    if r.schema != SCHEMA || r.kind != KIND {
        return Err(err("bad_record"));
    }
    if !is_hex(&r.approval_id, 32) {
        return Err(err("bad_approval_id"));
    }
    if !is_person_reason(&r.person_reason) {
        return Err(err("bad_person_reason"));
    }
    if !is_hex(&r.host_id, 32)
        || !pezate_plan_model::is_plan_id(&r.plan_id)
        || !pezate_plan_model::is_sha256(&r.plan_hash)
        || r.state != STATE
        || !is_reason(&r.reason)
        || !is_time(&r.not_after)
    {
        return Err(err("bad_record"));
    }
    Ok(())
}

/// Build a record, checking every field.
pub fn build(f: &Fields<'_>) -> Result<Keep, RecordError> {
    let r = Keep {
        schema: SCHEMA.to_string(),
        kind: KIND.to_string(),
        approval_id: f.approval_id.to_string(),
        host_id: f.host_id.to_string(),
        plan_id: f.plan_id.to_string(),
        plan_hash: f.plan_hash.to_string(),
        state: f.state.to_string(),
        reason: f.reason.to_string(),
        person_reason: f.person_reason.to_string(),
        not_after: f.not_after.to_string(),
    };
    check_fields(&r)?;
    Ok(r)
}

/// Canonical bytes of a record: what is signed.
pub fn to_bytes(record: &Keep) -> Result<Vec<u8>, RecordError> {
    crate::record::to_bytes(record)
}

/// Parse a keep record strictly: canonical JSON, no unknown field, every
/// field in its shape.
pub fn parse(bytes: &[u8]) -> Result<Keep, RecordError> {
    let r: Keep = pezate_plan_model::parse_canonical(bytes, MAX_RECORD).map_err(|e| err(e.code))?;
    check_fields(&r)?;
    Ok(r)
}

/// Check that `record` is exactly the record `expected` describes (its id
/// and `not_after` included), and that it is still valid at `now`, a time
/// from the executor's clock. An unreadable `now` fails, never passes.
pub fn check(record: &Keep, expected: &Fields<'_>, now: &str) -> Result<(), RecordError> {
    if *record != build(expected)? {
        return Err(err("record_mismatch"));
    }
    if !is_time(now) {
        return Err(err("clock_invalid"));
    }
    if now >= record.not_after.as_str() {
        return Err(err("keep_record_expired"));
    }
    Ok(())
}

/// Check an armoured sshsig signature over a record's canonical bytes, in
/// the namespace [`crate::KEEP_NAMESPACE`] only.
pub fn verify(signers: &[Signer], bytes: &[u8], armored: &[u8]) -> Result<Verified, Error> {
    crate::verify_in(crate::KEEP_NAMESPACE, signers, bytes, armored)
}

#[cfg(test)]
#[path = "keep_tests.rs"]
mod tests;

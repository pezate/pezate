// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Automatic-approval policies: the bytes a person signs to let the
//! executor approve low-risk security updates by itself on a host
//! declared `PL0`.
//!
//! A policy is canonical JSON, read with unknown fields refused and only
//! when writing it again gives the very same bytes. It is signed with the
//! sshsig namespace [`crate::POLICY_NAMESPACE`], apart from approvals,
//! rollbacks and keeps, so that no other signature can ever stand for a
//! policy, nor a policy signature for another record.
//!
//! A policy says only whether automatic approval is on, which host it is
//! for, the protection level and the restore backend it was signed under,
//! and when it was issued and ends. It never widens anything: the caps
//! (updates per day, packages per procedure) are fixed in the executor's
//! code, and so is the longest validity ([`MAX_DAYS`]). The checks of
//! time against a clock are the executor's (this crate does no I/O and
//! reads no clock).

use serde::{Deserialize, Serialize};

use crate::record::RecordError;
use crate::rollback::is_time;
use crate::{Error, Signer, Verified};

/// The schema name in every policy. Also its sshsig namespace.
pub const SCHEMA: &str = crate::POLICY_NAMESPACE;
/// The only mode a policy may name.
pub const MODE: &str = "auto-low-risk";
/// The only protection level a policy may name.
pub const PROTECTION_LEVEL: &str = "PL0";
/// The only restore backend a policy may name: automatic approval needs
/// a snapshot to return to.
pub const RESTORE_BACKEND: &str = "snapper";
/// Longest validity of a policy, from `issued_at` to `not_after`, in days.
pub const MAX_DAYS: i64 = 30;
/// Largest policy file accepted, in bytes.
pub const MAX_POLICY: usize = 2 * 1024;

/// A signed automatic-approval policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// Must be [`SCHEMA`].
    pub schema: String,
    /// Random id chosen when the policy was made (32 lowercase hex). A
    /// stop of automatic approval is lifted only by a policy with another
    /// id.
    pub policy_id: String,
    /// Must be [`MODE`].
    pub mode: String,
    /// `false`: automatic approval is explicitly off.
    pub enabled: bool,
    /// The host this policy is for.
    pub host_id: String,
    /// Must be [`PROTECTION_LEVEL`].
    pub protection_level: String,
    /// Must be [`RESTORE_BACKEND`].
    pub restore_backend: String,
    /// When it was made (`YYYY-MM-DDTHH:MM:SSZ`).
    pub issued_at: String,
    /// It is void at and after this time.
    pub not_after: String,
}

fn err(code: &'static str) -> RecordError {
    RecordError { code }
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn check_fields(p: &Policy) -> Result<(), RecordError> {
    if p.schema != SCHEMA {
        return Err(err("bad_policy"));
    }
    if !is_hex(&p.policy_id, 32) || !is_hex(&p.host_id, 32) {
        return Err(err("bad_policy"));
    }
    if p.mode != MODE || p.protection_level != PROTECTION_LEVEL {
        return Err(err("bad_policy"));
    }
    if p.restore_backend != RESTORE_BACKEND {
        return Err(err("bad_policy"));
    }
    // Fixed width: the text order is the time order.
    if !is_time(&p.issued_at) || !is_time(&p.not_after) || p.issued_at >= p.not_after {
        return Err(err("bad_policy"));
    }
    Ok(())
}

/// Canonical bytes of a policy: what is signed and stored.
pub fn to_bytes(p: &Policy) -> Result<Vec<u8>, RecordError> {
    check_fields(p)?;
    crate::record::to_bytes(p)
}

/// Parse a policy strictly: canonical JSON, at most [`MAX_POLICY`] bytes,
/// no unknown field, every field in its shape.
pub fn parse(bytes: &[u8]) -> Result<Policy, RecordError> {
    let p: Policy =
        pezate_plan_model::parse_canonical(bytes, MAX_POLICY).map_err(|e| err(e.code))?;
    check_fields(&p)?;
    Ok(p)
}

/// Check an armoured sshsig signature over a policy's bytes, in the
/// namespace [`crate::POLICY_NAMESPACE`] only.
pub fn verify(signers: &[Signer], bytes: &[u8], armored: &[u8]) -> Result<Verified, Error> {
    crate::verify_in(crate::POLICY_NAMESPACE, signers, bytes, armored)
}

#[cfg(test)]
#[path = "policy_tests.rs"]
mod tests;

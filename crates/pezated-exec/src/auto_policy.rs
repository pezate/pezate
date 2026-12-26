// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Reading the signed automatic-approval policy.
//!
//! The policy is `policy.json` and its armoured signature
//! `policy.json.sig` in `auto-approval/` below the configuration
//! directory: a trust directory (no link followed, owned by root, not
//! writable by group or others), holding these two files and nothing else.
//! It is read again whenever the executor asks
//! ([`pezate_exec::Host::auto_policy`]): when a procedure gets its
//! auditor's result, and just before step 0 of one approved
//! automatically.
//!
//! The policy is in force when all hold:
//! - it parses strictly and its signature verifies, in its own namespace,
//!   with a key of `signers.d`;
//! - `enabled` is true;
//! - it names this host's id;
//! - the configuration loaded declares `PL0` and the `snapper` backend;
//! - it was issued at most 5 minutes in the future, lasts at most 30
//!   days, and has not ended;
//! - it was issued after the last start found the host no longer
//!   declared `PL0` (a policy signed for an earlier `PL0` does not come
//!   back by itself), and after the start that made the executor's audit
//!   chain;
//! - it was not issued before the newest policy the executor has accepted
//!   (the largest `issued_at` of an `auto_policy_loaded` line, kept in the
//!   record rebuilt from the audit log, [`crate::auto_ledger`]). The same
//!   policy read again is accepted.

use pezate_approval::policy::{self, Policy};
use pezate_approval::Signer;
use pezate_exec::auto;

/// The directory of the policy, below the configuration directory.
pub const POLICY_DIR: &str = "auto-approval";
/// The policy file.
pub const POLICY_FILE: &str = "policy.json";
/// Its armoured signature.
pub const SIGNATURE_FILE: &str = "policy.json.sig";
/// How far in the future `issued_at` may be (clock differences).
pub const MAX_FUTURE_SECS: i64 = 300;

/// What the daemon needs to read the policy.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Settings {
    /// `approval.mode` is `auto-low-risk`; otherwise nothing is read.
    pub asked: bool,
    /// The configuration directory (`/etc/pezate`).
    pub base: String,
    /// Owner of the trust files (root).
    pub owner: u32,
    /// The configuration loaded declares `PL0`.
    pub pl0: bool,
    /// The configuration loaded uses the `snapper` backend.
    pub snapper: bool,
}

/// A policy that verified and applies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Loaded {
    /// The policy.
    pub policy: Policy,
    /// `sha256:<hex>` of `policy.json`.
    pub sha256: String,
    /// The signer's SHA-256 fingerprint.
    pub fingerprint: String,
}

/// Read the policy directory: `(name, bytes)` sorted by name.
pub fn read(s: &Settings) -> Result<Vec<(String, Vec<u8>)>, &'static str> {
    let base = s.base.trim_end_matches('/');
    let path = format!("{base}/{POLICY_DIR}");
    match pezate_exec_host::config_file::list_trust_dir_in(base, &path, s.owner) {
        Ok(f) => Ok(f),
        Err(e) if e.code == "not_found" => Err(auto::POLICY_MISSING),
        Err(_) => Err(auto::POLICY_INVALID),
    }
}

/// When a policy must have been issued after, from the audit log.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct After<'a> {
    /// A start last found the host no longer declared `PL0`.
    pub left_pl0: Option<&'a str>,
    /// The start that made the executor's audit chain.
    pub chain_started: Option<&'a str>,
    /// The largest `issued_at` of a policy accepted before: an earlier
    /// one is not in force, an equal one is.
    pub accepted: Option<&'a str>,
}

/// Decide whether the policy in `files` is in force for host `host_id`
/// at `now`, with the approvers' keys `signers`.
pub fn evaluate(
    files: &[(String, Vec<u8>)],
    signers: &[Signer],
    host_id: &str,
    now: &str,
    s: &Settings,
    after: After<'_>,
) -> Result<Loaded, &'static str> {
    let get = |n: &str| files.iter().find(|(name, _)| name == n).map(|(_, b)| b);
    let (Some(bytes), Some(sig)) = (get(POLICY_FILE), get(SIGNATURE_FILE)) else {
        return Err(auto::POLICY_MISSING);
    };
    if files.len() != 2 {
        return Err(auto::POLICY_INVALID);
    }
    // The signature first: nothing of the bytes is parsed before it.
    let v = policy::verify(signers, bytes, sig).map_err(|_| auto::POLICY_SIGNER_UNKNOWN)?;
    let p = policy::parse(bytes).map_err(|_| auto::POLICY_INVALID)?;
    if !p.enabled {
        return Err(auto::POLICY_DISABLED);
    }
    if p.host_id != host_id {
        return Err(auto::POLICY_HOST_MISMATCH);
    }
    if !s.pl0 {
        return Err(auto::POLICY_LEVEL_MISMATCH);
    }
    if !s.snapper {
        return Err(auto::POLICY_BACKEND_MISMATCH);
    }
    let t = pezate_ipc::utc::parse;
    let (Some(now_s), Some(issued), Some(end)) = (t(now), t(&p.issued_at), t(&p.not_after)) else {
        return Err(auto::POLICY_INVALID);
    };
    if issued > now_s + MAX_FUTURE_SECS || end - issued > policy::MAX_DAYS * 24 * 3600 {
        return Err(auto::POLICY_INVALID);
    }
    if now_s >= end {
        return Err(auto::POLICY_EXPIRED);
    }
    // A time that cannot be read is taken as just now: no policy older
    // than it applies.
    let before = |at: Option<&str>| at.is_some_and(|a| t(a).is_none_or(|a| issued <= a));
    if before(after.left_pl0) {
        return Err(auto::POLICY_LEVEL_LOWERED);
    }
    // Signed before this audit chain began: not for this record.
    if before(after.chain_started) {
        return Err(auto::POLICY_INVALID);
    }
    // Not issued before the newest policy accepted; the same time is
    // accepted (the same policy read again). A recorded time that cannot
    // be read is taken as just now.
    if after
        .accepted
        .is_some_and(|a| t(a).is_none_or(|a| issued < a))
    {
        return Err(auto::POLICY_OLDER_THAN_ACCEPTED);
    }
    Ok(Loaded {
        sha256: pezate_plan_model::hash_bytes(bytes),
        fingerprint: v.fingerprint,
        policy: p,
    })
}

/// Whether `l` lifts a stop made at `stop_at` under the policy id
/// `stop_policy`: another id, issued after the stop.
pub fn lifts(l: &Loaded, stop_at: &str, stop_policy: Option<&str>) -> bool {
    let t = pezate_ipc::utc::parse;
    stop_policy != Some(l.policy.policy_id.as_str())
        && matches!((t(&l.policy.issued_at), t(stop_at)), (Some(i), Some(s)) if i > s)
}

#[cfg(test)]
#[path = "auto_policy_tests.rs"]
mod tests;

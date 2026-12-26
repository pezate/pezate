// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The `procedure/v1` format.
//!
//! A procedure is the only thing the executor accepts from the planner. This
//! crate does no I/O. It provides:
//!
//! - [`parse`]: strict parsing of received bytes. Unknown keys, duplicate keys,
//!   oversized or deeply nested input are refused. The received bytes must be
//!   exactly the canonical form, so every reader sees the same procedure.
//! - [`canonical`]: the canonical form (keys sorted, no whitespace).
//! - [`hash`]: SHA-256 over the canonical bytes, written `sha256:<hex>`.
//! - [`validate`]: shape checks (V1) that need no knowledge of the host.
//! - `feed` (feature `feed`): the `pezate-feed/1` advisory feed format
//!   shared by the collector and the planner, and `os_support` (feature
//!   `os-support`, which `feed` includes): the `pezate-os-support/1` fact
//!   the collector writes.
//! - `collect_status` (feature `collect-status`): the
//!   `pezate-collect-status/1` file the collector writes for
//!   `pezate status`. It needs `os_support` but not the feed format.
//! - `notify` (feature `notify`): the `pezate-notify/1` payload the
//!   executor writes for each notification, and the notifier reads.
//! - `plan_status` (feature `plan-status`): the `pezate-plan-status/1`
//!   file the planner writes after each AI attempt, and the notifier
//!   reads to tell `ai_unavailable`.
//! - [`fixed`]: the tables of the fixed operations of Level-A (`sshd_option`,
//!   `sysctl`, `module_block`) and their shape checks.
//! - [`host_id`]: the host id file the executor publishes and the strict
//!   reader the planner and the notifier share.
//! - [`config_hash`]: the sha256 of the configuration the executor loaded,
//!   and the warning when the file on disk now differs from it.
//! - [`planner_unit`]: the planner unit's packaged network restrictions,
//!   shared by the packaging test and `pezate status`.
//! - [`trial`]: the `pezate-trial/1` record of what a trial run of the
//!   script steps changed, and [`trial::trial_step_hash`], the one hash of
//!   a step's item that the approval records name.
//!
//! - [`time`]: the UTC timestamp form (`YYYY-MM-DDTHH:MM:SSZ`), its check
//!   and its writer from seconds since 1970.
//!
//! Checks that need the host (current versions, inventory, allow lists, the
//! clock) belong to the executor, not here.

use std::fmt;

use sha2::{Digest, Sha256};

#[cfg(feature = "collect-status")]
pub mod collect_status;
pub mod config_hash;
#[cfg(feature = "feed")]
pub mod feed;
pub mod fixed;
pub mod host_id;
pub mod planner_unit;
// Each feature uses only some of the shared checks.
#[cfg(any(feature = "os-support", feature = "notify", feature = "plan-status"))]
#[allow(dead_code)]
mod fields;
mod model;
#[cfg(feature = "notify")]
pub mod notify;
#[cfg(feature = "os-support")]
pub mod os_support;
pub mod paths;
#[cfg(feature = "plan-status")]
pub mod plan_status;
pub mod protection_level;
pub mod scripts;
pub mod time;
pub mod trial;
mod validate;

pub use model::*;
pub use scripts::{verify_scripts, DataText, ScriptTexts, ScriptsError};
pub use validate::{
    check_path, check_unit_name, healthcheck_unit_name, is_cve, is_healthcheck_profile, is_plan_id,
    is_sha256, parse_healthcheck_unit, validate, Context, HEALTHCHECK_NET_UNIT_PREFIX,
    HEALTHCHECK_UNIT_PREFIX, MAX_CVES, MAX_DATA_BYTES, MAX_DATA_SECTIONS, MAX_EXPLAIN,
    MAX_FILE_CONTENT, MAX_HEALTH_CHECKS, MAX_PATH, MAX_PROFILE_LEN, MAX_SCRIPT_BUNDLE_BYTES,
    MAX_SCRIPT_BYTES, MAX_SCRIPT_STEPS, MAX_STEPS, MAX_VALIDITY_SECS,
};

/// Largest procedure accepted, in bytes.
pub const MAX_BYTES: usize = 1024 * 1024;
/// Deepest nesting of arrays and objects accepted.
pub const MAX_DEPTH: usize = 8;

/// Why a procedure was refused. `code` is stable and goes to the audit log;
/// `detail` is for humans and must be rendered before display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    /// Stable, machine-readable reason.
    pub code: &'static str,
    /// Index of the step the error is about, if any.
    pub step: Option<usize>,
    /// Human-readable detail. Untrusted: may echo input.
    pub detail: String,
}

impl Error {
    pub(crate) fn new(code: &'static str, detail: impl Into<String>) -> Self {
        Error {
            code,
            step: None,
            detail: detail.into(),
        }
    }

    pub(crate) fn at(mut self, step: usize) -> Self {
        self.step = Some(step);
        self
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.step {
            Some(i) => write!(f, "{} (step {}): {}", self.code, i, self.detail),
            None => write!(f, "{}: {}", self.code, self.detail),
        }
    }
}

impl std::error::Error for Error {}

/// Refuse input nested deeper than [`MAX_DEPTH`], before any parsing.
fn check_depth(input: &[u8]) -> Result<(), Error> {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for &b in input {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > MAX_DEPTH {
                    return Err(Error::new("too_deep", format!("nesting over {MAX_DEPTH}")));
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    Ok(())
}

/// Parse received bytes strictly.
///
/// The bytes must be valid UTF-8 JSON that matches the schema exactly and is
/// already in canonical form. Anything else is refused, so that two parsers
/// can never disagree about what was approved.
pub fn parse(input: &[u8]) -> Result<Procedure, Error> {
    parse_canonical(input, MAX_BYTES)
}

/// Parse any strict, canonical JSON document of this project (procedures,
/// approval records) with the same rules as [`parse`]: size and depth
/// limits, the schema's own unknown-field rules, and the bytes must equal
/// the canonical re-serialisation.
pub fn parse_canonical<T>(input: &[u8], max: usize) -> Result<T, Error>
where
    T: serde::de::DeserializeOwned + serde::Serialize,
{
    if input.len() > max {
        return Err(Error::new("too_large", format!("over {max} bytes")));
    }
    check_depth(input)?;
    let doc: T =
        serde_json::from_slice(input).map_err(|e| Error::new("bad_json", e.to_string()))?;
    let again = canonical_of(&doc)?;
    if again.as_slice() != input {
        return Err(Error::new(
            "not_canonical",
            "input is not in canonical form",
        ));
    }
    Ok(doc)
}

/// The canonical form: object keys sorted by byte value, no whitespace,
/// integers only, strings escaped as `serde_json` does.
///
/// For the ASCII keys and integer values used by this schema this matches
/// RFC 8785 (JCS).
pub fn canonical(proc: &Procedure) -> Result<Vec<u8>, Error> {
    canonical_of(proc)
}

/// The canonical form of any document of this project.
pub fn canonical_of<T: serde::Serialize>(doc: &T) -> Result<Vec<u8>, Error> {
    // serde_json::Value uses a BTreeMap without the preserve_order feature,
    // so keys come out sorted.
    let value = serde_json::to_value(doc).map_err(|e| Error::new("serialize", e.to_string()))?;
    serde_json::to_vec(&value).map_err(|e| Error::new("serialize", e.to_string()))
}

/// Hash of one step's canonical form. Second-stage approvals name steps by
/// index and this hash.
pub fn step_hash(step: &Step) -> Result<String, Error> {
    Ok(hash_bytes(&canonical_of(step)?))
}

/// SHA-256 of the canonical form, as `sha256:<64 lowercase hex>`.
pub fn hash(proc: &Procedure) -> Result<String, Error> {
    Ok(hash_bytes(&canonical(proc)?))
}

/// SHA-256 of bytes, as `sha256:<64 lowercase hex>`.
pub fn hash_bytes(bytes: &[u8]) -> String {
    let mut h = StreamHash::new();
    h.update(bytes);
    h.finish()
}

/// SHA-256 over bytes given in pieces, for input too large to hold at
/// once. [`StreamHash::finish`] gives the same text as [`hash_bytes`] of
/// all the pieces joined.
#[derive(Debug, Clone, Default)]
pub struct StreamHash(Sha256);

impl StreamHash {
    /// An empty hash.
    pub fn new() -> Self {
        StreamHash(Sha256::new())
    }

    /// Add the next piece.
    pub fn update(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }

    /// The hash, as `sha256:<64 lowercase hex>`.
    pub fn finish(self) -> String {
        use std::fmt::Write;
        let digest = self.0.finalize();
        let mut out = String::with_capacity(7 + 64);
        out.push_str("sha256:");
        for b in digest {
            let _ = write!(out, "{b:02x}");
        }
        out
    }
}

#[cfg(test)]
mod fuzz_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod trial_tests;

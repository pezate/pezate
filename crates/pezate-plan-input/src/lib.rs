// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! What the executor and the root helpers share about an approved plan's
//! input, so that a root helper links none of the executor's code:
//!
//! - the dependency resolution the approver was shown ([`Resolution`],
//!   [`Change`], the facts of [`origin`]) and its hash ([`txn_hash`]),
//!   which the signed stage-1 record names;
//! - the boot tables and rules without I/O ([`boot`]): which package
//!   names, paths and triggers touch a boot part;
//! - what the `diff-backup` method's root helper and the executor share
//!   ([`diff`]): its sentences, codes, fixed rules and result shapes;
//! - with the feature `read`: the approvers' keys ([`signers`]) and the
//!   checked read of an absolute path ([`read_abs`]), as the root helpers
//!   read them.
//!
//! The executor (`pezate-exec`) and the hold helper (`pezate-hold`)
//! re-export these under their old paths.

#![forbid(unsafe_code)]

pub mod boot;
pub mod diff;
pub mod origin;
#[cfg(feature = "read")]
pub mod signers;

use pezate_plan_model as plan;
use serde::{Deserialize, Serialize};

/// The host id file root's package writes.
pub const HOST_ID_FILE: &str = "/var/lib/pezate-runner/host_id";

/// One package change found by resolving the dependencies.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    /// Package name.
    pub name: String,
    /// Architecture.
    pub arch: String,
    /// Installed version, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    /// Version after the change; absent when removed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    /// Where the installed version came from, measured by the executor
    /// (upgrades only; absent when the host does not measure it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<origin::Origin>,
    /// The installed files against dpkg's `md5sums`, measured by the
    /// executor (upgrades only; absent when the host does not measure it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files: Option<origin::FilesCheck>,
}

/// The result of resolving the upgrades: every package that would be
/// installed, removed or upgraded.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resolution {
    /// The changes.
    pub changes: Vec<Change>,
    /// apt preferences pin packages by a pattern (`*`, a regular
    /// expression, a source name), so whether the transaction changes a
    /// pinned package is not known. Measured by the executor; marked.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pins_by_pattern: bool,
}

/// The resolution could not be serialized for its hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HashError;

/// Hash of a resolution, independent of the order the host listed it in.
pub fn txn_hash(res: &Resolution) -> Result<String, HashError> {
    let mut sorted = res.clone();
    sorted.changes.sort();
    plan::canonical_of(&sorted)
        .map(|b| plan::hash_bytes(&b))
        .map_err(|_| HashError)
}

/// Read the absolute `path` from `/` (no link anywhere), owned by `owner`,
/// not writable by group or others, at most `max` bytes; `None` when it
/// is missing.
#[cfg(feature = "read")]
pub fn read_abs(
    path: &std::path::Path,
    owner: u32,
    max: usize,
) -> Result<Option<Vec<u8>>, pezate_rollback_host::bootfiles::ReadError> {
    use pezate_rollback_host::bootfiles::{self, ReadError};
    let rel = path
        .to_str()
        .and_then(|p| p.strip_prefix('/'))
        .filter(|r| !r.is_empty())
        .ok_or(ReadError::Unreadable)?;
    let root = bootfiles::open_root(std::path::Path::new("/"))?;
    bootfiles::read_file(&root, rel, owner, max)
}

#[cfg(test)]
mod tests;

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The results the diff-backup helper writes and the executor reads,
//! `<result_dir>/<plan_id>.save.result` and
//! `<result_dir>/<plan_id>.restore.result` (root:pezate-exec 0640, at
//! most [`MAX_RESULT`] bytes): codes, counts, fixed words, package names
//! and versions and the record's digest. Never a path, a conffile's
//! digest or any content.
//!
//! The executor parses them with [`parse_save`] and [`parse_restore`]:
//! strictly, for the plan it named, the code one of
//! [`super::codes::CODES`].

use serde::{Deserialize, Serialize};

/// The largest list of names in a result.
pub const MAX_NAMES: usize = 32;

/// The largest result file.
pub const MAX_RESULT: usize = 4096;
/// The schema version.
pub const RESULT_VERSION: u32 = 1;

/// The result of one save.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SaveResult {
    /// [`RESULT_VERSION`].
    pub v: u32,
    /// The plan.
    pub plan_id: String,
    /// The code.
    pub code: String,
    /// The detail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// The words of the plans not covered, one by one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub words: Vec<String>,
    /// SHA-256 of the record's bytes, when saved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ledger_sha256: Option<String>,
    /// `.deb` files copied.
    pub debs: u32,
    /// Conffiles recorded.
    pub conffiles: u32,
    /// Packages whose kept copy was dropped to stay within its limit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kept_none: Vec<String>,
    /// When (UTC).
    pub at: String,
}

impl SaveResult {
    /// The bytes, the name lists cut until they fit [`MAX_RESULT`].
    pub fn to_bytes(&self) -> Option<Vec<u8>> {
        let mut r = self.clone();
        loop {
            let b = serde_json::to_vec(&r).ok()?;
            if b.len() <= MAX_RESULT {
                return Some(b);
            }
            r.kept_none.pop()?;
        }
    }
}

/// The result of one restore.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreResult {
    /// [`RESULT_VERSION`].
    pub v: u32,
    /// The plan.
    pub plan_id: String,
    /// The code.
    pub code: String,
    /// The detail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Fixed words (`conffile_edited_after_save`, or the words of the
    /// fixed rules a rejected record hit).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub words: Vec<String>,
    /// Whether a person ran it by hand.
    pub by_hand: bool,
    /// The real uid, when by hand.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    /// `SUDO_UID` as given, when by hand (recorded only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sudo_uid: Option<String>,
    /// SHA-256 of the record's bytes as saved (before this run changed
    /// it), when the record was read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ledger_sha256: Option<String>,
    /// Packages installed again.
    pub packages: u32,
    /// Conffiles written back.
    pub conffiles_written: u32,
    /// Conffiles left as they are (changed after the copy).
    pub conffiles_kept: u32,
    /// Whether the state after the re-install was checked and is the
    /// record's previous one.
    pub verified: bool,
    /// `outside_ledger: <name>:<arch> <then>-><now>` or `drift: ...`
    /// lines, at most [`MAX_NAMES`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub names: Vec<String>,
    /// Whether the journal line was sent to the journal's socket.
    pub journal: bool,
    /// When (UTC).
    pub at: String,
}

impl RestoreResult {
    /// The bytes, the name list cut until they fit [`MAX_RESULT`].
    pub fn to_bytes(&self) -> Option<Vec<u8>> {
        let mut r = self.clone();
        loop {
            let b = serde_json::to_vec(&r).ok()?;
            if b.len() <= MAX_RESULT {
                return Some(b);
            }
            r.names.pop()?;
        }
    }
}

/// Why a result file was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResultError(pub &'static str);

fn known(code: &str, words: &[String]) -> Result<(), ResultError> {
    if !super::codes::CODES.iter().any(|(c, _, _)| *c == code) {
        return Err(ResultError("unknown_code"));
    }
    if words
        .iter()
        .any(|w| !super::codes::NOT_COVERED.contains(&w.as_str()) && !fixed_word(w))
    {
        return Err(ResultError("unknown_word"));
    }
    Ok(())
}

/// A fixed word: `[a-z][a-z0-9_]*`, at most 64 bytes.
fn fixed_word(w: &str) -> bool {
    (1..=64).contains(&w.len())
        && w.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && w.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// A detail: printable ASCII without spaces, at most 128 bytes.
fn is_detail(d: &str) -> bool {
    (1..=128).contains(&d.len()) && d.bytes().all(|b| b.is_ascii_graphic())
}

/// Parse a save result for `plan_id`: at most [`MAX_RESULT`] bytes, this
/// version, this plan, a known code and fixed words, the digest present
/// exactly when the code is [`super::codes::SAVED`].
pub fn parse_save(bytes: &[u8], plan_id: &str) -> Result<SaveResult, ResultError> {
    if bytes.len() > MAX_RESULT {
        return Err(ResultError("too_large"));
    }
    let r: SaveResult = serde_json::from_slice(bytes).map_err(|_| ResultError("invalid"))?;
    if r.v != RESULT_VERSION {
        return Err(ResultError("version"));
    }
    if r.plan_id != plan_id {
        return Err(ResultError("wrong_plan"));
    }
    known(&r.code, &r.words)?;
    let saved = r.code == super::codes::SAVED;
    let digest_ok = r
        .ledger_sha256
        .as_deref()
        .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()));
    if saved != digest_ok || (saved != r.ledger_sha256.is_some()) {
        return Err(ResultError("digest"));
    }
    if r.kept_none.len() > MAX_NAMES || r.detail.as_deref().is_some_and(|d| !is_detail(d)) {
        return Err(ResultError("invalid"));
    }
    Ok(r)
}

/// Parse a restore result for `plan_id`, as [`parse_save`].
pub fn parse_restore(bytes: &[u8], plan_id: &str) -> Result<RestoreResult, ResultError> {
    if bytes.len() > MAX_RESULT {
        return Err(ResultError("too_large"));
    }
    let r: RestoreResult = serde_json::from_slice(bytes).map_err(|_| ResultError("invalid"))?;
    if r.v != RESULT_VERSION {
        return Err(ResultError("version"));
    }
    if r.plan_id != plan_id {
        return Err(ResultError("wrong_plan"));
    }
    known(&r.code, &r.words)?;
    if r.names.len() > MAX_NAMES || r.detail.as_deref().is_some_and(|d| !is_detail(d)) {
        return Err(ResultError("invalid"));
    }
    Ok(r)
}

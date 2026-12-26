// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Append-only audit log in JSON Lines with a SHA-256 hash chain.
//!
//! The executor writes the authoritative log; the planner and the collector
//! use the same crate for their own logs.
//!
//! # Line format
//!
//! Each line is the canonical JSON ([`pezate_plan_model::canonical_of`]:
//! keys sorted by byte value, no whitespace) of one object, followed by a
//! single `\n`:
//!
//! ```text
//! {"data":{...},"event":"<kind>","hash":"sha256:...","prev":"sha256:...","seq":N,"ts":"YYYY-MM-DDTHH:MM:SSZ"}
//! ```
//!
//! - `seq` starts at 0 in every file and increases by 1.
//! - `prev` is the `hash` of the previous line. For the first line of a file
//!   it is the genesis value: a random value created on the daemon's first
//!   start (see [`start`]), or, after rotation, the last hash of the
//!   previous file ([`rotate_genesis`]).
//! - `event` matches `[a-z][a-z0-9_]{0,63}`.
//! - `data` is a JSON object stored as given (never sanitised). Its canonical
//!   form is at most [`MAX_DATA`] bytes, it nests at most [`MAX_DATA_DEPTH`]
//!   levels, and it holds integers only (no fractional or exponent numbers,
//!   whose text form does not survive a round trip reliably).
//! - `hash` is [`pezate_plan_model::hash_bytes`] over the canonical JSON of
//!   the same object without the `hash` key.
//!
//! [`verify`] checks a whole file; [`Log`] opens a file, verifies it, and
//! appends to it. A file whose chain is broken is never extended.
//!
//! Only one writer may append to a file at a time. [`Log::append`] refuses
//! to write if the file length or owner changed behind its back, but it does
//! not lock.
//!
//! # Size and rotation
//!
//! A file holds at most [`MAX_FILE`] bytes. [`Log::open`] refuses a larger
//! file (`file_too_large`) and [`Log::append`] refuses a line that would
//! cross the limit (`rotate_needed`). Rotating is the caller's job; see
//! [`Log::rotate`] and [`rotate_genesis`].
//!
//! # What the caller must keep
//!
//! The chain proves that lines were not edited, removed from the middle or
//! reordered. It cannot prove that the end of the log was not cut off, or
//! that a whole file was not replaced by an older copy. So the caller (the
//! daemon) must store, in its own state file, after every append: the last
//! `seq`, the last `hash`, the current file and its genesis value. At
//! start it must refuse to run if the log is shorter than the stored `seq`
//! or its last hash differs from the stored one.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

mod file;
mod genesis;
mod rotation;
pub mod start;

pub use file::Log;
pub use genesis::{
    head_fields, hex, journal_line, new_genesis, random, read_genesis, GenesisError,
    GENESIS_RANDOM_BYTES, MAX_GENESIS_FILE,
};
pub use pezate_plan_model::time::is_timestamp;
pub use rotation::{
    parse_rotation_name, rotation_name, RotationIndex, FIRST_LOG_NAME, LOG_BASE_NAME, LOG_SUFFIX,
    MAX_ROTATION, MAX_ROTATION_DIGITS,
};

/// Largest canonical size of `data`, in bytes.
pub const MAX_DATA: usize = 64 * 1024;
/// Deepest nesting of objects and arrays in `data`, counting `data` itself.
pub const MAX_DATA_DEPTH: usize = 32;
/// Largest line, in bytes, not counting the trailing `\n`.
pub const MAX_LINE: usize = 128 * 1024;
/// Longest `event` name.
pub const MAX_EVENT: usize = 64;
/// Largest log file, in bytes. Rotate before reaching it.
pub const MAX_FILE: u64 = 64 * 1024 * 1024;

/// Why a log or a line was refused.
///
/// `code` is stable and machine-readable. `line` is the 0-based line number
/// the error is about, if any. The error never carries log content, so it is
/// safe to print and to log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    /// Stable, machine-readable reason.
    pub code: &'static str,
    /// 0-based line number, if the error is about one line.
    pub line: Option<usize>,
}

impl Error {
    pub(crate) fn new(code: &'static str) -> Self {
        Error { code, line: None }
    }

    pub(crate) fn at(code: &'static str, line: usize) -> Self {
        Error {
            code,
            line: Some(line),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.line {
            Some(n) => write!(f, "{} (line {})", self.code, n),
            None => f.write_str(self.code),
        }
    }
}

impl std::error::Error for Error {}

/// What [`verify`] found in a valid log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    /// Number of lines.
    pub lines: usize,
    /// `seq` of the last line; `None` for an empty log.
    pub last_seq: Option<u64>,
    /// `hash` of the last line; `None` for an empty log.
    pub last_hash: Option<String>,
    /// `prev` of the first line (the genesis value); `None` for an empty log.
    pub first_prev: Option<String>,
}

/// One whole line as stored.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Line {
    pub(crate) seq: u64,
    pub(crate) ts: String,
    pub(crate) prev: String,
    pub(crate) event: String,
    pub(crate) data: Value,
    pub(crate) hash: String,
}

/// A line without its `hash`: the bytes that are hashed.
#[derive(Serialize)]
pub(crate) struct Body<'a> {
    pub(crate) seq: u64,
    pub(crate) ts: &'a str,
    pub(crate) prev: &'a str,
    pub(crate) event: &'a str,
    pub(crate) data: &'a Value,
}

impl Body<'_> {
    /// The line hash.
    pub(crate) fn hash(&self) -> Result<String, Error> {
        let bytes = pezate_plan_model::canonical_of(self).map_err(|_| Error::new("serialize"))?;
        Ok(pezate_plan_model::hash_bytes(&bytes))
    }
}

/// Whether `s` is `sha256:` followed by 64 lowercase hex digits.
pub fn is_digest(s: &str) -> bool {
    pezate_plan_model::is_sha256(s)
}

/// Whether `s` is a valid `event` name: `[a-z][a-z0-9_]{0,63}`.
pub fn is_event(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= MAX_EVENT
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

/// Check `data` against the rules for stored data. Returns its canonical
/// size on success.
pub(crate) fn check_data(data: &Value) -> Result<usize, &'static str> {
    if !data.is_object() {
        return Err("data_not_object");
    }
    // Iterative walk, so a deeply nested value cannot exhaust the stack here.
    let mut stack: Vec<(&Value, usize)> = vec![(data, 1)];
    while let Some((v, depth)) = stack.pop() {
        match v {
            Value::Object(m) => {
                if depth > MAX_DATA_DEPTH {
                    return Err("data_too_deep");
                }
                stack.extend(m.values().map(|c| (c, depth + 1)));
            }
            Value::Array(a) => {
                if depth > MAX_DATA_DEPTH {
                    return Err("data_too_deep");
                }
                stack.extend(a.iter().map(|c| (c, depth + 1)));
            }
            Value::Number(n) => {
                if !(n.is_i64() || n.is_u64()) {
                    return Err("data_float");
                }
            }
            Value::Null | Value::Bool(_) | Value::String(_) => {}
        }
    }
    let size = pezate_plan_model::canonical_of(data)
        .map_err(|_| "serialize")?
        .len();
    if size > MAX_DATA {
        return Err("data_too_large");
    }
    Ok(size)
}

/// Verify a whole log file.
///
/// Every line must be terminated by `\n`, non-empty, at most [`MAX_LINE`]
/// bytes, strictly parseable with no unknown or duplicate keys, and exactly
/// equal to its canonical re-serialisation. `seq` must start at 0 and
/// increase by 1, each `prev` must equal the previous line's `hash`, every
/// field must satisfy the line format, and each `hash` must be correct.
///
/// With `genesis_prev = Some(g)`, the first line's `prev` must equal `g`
/// (`g` itself must be a valid digest, or `bad_genesis`). Use it whenever the
/// genesis value is known; without it, a log cut at the front still verifies.
///
/// Checks run line by line in file order, and the first failure is returned
/// with its 0-based line number. An empty input is a valid, empty log.
pub fn verify(bytes: &[u8], genesis_prev: Option<&str>) -> Result<Summary, Error> {
    if let Some(g) = genesis_prev {
        if !is_digest(g) {
            return Err(Error::new("bad_genesis"));
        }
    }
    let mut summary = Summary {
        lines: 0,
        last_seq: None,
        last_hash: None,
        first_prev: None,
    };
    let mut rest = bytes;
    let mut n = 0usize;
    while !rest.is_empty() {
        let Some(end) = rest.iter().position(|&c| c == b'\n') else {
            return Err(Error::at("truncated_last_line", n));
        };
        let raw = &rest[..end];
        rest = &rest[end + 1..];
        let line = check_line(raw, n, summary.last_hash.as_deref(), genesis_prev)?;
        if n == 0 {
            summary.first_prev = Some(line.prev);
        }
        summary.last_seq = Some(line.seq);
        summary.last_hash = Some(line.hash);
        n += 1;
        summary.lines = n;
    }
    Ok(summary)
}

/// Check one line (without its `\n`) at position `n`. `prev_hash` is the
/// previous line's hash (`None` for the first line).
fn check_line(
    raw: &[u8],
    n: usize,
    prev_hash: Option<&str>,
    genesis_prev: Option<&str>,
) -> Result<Line, Error> {
    let fail = |code| Error::at(code, n);
    if raw.len() > MAX_LINE {
        return Err(fail("line_too_long"));
    }
    if raw.is_empty() {
        return Err(fail("empty_line"));
    }
    let line: Line = serde_json::from_slice(raw).map_err(|_| fail("bad_json"))?;
    let again = pezate_plan_model::canonical_of(&line).map_err(|_| fail("serialize"))?;
    if again.as_slice() != raw {
        return Err(fail("not_canonical"));
    }
    if line.seq != n as u64 {
        return Err(fail("bad_seq"));
    }
    match prev_hash {
        None => {
            if !is_digest(&line.prev) {
                return Err(fail("bad_prev"));
            }
            if let Some(g) = genesis_prev {
                if line.prev != g {
                    return Err(fail("genesis_mismatch"));
                }
            }
        }
        Some(p) => {
            if line.prev != p {
                return Err(fail("bad_prev"));
            }
        }
    }
    if !is_timestamp(&line.ts) {
        return Err(fail("bad_ts"));
    }
    if !is_event(&line.event) {
        return Err(fail("bad_event"));
    }
    check_data(&line.data).map_err(fail)?;
    let body = Body {
        seq: line.seq,
        ts: &line.ts,
        prev: &line.prev,
        event: &line.event,
        data: &line.data,
    };
    let expected = body.hash().map_err(|e| fail(e.code))?;
    if line.hash != expected {
        return Err(fail("bad_hash"));
    }
    Ok(line)
}

/// The genesis `prev` for the file that follows a rotated one.
///
/// [`Log::rotate`] does this for an open log; this function is for callers
/// that verify a closed file.
///
/// When a log is rotated, close it, [`verify`] it, and open the next file
/// with `rotate_genesis(&summary)` as its genesis value. The first line of
/// the new file then links to the last line of the old one, so the files
/// form one chain: `verify(new, Some(&old.last_hash))` proves the new file
/// continues the old one. `seq` starts again at 0 in the new file.
///
/// An empty log cannot be rotated (`empty_log`): its chain has no head to
/// carry over; keep using its genesis value instead.
pub fn rotate_genesis(summary: &Summary) -> Result<String, Error> {
    summary.last_hash.clone().ok_or(Error::new("empty_log"))
}

#[cfg(test)]
mod tests;

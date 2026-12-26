// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The signed text of an `InRelease` (the Debian repository format,
//! "Release files"), read strictly with [`crate::deb822`]:
//!
//! - exactly one stanza;
//! - no field twice (so `Origin`, `Suite` and `Codename` are each at most
//!   once);
//! - `Origin`, `Label`, `Suite`, `Codename`, `Date` and `Valid-Until`
//!   have no continuation line;
//! - `SHA256` has an empty first line and one entry per continuation line,
//!   `<64 lowercase hex> <size> <path>` and nothing else; the path is
//!   relative, has no empty, `.` or `..` component, and appears once.
//!
//! Anything else is [`Code::InreleaseMalformed`].

use std::collections::BTreeMap;

use crate::deb822::{self, Limits};
use crate::{date, is_sha256_hex, Code, Refusal};

/// Most `SHA256` entries.
pub const MAX_ENTRIES: usize = 200_000;
/// Longest path in an entry.
pub const MAX_PATH: usize = 1024;

/// One file the release lists under `SHA256`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Size in bytes.
    pub size: u64,
    /// 64 lowercase hex digits.
    pub sha256: String,
}

/// Whether to check `Valid-Until`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidUntil {
    /// Do not check it (the value is still parsed when present).
    Ignore,
    /// Refuse a release whose `Valid-Until` is before `now` (seconds since
    /// the epoch) with [`Code::InreleaseExpired`]. No `Valid-Until` is
    /// accepted.
    Enforce {
        /// The current time.
        now: i64,
    },
}

/// The values read from a release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    /// `Origin`.
    pub origin: Option<String>,
    /// `Label`.
    pub label: Option<String>,
    /// `Suite`.
    pub suite: Option<String>,
    /// `Codename`.
    pub codename: Option<String>,
    /// `Date`, seconds since the epoch.
    pub date: Option<i64>,
    /// `Valid-Until`, seconds since the epoch.
    pub valid_until: Option<i64>,
    /// `SHA256`, by path.
    pub sha256: BTreeMap<String, Entry>,
}

fn bad(why: &'static str) -> Refusal {
    Refusal::new(Code::InreleaseMalformed, why)
}

fn valid_path(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= MAX_PATH
        && !p.starts_with('/')
        && p.bytes().all(|b| b.is_ascii_graphic())
        && p.split('/').all(|c| !c.is_empty() && c != "." && c != "..")
}

fn date_field(v: Option<&str>) -> Result<Option<i64>, Refusal> {
    match v {
        None => Ok(None),
        Some(s) => date::parse(s).map(Some).ok_or_else(|| bad("bad_date")),
    }
}

/// Parse the signed text `body` of an `InRelease`.
pub fn parse(body: &[u8], valid_until: ValidUntil) -> Result<Release, Refusal> {
    let text = std::str::from_utf8(body).map_err(|_| bad("not_utf8"))?;
    let mut stanzas = Vec::new();
    deb822::for_each_stanza(
        text,
        Limits {
            max_stanzas: 1,
            max_fields: 256,
            max_line: 64 * 1024,
        },
        |s| {
            stanzas.push(s);
            Ok(())
        },
        bad,
    )?;
    let [stanza] = stanzas.as_slice() else {
        return Err(bad("not_one_stanza"));
    };
    let one = |name: &str| -> Result<Option<String>, Refusal> {
        stanza
            .single(name)
            .map(|v| v.map(str::to_string))
            .map_err(bad)
    };
    let origin = one("Origin")?;
    let label = one("Label")?;
    let suite = one("Suite")?;
    let codename = one("Codename")?;
    for v in [&origin, &suite, &codename].into_iter().flatten() {
        if v.is_empty() || !v.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(bad("bad_name_value"));
        }
    }
    let date = date_field(stanza.single("Date").map_err(bad)?)?;
    let valid = date_field(stanza.single("Valid-Until").map_err(bad)?)?;
    if let (ValidUntil::Enforce { now }, Some(until)) = (valid_until, valid) {
        if until < now {
            return Err(Refusal::new(Code::InreleaseExpired, "valid_until"));
        }
    }
    let mut sha256 = BTreeMap::new();
    if let Some(f) = stanza.get("SHA256") {
        if !f.value.is_empty() {
            return Err(bad("sha256_first_line"));
        }
        if f.lines.len() > MAX_ENTRIES {
            return Err(bad("too_many_entries"));
        }
        for line in &f.lines {
            let parts: Vec<&str> = line.split([' ', '\t']).filter(|s| !s.is_empty()).collect();
            let [hash, size, path] = parts.as_slice() else {
                return Err(bad("sha256_entry"));
            };
            if !is_sha256_hex(hash)
                || size.is_empty()
                || !size.bytes().all(|b| b.is_ascii_digit())
                || !valid_path(path)
            {
                return Err(bad("sha256_entry"));
            }
            let size: u64 = size.parse().map_err(|_| bad("sha256_entry"))?;
            let entry = Entry {
                size,
                sha256: (*hash).to_string(),
            };
            if sha256.insert((*path).to_string(), entry).is_some() {
                return Err(bad("sha256_duplicate_path"));
            }
        }
    }
    Ok(Release {
        origin,
        label,
        suite,
        codename,
        date,
        valid_until: valid,
        sha256,
    })
}

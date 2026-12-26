// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! A `Packages` list (the Debian repository format, "Packages files";
//! Debian Policy 5.3 and 5.6), read strictly with [`crate::deb822`]. Each
//! stanza must have `Package`, `Version`, `Architecture`, `Filename`,
//! `Size` and `SHA256`, each on one line and of the shape below; `Source`,
//! `Priority`, `Essential` and `Protected` are read when present. The
//! same (Package, Version, Architecture) twice in one list is refused.
//! Other fields are only checked for syntax.
//!
//! - `Package` and a `Source` name: Policy 5.6.1 (lowercase letters,
//!   digits, `+`, `-`, `.`; at least two characters; starts with a letter
//!   or digit);
//! - `Version`: the characters of Policy 5.6.12 (letters, digits, `.`,
//!   `+`, `~`, `-`, `:`), not empty, starting with a digit;
//! - `Architecture`: lowercase letters, digits and `-`;
//! - `Source`: `name` or `name (version)`;
//! - `Essential`, `Protected`: `yes` or `no`;
//! - `SHA256`: 64 lowercase hex digits; `Size`: decimal digits.
//!
//! A refusal is a fixed word; [`crate::lists`] turns it into
//! [`crate::Code::ListsUnreadable`].

use std::collections::BTreeMap;

use crate::deb822::{self, Bad, Limits, Stanza};
use crate::is_sha256_hex;

/// Most stanzas in one list.
pub const MAX_STANZAS: usize = 2_000_000;

/// (Package, Version, Architecture).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Key {
    /// Binary package name.
    pub name: String,
    /// Version, exactly as written.
    pub version: String,
    /// Architecture (`all` included).
    pub arch: String,
}

impl Key {
    /// A key from its parts.
    pub fn new(name: &str, version: &str, arch: &str) -> Key {
        Key {
            name: name.to_string(),
            version: version.to_string(),
            arch: arch.to_string(),
        }
    }
}

impl std::fmt::Display for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}={}:{}", self.name, self.version, self.arch)
    }
}

/// What one stanza says about one package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Info {
    /// The source package name (`Package` when there is no `Source`).
    pub source: String,
    /// The source version, when `Source` gives one.
    pub source_version: Option<String>,
    /// `Filename`.
    pub filename: String,
    /// `Size`.
    pub size: u64,
    /// `SHA256`.
    pub sha256: String,
    /// `Priority`.
    pub priority: Option<String>,
    /// `Essential: yes`.
    pub essential: bool,
    /// `Protected: yes`.
    pub protected: bool,
}

fn valid_pkg_name(s: &str) -> bool {
    s.len() >= 2
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"+-.".contains(&b))
}

fn valid_version(s: &str) -> bool {
    s.as_bytes().first().is_some_and(u8::is_ascii_digit)
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".+~-:".contains(&b))
}

pub(crate) fn valid_arch(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// A relative path of graphic ASCII with no empty, `.` or `..`
/// component, but one leading `./`: a flat repository's `Packages` list
/// (wiki.debian.org/DebianRepository/Format, "Flat Repository Format")
/// names its files relative to the directory of the `sources.list` line
/// (`deb uri directory/`), and a list made in that directory gives them
/// as `./<file>`, which names the same file.
fn valid_filename(s: &str) -> bool {
    let s = s.strip_prefix("./").unwrap_or(s);
    !s.is_empty()
        && !s.starts_with('/')
        && s.bytes().all(|b| b.is_ascii_graphic())
        && s.split('/').all(|c| !c.is_empty() && c != "." && c != "..")
}

fn flag(st: &Stanza<'_>, name: &str) -> Result<bool, Bad> {
    match st.single(name)? {
        None | Some("no") => Ok(false),
        Some("yes") => Ok(true),
        Some(_) => Err("bad_flag"),
    }
}

fn required<'a>(st: &Stanza<'a>, name: &str) -> Result<&'a str, Bad> {
    st.single(name)?.ok_or("missing_field")
}

fn stanza_info(st: &Stanza<'_>) -> Result<(Key, Info), Bad> {
    let name = required(st, "Package")?;
    let version = required(st, "Version")?;
    let arch = required(st, "Architecture")?;
    let filename = required(st, "Filename")?;
    let size = required(st, "Size")?;
    let sha256 = required(st, "SHA256")?;
    if !valid_pkg_name(name) {
        return Err("bad_package");
    }
    if !valid_version(version) {
        return Err("bad_version");
    }
    if !valid_arch(arch) {
        return Err("bad_architecture");
    }
    if !valid_filename(filename) {
        return Err("bad_filename");
    }
    if size.is_empty() || !size.bytes().all(|b| b.is_ascii_digit()) {
        return Err("bad_size");
    }
    let size: u64 = size.parse().map_err(|_| "bad_size")?;
    if !is_sha256_hex(sha256) {
        return Err("bad_sha256");
    }
    let (source, source_version) = match st.single("Source")? {
        None => (name.to_string(), None),
        Some(s) => match s.split_once(' ') {
            None => (s.to_string(), None),
            Some((n, rest)) => {
                let v = rest
                    .strip_prefix('(')
                    .and_then(|r| r.strip_suffix(')'))
                    .ok_or("bad_source")?;
                if !valid_version(v) {
                    return Err("bad_source");
                }
                (n.to_string(), Some(v.to_string()))
            }
        },
    };
    if !valid_pkg_name(&source) {
        return Err("bad_source");
    }
    let priority = match st.single("Priority")? {
        None => None,
        Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_graphic()) => Some(p.to_string()),
        Some(_) => return Err("bad_priority"),
    };
    Ok((
        Key::new(name, version, arch),
        Info {
            source,
            source_version,
            filename: filename.to_string(),
            size,
            sha256: sha256.to_string(),
            priority,
            essential: flag(st, "Essential")?,
            protected: flag(st, "Protected")?,
        },
    ))
}

/// Parse a `Packages` list. Every stanza is checked; only the stanzas
/// for which `keep` answers true are kept (all of them for `|_| true`).
pub fn parse(bytes: &[u8], keep: &dyn Fn(&str) -> bool) -> Result<BTreeMap<Key, Info>, Bad> {
    let text = std::str::from_utf8(bytes).map_err(|_| "not_utf8")?;
    let mut out = BTreeMap::new();
    let mut seen = std::collections::BTreeSet::new();
    deb822::for_each_stanza(
        text,
        Limits {
            max_stanzas: MAX_STANZAS,
            max_fields: 256,
            max_line: 1024 * 1024,
        },
        |st| {
            let (key, info) = stanza_info(&st)?;
            if keep(&key.name) {
                if out.insert(key, info).is_some() {
                    return Err("duplicate_stanza");
                }
            } else if !seen.insert((key.name.clone(), key.version.clone(), key.arch.clone())) {
                return Err("duplicate_stanza");
            }
            Ok(())
        },
        |b| b,
    )?;
    Ok(out)
}

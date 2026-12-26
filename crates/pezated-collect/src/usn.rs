// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Ubuntu security notices (USN), in the shape of the Ubuntu notice
//! database JSON: one object whose keys are notice ids.
//!
//! ```json
//! {"USN-9999-1": {
//!    "id": "USN-9999-1",
//!    "cves": ["CVE-2026-19001", "https://launchpad.net/bugs/9999001"],
//!    "timestamp": 1793577600.25,
//!    "releases": {"noble": {
//!       "binaries": {"openssl": {"pocket": "security", "version": "3.0.15-1ubuntu0.1"}},
//!       "allbinaries": {"libssl3": {"pocket": "security", "source": "openssl",
//!                                   "version": "3.0.15-1ubuntu0.1"}},
//!       "sources": {"openssl": {"description": "...", "version": "..."}},
//!       "archs": {"...": "..."}}},
//!    "title": "...", "summary": "...", "description": "...",
//!    "isummary": "...", "action": "..."}}
//! ```
//!
//! The whole file is untrusted data. It is read with [`crate::strict`],
//! notice by notice: the real database is about 50 MB, and memory stays
//! bounded by one notice ([`Limits::max_member_bytes`]) and the machine
//! fields kept from the others. Every structural refusal (size, encoding,
//! JSON, nesting, repeated keys, lengths, counts) wins over a refusal of
//! one notice's content, wherever it is in the file. Then, per notice:
//!
//! - The keys of a notice and of a release must be among the ones above,
//!   so a change of the format is refused rather than misread.
//! - `id`, when present, must equal the notice's key. Keys must be
//!   advisory ids ([`pezate_plan_model::feed::is_advisory_id`]).
//! - `cves` is an array of strings. The CVE-shaped ones are kept; other
//!   strings (bug links) are ignored. A notice with no CVE is skipped and
//!   counted, since the planner works per CVE.
//! - A notice that is well formed but names more CVEs than a feed record
//!   may hold ([`feed::MAX_RECORD_CVES`]), or has more than
//!   [`MAX_CVE_ENTRIES`] entries in `cves`, is skipped with the code
//!   `too_many_cves` ([`Skipped`]): it alone is left out of the feed and
//!   the rest of the file is used. Its id and CVE count go to the audit
//!   log and the journal, and the count to the status file.
//! - `timestamp` is seconds since 1970 (integer or fraction), turned into
//!   the UTC date.
//! - `binaries` and `allbinaries` map binary package names to an object
//!   with a `version`; names and versions are checked with
//!   `pezate-pkgver` (Debian rules). A package in both must have the same
//!   version.
//! - `title`, `summary`, `description`, `isummary`, `action`, `sources`
//!   and `archs` are free text or not needed: they are bounded by the
//!   strict reading and then dropped. None of it reaches the feed.
//!
//! Any other bad notice refuses the whole file; nothing is skipped
//! silently. When several notices are bad, the refusal names the first
//! in key order.

use std::collections::BTreeMap;
use std::io::Read;

use pezate_pkgver::Format;
use pezate_plan_model::feed::{self, Feed, FeedRecord};
use serde_json::{Map, Value};

use crate::strict::{self, Limits};

/// Most CVE-shaped or other entries in one notice's `cves`; a notice
/// with more is skipped as `too_many_cves`.
pub const MAX_CVE_ENTRIES: usize = 4096;
/// The code of a notice skipped for its CVEs ([`Skipped`]).
pub const TOO_MANY_CVES: &str = pezate_plan_model::collect_status::TOO_MANY_CVES;
/// Most skipped notices named in the audit log and the journal; the
/// others are only counted.
pub const MAX_SKIPPED_LISTED: usize = 16;
/// The id written for a skipped notice whose id is not an advisory id
/// (never expected: the id is checked before the CVEs).
pub const UNNAMED: &str = "unnamed";
/// Most binary packages in one release of one notice.
pub const MAX_BINARIES: usize = 4096;
/// Most records one source file may produce.
pub const MAX_RECORDS: usize = feed::MAX_FEED_RECORDS;

const NOTICE_KEYS: &[&str] = &[
    "action",
    "cves",
    "description",
    "id",
    "isummary",
    "releases",
    "summary",
    "timestamp",
    "title",
];
const RELEASE_KEYS: &[&str] = &["allbinaries", "archs", "binaries", "sources"];
const BINARY_KEYS: &[&str] = &["pocket", "source", "version"];

/// Why a source file was refused. `code` is stable and goes to the audit
/// log; `notice` is the index of the notice in key order, when the
/// refusal is about one. It never carries source text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal {
    /// Stable, machine-readable reason.
    pub code: &'static str,
    /// Index of the notice, in the order of the sorted keys.
    pub notice: Option<usize>,
}

impl Refusal {
    fn new(code: &'static str) -> Self {
        Refusal { code, notice: None }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code)?;
        if let Some(n) = self.notice {
            write!(f, " (notice {n})")?;
        }
        Ok(())
    }
}

impl std::error::Error for Refusal {}

/// Whether `name`, a source or binary package name, is a Linux kernel
/// package: `linux` or a name that starts with `linux-` (the name alone
/// decides).
pub fn is_kernel_package(name: &str) -> bool {
    name == "linux" || name.starts_with("linux-")
}

/// Notices skipped as [`TOO_MANY_CVES`], one source at a time.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Skipped {
    /// All the notices skipped.
    pub count: usize,
    /// Those of them for a Linux kernel package
    /// ([`is_kernel_package`]).
    pub kernel: usize,
    /// The first [`MAX_SKIPPED_LISTED`] of them in id order: the id
    /// (an advisory id, or [`UNNAMED`]) and its number of CVEs.
    pub listed: Vec<(String, usize)>,
}

impl Skipped {
    /// Count the notice `id`, with `cves` CVEs (`kernel` when it is for
    /// a Linux kernel package), and keep it in [`Skipped::listed`] if it
    /// is among the first in id order.
    pub fn add(&mut self, id: &str, cves: usize, kernel: bool) {
        self.count += 1;
        if kernel {
            self.kernel += 1;
        }
        let id = if feed::is_advisory_id(id) {
            id
        } else {
            UNNAMED
        };
        let at = self.listed.partition_point(|(k, _)| k.as_str() <= id);
        if at < MAX_SKIPPED_LISTED {
            self.listed.insert(at, (id.to_string(), cves));
            self.listed.truncate(MAX_SKIPPED_LISTED);
        }
    }

    /// The code, when anything was skipped.
    pub fn code(&self) -> Option<&'static str> {
        (self.count > 0).then_some(TOO_MANY_CVES)
    }

    /// The fields of the audit event `notices_skipped` (with `source`
    /// and `input` added by the caller).
    pub fn audit_fields(&self) -> Value {
        let listed: Vec<Value> = self
            .listed
            .iter()
            .map(|(id, n)| serde_json::json!({"id": id, "cves": n}))
            .collect();
        serde_json::json!({"code": TOO_MANY_CVES, "count": self.count,
                           "kernel": self.kernel,
                           "max_cves": feed::MAX_RECORD_CVES, "notices": listed})
    }

    /// One line for the journal, `None` when nothing was skipped.
    pub fn journal_text(&self) -> Option<String> {
        let code = self.code()?;
        let named: Vec<String> = self
            .listed
            .iter()
            .map(|(id, n)| format!("{id} ({n} CVEs)"))
            .collect();
        let mut line = format!(
            "{} notice(s) skipped: {code} (over {} CVEs): {}",
            self.count,
            feed::MAX_RECORD_CVES,
            named.join(", ")
        );
        if self.count > self.listed.len() {
            line.push_str(&format!(" and {} more", self.count - self.listed.len()));
        }
        if self.kernel > 0 {
            line.push_str(&format!(
                "; {} of them for the Linux kernel, so kernel fixes may be missing from plans",
                self.kernel
            ));
        }
        Some(line)
    }
}

/// Whether a notice of the USN database names a Linux kernel package
/// ([`is_kernel_package`]) in any release: a key of `sources`, a binary
/// package, or the `source` of one. Only names are looked at.
fn names_kernel(notice: &Value) -> bool {
    let Some(Value::Object(rels)) = notice.get("releases") else {
        return false;
    };
    rels.values().any(|r| {
        let sources = r
            .get("sources")
            .and_then(Value::as_object)
            .is_some_and(|m| m.keys().any(|k| is_kernel_package(k)));
        let binaries = ["binaries", "allbinaries"].iter().any(|k| {
            r.get(*k).and_then(Value::as_object).is_some_and(|m| {
                m.iter().any(|(name, b)| {
                    is_kernel_package(name)
                        || b.get("source")
                            .and_then(Value::as_str)
                            .is_some_and(is_kernel_package)
                })
            })
        });
        sources || binaries
    })
}

/// One notice, machine fields only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    /// `USN-NNNN-N`.
    pub id: String,
    /// `YYYY-MM-DD`, UTC.
    pub published: String,
    /// CVE ids, sorted, without duplicates. Possibly empty.
    pub cves: Vec<String>,
    /// Release codename to binary package to fixed version.
    pub releases: BTreeMap<String, BTreeMap<String, String>>,
}

/// A notice database that was read to the end and accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parsed {
    /// The notices, sorted by id.
    pub notices: Vec<Notice>,
    /// The notices skipped as [`TOO_MANY_CVES`], not in `notices`.
    pub skipped: Skipped,
    /// Bytes read.
    pub bytes: u64,
    /// SHA-256 of the bytes read, as `sha256:<hex>`.
    pub sha256: String,
}

/// A refused notice database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    /// Why.
    pub refusal: Refusal,
    /// SHA-256 of the file, when it was read to the end (not for
    /// `too_large` or `source_unreadable`).
    pub sha256: Option<String>,
}

/// Parse a notice database held in memory, with [`Limits::USN`].
pub fn parse(bytes: &[u8]) -> Result<Vec<Notice>, Refusal> {
    parse_with(bytes, Limits::USN)
}

/// Parse a notice database held in memory, with the given limits.
pub fn parse_with(bytes: &[u8], limits: Limits) -> Result<Vec<Notice>, Refusal> {
    read(bytes, limits)
        .map(|p| p.notices)
        .map_err(|r| r.refusal)
}

/// Read a notice database from `r`, notice by notice, with the given
/// limits. Refusal codes are those of [`strict::Failed::code`] (with
/// `notice_too_large` for `value_too_large`), `bad_type` when the file is
/// not an object, and the per-notice ones.
pub fn read<R: Read>(r: R, limits: Limits) -> Result<Parsed, Refused> {
    let mut notices = Vec::new();
    let mut skipped = Skipped::default();
    // The bad notice with the smallest key, and why.
    let mut bad: Option<(String, &'static str)> = None;
    let streamed = strict::stream(r, limits, &mut |key, value| {
        if bad.as_ref().is_some_and(|(k, _)| *k < key) {
            return;
        }
        match notice(&key, &value) {
            Ok((n, entries))
                if n.cves.len() > feed::MAX_RECORD_CVES || entries > MAX_CVE_ENTRIES =>
            {
                skipped.add(&n.id, n.cves.len(), names_kernel(&value));
            }
            Ok((n, _)) => notices.push(n),
            Err(code) => bad = Some((key, code)),
        }
    });
    let s = match streamed {
        Ok(s) => s,
        Err(f) => {
            let code = match f.code {
                "value_too_large" => "notice_too_large",
                c => c,
            };
            return Err(Refused {
                refusal: Refusal::new(code),
                sha256: f.sha256,
            });
        }
    };
    let refused = |refusal| Refused {
        refusal,
        sha256: Some(s.sha256.clone()),
    };
    if !s.object {
        return Err(refused(Refusal::new("bad_type")));
    }
    if let Some((key, code)) = bad {
        // Every notice before the bad one in key order was accepted or
        // skipped; the index counts the accepted ones.
        let index = notices.iter().filter(|n| n.id < key).count();
        return Err(refused(Refusal {
            code,
            notice: Some(index),
        }));
    }
    notices.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(Parsed {
        notices,
        skipped,
        bytes: s.bytes,
        sha256: s.sha256,
    })
}

fn only_keys(m: &Map<String, Value>, allowed: &[&str]) -> Result<(), &'static str> {
    if m.keys().all(|k| allowed.contains(&k.as_str())) {
        Ok(())
    } else {
        Err("unknown_key")
    }
}

/// One notice, with every CVE it names (possibly more than a feed
/// record may hold) and the number of entries in its `cves`: the caller
/// skips it when either is over the limit, once the whole notice has
/// been checked.
fn notice(key: &str, v: &Value) -> Result<(Notice, usize), &'static str> {
    let Value::Object(m) = v else {
        return Err("bad_type");
    };
    only_keys(m, NOTICE_KEYS)?;
    if !feed::is_advisory_id(key) {
        return Err("bad_id");
    }
    match m.get("id") {
        None => {}
        Some(Value::String(id)) if id == key => {}
        Some(Value::String(_)) => return Err("id_mismatch"),
        Some(_) => return Err("bad_type"),
    }
    // Free text: only its type is checked; the value is dropped.
    for k in ["action", "description", "isummary", "summary", "title"] {
        if m.get(k).is_some_and(|t| !t.is_string()) {
            return Err("bad_type");
        }
    }
    let Some(Value::Array(entries)) = m.get("cves") else {
        return Err(if m.contains_key("cves") {
            "bad_type"
        } else {
            "missing_cves"
        });
    };
    // Bounded by the strict reading (`max_items`); over
    // MAX_CVE_ENTRIES the notice is skipped by the caller.
    let mut cves = Vec::new();
    for e in entries {
        let Value::String(s) = e else {
            return Err("bad_type");
        };
        if pezate_plan_model::is_cve(s) {
            cves.push(s.clone());
        }
    }
    cves.sort();
    cves.dedup();
    let published = match m.get("timestamp") {
        Some(t) => date(t)?,
        None => return Err("missing_timestamp"),
    };
    let Some(Value::Object(rels)) = m.get("releases") else {
        return Err(if m.contains_key("releases") {
            "bad_type"
        } else {
            "missing_releases"
        });
    };
    let mut releases = BTreeMap::new();
    for (name, r) in rels {
        if !feed::is_release(name) {
            return Err("bad_release");
        }
        releases.insert(name.clone(), release(r)?);
    }
    Ok((
        Notice {
            id: key.to_string(),
            published,
            cves,
            releases,
        },
        entries.len(),
    ))
}

fn release(v: &Value) -> Result<BTreeMap<String, String>, &'static str> {
    let Value::Object(m) = v else {
        return Err("bad_type");
    };
    only_keys(m, RELEASE_KEYS)?;
    for k in ["archs", "sources"] {
        if m.get(k).is_some_and(|t| !t.is_object()) {
            return Err("bad_type");
        }
    }
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    for k in ["binaries", "allbinaries"] {
        let bins = match m.get(k) {
            None => continue,
            Some(Value::Object(b)) => b,
            Some(_) => return Err("bad_type"),
        };
        if bins.len() > MAX_BINARIES {
            return Err("too_many_binaries");
        }
        for (pkg, b) in bins {
            let Value::Object(bm) = b else {
                return Err("bad_type");
            };
            only_keys(bm, BINARY_KEYS)?;
            for f in ["pocket", "source"] {
                if bm.get(f).is_some_and(|t| !t.is_string()) {
                    return Err("bad_type");
                }
            }
            let version = match bm.get("version") {
                Some(Value::String(s)) => s,
                Some(_) => return Err("bad_type"),
                None => return Err("missing_version"),
            };
            if pezate_pkgver::check_name(Format::Deb, pkg).is_err() {
                return Err("bad_package");
            }
            if pezate_pkgver::compare(Format::Deb, version, version).is_err() {
                return Err("bad_version");
            }
            match out.get(pkg) {
                Some(v) if v != version => return Err("conflicting_version"),
                Some(_) => {}
                None => {
                    out.insert(pkg.clone(), version.clone());
                }
            }
        }
    }
    Ok(out)
}

/// The UTC date of a timestamp: a non-negative integer or a finite
/// fraction, before the year 10000.
fn date(v: &Value) -> Result<String, &'static str> {
    const MAX: u64 = 253_402_300_799; // 9999-12-31T23:59:59Z
    let secs = match v {
        Value::Number(n) => match (n.as_u64(), n.as_f64()) {
            (Some(u), _) => u,
            (None, Some(f)) if f.is_finite() && f >= 0.0 && f <= MAX as f64 => f as u64,
            _ => return Err("bad_timestamp"),
        },
        _ => return Err("bad_type"),
    };
    if secs > MAX {
        return Err("bad_timestamp");
    }
    // Howard Hinnant's civil-from-days.
    let z = (secs / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    Ok(format!("{y:04}-{m:02}-{d:02}"))
}

/// What [`normalise`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Normalised {
    /// The feed, checked.
    pub feed: Feed,
    /// Notices in the file.
    pub notices: usize,
    /// Notices left out because they name no CVE.
    pub skipped_no_cve: usize,
}

/// Turn notices into a `pezate-feed/1` feed: one record per notice,
/// release and binary package, sorted by `(release, package, id)`.
pub fn normalise(notices: &[Notice], input_sha256: &str) -> Result<Normalised, Refusal> {
    let mut records = Vec::new();
    let mut skipped = 0;
    for n in notices {
        if n.cves.is_empty() {
            skipped += 1;
            continue;
        }
        for (release, bins) in &n.releases {
            for (package, fixed) in bins {
                if records.len() >= MAX_RECORDS {
                    return Err(Refusal::new("too_many_records"));
                }
                records.push(FeedRecord {
                    id: n.id.clone(),
                    published: n.published.clone(),
                    cves: n.cves.clone(),
                    release: release.clone(),
                    package: package.clone(),
                    fixed: fixed.clone(),
                });
            }
        }
    }
    records.sort_by(|a, b| (&a.release, &a.package, &a.id).cmp(&(&b.release, &b.package, &b.id)));
    let feed = Feed {
        schema: feed::FEED_SCHEMA.to_string(),
        source: feed::UBUNTU_USN.to_string(),
        input_sha256: input_sha256.to_string(),
        records,
    };
    feed.check(Format::Deb).map_err(|e| Refusal {
        code: e.code,
        notice: None,
    })?;
    Ok(Normalised {
        feed,
        notices: notices.len(),
        skipped_no_cve: skipped,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn dates() {
        let d = |v: Value| date(&v);
        assert_eq!(d(serde_json::json!(0)).unwrap(), "1970-01-01");
        assert_eq!(d(serde_json::json!(1_793_577_600)).unwrap(), "2026-11-02");
        assert_eq!(d(serde_json::json!(1_793_577_599.9)).unwrap(), "2026-11-01");
        assert_eq!(d(serde_json::json!(951_782_400)).unwrap(), "2000-02-29");
        assert_eq!(
            d(serde_json::json!(253_402_300_799_u64)).unwrap(),
            "9999-12-31"
        );
        assert_eq!(
            d(serde_json::json!(253_402_300_800_u64)),
            Err("bad_timestamp")
        );
        assert_eq!(d(serde_json::json!(-1)), Err("bad_timestamp"));
        assert_eq!(d(serde_json::json!(-0.5)), Err("bad_timestamp"));
        assert_eq!(d(serde_json::json!("1793577600")), Err("bad_type"));
    }
}

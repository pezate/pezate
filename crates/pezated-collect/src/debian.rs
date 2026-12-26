// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The Debian security tracker, in the shape of its whole JSON file,
//! gzip-compressed (`debian-tracker.json.gz`, left by the fetcher in the
//! input directory): one object whose keys are source package names.
//!
//! ```json
//! {"pezate-demo-tool": {
//!    "CVE-2099-0001": {
//!      "description": "...", "scope": "local", "debianbug": 1,
//!      "releases": {
//!        "bookworm": {"status": "resolved", "repositories": {"bookworm": "1.0-1"},
//!                     "fixed_version": "1.0-1+deb12u1", "urgency": "medium"},
//!        "trixie": {"status": "open", "repositories": {"trixie": "1.2-1"},
//!                   "urgency": "not yet assigned", "nodsa": "...", "nodsa_reason": ""}}}}}
//! ```
//!
//! No formal description of the file was found; the shape is the one
//! the design notes record. A key the reader does not know, at any of
//! the three levels below a package (issue names, issue keys, release
//! keys), is skipped with its value and counted ([`SkippedKeys`]); the
//! real file carries keys that come and go (such as a release's
//! `next_point_update`), and one of them should not stop the feed. What
//! is known stays strict: a known key of another type, a word outside a
//! closed set (`status`, `nodsa_reason`), a bad `CVE-` or `TEMP-` name,
//! and every size bound refuse the whole file.
//!
//! The whole file is untrusted data. In order:
//!
//! 1. It is opened as the fetcher's other files are
//!    ([`crate::fetch_files::open_strict`]): no link, a regular file of
//!    the collector's user, not writable by group or others, at most
//!    [`GZ_LIMITS`]`.max_input` (48 MiB).
//! 2. It is one gzip member ([`crate::gzip`]), decompressed while it is
//!    read, at most 256 MiB and at most 50 times the compressed size.
//!    The SHA-256 is of the compressed bytes, as the fetcher records it.
//! 3. The JSON is read with [`crate::strict`] ([`Limits::DEBIAN`]), one
//!    source package at a time, so memory holds one package and the
//!    records kept. Each issue's `description` and each release's
//!    `repositories` are dropped while they are read and never reach a
//!    value ([`DISCARD`]); only their type is checked.
//! 4. Each package: the name is a Debian package name; each issue is a
//!    CVE id or a `TEMP-` name (a member whose name starts with neither
//!    `CVE-` nor `TEMP-` is skipped); the known keys (issue:
//!    `description`, `scope`, `debianbug`, `releases`; release: `status`,
//!    `repositories`, `fixed_version`, `urgency`, `nodsa`,
//!    `nodsa_reason`, `next_point_update`), each of its type, and any
//!    other key skipped; every release name a codename; `status` one of
//!    `resolved`, `open`, `undetermined`.
//!
//!    A skipped key's value is never looked at, kept or passed on: it
//!    reaches no record, no count and no log. It was still read by
//!    [`crate::strict`] with everything else, so it counts toward every
//!    bound of step 3 (the file, the package, the depth, the strings).
//!    Only the number of skipped keys is kept ([`DebianCounts`]
//!    `skipped_keys`, in the status file and the `source_read` audit
//!    line), and the audit line also names at most
//!    [`MAX_SKIPPED_NAMES`] of them, only those that are
//!    `^[a-z_]{1,32}$`.
//! 5. Only the host's release is used. A `resolved` entry of a CVE with
//!    a `fixed_version` other than `0` is one feed record (id and CVE the
//!    CVE, the source package, the fixed version, and the file's
//!    `Last-Modified` date). Every other entry is only counted
//!    ([`DebianCounts`]): `0` is not affected; `open` is not fixed, no DSA,
//!    postponed or ignored by `nodsa` and `nodsa_reason`; `undetermined`;
//!    and every `TEMP-` issue (the feed is per CVE).
//!
//! A fixed version is checked by the Debian rules (`pezate-pkgver`,
//! Debian Policy 5.6.12; the rule is not widened). The real file has a
//! few `resolved` entries whose `fixed_version` does not parse (such as
//! one ending in `-`, an empty Debian revision, which the Policy does
//! not allow). Such an entry is not dropped and does not refuse the
//! file: only its fixed version is removed, as not readable, and the
//! entry is read as an `open` one with no fixed version (not fixed:
//! never a record, never fixed and never not affected), so the planner
//! has no fixed version to justify an upgrade with. The value reaches
//! no record, no count and no log; only the number of such entries in
//! the whole file, of any release, is kept ([`DebianCounts`]
//! `unreadable_fixed`, in the status file and the `source_read` audit
//! line). Over [`MAX_UNREADABLE_FIXED`] of them, or over
//! [`MAX_UNREADABLE_FIXED_PERCENT`] percent of the `resolved` entries
//! with a fixed version other than `0` (those included), the whole
//! file is refused with `bad_version` as before, so a malformed or
//! changed file is not swallowed. Any other bad package refuses the
//! whole file, with the code of the first bad package in key order
//! (never its name).

use std::path::Path;

use pezate_pkgver::Format;
use pezate_plan_model::collect_status::DebianCounts;
use pezate_plan_model::feed::{self, Feed, FeedRecord};
use serde_json::{Map, Value};

use crate::fetch_files::{self, Codes};
use crate::gzip::{self, GzLimits, Member};
use crate::strict::{self, Discard, DiscardPath, Kind, Limits, Step};

/// The input file in the input directory.
pub const INPUT: &str = "debian-tracker.json.gz";
/// The fetcher's record of [`INPUT`], beside it.
pub const RECORD: &str = "debian-tracker.fetch.json";

/// The bounds of the compressed file. 48 MiB is three times the file of
/// 2026-12 (about 15 MB). 256 MiB of JSON is 2.5 times its 96 MB. The
/// file compresses about 6.4 to 1, and JSON text seldom passes 15 to 1;
/// 50 to 1 leaves room for that and still stops a small file that
/// expands without end long before 256 MiB (deflate itself allows about
/// 1000 to 1). Below 1 MiB the ratio is not applied.
pub const GZ_LIMITS: GzLimits = GzLimits {
    max_input: 48 * 1024 * 1024,
    max_output: 256 * 1024 * 1024,
    max_ratio: 50,
    ratio_floor: 1024 * 1024,
};
const _: () = assert!(GZ_LIMITS.max_output == Limits::DEBIAN.max_bytes as u64);

/// The values dropped while they are read: the issues' free text and
/// the releases' current versions (not needed: the feed has only the
/// fixed version).
pub const DISCARD: Discard = Discard::new(
    &[
        DiscardPath {
            path: &[ANY, ANY, Step::Key("description")],
            kind: Kind::String,
        },
        DiscardPath {
            path: &[
                ANY,
                ANY,
                Step::Key("releases"),
                ANY,
                Step::Key("repositories"),
            ],
            kind: Kind::Object,
        },
    ],
    8,
    64 * 1024,
);
/// Any member (no key is empty: an empty package or issue name is kept
/// and refused).
const ANY: Step = Step::KeyOtherThan("");

const ISSUE_KEYS: &[&str] = &["debianbug", "description", "releases", "scope"];
const RELEASE_KEYS: &[&str] = &[
    "fixed_version",
    "next_point_update",
    "nodsa",
    "nodsa_reason",
    "repositories",
    "status",
    "urgency",
];

/// The most `resolved` entries with a fixed version that does not parse
/// that a file may have; one more refuses the whole file with
/// `bad_version`.
pub const MAX_UNREADABLE_FIXED: u64 = 64;
/// The most `resolved` entries with a fixed version that does not
/// parse, in percent of the `resolved` entries with a fixed version
/// other than `0` (those included); more refuses the whole file with
/// `bad_version`.
pub const MAX_UNREADABLE_FIXED_PERCENT: u64 = 1;

/// The `resolved` entries with a fixed version other than `0` in a
/// file, of any release, and how many of those do not parse. Counts
/// only, never a value.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct FixedTally {
    /// Entries with a fixed version other than `0`, readable or not.
    with_fixed: u64,
    /// Those whose fixed version does not parse.
    unreadable: u64,
}

impl FixedTally {
    fn append(&mut self, other: &FixedTally) {
        self.with_fixed = self.with_fixed.saturating_add(other.with_fixed);
        self.unreadable = self.unreadable.saturating_add(other.unreadable);
    }

    /// Whether the unreadable ones are within both bounds.
    fn within_bounds(&self) -> bool {
        self.unreadable <= MAX_UNREADABLE_FIXED
            && self.unreadable.saturating_mul(100)
                <= self.with_fixed.saturating_mul(MAX_UNREADABLE_FIXED_PERCENT)
    }
}

/// The most key names [`SkippedKeys`] keeps; the count goes on.
pub const MAX_SKIPPED_NAMES: usize = 16;

/// The keys skipped in a file: how many, and the first
/// [`MAX_SKIPPED_NAMES`] distinct names of the shape `^[a-z_]{1,32}$`
/// (any other name is counted and not kept). Never a value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SkippedKeys {
    /// Every key skipped, at every level, in the whole file.
    pub count: u64,
    /// Names safe to log, sorted, at most [`MAX_SKIPPED_NAMES`].
    pub names: std::collections::BTreeSet<String>,
}

impl SkippedKeys {
    fn add(&mut self, key: &str) {
        self.count = self.count.saturating_add(1);
        if is_plain_key(key) && (self.names.len() < MAX_SKIPPED_NAMES || self.names.contains(key)) {
            self.names.insert(key.to_string());
        }
    }

    fn append(&mut self, other: &SkippedKeys) {
        self.count = self.count.saturating_add(other.count);
        for k in &other.names {
            if self.names.len() >= MAX_SKIPPED_NAMES {
                break;
            }
            self.names.insert(k.clone());
        }
    }
}

/// `^[a-z_]{1,32}$`: a key name that may go to the log.
fn is_plain_key(k: &str) -> bool {
    (1..=32).contains(&k.len()) && k.bytes().all(|c| c.is_ascii_lowercase() || c == b'_')
}

/// Too many fixed versions that do not parse
/// ([`MAX_UNREADABLE_FIXED`], [`MAX_UNREADABLE_FIXED_PERCENT`]).
pub const BAD_VERSION: &str = "bad_version";
/// The member of a package over [`Limits::max_member_bytes`].
pub const PACKAGE_TOO_LARGE: &str = "package_too_large";
/// An issue name that is neither a CVE id nor `TEMP-`.
pub const BAD_ISSUE: &str = "bad_issue";
/// A `status` not known.
pub const BAD_STATUS: &str = "bad_status";
/// A `nodsa_reason` not known.
pub const BAD_NODSA_REASON: &str = "bad_nodsa_reason";
/// No `Last-Modified` in the fetcher's state for the source.
pub const LAST_MODIFIED_MISSING: &str = "last_modified_missing";
/// A `Last-Modified` that is not an IMF-fixdate.
pub const LAST_MODIFIED_BAD: &str = "last_modified_bad";

/// A refused file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    /// Stable code: of opening, of [`crate::gzip`], of
    /// [`strict::Failed::code`] (with [`PACKAGE_TOO_LARGE`] for
    /// `value_too_large`, and `bad_type` when the file is not an object),
    /// or of one package.
    pub code: &'static str,
    /// SHA-256 of the compressed file, when it was read to its end.
    pub sha256: Option<String>,
}

fn refused(code: &'static str) -> Refused {
    Refused { code, sha256: None }
}

/// An accepted file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Read {
    /// The feed, checked.
    pub feed: Feed,
    /// What was only counted, with the number of keys skipped
    /// (`skipped_keys`).
    pub counts: DebianCounts,
    /// The names of skipped keys that may be logged
    /// ([`SkippedKeys::names`]), sorted.
    pub skipped_key_names: Vec<String>,
    /// Source packages in the file.
    pub packages: usize,
    /// Compressed bytes.
    pub bytes: u64,
    /// Decompressed bytes.
    pub json_bytes: u64,
    /// SHA-256 of the compressed bytes, `sha256:<hex>`.
    pub sha256: String,
}

/// Read `debian-tracker.json.gz` in `input_dir`, which must belong to
/// `uid`, keeping the release `release` with the date `published`
/// (`YYYY-MM-DD`).
pub fn read(input_dir: &Path, uid: u32, release: &str, published: &str) -> Result<Read, Refused> {
    let codes = Codes {
        unreadable: "source_unreadable",
        not_file: "source_not_file",
        wrong_owner: "source_wrong_owner",
        writable: "source_writable",
        too_large: gzip::GZIP_INPUT_TOO_LARGE,
    };
    let (file, len) =
        fetch_files::open_strict(&input_dir.join(INPUT), uid, GZ_LIMITS.max_input, &codes)
            .map_err(refused)?
            .ok_or_else(|| refused("source_missing"))?;
    read_gz(file, len, release, published)
}

/// The date of the file: the `Last-Modified` the fetcher kept for the
/// source in its state (the file last written), as `YYYY-MM-DD`.
pub fn published(state: &crate::freshness::StateRead) -> Result<String, &'static str> {
    let v = match state {
        Ok(Some(s)) => s
            .sources
            .get(feed::DEBIAN_TRACKER)
            .and_then(|r| r.last_modified.as_deref()),
        _ => None,
    };
    let v = v.ok_or(LAST_MODIFIED_MISSING)?;
    crate::time::http_date_day(v).ok_or(LAST_MODIFIED_BAD)
}

/// [`read`] from `r`, the compressed file of `len` bytes.
pub fn read_gz<R: std::io::Read>(
    r: R,
    len: u64,
    release: &str,
    published: &str,
) -> Result<Read, Refused> {
    read_gz_within(r, len, release, published, GZ_LIMITS, Limits::DEBIAN)
}

/// [`read_gz`] with other bounds (the tests' smaller ones).
fn read_gz_within<R: std::io::Read>(
    r: R,
    len: u64,
    release: &str,
    published: &str,
    gz_limits: GzLimits,
    limits: Limits,
) -> Result<Read, Refused> {
    let mut member = Member::new(r, len, gz_limits);
    let mut records = Vec::new();
    let mut counts = DebianCounts::default();
    let mut skipped = SkippedKeys::default();
    let mut tally = FixedTally::default();
    let mut packages = 0usize;
    // The bad package with the smallest key, and why.
    let mut bad: Option<(String, &'static str)> = None;
    let streamed = strict::stream_discarding(&mut member, limits, DISCARD, &mut |key, value| {
        packages += 1;
        if bad.as_ref().is_some_and(|(k, _)| *k < key) {
            return;
        }
        let mut kept = Vec::new();
        let mut c = DebianCounts::default();
        let mut sk = SkippedKeys::default();
        let mut t = FixedTally::default();
        let mut found = Found {
            records: &mut kept,
            counts: &mut c,
            skipped: &mut sk,
            tally: &mut t,
        };
        match package(&key, &value, release, published, &mut found) {
            Ok(()) => {
                records.append(&mut kept);
                add(&mut counts, &c);
                skipped.append(&sk);
                tally.append(&t);
                if records.len() > feed::MAX_FEED_RECORDS {
                    bad = Some((String::new(), "too_many_records"));
                }
            }
            Err(code) => bad = Some((key, code)),
        }
    });
    // A gzip failure wins: what the JSON reader saw of it is only an
    // I/O error.
    if let Some(code) = member.failed() {
        return Err(refused(code));
    }
    let finished = member.finish();
    let s = match streamed {
        Ok(s) => s,
        Err(f) => {
            let code = match f.code {
                "value_too_large" => PACKAGE_TOO_LARGE,
                "too_large" => gzip::GZIP_TOO_LARGE,
                c => c,
            };
            // A refusal of the JSON in a good gzip file names the file.
            return Err(Refused {
                code,
                sha256: finished.ok().and_then(|()| member.sha256()),
            });
        }
    };
    finished.map_err(refused)?;
    let json_bytes = member.output_bytes();
    let bytes = member.input_bytes();
    let sha256 = member.sha256().ok_or_else(|| refused(gzip::GZIP_CORRUPT))?;
    let with_sha = |code| Refused {
        code,
        sha256: Some(sha256.clone()),
    };
    if !s.object {
        return Err(with_sha("bad_type"));
    }
    if let Some((_, code)) = bad {
        return Err(with_sha(code));
    }
    // Fixed versions that do not parse: a few are read as not fixed,
    // more refuse the file as one bad version did before.
    if !tally.within_bounds() {
        return Err(with_sha(BAD_VERSION));
    }
    records.sort_by(|a, b| (&a.release, &a.package, &a.id).cmp(&(&b.release, &b.package, &b.id)));
    let feed = Feed {
        schema: feed::FEED_SCHEMA.to_string(),
        source: feed::DEBIAN_TRACKER.to_string(),
        input_sha256: sha256.clone(),
        records,
    };
    feed.check(Format::Deb).map_err(|e| with_sha(e.code))?;
    counts.skipped_keys = skipped.count;
    counts.unreadable_fixed = tally.unreadable;
    Ok(Read {
        feed,
        counts,
        skipped_key_names: skipped.names.into_iter().collect(),
        packages,
        bytes,
        json_bytes,
        sha256,
    })
}

fn add(to: &mut DebianCounts, c: &DebianCounts) {
    to.not_fixed += c.not_fixed;
    to.not_affected += c.not_affected;
    to.no_dsa += c.no_dsa;
    to.postponed += c.postponed;
    to.ignored += c.ignored;
    to.undetermined += c.undetermined;
    to.temp += c.temp;
}

/// Count the keys of `m` not in `known` into `skipped`; their values
/// are not looked at.
fn skip_unknown(m: &Map<String, Value>, known: &[&str], skipped: &mut SkippedKeys) {
    for k in m.keys() {
        if !known.contains(&k.as_str()) {
            skipped.add(k);
        }
    }
}

/// Whether `s` is a tracker name for an issue without a CVE id: `TEMP-`
/// and then ASCII letters, digits and `-`, at most 64 bytes.
fn is_temp(s: &str) -> bool {
    s.len() <= 64
        && s.strip_prefix("TEMP-").is_some_and(|r| {
            !r.is_empty() && r.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}

fn string<'a>(m: &'a Map<String, Value>, k: &str) -> Result<Option<&'a str>, &'static str> {
    match m.get(k) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(_) => Err("bad_type"),
    }
}

/// What one package gives: its records, its counts, the keys skipped
/// and the tally of its fixed versions.
struct Found<'a> {
    records: &'a mut Vec<FeedRecord>,
    counts: &'a mut DebianCounts,
    skipped: &'a mut SkippedKeys,
    tally: &'a mut FixedTally,
}

/// One source package: its records for `release` into `records`, the
/// rest counted into `counts`, the keys not known into `skipped`, and
/// its `resolved` entries with a fixed version, of every release, into
/// `tally`.
fn package(
    name: &str,
    v: &Value,
    release: &str,
    published: &str,
    found: &mut Found<'_>,
) -> Result<(), &'static str> {
    let Found {
        records,
        counts,
        skipped,
        tally,
    } = found;
    if pezate_pkgver::check_name(Format::Deb, name).is_err() {
        return Err("bad_package");
    }
    let Value::Object(issues) = v else {
        return Err("bad_type");
    };
    for (issue, iv) in issues {
        let cve = pezate_plan_model::is_cve(issue);
        if !cve && !is_temp(issue) {
            // A bad CVE id or TEMP- name is refused; any other member
            // is not an issue the reader knows, and is skipped.
            if issue.starts_with("CVE-") || issue.starts_with("TEMP-") {
                return Err(BAD_ISSUE);
            }
            skipped.add(issue);
            continue;
        }
        let Value::Object(im) = iv else {
            return Err("bad_type");
        };
        skip_unknown(im, ISSUE_KEYS, skipped);
        string(im, "scope")?;
        if im.get("debianbug").is_some_and(|b| b.as_u64().is_none()) {
            return Err("bad_type");
        }
        let rels = match im.get("releases") {
            Some(Value::Object(r)) => r,
            Some(_) => return Err("bad_type"),
            None => return Err("missing_releases"),
        };
        let mut host = None;
        for (rel, rv) in rels {
            if !feed::is_release(rel) {
                return Err("bad_release");
            }
            let e = entry(rv, skipped)?;
            match e {
                Entry::Fixed(_) => tally.with_fixed = tally.with_fixed.saturating_add(1),
                Entry::FixedUnreadable => {
                    tally.with_fixed = tally.with_fixed.saturating_add(1);
                    tally.unreadable = tally.unreadable.saturating_add(1);
                }
                _ => {}
            }
            if rel == release {
                host = Some(e);
            }
        }
        if !cve {
            counts.temp += 1;
            continue;
        }
        let Some(e) = host else {
            continue;
        };
        match e {
            Entry::Fixed(fixed) => records.push(FeedRecord {
                id: issue.clone(),
                published: published.to_string(),
                cves: vec![issue.clone()],
                release: release.to_string(),
                package: name.to_string(),
                fixed,
            }),
            Entry::NotAffected => counts.not_affected += 1,
            // The fixed version was removed as not readable: the entry
            // is read as `open` with no fixed version.
            Entry::NotFixed | Entry::FixedUnreadable => counts.not_fixed += 1,
            Entry::NoDsa => counts.no_dsa += 1,
            Entry::Postponed => counts.postponed += 1,
            Entry::Ignored => counts.ignored += 1,
            Entry::Undetermined => counts.undetermined += 1,
        }
    }
    Ok(())
}

/// What one release says of one issue.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Entry {
    Fixed(String),
    /// `resolved` with a fixed version that does not parse by Debian
    /// Policy 5.6.12: the version is removed (not kept, not passed on)
    /// and the entry is read as [`Entry::NotFixed`]; it is never fixed
    /// and never not affected.
    FixedUnreadable,
    NotAffected,
    NotFixed,
    NoDsa,
    Postponed,
    Ignored,
    Undetermined,
}

fn entry(v: &Value, skipped: &mut SkippedKeys) -> Result<Entry, &'static str> {
    let Value::Object(m) = v else {
        return Err("bad_type");
    };
    skip_unknown(m, RELEASE_KEYS, skipped);
    // Known and not used: only its type is checked.
    if m.get("next_point_update").is_some_and(|b| !b.is_boolean()) {
        return Err("bad_type");
    }
    let fixed = string(m, "fixed_version")?;
    string(m, "urgency")?;
    let nodsa = string(m, "nodsa")?;
    let reason = string(m, "nodsa_reason")?;
    let status = string(m, "status")?.ok_or("missing_status")?;
    // The reason is checked whatever the status, so a new value is seen.
    let held = match reason.unwrap_or("") {
        "" => None,
        "postponed" => Some(Entry::Postponed),
        "ignored" => Some(Entry::Ignored),
        _ => return Err(BAD_NODSA_REASON),
    };
    match status {
        "resolved" => match fixed.ok_or("missing_fixed_version")? {
            "0" => Ok(Entry::NotAffected),
            f => {
                if pezate_pkgver::compare(Format::Deb, f, f).is_err() {
                    return Ok(Entry::FixedUnreadable);
                }
                Ok(Entry::Fixed(f.to_string()))
            }
        },
        "open" => Ok(match (held, nodsa) {
            (Some(e), _) => e,
            (None, Some(_)) => Entry::NoDsa,
            (None, None) => Entry::NotFixed,
        }),
        "undetermined" => Ok(Entry::Undetermined),
        _ => Err(BAD_STATUS),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn temp_names() {
        assert!(is_temp("TEMP-0000000-1A2B3C"));
        assert!(!is_temp("TEMP-"));
        assert!(!is_temp("TEMP-a/b"));
        assert!(!is_temp("temp-1"));
    }

    #[test]
    fn entries() {
        use serde_json::json as j;
        let e = |v: Value| entry(&v, &mut SkippedKeys::default());
        assert_eq!(
            e(j!({"status": "resolved", "fixed_version": "1.0-1"})),
            Ok(Entry::Fixed("1.0-1".into()))
        );
        assert_eq!(
            e(j!({"status": "resolved", "fixed_version": "0"})),
            Ok(Entry::NotAffected)
        );
        assert_eq!(e(j!({"status": "resolved"})), Err("missing_fixed_version"));
        // A fixed version that does not parse: removed, not fixed.
        for bad in ["1.0 1", "1.0-", "2:3.0-", "-1", ""] {
            assert_eq!(
                e(j!({"status": "resolved", "fixed_version": bad})),
                Ok(Entry::FixedUnreadable),
                "{bad}"
            );
        }
        assert_eq!(
            e(j!({"status": "resolved", "fixed_version": 1})),
            Err("bad_type")
        );
        assert_eq!(e(j!({"status": "open"})), Ok(Entry::NotFixed));
        assert_eq!(
            e(j!({"status": "open", "nodsa": "x", "nodsa_reason": ""})),
            Ok(Entry::NoDsa)
        );
        assert_eq!(
            e(j!({"status": "open", "nodsa": "x", "nodsa_reason": "postponed"})),
            Ok(Entry::Postponed)
        );
        assert_eq!(
            e(j!({"status": "open", "nodsa": "x", "nodsa_reason": "ignored"})),
            Ok(Entry::Ignored)
        );
        assert_eq!(
            e(j!({"status": "open", "nodsa_reason": "later"})),
            Err(BAD_NODSA_REASON)
        );
        assert_eq!(e(j!({"status": "undetermined"})), Ok(Entry::Undetermined));
        assert_eq!(e(j!({"status": "fixed"})), Err(BAD_STATUS));
        assert_eq!(e(j!({"urgency": "low"})), Err("missing_status"));
        assert_eq!(e(j!({"status": 1})), Err("bad_type"));
    }

    /// `next_point_update` is known: a bool, not used, not skipped.
    #[test]
    fn next_point_update_is_a_bool() {
        use serde_json::json as j;
        for b in [true, false] {
            let mut sk = SkippedKeys::default();
            let v = j!({"status": "open", "nodsa": "x", "next_point_update": b});
            assert_eq!(entry(&v, &mut sk), Ok(Entry::NoDsa));
            assert_eq!(sk, SkippedKeys::default());
        }
        for bad in [j!("x"), j!(1), j!(null), j!({}), j!([])] {
            let v = j!({"status": "open", "next_point_update": bad});
            assert_eq!(
                entry(&v, &mut SkippedKeys::default()),
                Err("bad_type"),
                "{v}"
            );
        }
    }

    /// An unknown release key is skipped and counted, whatever its
    /// value; the entry reads as without it, and known values stay
    /// strict beside it.
    #[test]
    fn unknown_release_keys_are_skipped() {
        use serde_json::json as j;
        let mut sk = SkippedKeys::default();
        let v = j!({"status": "resolved", "fixed_version": "1.0-1",
                    "extra": {"status": "fixed"}, "Odd-Key": [1]});
        assert_eq!(entry(&v, &mut sk), Ok(Entry::Fixed("1.0-1".into())));
        assert_eq!(sk.count, 2);
        assert_eq!(sk.names.iter().collect::<Vec<_>>(), ["extra"]);
        let v = j!({"status": "fixed", "extra": 1});
        assert_eq!(entry(&v, &mut SkippedKeys::default()), Err(BAD_STATUS));
        let v = j!({"status": "open", "nodsa_reason": "later", "extra": 1});
        assert_eq!(
            entry(&v, &mut SkippedKeys::default()),
            Err(BAD_NODSA_REASON)
        );
        let v = j!({"status": "open", "urgency": 1, "extra": 1});
        assert_eq!(entry(&v, &mut SkippedKeys::default()), Err("bad_type"));
    }

    #[test]
    fn plain_key_names() {
        for k in ["a", "next_point_update", "_", &"z".repeat(32)] {
            assert!(is_plain_key(k), "{k}");
        }
        for k in [
            "",
            &"z".repeat(33),
            "Upper",
            "with-dash",
            "digit1",
            "sp ace",
            "\u{e9}t\u{e9}",
            "a\nb",
        ] {
            assert!(!is_plain_key(k), "{k:?}");
        }
    }

    /// 17 distinct names: all 17 counted, 16 named; a repeat of a named
    /// one counts again; a name not of the shape is counted, not named.
    #[test]
    fn at_most_sixteen_names() {
        let names: Vec<String> = (b'a'..=b'q')
            .map(|c| format!("key_{}", c as char))
            .collect();
        assert_eq!(names.len(), 17);
        let mut sk = SkippedKeys::default();
        for n in &names {
            sk.add(n);
        }
        sk.add("key_a");
        sk.add("Not-Plain");
        assert_eq!(sk.count, 19);
        assert_eq!(sk.names.len(), MAX_SKIPPED_NAMES);
        assert!(!sk.names.contains("key_q"));
        assert!(!sk.names.contains("Not-Plain"));
        // Across packages too.
        let mut all = SkippedKeys::default();
        all.append(&sk);
        let mut more = SkippedKeys::default();
        more.add("other_key");
        all.append(&more);
        assert_eq!((all.count, all.names.len()), (20, MAX_SKIPPED_NAMES));
        assert!(!all.names.contains("other_key"));
    }

    /// `data` as one gzip member in stored blocks (flate2, a test
    /// dependency).
    fn gz_stored(data: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::none());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    /// A skipped value counts toward the bounds: a package or a file
    /// just over a bound with the skipped key, and just under it
    /// without, is refused as any other.
    #[test]
    fn skipped_values_count_toward_the_bounds() {
        use serde_json::json as j;
        let pad = "p".repeat(200);
        let with = j!({"pezate-demo-x": {"CVE-2099-0001": {"releases": {
            "bookworm": {"status": "resolved", "fixed_version": "1.0-1", "extra": pad}}}}});
        let without = j!({"pezate-demo-x": {"CVE-2099-0001": {"releases": {
            "bookworm": {"status": "resolved", "fixed_version": "1.0-1"}}}}});
        let doc = |v: &Value| serde_json::to_vec(v).unwrap();
        let member = |v: &Value| serde_json::to_vec(&v["pezate-demo-x"]).unwrap().len();
        let read = |v: &Value, limits: Limits| {
            let f = gz_stored(&doc(v));
            read_gz_within(
                &f[..],
                f.len() as u64,
                "bookworm",
                "2026-12-02",
                GZ_LIMITS,
                limits,
            )
        };
        // The package bound: just over the package without the key.
        let tight = Limits {
            max_member_bytes: member(&without) + 8,
            ..Limits::DEBIAN
        };
        assert_eq!(read(&without, tight).unwrap().counts.skipped_keys, 0);
        assert_eq!(read(&with, tight).unwrap_err().code, PACKAGE_TOO_LARGE);
        let room = Limits {
            max_member_bytes: member(&with) + 8,
            ..Limits::DEBIAN
        };
        assert_eq!(read(&with, room).unwrap().counts.skipped_keys, 1);
        // The file bound: just over the file without the key.
        let tight = Limits {
            max_bytes: doc(&without).len() + 8,
            ..Limits::DEBIAN
        };
        assert!(read(&without, tight).is_ok());
        assert_eq!(
            read(&with, tight).unwrap_err().code,
            crate::gzip::GZIP_TOO_LARGE
        );
        // The string bound holds in a skipped value too.
        let short = Limits {
            max_string: 100,
            ..Limits::DEBIAN
        };
        assert!(read(&without, short).is_ok());
        assert_eq!(read(&with, short).unwrap_err().code, "string_too_long");
    }
}

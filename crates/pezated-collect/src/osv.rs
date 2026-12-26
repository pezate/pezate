// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Ubuntu security notices in OSV form, as the fetcher keeps them from
//! osv.dev (`ubuntu-osv`): one file per notice,
//! `input/ubuntu-osv/<ID>.json`, listed in the manifest
//! `input/ubuntu-osv.manifest.json` ([`crate::fetch_files::Manifest`]).
//!
//! ```json
//! {"schema_version":"1.7.0","id":"USN-9999-1",
//!  "published":"2026-11-02T00:00:00Z","modified":"2026-11-03T10:00:00Z",
//!  "upstream":["CVE-2026-19001"],"aliases":[],"related":["UBUNTU-CVE-2026-19002"],
//!  "summary":"...","details":"...",
//!  "affected":[{"package":{"ecosystem":"Ubuntu:24.04:LTS","name":"openssl","purl":"..."},
//!    "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0.15-1ubuntu0.1"}]}],
//!    "versions":["..."],
//!    "ecosystem_specific":{"binaries":[{"binary_name":"libssl3","binary_version":"3.0.15-1ubuntu0.1"}],
//!                          "availability":"No subscription required"}}],
//!  "references":[...]}
//! ```
//!
//! Every file is untrusted data. [`read`] opens only the IDs the
//! manifest lists, never a directory listing: each ID is checked again
//! ([`is_usn_id`]), the directory and the file are opened without
//! following any link (`pezate-safe-open`), the file must be a regular
//! file of the collector's user, not writable by group or others, of
//! exactly the manifest's size, and its SHA-256 must be the manifest's.
//! Any of these failing makes the whole source unusable
//! (`fetch_file_mismatch`): a fetcher stopped between a file and the
//! manifest leaves such a file, and the next fetch repairs it.
//!
//! Each file is then read with [`crate::strict`] ([`LIMITS`]) and
//! [`parse_record`] keeps the same machine fields as the USN path
//! ([`crate::usn::Notice`]), so the feed is built by the same
//! [`crate::usn::normalise`] and the planner sees no difference:
//!
//! - `id` must equal the file's ID. `published` gives the date (UTC).
//! - `cves`: the `CVE-*` of `upstream`, `aliases` and `related`, and the
//!   `UBUNTU-CVE-*` there without their prefix; sorted, once each.
//! - `affected[]`: the ecosystem is turned into a release codename by a
//!   fixed table ([`RELEASES`]). `Ubuntu:Pro:*` (ESM) and ecosystems not
//!   in the table are skipped and counted (ESM is not supported yet).
//!   The package and its fixed version are the
//!   `binary_name` and `binary_version` of
//!   `ecosystem_specific.binaries[]`, checked by the Debian rules; one
//!   name with two versions in one release refuses the record. The
//!   source package name and a range's `fixed` are checked for form and
//!   not used (the feed matches binary packages).
//! - Only the host's release is kept: the entries of every other release in the table
//!   are checked the same way (a `conflicting_version` there still
//!   refuses the record) and then dropped with the record. A notice with
//!   no binary package in the host's release is left out before it is
//!   counted in the keep budget ([`Read::skipped_other_release`]); the
//!   host's entries with no binary package are counted
//!   ([`Read::host_no_binaries`]). When no notice
//!   makes a feed record for the host's release, the source is refused
//!   (`osv_release_empty`): an empty feed would
//!   read as "nothing to fix".
//! - `withdrawn` records are skipped and counted.
//! - A record that is otherwise well formed but names more CVEs than a
//!   feed record may hold ([`feed::MAX_RECORD_CVES`]), or has more than
//!   [`MAX_CVE_ENTRIES`] entries in one of the three lists, is skipped
//!   with the code `too_many_cves` ([`crate::usn::Skipped`]), as on the
//!   USN path. It is not counted as refused ([`MAX_BAD`]).
//! - Free text and fields not needed ([`DISCARD`]: `summary`, `details`,
//!   `references`, `credits`, `severity` and `database_specific` at the
//!   top; `database_specific`, `severity` and `versions` in `affected[]`;
//!   `database_specific` in `affected[].ranges[]`; every key but
//!   `binaries` in `affected[].ecosystem_specific`) are dropped while
//!   reading, without building a tree ([`strict::stream_discarding`]).
//!   Only their JSON type is checked. They are bounded by their own
//!   limits ([`DISCARD_MAX_DEPTH`], [`DISCARD_MAX_STRING`]); the rest of
//!   the record by [`LIMITS`]. None of it reaches the feed. Unknown
//!   top-level keys (outside OSV 1.7) refuse the record.
//! - Since the dropped parts are checked while reading, before any field
//!   is looked at, two things differ from reading the whole tree first:
//!   the `affected[]` entries of Ubuntu Pro and of ecosystems not in
//!   [`RELEASES`], skipped and counted, still have their dropped parts
//!   checked for type and limits (a Pro entry whose `versions` is an
//!   object refuses the record as `bad_type`); and a dropped part of the
//!   wrong type refuses the record as `bad_type` even when it also has
//!   an unknown key or a bad `id`, which would otherwise be found first
//!   (`unknown_key`, `bad_id`).
//!
//! A record over the cap of one record ([`LIMITS`]`.max_bytes`, the
//! manifest's [`crate::fetch_files::MAX_MANIFEST_FILE_BYTES`]) is not
//! fetched at all: the fetcher lists it in the manifest's `oversized`.
//! Each such ID is counted and named ([`TooLarge`], code
//! [`RECORD_TOO_LARGE`]) in the audit log, the journal and the status,
//! on every run while it stays so, and never counted as refused. When an
//! older copy of it is still listed in `files`, that copy is read and
//! used as any other, and reported as old (`kept_old`). Large records are
//! mostly Linux kernel notices, whose release cannot be told without
//! reading them, so every one is reported, whatever the host's release.
//!
//! Two budgets bound a run. The read
//! budget ([`MAX_READ_BYTES`], 512 MiB, the fetcher's too): the records
//! listed together, else the source is refused (`osv_too_large`). The
//! keep budget ([`Kept`]): what is kept of the records is counted as each
//! is read, and the reading stops at the first record that puts it over a
//! feed limit (`too_large`, `too_many_feed_records`), before the rest is
//! read or the feed is built.
//!
//! A record refused for its content is skipped and counted, with its ID
//! in the audit log. When more than
//! [`MAX_BAD`] records, or more than [`MAX_BAD_PERCENT`] percent of them,
//! are refused, no feed is written from this source
//! (`osv_too_many_bad`).

use std::collections::BTreeMap;
use std::io::Read as _;
use std::path::Path;

use pezate_pkgver::Format;
use pezate_plan_model::collect_status::FirstFill;
use pezate_plan_model::feed;
use rustix::fs::{FileType, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;
use serde_json::{Map, Value};

use crate::fetch_files::{is_usn_id, read_manifest, Manifest};
use crate::strict::{self, Discard, DiscardPath, Kind, Limits, Step};
use crate::usn::{Notice, MAX_BINARIES, MAX_CVE_ENTRIES, MAX_SKIPPED_LISTED};

/// The fetcher's source name.
pub const OSV_SOURCE: &str = "ubuntu-osv";
/// The manifest in the input directory.
pub const OSV_MANIFEST: &str = "ubuntu-osv.manifest.json";
/// The fetcher's record of the manifest, beside it.
pub const OSV_RECORD: &str = "ubuntu-osv.fetch.json";
/// The directory of the records, in the input directory.
pub const OSV_DIR: &str = "ubuntu-osv";
/// There is no manifest while the USN input is switched off
/// ([`crate::collect::UsnDb::Off`]), so the feed has no input at all.
/// With the USN input on, no manifest is not a problem and has no code.
/// Never a reason of `osv_fallback`: nothing falls back when the USN
/// input is off.
pub const FETCH_MANIFEST_MISSING: &str = "fetch_manifest_missing";
/// The read budget: most bytes of all the records listed together
/// (`osv_too_large`), the same as the fetcher's (`fetch_read_budget`).
/// It bounds the disk and the time of a run, not the memory: records are
/// read one at a time, and what is kept of them has its own budget
/// ([`Kept`]).
pub const MAX_READ_BYTES: u64 = crate::fetch_files::MAX_MANIFEST_READ_BYTES;
/// Most records refused for their content before the source is refused.
pub const MAX_BAD: usize = 20;
/// Most records refused for their content, in percent of the records
/// listed, before the source is refused.
pub const MAX_BAD_PERCENT: usize = 1;
/// Most IDs of refused records named in the audit log.
pub const MAX_BAD_IDS_LOGGED: usize = MAX_BAD + 1;
/// Most `affected` entries in one record.
pub const MAX_AFFECTED: usize = 4096;
/// The code of a record the fetcher did not fetch for its size
/// ([`TooLarge`]).
pub const RECORD_TOO_LARGE: &str = pezate_plan_model::collect_status::RECORD_TOO_LARGE;

/// The strict reading of one record: the manifest's cap of a file, and
/// the USN limits otherwise. The parts in
/// [`DISCARD`] have their own depth and string limits.
pub const LIMITS: Limits = Limits {
    max_bytes: crate::fetch_files::MAX_MANIFEST_FILE_BYTES as usize,
    max_member_bytes: crate::fetch_files::MAX_MANIFEST_FILE_BYTES as usize,
    max_members: 64,
    max_member_key: 64,
    max_depth: 8,
    max_string: 64 * 1024,
    max_items: 50_000,
};

/// Deepest nesting inside a dropped value, counted from the top-level
/// value (1), as [`Limits::max_depth`] is: real Ubuntu records reach 9 in
/// `affected[].database_specific` (`cves_map.cves[].severity[]`), while
/// the kept part stays within [`LIMITS`]' 8.
pub const DISCARD_MAX_DEPTH: usize = 12;
/// Longest string or key inside a dropped value, in bytes after
/// unescaping: a few real `details` are over the 64 KiB of the kept part.
pub const DISCARD_MAX_STRING: usize = 1024 * 1024;

const fn drop_path(path: &'static [Step], kind: Kind) -> DiscardPath {
    DiscardPath { path, kind }
}

/// The parts of a record dropped while reading, with the type each must
/// have. One fixed table: a change here (above all, moving a field out
/// to keep it, which then falls under [`LIMITS`]) needs a security
/// review.
pub const DISCARD: Discard = Discard::new(
    &[
        drop_path(&[Step::Key("details")], Kind::String),
        drop_path(&[Step::Key("summary")], Kind::String),
        drop_path(&[Step::Key("references")], Kind::Array),
        drop_path(&[Step::Key("credits")], Kind::Array),
        drop_path(&[Step::Key("severity")], Kind::Array),
        drop_path(&[Step::Key("database_specific")], Kind::Object),
        drop_path(
            &[
                Step::Key("affected"),
                Step::Each,
                Step::Key("database_specific"),
            ],
            Kind::Object,
        ),
        drop_path(
            &[Step::Key("affected"), Step::Each, Step::Key("severity")],
            Kind::Array,
        ),
        drop_path(
            &[Step::Key("affected"), Step::Each, Step::Key("versions")],
            Kind::Array,
        ),
        drop_path(
            &[
                Step::Key("affected"),
                Step::Each,
                Step::Key("ranges"),
                Step::Each,
                Step::Key("database_specific"),
            ],
            Kind::Object,
        ),
        drop_path(
            &[
                Step::Key("affected"),
                Step::Each,
                Step::Key("ecosystem_specific"),
                Step::KeyOtherThan("binaries"),
            ],
            Kind::Any,
        ),
    ],
    DISCARD_MAX_DEPTH,
    DISCARD_MAX_STRING,
);

/// OSV ecosystem to release codename. A release missing here is
/// skipped and counted: a new Ubuntu release needs a line.
pub const RELEASES: &[(&str, &str)] = &[
    ("Ubuntu:12.04:LTS", "precise"),
    ("Ubuntu:14.04:LTS", "trusty"),
    ("Ubuntu:16.04:LTS", "xenial"),
    ("Ubuntu:18.04:LTS", "bionic"),
    ("Ubuntu:20.04:LTS", "focal"),
    ("Ubuntu:20.10", "groovy"),
    ("Ubuntu:21.04", "hirsute"),
    ("Ubuntu:21.10", "impish"),
    ("Ubuntu:22.04:LTS", "jammy"),
    ("Ubuntu:22.10", "kinetic"),
    ("Ubuntu:23.04", "lunar"),
    ("Ubuntu:23.10", "mantic"),
    ("Ubuntu:24.04:LTS", "noble"),
    ("Ubuntu:24.10", "oracular"),
    ("Ubuntu:25.04", "plucky"),
    ("Ubuntu:25.10", "questing"),
    ("Ubuntu:26.04:LTS", "resolute"),
    ("Ubuntu:26.10", "stonking"),
];

/// The prefix of an Ubuntu Pro (ESM) ecosystem.
pub const PRO_PREFIX: &str = "Ubuntu:Pro:";

const TOP_KEYS: &[&str] = &[
    "affected",
    "aliases",
    "credits",
    "database_specific",
    "details",
    "id",
    "modified",
    "published",
    "references",
    "related",
    "schema_version",
    "severity",
    "summary",
    "upstream",
    "withdrawn",
];
const AFFECTED_KEYS: &[&str] = &[
    "database_specific",
    "ecosystem_specific",
    "package",
    "ranges",
    "severity",
    "versions",
];
const PACKAGE_KEYS: &[&str] = &["ecosystem", "name", "purl"];
const RANGE_KEYS: &[&str] = &["database_specific", "events", "repo", "type"];
const EVENT_KEYS: &[&str] = &["fixed", "introduced", "last_affected", "limit"];

/// The release codename of an OSV ecosystem, from [`RELEASES`].
pub fn release_of(ecosystem: &str) -> Option<&'static str> {
    RELEASES
        .iter()
        .find(|(e, _)| *e == ecosystem)
        .map(|(_, r)| *r)
}

/// The refusal code of an OSV source with no feed record for the host's
/// release.
pub const OSV_RELEASE_EMPTY: &str = "osv_release_empty";

/// What one record gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parsed {
    /// A notice, with its `affected` entries skipped: Ubuntu Pro, and
    /// ecosystems not in [`RELEASES`].
    Notice {
        /// The machine fields; `releases` holds the host's release only,
        /// and only when it has a binary package.
        notice: Notice,
        /// `affected` entries of `Ubuntu:Pro:*`.
        pro: usize,
        /// `affected` entries of other ecosystems not in the table.
        other: usize,
        /// `affected` entries of the host's release with no binary
        /// package (no `ecosystem_specific.binaries`, or an empty one).
        no_binaries: usize,
    },
    /// A withdrawn record.
    Withdrawn,
    /// A well-formed record skipped as `too_many_cves`, with the number
    /// of CVEs it names.
    TooManyCves {
        /// CVEs named, once each.
        cves: usize,
        /// Whether an `affected` entry of a release in [`RELEASES`] names
        /// a Linux kernel package ([`crate::usn::is_kernel_package`]), as
        /// its package or as one of its binaries.
        kernel: bool,
    },
}

fn only_keys(m: &Map<String, Value>, allowed: &[&str]) -> Result<(), &'static str> {
    if m.keys().all(|k| allowed.contains(&k.as_str())) {
        Ok(())
    } else {
        Err("unknown_key")
    }
}

fn check_time(v: &Value) -> Result<&str, &'static str> {
    match v {
        Value::String(s) if crate::time::parse_rfc3339_utc(s.as_bytes()).is_some() => Ok(s),
        Value::String(_) => Err("bad_time"),
        _ => Err("bad_type"),
    }
}

/// The CVE ids named by a string of `upstream`, `aliases` or `related`.
fn cve_of(s: &str) -> Option<&str> {
    let c = s.strip_prefix("UBUNTU-").unwrap_or(s);
    pezate_plan_model::is_cve(c).then_some(c)
}

/// Parse the bytes of the record of `id`, keeping the release `host`
/// only (every release is checked). `Err` is a stable code: those
/// of [`strict::Failed::code`], `bad_type`, `unknown_key`, `bad_id`,
/// `id_mismatch`, `missing_<key>`, `bad_time`,
/// `too_many_affected`, `too_many_binaries`, `bad_package`,
/// `bad_version`, `bad_event`, `conflicting_version`.
pub fn parse_record(id: &str, bytes: &[u8], host: &str) -> Result<Parsed, &'static str> {
    let mut top = Map::new();
    let streamed = strict::stream_discarding(bytes, LIMITS, DISCARD, &mut |k, v| {
        top.insert(k, v);
    })
    .map_err(|f| f.code)?;
    if !streamed.object {
        return Err("bad_type");
    }
    only_keys(&top, TOP_KEYS)?;
    if !is_usn_id(id) || !feed::is_advisory_id(id) {
        return Err("bad_id");
    }
    match top.get("id") {
        Some(Value::String(s)) if s == id => {}
        Some(Value::String(_)) => return Err("id_mismatch"),
        Some(_) => return Err("bad_type"),
        None => return Err("missing_id"),
    }
    // Not needed: only its type is checked. The free text was dropped
    // while reading, its type checked there (DISCARD).
    if top.get("schema_version").is_some_and(|t| !t.is_string()) {
        return Err("bad_type");
    }
    check_time(top.get("modified").ok_or("missing_modified")?)?;
    let published = check_time(top.get("published").ok_or("missing_published")?)?;
    // The date part of a checked time.
    let published = published.get(..10).ok_or("bad_time")?.to_string();
    if let Some(w) = top.get("withdrawn") {
        check_time(w)?;
        return Ok(Parsed::Withdrawn);
    }
    let mut cves = Vec::new();
    // Over MAX_CVE_ENTRIES the record is skipped once it is checked; the
    // lists are bounded by the strict reading (`max_items`).
    let mut too_many_entries = false;
    for k in ["upstream", "aliases", "related"] {
        let entries = match top.get(k) {
            None => continue,
            Some(Value::Array(a)) => a,
            Some(_) => return Err("bad_type"),
        };
        too_many_entries |= entries.len() > MAX_CVE_ENTRIES;
        for e in entries {
            let Value::String(s) = e else {
                return Err("bad_type");
            };
            if let Some(c) = cve_of(s) {
                cves.push(c.to_string());
            }
        }
    }
    cves.sort();
    cves.dedup();
    let affected = match top.get("affected") {
        Some(Value::Array(a)) => a,
        Some(_) => return Err("bad_type"),
        None => return Err("missing_affected"),
    };
    if affected.len() > MAX_AFFECTED {
        return Err("too_many_affected");
    }
    let mut releases: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let (mut pro, mut other, mut no_binaries) = (0, 0, 0);
    let mut kernel = false;
    for a in affected {
        let Value::Object(a) = a else {
            return Err("bad_type");
        };
        only_keys(a, AFFECTED_KEYS)?;
        let Some(Value::Object(pkg)) = a.get("package") else {
            return Err(if a.contains_key("package") {
                "bad_type"
            } else {
                "missing_package"
            });
        };
        only_keys(pkg, PACKAGE_KEYS)?;
        let ecosystem = match pkg.get("ecosystem") {
            Some(Value::String(s)) => s,
            Some(_) => return Err("bad_type"),
            None => return Err("missing_ecosystem"),
        };
        let release = match release_of(ecosystem) {
            Some(r) => r,
            None if ecosystem.starts_with(PRO_PREFIX) => {
                pro += 1;
                continue;
            }
            None => {
                other += 1;
                continue;
            }
        };
        match pkg.get("name") {
            Some(Value::String(s)) if pezate_pkgver::check_name(Format::Deb, s).is_ok() => {
                kernel |= crate::usn::is_kernel_package(s);
            }
            Some(Value::String(_)) => return Err("bad_package"),
            Some(_) => return Err("bad_type"),
            None => return Err("missing_name"),
        }
        if pkg.get("purl").is_some_and(|t| !t.is_string()) {
            return Err("bad_type");
        }
        // `database_specific`, `severity` and `versions` were dropped
        // while reading, their type checked there (DISCARD).
        if a.get("ecosystem_specific").is_some_and(|t| !t.is_object()) {
            return Err("bad_type");
        }
        ranges(a.get("ranges"))?;
        let bins = release_binaries(a.get("ecosystem_specific"))?;
        kernel |= bins
            .iter()
            .any(|(name, _)| crate::usn::is_kernel_package(name));
        if release == host && bins.is_empty() {
            no_binaries += 1;
        }
        // Every release is held for this record only, to find a
        // `conflicting_version` in any of them.
        let out = releases.entry(release.to_string()).or_default();
        for (name, version) in bins {
            match out.get(&name) {
                Some(v) if *v != version => return Err("conflicting_version"),
                Some(_) => {}
                None => {
                    if out.len() >= MAX_BINARIES {
                        return Err("too_many_binaries");
                    }
                    out.insert(name, version);
                }
            }
        }
    }
    releases.retain(|r, b| r == host && !b.is_empty());
    if too_many_entries || cves.len() > feed::MAX_RECORD_CVES {
        return Ok(Parsed::TooManyCves {
            cves: cves.len(),
            kernel,
        });
    }
    Ok(Parsed::Notice {
        notice: Notice {
            id: id.to_string(),
            published,
            cves,
            releases,
        },
        pro,
        other,
        no_binaries,
    })
}

/// Check the form of `ranges`; nothing is kept.
fn ranges(v: Option<&Value>) -> Result<(), &'static str> {
    let rs = match v {
        None => return Ok(()),
        Some(Value::Array(a)) => a,
        Some(_) => return Err("bad_type"),
    };
    for r in rs {
        let Value::Object(r) = r else {
            return Err("bad_type");
        };
        only_keys(r, RANGE_KEYS)?;
        for k in ["repo", "type"] {
            if r.get(k).is_some_and(|t| !t.is_string()) {
                return Err("bad_type");
            }
        }
        let events = match r.get("events") {
            None => continue,
            Some(Value::Array(a)) => a,
            Some(_) => return Err("bad_type"),
        };
        for e in events {
            let Value::Object(e) = e else {
                return Err("bad_type");
            };
            only_keys(e, EVENT_KEYS)?;
            if e.len() != 1 {
                return Err("bad_event");
            }
            for (k, val) in e {
                let Value::String(s) = val else {
                    return Err("bad_type");
                };
                if k == "fixed" && pezate_pkgver::compare(Format::Deb, s, s).is_err() {
                    return Err("bad_version");
                }
            }
        }
    }
    Ok(())
}

/// The binary packages and versions of `ecosystem_specific.binaries`.
fn release_binaries(v: Option<&Value>) -> Result<Vec<(String, String)>, &'static str> {
    let bins = match v.and_then(|e| e.get("binaries")) {
        None => return Ok(Vec::new()),
        Some(Value::Array(a)) => a,
        Some(_) => return Err("bad_type"),
    };
    if bins.len() > MAX_BINARIES {
        return Err("too_many_binaries");
    }
    let mut out = Vec::new();
    for b in bins {
        let Value::Object(b) = b else {
            return Err("bad_type");
        };
        let (name, version) = match (b.get("binary_name"), b.get("binary_version")) {
            (Some(Value::String(n)), Some(Value::String(v))) => (n, v),
            (None, _) => return Err("missing_binary_name"),
            (_, None) => return Err("missing_binary_version"),
            _ => return Err("bad_type"),
        };
        if pezate_pkgver::check_name(Format::Deb, name).is_err() {
            return Err("bad_package");
        }
        if pezate_pkgver::compare(Format::Deb, version, version).is_err() {
            return Err("bad_version");
        }
        out.push((name.clone(), version.clone()));
    }
    Ok(out)
}

/// Why the OSV source cannot be used in this run. `code` is a stable
/// code; `detail` says more for the `fetch_*` codes; `bad` names the
/// refused records for `osv_too_many_bad`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unusable {
    /// [`crate::freshness::FETCH_MANIFEST_UNUSABLE`],
    /// [`crate::freshness::FETCH_MANIFEST_INCOMPLETE`],
    /// [`crate::freshness::FETCH_FILE_MISMATCH`], `osv_too_large`,
    /// `osv_too_many_bad`, a feed limit (`too_large`,
    /// `too_many_feed_records`) for what is kept ([`Kept`]), or
    /// [`OSV_RELEASE_EMPTY`].
    pub code: &'static str,
    /// The reader's code, which check of a file failed
    /// (`osv_dir_*`, `osv_file_*`), or which part of [`Kept`] is over
    /// (`kept_bytes`, `kept_records`).
    pub detail: Option<&'static str>,
    /// The ID concerned, for a file, or the record that put [`Kept`]
    /// over.
    pub id: Option<String>,
    /// The refused records and why, at most [`MAX_BAD_IDS_LOGGED`].
    pub bad: Vec<(String, &'static str)>,
    /// For [`crate::freshness::FETCH_MANIFEST_INCOMPLETE`], how far the
    /// fill has got, when the manifest says how many records the index
    /// lists ([`Manifest::fill_progress`]).
    pub fill: Option<FirstFill>,
}

impl Unusable {
    fn new(code: &'static str, detail: Option<&'static str>) -> Self {
        Unusable {
            code,
            detail,
            id: None,
            bad: Vec::new(),
            fill: None,
        }
    }
}

/// The OSV source as read, accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Read {
    /// The manifest.
    pub manifest: Manifest,
    /// SHA-256 of the manifest's bytes, as the record names it.
    pub sha256: String,
    /// Bytes of the records read.
    pub bytes: u64,
    /// Records listed.
    pub files: usize,
    /// The notices, sorted by ID.
    pub notices: Vec<Notice>,
    /// Records refused for their content and skipped, with why, at most
    /// [`MAX_BAD_IDS_LOGGED`] of them.
    pub bad: Vec<(String, &'static str)>,
    /// All the records refused for their content.
    pub bad_count: usize,
    /// Records skipped as `too_many_cves`; not counted in `bad_count`.
    pub skipped: crate::usn::Skipped,
    /// Withdrawn records skipped.
    pub withdrawn: usize,
    /// `affected` entries skipped for Ubuntu Pro.
    pub skipped_pro: usize,
    /// `affected` entries skipped for an ecosystem not in [`RELEASES`].
    pub skipped_release: usize,
    /// The host's release, the only one kept.
    pub release: &'static str,
    /// Notices left out with no binary package in the host's release
    /// (they name other releases only, or none); not in `notices`.
    pub skipped_other_release: usize,
    /// `affected` entries of the host's release with no binary package,
    /// so nothing to match.
    pub host_no_binaries: usize,
    /// Records not fetched for their size (the manifest's `oversized`);
    /// not counted in `bad_count`.
    pub too_large: TooLarge,
    /// What is kept of the records, counted as they were read.
    pub kept: Kept,
}

/// What the reader keeps of the records, counted one record at a time as
/// it reads them, so that it stops as soon as the feed they make would
/// be over a feed limit, not after holding them all (the keep budget).
/// The read budget
/// ([`MAX_READ_BYTES`], 512 MiB) bounds the bytes read, but a source that
/// put many binaries on every record could make far more to keep than
/// the feed may hold.
///
/// - `records`: the feed records the notices make (one per release and
///   binary package of a notice with a CVE), at most
///   [`feed::MAX_FEED_RECORDS`] (else `too_many_feed_records`).
/// - `bytes`: the feed file's bytes: its head with no record
///   ([`feed::empty_feed_bytes`], where [`Kept::new`] starts), those
///   records ([`feed::record_bytes`]) and a comma between two, at most
///   [`feed::MAX_FEED_BYTES`] (else `too_large`). The count is exact for
///   good records and never more than the feed's encoding, so a feed that
///   would be written is never refused here, and one refused here would
///   be refused by the encoding at the same size.
///
/// These are the feed's own limits and codes: the budget is what the feed
/// will hold, so it adds no number of its own. Only the host's release is
/// counted: a notice with nothing for it is left out before [`Kept::add`]
/// ([`read`]). A notice that makes no
/// feed record (no CVE, or no binary package in any release) keeps only
/// what [`crate::usn::normalise`] counts it by: its ID, its date and at
/// most one CVE, and no release. So what is held while reading is about
/// the counted bytes (each CVE once per notice, not once per record) and
/// a small fixed part per notice (at most [`crate::fetch_files::MAX_MANIFEST_FILES`]
/// notices). Building the feed afterwards copies each record's CVEs, so
/// the peak in memory is a small multiple of [`feed::MAX_FEED_BYTES`].
/// The bound per CVE reference of the next feed form
/// (`MAX_FEED_CVE_REFS`) comes with that form:
/// in this form every reference is in `bytes`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Kept {
    /// Feed records the notices kept make.
    pub records: usize,
    /// Their bytes in the feed file.
    pub bytes: usize,
}

impl Kept {
    /// Nothing kept yet, in a feed whose head is `head` bytes
    /// ([`feed::empty_feed_bytes`]).
    pub fn new(head: usize) -> Kept {
        Kept {
            records: 0,
            bytes: head,
        }
    }

    /// Count `n` as kept, trimmed to what it makes in the feed; `Err` is
    /// `too_many_feed_records` or `too_large` once the sum is over a feed
    /// limit.
    pub fn add(&mut self, n: &mut Notice) -> Result<(), &'static str> {
        let records = n
            .releases
            .values()
            .fold(0usize, |t, b| t.saturating_add(b.len()));
        if n.cves.is_empty() || records == 0 {
            // No feed record: only the count by kind is needed.
            n.releases.clear();
            n.cves.truncate(1);
            n.cves.shrink_to_fit();
            return Ok(());
        }
        let mut before = self.records;
        self.records = self.records.saturating_add(records);
        if self.records > feed::MAX_FEED_RECORDS {
            return Err("too_many_feed_records");
        }
        for (release, bins) in &n.releases {
            for (package, fixed) in bins {
                let b = feed::record_bytes(&n.id, &n.published, &n.cves, release, package, fixed);
                // The comma before every record but the first.
                let comma = usize::from(before > 0);
                before += 1;
                self.bytes = self.bytes.saturating_add(b).saturating_add(comma);
                if self.bytes > feed::MAX_FEED_BYTES {
                    return Err("too_large");
                }
            }
        }
        Ok(())
    }
}

/// The records of the manifest's `oversized`: over the cap of one
/// record, so not fetched (code [`RECORD_TOO_LARGE`]). None is left out
/// quietly: they are counted and named in the audit log
/// (`notices_skipped`), the journal and the status on every run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TooLarge {
    /// All of them.
    pub count: usize,
    /// Those with an older copy still listed in `files`: that copy is in
    /// the feed, but not the newest version of the notice.
    pub kept_old: usize,
    /// The first [`MAX_SKIPPED_LISTED`] in ID order, with whether an
    /// older copy is used.
    pub listed: Vec<(String, bool)>,
}

impl TooLarge {
    /// The records of `m`'s `oversized` (IDs checked when it was read).
    pub fn of(m: &Manifest) -> TooLarge {
        let old = |id: &String| m.files.contains_key(id);
        TooLarge {
            count: m.oversized.len(),
            kept_old: m.oversized.keys().filter(|id| old(id)).count(),
            listed: m
                .oversized
                .keys()
                .filter(|id| is_usn_id(id))
                .take(MAX_SKIPPED_LISTED)
                .map(|id| (id.clone(), old(id)))
                .collect(),
        }
    }

    /// The fields of the audit event `notices_skipped` (with `source`
    /// and `input` added by the caller).
    pub fn audit_fields(&self) -> Value {
        let listed: Vec<Value> = self
            .listed
            .iter()
            .map(|(id, old)| serde_json::json!({"id": id, "kept_old": old}))
            .collect();
        serde_json::json!({"code": RECORD_TOO_LARGE, "count": self.count,
                           "kept_old": self.kept_old,
                           "max_bytes": crate::fetch_files::MAX_MANIFEST_FILE_BYTES,
                           "notices": listed})
    }

    /// One line for the journal, `None` when there are none. The IDs are
    /// checked USN IDs.
    pub fn journal_text(&self) -> Option<String> {
        if self.count == 0 {
            return None;
        }
        let named: Vec<String> = self
            .listed
            .iter()
            .map(|(id, old)| {
                if *old {
                    format!("{id} (older copy used)")
                } else {
                    id.clone()
                }
            })
            .collect();
        let mut line = format!(
            "{} notice(s) skipped: {RECORD_TOO_LARGE} (over {} bytes, not fetched; \
             large notices are usually Linux kernel notices, so kernel fixes may be \
             missing from plans): {}",
            self.count,
            crate::fetch_files::MAX_MANIFEST_FILE_BYTES,
            named.join(", ")
        );
        if self.count > self.listed.len() {
            line.push_str(&format!(" and {} more", self.count - self.listed.len()));
        }
        Some(line)
    }
}

/// Whether `bad` refused records out of `total` are more than allowed.
pub fn too_many_bad(bad: usize, total: usize) -> bool {
    bad > MAX_BAD || bad.saturating_mul(100) > total.saturating_mul(MAX_BAD_PERCENT)
}

fn file_problem(id: &str, detail: &'static str) -> Unusable {
    Unusable {
        id: Some(id.to_string()),
        ..Unusable::new(crate::freshness::FETCH_FILE_MISMATCH, Some(detail))
    }
}

const OPEN: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::NOCTTY)
    .union(OFlags::CLOEXEC);
const RESOLVE: ResolveFlags = ResolveFlags::NO_SYMLINKS
    .union(ResolveFlags::NO_MAGICLINKS)
    .union(ResolveFlags::BENEATH);

/// Read the OSV source in `input_dir`, whose files must belong to `uid`,
/// for the host's release `host` (a codename of [`RELEASES`]).
/// `Ok(None)` when there is no manifest (the fetcher has not written
/// one). Otherwise, in this order: the manifest is read strictly
/// ([`read_manifest`]; `fetch_manifest_unusable`), names this source
/// (`fetch_manifest_unusable`, `manifest_other_source`), is complete
/// (`fetch_manifest_incomplete`) and lists at most [`MAX_READ_BYTES`]
/// (`osv_too_large`); then every file listed is checked against it
/// (`fetch_file_mismatch`) and parsed ([`parse_record`]), and what is
/// kept of it counted ([`Kept`]): the reading stops at the first record
/// that puts it over a feed limit (`too_many_feed_records`, `too_large`,
/// with the detail `kept_records` or `kept_bytes`); then the records
/// refused are counted ([`too_many_bad`], `osv_too_many_bad`); last, no
/// feed record for `host` is [`OSV_RELEASE_EMPTY`]. Every
/// refusal here is of the data (exit status 2 when nothing else is
/// used); only the codes `fetch_*` are about the fetcher's files.
pub fn read(input_dir: &Path, uid: u32, host: &'static str) -> Result<Option<Read>, Unusable> {
    let (manifest, mbytes) = match read_manifest(input_dir, OSV_MANIFEST, uid) {
        Ok(Some(m)) => m,
        Ok(None) => return Ok(None),
        Err(code) => {
            return Err(Unusable::new(
                crate::freshness::FETCH_MANIFEST_UNUSABLE,
                Some(code),
            ))
        }
    };
    if manifest.source != OSV_SOURCE {
        return Err(Unusable::new(
            crate::freshness::FETCH_MANIFEST_UNUSABLE,
            Some("manifest_other_source"),
        ));
    }
    if !manifest.complete {
        return Err(Unusable {
            fill: manifest
                .fill_progress()
                .map(|(fetched, listed)| FirstFill { fetched, listed }),
            ..Unusable::new(crate::freshness::FETCH_MANIFEST_INCOMPLETE, None)
        });
    }
    let total = manifest
        .files
        .values()
        .fold(0u64, |t, e| t.saturating_add(e.bytes));
    if total > MAX_READ_BYTES {
        return Err(Unusable::new("osv_too_large", None));
    }
    let dir = open_dir(input_dir, OSV_DIR, uid)?;
    let sha256 = pezate_plan_model::hash_bytes(&mbytes);
    let mut out = Read {
        kept: Kept::new(feed::empty_feed_bytes(feed::UBUNTU_USN, &sha256)),
        sha256,
        bytes: 0,
        files: manifest.files.len(),
        notices: Vec::new(),
        bad: Vec::new(),
        bad_count: 0,
        skipped: crate::usn::Skipped::default(),
        withdrawn: 0,
        skipped_pro: 0,
        skipped_release: 0,
        release: host,
        skipped_other_release: 0,
        host_no_binaries: 0,
        too_large: TooLarge::of(&manifest),
        manifest,
    };
    // The manifest's map is sorted by ID, so the notices are too.
    for (id, entry) in &out.manifest.files {
        let bytes = read_file(&dir, OSV_SOURCE, id, entry, uid)?;
        out.bytes += bytes.len() as u64;
        match parse_record(id, &bytes, host) {
            Ok(Parsed::Notice {
                mut notice,
                pro,
                other,
                no_binaries,
            }) => {
                out.skipped_pro += pro;
                out.skipped_release += other;
                out.host_no_binaries += no_binaries;
                // Nothing for the host's release: left out before it is
                // counted or held.
                if notice.releases.is_empty() {
                    out.skipped_other_release += 1;
                    continue;
                }
                out.kept.add(&mut notice).map_err(|code| Unusable {
                    id: Some(id.clone()),
                    ..Unusable::new(
                        code,
                        Some(if code == "too_large" {
                            "kept_bytes"
                        } else {
                            "kept_records"
                        }),
                    )
                })?;
                out.notices.push(notice);
            }
            Ok(Parsed::Withdrawn) => out.withdrawn += 1,
            Ok(Parsed::TooManyCves { cves, kernel }) => out.skipped.add(id, cves, kernel),
            Err(code) => {
                out.bad_count += 1;
                if out.bad.len() < MAX_BAD_IDS_LOGGED {
                    out.bad.push((id.clone(), code));
                }
            }
        }
    }
    if too_many_bad(out.bad_count, out.files) {
        return Err(Unusable {
            bad: out.bad,
            ..Unusable::new("osv_too_many_bad", None)
        });
    }
    if out.kept.records == 0 {
        return Err(Unusable::new(OSV_RELEASE_EMPTY, None));
    }
    Ok(Some(out))
}

/// Open `input_dir/<name>` (`ubuntu-osv`, or another OSV source's
/// directory) without following a link in its last component: a
/// directory of `uid`, not writable by group or others.
pub(crate) fn open_dir(
    input_dir: &Path,
    name: &str,
    uid: u32,
) -> Result<rustix::fd::OwnedFd, Unusable> {
    let problem = |d| Unusable::new(crate::freshness::FETCH_FILE_MISMATCH, Some(d));
    let base = rustix::fs::open(
        input_dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| problem("osv_dir_unreadable"))?;
    let fd = match pezate_safe_open::openat2(
        &base,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        RESOLVE,
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Err(problem("osv_dir_missing")),
        Err(Errno::LOOP | Errno::NOTDIR) => return Err(problem("osv_dir_not_dir")),
        Err(_) => return Err(problem("osv_dir_unreadable")),
    };
    let st = rustix::fs::fstat(&fd).map_err(|_| problem("osv_dir_unreadable"))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
        return Err(problem("osv_dir_not_dir"));
    }
    if st.st_uid != uid {
        return Err(problem("osv_dir_wrong_owner"));
    }
    if st.st_mode & 0o022 != 0 {
        return Err(problem("osv_dir_writable"));
    }
    Ok(fd)
}

/// Read the record of `id` in `dir` as the manifest of the OSV source
/// `source` lists it.
pub(crate) fn read_file(
    dir: &rustix::fd::OwnedFd,
    source: &str,
    id: &str,
    entry: &crate::fetch_files::ManifestEntry,
    uid: u32,
) -> Result<Vec<u8>, Unusable> {
    // Checked when the manifest was read; checked again just before the
    // ID becomes a file name.
    if !crate::fetch_files::is_record_id(source, id) {
        return Err(file_problem(id, "osv_file_bad_id"));
    }
    let fd =
        match pezate_safe_open::openat2(dir, format!("{id}.json"), OPEN, Mode::empty(), RESOLVE) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Err(file_problem(id, "osv_file_missing")),
            Err(Errno::LOOP) => return Err(file_problem(id, "osv_file_not_file")),
            Err(_) => return Err(file_problem(id, "osv_file_unreadable")),
        };
    let st = rustix::fs::fstat(&fd).map_err(|_| file_problem(id, "osv_file_unreadable"))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(file_problem(id, "osv_file_not_file"));
    }
    if st.st_uid != uid {
        return Err(file_problem(id, "osv_file_wrong_owner"));
    }
    if st.st_mode & 0o022 != 0 {
        return Err(file_problem(id, "osv_file_writable"));
    }
    if u64::try_from(st.st_size).ok() != Some(entry.bytes) {
        return Err(file_problem(id, "osv_file_size"));
    }
    let mut bytes = Vec::new();
    std::fs::File::from(fd)
        .take(entry.bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| file_problem(id, "osv_file_unreadable"))?;
    if bytes.len() as u64 != entry.bytes {
        return Err(file_problem(id, "osv_file_size"));
    }
    if pezate_plan_model::hash_bytes(&bytes) != entry.sha256 {
        return Err(file_problem(id, "osv_file_sha256"));
    }
    Ok(bytes)
}

/// The age in hours of the manifest's `index_modified` at `now`
/// (seconds since 1970) when it is older than the manifest's
/// `upstream_old_secs` (the fetcher's setting), with the limit in hours:
/// the source itself has stopped moving (`upstream_old`). `None` when it
/// is not, or before the first index.
pub fn upstream_old(m: &Manifest, now: u64) -> Option<(u64, u64)> {
    let t = m.index_modified.as_deref()?;
    let (at, _) = crate::time::parse_rfc3339_utc(t.as_bytes())?;
    let age = now.saturating_sub(at);
    (age > m.upstream_old_secs).then_some((age / 3600, m.upstream_old_secs / 3600))
}

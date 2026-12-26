// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The `pezate-feed/1` format: normalised advisory feeds.
//!
//! The collector (`pezated-collect`) reads a vulnerability source, checks
//! it, and writes one feed file per source into its feed directory. The
//! planner (`pezated-plan`) only reads those files. This module is the
//! contract between the two: the types, the limits and the checks, with
//! no I/O. It is behind the `feed` feature, so the executor, which never
//! reads feeds, does not compile it.
//!
//! A feed holds machine fields only. Free text from the source (titles,
//! summaries, descriptions) is dropped by the collector and has no field
//! here, so nothing a source's author writes in prose can reach the
//! planner through a feed.
//!
//! ```json
//! {"input_sha256":"sha256:...","records":[
//!   {"cves":["CVE-2026-19001"],"fixed":"3.0.13-0ubuntu3.9","id":"USN-9999-1",
//!    "package":"openssl","published":"2026-11-02","release":"noble"}],
//!  "schema":"pezate-feed/1","source":"ubuntu-usn"}
//! ```
//!
//! What a record's `package` names depends on its source, never on the
//! record: [`SOURCE_KEYED`] is the fixed list of sources whose records
//! name a source package (Debian Policy 5.6.1, `Source`); every other
//! source names the binary package as installed. The planner widens a
//! source-keyed record to the installed binaries built from that source
//! and never matches it by a binary name; a binary-keyed record is never
//! widened. The list is code, not data: a feed file cannot change how
//! its own records are read.
//!
//! The file is in canonical form ([`crate::canonical_of`]) and is read with
//! [`crate::parse_canonical`], so unknown keys, duplicate keys and any
//! other spelling of the same content are refused. Records are sorted by
//! `(release, package, id)` and no two share that triple.

use serde::{Deserialize, Serialize};

pub use crate::fields::{is_date, is_release, MAX_RELEASE};
use crate::Error;

/// The schema name of a feed file.
pub const FEED_SCHEMA: &str = "pezate-feed/1";
/// Largest feed file, in bytes.
pub const MAX_FEED_BYTES: usize = 32 * 1024 * 1024;
/// Most records in one feed.
pub const MAX_FEED_RECORDS: usize = 200_000;
/// Most CVE ids on one record. Higher than the limit of a plan step
/// ([`crate::MAX_CVES`], unchanged): a feed record carries every CVE of
/// its advisory, and the planner bounds the CVEs it shows per package
/// itself. The real maximum in the Ubuntu notice database is unverified;
/// kernel notices are expected to list hundreds. The collector skips a
/// notice over this limit (and says so) rather than refuse its source.
pub const MAX_RECORD_CVES: usize = 1024;
const _: () = assert!(MAX_RECORD_CVES >= crate::MAX_CVES);
/// Longest advisory id.
pub const MAX_ID: usize = 64;

/// The sources a feed may come from, and so the only file names the
/// planner reads in the feed directory (`<source>.json`).
pub const SOURCES: &[&str] = &[UBUNTU_USN, DEBIAN_TRACKER];
/// Ubuntu security notices.
pub const UBUNTU_USN: &str = "ubuntu-usn";
/// The Debian security tracker. Its records are keyed by source package
/// ([`SOURCE_KEYED`]); the advisory id is the CVE id.
pub const DEBIAN_TRACKER: &str = "debian-tracker";
/// The sources whose records name a source package, not a binary one.
pub const SOURCE_KEYED: &[&str] = &[DEBIAN_TRACKER];
const _: () = assert!(SOURCE_KEYED.len() < SOURCES.len());

/// Whether the records of `source` name a source package
/// ([`SOURCE_KEYED`]).
pub fn is_source_keyed(source: &str) -> bool {
    SOURCE_KEYED.contains(&source)
}

/// The feed sources for a host whose os-release(5) `ID` is `id`:
/// `ubuntu` reads [`UBUNTU_USN`], `debian` reads [`DEBIAN_TRACKER`], any
/// other `ID` none. `ID_LIKE` is not looked at, so a derivative is not
/// taken for either.
pub fn os_sources(id: &str) -> &'static [&'static str] {
    match id {
        "ubuntu" => &[UBUNTU_USN],
        "debian" => &[DEBIAN_TRACKER],
        _ => &[],
    }
}

/// One feed file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Feed {
    /// Always [`FEED_SCHEMA`].
    pub schema: String,
    /// One of [`SOURCES`].
    pub source: String,
    /// SHA-256 of the source file the feed was made from, as read.
    pub input_sha256: String,
    /// The records, sorted by `(release, package, id)`.
    pub records: Vec<FeedRecord>,
}

/// One package fixed by one advisory in one release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeedRecord {
    /// The advisory id, such as `USN-9999-1`.
    pub id: String,
    /// The advisory's publication date, `YYYY-MM-DD` (UTC).
    pub published: String,
    /// The CVE ids the advisory fixes, sorted, at least one.
    pub cves: Vec<String>,
    /// Release codename, such as `noble`.
    pub release: String,
    /// The package: the binary package name, as installed, or for a
    /// source in [`SOURCE_KEYED`] the source package name.
    pub package: String,
    /// The first fixed version in that release.
    pub fixed: String,
}

/// The bytes of a record with these fields in a feed file, without the
/// comma between two records: exactly its canonical form when no string
/// needs an escape, as for every record that passes [`FeedRecord::check`]
/// (ASCII without quotes, backslashes or control characters), and less
/// than the canonical form otherwise. So a reader may add these up as it
/// goes, before it builds the feed, and stop once the sum is over
/// [`MAX_FEED_BYTES`] without ever refusing a feed that would encode
/// (the collector does this).
pub fn record_bytes(
    id: &str,
    published: &str,
    cves: &[String],
    release: &str,
    package: &str,
    fixed: &str,
) -> usize {
    // `{"cves":[`, `],"fixed":"`, `","id":"`, `","package":"`,
    // `","published":"`, `","release":"` and `"}`.
    const KEYS: usize = 9 + 11 + 8 + 13 + 15 + 13 + 2;
    let cves_bytes = cves.iter().fold(cves.len().saturating_sub(1), |n, c| {
        n.saturating_add(c.len()).saturating_add(2)
    });
    [id, published, release, package, fixed]
        .iter()
        .fold(KEYS.saturating_add(cves_bytes), |n, f| {
            n.saturating_add(f.len())
        })
}

/// The bytes of a feed file with these fields and no record: its head,
/// to which every record adds its [`record_bytes`] and a comma between
/// two. Exact for a source and hash that need no escape, as every one
/// that passes [`Feed::check`]. So a reader that starts its count here
/// meets [`MAX_FEED_BYTES`] at the same record as [`Feed::encode`].
pub fn empty_feed_bytes(source: &str, input_sha256: &str) -> usize {
    // `{"input_sha256":"`, `","records":[],"schema":"`, `","source":"`
    // and `"}`.
    const KEYS: usize = 17 + 25 + 12 + 2;
    [input_sha256, FEED_SCHEMA, source]
        .iter()
        .fold(KEYS, |n, f| n.saturating_add(f.len()))
}

/// The file name of a source's feed in the feed directory.
pub fn file_name(source: &str) -> Option<String> {
    SOURCES.contains(&source).then(|| format!("{source}.json"))
}

/// Advisory ids: an ASCII letter, then ASCII letters, digits, `-`, `.`
/// and `:`, at most [`MAX_ID`] bytes.
pub fn is_advisory_id(s: &str) -> bool {
    s.len() <= MAX_ID
        && s.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b':'))
}

impl FeedRecord {
    /// Check every field. `format` is the package format of the source
    /// (Debian for Ubuntu).
    pub fn check(&self, format: pezate_pkgver::Format) -> Result<(), Error> {
        let fail = |code: &'static str| Err(Error::new(code, "feed record"));
        if !is_advisory_id(&self.id) {
            return fail("bad_feed_id");
        }
        if !is_date(&self.published) {
            return fail("bad_feed_date");
        }
        if self.cves.is_empty() || self.cves.len() > MAX_RECORD_CVES {
            return fail("bad_feed_cves");
        }
        if !self.cves.iter().all(|c| crate::is_cve(c)) {
            return fail("bad_feed_cve");
        }
        if !self.cves.windows(2).all(|w| w[0] < w[1]) {
            return fail("unsorted_feed_cves");
        }
        if !is_release(&self.release) {
            return fail("bad_feed_release");
        }
        if pezate_pkgver::check_name(format, &self.package).is_err() {
            return fail("bad_feed_package");
        }
        if pezate_pkgver::compare(format, &self.fixed, &self.fixed).is_err() {
            return fail("bad_feed_version");
        }
        Ok(())
    }

    fn key(&self) -> (&str, &str, &str) {
        (&self.release, &self.package, &self.id)
    }
}

impl Feed {
    /// Check the whole feed: schema, source, hash, limits, every record,
    /// and the record order. Returns the index of the first bad record in
    /// `Error::step`.
    pub fn check(&self, format: pezate_pkgver::Format) -> Result<(), Error> {
        if self.schema != FEED_SCHEMA {
            return Err(Error::new("bad_feed_schema", "schema"));
        }
        if !SOURCES.contains(&self.source.as_str()) {
            return Err(Error::new("bad_feed_source", "source"));
        }
        if !crate::is_sha256(&self.input_sha256) {
            return Err(Error::new("bad_feed_hash", "input_sha256"));
        }
        if self.records.len() > MAX_FEED_RECORDS {
            return Err(Error::new("too_many_feed_records", "records"));
        }
        for (i, r) in self.records.iter().enumerate() {
            r.check(format).map_err(|e| e.at(i))?;
            if i > 0 && self.records[i - 1].key() >= r.key() {
                return Err(Error::new("unsorted_feed_records", "records").at(i));
            }
        }
        Ok(())
    }

    /// Parse and check a feed file: [`crate::parse_canonical`] with
    /// [`MAX_FEED_BYTES`], then [`Feed::check`].
    pub fn parse(bytes: &[u8], format: pezate_pkgver::Format) -> Result<Feed, Error> {
        let feed: Feed = crate::parse_canonical(bytes, MAX_FEED_BYTES)?;
        feed.check(format)?;
        Ok(feed)
    }

    /// The canonical bytes of a feed, after checking it, as the collector
    /// writes them.
    pub fn encode(&self, format: pezate_pkgver::Format) -> Result<Vec<u8>, Error> {
        self.check(format)?;
        let bytes = crate::canonical_of(self)?;
        if bytes.len() > MAX_FEED_BYTES {
            return Err(Error::new("too_large", "feed"));
        }
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use pezate_pkgver::Format;

    fn record(id: &str, release: &str, package: &str) -> FeedRecord {
        FeedRecord {
            id: id.to_string(),
            published: "2026-11-02".to_string(),
            cves: vec!["CVE-2026-19001".to_string(), "CVE-2026-19002".to_string()],
            release: release.to_string(),
            package: package.to_string(),
            fixed: "1.2-3ubuntu0.1".to_string(),
        }
    }

    /// [`record_bytes`] is the canonical size of a good record, and adds
    /// up to the records part of a feed.
    #[test]
    fn the_bytes_of_a_record() {
        let size = |r: &FeedRecord| {
            record_bytes(
                &r.id,
                &r.published,
                &r.cves,
                &r.release,
                &r.package,
                &r.fixed,
            )
        };
        let mut r = record("USN-9999-1", "noble", "libssl3");
        assert_eq!(size(&r), crate::canonical_of(&r).unwrap().len());
        r.cves.truncate(1);
        assert_eq!(size(&r), crate::canonical_of(&r).unwrap().len());
        r.cves.clear();
        assert_eq!(size(&r), crate::canonical_of(&r).unwrap().len());
        // A string that needs an escape takes more than counted.
        r.package = "a\"b\u{1}".to_string();
        assert!(size(&r) < crate::canonical_of(&r).unwrap().len());
        // The records of a feed and the commas between them.
        let f = feed(vec![
            record("USN-1-1", "jammy", "aa"),
            record("USN-2-1", "noble", "bb"),
            record("USN-3-1", "noble", "ccc"),
        ]);
        let empty = crate::canonical_of(&feed(Vec::new())).unwrap().len();
        assert_eq!(empty, empty_feed_bytes(&f.source, &f.input_sha256));
        let all = f.records.iter().map(|r| size(r) + 1).sum::<usize>() - 1;
        assert_eq!(f.encode(Format::Deb).unwrap().len(), empty + all);
    }

    fn feed(records: Vec<FeedRecord>) -> Feed {
        Feed {
            schema: FEED_SCHEMA.to_string(),
            source: UBUNTU_USN.to_string(),
            input_sha256: format!("sha256:{}", "a".repeat(64)),
            records,
        }
    }

    #[test]
    fn round_trip() {
        let f = feed(vec![
            record("USN-9999-1", "jammy", "zlib1g"),
            record("USN-9999-1", "noble", "openssl"),
        ]);
        let bytes = f.encode(Format::Deb).unwrap();
        assert_eq!(Feed::parse(&bytes, Format::Deb).unwrap(), f);
        // Any other spelling is refused.
        let mut spaced = bytes.clone();
        spaced.insert(1, b' ');
        assert_eq!(
            Feed::parse(&spaced, Format::Deb).unwrap_err().code,
            "not_canonical"
        );
    }

    #[test]
    fn refuses_bad_records() {
        type Edit = Box<dyn Fn(&mut FeedRecord)>;
        let cases: Vec<(&str, Edit)> = vec![
            ("bad_feed_id", Box::new(|r| r.id = "9999".into())),
            (
                "bad_feed_date",
                Box::new(|r| r.published = "2026-02-30".into()),
            ),
            ("bad_feed_cves", Box::new(|r| r.cves.clear())),
            (
                "bad_feed_cve",
                Box::new(|r| r.cves = vec!["CVE-26-1".into()]),
            ),
            ("unsorted_feed_cves", Box::new(|r| r.cves.reverse())),
            ("bad_feed_release", Box::new(|r| r.release = "Noble".into())),
            (
                "bad_feed_package",
                Box::new(|r| r.package = "Open SSL".into()),
            ),
            ("bad_feed_version", Box::new(|r| r.fixed = "1.0 ;rm".into())),
        ];
        for (code, edit) in cases {
            let mut r = record("USN-9999-1", "noble", "openssl");
            edit(&mut r);
            let e = feed(vec![r]).check(Format::Deb).unwrap_err();
            assert_eq!((e.code, e.step), (code, Some(0)));
        }
    }

    #[test]
    fn record_cve_limit() {
        // 1024 CVEs on one record are accepted, 1025 are not, whatever
        // the limit of a plan step.
        assert_eq!(MAX_RECORD_CVES, 1024);
        let cves = |n: usize| {
            (0..n)
                .map(|i| format!("CVE-2026-{:05}", 10_000 + i))
                .collect()
        };
        let mut r = record("USN-9999-1", "noble", "linux-image-generic");
        r.cves = cves(MAX_RECORD_CVES);
        let f = feed(vec![r.clone()]);
        let bytes = f.encode(Format::Deb).unwrap();
        assert_eq!(Feed::parse(&bytes, Format::Deb).unwrap(), f);
        r.cves = cves(MAX_RECORD_CVES + 1);
        let e = feed(vec![r]).check(Format::Deb).unwrap_err();
        assert_eq!((e.code, e.step), ("bad_feed_cves", Some(0)));
    }

    #[test]
    fn refuses_unsorted_and_duplicate_records() {
        let a = record("USN-9999-1", "noble", "openssl");
        let b = record("USN-9999-1", "jammy", "openssl");
        let e = feed(vec![a.clone(), b]).check(Format::Deb).unwrap_err();
        assert_eq!((e.code, e.step), ("unsorted_feed_records", Some(1)));
        let e = feed(vec![a.clone(), a]).check(Format::Deb).unwrap_err();
        assert_eq!(e.code, "unsorted_feed_records");
    }

    #[test]
    fn refuses_header() {
        let mut f = feed(vec![]);
        f.source = "elsewhere".into();
        assert_eq!(f.check(Format::Deb).unwrap_err().code, "bad_feed_source");
        let mut f = feed(vec![]);
        f.schema = "pezate-feed/2".into();
        assert_eq!(f.check(Format::Deb).unwrap_err().code, "bad_feed_schema");
        let mut f = feed(vec![]);
        f.input_sha256 = "sha256:AB".into();
        assert_eq!(f.check(Format::Deb).unwrap_err().code, "bad_feed_hash");
        let unknown = br#"{"extra":1,"input_sha256":"x","records":[],"schema":"s","source":"s"}"#;
        assert_eq!(
            Feed::parse(unknown, Format::Deb).unwrap_err().code,
            "bad_json"
        );
    }

    #[test]
    fn validators() {
        assert!(is_date("2028-02-29") && !is_date("2027-02-29") && !is_date("2026-1-01"));
        assert!(!is_date("+026-01-01") && !is_date("2026-13-01") && !is_date("2026-04-31"));
        assert!(is_release("noble") && is_release("focal2") && !is_release("2noble"));
        assert!(!is_release("") && !is_release(&"a".repeat(33)));
        assert!(is_advisory_id("USN-9999-1") && is_advisory_id("DSA-1234-1"));
        assert!(!is_advisory_id("USN 9999") && !is_advisory_id(&"U".repeat(65)));
        assert_eq!(file_name(UBUNTU_USN).as_deref(), Some("ubuntu-usn.json"));
        assert_eq!(file_name("../x"), None);
        assert_eq!(
            file_name(DEBIAN_TRACKER).as_deref(),
            Some("debian-tracker.json")
        );
    }

    /// Only the tracker is keyed by source; the table is fixed and each
    /// host ID reads its own source.
    #[test]
    fn source_keyed_sources() {
        assert!(is_source_keyed(DEBIAN_TRACKER));
        assert!(!is_source_keyed(UBUNTU_USN));
        assert!(!is_source_keyed("elsewhere"));
        assert!(SOURCE_KEYED.iter().all(|s| SOURCES.contains(s)));
        assert_eq!(os_sources("ubuntu"), [UBUNTU_USN]);
        assert_eq!(os_sources("debian"), [DEBIAN_TRACKER]);
        assert!(os_sources("linuxmint").is_empty() && os_sources("").is_empty());
        // A tracker record: the CVE id as the advisory id, a source name.
        let mut r = record("CVE-2099-0001", "bookworm", "pezate-demo-src");
        r.cves = vec!["CVE-2099-0001".into()];
        r.fixed = "1.2-3+deb12u1".into();
        let mut f = feed(vec![r]);
        f.source = DEBIAN_TRACKER.into();
        let bytes = f.encode(Format::Deb).unwrap();
        assert_eq!(Feed::parse(&bytes, Format::Deb).unwrap(), f);
    }
}

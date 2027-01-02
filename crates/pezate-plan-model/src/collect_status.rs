// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The `pezate-collect-status/1` file: when the collector last ran, what
//! each source gave, and the OS support fact.
//!
//! The collector (`pezated-collect`) writes it at the end of every run,
//! success or refusal, as `collect-status.json` in its status directory
//! (`/var/lib/pezate-collect/status/`, mode 0755, the file 0644), so that
//! `pezate status` can tell the operator that feeds are old or support is
//! ending without reading the feeds. The feeds stay readable by the
//! planner alone.
//!
//! ```json
//! {"os_support":{"checked":"2026-11-24", ...},
//!  "schema":"pezate-collect-status/1",
//!  "sources":[{"last_attempt":"2026-11-24T03:00:00Z","last_result":"written",
//!    "last_success":"2026-11-24T03:00:00Z","newest_published":"2026-11-20",
//!    "records":7,"source":"ubuntu-usn"}],
//!  "written":"2026-11-24T03:00:00Z"}
//! ```
//!
//! Anyone on the host may read it, so it holds only times, counts, stable
//! codes, dates and the support status: never a CVE id, an advisory id or
//! a package name. `os_support` is the whole [`OsSupport`] fact, which has
//! no free text (a codename, dates, a status and a reason code).
//!
//! Like the other collector files it is in canonical form
//! ([`crate::canonical_of`]) and read with [`crate::parse_canonical`]:
//! unknown keys are refused, and every key is always present (`null`
//! when unknown), except the two fetcher keys of a source,
//! `fetch_failures` and `fetch_last_failure`, which are left out when
//! unknown, so that a file written before they existed still reads (and
//! is still canonical).
//!
//! `fetch_failures` is the fetcher's count of failures in a row for the
//! source and `fetch_last_failure` the code of the last one, one of the
//! fetcher's fixed codes ([`is_fetch_failure`]), both as the fetcher's
//! state file held them when the collector ran. The collector leaves
//! them out when that file is missing or cannot be used, or has no row
//! for the source; `fetch_last_failure` is also left out after a
//! success. They let `pezate status` hint at the cause of a failing
//! fetch, such as a name that does not resolve.
//!
//! Two more keys of a source are left out in the same way, and only the
//! feed `ubuntu-usn` may have them, as they are about its OSV input
//! (`ubuntu-osv`):
//!
//! - `osv_upstream_old`: the newest time in the OSV index
//!   (`index_modified` of the manifest, as `YYYY-MM-DDTHH:MM:SSZ`) when
//!   it is older than the fetcher's `upstream-old-hours` at the run: the
//!   upstream may have stopped. Left out otherwise, and when there is no
//!   usable OSV manifest.
//! - `osv_fallback`: the OSV input was there but not used, and the feed
//!   was read from the USN database instead; the value says why, one of
//!   [`OSV_FALLBACK_REASONS`]. Left out when OSV was used, when there is
//!   no OSV manifest at all, and when the USN database could not be read
//!   either.
//!
//! - `osv_first_fill`: the first fill of the OSV input goes on (its
//!   manifest is not complete) and the feed has never been written, so
//!   not all notices have been read yet: `fetched`, the records the
//!   fetcher holds or has settled, out of `listed`, the records the OSV
//!   index lists ([`FirstFill`]). Left out otherwise.
//!
//! None of them is carried from the previous status file: they say what
//! this run found.
//!
//! One more key of a source, `last_import` ([`LastImport`]), is left out
//! in the same way, so that a file written before it existed still
//! reads: the last run in which the collector wrote the source's feed
//! (whether or not the fetcher vouched the input fresh), and how many of
//! the source's notices that run skipped, with the code. A notice is
//! skipped, rather than its whole source refused, only for a code of
//! [`SKIP_CODES`] (one notice listing more CVEs than a feed record may
//! hold). The collector carries `last_import` from the previous file
//! when the feed is not written. Its own key `kernel_skipped`, the count
//! of those notices that are for a Linux kernel package, is left out in
//! the same way when there are none. The advisory ids skipped are in the
//! collector's audit log and journal, never here.
//!
//! One top-level key, `lang_osv_index` ([`LangOsvIndexStatus`]), is
//! left out in the same way, so that a file written before it existed
//! still reads: what the collector last did with the discovery scanner's
//! index of the crates.io ecosystem (`lang-osv.idx`, written from the
//! fetcher's source `crates-io-osv`). Its `last_result` is [`WRITTEN`]
//! or the code of `lang_osv_index_refused`; `last_written`, `records`
//! and `generated_at` are of the last index written (the old one stays
//! in place when one is refused), and `generated_at` is the time the
//! scanner ages the index by (the fetcher's last success of the source).
//! It is left out while the collector has never found that input (no
//! `crates-io-osv/` or no manifest), and carried as it was from the
//! previous file in a run that does not find it. Like a source it may
//! have `fetch_failures` and `fetch_last_failure`, the fetcher's view of
//! `crates-io-osv` when the collector ran, left out in the same way (and
//! never carried from the previous file): the language index has no
//! source entry, and these say why fetching it fails.
//!
//! One more top-level key, `fetch_last_run` ([`FetchLastRun`]), is left
//! out in the same way: the fetcher's last run as its state file held it
//! when the collector ran, its start (`started`), how many sources were
//! due in it (`due`), how many were skipped while still failing
//! (`failing`: failures in a row, waiting out the backoff) and the last
//! failure code of the first of those (`failing_code`, one of the
//! fetcher's codes, [`is_fetch_failure`]; left out when none). With
//! `due` and `failing` both 0 that run fetched nothing because no source
//! was due, and `pezate status` says so (`nothing_due`) rather than
//! calling the run a success of fetching; with `due` 0 and `failing` above
//! 0 it says the failure goes on (`backing_off`). Left out when the state
//! file is missing, unusable or has no such entry, and never carried from
//! the previous file.
//!
//! [`read_file`] opens this file strictly (no links, owned by the
//! collector's uid, not writable by group or others,
//! [`MAX_COLLECT_STATUS_BYTES`]). `pezate status` and the notifier both
//! use it, and turn the file into warnings such as `feed_stale` and
//! `os_support_ending_soon` (the notifier only the two it sends).
//!
//! The freshness inside the file can be no newer than the file: when
//! `written` itself is older than [`FEED_STALE_SECS`] (the fetcher's
//! timer stopped, so the collector stopped too), or there is no file,
//! the readers treat the feeds as stale ([`STATUS_STALE`]).

use serde::{Deserialize, Serialize};

use crate::fields::is_date;
pub use crate::fields::is_time;
use crate::os_support::OsSupport;
use crate::Error;

/// The schema name of the status file.
pub const COLLECT_STATUS_SCHEMA: &str = "pezate-collect-status/1";
/// The file name in the collector's status directory.
pub const COLLECT_STATUS_FILE: &str = "collect-status.json";
/// Largest status file, in bytes.
pub const MAX_COLLECT_STATUS_BYTES: usize = 64 * 1024;
/// Most sources in one status file.
pub const MAX_STATUS_SOURCES: usize = 32;
/// Longest source name.
pub const MAX_SOURCE_NAME: usize = 32;
/// Longest result code.
pub const MAX_RESULT: usize = 64;
/// Largest record count (well above the feed format's own limit).
pub const MAX_STATUS_RECORDS: u64 = 10_000_000;
/// `last_result` when the source's feed was written in that run. Any
/// other value is the stable refusal or failure code.
pub const WRITTEN: &str = "written";

/// The fetcher's failure codes (`pezate-fetch`), besides
/// `fetch_http_<status>` ([`is_fetch_failure`]). They are defined here,
/// where the fetcher, the collector and `pezate status` all see them.
pub const FETCH_FAILURES: &[&str] = &[
    "fetch_tls_setup",
    FETCH_RESOLVE_FAILED,
    FETCH_ADDRESS_REFUSED,
    "fetch_connect_failed",
    "fetch_tls_failed",
    "fetch_timeout",
    "fetch_bad_response",
    "fetch_head_too_large",
    "fetch_too_large",
    "fetch_transfer_encoding",
    "fetch_content_encoding",
    "fetch_write_failed",
    "fetch_bad_source",
    "fetch_empty_body",
    "fetch_record_failed",
    "fetch_index_invalid",
    "fetch_index_shrunk",
    "fetch_dir_missing",
    "fetch_dir_refused",
    "fetch_manifest_failed",
    "fetch_too_many_oversized",
    "fetch_read_budget",
    "fetch_index_rollback",
    "fetch_not_gzip",
    "fetch_last_modified_missing",
];
/// The fetcher could not resolve the source's name.
pub const FETCH_RESOLVE_FAILED: &str = "fetch_resolve_failed";
/// The source's name resolved to an address that is never used (a
/// loopback or private one).
pub const FETCH_ADDRESS_REFUSED: &str = "fetch_address_refused";

/// Whether `s` is one of the fetcher's failure codes: one of
/// [`FETCH_FAILURES`], or `fetch_http_` and a status of three digits from
/// 100 to 599 other than 200. Never text from a server.
pub fn is_fetch_failure(s: &str) -> bool {
    if FETCH_FAILURES.contains(&s) {
        return true;
    }
    s.strip_prefix("fetch_http_").is_some_and(|d| {
        d.len() == 3
            && d.bytes().all(|c| c.is_ascii_digit())
            && (b'1'..=b'5').contains(&d.as_bytes()[0])
            && d != "200"
    })
}

/// Why the collector fell back from the OSV input to the USN database
/// (`osv_fallback`): the OSV reader's codes (among them the feed limits
/// `too_large` and `too_many_feed_records`, when what it would keep from
/// the records is over one: it stops reading at once), the codes of the fetcher's
/// files not vouching for the manifest, and [`UPSTREAM_OLD`]. Among the
/// reader's codes is `osv_release_empty`: no record for the host's
/// release. Stable codes, never text from a file.
pub const OSV_FALLBACK_REASONS: &[&str] = &[
    "fetch_manifest_unusable",
    "fetch_manifest_incomplete",
    "fetch_file_mismatch",
    "osv_too_large",
    "osv_too_many_bad",
    "osv_release_empty",
    "too_large",
    "too_many_feed_records",
    "fetch_state_missing",
    "fetch_state_unusable",
    "fetch_no_success",
    "fetch_time_future",
    "fetch_record_missing",
    "fetch_record_unusable",
    "fetch_record_mismatch",
    UPSTREAM_OLD,
];
/// The OSV index has stopped moving: its newest time is older than the
/// fetcher's setting.
pub const UPSTREAM_OLD: &str = "upstream_old";
/// The only source that may have `osv_upstream_old` and `osv_fallback`
/// (the feed `ubuntu-usn`; the feed format is not compiled with this
/// file, so the name is written out).
pub const OSV_FEED: &str = "ubuntu-usn";

/// The codes for which the collector skips one notice and keeps the
/// rest of its source ([`LastImport::skipped_code`]). Stable codes, in
/// the order one is chosen when notices were skipped for several.
pub const SKIP_CODES: &[&str] = &[RECORD_TOO_LARGE, TOO_MANY_CVES];
/// An OSV record was over the fetcher's cap of one record and was not
/// fetched (the fetcher's manifest lists it as `oversized`); its newest
/// version is not in the feed (an older copy may be). Large notices are
/// mostly Linux kernel notices, so this is always worth a warning.
pub const RECORD_TOO_LARGE: &str = "record_too_large";
/// A notice lists more CVEs than one feed record may hold
/// (`feed::MAX_RECORD_CVES`); it is skipped, the others are kept.
pub const TOO_MANY_CVES: &str = "too_many_cves";

/// Whether `s` is one of [`SKIP_CODES`].
pub fn is_skip_code(s: &str) -> bool {
    SKIP_CODES.contains(&s)
}

/// Whether `s` is one of [`OSV_FALLBACK_REASONS`].
pub fn is_osv_fallback_reason(s: &str) -> bool {
    OSV_FALLBACK_REASONS.contains(&s)
}

/// The status file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollectStatus {
    /// Always [`COLLECT_STATUS_SCHEMA`].
    pub schema: String,
    /// When this run wrote the file, `YYYY-MM-DDTHH:MM:SSZ` (UTC).
    pub written: String,
    /// One entry per source, sorted by name, no two alike.
    pub sources: Vec<SourceStatus>,
    /// The OS support fact of the same run, or `null` when it could not
    /// be written.
    pub os_support: Option<OsSupport>,
    /// What the collector last did with the scanner's crates.io index;
    /// left out while it has never found the input.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lang_osv_index: Option<LangOsvIndexStatus>,
    /// The fetcher's last run as its state file held it when the
    /// collector ran; left out when not known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fetch_last_run: Option<FetchLastRun>,
}

/// Most sources [`FetchLastRun::due`] may count: the most rows of the
/// fetcher's state file.
pub const MAX_FETCH_DUE: u32 = 64;

/// The fetcher's last run ([`CollectStatus::fetch_last_run`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FetchLastRun {
    /// When it started, `YYYY-MM-DDTHH:MM:SSZ`; not after `written`.
    pub started: String,
    /// How many sources were due in it; 0 when none was, so it fetched
    /// nothing. At most [`MAX_FETCH_DUE`].
    pub due: u32,
    /// How many sources were skipped while still failing (waiting out
    /// the backoff). At most [`MAX_FETCH_DUE`].
    pub failing: u32,
    /// The last failure code ([`is_fetch_failure`]) of the first of
    /// those; left out when none, and only with `failing` above 0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failing_code: Option<String>,
}

impl FetchLastRun {
    fn check(&self, written: &str) -> Result<(), Error> {
        let fail = |code: &'static str| Err(Error::new(code, "collect status fetch last run"));
        if !is_time(&self.started) || self.started.as_str() > written {
            return fail("bad_collect_status_time");
        }
        if self.due > MAX_FETCH_DUE || self.failing > MAX_FETCH_DUE {
            return fail("bad_collect_status_records");
        }
        if let Some(c) = &self.failing_code {
            if !is_fetch_failure(c) || self.failing == 0 {
                return fail("bad_collect_status_result");
            }
        }
        Ok(())
    }

    /// `started` in seconds since 1970; `None` when it is not a time.
    pub fn started_secs(&self) -> Option<i64> {
        is_time(&self.started).then(|| crate::validate::epoch_seconds(&self.started))
    }
}

/// An index of the crates.io ecosystem whose `generated_at` is older than
/// this, in seconds, is stale: the discovery scanner no longer checks
/// against it (`osv_index_stale`). The same value as the scanner's
/// `MAX_INDEX_AGE_SECS` (seven days); this crate does not depend on the
/// scanner, so a test of `pezate-cli` checks that they are equal.
pub const LANG_OSV_INDEX_STALE_SECS: i64 = 7 * 86_400;
/// How far after `now` the index's `generated_at` may lie before the
/// index counts as stale too. The same value as the scanner's
/// `MAX_INDEX_FUTURE_SECS` (five minutes), checked by the same test.
pub const LANG_OSV_INDEX_FUTURE_SECS: i64 = 5 * 60;
/// The fetcher's source the crates.io index is written from.
pub const LANG_OSV_INPUT: &str = "crates-io-osv";

/// What the collector last did with the scanner's index of the crates.io
/// ecosystem ([`CollectStatus::lang_osv_index`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LangOsvIndexStatus {
    /// The last run that found the input, `YYYY-MM-DDTHH:MM:SSZ`.
    pub last_attempt: String,
    /// [`WRITTEN`], or the stable code of `lang_osv_index_refused` in
    /// that run.
    pub last_result: String,
    /// When the collector last wrote the index; `null` if never.
    pub last_written: Option<String>,
    /// Record lines in the last index written; `null` if never. One
    /// advisory can give several lines (one a range or version), so this
    /// is not a count of advisories; the screen of `pezate status` shows
    /// it as `lines=<n>`. The field keeps the name `records` in this file
    /// and in `pezate status --json`, for compatibility with files and
    /// readers written before the screen was renamed.
    pub records: Option<u64>,
    /// The `generated_at` of the last index written (the fetcher's last
    /// success of the source); `null` if never.
    pub generated_at: Option<String>,
    /// The fetcher's failures in a row for [`LANG_OSV_INPUT`] (0 after a
    /// success) when the collector ran; left out when not known. As
    /// [`SourceStatus::fetch_failures`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fetch_failures: Option<u32>,
    /// The code of the fetcher's last failure of [`LANG_OSV_INPUT`]
    /// ([`is_fetch_failure`]), while it is failing; left out after a
    /// success or when not known. As [`SourceStatus::fetch_last_failure`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fetch_last_failure: Option<String>,
}

impl LangOsvIndexStatus {
    /// Whether the index in use is stale at `now` (seconds since 1970):
    /// its `generated_at` is more than [`LANG_OSV_INDEX_STALE_SECS`]
    /// before `now`, or more than [`LANG_OSV_INDEX_FUTURE_SECS`] after it,
    /// as the scanner judges it. Never when no index was written.
    pub fn is_stale(&self, now: i64) -> bool {
        self.generated_at.as_deref().is_some_and(|t| {
            if !is_time(t) {
                return false;
            }
            let age = now - crate::validate::epoch_seconds(t);
            !(-LANG_OSV_INDEX_FUTURE_SECS..=LANG_OSV_INDEX_STALE_SECS).contains(&age)
        })
    }

    fn check(&self, written: &str) -> Result<(), Error> {
        let fail = |code: &'static str| Err(Error::new(code, "collect status lang osv index"));
        if !is_time(&self.last_attempt) || self.last_attempt.as_str() > written {
            return fail("bad_collect_status_time");
        }
        if !is_result(&self.last_result) {
            return fail("bad_collect_status_result");
        }
        // A last failure is a known code and comes with failures.
        if let Some(c) = &self.fetch_last_failure {
            if !is_fetch_failure(c) || self.fetch_failures.unwrap_or(0) == 0 {
                return fail("bad_collect_status_fetch");
            }
        }
        match (&self.last_written, self.records, &self.generated_at) {
            (None, None, None) if self.last_result != WRITTEN => Ok(()),
            (Some(w), Some(n), Some(g)) => {
                if !is_time(w) || w > &self.last_attempt || !is_time(g) || g > w {
                    return fail("bad_collect_status_time");
                }
                // Written in this run: written at the run's time.
                if self.last_result == WRITTEN && w != &self.last_attempt {
                    return fail("bad_collect_status_time");
                }
                if n > MAX_STATUS_RECORDS {
                    return fail("bad_collect_status_records");
                }
                Ok(())
            }
            _ => fail("bad_collect_status_records"),
        }
    }
}

/// What one source gave.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceStatus {
    /// The source name, such as `ubuntu-usn`.
    pub source: String,
    /// When the source was last tried, `YYYY-MM-DDTHH:MM:SSZ`.
    pub last_attempt: String,
    /// When the data its feed holds was last fetched fresh: the
    /// fetcher's last success (a 200, or a 304 whose input file still
    /// matches its record) for the input the feed was last written from,
    /// or `null` if never. Never the time of a collector run that only
    /// read an old input again, so it does not move while fetching
    /// fails. At most `last_attempt`.
    pub last_success: Option<String>,
    /// [`WRITTEN`] (the feed was written from an input vouched fresh),
    /// or the stable code of the last refusal, failure, or why the input
    /// was not vouched fresh (such as `fetch_state_missing`).
    pub last_result: String,
    /// Records in the last feed written; `null` if never.
    pub records: Option<u64>,
    /// The newest advisory date for this host's release in the last feed
    /// written, `YYYY-MM-DD`; `null` if none.
    pub newest_published: Option<String>,
    /// The fetcher's failures in a row for this source (0 after a
    /// success) when the collector ran; left out when not known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fetch_failures: Option<u32>,
    /// The code of the fetcher's last failure ([`is_fetch_failure`]),
    /// while it is failing; left out after a success or when not known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fetch_last_failure: Option<String>,
    /// The newest time in the OSV index, `YYYY-MM-DDTHH:MM:SSZ`, when it
    /// is older than the fetcher's limit (the upstream may have
    /// stopped); left out otherwise. Only for [`OSV_FEED`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub osv_upstream_old: Option<String>,
    /// Why the OSV input was there but not used and the USN database was
    /// read instead ([`OSV_FALLBACK_REASONS`]); left out otherwise. Only
    /// for [`OSV_FEED`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub osv_fallback: Option<String>,
    /// The last run that wrote this source's feed, and what it skipped;
    /// left out when not known (never written since this key exists).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_import: Option<LastImport>,
    /// How far the first fill of the OSV input has got, while it goes on
    /// and the feed has never been written; left out otherwise. Only for
    /// [`OSV_FEED`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub osv_first_fill: Option<FirstFill>,
    /// What the last import of the Debian tracker counted and did not
    /// turn into records ([`DebianCounts`]); left out otherwise. Only for
    /// [`DEBIAN_FEED`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub debian_counts: Option<DebianCounts>,
}

/// What the collector counted, and did not turn into feed records, in
/// the last Debian tracker file it imported, for the host's release
/// ([`SourceStatus::debian_counts`]). Counts only: the feed has a record
/// for each CVE with a fixed version, and none of these. An issue of
/// these is not fixed, or has no fix to plan, and is never "no
/// vulnerability" ([`DEBIAN_NOT_FIXED`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DebianCounts {
    /// `open`, with no `nodsa`: not fixed yet.
    pub not_fixed: u64,
    /// `resolved` with the fixed version `0`: not affected.
    pub not_affected: u64,
    /// `open` with `nodsa` and no reason: no security update planned (a
    /// point release may fix it).
    pub no_dsa: u64,
    /// `open` with the `nodsa_reason` `postponed`.
    pub postponed: u64,
    /// `open` with the `nodsa_reason` `ignored`: not to be fixed.
    pub ignored: u64,
    /// `undetermined`.
    pub undetermined: u64,
    /// Issues with no CVE id (`TEMP-`), of any release; the feed is per
    /// CVE.
    pub temp: u64,
    /// Keys the reader did not know and skipped, with their values, in
    /// the whole file (any package, issue or release): a count only, no
    /// name and no value. Left out when 0.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub skipped_keys: u64,
    /// `resolved` entries in the whole file (any release) whose fixed
    /// version does not parse by Debian Policy 5.6.12: the version was
    /// removed and each was read as not fixed (those of the host's
    /// release are also in `not_fixed`). A count only, no package, CVE
    /// or value. Left out when 0.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub unreadable_fixed: u64,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

impl DebianCounts {
    /// The issues of the host's release with no fixed version to plan:
    /// not fixed, no DSA, postponed, ignored and undetermined.
    pub fn open(&self) -> u64 {
        self.not_fixed
            .saturating_add(self.no_dsa)
            .saturating_add(self.postponed)
            .saturating_add(self.ignored)
            .saturating_add(self.undetermined)
    }

    fn check(&self) -> bool {
        [
            self.not_fixed,
            self.not_affected,
            self.no_dsa,
            self.postponed,
            self.ignored,
            self.undetermined,
            self.temp,
            self.skipped_keys,
            self.unreadable_fixed,
        ]
        .iter()
        .all(|n| *n <= MAX_STATUS_RECORDS)
    }
}

/// The feed of the Debian tracker, the only one with
/// [`SourceStatus::debian_counts`].
pub const DEBIAN_FEED: &str = "debian-tracker";

/// Said with the Debian counts, so that a feed with few or no records
/// never reads as no vulnerabilities.
pub const DEBIAN_NOT_FIXED: &str =
    "issues the Debian tracker lists with no fixed version for this release; they are not in any plan";

/// The name of the Debian tracker's data, as `pezate status` and
/// `pezate show` credit it.
pub const DEBIAN_TRACKER_TITLE: &str = "Debian Security Tracker";

/// The page of the Debian tracker, credited with
/// [`DEBIAN_TRACKER_TITLE`].
pub const DEBIAN_TRACKER_URL: &str = "https://security-tracker.debian.org/tracker/";

/// The `last_result` of the Debian tracker when root turned the source
/// off (the fetcher's setting `debian-tracker` `off`): the fetcher does
/// not fetch it and the collector does not read it.
pub const SOURCE_OFF: &str = "source_off";

/// Said whenever the Debian tracker is turned off, so that its silence
/// never reads as no vulnerabilities.
pub const DEBIAN_SOURCE_OFF: &str =
    "the Debian Security Tracker source is turned off (pezate-fetch --debian-tracker off): pezate has no vulnerability data from it, which does not mean that nothing is vulnerable";

/// Said when the Debian tracker's last import gave no record at all.
pub const DEBIAN_NO_FIXED_VERSION: &str =
    "the Debian tracker lists no fixed version for this release: no plan can be made from it, which does not mean that nothing is vulnerable";

/// How far the first fill of an OSV input has got
/// ([`SourceStatus::osv_first_fill`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirstFill {
    /// Records the fetcher has fetched (or found gone or over its cap),
    /// at most `listed`.
    pub fetched: u64,
    /// Records the OSV index lists, at most [`MAX_STATUS_RECORDS`].
    pub listed: u64,
}

impl FirstFill {
    /// Records still to fetch.
    pub fn remaining(&self) -> u64 {
        self.listed.saturating_sub(self.fetched)
    }

    /// This fill's part of [`first_fill_line`] for `source`:
    /// `<fetched> of <listed> done (<source>)`.
    pub fn part(&self, source: &str) -> String {
        format!("{} of {} done ({source})", self.fetched, self.listed)
    }
}

/// The words before the progress in [`first_fill_line`].
pub const FIRST_FILL_LEAD: &str = "First fill of the vulnerability sources";

/// The sentence after the progress in [`first_fill_line`]. pezate gives
/// no time for the end: the pace of a fill depends on the host and on
/// the upstream, so any fixed estimate would be wrong by hours.
pub const FIRST_FILL_TAIL: &str = "The first fill usually takes 2 to 3 hours (mostly downloading).";

/// The one line said wherever a first fill is shown (the planner while
/// it waits, `pezate status`, `pezate show`): `First fill of the
/// vulnerability sources: <parts>. The first fill usually takes 2 to 3
/// hours (mostly downloading).`, where `<parts>` are the sources'
/// [`FirstFill::part`]s (or another short detail of a source) joined by
/// `; `. With one source: `... : 1000 of 8500 done (ubuntu-usn). ...`.
pub fn first_fill_line(parts: &[String]) -> String {
    format!("{FIRST_FILL_LEAD}: {}. {FIRST_FILL_TAIL}", parts.join("; "))
}

/// `feed_first_fill_in_progress`: the first fill of a source goes on and
/// its feed has never been written, so not all notices have been read
/// yet. Used by `pezate status`, `pezate show` and the planner.
pub const FEED_FIRST_FILL: &str = "feed_first_fill_in_progress";

/// The sentence said wherever a result is shown while a first fill goes
/// on, so that it never reads as complete, empty or all clear.
pub const NOT_ALL_NOTICES_READ: &str = "not all notices have been read yet";

/// Most OSV records the fetcher asks for in one run while the first fill
/// goes on.
pub const OSV_FILL_FILES_PER_RUN: u64 = 1000;
/// The time from the start of one fetcher run to the start of the next
/// while the first fill goes on, in seconds (5 minutes).
pub const OSV_FILL_INTERVAL_SECS: u64 = 300;
/// The least time between two OSV record requests, in milliseconds.
pub const OSV_FILL_PACE_MS: u64 = 200;

// A run's records, one every 0.2 s at least, fit in the interval.
const _: () = assert!(OSV_FILL_FILES_PER_RUN * OSV_FILL_PACE_MS <= OSV_FILL_INTERVAL_SECS * 1000);

/// The last run that wrote a source's feed ([`SourceStatus::last_import`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LastImport {
    /// When the collector wrote the feed, `YYYY-MM-DDTHH:MM:SSZ`. At most
    /// the source's `last_attempt`.
    pub at: String,
    /// Notices of the source that run skipped (and so are not in the
    /// feed, at least not in their newest version), for any code of
    /// [`SKIP_CODES`], at most [`MAX_STATUS_RECORDS`].
    pub skipped: u64,
    /// The code they were skipped for, one of [`SKIP_CODES`], when
    /// `skipped` is not 0; `null` when it is. When notices were skipped
    /// for several codes, the first of them in [`SKIP_CODES`]
    /// ([`RECORD_TOO_LARGE`] before [`TOO_MANY_CVES`]); the collector's
    /// audit log and journal have the count of each.
    pub skipped_code: Option<String>,
    /// How many of `skipped` are for a Linux kernel package (a source
    /// package named `linux` or `linux-*`), when there are any; left out
    /// otherwise, so that a file written before this key existed still
    /// reads. Only notices the collector has read are counted: a record
    /// not fetched for its size ([`RECORD_TOO_LARGE`]) is not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_skipped: Option<u64>,
}

impl LastImport {
    fn check(&self, last_attempt: &str) -> Result<(), Error> {
        let fail = |code: &'static str| Err(Error::new(code, "collect status last import"));
        if !is_time(&self.at) || self.at.as_str() > last_attempt {
            return fail("bad_collect_status_time");
        }
        if self.skipped > MAX_STATUS_RECORDS {
            return fail("bad_collect_status_import");
        }
        if self
            .kernel_skipped
            .is_some_and(|k| k == 0 || k > self.skipped)
        {
            return fail("bad_collect_status_import");
        }
        match &self.skipped_code {
            None if self.skipped == 0 => Ok(()),
            Some(c) if self.skipped > 0 && is_skip_code(c) => Ok(()),
            _ => fail("bad_collect_status_import"),
        }
    }
}

/// Source names: a lowercase ASCII letter, then lowercase letters, digits
/// and `-`, at most [`MAX_SOURCE_NAME`] bytes.
pub fn is_source_name(s: &str) -> bool {
    s.len() <= MAX_SOURCE_NAME
        && s.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// Result codes: [`WRITTEN`] or `^[a-z][a-z0-9_]{0,63}$`.
pub fn is_result(s: &str) -> bool {
    s == WRITTEN
        || (s.len() <= MAX_RESULT
            && s.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
            && s.bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_'))
}

impl SourceStatus {
    /// Whether this source's feed is stale at `now` (seconds since
    /// 1970): its `last_success` is more than [`FEED_STALE_SECS`] before
    /// `now`. A source that never succeeded is not stale but never
    /// (`feed_never`).
    pub fn is_stale(&self, now: i64) -> bool {
        self.last_success.as_deref().is_some_and(|t| {
            is_time(t) && now - crate::validate::epoch_seconds(t) > FEED_STALE_SECS
        })
    }

    /// How old the OSV index is at `now` (seconds since 1970), in whole
    /// hours, when this source's feed was read from an OSV input whose
    /// index had stopped moving: the source is [`OSV_FEED`], it has
    /// `osv_upstream_old`, and no `osv_fallback` (the feed was not read
    /// from the USN database instead). At most
    /// [`crate::MAX_UPSTREAM_OLD_HOURS`]; 0 when the clock is behind the
    /// index time. `None` otherwise. The planner copies it into the
    /// procedure ([`crate::Procedure::osv_upstream_old_hours`]).
    pub fn osv_upstream_old_hours(&self, now: i64) -> Option<u64> {
        if self.source != OSV_FEED || self.osv_fallback.is_some() {
            return None;
        }
        let t = self.osv_upstream_old.as_deref().filter(|t| is_time(t))?;
        let age = now.saturating_sub(crate::validate::epoch_seconds(t));
        let hours = u64::try_from(age / 3600).unwrap_or(0);
        Some(hours.min(crate::MAX_UPSTREAM_OLD_HOURS))
    }

    fn check(&self, written: &str) -> Result<(), Error> {
        let fail = |code: &'static str| Err(Error::new(code, "collect status source"));
        if !is_source_name(&self.source) {
            return fail("bad_collect_status_source");
        }
        if !is_time(&self.last_attempt) || self.last_attempt.as_str() > written {
            return fail("bad_collect_status_time");
        }
        if !is_result(&self.last_result) {
            return fail("bad_collect_status_result");
        }
        match &self.last_success {
            Some(t) if !is_time(t) || t > &self.last_attempt => {
                return fail("bad_collect_status_time")
            }
            Some(_) if self.records.is_none() => return fail("bad_collect_status_records"),
            None if self.records.is_some() || self.newest_published.is_some() => {
                return fail("bad_collect_status_records")
            }
            _ => {}
        }
        // Written from a fresh input: there is a last success (the
        // fetcher's, which may be older than this run).
        if self.last_result == WRITTEN && self.last_success.is_none() {
            return fail("bad_collect_status_result");
        }
        if self.records.is_some_and(|n| n > MAX_STATUS_RECORDS) {
            return fail("bad_collect_status_records");
        }
        if self
            .newest_published
            .as_deref()
            .is_some_and(|d| !is_date(d))
        {
            return fail("bad_collect_status_date");
        }
        // A last failure is a known code and comes with failures.
        if let Some(c) = &self.fetch_last_failure {
            if !is_fetch_failure(c) || self.fetch_failures.unwrap_or(0) == 0 {
                return fail("bad_collect_status_fetch");
            }
        }
        // The OSV keys: only for the feed with the OSV input; a time no
        // newer than the file; a known reason, and `upstream_old` only
        // with the time it is about.
        if self.osv_upstream_old.is_some() || self.osv_fallback.is_some() {
            if self.source != OSV_FEED {
                return fail("bad_collect_status_osv");
            }
            if let Some(t) = &self.osv_upstream_old {
                if !is_time(t) || t.as_str() > written {
                    return fail("bad_collect_status_osv");
                }
            }
            if let Some(r) = &self.osv_fallback {
                if !is_osv_fallback_reason(r)
                    || (r == UPSTREAM_OLD && self.osv_upstream_old.is_none())
                {
                    return fail("bad_collect_status_osv");
                }
            }
        }
        if let Some(i) = &self.last_import {
            i.check(&self.last_attempt)?;
        }
        if let Some(c) = &self.debian_counts {
            if self.source != DEBIAN_FEED || !c.check() {
                return fail("bad_collect_status_debian");
            }
        }
        // The first fill: only for the feed with the OSV input, only while
        // its feed has never been written, and counts that fit.
        if let Some(f) = &self.osv_first_fill {
            if self.source != OSV_FEED
                || self.last_success.is_some()
                || f.fetched > f.listed
                || f.listed > MAX_STATUS_RECORDS
            {
                return fail("bad_collect_status_osv");
            }
        }
        Ok(())
    }
}

impl CollectStatus {
    /// Check every field and how they fit together.
    pub fn check(&self) -> Result<(), Error> {
        let fail = |code: &'static str| Err(Error::new(code, "collect status"));
        if self.schema != COLLECT_STATUS_SCHEMA {
            return fail("bad_collect_status_schema");
        }
        if !is_time(&self.written) {
            return fail("bad_collect_status_time");
        }
        if self.sources.len() > MAX_STATUS_SOURCES {
            return fail("too_many_collect_status_sources");
        }
        for (i, s) in self.sources.iter().enumerate() {
            s.check(&self.written).map_err(|e| e.at(i))?;
            if i > 0 && self.sources[i - 1].source >= s.source {
                return Err(Error::new("unsorted_collect_status_sources", "sources").at(i));
            }
        }
        if let Some(f) = &self.os_support {
            f.check()?;
        }
        if let Some(i) = &self.lang_osv_index {
            i.check(&self.written)?;
        }
        if let Some(r) = &self.fetch_last_run {
            r.check(&self.written)?;
        }
        Ok(())
    }

    /// Parse and check a status file: [`crate::parse_canonical`] with
    /// [`MAX_COLLECT_STATUS_BYTES`], then [`CollectStatus::check`].
    pub fn parse(bytes: &[u8]) -> Result<CollectStatus, Error> {
        let status: CollectStatus = crate::parse_canonical(bytes, MAX_COLLECT_STATUS_BYTES)?;
        status.check()?;
        Ok(status)
    }

    /// The canonical bytes, after checking, as the collector writes them.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.check()?;
        let bytes = crate::canonical_of(self)?;
        if bytes.len() > MAX_COLLECT_STATUS_BYTES {
            return Err(Error::new("too_large", "collect status"));
        }
        Ok(bytes)
    }

    /// The entry for `source`, if any.
    pub fn source(&self, source: &str) -> Option<&SourceStatus> {
        self.sources.iter().find(|s| s.source == source)
    }

    /// Whether the file itself is old at `now` (seconds since 1970):
    /// `written` is more than [`FEED_STALE_SECS`] before `now`. The
    /// collector writes the file on every run, and the fetcher's timer
    /// starts every run, so an old file means neither has run since and
    /// the times inside it cannot be trusted to be current
    /// ([`STATUS_STALE`]).
    pub fn is_old(&self, now: i64) -> bool {
        is_time(&self.written)
            && now - crate::validate::epoch_seconds(&self.written) > FEED_STALE_SECS
    }
}

/// `collector_status_stale`: the status file was written more than
/// [`FEED_STALE_SECS`] ago ([`CollectStatus::is_old`]): the collector
/// (and so the fetcher, whose timer starts it) has not run since, and the
/// feeds are stale whatever the file says per source. A missing file is
/// stale too. Used by `pezate status`, the notifier and the planner.
pub const STATUS_STALE: &str = "collector_status_stale";

/// A feed whose last success is older than this, in seconds, is stale.
/// Shared by `pezate status` and the notifier.
///
/// TODO: the default threshold is not settled yet. Keep it one constant;
/// no setting until it is decided.
pub const FEED_STALE_SECS: i64 = 48 * 3600;
/// The collector's user, who alone may own the status file.
pub const COLLECTOR_USER: &str = "pezate-collect";
/// Largest `/etc/passwd` read by [`passwd_uid`].
pub const MAX_PASSWD_BYTES: u64 = 4 * 1024 * 1024;

/// The uid of `user` in the text of a `passwd` file, as the planner
/// finds it.
pub fn uid_of(passwd: &str, user: &str) -> Option<u32> {
    passwd.lines().find_map(|l| {
        let mut f = l.split(':');
        (f.next()? == user).then_some(())?;
        f.next()?;
        f.next()?.parse().ok()
    })
}

/// The uid of `user` in the `passwd` file at `path` (at most
/// [`MAX_PASSWD_BYTES`] read), if any.
pub fn passwd_uid(path: &std::path::Path, user: &str) -> Option<u32> {
    use std::io::Read;
    let file = std::fs::File::open(path).ok()?;
    let mut text = String::new();
    file.take(MAX_PASSWD_BYTES).read_to_string(&mut text).ok()?;
    uid_of(&text, user)
}

fn check_meta(m: &std::fs::Metadata, owner: u32) -> Result<(), &'static str> {
    use std::os::unix::fs::MetadataExt;
    if m.file_type().is_symlink() {
        return Err("link");
    }
    if !m.file_type().is_file() {
        return Err("not_regular_file");
    }
    if m.uid() != owner {
        return Err("wrong_owner");
    }
    if m.mode() & 0o022 != 0 {
        return Err("writable_by_others");
    }
    if m.len() > MAX_COLLECT_STATUS_BYTES as u64 {
        return Err("too_large");
    }
    Ok(())
}

/// Read the status file at `path` strictly; it must belong to uid `owner`.
/// `Ok(None)` when there is no file; `Err` holds the reason code.
///
/// Refused: a symbolic link (`link`), not a regular file
/// (`not_regular_file`), another owner (`wrong_owner`), writable by group
/// or others (`writable_by_others`), larger than
/// [`MAX_COLLECT_STATUS_BYTES`] (`too_large`), replaced between the check
/// and the open (`replaced`), unreadable (`unreadable`), or not a valid
/// status file (the code of [`CollectStatus::parse`]).
///
/// The file is checked with `symlink_metadata` before it is opened (a
/// link, a FIFO or a device is never opened), opened, and the opened
/// file's device and inode are compared with the checked ones; ownership,
/// mode and size are checked again on the opened file. Only the collector
/// can write its status directory, so only the collector could swap the
/// file in between. Shared by `pezate status` and the notifier.
pub fn read_file(
    path: &std::path::Path,
    owner: u32,
) -> Result<Option<CollectStatus>, &'static str> {
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    let before = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("unreadable"),
    };
    check_meta(&before, owner)?;
    let file = std::fs::File::open(path).map_err(|_| "unreadable")?;
    let now = file.metadata().map_err(|_| "unreadable")?;
    if now.dev() != before.dev() || now.ino() != before.ino() {
        return Err("replaced");
    }
    check_meta(&now, owner)?;
    let max = MAX_COLLECT_STATUS_BYTES as u64;
    let mut buf = Vec::new();
    file.take(max + 1)
        .read_to_end(&mut buf)
        .map_err(|_| "unreadable")?;
    if buf.len() as u64 > max {
        return Err("too_large");
    }
    CollectStatus::parse(&buf).map(Some).map_err(|e| e.code)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::os_support::{OS_SUPPORT_SCHEMA, SUPPORTED};

    const T: &str = "2026-11-24T03:00:00Z";

    fn entry(source: &str) -> SourceStatus {
        SourceStatus {
            source: source.to_string(),
            last_attempt: T.to_string(),
            last_success: Some(T.to_string()),
            last_result: WRITTEN.to_string(),
            records: Some(7),
            newest_published: Some("2026-11-20".to_string()),
            fetch_failures: None,
            fetch_last_failure: None,
            osv_upstream_old: None,
            osv_fallback: None,
            last_import: None,
            osv_first_fill: None,
            debian_counts: None,
        }
    }

    fn status() -> CollectStatus {
        CollectStatus {
            schema: COLLECT_STATUS_SCHEMA.to_string(),
            written: T.to_string(),
            sources: vec![entry("ubuntu-usn")],
            os_support: Some(OsSupport {
                schema: OS_SUPPORT_SCHEMA.to_string(),
                checked: "2026-11-24".to_string(),
                os: Some("ubuntu".to_string()),
                release: Some("noble".to_string()),
                eol: Some("2029-05-31".to_string()),
                eol_lts: None,
                eol_server: None,
                eol_esm: Some("2034-04-25".to_string()),
                status: SUPPORTED.to_string(),
                reason: None,
            }),
            lang_osv_index: None,
            fetch_last_run: None,
        }
    }

    #[test]
    fn round_trip_and_canonical() {
        let s = status();
        let bytes = s.encode().unwrap();
        assert_eq!(CollectStatus::parse(&bytes).unwrap(), s);
        let text = std::str::from_utf8(&bytes).unwrap();
        assert!(text.starts_with(r#"{"os_support":{"checked":"2026-11-24","#));
        assert!(text.contains(r#""schema":"pezate-collect-status/1","sources":[{"last_attempt":"#));
        let mut spaced = bytes.clone();
        spaced.insert(1, b' ');
        assert_eq!(
            CollectStatus::parse(&spaced).unwrap_err().code,
            "not_canonical"
        );
        // Never run: nulls, and no os_support.
        let mut e = entry("ubuntu-usn");
        e.last_success = None;
        e.records = None;
        e.newest_published = None;
        e.last_result = "source_missing".into();
        let s = CollectStatus {
            sources: vec![e],
            os_support: None,
            ..status()
        };
        let bytes = s.encode().unwrap();
        assert_eq!(
            std::str::from_utf8(&bytes).unwrap(),
            concat!(
                r#"{"os_support":null,"schema":"pezate-collect-status/1","sources":[{"#,
                r#""last_attempt":"2026-11-24T03:00:00Z","last_result":"source_missing","#,
                r#""last_success":null,"newest_published":null,"records":null,"#,
                r#""source":"ubuntu-usn"}],"written":"2026-11-24T03:00:00Z"}"#
            )
        );
        assert_eq!(CollectStatus::parse(&bytes).unwrap(), s);
    }

    #[test]
    fn fetch_fields_round_trip_and_old_files() {
        // Set: written in canonical order, between their neighbours.
        let mut s = status();
        s.sources[0].fetch_failures = Some(3);
        s.sources[0].fetch_last_failure = Some(FETCH_RESOLVE_FAILED.into());
        let bytes = s.encode().unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        assert!(
            text.contains(concat!(
                r#""fetch_failures":3,"fetch_last_failure":"fetch_resolve_failed","#,
                r#""last_attempt":"#
            )),
            "{text}"
        );
        assert_eq!(CollectStatus::parse(&bytes).unwrap(), s);
        // Failures counted but none now (a success): only the count.
        s.sources[0].fetch_failures = Some(0);
        s.sources[0].fetch_last_failure = None;
        let bytes = s.encode().unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        assert!(
            text.contains(r#""fetch_failures":0,"last_attempt""#),
            "{text}"
        );
        assert!(!text.contains("fetch_last_failure"), "{text}");
        assert_eq!(CollectStatus::parse(&bytes).unwrap(), s);
        // A file from before the fields: still read, unchanged.
        let old = concat!(
            r#"{"os_support":null,"schema":"pezate-collect-status/1","sources":[{"#,
            r#""last_attempt":"2026-11-24T03:00:00Z","last_result":"written","#,
            r#""last_success":"2026-11-24T03:00:00Z","newest_published":null,"records":7,"#,
            r#""source":"ubuntu-usn"}],"written":"2026-11-24T03:00:00Z"}"#
        );
        let s = CollectStatus::parse(old.as_bytes()).unwrap();
        assert_eq!(s.sources[0].fetch_failures, None);
        assert_eq!(s.sources[0].fetch_last_failure, None);
        assert_eq!(s.encode().unwrap(), old.as_bytes());
        // An explicit null is not the canonical form.
        let null = old.replacen(
            r#""last_attempt""#,
            r#""fetch_failures":null,"last_attempt""#,
            1,
        );
        assert_eq!(
            CollectStatus::parse(null.as_bytes()).unwrap_err().code,
            "not_canonical"
        );
        // An unknown code is refused.
        let bad = old.replacen(
            r#""last_attempt""#,
            r#""fetch_failures":2,"fetch_last_failure":"fetch_dns_said_hello","last_attempt""#,
            1,
        );
        assert_eq!(
            CollectStatus::parse(bad.as_bytes()).unwrap_err().code,
            "bad_collect_status_fetch"
        );
    }

    #[test]
    fn first_fill_round_trip_and_checks() {
        let mut s = status();
        let e = &mut s.sources[0];
        e.last_success = None;
        e.records = None;
        e.newest_published = None;
        e.last_result = "fetch_manifest_incomplete".into();
        e.osv_first_fill = Some(FirstFill {
            fetched: 1000,
            listed: 8500,
        });
        let bytes = s.encode().unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        assert!(
            text.contains(r#""osv_first_fill":{"fetched":1000,"listed":8500}"#),
            "{text}"
        );
        assert_eq!(CollectStatus::parse(&bytes).unwrap(), s);
        // Left out when not set.
        let plain = status().encode().unwrap();
        assert!(!std::str::from_utf8(&plain).unwrap().contains("first_fill"));
        // Refused: more fetched than listed, another source, or a feed
        // already written.
        type Edit = fn(&mut SourceStatus);
        let bad: [Edit; 3] = [
            |e| {
                e.osv_first_fill = Some(FirstFill {
                    fetched: 9,
                    listed: 8,
                })
            },
            |e| e.source = "debian-dsa".into(),
            |e| {
                e.last_success = Some(T.into());
                e.records = Some(1);
            },
        ];
        for edit in bad {
            let mut b = s.clone();
            edit(&mut b.sources[0]);
            assert_eq!(b.encode().unwrap_err().code, "bad_collect_status_osv");
        }
    }

    #[test]
    fn first_fill_line_has_progress_and_no_time() {
        let f = FirstFill {
            fetched: 1000,
            listed: 8500,
        };
        assert_eq!(f.remaining(), 7500);
        assert_eq!(
            first_fill_line(&[f.part("ubuntu-usn")]),
            "First fill of the vulnerability sources: 1000 of 8500 done (ubuntu-usn). \
             The first fill usually takes 2 to 3 hours (mostly downloading)."
        );
        let two = first_fill_line(&[f.part("a"), "its feed has not been written yet (b)".into()]);
        assert_eq!(
            two,
            "First fill of the vulnerability sources: 1000 of 8500 done (a); its feed has \
             not been written yet (b). The first fill usually takes 2 to 3 hours (mostly \
             downloading)."
        );
    }

    #[test]
    fn osv_upstream_old_hours_only_when_the_old_osv_feed_was_used() {
        let now = crate::validate::epoch_seconds(T);
        let mut e = entry(OSV_FEED);
        // Fresh: nothing.
        assert_eq!(e.osv_upstream_old_hours(now), None);
        // The index stopped 100 hours and a half before now.
        e.osv_upstream_old = Some("2026-11-19T22:30:00Z".into());
        assert_eq!(e.osv_upstream_old_hours(now), Some(100));
        // The feed was read from the USN database instead: nothing.
        e.osv_fallback = Some(UPSTREAM_OLD.into());
        assert_eq!(e.osv_upstream_old_hours(now), None);
        e.osv_fallback = None;
        // A clock behind the index time: still marked, as 0.
        assert_eq!(
            e.osv_upstream_old_hours(crate::validate::epoch_seconds("2026-11-19T00:00:00Z")),
            Some(0)
        );
        // Capped.
        e.osv_upstream_old = Some("1990-01-01T00:00:00Z".into());
        assert_eq!(
            e.osv_upstream_old_hours(now),
            Some(crate::MAX_UPSTREAM_OLD_HOURS)
        );
        // Not a time, or another source: nothing.
        e.osv_upstream_old = Some("last week".into());
        assert_eq!(e.osv_upstream_old_hours(now), None);
        let mut other = entry("debian-dsa");
        other.osv_upstream_old = Some("2026-11-19T22:30:00Z".into());
        assert_eq!(other.osv_upstream_old_hours(now), None);
    }

    #[test]
    fn osv_fields_round_trip_and_old_files() {
        // Both set: written in canonical order, between their neighbours.
        let mut s = status();
        s.sources[0].osv_upstream_old = Some("2026-11-20T09:00:00Z".into());
        s.sources[0].osv_fallback = Some(UPSTREAM_OLD.into());
        let bytes = s.encode().unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        assert!(
            text.contains(concat!(
                r#""newest_published":"2026-11-20","osv_fallback":"upstream_old","#,
                r#""osv_upstream_old":"2026-11-20T09:00:00Z","records":7"#
            )),
            "{text}"
        );
        assert_eq!(CollectStatus::parse(&bytes).unwrap(), s);
        // Each alone.
        s.sources[0].osv_fallback = None;
        let bytes = s.encode().unwrap();
        assert!(!std::str::from_utf8(&bytes)
            .unwrap()
            .contains("osv_fallback"));
        assert_eq!(CollectStatus::parse(&bytes).unwrap(), s);
        s.sources[0].osv_upstream_old = None;
        s.sources[0].osv_fallback = Some("fetch_manifest_incomplete".into());
        let bytes = s.encode().unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        assert!(
            text.contains(r#""osv_fallback":"fetch_manifest_incomplete","records""#),
            "{text}"
        );
        assert!(!text.contains("osv_upstream_old"), "{text}");
        assert_eq!(CollectStatus::parse(&bytes).unwrap(), s);
        // Neither: the keys are left out.
        let plain = status().encode().unwrap();
        assert!(!std::str::from_utf8(&plain).unwrap().contains("osv_"));
        // A file from before the keys: still read, unchanged.
        let old = concat!(
            r#"{"os_support":null,"schema":"pezate-collect-status/1","sources":[{"#,
            r#""fetch_failures":0,"last_attempt":"2026-11-24T03:00:00Z","last_result":"written","#,
            r#""last_success":"2026-11-24T03:00:00Z","newest_published":null,"records":7,"#,
            r#""source":"ubuntu-usn"}],"written":"2026-11-24T03:00:00Z"}"#
        );
        let s = CollectStatus::parse(old.as_bytes()).unwrap();
        assert_eq!(s.sources[0].osv_upstream_old, None);
        assert_eq!(s.sources[0].osv_fallback, None);
        assert_eq!(s.encode().unwrap(), old.as_bytes());
        // An explicit null is not the canonical form.
        for key in ["osv_fallback", "osv_upstream_old"] {
            let null = old.replacen(r#","records""#, &format!(r#","{key}":null,"records""#), 1);
            assert_eq!(
                CollectStatus::parse(null.as_bytes()).unwrap_err().code,
                "not_canonical",
                "{key}"
            );
        }
        // An unknown reason, or a time that is not one, is refused.
        for (key, value) in [
            ("osv_fallback", "the index looked odd"),
            ("osv_fallback", "source_missing"),
            ("osv_upstream_old", "2026-11-20T09:00:00.5Z"),
            ("osv_upstream_old", "yesterday"),
        ] {
            let bad = old.replacen(
                r#","records""#,
                &format!(r#","{key}":"{value}","records""#),
                1,
            );
            assert_eq!(
                CollectStatus::parse(bad.as_bytes()).unwrap_err().code,
                "bad_collect_status_osv",
                "{key} {value}"
            );
        }
        // A key that is not known is refused, as always.
        let bad = old.replacen(r#","records""#, r#","osv_other":"x","records""#, 1);
        assert_eq!(
            CollectStatus::parse(bad.as_bytes()).unwrap_err().code,
            "bad_json"
        );
    }

    #[test]
    fn last_import_round_trip_and_old_files() {
        let mut s = status();
        s.sources[0].last_import = Some(LastImport {
            at: T.into(),
            skipped: 3,
            skipped_code: Some(TOO_MANY_CVES.into()),
            kernel_skipped: None,
        });
        let bytes = s.encode().unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        assert!(
            text.contains(concat!(
                r#""last_attempt":"2026-11-24T03:00:00Z","last_import":{"at":"2026-11-24T03:00:00Z","#,
                r#""skipped":3,"skipped_code":"too_many_cves"},"last_result""#
            )),
            "{text}"
        );
        assert_eq!(CollectStatus::parse(&bytes).unwrap(), s);
        // Nothing skipped: the code is null, and present.
        s.sources[0].last_import = Some(LastImport {
            at: T.into(),
            skipped: 0,
            skipped_code: None,
            kernel_skipped: None,
        });
        let bytes = s.encode().unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        assert!(
            text.contains(
                r#""last_import":{"at":"2026-11-24T03:00:00Z","skipped":0,"skipped_code":null}"#
            ),
            "{text}"
        );
        assert_eq!(CollectStatus::parse(&bytes).unwrap(), s);
        let missing = text.replacen(r#","skipped_code":null"#, "", 1);
        assert_eq!(
            CollectStatus::parse(missing.as_bytes()).unwrap_err().code,
            "not_canonical"
        );
        // Without it, the key is left out, so older files still read.
        let plain = status().encode().unwrap();
        assert!(!std::str::from_utf8(&plain).unwrap().contains("last_import"));
        assert_eq!(CollectStatus::parse(&plain).unwrap(), status());
        // Bad values are refused.
        let bad = |i: LastImport| {
            let mut s = status();
            s.sources[0].last_import = Some(i);
            s.check().unwrap_err().code
        };
        let li = |at: &str, n: u64, c: Option<&str>| LastImport {
            at: at.into(),
            skipped: n,
            skipped_code: c.map(Into::into),
            kernel_skipped: None,
        };
        assert_eq!(
            bad(li("2026-11-24T04:00:00Z", 0, None)),
            "bad_collect_status_time"
        );
        assert_eq!(bad(li("yesterday", 0, None)), "bad_collect_status_time");
        assert_eq!(bad(li(T, 1, None)), "bad_collect_status_import");
        assert_eq!(
            bad(li(T, 0, Some(TOO_MANY_CVES))),
            "bad_collect_status_import"
        );
        assert_eq!(bad(li(T, 1, Some("bad_json"))), "bad_collect_status_import");
        assert_eq!(
            bad(li(T, MAX_STATUS_RECORDS + 1, Some(TOO_MANY_CVES))),
            "bad_collect_status_import"
        );
        assert!(SKIP_CODES.iter().all(|c| is_result(c) && is_skip_code(c)));
        assert!(!is_skip_code("too_many_records"));
        // Records over the fetcher's cap come first.
        assert_eq!(SKIP_CODES, [RECORD_TOO_LARGE, TOO_MANY_CVES]);
        let mut s = status();
        s.sources[0].last_import = Some(li(T, 3, Some(RECORD_TOO_LARGE)));
        assert!(CollectStatus::parse(&s.encode().unwrap()).is_ok());
    }

    /// `kernel_skipped`: written only when above 0, never above
    /// `skipped`; a file without it still reads.
    #[test]
    fn kernel_skipped_round_trip_and_bounds() {
        let li = |n: u64, k: Option<u64>| LastImport {
            at: T.into(),
            skipped: n,
            skipped_code: (n > 0).then(|| TOO_MANY_CVES.into()),
            kernel_skipped: k,
        };
        let mut s = status();
        s.sources[0].last_import = Some(li(3, Some(2)));
        let bytes = s.encode().unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        assert!(
            text.contains(concat!(
                r#""last_import":{"at":"2026-11-24T03:00:00Z","kernel_skipped":2,"#,
                r#""skipped":3,"skipped_code":"too_many_cves"}"#
            )),
            "{text}"
        );
        assert_eq!(CollectStatus::parse(&bytes).unwrap(), s);
        s.sources[0].last_import = Some(li(3, None));
        let text = String::from_utf8(s.encode().unwrap()).unwrap();
        assert!(!text.contains("kernel_skipped"), "{text}");
        for k in [0, 4] {
            let mut s = status();
            s.sources[0].last_import = Some(li(3, Some(k)));
            assert_eq!(s.check().unwrap_err().code, "bad_collect_status_import");
        }
        let mut s = status();
        s.sources[0].last_import = Some(li(0, Some(1)));
        assert_eq!(s.check().unwrap_err().code, "bad_collect_status_import");
    }

    #[test]
    fn osv_fallback_reasons() {
        for c in OSV_FALLBACK_REASONS {
            assert!(is_osv_fallback_reason(c) && is_result(c), "{c}");
        }
        for (i, c) in OSV_FALLBACK_REASONS.iter().enumerate() {
            assert!(!OSV_FALLBACK_REASONS[..i].contains(c), "{c}");
        }
        for c in [
            "",
            "written",
            "source_missing",
            "Upstream_old",
            "upstream_old ",
        ] {
            assert!(!is_osv_fallback_reason(c), "{c}");
        }
    }

    #[test]
    fn fetch_failure_codes() {
        for c in FETCH_FAILURES {
            assert!(is_fetch_failure(c) && is_result(c), "{c}");
        }
        for c in [
            "fetch_http_100",
            "fetch_http_304",
            "fetch_http_429",
            "fetch_http_599",
        ] {
            assert!(is_fetch_failure(c), "{c}");
        }
        for c in [
            "",
            "fetch_http_200",
            "fetch_http_600",
            "fetch_http_099",
            "fetch_http_50",
            "fetch_http_5033",
            "fetch_http_+03",
            "fetch_resolve_failed ",
            "Fetch_timeout",
            "fetch_state_unusable",
        ] {
            assert!(!is_fetch_failure(c), "{c}");
        }
    }

    #[test]
    fn refuses_unknown_and_missing_keys() {
        let good = String::from_utf8(status().encode().unwrap()).unwrap();
        let extra = good.replacen(r#"{"os_support""#, r#"{"extra":1,"os_support""#, 1);
        assert_eq!(
            CollectStatus::parse(extra.as_bytes()).unwrap_err().code,
            "bad_json"
        );
        let extra = good.replacen(
            r#""source":"ubuntu-usn""#,
            r#""source":"ubuntu-usn","x":1"#,
            1,
        );
        assert_eq!(
            CollectStatus::parse(extra.as_bytes()).unwrap_err().code,
            "bad_json"
        );
        // A null key left out is not the canonical form.
        let s = CollectStatus {
            os_support: None,
            ..status()
        };
        let text = String::from_utf8(s.encode().unwrap()).unwrap();
        let missing = text.replacen(r#""os_support":null,"#, "", 1);
        assert_eq!(
            CollectStatus::parse(missing.as_bytes()).unwrap_err().code,
            "not_canonical"
        );
        let big = vec![b' '; MAX_COLLECT_STATUS_BYTES + 1];
        assert_eq!(CollectStatus::parse(&big).unwrap_err().code, "too_large");
    }

    #[test]
    fn refuses_bad_fields() {
        type Edit = Box<dyn Fn(&mut CollectStatus)>;
        let src = |f: fn(&mut SourceStatus)| -> Edit { Box::new(move |s| f(&mut s.sources[0])) };
        let cases: Vec<(&str, Edit)> = vec![
            (
                "bad_collect_status_schema",
                Box::new(|s| s.schema = "pezate-collect-status/2".into()),
            ),
            (
                "bad_collect_status_time",
                Box::new(|s| s.written = "2026-11-24 03:00:00Z".into()),
            ),
            (
                "bad_collect_status_time",
                Box::new(|s| s.written = "2026-11-24T24:00:00Z".into()),
            ),
            (
                "bad_collect_status_time",
                Box::new(|s| s.written = "2026-11-24T03:00:00+09:00".into()),
            ),
            (
                "bad_collect_status_time",
                Box::new(|s| s.written = "2026-02-30T03:00:00Z".into()),
            ),
            (
                "bad_collect_status_source",
                src(|e| e.source = "Ubuntu USN".into()),
            ),
            (
                "bad_collect_status_time",
                src(|e| e.last_attempt = "2026-11-25T00:00:00Z".into()),
            ),
            (
                "bad_collect_status_time",
                src(|e| {
                    e.last_result = "too_deep".into();
                    e.last_success = Some("2026-11-24T03:00:01Z".into());
                    e.last_attempt = "2026-11-24T03:00:00Z".into();
                }),
            ),
            (
                "bad_collect_status_time",
                src(|e| e.last_success = Some("yesterday".into())),
            ),
            (
                "bad_collect_status_result",
                src(|e| e.last_result = "Too Deep".into()),
            ),
            (
                "bad_collect_status_result",
                src(|e| e.last_result = format!("a{}", "b".repeat(64))),
            ),
            (
                "bad_collect_status_result",
                src(|e| e.last_result = "CVE-2026-19001".into()),
            ),
            (
                "bad_collect_status_result",
                src(|e| {
                    e.last_success = None;
                    e.records = None;
                    e.newest_published = None;
                }),
            ),
            (
                "bad_collect_status_records",
                src(|e| e.records = Some(MAX_STATUS_RECORDS + 1)),
            ),
            ("bad_collect_status_records", src(|e| e.records = None)),
            (
                "bad_collect_status_records",
                src(|e| {
                    e.last_result = "too_deep".into();
                    e.last_success = None;
                    e.records = None;
                }),
            ),
            (
                "bad_collect_status_date",
                src(|e| e.newest_published = Some("USN-9999-1".into())),
            ),
            (
                "bad_collect_status_fetch",
                src(|e| {
                    e.fetch_failures = Some(2);
                    e.fetch_last_failure = Some("Name or service not known".into());
                }),
            ),
            (
                "bad_collect_status_fetch",
                src(|e| {
                    e.fetch_failures = Some(2);
                    e.fetch_last_failure = Some("fetch_http_200".into());
                }),
            ),
            (
                "bad_collect_status_fetch",
                src(|e| {
                    e.fetch_failures = Some(0);
                    e.fetch_last_failure = Some(FETCH_RESOLVE_FAILED.into());
                }),
            ),
            (
                "bad_collect_status_fetch",
                src(|e| e.fetch_last_failure = Some(FETCH_RESOLVE_FAILED.into())),
            ),
            (
                "bad_collect_status_osv",
                src(|e| e.osv_fallback = Some("fetch_timeout".into())),
            ),
            (
                "bad_collect_status_osv",
                src(|e| e.osv_fallback = Some(UPSTREAM_OLD.into())),
            ),
            (
                "bad_collect_status_osv",
                src(|e| e.osv_upstream_old = Some("2026-11-24T03:00:01Z".into())),
            ),
            (
                "bad_collect_status_osv",
                src(|e| e.osv_upstream_old = Some("2026-11-20".into())),
            ),
            (
                "bad_collect_status_osv",
                src(|e| {
                    e.source = "debian-dsa".into();
                    e.osv_fallback = Some("fetch_file_mismatch".into());
                }),
            ),
            (
                "bad_collect_status_osv",
                src(|e| {
                    e.source = "debian-dsa".into();
                    e.osv_upstream_old = Some("2026-11-20T09:00:00Z".into());
                }),
            ),
            (
                "unsorted_collect_status_sources",
                Box::new(|s| s.sources.push(entry("debian-dsa"))),
            ),
            (
                "unsorted_collect_status_sources",
                Box::new(|s| s.sources.push(entry("ubuntu-usn"))),
            ),
            (
                "too_many_collect_status_sources",
                Box::new(|s| {
                    s.sources = (0..=MAX_STATUS_SOURCES)
                        .map(|i| entry(&format!("s{i:03}")))
                        .collect()
                }),
            ),
            (
                "bad_os_support_status",
                Box::new(|s| {
                    if let Some(f) = s.os_support.as_mut() {
                        f.status = "fine".into();
                    }
                }),
            ),
        ];
        for (code, edit) in cases {
            let mut s = status();
            edit(&mut s);
            assert_eq!(s.check().unwrap_err().code, code, "{s:?}");
            assert_eq!(s.encode().unwrap_err().code, code);
        }
        // A refusal after an earlier success in the same second is fine.
        let mut s = status();
        s.sources[0].last_result = "too_deep".into();
        assert!(s.check().is_ok());
        // A success with no advisory for this release is fine.
        s.sources[0].newest_published = None;
        assert!(s.check().is_ok());
        // Written in this run from an input the fetcher got earlier: the
        // last success is the fetcher's, older than the attempt.
        let mut s = status();
        s.sources[0].last_success = Some("2026-11-23T03:00:00Z".into());
        assert!(s.check().is_ok());
    }

    #[test]
    fn old_status_file() {
        // T is 2026-11-24T03:00:00Z.
        const NOW: i64 = 1_795_489_200;
        let s = status();
        assert!(!s.is_old(NOW));
        assert!(!s.is_old(NOW + FEED_STALE_SECS));
        assert!(s.is_old(NOW + FEED_STALE_SECS + 1));
        // A file from the future is not old (the CLI warns about it).
        assert!(!s.is_old(NOW - 3600));
        assert!(is_result(STATUS_STALE));
        let e = &s.sources[0];
        assert!(!e.is_stale(NOW + FEED_STALE_SECS) && e.is_stale(NOW + FEED_STALE_SECS + 1));
        let never = SourceStatus {
            last_success: None,
            ..e.clone()
        };
        assert!(!never.is_stale(NOW + 10 * FEED_STALE_SECS));
    }

    #[test]
    fn validators() {
        assert!(is_time("2028-02-29T23:59:59Z") && !is_time("2027-02-29T00:00:00Z"));
        assert!(!is_time("2026-11-24T03:60:00Z") && !is_time("2026-11-24T03:00:60Z"));
        assert!(!is_time("2026-11-24T03:00:00z") && !is_time("2026-11-24T3:00:00Z"));
        assert!(is_result(WRITTEN) && is_result("source_missing") && is_result("a"));
        assert!(!is_result("") && !is_result("_x") && !is_result("1x") && !is_result("a-b"));
        assert!(is_result(&format!("a{}", "b".repeat(63))));
        assert!(is_source_name("ubuntu-usn") && !is_source_name("ubuntu_usn"));
        assert!(!is_source_name("-x") && !is_source_name(&"a".repeat(33)));
    }

    /// The feed format's sources and limits fit this file's.
    #[cfg(feature = "feed")]
    #[test]
    fn feed_sources_fit() {
        assert!(crate::feed::SOURCES.len() <= MAX_STATUS_SOURCES);
        assert!(crate::feed::SOURCES.iter().all(|s| is_source_name(s)));
        assert!(crate::feed::MAX_FEED_RECORDS as u64 <= MAX_STATUS_RECORDS);
    }

    fn lang(result: &str, last: Option<&str>) -> LangOsvIndexStatus {
        LangOsvIndexStatus {
            last_attempt: T.to_string(),
            last_result: result.to_string(),
            last_written: last.map(str::to_string),
            records: last.map(|_| 12),
            generated_at: last.map(|_| "2026-11-23T03:00:00Z".to_string()),
            fetch_failures: None,
            fetch_last_failure: None,
        }
    }

    #[test]
    fn lang_osv_index_fetch_keys_round_trip_and_must_fit() {
        let with = |n: Option<u32>, c: Option<&str>| CollectStatus {
            lang_osv_index: Some(LangOsvIndexStatus {
                fetch_failures: n,
                fetch_last_failure: c.map(str::to_string),
                ..lang("fetch_no_success", None)
            }),
            ..status()
        };
        let s = with(Some(2), Some(FETCH_RESOLVE_FAILED));
        let bytes = s.encode().unwrap();
        assert!(
            std::str::from_utf8(&bytes).unwrap().contains(concat!(
                r#"{"lang_osv_index":{"fetch_failures":2,"#,
                r#""fetch_last_failure":"fetch_resolve_failed","generated_at":null,"#
            )),
            "{}",
            String::from_utf8_lossy(&bytes)
        );
        assert_eq!(CollectStatus::parse(&bytes).unwrap(), s);
        let ok = with(Some(0), None);
        assert_eq!(CollectStatus::parse(&ok.encode().unwrap()).unwrap(), ok);
        // A code needs failures, and must be one of the fetcher's.
        for bad in [
            with(Some(0), Some(FETCH_RESOLVE_FAILED)),
            with(None, Some(FETCH_RESOLVE_FAILED)),
            with(Some(1), Some("Name or service not known")),
        ] {
            assert_eq!(bad.check().unwrap_err().code, "bad_collect_status_fetch");
        }
    }

    #[test]
    fn lang_osv_index_round_trips_and_old_files_read() {
        // Written in this run: at the end, in canonical order.
        let s = CollectStatus {
            lang_osv_index: Some(lang(WRITTEN, Some(T))),
            ..status()
        };
        let bytes = s.encode().unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        assert!(
            text.starts_with(concat!(
                r#"{"lang_osv_index":{"generated_at":"2026-11-23T03:00:00Z","#,
                r#""last_attempt":"2026-11-24T03:00:00Z","last_result":"written","#,
                r#""last_written":"2026-11-24T03:00:00Z","records":12},"os_support":"#
            )),
            "{text}"
        );
        assert_eq!(CollectStatus::parse(&bytes).unwrap(), s);
        // Refused, with or without an index written before.
        for l in [
            lang("fetch_manifest_incomplete", Some("2026-11-23T04:00:00Z")),
            lang("lang_osv_no_records", None),
        ] {
            let s = CollectStatus {
                lang_osv_index: Some(l),
                ..status()
            };
            assert_eq!(CollectStatus::parse(&s.encode().unwrap()).unwrap(), s);
        }
        // A file written before the key existed still reads, and is left
        // without it.
        let old = status().encode().unwrap();
        assert!(!std::str::from_utf8(&old)
            .unwrap()
            .contains("lang_osv_index"));
        assert_eq!(CollectStatus::parse(&old).unwrap().lang_osv_index, None);
    }

    #[test]
    fn fetch_last_run_round_trips_and_must_fit() {
        let run = |started: &str, due: u32| CollectStatus {
            fetch_last_run: Some(FetchLastRun {
                started: started.to_string(),
                due,
                failing: 0,
                failing_code: None,
            }),
            ..status()
        };
        let s = run("2026-11-24T02:59:00Z", 0);
        let bytes = s.encode().unwrap();
        assert!(std::str::from_utf8(&bytes).unwrap().starts_with(
            r#"{"fetch_last_run":{"due":0,"failing":0,"started":"2026-11-24T02:59:00Z"},"#
        ));
        assert_eq!(CollectStatus::parse(&bytes).unwrap(), s);
        assert_eq!(
            s.fetch_last_run.as_ref().unwrap().started_secs(),
            Some(1_795_489_140)
        );
        // A file written before the key existed still reads, without it.
        let old = status().encode().unwrap();
        assert!(!std::str::from_utf8(&old)
            .unwrap()
            .contains("fetch_last_run"));
        assert_eq!(CollectStatus::parse(&old).unwrap().fetch_last_run, None);
        // At most the file's own time, at most 64 sources, a real time.
        assert!(run(T, MAX_FETCH_DUE).check().is_ok());
        for (bad, code) in [
            (run("2026-11-24T03:00:01Z", 0), "bad_collect_status_time"),
            (run("2026-11-24 02:59:00", 0), "bad_collect_status_time"),
            (run(T, MAX_FETCH_DUE + 1), "bad_collect_status_records"),
        ] {
            assert_eq!(bad.check().unwrap_err().code, code);
        }
        // Skipped while failing: the count and a fetcher's code, only
        // with a count.
        let failing = |failing: u32, code: Option<&str>| CollectStatus {
            fetch_last_run: Some(FetchLastRun {
                started: T.to_string(),
                due: 0,
                failing,
                failing_code: code.map(str::to_string),
            }),
            ..status()
        };
        let ok = failing(1, Some("fetch_resolve_failed"));
        let ok_bytes = ok.encode().unwrap();
        assert!(std::str::from_utf8(&ok_bytes).unwrap().starts_with(
            r#"{"fetch_last_run":{"due":0,"failing":1,"failing_code":"fetch_resolve_failed","#
        ));
        assert_eq!(CollectStatus::parse(&ok_bytes).unwrap(), ok);
        assert!(failing(2, None).check().is_ok());
        for (bad, code) in [
            (
                failing(0, Some("fetch_resolve_failed")),
                "bad_collect_status_result",
            ),
            (failing(1, Some("not a code")), "bad_collect_status_result"),
            (
                failing(MAX_FETCH_DUE + 1, None),
                "bad_collect_status_records",
            ),
        ] {
            assert_eq!(bad.check().unwrap_err().code, code);
        }
        // Unknown keys inside are refused.
        let text = std::str::from_utf8(&bytes)
            .unwrap()
            .replace(r#""due":0,"#, r#""due":0,"fetched":1,"#);
        assert!(CollectStatus::parse(text.as_bytes()).is_err());
        assert_eq!(
            FetchLastRun {
                started: "x".into(),
                due: 0,
                failing: 0,
                failing_code: None,
            }
            .started_secs(),
            None
        );
    }

    #[test]
    fn lang_osv_index_values_must_fit() {
        let bad = |l: LangOsvIndexStatus| {
            CollectStatus {
                lang_osv_index: Some(l),
                ..status()
            }
            .check()
            .unwrap_err()
            .code
        };
        // Written without the index's values, or not at the run's time.
        assert_eq!(bad(lang(WRITTEN, None)), "bad_collect_status_records");
        assert_eq!(
            bad(lang(WRITTEN, Some("2026-11-23T04:00:00Z"))),
            "bad_collect_status_time"
        );
        // Some values without the others.
        let mut l = lang("lang_osv_no_records", Some(T));
        l.records = None;
        assert_eq!(bad(l), "bad_collect_status_records");
        // Times: after the file, generated after the write, not a time.
        let mut l = lang(WRITTEN, Some(T));
        l.last_attempt = "2026-11-25T00:00:00Z".into();
        assert_eq!(bad(l), "bad_collect_status_time");
        let mut l = lang(WRITTEN, Some(T));
        l.generated_at = Some("2026-11-24T03:00:01Z".into());
        assert_eq!(bad(l), "bad_collect_status_time");
        let mut l = lang(WRITTEN, Some(T));
        l.generated_at = Some("yesterday".into());
        assert_eq!(bad(l), "bad_collect_status_time");
        let mut l = lang("Not A Code", None);
        l.last_result = "Not A Code".into();
        assert_eq!(bad(l), "bad_collect_status_result");
        let mut l = lang(WRITTEN, Some(T));
        l.records = Some(MAX_STATUS_RECORDS + 1);
        assert_eq!(bad(l), "bad_collect_status_records");
    }

    #[test]
    fn lang_osv_index_is_stale_after_seven_days() {
        assert_eq!(LANG_OSV_INDEX_STALE_SECS, 7 * 86_400);
        let l = lang(WRITTEN, Some(T));
        let g = crate::validate::epoch_seconds("2026-11-23T03:00:00Z");
        assert!(!l.is_stale(g));
        assert!(!l.is_stale(g + LANG_OSV_INDEX_STALE_SECS));
        assert!(l.is_stale(g + LANG_OSV_INDEX_STALE_SECS + 1));
        assert_eq!(LANG_OSV_INDEX_FUTURE_SECS, 300);
        assert!(!l.is_stale(g - LANG_OSV_INDEX_FUTURE_SECS));
        assert!(l.is_stale(g - LANG_OSV_INDEX_FUTURE_SECS - 1));
        assert!(!lang("lang_osv_no_records", None).is_stale(g + 365 * 86_400));
    }

    #[test]
    fn debian_open_is_what_has_no_fixed_version() {
        let c = DebianCounts {
            not_fixed: 1,
            not_affected: 10,
            no_dsa: 2,
            postponed: 3,
            ignored: 4,
            undetermined: 5,
            temp: 20,
            skipped_keys: 30,
            unreadable_fixed: 40,
        };
        assert_eq!(c.open(), 15);
        assert_eq!(DebianCounts::default().open(), 0);
        let big = DebianCounts {
            not_fixed: u64::MAX,
            no_dsa: 1,
            ..Default::default()
        };
        assert_eq!(big.open(), u64::MAX);
    }

    /// The count of skipped keys is left out when 0, so a file with
    /// none reads and writes as before.
    #[test]
    fn debian_skipped_keys_is_left_out_when_zero() {
        let none = serde_json::to_value(DebianCounts::default()).unwrap();
        assert!(none.get("skipped_keys").is_none());
        let back: DebianCounts = serde_json::from_value(none).unwrap();
        assert_eq!(back, DebianCounts::default());
        let some = DebianCounts {
            skipped_keys: 3,
            ..Default::default()
        };
        let v = serde_json::to_value(some).unwrap();
        assert_eq!(v["skipped_keys"], 3);
        assert_eq!(serde_json::from_value::<DebianCounts>(v).unwrap(), some);
        assert!(some.check());
        let over = DebianCounts {
            skipped_keys: MAX_STATUS_RECORDS + 1,
            ..Default::default()
        };
        assert!(!over.check());
    }

    /// The count of fixed versions not readable is left out when 0, so
    /// a file with none reads and writes as before.
    #[test]
    fn debian_unreadable_fixed_is_left_out_when_zero() {
        let none = serde_json::to_vec(&DebianCounts::default()).unwrap();
        assert!(!String::from_utf8_lossy(&none).contains("unreadable_fixed"));
        let some = DebianCounts {
            not_fixed: 1,
            unreadable_fixed: 1,
            ..Default::default()
        };
        let v = serde_json::to_value(some).unwrap();
        assert_eq!(v["unreadable_fixed"], 1);
        assert_eq!(serde_json::from_value::<DebianCounts>(v).unwrap(), some);
        // Only in the count it has: open() is as before.
        assert_eq!(some.open(), 1);
        assert!(some.check());
        let over = DebianCounts {
            unreadable_fixed: MAX_STATUS_RECORDS + 1,
            ..Default::default()
        };
        assert!(!over.check());
    }
}

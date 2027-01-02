// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The collector's part of `pezate status`: when each source last gave a
//! feed, and whether the OS release is near the end of its support.
//!
//! The collector writes `pezate-collect-status/1`
//! ([`pezate_plan_model::collect_status`]) at the end of every run as
//! [`STATUS_PATH`], mode 0644, owned by [`COLLECTOR_USER`]. `pezate status`
//! reads that file itself: not through the executor (which never reads the
//! collector's data), so this part is shown even when the executor is
//! down.
//!
//! # Reading
//!
//! The file is refused, with the warning `collector_status_invalid` and a
//! reason code, when it is a symbolic link (`link`), not a regular file
//! (`not_regular_file`), not owned by the uid of [`COLLECTOR_USER`] in
//! `/etc/passwd` (`wrong_owner`; `no_collector_user` when there is no such
//! user), writable by group or others (`writable_by_others`), larger than
//! [`MAX_COLLECT_STATUS_BYTES`](collect_status::MAX_COLLECT_STATUS_BYTES)
//! (`too_large`), replaced between the check and the open (`replaced`),
//! unreadable (`unreadable`), or not a valid
//! status file (the code of [`CollectStatus::parse`], such as `bad_json`
//! or `not_canonical`).
//!
//! The reader is [`collect_status::read_file`], shared with the notifier:
//! the file is checked with `symlink_metadata` before it is opened (a
//! link, a FIFO or a device is never opened), opened, and the opened
//! file's device and inode are compared with the checked ones; ownership,
//! mode and size are checked again on the opened file. Only the collector
//! can write its status directory, so only the collector could swap the
//! file in between.
//!
//! The path can be changed with the environment variable [`PATH_ENV`], for
//! tests; every check still applies, the owner included.
//!
//! # Warnings
//!
//! Each warning is a code, the source it is about (or none) and a detail
//! (a time, a date or a code, or none); see [`CollectorWarning`]. The text
//! of each code is in [`pezate_render::heading::COLLECTOR_WARNINGS`].
//! Warnings never change the exit code.
//!
//! A source's `last_success` is the fetcher's last fresh fetch, not the
//! collector's last run, so `feed_stale` holds while fetching fails even
//! though the collector keeps running. The file itself is checked too:
//! `collector_status_stale` when its `written` is older than
//! [`FEED_STALE_SECS`] (the fetcher's timer, which starts the collector,
//! has stopped), and `collector_status_missing` when there is none; both
//! mean every feed is stale.
//!
//! `fetch_resolve_failing` is a hint at the cause: the fetcher's last
//! failure for the source (`fetch_last_failure`, carried by the
//! collector from the fetcher's state) is `fetch_resolve_failed`, and it
//! has failed at least [`RESOLVE_FAILURES`] times in a row or the feed is
//! stale. One failure alone is not told (a passing DNS hiccup), and
//! `fetch_address_refused` never is: the name did resolve, to an address
//! that is refused.
//!
//! Each source's line also shows `last_import` when the file has it:
//! when the collector last wrote the feed, and how many notices that run
//! skipped with the code (`too_many_cves`: a notice listing more CVEs
//! than a feed record may hold was left out and the rest used). The
//! JSON has the same values, as the file holds them. When a source's
//! count is above 0, one line after the sources,
//! `Skipped notices: ` [`h::SKIPPED_NOTICES_WHERE`], says where the IDs
//! are: the collector's journal and its audit log (`notices_skipped`);
//! the status file holds no ID.
//!
//! `kernel_notices_skipped` is a strong warning: when a source's last
//! import left out notices for a Linux kernel package (a source or
//! binary package named `linux` or `linux-*`; the collector counts them
//! as `last_import.kernel_skipped`), `status` prints it first, after the
//! planner's strong warnings and before the executor's state
//! ([`human_first`]), not in the collector section. Its detail is their
//! number, and its sentence ends with where the IDs are
//! ([`h::SKIPPED_NOTICES_WHERE`]); one line after it says why
//! ([`super::texts::KERNEL_CVES_LIMIT`], with the limit of CVEs one
//! notice may list). Notices not fetched for their size
//! (`record_too_large`) are not read, so they cannot be told apart and
//! are not counted.
//!
//! Two warnings are about the OSV input of the feed `ubuntu-usn`, from
//! what the collector found in its last run: `osv_upstream_old` when the
//! Ubuntu OSV index's newest time (`osv_upstream_old`, the detail) is
//! older than the fetcher's limit, so the upstream may have stopped; and
//! `osv_fallback_to_usn` when the OSV input was there but not used and
//! the feed was read from the USN database instead (`osv_fallback`, the
//! reason code, is the detail). Neither is told when there is no OSV
//! manifest at all.
//!
//! `feed_first_fill_in_progress` takes the place of `feed_never` while
//! the first fill of the OSV input goes on (`osv_first_fill`): not all
//! notices have been read yet. The line is the progress line said
//! wherever a first fill is shown
//! ([`collect_status::first_fill_line`]): `Collector warning:
//! feed_first_fill_in_progress: First fill of the vulnerability sources:
//! <n> of <m> done (<source>). The first fill usually takes 2 to 3 hours
//! (mostly downloading).`, with the records fetched out of those the
//! index lists. No time is given for the end: the pace of a fill depends
//! on the host and the upstream. The JSON warning has the same values as
//! `fetched` and `listed`; its `estimated_end` is kept for compatibility
//! and is always null.
//!
//! # Before the collector's first status file
//!
//! The collector writes its status file only when a run of it ends, and
//! systemd starts it when the fetcher's unit ends (`OnSuccess=`,
//! `OnFailure=`). While a first fill goes on, the fetcher's unit restarts
//! itself after each batch of records, so right after the setup there is
//! no status file for a long time and the section says only
//! `collector_status_missing`. The fetcher's own state file and audit log
//! are closed to others (mode 0600 in a 0700 directory), so the number
//! of records fetched cannot be read then.
//!
//! [`first_fill_started_line`] gives one more line for that time: when
//! there is no status file and systemd says the fetcher's unit is
//! running, [`super::texts::FIRST_FILL_STARTED`] with the time the unit
//! left `inactive` ([`super::units::UnitLast::left_inactive`]), the start
//! of its series of runs. It says that the first source is being read,
//! with no count and no time for the end. Not in the JSON, which has
//! the unit's state (`units`) and `collector_status_missing` as before.
//!
//! # The scanner's crates.io index
//!
//! When the file has `lang_osv_index` (what the collector last did with
//! the discovery scanner's index `lang-osv.idx`, written from the
//! fetcher's source `crates-io-osv`), one line after the sources says
//! so, [`h::LANG_OSV_INDEX`]: `written <time>, data from <time>,
//! lines=<n>`, or `not written (<code>)`, followed by the index still
//! in place when there is one. `<n>` is the number of record lines of
//! the index (the file's `records`, a name kept for compatibility): one
//! advisory can give several lines, so it is not a count of advisories. `lang_osv_index_stale` is a hint in the
//! way of `feed_stale`: the index's `generated_at` (the fetcher's last
//! success of the source) is more than seven days old
//! ([`collect_status::LANG_OSV_INDEX_STALE_SECS`], the scanner's own
//! limit), so the scanner reports `osv_index_stale` and checks no file
//! against it. Its source is `crates-io-osv` and its detail that time.
//!
//! When the file has no `lang_osv_index` nothing is shown: the collector
//! has never found the crates.io input on this host (the fetcher does
//! not fetch it here, or has not yet), or it predates the key. The
//! collector itself is quiet then, and the scanner has no index to go
//! stale; a line on every such host would be noise that cannot tell the
//! two cases apart. The JSON (`collector`) has the entry as the file
//! holds it.

use std::fmt::Write;
use std::path::{Path, PathBuf};

use pezate_ipc::utc;
#[cfg(test)]
use pezate_plan_model::collect_status::MAX_COLLECT_STATUS_BYTES;
use pezate_plan_model::collect_status::{self, CollectStatus, WRITTEN};
use pezate_plan_model::os_support::{OsSupport, ENDED, ENDING_SOON, UNKNOWN};
use pezate_render::heading as h;
use pezate_render::ident;
use serde_json::{json, Value};
#[cfg(test)]
use std::os::unix::fs::MetadataExt;

/// Where the collector writes its status file.
pub const STATUS_PATH: &str = "/var/lib/pezate-collect/status/collect-status.json";
/// Environment variable that replaces [`STATUS_PATH`] (for tests).
pub const PATH_ENV: &str = "PEZATE_CLI_COLLECT_STATUS";
/// The collector's user, who alone may own the status file.
pub const COLLECTOR_USER: &str = collect_status::COLLECTOR_USER;
/// Where the collector's uid is looked up.
const PASSWD: &str = "/etc/passwd";

/// A feed whose last success is older than this, in seconds, is stale
/// (shared with the notifier; see the TODO there).
pub const FEED_STALE_SECS: i64 = collect_status::FEED_STALE_SECS;
/// A feed whose newest advisory is older than this, in days, is old (for
/// information only).
pub const FEED_DATA_OLD_DAYS: i64 = 14;
/// A time more than this, in seconds, ahead of this machine's clock is in
/// the future.
pub const FUTURE_SLACK_SECS: i64 = 10 * 60;
/// An OS support fact checked more than this many days ago is stale.
pub const OS_SUPPORT_STALE_DAYS: i64 = 2;

/// `collector_status_missing`: no status file.
pub const STATUS_MISSING: &str = "collector_status_missing";
/// `collector_status_invalid`: refused; the detail is the reason code.
pub const STATUS_INVALID: &str = "collector_status_invalid";
/// `collector_status_stale`: the file itself was written more than
/// [`FEED_STALE_SECS`] ago ([`CollectStatus::is_old`]); the detail is
/// its `written`. The fetcher's timer starts the collector, so when it
/// stops the file stops changing and the per-source times in it are not
/// current: every feed is stale.
pub const STATUS_STALE: &str = collect_status::STATUS_STALE;
/// `feed_stale`: last success (the fetcher's last fresh fetch) older than
/// [`FEED_STALE_SECS`].
pub const FEED_STALE: &str = "feed_stale";
/// `feed_never`: never written; the detail is the last result code.
pub const FEED_NEVER: &str = "feed_never";
/// `feed_first_fill_in_progress`: never written, and the first fill of
/// its OSV input goes on; the detail is the last result code, and the
/// warning has the progress ([`FillProgress`]).
pub const FEED_FIRST_FILL: &str = collect_status::FEED_FIRST_FILL;
/// `collect_failing`: the last attempt is newer than the last success;
/// the detail is the result code.
pub const COLLECT_FAILING: &str = "collect_failing";
/// `fetch_resolve_failing`: the fetcher's last failure is
/// `fetch_resolve_failed`, at least [`RESOLVE_FAILURES`] in a row or with
/// the feed stale; the detail is that code.
pub const FETCH_RESOLVE_FAILING: &str = "fetch_resolve_failing";
/// Failures in a row from which `fetch_resolve_failing` is told even
/// when the feed is not stale yet.
pub const RESOLVE_FAILURES: u32 = 2;
/// `osv_upstream_old`: the Ubuntu OSV index has not changed since the
/// detail (its newest time), longer than the fetcher's limit.
pub const OSV_UPSTREAM_OLD: &str = "osv_upstream_old";
/// `osv_fallback_to_usn`: the OSV input was there but not used, and the
/// feed was read from the USN database; the detail is the reason code.
pub const OSV_FALLBACK_TO_USN: &str = "osv_fallback_to_usn";
/// `kernel_notices_skipped`: the source's last import left out notices
/// for a Linux kernel package (`last_import.kernel_skipped`); the detail
/// is their number. A strong warning
/// ([`h::COLLECTOR_STRONG_WARNINGS`]), printed first.
pub const KERNEL_NOTICES_SKIPPED: &str = "kernel_notices_skipped";
/// `lang_osv_index_stale`: the scanner's crates.io index holds data whose
/// `generated_at` (the detail) is older than
/// [`collect_status::LANG_OSV_INDEX_STALE_SECS`]; the source is
/// [`collect_status::LANG_OSV_INPUT`].
pub const LANG_OSV_INDEX_STALE: &str = "lang_osv_index_stale";
/// `feed_data_old`: newest advisory older than [`FEED_DATA_OLD_DAYS`].
pub const FEED_DATA_OLD: &str = "feed_data_old";
/// `feed_time_in_future`: a time more than [`FUTURE_SLACK_SECS`] ahead.
pub const FEED_TIME_IN_FUTURE: &str = "feed_time_in_future";
/// `os_support_ending_soon`; the detail is the deciding end date.
pub const OS_SUPPORT_ENDING_SOON: &str = "os_support_ending_soon";
/// `os_support_ended`; the detail is the deciding end date.
pub const OS_SUPPORT_ENDED: &str = "os_support_ended";
/// `os_support_unknown`; the detail is the reason code
/// (`os_support_missing` when the file holds no fact).
pub const OS_SUPPORT_UNKNOWN: &str = "os_support_unknown";
/// `os_support_stale`: `checked` older than [`OS_SUPPORT_STALE_DAYS`].
pub const OS_SUPPORT_STALE: &str = "os_support_stale";

/// Every collector warning code.
pub const ALL: &[&str] = &[
    STATUS_MISSING,
    STATUS_INVALID,
    STATUS_STALE,
    FEED_STALE,
    FEED_NEVER,
    FEED_FIRST_FILL,
    COLLECT_FAILING,
    FETCH_RESOLVE_FAILING,
    LANG_OSV_INDEX_STALE,
    OSV_UPSTREAM_OLD,
    OSV_FALLBACK_TO_USN,
    KERNEL_NOTICES_SKIPPED,
    FEED_DATA_OLD,
    FEED_TIME_IN_FUTURE,
    OS_SUPPORT_ENDING_SOON,
    OS_SUPPORT_ENDED,
    OS_SUPPORT_UNKNOWN,
    OS_SUPPORT_STALE,
];

/// One warning of the collector section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectorWarning {
    /// One of [`ALL`].
    pub code: &'static str,
    /// The source it is about, if any.
    pub source: Option<String>,
    /// A time, a date or a code, if any.
    pub detail: Option<String>,
    /// For [`FEED_FIRST_FILL`], how far the fill has got.
    pub fill: Option<FillProgress>,
}

/// How far a first fill has got, as `pezate status` tells it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FillProgress {
    /// Records fetched.
    pub fetched: u64,
    /// Records the index lists.
    pub listed: u64,
}

impl FillProgress {
    /// The progress of `f`.
    pub fn of(f: &collect_status::FirstFill) -> FillProgress {
        FillProgress {
            fetched: f.fetched,
            listed: f.listed,
        }
    }

    /// The progress line of `source`
    /// ([`collect_status::first_fill_line`]): `First fill of the
    /// vulnerability sources: <fetched> of <listed> done (<source>). The
    /// first fill usually takes 2 to 3 hours (mostly downloading).`
    pub fn text(&self, source: &str) -> String {
        let f = collect_status::FirstFill {
            fetched: self.fetched,
            listed: self.listed,
        };
        collect_status::first_fill_line(&[f.part(&ident(source))])
    }
}

fn warn(code: &'static str, source: Option<&str>, detail: Option<&str>) -> CollectorWarning {
    CollectorWarning {
        code,
        source: source.map(str::to_string),
        detail: detail.map(str::to_string),
        fill: None,
    }
}

/// The collector section: the status file as read, or none, and its
/// warnings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Collector {
    /// The status file, checked; `None` when missing or refused.
    pub status: Option<CollectStatus>,
    /// Kept apart from the executor's warnings.
    pub warnings: Vec<CollectorWarning>,
    /// Seconds since 1970 when it was read, if this machine's clock
    /// reads after 1970.
    pub now: Option<i64>,
}

/// The uid of `user` in the text of a `passwd` file, as the planner
/// finds it.
pub fn uid_of(passwd: &str, user: &str) -> Option<u32> {
    collect_status::uid_of(passwd, user)
}

fn collector_uid() -> Option<u32> {
    collect_status::passwd_uid(Path::new(PASSWD), COLLECTOR_USER)
}

/// Read the status file at `path`, which must belong to uid `owner`.
/// `Ok(None)` when there is no file; `Err` holds the reason code. The
/// reader is shared with the notifier ([`collect_status::read_file`]).
pub fn read(path: &Path, owner: u32) -> Result<Option<CollectStatus>, &'static str> {
    collect_status::read_file(path, owner)
}

/// Seconds since 1970 by this machine's clock, if it reads after 1970.
fn now_secs() -> Option<i64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
}

/// The collector section of this host: the file at [`STATUS_PATH`] (or
/// [`PATH_ENV`]), owned by [`COLLECTOR_USER`], read now.
pub fn load() -> Collector {
    let path = std::env::var_os(PATH_ENV)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(STATUS_PATH));
    load_from(&path, collector_uid(), now_secs())
}

/// [`load`] for the file at `path` owned by `owner` (`None` when the
/// collector's user is not known), at `now`.
pub fn load_from(path: &Path, owner: Option<u32>, now: Option<i64>) -> Collector {
    let read = match owner {
        Some(uid) => read(path, uid),
        // Without the user nothing can be trusted, but a missing file is
        // still told as missing.
        None => match std::fs::symlink_metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            _ => Err("no_collector_user"),
        },
    };
    match read {
        Ok(Some(s)) => Collector {
            warnings: now.map_or_else(Vec::new, |n| warnings(&s, n)),
            status: Some(s),
            now,
        },
        Ok(None) => Collector {
            status: None,
            warnings: vec![warn(STATUS_MISSING, None, None)],
            now,
        },
        Err(code) => Collector {
            status: None,
            warnings: vec![warn(STATUS_INVALID, None, Some(code))],
            now,
        },
    }
}

/// The day number (days since 1970) of `YYYY-MM-DD`.
fn day_of(date: &str) -> Option<i64> {
    utc::parse(&format!("{date}T00:00:00Z")).map(|s| s.div_euclid(86_400))
}

/// Days from `now` until the deciding end of support (negative once
/// passed), if known.
pub fn days_left(f: &OsSupport, now: i64) -> Option<i64> {
    day_of(f.deciding_eol()?).map(|d| d - now.div_euclid(86_400))
}

/// The warnings of a status file read at `now` (seconds since 1970).
pub fn warnings(s: &CollectStatus, now: i64) -> Vec<CollectorWarning> {
    let mut out = Vec::new();
    let today = now.div_euclid(86_400);
    let ahead = |t: &str| utc::parse(t).is_some_and(|t| t > now + FUTURE_SLACK_SECS);
    let day_ahead = |d: &str| day_of(d).is_some_and(|d| d * 86_400 > now + FUTURE_SLACK_SECS);
    if ahead(&s.written) {
        out.push(warn(FEED_TIME_IN_FUTURE, None, Some(&s.written)));
    }
    if s.is_old(now) {
        out.push(warn(STATUS_STALE, None, Some(&s.written)));
    }
    for e in &s.sources {
        let src = Some(e.source.as_str());
        let future = [Some(&e.last_attempt), e.last_success.as_ref()]
            .into_iter()
            .flatten()
            .find(|t| ahead(t))
            .or(e.newest_published.as_ref().filter(|d| day_ahead(d)));
        if let Some(t) = future {
            out.push(warn(FEED_TIME_IN_FUTURE, src, Some(t)));
        }
        match &e.last_success {
            None => match &e.osv_first_fill {
                Some(f) => out.push(CollectorWarning {
                    fill: Some(FillProgress::of(f)),
                    ..warn(FEED_FIRST_FILL, src, Some(&e.last_result))
                }),
                None => out.push(warn(FEED_NEVER, src, Some(&e.last_result))),
            },
            Some(ok) => {
                if utc::parse(ok).is_some_and(|t| now - t > FEED_STALE_SECS) {
                    out.push(warn(FEED_STALE, src, Some(ok)));
                }
                // A written source's last success is the fetcher's, which
                // may be older than the attempt; only the result tells a
                // failure.
                if e.last_result != WRITTEN {
                    out.push(warn(COLLECT_FAILING, src, Some(&e.last_result)));
                }
            }
        }
        if e.fetch_last_failure.as_deref() == Some(collect_status::FETCH_RESOLVE_FAILED)
            && (e.fetch_failures.unwrap_or(0) >= RESOLVE_FAILURES || e.is_stale(now))
        {
            out.push(warn(
                FETCH_RESOLVE_FAILING,
                src,
                Some(collect_status::FETCH_RESOLVE_FAILED),
            ));
        }
        if let Some(t) = &e.osv_upstream_old {
            out.push(warn(OSV_UPSTREAM_OLD, src, Some(t)));
        }
        if let Some(r) = &e.osv_fallback {
            out.push(warn(OSV_FALLBACK_TO_USN, src, Some(r)));
        }
        if let Some(n) = e
            .last_import
            .as_ref()
            .and_then(|i| i.kernel_skipped)
            .filter(|n| *n > 0)
        {
            out.push(warn(KERNEL_NOTICES_SKIPPED, src, Some(&n.to_string())));
        }
        if let Some(d) = &e.newest_published {
            if day_of(d).is_some_and(|d| today - d > FEED_DATA_OLD_DAYS) {
                out.push(warn(FEED_DATA_OLD, src, Some(d)));
            }
        }
    }
    if let Some(i) = &s.lang_osv_index {
        let src = Some(collect_status::LANG_OSV_INPUT);
        let future = [Some(&i.last_attempt), i.last_written.as_ref()]
            .into_iter()
            .chain([i.generated_at.as_ref()])
            .flatten()
            .find(|t| ahead(t));
        if let Some(t) = future {
            out.push(warn(FEED_TIME_IN_FUTURE, src, Some(t)));
        }
        if i.is_stale(now) {
            out.push(warn(LANG_OSV_INDEX_STALE, src, i.generated_at.as_deref()));
        }
    }
    match &s.os_support {
        None => out.push(warn(OS_SUPPORT_UNKNOWN, None, Some("os_support_missing"))),
        Some(f) => {
            if day_ahead(&f.checked) {
                out.push(warn(FEED_TIME_IN_FUTURE, None, Some(&f.checked)));
            }
            let end = f.deciding_eol();
            if f.status == UNKNOWN {
                out.push(warn(OS_SUPPORT_UNKNOWN, None, f.reason.as_deref()));
            } else if f.status == ENDED || days_left(f, now).is_some_and(|n| n < 0) {
                // Also when the fact is old and the end has passed since.
                out.push(warn(OS_SUPPORT_ENDED, None, end));
            } else if f.status == ENDING_SOON {
                out.push(warn(OS_SUPPORT_ENDING_SOON, None, end));
            }
            if day_of(&f.checked).is_some_and(|d| today - d > OS_SUPPORT_STALE_DAYS) {
                out.push(warn(OS_SUPPORT_STALE, None, Some(&f.checked)));
            }
        }
    }
    out
}

/// The `collector` value of `status --json`: the status file as read, or
/// `null`.
pub fn json_status(c: &Collector) -> Value {
    c.status
        .as_ref()
        .and_then(|s| serde_json::to_value(s).ok())
        .unwrap_or(Value::Null)
}

/// The `collector_warnings` value of `status --json`: one object per
/// warning, `code`, `source` and `detail` (each string or null), and for
/// [`FEED_FIRST_FILL`] also `fetched`, `listed` (numbers) and
/// `estimated_end`, kept so the shape stays as it was, always null:
/// pezate gives no time for the end of a first fill.
pub fn json_warnings(c: &Collector) -> Value {
    Value::Array(c.warnings.iter().map(json_warning).collect())
}

/// One warning as `status --json` gives it ([`json_warnings`]).
pub fn json_warning(w: &CollectorWarning) -> Value {
    let mut v = json!({"code": w.code, "source": w.source, "detail": w.detail});
    if let Some(f) = &w.fill {
        v["fetched"] = json!(f.fetched);
        v["listed"] = json!(f.listed);
        v["estimated_end"] = Value::Null;
    }
    v
}

/// The first-fill warnings of `c` ([`FEED_FIRST_FILL`]): while there is
/// one, not all notices have been read yet, and no result may read as
/// complete.
pub fn first_fill(c: &Collector) -> Vec<&CollectorWarning> {
    c.warnings
        .iter()
        .filter(|w| w.code == FEED_FIRST_FILL)
        .collect()
}

/// The first-fill line before the collector's first status file (the
/// module's "Before the collector's first status file"): `Some` only
/// when `c` has no status file because there is none
/// ([`STATUS_MISSING`]), and `fetch`, the fetcher's unit, is running with
/// the time it left `inactive` known.
pub fn first_fill_started_line(
    c: &Collector,
    fetch: Option<&super::units::UnitLast>,
) -> Option<String> {
    let missing = c.status.is_none() && c.warnings.iter().any(|w| w.code == STATUS_MISSING);
    let f = fetch.filter(|f| f.running())?;
    let t = f.left_inactive.filter(|_| missing)?;
    Some(super::texts::first_fill_started(&utc::format(t)))
}

/// One collector warning line, as `pezate status` prints it.
pub fn warning_line(w: &CollectorWarning) -> String {
    let text = h::COLLECTOR_WARNINGS
        .iter()
        .find(|(code, _)| *code == w.code)
        .map_or("", |(_, t)| t);
    // A first fill with its progress: the progress line in place of the
    // fixed text.
    if let Some(f) = &w.fill {
        let source = w.source.as_deref().unwrap_or("-");
        return format!("{}: {}: {}", h::COLLECTOR_WARNING, w.code, f.text(source));
    }
    let mut line = format!("{}: {}: {text}", h::COLLECTOR_WARNING, w.code);
    match (&w.source, &w.detail) {
        (Some(s), Some(d)) => {
            let _ = write!(line, " ({}: {})", ident(s), ident(d));
        }
        (Some(x), None) | (None, Some(x)) => {
            let _ = write!(line, " ({})", ident(x));
        }
        (None, None) => {}
    }
    line
}

/// How long ago `then` was at `now`: `<n>m ago`, `<n>h ago` (under two
/// days), `<n>d ago`, or `in the future`.
pub fn age_text(then: i64, now: i64) -> String {
    let d = now - then;
    if d < 0 {
        "in the future".to_string()
    } else if d < 3600 {
        format!("{}m ago", d / 60)
    } else if d < 2 * 86_400 {
        format!("{}h ago", d / 3600)
    } else {
        format!("{}d ago", d / 86_400)
    }
}

fn time_text(t: &str, now: Option<i64>) -> String {
    match utc::parse(t).zip(now) {
        Some((t2, n)) => format!("{} ({})", ident(t), age_text(t2, n)),
        None => ident(t).to_string(),
    }
}

/// The credit of the Debian tracker's data:
/// `data: Debian Security Tracker (https://security-tracker.debian.org/tracker/)`.
pub fn debian_credit() -> String {
    format!(
        "data: {} ({})",
        collect_status::DEBIAN_TRACKER_TITLE,
        collect_status::DEBIAN_TRACKER_URL
    )
}

/// Whether root turned the Debian tracker off: its `last_result` is
/// [`collect_status::SOURCE_OFF`].
pub fn debian_off(e: &collect_status::SourceStatus) -> bool {
    e.source == collect_status::DEBIAN_FEED && e.last_result == collect_status::SOURCE_OFF
}

/// The lines under the Debian tracker's source: the credit of its data
/// ([`debian_credit`]); when root turned it off, that it is off and
/// gives no data, which is not "nothing vulnerable"
/// ([`collect_status::DEBIAN_SOURCE_OFF`]); what its last import counted
/// and did not turn into records, and, when its feed has no record,
/// that this is not "nothing vulnerable" either. Empty for any other
/// source.
fn debian_lines(e: &collect_status::SourceStatus) -> String {
    if e.source != collect_status::DEBIAN_FEED {
        return String::new();
    }
    let mut o = format!("    {}\n", debian_credit());
    if debian_off(e) {
        o.push_str(&format!("    {}\n", collect_status::DEBIAN_SOURCE_OFF));
    }
    let Some(c) = &e.debian_counts else {
        return o;
    };
    o.push_str(&format!(
        "    {} {} (not_fixed={} no_dsa={} postponed={} ignored={} undetermined={}; not_affected={} temp={})\n",
        c.open(),
        collect_status::DEBIAN_NOT_FIXED,
        c.not_fixed,
        c.no_dsa,
        c.postponed,
        c.ignored,
        c.undetermined,
        c.not_affected,
        c.temp
    ));
    if e.records == Some(0) && !debian_off(e) {
        o.push_str(&format!(
            "    {}\n",
            collect_status::DEBIAN_NO_FIXED_VERSION
        ));
    }
    o
}

/// For `pezate show`: on a host whose collector status file has the
/// Debian tracker, the credit of its data ([`debian_credit`]) and, when
/// root turned it off, [`collect_status::DEBIAN_SOURCE_OFF`]. Empty on
/// any other host or without the file.
pub fn debian_source_lines(c: &Collector) -> String {
    let Some(e) = c
        .status
        .as_ref()
        .and_then(|s| s.source(collect_status::DEBIAN_FEED))
    else {
        return String::new();
    };
    let mut o = format!("{}\n", debian_credit());
    if debian_off(e) {
        o.push_str(&format!("{}\n", collect_status::DEBIAN_SOURCE_OFF));
    }
    o
}

/// For `pezate show --json`: `{"title", "url", "off"}` of the Debian
/// tracker on a host whose collector status file has it, as
/// [`debian_source_lines`]; `None` otherwise.
pub fn debian_source_json(c: &Collector) -> Option<Value> {
    let e = c
        .status
        .as_ref()
        .and_then(|s| s.source(collect_status::DEBIAN_FEED))?;
    Some(json!({
        "title": collect_status::DEBIAN_TRACKER_TITLE,
        "url": collect_status::DEBIAN_TRACKER_URL,
        "off": debian_off(e),
    }))
}

/// The collector section for a person.
pub fn human(c: &Collector) -> String {
    let mut o = String::new();
    let now = c.now;
    match &c.status {
        None => {
            let _ = writeln!(o, "{}: {}", h::COLLECTOR, h::COLLECTOR_NOT_READ);
        }
        Some(s) => {
            let _ = writeln!(
                o,
                "{}: last run {}",
                h::COLLECTOR,
                time_text(&s.written, now)
            );
            for e in &s.sources {
                let ok = e
                    .last_success
                    .as_deref()
                    .map_or_else(|| h::NEVER.to_string(), |t| time_text(t, now));
                let records = e.records.map_or_else(|| "-".to_string(), |n| n.to_string());
                let mut line = format!(
                    "  {}  last_success={ok}  result={}  records={records}",
                    ident(&e.source),
                    ident(&e.last_result)
                );
                // When the feed was last written, and what that run
                // skipped: told even when nothing was skipped.
                if let Some(i) = &e.last_import {
                    let _ = write!(
                        line,
                        "  last_import={}  skipped={}",
                        time_text(&i.at, now),
                        i.skipped
                    );
                    if let Some(c) = &i.skipped_code {
                        let _ = write!(line, " ({})", ident(c));
                    }
                }
                if let Some(n) = e.fetch_failures.filter(|n| *n > 0) {
                    let _ = write!(line, "  fetch_failures={n}");
                    if let Some(c) = &e.fetch_last_failure {
                        let _ = write!(line, " ({})", ident(c));
                    }
                }
                let _ = writeln!(o, "{line}");
                o.push_str(&debian_lines(e));
            }
            // The file holds only the counts: where the IDs are, once.
            if s.sources
                .iter()
                .any(|e| e.last_import.as_ref().is_some_and(|i| i.skipped > 0))
            {
                let _ = writeln!(o, "{}: {}", h::SKIPPED_NOTICES, h::SKIPPED_NOTICES_WHERE);
            }
            if let Some(i) = &s.lang_osv_index {
                let _ = writeln!(o, "{}", lang_osv_index_line(i, now));
            }
            match &s.os_support {
                None => {
                    let _ = writeln!(o, "{}: {}", h::OS_SUPPORT, h::OS_SUPPORT_NOT_KNOWN);
                }
                Some(f) => {
                    let v = |x: Option<&str>| x.map_or_else(|| "-".to_string(), ident);
                    let mut line = format!(
                        "{}: {}  {} {}  end={}",
                        h::OS_SUPPORT,
                        ident(&f.status),
                        v(f.os.as_deref()),
                        v(f.release.as_deref()),
                        v(f.deciding_eol())
                    );
                    if let Some(n) = now.and_then(|n| days_left(f, n)) {
                        let _ = write!(line, "  days_left={n}");
                    }
                    if let Some(r) = &f.reason {
                        let _ = write!(line, "  reason={}", ident(r));
                    }
                    let _ = write!(line, "  checked={}", ident(&f.checked));
                    let _ = writeln!(o, "{line}");
                }
            }
        }
    }
    for w in c.warnings.iter().filter(|w| !is_strong(w)) {
        let _ = writeln!(o, "{}", warning_line(w));
    }
    o
}

/// The line of the scanner's crates.io index ([`h::LANG_OSV_INDEX`]).
pub fn lang_osv_index_line(i: &collect_status::LangOsvIndexStatus, now: Option<i64>) -> String {
    let in_place = match (&i.last_written, &i.generated_at, i.records) {
        (Some(w), Some(g), Some(n)) => Some(format!(
            "{}, data from {}, lines={n}",
            time_text(w, now),
            time_text(g, now)
        )),
        _ => None,
    };
    match in_place {
        Some(t) if i.last_result == WRITTEN => format!("{}: written {t}", h::LANG_OSV_INDEX),
        Some(t) => format!(
            "{}: not written ({}); last written {t}",
            h::LANG_OSV_INDEX,
            ident(&i.last_result)
        ),
        None => format!(
            "{}: not written ({})",
            h::LANG_OSV_INDEX,
            ident(&i.last_result)
        ),
    }
}

/// Whether `w` is a strong warning ([`h::COLLECTOR_STRONG_WARNINGS`]).
fn is_strong(w: &CollectorWarning) -> bool {
    h::COLLECTOR_STRONG_WARNINGS.contains(&w.code)
}

/// The collector's strong warnings ([`h::COLLECTOR_STRONG_WARNINGS`]),
/// one line each, printed first (after the planner's), and so left out
/// of [`human`].
pub fn human_first(c: &Collector) -> String {
    let mut o = String::new();
    for w in c.warnings.iter().filter(|w| is_strong(w)) {
        let _ = writeln!(o, "{}", warning_line(w));
    }
    // Why, once: the limit of CVEs one notice may list.
    if c.warnings.iter().any(|w| w.code == KERNEL_NOTICES_SKIPPED) {
        let _ = writeln!(o, "{}", super::texts::kernel_cves_limit());
    }
    o
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
pub(crate) mod tests {
    use super::*;
    use pezate_plan_model::collect_status::{SourceStatus, COLLECT_STATUS_SCHEMA};
    use pezate_plan_model::os_support::{OS_SUPPORT_SCHEMA, SUPPORTED};
    use std::os::unix::fs::PermissionsExt;

    /// 2026-11-24T06:00:00Z.
    fn now() -> i64 {
        utc::parse("2026-11-24T06:00:00Z").unwrap()
    }

    fn source(name: &str) -> SourceStatus {
        SourceStatus {
            source: name.into(),
            last_attempt: "2026-11-24T03:00:00Z".into(),
            last_success: Some("2026-11-24T03:00:00Z".into()),
            last_result: WRITTEN.into(),
            records: Some(7),
            newest_published: Some("2026-11-20".into()),
            fetch_failures: None,
            fetch_last_failure: None,
            osv_upstream_old: None,
            osv_fallback: None,
            last_import: None,
            osv_first_fill: None,
            debian_counts: None,
        }
    }

    pub(crate) fn fixture() -> CollectStatus {
        CollectStatus {
            schema: COLLECT_STATUS_SCHEMA.into(),
            written: "2026-11-24T03:00:00Z".into(),
            sources: vec![source("debian-dsa"), source("ubuntu-usn")],
            os_support: Some(OsSupport {
                schema: OS_SUPPORT_SCHEMA.into(),
                checked: "2026-11-24".into(),
                os: Some("ubuntu".into()),
                release: Some("noble".into()),
                eol: Some("2029-05-31".into()),
                eol_lts: None,
                eol_server: None,
                eol_esm: Some("2034-04-25".into()),
                status: SUPPORTED.into(),
                reason: None,
            }),
            lang_osv_index: None,
            fetch_last_run: None,
        }
    }

    fn codes(s: &CollectStatus) -> Vec<(&'static str, Option<String>, Option<String>)> {
        warnings(s, now())
            .into_iter()
            .map(|w| (w.code, w.source, w.detail))
            .collect()
    }

    fn one(
        code: &'static str,
        src: Option<&str>,
        d: Option<&str>,
    ) -> Vec<(&'static str, Option<String>, Option<String>)> {
        vec![(code, src.map(Into::into), d.map(Into::into))]
    }

    /// The Debian tracker's counts are told under its line, and a feed
    /// with no record says it is not "nothing vulnerable".
    #[test]
    fn debian_counts_are_told() {
        let mut s = fixture();
        let mut e = s.sources[0].clone();
        e.source = collect_status::DEBIAN_FEED.into();
        e.records = Some(0);
        e.newest_published = None;
        e.debian_counts = Some(collect_status::DebianCounts {
            not_fixed: 3,
            not_affected: 4,
            no_dsa: 2,
            postponed: 1,
            ignored: 1,
            undetermined: 1,
            temp: 5,
            ..Default::default()
        });
        s.sources.insert(1, e);
        s.check().unwrap();
        let text = human(&Collector {
            warnings: warnings(&s, now()),
            status: Some(s.clone()),
            now: Some(now()),
        });
        assert!(
            text.contains(&format!(
                "    data: Debian Security Tracker (https://security-tracker.debian.org/tracker/)\n    8 {} (not_fixed=3 no_dsa=2 postponed=1 ignored=1 undetermined=1; not_affected=4 temp=5)\n    {}\n",
                collect_status::DEBIAN_NOT_FIXED,
                collect_status::DEBIAN_NO_FIXED_VERSION
            )),
            "{text}"
        );
        assert!(!text.contains("turned off"), "{text}");
        // The credit once per Debian source line, never for another source.
        assert_eq!(text.matches("Debian Security Tracker").count(), 1, "{text}");
    }

    /// Root turned the Debian tracker off: `status` and `show` say so
    /// explicitly, with the credit, and never that nothing is vulnerable
    /// or that there is no fixed version.
    #[test]
    fn a_debian_source_turned_off_is_told() {
        let mut s = fixture();
        let mut e = s.sources[0].clone();
        e.source = collect_status::DEBIAN_FEED.into();
        e.last_result = collect_status::SOURCE_OFF.into();
        e.records = None;
        e.last_success = None;
        e.newest_published = None;
        s.sources.insert(1, e);
        s.check().unwrap();
        let c = Collector {
            warnings: warnings(&s, now()),
            status: Some(s.clone()),
            now: Some(now()),
        };
        let text = human(&c);
        let off = "the Debian Security Tracker source is turned off (pezate-fetch --debian-tracker off): pezate has no vulnerability data from it, which does not mean that nothing is vulnerable";
        assert_eq!(off, collect_status::DEBIAN_SOURCE_OFF);
        assert!(
            text.contains(&format!(
                "  debian-tracker  last_success=never  result=source_off  records=-\n    data: Debian Security Tracker (https://security-tracker.debian.org/tracker/)\n    {off}\n"
            )),
            "{text}"
        );
        assert!(!text.contains(collect_status::DEBIAN_NO_FIXED_VERSION));
        assert_eq!(
            debian_source_lines(&c),
            format!("data: Debian Security Tracker (https://security-tracker.debian.org/tracker/)\n{off}\n")
        );
        assert_eq!(
            debian_source_json(&c).unwrap(),
            json!({"title": "Debian Security Tracker",
                   "url": "https://security-tracker.debian.org/tracker/", "off": true})
        );
        // On a host without the Debian source: nothing.
        let c = Collector {
            warnings: Vec::new(),
            status: Some(fixture()),
            now: Some(now()),
        };
        assert_eq!(debian_source_lines(&c), "");
        assert!(debian_source_json(&c).is_none());
    }

    /// A status file while the first fill of `ubuntu-usn` goes on: 1,000
    /// of 8,500 records fetched, written at 05:00.
    pub(crate) fn first_fill_fixture() -> CollectStatus {
        let mut s = fixture();
        s.sources.remove(0);
        s.written = "2026-11-24T05:00:00Z".into();
        let e = &mut s.sources[0];
        e.last_attempt = s.written.clone();
        e.last_success = None;
        e.records = None;
        e.newest_published = None;
        e.last_result = "fetch_manifest_incomplete".into();
        e.osv_first_fill = Some(collect_status::FirstFill {
            fetched: 1000,
            listed: 8500,
        });
        s
    }

    #[test]
    fn the_first_fill_warning() {
        let s = first_fill_fixture();
        // In place of feed_never, with the last result as the detail.
        assert_eq!(
            codes(&s),
            one(
                FEED_FIRST_FILL,
                Some("ubuntu-usn"),
                Some("fetch_manifest_incomplete")
            )
        );
        // The progress only: no time for the end.
        let w = &warnings(&s, now())[0];
        assert_eq!(
            w.fill,
            Some(FillProgress {
                fetched: 1000,
                listed: 8500,
            })
        );
        let c = Collector {
            warnings: warnings(&s, now()),
            status: Some(s.clone()),
            now: Some(now()),
        };
        let text = human(&c);
        assert!(
            text.contains(
                "Collector warning: feed_first_fill_in_progress: First fill of the \
                 vulnerability sources: 1000 of 8500 done (ubuntu-usn). The first fill usually \
                 takes 2 to 3 hours (mostly downloading).\n"
            ),
            "{text}"
        );
        assert!(!text.contains("feed_never"), "{text}");
        assert_eq!(
            json_warnings(&c),
            json!([{"code": "feed_first_fill_in_progress", "source": "ubuntu-usn",
                    "detail": "fetch_manifest_incomplete", "fetched": 1000, "listed": 8500,
                    "estimated_end": null}])
        );
        assert!(!text.contains("estimated end"), "{text}");
        assert_eq!(first_fill(&c).len(), 1);
        // Without the progress it is feed_never, as before.
        let mut s = s;
        s.sources[0].osv_first_fill = None;
        assert_eq!(
            codes(&s),
            one(
                FEED_NEVER,
                Some("ubuntu-usn"),
                Some("fetch_manifest_incomplete")
            )
        );
    }

    #[test]
    fn a_fresh_file_has_no_warnings() {
        assert!(codes(&fixture()).is_empty());
    }

    #[test]
    fn each_feed_warning() {
        // feed_stale: just over the threshold, and not at it. The
        // collector ran just now and wrote the feed from an input the
        // fetcher last got that long ago (fetching has failed since):
        // written, but stale, and not collect_failing.
        let mut s = fixture();
        s.sources.truncate(1);
        let recent = utc::format(now() - 60);
        s.written = recent.clone();
        s.sources[0].last_attempt = recent;
        let t = utc::format(now() - FEED_STALE_SECS);
        s.sources[0].last_success = Some(t.clone());
        assert!(codes(&s).is_empty());
        let t = utc::format(now() - FEED_STALE_SECS - 1);
        s.sources[0].last_success = Some(t.clone());
        assert_eq!(codes(&s), one(FEED_STALE, Some("debian-dsa"), Some(&t)));
        // Not vouched fresh this run: the freshness code, carried success.
        s.sources[0].last_result = "fetch_record_mismatch".into();
        assert_eq!(
            codes(&s),
            vec![
                (FEED_STALE, Some("debian-dsa".into()), Some(t)),
                (
                    COLLECT_FAILING,
                    Some("debian-dsa".into()),
                    Some("fetch_record_mismatch".into())
                ),
            ]
        );

        // collector_status_stale: the file itself is old (the fetcher's
        // timer, which starts the collector, stopped), even when every
        // source inside it looked fresh when it was written.
        let mut s = fixture();
        s.sources.truncate(1);
        let t = utc::format(now() - FEED_STALE_SECS);
        s.written = t.clone();
        s.sources[0].last_attempt = t.clone();
        s.sources[0].last_success = Some(t);
        assert!(codes(&s).is_empty());
        let t = utc::format(now() - FEED_STALE_SECS - 1);
        s.written = t.clone();
        s.sources[0].last_attempt = t.clone();
        s.sources[0].last_success = Some(t.clone());
        assert_eq!(
            codes(&s),
            vec![
                (STATUS_STALE, None, Some(t.clone())),
                (FEED_STALE, Some("debian-dsa".into()), Some(t)),
            ]
        );

        // feed_never, with the result code.
        let mut s = fixture();
        s.sources.truncate(1);
        let e = &mut s.sources[0];
        e.last_success = None;
        e.records = None;
        e.newest_published = None;
        e.last_result = "source_missing".into();
        assert_eq!(
            codes(&s),
            one(FEED_NEVER, Some("debian-dsa"), Some("source_missing"))
        );

        // collect_failing: a later failed attempt, with the result code.
        let mut s = fixture();
        s.sources.truncate(1);
        s.sources[0].last_attempt = "2026-11-24T05:00:00Z".into();
        s.sources[0].last_result = "too_deep".into();
        s.written = "2026-11-24T05:00:00Z".into();
        assert_eq!(
            codes(&s),
            one(COLLECT_FAILING, Some("debian-dsa"), Some("too_deep"))
        );

        // feed_data_old: 15 days, not 14.
        let mut s = fixture();
        s.sources.truncate(1);
        s.sources[0].newest_published = Some("2026-11-10".into());
        assert!(codes(&s).is_empty());
        s.sources[0].newest_published = Some("2026-11-09".into());
        assert_eq!(
            codes(&s),
            one(FEED_DATA_OLD, Some("debian-dsa"), Some("2026-11-09"))
        );

        // feed_time_in_future: more than ten minutes ahead.
        let mut s = fixture();
        s.sources.truncate(1);
        let t = utc::format(now() + FUTURE_SLACK_SECS);
        s.sources[0].last_attempt = t.clone();
        s.sources[0].last_success = Some(t.clone());
        s.written = t;
        assert!(codes(&s).is_empty());
        let t = utc::format(now() + FUTURE_SLACK_SECS + 1);
        s.sources[0].last_attempt = t.clone();
        s.sources[0].last_success = Some(t.clone());
        s.written = t.clone();
        assert_eq!(
            codes(&s),
            vec![
                (FEED_TIME_IN_FUTURE, None, Some(t.clone())),
                (FEED_TIME_IN_FUTURE, Some("debian-dsa".into()), Some(t)),
            ]
        );
        let mut s = fixture();
        s.sources.truncate(1);
        s.sources[0].newest_published = Some("2026-11-25".into());
        assert_eq!(
            codes(&s),
            one(FEED_TIME_IN_FUTURE, Some("debian-dsa"), Some("2026-11-25"))
        );
    }

    #[test]
    fn the_name_resolution_hint() {
        let hint = one(
            FETCH_RESOLVE_FAILING,
            Some("debian-dsa"),
            Some("fetch_resolve_failed"),
        );
        let mut s = fixture();
        s.sources.truncate(1);
        let e = &mut s.sources[0];
        // Two failures in a row: told, though the feed is fresh.
        e.fetch_failures = Some(2);
        e.fetch_last_failure = Some("fetch_resolve_failed".into());
        assert_eq!(codes(&s), hint);
        // A single failure: not told.
        s.sources[0].fetch_failures = Some(1);
        assert!(codes(&s).is_empty());
        // A single failure with the feed stale: told.
        let recent = utc::format(now() - 60);
        s.written = recent.clone();
        s.sources[0].last_attempt = recent;
        let t = utc::format(now() - FEED_STALE_SECS - 1);
        s.sources[0].last_success = Some(t.clone());
        assert_eq!(
            codes(&s),
            vec![
                (FEED_STALE, Some("debian-dsa".into()), Some(t.clone())),
                hint[0].clone(),
            ]
        );
        // The name resolved, to a refused address: never told.
        for n in [1, 2, 9] {
            s.sources[0].fetch_failures = Some(n);
            s.sources[0].fetch_last_failure = Some("fetch_address_refused".into());
            assert_eq!(
                codes(&s),
                one(FEED_STALE, Some("debian-dsa"), Some(&t)),
                "{n}"
            );
        }
        // Another failure, many times: not this hint.
        let mut s = fixture();
        s.sources.truncate(1);
        s.sources[0].fetch_failures = Some(5);
        s.sources[0].fetch_last_failure = Some("fetch_timeout".into());
        assert!(codes(&s).is_empty());
        // A success cleared it (the collector writes the count only).
        s.sources[0].fetch_failures = Some(0);
        s.sources[0].fetch_last_failure = None;
        assert!(codes(&s).is_empty());
        // A file from before the fields: no hint.
        s.sources[0].fetch_failures = None;
        assert!(codes(&s).is_empty());
        // The sentence, as shown.
        let mut s = fixture();
        s.sources.truncate(1);
        s.sources[0].fetch_failures = Some(3);
        s.sources[0].fetch_last_failure = Some("fetch_resolve_failed".into());
        let c = Collector {
            warnings: warnings(&s, now()),
            status: Some(s),
            now: Some(now()),
        };
        let t = human(&c);
        assert!(
            t.contains("  result=written  records=7  fetch_failures=3 (fetch_resolve_failed)\n"),
            "{t}"
        );
        assert!(
            t.contains(concat!(
                "Collector warning: fetch_resolve_failing: the fetcher could not resolve ",
                "this source's name. Names may not resolve because the unit's IPAddressDeny= ",
                "blocks the DNS server; see \"Name resolution\" in packaging/README. ",
                "(debian-dsa: fetch_resolve_failed)\n"
            )),
            "{t}"
        );
    }

    #[test]
    fn the_osv_warnings() {
        let mut s = fixture();
        let usn = 1;
        // The index stopped moving: told, with its time.
        s.sources[usn].osv_upstream_old = Some("2026-11-20T06:48:15Z".into());
        assert_eq!(
            codes(&s),
            one(
                OSV_UPSTREAM_OLD,
                Some("ubuntu-usn"),
                Some("2026-11-20T06:48:15Z")
            )
        );
        // And the USN database read instead, for that reason.
        s.sources[usn].osv_fallback = Some("upstream_old".into());
        assert_eq!(
            codes(&s),
            vec![
                (
                    OSV_UPSTREAM_OLD,
                    Some("ubuntu-usn".into()),
                    Some("2026-11-20T06:48:15Z".into())
                ),
                (
                    OSV_FALLBACK_TO_USN,
                    Some("ubuntu-usn".into()),
                    Some("upstream_old".into())
                ),
            ]
        );
        // A fallback alone.
        s.sources[usn].osv_upstream_old = None;
        s.sources[usn].osv_fallback = Some("fetch_manifest_incomplete".into());
        assert_eq!(
            codes(&s),
            one(
                OSV_FALLBACK_TO_USN,
                Some("ubuntu-usn"),
                Some("fetch_manifest_incomplete")
            )
        );
        // Neither (no OSV manifest, or OSV used): nothing.
        assert!(codes(&fixture()).is_empty());
        // The sentences, as shown.
        s.sources[usn].osv_upstream_old = Some("2026-11-20T06:48:15Z".into());
        s.sources[usn].osv_fallback = Some("fetch_file_mismatch".into());
        let c = Collector {
            warnings: warnings(&s, now()),
            status: Some(s),
            now: Some(now()),
        };
        let t = human(&c);
        assert!(
            t.contains(concat!(
                "Collector warning: osv_upstream_old: the Ubuntu OSV index has not changed ",
                "since the time shown, longer than the fetcher's upstream-old-hours; the ",
                "upstream may have stopped. (ubuntu-usn: 2026-11-20T06:48:15Z)\n"
            )),
            "{t}"
        );
        assert!(
            t.contains(concat!(
                "Collector warning: osv_fallback_to_usn: the Ubuntu OSV input was there ",
                "but was not used, for the reason shown; the feed was read from the ",
                "Ubuntu notice database instead. (ubuntu-usn: fetch_file_mismatch)\n"
            )),
            "{t}"
        );
        // In --json, the fields and the warnings.
        let v = json_status(&c);
        assert_eq!(v["sources"][usn]["osv_fallback"], "fetch_file_mismatch");
        assert_eq!(
            v["sources"][usn]["osv_upstream_old"],
            "2026-11-20T06:48:15Z"
        );
        assert!(v["sources"][0].get("osv_fallback").is_none());
        let w = json_warnings(&c);
        assert_eq!(
            w[1],
            json!({"code": "osv_fallback_to_usn", "source": "ubuntu-usn",
                   "detail": "fetch_file_mismatch"})
        );
    }

    #[test]
    fn each_os_support_warning() {
        let edit = |f: fn(&mut OsSupport)| {
            let mut s = fixture();
            if let Some(o) = s.os_support.as_mut() {
                f(o);
            }
            codes(&s)
        };
        assert_eq!(
            edit(|o| {
                o.status = ENDING_SOON.into();
                o.eol = Some("2027-01-31".into());
            }),
            one(OS_SUPPORT_ENDING_SOON, None, Some("2027-01-31"))
        );
        assert_eq!(
            edit(|o| {
                o.status = ENDED.into();
                o.eol = Some("2026-06-30".into());
            }),
            one(OS_SUPPORT_ENDED, None, Some("2026-06-30"))
        );
        // Checked long ago: the end has passed since, and the fact is old.
        assert_eq!(
            edit(|o| {
                o.status = ENDING_SOON.into();
                o.checked = "2026-11-01".into();
                o.eol = Some("2026-11-20".into());
            }),
            vec![
                (OS_SUPPORT_ENDED, None, Some("2026-11-20".into())),
                (OS_SUPPORT_STALE, None, Some("2026-11-01".into())),
            ]
        );
        assert_eq!(
            edit(|o| {
                o.status = UNKNOWN.into();
                o.reason = Some("release_not_listed".into());
            }),
            one(OS_SUPPORT_UNKNOWN, None, Some("release_not_listed"))
        );
        // Two days is not stale; three is.
        assert!(edit(|o| o.checked = "2026-11-22".into()).is_empty());
        assert_eq!(
            edit(|o| o.checked = "2026-11-21".into()),
            one(OS_SUPPORT_STALE, None, Some("2026-11-21"))
        );
        let mut s = fixture();
        s.os_support = None;
        assert_eq!(
            codes(&s),
            one(OS_SUPPORT_UNKNOWN, None, Some("os_support_missing"))
        );
        // Ubuntu: eol_server decides.
        let mut s = fixture();
        if let Some(o) = s.os_support.as_mut() {
            o.eol_server = Some("2026-12-04".into());
        }
        assert_eq!(days_left(s.os_support.as_ref().unwrap(), now()), Some(10));
    }

    #[test]
    fn every_code_has_a_sentence() {
        for code in ALL {
            assert!(
                h::COLLECTOR_WARNINGS.iter().any(|(c, _)| c == code),
                "no sentence for {code}"
            );
        }
        for (i, (code, text)) in h::COLLECTOR_WARNINGS.iter().enumerate() {
            assert!(ALL.contains(code), "{code}");
            assert!(!h::COLLECTOR_WARNINGS[..i].iter().any(|(c, _)| c == code));
            assert!(text.bytes().all(|b| (0x20..0x7f).contains(&b)), "{text}");
            assert_eq!(text.trim(), *text);
        }
        for (i, l) in h::COLLECTOR_STATUS.iter().enumerate() {
            assert!(!h::COLLECTOR_STATUS[..i].contains(l));
            assert!(!h::STATUS.contains(l), "{l}");
            assert!(l.bytes().all(|b| (0x20..0x7f).contains(&b)), "{l}");
        }
    }

    /// A directory under the temporary directory, removed when dropped.
    pub(crate) struct Dir(pub PathBuf);

    impl Dir {
        pub(crate) fn new(tag: &str) -> Dir {
            let p = std::env::temp_dir()
                .join(format!("pezate-cli-collector-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir(&p).unwrap();
            Dir(p)
        }

        /// Write `bytes` as `name`, mode 0644; returns the path and its
        /// owner.
        pub(crate) fn file(&self, name: &str, bytes: &[u8]) -> (PathBuf, u32) {
            let p = self.0.join(name);
            std::fs::write(&p, bytes).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
            let uid = std::fs::metadata(&p).unwrap().uid();
            (p, uid)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn reads_a_good_file() {
        let d = Dir::new("good");
        let (p, uid) = d.file("collect-status.json", &fixture().encode().unwrap());
        assert_eq!(read(&p, uid), Ok(Some(fixture())));
        let c = load_from(&p, Some(uid), Some(now()));
        assert_eq!(c.status, Some(fixture()));
        assert!(c.warnings.is_empty());
    }

    #[test]
    fn refusals() {
        let d = Dir::new("refuse");
        let good = fixture().encode().unwrap();
        let (p, uid) = d.file("collect-status.json", &good);
        let invalid = |c: Collector| {
            assert_eq!(c.status, None);
            assert_eq!(c.warnings.len(), 1);
            assert_eq!(c.warnings[0].code, STATUS_INVALID);
            c.warnings[0].detail.clone().unwrap()
        };

        // Missing.
        let c = load_from(&d.0.join("absent.json"), Some(uid), Some(now()));
        assert_eq!(c.warnings, vec![warn(STATUS_MISSING, None, None)]);
        assert_eq!(c.status, None);
        let c = load_from(&d.0.join("absent.json"), None, Some(now()));
        assert_eq!(c.warnings[0].code, STATUS_MISSING);

        // A symbolic link to a good file.
        let link = d.0.join("link.json");
        std::os::unix::fs::symlink(&p, &link).unwrap();
        assert_eq!(invalid(load_from(&link, Some(uid), Some(now()))), "link");

        // Not owned by the collector, or no collector user.
        let other = uid.wrapping_add(1);
        assert_eq!(
            invalid(load_from(&p, Some(other), Some(now()))),
            "wrong_owner"
        );
        assert_eq!(
            invalid(load_from(&p, None, Some(now()))),
            "no_collector_user"
        );

        // Writable by group, or by others.
        for mode in [0o664, 0o646] {
            let (w, _) = d.file("w.json", &good);
            std::fs::set_permissions(&w, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(
                invalid(load_from(&w, Some(uid), Some(now()))),
                "writable_by_others"
            );
        }

        // Too large.
        let (big, _) = d.file("big.json", &vec![b' '; MAX_COLLECT_STATUS_BYTES + 1]);
        assert_eq!(
            invalid(load_from(&big, Some(uid), Some(now()))),
            "too_large"
        );

        // Not a regular file.
        assert_eq!(
            invalid(load_from(&d.0, Some(uid), Some(now()))),
            "not_regular_file"
        );

        // Invalid contents: the parser's code.
        let (bad, _) = d.file("bad.json", b"{\"schema\":1}");
        assert_eq!(invalid(load_from(&bad, Some(uid), Some(now()))), "bad_json");
        let mut spaced = good.clone();
        spaced.insert(1, b' ');
        let (bad, _) = d.file("spaced.json", &spaced);
        assert_eq!(
            invalid(load_from(&bad, Some(uid), Some(now()))),
            "not_canonical"
        );
        let text = String::from_utf8(good)
            .unwrap()
            .replace("\"records\":7", "\"records\":7,\"cve\":\"CVE-2026-0001\"");
        let (bad, _) = d.file("extra.json", text.as_bytes());
        assert_eq!(invalid(load_from(&bad, Some(uid), Some(now()))), "bad_json");
        // The OSV keys: an unknown reason, a bad time, or on a source
        // without the OSV input, refuses the whole file.
        let good = String::from_utf8(fixture().encode().unwrap()).unwrap();
        let usn = r#""records":7,"source":"ubuntu-usn""#;
        let dsa = r#""records":7,"source":"debian-dsa""#;
        for (name, from, to) in [
            (
                "osv-reason.json",
                usn,
                r#""osv_fallback":"osv_said_so","records":7,"source":"ubuntu-usn""#,
            ),
            (
                "osv-time.json",
                usn,
                r#""osv_upstream_old":"last week","records":7,"source":"ubuntu-usn""#,
            ),
            (
                "osv-other.json",
                dsa,
                r#""osv_fallback":"fetch_file_mismatch","records":7,"source":"debian-dsa""#,
            ),
        ] {
            assert!(good.contains(from));
            let (bad, _) = d.file(name, good.replacen(from, to, 1).as_bytes());
            assert_eq!(
                invalid(load_from(&bad, Some(uid), Some(now()))),
                "bad_collect_status_osv",
                "{name}"
            );
        }
        // A good one reads.
        let (ok, _) = d.file(
            "osv-good.json",
            good.replacen(
                usn,
                r#""osv_fallback":"fetch_file_mismatch","records":7,"source":"ubuntu-usn""#,
                1,
            )
            .as_bytes(),
        );
        let c = load_from(&ok, Some(uid), Some(now()));
        assert_eq!(
            c.warnings,
            vec![warn(
                OSV_FALLBACK_TO_USN,
                Some("ubuntu-usn"),
                Some("fetch_file_mismatch")
            )]
        );
    }

    #[test]
    fn passwd_lookup() {
        let p = "root:x:0:0::/root:/bin/sh\npezate-collect:x:991:991::/:/usr/sbin/nologin\n";
        assert_eq!(uid_of(p, COLLECTOR_USER), Some(991));
        assert_eq!(uid_of(p, "pezate"), None);
        assert_eq!(
            uid_of("pezate-collect:x:abc:1::/:/x\n", COLLECTOR_USER),
            None
        );
    }

    #[test]
    fn json_is_the_file_and_separate_warnings() {
        let mut s = fixture();
        s.sources[1].last_attempt = "2026-11-24T04:00:00Z".into();
        s.sources[1].last_result = "too_deep".into();
        s.written = "2026-11-24T04:00:00Z".into();
        let c = Collector {
            warnings: warnings(&s, now()),
            status: Some(s.clone()),
            now: Some(now()),
        };
        let v = json_status(&c);
        assert_eq!(v["schema"], "pezate-collect-status/1");
        assert_eq!(v["sources"][1]["last_result"], "too_deep");
        assert_eq!(v["os_support"]["status"], "supported");
        assert_eq!(
            serde_json::from_value::<CollectStatus>(v).unwrap(),
            s,
            "the whole file"
        );
        assert_eq!(
            json_warnings(&c),
            json!([{"code": "collect_failing", "source": "ubuntu-usn", "detail": "too_deep"}])
        );
        let none = load_from(Path::new("/nonexistent/collect-status.json"), Some(0), None);
        assert_eq!(json_status(&none), Value::Null);
        assert_eq!(
            json_warnings(&none),
            json!([{"code": "collector_status_missing", "source": null, "detail": null}])
        );
    }

    #[test]
    fn text_section() {
        let c = Collector {
            status: Some(fixture()),
            warnings: vec![],
            now: Some(now()),
        };
        let t = human(&c);
        assert_eq!(
            t,
            concat!(
                "Collector: last run 2026-11-24T03:00:00Z (3h ago)\n",
                "  debian-dsa  last_success=2026-11-24T03:00:00Z (3h ago)  result=written  records=7\n",
                "  ubuntu-usn  last_success=2026-11-24T03:00:00Z (3h ago)  result=written  records=7\n",
                "OS support: supported  ubuntu noble  end=2029-05-31  days_left=919  checked=2026-11-24\n",
            )
        );
        let mut s = fixture();
        s.sources.truncate(1);
        let e = &mut s.sources[0];
        e.last_success = None;
        e.records = None;
        e.newest_published = None;
        e.last_result = "source_missing".into();
        if let Some(o) = s.os_support.as_mut() {
            o.status = UNKNOWN.into();
            o.reason = Some("no_distro_info".into());
        }
        let c = Collector {
            warnings: warnings(&s, now()),
            status: Some(s),
            now: Some(now()),
        };
        let t = human(&c);
        assert!(
            t.contains("  debian-dsa  last_success=never  result=source_missing  records=-\n"),
            "{t}"
        );
        assert!(t.contains("OS support: unknown  ubuntu noble  end=2029-05-31  days_left=919  reason=no_distro_info  checked=2026-11-24\n"), "{t}");
        assert!(
            t.contains("Collector warning: feed_never: this source has never given a feed. (debian-dsa: source_missing)\n"),
            "{t}"
        );
        assert!(
            t.contains("Collector warning: os_support_unknown: the end of security support for this OS release is not known. (no_distro_info)\n"),
            "{t}"
        );
        // Not read, and a refusal.
        let c = Collector {
            status: None,
            warnings: vec![warn(STATUS_INVALID, None, Some("wrong_owner"))],
            now: Some(now()),
        };
        let t = human(&c);
        assert!(t.starts_with("Collector: status file not read\n"), "{t}");
        assert!(
            t.contains("Collector warning: collector_status_invalid: "),
            "{t}"
        );
        assert!(t.ends_with(" (wrong_owner)\n"), "{t}");
        let mut s = fixture();
        s.os_support = None;
        let c = Collector {
            status: Some(s),
            warnings: vec![],
            now: None,
        };
        let t = human(&c);
        assert!(
            t.starts_with("Collector: last run 2026-11-24T03:00:00Z\n"),
            "{t}"
        );
        assert!(t.contains("OS support: not known\n"), "{t}");
    }

    /// `last_import` (when the feed was last written, and the notices
    /// that run skipped with their code) is in the text line and in the
    /// JSON, with the same values; an older file without it shows
    /// neither.
    #[test]
    fn last_import_in_text_and_json() {
        use pezate_plan_model::collect_status::{LastImport, TOO_MANY_CVES};
        let mut s = fixture();
        s.sources[1].last_import = Some(LastImport {
            at: "2026-11-24T03:00:00Z".into(),
            skipped: 17,
            skipped_code: Some(TOO_MANY_CVES.into()),
            kernel_skipped: None,
        });
        s.sources[0].last_import = Some(LastImport {
            at: "2026-11-24T02:00:00Z".into(),
            skipped: 0,
            skipped_code: None,
            kernel_skipped: None,
        });
        // Read back from the bytes the collector writes.
        let s = CollectStatus::parse(&s.encode().unwrap()).unwrap();
        let c = Collector {
            warnings: warnings(&s, now()),
            status: Some(s),
            now: Some(now()),
        };
        let t = human(&c);
        let v = json_status(&c);
        for (i, name) in ["debian-dsa", "ubuntu-usn"].iter().enumerate() {
            let j = &v["sources"][i]["last_import"];
            assert_eq!(v["sources"][i]["source"], *name);
            let at = j["at"].as_str().unwrap();
            let age = age_text(utc::parse(at).unwrap(), now());
            let mut want = format!(
                "  last_import={at} ({age})  skipped={}",
                j["skipped"].as_u64().unwrap()
            );
            if let Some(code) = j["skipped_code"].as_str() {
                want.push_str(&format!(" ({code})"));
            }
            let line = t
                .lines()
                .find(|l| l.starts_with(&format!("  {name}  ")))
                .unwrap();
            assert!(line.contains(&want), "{line} / {want}");
        }
        assert!(t.contains("  ubuntu-usn  last_success=2026-11-24T03:00:00Z (3h ago)  result=written  records=7  last_import=2026-11-24T03:00:00Z (3h ago)  skipped=17 (too_many_cves)\n"), "{t}");
        assert!(t.contains("  debian-dsa  last_success=2026-11-24T03:00:00Z (3h ago)  result=written  records=7  last_import=2026-11-24T02:00:00Z (4h ago)  skipped=0\n"), "{t}");
        assert_eq!(
            v["sources"][1]["last_import"]["skipped_code"],
            "too_many_cves"
        );
        assert_eq!(v["sources"][0]["last_import"]["skipped_code"], Value::Null);
        // An older file: neither form has it.
        let c = Collector {
            status: Some(fixture()),
            warnings: vec![],
            now: Some(now()),
        };
        assert!(!human(&c).contains("last_import"));
        assert!(!human(&c).contains(h::SKIPPED_NOTICES));
        assert!(json_status(&c)["sources"][1].get("last_import").is_none());
    }

    /// Skipped notices: the count on the source line, and one fixed line
    /// after the sources saying where the IDs are; none when nothing was
    /// skipped. The JSON is unchanged.
    #[test]
    fn skipped_notices_say_where_their_ids_are() {
        use pezate_plan_model::collect_status::{LastImport, RECORD_TOO_LARGE};
        let line = "Skipped notices: their IDs are in the collector's journal and in its audit log (event notices_skipped). See: journalctl -u pezated-collect.service, or as root: grep notices_skipped /var/lib/pezate-collect/audit.jsonl\n";
        let build = |a: u64, b: u64| {
            let mut s = fixture();
            for (i, n) in [(0, a), (1, b)] {
                s.sources[i].last_import = Some(LastImport {
                    at: "2026-11-24T03:00:00Z".into(),
                    skipped: n,
                    skipped_code: (n > 0).then(|| RECORD_TOO_LARGE.into()),
                    kernel_skipped: None,
                });
            }
            Collector {
                warnings: vec![],
                status: Some(s),
                now: Some(now()),
            }
        };
        let c = build(2, 5);
        let t = human(&c);
        assert_eq!(t.matches(line).count(), 1, "{t}");
        // Right after the last source line.
        let at = t.find(line).unwrap();
        assert!(t[..at].ends_with("skipped=5 (record_too_large)\n"), "{t}");
        assert!(t[at + line.len()..].starts_with("OS support: "), "{t}");
        assert!(line.is_ascii());
        assert!(!json_status(&c).to_string().contains("Skipped notices"));
        let t = human(&build(0, 0));
        assert!(!t.contains(h::SKIPPED_NOTICES), "{t}");
    }

    #[test]
    fn ages() {
        assert_eq!(age_text(0, 59), "0m ago");
        assert_eq!(age_text(0, 3599), "59m ago");
        assert_eq!(age_text(0, 3600), "1h ago");
        assert_eq!(age_text(0, 47 * 3600), "47h ago");
        assert_eq!(age_text(0, 2 * 86_400), "2d ago");
        assert_eq!(age_text(10, 0), "in the future");
    }

    /// Skipped kernel notices: a strong warning printed first (by
    /// [`human_first`]), not in the collector section, with the source
    /// and the number; in the JSON as `kernel_notices_skipped`. None
    /// without `kernel_skipped`.
    #[test]
    fn skipped_kernel_notices_are_a_strong_warning() {
        use pezate_plan_model::collect_status::{LastImport, TOO_MANY_CVES};
        let mut s = fixture();
        s.sources[1].last_import = Some(LastImport {
            at: "2026-11-24T03:00:00Z".into(),
            skipped: 3,
            skipped_code: Some(TOO_MANY_CVES.into()),
            kernel_skipped: Some(2),
        });
        let s = CollectStatus::parse(&s.encode().unwrap()).unwrap();
        let c = Collector {
            warnings: warnings(&s, now()),
            status: Some(s),
            now: Some(now()),
        };
        let w: Vec<&CollectorWarning> = c
            .warnings
            .iter()
            .filter(|w| w.code == KERNEL_NOTICES_SKIPPED)
            .collect();
        assert_eq!(w.len(), 1);
        assert_eq!(w[0].source.as_deref(), Some("ubuntu-usn"));
        assert_eq!(w[0].detail.as_deref(), Some("2"));
        let first = human_first(&c);
        assert_eq!(
            first,
            format!(
                "Collector warning: kernel_notices_skipped: {} (ubuntu-usn: 2)\n\
                 pezate skipped the kernel's security notices this time because they list \
                 more CVEs than pezate reads at once (1024), so plans may miss kernel \
                 fixes; check your distribution's security notices for the kernel.\n",
                h::KERNEL_NOTICES_SKIPPED
            )
        );
        assert!(first.contains(h::SKIPPED_NOTICES_WHERE), "{first}");
        let rest = human(&c);
        assert!(!rest.contains("kernel_notices_skipped"), "{rest}");
        // The usual line still says where the IDs are.
        assert!(rest.contains(h::SKIPPED_NOTICES), "{rest}");
        let j = json_warnings(&c);
        assert!(
            j.as_array().unwrap().contains(&json!({
                "code": "kernel_notices_skipped", "source": "ubuntu-usn", "detail": "2"
            })),
            "{j}"
        );
        assert_eq!(
            json_status(&c)["sources"][1]["last_import"]["kernel_skipped"],
            2
        );
        // Skipped notices that are not the kernel's: no strong warning.
        let mut s = fixture();
        s.sources[1].last_import = Some(LastImport {
            at: "2026-11-24T03:00:00Z".into(),
            skipped: 3,
            skipped_code: Some(TOO_MANY_CVES.into()),
            kernel_skipped: None,
        });
        let c = Collector {
            warnings: warnings(&s, now()),
            status: Some(s),
            now: Some(now()),
        };
        assert!(human_first(&c).is_empty());
        assert!(c.warnings.iter().all(|w| w.code != KERNEL_NOTICES_SKIPPED));
    }

    /// A status file whose crates.io index has `generated_at` `g`,
    /// written by the collector's run at the file's time.
    fn with_lang_index(result: &str, g: Option<&str>) -> CollectStatus {
        let mut s = fixture();
        s.lang_osv_index = Some(collect_status::LangOsvIndexStatus {
            last_attempt: s.written.clone(),
            last_result: result.into(),
            last_written: g.map(|_| s.written.clone()),
            records: g.map(|_| 42),
            generated_at: g.map(str::to_string),
            fetch_failures: None,
            fetch_last_failure: None,
        });
        s
    }

    fn section_of(s: CollectStatus) -> Collector {
        Collector {
            warnings: warnings(&s, now()),
            status: Some(s),
            now: Some(now()),
        }
    }

    #[test]
    fn the_stale_limit_is_the_scanners() {
        assert_eq!(
            collect_status::LANG_OSV_INDEX_STALE_SECS,
            pezated_scan::osvindex::MAX_INDEX_AGE_SECS
        );
        assert_eq!(
            collect_status::LANG_OSV_INDEX_FUTURE_SECS,
            pezated_scan::osvindex::MAX_INDEX_FUTURE_SECS
        );
    }

    /// The crates.io index line and its hint: fresh, at exactly seven
    /// days, at seven days and one second, refused with an older index in
    /// place or none, and absent.
    #[test]
    fn the_language_index_line_and_its_hint() {
        // Fresh: the line, no hint.
        let c = section_of(with_lang_index(WRITTEN, Some("2026-11-24T02:00:00Z")));
        assert!(c.warnings.is_empty(), "{:?}", c.warnings);
        let t = human(&c);
        assert!(
            t.contains(concat!(
                "  ubuntu-usn  last_success=2026-11-24T03:00:00Z (3h ago)  result=written  records=7\n",
                "Language index (crates.io): written 2026-11-24T03:00:00Z (3h ago), ",
                "data from 2026-11-24T02:00:00Z (4h ago), lines=42\n",
                "OS support: "
            )),
            "{t}"
        );
        // Seven days exactly: still fresh, as for the scanner.
        let c = section_of(with_lang_index(WRITTEN, Some("2026-11-17T06:00:00Z")));
        assert!(c.warnings.is_empty(), "{:?}", c.warnings);
        // Seven days and one second: the hint, with the time.
        let c = section_of(with_lang_index(WRITTEN, Some("2026-11-17T05:59:59Z")));
        assert_eq!(
            codes(c.status.as_ref().unwrap()),
            one(
                LANG_OSV_INDEX_STALE,
                Some("crates-io-osv"),
                Some("2026-11-17T05:59:59Z")
            )
        );
        let t = human(&c);
        assert!(
            t.contains("data from 2026-11-17T05:59:59Z (7d ago), lines=42\n"),
            "{t}"
        );
        assert!(
            t.ends_with(&format!(
                "Collector warning: lang_osv_index_stale: {} (crates-io-osv: 2026-11-17T05:59:59Z)\n",
                h::LANG_OSV_INDEX_STALE
            )),
            "{t}"
        );
        assert_eq!(
            json_warnings(&c),
            json!([{"code": "lang_osv_index_stale", "source": "crates-io-osv",
                    "detail": "2026-11-17T05:59:59Z"}])
        );
        // The screen counts lines, not records or advisories.
        assert!(!t.contains("records=42"), "{t}");
        // The JSON has the entry as the file holds it: the field keeps the
        // name `records`, for compatibility.
        assert_eq!(
            json_status(&c)["lang_osv_index"],
            json!({"last_attempt": "2026-11-24T03:00:00Z", "last_result": "written",
                   "last_written": "2026-11-24T03:00:00Z", "records": 42,
                   "generated_at": "2026-11-17T05:59:59Z"})
        );
        // Refused with an older index in place: the code, then that index,
        // still aged by its own time.
        let c = section_of(with_lang_index(
            "fetch_manifest_incomplete",
            Some("2026-11-10T00:00:00Z"),
        ));
        let t = human(&c);
        assert!(
            t.contains(concat!(
                "Language index (crates.io): not written (fetch_manifest_incomplete); ",
                "last written 2026-11-24T03:00:00Z (3h ago), ",
                "data from 2026-11-10T00:00:00Z (14d ago), lines=42\n"
            )),
            "{t}"
        );
        assert!(
            t.contains("Collector warning: lang_osv_index_stale: "),
            "{t}"
        );
        // Refused and never written: the code alone, no hint.
        let c = section_of(with_lang_index("lang_osv_no_records", None));
        assert!(c.warnings.is_empty(), "{:?}", c.warnings);
        assert!(
            human(&c).contains("Language index (crates.io): not written (lang_osv_no_records)\n"),
            "{}",
            human(&c)
        );
        // Absent (no crates.io input on this host): no line, no hint, and
        // null in the JSON.
        let c = section_of(fixture());
        assert!(c.warnings.is_empty());
        assert!(!human(&c).contains(h::LANG_OSV_INDEX));
        assert_eq!(json_status(&c)["lang_osv_index"], Value::Null);
        // A time ahead of the clock is told as for the sources.
        let mut s = with_lang_index(WRITTEN, Some("2026-11-24T03:00:00Z"));
        s.written = "2026-11-25T00:00:00Z".into();
        if let Some(i) = s.lang_osv_index.as_mut() {
            i.last_attempt = s.written.clone();
            i.last_written = Some(s.written.clone());
        }
        let w = warnings(&s, now());
        assert!(w.contains(&warn(
            FEED_TIME_IN_FUTURE,
            Some("crates-io-osv"),
            Some("2026-11-25T00:00:00Z")
        )));
        // Every text is printable ASCII.
        for t in [h::LANG_OSV_INDEX, h::LANG_OSV_INDEX_STALE] {
            assert!(t.bytes().all(|b| (0x20..0x7f).contains(&b)), "{t}");
        }
    }

    /// A file written before `lang_osv_index` existed still reads, with
    /// none, and a file with it reads through the strict reader.
    #[test]
    fn old_files_without_the_language_index_still_read() {
        let d = Dir::new("lang-old");
        let old = concat!(
            r#"{"os_support":null,"schema":"pezate-collect-status/1","sources":[{"#,
            r#""last_attempt":"2026-11-24T03:00:00Z","last_result":"written","#,
            r#""last_success":"2026-11-24T03:00:00Z","newest_published":"2026-11-20","#,
            r#""records":7,"source":"ubuntu-usn"}],"written":"2026-11-24T03:00:00Z"}"#
        );
        let (p, uid) = d.file("collect-status.json", old.as_bytes());
        let c = load_from(&p, Some(uid), Some(now()));
        assert_eq!(c.status.as_ref().unwrap().lang_osv_index, None);
        assert!(!human(&c).contains(h::LANG_OSV_INDEX));
        let s = with_lang_index(WRITTEN, Some("2026-11-24T02:00:00Z"));
        let (p, uid) = d.file("collect-status.json", &s.encode().unwrap());
        assert_eq!(load_from(&p, Some(uid), Some(now())).status, Some(s));
    }
}

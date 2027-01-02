// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The status file `collect-status.json` (`pezate-collect-status/1`, see
//! [`pezate_plan_model::collect_status`]).
//!
//! At the end of every run, success or refusal, after the feeds and the
//! OS support fact, the collector writes one small file into its status
//! directory (default `/var/lib/pezate-collect/status`, mode 0755), with
//! mode [`STATUS_MODE`] (0644), atomically ([`crate::write`]). Anyone on
//! the host may read it, so that `pezate status` (run by an operator who
//! cannot read the feeds) can say that the feeds are old or that OS
//! support is ending. So it holds only times, counts, result codes,
//! dates and the support status: never a CVE id, an advisory id or a
//! package name.
//!
//! `last_success` is the time the fetcher last got the source (a 200 or
//! a 304) as vouched for by its state file and record
//! ([`crate::freshness`]), never the time of the collector's run: the
//! collector also runs after a failed fetch and reads the old input
//! again. A source refused, not written, or not vouched fresh in this run
//! keeps `last_success`, `records` and `newest_published` from the
//! previous status file, which is read strictly ([`read_previous`]). A previous file that cannot be
//! used never fails the run: the collector starts afresh and logs
//! `collect_status_reset` with a code.
//!
//! Each source also carries the fetcher's view of it, read from the
//! fetcher's state file in the same run: `fetch_failures` (failures in a
//! row) and `fetch_last_failure` (the code of the last one, from the
//! fetcher's fixed set). Both are left out when the state file is
//! missing or unusable (it is read strictly, [`crate::fetch_files`]) or
//! has no row for the source, and the code is left out after a success.
//! They are never carried from the previous status file: they say what
//! the fetcher holds now. The row is that of the input the feed was read
//! from, or, when the fetcher has none for it (or the run failed before
//! choosing one), of the first of the feed's inputs that has one. The
//! `lang_osv_index` entry carries the same two keys for `crates-io-osv`,
//! which has no source entry.
//!
//! The feed `ubuntu-usn` also carries what this run found of its OSV
//! input ([`OsvNote`], from [`crate::collect::Ran::osv_note`]):
//! `osv_upstream_old`, the OSV index's newest time when the index has
//! stopped moving, and `osv_fallback`, why the USN database was read
//! instead of an OSV input that was there; and `osv_first_fill`, how far
//! the first fill of the OSV input has got (records fetched out of those
//! the index lists) while its manifest is not complete and the feed has
//! never been written. They are left out otherwise, and never carried
//! from the previous file either.
//!
//! Each source also carries `last_import` (from [`next`]): when the
//! collector last wrote its feed, and how many notices that run skipped
//! as `too_many_cves` (a notice that lists more CVEs than a feed record
//! may hold is left out and the rest of the source is used), with the
//! code, and `kernel_skipped`, how many of them are for a Linux kernel
//! package (left out when none; [`crate::usn::is_kernel_package`]). Only
//! the counts and the code are here; the ids are in the audit log and
//! the journal. It is carried from the previous file when the
//! feed is not written.
//!
//! A missing status directory never fails the run either. It is made by
//! `systemd-tmpfiles --create` in the package's postinst, but dpkg
//! unpacks the new binary before postinst runs, and the hourly timer may
//! start a run in between. When looking up the directory fails with
//! ENOENT, the collector writes nothing, logs `collect_status_skipped`
//! with the directory and the code [`STATUS_DIR_MISSING`], and leaves the
//! exit status to the rest of the run. Anything else is still a failure
//! (`feed_failed` with the source `collect-status`, exit status 1): a
//! status path that exists but is not a directory (a symlink included),
//! or a write that fails for any other reason.
//!
//! The feed `debian-tracker` also carries `debian_counts`: what the
//! last file imported held for the host's release and did not give
//! records (not fixed, no DSA, postponed, ignored, undetermined, not
//! affected, and the issues with no CVE id), as counts only. With them
//! a feed with few or no records never reads as nothing vulnerable. They
//! are carried from the previous file when the feed is not written.
//!
//! The file also carries `fetch_last_run` ([`fetch_last_run`]): the
//! fetcher's last run as its state file held it in this run, its start
//! and how many sources were due in it. Left out when that file is
//! missing or unusable or has none; never carried from the previous file.
//!
//! The file also carries `lang_osv_index` (from [`next`], with
//! [`OsvNote::lang_index`]): what this run did with the scanner's index
//! of the crates.io ecosystem. Written: the run's time, the index's
//! record count and its `generated_at`. Refused: the code, with the
//! values of the last index written carried from the previous file (the
//! old index stays in place). No input (the step was skipped): the
//! previous file's entry as it was, or none.
//!
//! TODO: the CLI reader is next (`pezate status` reads this file
//! as strictly as [`read_previous`] does and warns about old feeds and
//! OS support).

use std::fs;
use std::io::{ErrorKind, Read};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use pezate_plan_model::collect_status::{
    is_fetch_failure, is_osv_fallback_reason, is_result, is_time, CollectStatus, DebianCounts,
    FetchLastRun, FirstFill, LangOsvIndexStatus, LastImport, SourceStatus, COLLECT_STATUS_FILE,
    COLLECT_STATUS_SCHEMA, DEBIAN_FEED, LANG_OSV_INPUT, MAX_COLLECT_STATUS_BYTES, MAX_FETCH_DUE,
    MAX_STATUS_RECORDS, OSV_FEED, UPSTREAM_OLD, WRITTEN,
};
use pezate_plan_model::os_support::OsSupport;

use crate::collect::{LangOsvIndex, Outcome};
use crate::fetch_files::{SourceState, State};
use crate::freshness::{Fresh, FETCH_NO_SUCCESS, FETCH_TIME_FUTURE};

/// Default status directory.
pub const STATUS_DIR: &str = "/var/lib/pezate-collect/status";
/// `code` of `collect_status_skipped`: the status directory does not
/// exist.
pub const STATUS_DIR_MISSING: &str = "status_dir_missing";
/// Mode of the status file: readable by anyone, written by the collector.
pub const STATUS_MODE: u32 = 0o644;
/// `last_result` for a code that is not a valid result code (never
/// expected: every code of this crate is one).
pub const OTHER_FAILURE: &str = "other_failure";

/// Read the previous status file in `dir`, strictly: a regular file (not
/// a symlink), owned by `uid`, not writable by group or others, at most
/// [`MAX_COLLECT_STATUS_BYTES`], valid ([`CollectStatus::parse`]) and not
/// written after `now`. `Ok(None)` when there is none (a first run).
/// `Err` is a stable code: `status_unreadable`, `status_not_file`,
/// `status_wrong_owner`, `status_writable`, `status_too_large`,
/// `status_replaced`, `status_from_future`, or the parse error's code.
pub fn read_previous(
    dir: &Path,
    uid: u32,
    now: &str,
) -> Result<Option<CollectStatus>, &'static str> {
    let path = dir.join(COLLECT_STATUS_FILE);
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("status_unreadable"),
    };
    let check = |m: &fs::Metadata| {
        if !m.file_type().is_file() {
            Err("status_not_file")
        } else if m.uid() != uid {
            Err("status_wrong_owner")
        } else if m.mode() & 0o022 != 0 {
            Err("status_writable")
        } else if m.len() > MAX_COLLECT_STATUS_BYTES as u64 {
            Err("status_too_large")
        } else {
            Ok(())
        }
    };
    check(&meta)?;
    let file = fs::File::open(&path).map_err(|_| "status_unreadable")?;
    let opened = file.metadata().map_err(|_| "status_unreadable")?;
    // The name may have been replaced between the two looks.
    if (opened.dev(), opened.ino()) != (meta.dev(), meta.ino()) {
        return Err("status_replaced");
    }
    check(&opened)?;
    let mut bytes = Vec::new();
    file.take(MAX_COLLECT_STATUS_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "status_unreadable")?;
    let status = CollectStatus::parse(&bytes).map_err(|e| e.code)?;
    if status.written.as_str() > now {
        return Err("status_from_future");
    }
    Ok(Some(status))
}

/// What one run found of the OSV input of the feed `ubuntu-usn`, for
/// the status file ([`next`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OsvNote {
    /// The manifest's `index_modified` (RFC 3339) when the index has
    /// stopped moving ([`crate::collect::UpstreamOld`]).
    pub upstream_old: Option<String>,
    /// Why the USN database was read instead of an OSV input that was
    /// there ([`crate::collect::Ran::fallback`]).
    pub fallback: Option<&'static str>,
    /// How far the first fill of the OSV input has got, while its
    /// manifest is not complete ([`crate::collect::Ran::first_fill`]).
    pub first_fill: Option<FirstFill>,
    /// What the run did with the scanner's crates.io index
    /// ([`crate::collect::run_lang_osv`]); `None` when it found no input.
    pub lang_index: Option<LangOsvIndex>,
    /// What the Debian tracker's file held and did not give records,
    /// when its feed was written in this run ([`crate::collect::Ran::debian`]).
    pub debian: Option<DebianCounts>,
}

/// The status after a run at `now`: one entry per source in `outcomes`,
/// sorted by name.
///
/// A written source that is fresh (its entry in `fresh` is `Ok`, see
/// [`crate::freshness`]) has `last_result` `written`, `last_success` the
/// fetcher's last success (never the time of this run), its record count
/// and its newest advisory date for the host's release (the release in
/// `fact`). A written source that is not fresh (an `Err` in `fresh`, or
/// no entry) has the freshness code as `last_result` and is otherwise
/// like a refused one: re-reading an old input never moves
/// `last_success`. A refused or failed source keeps `last_success`,
/// `records` and `newest_published` from its entry in `previous`, if
/// any, and has its code as `last_result`.
///
/// Every source whose feed was written in this run, fresh or not, has
/// `last_import` at `now` with the number of notices skipped
/// ([`crate::usn::Skipped`], and the OSV records not fetched for their
/// size, [`crate::osv::TooLarge`]) and their code (`record_too_large`
/// first when there are any); any other source keeps the
/// one of its entry in `previous`, if any.
///
/// The feed `ubuntu-usn` has `osv_upstream_old` and `osv_fallback` from
/// `osv`, checked again so that the file written is always valid: the
/// time is written as `YYYY-MM-DDTHH:MM:SSZ` and left out when it is not
/// one or is after `now`; the reason is left out when it is not known,
/// or is `upstream_old` without the time.
///
/// Every source has `fetch_failures` and `fetch_last_failure` from its
/// row in `fetch`, the fetcher's state as read in this run (`None` when
/// it is missing or unusable), or neither when there is no row. The row
/// is the one of the input the feed was written from in this run (such
/// as `ubuntu-osv`), or the one of the input a refusal is about (with
/// the USN database off, the OSV input's), or else the one of the
/// source's own name; when that input has no row, the one of the first
/// of the feed's other inputs that has one ([`fetch_row`]).
///
/// `lang_osv_index` is from `osv.lang_index` ([`lang_osv_index`]), with
/// `fetch_failures` and `fetch_last_failure` from the row of
/// `crates-io-osv` in `fetch` in the same way (neither when there is no
/// row, and never from `previous`).
///
/// The feed `debian-tracker` has `debian_counts` from `osv.debian` when
/// its feed was written in this run, and else from its entry in
/// `previous` (the feed in place is that run's), or none.
pub fn next(
    previous: Option<&CollectStatus>,
    now: &str,
    outcomes: &[Outcome],
    fresh: &[Fresh],
    fact: Option<&OsSupport>,
    fetch: Option<&State>,
    osv: &OsvNote,
) -> CollectStatus {
    let release = fact.and_then(|f| f.release.as_deref());
    let carried = |source: &str, code: &str| {
        let before = previous
            .and_then(|p| p.source(source))
            .filter(|p| p.last_success.is_some());
        SourceStatus {
            source: source.to_string(),
            last_attempt: now.to_string(),
            last_success: before.and_then(|p| p.last_success.clone()),
            last_result: if is_result(code) && code != WRITTEN {
                code.to_string()
            } else {
                OTHER_FAILURE.to_string()
            },
            records: before.and_then(|p| p.records),
            newest_published: before.and_then(|p| p.newest_published.clone()),
            fetch_failures: None,
            fetch_last_failure: None,
            osv_upstream_old: None,
            osv_fallback: None,
            last_import: None,
            osv_first_fill: None,
            debian_counts: None,
        }
    };
    let mut sources: Vec<SourceStatus> = outcomes
        .iter()
        .map(|o| match o {
            Outcome::Written {
                source,
                records,
                newest_published,
                ..
            } => {
                let ok = match fresh.iter().find(|(s, _)| s == source).map(|(_, f)| f) {
                    Some(Ok(t)) if is_time(t) && t.as_str() <= now => t.clone(),
                    Some(Ok(_)) => return carried(source, FETCH_TIME_FUTURE),
                    Some(Err(e)) => return carried(source, e.code),
                    None => return carried(source, FETCH_NO_SUCCESS),
                };
                SourceStatus {
                    source: (*source).to_string(),
                    last_attempt: now.to_string(),
                    last_success: Some(ok),
                    last_result: WRITTEN.to_string(),
                    records: Some(
                        u64::try_from(*records)
                            .unwrap_or(MAX_STATUS_RECORDS)
                            .min(MAX_STATUS_RECORDS),
                    ),
                    newest_published: release.and_then(|r| newest_published.get(r)).cloned(),
                    fetch_failures: None,
                    fetch_last_failure: None,
                    osv_upstream_old: None,
                    osv_fallback: None,
                    last_import: None,
                    osv_first_fill: None,
                    debian_counts: None,
                }
            }
            Outcome::Refused { source, code, .. } | Outcome::Failed { source, code } => {
                carried(source, code)
            }
        })
        .collect();
    sources.sort_by(|a, b| a.source.cmp(&b.source));
    sources.dedup_by(|a, b| a.source == b.source);
    for s in &mut sources {
        // The fetcher's row of the input the feed was written from (an
        // OSV input has its own name), or else of the feed's own name.
        let used = outcomes
            .iter()
            .find_map(|o| match o {
                Outcome::Written { source, input, .. } | Outcome::Refused { source, input, .. }
                    if *source == s.source =>
                {
                    Some(*input)
                }
                _ => None,
            })
            .unwrap_or(s.source.as_str());
        let row = fetch.and_then(|f| fetch_row(f, &s.source, used));
        s.last_import = last_import(previous, now, outcomes, &s.source);
        if s.source == DEBIAN_FEED {
            // Of the feed in place: this run's when it wrote it, else
            // the previous file's.
            let written = outcomes
                .iter()
                .any(|o| matches!(o, Outcome::Written { source, .. } if *source == DEBIAN_FEED));
            s.debian_counts = if written {
                osv.debian
            } else {
                previous
                    .and_then(|p| p.source(DEBIAN_FEED))
                    .and_then(|p| p.debian_counts)
            };
        }
        if let Some(row) = row {
            (s.fetch_failures, s.fetch_last_failure) = fetch_view(row);
        }
        if s.source == OSV_FEED {
            s.osv_upstream_old = osv
                .upstream_old
                .as_deref()
                .and_then(|t| crate::time::parse_rfc3339_utc(t.as_bytes()))
                .and_then(|(secs, _)| i64::try_from(secs).ok())
                .map(crate::time::format_time)
                .filter(|t| is_time(t) && t.as_str() <= now);
            s.osv_fallback = osv
                .fallback
                .filter(|r| {
                    is_osv_fallback_reason(r)
                        && (*r != UPSTREAM_OLD || s.osv_upstream_old.is_some())
                })
                .map(str::to_string);
            // Only while the feed has never been written: once it has,
            // the feed in use is a whole one and the usual warnings say
            // how old it is.
            s.osv_first_fill = osv.first_fill.filter(|f| {
                s.last_success.is_none() && f.fetched <= f.listed && f.listed <= MAX_STATUS_RECORDS
            });
        }
    }
    // The language index has no source entry: the fetcher's view of its
    // input is on its own entry, from this run's state only (never the
    // previous file's).
    let lang_osv_index = lang_osv_index(previous, now, osv.lang_index.as_ref()).map(|mut l| {
        (l.fetch_failures, l.fetch_last_failure) = fetch
            .and_then(|f| f.sources.get(LANG_OSV_INPUT))
            .map_or((None, None), fetch_view);
        l
    });
    CollectStatus {
        schema: COLLECT_STATUS_SCHEMA.to_string(),
        written: now.to_string(),
        sources,
        os_support: fact.cloned(),
        lang_osv_index,
        fetch_last_run: fetch_last_run(fetch, now),
    }
}

/// The fetcher's row in `fetch` for the feed `feed` whose run used the
/// input `used` ([`next`]): the row of `used`, or, when it has none, of
/// the first of the feed's inputs ([`crate::collect::INPUTS`]) that has
/// one. A feed read from an input the fetcher does not fetch (a USN
/// database put there by hand, say) so still shows why fetching the
/// feed's other input fails. `None` when no input of the feed has a row.
fn fetch_row<'a>(fetch: &'a State, feed: &str, used: &str) -> Option<&'a SourceState> {
    fetch.sources.get(used).or_else(|| {
        crate::collect::INPUTS
            .iter()
            .filter(|(f, ..)| *f == feed)
            .find_map(|(_, input, ..)| fetch.sources.get(*input))
    })
}

/// `fetch_failures` and `fetch_last_failure` from a fetcher's row: the
/// code only while failing. The reader has checked the code; checked
/// again so that the file written is always valid.
fn fetch_view(row: &SourceState) -> (Option<u32>, Option<String>) {
    (
        Some(row.failures),
        row.last_failure
            .clone()
            .filter(|c| row.failures > 0 && is_fetch_failure(c)),
    )
}

/// The `fetch_last_run` of a run at `now`: the fetcher's `last_run` from
/// `fetch`, its state as read in this run, with `started` as
/// `YYYY-MM-DDTHH:MM:SSZ`. `None` when the state is missing or unusable,
/// has no `last_run`, or its start is after `now`, a count is over
/// [`MAX_FETCH_DUE`] or the code is not a fetcher's code given with a
/// `failing` (checked again so that the file written is always valid).
/// Never carried from the previous file.
pub fn fetch_last_run(fetch: Option<&State>, now: &str) -> Option<FetchLastRun> {
    let r = fetch?.last_run.as_ref()?;
    let started = crate::time::format_time(i64::try_from(r.started).ok()?);
    let code_ok = r
        .failing_code
        .as_deref()
        .is_none_or(|c| is_fetch_failure(c) && r.failing > 0);
    (is_time(&started)
        && started.as_str() <= now
        && r.due <= MAX_FETCH_DUE
        && r.failing <= MAX_FETCH_DUE
        && code_ok)
        .then(|| FetchLastRun {
            started,
            due: r.due,
            failing: r.failing,
            failing_code: r.failing_code.clone(),
        })
}

/// The `lang_osv_index` after a run at `now` that did `ran` with the
/// scanner's crates.io index ([`next`]).
///
/// - Written: `last_result` `written`, `last_written` `now`, its record
///   count and its `generated_at` (never after `now`).
/// - Refused: the code as `last_result` (`other_failure` when it is not
///   a result code), and `last_written`, `records` and `generated_at`
///   of the previous file's entry, if any: the old index stays.
/// - No input (`None`): the previous file's entry as it was, or none.
pub fn lang_osv_index(
    previous: Option<&CollectStatus>,
    now: &str,
    ran: Option<&LangOsvIndex>,
) -> Option<LangOsvIndexStatus> {
    let before = previous.and_then(|p| p.lang_osv_index.as_ref());
    let carried = |code: &str| LangOsvIndexStatus {
        last_attempt: now.to_string(),
        last_result: if is_result(code) && code != WRITTEN {
            code.to_string()
        } else {
            OTHER_FAILURE.to_string()
        },
        last_written: before.and_then(|b| b.last_written.clone()),
        records: before.and_then(|b| b.records),
        generated_at: before.and_then(|b| b.generated_at.clone()),
        fetch_failures: None,
        fetch_last_failure: None,
    };
    let Some(ran) = ran else {
        return before.cloned();
    };
    match ran {
        LangOsvIndex::Written {
            lines,
            generated_at,
            ..
        } => {
            if !is_time(generated_at) {
                // Never expected: the index was checked before it was
                // written.
                return Some(carried(OTHER_FAILURE));
            }
            Some(LangOsvIndexStatus {
                last_attempt: now.to_string(),
                last_result: WRITTEN.to_string(),
                last_written: Some(now.to_string()),
                records: Some((*lines).min(MAX_STATUS_RECORDS)),
                // A time a little ahead is taken as now (freshness).
                generated_at: Some(generated_at.as_str().min(now).to_string()),
                fetch_failures: None,
                fetch_last_failure: None,
            })
        }
        LangOsvIndex::Refused { code } => Some(carried(code)),
    }
}

/// The `last_import` of `source` after this run ([`next`]).
fn last_import(
    previous: Option<&CollectStatus>,
    now: &str,
    outcomes: &[Outcome],
    source: &str,
) -> Option<LastImport> {
    let written = outcomes.iter().find_map(|o| match o {
        Outcome::Written {
            source: s,
            skipped,
            too_large,
            ..
        } if *s == source => Some((skipped, too_large)),
        _ => None,
    });
    match written {
        Some((skipped, too_large)) => Some(LastImport {
            at: now.to_string(),
            skipped: u64::try_from(skipped.count.saturating_add(too_large.count))
                .unwrap_or(MAX_STATUS_RECORDS)
                .min(MAX_STATUS_RECORDS),
            // Over the cap first: it may hide a kernel notice.
            skipped_code: if too_large.count > 0 {
                Some(crate::osv::RECORD_TOO_LARGE.to_string())
            } else {
                skipped.code().map(str::to_string)
            },
            // Only the notices read can be told apart; at most `skipped`.
            kernel_skipped: u64::try_from(skipped.kernel)
                .ok()
                .filter(|k| *k > 0)
                .map(|k| k.min(MAX_STATUS_RECORDS)),
        }),
        None => previous
            .and_then(|p| p.source(source))
            .and_then(|p| p.last_import.clone()),
    }
}

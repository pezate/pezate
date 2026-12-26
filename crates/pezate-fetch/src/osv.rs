// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Fetching an OSV source ([`crate::sources::Osv`]): its index, then the
//! records that changed, one by one, into the source's directory, with a
//! manifest ([`crate::manifest`]) and a record ([`crate::record`]) that
//! names the manifest.
//!
//! One attempt:
//!
//! 1. The source's directory (`input/ubuntu-osv/`, `input/crates-io-osv/`) must exist, made by
//!    tmpfiles: a real directory owned by the fetcher, not writable by
//!    group or others. The fetcher never makes it (`fetch_dir_missing`,
//!    `fetch_dir_refused`; failures on this host).
//! 2. The manifest is read strictly; one that cannot be used is logged
//!    (`fetch_manifest_reset`) and the attempt starts from an empty one.
//!    A `pezate-fetch-manifest/1` manifest is used as it is, and written
//!    again as `/2` (nothing is fetched again for that). A record listed
//!    but missing on disk, or of another size, is fetched again. When the
//!    manifest was read, every `<ID>.json` in the directory that it does
//!    not list (a regular file of the fetcher's, left by an attempt that
//!    stopped between a file and the manifest) is removed. Whether the
//!    manifest was read or not, every `.<ID>.json.tmp` (a regular file of
//!    the fetcher's, left by an attempt that was killed while it wrote a
//!    record) is removed too; no other name is touched (`swept` in
//!    `fetch_files_written` counts both).
//! 3. The index is requested, conditionally only when the manifest is
//!    complete and every record listed is on disk. A 304 ends the
//!    attempt: nothing is written. It is still a failure
//!    (`fetch_read_budget`, exit status 2) when the records listed are
//!    over the read budget (step 7). The index is kept in memory (at most
//!    the source's cap) and read with [`crate::index::parse`]; a line
//!    outside its grammar fails the attempt (`fetch_index_invalid`).
//!    The manifest keeps the newest time of the last index accepted
//!    (`index_modified`), so it holds across runs and restarts. An index
//!    whose newest time is earlier than that fails the attempt
//!    (`fetch_index_rollback`, a failure of the source) before anything
//!    is written: the manifest, its time and the records stay as they
//!    are. An index of the same time or a later one goes on as below;
//!    with no time held (the first run, or a manifest that was reset)
//!    the index is accepted.
//! 4. The records to fetch are the kept IDs that are new or whose time
//!    changed (an ID that answered 404, or was over the cap, at the same
//!    time is not asked again), oldest first, so that a run cut short is
//!    caught up by the next. The IDs to drop are those the manifest holds
//!    that the index no longer lists. An oversized ID leaves `oversized`
//!    when the index drops it, or gives it again the time of the old copy
//!    held in `files` (that copy is then the newest, not an old one).
//! 5. Shrink guard: when the IDs dropped, together with the 404s of this
//!    run, are more than [`Osv::shrink_max_ids`] or more than
//!    [`Osv::shrink_max_percent`] percent of the larger of the manifest
//!    and the index ([`shrink_exceeded`]), the attempt fails
//!    (`fetch_index_shrunk`) and deletes nothing.
//! 6. Before the first record is replaced, the manifest is written with
//!    `complete: false`, so that a crash leaves it so. Then each record
//!    is requested in turn, never two at once, after a wait of
//!    [`Osv::pace`], at most [`Osv::max_files_per_run`] of them, each
//!    within [`Osv::max_file_bytes`] and its own time limit, all within
//!    [`Osv::run_budget`]. A record goes to `.<ID>.json.tmp`, is synced,
//!    and is renamed to `<ID>.json`. Every [`Osv::checkpoint_every`]
//!    records the directory is synced and the manifest written again.
//! 7. The first failure (a 429, a 5xx, any other status but 404, a time
//!    limit, the index's cap, the read budget) stops the attempt: what was
//!    written stays listed, nothing listed is deleted, and the source
//!    backs off as any other. A 404 marks the ID `gone`.
//!
//!    The read budget ([`Osv::read_budget`], 512 MiB, the collector's
//!    [`pezated_collect::osv::MAX_READ_BYTES`]): the bytes of the records
//!    that stay listed are counted as records come and go. A record that
//!    would put them over it is not put in place (its temporary file is
//!    removed) and the attempt fails (`fetch_read_budget`, a failure of
//!    the source, exit status 2, never 3); so does an attempt that ends
//!    over it with nothing more to fetch (the manifest stays incomplete,
//!    and the collector keeps the last feed). The copy held 257 MB in
//!    2026-11.
//! 8. A record over [`Osv::max_file_bytes`] is not a failure: its
//!    temporary file is removed, the ID goes in the manifest's
//!    `oversized` with the index's time (`fetch_record_oversized`), and
//!    the next record is fetched. When a copy fetched before is on disk,
//!    and its time is older than the index's, it stays listed in `files`
//!    and is still used (the collector reports it as old); one that is
//!    not on disk any more, of another size, or not older leaves `files`,
//!    and its file is removed at the end of the attempt (even a failed
//!    one: the manifest no longer lists it; an attempt that stops before
//!    that end leaves the file to the next attempt's step 2). The ID
//!    is asked again when the index gives it another time. It does not
//!    count as left to fetch, so a manifest whose only missing records
//!    are oversized is complete (and the run's exit status is 0, never
//!    3), and not as lost for the shrink guard. More than
//!    [`MAX_OVERSIZED`] of them fail the attempt
//!    (`fetch_too_many_oversized`, a failure of the source, exit status
//!    2): the upstream has changed shape, and so many are not skipped
//!    quietly.
//! 9. At the end, the IDs to drop leave the manifest, the manifest is
//!    written (complete when nothing is left to fetch and nothing
//!    failed), then their files are removed, then the record is written.
//!
//! The newest time of the index older than the setting
//! ([`crate::fetch::Settings::upstream_old_secs`]) is logged
//! (`fetch_upstream_old`) on every attempt, a 304 included; the manifest
//! keeps that time and the setting, for the collector to show.
//!
//! The records themselves are never read here: their bytes go from the
//! socket to the file through the hash.

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, Instant};

use pezate_config::webhook::Host;
use pezate_plan_model::hash_bytes;
use serde_json::{json, Value};

use crate::fetch::{
    check_dir, get_to_file, request_to, sync_dir, validator, Answer, Fail, Got, Settings, Step,
    MAX_HEAD,
};
use crate::https::{Caps, Client, Origin};
use crate::index::{self, is_record_id};
use crate::manifest::{self, Entry, Manifest, MANIFEST_SCHEMA};
use crate::sources::{Osv, Source};
use crate::state::SourceState;
use crate::time::parse_rfc3339_utc;
use crate::{event_kind, record, time};

/// Most IDs in a manifest's `oversized`
/// ([`pezated_collect::fetch_files::MAX_MANIFEST_OVERSIZED`]).
pub use pezated_collect::fetch_files::MAX_MANIFEST_OVERSIZED as MAX_OVERSIZED;

/// The failure code when one more record over the cap would put more
/// than [`MAX_OVERSIZED`] in the manifest.
pub const TOO_MANY_OVERSIZED: &str = "fetch_too_many_oversized";

/// The failure code when a record would put the records listed over the
/// read budget ([`Osv::read_budget`], 512 MiB).
pub const READ_BUDGET: &str = "fetch_read_budget";

/// The failure code when the newest time of the index is earlier than
/// the one of the last index accepted ([`index_older`]).
pub const INDEX_ROLLBACK: &str = "fetch_index_rollback";

/// Most oversized IDs named in `fetch_files_written`.
pub const MAX_OVERSIZED_LOGGED: usize = 16;

/// Whether `lost` IDs out of `base` are more than the guard allows:
/// more than `max_ids`, or more than `max_percent` percent of `base`.
pub fn shrink_exceeded(lost: usize, base: usize, max_ids: usize, max_percent: usize) -> bool {
    lost > max_ids || lost.saturating_mul(100) > base.saturating_mul(max_percent)
}

/// Whether an index whose newest time is `new` is older than the last
/// index accepted, whose newest time the manifest keeps (`held`, its
/// `index_modified`). Both are compared to the nanosecond. With no time
/// held (a first run, or a manifest that was reset) every index is
/// accepted, and so is one of the same time or a later one.
pub fn index_older(held: Option<&str>, new: Option<&str>) -> bool {
    let at = |t: Option<&str>| t.and_then(|t| parse_rfc3339_utc(t.as_bytes()));
    matches!((at(held), at(new)), (Some(h), Some(n)) if n < h)
}

/// Whether the manifest of `src` is there and not complete (the first
/// fill goes on). A manifest that cannot be read is not.
pub(crate) fn filling(s: &Settings, src: &Source) -> bool {
    matches!(manifest::read(&s.input_dir, src.file, s.uid), Ok(Some((m, _))) if !m.complete)
}

/// One attempt at `src`, whose records are fetched as `o` says.
pub(crate) fn fetch(
    s: &Settings,
    client: &Client,
    src: &Source,
    o: &Osv,
    st: &SourceState,
    now: u64,
    sleep: &mut dyn FnMut(Duration),
) -> Step {
    let mut a = Attempt {
        s,
        client,
        src,
        o,
        now,
        events: Vec::new(),
        upstream_old: None,
    };
    let got = a.run(st, sleep);
    Step {
        got,
        events: a.events,
        upstream_old: a.upstream_old,
    }
}

struct Attempt<'a> {
    s: &'a Settings,
    client: &'a Client,
    src: &'a Source,
    o: &'a Osv,
    now: u64,
    events: Vec<(&'static str, Value)>,
    upstream_old: Option<u64>,
}

fn file_name(id: &str) -> String {
    format!("{id}.json")
}

/// Whether `dir/<id>.json` is a regular file of `bytes` bytes.
fn held(dir: &Path, id: &str, bytes: u64) -> bool {
    fs::symlink_metadata(dir.join(file_name(id)))
        .is_ok_and(|m| m.file_type().is_file() && m.len() == bytes)
}

/// The bytes of every record `m` lists.
fn listed_bytes(m: &Manifest) -> u64 {
    m.files
        .values()
        .fold(0u64, |t, e| t.saturating_add(e.bytes))
}

/// Remove from `dir` (checked as the fetcher's own) what an attempt that
/// stopped early left there, only regular files of `uid` whose ID is of
/// the form of `m`'s source ([`is_record_id`]), so only names the fetcher
/// itself writes:
///
/// - every `.<ID>.json.tmp`, the temporary file of a record, left by an
///   attempt that was killed while it wrote one (only one attempt runs at
///   a time, under the lock, so none is in use);
/// - when `unlisted` (the manifest was read), every `<ID>.json` that `m`
///   does not list in `files`, left by an attempt that stopped after it
///   removed the record from the manifest and before it removed the file
///   (step 8), or between a rename and the manifest.
///
/// Nothing else is touched: no link is followed, and other names stay.
/// The number removed; a directory that cannot be listed removes nothing.
fn sweep(dir: &Path, m: &Manifest, uid: u32, unlisted: bool) -> u64 {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let tmp = name
            .strip_prefix('.')
            .and_then(|n| n.strip_suffix(".json.tmp"));
        let id = match tmp {
            Some(id) => id,
            None if unlisted => match name.strip_suffix(".json") {
                Some(id) if !m.files.contains_key(id) => id,
                _ => continue,
            },
            None => continue,
        };
        if !is_record_id(&m.source, id) {
            continue;
        }
        let path = dir.join(name);
        let ours =
            fs::symlink_metadata(&path).is_ok_and(|md| md.file_type().is_file() && md.uid() == uid);
        if ours && fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

impl Attempt<'_> {
    fn run(&mut self, st: &SourceState, sleep: &mut dyn FnMut(Duration)) -> Result<Got, Fail> {
        let (s, src, o) = (self.s, self.src, self.o);
        let host = Host::parse(src.host).map_err(|_| Fail::local("fetch_bad_source"))?;
        let dir = s.input_dir.join(o.dir);
        check_dir(&dir, s.uid).map_err(|c| {
            Fail::local(if c == "dir_missing" {
                "fetch_dir_missing"
            } else {
                "fetch_dir_refused"
            })
        })?;
        let url = src.url();
        let fresh = || Manifest::new(src.name, &url, s.upstream_old_secs);
        let (mut m, orig) = match manifest::read(&s.input_dir, src.file, s.uid) {
            Ok(Some((m, b))) if m.source == src.name && m.index_url == url => (m, Some(b)),
            Ok(Some(_)) => {
                self.reset("manifest_other_source");
                (fresh(), None)
            }
            Ok(None) => (fresh(), None),
            Err(code) => {
                self.reset(code);
                (fresh(), None)
            }
        };
        // A `/1` manifest is kept as it is and written as `/2`.
        let upgraded = m.schema != MANIFEST_SCHEMA;
        m.schema = MANIFEST_SCHEMA.to_string();
        let redo: BTreeSet<String> = m
            .files
            .iter()
            .filter(|(id, e)| !held(&dir, id, e.bytes))
            .map(|(id, _)| id.clone())
            .collect();
        // Records left on disk by an attempt that stopped between a file
        // and the manifest are not listed and never read: removed now
        // (only when the manifest was read), with the temporary files of
        // an attempt that was killed (always).
        let swept = sweep(&dir, &m, s.uid, orig.is_some());

        // The index.
        let conditional = orig.is_some()
            && m.complete
            && redo.is_empty()
            && (st.etag.is_some() || st.last_modified.is_some());
        let req = request_to(src.host, src.path, st, conditional);
        let mut body = Vec::new();
        let caps = Caps {
            max_head: MAX_HEAD,
            max_body: src.max_bytes,
        };
        let deadline = Instant::now() + s.timeout;
        let f = self
            .client
            .fetch(
                &Origin::public(host.clone()),
                &req,
                deadline,
                caps,
                &mut body,
            )
            .map_err(Fail::client)?;
        match f.head.status {
            200 => {}
            304 if conditional => {
                // A copy over the read budget (a manifest written before
                // the budget was lowered, say) is not good because the
                // index has not moved: the collector would refuse it.
                if listed_bytes(&m) > o.read_budget {
                    return Err(Fail::remote(READ_BUDGET));
                }
                let setting_changed = m.upstream_old_secs != s.upstream_old_secs;
                m.upstream_old_secs = s.upstream_old_secs;
                self.check_upstream(&m);
                if setting_changed || upgraded {
                    // Only the setting or the schema changed: keep the
                    // manifest in step.
                    let bytes = self.write_manifest(&m)?;
                    self.write_record(&bytes)?;
                }
                return Ok(Got::NotModified);
            }
            status => return Err(Fail::status(status, &f.head, self.now)),
        }
        if body.is_empty() {
            return Err(Fail::remote("fetch_empty_body"));
        }
        let idx =
            index::parse_ids(&body, &|id| is_record_id(src.name, id)).map_err(Fail::remote)?;
        drop(body);
        // An index older than the last one accepted is refused: the
        // manifest, its time and the records stay as they are.
        if index_older(
            m.index_modified.as_deref(),
            idx.newest.as_ref().map(|n| n.0.as_str()),
        ) {
            return Err(Fail::remote(INDEX_ROLLBACK));
        }
        m.upstream_old_secs = s.upstream_old_secs;
        m.index_modified = idx.newest.as_ref().map(|n| n.0.clone());
        m.index_ids = Some(idx.ids.len() as u64);
        self.check_upstream(&m);

        // What to fetch and what to drop.
        m.gone.retain(|id, _| idx.ids.contains_key(id));
        // An oversized ID leaves `oversized` when the index drops it, or
        // gives it back the time of the copy held: that copy is the
        // newest again, and is not reported as old.
        let files = &m.files;
        m.oversized.retain(|id, _| match idx.ids.get(id) {
            None => false,
            Some(e) => !matches!(files.get(id), Some(f) if f.modified == e.modified),
        });
        let dropped: Vec<String> = m
            .files
            .keys()
            .filter(|id| !idx.ids.contains_key(*id))
            .cloned()
            .collect();
        let mut todo: Vec<(&String, &index::Entry)> = idx
            .ids
            .iter()
            .filter(|(id, e)| {
                let over = m.oversized.get(*id) == Some(&e.modified);
                redo.contains(*id)
                    || match m.files.get(*id) {
                        Some(held) => held.modified != e.modified && !over,
                        None => m.gone.get(*id) != Some(&e.modified) && !over,
                    }
            })
            .collect();
        todo.sort_by(|a, b| a.1.at.cmp(&b.1.at).then(a.0.cmp(b.0)));
        let base = m.files.len().max(idx.ids.len());
        let shrunk =
            |lost: usize| shrink_exceeded(lost, base, o.shrink_max_ids, o.shrink_max_percent);
        if shrunk(dropped.len()) {
            return Err(Fail::remote("fetch_index_shrunk"));
        }

        // The read budget: the bytes of the records that stay listed (the
        // IDs to drop leave at the end), kept up to date as records come
        // and go.
        let mut total = m
            .files
            .iter()
            .filter(|(id, _)| idx.ids.contains_key(*id))
            .fold(0u64, |t, (_, e)| t.saturating_add(e.bytes));
        // Old copies that leave `files` during the run, removed from disk
        // at the end.
        let mut unlisted: Vec<String> = Vec::new();

        // The records.
        let mut wrote_manifest = false;
        m.index_left = Some(todo.len() as u64);
        if !todo.is_empty() {
            m.complete = false;
            self.write_manifest(&m)?;
            wrote_manifest = true;
        }
        let end = Instant::now() + o.run_budget;
        let mut written = 0u64;
        let mut not_found: Vec<(String, String)> = Vec::new();
        let mut since = 0usize;
        let mut done = 0usize;
        let mut failure: Option<Fail> = None;
        let mut new_oversized = 0usize;
        for (id, e) in todo.iter().take(o.max_files_per_run) {
            if Instant::now() >= end {
                break;
            }
            // Only such an ID is ever put in a path (the index kept no
            // other); checked again where it is used.
            if !is_record_id(src.name, id) {
                failure = Some(Fail::remote(index::INVALID));
                break;
            }
            sleep(o.pace);
            let path = format!("{}{}", o.prefix, file_name(id));
            let req = request_to(src.host, &path, &SourceState::default(), false);
            let tmp = dir.join(format!(".{}.tmp", file_name(id)));
            let deadline = Instant::now() + s.timeout.min(o.file_timeout);
            match get_to_file(self.client, &host, &req, deadline, o.max_file_bytes, &tmp) {
                Ok(Answer::Body { bytes: 0, .. }) => {
                    let _ = fs::remove_file(&tmp);
                    failure = Some(Fail::remote("fetch_empty_body"));
                    break;
                }
                Ok(Answer::Body { bytes, sha256, .. }) => {
                    // Over the read budget once in place: not put there,
                    // and the attempt stops (a failure of the source).
                    let replaced = m.files.get(*id).map_or(0, |e| e.bytes);
                    let after = total.saturating_sub(replaced).saturating_add(bytes);
                    if after > o.read_budget {
                        let _ = fs::remove_file(&tmp);
                        failure = Some(Fail::remote(READ_BUDGET));
                        break;
                    }
                    if fs::rename(&tmp, dir.join(file_name(id))).is_err() {
                        let _ = fs::remove_file(&tmp);
                        failure = Some(Fail::local("fetch_write_failed"));
                        break;
                    }
                    m.gone.remove(*id);
                    m.oversized.remove(*id);
                    let entry = Entry {
                        modified: e.modified.clone(),
                        bytes,
                        sha256,
                    };
                    m.files.insert((*id).clone(), entry);
                    total = after;
                    written += 1;
                    since += 1;
                    if since >= o.checkpoint_every {
                        since = 0;
                        if let Err(f) = sync_dir(&dir).and_then(|()| self.write_manifest(&m)) {
                            failure = Some(f);
                            break;
                        }
                    }
                }
                Ok(Answer::Status { status: 404, .. }) => {
                    not_found.push(((*id).clone(), e.modified.clone()));
                    if shrunk(dropped.len() + not_found.len()) {
                        failure = Some(Fail::remote("fetch_index_shrunk"));
                        break;
                    }
                }
                Ok(Answer::Status { status, head }) => {
                    failure = Some(Fail::status(status, &head, self.now));
                    break;
                }
                // Over the cap: skipped, not a failure (the temporary
                // file is already removed).
                Err(f) if f.code == crate::fetch::code(crate::https::Error::TooLarge) => {
                    if !m.oversized.contains_key(*id) && m.oversized.len() >= MAX_OVERSIZED {
                        failure = Some(Fail::remote(TOO_MANY_OVERSIZED));
                        break;
                    }
                    // An old copy no longer on disk (or of another size)
                    // cannot be kept, nor one whose time is not older than
                    // the index's (the manifest keeps only an older copy):
                    // it leaves `files`, and its file is removed at the
                    // end.
                    let older = m.files.get(*id).is_some_and(|f| {
                        matches!(
                            (parse_rfc3339_utc(f.modified.as_bytes()),
                             parse_rfc3339_utc(e.modified.as_bytes())),
                            (Some(a), Some(b)) if a < b
                        )
                    });
                    if redo.contains(*id) || !older {
                        if let Some(f) = m.files.remove(*id) {
                            total = total.saturating_sub(f.bytes);
                            // Only what is there counts as deleted.
                            if fs::symlink_metadata(dir.join(file_name(id))).is_ok() {
                                unlisted.push((*id).clone());
                            }
                        }
                    }
                    let kept_old = m.files.contains_key(*id);
                    m.gone.remove(*id);
                    m.oversized.insert((*id).clone(), e.modified.clone());
                    new_oversized += 1;
                    self.events.push((
                        event_kind::FETCH_RECORD_OVERSIZED,
                        json!({"source": src.name, "id": id, "modified": e.modified,
                               "max_bytes": o.max_file_bytes, "kept_old": kept_old}),
                    ));
                }
                Err(f) => {
                    failure = Some(f);
                    break;
                }
            }
            done += 1;
        }

        // A copy over the read budget without any record written in this
        // run (a manifest of an older fetcher, say) does not end complete
        // either: the collector would refuse it (`osv_too_large`).
        if failure.is_none() {
            let lost = not_found
                .iter()
                .filter_map(|(id, _)| m.files.get(id))
                .fold(0u64, |t, e| t.saturating_add(e.bytes));
            if total.saturating_sub(lost) > o.read_budget {
                failure = Some(Fail::remote(READ_BUDGET));
            }
        }

        // The end: drop, write the manifest, remove, write the record.
        // The old copies that left `files` are removed whatever happened:
        // the manifest written below no longer lists them.
        let mut remove = unlisted;
        if failure.is_none() {
            for id in &dropped {
                m.files.remove(id);
                remove.push(id.clone());
            }
            for (id, t) in &not_found {
                if m.files.remove(id).is_some() {
                    remove.push(id.clone());
                }
                m.oversized.remove(id);
                m.gone.insert(id.clone(), t.clone());
            }
        }
        let remaining = (todo.len() - done) as u64;
        m.complete = failure.is_none() && remaining == 0;
        m.index_left = Some(remaining);
        let bytes = m
            .encode()
            .map_err(|_| Fail::local("fetch_manifest_failed"))?;
        let changed = wrote_manifest || orig.as_deref() != Some(&bytes[..]);
        let oversized_ids: Vec<&String> = m.oversized.keys().take(MAX_OVERSIZED_LOGGED).collect();
        if changed {
            sync_dir(&dir)?;
            self.write_manifest(&m)?;
        }
        for id in &remove {
            let _ = fs::remove_file(dir.join(file_name(id)));
        }
        let sha256 = self.write_record(&bytes)?;
        self.events.push((
            event_kind::FETCH_FILES_WRITTEN,
            json!({"source": src.name, "file": src.file, "sha256": sha256,
                   "record": src.record, "manifest_written": changed,
                   "files": written, "not_found": not_found.len(),
                   "deleted": remove.len(), "swept": swept, "remaining": remaining,
                   "complete": m.complete, "index_ids": idx.ids.len(),
                   "other_ids": idx.other, "oversized": m.oversized.len(),
                   "oversized_new": new_oversized, "oversized_ids": oversized_ids}),
        ));
        if let Some(f) = failure {
            return Err(f);
        }
        Ok(Got::Files {
            files: written,
            deleted: remove.len() as u64,
            remaining,
            complete: m.complete,
            sha256,
            etag: validator(&f.head, "etag"),
            last_modified: validator(&f.head, "last-modified"),
        })
    }

    fn reset(&mut self, code: &str) {
        self.events.push((
            event_kind::FETCH_MANIFEST_RESET,
            json!({"source": self.src.name, "file": self.src.file, "code": code}),
        ));
    }

    /// Log `fetch_upstream_old` when the manifest's newest index time is
    /// older than the setting.
    fn check_upstream(&mut self, m: &Manifest) {
        let Some(t) = m.index_modified.as_deref() else {
            return;
        };
        let Some((at, _)) = parse_rfc3339_utc(t.as_bytes()) else {
            return;
        };
        let age = self.now.saturating_sub(at);
        if age > m.upstream_old_secs {
            let age_hours = age / 3600;
            self.upstream_old = Some(age_hours);
            self.events.push((
                event_kind::FETCH_UPSTREAM_OLD,
                json!({"source": self.src.name, "index_modified": t,
                       "age_hours": age_hours, "limit_hours": m.upstream_old_secs / 3600}),
            ));
        }
    }

    fn write_manifest(&self, m: &Manifest) -> Result<Vec<u8>, Fail> {
        manifest::write(&self.s.input_dir, self.src.file, m)
            .map_err(|_| Fail::local("fetch_manifest_failed"))
    }

    /// Make sure the record names the manifest `bytes`; return its hash.
    fn write_record(&self, bytes: &[u8]) -> Result<String, Fail> {
        let (s, src) = (self.s, self.src);
        let sha256 = hash_bytes(bytes);
        let current = pezated_collect::fetch_files::read_record(&s.input_dir, src.record, s.uid);
        if matches!(&current, Ok(Some(r)) if r.sha256 == sha256 && r.file == src.file) {
            return Ok(sha256);
        }
        let rec = record::new(
            src,
            &time::format_time(self.now),
            bytes.len() as u64,
            &sha256,
        );
        let written = rec
            .encode()
            .and_then(|b| record::write(&s.input_dir, src.record, &b));
        if written.is_err() {
            // A record that does not match the manifest is worse than none.
            let _ = fs::remove_file(s.input_dir.join(src.record));
            return Err(Fail::local("fetch_record_failed"));
        }
        Ok(sha256)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_older_compares_to_the_nanosecond() {
        let held = Some("2026-11-23T10:00:00.123456Z");
        assert!(index_older(held, Some("2026-11-23T10:00:00.123455Z")));
        assert!(index_older(held, Some("2026-11-23T09:59:59Z")));
        assert!(!index_older(held, Some("2026-11-23T10:00:00.123456Z")));
        assert!(!index_older(held, Some("2026-11-23T10:00:00.123456000Z")));
        assert!(!index_older(held, Some("2026-11-23T10:00:00.123457Z")));
        assert!(!index_older(held, Some("2026-11-24T00:00:00Z")));
        // No time held (a first run): any index is accepted.
        assert!(!index_older(None, Some("2000-01-01T00:00:00Z")));
        assert!(!index_older(held, None));
    }

    #[test]
    fn the_shrink_guard() {
        // The real numbers: 50 IDs or 1 percent.
        let g = |lost, base| shrink_exceeded(lost, base, 50, 1);
        assert!(!g(0, 0));
        assert!(g(1, 0));
        assert!(!g(1, 100));
        assert!(g(2, 100));
        assert!(!g(50, 8_500));
        assert!(g(51, 8_500));
        assert!(!g(50, 5_000));
        assert!(g(51, 5_000));
        assert!(g(11, 1_000));
        assert!(!g(10, 1_000));
        assert!(!g(0, usize::MAX));
        assert!(g(usize::MAX, usize::MAX));
    }
}

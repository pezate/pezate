// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The files the fetcher (`pezate-fetch`) leaves for the collector: its
//! state file `fetch-state.json` (`pezate-fetch-state/1`), the record
//! `<name>.fetch.json` (`pezate-fetch-record/1`) next to each fetched
//! input file, and for an OSV source its manifest
//! `<name>.manifest.json` (`pezate-fetch-manifest/2`; `/1` is still
//! read).
//!
//! They are defined here, once: the fetcher depends on the collector (it
//! writes into the collector's input directory with
//! [`crate::write::write_atomic_mode`]), so the collector cannot depend
//! on the fetcher. The fetcher writes both files; the collector reads
//! them to know how fresh each source is ([`crate::freshness`]).
//!
//! # The state file
//!
//! Per source: the time of the last attempt and the last success (a 200
//! or a 304), the validators of the file last written (`ETag`,
//! `Last-Modified`) for the next conditional request, the number of
//! failures in a row, the code of the last failure while the source is
//! failing (`last_failure`, one of the fetcher's fixed codes,
//! [`is_fetch_failure`]; `null` after a success, never text from a
//! server), and the time before which the source is not tried
//! (`not_before`, from the backoff or `Retry-After`, or for a source
//! whose first attempt is spread over hosts the time of that attempt),
//! and `off` when root turned the source off (left out otherwise). Times
//! are seconds since 1970. It is written atomically with mode 0600.
//!
//! For the whole file, `last_run` ([`LastRun`]): when the fetcher's last
//! run started, how many sources were due in it, how many were skipped
//! while still failing (`failing`: failures in a row, waiting out the
//! backoff) and the last failure code of the first of those
//! (`failing_code`, left out when none), written once a run when the
//! run has decided which sources it fetches. With `due` and `failing`
//! both 0 the run fetched nothing because no source was due. The
//! collector carries it into its status file (`fetch_last_run`), so that
//! `pezate status` does not call such a run a success of fetching. Left
//! out by a fetcher from before it existed (such a file still reads); a
//! `started` after 9999-12-31, a count over [`MAX_STATE_SOURCES`], or a
//! `failing_code` that is not a fetcher's code or comes with `failing`
//! 0 makes the whole file unusable (`state_bad_last_run`).
//!
//! `last_failure` was added after `pezate-fetch-state/1` was first
//! written; a file without it still reads (as `null`). A `last_failure`
//! that is not a known code, or that comes with no failures, makes the
//! whole file unusable (`state_bad_failure`), as a bad validator does:
//! the file is the fetcher's own, so a bad field means it was not written
//! by this fetcher, and none of it is trusted.
//!
//! # The record
//!
//! One JSON object on one line, with the source, the URL, the time it
//! was fetched, its size and its SHA-256:
//!
//! ```json
//! {"schema":"pezate-fetch-record/1","source":"ubuntu-usn",
//!  "url":"https://usn.ubuntu.com/usn-db/database.json",
//!  "file":"ubuntu-usn.json","fetched":"2026-11-24T03:25:00Z",
//!  "bytes":52428800,"sha256":"sha256:<64 hex>"}
//! ```
//!
//! The SHA-256 has the same form as the collector's `source_read`
//! `sha256`, so the collector compares the two as strings. The fetched
//! file is renamed into place first and the record second: between the
//! two (or after a crash) the record names another hash, which shows.
//!
//! # The manifest
//!
//! Which records of an OSV source the fetcher holds in the source's
//! directory (`input/ubuntu-osv/<ID>.json`), with the time the index
//! gave each, its size and its SHA-256 ([`Manifest`], [`read_manifest`]):
//!
//! ```json
//! {"schema":"pezate-fetch-manifest/2","source":"ubuntu-osv",
//!  "index_url":"https://storage.googleapis.com/osv-vulnerabilities/Ubuntu/modified_id.csv",
//!  "index_modified":"2026-11-23T10:00:00Z","upstream_old_secs":259200,
//!  "complete":true,
//!  "files":{"USN-7000-1":{"modified":"2026-11-20T06:48:15Z","bytes":8706,
//!           "sha256":"sha256:<64 hex>"}},
//!  "gone":{"USN-6999-1":"2026-11-19T01:00:00Z"},
//!  "oversized":{"USN-7001-1":"2026-11-22T08:00:00Z"},"index_ids":8512,
//!  "index_left":0}
//! ```
//!
//! - `index_ids`: how many `USN-*` IDs the index last read lists, so that
//!   `pezate status` can tell how far a first fill has got
//!   ([`Manifest::fill_progress`]). Left out by a fetcher from before it
//!   existed (such a manifest still reads); at most
//!   [`MAX_MANIFEST_FILES`].
//! - `index_left`: how many of those IDs were still to fetch when the
//!   manifest was written, as the fetcher counted them against that
//!   index. Left out by a fetcher from before it existed; at most
//!   `index_ids`.
//! - `index_modified`: the newest time in the index last read (any ID),
//!   `null` before the first. With `upstream_old_secs` (the fetcher's
//!   setting, 24 to 168 hours) a reader can tell that the source itself
//!   stopped moving (`upstream_old`), even while every fetch succeeds.
//! - `complete`: `true` only when every kept ID of that index is in
//!   `files` with the index's time (or in `gone`), and the run that wrote
//!   it failed nowhere. A reader uses no record of an incomplete
//!   manifest. The fetcher writes `false` before it replaces the first
//!   record of a run, so a crash leaves `false`.
//! - `files`: by ID (only `USN-*`, [`is_usn_id`], or for the crates.io
//!   source its forms, [`is_crates_io_id`]; [`is_record_id`]); the file is
//!   `<ID>.json` in the source's directory. A file there that is not
//!   listed is never read.
//! - `gone`: IDs the index lists but whose record answered 404, with the
//!   index's time then; not asked again until the index gives another
//!   time.
//! - `oversized`: IDs whose record was over [`MAX_MANIFEST_FILE_BYTES`]
//!   and so not fetched, with the index's time then; not asked again
//!   until the index gives another time, at most
//!   [`MAX_MANIFEST_OVERSIZED`]. They do not keep the manifest from being
//!   complete. When a record fetched before grew over the cap, its old
//!   copy stays in `files` (with its older time) and the ID is in
//!   `oversized` too: the old copy is still used and reported as old. No
//!   other overlap is allowed: the time in `oversized` must be newer
//!   than the old copy's (`manifest_oversized_not_newer`,
//!   `manifest_both`). A reader reports every such ID: none of them is
//!   left out quietly.
//! - `schema`: `pezate-fetch-manifest/1` was written before `oversized`
//!   existed and is still read, as one with no `oversized` entry (and
//!   refused with one). The fetcher writes `/2` the next time it writes
//!   the manifest, without fetching any record again.
//!
//! The record next to it names the manifest and its SHA-256, so a reader
//! checks the record, then the manifest, then each file.
//!
//! # Reading
//!
//! All three are read strictly ([`read_state`], [`read_record`],
//! [`read_manifest`]): opened with
//! `O_NOFOLLOW | O_NONBLOCK` (a link is refused, a FIFO does not block),
//! then on the open file: a regular file, owned by the given uid (the
//! fetcher and the collector run as the same user), not writable by
//! group or others, within a size cap; only known keys, every field
//! checked.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

pub use pezate_plan_model::collect_status::is_fetch_failure;
use pezate_plan_model::collect_status::is_source_name;
use pezate_plan_model::collect_status::is_time;
use rustix::fs::{FileType, Mode, OFlags};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};

/// The fetcher's default state directory, which holds [`STATE_FILE`].
pub const FETCH_STATE_DIR: &str = "/var/lib/pezate-collect/fetch";
/// The name of the state file.
pub const STATE_FILE: &str = "fetch-state.json";
/// The `schema` of the state file.
pub const STATE_SCHEMA: &str = "pezate-fetch-state/1";
/// Most bytes of the state file.
pub const MAX_STATE_BYTES: u64 = 64 * 1024;
/// Most sources in the state file.
pub const MAX_STATE_SOURCES: usize = 64;
/// Most bytes of a stored `ETag` or `Last-Modified`.
pub const MAX_VALIDATOR: usize = 256;
/// Mode of the state file.
pub const STATE_MODE: u32 = 0o600;

/// The `schema` of a record.
pub const RECORD_SCHEMA: &str = "pezate-fetch-record/1";
/// Mode of a record file.
pub const RECORD_MODE: u32 = 0o600;
/// Most bytes of a record file.
pub const MAX_RECORD_BYTES: u64 = 4 * 1024;
/// Longest URL in a record.
pub const MAX_RECORD_URL: usize = 512;
/// Longest file name in a record.
pub const MAX_RECORD_FILE: usize = 64;

/// The state of one source.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceState {
    /// The last attempt.
    pub last_attempt: Option<u64>,
    /// The last success: a body written or a 304.
    pub last_success: Option<u64>,
    /// The `ETag` of the file last written.
    pub etag: Option<String>,
    /// The `Last-Modified` of the file last written.
    pub last_modified: Option<String>,
    /// Failures in a row.
    pub failures: u32,
    /// The code of the last failure ([`is_fetch_failure`]) while
    /// `failures` is not 0; `None` after a success.
    #[serde(default)]
    pub last_failure: Option<String>,
    /// Not tried before this time.
    pub not_before: Option<u64>,
    /// Root turned the source off (the fetcher's setting, such as
    /// `debian-tracker` `off`): the fetcher does not request it, and
    /// writes this on every run from its own settings, so the file
    /// never keeps it longer than the setting. Left out when `false`,
    /// so a file written before it existed still reads, and reads the
    /// same.
    #[serde(default, skip_serializing_if = "is_false")]
    pub off: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// The latest `started` of [`LastRun`]: 9999-12-31T23:59:59Z.
pub const MAX_LAST_RUN_STARTED: u64 = 253_402_300_799;

/// The fetcher's last run ([`State::last_run`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LastRun {
    /// When the run started, seconds since 1970.
    pub started: u64,
    /// How many sources were due in it (fetched, or waited for and
    /// fetched); 0 when none was.
    pub due: u32,
    /// How many sources were skipped while still failing (failures in a
    /// row: waiting out the backoff).
    #[serde(default)]
    pub failing: u32,
    /// The last failure code ([`is_fetch_failure`]) of the first of
    /// those; left out when none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failing_code: Option<String>,
}

/// The whole state file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    /// Always [`STATE_SCHEMA`].
    pub schema: String,
    /// By source name.
    pub sources: BTreeMap<String, SourceState>,
    /// The last run; left out when not known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_run: Option<LastRun>,
}

impl Default for State {
    fn default() -> Self {
        State {
            schema: STATE_SCHEMA.to_string(),
            sources: BTreeMap::new(),
            last_run: None,
        }
    }
}

/// Whether `s` may be stored and sent back as a validator: 1 to
/// [`MAX_VALIDATOR`] bytes of printable ASCII or space, so it can never
/// add a line to a request.
pub fn is_validator(s: &[u8]) -> bool {
    !s.is_empty() && s.len() <= MAX_VALIDATOR && s.iter().all(|c| (0x20..=0x7e).contains(c))
}

impl State {
    /// Check the schema, the number of sources, every validator, every
    /// last failure and the last run. `Err` is `state_bad_schema`,
    /// `state_too_many`, `state_bad_validator`, `state_bad_failure` (a
    /// code that is not the fetcher's, or one with no failures) or
    /// `state_bad_last_run`.
    pub fn check(&self) -> Result<(), &'static str> {
        if self.schema != STATE_SCHEMA {
            return Err("state_bad_schema");
        }
        if self.sources.len() > MAX_STATE_SOURCES {
            return Err("state_too_many");
        }
        if let Some(r) = &self.last_run {
            let code_ok = match &r.failing_code {
                Some(c) => is_fetch_failure(c) && r.failing > 0,
                None => true,
            };
            if r.started > MAX_LAST_RUN_STARTED
                || r.due as usize > MAX_STATE_SOURCES
                || r.failing as usize > MAX_STATE_SOURCES
                || !code_ok
            {
                return Err("state_bad_last_run");
            }
        }
        for s in self.sources.values() {
            for v in [&s.etag, &s.last_modified].into_iter().flatten() {
                if !is_validator(v.as_bytes()) {
                    return Err("state_bad_validator");
                }
            }
            if let Some(c) = &s.last_failure {
                if !is_fetch_failure(c) || s.failures == 0 {
                    return Err("state_bad_failure");
                }
            }
        }
        Ok(())
    }

    /// The bytes of the file.
    pub fn encode(&self) -> Result<Vec<u8>, &'static str> {
        self.check()?;
        let mut b = serde_json::to_vec(self).map_err(|_| "state_encode_failed")?;
        b.push(b'\n');
        Ok(b)
    }
}

/// One record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    /// Always [`RECORD_SCHEMA`].
    pub schema: String,
    /// The source name.
    pub source: String,
    /// The URL fetched.
    pub url: String,
    /// The file it was written to, in the same directory.
    pub file: String,
    /// When it was fetched, `YYYY-MM-DDTHH:MM:SSZ`.
    pub fetched: String,
    /// Its size.
    pub bytes: u64,
    /// Its SHA-256, `sha256:<64 hex>`.
    pub sha256: String,
}

/// Whether `s` is `sha256:` and 64 lowercase hex digits.
pub fn is_sha256(s: &str) -> bool {
    s.strip_prefix("sha256:").is_some_and(|h| {
        h.len() == 64
            && h.bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    })
}

impl Record {
    /// Check every field. `Err` is `record_bad_schema`,
    /// `record_bad_source`, `record_bad_url`, `record_bad_file`,
    /// `record_bad_time` or `record_bad_sha256`.
    pub fn check(&self) -> Result<(), &'static str> {
        if self.schema != RECORD_SCHEMA {
            return Err("record_bad_schema");
        }
        if !is_source_name(&self.source) {
            return Err("record_bad_source");
        }
        if !self.url.starts_with("https://")
            || self.url.len() > MAX_RECORD_URL
            || !self.url.bytes().all(|c| (0x21..=0x7e).contains(&c))
        {
            return Err("record_bad_url");
        }
        let f = self.file.as_bytes();
        if f.is_empty()
            || f.len() > MAX_RECORD_FILE
            || f[0] == b'.'
            || !f
                .iter()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
        {
            return Err("record_bad_file");
        }
        if !is_time(&self.fetched) {
            return Err("record_bad_time");
        }
        if !is_sha256(&self.sha256) {
            return Err("record_bad_sha256");
        }
        Ok(())
    }

    /// The bytes of the record file.
    pub fn encode(&self) -> Result<Vec<u8>, &'static str> {
        self.check()?;
        let mut b = serde_json::to_vec(self).map_err(|_| "record_encode_failed")?;
        b.push(b'\n');
        Ok(b)
    }
}

/// The codes of one kind of file, for [`open_strict`] and the readers
/// here.
pub struct Codes {
    /// The file cannot be opened or read.
    pub unreadable: &'static str,
    /// Not a regular file (a symbolic link included).
    pub not_file: &'static str,
    /// Not owned by the expected uid.
    pub wrong_owner: &'static str,
    /// Writable by group or others.
    pub writable: &'static str,
    /// Over the size cap.
    pub too_large: &'static str,
}

/// Open `path` with `O_NOFOLLOW | O_NONBLOCK`: a regular file owned by
/// `uid`, not writable by group or others, of at most `max` bytes. The
/// open file and its size; `Ok(None)` when there is none. The checks are
/// made on the open file, so a name replaced between two looks is never
/// read. The caller still bounds what it reads by `max` (the file may
/// grow after the look).
pub fn open_strict(
    path: &Path,
    uid: u32,
    max: u64,
    c: &Codes,
) -> Result<Option<(std::fs::File, u64)>, &'static str> {
    let fd = match rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        // A symbolic link.
        Err(Errno::LOOP) => return Err(c.not_file),
        Err(_) => return Err(c.unreadable),
    };
    let st = rustix::fs::fstat(&fd).map_err(|_| c.unreadable)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(c.not_file);
    }
    if st.st_uid != uid {
        return Err(c.wrong_owner);
    }
    if st.st_mode & 0o022 != 0 {
        return Err(c.writable);
    }
    let size = u64::try_from(st.st_size).unwrap_or(u64::MAX);
    if size > max {
        return Err(c.too_large);
    }
    Ok(Some((std::fs::File::from(fd), size)))
}

/// Open `path` as [`open_strict`] does and read it, at most `max` bytes.
/// `Ok(None)` when there is none.
fn read_strict(
    path: &Path,
    uid: u32,
    max: u64,
    c: &Codes,
) -> Result<Option<Vec<u8>>, &'static str> {
    let Some((file, _)) = open_strict(path, uid, max, c)? else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    file.take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| c.unreadable)?;
    if bytes.len() as u64 > max {
        return Err(c.too_large);
    }
    Ok(Some(bytes))
}

/// Read the state file in `dir`, which must belong to `uid`. `Ok(None)`
/// when there is none. `Err` is a stable code: `state_unreadable`,
/// `state_not_file` (a symbolic link included), `state_wrong_owner`,
/// `state_writable`, `state_too_large`, `state_invalid`, or a code of
/// [`State::check`].
pub fn read_state(dir: &Path, uid: u32) -> Result<Option<State>, &'static str> {
    let codes = Codes {
        unreadable: "state_unreadable",
        not_file: "state_not_file",
        wrong_owner: "state_wrong_owner",
        writable: "state_writable",
        too_large: "state_too_large",
    };
    let Some(bytes) = read_strict(&dir.join(STATE_FILE), uid, MAX_STATE_BYTES, &codes)? else {
        return Ok(None);
    };
    let state: State = serde_json::from_slice(&bytes).map_err(|_| "state_invalid")?;
    state.check()?;
    Ok(Some(state))
}

/// Read the record file `name` in `dir`, which must belong to `uid`.
/// `Ok(None)` when there is none. `Err` is a stable code:
/// `record_unreadable`, `record_not_file` (a symbolic link included),
/// `record_wrong_owner`, `record_writable`, `record_too_large`,
/// `record_invalid`, or a code of [`Record::check`].
pub fn read_record(dir: &Path, name: &str, uid: u32) -> Result<Option<Record>, &'static str> {
    let codes = Codes {
        unreadable: "record_unreadable",
        not_file: "record_not_file",
        wrong_owner: "record_wrong_owner",
        writable: "record_writable",
        too_large: "record_too_large",
    };
    let Some(bytes) = read_strict(&dir.join(name), uid, MAX_RECORD_BYTES, &codes)? else {
        return Ok(None);
    };
    let record: Record = serde_json::from_slice(&bytes).map_err(|_| "record_invalid")?;
    record.check()?;
    Ok(Some(record))
}

/// The `schema` of a manifest, as the fetcher writes it: with
/// `oversized`.
pub const MANIFEST_SCHEMA: &str = "pezate-fetch-manifest/2";
/// The `schema` of a manifest written before `oversized` existed. It is
/// still read, as one with no `oversized` entry; the fetcher writes it
/// again as [`MANIFEST_SCHEMA`] without fetching any record again.
pub const MANIFEST_SCHEMA_V1: &str = "pezate-fetch-manifest/1";
/// Most bytes of a manifest.
pub const MAX_MANIFEST_BYTES: u64 = 8 * 1024 * 1024;
/// Most entries in a manifest's `files`, and in its `gone`.
pub const MAX_MANIFEST_FILES: usize = 20_000;
/// Most bytes of one record a manifest lists (the largest cap of any
/// source). A record over it is not fetched but listed in `oversized`.
/// The largest real Ubuntu OSV record was 5,942,654 bytes in 2026-11.
pub const MAX_MANIFEST_FILE_BYTES: u64 = 8 * 1024 * 1024;
/// Most entries in a manifest's `oversized`. More than this many records
/// over [`MAX_MANIFEST_FILE_BYTES`] means the upstream changed shape:
/// the fetcher stops (`fetch_too_many_oversized`) rather than skip them
/// all quietly. None were over 8 MiB in 2026-11, five over 4 MiB.
pub const MAX_MANIFEST_OVERSIZED: usize = 64;
/// The read budget: most bytes of all the records a manifest lists
/// together (the sum of `files`' `bytes`). The fetcher stops
/// (`fetch_read_budget`) before a record would put the copy over it, and
/// the collector refuses a manifest over it (`osv_too_large`). Not part
/// of [`Manifest::check`]: a fetcher that read a manifest over it would
/// otherwise start again from nothing. The copy held 257 MB (all
/// releases) in 2026-11, about half of it.
pub const MAX_MANIFEST_READ_BYTES: u64 = 512 * 1024 * 1024;
/// Mode of a manifest.
pub const MANIFEST_MODE: u32 = 0o600;
/// Longest index URL in a manifest.
pub const MAX_MANIFEST_URL: usize = 512;

/// Whether `s` is a USN ID: `USN-`, 1 to 6 digits, `-`, 1 to 3 digits.
/// Only such an ID is ever put in a URL or a file name, so neither can
/// hold `/`, `.` or anything else.
pub fn is_usn_id(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("USN-") else {
        return false;
    };
    let Some((a, b)) = rest.split_once('-') else {
        return false;
    };
    let digits =
        |p: &str, max: usize| (1..=max).contains(&p.len()) && p.bytes().all(|c| c.is_ascii_digit());
    digits(a, 6) && digits(b, 3)
}

/// The longest ID of the OpenSSF Malicious Packages form
/// ([`is_mal_id`]): `MAL-`, 4 digits, `-` and 7 digits.
pub const MAX_MAL_ID: usize = 16;

/// Whether `s` is an ID of the OpenSSF Malicious Packages form: `MAL-`,
/// 4 digits, `-`, then 1 to 7 digits without a leading zero, at most
/// [`MAX_MAL_ID`] bytes. Such a record says a package version is listed
/// as malicious; it is not a vulnerability. Only ASCII digits, so the ID
/// can never hold `/` or `.`.
pub fn is_mal_id(s: &str) -> bool {
    if s.len() > MAX_MAL_ID {
        return false;
    }
    let Some(rest) = s.strip_prefix("MAL-") else {
        return false;
    };
    let Some((y, n)) = rest.split_once('-') else {
        return false;
    };
    let digits = |p: &str| p.bytes().all(|c| c.is_ascii_digit());
    y.len() == 4 && digits(y) && (1..=7).contains(&n.len()) && digits(n) && !n.starts_with('0')
}

/// Whether `s` is an ID of the crates.io OSV source
/// ([`crate::lang_osv::CRATES_IO_SOURCE`]): a RustSec ID, `RUSTSEC-`,
/// 4 digits, `-`, 4 digits; a GitHub advisory ID, `GHSA-` and three
/// groups of 4 characters of `23456789cfghjmpqrvwx`, separated by `-`;
/// or an OpenSSF Malicious Packages ID ([`is_mal_id`]).
/// Only such an ID is put in a URL or a file name of that source.
/// To be checked against the real index on the one allowed fetch in the
/// VM test: that these are the only forms the crates.io index lists that
/// matter (other forms are counted and not fetched).
pub fn is_crates_io_id(s: &str) -> bool {
    if let Some(rest) = s.strip_prefix("RUSTSEC-") {
        let Some((y, n)) = rest.split_once('-') else {
            return false;
        };
        let digits = |p: &str| p.len() == 4 && p.bytes().all(|c| c.is_ascii_digit());
        return digits(y) && digits(n);
    }
    if let Some(rest) = s.strip_prefix("GHSA-") {
        let group =
            |p: &str| p.len() == 4 && p.bytes().all(|c| b"23456789cfghjmpqrvwx".contains(&c));
        let parts: Vec<&str> = rest.split('-').collect();
        return parts.len() == 3 && parts.iter().all(|p| group(p));
    }
    is_mal_id(s)
}

/// Whether `id` is an ID of the form the OSV source `source` keeps: the
/// crates.io form ([`is_crates_io_id`]) for
/// [`crate::lang_osv::CRATES_IO_SOURCE`], the USN form ([`is_usn_id`])
/// for every other source. The fetcher and the manifest's check both
/// use this, so they keep the same IDs.
pub fn is_record_id(source: &str, id: &str) -> bool {
    if source == crate::lang_osv::CRATES_IO_SOURCE {
        is_crates_io_id(id)
    } else {
        is_usn_id(id)
    }
}

/// One record a manifest lists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestEntry {
    /// The time the index gave the ID when this file was fetched.
    pub modified: String,
    /// Bytes of the file.
    pub bytes: u64,
    /// SHA-256 of the file, `sha256:<64 hex>`.
    pub sha256: String,
}

/// The whole manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// [`MANIFEST_SCHEMA`], or [`MANIFEST_SCHEMA_V1`] when read from an
    /// older fetcher.
    pub schema: String,
    /// The source name.
    pub source: String,
    /// The URL of the index.
    pub index_url: String,
    /// The newest time in the index last read.
    pub index_modified: Option<String>,
    /// The age of `index_modified` after which the source counts as
    /// stopped, in seconds.
    pub upstream_old_secs: u64,
    /// Whether every record of the index is held.
    pub complete: bool,
    /// The records held, by ID.
    pub files: BTreeMap<String, ManifestEntry>,
    /// The IDs whose record answered 404, with the index's time then.
    pub gone: BTreeMap<String, String>,
    /// The IDs whose record was over [`MAX_MANIFEST_FILE_BYTES`] and so
    /// was not fetched, with the index's time then; not asked again
    /// until the index gives another time. An ID may also be in `files`
    /// with another time: the copy fetched before the record grew, kept
    /// and still used (its CVEs are not fewer than before), and reported
    /// as old. Empty in a [`MANIFEST_SCHEMA_V1`] manifest.
    #[serde(default)]
    pub oversized: BTreeMap<String, String>,
    /// How many records the index last read lists (its `USN-*` IDs), so
    /// that a reader can tell how far a first fill has got. Left out by
    /// a fetcher from before it existed; at most [`MAX_MANIFEST_FILES`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index_ids: Option<u64>,
    /// How many of the index's IDs were still to fetch when the manifest
    /// was written, counted by the fetcher against that index. Left out
    /// by a fetcher from before it existed; at most `index_ids`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index_left: Option<u64>,
}

impl Manifest {
    /// An empty, incomplete manifest.
    pub fn new(source: &str, index_url: &str, upstream_old_secs: u64) -> Manifest {
        Manifest {
            schema: MANIFEST_SCHEMA.to_string(),
            source: source.to_string(),
            index_url: index_url.to_string(),
            index_modified: None,
            upstream_old_secs,
            complete: false,
            files: BTreeMap::new(),
            gone: BTreeMap::new(),
            oversized: BTreeMap::new(),
            index_ids: None,
            index_left: None,
        }
    }

    /// How far a fill has got: the IDs of the index that are settled, and
    /// `index_ids`. Settled is `index_ids` less `index_left`, which the
    /// fetcher counted against the index itself; from a manifest without
    /// `index_left`, the IDs held in `files`, `gone` or `oversized`, at
    /// most `index_ids` (that count can include IDs the index no longer
    /// lists). `None` when the manifest does not say how many the index
    /// lists.
    pub fn fill_progress(&self) -> Option<(u64, u64)> {
        let listed = self.index_ids?;
        if let Some(left) = self.index_left {
            return Some((listed.saturating_sub(left), listed));
        }
        let settled = self.files.len()
            + self.gone.len()
            + self
                .oversized
                .keys()
                .filter(|id| !self.files.contains_key(*id))
                .count();
        Some((
            u64::try_from(settled).unwrap_or(u64::MAX).min(listed),
            listed,
        ))
    }

    /// Check every field. `Err` is `manifest_bad_schema`,
    /// `manifest_bad_source`, `manifest_bad_url`, `manifest_bad_time`,
    /// `manifest_too_many`, `manifest_bad_id`, `manifest_bad_entry`,
    /// `manifest_both` (an ID in `files` and in `gone`, or in `gone` and
    /// in `oversized`) or `manifest_oversized_not_newer` (an ID in
    /// `files` and in `oversized` whose time in `oversized` is not newer
    /// than in `files`: only an older copy may be kept, as the fetcher
    /// keeps it). A [`MANIFEST_SCHEMA_V1`] manifest with `oversized` entries
    /// is `manifest_bad_schema`.
    pub fn check(&self) -> Result<(), &'static str> {
        let v1 = self.schema == MANIFEST_SCHEMA_V1;
        if self.schema != MANIFEST_SCHEMA && !(v1 && self.oversized.is_empty()) {
            return Err("manifest_bad_schema");
        }
        if !is_source_name(&self.source) {
            return Err("manifest_bad_source");
        }
        if !self.index_url.starts_with("https://")
            || self.index_url.len() > MAX_MANIFEST_URL
            || !self.index_url.bytes().all(|c| (0x21..=0x7e).contains(&c))
        {
            return Err("manifest_bad_url");
        }
        let time = |t: &str| crate::time::parse_rfc3339_utc(t.as_bytes()).is_some();
        if self.index_modified.as_deref().is_some_and(|t| !time(t)) {
            return Err("manifest_bad_time");
        }
        if self.files.len() > MAX_MANIFEST_FILES
            || self.gone.len() > MAX_MANIFEST_FILES
            || self
                .index_ids
                .is_some_and(|n| n > MAX_MANIFEST_FILES as u64)
        {
            return Err("manifest_too_many");
        }
        if self
            .index_left
            .is_some_and(|l| self.index_ids.is_none_or(|n| l > n))
        {
            return Err("manifest_bad_entry");
        }
        for (id, e) in &self.files {
            if !is_record_id(&self.source, id) {
                return Err("manifest_bad_id");
            }
            if !time(&e.modified)
                || e.bytes == 0
                || e.bytes > MAX_MANIFEST_FILE_BYTES
                || !is_sha256(&e.sha256)
            {
                return Err("manifest_bad_entry");
            }
        }
        for (id, t) in &self.gone {
            if !is_record_id(&self.source, id) {
                return Err("manifest_bad_id");
            }
            if !time(t) {
                return Err("manifest_bad_time");
            }
            if self.files.contains_key(id) {
                return Err("manifest_both");
            }
        }
        if self.oversized.len() > MAX_MANIFEST_OVERSIZED {
            return Err("manifest_too_many");
        }
        for (id, t) in &self.oversized {
            if !is_record_id(&self.source, id) {
                return Err("manifest_bad_id");
            }
            if !time(t) {
                return Err("manifest_bad_time");
            }
            if self.gone.contains_key(id) {
                return Err("manifest_both");
            }
            // Both times were checked above.
            let at = |t: &str| crate::time::parse_rfc3339_utc(t.as_bytes());
            if self.files.get(id).is_some_and(|e| at(&e.modified) >= at(t)) {
                return Err("manifest_oversized_not_newer");
            }
        }
        Ok(())
    }

    /// The bytes of the file: checked, one line. `Err` is a code of
    /// [`Manifest::check`], `manifest_encode_failed` or
    /// `manifest_too_large`.
    pub fn encode(&self) -> Result<Vec<u8>, &'static str> {
        self.check()?;
        let mut b = serde_json::to_vec(self).map_err(|_| "manifest_encode_failed")?;
        b.push(b'\n');
        if b.len() as u64 > MAX_MANIFEST_BYTES {
            return Err("manifest_too_large");
        }
        Ok(b)
    }
}

/// Read the manifest `name` in `dir`, which must belong to `uid`, with
/// its bytes, as the state file and the records are read. `Ok(None)`
/// when there is none. `Err` is a stable code: `manifest_unreadable`,
/// `manifest_not_file` (a symbolic link included), `manifest_wrong_owner`,
/// `manifest_writable`, `manifest_too_large`, `manifest_invalid`, or a
/// code of [`Manifest::check`]. The fetcher reads its own manifest with
/// this function too, so both apply the same rules.
pub fn read_manifest(
    dir: &Path,
    name: &str,
    uid: u32,
) -> Result<Option<(Manifest, Vec<u8>)>, &'static str> {
    let codes = Codes {
        unreadable: "manifest_unreadable",
        not_file: "manifest_not_file",
        wrong_owner: "manifest_wrong_owner",
        writable: "manifest_writable",
        too_large: "manifest_too_large",
    };
    let Some(bytes) = read_strict(&dir.join(name), uid, MAX_MANIFEST_BYTES, &codes)? else {
        return Ok(None);
    };
    let manifest: Manifest = serde_json::from_slice(&bytes).map_err(|_| "manifest_invalid")?;
    manifest.check()?;
    Ok(Some((manifest, bytes)))
}

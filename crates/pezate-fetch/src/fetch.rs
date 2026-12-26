// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! One fetcher run over the sources ([`run`]).
//!
//! A source of one file is fetched here ([`fetch_one`]); an OSV source,
//! an index and many records, in [`crate::osv`].

use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use pezate_config::webhook::Host;
use pezate_plan_model::StreamHash;
use serde_json::{json, Value};

use crate::https::{self, Caps, Client, Coding, Head, Origin};
use crate::sources::{Source, USER_AGENT};
use crate::state::{
    self, is_fetch_failure, is_validator, LastRun, SourceState, State, MAX_STATE_SOURCES,
    STATE_FILE,
};
use crate::{event_kind, jitter, osv, record, time};

/// Most bytes of a response head.
pub const MAX_HEAD: usize = 16 * 1024;
/// Longest backoff after failures, in seconds (1 day).
pub const MAX_BACKOFF: u64 = 24 * 3600;
/// Longest `Retry-After` honoured, in seconds (1 day); a longer one is
/// cut to this.
pub const MAX_RETRY_AFTER: u64 = 24 * 3600;
/// Mode of a fetched file.
pub const FILE_MODE: u32 = 0o600;
/// Default time limit of one fetch, in seconds.
pub const DEFAULT_TIMEOUT_SECS: u64 = 600;
/// Default age of an OSV index's newest time, or of the `Last-Modified`
/// time of a source of one file, after which the source counts as
/// stopped (`upstream_old`), in hours.
pub const DEFAULT_UPSTREAM_OLD_HOURS: u64 = 72;
/// Least and largest setting of that age, in hours.
pub const UPSTREAM_OLD_HOURS: (u64, u64) = (24, 168);
/// The failure of a source kept as gzip ([`Source::gzip`]) whose answer
/// is not a gzip file: a `Content-Encoding` other than one `gzip`, or a
/// body that does not start with the gzip magic bytes
/// ([`crate::https::Coding::Gzip`]). Nothing is written.
///
/// [`Source::gzip`]: crate::sources::Source
pub const NOT_GZIP: &str = "fetch_not_gzip";
/// The failure of a source that keeps the newest copy
/// ([`Source::keep_newest`]) whose 200 has no `Last-Modified` that is an
/// IMF-fixdate. Nothing is written.
///
/// [`Source::keep_newest`]: crate::sources::Source
pub const LAST_MODIFIED_MISSING: &str = "fetch_last_modified_missing";

/// What the run needs besides the sources.
#[derive(Debug, Clone)]
pub struct Settings {
    /// The collector's input directory, where fetched files go.
    pub input_dir: PathBuf,
    /// The fetcher's state directory (the state file).
    pub state_dir: PathBuf,
    /// The machine id file, read for the delay ([`jitter`]).
    pub machine_id: PathBuf,
    /// Cap of the delay before the first request, in seconds.
    pub jitter_max_secs: u64,
    /// Time limit of one fetch, from resolving to the last byte.
    pub timeout: Duration,
    /// The fetcher's uid, which must own both directories and the state
    /// file.
    pub uid: u32,
    /// The age of an OSV index's newest time, or of the `Last-Modified`
    /// time of a source of one file, after which the source counts as
    /// stopped (`upstream_old`), in seconds.
    pub upstream_old_secs: u64,
    /// The sources root turned off ([`crate::sources::Selection::off`]):
    /// each run marks their state rows `off` (and clears the mark of every
    /// other row), logs `fetch_source_off`, and never requests them.
    pub sources_off: Vec<&'static str>,
}

/// What happened to one source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Not due (interval or backoff).
    Skipped {
        /// Source name.
        source: &'static str,
    },
    /// 304: the file in the input directory is current.
    NotModified {
        /// Source name.
        source: &'static str,
    },
    /// A 200 whose `Last-Modified` is older than the file held: the body
    /// was dropped and the file held is current. Not a failure.
    OlderCopy {
        /// Source name.
        source: &'static str,
    },
    /// A new file was written.
    Written {
        /// Source name.
        source: &'static str,
        /// Bytes of the file.
        bytes: u64,
        /// SHA-256 of the file (`sha256:<hex>`).
        sha256: String,
    },
    /// An OSV source's index was read and its records brought up to date
    /// as far as this run went; the manifest was written (or was
    /// current).
    Updated {
        /// Source name.
        source: &'static str,
        /// Records written in this run.
        files: u64,
        /// Records dropped in this run (gone from the index, or 404).
        deleted: u64,
        /// Records still to fetch in a later run.
        remaining: u64,
        /// Whether the manifest is complete.
        complete: bool,
        /// SHA-256 of the manifest (`sha256:<hex>`).
        sha256: String,
    },
    /// The newest time in an OSV source's index, or the `Last-Modified`
    /// time of a source of one file, is older than the setting: the
    /// source itself has stopped moving. Not a failure;
    /// given besides the source's other outcome.
    UpstreamOld {
        /// Source name.
        source: &'static str,
        /// Age of the newest time, in whole hours.
        age_hours: u64,
    },
    /// The fetch failed. For a source of one file nothing was written;
    /// an OSV source may have written some records and its manifest
    /// (incomplete), but deleted none.
    Failed {
        /// Source name.
        source: &'static str,
        /// Failure code.
        code: String,
        /// The failure is on this host (a file could not be written), not
        /// the network's or the source's.
        local: bool,
        /// The source could not be reached: the name did not resolve, or
        /// no connection was made (refused, no route, or the time ran out
        /// before a connection was made). A time limit that ran out after
        /// the connection was made has the same `code` (`fetch_timeout`)
        /// but is not this ([`is_unreachable`]).
        unreachable: bool,
    },
}

/// Check a directory the fetcher uses: a real directory (not a symlink),
/// owned by `uid`, not writable by group or others. `Err` is a code:
/// `dir_missing`, `dir_not_dir`, `dir_wrong_owner`, `dir_writable`.
pub fn check_dir(dir: &Path, uid: u32) -> Result<(), &'static str> {
    let m = fs::symlink_metadata(dir).map_err(|_| "dir_missing")?;
    if !m.file_type().is_dir() {
        Err("dir_not_dir")
    } else if m.uid() != uid {
        Err("dir_wrong_owner")
    } else if m.mode() & 0o022 != 0 {
        Err("dir_writable")
    } else {
        Ok(())
    }
}

/// The fetcher's code for a failure of the shared client.
pub(crate) fn code(e: https::Error) -> &'static str {
    match e {
        https::Error::TlsSetup => "fetch_tls_setup",
        https::Error::Resolve => "fetch_resolve_failed",
        https::Error::AddressRefused => "fetch_address_refused",
        https::Error::Connect => "fetch_connect_failed",
        https::Error::Tls => "fetch_tls_failed",
        https::Error::Timeout | https::Error::ConnectTimeout => "fetch_timeout",
        https::Error::BadResponse => "fetch_bad_response",
        https::Error::HeadTooLarge => "fetch_head_too_large",
        https::Error::TooLarge => "fetch_too_large",
        https::Error::TransferEncoding => "fetch_transfer_encoding",
        https::Error::ContentEncoding => "fetch_content_encoding",
        https::Error::Sink => "fetch_write_failed",
    }
}

/// The exit status of a run whose only failures are of sources that could
/// not be reached: every failure is [`Outcome::Failed`] with
/// `unreachable` ([`is_unreachable`]) and none is on this host. Like 2,
/// it is not in the unit's `SuccessExitStatus=` or
/// `RestartForceExitStatus=`, so the unit ends failed as with 2 and
/// systemd's count of failed units is the same; the collector still runs
/// next (`OnFailure=`). It only
/// tells a host that cannot reach the sources (no name resolution, no
/// route, a firewall) from a source that answered wrongly or stalled;
/// nothing excuses it.
///
/// The value is one no convention gives a meaning, so that a reader of
/// `ExecMainStatus` cannot take it for another failure. From the
/// "PROCESS EXIT CODES" section of systemd.exec(5): not 0 or 1 (C
/// library), not 2 to 7 (LSB service exit codes; 4 is
/// `EXIT_NOPERMISSION`), not 64 to 78 (the BSD exit codes of sysexits.h),
/// and not 200 or above (the LSB leaves these to implementations, and
/// systemd uses them when it cannot start the process). From bash(1):
/// not 126 or 127, nor 128 plus a signal number (Linux signals end at
/// `SIGRTMAX`, 64, so up to 192). Not 101 (the status of a Rust panic),
/// and not 1, 2 or 3, which this program uses.
pub const EXIT_SOURCES_UNREACHABLE: u8 = 193;

/// Whether `e` of the shared client means the source could not be
/// reached at all: the name did not resolve ([`https::Error::Resolve`]),
/// no connection was made ([`https::Error::Connect`]), or the time ran
/// out before a connection was made ([`https::Error::ConnectTimeout`]).
/// A time limit that ran out after the connection was made
/// ([`https::Error::Timeout`], the same `fetch_timeout` code),
/// `fetch_address_refused` (the name resolved to an address the fetcher
/// refuses), TLS failures and every answer the source gave are not.
pub fn is_unreachable(e: https::Error) -> bool {
    matches!(
        e,
        https::Error::Resolve | https::Error::Connect | https::Error::ConnectTimeout
    )
}

/// The exit status of a run with these outcomes (the table in
/// `main.rs`): 1 when a failure was on this host, else 2 when a source
/// failed other than by being unreachable, else
/// [`EXIT_SOURCES_UNREACHABLE`] when every failure is of a source that
/// could not be reached ([`is_unreachable`]), else 3 when an OSV source
/// has more to fetch, else 0. So 1 > 2 > [`EXIT_SOURCES_UNREACHABLE`] > 3 > 0.
pub fn exit_status(outcomes: &[Outcome]) -> u8 {
    let mut local = false;
    let mut other = false;
    let mut unreachable = false;
    for o in outcomes {
        if let Outcome::Failed {
            local: l,
            unreachable: u,
            ..
        } = o
        {
            if *l {
                local = true;
            } else if *u {
                unreachable = true;
            } else {
                other = true;
            }
        }
    }
    let more = outcomes.iter().any(
        |o| matches!(o, Outcome::Updated { complete: false, remaining, .. } if *remaining > 0),
    );
    if local {
        1
    } else if other {
        2
    } else if unreachable {
        EXIT_SOURCES_UNREACHABLE
    } else if more {
        3
    } else {
        0
    }
}

/// The request: `GET` in HTTP/1.0 (so the answer is never chunked), the
/// fixed headers, `Accept-Encoding: identity` (no compression) or for a
/// source kept as gzip `Accept-Encoding: gzip` ([`coding`]), and the
/// stored validators when the request is `conditional`. Validators were
/// checked when stored ([`is_validator`]), so they cannot add a line.
pub fn request(src: &Source, st: &SourceState, conditional: bool) -> Vec<u8> {
    request_coded(src.host, src.path, st, conditional, coding(src))
}

/// The content coding the answer of `src` may have: gzip for a source
/// kept as gzip, else identity (every other source, and the notifier).
pub fn coding(src: &Source) -> Coding {
    if src.gzip() {
        Coding::Gzip
    } else {
        Coding::Identity
    }
}

/// [`request`] for `path` on `host`, with no compression. `path` is a
/// fixed path of the table or one built from it and a checked ID
/// ([`crate::osv`]).
pub(crate) fn request_to(host: &str, path: &str, st: &SourceState, conditional: bool) -> Vec<u8> {
    request_coded(host, path, st, conditional, Coding::Identity)
}

fn request_coded(
    host: &str,
    path: &str,
    st: &SourceState,
    conditional: bool,
    coding: Coding,
) -> Vec<u8> {
    let accept = match coding {
        Coding::Identity => "identity",
        Coding::Gzip => "gzip",
    };
    let mut head = format!(
        "GET {path} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: {USER_AGENT}\r\n\
         Accept-Encoding: {accept}\r\n",
    );
    if conditional {
        if let Some(e) = st.etag.as_deref().filter(|e| is_validator(e.as_bytes())) {
            head.push_str(&format!("If-None-Match: {e}\r\n"));
        }
        if let Some(m) = st
            .last_modified
            .as_deref()
            .filter(|m| is_validator(m.as_bytes()))
        {
            head.push_str(&format!("If-Modified-Since: {m}\r\n"));
        }
    }
    head.push_str("Connection: close\r\n\r\n");
    head.into_bytes()
}

/// The wait after `failures` failures in a row: the source's interval,
/// doubled for each failure after the first, at most [`MAX_BACKOFF`].
pub fn backoff(min_interval: u64, failures: u32) -> u64 {
    let shift = failures.saturating_sub(1).min(20);
    min_interval
        .max(1)
        .saturating_mul(1u64 << shift)
        .min(MAX_BACKOFF)
}

/// Whether a source with state `st` is due at `now`; when not, the reason
/// (`backoff` or `interval`) and the time it is due. A time further
/// ahead than the longest wait (a clock set back) does not hold the
/// source.
pub fn due(st: &SourceState, min_interval: u64, now: u64) -> Result<(), (&'static str, u64)> {
    if let Some(nb) = st.not_before {
        if now < nb && nb - now <= MAX_BACKOFF.max(MAX_RETRY_AFTER) {
            return Err(("backoff", nb));
        }
    }
    if let Some(la) = st.last_attempt {
        let next = la.saturating_add(min_interval);
        if now < next && next - now <= min_interval {
            return Err(("interval", next));
        }
    }
    Ok(())
}

/// The body, written to a file and hashed on the way.
pub(crate) struct Sink {
    file: fs::File,
    hash: StreamHash,
}

impl Write for Sink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.file.write(buf)?;
        self.hash.update(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

/// A successful fetch.
pub(crate) enum Got {
    NotModified,
    /// A 200 older than the file held ([`Outcome::OlderCopy`]), with its
    /// `Last-Modified`.
    OlderCopy {
        last_modified: String,
    },
    Written {
        bytes: u64,
        sha256: String,
        etag: Option<String>,
        last_modified: Option<String>,
    },
    /// An OSV source's index and records ([`crate::osv`]).
    Files {
        files: u64,
        deleted: u64,
        remaining: u64,
        complete: bool,
        sha256: String,
        etag: Option<String>,
        last_modified: Option<String>,
    },
}

/// A failed fetch.
pub(crate) struct Fail {
    pub(crate) code: String,
    pub(crate) local: bool,
    /// The source could not be reached ([`is_unreachable`]); only a failure
    /// of the shared client can be.
    pub(crate) unreachable: bool,
    pub(crate) retry_after: Option<u64>,
}

impl Fail {
    pub(crate) fn local(code: &str) -> Fail {
        Fail {
            code: code.to_string(),
            local: true,
            unreachable: false,
            retry_after: None,
        }
    }

    pub(crate) fn remote(code: &str) -> Fail {
        Fail {
            code: code.to_string(),
            local: false,
            unreachable: false,
            retry_after: None,
        }
    }

    /// The failure of an answer with `status` (not 200): its code, and the
    /// `Retry-After` of a 429 or 5xx.
    pub(crate) fn status(status: u16, head: &Head, now: u64) -> Fail {
        let retry_after = (status == 429 || (500..=599).contains(&status))
            .then(|| head.one("retry-after"))
            .flatten()
            .and_then(|v| time::retry_after(v, now));
        Fail {
            code: format!("fetch_http_{status}"),
            local: false,
            unreachable: false,
            retry_after,
        }
    }

    /// The failure of the shared client.
    pub(crate) fn client(e: https::Error) -> Fail {
        Fail {
            code: code(e).to_string(),
            local: e == https::Error::Sink,
            unreachable: is_unreachable(e),
            retry_after: None,
        }
    }
}

/// What one source's fetch gave the run: the result, and what to log
/// besides it (an OSV source's manifest reset, records written and an
/// old index), in order.
pub(crate) struct Step {
    pub(crate) got: Result<Got, Fail>,
    pub(crate) events: Vec<(&'static str, Value)>,
    pub(crate) upstream_old: Option<u64>,
}

impl From<Result<Got, Fail>> for Step {
    fn from(got: Result<Got, Fail>) -> Step {
        Step {
            got,
            events: Vec::new(),
            upstream_old: None,
        }
    }
}

/// A validator header of `head` that may be stored ([`is_validator`]).
pub(crate) fn validator(head: &Head, name: &str) -> Option<String> {
    head.one(name)
        .filter(|v| is_validator(v))
        .and_then(|v| String::from_utf8(v.to_vec()).ok())
}

/// The answer of [`get_to_file`].
pub(crate) enum Answer {
    /// A 200: the body is in the temporary file, synced, mode
    /// [`FILE_MODE`], for the caller to rename.
    Body {
        bytes: u64,
        sha256: String,
        head: Head,
    },
    /// Another status; nothing is left on disk.
    Status { status: u16, head: Head },
}

/// Send `req` to `host` and, on a 200, write the body (at most
/// `max_body` bytes) to the new temporary file `tmp`, hashing it on the
/// way. On any other answer or failure, `tmp` is removed.
pub(crate) fn get_to_file(
    client: &Client,
    host: &Host,
    req: &[u8],
    deadline: Instant,
    max_body: u64,
    tmp: &Path,
) -> Result<Answer, Fail> {
    get_to_file_coded(client, host, req, deadline, max_body, tmp, Coding::Identity)
}

/// [`get_to_file`] that takes a body in `coding`, written as it comes.
pub(crate) fn get_to_file_coded(
    client: &Client,
    host: &Host,
    req: &[u8],
    deadline: Instant,
    max_body: u64,
    tmp: &Path,
    coding: Coding,
) -> Result<Answer, Fail> {
    let file = new_tmp(tmp)?;
    let mut sink = Sink {
        file,
        hash: StreamHash::new(),
    };
    let caps = Caps {
        max_head: MAX_HEAD,
        max_body,
    };
    let fetched = client.fetch_coded(
        &Origin::public(host.clone()),
        req,
        deadline,
        caps,
        coding,
        &mut sink,
    );
    let fetched = match fetched {
        Ok(f) if f.head.status == 200 => f,
        Ok(f) => {
            drop(sink);
            let _ = fs::remove_file(tmp);
            return Ok(Answer::Status {
                status: f.head.status,
                head: f.head,
            });
        }
        Err(e) => {
            drop(sink);
            let _ = fs::remove_file(tmp);
            return Err(Fail::client(e));
        }
    };
    let Sink { file, hash } = sink;
    let synced = file
        .set_permissions(fs::Permissions::from_mode(FILE_MODE))
        .and_then(|()| file.sync_all());
    drop(file);
    if synced.is_err() {
        let _ = fs::remove_file(tmp);
        return Err(Fail::local("fetch_write_failed"));
    }
    Ok(Answer::Body {
        bytes: fetched.body_bytes,
        sha256: hash.finish(),
        head: fetched.head,
    })
}

fn is_file(p: &Path) -> bool {
    fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_file())
}

// The directories synced by `sync_dir` on this thread, in order: what
// the tests read to check that a rename was made durable.
#[cfg(test)]
thread_local! {
    pub(crate) static SYNCED_DIRS: std::cell::RefCell<Vec<PathBuf>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Sync the directory `dir` itself (fsync(2) on the directory: POSIX
/// leaves a rename durable only once the directory holding the new name
/// is synced), so that a rename into it survives a crash or a power loss.
pub(crate) fn sync_dir(dir: &Path) -> Result<(), Fail> {
    #[cfg(test)]
    SYNCED_DIRS.with(|d| d.borrow_mut().push(dir.to_path_buf()));
    fs::File::open(dir)
        .and_then(|f| f.sync_all())
        .map_err(|_| Fail::local("fetch_write_failed"))
}

/// Make a new temporary file `path` (removing one left by a crashed run).
pub(crate) fn new_tmp(path: &Path) -> Result<fs::File, Fail> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_dir() => return Err(Fail::local("fetch_write_failed")),
        Ok(_) => fs::remove_file(path).map_err(|_| Fail::local("fetch_write_failed"))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(Fail::local("fetch_write_failed")),
    }
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(FILE_MODE)
        .open(path)
        .map_err(|_| Fail::local("fetch_write_failed"))
}

/// One attempt at a source of one file ([`fetch_one`]), then the age of
/// its data, as for an OSV index ([`crate::osv`]): when the attempt
/// succeeded, the `Last-Modified` time of the file held (the one the 200
/// gave, or for a 304 the one kept in the state file) older than the
/// setting ([`Settings::upstream_old_secs`]) is logged
/// (`fetch_upstream_old`, with `last_modified`) and given as
/// [`Outcome::UpstreamOld`]. Not a failure. A source that sends no
/// `Last-Modified`, or one that is not an IMF-fixdate, is not checked.
fn single(s: &Settings, client: &Client, src: &Source, st: &SourceState, now: u64) -> Step {
    let got = fetch_one(s, client, src, st, now);
    let last_modified = match &got {
        Ok(Got::Written { last_modified, .. }) => last_modified.clone(),
        Ok(Got::NotModified | Got::OlderCopy { .. }) => st.last_modified.clone(),
        _ => None,
    };
    let mut step = Step::from(got);
    let Some(v) = last_modified else {
        return step;
    };
    let Some(at) = time::parse_http_date(v.as_bytes()) else {
        return step;
    };
    let age = now.saturating_sub(at);
    if age > s.upstream_old_secs {
        let age_hours = age / 3600;
        step.upstream_old = Some(age_hours);
        step.events.push((
            event_kind::FETCH_UPSTREAM_OLD,
            json!({"source": src.name, "last_modified": v,
                   "age_hours": age_hours, "limit_hours": s.upstream_old_secs / 3600}),
        ));
    }
    step
}

/// Fetch one source and, on a 200, replace its file and record in the
/// input directory. The file is renamed into place, the directory is
/// synced ([`sync_dir`]), and only then is the record written; a
/// directory that cannot be synced fails the fetch
/// (`fetch_write_failed`) and removes the record.
///
/// A source kept as gzip ([`Source::gzip`]) is asked for with
/// `Accept-Encoding: gzip` and its body written as it comes, never
/// decompressed; an answer that is not a gzip file fails with
/// [`NOT_GZIP`]. A source that keeps the newest copy
/// ([`Source::keep_newest`]) needs a `Last-Modified` on a 200
/// ([`LAST_MODIFIED_MISSING`]); when it is older than the one kept in the
/// state for the file held (RFC 9110 section 8.8.2: the time the origin
/// last changed the representation), the body is dropped, the file held
/// stays, and the fetch is [`Got::OlderCopy`]: a mirror or cache behind
/// the source must never take the data back in time.
///
/// [`Source::gzip`]: crate::sources::Source
/// [`Source::keep_newest`]: crate::sources::Source
fn fetch_one(
    s: &Settings,
    client: &Client,
    src: &Source,
    st: &SourceState,
    now: u64,
) -> Result<Got, Fail> {
    let host = Host::parse(src.host).map_err(|_| Fail::local("fetch_bad_source"))?;
    let data = s.input_dir.join(src.file);
    let conditional = is_file(&data) && (st.etag.is_some() || st.last_modified.is_some());
    let req = request(src, st, conditional);
    let tmp = s.input_dir.join(format!(".{}.tmp", src.file));
    let deadline = Instant::now() + s.timeout;
    let answer = get_to_file_coded(
        client,
        &host,
        &req,
        deadline,
        src.max_bytes,
        &tmp,
        coding(src),
    )
    .map_err(|f| {
        if src.gzip() && f.code == code(https::Error::ContentEncoding) {
            Fail::remote(NOT_GZIP)
        } else {
            f
        }
    })?;
    let (bytes, sha256, head) = match answer {
        Answer::Status { status: 304, .. } if conditional => return Ok(Got::NotModified),
        Answer::Status { status, head } => return Err(Fail::status(status, &head, now)),
        Answer::Body {
            bytes,
            sha256,
            head,
        } => (bytes, sha256, head),
    };
    if bytes == 0 {
        let _ = fs::remove_file(&tmp);
        return Err(Fail::remote("fetch_empty_body"));
    }
    if src.keep_newest {
        let given = validator(&head, "last-modified");
        let Some(at) = given
            .as_deref()
            .and_then(|v| time::parse_http_date(v.as_bytes()))
        else {
            let _ = fs::remove_file(&tmp);
            return Err(Fail::remote(LAST_MODIFIED_MISSING));
        };
        let held = st
            .last_modified
            .as_deref()
            .and_then(|v| time::parse_http_date(v.as_bytes()));
        if let (Some(held), Some(given)) = (held.filter(|_| is_file(&data)), given) {
            if at < held {
                let _ = fs::remove_file(&tmp);
                return Ok(Got::OlderCopy {
                    last_modified: given,
                });
            }
        }
    }
    if fs::rename(&tmp, &data).is_err() {
        let _ = fs::remove_file(&tmp);
        return Err(Fail::local("fetch_write_failed"));
    }
    // The new name is made durable before the record names its hash: a
    // crash must not leave a record of a file whose rename was lost.
    if let Err(f) = sync_dir(&s.input_dir) {
        // A record that does not match the file is worse than none.
        let _ = fs::remove_file(s.input_dir.join(src.record));
        return Err(f);
    }
    let rec = record::new(src, &time::format_time(now), bytes, &sha256);
    let written = rec
        .encode()
        .and_then(|b| record::write(&s.input_dir, src.record, &b));
    if written.is_err() {
        // A record that does not match the file is worse than none.
        let _ = fs::remove_file(s.input_dir.join(src.record));
        return Err(Fail::local("fetch_record_failed"));
    }
    Ok(Got::Written {
        bytes,
        sha256,
        etag: validator(&head, "etag"),
        last_modified: validator(&head, "last-modified"),
    })
}

/// The least time between two attempts of `src` in state `st`: for an
/// OSV source whose manifest is not complete yet and whose last attempt
/// did not fail, its shorter fill interval (the first fill goes on);
/// else the source's interval.
fn interval(s: &Settings, src: &Source, st: &SourceState) -> u64 {
    if fill_goes_on(s, src, st) {
        src.osv().map_or(src.min_interval, |o| o.fill_interval)
    } else {
        src.min_interval
    }
}

/// How long after the last attempt of a fill a run has the host's delay
/// again: one hour.
pub(crate) const FILL_PAUSE_SECS: u64 = 3600;

/// The wait before a run of a first fill whose last attempt is in `st`,
/// with `fill_interval` between the starts of two runs, at `now`; and
/// whether the run also has the host's delay ([`jitter`]). The last
/// attempt is the time the previous run started requesting, kept in the
/// state file before its first request, so the spacing holds whatever
/// starts the process (a restart, the timer, a person):
///
/// - interval passed: no wait and no delay, so the later runs of a fill
///   stay as staggered between hosts as its first run, which had the
///   delay (that run is not a fill run yet: it is due as usual, and so
///   is the run after a failure);
/// - interval passed long ago (more than [`FILL_PAUSE_SECS`], the host
///   was off or the fetcher stopped): no wait, the delay again;
/// - interval not passed: the rest of it, no delay;
/// - no last attempt known (the state file could not be used, or has no
///   row, while a manifest is not complete), or one ahead of `now` (the
///   clock went back): the whole interval from now, and the delay. When
///   it is not known when the last run started, the safe side is to wait.
fn fill_wait_secs(st: &SourceState, fill_interval: u64, now: u64) -> (u64, bool) {
    match st.last_attempt {
        Some(la) if la <= now => match la.saturating_add(fill_interval).checked_sub(now) {
            Some(rest) if rest > 0 => (rest, false),
            _ => (0, now - la > FILL_PAUSE_SECS),
        },
        _ => (fill_interval, true),
    }
}

/// Why `src` waits this run although `due` might let it go
/// ([`Source::wait_when_unknown`]): `state_reset` when the state file
/// could not be used, `clock_back` when its last attempt is ahead of
/// `now`. `None` otherwise, and always for a source without the flag.
///
/// [`Source::wait_when_unknown`]: crate::sources::Source
fn unknown_last_attempt(
    src: &Source,
    st: &SourceState,
    reset: bool,
    now: u64,
) -> Option<&'static str> {
    if !src.wait_when_unknown {
        return None;
    }
    if reset {
        return Some("state_reset");
    }
    match st.last_attempt {
        Some(la) if la > now => Some("clock_back"),
        _ => None,
    }
}

/// Whether the first fill of `src` in state `st` goes on: an OSV source
/// whose manifest is not complete and whose last attempt did not fail.
fn fill_goes_on(s: &Settings, src: &Source, st: &SourceState) -> bool {
    src.osv().is_some() && st.failures == 0 && osv::filling(s, src)
}

/// One run: every source in `sources` that is due is fetched once, after
/// one delay ([`jitter`]); each outcome is logged with `audit`, and the
/// state file is written once when the run has decided which sources are
/// due (with `last_run`, the run's start and how many are due), then
/// before and after each fetch.
///
/// An OSV source whose first fill goes on ([`fill_goes_on`]) is never
/// skipped for its interval: the run waits ([`fill_wait_secs`]) until
/// its fill interval has passed since the start of the previous run (the
/// last attempt in the state file), at most that interval, and fetches
/// it, with no delay of its own (unless its last attempt is more than
/// [`FILL_PAUSE_SECS`] old). Its runs then start at least one fill
/// interval apart whatever starts the process, and stay as staggered
/// between hosts as the first run of the fill, which had the delay. When
/// the last start is not known (the state file reset, or the clock went
/// back) the run waits a whole interval, and has the delay too. `clock` gives
/// seconds since 1970 and `sleep` waits. `Err` stops the run: a
/// directory refused, the state file or the audit log could not be
/// written.
pub fn run(
    s: &Settings,
    client: &Client,
    sources: &[Source],
    clock: &dyn Fn() -> u64,
    sleep: &mut dyn FnMut(Duration),
    audit: &mut dyn FnMut(&'static str, Value) -> Result<(), String>,
) -> Result<Vec<Outcome>, String> {
    check_dir(&s.input_dir, s.uid)
        .map_err(|c| format!("input directory {}: {c}", s.input_dir.display()))?;
    check_dir(&s.state_dir, s.uid)
        .map_err(|c| format!("state directory {}: {c}", s.state_dir.display()))?;
    let mut reset = false;
    let mut st = match state::read(&s.state_dir, s.uid) {
        Ok(v) => v.unwrap_or_default(),
        Err(code) => {
            audit(
                event_kind::FETCH_STATE_RESET,
                json!({"file": STATE_FILE, "code": code}),
            )?;
            reset = true;
            State::default()
        }
    };
    let now = clock();
    // Root's switch: every row says whether its source is turned off, as
    // this run's settings say, whatever the file said before (the file
    // is written below, every run).
    for (name, row) in st.sources.iter_mut() {
        row.off = s.sources_off.contains(&name.as_str());
    }
    for name in &s.sources_off {
        if !st.sources.contains_key(*name) {
            st.sources.insert(
                name.to_string(),
                SourceState {
                    off: true,
                    ..SourceState::default()
                },
            );
        }
    }
    let mut due_sources = Vec::new();
    let mut skipped = Vec::new();
    // Sources whose first attempt is spread ([`Source::first_spread`]):
    // not before this time.
    let mut spread = Vec::new();
    // Sources that wait because their last attempt is not known: their
    // interval starts now.
    let mut restarted = Vec::new();
    // Whether a source is due now (and so has the delay), and the
    // longest wait for a fill.
    let mut due_now = false;
    let mut fill_wait = 0u64;
    for src in sources {
        let cur = st.sources.get(src.name).cloned().unwrap_or_default();
        if let Some(reason) = unknown_last_attempt(src, &cur, reset, now) {
            skipped.push((src, (reason, now.saturating_add(src.min_interval))));
            restarted.push(src);
            continue;
        }
        if src.first_spread > 0 && cur.last_attempt.is_none() && cur.not_before.is_none() {
            let d = jitter::delay_secs(&s.machine_id, src.first_spread);
            if d > 0 {
                let next = now.saturating_add(d);
                skipped.push((src, ("first_spread", next)));
                spread.push((src, next));
                continue;
            }
        }
        if fill_goes_on(s, src, &cur) {
            let (wait, delayed) = fill_wait_secs(&cur, interval(s, src, &cur), now);
            fill_wait = fill_wait.max(wait);
            due_now |= delayed;
            due_sources.push(src);
            continue;
        }
        match due(&cur, interval(s, src, &cur), now) {
            Ok(()) => {
                due_now = true;
                due_sources.push(src);
            }
            // A spread first attempt still to come, not a backoff.
            Err(("backoff", next)) if cur.failures == 0 && cur.last_attempt.is_none() => {
                skipped.push((src, ("first_spread", next)));
            }
            Err(why) => skipped.push((src, why)),
        }
    }
    let delay = if due_now {
        jitter::delay_secs(&s.machine_id, s.jitter_max_secs).max(fill_wait)
    } else {
        fill_wait
    };
    let save =
        |st: &State| state::write(&s.state_dir, st).map_err(|c| format!("{STATE_FILE}: {c}"));
    // The run as a whole, written every run: with no source due, the run
    // fetches nothing, and `pezate status` reads that from the
    // collector's status file rather than calling the run a success. A
    // skipped source that is still failing (failures in a row, so it
    // waits out its backoff) is counted apart, with the first such
    // source's last failure code, so that such a run is not told as
    // having nothing due: the failure goes on.
    let failing: Vec<&SourceState> = skipped
        .iter()
        .filter_map(|(src, _)| st.sources.get(src.name))
        .filter(|row| row.failures > 0)
        .collect();
    let count = |n: usize| u32::try_from(n.min(MAX_STATE_SOURCES)).unwrap_or(0);
    st.last_run = Some(LastRun {
        started: now,
        due: count(due_sources.len()),
        failing: count(failing.len()),
        failing_code: failing
            .iter()
            .find_map(|row| row.last_failure.clone().filter(|c| is_fetch_failure(c))),
    });
    for src in &restarted {
        st.sources
            .entry(src.name.to_string())
            .or_default()
            .last_attempt = Some(now);
    }
    for (src, next) in &spread {
        st.sources
            .entry(src.name.to_string())
            .or_default()
            .not_before = Some(*next);
    }
    save(&st)?;
    let names: Vec<&str> = sources.iter().map(|x| x.name).collect();
    audit(
        event_kind::FETCH_STARTED,
        json!({"sources": names, "delay_secs": delay}),
    )?;
    for name in &s.sources_off {
        audit(event_kind::FETCH_SOURCE_OFF, json!({"source": name}))?;
    }
    let mut out = Vec::new();
    for (src, (reason, next)) in skipped {
        audit(
            event_kind::FETCH_SKIPPED_INTERVAL,
            json!({"source": src.name, "reason": reason, "next": time::format_time(next)}),
        )?;
        out.push(Outcome::Skipped { source: src.name });
    }
    if delay > 0 {
        sleep(Duration::from_secs(delay));
    }
    for src in due_sources {
        let now = clock();
        let mut cur = st.sources.get(src.name).cloned().unwrap_or_default();
        // Recorded before the request, so a crash still keeps the interval.
        cur.last_attempt = Some(now);
        st.sources.insert(src.name.to_string(), cur.clone());
        save(&st)?;
        let step = match src.osv() {
            None => single(s, client, src, &cur, now),
            Some(o) => osv::fetch(s, client, src, o, &cur, now, sleep),
        };
        for (kind, data) in step.events {
            audit(kind, data)?;
        }
        if let Some(age_hours) = step.upstream_old {
            out.push(Outcome::UpstreamOld {
                source: src.name,
                age_hours,
            });
        }
        match step.got {
            Ok(Got::NotModified) => {
                cur.last_success = Some(now);
                cur.failures = 0;
                cur.last_failure = None;
                cur.not_before = None;
                audit(event_kind::FETCH_NOT_MODIFIED, json!({"source": src.name}))?;
                out.push(Outcome::NotModified { source: src.name });
            }
            Ok(Got::OlderCopy { last_modified }) => {
                // As a 304: the file held is the newest; its validators
                // stay.
                cur.last_success = Some(now);
                cur.failures = 0;
                cur.last_failure = None;
                cur.not_before = None;
                audit(
                    event_kind::FETCH_OLDER_COPY,
                    json!({"source": src.name, "last_modified": last_modified,
                           "kept_last_modified": cur.last_modified}),
                )?;
                out.push(Outcome::OlderCopy { source: src.name });
            }
            Ok(Got::Written {
                bytes,
                sha256,
                etag,
                last_modified,
            }) => {
                cur.last_success = Some(now);
                cur.failures = 0;
                cur.last_failure = None;
                cur.not_before = None;
                cur.etag = etag;
                cur.last_modified = last_modified;
                audit(
                    event_kind::FETCH_WRITTEN,
                    json!({"source": src.name, "file": src.file, "bytes": bytes,
                           "sha256": sha256, "record": src.record}),
                )?;
                out.push(Outcome::Written {
                    source: src.name,
                    bytes,
                    sha256,
                });
            }
            Ok(Got::Files {
                files,
                deleted,
                remaining,
                complete,
                sha256,
                etag,
                last_modified,
            }) => {
                cur.last_success = Some(now);
                cur.failures = 0;
                cur.last_failure = None;
                cur.not_before = None;
                cur.etag = etag;
                cur.last_modified = last_modified;
                out.push(Outcome::Updated {
                    source: src.name,
                    files,
                    deleted,
                    remaining,
                    complete,
                    sha256,
                });
            }
            Err(f) => {
                cur.failures = cur.failures.saturating_add(1);
                // Only a code of the fixed set is kept (every code made
                // here is one; see the tests).
                cur.last_failure = Some(f.code.clone()).filter(|c| is_fetch_failure(c));
                let wait = backoff(src.min_interval, cur.failures)
                    .max(f.retry_after.unwrap_or(0).min(MAX_RETRY_AFTER));
                let next = now.saturating_add(wait);
                cur.not_before = Some(next);
                audit(
                    event_kind::FETCH_FAILED,
                    json!({"source": src.name, "code": f.code, "failures": cur.failures,
                           "next": time::format_time(next)}),
                )?;
                out.push(Outcome::Failed {
                    source: src.name,
                    code: f.code,
                    local: f.local,
                    unreachable: f.unreachable,
                });
            }
        }
        st.sources.insert(src.name.to_string(), cur);
        save(&st)?;
    }
    Ok(out)
}

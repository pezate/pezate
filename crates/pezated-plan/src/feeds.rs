// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Reading the collector's feed directory (`pezate-feed/1`, see
//! [`pezate_plan_model::feed`]) into the advisory records [`crate::gather`]
//! matches.
//!
//! Only the file names of the known sources are read
//! (`<source>.json` for each of [`pezate_plan_model::feed::SOURCES`]);
//! anything else in the directory is ignored. Whoever can replace a feed
//! decides which CVEs are fixed at which versions, so the directory and
//! each file are opened the way the executor opens its configuration:
//!
//! - the directory with `openat2` from `/` and
//!   `RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`, so no link is followed
//!   in any component; the path must be absolute and normalised, each
//!   component `[A-Za-z0-9._-]`; where `openat2` answers `ENOSYS` (a
//!   kernel before 5.6, or systemd's `RestrictSUIDSGID=yes` filter),
//!   [`pezate_safe_open`] walks the path one component at a time with the
//!   same checks, never with an `openat` that follows links;
//! - each file with `openat2` below that directory descriptor
//!   (`RESOLVE_BENEATH` as well) and `O_NOFOLLOW`;
//! - the directory and every file must belong to the collector's uid
//!   (`owner`) and not be writable by group or others, and the file must
//!   be a regular file. The planner, in the collector's group, may read
//!   them but never write them.
//!
//! Each file is parsed strictly and must name the source its file name
//! says. Its SHA-256, as read, is returned with it so the planner can log
//! it (`feed_read`) and it can be joined with the collector's
//! `feed_written` line.
//!
//! The records for the host's release codename become [`Advisory`]
//! records, one per CVE and package. When several advisories fix the same
//! CVE in the same package (a regression notice after the first), the
//! highest fixed version is kept. Feeds carry no free text and no KEV
//! flag, so `description` is `None` and `kev` is `false`. The records of
//! a source-keyed feed ([`feed::SOURCE_KEYED`]) name source packages and
//! are first widened to the installed binaries of that source
//! ([`crate::widen`]); the records of any other feed name binaries and
//! are used as they are.
//!
//! The feeds say nothing about how current they are. [`stale`] tells it
//! from the collector's status file, as `pezate status` does: the file
//! missing, refused or itself old, or a feed's source not fetched fresh
//! within the threshold.

use std::collections::BTreeMap;
use std::io::Read;
use std::os::fd::OwnedFd;
use std::path::Path;

use pezate_pkgver::Format;
use pezate_plan_model::collect_status::{CollectStatus, STATUS_STALE};
use pezate_plan_model::feed::{self, Feed};
use rustix::fs::{self as rfs, FileType, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;

use crate::widen::{self, WidenCounts};
use crate::{Advisory, AdvisoryFile, PlanError, ADVISORY_SCHEMA};

/// The collector's user, who alone may own the feed directory and files.
pub const COLLECTOR_USER: &str = "pezate-collect";

/// One feed as read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadFeed {
    /// The feed, checked.
    pub feed: Feed,
    /// SHA-256 of the file's bytes, as read: the same value as the
    /// collector's `feed_written` `sha256`.
    pub sha256: String,
}

const NO_LINKS: ResolveFlags = ResolveFlags::NO_SYMLINKS.union(ResolveFlags::NO_MAGICLINKS);
const BELOW: ResolveFlags = NO_LINKS.union(ResolveFlags::BENEATH);

fn from_errno(e: Errno) -> PlanError {
    PlanError::new(match e {
        Errno::NOSYS => "openat2_unavailable",
        Errno::LOOP | Errno::XDEV => "feed_link_in_path",
        Errno::NOTDIR => "feed_dir_not_dir",
        Errno::ACCESS | Errno::PERM => "feed_permission",
        _ => "feed_unreadable",
    })
}

fn is_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 255
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

fn check_owner(st: &rfs::Stat, owner: u32) -> Result<(), PlanError> {
    if st.st_uid != owner {
        return Err(PlanError::new("feed_wrong_owner"));
    }
    if st.st_mode & 0o022 != 0 {
        return Err(PlanError::new("feed_writable_by_others"));
    }
    Ok(())
}

fn open_dir(dir: &Path, owner: u32) -> Result<OwnedFd, PlanError> {
    let bad = || PlanError::new("bad_feed_dir");
    let text = dir.to_str().ok_or_else(bad)?;
    let rest = text.strip_prefix('/').ok_or_else(bad)?;
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    if rest.is_empty() || !rest.split('/').all(is_name) {
        return Err(bad());
    }
    let root = rfs::open(
        "/",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(from_errno)?;
    let fd = pezate_safe_open::openat2(
        &root,
        rest,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        NO_LINKS,
    )
    .map_err(|e| match e {
        Errno::NOENT => PlanError::new("feed_dir_unreadable"),
        e => from_errno(e),
    })?;
    let st = rfs::fstat(&fd).map_err(from_errno)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
        return Err(PlanError::new("feed_dir_not_dir"));
    }
    check_owner(&st, owner)?;
    Ok(fd)
}

/// Open and read `name` in `dir`; `None` when there is no such name.
fn read_in(dir: &OwnedFd, name: &str, owner: u32) -> Result<Option<Vec<u8>>, PlanError> {
    let fd = match pezate_safe_open::openat2(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOCTTY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        BELOW,
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(Errno::LOOP) => return Err(PlanError::new("feed_not_file")),
        Err(e) => return Err(from_errno(e)),
    };
    let st = rfs::fstat(&fd).map_err(from_errno)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(PlanError::new("feed_not_file"));
    }
    check_owner(&st, owner)?;
    let max = feed::MAX_FEED_BYTES as u64;
    if u64::try_from(st.st_size).map_or(true, |n| n > max) {
        return Err(PlanError::new("feed_too_large"));
    }
    let mut buf = Vec::new();
    std::fs::File::from(fd)
        .take(max + 1)
        .read_to_end(&mut buf)
        .map_err(|_| PlanError::new("feed_unreadable"))?;
    if buf.len() as u64 > max {
        return Err(PlanError::new("feed_too_large"));
    }
    Ok(Some(buf))
}

/// Read every known feed in the absolute directory `dir`, which with its
/// files must belong to uid `owner` (in production the uid of
/// [`COLLECTOR_USER`], see [`uid_of`]). Refuses with `no_feeds` when none
/// is there.
pub fn read_dir(dir: &Path, owner: u32, format: Format) -> Result<Vec<ReadFeed>, PlanError> {
    let dfd = open_dir(dir, owner)?;
    let mut out = Vec::new();
    for source in feed::SOURCES {
        let Some(name) = feed::file_name(source) else {
            continue;
        };
        let Some(buf) = read_in(&dfd, &name, owner)? else {
            continue;
        };
        let f = Feed::parse(&buf, format).map_err(|e| match e.step {
            Some(i) => PlanError::at_record("bad_feed", i),
            None => PlanError::new("bad_feed"),
        })?;
        if f.source != *source {
            return Err(PlanError::new("feed_source_mismatch"));
        }
        out.push(ReadFeed {
            feed: f,
            sha256: pezate_plan_model::hash_bytes(&buf),
        });
    }
    if out.is_empty() {
        return Err(PlanError::new("no_feeds"));
    }
    Ok(out)
}

/// The data of the planner's `openat2_fallback` audit line, logged once
/// per run when `used` ([`pezate_safe_open::fallback_used`] after the
/// feeds were read): the feeds were opened by the component walk because
/// `openat2` answered `ENOSYS`. `None` when `openat2` was used.
pub fn fallback_event(used: bool) -> Option<serde_json::Value> {
    used.then(|| serde_json::json!({ "code": pezate_safe_open::FALLBACK_CODE }))
}

/// The collector's status file (`pezate-collect-status/1`), read with
/// `--feed-dir` to tell whether the feeds are stale ([`stale`]).
pub const COLLECT_STATUS_PATH: &str = "/var/lib/pezate-collect/status/collect-status.json";
/// No collector status file: nothing says the feeds are current.
pub const STATUS_MISSING: &str = "collector_status_missing";
/// The collector status file was refused; the detail is the reason code.
pub const STATUS_INVALID: &str = "collector_status_invalid";
/// A feed's source never succeeded, or has no entry in the status file;
/// the detail is the last result code, if any.
pub const FEED_NEVER: &str = "feed_never";
/// The first fill of a source goes on and its feed has never been
/// written: not all notices have been read yet. The detail is the
/// progress, `<fetched> of <listed> records fetched`, or
/// [`FEED_NOT_WRITTEN_YET`] for a source of one file ([`first_fill`]).
pub const FEED_FIRST_FILL: &str = pezate_plan_model::collect_status::FEED_FIRST_FILL;
/// A feed's last success (the fetcher's last fresh fetch) is older than
/// [`FEED_STALE_SECS`](pezate_plan_model::collect_status::FEED_STALE_SECS); the detail is that time.
pub const FEED_STALE: &str = "feed_stale";

/// The OSV-fed feed read was made from the OSV input while its index had
/// stopped moving ([`upstream_old_hours`]); the detail is the index's
/// newest time. The same code as the collector's warning in `pezate
/// status`.
pub const OSV_UPSTREAM_OLD: &str = "osv_upstream_old";

/// One reason the feeds read are stale, as `pezate status` tells it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stale {
    /// [`STATUS_MISSING`], [`STATUS_INVALID`], [`STATUS_STALE`],
    /// [`FEED_NEVER`], [`FEED_FIRST_FILL`], [`FEED_STALE`] or
    /// [`OSV_UPSTREAM_OLD`].
    pub code: &'static str,
    /// The source it is about, if any.
    pub source: Option<String>,
    /// A time or a code, if any.
    pub detail: Option<String>,
}

/// Why the `feeds` read are stale at `now` (seconds since 1970), from the
/// collector's status file as read (`Ok(None)` when missing), with the
/// same threshold as `pezate status` ([`FEED_STALE_SECS`](pezate_plan_model::collect_status::FEED_STALE_SECS)). Empty when
/// they are current. `sources` are the host's feed sources
/// ([`host_sources`]), for [`first_fill`].
///
/// The status file itself is checked first: missing, refused, or written
/// more than [`FEED_STALE_SECS`](pezate_plan_model::collect_status::FEED_STALE_SECS) ago ([`CollectStatus::is_old`]: the
/// fetcher's timer, which starts the collector, stopped), every feed is
/// stale whatever the file says per source. Then each feed read: its
/// source must have succeeded, within the threshold, and must not have
/// been made from an OSV index that had stopped moving
/// ([`OSV_UPSTREAM_OLD`]). Last, every source
/// of the file whose first fill goes on ([`first_fill`]) is
/// [`FEED_FIRST_FILL`], whether or not it has a feed to read; and when
/// the file is missing or refused, so is each of the host's `sources`
/// of which no feed was read (its fill may still go on). Each source is
/// judged on its own entry of the status file.
pub fn stale(
    status: Result<Option<CollectStatus>, &'static str>,
    feeds: &[ReadFeed],
    now: i64,
    sources: &[&str],
) -> Vec<Stale> {
    let one = |code, source: Option<&str>, detail: Option<&str>| Stale {
        code,
        source: source.map(str::to_string),
        detail: detail.map(str::to_string),
    };
    let s = match status {
        Ok(Some(s)) => s,
        Ok(None) => {
            let mut out = vec![one(STATUS_MISSING, None, None)];
            out.extend(first_fill(Ok(None), feeds, sources));
            return out;
        }
        Err(code) => {
            let mut out = vec![one(STATUS_INVALID, None, Some(code))];
            out.extend(first_fill(Err(code), feeds, sources));
            return out;
        }
    };
    let mut out = Vec::new();
    if s.is_old(now) {
        out.push(one(STATUS_STALE, None, Some(&s.written)));
    }
    for f in feeds {
        let src = Some(f.feed.source.as_str());
        match s.source(&f.feed.source) {
            None => out.push(one(FEED_NEVER, src, None)),
            Some(e) => match &e.last_success {
                None if e.osv_first_fill.is_some() => {}
                None => out.push(one(FEED_NEVER, src, Some(&e.last_result))),
                Some(t) if e.is_stale(now) => out.push(one(FEED_STALE, src, Some(t))),
                Some(_) => {}
            },
        }
        if let Some(e) = s.source(&f.feed.source) {
            if e.osv_upstream_old_hours(now).is_some() {
                out.push(one(OSV_UPSTREAM_OLD, src, e.osv_upstream_old.as_deref()));
            }
        }
    }
    out.extend(first_fill(Ok(Some(s)), feeds, sources));
    out
}

/// How old the OSV index was, in whole hours, when the OSV-fed feed
/// among `feeds` (the feeds read) was made from it while it had stopped
/// moving: the collector's status file as read marks that source
/// `osv_upstream_old` without `osv_fallback`
/// ([`SourceStatus::osv_upstream_old_hours`] at `now`). `None` when no
/// such feed was read, when the index was fresh, and when the file is
/// missing or refused (then [`stale`] already says the feeds are stale).
///
/// [`SourceStatus::osv_upstream_old_hours`]: pezate_plan_model::collect_status::SourceStatus::osv_upstream_old_hours
pub fn upstream_old_hours(
    status: &Result<Option<CollectStatus>, &'static str>,
    feeds: &[ReadFeed],
    now: i64,
) -> Option<u64> {
    let osv = pezate_plan_model::collect_status::OSV_FEED;
    if !feeds.iter().any(|f| f.feed.source == osv) {
        return None;
    }
    let Ok(Some(s)) = status else {
        return None;
    };
    s.source(osv)?.osv_upstream_old_hours(now)
}

/// The issues the Debian tracker lists with no fixed version for the
/// host's release ([`DebianCounts::open`]), when a `debian-tracker` feed
/// is among `feeds` (the feeds read) and the collector's status file as
/// read has counts above 0 for it ([`SourceStatus::debian_counts`]).
/// `None` otherwise: on a host whose feeds are the Ubuntu notices
/// always, and when the file is missing or refused.
///
/// [`DebianCounts::open`]: pezate_plan_model::collect_status::DebianCounts::open
/// [`SourceStatus::debian_counts`]: pezate_plan_model::collect_status::SourceStatus::debian_counts
pub fn debian_open(
    status: &Result<Option<CollectStatus>, &'static str>,
    feeds: &[ReadFeed],
) -> Option<u64> {
    let deb = pezate_plan_model::collect_status::DEBIAN_FEED;
    if !feeds.iter().any(|f| f.feed.source == deb) {
        return None;
    }
    let Ok(Some(s)) = status else {
        return None;
    };
    let n = s.source(deb)?.debian_counts?.open();
    (n > 0).then_some(n)
}

/// How the first fill of a source is told from the collector's status
/// file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FillRule {
    /// Read from many records over several runs: the entry's
    /// `osv_first_fill` gives the progress.
    Progress,
    /// One file: the fill goes on while the entry has no success and its
    /// feed has never been written.
    FeedWritten,
}

/// The first-fill rule of each source; a source not listed is told by
/// [`FillRule::Progress`].
const FILL_RULES: &[(&str, FillRule)] = &[
    (feed::UBUNTU_USN, FillRule::Progress),
    (feed::DEBIAN_TRACKER, FillRule::FeedWritten),
];

fn fill_rule(source: &str) -> FillRule {
    FILL_RULES
        .iter()
        .find(|(s, _)| *s == source)
        .map_or(FillRule::Progress, |(_, r)| *r)
}

/// The detail of a [`FillRule::FeedWritten`] source's first fill.
pub const FEED_NOT_WRITTEN_YET: &str = "its feed has not been written yet";

/// The feed sources of the host whose os-release `ID` is `os_id`
/// ([`feed::os_sources`]), for the first-fill warnings when the
/// collector's status file cannot tell ([`first_fill`]). `None` (the
/// release was given on the command line, so os-release was not read)
/// and an `ID` with no source give the Ubuntu notices, as before the ID
/// was read.
pub fn host_sources(os_id: Option<&str>) -> &'static [&'static str] {
    match os_id.map(feed::os_sources) {
        Some(s) if !s.is_empty() => s,
        _ => &[feed::UBUNTU_USN],
    }
}

/// The sources whose first fill goes on in the collector's status file
/// as read ([`FEED_FIRST_FILL`]): not all notices have been read yet, so
/// neither a plan nor "nothing to plan" is a complete answer. Each source
/// by its own rule: a source read from many records over several runs
/// (the Ubuntu notices) while its entry has `osv_first_fill`, with the
/// progress as the detail; a source of one file (the Debian tracker)
/// while its entry has no success and no feed of it was read, with
/// [`FEED_NOT_WRITTEN_YET`].
///
/// When the file is missing or refused, it cannot tell, so this fails
/// closed: each of the host's `sources` ([`host_sources`]) is taken as
/// possibly in its first fill (no detail) unless a feed of it is among
/// `feeds` (the feeds read). The collector writes a feed only from a
/// complete input, so a host that has it has finished its first fill,
/// and its plans are not marked.
pub fn first_fill(
    status: Result<Option<CollectStatus>, &'static str>,
    feeds: &[ReadFeed],
    sources: &[&str],
) -> Vec<Stale> {
    let read = |src: &str| feeds.iter().any(|f| f.feed.source == src);
    let Ok(Some(s)) = status else {
        return sources
            .iter()
            .filter(|src| !read(src))
            .map(|src| Stale {
                code: FEED_FIRST_FILL,
                source: Some((*src).to_string()),
                detail: None,
            })
            .collect();
    };
    s.sources
        .iter()
        .filter(|e| e.last_success.is_none())
        .filter_map(|e| {
            let detail = match fill_rule(&e.source) {
                FillRule::Progress => {
                    let f = e.osv_first_fill?;
                    format!("{} of {} records fetched", f.fetched, f.listed)
                }
                FillRule::FeedWritten if read(&e.source) => return None,
                FillRule::FeedWritten => FEED_NOT_WRITTEN_YET.to_string(),
            };
            Some(Stale {
                code: FEED_FIRST_FILL,
                source: Some(e.source.clone()),
                detail: Some(detail),
            })
        })
        .collect()
}

/// The text that says not all notices have been read yet, for the
/// first-fill warnings among `stale` ([`FEED_FIRST_FILL`]): `not all
/// notices have been read yet (the first fill of <source> goes on: <n>
/// of <m> records fetched)`. `None` when there is none.
pub fn not_all_read(stale: &[Stale]) -> Option<String> {
    let parts: Vec<String> = stale
        .iter()
        .filter(|w| w.code == FEED_FIRST_FILL)
        .map(|w| {
            let src = w.source.as_deref().unwrap_or("-");
            match w.detail.as_deref() {
                Some(d) => format!("the first fill of {src} goes on: {d}"),
                None => format!(
                    "the first fill of {src} may still go on: the collector's status file \
                     is missing or refused"
                ),
            }
        })
        .collect();
    if parts.is_empty() {
        return None;
    }
    Some(format!(
        "{} ({})",
        pezate_plan_model::collect_status::NOT_ALL_NOTICES_READ,
        parts.join("; ")
    ))
}

/// What the planner does about having no feed (`no_feeds`,
/// `no_feed_for_release`) while a first fill may go on
/// ([`fill_refusal`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FillRefusal {
    /// The collector's status file shows a source's first fill going on,
    /// with its progress: the planner waits for it and does not fail.
    /// The text is the progress line,
    /// [`pezate_plan_model::collect_status::first_fill_line`].
    Waiting(String),
    /// A first fill may go on, but the status file cannot show its
    /// progress (missing or refused, or only a source of one file whose
    /// feed is not written yet): the refusal stays a failure, with this
    /// text added ([`not_all_read`], that no procedure is made until it
    /// ends, and what to do then). No time is given.
    Refused(String),
}

/// What the planner does about having no feed (`no_feeds`,
/// `no_feed_for_release`) from the collector's status file as read;
/// `feeds` are the feeds read and `sources` the host's sources, as for
/// [`first_fill`]. [`FillRefusal::Waiting`] when the file shows a source
/// whose first fill goes on with its progress (`osv_first_fill`): the
/// line names each source still in its first fill. Else
/// [`FillRefusal::Refused`] while [`first_fill`] finds one, and `None`
/// when no first fill goes on (the refusal is a plain failure).
pub fn fill_refusal(
    status: Result<Option<CollectStatus>, &'static str>,
    feeds: &[ReadFeed],
    sources: &[&str],
) -> Option<FillRefusal> {
    let t = not_all_read(&first_fill(status.clone(), feeds, sources))?;
    if let Ok(Some(s)) = &status {
        let read = |src: &str| feeds.iter().any(|f| f.feed.source == src);
        if s.sources.iter().any(|e| {
            e.last_success.is_none()
                && fill_rule(&e.source) == FillRule::Progress
                && e.osv_first_fill.is_some()
        }) {
            let parts: Vec<String> = s
                .sources
                .iter()
                .filter(|e| e.last_success.is_none())
                .filter_map(|e| match fill_rule(&e.source) {
                    FillRule::Progress => e.osv_first_fill.map(|f| f.part(&e.source)),
                    FillRule::FeedWritten if read(&e.source) => None,
                    FillRule::FeedWritten => Some(format!("{FEED_NOT_WRITTEN_YET} ({})", e.source)),
                })
                .collect();
            return Some(FillRefusal::Waiting(
                pezate_plan_model::collect_status::first_fill_line(&parts),
            ));
        }
    }
    Some(FillRefusal::Refused(format!(
        "{t}; no procedure is made until it ends. {FILL_RUN_AGAIN} after it ends."
    )))
}

/// The word of the planner's line while it waits for a first fill
/// ([`FillRefusal::Waiting`]): `nothing to plan yet: waiting for the first
/// fill: <progress line>`.
pub const WAITING_FOR_FILL: &str = "waiting for the first fill";

/// The next step after a refusal during a first fill ([`fill_refusal`]):
/// the planner is started by hand, from its unit.
pub const FILL_RUN_AGAIN: &str = "Run the planner again (systemctl start pezated-plan.service)";

/// The uid of `user` in the text of a `passwd` file. System users made by
/// `systemd-sysusers` are always listed there, so no NSS lookup is
/// needed.
pub fn uid_of(passwd: &str, user: &str) -> Option<u32> {
    passwd.lines().find_map(|l| {
        let mut f = l.split(':');
        (f.next()? == user).then_some(())?;
        f.next()?;
        f.next()?.parse().ok()
    })
}

/// What [`advisories`] reads of the host to widen a source-keyed feed
/// ([`crate::widen`]).
#[derive(Debug, Clone, Copy)]
pub struct Host<'a> {
    /// The dpkg status database: which source each installed binary
    /// comes from.
    pub db: &'a pezate_pkgdb::Db,
    /// The running kernel's release, checked
    /// ([`crate::kernel::parse_osrelease`]); `None` when unknown.
    pub running_release: Option<&'a str>,
}

/// The advisory records for `release` from binary-keyed feeds only, as
/// before source-keyed feeds existed: [`advisories_for_host`] without a
/// host. A source-keyed feed among `feeds` is refused
/// (`source_keyed_needs_host`) rather than matched against nothing.
pub fn advisories(
    feeds: &[ReadFeed],
    release: &str,
    format: Format,
) -> Result<AdvisoryFile, PlanError> {
    if feeds.iter().any(|f| feed::is_source_keyed(&f.feed.source)) {
        return Err(PlanError::new("source_keyed_needs_host"));
    }
    let db = pezate_pkgdb::Db::default();
    let host = Host {
        db: &db,
        running_release: None,
    };
    advisories_for_host(feeds, release, format, &host).map(|(file, _)| file)
}

/// The advisory records for `release`. Refuses with `bad_release` for a
/// malformed codename and `no_feed_for_release` when no feed has any
/// record for it, so a wrong codename cannot quietly mean "nothing to
/// plan".
///
/// The records of a source-keyed feed are widened to the installed
/// binaries of their source on `host` ([`crate::widen`]); the counts of
/// that are returned, `None` when no source-keyed feed was read (so the
/// result of binary-keyed feeds alone is as it always was). Then the
/// records go through the checks of an advisory file
/// ([`AdvisoryFile::check_records`]), and over [`widen::MAX_WIDENED`]
/// they are refused (`too_many_widened`).
pub fn advisories_for_host(
    feeds: &[ReadFeed],
    release: &str,
    format: Format,
    host: &Host<'_>,
) -> Result<(AdvisoryFile, Option<WidenCounts>), PlanError> {
    if !feed::is_release(release) {
        return Err(PlanError::new("bad_release"));
    }
    let index = feeds
        .iter()
        .any(|f| feed::is_source_keyed(&f.feed.source))
        .then(|| widen::Index::of(host.db));
    let mut counts = index.as_ref().map(|i| i.counts.clone());
    let mut over = std::collections::BTreeSet::new();
    let mut best: BTreeMap<(&str, &str), &str> = BTreeMap::new();
    let mut kernel: BTreeMap<(&str, &str), &str> = BTreeMap::new();
    let mut meta: BTreeMap<(&str, &str), &str> = BTreeMap::new();
    let mut own: BTreeMap<(&str, &str), &str> = BTreeMap::new();
    // The binaries of `own` whose version is their source's with an
    // epoch added (widen::epoch_shape).
    let mut own_epoch: std::collections::BTreeSet<&str> = Default::default();
    let mut any = false;
    for f in feeds.iter().map(|r| &r.feed) {
        let keyed = feed::is_source_keyed(&f.source);
        for (i, r) in f
            .records
            .iter()
            .filter(|r| r.release == release)
            .enumerate()
        {
            any = true;
            if !keyed {
                for cve in &r.cves {
                    keep(&mut best, cve, &r.package, &r.fixed, format, i)?;
                }
                continue;
            }
            let (Some(index), Some(counts)) = (&index, counts.as_mut()) else {
                continue;
            };
            let targets = index
                .targets(
                    &r.package,
                    &r.fixed,
                    host.running_release,
                    counts,
                    &mut over,
                )
                .map_err(|()| PlanError::at_record("bad_version", i))?;
            for (binary, goes) in targets {
                let map = match goes {
                    widen::Goes::Advisory => &mut best,
                    widen::Goes::KernelOnly => &mut kernel,
                    widen::Goes::SourceVersioned => &mut own,
                    widen::Goes::SourceEpoch => {
                        own_epoch.insert(binary);
                        &mut own
                    }
                };
                for cve in &r.cves {
                    keep(map, cve, binary, &r.fixed, format, i)?;
                }
            }
            let metas = index
                .kernel_meta(&r.package, &r.fixed, counts)
                .map_err(|()| PlanError::at_record("bad_version", i))?;
            for package in metas {
                for cve in &r.cves {
                    keep(&mut meta, cve, package, &r.fixed, format, i)?;
                }
            }
            if best
                .len()
                .saturating_add(kernel.len())
                .saturating_add(meta.len())
                .saturating_add(own.len())
                > widen::MAX_WIDENED
            {
                return Err(PlanError::new("too_many_widened"));
            }
        }
    }
    if !any {
        return Err(PlanError::new("no_feed_for_release"));
    }
    // A binary-keyed record that names the running image itself keeps it
    // an affected package, as it always was.
    kernel.retain(|k, _| !best.contains_key(k));
    // Likewise a binary-keyed record on a meta package keeps it an
    // ordinary affected package.
    meta.retain(|k, _| !best.contains_key(k));
    // A package that a binary-keyed record names keeps that record's
    // comparison of its own version: none of its records is compared by
    // its source's version alone.
    let named: std::collections::BTreeSet<&str> = best.keys().map(|k| k.1).collect();
    own.retain(|k, _| !named.contains(k.1));
    let records = |m: BTreeMap<(&str, &str), &str>| -> Vec<Advisory> {
        m.into_iter()
            .map(|((cve, package), fixed)| Advisory {
                cve: cve.to_string(),
                package: package.to_string(),
                fixed: fixed.to_string(),
                kev: false,
                description: None,
            })
            .collect()
    };
    let file = AdvisoryFile {
        schema: ADVISORY_SCHEMA.to_string(),
        advisories: records(best),
        kernel_only: records(kernel),
        kernel_meta: records(meta),
        source_epoch: own
            .keys()
            .filter(|k| own_epoch.contains(k.1))
            .map(|k| k.1.to_string())
            .collect(),
        source_versioned: records(own),
    };
    if counts.is_some() {
        file.check_records(format)?;
    }
    Ok((file, counts))
}

/// Keep the highest `fixed` of `(cve, package)` in `best`; `i` is the
/// record's index for a refusal.
fn keep<'a>(
    best: &mut BTreeMap<(&'a str, &'a str), &'a str>,
    cve: &'a str,
    package: &'a str,
    fixed: &'a str,
    format: Format,
    i: usize,
) -> Result<(), PlanError> {
    let slot = best.entry((cve, package)).or_insert(fixed);
    let ord = pezate_pkgver::compare(format, slot, fixed)
        .map_err(|_| PlanError::at_record("bad_version", i))?;
    if ord == std::cmp::Ordering::Less {
        *slot = fixed;
    }
    Ok(())
}

/// `ID` from the text of an `os-release` file, unquoted: lowercase ASCII
/// letters, digits, `.`, `_` and `-` (os-release(5)). `None` otherwise.
pub fn id_from_os_release(text: &str) -> Option<String> {
    let value = text
        .lines()
        .filter_map(|l| l.trim().strip_prefix("ID="))
        .next_back()?;
    let value = value
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .or_else(|| value.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
        .unwrap_or(value);
    let ok = !value.is_empty()
        && value.len() <= 64
        && value.bytes().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
        });
    ok.then(|| value.to_string())
}

/// `VERSION_CODENAME` from the text of an `os-release` file, unquoted.
pub fn release_from_os_release(text: &str) -> Option<String> {
    let value = text
        .lines()
        .filter_map(|l| l.trim().strip_prefix("VERSION_CODENAME="))
        .next_back()?;
    let value = value
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .or_else(|| value.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
        .unwrap_or(value);
    feed::is_release(value).then(|| value.to_string())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::PathBuf;

    const FEED: &[u8] = include_bytes!("../tests/fixtures/feeds/ubuntu-usn.json");

    fn me() -> u32 {
        std::fs::metadata("/proc/self").unwrap().uid()
    }

    struct Tmp(PathBuf);

    impl Tmp {
        fn new(tag: &str) -> Self {
            let d = std::env::temp_dir()
                .join(format!("pezated-plan-feeds-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(d.join("feeds")).unwrap();
            chmod(&d.join("feeds"), 0o750);
            Tmp(d)
        }
        fn feeds(&self) -> PathBuf {
            self.0.join("feeds")
        }
        fn put(&self, mode: u32) -> PathBuf {
            let p = self.feeds().join("ubuntu-usn.json");
            std::fs::write(&p, FEED).unwrap();
            chmod(&p, mode);
            p
        }
    }

    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn chmod(p: &Path, mode: u32) {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn code(r: Result<Vec<ReadFeed>, PlanError>) -> &'static str {
        r.unwrap_err().code
    }

    #[test]
    fn reads_a_good_feed_with_its_hash() {
        let t = Tmp::new("good");
        t.put(0o640);
        let got = read_dir(&t.feeds(), me(), Format::Deb).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].sha256, pezate_plan_model::hash_bytes(FEED));
        assert_eq!(got[0].feed.records.len(), 7);
    }

    #[test]
    fn refuses_owner_mode_and_links() {
        let t = Tmp::new("refuse");
        let f = t.put(0o640);
        assert_eq!(
            code(read_dir(&t.feeds(), me() + 1, Format::Deb)),
            "feed_wrong_owner"
        );
        chmod(&f, 0o660);
        assert_eq!(
            code(read_dir(&t.feeds(), me(), Format::Deb)),
            "feed_writable_by_others"
        );
        chmod(&f, 0o640);
        chmod(&t.feeds(), 0o770);
        assert_eq!(
            code(read_dir(&t.feeds(), me(), Format::Deb)),
            "feed_writable_by_others"
        );
        chmod(&t.feeds(), 0o750);
        // A symlinked feed file is refused, not followed.
        let real = t.0.join("real.json");
        std::fs::rename(&f, &real).unwrap();
        std::os::unix::fs::symlink(&real, &f).unwrap();
        assert_eq!(
            code(read_dir(&t.feeds(), me(), Format::Deb)),
            "feed_not_file"
        );
        std::fs::remove_file(&f).unwrap();
        // A directory at the feed's name.
        std::fs::create_dir(&f).unwrap();
        assert_eq!(
            code(read_dir(&t.feeds(), me(), Format::Deb)),
            "feed_not_file"
        );
        std::fs::remove_dir(&f).unwrap();
        t.put(0o640);
        // A symlink anywhere in the directory path.
        let link = t.0.join("link");
        std::os::unix::fs::symlink(t.feeds(), &link).unwrap();
        assert_eq!(
            code(read_dir(&link, me(), Format::Deb)),
            "feed_link_in_path"
        );
        // Relative or unnormalised paths.
        for bad in ["feeds", "/a/../b", "/a//b", "/"] {
            assert_eq!(
                code(read_dir(Path::new(bad), me(), Format::Deb)),
                "bad_feed_dir",
                "{bad}"
            );
        }
        assert_eq!(
            code(read_dir(&t.0.join("missing"), me(), Format::Deb)),
            "feed_dir_unreadable"
        );
    }

    #[test]
    fn passwd_lookup() {
        let text = "root:x:0:0:root:/root:/bin/sh\npezate-collect:x:991:991::/:/usr/sbin/nologin\nbad:x:zz:0::/:/x\n";
        assert_eq!(uid_of(text, "pezate-collect"), Some(991));
        assert_eq!(uid_of(text, "root"), Some(0));
        assert_eq!(uid_of(text, "pezate"), None);
        assert_eq!(uid_of(text, "bad"), None);
        assert_eq!(uid_of(text, "pezate-collec"), None);
    }
}

#[cfg(test)]
mod fill_tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use pezate_plan_model::collect_status::{FirstFill, SourceStatus, COLLECT_STATUS_SCHEMA};

    /// The host sources when the release is given (and so of every test
    /// here before the ID was read).
    const USN: &[&str] = &["ubuntu-usn"];

    fn status(written: &str, fills: &[(&str, u64)]) -> CollectStatus {
        CollectStatus {
            schema: COLLECT_STATUS_SCHEMA.into(),
            written: written.into(),
            sources: fills
                .iter()
                .map(|(source, fetched)| SourceStatus {
                    source: (*source).into(),
                    last_attempt: written.into(),
                    last_success: None,
                    last_result: "fetch_manifest_incomplete".into(),
                    records: None,
                    newest_published: None,
                    fetch_failures: Some(0),
                    fetch_last_failure: None,
                    osv_upstream_old: None,
                    osv_fallback: None,
                    last_import: None,
                    osv_first_fill: Some(FirstFill {
                        fetched: *fetched,
                        listed: 8500,
                    }),
                    debian_counts: None,
                })
                .collect(),
            os_support: None,
            lang_osv_index: None,
            fetch_last_run: None,
        }
    }

    /// A feed of the OSV-fed source, as read.
    fn usn_feed() -> ReadFeed {
        let bytes = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/feeds/ubuntu-usn.json"
        ))
        .unwrap();
        ReadFeed {
            feed: Feed::parse(&bytes, Format::Deb).unwrap(),
            sha256: pezate_plan_model::hash_bytes(&bytes),
        }
    }

    /// The collector's status missing or refused: with no feed of the OSV-fed source read, the
    /// fill is taken as possibly going on, so `not_all_read` is set and
    /// a plan is marked; with that feed read (a host whose first fill
    /// is over), nothing is added, so its plans are not marked. A
    /// status file that reads decides alone.
    #[test]
    fn a_missing_status_fails_closed_only_without_the_feed() {
        let now = 1_795_489_200;
        for st in [Ok(None), Err("collect_status_bad")] {
            let w = stale(st.clone(), &[], now, USN);
            assert_eq!(w.len(), 2, "{w:?}");
            assert_eq!(w[1].code, FEED_FIRST_FILL);
            assert_eq!(w[1].source.as_deref(), Some("ubuntu-usn"));
            assert_eq!(w[1].detail, None);
            assert!(not_all_read(&w).unwrap().contains("may still go on"));
            let w = stale(st, &[usn_feed()], now, USN);
            assert_eq!(w.len(), 1, "{w:?}");
            assert_ne!(w[0].code, FEED_FIRST_FILL);
            assert_eq!(not_all_read(&w), None);
        }
        // A status file without a fill: nothing, feed or not.
        let mut s = status("2026-11-25T17:30:00Z", &[("ubuntu-usn", 1000)]);
        s.sources[0].osv_first_fill = None;
        assert!(first_fill(Ok(Some(s.clone())), &[], USN).is_empty());
        assert!(first_fill(Ok(Some(s)), &[usn_feed()], USN).is_empty());
    }

    /// The OSV-fed feed read while the status marks its index
    /// `osv_upstream_old` (no fallback to the USN database): the hours go
    /// into the facts and the warning among the stale ones. Fresh, read
    /// from the database instead, the feed not read, or no status file:
    /// nothing.
    #[test]
    fn an_osv_feed_whose_upstream_stopped_is_marked() {
        let written = "2026-11-25T17:30:00Z";
        let now = 1_795_627_800; // 2026-11-25T17:30:00Z
        let mut s = status(written, &[("ubuntu-usn", 0)]);
        let e = &mut s.sources[0];
        e.osv_first_fill = None;
        e.last_success = Some(written.into());
        e.last_result = "written".into();
        // Fresh.
        assert_eq!(
            upstream_old_hours(&Ok(Some(s.clone())), &[usn_feed()], now),
            None
        );
        assert!(stale(Ok(Some(s.clone())), &[usn_feed()], now, USN).is_empty());
        // Stopped 100 hours before now.
        s.sources[0].osv_upstream_old = Some("2026-11-21T13:30:00Z".into());
        let st = Ok(Some(s.clone()));
        assert_eq!(upstream_old_hours(&st, &[usn_feed()], now), Some(100));
        let w = stale(st.clone(), &[usn_feed()], now, USN);
        assert_eq!(w.len(), 1, "{w:?}");
        assert_eq!(w[0].code, OSV_UPSTREAM_OLD);
        assert_eq!(w[0].source.as_deref(), Some("ubuntu-usn"));
        assert_eq!(w[0].detail.as_deref(), Some("2026-11-21T13:30:00Z"));
        // Not read: the planner did not use it.
        assert_eq!(upstream_old_hours(&st, &[], now), None);
        // Read from the USN database instead.
        s.sources[0].osv_fallback = Some("upstream_old".into());
        let st = Ok(Some(s));
        assert_eq!(upstream_old_hours(&st, &[usn_feed()], now), None);
        assert!(stale(st, &[usn_feed()], now, USN).is_empty());
        // No usable status file: the other warnings say so.
        assert_eq!(upstream_old_hours(&Ok(None), &[usn_feed()], now), None);
        assert_eq!(upstream_old_hours(&Err("bad"), &[usn_feed()], now), None);
    }

    /// While the status file shows a first fill with its progress, the
    /// planner waits: the progress line, with no time, naming every
    /// source still in its fill. When it cannot show the progress, the
    /// refusal stays, with the next step and no time; nothing when no
    /// fill goes on.
    #[test]
    fn the_refusal_waits_for_the_fill_with_its_progress() {
        let s = status("2026-11-25T17:30:00Z", &[("ubuntu-usn", 1000)]);
        assert_eq!(
            fill_refusal(Ok(Some(s)), &[], USN).unwrap(),
            FillRefusal::Waiting(
                "First fill of the vulnerability sources: 1000 of 8500 done (ubuntu-usn). \
                 The first fill usually takes 2 to 3 hours (mostly downloading)."
                    .into()
            )
        );
        let two = status("not a time", &[("a", 8000), ("b", 1000)]);
        // Two sources, a status file time that cannot be read: still no
        // time, each source with its progress.
        assert_eq!(
            fill_refusal(Ok(Some(two)), &[], USN),
            Some(FillRefusal::Waiting(
                "First fill of the vulnerability sources: 8000 of 8500 done (a); \
                 1000 of 8500 done (b). The first fill usually takes 2 to 3 hours \
                 (mostly downloading)."
                    .into()
            ))
        );
        // No status file, or a refused one, and no feed of the OSV-fed
        // source: the fill may go on (failing closed), but its progress
        // is unknown, so the refusal stays, with no time.
        for st in [Ok(None), Err("x")] {
            let t = fill_refusal(st, &[], USN).unwrap();
            assert_eq!(
                t,
                FillRefusal::Refused(
                    "not all notices have been read yet (the first fill of ubuntu-usn may \
                     still go on: the collector's status file is missing or refused); no \
                     procedure is made until it ends. Run the planner again (systemctl start \
                     pezated-plan.service) after it ends."
                        .into()
                )
            );
        }
        // With that feed read, the fill is over: nothing.
        let read = [usn_feed()];
        assert_eq!(fill_refusal(Ok(None), &read, USN), None);
        assert_eq!(fill_refusal(Err("x"), &read, USN), None);
        let mut done = status("2026-11-25T17:30:00Z", &[("ubuntu-usn", 1000)]);
        done.sources[0].osv_first_fill = None;
        assert_eq!(fill_refusal(Ok(Some(done)), &[], USN), None);
        // Only a source of one file whose feed is not written yet: no
        // progress to show, so the refusal stays.
        let mut deb = status("2026-11-25T17:30:00Z", &[(feed::DEBIAN_TRACKER, 0)]);
        deb.sources[0].osv_first_fill = None;
        assert!(matches!(
            fill_refusal(Ok(Some(deb)), &[], &[feed::DEBIAN_TRACKER]),
            Some(FillRefusal::Refused(_))
        ));
    }
}

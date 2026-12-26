// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The OSV index of the crates.io ecosystem, and matching the embedded
//! dependency lists ([`crate::deps`]) against it.
//!
//! Go build information is not read: its binary layout has no public
//! specification.
//!
//! The scanner never reads OSV records. The collector reads them (as
//! data, with its own limits), keeps only the machine fields, and writes
//! this small index; the scanner reads only the index, from a directory
//! of the collector's user that the scanner may read through its group
//! (`/var/lib/pezate-collect/scan-index/`, [`INDEX_FILE`]). The
//! directory and the file are opened without following any link, and
//! must belong to the collector's uid and not be writable by group or
//! others; the file must be at most [`MAX_INDEX_BYTES`]. Anything else
//! refuses the whole index, with a code, and no file is matched: the
//! result then says the check was not made, never that nothing matched.
//!
//! # The format
//!
//! Text, one record a line, fields separated by one tab:
//!
//! ```text
//! pezate-lang-osv-index/1<TAB><generated_at><TAB><records>
//! r<TAB><ecosystem><TAB><name><TAB><id><TAB><events>
//! v<TAB><ecosystem><TAB><name><TAB><id><TAB><version>
//! ```
//!
//! - `generated_at` is `YYYY-MM-DDTHH:MM:SSZ`, a real UTC date and time;
//!   `records` is the number of `r` and `v` lines that follow, which
//!   must match. A header without a valid `generated_at` is malformed,
//!   so the whole index is refused ([`codes::OSV_INDEX_MALFORMED`]).
//! - `ecosystem` is `crates.io`; `name` a crate name, checked as the
//!   embedded names are ([`Ecosystem::valid_name`]); `id` the OSV ID,
//!   `[A-Za-z0-9._:-]`, at most [`MAX_ID`] bytes.
//! - `r` is one OSV range of type `SEMVER`; `events` are its events in
//!   their order, separated by commas: `i:<v>` (introduced, `i:0` for
//!   the version before every other), `f:<v>` (fixed), `l:<v>`
//!   (last affected), `x:<v>` (limit, `x:*` for none). At least one
//!   introduced event, and not both fixed and last affected, as the OSV
//!   schema requires.
//! - `v` is one entry of an OSV `versions` list.
//! - Every version is a semantic version without `v`
//!   ([`crate::semver::Version`]).
//!
//! # Matching
//!
//! As the OSV schema's evaluation (<https://ossf.github.io/osv-schema/>,
//! "Evaluation"): a version is affected when an entry lists it in its
//! versions, or it lies in a range: below a limit (if the range has
//! any), and, walking the events sorted by version, at or after an
//! introduced event without a fixed event at or below it, or a last
//! affected event below it. When a fixed or last affected event has the
//! same version as an introduced event, it is taken first, so the tie
//! counts as affected (the lists only add warnings).
//!
//! Build metadata is ignored, as SemVer says. A version that does not
//! parse is never matched.
//!
//! # Malicious packages
//!
//! A record whose ID is of the OpenSSF Malicious Packages form
//! ([`is_malicious_id`]: `MAL-`, 4 digits, `-`, 1 to 7 digits without a
//! leading zero) says that a crate version is listed as malicious, not
//! that it has a vulnerability. The index format has no kind field: the
//! kind is told from the ID when matching, so an index written before
//! such records were kept is read as before. Such matches are kept apart
//! ([`FileMatches::malicious`]) from the advisories
//! ([`FileMatches::matches`]), with the ID only (the collector keeps no
//! summary or details). They are reported, never acted on.
//!
//! # Age
//!
//! An index read is still matched, but when it was written more than
//! [`MAX_INDEX_AGE_SECS`] before the scan, or `generated_at` lies more
//! than [`MAX_INDEX_FUTURE_SECS`] after it, it is stale
//! ([`Index::stale_at`]): advisories published since may be missing, so
//! no file is checked against it ([`NOT_CHECKED_STALE`]). The matches it
//! finds are still listed.

use std::cmp::Ordering;
use std::collections::{BTreeSet, HashMap};
use std::io::{BufReader, Read};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use rustix::fs::{self as rfs, FileType, Mode, OFlags};
use rustix::io::Errno;

use crate::deps::{Ecosystem, Embedded};
use crate::lines::{for_each_line, Line};
use crate::semver::Version;

/// The index file in its directory.
pub const INDEX_FILE: &str = "lang-osv.idx";
/// The first field of the header line.
pub const INDEX_FORMAT: &str = "pezate-lang-osv-index/1";
/// The production directory of the index.
pub const DEFAULT_DIR: &str = "/var/lib/pezate-collect/scan-index";
/// The largest index file.
pub const MAX_INDEX_BYTES: u64 = 32 * 1024 * 1024;
/// The most records of an index.
pub const MAX_RECORDS: u64 = 200_000;
/// The longest line of an index, without its newline.
pub const MAX_LINE: usize = 4096;
/// The longest OSV ID.
pub const MAX_ID: usize = 64;
/// The most events of one range.
pub const MAX_EVENTS: usize = 64;
/// The most matches kept for one file, of each kind (advisories and
/// malicious packages).
pub const MAX_MATCHES: usize = 256;
/// The longest ID of the OpenSSF Malicious Packages form
/// ([`is_malicious_id`]).
pub const MAX_MALICIOUS_ID: usize = 16;
/// An index written longer than this before the scan, in seconds, is
/// stale (seven days).
pub const MAX_INDEX_AGE_SECS: i64 = 7 * 86_400;
/// An index whose `generated_at` lies more than this after the scan, in
/// seconds, is stale (a wrong clock on either side; five minutes).
pub const MAX_INDEX_FUTURE_SECS: i64 = 5 * 60;

/// The stable codes of [`IndexState::Refused`].
pub mod codes {
    /// The directory or the file is a link, or not a directory or a
    /// regular file.
    pub const OSV_INDEX_NOT_FILE: &str = "osv_index_not_file";
    /// The directory or the file belongs to another user, or is writable
    /// by group or others.
    pub const OSV_INDEX_UNTRUSTED: &str = "osv_index_untrusted";
    /// The directory or the file could not be opened or read.
    pub const OSV_INDEX_UNREADABLE: &str = "osv_index_unreadable";
    /// The file is larger than [`super::MAX_INDEX_BYTES`], or has more
    /// than [`super::MAX_RECORDS`] records.
    pub const OSV_INDEX_TOO_LARGE: &str = "osv_index_too_large";
    /// A line is not of the format.
    pub const OSV_INDEX_MALFORMED: &str = "osv_index_malformed";
    /// The collector's user is not known, so the owner cannot be checked
    /// (the index is not read).
    pub const OSV_INDEX_NO_OWNER: &str = "osv_index_no_owner";

    /// Every code above.
    pub const ALL: &[&str] = &[
        OSV_INDEX_NOT_FILE,
        OSV_INDEX_UNTRUSTED,
        OSV_INDEX_UNREADABLE,
        OSV_INDEX_TOO_LARGE,
        OSV_INDEX_MALFORMED,
        OSV_INDEX_NO_OWNER,
    ];
}

use codes as c;

/// One event of a range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// Introduced; `None` is `0`, before every version.
    Introduced(Option<Version>),
    /// Fixed.
    Fixed(Version),
    /// Last affected.
    LastAffected(Version),
    /// Limit; `None` is `*`, no limit.
    Limit(Option<Version>),
}

impl Event {
    /// The order of the walk: by version (`0` first, `*` last), and at
    /// one version the closing events before the introduced ones.
    fn order(&self, other: &Event) -> Ordering {
        fn key(e: &Event) -> (u8, Option<&Version>, u8) {
            match e {
                Event::Introduced(None) => (0, None, 1),
                Event::Introduced(Some(v)) => (1, Some(v), 1),
                Event::Fixed(v) | Event::LastAffected(v) => (1, Some(v), 0),
                Event::Limit(Some(v)) => (1, Some(v), 2),
                Event::Limit(None) => (2, None, 2),
            }
        }
        key(self).cmp(&key(other))
    }
}

/// What one index record says.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Affects {
    Range(Vec<Event>),
    Exact(Version),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Record {
    id: String,
    affects: Affects,
}

/// The index, read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Index {
    /// When the collector wrote it.
    pub generated_at: String,
    /// [`Index::generated_at`] in seconds since 1970.
    pub generated_secs: i64,
    /// The records read.
    pub records: u64,
    by_name: HashMap<(Ecosystem, String), Vec<Record>>,
}

/// What became of the index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IndexState {
    /// The directory or the file is not there.
    Missing,
    /// Refused, with a code of [`codes`].
    Refused(&'static str),
    /// Read.
    Read(Index),
}

impl IndexState {
    /// `missing`, `refused` or `read`.
    pub fn state(&self) -> &'static str {
        match self {
            IndexState::Missing => "missing",
            IndexState::Refused(_) => "refused",
            IndexState::Read(_) => "read",
        }
    }

    /// The index, when it was read.
    pub fn index(&self) -> Option<&Index> {
        match self {
            IndexState::Read(i) => Some(i),
            _ => None,
        }
    }
}

/// One affected module of a file.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Match {
    /// The ecosystem.
    pub ecosystem: Ecosystem,
    /// The crate name.
    pub name: String,
    /// The version as embedded.
    pub version: String,
    /// The OSV ID.
    pub id: String,
}

/// The matches of one file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileMatches {
    /// The matches of advisories (every ID not of the malicious
    /// packages form), sorted, at most [`MAX_MATCHES`].
    pub matches: Vec<Match>,
    /// More matches of advisories than [`MAX_MATCHES`] were found.
    pub truncated: bool,
    /// The matches of records of the malicious packages form
    /// ([`is_malicious_id`]), sorted, at most [`MAX_MATCHES`].
    pub malicious: Vec<Match>,
    /// More such matches than [`MAX_MATCHES`] were found.
    pub malicious_truncated: bool,
    /// Modules looked up (with a version, from a matched source).
    pub looked_up: u64,
}

/// Whether `s` is an ID of the OpenSSF Malicious Packages form: `MAL-`,
/// 4 digits, `-`, then 1 to 7 digits without a leading zero, at most
/// [`MAX_MALICIOUS_ID`] bytes. The collector fetches records of this form
/// by the same rule (`pezated_collect::fetch_files::is_mal_id`).
pub fn is_malicious_id(s: &str) -> bool {
    if s.len() > MAX_MALICIOUS_ID {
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

fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_ID
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// Seconds since 1970 of `YYYY-MM-DDTHH:MM:SSZ` (a real date, hours to
/// 23, minutes and seconds to 59); `None` for anything else. Days from
/// the civil date as in Howard Hinnant's `days_from_civil`.
pub fn parse_time(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    let shape = b.len() == 20
        && b.iter().enumerate().all(|(i, c)| match i {
            4 | 7 => *c == b'-',
            10 => *c == b'T',
            13 | 16 => *c == b':',
            19 => *c == b'Z',
            _ => c.is_ascii_digit(),
        });
    if !shape {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<i64> { s.get(r)?.parse().ok() };
    let (y, m, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (hh, mm, ss) = (num(11..13)?, num(14..16)?, num(17..19)?);
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let month_days = match m {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => return None,
    };
    if d < 1 || d > month_days || hh > 23 || mm > 59 || ss > 59 {
        return None;
    }
    let yy = if m <= 2 { y - 1 } else { y };
    let era = yy.div_euclid(400);
    let yoe = yy - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hh * 3600 + mm * 60 + ss)
}

fn parse_events(s: &str) -> Option<Vec<Event>> {
    let mut out = Vec::new();
    for tok in s.split(',') {
        if out.len() >= MAX_EVENTS {
            return None;
        }
        let (k, v) = tok.split_once(':')?;
        let e = match (k, v) {
            ("i", "0") => Event::Introduced(None),
            ("x", "*") => Event::Limit(None),
            ("i", v) => Event::Introduced(Some(Version::parse(v)?)),
            ("f", v) => Event::Fixed(Version::parse(v)?),
            ("l", v) => Event::LastAffected(Version::parse(v)?),
            ("x", v) => Event::Limit(Some(Version::parse(v)?)),
            _ => return None,
        };
        out.push(e);
    }
    let introduced = out.iter().any(|e| matches!(e, Event::Introduced(_)));
    let fixed = out.iter().any(|e| matches!(e, Event::Fixed(_)));
    let last = out.iter().any(|e| matches!(e, Event::LastAffected(_)));
    (introduced && !(fixed && last)).then_some(out)
}

fn parse_header(l: &[u8]) -> Option<(String, i64, u64)> {
    let s = std::str::from_utf8(l).ok()?;
    let mut f = s.split('\t');
    let (format, at, n) = (f.next()?, f.next()?, f.next()?);
    if f.next().is_some() || format != INDEX_FORMAT {
        return None;
    }
    let secs = parse_time(at)?;
    if n.is_empty() || n.len() > 10 || !n.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if n.len() > 1 && n.starts_with('0') {
        return None;
    }
    Some((at.to_string(), secs, n.parse().ok()?))
}

fn parse_record(l: &[u8]) -> Option<(Ecosystem, String, Record)> {
    let s = std::str::from_utf8(l).ok()?;
    let mut f = s.split('\t');
    let (kind, eco, name, id, value) = (f.next()?, f.next()?, f.next()?, f.next()?, f.next()?);
    if f.next().is_some() {
        return None;
    }
    let eco = Ecosystem::from_code(eco)?;
    if !eco.valid_name(name) || !valid_id(id) {
        return None;
    }
    let affects = match kind {
        "r" => Affects::Range(parse_events(value)?),
        "v" => Affects::Exact(Version::parse(value)?),
        _ => return None,
    };
    Some((
        eco,
        name.to_string(),
        Record {
            id: id.to_string(),
            affects,
        },
    ))
}

/// Parse the bytes of an index (the format of the module documentation).
pub fn parse(bytes: &[u8]) -> Result<Index, &'static str> {
    if bytes.len() as u64 > MAX_INDEX_BYTES {
        return Err(c::OSV_INDEX_TOO_LARGE);
    }
    parse_from(bytes)
}

fn parse_from<R: std::io::BufRead>(r: R) -> Result<Index, &'static str> {
    let mut index = Index::default();
    let mut want: Option<u64> = None;
    let mut problem: Option<&'static str> = None;
    let res = for_each_line(r, MAX_LINE, |line| {
        let Line::Ok(l) = line else {
            problem = Some(c::OSV_INDEX_MALFORMED);
            return false;
        };
        let Some(n) = want else {
            match parse_header(l) {
                Some((_, _, n)) if n > MAX_RECORDS => {
                    problem = Some(c::OSV_INDEX_TOO_LARGE);
                    return false;
                }
                Some((at, secs, n)) => {
                    index.generated_at = at;
                    index.generated_secs = secs;
                    want = Some(n);
                    return true;
                }
                None => {
                    problem = Some(c::OSV_INDEX_MALFORMED);
                    return false;
                }
            }
        };
        if index.records >= n {
            problem = Some(c::OSV_INDEX_MALFORMED);
            return false;
        }
        let Some((eco, name, rec)) = parse_record(l) else {
            problem = Some(c::OSV_INDEX_MALFORMED);
            return false;
        };
        index.by_name.entry((eco, name)).or_default().push(rec);
        index.records += 1;
        true
    });
    if res.is_err() {
        return Err(c::OSV_INDEX_UNREADABLE);
    }
    if let Some(p) = problem {
        return Err(p);
    }
    match want {
        Some(n) if n == index.records => Ok(index),
        _ => Err(c::OSV_INDEX_MALFORMED),
    }
}

fn open_err(e: Errno) -> IndexState {
    match e {
        Errno::NOENT => IndexState::Missing,
        Errno::LOOP | Errno::NOTDIR | Errno::XDEV => IndexState::Refused(c::OSV_INDEX_NOT_FILE),
        _ => IndexState::Refused(c::OSV_INDEX_UNREADABLE),
    }
}

fn trusted(st: &rfs::Stat, owner: u32) -> bool {
    st.st_uid == owner && st.st_mode & 0o022 == 0
}

/// Read the index in `dir` (absolute), which with the file must belong to
/// `owner` (the collector's uid; `None` when it is not known, which
/// refuses the index).
pub fn read(dir: &Path, owner: Option<u32>) -> IndexState {
    let Some(owner) = owner else {
        return IndexState::Refused(c::OSV_INDEX_NO_OWNER);
    };
    let Ok(rel) = dir.strip_prefix("/") else {
        return IndexState::Refused(c::OSV_INDEX_UNREADABLE);
    };
    let root = match rfs::open(
        "/",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(_) => return IndexState::Refused(c::OSV_INDEX_UNREADABLE),
    };
    let dfd = if rel.as_os_str().is_empty() {
        root
    } else {
        match crate::open_below(&root, rel, crate::DIR_FLAGS) {
            Ok(fd) => fd,
            Err(e) => return open_err(e),
        }
    };
    match rfs::fstat(&dfd) {
        Ok(st) if FileType::from_raw_mode(st.st_mode) != FileType::Directory => {
            return IndexState::Refused(c::OSV_INDEX_NOT_FILE)
        }
        Ok(st) if !trusted(&st, owner) => return IndexState::Refused(c::OSV_INDEX_UNTRUSTED),
        Ok(_) => {}
        Err(_) => return IndexState::Refused(c::OSV_INDEX_UNREADABLE),
    }
    let fd = match crate::open_below(
        &dfd,
        Path::new(std::ffi::OsStr::from_bytes(INDEX_FILE.as_bytes())),
        crate::FILE_FLAGS,
    ) {
        Ok(fd) => fd,
        Err(e) => return open_err(e),
    };
    match rfs::fstat(&fd) {
        Ok(st) if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile => {
            return IndexState::Refused(c::OSV_INDEX_NOT_FILE)
        }
        Ok(st) if !trusted(&st, owner) => return IndexState::Refused(c::OSV_INDEX_UNTRUSTED),
        Ok(st) if u64::try_from(st.st_size).map_or(true, |n| n > MAX_INDEX_BYTES) => {
            return IndexState::Refused(c::OSV_INDEX_TOO_LARGE)
        }
        Ok(_) => {}
        Err(_) => return IndexState::Refused(c::OSV_INDEX_UNREADABLE),
    }
    let file = std::fs::File::from(fd).take(MAX_INDEX_BYTES + 1);
    let mut counted = Counted { inner: file, n: 0 };
    let r = parse_from(BufReader::new(&mut counted));
    if counted.n > MAX_INDEX_BYTES {
        return IndexState::Refused(c::OSV_INDEX_TOO_LARGE);
    }
    match r {
        Ok(i) => IndexState::Read(i),
        Err(code) => IndexState::Refused(code),
    }
}

/// A reader that counts its bytes (the file may grow after `fstat`).
struct Counted<R> {
    inner: R,
    n: u64,
}

impl<R: Read> Read for Counted<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let k = self.inner.read(buf)?;
        self.n = self.n.saturating_add(k as u64);
        Ok(k)
    }
}

/// Whether `v` is affected by the range `events` (OSV evaluation).
fn in_range(v: &Version, events: &[Event]) -> bool {
    let limits: Vec<&Event> = events
        .iter()
        .filter(|e| matches!(e, Event::Limit(_)))
        .collect();
    if !limits.is_empty()
        && !limits.iter().any(|e| match e {
            Event::Limit(None) => true,
            Event::Limit(Some(l)) => v < l,
            _ => false,
        })
    {
        return false;
    }
    let mut sorted: Vec<&Event> = events.iter().collect();
    sorted.sort_by(|a, b| a.order(b));
    let mut affected = false;
    for e in sorted {
        match e {
            Event::Introduced(None) => affected = true,
            Event::Introduced(Some(i)) if v >= i => affected = true,
            Event::Fixed(f) if v >= f => affected = false,
            Event::LastAffected(l) if v > l => affected = false,
            _ => {}
        }
    }
    affected
}

impl Index {
    /// Seconds from `generated_at` to `now` (negative when it lies after
    /// `now`).
    pub fn age_at(&self, now: i64) -> i64 {
        now.saturating_sub(self.generated_secs)
    }

    /// The index is stale at `now`: written more than
    /// [`MAX_INDEX_AGE_SECS`] before it, or more than
    /// [`MAX_INDEX_FUTURE_SECS`] after it.
    pub fn stale_at(&self, now: i64) -> bool {
        !(-MAX_INDEX_FUTURE_SECS..=MAX_INDEX_AGE_SECS).contains(&self.age_at(now))
    }

    /// The OSV IDs that say `name` at `v` of `eco` is affected, sorted.
    pub fn affected(&self, eco: Ecosystem, name: &str, v: &Version) -> BTreeSet<&str> {
        let mut out = BTreeSet::new();
        let Some(recs) = self.by_name.get(&(eco, name.to_string())) else {
            return out;
        };
        for r in recs {
            let hit = match &r.affects {
                Affects::Exact(x) => x == v,
                Affects::Range(ev) => in_range(v, ev),
            };
            if hit {
                out.insert(r.id.as_str());
            }
        }
        out
    }

    /// Match the dependency lists of one file.
    pub fn match_file(&self, lists: &[Embedded]) -> FileMatches {
        let mut found: BTreeSet<Match> = BTreeSet::new();
        let mut looked_up = 0u64;
        let mut look = |eco: Ecosystem, name: &str, shown: &str, v: Version| {
            looked_up += 1;
            for id in self.affected(eco, name, &v) {
                found.insert(Match {
                    ecosystem: eco,
                    name: name.to_string(),
                    version: shown.to_string(),
                    id: id.to_string(),
                });
            }
        };
        for e in lists {
            for m in e.modules.iter().filter(|m| m.role.matched()) {
                if let Some(v) = Version::parse(&m.version) {
                    look(e.ecosystem, &m.name, &m.version, v);
                }
            }
        }
        let (malicious, advisories): (Vec<Match>, Vec<Match>) =
            found.into_iter().partition(|m| is_malicious_id(&m.id));
        let cap = |mut v: Vec<Match>| {
            let cut = v.len() > MAX_MATCHES;
            v.truncate(MAX_MATCHES);
            (v, cut)
        };
        let (matches, truncated) = cap(advisories);
        let (malicious, malicious_truncated) = cap(malicious);
        FileMatches {
            matches,
            truncated,
            malicious,
            malicious_truncated,
            looked_up,
        }
    }
}

/// What the matching found for one fact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactOsv {
    /// The file is one of pezate's own package files.
    pub own_package: bool,
    /// The matches; `None` when the index was not read (nothing was
    /// checked, which is not "nothing found").
    pub matches: Option<FileMatches>,
    /// Every embedded list of the file was read in full (none has a
    /// problem code of [`crate::deps::codes`]). When one was not, the
    /// matches found in what was read are kept, but the file is not
    /// checked: no match is not "not affected".
    pub complete: bool,
    /// The index read is stale ([`Index::stale_at`]): the matches are
    /// kept, but the file is not checked.
    pub index_stale: bool,
}

impl FactOsv {
    /// The file was matched against a read index that is not stale, with
    /// complete lists.
    pub fn checked(&self) -> bool {
        self.matches.is_some() && !self.index_stale && self.complete
    }

    /// Why the file is not checked, the first that applies of
    /// [`NOT_CHECKED_INDEX`], [`NOT_CHECKED_STALE`] and
    /// [`NOT_CHECKED_INCOMPLETE`]; `None` when it is.
    pub fn not_checked(&self) -> Option<&'static str> {
        if self.matches.is_none() {
            Some(NOT_CHECKED_INDEX)
        } else if self.index_stale {
            Some(NOT_CHECKED_STALE)
        } else if !self.complete {
            Some(NOT_CHECKED_INCOMPLETE)
        } else {
            None
        }
    }
}

/// A file not checked because the index was not read (missing or
/// refused).
pub const NOT_CHECKED_INDEX: &str = "osv_index_not_read";
/// A file not checked because the index read is stale
/// ([`Index::stale_at`]).
pub const NOT_CHECKED_STALE: &str = "osv_index_stale";
/// A file not checked because one of its embedded lists was not read in
/// full (it could not be read, or packages were left out).
pub const NOT_CHECKED_INCOMPLETE: &str = "deps_list_incomplete";
/// Every reason of [`FactOsv::not_checked`].
pub const NOT_CHECKED_CODES: &[&str] =
    &[NOT_CHECKED_INDEX, NOT_CHECKED_STALE, NOT_CHECKED_INCOMPLETE];

/// pezate's own package files, checked against dpkg's `md5sums` before
/// their embedded lists are trusted to describe pezate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnCheck {
    /// The package name.
    pub package: String,
    /// `unchanged`, `changed` or `unknown`: the md5sums check of the
    /// package ([`pezate_pkgverify::check_package`]). Only `unchanged`
    /// says the lists are the ones pezate was built with; the matches
    /// are reported whatever it says.
    pub verdict: &'static str,
    /// The package's ELF files with an embedded list.
    pub files: u64,
}

/// The matching of one run, for the facts file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsvRun {
    /// The index as found.
    pub index: IndexState,
    /// For each fact, in the order of the facts: `None` when it is not
    /// matched (not an unmanaged or own ELF file with an embedded list).
    pub facts: Vec<Option<FactOsv>>,
    /// pezate's own files, when any has an embedded list.
    pub own: Option<OwnCheck>,
    /// Seconds from the index's `generated_at` to the scan
    /// ([`Index::age_at`]), when it was read.
    pub index_age: Option<i64>,
    /// The index read is stale ([`Index::stale_at`]).
    pub index_stale: bool,
}

impl OsvRun {
    /// Facts that were matched against a read index, with complete
    /// lists ([`FactOsv::checked`]).
    pub fn files_checked(&self) -> u64 {
        self.facts.iter().flatten().filter(|f| f.checked()).count() as u64
    }

    /// Facts matched against a read index whose lists were not read in
    /// full ([`NOT_CHECKED_INCOMPLETE`]).
    pub fn files_incomplete(&self) -> u64 {
        self.facts
            .iter()
            .flatten()
            .filter(|f| f.not_checked() == Some(NOT_CHECKED_INCOMPLETE))
            .count() as u64
    }

    /// Facts matched against a stale index ([`NOT_CHECKED_STALE`]).
    pub fn files_stale(&self) -> u64 {
        self.facts
            .iter()
            .flatten()
            .filter(|f| f.not_checked() == Some(NOT_CHECKED_STALE))
            .count() as u64
    }

    /// Facts with at least one match.
    pub fn files_matched(&self) -> u64 {
        self.facts
            .iter()
            .flatten()
            .filter(|f| f.matches.as_ref().is_some_and(|m| !m.matches.is_empty()))
            .count() as u64
    }

    /// Matches of all facts.
    pub fn matches(&self) -> u64 {
        self.facts
            .iter()
            .flatten()
            .filter_map(|f| f.matches.as_ref())
            .map(|m| m.matches.len() as u64)
            .sum()
    }

    /// Facts with at least one match of the malicious packages form.
    pub fn files_malicious(&self) -> u64 {
        self.facts
            .iter()
            .flatten()
            .filter(|f| f.matches.as_ref().is_some_and(|m| !m.malicious.is_empty()))
            .count() as u64
    }

    /// Matches of the malicious packages form of all facts.
    pub fn malicious(&self) -> u64 {
        self.facts
            .iter()
            .flatten()
            .filter_map(|f| f.matches.as_ref())
            .map(|m| m.malicious.len() as u64)
            .sum()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use crate::deps::{Module, Role};

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }

    /// A hand-written index.
    const SAMPLE: &str = "pezate-lang-osv-index/1\t2026-11-20T00:00:00Z\t5\n\
r\tcrates.io\tmade-up-crate\tRUSTSEC-2026-0001\ti:1.0.0,l:1.2.3\n\
r\tcrates.io\tother_crate\tRUSTSEC-2026-0002\ti:0,f:0.9.0\n\
r\tcrates.io\tforked\tRUSTSEC-2026-0003\ti:0\n\
r\tcrates.io\tmade-up-crate-b\tRUSTSEC-2026-0004\ti:1.21.0,f:1.21.4,i:1.22.0,f:1.22.1\n\
v\tcrates.io\tmade-up-crate-d\tGHSA-aaaa-bbbb-cccc\t0.1.5\n";

    /// The index the collector's tests make from their records
    /// (`pezated_collect::lang_osv`, `WANT`), byte for byte.
    const FROM_COLLECTOR: &str = "pezate-lang-osv-index/1\t2026-11-20T00:00:00Z\t3\n\
r\tcrates.io\tmade-up-crate\tRUSTSEC-2026-0001\ti:1.0.0,l:1.2.3\n\
r\tcrates.io\tmade-up-crate-b\tRUSTSEC-2026-0004\ti:1.21.0,f:1.21.4,i:1.22.0,f:1.22.1\n\
v\tcrates.io\tmade-up-crate\tRUSTSEC-2026-0001\t1.0.1\n";

    fn list(mods: &[(&str, &str, Role)]) -> Embedded {
        Embedded {
            ecosystem: Ecosystem::CratesIo,
            modules: mods
                .iter()
                .map(|(n, v, r)| Module {
                    name: (*n).into(),
                    version: (*v).into(),
                    role: *r,
                })
                .collect(),
            problems: vec![],
        }
    }

    fn rust_list() -> Embedded {
        list(&[
            ("made-up-crate", "1.2.3", Role::CratesIo),
            ("other_crate", "0.9.0", Role::CratesIo),
            ("forked", "2.0.0", Role::OtherSource),
            ("made-up-crate-b", "1.21.3", Role::CratesIo),
            ("made-up-crate-d", "0.1.5", Role::CratesIo),
        ])
    }

    #[test]
    fn the_collectors_index_parses() {
        let i = parse(FROM_COLLECTOR.as_bytes()).unwrap();
        assert_eq!(i.records, 3);
        let got = i.match_file(&[rust_list()]);
        let ids: Vec<&str> = got.matches.iter().map(|m| m.id.as_str()).collect();
        assert_eq!(ids, ["RUSTSEC-2026-0001", "RUSTSEC-2026-0004"]);
    }

    #[test]
    fn ranges_as_the_schema_evaluates_them() {
        let r = |s: &str| parse_events(s).unwrap();
        // introduced 0, fixed 1.2.4.
        let a = r("i:0,f:1.2.4");
        assert!(in_range(&v("0.0.0"), &a));
        assert!(in_range(&v("1.2.3"), &a));
        assert!(in_range(&v("1.2.4-rc.1"), &a));
        assert!(!in_range(&v("1.2.4"), &a));
        assert!(!in_range(&v("2.0.0"), &a));
        // Two windows, events out of order.
        let b = r("f:1.22.1,i:1.21.0,i:1.22.0,f:1.21.4");
        for (x, want) in [
            ("1.20.9", false),
            ("1.21.0", true),
            ("1.21.3", true),
            ("1.21.4", false),
            ("1.21.99", false),
            ("1.22.0", true),
            ("1.22.1", false),
        ] {
            assert_eq!(in_range(&v(x), &b), want, "{x}");
        }
        // last_affected is inclusive.
        let c = r("i:1.0.0,l:1.2.3");
        assert!(in_range(&v("1.2.3"), &c));
        assert!(!in_range(&v("1.2.4"), &c));
        assert!(!in_range(&v("0.9.0"), &c));
        // Only introduced: everything after it.
        assert!(in_range(&v("99.0.0"), &r("i:1.0.0")));
        // A limit bounds the range from above.
        let d = r("i:0,x:2.0.0");
        assert!(in_range(&v("1.9.9"), &d));
        assert!(!in_range(&v("2.0.0"), &d));
        assert!(in_range(&v("5.0.0"), &r("i:0,x:*")));
        // A tie of introduced and fixed counts as affected.
        assert!(in_range(&v("1.0.0"), &r("i:1.0.0,f:1.0.0")));
        // Build metadata is ignored.
        assert!(in_range(&v("1.2.3+build.5"), &a));
    }

    #[test]
    fn events_are_checked() {
        for bad in [
            "",
            "f:1.0.0",
            "i:0,f:1.0.0,l:1.0.0",
            "i:v1.0.0",
            "i:1.0",
            "q:1.0.0",
            "i",
            "i:0,",
            "i:0,f:*",
            "i:*",
            "x:0,i:0",
        ] {
            assert!(parse_events(bad).is_none(), "{bad}");
        }
        let many = vec!["i:0"; MAX_EVENTS + 1].join(",");
        assert!(parse_events(&many).is_none());
    }

    #[test]
    fn the_sample_parses() {
        let i = parse(SAMPLE.as_bytes()).unwrap();
        assert_eq!(i.records, 5);
        assert_eq!(i.generated_at, "2026-11-20T00:00:00Z");
        let ids = i.affected(Ecosystem::CratesIo, "made-up-crate", &v("1.2.3"));
        assert_eq!(ids.into_iter().collect::<Vec<_>>(), ["RUSTSEC-2026-0001"]);
        assert!(i
            .affected(Ecosystem::CratesIo, "made-up-crate", &v("1.2.4"))
            .is_empty());
    }

    #[test]
    fn index_refusals() {
        let good = SAMPLE.to_string();
        let cases: Vec<String> = vec![
            String::new(),
            good.replacen("pezate-lang-osv-index/1", "pezate-lang-osv-index/2", 1),
            good.replacen("\t5\n", "\t6\n", 1),
            good.replacen("\t5\n", "\t4\n", 1),
            good.replacen("\t5\n", "\t05\n", 1),
            good.replacen("2026-11-20T00:00:00Z", "2026-11-20 00:00:00", 1),
            good.replacen(
                "r\tcrates.io\tmade-up-crate",
                "q\tcrates.io\tmade-up-crate",
                1,
            ),
            good.replacen("\tcrates.io\tmade-up-crate", "\tGo\tmade-up-crate", 1),
            good.replacen("\tcrates.io\tmade-up-crate", "\tnpm\tmade-up-crate", 1),
            good.replacen("made-up-crate", "made up", 1),
            good.replacen("made-up-crate", "made.up", 1),
            good.replacen("RUSTSEC-2026-0001", "RUSTSEC 2026", 1),
            good.replacen("l:1.2.3", "l:1.2.3\textra", 1),
            good.replacen("\t0.1.5", "\tv0.1.5", 1),
            format!("{good}r\tcrates.io\ta\tX-1\ti:0\n"),
            good.replacen(
                "i:0,f:0.9.0",
                &format!("i:0,f:0.9.0{}", "0".repeat(MAX_LINE)),
                1,
            ),
        ];
        for b in &cases {
            assert!(parse(b.as_bytes()).is_err(), "{b}");
        }
        assert_eq!(
            parse(
                good.replacen("\t5\n", &format!("\t{}\n", MAX_RECORDS + 1), 1)
                    .as_bytes()
            ),
            Err(c::OSV_INDEX_TOO_LARGE)
        );
    }

    #[test]
    fn files_are_matched() {
        let i = parse(SAMPLE.as_bytes()).unwrap();
        let got = i.match_file(&[rust_list()]);
        let ids: Vec<(&str, &str, &str)> = got
            .matches
            .iter()
            .map(|m| (m.name.as_str(), m.version.as_str(), m.id.as_str()))
            .collect();
        assert_eq!(
            ids,
            [
                ("made-up-crate", "1.2.3", "RUSTSEC-2026-0001"),
                ("made-up-crate-b", "1.21.3", "RUSTSEC-2026-0004"),
                ("made-up-crate-d", "0.1.5", "GHSA-aaaa-bbbb-cccc"),
            ]
        );
        assert!(!got.truncated);
        // Four crates from crates.io; the git one is not looked up.
        assert_eq!(got.looked_up, 4);
        // Fixed versions are not matched.
        let fixed = list(&[
            ("made-up-crate", "1.2.4", Role::CratesIo),
            ("made-up-crate-b", "1.21.4", Role::CratesIo),
            ("listed", "0.1.6", Role::CratesIo),
        ]);
        assert!(i.match_file(&[fixed]).matches.is_empty());
    }

    #[test]
    fn malicious_ids_are_of_one_form() {
        for good in ["MAL-2026-5001", "MAL-2026-8429", "MAL-2026-9999999"] {
            assert!(is_malicious_id(good), "{good}");
            assert!(valid_id(good), "{good}");
        }
        for bad in [
            "",
            "MAL-2026-01",
            "MAL-2026-0",
            "MAL-2026-12345678",
            "MAL-2026-",
            "MAL-26-1",
            "MAL-2026-1a",
            "mal-2026-1",
            "MAL-2026-1/x",
            "MAL-2026-..",
            "MAL-2026-1-1",
            "XMAL-2026-1",
            "RUSTSEC-2026-0001",
            "GHSA-aaaa-bbbb-cccc",
        ] {
            assert!(!is_malicious_id(bad), "{bad}");
        }
    }

    #[test]
    fn malicious_records_are_matched_apart_from_advisories() {
        let text = format!(
            "{INDEX_FORMAT}\t2026-11-20T00:00:00Z\t4\n\
r\tcrates.io\tmade-up-crate\tRUSTSEC-2026-0001\ti:1.0.0,l:1.2.3\n\
v\tcrates.io\tmade-up-crate\tMAL-2026-7\t1.2.3\n\
v\tcrates.io\tmade-up-crate-d\tMAL-2026-01\t0.1.5\n\
r\tcrates.io\tmade-up-crate-b\tMAL-2026-8429\ti:0\n"
        );
        let i = parse(text.as_bytes()).unwrap();
        let got = i.match_file(&[rust_list()]);
        let ids = |v: &[Match]| -> Vec<(String, String, String)> {
            v.iter()
                .map(|m| (m.name.clone(), m.version.clone(), m.id.clone()))
                .collect()
        };
        let t = |n: &str, v: &str, id: &str| (n.to_string(), v.to_string(), id.to_string());
        assert_eq!(
            ids(&got.malicious),
            [
                t("made-up-crate", "1.2.3", "MAL-2026-7"),
                t("made-up-crate-b", "1.21.3", "MAL-2026-8429"),
            ]
        );
        // An ID with a leading zero is not of the form: an advisory.
        assert_eq!(
            ids(&got.matches),
            [
                t("made-up-crate", "1.2.3", "RUSTSEC-2026-0001"),
                t("made-up-crate-d", "0.1.5", "MAL-2026-01"),
            ]
        );
        assert!(!got.truncated && !got.malicious_truncated);
        let run = OsvRun {
            index: IndexState::Read(i.clone()),
            facts: vec![
                Some(FactOsv {
                    own_package: false,
                    matches: Some(got),
                    complete: true,
                    index_stale: false,
                }),
                None,
            ],
            own: None,
            index_age: Some(0),
            index_stale: false,
        };
        assert_eq!((run.files_malicious(), run.malicious()), (1, 2));
        assert_eq!((run.files_matched(), run.matches()), (1, 2));
        // An index without such records (written before they were kept)
        // gives no malicious match.
        let old = parse(SAMPLE.as_bytes()).unwrap().match_file(&[rust_list()]);
        assert!(old.malicious.is_empty() && !old.malicious_truncated);
        assert_eq!(old.matches.len(), 3);
    }

    #[test]
    fn matches_are_capped() {
        let mut text = String::new();
        let n = MAX_MATCHES + 3;
        text.push_str(&format!("{INDEX_FORMAT}\t2026-11-20T00:00:00Z\t{n}\n"));
        for k in 0..n {
            text.push_str(&format!(
                "r\tcrates.io\tmade-up-crate\tRUSTSEC-2026-{k:05}\ti:0\n"
            ));
        }
        let i = parse(text.as_bytes()).unwrap();
        let got = i.match_file(&[rust_list()]);
        assert_eq!(got.matches.len(), MAX_MATCHES);
        assert!(got.truncated);
        // The malicious matches have their own cap.
        let mut text = String::new();
        text.push_str(&format!(
            "{INDEX_FORMAT}\t2026-11-20T00:00:00Z\t{}\n",
            n + 1
        ));
        text.push_str("r\tcrates.io\tmade-up-crate\tRUSTSEC-2026-0001\ti:0\n");
        for k in 1..=n {
            text.push_str(&format!("r\tcrates.io\tmade-up-crate\tMAL-2026-{k}\ti:0\n"));
        }
        let got = parse(text.as_bytes()).unwrap().match_file(&[rust_list()]);
        assert_eq!(got.malicious.len(), MAX_MATCHES);
        assert!(got.malicious_truncated);
        assert_eq!(got.matches.len(), 1);
        assert!(!got.truncated);
    }
    #[test]
    fn a_fact_is_checked_only_with_an_index_and_complete_lists() {
        let found = FileMatches {
            looked_up: 1,
            ..FileMatches::default()
        };
        let f = |matches: Option<FileMatches>, complete| FactOsv {
            own_package: false,
            matches,
            complete,
            index_stale: false,
        };
        let ok = f(Some(found.clone()), true);
        assert!(ok.checked());
        assert_eq!(ok.not_checked(), None);
        let part = f(Some(found), false);
        assert!(!part.checked());
        assert_eq!(part.not_checked(), Some(NOT_CHECKED_INCOMPLETE));
        for complete in [true, false] {
            let none = f(None, complete);
            assert!(!none.checked());
            assert_eq!(none.not_checked(), Some(NOT_CHECKED_INDEX));
        }
        let stale = FactOsv {
            index_stale: true,
            ..ok.clone()
        };
        assert!(!stale.checked());
        assert_eq!(stale.not_checked(), Some(NOT_CHECKED_STALE));
        // A stale index comes before an incomplete list.
        let both = FactOsv {
            index_stale: true,
            ..part.clone()
        };
        assert_eq!(both.not_checked(), Some(NOT_CHECKED_STALE));
        let run = OsvRun {
            index: IndexState::Missing,
            facts: vec![Some(ok), Some(part), None, Some(stale), Some(both)],
            own: None,
            index_age: None,
            index_stale: false,
        };
        assert_eq!(run.files_checked(), 1);
        assert_eq!(run.files_incomplete(), 1);
        assert_eq!(run.files_stale(), 2);
        for (i, c) in NOT_CHECKED_CODES.iter().enumerate() {
            assert!(!NOT_CHECKED_CODES[..i].contains(c), "{c}");
            assert!(!codes::ALL.contains(c), "{c}");
        }
    }

    #[test]
    fn times_parse_as_utc() {
        assert_eq!(parse_time("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_time("2026-11-18T11:06:40Z"), Some(1_795_000_000));
        assert_eq!(parse_time("2000-02-29T23:59:59Z"), Some(951_868_799));
        assert_eq!(parse_time("2024-03-01T00:00:00Z"), Some(1_709_251_200));
        for bad in [
            "2026-11-18 11:06:40Z",
            "2026-13-01T00:00:00Z",
            "2026-00-01T00:00:00Z",
            "2026-02-29T00:00:00Z",
            "1900-02-29T00:00:00Z",
            "2026-04-31T00:00:00Z",
            "2026-11-00T00:00:00Z",
            "2026-11-18T24:00:00Z",
            "2026-11-18T11:60:00Z",
            "2026-11-18T11:06:60Z",
            "2026-11-18T11:06:40",
            "+026-11-18T11:06:40Z",
        ] {
            assert_eq!(parse_time(bad), None, "{bad}");
        }
        // A header with an impossible date is malformed.
        let bad = SAMPLE.replacen("2026-11-20T00:00:00Z", "2026-11-31T00:00:00Z", 1);
        assert_eq!(parse(bad.as_bytes()), Err(codes::OSV_INDEX_MALFORMED));
    }

    #[test]
    fn an_index_is_stale_after_seven_days_or_in_the_future() {
        let i = parse(SAMPLE.as_bytes()).unwrap();
        let at = parse_time("2026-11-20T00:00:00Z").unwrap();
        assert_eq!(i.generated_secs, at);
        assert_eq!(MAX_INDEX_AGE_SECS, 7 * 86_400);
        // 6 days 23 hours: fresh.
        let fresh = at + 6 * 86_400 + 23 * 3600;
        assert_eq!(i.age_at(fresh), 6 * 86_400 + 23 * 3600);
        assert!(!i.stale_at(fresh));
        // Exactly seven days is still fresh; one second more is stale.
        assert!(!i.stale_at(at + MAX_INDEX_AGE_SECS));
        assert!(i.stale_at(at + MAX_INDEX_AGE_SECS + 1));
        // Within the skew in the future: fresh; beyond it: stale.
        assert!(!i.stale_at(at));
        assert!(!i.stale_at(at - MAX_INDEX_FUTURE_SECS));
        assert!(i.stale_at(at - MAX_INDEX_FUTURE_SECS - 1));
        assert!(i.stale_at(at - 3 * 86_400));
    }
}

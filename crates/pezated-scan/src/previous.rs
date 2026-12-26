// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The comparison with the previous run: which programs are new, which
//! changed.
//!
//! Each run that wrote its files also writes a small index of what it
//! found, `<state>/scan-index` ([`INDEX_FILE`], mode 0600, read by the
//! scanner only), and compares the facts it found with the index the
//! run before it left. The index is line based, so reading it keeps only
//! one small record per path in memory (the facts file can be 64 MiB of
//! JSON):
//!
//! ```text
//! pezate-scan-index/1 <finished_at> <truncated: 0|1> <lines>
//! <kind> <uid> <gid> <mode> <size> <mtime> <ctime> <ctime_nsec> <dev> <ino> <build_id|-> <path>
//! ```
//!
//! The path is last, written as in the facts file
//! ([`crate::output::escape`]), and the lines are in strictly increasing
//! path order. An index that is a link, not a regular file, not owned by
//! the scanner, writable by group or others, larger than its cap, or not
//! exactly of this form is refused as a whole, with a code: the run then
//! compares with nothing.
//!
//! # What the comparison says, and what it never says
//!
//! For each fact ([`Since`]):
//!
//! - [`Since::New`]: the previous run was complete and did not see the
//!   path;
//! - [`Since::NotSeen`]: the previous run was truncated and did not see
//!   the path (it may have been left out by a cap);
//! - [`Since::Changed`]: the path was seen, and something differs: the
//!   kind, owner, group, mode, size, modification time, inode change
//!   time, device, inode or build-id;
//! - [`Since::Same`]: all of those are equal.
//!
//! The change time is in the comparison because a file's owner can set
//! its modification time back but not its change time. "Same" is a hint,
//! not a proof (root can change the clock; the content is not hashed in
//! this version), and the comparison only adds to what is shown: it never
//! clears or lowers a flag. In particular a build-id that is the same as
//! before never makes a fact "same" when anything else differs: the
//! build-id is text inside the file, chosen by whoever wrote it.

use std::collections::HashMap;
use std::io::{BufReader, Read};
use std::path::Path;

use rustix::fs::{self as rfs, FileType, Mode, OFlags};
use rustix::io::Errno;

use crate::elfread::ElfRead;
use crate::lines::{for_each_line, Line};
use crate::output::{escape, unescape};
use crate::{Fact, Kind};

/// The index's file name, in the state directory.
pub const INDEX_FILE: &str = "scan-index";
/// The index's mode.
pub const INDEX_MODE: u32 = 0o600;
/// The first word of the index.
pub const INDEX_FORMAT: &str = "pezate-scan-index/1";
/// Largest index read or written.
pub const MAX_INDEX_BYTES: u64 = 128 * 1024 * 1024;
/// Most lines of an index (the walk's run cap is 200,000).
pub const MAX_INDEX_LINES: u64 = 400_000;
/// Longest line: an escaped path of 4096 bytes (four characters per
/// byte at worst) and the numbers before it.
const MAX_LINE: usize = 4 * 4096 + 512;

/// The codes of an index that was refused.
pub mod codes {
    /// A link, not a regular file, or opened with `ELOOP`.
    pub const INDEX_NOT_FILE: &str = "index_not_file";
    /// Not owned by the scanner, or writable by group or others.
    pub const INDEX_UNTRUSTED: &str = "index_untrusted";
    /// Could not be opened or read.
    pub const INDEX_UNREADABLE: &str = "index_unreadable";
    /// Larger than [`super::MAX_INDEX_BYTES`] or
    /// [`super::MAX_INDEX_LINES`] lines.
    pub const INDEX_TOO_LARGE: &str = "index_too_large";
    /// Not of the form in the module documentation.
    pub const INDEX_MALFORMED: &str = "index_malformed";

    /// Every code above.
    pub const ALL: &[&str] = &[
        INDEX_NOT_FILE,
        INDEX_UNTRUSTED,
        INDEX_UNREADABLE,
        INDEX_TOO_LARGE,
        INDEX_MALFORMED,
    ];
}

/// What one fact is, compared with the previous run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Since {
    /// Not seen by a complete previous run.
    New,
    /// Not seen by a truncated previous run.
    NotSeen,
    /// Seen, and something differs.
    Changed,
    /// Seen, and nothing compared differs.
    Same,
}

impl Since {
    /// The stable code.
    pub fn code(self) -> &'static str {
        match self {
            Since::New => "new",
            Since::NotSeen => "not_seen",
            Since::Changed => "changed",
            Since::Same => "same",
        }
    }
}

/// What is compared for one path.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    kind: Kind,
    uid: u32,
    gid: u32,
    mode: u32,
    size: u64,
    mtime: i64,
    ctime: i64,
    ctime_nsec: i64,
    dev: u64,
    ino: u64,
    build_id: Option<String>,
}

impl Entry {
    fn of(f: &Fact, elf: Option<&ElfRead>) -> Entry {
        Entry {
            kind: f.kind,
            uid: f.uid,
            gid: f.gid,
            mode: f.mode,
            size: f.size,
            mtime: f.mtime,
            ctime: f.ctime,
            ctime_nsec: f.ctime_nsec,
            dev: f.dev,
            ino: f.ino,
            build_id: match elf {
                Some(ElfRead::Parsed(e)) => e.build_id.clone(),
                _ => None,
            },
        }
    }
}

/// An index that was read.
#[derive(Debug, Clone, Default)]
pub struct Index {
    /// When the run that wrote it ended.
    pub finished_at: String,
    /// That run was truncated.
    pub truncated: bool,
    entries: HashMap<Vec<u8>, Entry>,
}

/// The previous run's index, as found.
#[derive(Debug, Clone)]
pub enum Previous {
    /// No index: the first run (or the first since an upgrade).
    Missing,
    /// Refused, with a code of [`codes`].
    Refused(&'static str),
    /// Read.
    Read(Index),
}

impl Previous {
    /// `missing`, `refused` or `read`.
    pub fn state(&self) -> &'static str {
        match self {
            Previous::Missing => "missing",
            Previous::Refused(_) => "refused",
            Previous::Read(_) => "read",
        }
    }
}

/// The counts of a comparison.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Diff {
    /// Facts by [`Since`].
    pub new: u64,
    /// See [`Since::NotSeen`].
    pub not_seen: u64,
    /// See [`Since::Changed`].
    pub changed: u64,
    /// See [`Since::Same`].
    pub same: u64,
    /// New or not-seen facts that are unmanaged (in no registry).
    pub new_unmanaged: u64,
    /// Changed facts that are unmanaged.
    pub changed_unmanaged: u64,
    /// Paths of the previous run not seen in this one; `None` when this
    /// run was truncated (a cap may have hidden them) or there is no
    /// previous run.
    pub gone: Option<u64>,
}

fn kind_of(code: &[u8]) -> Option<Kind> {
    [
        Kind::Elf,
        Kind::Shebang,
        Kind::Other,
        Kind::Unopened,
        Kind::Symlink,
    ]
    .into_iter()
    .find(|k| k.code().as_bytes() == code)
}

fn is_build_id(s: &[u8]) -> bool {
    (16..=128).contains(&s.len())
        && s.len() % 2 == 0
        && s.iter()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
}

/// A decimal number of at most 20 digits (a leading `-` for signed
/// fields), with no leading zero.
fn num<T: std::str::FromStr>(s: &[u8], signed: bool) -> Option<T> {
    let digits = if signed {
        s.strip_prefix(b"-").unwrap_or(s)
    } else {
        s
    };
    if digits.is_empty()
        || digits.len() > 20
        || !digits.iter().all(u8::is_ascii_digit)
        || (digits.len() > 1 && digits[0] == b'0')
        || (digits != s && digits == b"0")
    {
        return None;
    }
    std::str::from_utf8(s).ok()?.parse().ok()
}

fn parse_entry(line: &[u8]) -> Option<(Vec<u8>, Entry)> {
    let mut f = line.splitn(12, |b| *b == b' ');
    let mut next = || f.next();
    let kind = kind_of(next()?)?;
    let uid = num(next()?, false)?;
    let gid = num(next()?, false)?;
    let mode = num(next()?, false)?;
    let size = num(next()?, false)?;
    let mtime = num(next()?, true)?;
    let ctime = num(next()?, true)?;
    let ctime_nsec = num(next()?, true)?;
    let dev = num(next()?, false)?;
    let ino = num(next()?, false)?;
    let build_id = match next()? {
        b"-" => None,
        b if is_build_id(b) => Some(String::from_utf8(b.to_vec()).ok()?),
        _ => return None,
    };
    let path = unescape(std::str::from_utf8(next()?).ok()?)?;
    if !path.starts_with(b"/") {
        return None;
    }
    Some((
        path,
        Entry {
            kind,
            uid,
            gid,
            mode,
            size,
            mtime,
            ctime,
            ctime_nsec,
            dev,
            ino,
            build_id,
        },
    ))
}

fn parse_header(line: &[u8]) -> Option<(String, bool, u64)> {
    let mut f = line.split(|b| *b == b' ');
    if f.next()? != INDEX_FORMAT.as_bytes() {
        return None;
    }
    let at = f.next()?;
    if at.len() != 20
        || !at
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b":-".contains(b))
    {
        return None;
    }
    let truncated = match f.next()? {
        b"0" => false,
        b"1" => true,
        _ => return None,
    };
    let lines = num(f.next()?, false)?;
    if f.next().is_some() {
        return None;
    }
    Some((String::from_utf8(at.to_vec()).ok()?, truncated, lines))
}

/// Read the index in `state_dir`, which must be owned by `own_uid` (the
/// scanner's user) and not writable by group or others.
pub fn read(state_dir: &Path, own_uid: u32) -> Previous {
    use codes as c;
    let fd = match rfs::open(
        state_dir.join(INDEX_FILE),
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Previous::Missing,
        Err(Errno::LOOP) => return Previous::Refused(c::INDEX_NOT_FILE),
        Err(_) => return Previous::Refused(c::INDEX_UNREADABLE),
    };
    match rfs::fstat(&fd) {
        Ok(st) if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile => {
            return Previous::Refused(c::INDEX_NOT_FILE)
        }
        Ok(st) if st.st_uid != own_uid || st.st_mode & 0o022 != 0 => {
            return Previous::Refused(c::INDEX_UNTRUSTED)
        }
        Ok(st) if u64::try_from(st.st_size).map_or(true, |n| n > MAX_INDEX_BYTES) => {
            return Previous::Refused(c::INDEX_TOO_LARGE)
        }
        Ok(_) => {}
        Err(_) => return Previous::Refused(c::INDEX_UNREADABLE),
    }
    let reader = BufReader::new(std::fs::File::from(fd).take(MAX_INDEX_BYTES + 1));
    let mut header: Option<(String, bool, u64)> = None;
    let mut entries: HashMap<Vec<u8>, Entry> = HashMap::new();
    let mut last: Option<Vec<u8>> = None;
    let mut read_bytes: u64 = 0;
    let mut problem: Option<&'static str> = None;
    let r = for_each_line(reader, MAX_LINE, |line| {
        let Line::Ok(l) = line else {
            problem = Some(c::INDEX_MALFORMED);
            return false;
        };
        read_bytes = read_bytes.saturating_add(l.len() as u64 + 1);
        if read_bytes > MAX_INDEX_BYTES {
            problem = Some(c::INDEX_TOO_LARGE);
            return false;
        }
        let Some(h) = &header else {
            match parse_header(l) {
                Some(h) if h.2 <= MAX_INDEX_LINES => header = Some(h),
                Some(_) => {
                    problem = Some(c::INDEX_TOO_LARGE);
                    return false;
                }
                None => {
                    problem = Some(c::INDEX_MALFORMED);
                    return false;
                }
            }
            return true;
        };
        let Some((path, e)) = parse_entry(l) else {
            problem = Some(c::INDEX_MALFORMED);
            return false;
        };
        if last.as_ref().is_some_and(|p| *p >= path) || entries.len() as u64 >= h.2 {
            problem = Some(c::INDEX_MALFORMED);
            return false;
        }
        last = Some(path.clone());
        entries.insert(path, e);
        true
    });
    if r.is_err() {
        return Previous::Refused(c::INDEX_UNREADABLE);
    }
    if let Some(p) = problem {
        return Previous::Refused(p);
    }
    match header {
        Some((finished_at, truncated, lines)) if entries.len() as u64 == lines => {
            Previous::Read(Index {
                finished_at,
                truncated,
                entries,
            })
        }
        _ => Previous::Refused(c::INDEX_MALFORMED),
    }
}

/// The index of this run: the facts (sorted by path, as [`crate::scan`]
/// returns them) and their ELF results in the same order. Facts past
/// [`MAX_INDEX_BYTES`] are left out and the index says truncated.
pub fn index_bytes(
    finished_at: &str,
    truncated: bool,
    facts: &[Fact],
    elf: &[Option<ElfRead>],
) -> Vec<u8> {
    let mut body = Vec::new();
    let mut lines = 0u64;
    let mut left_out = false;
    let mut last: Option<&[u8]> = None;
    for (i, f) in facts.iter().enumerate() {
        // Sorted and distinct, as the reader requires.
        if last.is_some_and(|p| p >= f.path.as_slice()) {
            continue;
        }
        let e = Entry::of(f, elf.get(i).and_then(Option::as_ref));
        let line = format!(
            "{} {} {} {} {} {} {} {} {} {} {} {}\n",
            e.kind.code(),
            e.uid,
            e.gid,
            e.mode,
            e.size,
            e.mtime,
            e.ctime,
            e.ctime_nsec,
            e.dev,
            e.ino,
            e.build_id
                .as_deref()
                .filter(|b| is_build_id(b.as_bytes()))
                .unwrap_or("-"),
            escape(&f.path),
        );
        if line.len() > MAX_LINE
            || lines >= MAX_INDEX_LINES
            || (body.len() + line.len()) as u64 > MAX_INDEX_BYTES - 128
        {
            left_out = true;
            continue;
        }
        body.extend_from_slice(line.as_bytes());
        lines += 1;
        last = Some(&f.path);
    }
    let mut out = format!(
        "{INDEX_FORMAT} {finished_at} {} {lines}\n",
        u8::from(truncated || left_out)
    )
    .into_bytes();
    out.extend_from_slice(&body);
    out
}

/// Compare this run's facts with the previous index. `unmanaged` tells
/// which facts are in no registry; `truncated` whether this run was cut
/// by a cap. Returns one [`Since`] per fact (all `None` without a
/// previous index) and the counts.
pub fn compare(
    prev: &Previous,
    facts: &[Fact],
    elf: &[Option<ElfRead>],
    unmanaged: impl Fn(&Fact) -> bool,
    truncated: bool,
) -> (Vec<Option<Since>>, Diff) {
    let mut d = Diff::default();
    let Previous::Read(idx) = prev else {
        return (vec![None; facts.len()], d);
    };
    let mut seen = 0u64;
    let out = facts
        .iter()
        .enumerate()
        .map(|(i, f)| {
            let now = Entry::of(f, elf.get(i).and_then(Option::as_ref));
            let un = unmanaged(f);
            let s = match idx.entries.get(&f.path) {
                None if idx.truncated => Since::NotSeen,
                None => Since::New,
                Some(before) => {
                    seen += 1;
                    if *before == now {
                        Since::Same
                    } else {
                        Since::Changed
                    }
                }
            };
            let n = match s {
                Since::New => &mut d.new,
                Since::NotSeen => &mut d.not_seen,
                Since::Changed => &mut d.changed,
                Since::Same => &mut d.same,
            };
            *n += 1;
            match s {
                Since::New | Since::NotSeen if un => d.new_unmanaged += 1,
                Since::Changed if un => d.changed_unmanaged += 1,
                _ => {}
            }
            Some(s)
        })
        .collect();
    if !truncated {
        d.gone = Some((idx.entries.len() as u64).saturating_sub(seen));
    }
    (out, d)
}

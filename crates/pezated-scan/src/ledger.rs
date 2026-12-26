// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Registries other than dpkg's: in this version, pip's `RECORD` files in
//! the system-wide site directories below `/usr/local/lib`.
//!
//! `pip install` run as root puts its console scripts in `/usr/local/bin`
//! and lists them, with their sizes, in
//! `/usr/local/lib/python3.<n>/{dist,site}-packages/<dist>.dist-info/RECORD`.
//! Without this, every such script would be "unmanaged".
//!
//! # What is trusted
//!
//! A `RECORD` counts only when it, its `.dist-info` directory, the site
//! directory and every directory from the root down to them are owned by
//! the trusted owner (root) and not writable by group or others: a file
//! someone else could have written cannot vouch for a program. Files are
//! opened as the dpkg registry's are (no link followed, `O_NONBLOCK`,
//! size capped, read line by line with a bounded buffer).
//!
//! # What it changes, and what it never changes
//!
//! [`apply`] marks a fact as known to pip ([`Ledger::Pip`]) only when all
//! of these hold:
//!
//! - it is an ELF or `#!` candidate that dpkg does not know;
//! - it is not U2 ([`crate::Fact::u2`]): a ledger never lifts the U2 or
//!   strong flags, since a root-owned list says nothing about a file in a
//!   place others can write;
//! - its path is below [`PIP_PREFIX`] (`/usr/local/`): paths a `RECORD`
//!   names elsewhere are dropped when it is read, and at most
//!   [`PipLimits::max_entries`] paths are kept over all `RECORD`s;
//! - the `RECORD` lists its path with a size, and that size is the
//!   file's size. A path listed with another size, or with different
//!   sizes by two `RECORD`s, stays unmanaged and is counted.
//!
//! Such a fact is no longer counted as unmanaged. The sizes are a cheap
//! hint that the file is the one pip wrote, not a proof: like the dpkg
//! registry, the `RECORD` is written by root, and a matching size is not
//! a matching content (the hashes in `RECORD` are not checked in this
//! version). snap and flatpak export their programs as symbolic links
//! (`/snap/bin`, `/var/lib/flatpak/exports/bin`), which the walk records
//! as links and never follows, so they need no ledger here.

use std::collections::{BTreeMap, HashMap};
use std::ffi::OsStr;
use std::io::{BufReader, Read};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use rustix::fs::{self as rfs, FileType, Mode, OFlags};
use rustix::io::Errno;

use crate::lines::{for_each_line, Line};
use crate::{join, open_below, Fact, Kind, MergedUsr, ScanReport, DIR_FLAGS, FILE_FLAGS};

/// The directory below which pip's system-wide site directories are
/// looked for (`<it>/python3*/{dist,site}-packages`).
pub const PIP_LIB: &str = "/usr/local/lib";

/// The only tree a `RECORD` may vouch for: a system-wide `pip install`
/// writes below it, and a `RECORD` that names a path elsewhere (`/opt`,
/// `/usr/bin`) is not kept.
pub const PIP_PREFIX: &str = "/usr/local/";

/// The site directory names below each `python3*` directory.
const SITE_NAMES: &[&str] = &["dist-packages", "site-packages"];

/// The stable codes counted in [`PipLedger::problems`].
pub mod codes {
    /// A directory on the way to a site directory, a site directory or a
    /// `.dist-info` directory is owned by someone else or writable by
    /// group or others; nothing below it is read.
    pub const PIP_DIR_UNTRUSTED: &str = "pip_dir_untrusted";
    /// A site or `.dist-info` directory that cannot be opened or listed.
    pub const PIP_DIR_UNREADABLE: &str = "pip_dir_unreadable";
    /// More `.dist-info` directories than the cap, in one site directory
    /// or over all; the rest (in name order) are not read.
    pub const PIP_TOO_MANY_DISTS: &str = "pip_too_many_dists";
    /// A `RECORD` that is a link, not a regular file, owned by someone
    /// else or writable by group or others.
    pub const PIP_RECORD_UNTRUSTED: &str = "pip_record_untrusted";
    /// A `RECORD` that cannot be opened or read (a missing one is not a
    /// problem: pip does not always write it).
    pub const PIP_RECORD_UNREADABLE: &str = "pip_record_unreadable";
    /// A `RECORD` larger than its cap.
    pub const PIP_RECORD_TOO_LARGE: &str = "pip_record_too_large";
    /// A line longer than the cap.
    pub const PIP_LINE_TOO_LONG: &str = "pip_line_too_long";
    /// A line that is not `path,hash,size` (a bad quote, a size that is
    /// not a number, an empty path).
    pub const PIP_LINE_MALFORMED: &str = "pip_line_malformed";
    /// A path with a NUL byte, or whose `..` components climb above the
    /// root.
    pub const PIP_PATH_BAD: &str = "pip_path_bad";
    /// A path that resolves outside [`super::PIP_PREFIX`]: not kept.
    pub const PIP_PATH_OUTSIDE: &str = "pip_path_outside";
    /// A path left out because the ledger already holds the cap.
    pub const PIP_TOO_MANY_ENTRIES: &str = "pip_too_many_entries";

    /// Every code above.
    pub const ALL: &[&str] = &[
        PIP_DIR_UNTRUSTED,
        PIP_DIR_UNREADABLE,
        PIP_TOO_MANY_DISTS,
        PIP_RECORD_UNTRUSTED,
        PIP_RECORD_UNREADABLE,
        PIP_RECORD_TOO_LARGE,
        PIP_LINE_TOO_LONG,
        PIP_LINE_MALFORMED,
        PIP_PATH_BAD,
        PIP_PATH_OUTSIDE,
        PIP_TOO_MANY_ENTRIES,
    ];
}

/// Which registry knows a fact's path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ledger {
    /// dpkg's registry ([`crate::Registry`]).
    Dpkg,
    /// A pip `RECORD` ([`PipLedger`]).
    Pip,
}

impl Ledger {
    /// The stable code of the ledger.
    pub fn code(self) -> &'static str {
        match self {
            Ledger::Dpkg => "dpkg",
            Ledger::Pip => "pip",
        }
    }
}

/// Limits of [`PipLedger::read`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PipLimits {
    /// Most `.dist-info` directories read in one site directory.
    pub max_dists_per_site: usize,
    /// Most `.dist-info` directories read over all.
    pub max_dists: usize,
    /// Largest `RECORD` read, in bytes.
    pub max_record_bytes: u64,
    /// Longest line, in bytes, newline not included.
    pub max_line: usize,
    /// Most distinct paths kept.
    pub max_entries: usize,
}

impl Default for PipLimits {
    /// The production limits: 10,000 distributions per site directory
    /// and 20,000 over all, 8 MiB per `RECORD`, lines of 8 KiB, 500,000
    /// paths.
    fn default() -> Self {
        PipLimits {
            max_dists_per_site: 10_000,
            max_dists: 20_000,
            max_record_bytes: 8 * 1024 * 1024,
            max_line: 8192,
            max_entries: 500_000,
        }
    }
}

/// The paths pip's `RECORD`s list, with their sizes.
#[derive(Debug, Clone, Default)]
pub struct PipLedger {
    /// Path (absolute, folded for merged-`/usr`) to its size; `None` when
    /// it is listed without a size or with two different sizes.
    paths: HashMap<Vec<u8>, Option<u64>>,
    /// Site directories read.
    pub sites: u64,
    /// `RECORD`s read to the end.
    pub records_read: u64,
    /// Valid path lines seen, before removing duplicates.
    pub entries: u64,
    /// Problems by stable code ([`codes`]).
    pub problems: BTreeMap<&'static str, u64>,
}

/// What [`apply`] did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Applied {
    /// Facts now known to pip (no longer unmanaged).
    pub pip: u64,
    /// Unmanaged facts whose path a `RECORD` lists with another size, or
    /// without one: left unmanaged.
    pub pip_size_mismatch: u64,
    /// U2 facts a `RECORD` lists: left unmanaged (and strong).
    pub pip_u2: u64,
}

fn inc(n: &mut u64) {
    *n = n.saturating_add(1);
}

fn trusted(st: &rfs::Stat, owner: u32) -> bool {
    st.st_uid == owner && st.st_mode & 0o022 == 0
}

fn name_path(name: &[u8]) -> &Path {
    Path::new(OsStr::from_bytes(name))
}

/// `python3` followed by nothing, or by digits and dots (`python3.11`).
fn is_python_dir(name: &[u8]) -> bool {
    name.strip_prefix(b"python3").is_some_and(|rest| {
        rest.len() <= 16 && rest.iter().all(|b| b.is_ascii_digit() || *b == b'.')
    })
}

impl PipLedger {
    fn problem(&mut self, code: &'static str) {
        inc(self.problems.entry(code).or_insert(0));
    }

    /// The size a `RECORD` gives for `path` (absolute, folded): `None`
    /// when no `RECORD` lists it, `Some(None)` when it is listed without
    /// a size or with two different sizes.
    pub fn size_of(&self, path: &[u8]) -> Option<Option<u64>> {
        self.paths.get(path).copied()
    }

    /// How many distinct paths the ledger holds.
    pub fn len(&self) -> usize {
        self.paths.len()
    }

    /// Whether the ledger holds no path.
    pub fn is_empty(&self) -> bool {
        self.paths.is_empty()
    }

    /// Read the `RECORD`s below [`PIP_LIB`] under `root` (`/` in
    /// production), trusting only what `owner` (root, 0) owns. A missing
    /// [`PIP_LIB`] is an empty ledger with no problem.
    pub fn read(root: &Path, owner: u32, limits: &PipLimits) -> PipLedger {
        let mut led = PipLedger::default();
        let Ok(rootfd) = rfs::open(
            root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            led.problem(codes::PIP_DIR_UNREADABLE);
            return led;
        };
        let merged = MergedUsr::detect(&rootfd);
        match rfs::fstat(&rootfd) {
            Ok(st) if trusted(&st, owner) => {}
            Ok(_) => {
                led.problem(codes::PIP_DIR_UNTRUSTED);
                return led;
            }
            Err(_) => {
                led.problem(codes::PIP_DIR_UNREADABLE);
                return led;
            }
        }
        // Down to PIP_LIB, one trusted directory at a time.
        let mut dir = rootfd;
        for comp in PIP_LIB.as_bytes()[1..].split(|b| *b == b'/') {
            match led.open_trusted_dir(&dir, comp, owner) {
                Some(Ok(fd)) => dir = fd,
                Some(Err(())) => return led,
                None => return led,
            }
        }
        let mut pythons = led.names(&dir, is_python_dir);
        pythons.sort();
        let mut dists_left = limits.max_dists;
        for py in pythons {
            let Some(Ok(pyfd)) = led.open_trusted_dir(&dir, &py, owner) else {
                continue;
            };
            let py_path = join(PIP_LIB.as_bytes(), &py);
            for site in SITE_NAMES {
                let Some(Ok(sitefd)) = led.open_trusted_dir(&pyfd, site.as_bytes(), owner) else {
                    continue;
                };
                inc(&mut led.sites);
                let site_path = join(&py_path, site.as_bytes());
                led.read_site(&sitefd, &site_path, owner, limits, &merged, &mut dists_left);
            }
        }
        led
    }

    /// Open the directory `name` below `dir` and check it is trusted.
    /// `None` when it does not exist (not a problem), `Some(Err)` when it
    /// cannot be used (counted).
    fn open_trusted_dir(
        &mut self,
        dir: &OwnedFd,
        name: &[u8],
        owner: u32,
    ) -> Option<Result<OwnedFd, ()>> {
        let fd = match open_below(dir, name_path(name), DIR_FLAGS) {
            Ok(fd) => fd,
            Err(Errno::NOENT) | Err(Errno::NOTDIR) => return None,
            Err(Errno::LOOP) => {
                self.problem(codes::PIP_DIR_UNTRUSTED);
                return Some(Err(()));
            }
            Err(_) => {
                self.problem(codes::PIP_DIR_UNREADABLE);
                return Some(Err(()));
            }
        };
        match rfs::fstat(&fd) {
            Ok(st) if trusted(&st, owner) => Some(Ok(fd)),
            Ok(_) => {
                self.problem(codes::PIP_DIR_UNTRUSTED);
                Some(Err(()))
            }
            Err(_) => {
                self.problem(codes::PIP_DIR_UNREADABLE);
                Some(Err(()))
            }
        }
    }

    /// The entry names of `dir` for which `want` holds.
    fn names(&mut self, dir: &OwnedFd, want: impl Fn(&[u8]) -> bool) -> Vec<Vec<u8>> {
        let Ok(mut d) = rfs::Dir::read_from(dir) else {
            self.problem(codes::PIP_DIR_UNREADABLE);
            return Vec::new();
        };
        let mut out = Vec::new();
        while let Some(ent) = d.read() {
            let Ok(ent) = ent else {
                self.problem(codes::PIP_DIR_UNREADABLE);
                break;
            };
            let name = ent.file_name().to_bytes();
            if name != b"." && name != b".." && want(name) {
                out.push(name.to_vec());
            }
        }
        out
    }

    fn read_site(
        &mut self,
        site: &OwnedFd,
        site_path: &[u8],
        owner: u32,
        limits: &PipLimits,
        merged: &MergedUsr,
        dists_left: &mut usize,
    ) {
        let mut dists = self.names(site, |n| n.len() > 10 && n.ends_with(b".dist-info"));
        dists.sort();
        let cap = limits.max_dists_per_site.min(*dists_left);
        if dists.len() > cap {
            self.problem(codes::PIP_TOO_MANY_DISTS);
            dists.truncate(cap);
        }
        *dists_left -= dists.len();
        for d in dists {
            let Some(Ok(dfd)) = self.open_trusted_dir(site, &d, owner) else {
                continue;
            };
            if self.read_record(&dfd, site_path, owner, limits, merged) {
                inc(&mut self.records_read);
            }
        }
    }

    /// Read one `RECORD`; true when it was read to the end.
    fn read_record(
        &mut self,
        dist: &OwnedFd,
        site_path: &[u8],
        owner: u32,
        limits: &PipLimits,
        merged: &MergedUsr,
    ) -> bool {
        let max = limits.max_record_bytes;
        let fd = match open_below(dist, Path::new("RECORD"), FILE_FLAGS) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return false,
            Err(Errno::LOOP) => {
                self.problem(codes::PIP_RECORD_UNTRUSTED);
                return false;
            }
            Err(_) => {
                self.problem(codes::PIP_RECORD_UNREADABLE);
                return false;
            }
        };
        match rfs::fstat(&fd) {
            Ok(st)
                if FileType::from_raw_mode(st.st_mode) == FileType::RegularFile
                    && trusted(&st, owner) =>
            {
                if u64::try_from(st.st_size).map_or(true, |n| n > max) {
                    self.problem(codes::PIP_RECORD_TOO_LARGE);
                    return false;
                }
            }
            Ok(_) => {
                self.problem(codes::PIP_RECORD_UNTRUSTED);
                return false;
            }
            Err(_) => {
                self.problem(codes::PIP_RECORD_UNREADABLE);
                return false;
            }
        }
        let reader = BufReader::new(std::fs::File::from(fd).take(max.saturating_add(1)));
        let mut read_bytes: u64 = 0;
        let r = for_each_line(reader, limits.max_line, |line| {
            match line {
                Line::TooLong => {
                    read_bytes = read_bytes.saturating_add(limits.max_line as u64 + 1);
                    self.problem(codes::PIP_LINE_TOO_LONG);
                }
                Line::Ok(l) => {
                    read_bytes = read_bytes.saturating_add(l.len() as u64 + 1);
                    self.add_line(l, site_path, merged, limits);
                }
            }
            true
        });
        if r.is_err() {
            self.problem(codes::PIP_RECORD_UNREADABLE);
            return false;
        }
        if read_bytes > max {
            self.problem(codes::PIP_RECORD_TOO_LARGE);
            return false;
        }
        true
    }

    fn add_line(&mut self, line: &[u8], site_path: &[u8], merged: &MergedUsr, limits: &PipLimits) {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            return;
        }
        let (path, size) = match parse_record_line(line) {
            Ok(v) => v,
            Err(code) => return self.problem(code),
        };
        let abs = match resolve(site_path, &path) {
            Ok(p) => merged.normalize(&p),
            Err(code) => return self.problem(code),
        };
        if !abs.starts_with(PIP_PREFIX.as_bytes()) {
            return self.problem(codes::PIP_PATH_OUTSIDE);
        }
        self.entries = self.entries.saturating_add(1);
        if let Some(old) = self.paths.get_mut(&abs) {
            if *old != size {
                *old = None;
            }
            return;
        }
        if self.paths.len() >= limits.max_entries {
            return self.problem(codes::PIP_TOO_MANY_ENTRIES);
        }
        self.paths.insert(abs, size);
    }

    /// The ledger's counts for the facts file.
    pub fn to_json(&self, applied: &Applied) -> serde_json::Value {
        serde_json::json!({
            "sites": self.sites,
            "records_read": self.records_read,
            "entries": self.entries,
            "paths": self.paths.len(),
            "problems": self.problems,
            "known": applied.pip,
            "size_mismatch": applied.pip_size_mismatch,
            "u2_left_unmanaged": applied.pip_u2,
        })
    }
}

/// One `RECORD` line (CSV): the path (possibly in double quotes, with
/// `""` for a quote), the hash, and the size (digits, or empty).
pub(crate) fn parse_record_line(line: &[u8]) -> Result<(Vec<u8>, Option<u64>), &'static str> {
    const BAD: &str = codes::PIP_LINE_MALFORMED;
    let (path, rest) = if let Some(q) = line.strip_prefix(b"\"") {
        let mut path = Vec::new();
        let mut i = 0;
        loop {
            match q.get(i) {
                None => return Err(BAD),
                Some(b'"') if q.get(i + 1) == Some(&b'"') => {
                    path.push(b'"');
                    i += 2;
                }
                Some(b'"') => break,
                Some(&b) => {
                    path.push(b);
                    i += 1;
                }
            }
        }
        let rest = &q[i + 1..];
        let rest = rest.strip_prefix(b",").ok_or(BAD)?;
        (path, rest)
    } else {
        let comma = line.iter().position(|b| *b == b',').ok_or(BAD)?;
        (line[..comma].to_vec(), &line[comma + 1..])
    };
    if path.is_empty() {
        return Err(BAD);
    }
    let mut fields = rest.split(|b| *b == b',');
    let _hash = fields.next().ok_or(BAD)?;
    let size = fields.next().ok_or(BAD)?;
    if fields.next().is_some() {
        return Err(BAD);
    }
    let size = if size.is_empty() {
        None
    } else if size.len() <= 19 && size.iter().all(u8::is_ascii_digit) {
        std::str::from_utf8(size)
            .ok()
            .and_then(|s| s.parse().ok())
            .map(Some)
            .ok_or(BAD)?
    } else {
        return Err(BAD);
    };
    Ok((path, size))
}

/// The absolute path of a `RECORD` path: relative ones are below
/// `site_path`; `.` and empty components are dropped and `..` climbs
/// (lexically, as pip writes `../../../bin/<name>`), never above the
/// root.
pub(crate) fn resolve(site_path: &[u8], path: &[u8]) -> Result<Vec<u8>, &'static str> {
    if path.contains(&0) {
        return Err(codes::PIP_PATH_BAD);
    }
    let mut comps: Vec<&[u8]> = Vec::new();
    let full: Vec<u8> = if path.starts_with(b"/") {
        path.to_vec()
    } else {
        join(site_path, path)
    };
    for c in full.split(|b| *b == b'/') {
        match c {
            b"" | b"." => {}
            b".." => {
                if comps.pop().is_none() {
                    return Err(codes::PIP_PATH_BAD);
                }
            }
            c => comps.push(c),
        }
    }
    if comps.is_empty() {
        return Err(codes::PIP_PATH_BAD);
    }
    let mut out = Vec::with_capacity(full.len());
    for c in comps {
        out.push(b'/');
        out.extend_from_slice(c);
    }
    Ok(out)
}

/// Mark the facts pip knows (see the module documentation) and take them
/// out of the unmanaged count. dpkg's facts get [`Ledger::Dpkg`].
pub fn apply(report: &mut ScanReport, pip: &PipLedger) -> Applied {
    let mut out = Applied::default();
    let mut known = 0u64;
    for f in &mut report.facts {
        if f.registered {
            f.ledger = Some(Ledger::Dpkg);
            continue;
        }
        if !matches!(f.kind, Kind::Elf | Kind::Shebang) {
            continue;
        }
        match pip_verdict(f, pip) {
            Verdict::NotListed => {}
            Verdict::Known => {
                f.ledger = Some(Ledger::Pip);
                known += 1;
            }
            Verdict::SizeMismatch => inc(&mut out.pip_size_mismatch),
            Verdict::U2 => inc(&mut out.pip_u2),
        }
    }
    out.pip = known;
    let c = &mut report.counts;
    c.unmanaged = c.unmanaged.saturating_sub(known);
    c.other_ledger = c.other_ledger.saturating_add(known);
    out
}

enum Verdict {
    NotListed,
    Known,
    SizeMismatch,
    U2,
}

fn pip_verdict(f: &Fact, pip: &PipLedger) -> Verdict {
    match pip.size_of(&f.path) {
        None => Verdict::NotListed,
        Some(_) if f.u2 => Verdict::U2,
        Some(Some(n)) if n == f.size => Verdict::Known,
        Some(_) => Verdict::SizeMismatch,
    }
}

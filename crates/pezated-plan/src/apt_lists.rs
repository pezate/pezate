// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The newest version of each affected package in the host's apt lists.
//!
//! The model writes the target version of an upgrade, and the advisory
//! only says which version fixes it. apt may no longer have that version:
//! a later one replaced it. So the planner reads the `Packages` lists apt
//! downloaded and finds, for each affected package, the newest version
//! they hold for the architecture the package is installed for. The
//! checks then use that version instead of the one the model wrote
//! ([`crate::candidate`]).
//!
//! Nothing read here goes to a model: [`crate::AdvisoryFact::apt_newest`]
//! is not part of the request.
//!
//! Written from the Debian repository format
//! (wiki.debian.org/DebianRepository/Format: `Packages` indices, the
//! `Release` file and its `NotAutomatic` field, `InRelease` as a
//! clearsigned `Release`), Debian Policy 5.1 (control file syntax), 5.6.1,
//! 5.6.8 and 5.6.12 (package names, architectures, versions),
//! sources.list(5) and apt_preferences(5) (an archive marked
//! `NotAutomatic: yes` is never chosen by apt on its own; phased
//! updates and `Phased-Update-Percentage`), apt-secure(8),
//! and RFC 9580 section 7 (the cleartext signature framework). No other
//! tool's source was read.
//!
//! # What is read
//!
//! Only regular files directly in the lists directory
//! (`/var/lib/apt/lists`), never a subdirectory (`partial`, `auxfiles`):
//!
//! - files named `*_Packages`;
//! - for each of them, the `*_InRelease` (else `*_Release`) file of the
//!   same repository: the one whose name without `InRelease` or
//!   `Release` starts the list's name.
//!
//! Each file is opened without following a link (`O_NOFOLLOW`) and
//! checked on the open descriptor: a regular file that belongs to root
//! and that group and others cannot write. The directory itself must
//! pass the same check.
//!
//! Of a `Packages` list only the `Package`, `Version`, `Architecture`
//! and `Phased-Update-Percentage` fields are looked at (the last one
//! only to leave out versions apt offers to a share of the machines,
//! see `Versions`); every name, architecture and version must have
//! its form (the version by `pezate-pkgver`), or the whole list is not
//! used. Of a release file only `NotAutomatic` is looked at; the
//! signature of an `InRelease` is not checked (apt checked it before it
//! put the file in place, and only root can write there), the field is
//! taken from the signed part only, and a field given twice refuses the
//! file. A list whose release file says `NotAutomatic: yes` (Ubuntu's
//! backports and proposed, Debian's backports and experimental) is not
//! used: apt never picks a version from it by itself. It is still read,
//! for the names of the affected packages it holds only: such a package
//! is never said to have no fix ([`Scan::in_not_automatic`]). A list whose
//! release file is missing or cannot be read is not used either.
//!
//! # Limits
//!
//! The files are read as a stream, never held in memory: the planner's
//! unit has a memory limit. The reading is bounded by
//! [`MAX_DIR_ENTRIES`], [`MAX_PACKAGES_FILES`], [`MAX_RELEASE_FILES`],
//! [`MAX_PACKAGES_BYTES`], [`MAX_RELEASE_BYTES`], [`MAX_TOTAL_BYTES`],
//! [`MAX_LINES`] and [`MAX_STANZAS`]. Going over any of them makes
//! every package's newest version unknown ([`Scan::usable`] is false), so
//! the rule from before the lists were read applies.
//!
//! # Three answers
//!
//! [`Scan::newest`] gives [`AptNewest::Known`] with the newest version,
//! [`AptNewest::NotListed`] when every list was read and none holds the
//! package, and [`AptNewest::Unknown`] otherwise: the lists could not be
//! used, or some list was left out (a link, another owner, a compressed
//! list, a list without its release file) and so "not listed" would be a
//! guess. apt's own choice can still be lower than the newest version (a
//! pin, a default release); the executor checks the target against apt
//! again and refuses the difference.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;

use pezate_pkgver::{deb, Format};
use rustix::fs::{self as rfs, FileType, Mode, OFlags};
use rustix::io::Errno;

use crate::Facts;

/// The apt lists directory.
pub const APT_LISTS_DIR: &str = "/var/lib/apt/lists";

/// Most names looked at in the lists directory.
pub const MAX_DIR_ENTRIES: usize = 16_384;
/// Most `Packages` lists read.
pub const MAX_PACKAGES_FILES: usize = 512;
/// Most release files read.
pub const MAX_RELEASE_FILES: usize = 512;
/// Largest `Packages` list read: the parser's own limit (256 MiB).
pub const MAX_PACKAGES_BYTES: u64 = pezate_pkgdb::apt::MAX_PACKAGES as u64;
/// Largest release file read: the parser's own limit (16 MiB).
pub const MAX_RELEASE_BYTES: u64 = pezate_pkgdb::apt::MAX_RELEASE as u64;
/// Most bytes read from all files together (2 GiB).
pub const MAX_TOTAL_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Most lines in one file.
pub const MAX_LINES: u64 = 64_000_000;
/// Most stanzas in one `Packages` list: the parser's own limit.
pub const MAX_STANZAS: u64 = pezate_pkgdb::apt::MAX_PACKAGES_STANZAS as u64;
/// The limits of one reading. [`Limits::DEFAULT`] is what the planner
/// uses; tests read small fixtures under smaller ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// [`MAX_DIR_ENTRIES`].
    pub dir_entries: usize,
    /// [`MAX_PACKAGES_FILES`].
    pub packages_files: usize,
    /// [`MAX_RELEASE_FILES`].
    pub release_files: usize,
    /// [`MAX_PACKAGES_BYTES`].
    pub packages_bytes: u64,
    /// [`MAX_RELEASE_BYTES`].
    pub release_bytes: u64,
    /// [`MAX_TOTAL_BYTES`].
    pub total_bytes: u64,
    /// [`MAX_LINES`].
    pub lines: u64,
    /// [`MAX_STANZAS`].
    pub stanzas: u64,
}

impl Limits {
    /// The limits of the planner.
    pub const DEFAULT: Limits = Limits {
        dir_entries: MAX_DIR_ENTRIES,
        packages_files: MAX_PACKAGES_FILES,
        release_files: MAX_RELEASE_FILES,
        packages_bytes: MAX_PACKAGES_BYTES,
        release_bytes: MAX_RELEASE_BYTES,
        total_bytes: MAX_TOTAL_BYTES,
        lines: MAX_LINES,
        stanzas: MAX_STANZAS,
    };
}

/// Most version texts kept of one package for one architecture, for
/// [`Scan::listed`]. With more, the package's answer is unknown.
pub const MAX_LISTED_VERSIONS: usize = 64;
/// The bytes kept of one line. A line of a field that is looked at must
/// fit; other lines (descriptions, dependencies) are cut here.
const LINE_KEEP: usize = 512;

/// The lists directory could not be opened.
pub const LISTS_MISSING: &str = "apt_lists_missing";
/// The lists directory is a link, not a directory, not root's, or
/// writable by group or others.
pub const LISTS_NOT_TRUSTED: &str = "apt_lists_not_trusted";
/// More than [`MAX_DIR_ENTRIES`] names, or the names could not be read.
pub const LISTS_TOO_MANY_NAMES: &str = "apt_lists_too_many_names";
/// More than [`MAX_PACKAGES_FILES`] or [`MAX_RELEASE_FILES`] files.
pub const LISTS_TOO_MANY_FILES: &str = "apt_lists_too_many_files";
/// A file over its size, line or stanza limit.
pub const LISTS_FILE_TOO_LARGE: &str = "apt_lists_file_too_large";
/// More than [`MAX_TOTAL_BYTES`] in all.
pub const LISTS_TOTAL_TOO_LARGE: &str = "apt_lists_total_too_large";
/// No `Packages` list could be used.
pub const LISTS_NO_USABLE_LIST: &str = "apt_lists_no_usable_list";
/// The lists were not looked at (the default of facts made without them).
pub const LISTS_NOT_READ: &str = "apt_lists_not_read";

/// Every code of [`Scan::code`].
pub const CODES: &[&str] = &[
    LISTS_MISSING,
    LISTS_NOT_TRUSTED,
    LISTS_TOO_MANY_NAMES,
    LISTS_TOO_MANY_FILES,
    LISTS_FILE_TOO_LARGE,
    LISTS_TOTAL_TOO_LARGE,
    LISTS_NO_USABLE_LIST,
    LISTS_NOT_READ,
];

/// What the apt lists say about one affected package
/// ([`crate::AdvisoryFact::apt_newest`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum AptNewest {
    /// The newest version in the lists for the installed architecture or
    /// `all`. It has the form of a Debian version (`pezate-pkgver`).
    Known(String),
    /// Every list was read, and none holds the package for the installed
    /// architecture or `all`.
    NotListed,
    /// Not known: the lists were not read, could not be used, or some
    /// list was left out and what was read does not settle it.
    #[default]
    Unknown,
}

/// The packages to look for: name to the architectures it is installed
/// for.
pub type Wanted = BTreeMap<String, BTreeSet<String>>;

/// The affected packages of `facts` with the architectures `db` has them
/// installed for.
pub fn wanted(facts: &Facts, db: &pezate_pkgdb::Db) -> Wanted {
    let mut out = Wanted::new();
    for a in &facts.advisories {
        out.entry(a.package.clone()).or_default();
    }
    for (name, arch, _) in db.entries() {
        if let Some(set) = out.get_mut(name) {
            set.insert(arch.to_string());
        }
    }
    out
}

/// The newest versions seen of one package for one architecture.
///
/// Ubuntu's archive marks a version that is being rolled out in steps
/// with `Phased-Update-Percentage` (apt_preferences(5), "Phased
/// Updates"): apt offers it to a share of the machines only, chosen per
/// machine, so the planner cannot tell whether this host gets it. A
/// version counts as not phased when some list carries it without the
/// field or with 100 (on Ubuntu the security pocket is not phased while
/// the updates pocket may be). A value that is not an integer from 0 to
/// 100 counts as phased.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Versions {
    /// The newest version some list carries as not phased.
    plain: Option<String>,
    /// The newest version some list carries as phased.
    phased: Option<String>,
    /// Every version text some list carries, phased or not, at most
    /// [`MAX_LISTED_VERSIONS`].
    listed: BTreeSet<String>,
    /// Whether more versions were listed than are kept in `listed`.
    listed_more: bool,
}

impl Versions {
    fn add(&mut self, version: String, phased: bool) {
        self.list(&version);
        self.rank(version, phased);
    }

    fn list(&mut self, version: &str) {
        if self.listed.contains(version) {
            return;
        }
        if self.listed.len() >= MAX_LISTED_VERSIONS {
            self.listed_more = true;
        } else {
            self.listed.insert(version.to_string());
        }
    }

    fn rank(&mut self, version: String, phased: bool) {
        let slot = if phased {
            &mut self.phased
        } else {
            &mut self.plain
        };
        if slot.as_ref().is_none_or(|old| newer(&version, old)) {
            *slot = Some(version);
        }
    }

    fn merge(&mut self, other: Versions) {
        if let Some(v) = other.plain {
            self.rank(v, false);
        }
        if let Some(v) = other.phased {
            self.rank(v, true);
        }
        for v in &other.listed {
            self.list(v);
        }
        self.listed_more |= other.listed_more;
    }

    /// Whether a phased version is above every version that is not
    /// phased: apt may or may not offer it on this host.
    fn phased_above(&self) -> bool {
        self.phased
            .as_ref()
            .is_some_and(|p| self.plain.as_ref().is_none_or(|b| newer(p, b)))
    }
}

/// `(name, architecture)` to the newest versions seen.
type Found = BTreeMap<(String, String), Versions>;

/// What one reading of the lists found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scan {
    /// Why nothing can be said ([`CODES`]); `None` when the lists were
    /// used.
    pub code: Option<&'static str>,
    /// Whether every list was used or left out for `NotAutomatic` only.
    /// When false, a package that was not found is not known to be
    /// absent.
    pub complete: bool,
    /// `Packages` lists used.
    pub lists_used: usize,
    /// `Packages` lists left out because their release file says
    /// `NotAutomatic: yes`.
    pub lists_not_automatic: usize,
    /// `Packages` lists left out for another reason, compressed ones
    /// included.
    pub lists_skipped: usize,
    /// Bytes read from all files.
    pub bytes: u64,
    /// `(name, architecture)` to the newest versions seen, for the
    /// wanted names only and for every architecture they were listed
    /// with.
    newest: Found,
    /// The wanted names that a list left out for `NotAutomatic` holds,
    /// for any architecture: at most the wanted names.
    in_not_automatic: BTreeSet<String>,
}

impl Scan {
    /// A reading that says nothing, with its reason.
    pub fn unknown(code: &'static str) -> Scan {
        Scan {
            code: Some(code),
            complete: false,
            lists_used: 0,
            lists_not_automatic: 0,
            lists_skipped: 0,
            bytes: 0,
            newest: BTreeMap::new(),
            in_not_automatic: BTreeSet::new(),
        }
    }

    /// Whether the lists were used.
    pub fn usable(&self) -> bool {
        self.code.is_none()
    }

    /// The newest version of `name` for a package installed for the
    /// architectures `installed` (as dpkg names them).
    ///
    /// For each installed architecture the versions listed for that
    /// architecture and for `all` count, and no other. A package
    /// installed for several architectures must get the same answer for
    /// each, else the answer is unknown. A package installed as `all`
    /// that the lists hold for another architecture only, or in a newer
    /// version there, is unknown too: the planner does not know which of
    /// them apt would take.
    ///
    /// Only versions that are not phased count ([`Versions`]). When
    /// only phased versions are listed, the answer is unknown, never
    /// "not listed"; see also [`Scan::phased_above`].
    pub fn newest(&self, name: &str, installed: &BTreeSet<String>) -> AptNewest {
        self.look(name, installed).0
    }

    /// Whether the lists hold, for an installed architecture of `name`
    /// or `all`, a phased version above every version that is not
    /// phased. apt may offer that version on this host, so a newest
    /// version ([`Scan::newest`]) below the fixed version does not mean
    /// that apt has no fix ([`Facts::set_apt_newest`]).
    pub fn phased_above(&self, name: &str, installed: &BTreeSet<String>) -> bool {
        self.look(name, installed).1
    }

    /// Whether a list that was left out for `NotAutomatic` (backports,
    /// proposed) holds `name`. apt does not pick from such a list by
    /// itself, but a person may have, and the fix may be only there: a
    /// package the other lists do not hold, or hold below its fixed
    /// version, is then not known to have no fix
    /// ([`Facts::set_apt_newest`]).
    pub fn in_not_automatic(&self, name: &str) -> bool {
        self.in_not_automatic.contains(name)
    }

    /// The version texts the used lists carry for `name`, phased or
    /// not, for the installed architectures or `all`, sorted. `None`
    /// when the lists were not used or hold more than
    /// [`MAX_LISTED_VERSIONS`] of them for one architecture.
    pub fn listed(&self, name: &str, installed: &BTreeSet<String>) -> Option<Vec<String>> {
        if !self.usable() {
            return None;
        }
        let mut out = BTreeSet::new();
        for arch in installed.iter().map(String::as_str).chain(["all"]) {
            if let Some(v) = self.newest.get(&(name.to_string(), arch.to_string())) {
                if v.listed_more {
                    return None;
                }
                out.extend(v.listed.iter().cloned());
            }
        }
        Some(out.into_iter().collect())
    }

    fn look(&self, name: &str, installed: &BTreeSet<String>) -> (AptNewest, bool) {
        if !self.usable() || installed.is_empty() {
            return (AptNewest::Unknown, false);
        }
        let of = |arch: &str| {
            self.newest
                .get(&(name.to_string(), arch.to_string()))
                .cloned()
                .unwrap_or_default()
        };
        let all = of("all");
        let mut answer: Option<Option<String>> = None;
        let mut phased_above = false;
        for arch in installed {
            let mut seen = all.clone();
            if arch == "all" {
                let above_all = |v: &String| all.plain.as_ref().is_none_or(|b| newer(v, b));
                let foreign = self
                    .newest
                    .range((name.to_string(), String::new())..)
                    .take_while(|((n, _), _)| n == name)
                    .filter(|((_, a), _)| a != "all")
                    .any(|(_, v)| v.plain.iter().chain(v.phased.iter()).any(above_all));
                if foreign {
                    return (AptNewest::Unknown, false);
                }
            } else {
                seen.merge(of(arch));
            }
            phased_above |= seen.phased_above();
            let best = seen.plain;
            match &answer {
                None => answer = Some(best),
                Some(prev) => {
                    let same = match (prev, &best) {
                        (None, None) => true,
                        (Some(x), Some(y)) => deb::compare(x, y).is_ok_and(Ordering::is_eq),
                        _ => false,
                    };
                    if !same {
                        return (AptNewest::Unknown, false);
                    }
                }
            }
        }
        let newest = match answer.flatten() {
            Some(v) => AptNewest::Known(v),
            None if self.complete && !phased_above && !self.in_not_automatic(name) => {
                AptNewest::NotListed
            }
            None => AptNewest::Unknown,
        };
        (newest, phased_above)
    }

    /// The data of the `apt_lists_read` audit event: fixed codes and
    /// counts only, never a name or a version from the lists.
    pub fn event(&self, plan_id: &str, facts: &Facts) -> serde_json::Value {
        let count = |f: fn(&AptNewest) -> bool| {
            facts.advisories.iter().filter(|a| f(&a.apt_newest)).count()
        };
        serde_json::json!({
            "plan_id": plan_id,
            "state": if self.usable() { "read" } else { "unknown" },
            "code": self.code,
            "complete": self.complete,
            "lists_used": self.lists_used,
            "lists_not_automatic": self.lists_not_automatic,
            "lists_skipped": self.lists_skipped,
            "bytes": self.bytes,
            "packages_known": count(|n| matches!(n, AptNewest::Known(_))),
            "packages_not_listed": count(|n| matches!(n, AptNewest::NotListed)),
            "packages_unknown": count(|n| matches!(n, AptNewest::Unknown)),
        })
    }
}

/// Whether version `a` is newer than `b`, by the Debian ordering. Both
/// were parsed when they were kept.
fn newer(a: &str, b: &str) -> bool {
    deb::compare(a, b).is_ok_and(Ordering::is_gt)
}

/// Why a file was not used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fail {
    /// A limit was passed: nothing can be said about any package.
    Limit(&'static str),
    /// This file is left out; the others still count.
    Skip,
}

/// Open `name` in `dir` without following a link and check it on the
/// descriptor: a regular file of `owner` that group and others cannot
/// write.
fn open_checked<Fd: AsFd>(dir: Fd, name: &str, owner: u32) -> Result<std::fs::File, Fail> {
    let flags =
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
    let fd = rfs::openat(dir, name, flags, Mode::empty()).map_err(|_| Fail::Skip)?;
    let st = rfs::fstat(&fd).map_err(|_| Fail::Skip)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
        || st.st_uid != owner
        || st.st_mode & 0o022 != 0
    {
        return Err(Fail::Skip);
    }
    Ok(std::fs::File::from(fd))
}

/// The bytes still allowed, of one file and of all together.
struct Budget {
    total_left: u64,
    read: u64,
    lines: u64,
}

/// Read `file` to its end and call `line` for each line, without its
/// line end (LF, or CR LF). Only the first [`LINE_KEEP`] bytes of a line
/// are given, with whether it was cut. At most `max_bytes` are read.
fn for_each_line(
    file: &mut std::fs::File,
    max_bytes: u64,
    budget: &mut Budget,
    mut line: impl FnMut(&[u8], bool) -> Result<bool, Fail>,
) -> Result<(), Fail> {
    let mut buf = vec![0u8; 64 * 1024];
    let mut kept: Vec<u8> = Vec::with_capacity(LINE_KEEP);
    let mut cut = false;
    let mut size: u64 = 0;
    let mut lines: u64 = 0;
    let mut pending = false;
    loop {
        let n = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(Fail::Skip),
        };
        let n64 = n as u64;
        size += n64;
        if size > max_bytes {
            return Err(Fail::Limit(LISTS_FILE_TOO_LARGE));
        }
        if n64 > budget.total_left {
            return Err(Fail::Limit(LISTS_TOTAL_TOO_LARGE));
        }
        budget.total_left -= n64;
        budget.read += n64;
        for &b in &buf[..n] {
            if b != b'\n' {
                pending = true;
                if kept.len() < LINE_KEEP {
                    kept.push(b);
                } else {
                    cut = true;
                }
                continue;
            }
            lines += 1;
            if lines > budget.lines {
                return Err(Fail::Limit(LISTS_FILE_TOO_LARGE));
            }
            if !cut && kept.last() == Some(&b'\r') {
                kept.pop();
            }
            let go_on = line(&kept, cut)?;
            kept.clear();
            cut = false;
            pending = false;
            if !go_on {
                return Ok(());
            }
        }
    }
    if pending {
        line(&kept, cut)?;
    }
    Ok(())
}

fn trim(mut b: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = b {
        b = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = b {
        b = rest;
    }
    b
}

const CLEARSIGN_HEADER: &[u8] = b"-----BEGIN PGP SIGNED MESSAGE-----";
const CLEARSIGN_SIGNATURE: &[u8] = b"-----BEGIN PGP SIGNATURE-----";

/// Whether the release file says `NotAutomatic: yes`. Only that field is
/// looked at: once, on one line, `yes` or `no`; absent means no. Of a
/// clearsigned file (`InRelease`) only the signed part is read, with its
/// dash-escaping undone (RFC 9580 section 7); the signature is not
/// checked. Anything else refuses the file.
fn not_automatic(
    file: &mut std::fs::File,
    max_bytes: u64,
    budget: &mut Budget,
) -> Result<bool, Fail> {
    #[derive(PartialEq)]
    enum At {
        Start,
        Armor,
        Body,
        Done,
    }
    let mut at = At::Start;
    let mut signed = false;
    let mut value: Option<bool> = None;
    let mut in_field = false;
    for_each_line(file, max_bytes, budget, |l, cut| {
        if at == At::Start {
            if l == CLEARSIGN_HEADER && !cut {
                signed = true;
                at = At::Armor;
                return Ok(true);
            }
            at = At::Body;
        }
        if at == At::Armor {
            if l.is_empty() {
                at = At::Body;
            }
            return Ok(true);
        }
        if signed && l == CLEARSIGN_SIGNATURE && !cut {
            at = At::Done;
            return Ok(false);
        }
        let l = if signed {
            l.strip_prefix(b"- ").unwrap_or(l)
        } else {
            l
        };
        if l.first().is_some_and(|&b| b == b' ' || b == b'\t') {
            // A continuation line: never of the one field looked at.
            return if in_field { Err(Fail::Skip) } else { Ok(true) };
        }
        in_field = false;
        if l.is_empty() {
            return Ok(true);
        }
        let Some(colon) = l.iter().position(|&b| b == b':') else {
            return Err(Fail::Skip);
        };
        if !l[..colon].eq_ignore_ascii_case(b"NotAutomatic") {
            return Ok(true);
        }
        if cut || value.is_some() {
            return Err(Fail::Skip);
        }
        in_field = true;
        let v = trim(&l[colon + 1..]);
        value = Some(if v.eq_ignore_ascii_case(b"yes") {
            true
        } else if v.eq_ignore_ascii_case(b"no") {
            false
        } else {
            return Err(Fail::Skip);
        });
        Ok(true)
    })?;
    if signed && at != At::Done {
        return Err(Fail::Skip);
    }
    Ok(value.unwrap_or(false))
}

/// Read one `Packages` list: for each stanza its one-line `Package`,
/// `Architecture` and `Version`, each checked for its form, and its
/// `Phased-Update-Percentage` when it has one; the newest versions of
/// each wanted `(name, architecture)` are returned ([`Versions`]). One
/// bad stanza refuses the whole list, as
/// `pezate_pkgdb::apt::parse_packages` does. A phased percentage that is
/// not an integer from 0 to 100, is given twice or is too long is not a
/// bad stanza: that entry counts as phased, so it is not used.
fn read_packages(
    file: &mut std::fs::File,
    limits: &Limits,
    budget: &mut Budget,
    wanted: &Wanted,
) -> Result<Found, Fail> {
    #[derive(Default)]
    struct Stanza {
        any: bool,
        name: Option<Vec<u8>>,
        arch: Option<Vec<u8>>,
        version: Option<Vec<u8>>,
        /// `Phased-Update-Percentage`: `Some(true)` when the entry is
        /// phased (below 100, or not a percentage), `Some(false)` at 100.
        phased: Option<bool>,
    }
    /// An integer from 0 to 100, in digits only.
    fn percentage(v: &[u8]) -> Option<u8> {
        if v.is_empty() || v.len() > 3 || !v.iter().all(u8::is_ascii_digit) {
            return None;
        }
        let n = v.iter().fold(0u16, |n, d| n * 10 + u16::from(d - b'0'));
        u8::try_from(n).ok().filter(|n| *n <= 100)
    }
    fn finish(s: &mut Stanza, wanted: &Wanted, out: &mut Found) -> Result<(), Fail> {
        let s = std::mem::take(s);
        if !s.any {
            return Ok(());
        }
        let phased = s.phased.unwrap_or(false);
        let (Some(p), Some(a), Some(v)) = (s.name, s.arch, s.version) else {
            return Err(Fail::Skip);
        };
        let text = |b: &[u8]| {
            std::str::from_utf8(b)
                .map(str::to_string)
                .map_err(|_| Fail::Skip)
        };
        let (p, a, v) = (text(&p)?, text(&a)?, text(&v)?);
        if pezate_pkgver::check_name(Format::Deb, &p).is_err()
            || !pezate_pkgdb::apt::arch_ok(&a)
            || v.len() > pezate_pkgver::MAX_VERSION_LEN
            || deb::parse(&v).is_err()
        {
            return Err(Fail::Skip);
        }
        if !wanted.contains_key(&p) {
            return Ok(());
        }
        out.entry((p, a)).or_default().add(v, phased);
        Ok(())
    }
    let mut out = BTreeMap::new();
    let mut cur = Stanza::default();
    let mut stanzas: u64 = 0;
    for_each_line(file, limits.packages_bytes, budget, |l, cut| {
        if l.is_empty() {
            finish(&mut cur, wanted, &mut out)?;
            return Ok(true);
        }
        if l[0] == b' ' || l[0] == b'\t' {
            // A continuation line outside a stanza is not a list.
            return if cur.any { Ok(true) } else { Err(Fail::Skip) };
        }
        let Some(colon) = l.iter().position(|&b| b == b':') else {
            // A field name longer than the kept part is not one of the
            // three; a line without a colon is not a list.
            return if cut { Ok(true) } else { Err(Fail::Skip) };
        };
        if !cur.any {
            stanzas += 1;
            if stanzas > limits.stanzas {
                return Err(Fail::Limit(LISTS_FILE_TOO_LARGE));
            }
            cur.any = true;
        }
        let field = &l[..colon];
        if field.eq_ignore_ascii_case(b"Phased-Update-Percentage") {
            let value = if cut {
                None
            } else {
                percentage(trim(&l[colon + 1..]))
            };
            // Given twice, cut or not a percentage: phased.
            cur.phased = Some(cur.phased.is_some() || value != Some(100));
            return Ok(true);
        }
        let slot = if field.eq_ignore_ascii_case(b"Package") {
            &mut cur.name
        } else if field.eq_ignore_ascii_case(b"Architecture") {
            &mut cur.arch
        } else if field.eq_ignore_ascii_case(b"Version") {
            &mut cur.version
        } else {
            return Ok(true);
        };
        if cut || slot.is_some() {
            return Err(Fail::Skip);
        }
        *slot = Some(trim(&l[colon + 1..]).to_vec());
        Ok(true)
    })?;
    finish(&mut cur, wanted, &mut out)?;
    Ok(out)
}

/// The release file of the `Packages` list `list` among `names`: the
/// `InRelease` (else `Release`) file whose name without that word starts
/// the list's name, the longest such. What follows that start must be
/// `Packages` alone (a flat repository), or, after a start that ends
/// with `_dists_<suite>_`, a component and `binary-<arch>_Packages`.
fn release_of<'a>(list: &str, names: &'a BTreeSet<String>) -> Option<&'a str> {
    let mut best: Option<(&str, usize, bool)> = None;
    for n in names {
        let (stem, inrelease) = match n.strip_suffix("_InRelease") {
            Some(s) => (s, true),
            None => match n.strip_suffix("_Release") {
                Some(s) => (s, false),
                None => continue,
            },
        };
        let Some(rest) = list.strip_prefix(stem).and_then(|r| r.strip_prefix('_')) else {
            continue;
        };
        let fits = rest == "Packages"
            || (stem.contains("_dists_")
                && !rest.contains("_dists_")
                && pezate_pkgdb::apt::packages_arch(rest).is_some());
        if !fits {
            continue;
        }
        let better = match best {
            None => true,
            Some((_, len, was_in)) => {
                stem.len() > len || (stem.len() == len && inrelease && !was_in)
            }
        };
        if better {
            best = Some((n.as_str(), stem.len(), inrelease));
        }
    }
    best.map(|(n, _, _)| n)
}

/// Read the apt lists in `dir` for the packages `wanted`. `owner` is the
/// uid the directory and every file must belong to (root; a test's own).
///
/// Never fails: what cannot be read makes the answer unknown
/// ([`Scan::code`]) or incomplete ([`Scan::complete`]).
pub fn read(dir: &Path, owner: u32, wanted: &Wanted) -> Scan {
    read_with(dir, owner, wanted, &Limits::DEFAULT)
}

/// [`read`] under the limits `limits`.
pub fn read_with(dir: &Path, owner: u32, wanted: &Wanted, limits: &Limits) -> Scan {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let fd: OwnedFd = match rfs::open(dir, flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::LOOP) => return Scan::unknown(LISTS_NOT_TRUSTED),
        Err(_) => return Scan::unknown(LISTS_MISSING),
    };
    let trusted = rfs::fstat(&fd).is_ok_and(|st| {
        FileType::from_raw_mode(st.st_mode) == FileType::Directory
            && st.st_uid == owner
            && st.st_mode & 0o022 == 0
    });
    if !trusted {
        return Scan::unknown(LISTS_NOT_TRUSTED);
    }
    // Names only; nothing is opened here. A name that is not UTF-8 is
    // none of the files looked for.
    let mut names: BTreeSet<String> = BTreeSet::new();
    let mut seen = 0usize;
    let Ok(mut entries) = rfs::Dir::read_from(&fd) else {
        return Scan::unknown(LISTS_TOO_MANY_NAMES);
    };
    while let Some(e) = entries.read() {
        let Ok(e) = e else {
            return Scan::unknown(LISTS_TOO_MANY_NAMES);
        };
        seen += 1;
        if seen > limits.dir_entries {
            return Scan::unknown(LISTS_TOO_MANY_NAMES);
        }
        if let Ok(n) = e.file_name().to_str() {
            if n != "." && n != ".." {
                names.insert(n.to_string());
            }
        }
    }
    let lists: Vec<&String> = names.iter().filter(|n| n.ends_with("_Packages")).collect();
    if lists.len() > limits.packages_files {
        return Scan::unknown(LISTS_TOO_MANY_FILES);
    }
    let mut scan = Scan {
        code: None,
        complete: true,
        lists_used: 0,
        lists_not_automatic: 0,
        // A list apt keeps compressed (`_Packages.lz4` and the like) is
        // not read, so the reading is not complete.
        lists_skipped: names.iter().filter(|n| n.contains("_Packages.")).count(),
        bytes: 0,
        newest: BTreeMap::new(),
        in_not_automatic: BTreeSet::new(),
    };
    let mut budget = Budget {
        total_left: limits.total_bytes,
        read: 0,
        lines: limits.lines,
    };
    // Each release file is read once.
    let mut releases: BTreeMap<&str, Option<bool>> = BTreeMap::new();
    for list in lists {
        // The entries of the list, and whether it is one apt picks from
        // by itself (not `NotAutomatic`).
        let step = (|| -> Result<(Found, bool), Fail> {
            let release = release_of(list, &names).ok_or(Fail::Skip)?;
            let known = match releases.get(release) {
                Some(k) => *k,
                None => {
                    if releases.len() >= limits.release_files {
                        return Err(Fail::Limit(LISTS_TOO_MANY_FILES));
                    }
                    let k = match open_checked(&fd, release, owner)
                        .and_then(|mut f| not_automatic(&mut f, limits.release_bytes, &mut budget))
                    {
                        Ok(k) => Some(k),
                        Err(Fail::Skip) => None,
                        Err(limit) => return Err(limit),
                    };
                    releases.insert(release, k);
                    k
                }
            };
            let not_automatic = known.ok_or(Fail::Skip)?;
            // A `NotAutomatic` list is read too, under the same checks
            // and limits, but only for the names it holds.
            let mut f = open_checked(&fd, list, owner)?;
            let found = read_packages(&mut f, limits, &mut budget, wanted)?;
            Ok((found, !not_automatic))
        })();
        match step {
            Ok((found, true)) => {
                scan.lists_used += 1;
                for (key, v) in found {
                    scan.newest.entry(key).or_default().merge(v);
                }
            }
            Ok((found, false)) => {
                scan.lists_not_automatic += 1;
                scan.in_not_automatic
                    .extend(found.into_keys().map(|(name, _)| name));
            }
            Err(Fail::Skip) => scan.lists_skipped += 1,
            Err(Fail::Limit(code)) => return Scan::unknown(code),
        }
    }
    scan.bytes = budget.read;
    scan.complete = scan.lists_skipped == 0;
    if scan.lists_used == 0 {
        return Scan {
            bytes: scan.bytes,
            lists_not_automatic: scan.lists_not_automatic,
            lists_skipped: scan.lists_skipped,
            ..Scan::unknown(LISTS_NO_USABLE_LIST)
        };
    }
    scan
}

#[cfg(test)]
#[path = "apt_lists_tests.rs"]
pub(crate) mod tests;

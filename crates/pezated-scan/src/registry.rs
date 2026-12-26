// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! dpkg's file registry: the paths every installed package owns.
//!
//! - `<admindir>/info/<package>[:<arch>].list`: one absolute path per
//!   line (directories too; the first line is usually `/.`, which is
//!   skipped);
//! - `<admindir>/diversions`: records of three lines (the diverted path,
//!   where the package's file went, the diverting package or `:` for a
//!   local diversion). The second line, the place the file was moved to,
//!   counts as in the registry; the first is in a `.list` already.
//!
//! The admin directory is resolved below the root without following any
//! link. The `info` directory must be owned by the expected owner (root)
//! and not writable by group or others; each file read must be a regular
//! file with the same owner, not writable by group or others, opened with
//! `O_NOFOLLOW | O_NONBLOCK` and at most its size cap. Files are read line
//! by line with a bounded buffer.
//!
//! Every path is kept as bytes, folded for merged-`/usr`
//! ([`crate::MergedUsr`]) on the scanned root. Problems are counted by
//! stable code ([`crate::codes`]) and never stop the read; when anything
//! is left out, [`Registry::complete`] is false.

use std::collections::{BTreeMap, HashSet};
use std::ffi::OsStr;
use std::io::{BufReader, Read};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use rustix::fs::{self as rfs, FileType, Mode, OFlags};
use rustix::io::Errno;

use crate::codes as c;
use crate::lines::{for_each_line, Line};
use crate::{open_below, MergedUsr, DIR_FLAGS, FILE_FLAGS};

/// Limits of [`Registry::read`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegistryLimits {
    /// Most `.list` files read.
    pub max_lists: usize,
    /// Largest `.list` file read, in bytes.
    pub max_list_bytes: u64,
    /// Largest `diversions` file read, in bytes.
    pub max_diversions_bytes: u64,
    /// Longest path on one line, in bytes, newline not included.
    pub max_line: usize,
    /// Most distinct paths kept, over all files.
    pub max_entries: usize,
}

impl Default for RegistryLimits {
    /// The production limits. The line and per-list caps are the ones the
    /// executor uses for the same files (a path of at most 4096 bytes, a
    /// list of at most 512 MiB); `diversions` is capped like the other
    /// small dpkg files (8 MiB); the entry cap is the executor's line cap
    /// for one list (4,000,000), applied to the whole registry.
    fn default() -> Self {
        RegistryLimits {
            max_lists: 100_000,
            max_list_bytes: 512 * 1024 * 1024,
            max_diversions_bytes: 8 * 1024 * 1024,
            max_line: 4096,
            max_entries: 4_000_000,
        }
    }
}

/// The paths dpkg's registry holds, and what reading it found.
#[derive(Debug, Clone, Default)]
pub struct Registry {
    paths: HashSet<Vec<u8>>,
    /// `.list` files read to the end.
    pub lists_read: u64,
    /// Valid path lines seen (in lists and diversions), before removing
    /// duplicates.
    pub entries: u64,
    /// Diversion records whose target was added.
    pub diversions: u64,
    /// Problems by stable code ([`crate::codes`]), with how often each
    /// was seen.
    pub problems: BTreeMap<&'static str, u64>,
    /// False when anything was left out: a file not read, a line refused,
    /// a cap reached.
    pub complete: bool,
}

/// What a file is, for the checks on it.
#[derive(Clone, Copy)]
enum Src {
    List,
    Diversions,
}

impl Registry {
    /// An empty registry that knows it is complete (nothing is
    /// registered).
    pub fn empty() -> Registry {
        Registry {
            complete: true,
            ..Registry::default()
        }
    }

    /// Whether `path` (absolute, already folded for merged-`/usr`) is in
    /// the registry.
    pub fn contains(&self, path: &[u8]) -> bool {
        self.paths.contains(path)
    }

    /// How many distinct paths the registry holds.
    pub fn len(&self) -> usize {
        self.paths.len()
    }

    /// Whether the registry holds no path.
    pub fn is_empty(&self) -> bool {
        self.paths.is_empty()
    }

    fn problem(&mut self, code: &'static str) {
        let n = self.problems.entry(code).or_insert(0);
        *n = n.saturating_add(1);
        self.complete = false;
    }

    /// Read the registry under `root` (`/` in production) from the admin
    /// directory `admindir` (absolute as seen from the root,
    /// `/var/lib/dpkg` in production), whose files must be owned by
    /// `owner` (root, 0, in production).
    pub fn read(root: &Path, admindir: &Path, owner: u32, limits: &RegistryLimits) -> Registry {
        let mut reg = Registry::empty();
        let Ok(rootfd) = rfs::open(
            root,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            reg.problem(c::DPKG_INFO_UNREADABLE);
            return reg;
        };
        let merged = MergedUsr::detect(&rootfd);
        let rel = admindir
            .as_os_str()
            .as_bytes()
            .strip_prefix(b"/")
            .unwrap_or(admindir.as_os_str().as_bytes());
        let admin = if rel.is_empty() {
            Path::new(".")
        } else {
            Path::new(OsStr::from_bytes(rel))
        };
        let admin = match open_below(&rootfd, admin, DIR_FLAGS) {
            Ok(fd) => fd,
            Err(_) => {
                reg.problem(c::DPKG_INFO_UNREADABLE);
                return reg;
            }
        };
        reg.read_info(&admin, &merged, owner, limits);
        reg.read_diversions(&admin, &merged, owner, limits);
        reg
    }

    fn read_info(
        &mut self,
        admin: &OwnedFd,
        merged: &MergedUsr,
        owner: u32,
        limits: &RegistryLimits,
    ) {
        let info = match open_below(admin, Path::new("info"), DIR_FLAGS) {
            Ok(fd) => fd,
            Err(_) => return self.problem(c::DPKG_INFO_UNREADABLE),
        };
        match rfs::fstat(&info) {
            Ok(st) if st.st_uid == owner && st.st_mode & 0o022 == 0 => {}
            Ok(_) => return self.problem(c::DPKG_INFO_UNTRUSTED),
            Err(_) => return self.problem(c::DPKG_INFO_UNREADABLE),
        }
        let Ok(mut dir) = rfs::Dir::read_from(&info) else {
            return self.problem(c::DPKG_INFO_UNREADABLE);
        };
        let mut names: Vec<Vec<u8>> = Vec::new();
        while let Some(ent) = dir.read() {
            let Ok(ent) = ent else {
                self.problem(c::DPKG_INFO_UNREADABLE);
                break;
            };
            let name = ent.file_name().to_bytes();
            let Some(stem) = name.strip_suffix(b".list") else {
                continue;
            };
            if !list_name_ok(stem) {
                self.problem(c::DPKG_LIST_BAD_NAME);
                continue;
            }
            names.push(name.to_vec());
        }
        names.sort();
        if names.len() > limits.max_lists {
            self.problem(c::DPKG_TOO_MANY_LISTS);
            names.truncate(limits.max_lists);
        }
        for name in names {
            let path = Path::new(OsStr::from_bytes(&name));
            if self.read_file(&info, path, Src::List, merged, owner, limits) {
                self.lists_read = self.lists_read.saturating_add(1);
            }
        }
    }

    fn read_diversions(
        &mut self,
        admin: &OwnedFd,
        merged: &MergedUsr,
        owner: u32,
        limits: &RegistryLimits,
    ) {
        self.read_file(
            admin,
            Path::new("diversions"),
            Src::Diversions,
            merged,
            owner,
            limits,
        );
    }

    /// Read one file; true when it was read to the end. A missing
    /// `diversions` file is not a problem (there are no diversions).
    fn read_file(
        &mut self,
        dir: &OwnedFd,
        name: &Path,
        src: Src,
        merged: &MergedUsr,
        owner: u32,
        limits: &RegistryLimits,
    ) -> bool {
        let max = match src {
            Src::List => limits.max_list_bytes,
            Src::Diversions => limits.max_diversions_bytes,
        };
        let fd = match open_below(dir, name, FILE_FLAGS) {
            Ok(fd) => fd,
            Err(Errno::NOENT) if matches!(src, Src::Diversions) => return true,
            Err(Errno::LOOP) => {
                self.problem(c::DPKG_LIST_UNTRUSTED);
                return false;
            }
            Err(_) => {
                self.problem(c::DPKG_LIST_UNREADABLE);
                return false;
            }
        };
        match rfs::fstat(&fd) {
            Ok(st)
                if FileType::from_raw_mode(st.st_mode) == FileType::RegularFile
                    && st.st_uid == owner
                    && st.st_mode & 0o022 == 0 =>
            {
                if u64::try_from(st.st_size).map_or(true, |n| n > max) {
                    self.problem(c::DPKG_LIST_TOO_LARGE);
                    return false;
                }
            }
            Ok(_) => {
                self.problem(c::DPKG_LIST_UNTRUSTED);
                return false;
            }
            Err(_) => {
                self.problem(c::DPKG_LIST_UNREADABLE);
                return false;
            }
        }
        let reader = BufReader::new(std::fs::File::from(fd).take(max.saturating_add(1)));
        let mut read_bytes: u64 = 0;
        let mut record: Vec<Option<Vec<u8>>> = Vec::with_capacity(3);
        let r = for_each_line(reader, limits.max_line, |line| {
            let path = match line {
                Line::TooLong => {
                    read_bytes = read_bytes.saturating_add(limits.max_line as u64 + 1);
                    self.problem(c::DPKG_LINE_TOO_LONG);
                    None
                }
                Line::Ok(l) => {
                    read_bytes = read_bytes.saturating_add(l.len() as u64 + 1);
                    Some(l)
                }
            };
            match src {
                Src::List => {
                    if let Some(l) = path {
                        self.add_line(l, merged, limits);
                    }
                }
                Src::Diversions => {
                    record.push(path.map(<[u8]>::to_vec));
                    if record.len() == 3 {
                        self.add_diversion(&record, merged, limits);
                        record.clear();
                    }
                }
            }
            true
        });
        if !record.is_empty() {
            self.problem(c::DPKG_DIVERSIONS_MALFORMED);
        }
        if r.is_err() {
            self.problem(c::DPKG_LIST_UNREADABLE);
            return false;
        }
        if read_bytes > max {
            // The file grew past the cap while it was read.
            self.problem(c::DPKG_LIST_TOO_LARGE);
            return false;
        }
        true
    }

    fn add_line(&mut self, line: &[u8], merged: &MergedUsr, limits: &RegistryLimits) {
        match check_path(line) {
            Ok(true) => self.insert(merged.normalize(line), limits),
            Ok(false) => {}
            Err(code) => self.problem(code),
        }
    }

    fn add_diversion(
        &mut self,
        record: &[Option<Vec<u8>>],
        merged: &MergedUsr,
        limits: &RegistryLimits,
    ) {
        let [Some(from), Some(to), Some(pkg)] = record else {
            // A line of the record was too long (already counted).
            return;
        };
        let pkg_ok = pkg.as_slice() == b":"
            || std::str::from_utf8(pkg)
                .is_ok_and(|p| pezate_pkgver::check_name(pezate_pkgver::Format::Deb, p).is_ok());
        if !pkg_ok {
            return self.problem(c::DPKG_DIVERSIONS_MALFORMED);
        }
        for p in [from, to] {
            match check_path(p) {
                Ok(true) => {}
                Ok(false) => return self.problem(c::DPKG_LINE_MALFORMED),
                Err(code) => return self.problem(code),
            }
        }
        self.insert(merged.normalize(to), limits);
        self.diversions = self.diversions.saturating_add(1);
    }

    fn insert(&mut self, path: Vec<u8>, limits: &RegistryLimits) {
        self.entries = self.entries.saturating_add(1);
        if self.paths.contains(&path) {
            return;
        }
        if self.paths.len() >= limits.max_entries {
            return self.problem(c::DPKG_TOO_MANY_ENTRIES);
        }
        self.paths.insert(path);
    }
}

/// Check one registry line: `Ok(true)` for an absolute path to keep,
/// `Ok(false)` for the root itself (`/` or `/.`, which dpkg lists first),
/// or the code of the problem.
fn check_path(line: &[u8]) -> Result<bool, &'static str> {
    if line.is_empty() {
        return Err(c::DPKG_LINE_MALFORMED);
    }
    if line.contains(&0) {
        return Err(c::DPKG_PATH_NUL);
    }
    let Some(rest) = line.strip_prefix(b"/") else {
        return Err(c::DPKG_PATH_RELATIVE);
    };
    if rest.is_empty() || rest == b"." {
        return Ok(false);
    }
    let mut bad = None;
    for comp in rest.split(|b| *b == b'/') {
        if comp == b".." {
            return Err(c::DPKG_PATH_DOTDOT);
        }
        if comp.is_empty() || comp == b"." {
            bad = Some(c::DPKG_LINE_MALFORMED);
        }
    }
    match bad {
        Some(code) => Err(code),
        None => Ok(true),
    }
}

/// `<package>` or `<package>:<arch>`, as dpkg names its list files.
fn list_name_ok(stem: &[u8]) -> bool {
    let Ok(stem) = std::str::from_utf8(stem) else {
        return false;
    };
    let (name, arch) = match stem.split_once(':') {
        Some((n, a)) => (n, Some(a)),
        None => (stem, None),
    };
    pezate_pkgver::check_name(pezate_pkgver::Format::Deb, name).is_ok()
        && arch.is_none_or(|a| {
            !a.is_empty()
                && a.len() <= 32
                && a.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

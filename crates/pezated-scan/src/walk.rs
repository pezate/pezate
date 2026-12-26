// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The walk of the configured places.
//!
//! Each [`PlacePattern`] is folded for merged-`/usr`, then resolved from
//! the root one component at a time, each directory opened with
//! `O_PATH | O_DIRECTORY | O_NOFOLLOW` below the one before (a `*` lists
//! the directory and takes every subdirectory). A place that is missing,
//! a link, not a directory or not readable is reported with its path and
//! not walked; a place whose directory was already walked (the same
//! device and inode, from another place) is not walked again. The
//! container stores ([`CONTAINER_DIRS`]) are never walked: they are only
//! counted as present or unreadable.
//!
//! Inside a place, the walk is depth first and never leaves the place's
//! file system (`st_dev`). Every entry is looked at with `fstatat` and
//! `AT_SYMLINK_NOFOLLOW`:
//!
//! - a directory is entered if it is at most [`Limits::max_depth`] below
//!   the place; deeper ones are skipped and the place is marked
//!   truncated (the rest of the place is still walked, so that one deep
//!   tree cannot hide everything after it);
//! - a symbolic link is recorded as [`Kind::Symlink`] and not opened;
//! - a FIFO, socket or device is counted and not opened;
//! - a regular file with any execute bit is a candidate: it is opened
//!   with `O_NOFOLLOW | O_NONBLOCK`, checked to be the same file, and its
//!   first four bytes classify it ([`Kind`]).
//!
//! Every entry, directories included, counts towards
//! [`Limits::max_files_per_place`] and [`Limits::max_files_per_run`]. When
//! a place reaches its cap, the rest of that place is not walked; when the
//! run reaches its cap, nothing more is walked. Both set the truncated
//! flags; neither stops the report.
//!
//! # U2
//!
//! A candidate is marked [`Fact::u2`] when the file, or any directory
//! from the root down to it, can be written by someone other than
//! [`Limits::trusted_uid`]: owned by someone else, or with the group or
//! other write bit (the sticky bit does not lift it). U2 comes from
//! `fstatat`, so it is known for a candidate that could not be opened
//! too. A candidate outside the registry in such a place gets the strong
//! flag ([`Fact::strong`]).

use std::collections::HashSet;
use std::ffi::OsStr;
use std::io::Read;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use rustix::fs::{self as rfs, AtFlags, FileType, Mode, OFlags, Stat, StatExt};
use rustix::io::Errno;

use crate::place::Comp;
use crate::{join, open_below, writable_by_others, MergedUsr, PlacePattern, Registry, FILE_FLAGS};

/// The container stores: counted as present or unreadable, never walked.
pub const CONTAINER_DIRS: &[&str] = &["/var/lib/docker", "/var/lib/containers"];

/// Directories are opened only to look below them.
const PATH_DIR: OFlags = OFlags::PATH.union(OFlags::DIRECTORY);

/// The limits of one [`scan`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Deepest directory entered, counted from the place (its direct
    /// subdirectories are at depth 1).
    pub max_depth: u32,
    /// Most entries looked at in one place.
    pub max_files_per_place: u64,
    /// Most entries looked at in one run.
    pub max_files_per_run: u64,
    /// Most directories one place with `*` expands to.
    pub max_matches: usize,
    /// Most unreadable paths kept in [`ScanReport::unreadable`] (all are
    /// counted).
    pub max_unreadable_kept: usize,
    /// The owner whose files and directories are not "writable by
    /// others": root (0) in production; tests pass their own uid.
    pub trusted_uid: u32,
}

impl Default for Limits {
    /// The production limits: depth 8, 50,000 entries per place, 200,000
    /// per run.
    fn default() -> Self {
        Limits {
            max_depth: 8,
            max_files_per_place: 50_000,
            max_files_per_run: 200_000,
            max_matches: 10_000,
            max_unreadable_kept: 1_000,
            trusted_uid: 0,
        }
    }
}

/// What the first bytes of a candidate say, or that it is a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Starts with `\x7fELF`.
    Elf,
    /// Starts with `#!`.
    Shebang,
    /// Anything else (including a file shorter than that).
    Other,
    /// Could not be opened or read, or changed while it was looked at.
    Unopened,
    /// A symbolic link (never opened or followed).
    Symlink,
}

impl Kind {
    /// The stable code of the kind.
    pub fn code(self) -> &'static str {
        match self {
            Kind::Elf => "elf",
            Kind::Shebang => "shebang",
            Kind::Other => "other",
            Kind::Unopened => "unopened",
            Kind::Symlink => "symlink",
        }
    }
}

/// One candidate (or link) found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fact {
    /// Absolute path as seen from the root, as bytes (never decoded).
    pub path: Vec<u8>,
    /// `st_dev`, to tell that a later open found the same file.
    pub dev: u64,
    /// `st_ino`, to tell that a later open found the same file.
    pub ino: u64,
    /// Owner.
    pub uid: u32,
    /// Group.
    pub gid: u32,
    /// `st_mode`, type bits included.
    pub mode: u32,
    /// Size in bytes.
    pub size: u64,
    /// Modification time, seconds since the epoch.
    pub mtime: i64,
    /// Inode change time, seconds since the epoch. Unlike the
    /// modification time, the owner of a file cannot set it back, so the
    /// comparison with the previous run ([`crate::previous`]) uses it.
    pub ctime: i64,
    /// The nanoseconds of [`Fact::ctime`].
    pub ctime_nsec: i64,
    /// What it is.
    pub kind: Kind,
    /// Whether the path is in the registry.
    pub registered: bool,
    /// Which registry knows the path: [`crate::Ledger::Dpkg`] for a
    /// registered path, [`crate::Ledger::Pip`] for a candidate a trusted
    /// pip `RECORD` lists with its size, `None` for the rest. Set by
    /// [`crate::ledger::apply`]; `None` right after [`scan`].
    pub ledger: Option<crate::Ledger>,
    /// Whether the file or a directory above it is writable by someone
    /// other than the trusted owner (for a link: a directory above it).
    pub u2: bool,
    /// The strong flag: not in the registry and [`Fact::u2`], for an ELF,
    /// `#!` or [`Kind::Unopened`] candidate (an unopened file is not known
    /// to be harmless, so it is not let off). Never set for a link or a
    /// [`Kind::Other`] file.
    pub strong: bool,
    /// SHA-256 of the content. Not computed yet: always `None` in this
    /// version; a later step fills it in for candidates, within the
    /// scanner's byte budget.
    pub sha256: Option<[u8; 32]>,
}

/// What became of one place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlaceState {
    /// Walked (possibly truncated).
    Walked,
    /// It, or a directory on the way, does not exist.
    Missing,
    /// It, or a directory on the way, is a symbolic link.
    Link,
    /// It, or a component on the way, is not a directory.
    NotDirectory,
    /// It, or a directory on the way, cannot be opened or listed.
    Unreadable,
    /// The same directory was already walked from another place.
    AlreadySeen,
    /// A `*` matched more than [`Limits::max_matches`] directories; the
    /// rest were not looked at.
    TooManyMatches,
    /// A container store ([`CONTAINER_DIRS`]): never walked.
    Container,
    /// Not walked because the run had reached its cap.
    RunCapReached,
}

impl PlaceState {
    /// The stable code of the state.
    pub fn code(self) -> &'static str {
        match self {
            PlaceState::Walked => "place_walked",
            PlaceState::Missing => "place_missing",
            PlaceState::Link => "place_link",
            PlaceState::NotDirectory => "place_not_directory",
            PlaceState::Unreadable => "place_unreadable",
            PlaceState::AlreadySeen => "place_already_seen",
            PlaceState::TooManyMatches => "place_too_many_matches",
            PlaceState::Container => "place_container",
            PlaceState::RunCapReached => "place_run_cap_reached",
        }
    }
}

/// One place, as resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaceReport {
    /// The place as configured, after folding for merged-`/usr`.
    pub pattern: Vec<u8>,
    /// The directory (for a failure: the path that failed).
    pub path: Vec<u8>,
    /// What became of it.
    pub state: PlaceState,
    /// Entries looked at in it.
    pub files: u64,
    /// Some directory was deeper than [`Limits::max_depth`].
    pub depth_truncated: bool,
    /// The place reached [`Limits::max_files_per_place`].
    pub files_truncated: bool,
    /// The run reached [`Limits::max_files_per_run`] in this place.
    pub run_truncated: bool,
    /// Subdirectories not entered because they are on another file
    /// system (`st_dev` differs from the place's).
    pub other_fs: u64,
}

impl PlaceReport {
    /// Whether anything in this place was left out by a cap.
    pub fn truncated(&self) -> bool {
        self.depth_truncated
            || self.files_truncated
            || self.run_truncated
            || self.other_fs > 0
            || self.state == PlaceState::TooManyMatches
    }
}

/// The counts of one [`scan`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Counts {
    /// Entries looked at, directories included.
    pub files: u64,
    /// Directories entered (places included).
    pub dirs: u64,
    /// Regular files with an execute bit.
    pub candidates: u64,
    /// Candidates of [`Kind::Elf`].
    pub elf: u64,
    /// Candidates of [`Kind::Shebang`].
    pub shebang: u64,
    /// Candidates of [`Kind::Other`].
    pub other: u64,
    /// Candidates of [`Kind::Unopened`]: regular files with an execute
    /// bit that could not be opened or read (for example mode `0111`).
    /// Kept apart from the other kinds, never dropped.
    pub unopened: u64,
    /// Unopened candidates not in the registry.
    pub unopened_unregistered: u64,
    /// ELF or `#!` candidates in no registry (dpkg's, and after
    /// [`crate::ledger::apply`] the others).
    pub unmanaged: u64,
    /// ELF or `#!` candidates dpkg does not know but another registry
    /// does (set by [`crate::ledger::apply`]).
    pub other_ledger: u64,
    /// Candidates marked U2.
    pub u2: u64,
    /// Unmanaged candidates marked U2.
    pub u2_unmanaged: u64,
    /// Candidates with [`Fact::strong`] set.
    pub strong: u64,
    /// Symbolic links (recorded, not followed).
    pub symlinks: u64,
    /// FIFOs (not opened).
    pub fifos: u64,
    /// Sockets (not opened).
    pub sockets: u64,
    /// Character devices (not opened).
    pub char_devices: u64,
    /// Block devices (not opened).
    pub block_devices: u64,
    /// Regular files without an execute bit.
    pub not_executable: u64,
    /// Places and directories that could not be opened or listed.
    pub unreadable: u64,
    /// Directories on another file system, not entered.
    pub other_fs: u64,
    /// Directories skipped because they were already walked.
    pub already_seen: u64,
    /// Entries that changed between the look and the open.
    pub changed_during_scan: u64,
    /// Entries whose `fstatat` failed.
    pub stat_failed: u64,
    /// Places walked.
    pub places_walked: u64,
    /// Places not walked: missing, a link, not a directory, unreadable.
    pub places_failed: u64,
    /// Places in which a cap left something out.
    pub places_truncated: u64,
    /// Container stores present.
    pub containers_present: u64,
    /// Container stores (or the directory above them) that cannot be
    /// opened.
    pub containers_unreadable: u64,
}

impl Counts {
    /// FIFOs, sockets and devices together.
    pub fn special(&self) -> u64 {
        self.fifos
            .saturating_add(self.sockets)
            .saturating_add(self.char_devices)
            .saturating_add(self.block_devices)
    }
}

/// Everything one [`scan`] found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanReport {
    /// Candidates and links, sorted by path.
    pub facts: Vec<Fact>,
    /// The places, in the order they were resolved.
    pub places: Vec<PlaceReport>,
    /// The first unreadable places and directories, at most
    /// [`Limits::max_unreadable_kept`].
    pub unreadable: Vec<Vec<u8>>,
    /// The counts.
    pub counts: Counts,
    /// The root itself could not be opened: nothing was walked.
    pub root_unreadable: bool,
    /// The run reached [`Limits::max_files_per_run`].
    pub run_truncated: bool,
    /// Some file was opened by the component walk because `openat2`
    /// answered `ENOSYS` (see [`pezate_safe_open::fallback_used`]).
    pub walk_fallback: bool,
}

impl ScanReport {
    /// Whether a cap left anything out, in any place or in the run.
    pub fn truncated(&self) -> bool {
        self.run_truncated || self.places.iter().any(PlaceReport::truncated)
    }
}

/// Walk `places` below `root` (`/` in production) and check each
/// candidate against `registry`. Never fails: problems are in the report.
pub fn scan(
    root: &Path,
    places: &[PlacePattern],
    registry: &Registry,
    limits: &Limits,
) -> ScanReport {
    let mut s = Scanner {
        registry,
        limits,
        visited: HashSet::new(),
        report: ScanReport::default(),
    };
    let rootfd = match rfs::open(root, PATH_DIR | OFlags::CLOEXEC, Mode::empty()) {
        Ok(fd) => fd,
        Err(_) => {
            s.report.root_unreadable = true;
            return s.report;
        }
    };
    let root_u2 = match rfs::fstat(&rootfd) {
        Ok(st) => writable_by_others(st.st_uid, st.st_mode, limits.trusted_uid),
        Err(_) => {
            s.report.root_unreadable = true;
            return s.report;
        }
    };
    s.containers(&rootfd);
    let merged = MergedUsr::detect(&rootfd);
    let mut seen: Vec<PlacePattern> = Vec::new();
    for p in places {
        let p = p.normalized(&merged);
        if seen.contains(&p) {
            continue;
        }
        let pattern = p.to_bytes();
        let mut matches = 0usize;
        s.expand(
            &pattern,
            &rootfd,
            b"/".to_vec(),
            root_u2,
            &p.comps,
            &mut matches,
        );
        seen.push(p);
    }
    s.report.facts.sort_by(|a, b| a.path.cmp(&b.path));
    s.report.walk_fallback = pezate_safe_open::fallback_used();
    s.report
}

struct Scanner<'a> {
    registry: &'a Registry,
    limits: &'a Limits,
    visited: HashSet<(u64, u64)>,
    report: ScanReport,
}

/// One open directory of the walk.
struct Frame {
    fd: OwnedFd,
    dir: rfs::Dir,
    path: Vec<u8>,
    depth: u32,
    u2: bool,
}

/// What one directory entry asks the walk to do next.
enum Step {
    Next,
    Pop,
    Push(Frame),
    StopPlace,
}

fn inc(n: &mut u64) {
    *n = n.saturating_add(1);
}

fn is_container(path: &[u8]) -> bool {
    CONTAINER_DIRS.iter().any(|c| c.as_bytes() == path)
}

/// A directory listing of `fd` (which may be an `O_PATH` descriptor):
/// `.` reopened for reading, so read permission is checked here.
/// (`Dir::read_from` would copy the `O_PATH` flag and fail to list.)
fn list_dir(fd: &OwnedFd) -> rustix::io::Result<rfs::Dir> {
    let fd = rfs::openat(
        fd,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    rfs::Dir::new(fd)
}

fn name_path(name: &[u8]) -> &Path {
    Path::new(OsStr::from_bytes(name))
}

impl Scanner<'_> {
    fn unreadable(&mut self, path: Vec<u8>) {
        inc(&mut self.report.counts.unreadable);
        if self.report.unreadable.len() < self.limits.max_unreadable_kept {
            self.report.unreadable.push(path);
        }
    }

    /// Add a place to the report; its index.
    fn place(&mut self, pattern: &[u8], path: Vec<u8>, state: PlaceState) -> usize {
        let c = &mut self.report.counts;
        match state {
            PlaceState::Walked => inc(&mut c.places_walked),
            PlaceState::Missing
            | PlaceState::Link
            | PlaceState::NotDirectory
            | PlaceState::Unreadable => inc(&mut c.places_failed),
            PlaceState::TooManyMatches => inc(&mut c.places_truncated),
            PlaceState::AlreadySeen | PlaceState::Container | PlaceState::RunCapReached => {}
        }
        if state == PlaceState::Unreadable {
            self.unreadable(path.clone());
        }
        let idx = self.report.places.len();
        self.report.places.push(PlaceReport {
            pattern: pattern.to_vec(),
            path,
            state,
            files: 0,
            depth_truncated: false,
            files_truncated: false,
            run_truncated: false,
            other_fs: 0,
        });
        idx
    }

    /// Count the container stores, opening them only to see whether they
    /// can be listed.
    fn containers(&mut self, root: &OwnedFd) {
        for c in CONTAINER_DIRS {
            let rel = name_path(&c.as_bytes()[1..]);
            match open_below(root, rel, PATH_DIR) {
                Ok(fd) => {
                    inc(&mut self.report.counts.containers_present);
                    if list_dir(&fd).is_err() {
                        inc(&mut self.report.counts.containers_unreadable);
                    }
                }
                // A link there (a store moved elsewhere) is present too.
                Err(Errno::LOOP) => inc(&mut self.report.counts.containers_present),
                Err(Errno::NOENT) | Err(Errno::NOTDIR) => {}
                Err(_) => inc(&mut self.report.counts.containers_unreadable),
            }
        }
    }

    /// Open the directory `name` below `dir` to look below it.
    fn open_dir(&self, dir: &OwnedFd, name: &[u8]) -> Result<(OwnedFd, Stat), PlaceState> {
        match open_below(dir, name_path(name), PATH_DIR) {
            Ok(fd) => match rfs::fstat(&fd) {
                Ok(st) => Ok((fd, st)),
                Err(_) => Err(PlaceState::Unreadable),
            },
            Err(Errno::LOOP) => Err(PlaceState::Link),
            Err(Errno::NOTDIR) => {
                let is_link = rfs::statat(dir, name_path(name), AtFlags::SYMLINK_NOFOLLOW)
                    .is_ok_and(|st| FileType::from_raw_mode(st.st_mode) == FileType::Symlink);
                Err(if is_link {
                    PlaceState::Link
                } else {
                    PlaceState::NotDirectory
                })
            }
            Err(Errno::NOENT) => Err(PlaceState::Missing),
            Err(_) => Err(PlaceState::Unreadable),
        }
    }

    /// Resolve the rest of a place below `fd` (the directory `path`),
    /// then walk it.
    fn expand(
        &mut self,
        pattern: &[u8],
        fd: &OwnedFd,
        path: Vec<u8>,
        u2: bool,
        rest: &[Comp],
        matches: &mut usize,
    ) {
        let Some((first, rest)) = rest.split_first() else {
            return self.walk_place(pattern, fd, path, u2);
        };
        match first {
            Comp::Name(n) => {
                let child = join(&path, n);
                match self.open_dir(fd, n) {
                    Ok((cfd, st)) => {
                        let u2 = u2
                            || writable_by_others(st.st_uid, st.st_mode, self.limits.trusted_uid);
                        self.expand(pattern, &cfd, child, u2, rest, matches);
                    }
                    Err(state) => {
                        self.place(pattern, child, state);
                    }
                }
            }
            Comp::Any => {
                let Ok(mut dir) = list_dir(fd) else {
                    self.place(pattern, path, PlaceState::Unreadable);
                    return;
                };
                while let Some(ent) = dir.read() {
                    let Ok(ent) = ent else {
                        self.place(pattern, path.clone(), PlaceState::Unreadable);
                        return;
                    };
                    let name = ent.file_name().to_bytes().to_vec();
                    if name == b"." || name == b".." {
                        continue;
                    }
                    let child = join(&path, &name);
                    let Ok(st) = rfs::statat(fd, name_path(&name), AtFlags::SYMLINK_NOFOLLOW)
                    else {
                        inc(&mut self.report.counts.stat_failed);
                        continue;
                    };
                    match FileType::from_raw_mode(st.st_mode) {
                        FileType::Directory => {}
                        FileType::Symlink => {
                            self.place(pattern, child, PlaceState::Link);
                            continue;
                        }
                        _ => continue,
                    }
                    if *matches >= self.limits.max_matches {
                        self.place(pattern, path, PlaceState::TooManyMatches);
                        return;
                    }
                    *matches += 1;
                    match self.open_dir(fd, &name) {
                        Ok((cfd, st)) => {
                            let u2 = u2
                                || writable_by_others(
                                    st.st_uid,
                                    st.st_mode,
                                    self.limits.trusted_uid,
                                );
                            self.expand(pattern, &cfd, child, u2, rest, matches);
                        }
                        Err(state) => {
                            self.place(pattern, child, state);
                        }
                    }
                }
            }
        }
    }

    /// Walk one place, the directory `fd` at `path`.
    fn walk_place(&mut self, pattern: &[u8], fd: &OwnedFd, path: Vec<u8>, u2: bool) {
        if is_container(&path) {
            self.place(pattern, path, PlaceState::Container);
            return;
        }
        if self.report.run_truncated {
            self.place(pattern, path, PlaceState::RunCapReached);
            return;
        }
        let Ok(st) = rfs::fstat(fd) else {
            self.place(pattern, path, PlaceState::Unreadable);
            return;
        };
        if !self.visited.insert((st.st_dev, st.st_ino)) {
            inc(&mut self.report.counts.already_seen);
            self.place(pattern, path, PlaceState::AlreadySeen);
            return;
        }
        let u2 = u2 || writable_by_others(st.st_uid, st.st_mode, self.limits.trusted_uid);
        let dev = st.st_dev;
        let Some(frame) = self.frame(fd, path.clone(), 0, u2) else {
            self.place(pattern, path, PlaceState::Unreadable);
            return;
        };
        let idx = self.place(pattern, path, PlaceState::Walked);
        let mut pr = self.report.places[idx].clone();
        inc(&mut self.report.counts.dirs);
        let mut stack = vec![frame];
        while let Some(top) = stack.last_mut() {
            let step = self.entry(top, dev, &mut pr);
            match step {
                Step::Next => {}
                Step::Pop => {
                    stack.pop();
                }
                Step::Push(f) => {
                    inc(&mut self.report.counts.dirs);
                    stack.push(f);
                }
                Step::StopPlace => break,
            }
        }
        if pr.truncated() {
            inc(&mut self.report.counts.places_truncated);
        }
        if let Some(slot) = self.report.places.get_mut(idx) {
            *slot = pr;
        }
    }

    /// Open a directory for listing; `None` (and counted unreadable,
    /// except for the place itself, which the caller reports) when it
    /// cannot be listed.
    fn frame(&self, fd: &OwnedFd, path: Vec<u8>, depth: u32, u2: bool) -> Option<Frame> {
        let fd = fd.try_clone().ok()?;
        let dir = list_dir(&fd).ok()?;
        Some(Frame {
            fd,
            dir,
            path,
            depth,
            u2,
        })
    }

    /// Look at the next entry of `top`.
    fn entry(&mut self, top: &mut Frame, dev: u64, pr: &mut PlaceReport) -> Step {
        let ent = match top.dir.read() {
            None => return Step::Pop,
            Some(Err(_)) => {
                self.unreadable(top.path.clone());
                return Step::Pop;
            }
            Some(Ok(e)) => e,
        };
        let name = ent.file_name().to_bytes().to_vec();
        if name == b"." || name == b".." {
            return Step::Next;
        }
        if pr.files >= self.limits.max_files_per_place {
            pr.files_truncated = true;
            return Step::StopPlace;
        }
        if self.report.counts.files >= self.limits.max_files_per_run {
            pr.run_truncated = true;
            self.report.run_truncated = true;
            return Step::StopPlace;
        }
        inc(&mut pr.files);
        inc(&mut self.report.counts.files);
        let path = join(&top.path, &name);
        let Ok(st) = rfs::statat(&top.fd, name_path(&name), AtFlags::SYMLINK_NOFOLLOW) else {
            inc(&mut self.report.counts.stat_failed);
            return Step::Next;
        };
        let c = &mut self.report.counts;
        match FileType::from_raw_mode(st.st_mode) {
            FileType::Directory => return self.subdir(top, &name, path, &st, dev, pr),
            FileType::RegularFile => self.regular(top, &name, path, &st),
            FileType::Symlink => {
                inc(&mut c.symlinks);
                let fact = self.fact(path, &st, Kind::Symlink, top.u2);
                self.report.facts.push(fact);
            }
            FileType::Fifo => inc(&mut c.fifos),
            FileType::Socket => inc(&mut c.sockets),
            FileType::CharacterDevice => inc(&mut c.char_devices),
            FileType::BlockDevice => inc(&mut c.block_devices),
            FileType::Unknown => inc(&mut c.stat_failed),
        }
        Step::Next
    }

    fn subdir(
        &mut self,
        top: &Frame,
        name: &[u8],
        path: Vec<u8>,
        st: &Stat,
        dev: u64,
        pr: &mut PlaceReport,
    ) -> Step {
        if st.st_dev != dev {
            inc(&mut self.report.counts.other_fs);
            inc(&mut pr.other_fs);
            return Step::Next;
        }
        if is_container(&path) {
            return Step::Next;
        }
        let depth = top.depth.saturating_add(1);
        if depth > self.limits.max_depth {
            pr.depth_truncated = true;
            return Step::Next;
        }
        if self.visited.contains(&(st.st_dev, st.st_ino)) {
            inc(&mut self.report.counts.already_seen);
            return Step::Next;
        }
        let Ok((fd, now)) = self.open_dir(&top.fd, name) else {
            self.unreadable(path);
            return Step::Next;
        };
        if (now.st_dev, now.st_ino) != (st.st_dev, st.st_ino) {
            inc(&mut self.report.counts.changed_during_scan);
            return Step::Next;
        }
        self.visited.insert((st.st_dev, st.st_ino));
        let u2 = top.u2 || writable_by_others(now.st_uid, now.st_mode, self.limits.trusted_uid);
        match list_dir(&fd) {
            Ok(dir) => Step::Push(Frame {
                fd,
                dir,
                path,
                depth,
                u2,
            }),
            Err(_) => {
                self.unreadable(path);
                Step::Next
            }
        }
    }

    fn regular(&mut self, top: &Frame, name: &[u8], path: Vec<u8>, st: &Stat) {
        if st.st_mode & 0o111 == 0 {
            inc(&mut self.report.counts.not_executable);
            return;
        }
        let (kind, st) = match self.classify(&top.fd, name, st) {
            Ok((kind, now)) => (kind, now),
            Err(()) => (Kind::Unopened, *st),
        };
        let u2 = top.u2 || writable_by_others(st.st_uid, st.st_mode, self.limits.trusted_uid);
        let mut fact = self.fact(path, &st, kind, u2);
        let c = &mut self.report.counts;
        inc(&mut c.candidates);
        match kind {
            Kind::Elf => inc(&mut c.elf),
            Kind::Shebang => inc(&mut c.shebang),
            Kind::Other => inc(&mut c.other),
            Kind::Unopened | Kind::Symlink => {
                inc(&mut c.unopened);
                if !fact.registered {
                    inc(&mut c.unopened_unregistered);
                }
            }
        }
        let unmanaged = matches!(kind, Kind::Elf | Kind::Shebang) && !fact.registered;
        if unmanaged {
            inc(&mut c.unmanaged);
        }
        if fact.u2 {
            inc(&mut c.u2);
            if unmanaged {
                inc(&mut c.u2_unmanaged);
            }
        }
        fact.strong = fact.u2
            && !fact.registered
            && matches!(kind, Kind::Elf | Kind::Shebang | Kind::Unopened);
        if fact.strong {
            inc(&mut c.strong);
        }
        self.report.facts.push(fact);
    }

    /// Open the candidate without following a link or blocking, check it
    /// is still the file looked at, and read its first four bytes.
    fn classify(&mut self, dir: &OwnedFd, name: &[u8], st: &Stat) -> Result<(Kind, Stat), ()> {
        let fd = open_below(dir.as_fd(), name_path(name), FILE_FLAGS).map_err(|_| ())?;
        let now = rfs::fstat(&fd).map_err(|_| ())?;
        if FileType::from_raw_mode(now.st_mode) != FileType::RegularFile
            || (now.st_dev, now.st_ino) != (st.st_dev, st.st_ino)
        {
            inc(&mut self.report.counts.changed_during_scan);
            return Err(());
        }
        let mut f = std::fs::File::from(fd);
        let mut head = [0u8; 4];
        let mut n = 0;
        while n < head.len() {
            match f.read(&mut head[n..]) {
                Ok(0) => break,
                Ok(k) => n += k,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return Err(()),
            }
        }
        let head = &head[..n];
        let kind = if head == b"\x7fELF" {
            Kind::Elf
        } else if head.starts_with(b"#!") {
            Kind::Shebang
        } else {
            Kind::Other
        };
        Ok((kind, now))
    }

    fn fact(&self, path: Vec<u8>, st: &Stat, kind: Kind, u2: bool) -> Fact {
        Fact {
            registered: self.registry.contains(&path),
            path,
            dev: st.st_dev,
            ino: st.st_ino,
            uid: st.st_uid,
            gid: st.st_gid,
            mode: st.st_mode,
            size: u64::try_from(st.st_size).unwrap_or(0),
            mtime: st.mtime(),
            ctime: st.ctime(),
            ctime_nsec: i64::try_from(st.st_ctime_nsec).unwrap_or(0),
            kind,
            ledger: None,
            u2,
            strong: false,
            sha256: None,
        }
    }
}

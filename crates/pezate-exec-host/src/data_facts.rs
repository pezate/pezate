// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The facts the judgement of whether a package holds data rests on
//! ([`pezate_exec::data_judge`]), read by the executor itself and as the
//! user it runs as (not root): no part that runs as root is added for
//! them.
//!
//! For one installed package ([`read_package`]) these are read, and
//! nothing else:
//!
//! - the path names in dpkg's file list of the package (the list
//!   [`crate::pkg_units`] reads, under the same conditions): its
//!   `.service` units and templates, whether it ships something else that
//!   can start a program ([`RUNNABLE_DIRS`], [`RUNNABLE_UNIT_SUFFIXES`]),
//!   and its paths below a data location ([`DATA_LOCATIONS`]);
//! - of each of its `.service` units, over D-Bus ([`UnitBus`]):
//!   `LoadState`, `NeedDaemonReload`, `User`, `DynamicUser`,
//!   `StateDirectory` and `ReadWritePaths`. The unit files are never
//!   parsed here: these are the values systemd uses, drop-ins included;
//! - the home directory of a unit's `User`, from `/etc/passwd`;
//! - whether a few fixed places exist and who owns them ([`look`]): the
//!   listed paths below a data location, the `StateDirectory` values
//!   under `/var/lib/`, and the search names (the package's binary and
//!   source name, both also without the version characters at their
//!   end, the stems of its unit names and its units' users)
//!   directly under [`SEARCH_LOCATIONS`], and directly under
//!   [`CACHE_LOCATION`], where only an owner other than root counts. No
//!   directory is listed and no file content is read.
//!
//! What cannot be read, is not of its shape, or is over a limit is never
//! guessed: it sets [`PackageFacts::unreadable`], and the judgement then
//! cannot say that the package holds no data.
//!
//! Nothing is remembered between judgements: a [`Session`] lasts for one,
//! and holds only how much of its limits is left.
//!
//! Written from Debian Policy (the file lists are what dpkg-query(1)
//! `--listfiles` prints), dpkg-query(1), org.freedesktop.systemd1(5),
//! systemd.exec(5), systemd.unit(5), udev(7), dbus-daemon(1), cron(8),
//! passwd(5) and the D-Bus specification (`GetConnectionUnixUser`) only;
//! no source of dpkg, apt or systemd was read.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::io::BufReader;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::pkg_units::{self, UNIT_DIRS};

/// The locations below which a path counts as a place for data. A path
/// is below one when it is longer than it (`/var/lib` itself is not).
/// `/var/cache/` (can be made again), `/var/log/`, `/etc/` and `/run/`
/// are not data locations.
pub const DATA_LOCATIONS: &[&str] = &[
    "/var/lib/",
    "/var/spool/",
    "/var/mail/",
    "/var/www/",
    "/var/opt/",
    "/srv/",
    "/home/",
];

/// The locations directly under which a directory named by a search name
/// is looked for.
pub const SEARCH_LOCATIONS: &[&str] = &["/var/lib/", "/srv/", "/var/spool/", "/var/opt/"];

/// Where what can be made again is kept. It is not a data location, and
/// what root owns there is not counted; but an entry named by a search
/// name directly under it that belongs to another user is something a
/// service writes while it runs ([`PackageFacts::cache_owned`]).
pub const CACHE_LOCATION: &str = "/var/cache/";

/// Where a `StateDirectory` value lies (systemd.exec(5)).
pub const STATE_DIRECTORY_ROOT: &str = "/var/lib/";

/// The locations packages do not usually put files in: a listed path
/// below one is [`PackageFacts::unusual_path`].
pub const UNUSUAL_LOCATIONS: &[&str] = &["/srv/", "/home/", "/root/"];

/// The locations never looked at on the host: a path below one is
/// judged by its text only.
pub const NEVER_LOOKED: &[&str] = &["/home/", "/root/", "/run/user/"];

/// Directories whose entries can start a program outside the reading of
/// the `.service` units: user units, units root placed in
/// `/etc/systemd/system/` (systemd.unit(5)), D-Bus activation
/// (dbus-daemon(1)), xinetd, udev rules (udev(7)), SysV init scripts and
/// cron (cron(8)).
pub const RUNNABLE_DIRS: &[&str] = &[
    "/usr/lib/systemd/user/",
    "/etc/systemd/user/",
    "/etc/systemd/system/",
    "/usr/share/dbus-1/system-services/",
    "/usr/share/dbus-1/services/",
    "/etc/xinetd.d/",
    "/lib/udev/rules.d/",
    "/usr/lib/udev/rules.d/",
    "/etc/udev/rules.d/",
    "/etc/init.d/",
    "/etc/cron.d/",
    "/etc/cron.hourly/",
    "/etc/cron.daily/",
    "/etc/cron.weekly/",
    "/etc/cron.monthly/",
    "/etc/cron.yearly/",
];

/// The unit kinds, in the package unit directories
/// ([`crate::pkg_units::UNIT_DIRS`]), that can start a program without a
/// `.service` of the same package being read (systemd.unit(5)).
pub const RUNNABLE_UNIT_SUFFIXES: &[&str] = &[".timer", ".socket", ".path"];

/// Most `.service` units (template instances included) read for one
/// package.
pub const MAX_UNITS: usize = 64;
/// Most places looked at for one package: the listed paths below a data
/// location and the search-name directories together.
pub const MAX_LOOKS: usize = 64;
/// Most loaded instances of one template.
pub const MAX_INSTANCES: usize = 64;
/// Most `StateDirectory` values of one unit.
pub const MAX_STATE_DIRECTORIES: usize = 64;
/// Most `ReadWritePaths` values of one unit.
pub const MAX_READ_WRITE_PATHS: usize = 256;
/// Most D-Bus calls in one judgement.
pub const MAX_BUS_CALLS: usize = 2048;
/// The longest one judgement may take.
pub const MAX_TIME: Duration = Duration::from_secs(30);
/// Longest value (a user name, a path, a `StateDirectory` entry) taken
/// from a D-Bus answer or a passwd line.
pub const MAX_VALUE: usize = 255;
/// How deep below a data location a listed directory owned by another
/// user than root still counts as the package's own ([`PackageFacts::owned_dir`]).
pub const OWNED_DIR_DEPTH: usize = 2;

/// What one entry of the file system is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A directory.
    Dir,
    /// A regular file.
    File,
    /// A symbolic link (never followed).
    Link,
    /// Anything else.
    Other,
}

/// One entry of the file system, as `lstat` gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Node {
    /// What it is.
    pub kind: Kind,
    /// Its owner.
    pub uid: u32,
    /// Its permission bits.
    pub mode: u32,
}

/// Why a step in a [`Tree`] gave no entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepError {
    /// There is no such entry (`ENOENT`).
    Absent,
    /// Permission was denied, or any other error.
    Failed,
}

/// The file system as [`look`] walks it: one component at a time from
/// the root, each entry opened from its parent without following a link,
/// so that what was checked is what is read next.
pub trait Tree {
    /// An opened entry.
    type At;
    /// The root.
    fn root(&mut self) -> Result<(Self::At, Node), StepError>;
    /// The entry `name` in the directory `at`; a link is returned as a
    /// link, not followed.
    fn step(&mut self, at: &Self::At, name: &OsStr) -> Result<(Self::At, Node), StepError>;
}

/// The real file system below `root` (`/` in production).
#[derive(Debug, Clone)]
pub struct FsTree {
    root: PathBuf,
}

impl FsTree {
    /// The file system below `root`.
    pub fn new(root: PathBuf) -> FsTree {
        FsTree { root }
    }
}

fn node_of(fd: &rustix::fd::OwnedFd) -> Result<Node, StepError> {
    use rustix::fs::FileType;
    let st = rustix::fs::fstat(fd).map_err(|_| StepError::Failed)?;
    let kind = match FileType::from_raw_mode(st.st_mode) {
        FileType::Directory => Kind::Dir,
        FileType::RegularFile => Kind::File,
        FileType::Symlink => Kind::Link,
        _ => Kind::Other,
    };
    Ok(Node {
        kind,
        uid: st.st_uid,
        mode: st.st_mode & 0o7777,
    })
}

impl Tree for FsTree {
    type At = rustix::fd::OwnedFd;

    fn root(&mut self) -> Result<(Self::At, Node), StepError> {
        use rustix::fs::{Mode, OFlags};
        let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = rustix::fs::open(&self.root, flags, Mode::empty()).map_err(|e| match e {
            rustix::io::Errno::NOENT => StepError::Absent,
            _ => StepError::Failed,
        })?;
        let node = node_of(&fd)?;
        Ok((fd, node))
    }

    fn step(&mut self, at: &Self::At, name: &OsStr) -> Result<(Self::At, Node), StepError> {
        use rustix::fs::{Mode, OFlags};
        // O_PATH with O_NOFOLLOW opens a link itself, and opens no
        // device, FIFO or socket: nothing is read and nothing waits.
        let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = rustix::fs::openat(at, name, flags, Mode::empty()).map_err(|e| match e {
            rustix::io::Errno::NOENT => StepError::Absent,
            _ => StepError::Failed,
        })?;
        let node = node_of(&fd)?;
        Ok((fd, node))
    }
}

/// What [`look`] found at a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Look {
    /// Nothing is there, and every directory above it is root's.
    Absent,
    /// A directory. `root_owned`: it belongs to root and neither its
    /// group nor others can write to it.
    Dir {
        /// Whether it is root's alone.
        root_owned: bool,
    },
    /// A regular file, with the same `root_owned`.
    File {
        /// Whether it is root's alone.
        root_owned: bool,
    },
    /// It could not be told: see [`look`].
    Unreadable,
}

/// The components of a clean absolute path: it starts with `/`, and has
/// no empty, `.` or `..` component and no NUL. `None` otherwise, and for
/// `/` itself.
fn components(path: &[u8]) -> Option<Vec<&[u8]>> {
    let rest = path.strip_prefix(b"/")?;
    if rest.is_empty() || path.contains(&0) {
        return None;
    }
    let parts: Vec<&[u8]> = rest.split(|&b| b == b'/').collect();
    if parts
        .iter()
        .any(|p| p.is_empty() || *p == b"." || *p == b"..")
    {
        return None;
    }
    Some(parts)
}

/// Whether `path` is below `location` (which ends in `/`): longer than
/// it.
fn below(path: &[u8], location: &str) -> bool {
    path.len() > location.len() && path.starts_with(location.as_bytes())
}

fn below_any(path: &[u8], locations: &[&str]) -> bool {
    locations.iter().any(|l| below(path, l))
}

/// Root's alone: owned by `owner` and not writable by group or others.
fn roots_alone(n: &Node, owner: u32) -> bool {
    n.uid == owner && n.mode & 0o022 == 0
}

/// Look at `path` (absolute, as on the host) in `tree`, where `owner` is
/// root's uid (0 in production). Only `lstat`-like facts are taken; no
/// link is followed and nothing is opened for reading.
///
/// The answer is [`Look::Unreadable`] when:
/// - the path is not a clean absolute path, or lies below a location
///   that is never looked at ([`NEVER_LOOKED`]: nothing is asked of the
///   file system then);
/// - a directory on the way, from the root to the parent, is a link or
///   not a directory, is not owned by root, or is writable by its group
///   or by others (someone else could then put anything there);
/// - the entry is a link or neither a directory nor a regular file;
/// - the entry is owned by root but writable by its group or by others;
/// - permission is denied or any other error is met.
///
/// An entry owned by another user is `root_owned: false`, whatever its
/// mode.
pub fn look<T: Tree>(tree: &mut T, owner: u32, path: &[u8]) -> Look {
    let Some(parts) = components(path) else {
        return Look::Unreadable;
    };
    let mut with_slash = path.to_vec();
    with_slash.push(b'/');
    if NEVER_LOOKED
        .iter()
        .any(|l| with_slash.starts_with(l.as_bytes()))
    {
        return Look::Unreadable;
    }
    let (mut at, node) = match tree.root() {
        Ok(r) => r,
        Err(_) => return Look::Unreadable,
    };
    if node.kind != Kind::Dir || !roots_alone(&node, owner) {
        return Look::Unreadable;
    }
    let last = parts.len() - 1;
    for (i, part) in parts.iter().enumerate() {
        let (next, node) = match tree.step(&at, OsStr::from_bytes(part)) {
            Ok(r) => r,
            Err(StepError::Absent) => return Look::Absent,
            Err(StepError::Failed) => return Look::Unreadable,
        };
        if i < last {
            if node.kind != Kind::Dir || !roots_alone(&node, owner) {
                return Look::Unreadable;
            }
            at = next;
            continue;
        }
        let root_owned = node.uid == owner;
        if root_owned && node.mode & 0o022 != 0 {
            return Look::Unreadable;
        }
        return match node.kind {
            Kind::Dir => Look::Dir { root_owned },
            Kind::File => Look::File { root_owned },
            Kind::Link | Kind::Other => Look::Unreadable,
        };
    }
    Look::Unreadable
}

/// A D-Bus call that failed or whose answer was not of its shape. No
/// text of the bus is passed on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BusError;

/// systemd's D-Bus interface as the facts need it: every method is one
/// call, given the time left for it. A unit is named afterwards by the
/// object path the manager gave for it.
pub trait UnitBus {
    /// The uid of the connection that owns `org.freedesktop.systemd1` on
    /// the bus (`GetConnectionUnixUser` of the bus driver).
    fn manager_uid(&mut self, left: Duration) -> Result<u32, BusError>;
    /// `GetUnit`: the object path of a loaded unit; `None` when no unit
    /// is loaded by this name.
    fn get_unit(&mut self, name: &str, left: Duration) -> Result<Option<String>, BusError>;
    /// `LoadUnit`: the object path, loading the unit if possible. It
    /// also answers for a name that has no unit file, so `LoadState`
    /// must be read.
    fn load_unit(&mut self, name: &str, left: Duration) -> Result<String, BusError>;
    /// `ListUnitsByPatterns` with the one pattern `pattern` and no
    /// state filter: the name and object path of each loaded unit that
    /// matches.
    fn list_units(
        &mut self,
        pattern: &str,
        left: Duration,
    ) -> Result<Vec<(String, String)>, BusError>;
    /// The unit's `LoadState`.
    fn load_state(&mut self, unit: &str, left: Duration) -> Result<String, BusError>;
    /// The unit's `NeedDaemonReload`.
    fn need_daemon_reload(&mut self, unit: &str, left: Duration) -> Result<bool, BusError>;
    /// The service's `User`.
    fn user(&mut self, unit: &str, left: Duration) -> Result<String, BusError>;
    /// The service's `DynamicUser`.
    fn dynamic_user(&mut self, unit: &str, left: Duration) -> Result<bool, BusError>;
    /// The service's `StateDirectory`.
    fn state_directory(&mut self, unit: &str, left: Duration) -> Result<Vec<String>, BusError>;
    /// The service's `ReadWritePaths`.
    fn read_write_paths(&mut self, unit: &str, left: Duration) -> Result<Vec<String>, BusError>;
}

/// The limits of one judgement (the tests use smaller ones).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// [`MAX_UNITS`].
    pub units: usize,
    /// [`MAX_LOOKS`].
    pub looks: usize,
    /// [`MAX_INSTANCES`].
    pub instances: usize,
    /// [`MAX_STATE_DIRECTORIES`].
    pub state_directories: usize,
    /// [`MAX_READ_WRITE_PATHS`].
    pub read_write_paths: usize,
    /// [`MAX_BUS_CALLS`].
    pub bus_calls: usize,
    /// [`MAX_TIME`].
    pub time: Duration,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            units: MAX_UNITS,
            looks: MAX_LOOKS,
            instances: MAX_INSTANCES,
            state_directories: MAX_STATE_DIRECTORIES,
            read_write_paths: MAX_READ_WRITE_PATHS,
            bus_calls: MAX_BUS_CALLS,
            time: MAX_TIME,
        }
    }
}

/// One judgement's reading: how many D-Bus calls and how much time are
/// left, and what was established once for all its packages (who owns
/// systemd's name; the bytes of the passwd file). Made anew for every
/// judgement, so nothing read earlier is used again.
pub struct Session {
    limits: Limits,
    clock: Box<dyn FnMut() -> Duration>,
    calls: usize,
    spent: bool,
    manager_ok: Option<bool>,
    passwd: Option<Option<Vec<u8>>>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("calls", &self.calls)
            .field("spent", &self.spent)
            .finish()
    }
}

impl Session {
    /// A judgement starting now, with the production limits.
    pub fn start() -> Session {
        let begun = std::time::Instant::now();
        Session::with(Limits::default(), Box::new(move || begun.elapsed()))
    }

    /// A judgement with `limits`, whose `clock` tells the time since it
    /// began.
    pub fn with(limits: Limits, clock: Box<dyn FnMut() -> Duration>) -> Session {
        Session {
            limits,
            clock,
            calls: 0,
            spent: false,
            manager_ok: None,
            passwd: None,
        }
    }

    /// Whether the time or the D-Bus calls of this judgement ran out.
    /// Once true it stays true: every package not read to its end by
    /// then is unreadable.
    pub fn spent(&mut self) -> bool {
        if !self.spent && (self.clock)() >= self.limits.time {
            self.spent = true;
        }
        self.spent
    }

    /// How many D-Bus calls were made.
    pub fn bus_calls(&self) -> usize {
        self.calls
    }

    /// Take one D-Bus call: the time left for it, or `None` when the
    /// calls or the time ran out.
    fn call(&mut self) -> Option<Duration> {
        if self.spent {
            return None;
        }
        let left = self.limits.time.checked_sub((self.clock)());
        match left {
            Some(left) if !left.is_zero() && self.calls < self.limits.bus_calls => {
                self.calls += 1;
                Some(left)
            }
            _ => {
                self.spent = true;
                None
            }
        }
    }
}

/// Where the facts are read from.
pub struct Sources<'a, T: Tree, B: UnitBus> {
    /// dpkg's file lists ([`crate::pkg_units::DPKG_INFO`]).
    pub dpkg_info: &'a Path,
    /// The owner of the dpkg database (root).
    pub dpkg_owner: u32,
    /// The file system looked at.
    pub tree: &'a mut T,
    /// Root's uid in `tree` (0).
    pub tree_owner: u32,
    /// systemd.
    pub bus: &'a mut B,
    /// The passwd file (`/etc/passwd`).
    pub passwd: &'a Path,
}

/// One package whose facts are read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Package<'a> {
    /// Binary package name.
    pub name: &'a str,
    /// The architecture.
    pub arch: &'a str,
    /// The source package name, when it is known. It is one of the
    /// search names of a package that ships something that runs or a
    /// path below a data location, as are the binary and the source
    /// name without the version characters at their end.
    pub source: Option<&'a str>,
    /// Whether dpkg's status says the package is installed with nothing
    /// wrong (the package state `installed` and the error flag `ok`).
    /// The facts of one that is not are not read.
    pub installed: bool,
}

/// The facts of one package. Booleans and counts only: no path, user
/// name or unit name of the host is kept.
///
/// The default says nothing was read ([`PackageFacts::complete`] is
/// false): such facts can say that a package holds data, never that it
/// does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PackageFacts {
    /// The package was read to its end by [`read_package`]: every other
    /// field says what was found, and a false one that nothing of its
    /// kind was. Only [`read_package`] sets it. Without it a false
    /// field says nothing.
    pub complete: bool,
    /// Something that had to be read could not be, was not of its
    /// shape, or was over a limit; or the judgement's time or D-Bus
    /// calls ran out before this package was read to its end.
    pub unreadable: bool,
    /// A unit is not `loaded`, needs a daemon reload, or is a template
    /// with no loaded instance.
    pub unit_unread: bool,
    /// The file list has a path below `/srv/`, `/home/` or `/root/`.
    pub unusual_path: bool,
    /// How many `.service` units the package has: the plain ones of its
    /// file list and the loaded instances of its templates.
    pub units: usize,
    /// The file list has something else that can start a program
    /// ([`RUNNABLE_DIRS`], [`RUNNABLE_UNIT_SUFFIXES`]).
    pub runnable: bool,
    /// A unit runs as a user other than root (`User` is neither empty,
    /// `root` nor `0`, or `DynamicUser` is set).
    pub account_unit: bool,
    /// A unit that runs as a user other than root has a place for its
    /// state: a `StateDirectory`, a `ReadWritePaths` entry below a data
    /// location, or its user's home below a data location.
    pub account_state: bool,
    /// A unit (run by anyone) has a `StateDirectory` or a
    /// `ReadWritePaths` entry below a data location.
    pub unit_state: bool,
    /// A unit has a `ReadWritePaths` entry that contains a data
    /// location (`/`, `/var`, `/var/lib`, ...).
    pub unit_writes_above: bool,
    /// The file list has a path below a data location.
    pub listed_data: bool,
    /// A listed path below a data location is not root's alone.
    pub listed_not_root: bool,
    /// A directory owned by a user other than root: a listed one at
    /// most [`OWNED_DIR_DEPTH`] deep below a data location, or a
    /// search-name directory.
    pub owned_dir: bool,
    /// A search-name directory exists.
    pub search_dir: bool,
    /// A search-name directory exists and is owned by a user other than
    /// root.
    pub search_dir_owned: bool,
    /// A search-name directory exists that the package's file list does
    /// not name: something made it after the package was unpacked (a
    /// maintainer script, a program of the package, a person).
    pub search_dir_unlisted: bool,
    /// A directory or regular file named by a search name directly under
    /// [`CACHE_LOCATION`] is owned by a user other than root.
    pub cache_owned: bool,
}

impl PackageFacts {
    /// The facts of a package that could not be read at all.
    pub fn unread() -> PackageFacts {
        PackageFacts {
            unreadable: true,
            ..PackageFacts::default()
        }
    }
}

/// What the file list says, before anything on the host is looked at.
#[derive(Debug, Default)]
struct Listed {
    services: BTreeSet<String>,
    templates: BTreeSet<String>,
    runnable: bool,
    unusual: bool,
    data: bool,
    /// The listed paths below a data location that may be looked at.
    paths: BTreeSet<Vec<u8>>,
    /// More units or paths than the limits allow, or a line that is not
    /// of a list's shape.
    bad: bool,
}

/// The `<stem>@.service` template a list line names, directly in a unit
/// directory.
fn template_of(line: &[u8]) -> Option<Result<String, ()>> {
    let rest = UNIT_DIRS
        .iter()
        .find_map(|d| line.strip_prefix(d.as_bytes()))?;
    if rest.contains(&b'/') || !rest.ends_with(b"@.service") {
        return None;
    }
    let name = std::str::from_utf8(rest).map_err(|_| ());
    Some(name.and_then(|n| {
        pezate_plan_model::check_unit_name(n)
            .map(|()| n.to_string())
            .map_err(|_| ())
    }))
}

fn runnable_line(line: &[u8]) -> bool {
    below_any(line, RUNNABLE_DIRS)
        || (below_any(line, UNIT_DIRS)
            && RUNNABLE_UNIT_SUFFIXES
                .iter()
                .any(|s| line.ends_with(s.as_bytes())))
}

fn read_list<R: std::io::BufRead>(r: R, limits: &Limits) -> Listed {
    let mut l = Listed::default();
    let read = pkg_units::for_each_line(r, pkg_units::LIMITS, |line| {
        match pkg_units::unit_of(line) {
            Ok(Some(u)) => {
                if l.services.len() <= limits.units {
                    l.services.insert(u);
                }
            }
            Ok(None) => {}
            Err(_) => l.bad = true,
        }
        match template_of(line) {
            Some(Ok(t)) => {
                if l.templates.len() <= limits.units {
                    l.templates.insert(t);
                }
            }
            Some(Err(())) => l.bad = true,
            None => {}
        }
        l.runnable |= runnable_line(line);
        l.unusual |= below_any(line, UNUSUAL_LOCATIONS);
        if below_any(line, DATA_LOCATIONS) {
            l.data = true;
            if !below_any(line, NEVER_LOOKED) && l.paths.len() <= limits.looks {
                l.paths.insert(line.to_vec());
            }
        }
        Ok(false)
    });
    if read.is_err()
        || l.services.len() + l.templates.len() > limits.units
        || l.paths.len() > limits.looks
    {
        l.bad = true;
    }
    l
}

fn open_list_of(src_dir: &Path, owner: u32, pkg: &Package<'_>) -> Option<std::fs::File> {
    let dirfd = pkg_units::open_dir(src_dir, owner).ok()?;
    for file in &pkg_units::info_names(pkg.name, Some(pkg.arch), "list") {
        match pkg_units::open_list(&dirfd, file, owner) {
            Ok(Some(f)) => return Some(f),
            Ok(None) => continue,
            Err(_) => return None,
        }
    }
    None
}

/// A user name as a unit's `User` may give it and as it is searched for:
/// 1 to 64 of `[A-Za-z0-9_.-]`, not starting with `-` or `.`.
fn is_user_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.starts_with(['-', '.'])
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// A `StateDirectory` value: a relative path of plain components
/// (systemd.exec(5)).
fn is_state_directory(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_VALUE
        && s.split('/').all(|c| {
            !c.is_empty()
                && c != "."
                && c != ".."
                && c.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(b, b'_' | b'.' | b'-' | b'@' | b'+' | b':')
                })
        })
}

/// What a `ReadWritePaths` value says about the data locations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Writes {
    /// A path below a data location.
    Below,
    /// A path that contains a data location (`/`, `/var`, `/var/lib`).
    Above,
    /// Neither.
    Elsewhere,
}

/// Read one `ReadWritePaths` value. The prefixes `-` (ignored when the
/// path does not exist) and `+` (relative to the unit's root directory)
/// of systemd.exec(5) are dropped, whether or not the D-Bus value still
/// carries them, and one trailing `/`. What is left must be `/` or a
/// clean absolute path of `[A-Za-z0-9._/+@:-]`: `None` otherwise.
pub fn read_write_path(value: &str) -> Option<Writes> {
    if value.len() > MAX_VALUE {
        return None;
    }
    let path = value.trim_start_matches(['-', '+']);
    if path == "/" {
        return Some(Writes::Above);
    }
    let path = path.strip_suffix('/').unwrap_or(path);
    components(path.as_bytes())?;
    if !path.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'+' | b'@' | b':' | b'-')
    }) {
        return None;
    }
    let with_slash = format!("{path}/");
    if below_any(path.as_bytes(), DATA_LOCATIONS) {
        Some(Writes::Below)
    } else if DATA_LOCATIONS.iter().any(|l| l.starts_with(&with_slash)) {
        Some(Writes::Above)
    } else {
        Some(Writes::Elsewhere)
    }
}

/// The home directory of user `name` in the bytes of a passwd file
/// (passwd(5): seven fields, the sixth is the home). `None` when the
/// user is not there, is there twice, or the line is not of that shape.
pub fn home_of<'a>(passwd: &'a [u8], name: &str) -> Option<&'a str> {
    let text = std::str::from_utf8(passwd).ok()?;
    let mut found = None;
    for line in text.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.first() != Some(&name) {
            continue;
        }
        if found.is_some() || fields.len() != 7 {
            return None;
        }
        found = fields.get(5).copied();
    }
    found.filter(|h| h.len() <= MAX_VALUE)
}

/// What the units of one package say.
#[derive(Debug, Default)]
struct Units {
    facts: PackageFacts,
    users: BTreeSet<String>,
    state_dirs: BTreeSet<String>,
}

struct UnitReader<'s, 'a, T: Tree, B: UnitBus> {
    src: &'s mut Sources<'a, T, B>,
    session: &'s mut Session,
}

impl<T: Tree, B: UnitBus> UnitReader<'_, '_, T, B> {
    /// Whether systemd's name on the bus is root's. Asked once in a
    /// judgement.
    fn manager_is_root(&mut self) -> Result<(), BusError> {
        if self.session.manager_ok.is_none() {
            let left = self.session.call().ok_or(BusError)?;
            let ok = self.src.bus.manager_uid(left) == Ok(0);
            self.session.manager_ok = Some(ok);
        }
        match self.session.manager_ok {
            Some(true) => Ok(()),
            _ => Err(BusError),
        }
    }

    fn left(&mut self) -> Result<Duration, BusError> {
        self.session.call().ok_or(BusError)
    }

    /// The loaded instances of `template` (`<stem>@.service`): their
    /// object paths.
    fn instances(&mut self, template: &str) -> Result<Vec<String>, BusError> {
        let stem = template.strip_suffix(".service").ok_or(BusError)?;
        let left = self.left()?;
        let listed = self.src.bus.list_units(&format!("{stem}*.service"), left)?;
        if listed.len() > self.session.limits.instances {
            return Err(BusError);
        }
        let mut out = Vec::new();
        for (name, path) in listed {
            let instance = name
                .strip_prefix(stem)
                .and_then(|r| r.strip_suffix(".service"))
                .ok_or(BusError)?;
            if name.len() > MAX_VALUE || !is_object_path(&path) {
                return Err(BusError);
            }
            // The template itself is never a loaded unit; an empty
            // instance is not an instance.
            if instance.is_empty() {
                continue;
            }
            out.push(path);
        }
        Ok(out)
    }

    /// The object path of the plain unit `name`: of the loaded unit, or
    /// after loading it.
    fn path_of(&mut self, name: &str) -> Result<String, BusError> {
        let left = self.left()?;
        let path = match self.src.bus.get_unit(name, left)? {
            Some(p) => p,
            None => {
                let left = self.left()?;
                self.src.bus.load_unit(name, left)?
            }
        };
        if is_object_path(&path) {
            Ok(path)
        } else {
            Err(BusError)
        }
    }

    /// Read one unit into `u`.
    fn read_unit(&mut self, path: &str, u: &mut Units) -> Result<(), BusError> {
        let left = self.left()?;
        let state = self.src.bus.load_state(path, left)?;
        if state.is_empty()
            || state.len() > 32
            || !state.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
        {
            return Err(BusError);
        }
        if state != "loaded" {
            u.facts.unit_unread = true;
            return Ok(());
        }
        let left = self.left()?;
        if self.src.bus.need_daemon_reload(path, left)? {
            u.facts.unit_unread = true;
            return Ok(());
        }
        let left = self.left()?;
        let user = self.src.bus.user(path, left)?;
        let left = self.left()?;
        let dynamic = self.src.bus.dynamic_user(path, left)?;
        let left = self.left()?;
        let state_dirs = self.src.bus.state_directory(path, left)?;
        let left = self.left()?;
        let rw = self.src.bus.read_write_paths(path, left)?;

        let root = matches!(user.as_str(), "" | "root" | "0");
        if !root && !is_user_name(&user) {
            return Err(BusError);
        }
        if state_dirs.len() > self.session.limits.state_directories
            || rw.len() > self.session.limits.read_write_paths
            || !state_dirs.iter().all(|s| is_state_directory(s))
        {
            return Err(BusError);
        }
        let mut below_data = false;
        let mut above = false;
        for value in &rw {
            match read_write_path(value).ok_or(BusError)? {
                Writes::Below => below_data = true,
                Writes::Above => above = true,
                Writes::Elsewhere => {}
            }
        }
        let has_state = !state_dirs.is_empty() || below_data;
        u.facts.unit_state |= has_state;
        u.facts.unit_writes_above |= above;
        u.state_dirs.extend(state_dirs);
        let account = !root || dynamic;
        if !account {
            return Ok(());
        }
        u.facts.account_unit = true;
        u.facts.account_state |= has_state;
        if root {
            // DynamicUser with no name given: no account to look up.
            return Ok(());
        }
        match self.home(&user) {
            Some(home) => {
                u.facts.account_state |= below_any(home.as_bytes(), DATA_LOCATIONS);
            }
            // A dynamic user is in no passwd file; any other user that
            // is not there cannot be told about.
            None if dynamic => {}
            None => u.facts.unreadable = true,
        }
        u.users.insert(user);
        Ok(())
    }

    /// The home of `user`, from the passwd file read once in this
    /// judgement.
    fn home(&mut self, user: &str) -> Option<String> {
        if self.session.passwd.is_none() {
            self.session.passwd =
                Some(pezate_rollback_host::accounts::read_accounts(self.src.passwd).ok());
        }
        let bytes = self.session.passwd.as_ref()?.as_ref()?;
        home_of(bytes, user).map(str::to_string)
    }

    fn read(&mut self, listed: &Listed) -> Units {
        let mut u = Units::default();
        if listed.services.is_empty() && listed.templates.is_empty() {
            return u;
        }
        u.facts.units = listed.services.len();
        // More units than the limit, or a unit name that is not a plain
        // one: none is asked about.
        if listed.bad || self.read_all(listed, &mut u).is_err() {
            u.facts.unreadable = true;
        }
        u
    }

    fn read_all(&mut self, listed: &Listed, u: &mut Units) -> Result<(), BusError> {
        self.manager_is_root()?;
        let mut paths = Vec::new();
        for name in &listed.services {
            paths.push(self.path_of(name)?);
        }
        for template in &listed.templates {
            let found = self.instances(template)?;
            if found.is_empty() {
                u.facts.unit_unread = true;
            }
            u.facts.units += found.len();
            paths.extend(found);
            if paths.len() > self.session.limits.units {
                return Err(BusError);
            }
        }
        for path in &paths {
            self.read_unit(path, u)?;
        }
        Ok(())
    }
}

/// A D-Bus object path of systemd's units, of a sane length.
fn is_object_path(s: &str) -> bool {
    s.len() <= 1024
        && s.starts_with("/org/freedesktop/systemd1/unit/")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'/')
}

/// `name` without the version characters at its end (`-`, `.` and
/// digits): `postgresql-16` gives `postgresql`. `None` when it ends in
/// none, or is made of nothing else.
fn without_version(name: &str) -> Option<&str> {
    let stem = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.' || c == '-');
    (!stem.is_empty() && stem.len() < name.len()).then_some(stem)
}

/// A search name as one path component.
fn is_search_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_VALUE && s != "." && s != ".." && !s.contains(['/', '\0'])
}

/// Read the facts of `pkg`. Never fails: what cannot be read is in
/// [`PackageFacts::unreadable`]. A package that is not installed, or
/// one reached after the judgement's limits ran out, is not read at all
/// ([`PackageFacts::unread`]).
pub fn read_package<T: Tree, B: UnitBus>(
    src: &mut Sources<'_, T, B>,
    session: &mut Session,
    pkg: &Package<'_>,
) -> PackageFacts {
    use pezate_pkgver::{check_name, Format};
    if session.spent()
        || !pkg.installed
        || check_name(Format::Deb, pkg.name).is_err()
        || !pkg_units::is_arch(pkg.arch)
        || pkg
            .source
            .is_some_and(|s| check_name(Format::Deb, s).is_err())
    {
        return PackageFacts::unread();
    }
    let Some(list) = open_list_of(src.dpkg_info, src.dpkg_owner, pkg) else {
        return PackageFacts::unread();
    };
    let limits = session.limits;
    let listed = read_list(BufReader::new(list), &limits);

    let units = UnitReader {
        src: &mut *src,
        session: &mut *session,
    }
    .read(&listed);
    let mut f = units.facts;
    f.unreadable |= listed.bad;
    f.runnable = listed.runnable;
    f.unusual_path = listed.unusual;
    f.listed_data = listed.data;

    // The search names. A package that ships nothing that runs and no
    // path below a data location is searched for by its binary name
    // only, as written: a directory named after its source, or after
    // its name without the version, belongs to the sibling that runs
    // something, which is judged by its own facts.
    let mut names: BTreeSet<&str> = BTreeSet::new();
    names.insert(pkg.name);
    let runs = !listed.services.is_empty() || !listed.templates.is_empty() || listed.runnable;
    if runs || listed.data {
        names.extend(pkg.source);
        // Such a package often keeps its state under its name without
        // the version (`postgresql-16` under `postgresql`).
        names.extend(without_version(pkg.name));
        names.extend(pkg.source.and_then(without_version));
        names.extend(
            listed
                .services
                .iter()
                .filter_map(|u| u.strip_suffix(".service")),
        );
        names.extend(
            listed
                .templates
                .iter()
                .filter_map(|t| t.strip_suffix("@.service")),
        );
        names.extend(units.users.iter().map(String::as_str));
    }
    let mut searched: BTreeSet<Vec<u8>> = BTreeSet::new();
    // The same names directly under the cache location: at most one for
    // each name, so they are not counted against the limit.
    let mut cached: BTreeSet<Vec<u8>> = BTreeSet::new();
    for name in names {
        if !is_search_name(name) {
            f.unreadable = true;
            continue;
        }
        for location in SEARCH_LOCATIONS {
            searched.insert(format!("{location}{name}").into_bytes());
        }
        cached.insert(format!("{CACHE_LOCATION}{name}").into_bytes());
    }
    if listed.paths.union(&searched).count() > limits.looks {
        // Over the limit: nothing is looked at, rather than a part.
        f.unreadable = true;
        return finish(f, session);
    }

    for path in &listed.paths {
        match look(src.tree, src.tree_owner, path) {
            // Listed and not there, or not to be told.
            Look::Absent | Look::Unreadable => f.unreadable = true,
            Look::Dir { root_owned: true } | Look::File { root_owned: true } => {}
            Look::File { root_owned: false } => f.listed_not_root = true,
            Look::Dir { root_owned: false } => {
                f.listed_not_root = true;
                f.owned_dir |= depth_below_location(path) <= OWNED_DIR_DEPTH;
            }
        }
    }
    for path in &searched {
        match look(src.tree, src.tree_owner, path) {
            Look::Absent => {}
            Look::Dir { root_owned } => {
                f.search_dir = true;
                f.search_dir_unlisted |= !listed.paths.contains(path);
                if !root_owned {
                    f.search_dir_owned = true;
                    f.owned_dir = true;
                }
            }
            // There, and not a directory; or not to be told.
            Look::File { .. } | Look::Unreadable => f.unreadable = true,
        }
    }
    for path in &cached {
        match look(src.tree, src.tree_owner, path) {
            // Root's alone, or not there: not counted.
            Look::Absent | Look::Dir { root_owned: true } | Look::File { root_owned: true } => {}
            Look::Dir { root_owned: false } | Look::File { root_owned: false } => {
                f.cache_owned = true;
            }
            // A link, root's but writable by others, or not to be told.
            Look::Unreadable => f.unreadable = true,
        }
    }
    for dir in &units.state_dirs {
        let path = format!("{STATE_DIRECTORY_ROOT}{dir}");
        match look(src.tree, src.tree_owner, path.as_bytes()) {
            Look::Absent | Look::Dir { .. } => {}
            Look::File { .. } | Look::Unreadable => f.unreadable = true,
        }
    }
    f.complete = true;
    finish(f, session)
}

/// The facts of a package as far as it was read: not complete when the
/// judgement's limits ran out meanwhile.
fn finish(mut f: PackageFacts, session: &mut Session) -> PackageFacts {
    if session.spent() {
        f.unreadable = true;
        f.complete = false;
    }
    f
}

/// How many components `path` has below its data location (1 for
/// `/var/lib/a`).
fn depth_below_location(path: &[u8]) -> usize {
    DATA_LOCATIONS
        .iter()
        .find(|l| below(path, l))
        .map_or(usize::MAX, |l| {
            path[l.len()..].split(|&b| b == b'/').count()
        })
}

#[cfg(test)]
#[path = "data_facts_tests.rs"]
pub(crate) mod tests;

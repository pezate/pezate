// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The judge of whether a package holds data
//! ([`pezate_exec::data_judge::DataJudge`]) on the real host: the rules
//! over the facts of [`crate::data_facts`].
//!
//! Each package gets the first rule that applies ([`rule`]), the
//! strongest answer first: holds, then unknown, then not.
//!
//! | code | answer | when |
//! |---|---|---|
//! | `listed` | holds | the binary or the source name is on the fixed list ([`pezate_exec::auto::AUTO_DATA_PACKAGES`]) |
//! | `declared` | holds | the binary or the source name is one root declared |
//! | `service_account` | holds | a unit runs as a user other than root, and it has a `StateDirectory`, a `ReadWritePaths` entry below a data location or a home below one, or a search-name directory belongs to a user other than root |
//! | `owned_dir` | holds | a listed directory at most two deep below a data location, or a search-name directory, belongs to a user other than root |
//! | `unreadable` | unknown | something could not be read, was not of its shape or was over a limit; the package is not installed, or dpkg's error flag for it is not `ok`; its source name is not known; the time or the D-Bus calls of the judgement ran out; or no other rule applies (such as a search-name directory of root's that the file list does not name, with nothing that runs) |
//! | `unit_unread` | unknown | a unit is not `loaded`, needs a daemon reload, or is a template with no loaded instance |
//! | `unusual_path` | unknown | a listed path is below `/srv/`, `/home/` or `/root/` |
//! | `off_snapshot_state` | unknown | the binary or the source name is a storage tool ([`OFF_SNAPSHOT_TOOLS`]) |
//! | `account_no_state` | unknown | a unit runs as a user other than root, and no place for its state was found |
//! | `root_service_state` | unknown | the units all run as root, and one has a `StateDirectory` or a `ReadWritePaths` entry below a data location, or the package lists a path below a data location, or a search-name directory exists |
//! | `scheduled_state` | unknown | no `.service` unit, but something else of the package can start a program |
//! | `owned_cache` | unknown | a directory or file named by a search name directly under `/var/cache/` belongs to a user other than root |
//! | `no_state` | not | everything was read; no listed path below a data location and no search-name directory; and either nothing runs, or the units all run as root with no `StateDirectory` and no `ReadWritePaths` entry below or containing a data location |
//! | `static_dir` | not | everything was read; the listed paths below a data location are all root's alone; no `.service` unit and nothing else that runs; and no search-name directory exists that the file list does not name |
//!
//! A package is also judged by the installed packages built from the
//! same source that the transaction leaves as they are (its siblings):
//! the library of a daemon is upgraded while the daemon, which keeps the
//! data and loads the library, is not in the transaction. The package
//! gets the stricter answer of its own rule and its siblings' rules
//! ([`judge_with`]).
//!
//! `not_ready` is never given here: it is the answer of the judge that
//! stands in until one is installed. This judge is not installed by
//! anything in this crate: the daemon's code does that
//! ([`pezate_exec::Executor::set_data_judge`]).
//!
//! The lists only add: nothing a setting, a policy, a procedure or a
//! planner says moves an answer towards "not".

use std::collections::{BTreeSet, VecDeque};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use pezate_exec::data_judge::{DataJudge, DataSubject, Rule, Verdict};
use pezate_pkgdb::SourceState;

use crate::data_facts::{self, FsTree, Package, PackageFacts, Session, Sources, Tree, UnitBus};

/// Storage tools: what they manage (volume groups, arrays, LUKS
/// headers, the shape of a file system) lies on disks outside the
/// snapshot of `/` and does not come back with a rollback, and the
/// facts read here do not show it. A package whose binary or source
/// name is on this list is `off_snapshot_state`. A trailing `*` matches
/// any name with that prefix. Entries are only ever added.
///
/// The list is matched with the source name too, so the libraries and
/// helpers built from a tool's source are caught with it. For that,
/// every tool whose source has another name than its binary has the
/// source name here as well: `zfs-linux` for `zfsutils-linux` (and its
/// daemon and libraries), and `gptfdisk`, the name `gdisk`'s source has
/// outside Debian and Ubuntu. `lvm2` is the source of `dmeventd` and
/// `dmsetup`, `multipath-tools` of `kpartx`. The one exception is
/// `fdisk`: its source is `util-linux`, which also builds `mount`,
/// `libuuid1` and much else that is no storage tool, so that source
/// name is left out and the tool's own library is named instead.
pub const OFF_SNAPSHOT_TOOLS: &[&str] = &[
    "lvm2",
    "dmeventd",
    "dmsetup",
    "thin-provisioning-tools",
    "mdadm",
    "cryptsetup*",
    "open-iscsi",
    "multipath-tools*",
    "kpartx",
    "xfsprogs",
    "e2fsprogs",
    "btrfs-progs",
    "nvme-cli",
    "zfsutils-linux",
    "zfs-linux",
    "parted",
    "gdisk",
    "gptfdisk",
    "fdisk",
    "libfdisk1",
    "dosfstools",
];

/// The passwd file.
pub const PASSWD: &str = "/etc/passwd";

/// Whether `name` matches one of `patterns` (an exact name, or a prefix
/// before a trailing `*`).
fn matches<S: AsRef<str>>(patterns: &[S], name: &str) -> bool {
    patterns.iter().any(|p| match p.as_ref().strip_suffix('*') {
        Some(prefix) => name.starts_with(prefix),
        None => name == p.as_ref(),
    })
}

/// The rule for one package: `name` its binary name, `source` its source
/// name (`None` when it is not known: the package can then be "holds",
/// by its binary name or its facts, but never "not"), `declared` the
/// names root declared (patterns like those of the fixed list), `f` its
/// facts. Facts that are not [`PackageFacts::complete`] (the default,
/// and whatever was not read to its end) are never "not".
pub fn rule(name: &str, source: Option<&str>, declared: &[String], f: &PackageFacts) -> Rule {
    use pezate_exec::auto::is_data_package;
    let either = |hit: &dyn Fn(&str) -> bool| hit(name) || source.is_some_and(hit);
    // Holds.
    if either(&is_data_package) {
        return Rule::Listed;
    }
    if either(&|n| matches(declared, n)) {
        return Rule::Declared;
    }
    if f.account_unit && (f.account_state || f.search_dir_owned) {
        return Rule::ServiceAccount;
    }
    if f.owned_dir {
        return Rule::OwnedDir;
    }
    // Unknown. Facts that were not read to their end say nothing by
    // what they leave false.
    if f.unreadable || !f.complete || source.is_none() {
        return Rule::Unreadable;
    }
    if f.unit_unread {
        return Rule::UnitUnread;
    }
    if f.unusual_path {
        return Rule::UnusualPath;
    }
    if either(&|n| matches(OFF_SNAPSHOT_TOOLS, n)) {
        return Rule::OffSnapshotState;
    }
    if f.account_unit {
        return Rule::AccountNoState;
    }
    if f.units > 0 && (f.unit_state || f.listed_data || f.search_dir) {
        return Rule::RootServiceState;
    }
    if f.units == 0 && f.runnable {
        return Rule::ScheduledState;
    }
    if f.cache_owned {
        return Rule::OwnedCache;
    }
    // Not: only from facts that leave nothing open. A unit that may
    // write a path containing a data location, and facts that do not go
    // together, fall through to "no rule applies".
    let open = f.unit_state
        || f.unit_writes_above
        || f.account_state
        || f.search_dir_owned
        || (f.listed_not_root && !f.listed_data);
    if !open && !f.listed_data && !f.search_dir && !f.search_dir_unlisted {
        return Rule::NoState;
    }
    // A search-name directory the file list does not name was made by
    // something that ran: not a static directory, even when root's.
    if !open && f.listed_data && !f.listed_not_root && f.units == 0 && !f.search_dir_unlisted {
        return Rule::StaticDir;
    }
    // No rule applies.
    Rule::Unreadable
}

/// dpkg's status database as the judge reads it.
#[derive(Debug, Clone)]
pub struct Status {
    db: pezate_pkgdb::Db,
    /// The `(name, architecture)` of the entries whose `Status` is
    /// `<want> ok installed`.
    flag_ok: BTreeSet<(String, String)>,
}

impl Status {
    /// Read the bytes of a status file; `None` when they are not a
    /// status database ([`pezate_pkgdb::parse_dpkg_status`]).
    pub fn parse(bytes: &[u8]) -> Option<Status> {
        let db = pezate_pkgdb::parse_dpkg_status(bytes).ok()?;
        Some(Status {
            db,
            flag_ok: flag_ok(bytes),
        })
    }

    /// Whether `name` is installed for `arch` with nothing wrong: the
    /// package state is `installed` and the error flag is `ok`. A
    /// package dpkg marked as needing a reinstall (`reinstreq`) is not:
    /// its files may not be those of its list.
    pub fn installed(&self, name: &str, arch: &str) -> bool {
        self.db.installed_arch(name, arch).is_some()
            && self.flag_ok.contains(&(name.to_string(), arch.to_string()))
    }
}

/// The `(Package, Architecture)` of every stanza of a dpkg status file
/// whose `Status` is three words, the second `ok` and the third
/// `installed` (dpkg-query(1): the wanted state, the error flag and the
/// package state). Called on bytes the status parser accepted; a stanza
/// that names one of the three fields twice, or whose value is not
/// UTF-8, is left out.
fn flag_ok(status: &[u8]) -> BTreeSet<(String, String)> {
    #[derive(Default)]
    struct Stanza {
        name: Option<String>,
        arch: Option<String>,
        ok: Option<bool>,
        bad: bool,
    }
    fn set<T>(slot: &mut Option<T>, value: Option<T>, bad: &mut bool) {
        *bad |= slot.is_some() || value.is_none();
        *slot = value;
    }
    let mut out = BTreeSet::new();
    let mut cur = Stanza::default();
    for line in status.split(|&b| b == b'\n').chain([&b""[..]]) {
        if line.is_empty() {
            let done = std::mem::take(&mut cur);
            if let (Some(name), Some(arch), Some(true), false) =
                (done.name, done.arch, done.ok, done.bad)
            {
                out.insert((name, arch));
            }
            continue;
        }
        // A continuation line belongs to the field above it.
        if line.starts_with(b" ") || line.starts_with(b"\t") {
            continue;
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        let (field, value) = (&line[..colon], &line[colon + 1..]);
        let value = std::str::from_utf8(value)
            .ok()
            .map(|v| v.trim_matches([' ', '\t']));
        if field.eq_ignore_ascii_case(b"Package") {
            set(&mut cur.name, value.map(str::to_string), &mut cur.bad);
        } else if field.eq_ignore_ascii_case(b"Architecture") {
            set(&mut cur.arch, value.map(str::to_string), &mut cur.bad);
        } else if field.eq_ignore_ascii_case(b"Status") {
            let ok = value.map(|v| {
                let mut words = v.split([' ', '\t']).filter(|w| !w.is_empty());
                matches!(
                    (words.next(), words.next(), words.next(), words.next()),
                    (Some(_), Some("ok"), Some("installed"), None)
                )
            });
            set(&mut cur.ok, ok, &mut cur.bad);
        }
    }
    out
}

/// Most siblings read in one judgement ([`judge_with`]); any more are
/// unreadable.
pub const MAX_SIBLINGS: usize = 64;

/// How strict an answer is: holds, then unknown, then not.
fn strictness(rule: Rule) -> u8 {
    match rule.verdict() {
        Verdict::Holds => 2,
        Verdict::Unknown => 1,
        Verdict::Not => 0,
    }
}

/// Judge `packages` from `src`, within `session`. `status` is dpkg's
/// status database, `None` when it could not be read: every package is
/// then unreadable, unless its name alone says it holds data.
///
/// Each package is first judged by its own facts ([`rule`]). Then its
/// siblings are judged the same way: the installed packages, of any
/// architecture, that are not among `packages` and whose source in
/// dpkg's status is the package's source (the one given with it, or the
/// one dpkg's status names for its installed version). A package whose
/// sibling has a stricter answer (holds before unknown before not) gets
/// the sibling's rule; among siblings equally strict, the first by name
/// and architecture. So a transaction that upgrades only a library is
/// kept for a person when the daemon built from the same source holds
/// data.
///
/// An installed package whose source dpkg's status does not tell could
/// be a sibling of any package: it is taken as one of every package and
/// is unreadable, unless its name alone says it holds data. At most
/// [`MAX_SIBLINGS`] siblings are read in one judgement, within the same
/// limits of time and D-Bus calls as the packages themselves; one more
/// is unreadable. A sibling is not read when every package it belongs
/// to already holds data.
pub fn judge_with<T: Tree, B: UnitBus>(
    src: &mut Sources<'_, T, B>,
    session: &mut Session,
    status: Option<&Status>,
    declared: &[String],
    packages: &[DataSubject],
) -> Vec<Rule> {
    let mut one = |name: &str, arch: &str, source: Option<&str>| {
        let pkg = Package {
            name,
            arch,
            source,
            installed: status.is_some_and(|s| s.installed(name, arch)),
        };
        let facts = data_facts::read_package(src, session, &pkg);
        rule(name, source, declared, &facts)
    };
    let mut rules: Vec<Rule> = packages
        .iter()
        .map(|p| one(&p.name, &p.arch, p.source.as_deref()))
        .collect();
    let Some(status) = status else {
        return rules;
    };

    // The source names each package goes by.
    let sources: Vec<BTreeSet<&str>> = packages
        .iter()
        .map(|p| {
            let mut names: BTreeSet<&str> = p.source.as_deref().into_iter().collect();
            if let Some(SourceState::Known(s)) = status.db.source_arch(&p.name, &p.arch) {
                names.insert(s.name);
            }
            names
        })
        .collect();
    let in_transaction: BTreeSet<(&str, &str)> = packages
        .iter()
        .map(|p| (p.name.as_str(), p.arch.as_str()))
        .collect();
    let mut read = 0usize;
    // Sorted by name, then architecture.
    for (name, arch, state) in status.db.sources() {
        if in_transaction.contains(&(name, arch)) {
            continue;
        }
        let (source, of): (Option<&str>, Vec<usize>) = match state {
            SourceState::Known(s) => (
                Some(s.name),
                (0..packages.len())
                    .filter(|&i| sources.get(i).is_some_and(|n| n.contains(s.name)))
                    .collect(),
            ),
            SourceState::Unknown => (None, (0..packages.len()).collect()),
        };
        let open = |rules: &[Rule], i: &usize| {
            rules.get(*i).is_some_and(|r| r.verdict() != Verdict::Holds)
        };
        if !of.iter().any(|i| open(&rules, i)) {
            continue;
        }
        let sibling = if source.is_none() {
            // Never "not": its facts would add nothing.
            rule(name, None, declared, &PackageFacts::unread())
        } else if read < MAX_SIBLINGS {
            read += 1;
            one(name, arch, source)
        } else {
            rule(name, source, declared, &PackageFacts::unread())
        };
        for i in of {
            if let Some(own) = rules.get_mut(i) {
                if strictness(sibling) > strictness(*own) {
                    *own = sibling;
                }
            }
        }
    }
    rules
}

/// Most judgements the judge of the real host makes in any
/// [`JUDGEMENT_WINDOW`]. One more is not made: nothing is read, and
/// every package is unreadable unless its name alone says it holds
/// data.
pub const MAX_JUDGEMENTS: usize = 16;

/// The time [`MAX_JUDGEMENTS`] is counted over.
pub const JUDGEMENT_WINDOW: Duration = Duration::from_secs(60 * 60);

/// The judge on the real host. Every judgement reads dpkg's status, the
/// file lists, systemd and the file system anew, on a new connection to
/// the bus; nothing read is kept from one judgement to the next.
///
/// A judgement holds its caller while it reads: at most
/// [`data_facts::MAX_TIME`] for the facts, and the time to read dpkg's
/// status and to connect to the bus before that, about a minute at the
/// worst. So that judging cannot keep the executor busy, the judge
/// makes at most [`MAX_JUDGEMENTS`] in any [`JUDGEMENT_WINDOW`] (it
/// keeps when it made the last ones, and nothing else); the executor
/// asks it only for a transaction that passed every earlier condition
/// of automatic approval.
#[derive(Debug, Clone)]
pub struct HostDataJudge {
    dpkg_status: PathBuf,
    dpkg_owner: u32,
    dpkg_info: PathBuf,
    root: PathBuf,
    root_owner: u32,
    passwd: PathBuf,
    declared: Vec<String>,
    /// When the judgements of the last [`JUDGEMENT_WINDOW`] began.
    recent: VecDeque<Instant>,
}

impl HostDataJudge {
    /// A judge reading the dpkg status file `dpkg_status` and the file
    /// lists in `dpkg_info`, both of which must be owned by `dpkg_owner`
    /// (root, 0, in production), and `/`, `/etc/passwd` and the system
    /// bus.
    pub fn new(dpkg_status: PathBuf, dpkg_info: PathBuf, dpkg_owner: u32) -> HostDataJudge {
        HostDataJudge {
            dpkg_status,
            dpkg_owner,
            dpkg_info,
            root: PathBuf::from("/"),
            root_owner: 0,
            passwd: PathBuf::from(PASSWD),
            declared: Vec::new(),
            recent: VecDeque::new(),
        }
    }

    /// Look at the file system below `root` instead of `/`, where
    /// `owner` stands for root, and read `passwd` instead of
    /// [`PASSWD`]. For this crate's tests only: no other code can
    /// point the judge at another tree.
    #[cfg(test)]
    pub(crate) fn with_root(mut self, root: PathBuf, owner: u32, passwd: PathBuf) -> HostDataJudge {
        self.root = root;
        self.root_owner = owner;
        self.passwd = passwd;
        self
    }

    /// The package names root declared as holding data (exact names, or
    /// a prefix before a trailing `*`). They only add.
    pub fn with_declared(mut self, declared: Vec<String>) -> HostDataJudge {
        self.declared = declared;
        self
    }
}

impl HostDataJudge {
    /// Whether a judgement may be made at `now`: fewer than
    /// [`MAX_JUDGEMENTS`] began within the last [`JUDGEMENT_WINDOW`].
    /// One that may is counted.
    fn admit(&mut self, now: Instant) -> bool {
        while self
            .recent
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= JUDGEMENT_WINDOW)
        {
            self.recent.pop_front();
        }
        if self.recent.len() >= MAX_JUDGEMENTS {
            return false;
        }
        self.recent.push_back(now);
        true
    }

    /// One judgement begun at `now`.
    fn judge_at(&mut self, now: Instant, packages: &[DataSubject]) -> Vec<Rule> {
        if packages.is_empty() {
            return Vec::new();
        }
        if !self.admit(now) {
            // Too many judgements lately: nothing is read.
            return packages
                .iter()
                .map(|p| {
                    rule(
                        &p.name,
                        p.source.as_deref(),
                        &self.declared,
                        &PackageFacts::unread(),
                    )
                })
                .collect();
        }
        self.read(packages)
    }

    fn read(&self, packages: &[DataSubject]) -> Vec<Rule> {
        let status = crate::host::read_status_file(&self.dpkg_status, self.dpkg_owner)
            .ok()
            .and_then(|bytes| Status::parse(&bytes));
        let mut tree = FsTree::new(self.root.clone());
        let mut bus = crate::systemd::DataBus::new();
        let mut session = Session::start();
        let mut src = Sources {
            dpkg_info: &self.dpkg_info,
            dpkg_owner: self.dpkg_owner,
            tree: &mut tree,
            tree_owner: self.root_owner,
            bus: &mut bus,
            passwd: &self.passwd,
        };
        judge_with(
            &mut src,
            &mut session,
            status.as_ref(),
            &self.declared,
            packages,
        )
    }
}

impl DataJudge for HostDataJudge {
    fn judge(&mut self, packages: &[DataSubject]) -> Vec<Rule> {
        self.judge_at(Instant::now(), packages)
    }
}

#[cfg(test)]
#[path = "data_judge_tests.rs"]
mod tests;

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The dpkg status database (`/var/lib/dpkg/status`) and the inventory hash.
//!
//! The planner and the executor both describe "what is installed" with the
//! inventory hash, and compare the two before anything is applied. The hash
//! is therefore computed here and nowhere else.
//!
//! The input is treated as untrusted: it is size-limited, split into
//! stanzas and lines as bytes, and every field that is kept (`Package`,
//! `Architecture`, `Version`, `Status`) must be UTF-8 and is checked. One
//! bad kept field refuses the whole database; no entry is skipped silently,
//! so the planner and the executor can never disagree on which entries
//! counted. The bytes of all other fields (descriptions included) are
//! skipped without being decoded or stored, so an old package with a
//! Latin-1 description does not make the database unreadable.
//!
//! `Source` is read differently: it only tells which source package an
//! installed binary was built from ([`Db::source_arch`]), so it never
//! refuses the database. It is ignored on entries that are not
//! installed, and on an installed entry a value that is not of the shape
//! below makes that entry's source unknown ([`SourceState::Unknown`],
//! counted by [`Db::unknown_sources`]).
//!
//! The inventory hash is SHA-256 over the lines `name\tarch\tversion\n` of
//! every installed package, sorted by `(name, arch)` (byte order), with the
//! version exactly as written (epoch included). It is returned as `sha256:`
//! followed by 64 lowercase hex digits.
//!
//! Entries that dpkg left part way (for example `half-configured`) are
//! not installed, so they are not in the hash; they are kept apart, with
//! their state as one of the closed words of [`PartwayState`]
//! ([`Db::partway`]), so that a record of what changed can show them.
//!
//! [`apt`] parses apt's package lists, sources and preferences and dpkg's
//! per-package `md5sums`, used to tell a locally rebuilt package from the
//! official build.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use pezate_pkgver::{deb, Format};
use sha2::{Digest, Sha256};

pub mod apt;
pub mod md5;

/// Largest status file accepted, in bytes (64 MiB).
pub const MAX_INPUT: usize = 64 * 1024 * 1024;
/// Most stanzas (package entries) accepted in one status file.
pub const MAX_STANZAS: usize = 100_000;
/// Longest value of a kept field (`Package`, `Architecture`, `Version`,
/// `Status`), in bytes, after surrounding blanks are removed.
pub const MAX_FIELD_LEN: usize = 256;
/// Longest architecture name, in bytes.
pub const MAX_ARCH_LEN: usize = 32;

/// Why the database or a query was refused. `code` is stable; `Display`
/// prints only the code and never any part of the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Error {
    /// Stable code.
    pub code: &'static str,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code)
    }
}

impl std::error::Error for Error {}

fn err<T>(code: &'static str) -> Result<T, Error> {
    Err(Error { code })
}

/// The parsed database: installed packages and holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Db {
    /// `(name, arch) -> version` of every installed package.
    installed: BTreeMap<(String, String), String>,
    /// Names whose selection is `hold`.
    held: BTreeSet<String>,
    /// Entries dpkg left part-way ([`Db::interrupted_count`]).
    interrupted: usize,
    /// The `Source` field of the installed entries that have one; see
    /// [`Db::source_arch`].
    sources: BTreeMap<(String, String), KeptSource>,
    /// The entries whose package state is part-way ([`Db::partway`]).
    partway: Vec<KeptPartway>,
    /// Every entry by `(Package, Architecture)`, with its state when it
    /// is part-way; the last entry of a key in the file stands
    /// ([`JournalView`]).
    records: BTreeMap<(String, Option<String>), Option<PartwayState>>,
}

/// A package state that dpkg(1) ("Package states") describes as not
/// finished: the installation, configuration or trigger processing of the
/// package started and has not completed. Only these closed words are
/// ever given out ([`PartwayState::as_str`]); the text of the `Status`
/// line itself is never kept.
///
/// Written from the "Package states" list of dpkg(1) and the `Status`
/// field of dpkg-query(1) only; no dpkg source was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PartwayState {
    /// `half-installed`: the installation started but did not complete.
    HalfInstalled,
    /// `unpacked`: unpacked, not configured.
    Unpacked,
    /// `half-configured`: unpacked, and the configuration started but did
    /// not complete.
    HalfConfigured,
    /// `triggers-awaited`: awaits trigger processing by another package.
    TriggersAwaited,
    /// `triggers-pending`: the package has been triggered.
    TriggersPending,
}

impl PartwayState {
    /// Every part-way state, in this order.
    pub const ALL: [PartwayState; 5] = [
        PartwayState::HalfInstalled,
        PartwayState::Unpacked,
        PartwayState::HalfConfigured,
        PartwayState::TriggersAwaited,
        PartwayState::TriggersPending,
    ];

    /// The state's word, as dpkg(1) names it.
    pub fn as_str(self) -> &'static str {
        match self {
            PartwayState::HalfInstalled => "half-installed",
            PartwayState::Unpacked => "unpacked",
            PartwayState::HalfConfigured => "half-configured",
            PartwayState::TriggersAwaited => "triggers-awaited",
            PartwayState::TriggersPending => "triggers-pending",
        }
    }

    /// The part-way state named by `word`; `None` for any other word,
    /// the finished states included.
    pub fn from_word(word: &str) -> Option<PartwayState> {
        PartwayState::ALL.into_iter().find(|s| s.as_str() == word)
    }
}

impl fmt::Display for PartwayState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One part-way entry, as kept (every string already checked).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct KeptPartway {
    name: String,
    arch: Option<String>,
    version: Option<String>,
    state: PartwayState,
    reinstreq: bool,
}

/// One entry of the status file whose package state is part-way
/// ([`Db::partway`]). Such an entry is never installed: it is not in
/// [`Db::installed`], [`Db::entries`] or the inventory hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Partway<'a> {
    /// The package name (a valid name, Debian Policy 5.6.1).
    pub name: &'a str,
    /// The `Architecture` field, when the entry has one (checked as
    /// for an installed entry).
    pub arch: Option<&'a str>,
    /// The `Version` field, when the entry has one (a valid version,
    /// Debian Policy 5.6.12): the version dpkg was part way through.
    pub version: Option<&'a str>,
    /// The part-way state.
    pub state: PartwayState,
    /// Whether the entry's flag is also `reinstreq` (dpkg(1) "Package
    /// flags": broken, requires reinstallation).
    pub reinstreq: bool,
}

/// The `Source` field of one installed entry, as kept.
#[derive(Debug, Clone, PartialEq, Eq)]
enum KeptSource {
    /// A valid `name` or `name (version)`.
    Given(String, Option<String>),
    /// Present but not of that shape.
    Unknown,
}

/// The source package an installed binary package was built from, as
/// its dpkg status entry says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceOf<'a> {
    /// The source name: the `Source` field's name, or the binary name
    /// when the field is absent.
    pub name: &'a str,
    /// The source version: the version in the `Source` field's
    /// parentheses, or the binary version when there is none.
    pub version: &'a str,
}

/// What the status file says about the source of an installed binary
/// package ([`Db::source_arch`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceState<'a> {
    /// The source is known: from a valid `Source` field, or the binary
    /// name and version when the field is absent.
    Known(SourceOf<'a>),
    /// The entry has a `Source` field that could not be read (see
    /// [`parse_dpkg_status`]). The source is not known, and the binary
    /// name must not be taken for it.
    Unknown,
}

impl Db {
    /// The installed version of `name`. `None` when it is not installed.
    /// When it is installed for several architectures with different
    /// versions, the answer would be a guess, so this refuses with
    /// `ambiguous_arch`. An invalid name is refused with `bad_name`.
    pub fn installed(&self, name: &str) -> Result<Option<&str>, Error> {
        if pezate_pkgver::check_name(Format::Deb, name).is_err() {
            return err("bad_name");
        }
        let mut found: Option<&str> = None;
        let from = (name.to_string(), String::new());
        for ((n, _), v) in self.installed.range(from..) {
            if n != name {
                break;
            }
            match found {
                None => found = Some(v.as_str()),
                Some(f) if f == v => {}
                Some(_) => return err("ambiguous_arch"),
            }
        }
        Ok(found)
    }

    /// Names of the packages on hold, sorted and unique. A hold counts
    /// whether or not the package is installed.
    pub fn held(&self) -> Vec<String> {
        self.held.iter().cloned().collect()
    }

    /// Every installed package by name, for callers that need one
    /// consistent view of the whole database. A name installed for several
    /// architectures with the same version appears once in `installed`;
    /// with different versions it is left out of `installed` and listed in
    /// `ambiguous` instead (the answer [`Db::installed`] refuses with
    /// `ambiguous_arch`).
    pub fn by_name(&self) -> ByName {
        let mut out = ByName::default();
        let mut conflict: Option<&str> = None;
        for ((name, _), version) in &self.installed {
            if conflict == Some(name.as_str()) {
                continue;
            }
            match out.installed.get(name) {
                None => {
                    out.installed.insert(name.clone(), version.clone());
                }
                Some(v) if v == version => {}
                Some(_) => {
                    out.installed.remove(name);
                    out.ambiguous.push(name.clone());
                    conflict = Some(name.as_str());
                }
            }
        }
        out
    }

    /// Every installed `(name, arch, version)`, sorted by name and arch.
    pub fn entries(&self) -> impl Iterator<Item = (&str, &str, &str)> {
        self.installed
            .iter()
            .map(|((n, a), v)| (n.as_str(), a.as_str(), v.as_str()))
    }

    /// The installed version of `name` for architecture `arch`.
    pub fn installed_arch(&self, name: &str, arch: &str) -> Option<&str> {
        self.installed
            .get(&(name.to_string(), arch.to_string()))
            .map(String::as_str)
    }

    /// The source of the installed `name` for architecture `arch`, from
    /// its dpkg status entry only (`None` when it is not installed). The
    /// `Source` field is `name` or `name (version)` (Debian Policy 5.6.1,
    /// deb-control(5)); when it is absent the source is the binary name,
    /// and when it gives no version the source version is the binary
    /// version. A field that is present but cannot be read gives
    /// [`SourceState::Unknown`].
    ///
    /// Written from Debian Policy 5.6.1 and 5.6.12, deb-control(5) and
    /// dpkg-query(1) only; no dpkg source was read.
    pub fn source_arch(&self, name: &str, arch: &str) -> Option<SourceState<'_>> {
        let key = (name.to_string(), arch.to_string());
        let (key, version) = self.installed.get_key_value(&key)?;
        Some(self.source_of(key, version))
    }

    /// Every installed `(name, arch)` with its source
    /// ([`Db::source_arch`]), sorted by name and arch.
    pub fn sources(&self) -> impl Iterator<Item = (&str, &str, SourceState<'_>)> {
        self.installed
            .iter()
            .map(|(key, version)| (key.0.as_str(), key.1.as_str(), self.source_of(key, version)))
    }

    /// Number of installed `(name, arch)` entries whose source is
    /// [`SourceState::Unknown`].
    pub fn unknown_sources(&self) -> usize {
        self.sources
            .values()
            .filter(|s| **s == KeptSource::Unknown)
            .count()
    }

    fn source_of<'a>(&'a self, key: &'a (String, String), version: &'a str) -> SourceState<'a> {
        match self.sources.get(key) {
            None => SourceState::Known(SourceOf {
                name: key.0.as_str(),
                version,
            }),
            Some(KeptSource::Given(source, source_version)) => SourceState::Known(SourceOf {
                name: source.as_str(),
                version: source_version.as_deref().unwrap_or(version),
            }),
            Some(KeptSource::Unknown) => SourceState::Unknown,
        }
    }

    /// Number of entries that dpkg left part-way in an earlier run: their
    /// package status is `half-installed`, `unpacked`, `half-configured`,
    /// `triggers-awaited` or `triggers-pending`, or their error flag is
    /// `reinstreq` (each entry counted once). These are the states and the
    /// flag that dpkg(1) describes as a package whose installation,
    /// configuration or trigger processing has not finished, or that must
    /// be reinstalled; `dpkg --audit` (dpkg(1)) lists such packages.
    ///
    /// Written from the "Package states" and "Package flags" lists of
    /// dpkg(1) and the `Status` field of dpkg-query(1) and the Debian
    /// Policy Manual only; no dpkg source was read.
    pub fn interrupted_count(&self) -> usize {
        self.interrupted
    }

    /// Every entry whose package state is part-way ([`PartwayState`]),
    /// sorted by name, architecture, version and state. These entries are
    /// not installed ([`Db::installed`] answers `None` for them unless
    /// another entry of the name is installed), so this is where a
    /// package that dpkg left half-configured, for example, can be seen.
    /// An entry whose state is finished is never here, even with the flag
    /// `reinstreq` (it is still counted by [`Db::interrupted_count`]).
    pub fn partway(&self) -> impl Iterator<Item = Partway<'_>> {
        self.partway.iter().map(|p| Partway {
            name: p.name.as_str(),
            arch: p.arch.as_deref(),
            version: p.version.as_deref(),
            state: p.state,
            reinstreq: p.reinstreq,
        })
    }

    /// The part-way entries of `name` ([`Db::partway`]), any architecture.
    pub fn partway_of<'a>(&'a self, name: &'a str) -> impl Iterator<Item = Partway<'a>> + 'a {
        self.partway().filter(move |p| p.name == name)
    }

    /// Number of installed `(name, arch)` entries.
    pub fn installed_count(&self) -> usize {
        self.installed.len()
    }

    /// The inventory hash: `sha256:` and 64 lowercase hex digits (see the
    /// crate documentation for what is hashed).
    pub fn inventory_hash(&self) -> String {
        use std::fmt::Write;
        let mut h = Sha256::new();
        for ((name, arch), version) in &self.installed {
            h.update(name.as_bytes());
            h.update(b"\t");
            h.update(arch.as_bytes());
            h.update(b"\t");
            h.update(version.as_bytes());
            h.update(b"\n");
        }
        let digest = h.finalize();
        let mut out = String::with_capacity(7 + 64);
        out.push_str("sha256:");
        for b in digest {
            let _ = write!(out, "{b:02x}");
        }
        out
    }
}

/// Installed packages by name; see [`Db::by_name`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ByName {
    /// Name to version, for names with one installed version.
    pub installed: BTreeMap<String, String>,
    /// Names installed for several architectures with different versions,
    /// sorted.
    pub ambiguous: Vec<String>,
}

/// Which kept field a line belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kept {
    Package,
    Architecture,
    Version,
    Status,
}

fn kept(field: &[u8]) -> Option<Kept> {
    // dpkg compares field names without regard to ASCII case.
    [
        ("Package", Kept::Package),
        ("Architecture", Kept::Architecture),
        ("Version", Kept::Version),
        ("Status", Kept::Status),
    ]
    .iter()
    .find(|(n, _)| n.as_bytes().eq_ignore_ascii_case(field))
    .map(|(_, k)| *k)
}

/// A field name: printable ASCII without `:`, not starting with `#` or `-`.
fn field_name_ok(b: &[u8]) -> bool {
    !b.is_empty()
        && b[0] != b'#'
        && b[0] != b'-'
        && b.iter().all(|&c| (0x21..=0x7e).contains(&c) && c != b':')
}

/// Lowercase ASCII letters, digits and `-`, 1 to [`MAX_ARCH_LEN`] bytes.
fn arch_ok(arch: &str) -> bool {
    !arch.is_empty()
        && arch.len() <= MAX_ARCH_LEN
        && arch
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// The parts of `Status: want flag status` that are used.
struct Status {
    hold: bool,
    installed: bool,
    /// Left part-way by dpkg (see [`Db::interrupted_count`]).
    interrupted: bool,
    /// The package state, when it is a part-way one.
    partway: Option<PartwayState>,
    /// The flag is `reinstreq`.
    reinstreq: bool,
}

fn parse_status(s: &str) -> Result<Status, Error> {
    let mut words = s.split([' ', '\t']).filter(|w| !w.is_empty());
    let (Some(want), Some(flag), Some(state), None) =
        (words.next(), words.next(), words.next(), words.next())
    else {
        return err("bad_status");
    };
    let want_ok = matches!(want, "unknown" | "install" | "hold" | "deinstall" | "purge");
    let flag_ok = matches!(flag, "ok" | "reinstreq");
    let state_ok = matches!(
        state,
        "not-installed"
            | "config-files"
            | "half-installed"
            | "unpacked"
            | "half-configured"
            | "triggers-awaited"
            | "triggers-pending"
            | "installed"
    );
    if !(want_ok && flag_ok && state_ok) {
        return err("bad_status");
    }
    let partway = PartwayState::from_word(state);
    let reinstreq = flag == "reinstreq";
    Ok(Status {
        hold: want == "hold",
        installed: state == "installed",
        interrupted: reinstreq || partway.is_some(),
        partway,
        reinstreq,
    })
}

/// The `Source` lines of the stanza being read, not yet checked.
#[derive(Default)]
enum RawSource<'a> {
    #[default]
    Absent,
    /// One line, at most [`MAX_FIELD_LEN`] bytes after trimming.
    Line(&'a [u8]),
    /// Twice, too long, or with continuation lines.
    Bad,
}

/// The kept fields of the stanza being read.
#[derive(Default)]
struct Stanza<'a> {
    package: Option<&'a str>,
    architecture: Option<&'a str>,
    version: Option<&'a str>,
    status: Option<&'a str>,
    source: RawSource<'a>,
}

impl<'a> Stanza<'a> {
    fn slot(&mut self, k: Kept) -> &mut Option<&'a str> {
        match k {
            Kept::Package => &mut self.package,
            Kept::Architecture => &mut self.architecture,
            Kept::Version => &mut self.version,
            Kept::Status => &mut self.status,
        }
    }

    fn finish(self, db: &mut Db) -> Result<(), Error> {
        let Some(name) = self.package else {
            return err("missing_package");
        };
        let Some(status) = self.status else {
            return err("missing_status");
        };
        if pezate_pkgver::check_name(Format::Deb, name).is_err() {
            return err("bad_name");
        }
        let status = parse_status(status)?;
        if let Some(a) = self.architecture {
            if !arch_ok(a) {
                return err("bad_arch");
            }
        }
        if let Some(v) = self.version {
            if deb::parse(v).is_err() {
                return err("bad_version");
            }
        }
        if status.installed {
            let Some(arch) = self.architecture else {
                return err("missing_arch");
            };
            let Some(version) = self.version else {
                return err("missing_version");
            };
            let key = (name.to_string(), arch.to_string());
            if db.installed.contains_key(&key) {
                return err("duplicate_package");
            }
            let source = match self.source {
                RawSource::Absent => None,
                RawSource::Line(v) => Some(
                    std::str::from_utf8(v)
                        .ok()
                        .and_then(parse_source)
                        .map_or(KeptSource::Unknown, |(n, v)| {
                            KeptSource::Given(n.to_string(), v.map(str::to_string))
                        }),
                ),
                RawSource::Bad => Some(KeptSource::Unknown),
            };
            if let Some(source) = source {
                db.sources.insert(key.clone(), source);
            }
            db.installed.insert(key, version.to_string());
        }
        if status.hold {
            db.held.insert(name.to_string());
        }
        if status.interrupted {
            db.interrupted = db.interrupted.saturating_add(1);
        }
        db.records.insert(
            (name.to_string(), self.architecture.map(str::to_string)),
            status.partway,
        );
        if let Some(state) = status.partway {
            db.partway.push(KeptPartway {
                name: name.to_string(),
                arch: self.architecture.map(str::to_string),
                version: self.version.map(str::to_string),
                state,
                reinstreq: status.reinstreq,
            });
        }
        Ok(())
    }
}

/// Split a `Source` value, `name` or `name (version)` with one space
/// before the parenthesis (Debian Policy 5.6.1), into the name and the
/// version. The name must be a valid package name (Policy 5.6.1) and the
/// version a valid version (Policy 5.6.12); anything else, text after the
/// closing parenthesis included, gives `None`.
fn parse_source(value: &str) -> Option<(&str, Option<&str>)> {
    let (name, version) = match value.split_once(' ') {
        None => (value, None),
        Some((n, rest)) => {
            let v = rest.strip_prefix('(')?.strip_suffix(')')?;
            deb::parse(v).ok()?;
            (n, Some(v))
        }
    };
    pezate_pkgver::check_name(Format::Deb, name).ok()?;
    Some((name, version))
}

/// Whether `field` is `Source`, without regard to ASCII case.
fn is_source(field: &[u8]) -> bool {
    field.eq_ignore_ascii_case(b"Source")
}

/// How many records dpkg's updates journal holds: every entry of the
/// `updates/` directory in dpkg's admin directory (next to the status
/// file) but `.` and `..`, given as `names`. dpkg records each change
/// there before it merges it into the status file, so while one is
/// left the status file alone is out of date (dpkg(1)). The same rule
/// as the diff backup helper's `dpkg_updates_pending`: any entry
/// counts, whatever its name. Reading the directory is the caller's.
///
/// Written from dpkg(1) and the Debian Policy Manual only; no dpkg
/// source was read.
pub fn updates_pending<'a, I>(names: I) -> usize
where
    I: IntoIterator<Item = &'a [u8]>,
{
    names
        .into_iter()
        .filter(|n| *n != b".".as_slice() && *n != b"..".as_slice())
        .count()
}

/// The package states of dpkg's database with the records of its updates
/// journal laid on top: the status file first, then each file of the
/// `updates/` directory in its numeric order, each parsed by
/// [`parse_dpkg_status`] as the status file is. A record replaces the
/// earlier one with the same `Package` and `Architecture` (an entry
/// without `Architecture` is its own key).
///
/// dpkg(1) (FILES, `--admindir`) and dpkg-query(1) (FILES) name the
/// status file only; that a file of the journal holds records of the
/// status file's format, and that they apply in the numeric order of
/// their names, is taken from the triggers spec shipped with dpkg
/// (`spec/triggers.txt`, "Processing": Status changes are "moved to
/// updates") and is still to be confirmed on a real machine. So this
/// view only gives the state reported after an apply; nothing else may
/// read it. Reading and checking the files is the caller's.
///
/// Written from dpkg(1), dpkg-query(1) and dpkg's triggers spec only;
/// no dpkg source was read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JournalView {
    records: BTreeMap<(String, Option<String>), Option<PartwayState>>,
}

impl JournalView {
    /// The view of the status file alone.
    pub fn new(status: &Db) -> JournalView {
        JournalView {
            records: status.records.clone(),
        }
    }

    /// Lay the records of one journal file (parsed by
    /// [`parse_dpkg_status`]) on top: each replaces the record with the
    /// same `Package` and `Architecture`.
    pub fn lay(&mut self, journal: &Db) {
        for (key, state) in &journal.records {
            self.records.insert(key.clone(), *state);
        }
    }

    /// Every name with a part-way record, with the least finished state
    /// ([`PartwayState::ALL`] order) among its records, sorted by name.
    pub fn partway_by_name(&self) -> BTreeMap<String, PartwayState> {
        let mut out: BTreeMap<String, PartwayState> = BTreeMap::new();
        for ((name, _), state) in &self.records {
            let Some(state) = *state else { continue };
            out.entry(name.clone())
                .and_modify(|s| *s = (*s).min(state))
                .or_insert(state);
        }
        out
    }
}

/// Parse the contents of a dpkg status file.
///
/// Stanzas are separated by empty lines. Each field is `Name: value`;
/// lines starting with a space or tab continue the previous field and are
/// accepted for fields that are not kept. A kept field must be on one line
/// and its value must be UTF-8 (`not_utf8`); the bytes of other fields are
/// not looked at beyond the line structure. `Source` is not a kept field
/// in this sense: on an installed entry, a `Source` that is not one line
/// of at most [`MAX_FIELD_LEN`] bytes of UTF-8, appears twice, or is not
/// `name` or `name (version)` makes that entry's source unknown, and on
/// other entries it is not looked at.
pub fn parse_dpkg_status(bytes: &[u8]) -> Result<Db, Error> {
    if bytes.len() > MAX_INPUT {
        return err("too_large");
    }
    let mut db = Db::default();
    let mut stanzas = 0usize;
    let mut cur: Option<Stanza<'_>> = None;
    // Whether the previous line was (part of) a field that is not kept, so
    // that a continuation line is allowed.
    let mut in_unkept = false;
    // The previous field line was a kept field.
    let mut in_kept = false;
    // The previous field line was `Source` (also counted in `in_unkept`).
    let mut in_source = false;

    for line in bytes.split(|&b| b == b'\n') {
        if line.is_empty() {
            if let Some(s) = cur.take() {
                s.finish(&mut db)?;
            }
            in_unkept = false;
            in_kept = false;
            in_source = false;
            continue;
        }
        if line[0] == b' ' || line[0] == b'\t' {
            if in_kept {
                return err("multiline_field");
            }
            if !in_unkept {
                return err("bad_line");
            }
            if in_source {
                if let Some(s) = cur.as_mut() {
                    s.source = RawSource::Bad;
                }
            }
            continue;
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            return err("bad_line");
        };
        let (field, value) = (&line[..colon], &line[colon + 1..]);
        if !field_name_ok(field) {
            return err("bad_line");
        }
        let stanza = match cur.as_mut() {
            Some(s) => s,
            None => {
                stanzas += 1;
                if stanzas > MAX_STANZAS {
                    return err("too_many_stanzas");
                }
                cur.insert(Stanza::default())
            }
        };
        in_source = is_source(field);
        if in_source {
            let value = trim_blanks(value);
            stanza.source = match stanza.source {
                RawSource::Absent if value.len() <= MAX_FIELD_LEN => RawSource::Line(value),
                _ => RawSource::Bad,
            };
        }
        match kept(field) {
            None => {
                in_unkept = true;
                in_kept = false;
            }
            Some(k) => {
                in_unkept = false;
                in_kept = true;
                let value = trim_blanks(value);
                if value.len() > MAX_FIELD_LEN {
                    return err("field_too_long");
                }
                let Ok(value) = std::str::from_utf8(value) else {
                    return err("not_utf8");
                };
                let slot = stanza.slot(k);
                if slot.is_some() {
                    return err("duplicate_field");
                }
                *slot = Some(value);
            }
        }
    }
    if let Some(s) = cur.take() {
        s.finish(&mut db)?;
    }
    db.partway.sort();
    Ok(db)
}

/// `b` without leading and trailing spaces and tabs.
fn trim_blanks(mut b: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = b {
        b = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = b {
        b = rest;
    }
    b
}

#[cfg(test)]
mod tests;

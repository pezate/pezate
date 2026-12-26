// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Telling a locally rebuilt package (a "custom package") from the
//! official build, measured by the executor itself while resolving.
//!
//! No network and nothing from the planner: only apt's lists, dpkg's
//! database and the installed files are read. For every package the
//! transaction upgrades, [`CustomCheck::annotate`] fills in the resolved
//! [`Change`]'s facts ([`pezate_exec::origin`]); the marks follow from
//! them in [`pezate_exec::marks`].
//!
//! # Where the installed version came from
//!
//! - The lists are `/var/lib/apt/lists/<prefix>InRelease` and
//!   `<prefix><component>_binary-<arch>_Packages`, where `<prefix>` is
//!   what apt makes of the repository URI and suite
//!   ([`pezate_pkgdb::apt::list_prefix`]). A repository is told by this
//!   prefix, never by the `Origin` or `Label` a release file declares
//!   (anyone can write those).
//! - A list is trusted only when it is a regular file owned by root and
//!   not writable by group or others, and when its size and SHA-256 are
//!   the ones its `InRelease` lists. The signature of `InRelease` is not
//!   checked again: apt checked it before putting the file there, and only
//!   root can write there. A `Packages` list whose hash differs from its
//!   `InRelease` refuses the whole resolution (`apt_lists_inconsistent`:
//!   apt is updating, or the lists are broken; a person looks). A list
//!   that is missing, untrusted, compressed or unreadable is not used.
//! - The official repositories are the configured prefixes, or by
//!   default the sources the OS installed ([`default_official`]). The
//!   same set is meant for the automatic-approval gate when it exists.
//! - A repository is official only when its prefix is one of these and
//!   its release file is signed: an `InRelease` in the clearsigned form,
//!   or a `Release` with a trusted `Release.gpg` beside it. A source apt
//!   was told to trust unsigned (`[trusted=yes]`) is never official, for
//!   the verdicts and the pins alike.
//! - Verdicts: found in a verified official list: `archive`; no verified
//!   official list for the package's architecture: `unknown` (marked);
//!   found only in other verified lists: `other_repository`; found in no
//!   verified list while a `Packages` file of a repository that is not
//!   official was not read as a verified list: `unknown` (marked, see
//!   below); found nowhere but in the ledger: `seen_before`; otherwise
//!   `not_in_repository`.
//! - `not_in_repository` is not marked, so it must not hide a version
//!   that a configured source offers. A `Packages` file in the lists
//!   directory (any name containing `_Packages`: plain, compressed or
//!   partial) that was not read as a verified list may hold the installed
//!   version unseen: it is compressed, its release file is missing,
//!   untrusted or unreadable or does not name it, or the file itself is
//!   untrusted or does not parse. Such a file counts as official only
//!   when the longest release-file prefix its name starts with is that of
//!   an official, signed repository; in every other case (no release
//!   file was read for it at all, too) it counts as not official
//!   ([`Lists::unread_other`]).
//!
//! # The ledger of versions seen
//!
//! An old official version leaves the archive when a newer one replaces
//! it, and then looks like a local build. To tell the two apart, every
//! resolution records, in the executor's state directory, the
//! `(name, arch, version, list)` of installed (and target) versions found
//! in verified official lists. Only versions seen in such a list are
//! recorded, never an installed version as such, so a hand-installed
//! build never enters it. A ledger that cannot be read is treated as
//! absent (more marks, never fewer). It only applies when the version is
//! found in no list at all.
//!
//! Before only signed lists were recorded, versions seen in unsigned
//! repositories under an official prefix could enter the ledger too.
//! Those entries are not used: the ledger's format header was raised, an
//! older ledger reads as absent, and the next write replaces it.
//!
//! # Installed files against `md5sums`
//!
//! The files listed in `/var/lib/dpkg/info/<name>[:<arch>].md5sums`,
//! except configuration files (`conffiles`, which dpkg asks about
//! itself), are read and compared. A changed file gives `changed`; a
//! missing file and a file the executor cannot read (or that is no longer
//! a regular file) are counted but do not mark on their own. More than
//! [`MAX_FILES_PER_PACKAGE`] files, or more than [`MAX_BYTES_PER_PLAN`]
//! bytes read for one resolution, gives `unknown` (marked).
//!
//! The reading, opening and comparing are
//! [`pezate_pkgverify::check_package`], the same function the discovery
//! scanner calls, so that the two cannot drift apart.
//!
//! The same function counts the package's configuration files from
//! `<name>[:<arch>].conffiles` and keeps the first [`MAX_FIRST`]: only
//! that list is read, never the files. They are shown on the approval
//! screen (the upgrade may ask about, or replace, an edited one) and are
//! never marked.
//!
//! A path is opened under the root without following any link, with one
//! exception: the merged-`/usr` links at the top ([`MERGED_USR`], such as
//! `/lib`) are resolved first, and only when the link reads exactly
//! `usr/<same name>`. The rest is opened with `openat2` and
//! `RESOLVE_NO_SYMLINKS`, or, where the kernel lacks `openat2` or a
//! sandbox refuses it (`ENOSYS`, `EPERM`), one component at a time with
//! `openat` and `O_NOFOLLOW` ([`pezate_safe_open::walk`]). A link anywhere
//! else in the path makes the file unreadable (counted, not marked), as
//! does a link at the last component. Files are opened with `O_NONBLOCK`
//! so that a FIFO does not block. The files opened by the walk are
//! counted (`walked`) and shown, so that a weaker kernel path is visible.
//!
//! # Pins
//!
//! The records of `/etc/apt/preferences` and `/etc/apt/preferences.d/*`
//! are read ([`pezate_pkgdb::apt::parse_preferences`], written from
//! apt_preferences(5)). A resolution that changes a package named in a
//! `Package:` field is refused (`pinned_package_in_transaction`, like a
//! hold).
//!
//! A record whose `Package:` is a pattern (`*`, a glob, `/regex/`,
//! `src:`) may pin any package, so it marks the whole resolution
//! (`pins_by_pattern`) when it is *counted*. It is counted when:
//!
//! - its file cannot be trusted or read (as for the lists: root's,
//!   not writable by group or others, not a link), or the record is not
//!   understood, or its `Pin:` is anything but `release` with the keys
//!   `o`, `l`, `a`, `n` and `c` and plain values, or `origin` with one
//!   plain host name (see below);
//! - what the release files in the lists say is not fully known: the
//!   lists directory cannot be read, a release file there cannot be
//!   trusted, read or parsed, or a `Packages` list has no release file;
//! - a repository the selector matches is not official. Units are one
//!   release file with each of its components. Official is the same
//!   prefix rule as for origins, and a release file without a signature
//!   (a `Release` with no trusted `Release.gpg` beside it, as apt keeps
//!   for a `[trusted=yes]` source, or an `InRelease` that does not begin
//!   with the clearsigned header line) is never official. Matching is broad
//!   (no case, `a=` against `Suite` and `Archive`), and the `Origin`
//!   or `Label` a release file declares only decides the match, never
//!   whether it is official;
//! - the repositories it matches are all official, but its priority is
//!   below 500 or 1000 and above: it keeps official versions out, or
//!   forces a downgrade.
//!
//! A `Pin: origin <host>` record ([`origin_counted`]) is not counted only
//! when all of these hold, and is counted in every other case:
//!
//! - `Package:` is exactly `*`, the pin is one plain host name, and the
//!   priority is negative. By apt_preferences(5) such a record only keeps
//!   the versions that host offers from being installed;
//! - no package of the transaction has its target version in a list of
//!   that host, and that is known: every target is found in some verified
//!   list, the lists directory and its release files are fully known, and
//!   every `Packages` file there whose name starts with that host (or
//!   with no host that can be read) was read as a verified list. Then
//!   following the pin or not gives the same transaction;
//! - the host is compared byte for byte. A source URI or a list file name
//!   that names the same host in another case, with a port, a user part
//!   or a final `.` makes the record counted, because the man page does
//!   not say how apt compares those; so does a sources file that cannot
//!   be trusted or read, a `sources.list.d` whose presence cannot be
//!   told, and a URI there whose site cannot be read: any scheme but
//!   `http`, `https`, `tor+http`, `tor+https` and `ftp` (the site is
//!   the host written) and `file`, `copy` and `cdrom` (no site). By
//!   sources.list(5) a `mirror` or `mirror+file` URI names a list of
//!   servers, not the server, and another scheme is not known here;
//! - a local archive has the empty site, which apt_preferences(5)
//!   selects with `Pin: origin ""`. A pin on a host name is never empty,
//!   so a list whose name starts with no host (a `file:` source) is
//!   another site's: its targets and its unread `Packages` files do not
//!   count the record. A pin written `origin ""` is not of the shape
//!   above and is counted (`unknown_pin`).
//!
//! The name and the path of the preferences file play no part.
//!
//! A `release` selector that matches no repository selects nothing and
//! is not counted, whatever its priority. When pins are counted, one fixed line
//! goes to stderr (the journal): the counted files and a reason word for
//! each ([`pins_line`]).
//!
//! TODO(vm): whether PackageKit's apt backend follows pins is not yet
//! confirmed on a VM. If it does, a pin that only keeps an older version
//! never reaches a transaction, and this refusal may be relaxed after
//! review; until then the refusal is the safe side.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use pezate_exec::origin::{FilesCheck, FilesKind, Origin, OriginKind, MAX_FIRST, MAX_REPOS};
use pezate_exec::{Change, HostError, Resolution};
use pezate_pkgdb::apt;
use pezate_pkgdb::Db;
use pezate_pkgverify::{read_trusted, ReadErr, Verdict};

use crate::state::StateFile;

/// The top-level names that merged-`/usr` systems make links to
/// `usr/<same name>` ([`pezate_pkgverify::MERGED_USR`]).
pub use pezate_pkgverify::MERGED_USR;

/// Most files of one package compared with `md5sums`.
pub const MAX_FILES_PER_PACKAGE: usize = 20_000;
/// Most bytes of installed files read for one resolution (1 GiB).
pub const MAX_BYTES_PER_PLAN: u64 = 1024 * 1024 * 1024;
/// Most entries in the lists directory looked at.
pub const MAX_LIST_FILES: usize = 10_000;
/// Name of the ledger in the executor's state directory.
pub const LEDGER_NAME: &str = "seen-versions";

fn no(code: &'static str) -> HostError {
    HostError { code }
}

/// Where apt's and dpkg's files are. [`AptPaths::system`] in production;
/// tests point them at a temporary directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AptPaths {
    /// `/var/lib/apt/lists`.
    pub lists: PathBuf,
    /// `/var/lib/dpkg/info`.
    pub dpkg_info: PathBuf,
    /// Where the paths in `md5sums` are relative to: `/`.
    pub root: PathBuf,
    /// `/etc/apt/sources.list`.
    pub sources_list: PathBuf,
    /// `/etc/apt/sources.list.d`.
    pub sources_d: PathBuf,
    /// `/etc/apt/preferences`.
    pub preferences: PathBuf,
    /// `/etc/apt/preferences.d`.
    pub preferences_d: PathBuf,
}

impl AptPaths {
    /// The paths on a production machine.
    pub fn system() -> AptPaths {
        AptPaths {
            lists: "/var/lib/apt/lists".into(),
            dpkg_info: "/var/lib/dpkg/info".into(),
            root: "/".into(),
            sources_list: "/etc/apt/sources.list".into(),
            sources_d: "/etc/apt/sources.list.d".into(),
            preferences: "/etc/apt/preferences".into(),
            preferences_d: "/etc/apt/preferences.d".into(),
        }
    }
}

/// The sources files the OS installer writes, in `sources_d`. Other files
/// there were added later (a vendor's or an in-house repository) and are
/// not official by default. Needs confirming on each supported release.
pub const OS_SOURCES: &[&str] = &["debian.sources", "ubuntu.sources"];

/// The settings of the check.
#[derive(Debug, Clone)]
pub struct CustomCheck {
    /// Where the files are.
    pub paths: AptPaths,
    /// Configured official list prefixes; `None` for [`default_official`].
    pub official: Option<Vec<String>>,
    /// Owner of apt's and dpkg's files (root, 0, in production).
    pub owner: u32,
    /// The ledger, in the executor's state directory; `None` for none.
    pub ledger: Option<StateFile>,
    /// [`MAX_FILES_PER_PACKAGE`] in production.
    pub max_files: usize,
    /// [`MAX_BYTES_PER_PLAN`] in production.
    pub max_bytes: u64,
    /// Try `openat2` before the component walk (true in production;
    /// false forces the walk, for tests).
    pub use_openat2: bool,
}

impl CustomCheck {
    /// The production settings: system paths, files owned by root, the
    /// ledger in `state_dir` (owned by `state_owner`).
    pub fn system(official: Option<Vec<String>>, state_dir: &Path, state_owner: u32) -> Self {
        CustomCheck {
            paths: AptPaths::system(),
            official,
            owner: 0,
            ledger: StateFile::new(state_dir, LEDGER_NAME, state_owner).ok(),
            max_files: MAX_FILES_PER_PACKAGE,
            max_bytes: MAX_BYTES_PER_PLAN,
            use_openat2: true,
        }
    }
}

/// File names in a directory (UTF-8 only), sorted; `None` when it cannot
/// be read or holds more than `max` entries.
fn dir_names(dir: &Path, max: usize) -> Option<Vec<String>> {
    let rd = std::fs::read_dir(dir).ok()?;
    let mut out = Vec::new();
    for e in rd {
        let e = e.ok()?;
        if out.len() >= max {
            return None;
        }
        if let Ok(n) = e.file_name().into_string() {
            out.push(n);
        }
    }
    out.sort();
    Some(out)
}

/// Whether nothing is at `dir`: only when looking at it (without
/// following a link) fails with "not found". Any other failure, such as
/// a parent that cannot be searched, leaves it not known, and the caller
/// goes on to list it, which then fails on the safe side.
fn dir_absent(dir: &Path) -> bool {
    matches!(std::fs::symlink_metadata(dir), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
}

/// The official list prefixes by default: those of the `deb` entries in
/// `sources.list` and the OS's own `.sources` file ([`OS_SOURCES`]).
/// Files not owned by `owner` or writable by others are not used.
pub fn default_official(paths: &AptPaths, owner: u32) -> Vec<String> {
    let mut sources = Vec::new();
    if let Ok(b) = read_trusted(&paths.sources_list, owner, apt::MAX_SMALL) {
        sources.extend(apt::parse_sources_list(&b));
    }
    for name in OS_SOURCES {
        if let Ok(b) = read_trusted(&paths.sources_d.join(name), owner, apt::MAX_SMALL) {
            sources.extend(apt::parse_deb822_sources(&b));
        }
    }
    let mut out: Vec<String> = sources
        .iter()
        .filter_map(|(u, s)| apt::list_prefix(u, s))
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Most counted pin files named on the journal line.
pub const MAX_PIN_FILES_SHOWN: usize = 8;

/// One preferences file read: its name for the journal line, and its
/// pattern records, or the fixed reason it is not known.
#[derive(Debug)]
struct PinFile {
    label: String,
    records: Result<Vec<apt::PinRecord>, &'static str>,
}

/// What apt preferences say.
#[derive(Debug, Default)]
struct PinFiles {
    /// Package names in `Package:` fields.
    names: BTreeSet<String>,
    /// Every file read, in order.
    files: Vec<PinFile>,
}

/// The name of a file in `preferences.d` as the journal line shows it:
/// the name itself when it is short and of plain characters, otherwise
/// `?` (the line never carries arbitrary bytes).
fn pin_label(name: &str) -> String {
    let plain = !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+' | b'~'));
    format!("preferences.d/{}", if plain { name } else { "?" })
}

/// Read apt preferences. A file that exists but cannot be trusted or
/// read, or a `preferences.d` that cannot be listed (or whose presence
/// cannot be told, [`dir_absent`]), is a file not known.
fn read_pins(paths: &AptPaths, owner: u32) -> PinFiles {
    let mut pins = PinFiles::default();
    let one = |p: &Path, label: String, pins: &mut PinFiles| {
        let records = match read_trusted(p, owner, apt::MAX_SMALL) {
            Ok(b) => {
                let prefs = apt::parse_preferences(&b);
                pins.names.extend(prefs.names);
                if prefs.unknown {
                    Err("unknown_file")
                } else {
                    Ok(prefs.records)
                }
            }
            Err(ReadErr::Missing) => return,
            Err(ReadErr::Untrusted) => Err("untrusted_file"),
            Err(ReadErr::Unreadable | ReadErr::TooLarge) => Err("unreadable_file"),
        };
        pins.files.push(PinFile { label, records });
    };
    one(&paths.preferences, "preferences".to_string(), &mut pins);
    if !dir_absent(&paths.preferences_d) {
        match dir_names(&paths.preferences_d, MAX_LIST_FILES) {
            Some(names) => {
                for n in names {
                    let p = paths.preferences_d.join(&n);
                    // apt reads only some names, but every file is read
                    // here: a pin read wrongly errs on the safe side.
                    if std::fs::symlink_metadata(&p).is_ok_and(|m| m.is_dir()) {
                        continue;
                    }
                    one(&p, pin_label(&n), &mut pins);
                }
            }
            None => pins.files.push(PinFile {
                label: "preferences.d".to_string(),
                records: Err("unreadable_dir"),
            }),
        }
    }
    pins
}

/// One repository unit a `Pin: release` selector can match: a release
/// file with one of its components (`None`: it names none).
#[derive(Debug)]
struct Repo {
    info: apt::ReleaseInfo,
    component: Option<String>,
    official: bool,
}

/// What a `Pin: origin` record is judged with: where the transaction's
/// target versions come from, and every place a host is written.
#[derive(Debug, Default)]
struct OriginFacts {
    /// The lists directory was listed.
    listed: bool,
    /// The names of the `Packages` files in the lists directory
    /// (compressed, partial or plain) that were not read as a verified
    /// list.
    unverified: Vec<String>,
    /// The prefixes of every verified list.
    verified: BTreeSet<String>,
    /// The list prefixes holding a target version of the transaction;
    /// `None` when some target is in no verified list.
    targets: Option<BTreeSet<String>>,
    /// The authorities of every URI in the sources files; `None` when a
    /// sources file cannot be trusted or read, or writes a URI whose
    /// site cannot be read ([`source_authorities`]).
    sources: Option<BTreeSet<String>>,
}

/// The authorities of every URI written in `sources.list` and in any
/// file of `sources.list.d` ([`apt::uri_authorities`]), with user parts
/// and ports. Every file there is read, whatever its name (apt reads
/// only some; reading more only counts more). `None` when a file that
/// exists cannot be trusted or read, when the directory cannot be listed
/// or its presence cannot be told ([`dir_absent`]), or when a file
/// writes a URI whose site cannot be read ([`apt::uri_schemes_known`]:
/// `mirror`, `mirror+file` and any scheme not known here).
fn source_authorities(paths: &AptPaths, owner: u32) -> Option<BTreeSet<String>> {
    let mut out = BTreeSet::new();
    let mut one = |p: &Path| -> Option<()> {
        match read_trusted(p, owner, apt::MAX_SMALL) {
            Ok(b) => {
                if !apt::uri_schemes_known(&b) {
                    return None;
                }
                out.extend(apt::uri_authorities(&b)?);
            }
            Err(ReadErr::Missing) => {}
            Err(_) => return None,
        }
        Some(())
    };
    one(&paths.sources_list)?;
    if !dir_absent(&paths.sources_d) {
        for n in dir_names(&paths.sources_d, MAX_LIST_FILES)? {
            let p = paths.sources_d.join(&n);
            if std::fs::symlink_metadata(&p).is_ok_and(|m| m.is_dir()) {
                continue;
            }
            one(&p)?;
        }
    }
    Some(out)
}

/// The pattern pins counted: each file's label with the reason its first
/// counted record is counted. See "Pins" above.
fn pins_counted(
    pins: &PinFiles,
    repos: Option<&[Repo]>,
    origin: &OriginFacts,
) -> Vec<(String, &'static str)> {
    let mut out = Vec::new();
    for f in &pins.files {
        let reason = match &f.records {
            Err(r) => Some(*r),
            Ok(records) => records
                .iter()
                .find_map(|r| record_counted(r, repos, origin)),
        };
        if let Some(r) = reason {
            out.push((f.label.clone(), r));
        }
    }
    out
}

/// Why a `Pin: origin <host>` record is counted, or `None`. See "Pins"
/// above: only a record for every package with a negative priority, on a
/// host that is known to offer no target version of the transaction, is
/// not counted. Every doubt counts it.
fn origin_counted(
    r: &apt::PinRecord,
    host: &str,
    repos: Option<&[Repo]>,
    facts: &OriginFacts,
) -> Option<&'static str> {
    use apt::HostMatch as M;
    if !r.any_package {
        return Some("origin_pin_not_any_package");
    }
    if r.priority >= 0 {
        return Some("origin_pin_not_negative");
    }
    // What the lists say must be fully known.
    if !facts.listed || repos.is_none() {
        return Some("lists_unknown");
    }
    let Some(sources) = &facts.sources else {
        return Some("sources_unknown");
    };
    let Some(targets) = &facts.targets else {
        return Some("origin_pin_in_transaction");
    };
    // The same host written another way anywhere: not known whether apt
    // takes the pin to select it.
    let unclear = |written: &str| apt::origin_host_match(host, written) == M::Unclear;
    if sources
        .iter()
        .any(|a| matches!(apt::origin_host_match(host, a), M::Unclear | M::Unknown))
        || facts
            .unverified
            .iter()
            .chain(&facts.verified)
            .any(|n| unclear(apt::list_name_host(n)))
    {
        return Some("origin_pin_host_unclear");
    }
    // A list of that host (or of a host that cannot be read) is "its".
    // A list with no host at all (a local archive) is not: see "Pins".
    let its = |name: &str| {
        matches!(
            apt::origin_host_match(host, apt::list_name_host(name)),
            M::Same | M::Unknown
        )
    };
    // One of its lists was not read: it may offer a target unseen. One
    // that was read holds a target: the pin is about this transaction.
    if facts.unverified.iter().any(|n| its(n)) || targets.iter().any(|p| its(p)) {
        return Some("origin_pin_in_transaction");
    }
    None
}

/// Why one pattern record is counted, or `None`.
fn record_counted(
    r: &apt::PinRecord,
    repos: Option<&[Repo]>,
    origin: &OriginFacts,
) -> Option<&'static str> {
    if let apt::Selector::Origin(host) = &r.selector {
        return origin_counted(r, host, repos, origin);
    }
    let apt::Selector::Release(terms) = &r.selector else {
        return Some("unknown_pin");
    };
    let Some(repos) = repos else {
        return Some("lists_unknown");
    };
    let mut matched = repos
        .iter()
        .filter(|u| apt::release_selector_matches(terms, &u.info, u.component.as_deref()))
        .peekable();
    // Nothing matched: the pin selects nothing, whatever its priority.
    matched.peek()?;
    if matched.any(|u| !u.official) {
        return Some("not_official");
    }
    if r.priority < 500 || r.priority >= 1000 {
        return Some("priority_out_of_range");
    }
    None
}

/// The journal line for counted pins: fixed text, labels from
/// [`pin_label`] and fixed reason words only. `None` when nothing is
/// counted.
pub(crate) fn pins_line(counted: &[(String, &'static str)]) -> Option<String> {
    if counted.is_empty() {
        return None;
    }
    let shown: Vec<String> = counted
        .iter()
        .take(MAX_PIN_FILES_SHOWN)
        .map(|(l, r)| format!("{l}:{r}"))
        .collect();
    let mut line = format!(
        "<5>pezated-exec pattern_pins_counted files={}",
        shown.join(",")
    );
    if counted.len() > MAX_PIN_FILES_SHOWN {
        line.push_str(&format!(" more={}", counted.len() - MAX_PIN_FILES_SHOWN));
    }
    Some(line)
}

/// What the verified lists hold for the packages asked about.
#[derive(Debug, Default)]
struct Lists {
    /// `(name, version)` to `(arch, list prefix)` of every verified list
    /// entry kept.
    found: BTreeMap<(String, String), BTreeSet<(String, String)>>,
    /// Architectures for which a verified official `Packages` list was
    /// read.
    official_archs: BTreeSet<String>,
    /// The list prefixes that are official and whose release file is
    /// signed ([`official_signed`]): the only ones a verdict calls
    /// official.
    official: BTreeSet<String>,
    /// Every repository unit of the release files, for the pins; `None`
    /// when what they say is not fully known.
    repos: Option<Vec<Repo>>,
    /// The lists directory was listed.
    listed: bool,
    /// The names of the `Packages` files there (any name containing
    /// `_Packages`: plain, compressed or partial) that were not read as a
    /// verified list.
    unverified: Vec<String>,
    /// The prefixes of the lists that were read as verified.
    verified: BTreeSet<String>,
    /// A `Packages` file in the lists directory (any name containing
    /// `_Packages`: plain, compressed or partial) was not read as a
    /// verified list and is not of an official, signed repository
    /// ([`unread_is_official`]): a configured source that is not official
    /// may offer versions that were not seen.
    unread_other: bool,
}

/// Whether the `Packages` file `name`, which was not read as a verified
/// list, is of an official repository: the longest prefix of a release
/// file that was read and that the name starts with (the choice the
/// verified lists are read with) is one of `signed`, the official and
/// signed prefixes ([`official_signed`]). A name no release file covers,
/// or whose release file is not official, not signed, or could not be
/// trusted, read or parsed, is not: what cannot be attributed counts as
/// not official.
fn unread_is_official<T>(
    name: &str,
    releases: &BTreeMap<String, T>,
    signed: &BTreeSet<String>,
) -> bool {
    releases
        .keys()
        .filter(|p| name.starts_with(p.as_str()))
        .max_by_key(|p| p.len())
        .is_some_and(|p| signed.contains(p))
}

fn is_official(prefix: &str, official: &[String]) -> bool {
    official.iter().any(|o| prefix.starts_with(o.as_str()))
}

/// A trusted `<prefix>Release.gpg` beside a `<prefix>Release`: the
/// release file was signed. apt keeps a `Release` without one for a
/// source it was told to trust unsigned (`[trusted=yes]`).
fn signature_beside(c: &CustomCheck, prefix: &str) -> bool {
    read_trusted(
        &c.paths.lists.join(format!("{prefix}Release.gpg")),
        c.owner,
        apt::MAX_SMALL,
    )
    .is_ok()
}

/// Whether the release file `bytes`, read from `<prefix><suffix>`, is
/// that of an official repository: the prefix is a configured official
/// one and the file is signed. An `InRelease` is signed only in the
/// clearsigned form (apt's lists keep no signature beside it); a
/// `Release` only with a trusted `Release.gpg` beside it. The one rule
/// for both the pins and the origin verdicts.
fn official_signed(
    c: &CustomCheck,
    official: &[String],
    prefix: &str,
    suffix: &str,
    bytes: &[u8],
) -> bool {
    is_official(prefix, official)
        && if suffix == "InRelease" {
            apt::is_clearsigned(bytes)
        } else {
            signature_beside(c, prefix)
        }
}

/// The repository units of one release file: one per component, or one
/// with no component when it names none.
fn push_units(out: &mut Vec<Repo>, info: apt::ReleaseInfo, official: bool) {
    if info.components.is_empty() {
        out.push(Repo {
            info,
            component: None,
            official,
        });
        return;
    }
    for component in info.components.clone() {
        out.push(Repo {
            info: info.clone(),
            component: Some(component),
            official,
        });
    }
}

/// Read the verified lists, keeping the entries whose `(name, version)`
/// is in `wanted`.
fn read_lists(
    c: &CustomCheck,
    official: &[String],
    wanted: &BTreeMap<String, BTreeSet<String>>,
) -> Result<Lists, HostError> {
    let mut lists = Lists::default();
    let Some(names) = dir_names(&c.paths.lists, MAX_LIST_FILES) else {
        return Ok(lists);
    };
    lists.listed = true;
    let mut read_names: BTreeSet<&str> = BTreeSet::new();
    // Release files by prefix; InRelease preferred over Release.
    let mut releases: BTreeMap<String, BTreeMap<String, apt::ReleaseEntry>> = BTreeMap::new();
    // For the pins: every release file must be known.
    let mut repos: Option<Vec<Repo>> = Some(Vec::new());
    let mut infos: BTreeSet<String> = BTreeSet::new();
    for suffix in ["InRelease", "Release"] {
        for n in &names {
            if suffix == "Release" && n.ends_with("InRelease") {
                continue;
            }
            let Some(prefix) = n.strip_suffix(suffix) else {
                continue;
            };
            if !prefix.ends_with('_') {
                repos = None;
                continue;
            }
            let read = read_trusted(&c.paths.lists.join(n), c.owner, apt::MAX_RELEASE);
            // Decided once per release file, for the pins and the verdicts.
            let off_once = std::cell::OnceCell::new();
            let off = || {
                *off_once.get_or_init(|| {
                    read.as_deref()
                        .is_ok_and(|b| official_signed(c, official, prefix, suffix, b))
                })
            };
            if infos.contains(prefix) {
                // apt uses the InRelease; a Release beside it that cannot
                // be read still leaves the lists not fully known.
                if read.is_err() {
                    repos = None;
                }
            } else {
                match read.as_deref().map(apt::parse_release_info) {
                    Ok(Ok(info)) => {
                        infos.insert(prefix.to_string());
                        if let Some(v) = repos.as_mut() {
                            push_units(v, info, off());
                        }
                    }
                    _ => repos = None,
                }
            }
            if releases.contains_key(prefix) {
                continue;
            }
            let Ok(b) = read.as_deref() else {
                continue;
            };
            match apt::parse_release(b) {
                Ok(r) => {
                    if off() {
                        lists.official.insert(prefix.to_string());
                    }
                    releases.insert(prefix.to_string(), r);
                }
                Err(_) => repos = None,
            }
        }
    }
    // A `Packages` list (compressed or not) that no release file covers:
    // a repository whose release file is missing.
    if names
        .iter()
        .any(|n| n.contains("_Packages") && !infos.iter().any(|p| n.starts_with(p.as_str())))
    {
        repos = None;
    }
    lists.repos = repos;
    for n in &names {
        if !n.ends_with("_Packages") {
            continue;
        }
        // The longest release prefix the name starts with.
        let Some((prefix, entries)) = releases
            .iter()
            .filter(|(p, _)| n.starts_with(p.as_str()))
            .max_by_key(|(p, _)| p.len())
        else {
            continue;
        };
        let rest = &n[prefix.len()..];
        let Some(entry) = entries
            .iter()
            .find(|(path, _)| path.replace('/', "_") == rest)
            .map(|(_, e)| e)
        else {
            continue;
        };
        let Ok(bytes) = read_trusted(&c.paths.lists.join(n), c.owner, apt::MAX_PACKAGES) else {
            continue;
        };
        if bytes.len() as u64 != entry.size || apt::sha256_hex(&bytes) != entry.sha256 {
            return Err(no("apt_lists_inconsistent"));
        }
        let Ok(kept) = apt::parse_packages(&bytes, |name, _, version| {
            wanted.get(name).is_some_and(|v| v.contains(version))
        }) else {
            continue;
        };
        if lists.official.contains(prefix) {
            if let Some(arch) = apt::packages_arch(rest) {
                lists.official_archs.insert(arch.to_string());
            }
        }
        read_names.insert(n.as_str());
        lists.verified.insert(prefix.clone());
        for e in kept {
            lists
                .found
                .entry((e.name, e.version))
                .or_default()
                .insert((e.arch, prefix.clone()));
        }
    }
    lists.unverified = names
        .iter()
        .filter(|n| n.contains("_Packages") && !read_names.contains(n.as_str()))
        .cloned()
        .collect();
    lists.unread_other = names.iter().any(|n| {
        n.contains("_Packages")
            && !read_names.contains(n.as_str())
            && !unread_is_official(n, &releases, &lists.official)
    });
    Ok(lists)
}

fn arch_matches(list_arch: &str, arch: &str) -> bool {
    list_arch == arch || list_arch == "all" || arch == "all"
}

/// The list prefixes holding `(name, arch, version)`.
fn where_found(lists: &Lists, name: &str, arch: &str, version: &str) -> BTreeSet<String> {
    lists
        .found
        .get(&(name.to_string(), version.to_string()))
        .map(|s| {
            s.iter()
                .filter(|(a, _)| arch_matches(a, arch))
                .map(|(_, p)| p.clone())
                .collect()
        })
        .unwrap_or_default()
}

fn capped(s: &BTreeSet<String>) -> Vec<String> {
    s.iter().take(MAX_REPOS).cloned().collect()
}

fn origin_of(
    c: &Change,
    from: &str,
    lists: &Lists,
    official: &[String],
    ledger: &BTreeSet<apt::Seen>,
) -> Origin {
    let installed_in = where_found(lists, &c.name, &c.arch, from);
    let target_in =
        c.to.as_deref()
            .map(|t| where_found(lists, &c.name, &c.arch, t))
            .unwrap_or_default();
    let covered = if c.arch == "all" {
        !lists.official_archs.is_empty()
    } else {
        lists.official_archs.contains(&c.arch)
    };
    let in_ledger = || {
        ledger.iter().any(|(n, a, v, p)| {
            n == &c.name && arch_matches(a, &c.arch) && v == from && is_official(p, official)
        })
    };
    let kind = if installed_in.iter().any(|p| lists.official.contains(p)) {
        OriginKind::Archive
    } else if !covered {
        OriginKind::Unknown
    } else if !installed_in.is_empty() {
        OriginKind::OtherRepository
    } else if lists.unread_other {
        // In no verified list, but a list of a source that is not
        // official was not read: it may be that source's version. Not
        // measured, so marked; the ledger does not clear it, as it does
        // not clear a version found in such a source.
        OriginKind::Unknown
    } else if in_ledger() {
        OriginKind::SeenBefore
    } else {
        OriginKind::NotInRepository
    };
    // Unknown still lists what was found, if anything; the shapes stay
    // what `check_facts` accepts.
    Origin {
        kind,
        installed_in: capped(&installed_in),
        target_in: capped(&target_in),
    }
}

/// Compare one package's installed files with its `md5sums`, by the
/// function the discovery scanner also uses. `budget` is the bytes still
/// allowed for this resolution.
fn files_of(c: &CustomCheck, name: &str, arch: &str, budget: &mut u64) -> FilesCheck {
    let f = pezate_pkgverify::check_package(&c.verify(), name, arch, budget);
    FilesCheck {
        kind: match f.verdict {
            Verdict::Unchanged => FilesKind::Unchanged,
            Verdict::Changed => FilesKind::Changed,
            Verdict::Unknown => FilesKind::Unknown,
        },
        changed: f.changed,
        missing: f.missing,
        unreadable: f.unreadable,
        walked: f.walked,
        first: f.first,
        conffiles: f.conffiles,
        conffiles_first: f.conffiles_first,
        conffiles_unread: f.conffiles_unread,
        conffiles_unreadable: f.conffiles_unreadable,
    }
}

/// Versions worth keeping from the lists: what is installed (for the
/// ledger too) and the targets.
fn wanted(db: &Db, res: &Resolution) -> BTreeMap<String, BTreeSet<String>> {
    let mut wanted: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (n, _, v) in db.entries() {
        wanted
            .entry(n.to_string())
            .or_default()
            .insert(v.to_string());
    }
    for c in &res.changes {
        for v in [&c.from, &c.to].into_iter().flatten() {
            wanted.entry(c.name.clone()).or_default().insert(v.clone());
        }
    }
    wanted
}

impl CustomCheck {
    /// The settings of the shared md5sums comparison.
    fn verify(&self) -> pezate_pkgverify::Verify<'_> {
        pezate_pkgverify::Verify {
            dpkg_info: &self.paths.dpkg_info,
            root: &self.paths.root,
            owner: self.owner,
            max_files: self.max_files,
            max_first: MAX_FIRST,
            use_openat2: self.use_openat2,
        }
    }

    /// The official list prefixes in use now.
    pub fn official(&self) -> Vec<String> {
        match &self.official {
            Some(v) => v.clone(),
            None => default_official(&self.paths, self.owner),
        }
    }

    fn load_ledger(&self) -> BTreeSet<apt::Seen> {
        self.ledger
            .as_ref()
            .and_then(|l| l.load().ok().flatten())
            .and_then(|b| apt::parse_ledger(&b))
            .unwrap_or_default()
    }

    /// Fill in the facts of every upgrade in `res`, from the installed
    /// packages `db` (read by the caller in the same resolution). Refuses
    /// with `apt_lists_inconsistent` and `pinned_package_in_transaction`.
    pub fn annotate(&self, db: &Db, mut res: Resolution) -> Result<Resolution, HostError> {
        let pins = read_pins(&self.paths, self.owner);
        if res.changes.iter().any(|c| pins.names.contains(&c.name)) {
            return Err(no("pinned_package_in_transaction"));
        }
        let official = self.official();
        let lists = read_lists(self, &official, &wanted(db, &res))?;
        let origin = self.origin_facts(&pins, &lists, &res);
        let counted = pins_counted(&pins, lists.repos.as_deref(), &origin);
        res.pins_by_pattern = !counted.is_empty();
        if let Some(line) = pins_line(&counted) {
            use std::io::Write;
            let _ = writeln!(std::io::stderr(), "{line}");
        }
        let mut ledger = self.load_ledger();
        let mut budget = self.max_bytes;
        for c in &mut res.changes {
            let Some(from) = c.from.clone() else {
                c.origin = None;
                c.files = None;
                continue;
            };
            c.origin = Some(origin_of(c, &from, &lists, &official, &ledger));
            c.files = Some(files_of(self, &c.name, &c.arch, &mut budget));
        }
        self.update_ledger(&mut ledger, db, &res, &lists);
        Ok(res)
    }

    /// The facts a `Pin: origin` record is judged with. The target
    /// versions are looked up in every verified list (not the capped
    /// lists the screen shows); a new package counts, a removal has no
    /// target. The sources files are read only when some record needs
    /// them.
    fn origin_facts(&self, pins: &PinFiles, lists: &Lists, res: &Resolution) -> OriginFacts {
        let needed = pins.files.iter().any(|f| {
            f.records.as_ref().is_ok_and(|rs| {
                rs.iter()
                    .any(|r| matches!(r.selector, apt::Selector::Origin(_)))
            })
        });
        if !needed {
            return OriginFacts::default();
        }
        let mut targets = Some(BTreeSet::new());
        for c in &res.changes {
            let Some(to) = &c.to else {
                continue;
            };
            let found = where_found(lists, &c.name, &c.arch, to);
            match targets.as_mut() {
                Some(t) if !found.is_empty() => t.extend(found),
                _ => targets = None,
            }
        }
        OriginFacts {
            listed: lists.listed,
            unverified: lists.unverified.clone(),
            verified: lists.verified.clone(),
            targets,
            sources: source_authorities(&self.paths, self.owner),
        }
    }

    /// Add what was seen in verified official lists now. A failure to
    /// write is ignored: the ledger only ever removes marks.
    fn update_ledger(
        &self,
        ledger: &mut BTreeSet<apt::Seen>,
        db: &Db,
        res: &Resolution,
        lists: &Lists,
    ) {
        let Some(file) = &self.ledger else {
            return;
        };
        let before = ledger.len();
        let mut seen = |n: &str, a: &str, v: &str| {
            for p in where_found(lists, n, a, v) {
                if lists.official.contains(&p) && ledger.len() < apt::MAX_LEDGER {
                    ledger.insert((n.to_string(), a.to_string(), v.to_string(), p));
                }
            }
        };
        for (n, a, v) in db.entries() {
            seen(n, a, v);
        }
        for c in &res.changes {
            if let Some(t) = &c.to {
                seen(&c.name, &c.arch, t);
            }
        }
        if ledger.len() != before {
            let _ = file.save(&apt::render_ledger(ledger));
        }
    }
}

#[cfg(test)]
#[path = "custom_tests.rs"]
mod tests;

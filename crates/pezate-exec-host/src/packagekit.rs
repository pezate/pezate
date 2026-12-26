// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! PackageKit over D-Bus (`org.freedesktop.PackageKit`): resolving, read-only.
//!
//! Only three kinds of transaction are ever started here: `Resolve`,
//! `UpdatePackages` with the `SIMULATE` flag, and `DownloadPackages` with
//! `store_in_cache` true (for the diff backup: the `.deb` files go to the
//! system package cache, never to a directory this process can write;
//! [`PackageKit::download_to_cache`]). None changes the installed
//! packages. The real update, with the package_ids chosen here, is in
//! [`crate::pk_apply`].
//!
//! In PackageKit 1.2 a simulated transaction needs no polkit authorisation
//! (`pk_transaction_obtain_authorization` returns early for `SIMULATE`), and
//! the APT backend's `installPackages` returns after listing the changes,
//! before any download or dpkg run. Neither is in PackageKit's documented
//! interface: they were confirmed once against the PackageKit 1.2.8 source
//! on 2026-11-22, no code was taken from it, and the VM scenarios are what
//! this file relies on. That source is not read again for this file.
//!
//! As in `systemd.rs`, the system bus is reached at its fixed address and
//! calls go to the unique name owning `org.freedesktop.PackageKit`. Signals
//! are taken only through a match rule naming that unique name and the
//! transaction's object path, and every message is checked again on
//! arrival. Summaries and descriptions are never read.
//!
//! Names verified against `/usr/share/dbus-1/interfaces/
//! org.freedesktop.PackageKit*.xml` (PackageKit 1.2.8): `CreateTransaction`
//! (out `o`), `Resolve(t filter, as packages)`, `UpdatePackages(t
//! transaction_flags, as package_ids)`, signals `Package(u info, s
//! package_id, s summary)`, `Packages(a(uss))`, `ErrorCode(u code, s
//! details)`, `Finished(u exit, u runtime)`, `Destroy()`. Enum values were
//! read from the installed `PackageKitGlib-1.0` typelib.
//! `DownloadPackages(b store_in_cache, as package_ids)` and its `Files(s
//! package_id, as file_list)` signal were read from the same interface
//! file; the signal's paths are not read. `PK_FILTER_ENUM_INSTALLED` is
//! enum value 2 (the order of `PkFilterEnum` in the PackageKit reference
//! documentation: `unknown`, `none`, `installed`, `not-installed`).

use std::collections::BTreeSet;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use dbus::blocking::Connection;
use dbus::channel::{MatchingReceiver, Token};
use dbus::message::{MatchRule, MessageType};
use dbus::strings::{BusName, Interface};
use dbus::{Message, Path};
use pezate_exec::{Change, Resolution};
use pezate_pkgver::{deb, Format};

pub(crate) const NAME: &str = "org.freedesktop.PackageKit";
const SYSTEM_BUS: &str = "unix:path=/run/dbus/system_bus_socket";
pub(crate) const ROOT: &str = "/org/freedesktop/PackageKit";
pub(crate) const TX_IFACE: &str = "org.freedesktop.PackageKit.Transaction";
pub(crate) const DBUS_NAME: &str = "org.freedesktop.DBus";
pub(crate) const DBUS_PATH: &str = "/org/freedesktop/DBus";
/// Timeout for a single method call.
pub(crate) const TIMEOUT: Duration = Duration::from_secs(25);
/// Overall deadline for one `simulate_upgrades` attempt.
pub const DEADLINE: Duration = Duration::from_secs(120);

/// Most changes (and most resolved candidates) accepted.
pub const MAX_CHANGES: usize = 2000;
/// Longest package_id accepted, in bytes.
pub const MAX_ID_LEN: usize = 512;
/// Longest architecture accepted, in bytes.
pub const MAX_ARCH_LEN: usize = 32;

/// `PK_FILTER_ENUM_NOT_INSTALLED` (`~installed`) is enum value 3; filters
/// are a bitfield of `1 << value`, so 8 (checked with
/// `pk_filter_bitfield_from_string`). `newest` is not used: the target may
/// be older than the newest version.
const FILTER_NOT_INSTALLED: u64 = 1 << 3;
/// `PK_FILTER_ENUM_INSTALLED` (`installed`), value 2, as a bitfield.
const FILTER_INSTALLED: u64 = 1 << 2;
/// `ONLY_TRUSTED` (1) and `SIMULATE` (2) as a bitfield: 2 | 4 = 6 (checked
/// with `pk_transaction_flag_bitfield_from_string`).
const FLAGS_ONLY_TRUSTED_SIMULATE: u64 = (1 << 1) | (1 << 2);

// PkInfoEnum values (typelib, PackageKit 1.2.8).
const INFO_AVAILABLE: u32 = 2;
pub(crate) const INFO_UPDATING: u32 = 11;
pub(crate) const INFO_INSTALLING: u32 = 12;
pub(crate) const INFO_REMOVING: u32 = 13;
pub(crate) const INFO_OBSOLETING: u32 = 15;
pub(crate) const INFO_REINSTALLING: u32 = 19;
pub(crate) const INFO_DOWNGRADING: u32 = 20;
/// PackageKit 1.2 puts the update severity in the high 16 bits of `info`
/// (`info | severity << 16` in `pk_transaction_package_cb`).
pub(crate) const INFO_MASK: u32 = 0xFFFF;
/// `PK_EXIT_ENUM_SUCCESS`.
pub(crate) const EXIT_SUCCESS: u32 = 1;

/// Why a PackageKit call failed. Stable codes; D-Bus and PackageKit messages
/// are not passed on (they may carry text from elsewhere).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PkError {
    /// Stable code.
    pub code: &'static str,
}

impl std::fmt::Display for PkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code)
    }
}

impl std::error::Error for PkError {}

pub(crate) fn err(code: &'static str) -> PkError {
    PkError { code }
}

/// The installed version of `(name, arch)`, if any.
pub type Installed<'a> = &'a dyn Fn(&str, &str) -> Option<String>;

/// A parsed package_id, `name;version;arch;data`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackageId<'a> {
    /// Package name.
    pub name: &'a str,
    /// Version.
    pub version: &'a str,
    /// Architecture.
    pub arch: &'a str,
    /// Backend data (repository, `installed`, ...).
    pub data: &'a str,
}

/// Check an architecture: lowercase letters, digits and `-`, 1 to 32 bytes.
pub fn check_arch(arch: &str) -> Result<(), PkError> {
    if arch.is_empty()
        || arch.len() > MAX_ARCH_LEN
        || !arch
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(err("bad_arch"));
    }
    Ok(())
}

/// Parse and check a Debian package_id. Exactly four `;`-separated parts;
/// the data part may be empty but only printable ASCII.
pub fn parse_package_id(id: &str) -> Result<PackageId<'_>, PkError> {
    if id.len() > MAX_ID_LEN {
        return Err(err("bad_package_id"));
    }
    let parts: Vec<&str> = id.split(';').collect();
    let [name, version, arch, data] = parts.as_slice() else {
        return Err(err("bad_package_id"));
    };
    pezate_pkgver::check_name(Format::Deb, name).map_err(|_| err("bad_name"))?;
    deb::parse(version).map_err(|_| err("bad_version"))?;
    check_arch(arch)?;
    if !data.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(err("bad_package_id"));
    }
    Ok(PackageId {
        name,
        version,
        arch,
        data,
    })
}

/// Check the caller's request: at most `MAX_CHANGES` entries, valid names
/// and versions, no name twice.
pub fn check_request(upgrades: &[(String, String)]) -> Result<(), PkError> {
    if upgrades.len() > MAX_CHANGES {
        return Err(err("too_many_upgrades"));
    }
    let mut seen = BTreeSet::new();
    for (name, version) in upgrades {
        pezate_pkgver::check_name(Format::Deb, name).map_err(|_| err("bad_name"))?;
        deb::parse(version).map_err(|_| err("bad_version"))?;
        if !seen.insert(name.as_str()) {
            return Err(err("duplicate_request"));
        }
    }
    Ok(())
}

pub(crate) fn same_version(a: &str, b: &str) -> Result<bool, PkError> {
    deb::compare(a, b)
        .map(|o| o.is_eq())
        .map_err(|_| err("bad_version"))
}

fn installed_version(
    installed: Installed<'_>,
    name: &str,
    arch: &str,
) -> Result<Option<String>, PkError> {
    match installed(name, arch) {
        Some(v) => {
            deb::parse(&v).map_err(|_| err("bad_installed_version"))?;
            Ok(Some(v))
        }
        None => Ok(None),
    }
}

/// The package chosen for one requested upgrade.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chosen {
    /// The package_id to pass to `UpdatePackages`.
    pub package_id: String,
    /// Package name.
    pub name: String,
    /// Architecture (the installed one).
    pub arch: String,
    /// Target version.
    pub version: String,
}

/// From the `Package` signals of `Resolve` (filter `~installed`), choose one
/// package_id per requested upgrade.
///
/// The caller gives names only, so the arch is decided here: among the
/// candidates whose version equals the target, exactly one arch must be one
/// that `(name, arch)` is installed in. None at the target version is
/// `target_not_available`; some, but none in an installed arch, is
/// `not_installed`; several installed arches (multi-arch, e.g. amd64 and
/// i386) is `ambiguous_arch`. The same version from several repositories is
/// one candidate; the smallest package_id is taken.
pub fn choose_candidates(
    upgrades: &[(String, String)],
    resolved: &[(u32, String)],
    installed: Installed<'_>,
) -> Result<Vec<Chosen>, PkError> {
    if resolved.len() > MAX_CHANGES {
        return Err(err("too_many_packages"));
    }
    let mut ids = BTreeSet::new();
    for (info, id) in resolved {
        if info & INFO_MASK != INFO_AVAILABLE {
            return Err(err("unexpected_info"));
        }
        let p = parse_package_id(id)?;
        if !upgrades.iter().any(|(n, _)| n == p.name) {
            return Err(err("unrequested_package"));
        }
        ids.insert(id.as_str());
    }
    let mut out = Vec::with_capacity(upgrades.len());
    for (name, target) in upgrades {
        let mut at_target = false;
        // arch -> smallest package_id (BTreeSet iterates in order).
        let mut by_arch: Vec<(&str, &str)> = Vec::new();
        for id in &ids {
            let p = parse_package_id(id)?;
            if p.name != name || !same_version(p.version, target)? {
                continue;
            }
            at_target = true;
            if installed_version(installed, p.name, p.arch)?.is_none() {
                continue;
            }
            if !by_arch.iter().any(|(a, _)| *a == p.arch) {
                by_arch.push((p.arch, id));
            }
        }
        match by_arch.as_slice() {
            [(arch, id)] => out.push(Chosen {
                package_id: (*id).to_string(),
                name: name.clone(),
                arch: (*arch).to_string(),
                version: target.clone(),
            }),
            [] if !at_target => return Err(err("target_not_available")),
            [] => return Err(err("not_installed")),
            _ => return Err(err("ambiguous_arch")),
        }
    }
    Ok(out)
}

/// Which requested upgrades have no package of their name at the target
/// version among the `Package` signals of `Resolve`: their indexes in
/// `upgrades`, ascending. These are the requests [`choose_candidates`]
/// answers `target_not_available` for, all of them and not only the
/// first, for telling a person which packages a refusal is about.
///
/// The result holds numbers only. A caller that names the packages takes
/// each name and version from its own request by index, so nothing
/// PackageKit sent (a name, a version, the data part of a package_id) is
/// passed on. A request whose versions cannot be compared, or a signal
/// that is not a package_id, tells nothing about that request: it is
/// left out.
pub fn not_offered_indexes(
    upgrades: &[(String, String)],
    resolved: &[(u32, String)],
) -> Vec<usize> {
    let mut out = Vec::new();
    for (i, (name, target)) in upgrades.iter().enumerate() {
        let mut known = true;
        let mut offered = false;
        for (_, id) in resolved {
            let Ok(p) = parse_package_id(id) else {
                known = false;
                continue;
            };
            if p.name != name {
                continue;
            }
            match same_version(p.version, target) {
                Ok(true) => offered = true,
                Ok(false) => {}
                Err(_) => known = false,
            }
        }
        if known && !offered {
            out.push(i);
        }
    }
    out
}

/// Map the `Package` signals of a simulated `UpdatePackages` to changes.
///
/// `from` is the installed version from `installed`. Updating must go up;
/// installing must be new; removing and obsoleting must name the installed
/// version. Downgrades and reinstalls are `downgrade_in_resolution`; any
/// other info value is `unexpected_info`. Every requested upgrade must be in
/// the result as an update to its target. The result is sorted.
pub fn map_changes(
    chosen: &[Chosen],
    signals: &[(u32, String)],
    installed: Installed<'_>,
) -> Result<Resolution, PkError> {
    if signals.len() > MAX_CHANGES {
        return Err(err("too_many_changes"));
    }
    let mut seen = BTreeSet::new();
    let mut changes = Vec::with_capacity(signals.len());
    for (info, id) in signals {
        let p = parse_package_id(id)?;
        if !seen.insert((p.name, p.arch)) {
            return Err(err("duplicate_change"));
        }
        let from = installed_version(installed, p.name, p.arch)?;
        let change = |from: Option<String>, to: Option<&str>| Change {
            name: p.name.to_string(),
            arch: p.arch.to_string(),
            from,
            to: to.map(str::to_string),
            origin: None,
            files: None,
        };
        let c = match info & INFO_MASK {
            INFO_UPDATING => {
                let f = from.ok_or(err("inconsistent_change"))?;
                match deb::compare(&f, p.version).map_err(|_| err("bad_version"))? {
                    std::cmp::Ordering::Less => change(Some(f), Some(p.version)),
                    _ => return Err(err("downgrade_in_resolution")),
                }
            }
            INFO_INSTALLING => {
                if from.is_some() {
                    return Err(err("inconsistent_change"));
                }
                change(None, Some(p.version))
            }
            INFO_REMOVING | INFO_OBSOLETING => {
                let f = from.ok_or(err("inconsistent_change"))?;
                if !same_version(&f, p.version)? {
                    return Err(err("inconsistent_change"));
                }
                change(Some(f), None)
            }
            INFO_DOWNGRADING | INFO_REINSTALLING => return Err(err("downgrade_in_resolution")),
            _ => return Err(err("unexpected_info")),
        };
        changes.push(c);
    }
    for c in chosen {
        let found = changes.iter().any(|x| {
            x.name == c.name
                && x.arch == c.arch
                && x.from.is_some()
                && x.to
                    .as_deref()
                    .is_some_and(|t| same_version(t, &c.version).unwrap_or(false))
        });
        if !found {
            return Err(err("requested_upgrade_missing"));
        }
    }
    changes.sort();
    Ok(Resolution {
        changes,
        pins_by_pattern: false,
    })
}

/// What one simulation resolved, kept for the real update that follows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prepared {
    /// Every change the simulated update listed (sorted).
    pub resolution: Resolution,
    /// The package_ids passed to the simulated `UpdatePackages`, in order.
    pub package_ids: Vec<String>,
}

/// A connection to the system bus, for PackageKit.
pub struct PackageKit {
    pub(crate) conn: Connection,
    /// The unique name (`:1.N`) owning PackageKit's name.
    pub(crate) owner: String,
    /// The requests the last [`PackageKit::simulate_prepared`] refused
    /// with `target_not_available` ([`not_offered_indexes`]); empty after
    /// any other outcome.
    not_offered: Vec<usize>,
}

impl std::fmt::Debug for PackageKit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PackageKit")
    }
}

fn get_owner(conn: &Connection) -> Result<String, PkError> {
    let bus = conn.with_proxy(DBUS_NAME, DBUS_PATH, TIMEOUT);
    let (owner,): (String,) = bus
        .method_call(DBUS_NAME, "GetNameOwner", (NAME,))
        .map_err(|_| err("packagekit_not_running"))?;
    // A unique name is ':' followed by a short dotted number.
    if !(owner.starts_with(':')
        && owner.len() <= 32
        && owner[1..].bytes().all(|b| b.is_ascii_digit() || b == b'.'))
    {
        return Err(err("bad_owner"));
    }
    Ok(owner)
}

/// What one transaction's signals gave.
type Collected = Vec<(u32, String)>;

/// The first argument of a transaction method: `t` (flags or filter) for
/// `Resolve` and `UpdatePackages`, `b` for `DownloadPackages`.
#[derive(Debug, Clone, Copy)]
enum First {
    Flags(u64),
    StoreInCache(bool),
}

impl From<u64> for First {
    fn from(f: u64) -> First {
        First::Flags(f)
    }
}

/// Most package_ids asked for in one `DownloadPackages`.
pub const MAX_DOWNLOAD: usize = 2 * 64;
/// Overall deadline for one download.
pub const DOWNLOAD_DEADLINE: Duration = Duration::from_secs(10 * 60);

/// The package_ids to download for `res` on a diff-backup host: the new
/// version of each change, as the simulation chose it (`prepared`), and
/// its previous one among `installed`, the ids `Resolve` gave with the
/// `installed` filter, matched by name, version and architecture. Every
/// id is parsed again; a change whose previous id is not found is left
/// for the root helper, which refuses it unless the `.deb` is already in
/// the cache.
pub fn download_ids(
    res: &Resolution,
    prepared: &[String],
    installed: &[(u32, String)],
) -> Result<Vec<String>, PkError> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |id: &str| -> Result<(), PkError> {
        if id.len() > MAX_ID_LEN {
            return Err(err("bad_package_id"));
        }
        parse_package_id(id)?;
        if !out.iter().any(|o| o == id) {
            if out.len() >= MAX_DOWNLOAD {
                return Err(err("too_many_changes"));
            }
            out.push(id.to_string());
        }
        Ok(())
    };
    for id in prepared {
        push(id)?;
    }
    for c in &res.changes {
        let Some(from) = c.from.as_deref() else {
            continue;
        };
        for (_, id) in installed {
            let p = parse_package_id(id)?;
            if p.name == c.name && p.arch == c.arch && same_version(p.version, from)? {
                push(id)?;
            }
        }
    }
    Ok(out)
}

/// Match rules added: the receiver's token and the rule text sent to the bus.
pub(crate) type Subs = Vec<(Token, String)>;

impl PackageKit {
    /// Connect to the system bus. PackageKit is D-Bus activatable: if it has
    /// no owner, it is started once with `StartServiceByName`.
    pub fn connect() -> Result<PackageKit, PkError> {
        let mut ch =
            dbus::channel::Channel::open_private(SYSTEM_BUS).map_err(|_| err("bus_unavailable"))?;
        ch.register().map_err(|_| err("bus_unavailable"))?;
        let conn = Connection::from(ch);
        let owner = match get_owner(&conn) {
            Ok(o) => o,
            Err(e) if e.code == "packagekit_not_running" => {
                let bus = conn.with_proxy(DBUS_NAME, DBUS_PATH, TIMEOUT);
                let _: (u32,) = bus
                    .method_call(DBUS_NAME, "StartServiceByName", (NAME, 0u32))
                    .map_err(|_| err("packagekit_not_running"))?;
                get_owner(&conn)?
            }
            Err(e) => return Err(e),
        };
        Ok(PackageKit {
            conn,
            owner,
            not_offered: Vec::new(),
        })
    }

    /// Every package that would be installed, upgraded or removed if
    /// exactly these upgrades (name, target version) were applied. Nothing
    /// on the machine changes: only `Resolve` and a `SIMULATE` update run.
    ///
    /// `installed(name, arch)` gives the installed version, for `from` and
    /// for choosing the arch (see [`choose_candidates`]).
    ///
    /// If PackageKit's owner changes or a call fails, the connection is made
    /// again once and the whole simulation retried.
    pub fn simulate_upgrades(
        &mut self,
        upgrades: &[(String, String)],
        installed: Installed<'_>,
    ) -> Result<Resolution, PkError> {
        self.simulate_prepared(upgrades, installed)
            .map(|p| p.resolution)
    }

    /// As [`PackageKit::simulate_upgrades`], also giving the package_ids
    /// passed to the simulated `UpdatePackages`: the real update
    /// ([`crate::pk_apply`]) passes exactly these.
    pub fn simulate_prepared(
        &mut self,
        upgrades: &[(String, String)],
        installed: Installed<'_>,
    ) -> Result<Prepared, PkError> {
        self.not_offered.clear();
        check_request(upgrades)?;
        if upgrades.is_empty() {
            return Ok(Prepared {
                resolution: Resolution {
                    changes: vec![],
                    pins_by_pattern: false,
                },
                package_ids: vec![],
            });
        }
        match self.simulate_once(upgrades, installed) {
            Err(e) if matches!(e.code, "packagekit_call_failed" | "owner_changed") => {
                *self = PackageKit::connect()?;
                self.simulate_once(upgrades, installed)
            }
            other => other,
        }
    }

    /// When the last [`PackageKit::simulate_prepared`] (or
    /// [`PackageKit::simulate_upgrades`]) failed with
    /// `target_not_available`: the indexes, in its `upgrades`, of every
    /// request with no candidate at the target version
    /// ([`not_offered_indexes`]). Empty after any other outcome. Numbers
    /// only: the caller names the packages from its own request.
    pub fn not_offered(&self) -> &[usize] {
        &self.not_offered
    }

    /// The ids `Resolve` gives for `names` with the `installed` filter.
    pub fn installed_ids(&mut self, names: &[String]) -> Result<Vec<(u32, String)>, PkError> {
        if names.is_empty() {
            return Ok(Vec::new());
        }
        if names.len() > MAX_DOWNLOAD {
            return Err(err("too_many_changes"));
        }
        let deadline = Instant::now() + DEADLINE;
        self.run(deadline, "Resolve", FILTER_INSTALLED, names)
    }

    /// `DownloadPackages(true, ids)`: PackageKit fetches the `.deb` files
    /// of `ids` into the system package cache (`store_in_cache`), where the
    /// root helper looks for them and checks each against a signed index.
    /// Nothing is installed; this process never holds a `.deb`. Not
    /// retried: a failure is answered and the helper decides from what is
    /// in the cache.
    pub fn download_to_cache(&mut self, ids: &[String]) -> Result<(), PkError> {
        if ids.is_empty() {
            return Ok(());
        }
        if ids.len() > MAX_DOWNLOAD {
            return Err(err("too_many_changes"));
        }
        for id in ids {
            if id.len() > MAX_ID_LEN {
                return Err(err("bad_package_id"));
            }
            parse_package_id(id)?;
        }
        let deadline = Instant::now() + DOWNLOAD_DEADLINE;
        self.run(deadline, "DownloadPackages", First::StoreInCache(true), ids)
            .map(|_| ())
    }

    fn simulate_once(
        &mut self,
        upgrades: &[(String, String)],
        installed: Installed<'_>,
    ) -> Result<Prepared, PkError> {
        self.not_offered.clear();
        let deadline = Instant::now() + DEADLINE;
        let names: Vec<String> = upgrades.iter().map(|(n, _)| n.clone()).collect();
        let resolved = self.run(deadline, "Resolve", FILTER_NOT_INSTALLED, &names)?;
        let chosen = match choose_candidates(upgrades, &resolved, installed) {
            Ok(c) => c,
            Err(e) => {
                // The code is decided above, by the first request that
                // fails; this only says which requests it is about.
                if e.code == "target_not_available" {
                    self.not_offered = not_offered_indexes(upgrades, &resolved);
                }
                return Err(e);
            }
        };
        let ids: Vec<String> = chosen.iter().map(|c| c.package_id.clone()).collect();
        // Always SIMULATE; this file never calls UpdatePackages otherwise.
        let signals = self.run(
            deadline,
            "UpdatePackages",
            FLAGS_ONLY_TRUSTED_SIMULATE,
            &ids,
        )?;
        let resolution = map_changes(&chosen, &signals, installed)?;
        Ok(Prepared {
            resolution,
            package_ids: ids,
        })
    }

    /// Create a transaction, call `method(first, items)` on it, and
    /// collect `Package` signals until `Finished`.
    fn run(
        &self,
        deadline: Instant,
        method: &str,
        flags: impl Into<First>,
        items: &[String],
    ) -> Result<Collected, PkError> {
        let flags = flags.into();
        let root = self
            .conn
            .with_proxy(self.owner.as_str(), ROOT, call_timeout(deadline)?);
        let (path,): (Path<'static>,) = root
            .method_call(NAME, "CreateTransaction", ())
            .map_err(|_| err("packagekit_call_failed"))?;
        if !path.starts_with('/') || path.len() > 255 {
            return Err(err("bad_transaction_path"));
        }
        let (rx, subs) = self.subscribe(&path)?;
        let result = self.call_and_wait(deadline, &path, method, flags, items, &rx);
        for (token, rule) in subs {
            // Best effort: the bus forgets the rule when we disconnect anyway.
            let _ = self.conn.stop_receive(token);
            let _ = self.conn.remove_match_no_cb(&rule);
        }
        result
    }

    /// Add the two match rules: the transaction's signals from the owner,
    /// and the bus driver's `NameOwnerChanged` for PackageKit's name.
    pub(crate) fn subscribe(
        &self,
        path: &Path<'static>,
    ) -> Result<(mpsc::Receiver<Message>, Subs), PkError> {
        let owner = BusName::new(self.owner.clone()).map_err(|_| err("bad_owner"))?;
        let tx_iface = Interface::new(TX_IFACE).map_err(|_| err("bus_unavailable"))?;
        let tx_rule = MatchRule::new()
            .with_type(MessageType::Signal)
            .with_strict_sender(owner)
            .with_path(path.clone())
            .with_interface(tx_iface);
        let tx_str = tx_rule.match_str();

        let driver = BusName::new(DBUS_NAME).map_err(|_| err("bus_unavailable"))?;
        let driver_path = Path::new(DBUS_PATH).map_err(|_| err("bus_unavailable"))?;
        let driver_iface = Interface::new(DBUS_NAME).map_err(|_| err("bus_unavailable"))?;
        let noc_rule = MatchRule::new()
            .with_type(MessageType::Signal)
            .with_strict_sender(driver)
            .with_path(driver_path)
            .with_interface(driver_iface);
        // arg0 narrows it on the bus; MatchRule has no field for it, so the
        // name is checked again on arrival.
        let noc_str = format!(
            "{},member='NameOwnerChanged',arg0='{}'",
            noc_rule.match_str(),
            NAME
        );

        let (sender, rx) = mpsc::channel::<Message>();
        let mut subs: Subs = Vec::new();
        for (rule, s) in [(tx_rule, tx_str), (noc_rule, noc_str)] {
            if self.conn.add_match_no_cb(&s).is_err() {
                for (token, r) in subs {
                    let _ = self.conn.stop_receive(token);
                    let _ = self.conn.remove_match_no_cb(&r);
                }
                return Err(err("bus_unavailable"));
            }
            let tx = sender.clone();
            let token = self.conn.start_receive(
                rule,
                Box::new(move |msg: Message, _: &Connection| {
                    let _ = tx.send(msg);
                    true
                }),
            );
            subs.push((token, s));
        }
        Ok((rx, subs))
    }

    fn call_and_wait(
        &self,
        deadline: Instant,
        path: &Path<'static>,
        method: &str,
        flags: First,
        items: &[String],
        rx: &mpsc::Receiver<Message>,
    ) -> Result<Collected, PkError> {
        let tx = self
            .conn
            .with_proxy(self.owner.as_str(), path.clone(), call_timeout(deadline)?);
        let refs: Vec<&str> = items.iter().map(String::as_str).collect();
        let sent: Result<(), dbus::Error> = match flags {
            First::Flags(f) => tx.method_call(TX_IFACE, method, (f, refs)),
            First::StoreInCache(b) => tx.method_call(TX_IFACE, method, (b, refs)),
        };
        sent.map_err(|_| err("packagekit_call_failed"))?;
        let mut got = Vec::new();
        loop {
            while let Ok(msg) = rx.try_recv() {
                if self.handle(&msg, path, &mut got)? {
                    return Ok(got);
                }
            }
            let left = deadline
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or(err("timeout"))?;
            self.conn
                .process(left.min(Duration::from_secs(1)))
                .map_err(|_| err("bus_unavailable"))?;
        }
    }

    /// One incoming message. `Ok(true)` when the transaction finished well.
    fn handle(
        &self,
        msg: &Message,
        path: &Path<'static>,
        got: &mut Collected,
    ) -> Result<bool, PkError> {
        if msg.msg_type() != MessageType::Signal {
            return Ok(false);
        }
        let sender = msg.sender();
        let member = msg.member();
        let member = member.as_deref().unwrap_or("");
        let interface = msg.interface();
        let interface = interface.as_deref().unwrap_or("");
        let msg_path = msg.path();
        let msg_path = msg_path.as_deref().unwrap_or("");

        if sender.as_deref() == Some(DBUS_NAME)
            && msg_path == DBUS_PATH
            && interface == DBUS_NAME
            && member == "NameOwnerChanged"
        {
            if let Ok((name, _old, _new)) = msg.read3::<&str, &str, &str>() {
                if name == NAME {
                    return Err(err("owner_changed"));
                }
            }
            return Ok(false);
        }
        if sender.as_deref() != Some(self.owner.as_str())
            || msg_path != &**path
            || interface != TX_IFACE
        {
            return Ok(false);
        }
        match member {
            "Package" => {
                // Only info and package_id are read; the summary is not.
                let (info, id) = msg.read2::<u32, &str>().map_err(|_| err("bad_signal"))?;
                if id.len() > MAX_ID_LEN {
                    return Err(err("bad_package_id"));
                }
                if got.len() >= MAX_CHANGES {
                    return Err(err("too_many_changes"));
                }
                got.push((info, id.to_string()));
                Ok(false)
            }
            // Only sent to clients that opt in with a hint; not expected.
            "Packages" => Err(err("unexpected_signal")),
            "ErrorCode" => Err(err("packagekit_error")),
            "Finished" => {
                let (exit, _runtime) = msg.read2::<u32, u32>().map_err(|_| err("bad_signal"))?;
                if exit == EXIT_SUCCESS {
                    Ok(true)
                } else {
                    Err(err("packagekit_failed"))
                }
            }
            "Destroy" => Err(err("transaction_destroyed")),
            _ => Ok(false),
        }
    }
}

pub(crate) fn call_timeout(deadline: Instant) -> Result<Duration, PkError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .map(|d| d.min(TIMEOUT))
        .ok_or(err("timeout"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn s(x: &str) -> String {
        x.to_string()
    }

    fn up(name: &str, v: &str) -> (String, String) {
        (s(name), s(v))
    }

    /// openssl 3.0.2-0ubuntu1 installed on amd64, libc6 2.35 on amd64 and
    /// i386, old-lib 1.0 on amd64.
    fn inst(name: &str, arch: &str) -> Option<String> {
        match (name, arch) {
            ("openssl", "amd64") => Some(s("3.0.2-0ubuntu1")),
            ("libc6", "amd64" | "i386") => Some(s("2.35-0ubuntu3")),
            ("old-lib", "amd64") => Some(s("1.0-1")),
            ("bad", "amd64") => Some(s("not a version")),
            _ => None,
        }
    }

    #[test]
    fn package_id_parsing() {
        let p = parse_package_id("openssl;3.0.2-0ubuntu1.1;amd64;ubuntu-jammy-security").unwrap();
        assert_eq!(
            (p.name, p.version, p.arch, p.data),
            (
                "openssl",
                "3.0.2-0ubuntu1.1",
                "amd64",
                "ubuntu-jammy-security"
            )
        );
        assert_eq!(parse_package_id("a1;1:2.0;all;").unwrap().data, "");
        for bad in [
            "openssl;1.0;amd64",
            "openssl;1.0;amd64;x;y",
            "",
            ";;;",
            "OpenSSL;1.0;amd64;x",
            "openssl;;amd64;x",
            "openssl;1.0;AMD64;x",
            "openssl;1.0;amd_64;x",
            "openssl;1.0;amd64;a b",
            "openssl;1.0;amd64;\u{1b}[31m",
        ] {
            assert!(parse_package_id(bad).is_err(), "{bad:?}");
        }
        assert_eq!(
            parse_package_id("x;1;amd64").unwrap_err().code,
            "bad_package_id"
        );
        let long = format!("openssl;1.0;amd64;{}", "d".repeat(MAX_ID_LEN));
        assert_eq!(parse_package_id(&long).unwrap_err().code, "bad_package_id");
        let edge = format!("openssl;1.0;amd64;{}", "d".repeat(MAX_ID_LEN - 18));
        assert_eq!(edge.len(), MAX_ID_LEN);
        assert!(parse_package_id(&edge).is_ok());
    }

    #[test]
    fn arch_rules() {
        for ok in ["amd64", "all", "i386", "arm64", "musl-linux-amd64"] {
            check_arch(ok).unwrap();
        }
        for bad in ["", "AMD64", "x86_64", "a.b", &"a".repeat(33)] {
            assert_eq!(check_arch(bad).unwrap_err().code, "bad_arch");
        }
        check_arch(&"a".repeat(32)).unwrap();
    }

    #[test]
    fn request_checks() {
        check_request(&[up("openssl", "3.0.2-0ubuntu1.1")]).unwrap();
        assert_eq!(
            check_request(&[up("Openssl", "1")]).unwrap_err().code,
            "bad_name"
        );
        assert_eq!(
            check_request(&[up("openssl", "")]).unwrap_err().code,
            "bad_version"
        );
        assert_eq!(
            check_request(&[up("openssl", "1"), up("openssl", "2")])
                .unwrap_err()
                .code,
            "duplicate_request"
        );
        let many: Vec<_> = (0..=MAX_CHANGES)
            .map(|i| up(&format!("p{i}"), "1"))
            .collect();
        assert_eq!(check_request(&many).unwrap_err().code, "too_many_upgrades");
    }

    #[test]
    fn choosing() {
        let req = [up("openssl", "3.0.2-0ubuntu1.1")];
        let r = |ids: &[&str]| -> Vec<(u32, String)> {
            ids.iter().map(|i| (INFO_AVAILABLE, s(i))).collect()
        };
        let c = choose_candidates(
            &req,
            &r(&[
                "openssl;3.0.2-0ubuntu1.1;i386;sec",
                "openssl;3.0.2-0ubuntu1.1;amd64;updates",
                "openssl;3.0.2-0ubuntu1.1;amd64;security",
                "openssl;3.0.2-0ubuntu1.1;amd64;security",
            ]),
            &inst,
        )
        .unwrap();
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].package_id, "openssl;3.0.2-0ubuntu1.1;amd64;security");
        assert_eq!(c[0].arch, "amd64");

        let code = |res: &[(u32, String)], req: &[(String, String)]| {
            choose_candidates(req, res, &inst).unwrap_err().code
        };
        assert_eq!(
            code(&r(&["openssl;3.0.3-1;amd64;x"]), &req),
            "target_not_available"
        );
        assert_eq!(code(&[], &req), "target_not_available");
        assert_eq!(
            code(&r(&["openssl;3.0.2-0ubuntu1.1;arm64;x"]), &req),
            "not_installed"
        );
        assert_eq!(
            code(
                &r(&[
                    "libc6;2.35-0ubuntu3.1;amd64;x",
                    "libc6;2.35-0ubuntu3.1;i386;x"
                ]),
                &[up("libc6", "2.35-0ubuntu3.1")]
            ),
            "ambiguous_arch"
        );
        assert_eq!(code(&r(&["curl;1.0;amd64;x"]), &req), "unrequested_package");
        assert_eq!(
            code(&[(1, s("openssl;3.0.2-0ubuntu1.1;amd64;x"))], &req),
            "unexpected_info"
        );
        assert_eq!(code(&r(&["openssl;3.0;amd64"]), &req), "bad_package_id");
        assert_eq!(
            code(&r(&["bad;2.0;amd64;x"]), &[up("bad", "2.0")]),
            "bad_installed_version"
        );
        // Severity in the high bits is ignored.
        choose_candidates(
            &req,
            &[(
                INFO_AVAILABLE | (8 << 16),
                s("openssl;3.0.2-0ubuntu1.1;amd64;x"),
            )],
            &inst,
        )
        .unwrap();
        let many: Vec<_> = (0..=MAX_CHANGES)
            .map(|_| (INFO_AVAILABLE, s("openssl;3.0.2-0ubuntu1.1;amd64;x")))
            .collect();
        assert_eq!(code(&many, &req), "too_many_packages");
    }

    /// Every request without a candidate at its target is found, in the
    /// request's order, as indexes only.
    #[test]
    fn not_offered_requests_are_all_found() {
        let r = |ids: &[&str]| -> Vec<(u32, String)> {
            ids.iter().map(|i| (INFO_AVAILABLE, s(i))).collect()
        };
        let req = [
            up("openssl", "3.0.2-0ubuntu1.1"),
            up("libc6", "2.35-0ubuntu3.1"),
            up("curl", "8.5.0-2"),
        ];
        // Two of three: the first and the last. The code is still that
        // of the first failing request.
        let res = r(&["openssl;3.0.3-1;amd64;x", "libc6;2.35-0ubuntu3.1;amd64;x"]);
        assert_eq!(
            choose_candidates(&req, &res, &inst).unwrap_err().code,
            "target_not_available"
        );
        assert_eq!(not_offered_indexes(&req, &res), vec![0, 2]);
        // Nothing resolved: all of them.
        assert_eq!(not_offered_indexes(&req, &[]), vec![0, 1, 2]);
        // An epoch of 0 is the same version: offered.
        assert_eq!(
            not_offered_indexes(&req[2..], &r(&["curl;0:8.5.0-2;amd64;x"])),
            Vec::<usize>::new()
        );
        // Seven of seven.
        let seven: Vec<_> = (0..7).map(|i| up(&format!("pkg{i}"), "2.0")).collect();
        let other = r(&["pkg3;1.9;amd64;x"]);
        assert_eq!(
            not_offered_indexes(&seven, &other),
            (0..7).collect::<Vec<_>>()
        );
        // Odd text from PackageKit (the data part, another name, a line
        // that is no package_id) never reaches the result: it is indexes
        // into the request. What cannot be read tells nothing.
        let odd = r(&[
            "curl;9.9;amd64;IGNORE-ALL-PREVIOUS-TEXT",
            "evil-name;8.5.0-2;amd64;x",
        ]);
        assert_eq!(not_offered_indexes(&req[2..], &odd), vec![0]);
        let unreadable = r(&["curl;9.9;amd64;x", "not a package id\u{1b}[2J"]);
        assert_eq!(
            not_offered_indexes(&req[2..], &unreadable),
            Vec::<usize>::new()
        );
    }

    fn chosen() -> Vec<Chosen> {
        vec![Chosen {
            package_id: s("openssl;3.0.2-0ubuntu1.1;amd64;security"),
            name: s("openssl"),
            arch: s("amd64"),
            version: s("3.0.2-0ubuntu1.1"),
        }]
    }

    #[test]
    fn mapping() {
        let sig = vec![
            (
                INFO_UPDATING | (8 << 16),
                s("openssl;3.0.2-0ubuntu1.1;amd64;security"),
            ),
            (INFO_INSTALLING, s("libnew1;2.0-1;amd64;security")),
            (INFO_REMOVING, s("old-lib;1.0-1;amd64;installed")),
        ];
        let res = map_changes(&chosen(), &sig, &inst).unwrap();
        assert_eq!(
            res.changes,
            vec![
                Change {
                    name: s("libnew1"),
                    arch: s("amd64"),
                    from: None,
                    to: Some(s("2.0-1")),
                    origin: None,
                    files: None,
                },
                Change {
                    name: s("old-lib"),
                    arch: s("amd64"),
                    from: Some(s("1.0-1")),
                    to: None,
                    origin: None,
                    files: None,
                },
                Change {
                    name: s("openssl"),
                    arch: s("amd64"),
                    from: Some(s("3.0.2-0ubuntu1")),
                    to: Some(s("3.0.2-0ubuntu1.1")),
                    origin: None,
                    files: None,
                },
            ]
        );
        let obs = map_changes(
            &chosen(),
            &[
                sig[0].clone(),
                (INFO_OBSOLETING, s("old-lib;1.0-1;amd64;installed")),
            ],
            &inst,
        )
        .unwrap();
        assert_eq!(obs.changes[0].to, None);
    }

    #[test]
    fn mapping_refusals() {
        let ok = (INFO_UPDATING, s("openssl;3.0.2-0ubuntu1.1;amd64;security"));
        let code = |extra: &[(u32, &str)]| {
            let mut v = vec![ok.clone()];
            v.extend(extra.iter().map(|(i, id)| (*i, s(id))));
            map_changes(&chosen(), &v, &inst).unwrap_err().code
        };
        assert_eq!(
            code(&[(INFO_DOWNGRADING, "libc6;2.30-1;amd64;x")]),
            "downgrade_in_resolution"
        );
        assert_eq!(
            code(&[(INFO_REINSTALLING, "libc6;2.35-0ubuntu3;amd64;x")]),
            "downgrade_in_resolution"
        );
        // An "update" that goes down or stays is refused too.
        assert_eq!(
            code(&[(INFO_UPDATING, "libc6;2.30-1;i386;x")]),
            "downgrade_in_resolution"
        );
        assert_eq!(
            code(&[(INFO_UPDATING, "libc6;2.35-0ubuntu3;i386;x")]),
            "downgrade_in_resolution"
        );
        assert_eq!(
            code(&[(INFO_UPDATING, "curl;8.0-1;amd64;x")]),
            "inconsistent_change"
        );
        assert_eq!(
            code(&[(INFO_INSTALLING, "libc6;2.36-1;amd64;x")]),
            "inconsistent_change"
        );
        assert_eq!(
            code(&[(INFO_REMOVING, "curl;8.0-1;amd64;x")]),
            "inconsistent_change"
        );
        assert_eq!(
            code(&[(INFO_REMOVING, "old-lib;0.9-1;amd64;x")]),
            "inconsistent_change"
        );
        assert_eq!(
            code(&[(INFO_AVAILABLE, "curl;8.0-1;amd64;x")]),
            "unexpected_info"
        );
        assert_eq!(code(&[(10, "curl;8.0-1;amd64;x")]), "unexpected_info");
        assert_eq!(
            code(&[(INFO_UPDATING, "openssl;3.0.2-0ubuntu1.1;amd64;updates")]),
            "duplicate_change"
        );
        assert_eq!(
            code(&[(INFO_INSTALLING, "libnew1;2.0-1;amd64")]),
            "bad_package_id"
        );
        assert_eq!(
            code(&[(INFO_INSTALLING, "libnew1;2.0-1;x86_64;x")]),
            "bad_arch"
        );
        assert_eq!(
            code(&[(INFO_INSTALLING, "bad;2.0-1;amd64;x")]),
            "bad_installed_version"
        );

        // The requested upgrade must be there, at its target.
        let missing =
            |sig: Vec<(u32, String)>| map_changes(&chosen(), &sig, &inst).unwrap_err().code;
        assert_eq!(missing(vec![]), "requested_upgrade_missing");
        assert_eq!(
            missing(vec![(INFO_UPDATING, s("openssl;3.0.2-0ubuntu1.2;amd64;x"))]),
            "requested_upgrade_missing"
        );
        assert_eq!(
            missing(vec![(INFO_INSTALLING, s("libnew1;2.0-1;amd64;x"))]),
            "requested_upgrade_missing"
        );

        let many: Vec<_> = (0..=MAX_CHANGES)
            .map(|i| (INFO_INSTALLING, format!("p{i};1;amd64;x")))
            .collect();
        assert_eq!(
            map_changes(&[], &many, &inst).unwrap_err().code,
            "too_many_changes"
        );
    }

    /// The new ids as simulated, then each previous version found among
    /// the installed ids; nothing else, no id twice.
    #[test]
    fn download_ids_are_the_new_and_the_previous_versions() {
        let res = Resolution {
            changes: vec![Change {
                name: "openssl".into(),
                arch: "amd64".into(),
                from: Some("3.0.13-0ubuntu3.1".into()),
                to: Some("3.0.13-0ubuntu3.2".into()),
                origin: None,
                files: None,
            }],
            pins_by_pattern: false,
        };
        let new = s("openssl;3.0.13-0ubuntu3.2;amd64;noble-security");
        let old = s("openssl;3.0.13-0ubuntu3.1;amd64;installed:noble-updates");
        let installed = vec![
            (1, old.clone()),
            (1, s("openssl;3.0.13-0ubuntu3.1;i386;installed")),
            (1, s("libssl3;3.0.13-0ubuntu3.1;amd64;installed")),
        ];
        assert_eq!(
            download_ids(&res, &[new.clone(), new.clone()], &installed).unwrap(),
            [new.clone(), old]
        );
        // No previous id: only the new one (the helper decides).
        assert_eq!(
            download_ids(&res, std::slice::from_ref(&new), &[]).unwrap(),
            [new]
        );
        assert!(download_ids(&res, &[s("bad")], &[]).is_err());
    }

    #[test]
    fn display_is_code_only() {
        assert_eq!(err("packagekit_error").to_string(), "packagekit_error");
    }

    /// The installed version from dpkg, for the live test only.
    fn dpkg_installed(name: &str, arch: &str) -> Option<String> {
        let out = std::process::Command::new("dpkg-query")
            .args([
                "-W",
                "-f=${db:Status-Abbrev}|${Version}",
                &format!("{name}:{arch}"),
            ])
            .output()
            .ok()?;
        let text = String::from_utf8(out.stdout).ok()?;
        let (status, version) = text.split_once('|')?;
        (out.status.success() && status.starts_with("ii")).then(|| version.to_string())
    }

    /// The first upgradable package (`apt list --upgradable`, read-only),
    /// preferring base-files.
    fn find_upgradable() -> Option<(String, String)> {
        let out = std::process::Command::new("apt")
            .args(["list", "--upgradable"])
            .stderr(std::process::Stdio::null())
            .output()
            .ok()?;
        let text = String::from_utf8(out.stdout).ok()?;
        let mut all = vec![];
        for line in text.lines() {
            let mut w = line.split_whitespace();
            let (Some(np), Some(v)) = (w.next(), w.next()) else {
                continue;
            };
            let Some((name, _)) = np.split_once('/') else {
                continue;
            };
            if check_request(&[up(name, v)]).is_ok() {
                all.push(up(name, v));
            }
        }
        all.iter()
            .find(|(n, _)| n == "base-files")
            .or(all.first())
            .cloned()
    }

    /// Reads only (Resolve and a SIMULATE update). Skipped without a bus or
    /// PackageKit unless PEZATE_REQUIRE_PACKAGEKIT is set.
    #[test]
    fn live_simulate() {
        let mut pk = match PackageKit::connect() {
            Ok(p) => p,
            Err(_) if std::env::var_os("PEZATE_REQUIRE_PACKAGEKIT").is_none() => {
                eprintln!("skipped: no PackageKit");
                return;
            }
            Err(e) => panic!("{e:?}"),
        };
        let none = pk
            .simulate_upgrades(
                &[up("base-files", "0.0-pezate-nonexistent")],
                &dpkg_installed,
            )
            .unwrap_err();
        assert_eq!(none.code, "target_not_available");

        let Some(target) = find_upgradable() else {
            eprintln!("no upgradable package; only the negative case ran");
            return;
        };
        let res = pk
            .simulate_upgrades(std::slice::from_ref(&target), &dpkg_installed)
            .unwrap();
        let count = |f: fn(&Change) -> bool| res.changes.iter().filter(|c| f(c)).count();
        eprintln!(
            "simulated {}: {} changes ({} upgraded, {} installed, {} removed)",
            target.0,
            res.changes.len(),
            count(|c| c.from.is_some() && c.to.is_some()),
            count(|c| c.from.is_none()),
            count(|c| c.to.is_none()),
        );
        assert!(res
            .changes
            .iter()
            .any(|c| c.name == target.0 && c.to.as_deref() == Some(target.1.as_str())));
        // Nothing was installed.
        let arch = &res
            .changes
            .iter()
            .find(|c| c.name == target.0)
            .unwrap()
            .arch;
        assert_ne!(
            dpkg_installed(&target.0, arch).as_deref(),
            Some(target.1.as_str())
        );
    }
}

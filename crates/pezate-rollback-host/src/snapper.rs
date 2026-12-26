// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Reading snapper over D-Bus (`org.opensuse.Snapper`): the snapshot
//! numbers, labels and checks, and [`Snapper`], whose calls only read.
//!
//! A snapshot is pezate's when it carries the description
//! `pezate:<plan_id>` and the userdata `pezate_plan_id=<plan_id>`, and the
//! creator uid snapper recorded is the executor's; [`check_ours`] checks
//! all three before a number is trusted. The executor's host crate takes
//! the snapshots, with its own connection; nothing here changes snapper's
//! state.
//!
//! # The snapper D-Bus API read
//!
//! Where each fact comes from is said with it: snapper's
//! `doc/dbus-protocol.txt` (method names, argument order and the
//! documented return values), snapper(8), snapper-configs(5), or
//! "assumed": not stated in the documentation, to be confirmed by
//! observing snapper on a test VM, and guarded by tests (the parsers
//! below refuse any answer of another shape).
//!
//! - Bus name and interface `org.opensuse.Snapper`, object
//!   `/org/opensuse/Snapper` (assumed).
//! - `GetConfig(s config) -> (ssa{ss})`: name, subvolume, raw values (with
//!   `FSTYPE` and `SUBVOLUME`, the keys of snapper-configs(5)). The method
//!   and its argument are documented in `doc/dbus-protocol.txt`; the type
//!   signature is assumed.
//! - `ListSnapshots(s config) -> a(uquxussa{ss})`: method documented in
//!   `doc/dbus-protocol.txt`, type signature assumed.
//! - `GetSnapshot(s config, u number) -> (uquxussa{ss})`: number, type
//!   (`q`: 0 single, 1 pre, 2 post), pre number, date (`x`, time_t), uid,
//!   description, cleanup, userdata. Method and arguments documented in
//!   `doc/dbus-protocol.txt`; the three snapshot types in snapper(8); the
//!   type signature and the numbering of the types are assumed.
//! - `GetDefaultSnapshot` and `GetActiveSnapshot`: see [`Snapper::get_default`]
//!   and [`Snapper::get_active`].
//! - Errors are named `error.<what>` (`error.unknown_config`,
//!   `error.no_permissions`, `error.illegal_snapshot`, ...) (assumed).
//! - snapperd is a D-Bus daemon (snapperd(8)); that it is D-Bus activated
//!   and exits after about 60 s idle, so its unique name changes between
//!   uses, is assumed.
//!
//! # Calls
//!
//! As in the executor's systemd and PackageKit clients: the system bus at
//! its fixed address, calls to the unique name owning
//! `org.opensuse.Snapper`, a timeout on every call, D-Bus error text never
//! passed on. Reads are retried once on a new connection if the call
//! fails.
//!
//! Descriptions and userdata of snapshots that are not pezate's are never
//! passed on.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use dbus::arg::{AppendAll, ReadAll};
use dbus::blocking::Connection;

const NAME: &str = "org.opensuse.Snapper";
/// snapper's object path.
pub const OBJECT: &str = "/org/opensuse/Snapper";
/// snapper's interface.
pub const IFACE: &str = "org.opensuse.Snapper";
const SYSTEM_BUS: &str = "unix:path=/run/dbus/system_bus_socket";
const DBUS_NAME: &str = "org.freedesktop.DBus";
const DBUS_PATH: &str = "/org/freedesktop/DBus";
/// Timeout for a reading call.
const TIMEOUT: Duration = Duration::from_secs(25);
/// Timeout of the one list the root rollback helper makes after a failed
/// switch ([`Snapper::list_once`]): snapperd may be stuck then, and the
/// helper must end well within its unit's start timeout.
pub const RELIST_TIMEOUT: Duration = Duration::from_secs(10);

/// Description prefix of pezate's snapshots.
pub const DESCRIPTION_PREFIX: &str = "pezate:";
/// Userdata key holding the plan id.
pub const USERDATA_KEY: &str = "pezate_plan_id";
/// Highest snapshot number accepted (snapper counts up from 1; 0 is the
/// live system, "current").
pub const MAX_NUMBER: u32 = pezate_rollback_core::result::MAX_SNAPSHOT_NUMBER;
/// Most snapshots accepted in one list.
pub const MAX_SNAPSHOTS: usize = 10_000;
/// Longest string accepted in a reply, in bytes.
pub const MAX_TEXT: usize = 4096;
/// Most userdata entries or config values accepted.
pub const MAX_ENTRIES: usize = 256;
/// Longest snapper config name accepted.
pub const MAX_CONFIG_NAME: usize = 64;

/// Why a snapshot operation failed. Stable codes; D-Bus messages are not
/// passed on (they may carry text from elsewhere).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotError {
    /// Stable code.
    pub code: &'static str,
}

impl std::fmt::Display for SnapshotError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code)
    }
}

impl std::error::Error for SnapshotError {}

fn err(code: &'static str) -> SnapshotError {
    SnapshotError { code }
}

/// A snapshot number: 1 to [`MAX_NUMBER`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct SnapshotNumber(u32);

impl SnapshotNumber {
    /// Check a number from a reply.
    pub fn new(n: u32) -> Result<SnapshotNumber, SnapshotError> {
        if n == 0 || n > MAX_NUMBER {
            return Err(err("bad_snapshot_number"));
        }
        Ok(SnapshotNumber(n))
    }

    /// Parse a stored number: decimal digits only, no sign, no leading
    /// zero.
    pub fn parse(s: &str) -> Result<SnapshotNumber, SnapshotError> {
        if s.is_empty()
            || s.len() > 10
            || s.starts_with('0')
            || !s.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(err("bad_snapshot_number"));
        }
        let n: u32 = s.parse().map_err(|_| err("bad_snapshot_number"))?;
        SnapshotNumber::new(n)
    }

    /// The number.
    pub fn get(self) -> u32 {
        self.0
    }
}

impl std::fmt::Display for SnapshotNumber {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// The cleanup algorithm snapper applies to pezate's snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cleanup {
    /// None: kept until deleted.
    None,
    /// `number`: snapper keeps a configured count.
    Number,
    /// `timeline`: snapper keeps by age.
    Timeline,
}

impl Cleanup {
    /// The name snapper uses.
    pub fn as_str(self) -> &'static str {
        match self {
            Cleanup::None => "",
            Cleanup::Number => "number",
            Cleanup::Timeline => "timeline",
        }
    }
}

/// Settings for [`Snapper`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapperSettings {
    /// The snapper config name (usually `root`).
    pub config: String,
    /// The mount the config snapshots; must equal the config's
    /// `SUBVOLUME`. Free space is read here.
    pub mount: PathBuf,
    /// Least free space, in bytes, needed to take a snapshot. Must not be 0.
    pub min_free_bytes: u64,
    /// Cleanup algorithm for pezate's snapshots.
    pub cleanup: Cleanup,
    /// A snapshot counts as pezate's only if snapper recorded this uid as
    /// its creator; in production, the executor's own uid. Always checked:
    /// any user snapper allows (`ALLOW_USERS`) can create a snapshot with
    /// the same description and userdata, or change them later, but the
    /// uid is set by the server.
    pub expected_uid: u32,
}

/// Check a snapper config name: ASCII letters, digits, `_` and `-`, 1 to
/// [`MAX_CONFIG_NAME`] bytes, not starting with `-`. The name is passed to
/// snapper's `-c` option (snapper(8): `snapper -c <config> ...`) by the
/// rollback helper, so a leading `-` could read as another option there.
pub fn check_config_name(name: &str) -> Result<(), SnapshotError> {
    if name.is_empty()
        || name.len() > MAX_CONFIG_NAME
        || name.starts_with('-')
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(err("bad_config_name"));
    }
    Ok(())
}

/// Check the settings.
pub fn check_settings(s: &SnapperSettings) -> Result<(), SnapshotError> {
    check_config_name(&s.config)?;
    let mount = s.mount.to_str().ok_or(err("bad_mount"))?;
    check_abs_path(mount).map_err(|_| err("bad_mount"))?;
    if s.min_free_bytes == 0 {
        return Err(err("bad_min_free"));
    }
    Ok(())
}

fn check_abs_path(p: &str) -> Result<(), SnapshotError> {
    if !p.starts_with('/')
        || p.len() > MAX_TEXT
        || !p.bytes().all(|b| b.is_ascii_graphic())
        || (p.len() > 1 && p.ends_with('/'))
        || p.split('/').any(|c| c == "." || c == "..")
    {
        return Err(err("bad_path"));
    }
    Ok(())
}

/// The description of pezate's snapshot for `plan_id`.
pub fn description(plan_id: &str) -> Result<String, SnapshotError> {
    if !pezate_plan_model::is_plan_id(plan_id) {
        return Err(err("bad_plan_id"));
    }
    Ok(format!("{DESCRIPTION_PREFIX}{plan_id}"))
}

/// The userdata of pezate's snapshot for `plan_id`.
pub fn userdata(plan_id: &str) -> Result<BTreeMap<String, String>, SnapshotError> {
    if !pezate_plan_model::is_plan_id(plan_id) {
        return Err(err("bad_plan_id"));
    }
    Ok(BTreeMap::from([(
        USERDATA_KEY.to_string(),
        plan_id.to_string(),
    )]))
}

/// A config as `GetConfig` returns it: name, subvolume, raw values.
pub type RawConfig = (String, String, BTreeMap<String, String>);

/// What is used of a snapper config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigInfo {
    /// Config name.
    pub name: String,
    /// The subvolume (mount) it snapshots.
    pub subvolume: String,
    /// `btrfs`, `lvm(...)`, ...
    pub fstype: String,
}

fn check_text(s: &str) -> Result<(), SnapshotError> {
    if s.len() > MAX_TEXT {
        return Err(err("reply_too_long"));
    }
    Ok(())
}

/// Check a `GetConfig` reply for config `want`.
pub fn parse_config(raw: RawConfig, want: &str) -> Result<ConfigInfo, SnapshotError> {
    let (name, subvolume, values) = raw;
    if name != want {
        return Err(err("config_mismatch"));
    }
    if values.len() > MAX_ENTRIES {
        return Err(err("reply_too_long"));
    }
    for (k, v) in &values {
        check_text(k)?;
        check_text(v)?;
    }
    check_abs_path(&subvolume).map_err(|_| err("bad_config"))?;
    if values.get("SUBVOLUME") != Some(&subvolume) {
        return Err(err("bad_config"));
    }
    let fstype = values.get("FSTYPE").ok_or(err("bad_config"))?;
    if fstype.is_empty() || fstype.len() > 64 || !fstype.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(err("bad_config"));
    }
    Ok(ConfigInfo {
        name,
        subvolume,
        fstype: fstype.clone(),
    })
}

/// Check that a config can hold pezate's snapshots: btrfs, and the mount
/// the settings name.
pub fn check_config_fits(c: &ConfigInfo, mount: &Path) -> Result<(), SnapshotError> {
    if c.fstype != "btrfs" {
        return Err(err("not_btrfs"));
    }
    if Path::new(&c.subvolume) != mount {
        return Err(err("mount_mismatch"));
    }
    Ok(())
}

/// A snapshot as `GetSnapshot` and `ListSnapshots` return it: number, type,
/// pre number, date, uid, description, cleanup, userdata.
pub type RawSnapshot = (
    u32,
    u16,
    u32,
    i64,
    u32,
    String,
    String,
    BTreeMap<String, String>,
);

/// Snapper's snapshot type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `single` (0).
    Single,
    /// `pre` (1).
    Pre,
    /// `post` (2).
    Post,
}

/// A snapshot, without the text of snapshots that are not pezate's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotInfo {
    /// Number; 0 is the live system ("current").
    pub number: u32,
    /// Type.
    pub kind: Kind,
    /// Number of the pre snapshot, for a post snapshot; else 0.
    pub pre_number: u32,
    /// Creation time, seconds since the epoch (-1 for "current").
    pub date: i64,
    /// Creator's uid as snapper recorded it.
    pub uid: u32,
    /// The plan id, if both description and userdata say it is pezate's
    /// snapshot for the same valid plan id.
    pub plan_id: Option<String>,
}

fn check_raw(raw: &RawSnapshot) -> Result<Kind, SnapshotError> {
    let (number, kind, _pre, _date, _uid, desc, cleanup, ud) = raw;
    if *number > MAX_NUMBER {
        return Err(err("bad_snapshot_number"));
    }
    check_text(desc)?;
    check_text(cleanup)?;
    if ud.len() > MAX_ENTRIES {
        return Err(err("reply_too_long"));
    }
    for (k, v) in ud {
        check_text(k)?;
        check_text(v)?;
    }
    match kind {
        0 => Ok(Kind::Single),
        1 => Ok(Kind::Pre),
        2 => Ok(Kind::Post),
        _ => Err(err("bad_snapshot_type")),
    }
}

fn labelled_plan(desc: &str, ud: &BTreeMap<String, String>) -> Option<String> {
    let id = desc.strip_prefix(DESCRIPTION_PREFIX)?;
    (pezate_plan_model::is_plan_id(id) && ud.get(USERDATA_KEY).map(String::as_str) == Some(id))
        .then(|| id.to_string())
}

/// Check and summarise one snapshot of a list.
pub fn parse_snapshot(raw: &RawSnapshot) -> Result<SnapshotInfo, SnapshotError> {
    let kind = check_raw(raw)?;
    let (number, _, pre_number, date, uid, desc, _, ud) = raw;
    Ok(SnapshotInfo {
        number: *number,
        kind,
        pre_number: *pre_number,
        date: *date,
        uid: *uid,
        plan_id: labelled_plan(desc, ud),
    })
}

/// Check a `ListSnapshots` reply.
pub fn parse_list(raw: &[RawSnapshot]) -> Result<Vec<SnapshotInfo>, SnapshotError> {
    if raw.len() > MAX_SNAPSHOTS {
        return Err(err("too_many_snapshots"));
    }
    let mut out = Vec::with_capacity(raw.len());
    for r in raw {
        let s = parse_snapshot(r)?;
        if out.iter().any(|x: &SnapshotInfo| x.number == s.number) {
            return Err(err("duplicate_snapshot"));
        }
        out.push(s);
    }
    Ok(out)
}

/// Check that a `GetSnapshot` reply is pezate's snapshot `number` for
/// `plan_id`: the same number, a single snapshot, the exact description
/// and userdata value, and the creator's uid.
pub fn check_ours(
    raw: &RawSnapshot,
    plan_id: &str,
    number: SnapshotNumber,
    expected_uid: u32,
) -> Result<(), SnapshotError> {
    let want_desc = description(plan_id)?;
    let kind = check_raw(raw)?;
    let (n, _, pre, _, uid, desc, _, ud) = raw;
    if *n != number.get() {
        return Err(err("snapshot_number_mismatch"));
    }
    if kind != Kind::Single || *pre != 0 {
        return Err(err("not_single_snapshot"));
    }
    if *desc != want_desc {
        return Err(err("description_mismatch"));
    }
    if ud.get(USERDATA_KEY).map(String::as_str) != Some(plan_id) {
        return Err(err("userdata_mismatch"));
    }
    if *uid != expected_uid {
        return Err(err("creator_mismatch"));
    }
    Ok(())
}

/// Map a D-Bus error name to a code. Only the name is read, never the text.
pub fn map_error_name(name: Option<&str>) -> &'static str {
    match name.unwrap_or("") {
        "error.unknown_config" | "error.invalid_config" => "unknown_config",
        "error.no_permissions" => "no_permissions",
        "error.illegal_snapshot" => "no_such_snapshot",
        "error.create_snapshot_failed" => "create_snapshot_failed",
        "error.free_space" => "no_free_space",
        "error.invalid_userdata" => "invalid_userdata",
        "error.config_locked" | "error.config_in_use" => "config_busy",
        "org.freedesktop.DBus.Error.ServiceUnknown"
        | "org.freedesktop.DBus.Error.NameHasNoOwner" => "owner_gone",
        "org.freedesktop.DBus.Error.NoReply"
        | "org.freedesktop.DBus.Error.Timeout"
        | "org.freedesktop.DBus.Error.TimedOut" => "no_reply",
        "org.freedesktop.DBus.Error.AccessDenied" => "bus_access_denied",
        _ => "snapper_call_failed",
    }
}

/// Whether a failed read is worth one retry on a new connection.
fn retry_read(code: &str) -> bool {
    matches!(code, "owner_gone" | "no_reply" | "snapper_call_failed")
}

/// snapper over D-Bus.
pub struct Snapper {
    conn: Connection,
    /// The unique name (`:1.N`) owning snapper's name.
    owner: String,
    settings: SnapperSettings,
}

impl std::fmt::Debug for Snapper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Snapper")
    }
}

fn get_owner(conn: &Connection) -> Result<String, SnapshotError> {
    let bus = conn.with_proxy(DBUS_NAME, DBUS_PATH, TIMEOUT);
    let (owner,): (String,) = bus
        .method_call(DBUS_NAME, "GetNameOwner", (NAME,))
        .map_err(|_| err("snapper_not_running"))?;
    // A unique name is ':' followed by a short dotted number.
    if !(owner.starts_with(':')
        && owner.len() <= 32
        && owner[1..].bytes().all(|b| b.is_ascii_digit() || b == b'.'))
    {
        return Err(err("bad_owner"));
    }
    Ok(owner)
}

impl Snapper {
    /// Connect to the system bus. snapperd is D-Bus activated and exits
    /// when idle: if it has no owner, it is started once with
    /// `StartServiceByName`.
    pub fn connect(settings: SnapperSettings) -> Result<Snapper, SnapshotError> {
        check_settings(&settings)?;
        let (conn, owner) = Snapper::open()?;
        Ok(Snapper {
            conn,
            owner,
            settings,
        })
    }

    fn open() -> Result<(Connection, String), SnapshotError> {
        let mut ch =
            dbus::channel::Channel::open_private(SYSTEM_BUS).map_err(|_| err("bus_unavailable"))?;
        ch.register().map_err(|_| err("bus_unavailable"))?;
        let conn = Connection::from(ch);
        let owner = match get_owner(&conn) {
            Ok(o) => o,
            Err(e) if e.code == "snapper_not_running" => {
                let bus = conn.with_proxy(DBUS_NAME, DBUS_PATH, TIMEOUT);
                let _: (u32,) = bus
                    .method_call(DBUS_NAME, "StartServiceByName", (NAME, 0u32))
                    .map_err(|_| err("snapper_not_running"))?;
                get_owner(&conn)?
            }
            Err(e) => return Err(e),
        };
        Ok((conn, owner))
    }

    fn reconnect(&mut self) -> Result<(), SnapshotError> {
        let (conn, owner) = Snapper::open()?;
        self.conn = conn;
        self.owner = owner;
        Ok(())
    }

    fn call_once<A: AppendAll, R: ReadAll>(
        &self,
        method: &str,
        args: A,
        timeout: Duration,
    ) -> Result<R, SnapshotError> {
        let p = self.conn.with_proxy(self.owner.as_str(), OBJECT, timeout);
        p.method_call(IFACE, method, args)
            .map_err(|e| err(map_error_name(e.name())))
    }

    /// A reading call, retried once on a new connection.
    fn read<A: AppendAll + Clone, R: ReadAll>(
        &mut self,
        method: &str,
        args: A,
    ) -> Result<R, SnapshotError> {
        match self.call_once(method, args.clone(), TIMEOUT) {
            Err(e) if retry_read(e.code) => {
                self.reconnect()?;
                self.call_once(method, args, TIMEOUT)
            }
            other => other,
        }
    }

    /// The configured snapper config (`GetConfig`).
    pub fn get_config(&mut self) -> Result<ConfigInfo, SnapshotError> {
        let name = self.settings.config.clone();
        let (raw,): (RawConfig,) = self.read("GetConfig", (name.as_str(),))?;
        parse_config(raw, &name)
    }

    /// The snapshots of the configured config (`ListSnapshots`).
    pub fn list(&mut self) -> Result<Vec<SnapshotInfo>, SnapshotError> {
        let name = self.settings.config.clone();
        let (raw,): (Vec<RawSnapshot>,) = self.read("ListSnapshots", (name.as_str(),))?;
        parse_list(&raw)
    }

    /// One snapshot of the configured config as snapper returns it
    /// (`GetSnapshot`). Not checked beyond the D-Bus types; check it with
    /// [`check_ours`] before trusting anything in it.
    pub fn get_snapshot(&mut self, number: SnapshotNumber) -> Result<RawSnapshot, SnapshotError> {
        let name = self.settings.config.clone();
        let (raw,): (RawSnapshot,) = self.read("GetSnapshot", (name.as_str(), number.get()))?;
        Ok(raw)
    }

    /// The snapshots of the configured config as snapper returns them
    /// (`ListSnapshots`), checked as [`parse_list`] checks them (sizes,
    /// types, no number twice). The text of snapshots that are not
    /// pezate's must not be passed on by the caller.
    pub fn list_raw(&mut self) -> Result<Vec<RawSnapshot>, SnapshotError> {
        let name = self.settings.config.clone();
        let (raw,): (Vec<RawSnapshot>,) = self.read("ListSnapshots", (name.as_str(),))?;
        parse_list(&raw)?;
        Ok(raw)
    }

    /// The numbers of the snapshots of the configured config
    /// (`ListSnapshots`), from one call on the connection in use, with
    /// `timeout`: never retried and never on a new connection, unlike
    /// every other read here. The reply is checked as [`parse_list`]
    /// checks it; nothing but the numbers is returned. An answer not in
    /// time is `no_reply`.
    pub fn list_once(&mut self, timeout: Duration) -> Result<Vec<u32>, SnapshotError> {
        let name = self.settings.config.clone();
        let (raw,): (Vec<RawSnapshot>,) =
            self.call_once("ListSnapshots", (name.as_str(),), timeout)?;
        Ok(parse_list(&raw)?.iter().map(|s| s.number).collect())
    }

    /// The number of the snapshot that is the btrfs default subvolume
    /// (`GetDefaultSnapshot(s config) -> (b valid, u number)`; the method
    /// and its `bool number` answer are documented in
    /// `doc/dbus-protocol.txt`, the type signature is assumed); `None`
    /// when snapper does not know it (`valid` false).
    pub fn get_default(&mut self) -> Result<Option<u32>, SnapshotError> {
        let name = self.settings.config.clone();
        let (valid, n): (bool, u32) = self.read("GetDefaultSnapshot", (name.as_str(),))?;
        if !valid {
            return Ok(None);
        }
        if n > MAX_NUMBER {
            return Err(err("bad_snapshot_number"));
        }
        Ok(Some(n))
    }

    /// The number of the snapshot mounted as the config's subvolume now,
    /// that is the one booted for the root config
    /// (`GetActiveSnapshot(s config) -> (b valid, u number)`; the method
    /// and its `bool number` answer are documented in
    /// `doc/dbus-protocol.txt`, the type signature is assumed and to be
    /// confirmed on a test VM); `None` when snapper does not know it.
    pub fn get_active(&mut self) -> Result<Option<u32>, SnapshotError> {
        let name = self.settings.config.clone();
        let (valid, n): (bool, u32) = self.read("GetActiveSnapshot", (name.as_str(),))?;
        if !valid {
            return Ok(None);
        }
        if n > MAX_NUMBER {
            return Err(err("bad_snapshot_number"));
        }
        Ok(Some(n))
    }
    /// The settings given to [`Snapper::connect`], checked.
    pub fn settings(&self) -> &SnapperSettings {
        &self.settings
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    const PLAN: &str = "pp-20261121-0001";
    /// The executor's uid in these tests.
    const EXEC_UID: u32 = 990;

    fn s(x: &str) -> String {
        x.to_string()
    }

    fn ours(n: u32) -> RawSnapshot {
        (
            n,
            0,
            0,
            1_790_000_000,
            EXEC_UID,
            description(PLAN).unwrap(),
            s("number"),
            userdata(PLAN).unwrap(),
        )
    }

    fn num(n: u32) -> SnapshotNumber {
        SnapshotNumber::new(n).unwrap()
    }

    #[test]
    fn numbers() {
        assert_eq!(SnapshotNumber::parse("1").unwrap().get(), 1);
        assert_eq!(
            SnapshotNumber::parse("2147483647").unwrap().get(),
            MAX_NUMBER
        );
        assert_eq!(num(42).to_string(), "42");
        for bad in [
            "",
            "0",
            "01",
            "-1",
            "+1",
            " 1",
            "1 ",
            "1.0",
            "2147483648",
            "4294967295",
            "4294967296",
            "99999999999",
            "x",
        ] {
            assert_eq!(
                SnapshotNumber::parse(bad).unwrap_err().code,
                "bad_snapshot_number",
                "{bad:?}"
            );
        }
        assert!(SnapshotNumber::new(0).is_err());
        assert!(SnapshotNumber::new(MAX_NUMBER + 1).is_err());
        assert!(SnapshotNumber::new(u32::MAX).is_err());
    }

    #[test]
    fn labels() {
        assert_eq!(description(PLAN).unwrap(), "pezate:pp-20261121-0001");
        assert_eq!(userdata(PLAN).unwrap().get(USERDATA_KEY).unwrap(), PLAN);
        for bad in ["", "pp-", "pp-A", "pp-a,b", "pp-a=b", "x-1", "pp-../x"] {
            assert_eq!(description(bad).unwrap_err().code, "bad_plan_id");
            assert_eq!(userdata(bad).unwrap_err().code, "bad_plan_id");
        }
        // snapper refuses ',' and '=' in userdata; plan ids cannot hold them.
        let ud = userdata(PLAN).unwrap();
        assert!(ud
            .iter()
            .all(|(k, v)| !k.is_empty() && !k.contains([',', '=']) && !v.contains([',', '='])));
    }

    fn settings() -> SnapperSettings {
        SnapperSettings {
            config: s("root"),
            mount: PathBuf::from("/"),
            min_free_bytes: 1 << 30,
            cleanup: Cleanup::Number,
            expected_uid: EXEC_UID,
        }
    }

    #[test]
    fn settings_checks() {
        check_settings(&settings()).unwrap();
        let code = |f: fn(&mut SnapperSettings)| {
            let mut x = settings();
            f(&mut x);
            check_settings(&x).unwrap_err().code
        };
        assert_eq!(code(|x| x.config = s("")), "bad_config_name");
        assert_eq!(code(|x| x.config = s("ro/ot")), "bad_config_name");
        assert_eq!(code(|x| x.config = "a".repeat(65)), "bad_config_name");
        // Never something that reads as an option of snapper's `-c`.
        for bad in ["-", "-c", "--root", "--ambit", "-x_y"] {
            assert_eq!(check_config_name(bad).unwrap_err().code, "bad_config_name");
        }
        check_config_name("a-").unwrap();
        check_config_name("a--b").unwrap();
        assert_eq!(code(|x| x.mount = PathBuf::from("rel")), "bad_mount");
        assert_eq!(code(|x| x.mount = PathBuf::from("/a/../b")), "bad_mount");
        assert_eq!(code(|x| x.mount = PathBuf::from("/a/")), "bad_mount");
        assert_eq!(code(|x| x.mount = PathBuf::from("/a b")), "bad_mount");
        assert_eq!(code(|x| x.min_free_bytes = 0), "bad_min_free");
        let mut x = settings();
        x.mount = PathBuf::from("/srv/data");
        x.config = s("Data_1-x");
        check_settings(&x).unwrap();
        assert_eq!(Cleanup::None.as_str(), "");
        assert_eq!(Cleanup::Timeline.as_str(), "timeline");
    }

    fn raw_config(name: &str, sub: &str, fstype: &str) -> RawConfig {
        (
            s(name),
            s(sub),
            BTreeMap::from([
                (s("SUBVOLUME"), s(sub)),
                (s("FSTYPE"), s(fstype)),
                (s("ALLOW_USERS"), s("")),
            ]),
        )
    }

    #[test]
    fn config_parsing() {
        let c = parse_config(raw_config("root", "/", "btrfs"), "root").unwrap();
        assert_eq!((c.subvolume.as_str(), c.fstype.as_str()), ("/", "btrfs"));
        check_config_fits(&c, Path::new("/")).unwrap();
        assert_eq!(
            check_config_fits(&c, Path::new("/home")).unwrap_err().code,
            "mount_mismatch"
        );
        let lvm = parse_config(raw_config("root", "/", "lvm(xfs)"), "root").unwrap();
        assert_eq!(
            check_config_fits(&lvm, Path::new("/")).unwrap_err().code,
            "not_btrfs"
        );
        assert_eq!(
            parse_config(raw_config("home", "/", "btrfs"), "root")
                .unwrap_err()
                .code,
            "config_mismatch"
        );
        assert_eq!(
            parse_config(raw_config("root", "rel", "btrfs"), "root")
                .unwrap_err()
                .code,
            "bad_config"
        );
        let mut r = raw_config("root", "/", "btrfs");
        r.2.insert(s("SUBVOLUME"), s("/other"));
        assert_eq!(parse_config(r, "root").unwrap_err().code, "bad_config");
        let mut r = raw_config("root", "/", "btrfs");
        r.2.remove("FSTYPE");
        assert_eq!(parse_config(r, "root").unwrap_err().code, "bad_config");
        let mut r = raw_config("root", "/", "btrfs");
        r.2.insert(s("X"), "v".repeat(MAX_TEXT + 1));
        assert_eq!(parse_config(r, "root").unwrap_err().code, "reply_too_long");
        let mut r = raw_config("root", "/", "btrfs");
        for i in 0..MAX_ENTRIES {
            r.2.insert(format!("K{i}"), s(""));
        }
        assert_eq!(parse_config(r, "root").unwrap_err().code, "reply_too_long");
    }

    #[test]
    fn ours_checks() {
        check_ours(&ours(7), PLAN, num(7), EXEC_UID).unwrap();
        let code = |r: RawSnapshot| check_ours(&r, PLAN, num(7), EXEC_UID).unwrap_err().code;
        assert_eq!(code(ours(8)), "snapshot_number_mismatch");
        let mut r = ours(7);
        r.1 = 1;
        assert_eq!(code(r), "not_single_snapshot");
        let mut r = ours(7);
        r.2 = 6;
        assert_eq!(code(r), "not_single_snapshot");
        let mut r = ours(7);
        r.1 = 3;
        assert_eq!(code(r), "bad_snapshot_type");
        let mut r = ours(7);
        r.5 = s("pezate:pp-20261121-0002");
        assert_eq!(code(r), "description_mismatch");
        let mut r = ours(7);
        r.5 = s("pezate:pp-20261121-0001 ");
        assert_eq!(code(r), "description_mismatch");
        let mut r = ours(7);
        r.7.insert(s(USERDATA_KEY), s("pp-20261121-0002"));
        assert_eq!(code(r), "userdata_mismatch");
        let mut r = ours(7);
        r.7.clear();
        assert_eq!(code(r), "userdata_mismatch");
        // Same number, description and userdata, but created by another
        // user snapper allows (ALLOW_USERS), or by root: not ours.
        let mut r = ours(7);
        r.4 = 1000;
        assert_eq!(code(r), "creator_mismatch");
        let mut r = ours(7);
        r.4 = 0;
        assert_eq!(code(r), "creator_mismatch");
        // The uid is always checked, whatever value is expected.
        assert_eq!(
            check_ours(&ours(7), PLAN, num(7), 0).unwrap_err().code,
            "creator_mismatch"
        );
        let mut r = ours(7);
        r.6 = "c".repeat(MAX_TEXT + 1);
        assert_eq!(code(r), "reply_too_long");
        assert_eq!(
            check_ours(&ours(7), "bad", num(7), EXEC_UID)
                .unwrap_err()
                .code,
            "bad_plan_id"
        );
        let mut r = ours(7);
        r.0 = u32::MAX;
        assert_eq!(code(r), "bad_snapshot_number");
    }

    #[test]
    fn list_parsing() {
        let current: RawSnapshot = (0, 0, 0, -1, 0, s("current"), s(""), BTreeMap::new());
        let other: RawSnapshot = (
            3,
            1,
            0,
            1_790_000_000,
            0,
            s("zypp(zypper)"),
            s("number"),
            BTreeMap::from([(s("important"), s("yes"))]),
        );
        let mut spoof = ours(9);
        spoof.7.insert(s(USERDATA_KEY), s("pp-other"));
        let l = parse_list(&[current, other, ours(5), spoof]).unwrap();
        assert_eq!(l.len(), 4);
        assert_eq!(l[0].number, 0);
        assert_eq!(l[1].kind, Kind::Pre);
        assert_eq!(l[1].plan_id, None);
        assert_eq!(l[2].plan_id.as_deref(), Some(PLAN));
        assert_eq!(l[3].plan_id, None);
        assert_eq!(
            parse_list(&[ours(5), ours(5)]).unwrap_err().code,
            "duplicate_snapshot"
        );
        let many: Vec<RawSnapshot> = (1..=MAX_SNAPSHOTS as u32 + 1).map(ours).collect();
        assert_eq!(parse_list(&many).unwrap_err().code, "too_many_snapshots");
        let mut bad = ours(5);
        bad.1 = 9;
        assert_eq!(parse_list(&[bad]).unwrap_err().code, "bad_snapshot_type");
    }

    #[test]
    fn error_names() {
        assert_eq!(
            map_error_name(Some("error.unknown_config")),
            "unknown_config"
        );
        assert_eq!(
            map_error_name(Some("error.no_permissions")),
            "no_permissions"
        );
        assert_eq!(
            map_error_name(Some("error.illegal_snapshot")),
            "no_such_snapshot"
        );
        assert_eq!(
            map_error_name(Some("org.freedesktop.DBus.Error.ServiceUnknown")),
            "owner_gone"
        );
        assert_eq!(
            map_error_name(Some("org.freedesktop.DBus.Error.NoReply")),
            "no_reply"
        );
        assert_eq!(
            map_error_name(Some("error.something")),
            "snapper_call_failed"
        );
        assert_eq!(map_error_name(None), "snapper_call_failed");
        assert!(retry_read("owner_gone"));
        assert!(!retry_read("no_permissions"));
        assert_eq!(err("no_reply").to_string(), "no_reply");
    }

    /// Reads only (GetConfig, ListSnapshots). Skipped unless
    /// PEZATE_REQUIRE_SNAPPER is set; then snapper must be reachable. The
    /// config is PEZATE_SNAPPER_CONFIG, default `root`, mounted at `/`
    /// unless PEZATE_SNAPPER_MOUNT says otherwise.
    #[test]
    fn live_read() {
        if std::env::var_os("PEZATE_REQUIRE_SNAPPER").is_none() {
            eprintln!("skipped: PEZATE_REQUIRE_SNAPPER not set");
            return;
        }
        let mut st = settings();
        if let Ok(c) = std::env::var("PEZATE_SNAPPER_CONFIG") {
            st.config = c;
        }
        if let Ok(m) = std::env::var("PEZATE_SNAPPER_MOUNT") {
            st.mount = PathBuf::from(m);
        }
        let mut sn = Snapper::connect(st.clone()).unwrap();
        let c = sn.get_config().unwrap();
        assert_eq!(c.name, st.config);
        let l = sn.list().unwrap();
        assert!(l.iter().any(|x| x.number == 0), "no current entry");
        eprintln!(
            "config {} ({}) on {}: {} snapshots, {} pezate's",
            c.name,
            c.fstype,
            c.subvolume,
            l.len(),
            l.iter().filter(|x| x.plan_id.is_some()).count()
        );
    }
}

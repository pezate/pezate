// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Snapshots before an apply, behind [`SnapshotBackend`], with snapper over
//! D-Bus (`org.opensuse.Snapper`) as the first backend.
//!
//! The executor takes one snapshot per plan, stores the number it gets
//! back, and only ever rolls back to that stored number. A snapshot is
//! labelled with the description `pezate:<plan_id>` and the userdata
//! `pezate_plan_id=<plan_id>`; both, and the creator uid snapper recorded
//! (which must be the executor's), are checked before the number is
//! trusted. Free space on the snapshotted mount is checked first (statvfs).
//!
//! The reading part (the numbers, labels and checks, and [`Snapper`] with
//! its reading calls) lives in the rollback host crate, which the root
//! rollback helper links, and is re-exported here under its old names.
//! Only this module takes a snapshot.
//!
//! # The snapper D-Bus API used to take a snapshot
//!
//! As in the reading part, where each fact comes from is said with it:
//! snapper's `doc/dbus-protocol.txt`, snapper(8), snapper-configs(5), or
//! "assumed".
//!
//! - That the caller's permission is checked for `GetConfig` as for
//!   `CreateSingleSnapshot` is assumed (see
//!   [`SnapshotBackend::check_access`]).
//! - `CreateSingleSnapshot(s config, s description, s cleanup, a{ss}
//!   userdata) -> u number`: method, arguments and the returned number
//!   documented in `doc/dbus-protocol.txt`, type signature assumed. That
//!   the server sets the snapshot's uid to the caller's is assumed.
//!   snapper(8) documents userdata as string key-value pairs, written on
//!   its command line as `key=value` separated by `,`; that the server
//!   refuses empty keys, and keys or values containing `,` or `=`, is
//!   assumed (pezate never sends such userdata anyway).
//! - A user snapper allows can change a snapshot's description and
//!   userdata later (`SetSnapshot`), but not the uid the server recorded.
//!
//! # Rollback is not available over D-Bus
//!
//! The method list in `doc/dbus-protocol.txt` has `GetDefaultSnapshot`
//! and `GetActiveSnapshot` but no method that sets the default subvolume,
//! and the same file says that "due to security concerns there are no
//! methods to get, compare or revert files". snapper(8) documents that
//! `snapper rollback` creates two snapshots and sets the default
//! subvolume. That it sets the default subvolume in the client process
//! itself (the btrfs default-subvolume ioctl), and so needs root in the
//! client, is assumed. So [`Snapper::rollback`] checks the snapshot and
//! then returns `rollback_not_available_over_dbus`; how the executor gets
//! a rollback is still to be decided (no workaround here).
//!
//! # Calls
//!
//! As in `systemd.rs` and `packagekit.rs`: the system bus at its fixed
//! address, calls to the unique name owning `org.opensuse.Snapper`, a
//! timeout on every call, D-Bus error text never passed on. Reads are
//! retried once on a new connection if the call fails. Creating is
//! retried only when the bus says the owner is gone (the call was not
//! delivered); a timeout while creating is not retried, since the
//! snapshot may exist, and the error is returned instead.
//!
//! Descriptions and userdata of snapshots that are not pezate's are never
//! passed on.

use std::time::Duration;

use dbus::blocking::Connection;
use pezate_exec::Rollback;

pub use pezate_rollback_host::snapper::{
    check_config_fits, check_config_name, check_ours, check_settings, description, map_error_name,
    parse_config, parse_list, parse_snapshot, userdata, Cleanup, ConfigInfo, Kind, RawConfig,
    RawSnapshot, Snapper, SnapperSettings, SnapshotError, SnapshotInfo, SnapshotNumber,
    DESCRIPTION_PREFIX, MAX_CONFIG_NAME, MAX_ENTRIES, MAX_NUMBER, MAX_SNAPSHOTS, MAX_TEXT,
    USERDATA_KEY,
};
use pezate_rollback_host::snapper::{IFACE, OBJECT};

/// Timeout for `CreateSingleSnapshot` (snapper may run plugins).
const CREATE_TIMEOUT: Duration = Duration::from_secs(120);

fn err(code: &'static str) -> SnapshotError {
    SnapshotError { code }
}

// The connection `create` takes its snapshot on. This mirrors the host
// crate's private opener (`Snapper::open` and `get_owner` there), which
// does not hand out its connection; it decides nothing of its own: the
// same private system bus, the same `GetNameOwner` and one
// `StartServiceByName`, the same timeout, owner check and error codes.

const NAME: &str = "org.opensuse.Snapper";
const SYSTEM_BUS: &str = "unix:path=/run/dbus/system_bus_socket";
const DBUS_NAME: &str = "org.freedesktop.DBus";
const DBUS_PATH: &str = "/org/freedesktop/DBus";
/// Timeout for a call to the bus itself.
const BUS_TIMEOUT: Duration = Duration::from_secs(25);

fn get_owner(conn: &Connection) -> Result<String, SnapshotError> {
    let bus = conn.with_proxy(DBUS_NAME, DBUS_PATH, BUS_TIMEOUT);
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

/// A private connection to the system bus and the unique name owning
/// snapper's, starting snapperd once if it has no owner.
fn open() -> Result<(Connection, String), SnapshotError> {
    let mut ch =
        dbus::channel::Channel::open_private(SYSTEM_BUS).map_err(|_| err("bus_unavailable"))?;
    ch.register().map_err(|_| err("bus_unavailable"))?;
    let conn = Connection::from(ch);
    let owner = match get_owner(&conn) {
        Ok(o) => o,
        Err(e) if e.code == "snapper_not_running" => {
            let bus = conn.with_proxy(DBUS_NAME, DBUS_PATH, BUS_TIMEOUT);
            let _: (u32,) = bus
                .method_call(DBUS_NAME, "StartServiceByName", (NAME, 0u32))
                .map_err(|_| err("snapper_not_running"))?;
            get_owner(&conn)?
        }
        Err(e) => return Err(e),
    };
    Ok((conn, owner))
}

/// A place to take snapshots before an apply.
///
/// The executor stores the number [`SnapshotBackend::create`] returns and
/// passes only that number to [`SnapshotBackend::verify`] and
/// [`SnapshotBackend::rollback`].
pub trait SnapshotBackend {
    /// Check free space, then take a snapshot labelled for `plan_id`, and
    /// return its number.
    fn create(&mut self, plan_id: &str) -> Result<SnapshotNumber, SnapshotError>;
    /// Check that `number` exists and was taken for `plan_id`.
    fn verify(&mut self, plan_id: &str, number: SnapshotNumber) -> Result<(), SnapshotError>;
    /// Roll back to `number` after checking it as [`SnapshotBackend::verify`]
    /// does. Says whether a reboot is needed for it to take effect.
    fn rollback(
        &mut self,
        plan_id: &str,
        number: SnapshotNumber,
    ) -> Result<Rollback, SnapshotError>;
    /// Check, reading only, that the backend lets the executor's user take
    /// snapshots of the configured config, so that a missing permission
    /// is found before a person approves anything. Creates nothing. With
    /// snapper, `no_permissions` means the user is not in the config's
    /// `ALLOW_USERS` (or `ALLOW_GROUPS`).
    fn check_access(&mut self) -> Result<(), SnapshotError>;
}

/// The free-space decision: `bavail` blocks of `frsize` bytes free to
/// unprivileged users, against the minimum. Returns the free bytes.
///
/// On btrfs, statvfs's free space is an estimate; the minimum should leave
/// room for that.
pub fn check_free_space(
    bavail: u64,
    frsize: u64,
    min_free_bytes: u64,
) -> Result<u64, SnapshotError> {
    if frsize == 0 {
        return Err(err("bad_statvfs"));
    }
    // An overflow means far more than any minimum.
    let free = bavail.saturating_mul(frsize);
    if free < min_free_bytes {
        return Err(err("not_enough_free_space"));
    }
    Ok(free)
}

/// The free space on the snapshotted mount, against the minimum.
fn free_space(settings: &SnapperSettings) -> Result<u64, SnapshotError> {
    let st = rustix::fs::statvfs(&settings.mount).map_err(|_| err("statvfs_failed"))?;
    // The RDONLY flag is not checked here. The executor runs with
    // systemd ProtectSystem=strict, so in its own mount namespace the
    // mount is read-only even when the filesystem is writable; the flag
    // describes this process's view, not where snapperd writes. The free
    // blocks and block size come from the filesystem itself, so they are
    // the same in every namespace. A filesystem that is really read-only
    // makes snapperd's CreateSingleSnapshot fail, and that error is
    // refused.
    check_free_space(st.f_bavail, st.f_frsize, settings.min_free_bytes)
}

/// One `CreateSingleSnapshot` call on `conn` to `owner`.
fn create_once(
    conn: &Connection,
    owner: &str,
    args: (&str, &str, &str, std::collections::BTreeMap<String, String>),
) -> Result<(u32,), SnapshotError> {
    let p = conn.with_proxy(owner, OBJECT, CREATE_TIMEOUT);
    p.method_call(IFACE, "CreateSingleSnapshot", args)
        .map_err(|e| err(map_error_name(e.name())))
}

impl SnapshotBackend for Snapper {
    /// Checks the config (btrfs, the configured mount) and free space,
    /// calls `CreateSingleSnapshot`, and reads the new snapshot back with
    /// [`SnapshotBackend::verify`].
    fn create(&mut self, plan_id: &str) -> Result<SnapshotNumber, SnapshotError> {
        let desc = description(plan_id)?;
        let ud = userdata(plan_id)?;
        let config = self.get_config()?;
        check_config_fits(&config, &self.settings().mount)?;
        free_space(self.settings())?;
        let name = self.settings().config.clone();
        let cleanup = self.settings().cleanup.as_str();
        let args = (name.as_str(), desc.as_str(), cleanup, ud);
        // Its own connection: the reading one offers no writing call.
        let (conn, owner) = open()?;
        let got = create_once(&conn, &owner, args.clone());
        let (n,) = match got {
            // Not delivered: safe to send again.
            Err(e) if e.code == "owner_gone" => {
                let (conn, owner) = open()?;
                create_once(&conn, &owner, args)?
            }
            other => other?,
        };
        let number = SnapshotNumber::new(n)?;
        self.verify(plan_id, number)?;
        Ok(number)
    }

    fn verify(&mut self, plan_id: &str, number: SnapshotNumber) -> Result<(), SnapshotError> {
        description(plan_id)?;
        let raw = self.get_snapshot(number)?;
        check_ours(&raw, plan_id, number, self.settings().expected_uid)
    }

    /// Checks the snapshot, then fails with
    /// `rollback_not_available_over_dbus`: snapper's D-Bus interface cannot
    /// set the default subvolume (see the module documentation).
    fn rollback(
        &mut self,
        plan_id: &str,
        number: SnapshotNumber,
    ) -> Result<Rollback, SnapshotError> {
        self.verify(plan_id, number)?;
        Err(err("rollback_not_available_over_dbus"))
    }

    /// `GetConfig` for the configured config. snapper(8) and
    /// snapper-configs(5) document who may use a config: root always, then
    /// the users in its `ALLOW_USERS` and the groups in its
    /// `ALLOW_GROUPS`. That snapperd applies this same check to
    /// `GetConfig` as to `CreateSingleSnapshot`, so that a refusal here is
    /// the refusal the snapshot would get, is assumed; to be confirmed by
    /// observing snapper on a test VM, and guarded by tests. `GetConfig`
    /// was chosen over `ListSnapshots`, assumed to be checked the same
    /// way, for its small, fixed-size answer
    /// (one config, already parsed for [`SnapshotBackend::create`])
    /// instead of a list of up to [`MAX_SNAPSHOTS`] entries. The answer
    /// is checked as [`parse_config`] checks it.
    fn check_access(&mut self) -> Result<(), SnapshotError> {
        self.get_config().map(|_| ())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn free_space() {
        assert_eq!(check_free_space(256, 4096, 1 << 20).unwrap(), 1 << 20);
        assert_eq!(
            check_free_space(255, 4096, 1 << 20).unwrap_err().code,
            "not_enough_free_space"
        );
        assert_eq!(
            check_free_space(0, 4096, 1).unwrap_err().code,
            "not_enough_free_space"
        );
        assert_eq!(
            check_free_space(u64::MAX, 4096, u64::MAX).unwrap(),
            u64::MAX
        );
        assert_eq!(check_free_space(1, 0, 1).unwrap_err().code, "bad_statvfs");
    }
}

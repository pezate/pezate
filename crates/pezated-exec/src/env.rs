// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! What the daemon reads from its environment: systemd socket activation
//! variables, and the users and groups in `/etc/passwd` and `/etc/group`.
//!
//! # Socket activation
//!
//! The architecture plans socket units that hand the listening sockets to
//! the executor (`LISTEN_FDS`, `LISTEN_PID`, `LISTEN_FDNAMES`). Turning a
//! received descriptor number into a listener needs `from_raw_fd`, which is
//! `unsafe`, and this workspace forbids `unsafe`. So the variables are
//! parsed (to tell a misconfigured unit apart from a plain start), and the
//! daemon refuses to start when sockets were passed
//! (`socket_activation_unsupported`) rather than bind new ones beside them.
//!
//! # Users and groups
//!
//! Read once at start from the files only, never through NSS (LDAP, sssd),
//! as the architecture asks for `SO_PEERCRED` checks.

use std::path::Path;

use crate::codes::StartError;

pub use pezate_rollback_core::accounts::{group, user, MAX_ACCOUNTS_FILE};

/// The first descriptor systemd passes.
pub const LISTEN_FDS_START: i32 = 3;

/// Sockets passed by systemd: descriptor number and name.
pub type Passed = Vec<(i32, String)>;

/// Parse the socket activation variables. `None` when no sockets were
/// passed to this process (variables absent, or `LISTEN_PID` names another
/// process). A malformed value is `bad_environment`.
pub fn listen_fds(
    pid: Option<&str>,
    fds: Option<&str>,
    names: Option<&str>,
    my_pid: u32,
) -> Result<Option<Passed>, StartError> {
    let (Some(pid), Some(fds)) = (pid, fds) else {
        return Ok(None);
    };
    let bad = || StartError::new("bad_environment");
    let pid: u32 = number(pid).ok_or_else(bad)?;
    if pid != my_pid {
        return Ok(None);
    }
    let n: u32 = number(fds).ok_or_else(bad)?;
    if n == 0 {
        return Ok(None);
    }
    if n > 64 {
        return Err(bad());
    }
    let names: Vec<String> = match names {
        Some(s) => s.split(':').map(str::to_string).collect(),
        None => (0..n).map(|_| "unknown".to_string()).collect(),
    };
    if names.len() != n as usize {
        return Err(bad());
    }
    let mut out = Vec::new();
    for (i, name) in names.into_iter().enumerate() {
        let fd = LISTEN_FDS_START
            .checked_add(i32::try_from(i).map_err(|_| bad())?)
            .ok_or_else(bad)?;
        out.push((fd, name));
    }
    Ok(Some(out))
}

fn number<T: std::str::FromStr>(s: &str) -> Option<T> {
    if s.is_empty() || s.len() > 10 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// Read an accounts file, bounded
/// ([`pezate_rollback_host::accounts::read_accounts`]).
pub fn read_accounts(path: &Path) -> Result<Vec<u8>, StartError> {
    pezate_rollback_host::accounts::read_accounts(path).map_err(StartError::new)
}

/// The uid of this process, from the owner of `/proc/self`
/// ([`pezate_rollback_host::accounts::my_uid`]).
pub fn my_uid() -> Result<u32, StartError> {
    pezate_rollback_host::accounts::my_uid().map_err(StartError::new)
}

/// The gid of this process, from the group of `/proc/self`
/// ([`pezate_rollback_host::accounts::my_gid`]).
pub fn my_gid() -> Result<u32, StartError> {
    pezate_rollback_host::accounts::my_gid().map_err(StartError::new)
}

/// The service users that may never use `admin.sock`, even if added to
/// `pezate-admin` by mistake, when they exist on the host. The same fixed
/// names as `SERVICE_USERS` in `packaging/polkit-1/pezate-deny.rules`
/// (from `packaging/sysusers.d/pezate.conf` and the `User=` lines of the
/// units): executor, planner, collector, plan auditor, notifier,
/// discovery scanner, setup and the gpgv child. Keep the two lists the
/// same. The list itself is `pezate_approval::SERVICE_USERS`, shared with
/// `pezate-config-apply --from-setup`.
pub const ADMIN_DENIED_USERS: [&str; 8] = pezate_approval::SERVICE_USERS;

/// The uids denied on `admin.sock`: `me` (the daemon's own uid) and the
/// uid of each of [`ADMIN_DENIED_USERS`] found in `passwd` (an
/// `/etc/passwd` file). A user that is not on the host (an optional
/// service not installed) is skipped; the users the daemon cannot start
/// without (`pezate`, `pezate-audit`) are required by the caller. Sorted,
/// without repeats.
pub fn admin_deny_uids(passwd: &[u8], me: u32) -> Vec<u32> {
    let mut deny: Vec<u32> = ADMIN_DENIED_USERS
        .iter()
        .filter_map(|name| user(passwd, name).map(|(uid, _)| uid))
        .collect();
    deny.push(me);
    deny.sort_unstable();
    deny.dedup();
    deny
}

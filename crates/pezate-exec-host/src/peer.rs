// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Who is on the other end of a Unix socket.
//!
//! The kernel's `SO_PEERCRED` gives the uid, gid and pid of the process that
//! connected. Groups are not checked here: each socket file's owner, group
//! and mode `0660` decide who may connect at all. The pid is recorded but
//! never used to look anything up or to decide anything (`/proc/<pid>`
//! may by then be another process). It may also be unknown: a peer
//! whose process is not in the reader's pid namespace has pid 0
//! (`pid_namespaces(7)`), which [`pid_from_raw`] reads as no pid. When
//! the credentials cannot be read at all, [`peer`] returns an error and
//! the connection is not served.

use std::os::unix::net::UnixStream;

/// The peer of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peer {
    /// Process id, for the log only; `None` when the kernel gave none
    /// (pid 0: the peer is outside this pid namespace).
    pub pid: Option<u32>,
    /// User id.
    pub uid: u32,
    /// Group id.
    pub gid: u32,
}

/// The peer of `stream`.
pub fn peer(stream: &UnixStream) -> std::io::Result<Peer> {
    let c = rustix::net::sockopt::get_socket_peercred(stream)?;
    Ok(Peer {
        pid: pid_from_raw(c.pid.as_raw_nonzero().get()),
        uid: c.uid.as_raw(),
        gid: c.gid.as_raw(),
    })
}

/// The pid from `SO_PEERCRED`'s raw value: none for 0 (and for any value
/// that is not a positive pid). This function itself does not fail; the
/// pid takes no part in deciding who may use a socket.
pub fn pid_from_raw(raw: i32) -> Option<u32> {
    u32::try_from(raw).ok().filter(|&p| p != 0)
}

/// Accept only these uids (for `audit.sock`, the auditor's; for
/// `plan.sock`, the planner's).
pub fn allowed(p: &Peer, uids: &[u32]) -> bool {
    uids.contains(&p.uid)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn peer_is_this_process() {
        let (a, _b) = UnixStream::pair().unwrap();
        let p = peer(&a).unwrap();
        assert_eq!(p.pid, Some(std::process::id()));
        use std::os::unix::fs::MetadataExt;
        let me = std::fs::metadata("/proc/self").unwrap().uid();
        assert_eq!(p.uid, me);
        assert!(allowed(&p, &[p.uid]));
        assert!(!allowed(&p, &[p.uid.wrapping_add(1)]));
    }

    #[test]
    fn pid_0_is_no_pid() {
        assert_eq!(pid_from_raw(0), None);
        assert_eq!(pid_from_raw(-1), None);
        assert_eq!(pid_from_raw(1), Some(1));
        assert_eq!(pid_from_raw(i32::MAX), Some(i32::MAX as u32));
    }

    #[test]
    fn a_peer_without_pid_is_judged_by_its_uid_alone() {
        let p = Peer {
            pid: None,
            uid: 1000,
            gid: 1000,
        };
        assert!(allowed(&p, &[1000]));
        assert!(!allowed(&p, &[0]));
    }
}

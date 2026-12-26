// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The limits on connections, so that no client of one socket can keep a
//! person from `admin.sock`.
//!
//! Each socket has its own pool of connections served at once
//! ([`limit`]), and in each pool a cap per peer uid (`SO_PEERCRED`, read
//! when the connection is accepted, as `unix(7)` and `socket(7)` describe
//! it: the credentials of the peer at `connect` time). On `admin.sock`
//! one place is kept for uid 0: uids other than root may hold at most
//! [`Limit::shared`] connections between them, so root can always reach
//! the executor to `pause` and `rollback`.
//!
//! | Socket | Pool | Per uid | For root only |
//! |---|---|---|---|
//! | `plan.sock` | 4 | 4 | 0 |
//! | `admin.sock` | 8 | 3 (root: 8) | 1 |
//! | `audit.sock` | 4 | 4 | 0 |
//!
//! The numbers: together the same 16 connection threads as the one shared
//! limit had before, so the executor's threads stay bounded. The planner
//! and the auditor each send one request at a time and are the only uid
//! their socket lets through, so their cap is their pool. On `admin.sock`
//! a person runs one command at a time (`show`, then `approve`, each its
//! own connection), so 3 leaves room for a second terminal or a script
//! next to it, and it takes three members of `pezate-admin` together to
//! fill the 7 places not kept for root.
//!
//! The order on a new connection, all in the socket's accepting thread
//! and none of it waiting on the peer: the peer's credentials, the
//! socket's policy (`peer_not_allowed`, as before), then the limits. A
//! connection refused by a limit gets one fixed line, the error
//! [`pezate_ipc::EXECUTOR_BUSY`] with [`pezate_ipc::EXECUTOR_BUSY_DETAIL`],
//! written without blocking (the socket is fresh, so the line fits its
//! buffer; if it did not, nothing more is tried), and is closed; nothing
//! of it is read.
//!
//! A connection that is served must send its whole request within
//! [`REQUEST_DEADLINE`] of being accepted, however it spreads its bytes
//! (each read is also still bounded by the daemon's I/O timeout); the
//! answer must likewise be taken within that long of the start of its
//! write. Past either, the connection is closed without an answer.
//!
//! Each of these is one journal line (stderr under systemd, priority
//! `<4>`), of fixed words and numbers only:
//!
//! ```text
//! pezated-exec connection_refused socket=<socket> uid=<uid> code=executor_busy limit=socket|uid
//! pezated-exec connection_closed socket=<socket> uid=<uid> code=request_timeout
//! pezated-exec peer_not_allowed socket=<socket> uid=<uid> gid=<gid>
//! ```
//!
//! each at most once per socket, uid and line in [`NOTE_WINDOW`], the next
//! one adding ` suppressed=<n>`, the lines left out between
//! ([`crate::thin::Notes`], the design of the `check` refusals), with at
//! most [`MAX_NOTED`] counters kept. When the counters are full (many
//! uids), the lines of the socket, uid and event pairs without a counter
//! share one window: at most one of them is written in [`NOTE_WINDOW`],
//! and the next such line, or the next line of any pair once its own
//! window is over, adds ` suppressed_untracked=<n>`, how many of those
//! were left out (their socket, uid and event not kept). So these lines
//! are at most `MAX_NOTED + 1` in each window, whatever the peers do.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::server::Kind;
use crate::thin::Notes;

/// The longest a served connection may take to send its whole request,
/// counted from its accept, and to take its whole answer, counted from
/// the start of the write.
pub const REQUEST_DEADLINE: Duration = Duration::from_secs(5);

/// At most one journal line per socket, uid and line in this long.
pub const NOTE_WINDOW: Duration = Duration::from_secs(60);

/// Most counters of journal lines kept at once.
pub const MAX_NOTED: usize = 256;

/// The fixed code of a connection closed at [`REQUEST_DEADLINE`].
pub const REQUEST_TIMEOUT: &str = "request_timeout";

/// The limits of one socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limit {
    /// Most connections served at once on the socket.
    pub pool: usize,
    /// Most connections of one uid other than root at once.
    pub per_uid: usize,
    /// Places of the pool only uid 0 may take.
    pub root_reserve: usize,
}

/// `plan.sock`.
pub const PLAN: Limit = Limit {
    pool: 4,
    per_uid: 4,
    root_reserve: 0,
};

/// `admin.sock`.
pub const ADMIN: Limit = Limit {
    pool: 8,
    per_uid: 3,
    root_reserve: 1,
};

/// `audit.sock`.
pub const AUDIT: Limit = Limit {
    pool: 4,
    per_uid: 4,
    root_reserve: 0,
};

/// The limits of socket `k`.
pub fn limit(k: Kind) -> Limit {
    match k {
        Kind::Plan => PLAN,
        Kind::Admin => ADMIN,
        Kind::Audit => AUDIT,
    }
}

impl Limit {
    /// Most connections `uid` may hold at once: the whole pool for root.
    pub fn cap(&self, uid: u32) -> usize {
        if uid == 0 {
            self.pool
        } else {
            self.per_uid
        }
    }

    /// Most connections all uids other than root may hold together.
    pub fn shared(&self) -> usize {
        self.pool.saturating_sub(self.root_reserve)
    }
}

/// Which limit refused a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Full {
    /// The socket's pool (for a uid other than root: the part not kept
    /// for root).
    Socket,
    /// The peer uid's own cap on this socket.
    Uid,
}

impl Full {
    /// The fixed word of the journal line (`limit=`).
    pub fn word(self) -> &'static str {
        match self {
            Full::Socket => "socket",
            Full::Uid => "uid",
        }
    }
}

#[derive(Debug, Default)]
struct Counts {
    total: BTreeMap<Kind, usize>,
    per_uid: BTreeMap<(Kind, u32), usize>,
}

/// The connections served at once, per socket and per (socket, uid).
#[derive(Debug, Default)]
pub struct Pools {
    counts: Mutex<Counts>,
}

/// One place taken in a pool, given back when dropped.
#[derive(Debug)]
pub struct Slot {
    pools: Arc<Pools>,
    k: Kind,
    uid: u32,
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.pools.release(self.k, self.uid);
    }
}

impl Pools {
    fn counts(&self) -> std::sync::MutexGuard<'_, Counts> {
        match self.counts.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        }
    }

    /// Take a place on socket `k` for `uid`, or the limit that is full.
    /// The uid's own cap is looked at first.
    pub fn acquire(self: &Arc<Self>, k: Kind, uid: u32) -> Result<Slot, Full> {
        let l = limit(k);
        let mut c = self.counts();
        let total = c.total.get(&k).copied().unwrap_or(0);
        let mine = c.per_uid.get(&(k, uid)).copied().unwrap_or(0);
        if mine >= l.cap(uid) {
            return Err(Full::Uid);
        }
        let room = if uid == 0 { l.pool } else { l.shared() };
        if total >= room {
            return Err(Full::Socket);
        }
        c.total.insert(k, total.saturating_add(1));
        c.per_uid.insert((k, uid), mine.saturating_add(1));
        Ok(Slot {
            pools: self.clone(),
            k,
            uid,
        })
    }

    fn release(&self, k: Kind, uid: u32) {
        let mut c = self.counts();
        if let Some(t) = c.total.get_mut(&k) {
            *t = t.saturating_sub(1);
        }
        match c.per_uid.get(&(k, uid)).copied() {
            Some(n) if n > 1 => {
                c.per_uid.insert((k, uid), n - 1);
            }
            _ => {
                c.per_uid.remove(&(k, uid));
            }
        }
    }

    /// The connections held on socket `k`.
    pub fn held(&self, k: Kind) -> usize {
        self.counts().total.get(&k).copied().unwrap_or(0)
    }
}

/// What a journal line is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Event {
    /// Refused by a limit.
    Busy(Full),
    /// Closed at [`REQUEST_DEADLINE`].
    Timeout,
    /// Refused by the socket's policy.
    NotAllowed,
}

/// The text of one journal line, without the priority prefix. `gid` is
/// written only for [`Event::NotAllowed`].
pub fn line(k: Kind, uid: u32, gid: u32, ev: Event, suppressed: u64) -> String {
    let socket = k.file();
    let mut s = match ev {
        Event::Busy(f) => format!(
            "pezated-exec connection_refused socket={socket} uid={uid} code={} limit={}",
            pezate_ipc::EXECUTOR_BUSY,
            f.word()
        ),
        Event::Timeout => format!(
            "pezated-exec connection_closed socket={socket} uid={uid} code={REQUEST_TIMEOUT}"
        ),
        Event::NotAllowed => {
            format!("pezated-exec peer_not_allowed socket={socket} uid={uid} gid={gid}")
        }
    };
    if suppressed > 0 {
        s.push_str(&format!(" suppressed={suppressed}"));
    }
    s
}

/// The thinning of the journal lines of the connections.
#[derive(Debug)]
pub struct Journal {
    notes: Mutex<Notes<(Kind, u32, Event), ()>>,
}

/// The journal's lines are never lost (their write is not checked), so
/// the only untracked ones are those left out while the counters were
/// full: one group for all of them.
fn no_group(_: &(Kind, u32, Event)) {}

impl Default for Journal {
    fn default() -> Journal {
        Journal {
            notes: Mutex::new(Notes::new(NOTE_WINDOW, MAX_NOTED, no_group)),
        }
    }
}

impl Journal {
    /// The line for `ev` on socket `k` from `uid` at `now`, when one is
    /// due.
    pub fn note(&self, k: Kind, uid: u32, gid: u32, ev: Event, now: Instant) -> Option<String> {
        let mut n = match self.notes.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        // One group (`no_group`): nothing is ever carried for another, the
        // line's `suppressed_untracked` holds every count left out.
        n.once((k, uid, ev), now).map(|(due, _)| {
            let mut l = line(k, uid, gid, ev, due.suppressed);
            if due.untracked > 0 {
                l.push_str(&format!(" suppressed_untracked={}", due.untracked));
            }
            l
        })
    }
}

#[cfg(test)]
#[path = "conn_tests.rs"]
mod tests;

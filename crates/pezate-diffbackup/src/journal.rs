// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The fixed line every restore leaves in root's journal, sent by the
//! helper itself while it runs, so that the journal attributes it to this
//! process (and to its unit) and the executor can neither write nor
//! remove it.
//!
//! Written from the systemd documentation of the journal's native
//! protocol and sd_journal_print(3) (no source of systemd was read): one
//! datagram to the `AF_UNIX` socket [`JOURNAL_SOCKET`], holding
//! `FIELD=value` lines each ended by a newline. Every value here is of a
//! fixed shape with no newline (a plan id the arguments already checked,
//! fixed words and numbers), so the binary form for values with a newline
//! is never needed; a value that would need it is refused. `logger(1)`
//! and `systemd-cat(1)` are not used. The send is bounded by
//! [`SEND_TIMEOUT`].

use std::os::unix::net::UnixDatagram;
use std::path::Path;
use std::time::Duration;

/// The journal's native socket.
pub const JOURNAL_SOCKET: &str = "/run/systemd/journal/socket";
/// `SYSLOG_IDENTIFIER`.
pub const IDENTIFIER: &str = "pezate-diffbackup";
/// The bound on one send.
pub const SEND_TIMEOUT: Duration = Duration::from_secs(2);

/// What the restore tells the journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreLine {
    /// The plan.
    pub plan_id: String,
    /// The code it ended with.
    pub outcome: &'static str,
    /// By hand.
    pub by_hand: bool,
    /// Packages installed again.
    pub packages: u32,
    /// Conffiles left as they are.
    pub conffiles_kept: u32,
}

impl RestoreLine {
    /// `MESSAGE`.
    pub fn message(&self) -> String {
        format!(
            "pezate-diffbackup: restore plan_id={} outcome={} by_hand={} packages={} conffiles_kept={}",
            self.plan_id, self.outcome, self.by_hand, self.packages, self.conffiles_kept
        )
    }

    /// The datagram; `None` when a value would hold a newline.
    pub fn datagram(&self, priority: u8) -> Option<Vec<u8>> {
        let msg = self.message();
        if msg.contains('\n') {
            return None;
        }
        Some(
            format!(
                "MESSAGE={msg}\nPRIORITY={priority}\nSYSLOG_IDENTIFIER={IDENTIFIER}\n\
                 PEZATE_PLAN_ID={}\nPEZATE_OUTCOME={}\n",
                self.plan_id, self.outcome
            )
            .into_bytes(),
        )
    }
}

/// Sends the line.
pub trait Journal {
    /// Send `line` with syslog `priority`; true when the socket took it.
    fn send(&self, line: &RestoreLine, priority: u8) -> bool;
}

/// The real journal socket.
#[derive(Debug, Clone, Copy, Default)]
pub struct SocketJournal;

impl Journal for SocketJournal {
    fn send(&self, line: &RestoreLine, priority: u8) -> bool {
        send_to(Path::new(JOURNAL_SOCKET), line, priority)
    }
}

/// Send to the socket at `path`.
pub fn send_to(path: &Path, line: &RestoreLine, priority: u8) -> bool {
    let Some(d) = line.datagram(priority) else {
        return false;
    };
    let Ok(s) = UnixDatagram::unbound() else {
        return false;
    };
    if s.set_write_timeout(Some(SEND_TIMEOUT)).is_err() {
        return false;
    }
    s.send_to(&d, path).is_ok_and(|n| n == d.len())
}

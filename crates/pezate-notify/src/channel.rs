// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Where a payload goes.
//!
//! The journal is always a channel: one fixed line per payload on stderr
//! ([`journal_line`]), with the priority prefix of its severity when
//! stderr is the journal (`JOURNAL_STREAM` set). Run by hand without the
//! journal, the same line goes to stderr without the prefix, and the
//! channel is named `stderr`.
//!
//! The line holds only values that passed [`Notification::check`]: the
//! kind, the plan id (or `null`) and the id; for a `done` payload with
//! warnings, also their number and a fixed command ([`journal_line`]).
//!
//! With `[notify] webhook = true` and good secret files, the
//! [`crate::webhook::Webhook`] channel is added: one signed HTTPS POST per
//! payload. A channel with [`Channel::retries`] has its failed deliveries
//! kept in the cursor and tried again on later runs ([`crate::run`]).

use std::io::Write;

use pezate_plan_model::notify::{Notification, Severity};

/// What an HTTP delivery logs with `notify_sent` (never the URL path or
/// the key).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpDelivery {
    /// The host of the URL.
    pub target_host: String,
    /// The response's status code (2xx).
    pub http_status: u16,
    /// How long the delivery took, in milliseconds.
    pub ms: u64,
    /// The SHA-256 of the body sent, in hex.
    pub body_sha256: String,
}

/// A delivery that went through.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Delivered {
    /// For an HTTP channel, what to log.
    pub http: Option<HttpDelivery>,
}

/// A way to deliver a payload.
pub trait Channel {
    /// The channel's name in the audit log (`notify_sent`'s `channel`).
    fn name(&self) -> &'static str;
    /// Deliver one checked payload; `Err` holds a stable code.
    fn deliver(&mut self, n: &Notification) -> Result<Delivered, String>;
    /// `Some(r)`: a failed delivery is kept and tried again on later runs,
    /// up to `r` more times (`notify_failed`, then `notify_gave_up`).
    /// `None` (the default): a failure is logged once
    /// (`notify_send_failed`).
    fn retries(&self) -> Option<u32> {
        None
    }
}

/// The journal priority prefix of a severity (as the executor's line).
pub fn priority(s: Severity) -> &'static str {
    match s {
        Severity::Info => "<5>",
        Severity::Warning => "<4>",
        Severity::Critical => "<3>",
    }
}

/// The line of a checked payload: `pezate-notify deliver kind=<kind>
/// plan_id=<id or null> id=<id> channel=<channel>`, after the priority
/// prefix when `journal`. A `done` payload with warnings (the check marks
/// its codes end with, [`crate::slack::warnings`]) adds their number and
/// the fixed command that shows them: ` warnings=<n> see="pezate status
/// <id>"`; never the marks' words or a unit name, the same `N` as the
/// Slack text.
pub fn journal_line(n: &Notification, channel: &str, journal: bool) -> String {
    let mut line = format!(
        "{}pezate-notify deliver kind={} plan_id={} id={} channel={channel}",
        if journal { priority(n.severity) } else { "" },
        n.kind.name(),
        n.plan_id.as_deref().unwrap_or("null"),
        n.id,
    );
    let warnings = crate::slack::warnings(n).len();
    if warnings > 0 {
        line.push_str(&format!(
            " warnings={warnings} see=\"{}\"",
            crate::slack::warnings_see(n)
        ));
    }
    line
}

/// The journal channel, writing to `out` (stderr in the daemon).
#[derive(Debug)]
pub struct Journal<W: Write> {
    out: W,
    journal: bool,
}

impl<W: Write> Journal<W> {
    /// Write to `out`; `journal` when it is the journal.
    pub fn new(out: W, journal: bool) -> Self {
        Journal { out, journal }
    }

    /// What was written (for tests).
    pub fn into_inner(self) -> W {
        self.out
    }
}

impl<W: Write> Channel for Journal<W> {
    fn name(&self) -> &'static str {
        if self.journal {
            "journal"
        } else {
            "stderr"
        }
    }

    fn deliver(&mut self, n: &Notification) -> Result<Delivered, String> {
        n.check().map_err(|e| e.code.to_string())?;
        let line = journal_line(n, self.name(), self.journal);
        writeln!(self.out, "{line}")
            .and_then(|()| self.out.flush())
            .map_err(|_| "journal_write_failed".to_string())?;
        Ok(Delivered::default())
    }
}

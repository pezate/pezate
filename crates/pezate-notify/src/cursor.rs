// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The cursor file, `/var/lib/pezate-notify/cursor.json`: what the
//! notifier has handled, written at the end of every run.
//!
//! ```json
//! {"facts":{"ai_unavailable":"2026-11-24T03:00:00Z",
//!   "feed_stale":"2026-11-24T03:00:00Z","os_support_ending":null},
//!  "host_id":"0123456789abcdef0123456789abcdef","last_id":7,
//!  "next_local_id":9223372036854775809,
//!  "recent":[{"kind":"done","plan_id":"pp-1","time":"2026-11-24T03:00:00Z"}],
//!  "schema":"pezate-notify-cursor/1"}
//! ```
//!
//! - `last_id`: the last spool id handled (delivered, held back or
//!   refused), `null` before the first;
//! - `next_local_id`: the id of the notifier's next own payload, above
//!   [`LOCAL_ID_BASE`];
//! - `host_id`: the host id of the last accepted spool payload, used for
//!   the notifier's own payloads;
//! - `facts`: when each fact (the collector's and the planner's) was last
//!   delivered, `null` when it is not current; `ai_unavailable` and
//!   `osv_records_skipped` are left out when `null`, so a cursor of an
//!   earlier version still reads;
//! - `recent`: the deliveries of the last hour, for the rate limit;
//! - `pending` (left out when empty, so a cursor of an earlier version
//!   still reads): webhook deliveries to try again, each with its payload,
//!   the attempts made so far and the earliest time of the next, at most
//!   [`MAX_PENDING`] (when more wait, the run gives up the least severe
//!   first, the oldest first among them);
//! - `held_back` (left out when 0, so a cursor of an earlier version
//!   still reads): how many spool payloads the hourly limit held back
//!   since the last `notifications_held_back` payload ([`crate::limit`]).
//!
//! It is canonical JSON with no unknown keys, read strictly: opened with
//! `O_NOFOLLOW | O_NONBLOCK` (a link is `link`), a regular file
//! (`not_regular_file`) owned by the notifier (`wrong_owner`) with no
//! access for group or others (`bad_mode`), at most [`MAX_CURSOR_BYTES`]
//! (`too_large`), and every field checked (`bad_cursor`). It is written
//! atomically with mode [`CURSOR_MODE`].

use std::io::Read;
use std::path::Path;

use pezate_plan_model::notify::{is_host_id, Kind, Notification, LOCAL_ID_BASE};
use rustix::fs::{FileType, Mode, OFlags};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};

/// The schema name of the cursor file.
pub const CURSOR_SCHEMA: &str = "pezate-notify-cursor/1";
/// Largest cursor file, in bytes: room for [`MAX_RECENT`] entries of the
/// longest plan id (about 140 bytes each) and [`MAX_PENDING`] payloads of
/// at most [`pezate_plan_model::notify::MAX_NOTIFY_BYTES`] each.
pub const MAX_CURSOR_BYTES: usize = 256 * 1024;
/// Most entries in `pending`.
pub const MAX_PENDING: usize = 32;
/// Most entries in `recent`: the largest `[notify] max_per_hour`, so the
/// limit holds for every setting.
pub const MAX_RECENT: usize = pezate_config::NOTIFY_MAX_PER_HOUR_MAX as usize;
/// Mode of the cursor file.
pub const CURSOR_MODE: u32 = 0o600;

/// The cursor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cursor {
    /// Always [`CURSOR_SCHEMA`].
    pub schema: String,
    /// The last spool id handled; `None` before the first.
    pub last_id: Option<u64>,
    /// The id of the next own payload.
    pub next_local_id: u64,
    /// The host id last seen in an accepted spool payload.
    pub host_id: Option<String>,
    /// When each collector fact was last delivered.
    pub facts: Facts,
    /// The deliveries of the last hour, oldest first.
    pub recent: Vec<Sent>,
    /// Deliveries to try again.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending: Vec<Pending>,
    /// Spool payloads held back by the hourly limit and not yet told.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub held_back: u64,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// A delivery to try again on a later run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pending {
    /// The channel (only `webhook` retries).
    pub channel: String,
    /// Attempts made so far (0: deferred before its first attempt).
    pub attempt: u32,
    /// Not before this time.
    pub next_at: String,
    /// The payload, as it was first delivered.
    pub payload: Notification,
}

/// When each fact was last delivered (`null`: not current).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Facts {
    /// `feed_stale`.
    pub feed_stale: Option<String>,
    /// `os_support_ending`.
    pub os_support_ending: Option<String>,
    /// `ai_unavailable` (the planner's status file); left out when
    /// `null`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai_unavailable: Option<String>,
    /// `osv_records_skipped` (the collector's status file); left out
    /// when `null`, so a cursor of an earlier version still reads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub osv_records_skipped: Option<String>,
}

impl Facts {
    /// The slot of a fact kind, or `None` for other kinds.
    pub fn slot(&mut self, kind: Kind) -> Option<&mut Option<String>> {
        match kind {
            Kind::FeedStale => Some(&mut self.feed_stale),
            Kind::OsSupportEnding => Some(&mut self.os_support_ending),
            Kind::AiUnavailable => Some(&mut self.ai_unavailable),
            Kind::OsvRecordsSkipped => Some(&mut self.osv_records_skipped),
            _ => None,
        }
    }
}

/// One delivery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sent {
    /// Its kind.
    pub kind: Kind,
    /// Its plan, if any.
    pub plan_id: Option<String>,
    /// When it was delivered.
    pub time: String,
}

impl Default for Cursor {
    fn default() -> Self {
        Cursor {
            schema: CURSOR_SCHEMA.to_string(),
            last_id: None,
            next_local_id: LOCAL_ID_BASE + 1,
            host_id: None,
            facts: Facts::default(),
            recent: Vec::new(),
            pending: Vec::new(),
            held_back: 0,
        }
    }
}

fn is_time(s: &str) -> bool {
    pezate_plan_model::collect_status::is_time(s)
}

impl Cursor {
    /// Check every field.
    pub fn check(&self) -> Result<(), &'static str> {
        let ok = self.schema == CURSOR_SCHEMA
            && self.last_id.is_none_or(|i| i > 0 && i < LOCAL_ID_BASE)
            && self.next_local_id > LOCAL_ID_BASE
            && self.host_id.as_deref().is_none_or(is_host_id)
            && [
                &self.facts.feed_stale,
                &self.facts.os_support_ending,
                &self.facts.ai_unavailable,
                &self.facts.osv_records_skipped,
            ]
            .into_iter()
            .flatten()
            .all(|t| is_time(t))
            && self.recent.len() <= MAX_RECENT
            && self.recent.iter().all(|s| {
                is_time(&s.time)
                    && s.plan_id
                        .as_deref()
                        .is_none_or(pezate_plan_model::is_plan_id)
            })
            && self.pending.len() <= MAX_PENDING
            && self.pending.iter().all(|p| {
                p.channel == "webhook"
                    && p.attempt <= pezate_config::NOTIFY_RETRIES_MAX
                    && is_time(&p.next_at)
                    && p.payload.check().is_ok()
            });
        if ok {
            Ok(())
        } else {
            Err("bad_cursor")
        }
    }

    /// The canonical bytes, after checking.
    pub fn encode(&self) -> Result<Vec<u8>, &'static str> {
        self.check()?;
        let b = pezate_plan_model::canonical_of(self).map_err(|e| e.code)?;
        if b.len() > MAX_CURSOR_BYTES {
            return Err("too_large");
        }
        Ok(b)
    }

    /// Parse and check.
    pub fn parse(bytes: &[u8]) -> Result<Cursor, &'static str> {
        let c: Cursor =
            pezate_plan_model::parse_canonical(bytes, MAX_CURSOR_BYTES).map_err(|e| e.code)?;
        c.check()?;
        Ok(c)
    }
}

/// Read the cursor at `path`, which must belong to uid `owner`. `Ok(None)`
/// when there is none.
pub fn load(path: &Path, owner: u32) -> Result<Option<Cursor>, &'static str> {
    let fd = match rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(Errno::LOOP) => return Err("link"),
        Err(_) => return Err("unreadable"),
    };
    let st = rustix::fs::fstat(&fd).map_err(|_| "unreadable")?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err("not_regular_file");
    }
    if st.st_uid != owner {
        return Err("wrong_owner");
    }
    if st.st_mode & 0o077 != 0 {
        return Err("bad_mode");
    }
    let max = MAX_CURSOR_BYTES as u64;
    let mut buf = Vec::new();
    std::fs::File::from(fd)
        .take(max + 1)
        .read_to_end(&mut buf)
        .map_err(|_| "unreadable")?;
    if buf.len() as u64 > max {
        return Err("too_large");
    }
    Cursor::parse(&buf).map(Some)
}

/// Write the cursor at `path` atomically, mode [`CURSOR_MODE`].
pub fn save(path: &Path, c: &Cursor) -> Result<(), &'static str> {
    let bytes = c.encode()?;
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("bad_name")?;
    crate::write::write_atomic_mode(dir, name, &bytes, CURSOR_MODE)
}

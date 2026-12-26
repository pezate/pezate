// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The record of automatic approval, rebuilt from the audit log only.
//!
//! Whether automatic approval is stopped, how many automatic applies
//! started in the last 24 hours, and when the host last left `PL0` are
//! never kept in a file of their own (deleting it would lift a stop). At
//! every start they are rebuilt from the executor's chained audit log
//! (the current file, verified from its genesis); every event appended
//! afterwards is fed in as it is written ([`crate::audit::Audit::append`]).
//!
//! - `auto_stopped` stops; `auto_resumed` lifts the stop (written only
//!   when a new signed policy was installed, see [`crate::auto_policy`]).
//! - A line past the state's binding (one another writer could have added
//!   while the daemon was stopped) only tightens: it may stop, count, open
//!   a procedure, set a time not set yet or move one later. It never lifts
//!   a stop, closes a procedure, changes the policy id or the protection
//!   level, or moves `chain_started_at` or `level_left_pl0_at` earlier.
//!   Its time is taken as the later of its own and the rebuild's (a line
//!   with an old time could otherwise make a stop or a start look older
//!   than it is, and hide the time of a later one). The one exception is
//!   the chain's start from such a `daemon_start` when one is already
//!   known (a trusted start, or the carried record): its own time, capped
//!   at now and never earlier than the known one, so that it does not
//!   move to every later start. With none known it is as of now.
//! - `auto_apply_started` counts, and opens the procedure until its
//!   `state_changed` to `done` or its `auto_stopped`.
//! - `auto_policy_loaded` sets the policy id and keeps the largest
//!   `issued_at` of the policies accepted (`policy_issued_at`): no policy
//!   issued before it applies. A line past the state's binding may only
//!   move it later.
//! - `daemon_start` carries the declared protection level: a start whose
//!   level is not `PL0` right after one that was sets `level_left_pl0_at`.
//!   The start that made the chain sets `chain_started_at`: no policy
//!   issued before it applies. The planner's chain restart
//!   (`audit_chain_restarted`) stops automatic approval.
//! - A rotation writes `auto_state` as the first line of the new file:
//!   the whole record, carried forward. It is read only there, and only
//!   when that line is trusted. A file other than the first that does not
//!   begin with a trusted one, an `auto_state` anywhere else, a log that
//!   does not verify, or a line that cannot be read is
//!   [`pezate_exec::auto::AUTO_STATE_UNREADABLE`]: stopped, with the
//!   day's cap reached, both at the time of the rebuild.

use serde_json::{json, Value};

use crate::event_kind;
use pezate_exec::auto::{AUTO_MAX_PER_DAY, AUTO_STATE_UNREADABLE};

/// Most apply times kept (only those of the last 24 hours count).
pub const MAX_APPLIES_KEPT: usize = 16;
/// Most procedures kept open.
pub const MAX_OPEN: usize = 8;
/// The code of the stop the planner's chain restart makes.
pub const CHAIN_RESTARTED: &str = pezate_exec::auto::AUDIT_CHAIN_RESTARTED;

/// A stop of automatic approval in force.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stop {
    /// Why.
    pub code: String,
    /// When, from the log line's time.
    pub at: String,
    /// The id of the policy in force then, when known: only a policy with
    /// another id lifts the stop.
    pub policy_id: Option<String>,
}

/// The record of automatic approval.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AutoLedger {
    /// The stop in force.
    pub stopped: Option<Stop>,
    /// When automatic applies started, oldest first.
    pub applies: Vec<String>,
    /// The protection level of the last start.
    pub level: Option<String>,
    /// When a start first found the host no longer declared `PL0`.
    pub level_left_pl0_at: Option<String>,
    /// Plan hashes of automatic procedures that started to apply and
    /// have not ended.
    pub open: Vec<String>,
    /// The id of the policy last loaded.
    pub policy_id: Option<String>,
    /// When the start that made this chain was.
    pub chain_started_at: Option<String>,
    /// The largest `issued_at` of a policy accepted (`auto_policy_loaded`).
    pub policy_issued_at: Option<String>,
    /// The time of the last line fed.
    pub last_ts: Option<String>,
}

fn s(v: &Value, k: &str) -> Option<String> {
    v.get(k).and_then(Value::as_str).map(str::to_string)
}

fn is_hash(v: &str) -> bool {
    pezate_plan_model::is_sha256(v)
}

/// The time a line past the state's binding is taken at: the later of
/// its own `ts` and `now` (a time that cannot be read is `now`; `now`
/// that cannot be read leaves `ts`).
fn not_before(ts: &str, now: &str) -> String {
    let parse = pezate_ipc::utc::parse;
    match (parse(ts), parse(now)) {
        (Some(t), Some(n)) if t > n => ts.to_string(),
        (_, Some(_)) => now.to_string(),
        (_, None) => ts.to_string(),
    }
}

/// The earlier of `ts` and `now` (a time that cannot be read is `now`;
/// `now` that cannot be read leaves `ts`).
fn not_after(ts: &str, now: &str) -> String {
    let parse = pezate_ipc::utc::parse;
    match (parse(ts), parse(now)) {
        (Some(t), Some(n)) if t <= n => ts.to_string(),
        (_, Some(_)) => now.to_string(),
        (_, None) => ts.to_string(),
    }
}

/// Set the time `t` to `ts`. A trusted line sets it; another only when
/// it is not set yet or `ts` is later (a time that cannot be read counts
/// as just now, the latest: it is kept, and it replaces a readable one).
fn set_time(t: &mut Option<String>, ts: &str, trusted: bool) {
    let parse = pezate_ipc::utc::parse;
    let later = match t.as_deref() {
        None => true,
        Some(cur) => match (parse(cur), parse(ts)) {
            (Some(c), Some(n)) => n > c,
            (None, _) => false,
            (Some(_), None) => true,
        },
    };
    if trusted || later {
        *t = Some(ts.to_string());
    }
}

impl AutoLedger {
    /// A record that could not be read: stopped, the cap reached.
    pub fn unreadable(at: &str) -> AutoLedger {
        AutoLedger {
            stopped: Some(Stop {
                code: AUTO_STATE_UNREADABLE.into(),
                at: at.to_string(),
                policy_id: None,
            }),
            applies: vec![at.to_string(); AUTO_MAX_PER_DAY],
            last_ts: Some(at.to_string()),
            ..AutoLedger::default()
        }
    }

    /// Take in one event of the log. `trusted` is false for a line past
    /// the state's binding: it may only tighten (stop, count, open, set a
    /// time later), never loosen, and never changes the protection level;
    /// its `ts` must already be the later of its own and now
    /// ([`AutoLedger::rebuild`] does so). An `auto_state` here is out of place
    /// (the first line of a rotated file is read by
    /// [`AutoLedger::rebuild`]): stopped as unreadable.
    pub fn feed(&mut self, ts: &str, event: &str, data: &Value, trusted: bool) {
        self.last_ts = Some(ts.to_string());
        let plan = s(data, "plan_hash").filter(|h| is_hash(h));
        match event {
            event_kind::AUTO_STATE => self.mark_unreadable(ts),
            event_kind::AUTO_STOPPED => {
                self.stop(s(data, "code").unwrap_or_else(|| "auto_stopped".into()), ts);
                if let Some(p) = plan.filter(|_| trusted) {
                    self.open.retain(|o| *o != p);
                }
            }
            event_kind::AUTO_RESUMED if trusted => self.stopped = None,
            event_kind::AUTO_APPLY_STARTED => {
                self.applies.push(ts.to_string());
                let over = self.applies.len().saturating_sub(MAX_APPLIES_KEPT);
                self.applies.drain(..over);
                if let Some(p) = plan {
                    if self.open.len() < MAX_OPEN {
                        self.open.push(p);
                    }
                }
            }
            event_kind::STATE_CHANGED if trusted => {
                if data.get("to").and_then(Value::as_str) == Some("done") {
                    if let Some(p) = plan {
                        self.open.retain(|o| *o != p);
                    }
                }
            }
            event_kind::AUTO_POLICY_LOADED => {
                if trusted {
                    self.policy_id = s(data, "policy_id");
                }
                // Only ever moved later, so a line past the binding too.
                let issued = s(data, "issued_at").filter(|t| pezate_ipc::utc::parse(t).is_some());
                if let Some(i) = issued {
                    set_time(&mut self.policy_issued_at, &i, false);
                }
            }
            event_kind::AUDIT_CHAIN_RESTARTED => self.stop(CHAIN_RESTARTED.into(), ts),
            event_kind::DAEMON_START => {
                if data.get("new_chain") == Some(&Value::Bool(true)) {
                    set_time(&mut self.chain_started_at, ts, trusted);
                }
                let level = s(data, "protection_level");
                if self.level.as_deref() == Some("PL0") && level.as_deref() != Some("PL0") {
                    set_time(&mut self.level_left_pl0_at, ts, trusted);
                }
                // A line that is not trusted never changes the level: a
                // forged start at a level other than PL0 would otherwise
                // hide the time a real one left PL0.
                if trusted {
                    self.level = level;
                }
            }
            _ => {}
        }
    }

    /// Stopped as unreadable at `ts` (or the later time of a stop already
    /// in force), with the day's cap reached.
    fn mark_unreadable(&mut self, ts: &str) {
        let mut at = self.stopped.take().map(|s| s.at);
        set_time(&mut at, ts, false);
        self.stopped = Some(Stop {
            code: AUTO_STATE_UNREADABLE.into(),
            at: at.unwrap_or_else(|| ts.to_string()),
            policy_id: None,
        });
        let missing = AUTO_MAX_PER_DAY.saturating_sub(self.count_24h(ts));
        self.applies
            .extend(std::iter::repeat_n(ts.to_string(), missing));
        let over = self.applies.len().saturating_sub(MAX_APPLIES_KEPT);
        self.applies.drain(..over);
    }

    fn stop(&mut self, code: String, ts: &str) {
        // The first stop is kept: a later one does not move its time.
        if self.stopped.is_none() {
            self.stopped = Some(Stop {
                code,
                at: ts.to_string(),
                policy_id: self.policy_id.clone(),
            });
        }
    }

    /// Automatic applies started in the 24 hours before `now`. A time that
    /// cannot be read counts.
    pub fn count_24h(&self, now: &str) -> usize {
        let now = pezate_ipc::utc::parse(now);
        self.applies
            .iter()
            .filter(|t| match (now, pezate_ipc::utc::parse(t)) {
                (Some(n), Some(t)) => n - t < 24 * 3600,
                _ => true,
            })
            .count()
    }

    /// The `auto_state` event that carries the record into a new file.
    pub fn carry(&self) -> Value {
        json!({
            "stopped": self.stopped.as_ref().map(|s| json!({
                "code": s.code, "at": s.at, "policy_id": s.policy_id,
            })),
            "applies": self.applies,
            "level": self.level,
            "level_left_pl0_at": self.level_left_pl0_at,
            "open": self.open,
            "policy_id": self.policy_id,
            "chain_started_at": self.chain_started_at,
            "policy_issued_at": self.policy_issued_at,
        })
    }

    /// The record an `auto_state` event carries; `None` when it is not of
    /// its shape. `policy_issued_at` may be absent (a record written
    /// before it was kept): nothing recorded.
    pub fn from_carry(v: &Value) -> Option<AutoLedger> {
        let is_code = |c: &str| crate::view::is_code(c);
        let time = |t: &str| pezate_ipc::utc::parse(t).is_some();
        let opt = |k: &str| -> Option<Option<String>> {
            match v.get(k)? {
                Value::Null => Some(None),
                Value::String(x) => Some(Some(x.clone())),
                _ => None,
            }
        };
        let list = |k: &str| -> Option<Vec<String>> {
            v.get(k)?
                .as_array()?
                .iter()
                .map(|x| x.as_str().map(str::to_string))
                .collect()
        };
        let stopped = match v.get("stopped")? {
            Value::Null => None,
            st => Some(Stop {
                code: s(st, "code").filter(|c| is_code(c))?,
                at: s(st, "at").filter(|t| time(t))?,
                policy_id: match st.get("policy_id")? {
                    Value::Null => None,
                    Value::String(x) => Some(x.clone()),
                    _ => return None,
                },
            }),
        };
        let applies = list("applies")?;
        let open = list("open")?;
        if applies.len() > MAX_APPLIES_KEPT
            || !applies.iter().all(|t| time(t))
            || open.len() > MAX_OPEN
            || !open.iter().all(|h| is_hash(h))
        {
            return None;
        }
        let left = opt("level_left_pl0_at")?;
        let chain = opt("chain_started_at")?;
        let issued = match v.get("policy_issued_at") {
            None => None,
            Some(_) => opt("policy_issued_at")?,
        };
        if [&left, &chain, &issued]
            .iter()
            .any(|x| x.as_deref().is_some_and(|t| !time(t)))
        {
            return None;
        }
        Some(AutoLedger {
            stopped,
            applies,
            level: opt("level")?,
            level_left_pl0_at: left,
            open,
            policy_id: opt("policy_id")?,
            chain_started_at: chain,
            policy_issued_at: issued,
            last_ts: None,
        })
    }

    /// Rebuild the record from one log file's bytes, verified from its
    /// `genesis`. `first` is whether it is the chain's first file (the
    /// others must begin with a trusted `auto_state`). A line for whose
    /// `seq` `trusted` is false (past the state's binding, or taken in
    /// past it by an earlier start) only tightens ([`AutoLedger::feed`]),
    /// at the later of its time and `now`.
    /// `now` is used for a record that cannot be read.
    pub fn rebuild(
        bytes: &[u8],
        genesis: &str,
        first: bool,
        trusted: impl Fn(u64) -> bool,
        now: &str,
    ) -> AutoLedger {
        if pezate_auditlog::verify(bytes, Some(genesis)).is_err() {
            return AutoLedger::unreadable(now);
        }
        let mut l = AutoLedger::default();
        let mut seen = false;
        for line in bytes.split(|c| *c == b'\n').filter(|x| !x.is_empty()) {
            let Ok(v) = serde_json::from_slice::<Value>(line) else {
                return AutoLedger::unreadable(now);
            };
            let (Some(ts), Some(event), Some(seq)) = (
                v.get("ts").and_then(Value::as_str),
                v.get("event").and_then(Value::as_str),
                v.get("seq").and_then(Value::as_u64),
            ) else {
                return AutoLedger::unreadable(now);
            };
            let data = v.get("data").cloned().unwrap_or(Value::Null);
            if !seen && !first {
                seen = true;
                // A rotated file carries the record on its first line,
                // read only when that line is trusted.
                let carried = (event == event_kind::AUTO_STATE && trusted(seq))
                    .then(|| AutoLedger::from_carry(&data))
                    .flatten();
                if let Some(c) = carried {
                    l = c;
                    l.last_ts = Some(ts.to_string());
                    continue;
                }
                // The time of the rebuild, not of the line: the cap counts
                // from now and only a policy issued after now lifts it.
                l = AutoLedger::unreadable(now);
            }
            seen = true;
            if event == event_kind::AUTO_STATE {
                // Out of place: stopped as of the rebuild.
                l.mark_unreadable(now);
                l.last_ts = Some(ts.to_string());
                continue;
            }
            if trusted(seq) {
                l.feed(ts, event, &data, true);
            } else if event == event_kind::DAEMON_START
                && data.get("new_chain") == Some(&Value::Bool(true))
                && l.chain_started_at.is_some()
            {
                // With the chain's start already known, such a line's
                // is its own time, capped at now: taken as now, it would
                // move to every later start and void each policy issued
                // before it. `set_time` only moves it later. With none
                // known (no trusted start), it stays as of now below: an
                // old time must not make an old policy valid.
                let mut rest = data;
                if let Some(m) = rest.as_object_mut() {
                    m.remove("new_chain");
                }
                l.feed(&not_before(ts, now), event, &rest, false);
                set_time(&mut l.chain_started_at, &not_after(ts, now), false);
            } else {
                l.feed(&not_before(ts, now), event, &data, false);
            }
        }
        if !seen && !first {
            return AutoLedger::unreadable(now);
        }
        l
    }
}

#[cfg(test)]
#[path = "auto_ledger_tests.rs"]
mod tests;

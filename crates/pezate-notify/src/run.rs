// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! One run of the notifier (see the crate documentation for the order).

use std::path::PathBuf;

use pezate_plan_model::collect_status;
use pezate_plan_model::host_id;
use pezate_plan_model::notify::{
    held_back_code, lost_code, spool_name, AuditRef, Kind, Notification, Severity, NOTIFY_SCHEMA,
};
use pezate_plan_model::plan_status;
use serde_json::{json, Value};

use crate::audit;
use crate::channel::{Channel, Delivered};
use crate::clock;
use crate::cursor::{self, Cursor, Pending, MAX_PENDING, MAX_RECENT};
use crate::event_kind;
use crate::facts;
use crate::limit::{self, Limiter, Verdict};
use crate::spool;

/// Most spool files handled in one run; the rest wait for the next.
pub const MAX_PER_RUN: usize = 512;

/// Where everything is and who must own it. The daemon fills it from its
/// arguments and `/etc/passwd`; tests inject temporary paths and uids.
#[derive(Debug, Clone)]
pub struct Settings {
    /// The executor's spool directory (`/run/pezate-exec/notify`).
    pub spool_dir: PathBuf,
    /// The executor's uid, which must own the spool; `None` when the
    /// user `pezate-exec` is not known.
    pub exec_uid: Option<u32>,
    /// The notifier's audit log (`/var/lib/pezate-notify/audit.jsonl`).
    pub audit_log: PathBuf,
    /// Its genesis file (`/var/lib/pezate-notify/audit.genesis`).
    pub audit_genesis: PathBuf,
    /// The cursor (`/var/lib/pezate-notify/cursor.json`).
    pub cursor: PathBuf,
    /// The notifier's own uid, which must own its log and cursor.
    pub own_uid: u32,
    /// The collector's status file
    /// (`/var/lib/pezate-collect/status/collect-status.json`).
    pub collect_status: PathBuf,
    /// The collector's uid; `None` when `pezate-collect` is not known.
    pub collect_uid: Option<u32>,
    /// The planner's status file
    /// (`/var/lib/pezate/status/plan-status.json`).
    pub plan_status: PathBuf,
    /// The planner's uid; `None` when `pezate` is not known.
    pub plan_uid: Option<u32>,
    /// The host id the executor publishes (`/run/pezate-exec/host_id`),
    /// used only until a spool payload gave one; read with
    /// [`host_id::read_file`], owned by [`Settings::exec_uid`].
    pub host_id_file: PathBuf,
    /// Deliveries per hour, at most (`[notify] max_per_hour`, see
    /// [`crate::config`]).
    pub max_per_hour: usize,
    /// What was wrong with the settings, logged as
    /// `notify_config_invalid` at the start of the run.
    pub config_invalid: Option<crate::config::Invalid>,
    /// Keys dropped from `pezate.toml`
    /// ([`crate::config::Loaded::dropped_keys`]), each logged at the start
    /// of the run: as `notify_config_replaced_key` when another key
    /// replaced it, otherwise as `notify_config_dropped_key` with its
    /// reason ([`pezate_config::dropped_reason`]).
    pub config_dropped_keys: Vec<&'static str>,
    /// [`pezate_safe_open::fallback_used`] after the settings were read:
    /// `openat2` answered `ENOSYS` and the files were opened by the
    /// component walk. Logged as `openat2_fallback` once at the start of
    /// the run.
    pub openat2_fallback: bool,
    /// Whether stderr is the journal (for the `audit_head` lines).
    pub journal: bool,
}

/// What a run did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// The ids delivered, in order.
    pub sent: Vec<u64>,
    /// Spool files refused.
    pub refused: usize,
    /// Ids found missing.
    pub lost: u64,
    /// Payloads collapsed.
    pub collapsed: usize,
    /// Payloads held back by the hourly limit.
    pub over_limit: usize,
    /// Deliveries that failed, one per attempt and channel (and one per
    /// kept delivery given up without an attempt).
    pub failed: usize,
    /// Deliveries kept in the cursor to try again.
    pub pending: usize,
}

/// A payload to deliver: a spool payload as read, or one of the
/// notifier's own, which gets its id only when it is delivered.
enum Item {
    Spool(Box<Notification>),
    Own {
        kind: Kind,
        codes: Vec<String>,
        audit: AuditRef,
    },
}

impl Item {
    fn kind(&self) -> Kind {
        match self {
            Item::Spool(n) => n.kind,
            Item::Own { kind, .. } => *kind,
        }
    }

    fn plan_id(&self) -> Option<&str> {
        match self {
            Item::Spool(n) => n.plan_id.as_deref(),
            Item::Own { .. } => None,
        }
    }
}

/// Tell each fact of `kinds` that holds (is in `holds`) and is due, and
/// clear the time of each that does not hold, so it is told at once when
/// it holds again.
fn tell_facts(
    a: &mut audit::Auditor,
    cur: &mut Cursor,
    items: &mut Vec<Item>,
    kinds: &[Kind],
    holds: &[facts::Fact],
    now: i64,
) -> Result<(), String> {
    for kind in kinds {
        let fact = holds.iter().find(|f| f.kind == *kind);
        let Some(slot) = cur.facts.slot(*kind) else {
            continue;
        };
        match fact {
            None => *slot = None,
            Some(f) if facts::due(slot.as_deref(), now) => {
                let at = a.record(
                    event_kind::NOTIFY_FACT,
                    json!({"kind": kind.name(), "codes": f.codes}),
                )?;
                items.push(Item::Own {
                    kind: *kind,
                    codes: f.codes.clone(),
                    audit: at,
                });
            }
            Some(_) => {}
        }
    }
    Ok(())
}

/// A status file that does not exist when its owner is not known is
/// `Ok(None)`; any other file is refused with `code`.
fn without_owner<T>(path: &std::path::Path, code: &'static str) -> Result<Option<T>, &'static str> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        _ => Err(code),
    }
}

/// The executor's published host id, or the stable code of the refusal.
/// Without a known `pezate-exec` user no owner can be right.
fn read_host_id(s: &Settings) -> Result<String, &'static str> {
    let owner = s.exec_uid.ok_or("host_id_wrong_owner")?;
    host_id::read_file(&s.host_id_file, owner)
}

/// The wait before attempt `k + 1` after attempt `k` failed (10 s, 60 s,
/// then 300 s). They are earliest times: the next try is on the first run
/// after it (started by the spool, the collector's status or the timer).
pub const BACKOFF_SECS: [i64; 3] = [10, 60, 300];

/// The wait after failed attempt `attempt` (from 1).
pub fn backoff(attempt: u32) -> i64 {
    let i = usize::try_from(attempt.max(1) - 1).unwrap_or(usize::MAX);
    BACKOFF_SECS[i.min(BACKOFF_SECS.len() - 1)]
}

/// The fields of `notify_sent`: `id`, `kind`, `channel` and, for an HTTP
/// delivery, `attempt`, `target_host`, `http_status`, `ms` and
/// `body_sha256`.
fn sent_fields(n: &Notification, ch: &str, attempt: Option<u32>, d: &Delivered) -> Value {
    let mut v = json!({"id": n.id, "kind": n.kind.name(), "channel": ch});
    if let (Some(obj), Some(h)) = (v.as_object_mut(), &d.http) {
        obj.insert("attempt".to_string(), json!(attempt));
        obj.insert("target_host".to_string(), json!(h.target_host));
        obj.insert("http_status".to_string(), json!(h.http_status));
        obj.insert("ms".to_string(), json!(h.ms));
        obj.insert("body_sha256".to_string(), json!(h.body_sha256));
    }
    v
}

/// The deliveries of one run on the channels that retry.
struct Retry {
    now: i64,
    ts: String,
    /// Per channel: the code of its first failure in this run. Once a
    /// channel failed, its other deliveries of the run are deferred to the
    /// next run without an attempt (a down receiver would otherwise cost
    /// `timeout_sec` for each payload).
    blocked: Vec<Option<String>>,
    /// Per channel: how many were deferred.
    deferred: Vec<usize>,
    /// What to try again.
    keep: Vec<Pending>,
}

impl Retry {
    /// Attempt `attempt` (from 1) of `n` on channel `i`; whether it was
    /// delivered.
    fn attempt(
        &mut self,
        a: &mut audit::Auditor,
        report: &mut Report,
        i: usize,
        c: &mut dyn Channel,
        n: &Notification,
        attempt: u32,
    ) -> Result<bool, String> {
        let ch = c.name();
        let pending = |attempt: u32, next_at: String| Pending {
            channel: ch.to_string(),
            attempt,
            next_at,
            payload: n.clone(),
        };
        if self.blocked[i].is_some() {
            self.deferred[i] += 1;
            self.keep.push(pending(attempt - 1, self.ts.clone()));
            return Ok(false);
        }
        let retries = c.retries().unwrap_or(0);
        match c.deliver(n) {
            Ok(d) => {
                a.record(
                    event_kind::NOTIFY_SENT,
                    sent_fields(n, ch, Some(attempt), &d),
                )?;
                Ok(true)
            }
            Err(code) => {
                report.failed += 1;
                let next = (attempt <= retries)
                    .then(|| clock::format(self.now.saturating_add(backoff(attempt))));
                a.record(
                    event_kind::NOTIFY_FAILED,
                    json!({"id": n.id, "kind": n.kind.name(), "channel": ch, "code": code,
                           "attempt": attempt, "next_attempt": next}),
                )?;
                match next {
                    Some(t) => self.keep.push(pending(attempt, t)),
                    None => {
                        a.record(
                            event_kind::NOTIFY_GAVE_UP,
                            json!({"id": n.id, "kind": n.kind.name(), "channel": ch,
                                   "code": code, "attempts": attempt}),
                        )?;
                    }
                }
                self.blocked[i] = Some(code);
                Ok(false)
            }
        }
    }
}

/// How much a kept delivery of `kind` matters when the retry list is
/// full: severity critical first, then the kinds the hourly limit never
/// holds back ([`limit::always_sent`]: a rollback, a failed second
/// health check), then the other warnings, then the rest.
fn keep_rank(kind: Kind) -> u8 {
    match kind.severity() {
        Severity::Critical => 3,
        _ if limit::always_sent(kind) => 2,
        Severity::Warning => 1,
        Severity::Info => 0,
    }
}

/// Take out of `keep` (oldest first) the deliveries over
/// [`MAX_PENDING`]: each time one of the lowest [`keep_rank`], the oldest
/// of those, so that a full list gives up an informational notice before
/// one that needs a person. The rest stay in their order.
fn overflow(keep: &mut Vec<Pending>) -> Vec<Pending> {
    let mut out = Vec::new();
    while keep.len() > MAX_PENDING {
        let Some(i) = (0..keep.len()).min_by_key(|&i| (keep_rank(keep[i].payload.kind), i)) else {
            break;
        };
        out.push(keep.remove(i));
    }
    out
}

/// [`run_channels`] with one channel.
pub fn run(s: &Settings, now: i64, channel: &mut dyn Channel) -> Result<Report, String> {
    run_channels(s, now, &mut [channel])
}

/// Do one run at `now` (seconds since 1970), delivering each payload
/// through every channel of `channels`, in order. A payload counts as
/// sent (and for the rate limit) when at least one channel took it.
/// `Err` is a setup failure (the audit log cannot be opened or written,
/// or the cursor cannot be written); the daemon exits 1.
pub fn run_channels(
    s: &Settings,
    now: i64,
    channels: &mut [&mut dyn Channel],
) -> Result<Report, String> {
    let ts = clock::format(now);
    let mut a = audit::open(&s.audit_genesis, &s.audit_log, s.own_uid, &ts, s.journal)
        .map_err(|e| format!("audit log: {e}"))?;
    let mut report = Report::default();
    if let Some(bad) = &s.config_invalid {
        a.record(
            event_kind::NOTIFY_CONFIG_INVALID,
            json!({"code": bad.code, "field": bad.field, "reason": bad.reason}),
        )?;
    }
    for field in &s.config_dropped_keys {
        // Only a key another key replaced is logged as replaced; every
        // other dropped setting is logged with its reason.
        let reason = pezate_config::dropped_reason(field);
        if reason == pezate_config::REPLACED_KEY {
            a.record(
                event_kind::NOTIFY_CONFIG_REPLACED_KEY,
                json!({ "field": field }),
            )?;
        } else {
            a.record(
                event_kind::NOTIFY_CONFIG_DROPPED_KEY,
                json!({ "field": field, "reason": reason }),
            )?;
        }
    }
    if s.openat2_fallback {
        a.record(
            event_kind::OPENAT2_FALLBACK,
            json!({"code": pezate_safe_open::FALLBACK_CODE}),
        )?;
    }

    let mut cur = match cursor::load(&s.cursor, s.own_uid) {
        Ok(Some(c)) => c,
        Ok(None) => {
            if !a.created() {
                a.record(
                    event_kind::NOTIFY_CURSOR_RESET,
                    json!({"code": "cursor_missing"}),
                )?;
            }
            Cursor::default()
        }
        Err(code) => {
            a.record(event_kind::NOTIFY_CURSOR_RESET, json!({"code": code}))?;
            Cursor::default()
        }
    };

    // The spool.
    let mut items: Vec<Item> = Vec::new();
    let dir = s.spool_dir.display().to_string();
    let opened = match s.exec_uid {
        Some(uid) => spool::open(&s.spool_dir, uid),
        None => Err(spool::Error::Refused("no_exec_user")),
    };
    let mut lost_at: Option<AuditRef> = None;
    match opened {
        Err(spool::Error::Missing) => {
            a.record(event_kind::NOTIFY_SPOOL_MISSING, json!({"dir": dir}))?;
        }
        Err(spool::Error::Refused(code)) => {
            a.record(
                event_kind::NOTIFY_SPOOL_REFUSED,
                json!({"dir": dir, "code": code}),
            )?;
        }
        Ok(sp) => {
            let highest = sp.ids.last().copied();
            let todo: Vec<u64> = match (cur.last_id, highest) {
                (Some(c), Some(h)) if h < c => {
                    a.record(
                        event_kind::NOTIFY_CURSOR_AHEAD,
                        json!({"cursor": c, "highest": h}),
                    )?;
                    Vec::new()
                }
                (Some(c), _) => sp.ids.iter().copied().filter(|i| *i > c).collect(),
                (None, _) => sp.ids.clone(),
            };
            let mut expected = cur.last_id.map(|c| c + 1);
            for id in todo.into_iter().take(MAX_PER_RUN) {
                if let Some(e) = expected.filter(|e| id > *e) {
                    let count = id - e;
                    report.lost += count;
                    lost_at = Some(a.record(
                        event_kind::NOTIFY_GAP,
                        json!({"from": e, "to": id - 1, "count": count}),
                    )?);
                }
                match sp.read(id) {
                    Ok(n) => {
                        cur.host_id = Some(n.host_id.clone());
                        items.push(Item::Spool(Box::new(n)));
                    }
                    Err(code) => {
                        report.refused += 1;
                        a.record(
                            event_kind::NOTIFY_REFUSED,
                            json!({"file": spool_name(id), "code": code}),
                        )?;
                    }
                }
                expected = Some(id + 1);
                cur.last_id = Some(id);
            }
        }
    }
    if let Some(at) = lost_at {
        items.insert(
            0,
            Item::Own {
                kind: Kind::NotificationsLost,
                codes: vec!["notify_gap".to_string(), lost_code(report.lost)],
                audit: at,
            },
        );
    }

    // The collector's facts.
    let read = match s.collect_uid {
        Some(uid) => collect_status::read_file(&s.collect_status, uid),
        None => without_owner(&s.collect_status, "no_collector_user"),
    };
    match read {
        Ok(None) => {}
        Err(code) => {
            a.record(event_kind::COLLECT_STATUS_REFUSED, json!({"code": code}))?;
        }
        Ok(Some(status)) => {
            let holds = facts::derive(&status, now);
            tell_facts(&mut a, &mut cur, &mut items, facts::KINDS, &holds, now)?;
        }
    }

    // The planner's facts.
    let read = match s.plan_uid {
        Some(uid) => plan_status::read_file(&s.plan_status, uid),
        None => without_owner(&s.plan_status, "no_planner_user"),
    };
    match read {
        Ok(None) => {}
        Err(code) => {
            a.record(event_kind::PLAN_STATUS_REFUSED, json!({"code": code}))?;
        }
        Ok(Some(status)) => {
            let holds = facts::derive_plan(&status, now);
            tell_facts(&mut a, &mut cur, &mut items, facts::PLAN_KINDS, &holds, now)?;
        }
    }

    // Deliver.
    // The last accepted spool payload's id first, then the executor's
    // published file. Only read when needed: the file is not looked at
    // once a payload gave an id.
    let host_id = match cur.host_id.clone() {
        Some(h) => Ok(h),
        None => read_host_id(s),
    };
    let mut limiter = Limiter::new(&cur.recent, s.max_per_hour, now);
    // Spool payloads held back in earlier runs are told first, once there
    // is room ([`crate::limit`]).
    let told = cur.held_back;
    if told > 0 && limiter.may_tell_held_back() {
        let kind = Kind::NotificationsHeldBack;
        let codes = vec!["hourly_limit".to_string(), held_back_code(told)];
        let at = a.record(
            event_kind::NOTIFY_FACT,
            json!({"kind": kind.name(), "codes": codes}),
        )?;
        items.insert(
            0,
            Item::Own {
                kind,
                codes,
                audit: at,
            },
        );
    }
    let names: Vec<&'static str> = channels.iter().map(|c| c.name()).collect();
    let mut retry = Retry {
        now,
        ts: ts.clone(),
        blocked: vec![None; channels.len()],
        deferred: vec![0; channels.len()],
        keep: Vec::new(),
    };

    // The deliveries kept from earlier runs, before the new ones.
    for p in std::mem::take(&mut cur.pending) {
        let Some(i) = channels
            .iter()
            .position(|c| c.name() == p.channel && c.retries().is_some())
        else {
            report.failed += 1;
            a.record(
                event_kind::NOTIFY_GAVE_UP,
                json!({"id": p.payload.id, "kind": p.payload.kind.name(), "channel": p.channel,
                       "code": "channel_off", "attempts": p.attempt}),
            )?;
            continue;
        };
        if clock::parse(&p.next_at).is_some_and(|t| t > now) {
            retry.keep.push(p);
            continue;
        }
        retry.attempt(
            &mut a,
            &mut report,
            i,
            &mut *channels[i],
            &p.payload,
            p.attempt + 1,
        )?;
    }

    for item in items {
        let kind = item.kind();
        match limiter.check(kind, item.plan_id()) {
            Verdict::Collapsed => {
                report.collapsed += 1;
                continue;
            }
            Verdict::OverLimit => {
                report.over_limit += 1;
                if matches!(item, Item::Spool(_)) {
                    cur.held_back = cur.held_back.saturating_add(1);
                }
                continue;
            }
            Verdict::Deliver => {}
        }
        let n = match item {
            Item::Spool(n) => *n,
            Item::Own { kind, codes, audit } => {
                let host = match &host_id {
                    Ok(h) => h.clone(),
                    Err(reason) => {
                        for ch in &names {
                            report.failed += 1;
                            a.record(
                                event_kind::NOTIFY_SEND_FAILED,
                                json!({"id": null, "kind": kind.name(), "channel": ch,
                                       "code": "host_id_unknown", "reason": reason}),
                            )?;
                        }
                        continue;
                    }
                };
                let id = cur.next_local_id;
                cur.next_local_id = id.saturating_add(1);
                Notification {
                    schema: NOTIFY_SCHEMA.to_string(),
                    id,
                    time: ts.clone(),
                    host_id: host,
                    kind,
                    severity: kind.severity(),
                    plan_id: None,
                    state: None,
                    from: None,
                    codes,
                    counts: None,
                    audit,
                    included: None,
                }
            }
        };
        let mut taken = false;
        let kept = retry.keep.len();
        for (i, c) in channels.iter_mut().enumerate() {
            if c.retries().is_some() {
                taken |= retry.attempt(&mut a, &mut report, i, &mut **c, &n, 1)?;
                continue;
            }
            let ch = c.name();
            match c.deliver(&n) {
                Ok(d) => {
                    taken = true;
                    a.record(event_kind::NOTIFY_SENT, sent_fields(&n, ch, None, &d))?;
                }
                Err(code) => {
                    report.failed += 1;
                    a.record(
                        event_kind::NOTIFY_SEND_FAILED,
                        json!({"id": n.id, "kind": n.kind.name(), "channel": ch, "code": code}),
                    )?;
                }
            }
        }
        // The held-back count is told once: when a channel took the
        // payload or keeps it to try again.
        if n.kind == Kind::NotificationsHeldBack && (taken || retry.keep.len() > kept) {
            cur.held_back = cur.held_back.saturating_sub(told);
        }
        if taken {
            report.sent.push(n.id);
            limiter.note(n.kind, n.plan_id.as_deref());
            if let Some(slot) = cur.facts.slot(n.kind) {
                *slot = Some(ts.clone());
            }
        }
    }
    for (i, count) in retry.deferred.iter().enumerate() {
        if *count > 0 {
            a.record(
                event_kind::NOTIFY_DEFERRED,
                json!({"channel": names[i], "count": count, "code": retry.blocked[i]}),
            )?;
        }
    }
    let mut keep = retry.keep;
    for p in overflow(&mut keep) {
        report.failed += 1;
        a.record(
            event_kind::NOTIFY_GAVE_UP,
            json!({"id": p.payload.id, "kind": p.payload.kind.name(), "channel": p.channel,
                   "code": "pending_full", "attempts": p.attempt}),
        )?;
    }
    report.pending = keep.len();
    cur.pending = keep;
    for (count, reason) in [
        (report.collapsed, "collapsed"),
        (report.over_limit, "hourly_limit"),
    ] {
        if count > 0 {
            a.record(
                event_kind::NOTIFY_SUPPRESSED,
                json!({"count": count, "reason": reason}),
            )?;
        }
    }

    cur.recent = limiter.into_recent(MAX_RECENT);
    if let Err(code) = cursor::save(&s.cursor, &cur) {
        a.record(
            event_kind::NOTIFY_CURSOR_WRITE_FAILED,
            json!({"code": code}),
        )?;
        return Err(format!("cursor: {code}"));
    }
    Ok(report)
}

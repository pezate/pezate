// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The rate limit, over the deliveries of the last hour (kept in the
//! cursor, since every run is a new process):
//!
//! - a payload with the same kind and plan id as one delivered less than
//!   [`COLLAPSE_SECS`] ago is collapsed (not delivered);
//! - once `max_per_hour` payloads were delivered in the last hour, the
//!   rest are held back (`hourly_limit`). A payload counts once however
//!   many channels it went to.
//!
//! Both are counted and logged as `notify_suppressed`. A held-back spool
//! payload is not tried again (the cursor moves past it); a held-back
//! collector fact is, on a later run, since its time is set only when it
//! is delivered.
//!
//! The kinds of [`always_sent`] (severity critical, a rollback, a failed
//! second health check, low audit log space) are neither collapsed nor
//! held back, and do not count towards the limit.
//!
//! How many spool payloads the limit held back is kept in the cursor
//! (`held_back`) and told by one `notifications_held_back` payload, with
//! the codes `hourly_limit` and `held_back_<n>`, on the first run with
//! room under the limit and no such payload in the last hour
//! ([`Limiter::may_tell_held_back`]); the count then starts again from 0.
//! That payload counts towards the limit like any other.

use pezate_plan_model::notify::{Kind, Severity};

use crate::clock;
use crate::cursor::Sent;

/// The same kind and plan within this many seconds is collapsed.
pub const COLLAPSE_SECS: i64 = 10 * 60;
/// The window of the hourly limit, in seconds.
pub const HOUR_SECS: i64 = 3600;
/// A recorded delivery more than this far in the future (the clock went
/// back) is forgotten.
pub const FUTURE_SLACK_SECS: i64 = 10 * 60;
/// Deliveries per hour when the configuration cannot be used: the default
/// of `[notify] max_per_hour` ([`pezate_config::NOTIFY_MAX_PER_HOUR_DEFAULT`]).
/// Otherwise the configured value is used ([`crate::config`]).
pub const MAX_PER_HOUR: usize = pezate_config::NOTIFY_MAX_PER_HOUR_DEFAULT as usize;

/// Whether payloads of `kind` are always sent: severity critical
/// ([`Kind::NeedsAttention`]), [`Kind::RolledBack`],
/// [`Kind::SecondCheckFailed`], [`Kind::AwaitingReboot`] (a rollback that
/// takes effect at the next reboot) and [`Kind::LogSpaceLow`] (a person
/// must make room; the executor sends it at most once an hour).
pub fn always_sent(kind: Kind) -> bool {
    kind.severity() == Severity::Critical
        || matches!(
            kind,
            Kind::RolledBack | Kind::SecondCheckFailed | Kind::AwaitingReboot | Kind::LogSpaceLow
        )
}

/// What the limit says about one payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Deliver it.
    Deliver,
    /// The same kind and plan was delivered within [`COLLAPSE_SECS`].
    Collapsed,
    /// `max_per_hour` deliveries were made in the last hour.
    OverLimit,
}

/// The deliveries of the last hour and the limit.
#[derive(Debug, Clone)]
pub struct Limiter {
    recent: Vec<(Sent, i64)>,
    max_per_hour: usize,
    now: i64,
}

impl Limiter {
    /// The limit at `now`, from the cursor's `recent`; entries older than
    /// an hour, too far in the future, or with a bad time are dropped.
    pub fn new(recent: &[Sent], max_per_hour: usize, now: i64) -> Limiter {
        let recent = recent
            .iter()
            .filter_map(|s| clock::parse(&s.time).map(|t| (s.clone(), t)))
            .filter(|(_, t)| now - *t < HOUR_SECS && *t <= now + FUTURE_SLACK_SECS)
            .collect();
        Limiter {
            recent,
            max_per_hour,
            now,
        }
    }

    /// Whether to deliver a payload of `kind` about `plan_id` now.
    pub fn check(&self, kind: Kind, plan_id: Option<&str>) -> Verdict {
        if always_sent(kind) {
            return Verdict::Deliver;
        }
        if self.recent.iter().any(|(s, t)| {
            s.kind == kind && s.plan_id.as_deref() == plan_id && self.now - *t < COLLAPSE_SECS
        }) {
            return Verdict::Collapsed;
        }
        if self.full() {
            return Verdict::OverLimit;
        }
        Verdict::Deliver
    }

    /// Whether `max_per_hour` deliveries that count were made in the last
    /// hour. Entries of [`always_sent`] kinds do not count.
    fn full(&self) -> bool {
        let counted = self
            .recent
            .iter()
            .filter(|(s, _)| !always_sent(s.kind))
            .count();
        counted >= self.max_per_hour
    }

    /// Whether a `notifications_held_back` payload may be sent now: there
    /// is room under the limit and none was delivered in the last hour.
    pub fn may_tell_held_back(&self) -> bool {
        !self.full()
            && !self
                .recent
                .iter()
                .any(|(s, _)| s.kind == Kind::NotificationsHeldBack)
    }

    /// Note a delivery made now.
    pub fn note(&mut self, kind: Kind, plan_id: Option<&str>) {
        let s = Sent {
            kind,
            plan_id: plan_id.map(str::to_string),
            time: clock::format(self.now),
        };
        self.recent.push((s, self.now));
    }

    /// The deliveries to keep in the cursor, at most `max`, newest kept.
    /// When there are more, those of [`always_sent`] kinds are left out
    /// first, oldest first, so the ones that count stay.
    pub fn into_recent(self, max: usize) -> Vec<Sent> {
        let mut excess = self.recent.len().saturating_sub(max);
        let mut kept = Vec::with_capacity(self.recent.len());
        for (s, _) in self.recent {
            if excess > 0 && always_sent(s.kind) {
                excess -= 1;
                continue;
            }
            kept.push(s);
        }
        let skip = kept.len().saturating_sub(max);
        kept.into_iter().skip(skip).collect()
    }
}

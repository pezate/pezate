// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `check` on `admin.sock` (`pezate check`): start the fetcher and the
//! discovery scanner once now ([`pezate_ipc::check`]).
//!
//! In this order, and nothing is started unless every step before passed:
//!
//! 1. the limit: one accepted `check` in [`INTERVAL`] for everyone, kept
//!    in memory on a monotonic clock (a restart of the executor, which
//!    only root can do, forgets it; the units' `StartLimitBurst=` stays
//!    behind it). A refusal is `check_rate_limited` and does not move the
//!    window. It is looked at first, and only read: a request it refuses
//!    makes no D-Bus call, so it cannot hold the core thread;
//! 2. the `UnitFileState` of `pezate-fetch.timer` and `pezate-scan.timer`
//!    is read (read only); either one not `enabled` is refused with
//!    `check_timer_disabled` (the detail names the timer and how to run the
//!    unit by hand), a state that cannot be read with
//!    `check_timer_unreadable`. A timer only stopped (`systemctl stop`)
//!    is still `enabled` and passes: it starts again at the next boot.
//!    Someone who disabled a timer did not want the unit to run on its
//!    own, and another member of the group cannot run it for them;
//! 3. `check_requested` (`op`, `uid`) is written to the audit log: if it
//!    cannot be, nothing is started. From here the request counts against
//!    the limit, whatever the starts give;
//! 4. `StartUnit(replace)` of `pezate-fetch.service`, then of
//!    `pezate-scan.service`, each followed by a short look (a few seconds,
//!    [`pezate_exec_host::systemd_actions::FIXED_JOB_LOOK`]) for the end
//!    of its start job
//!    ([`pezate_exec_host::systemd_actions::Systemd::start_fixed`]); the
//!    runs themselves are not waited for. A start systemd refused, or a
//!    job that ended other than `done` in that time (a unit at its start
//!    limit fails at once, `start-limit-hit`), is a failure:
//!    `check_unit_failed_to_start` (`unit`, `code`, `started`) is written
//!    and returned with the detail `<unit>: <code>`, a fixed code or word,
//!    and the scanner is not started when the fetcher failed. The
//!    scanner is started once the fetcher's start was not seen to fail,
//!    whether its job ended `done` or is still running. A `StartUnit`
//!    that was sent and whose answer did not come in time (or whose
//!    connection was lost) is neither: `check_start_unconfirmed` (`unit`,
//!    `code`, `started`) is written and returned, saying that it is not
//!    known whether the unit started, and no later unit is started. After
//!    both,
//!    `check_started` (`units`) when both jobs were seen to end `done`,
//!    else `check_running` (`units`, `running`): a run that goes on is
//!    never logged as a success.
//!
//! The refusals of steps 1 and 2 are `request_refused` lines with their
//! `code`, each written at most once per uid, code and timer (the two
//! timers' refusals share their codes, and are counted apart) in
//! [`INTERVAL`]: the refusals not written are counted, and the next line
//! for that uid, code and timer adds `suppressed`, their number. A line
//! that could not be written is counted too (the request is answered with
//! the log's error). The counters are bounded ([`MAX_NOTED`]): when the
//! table is full, only counters with nothing left to tell (their window
//! over and no count) make room; the refusals that still find no counter
//! share one window: at most one of them is written in [`INTERVAL`], and
//! the others, like one that could not be written and has no counter,
//! are counted for their code alone: the next line written with that
//! code, for any uid, adds `suppressed_untracked`, their number (the uid
//! and timer of those are not kept), and any line written, of any code,
//! adds those held for the other codes as `suppressed_untracked_by_code`
//! (code: count), so a code never refused again is still told. A count is held in memory until the next line
//! of its uid, code and timer, so a refusal never followed by another
//! after the window is never told, and a stop or crash of the executor
//! drops the counts not yet written ([`crate::thin`] lists exactly when
//! counts are folded, held or lost).
//!
//! Each call to systemd has its own deadline for `check`
//! ([`pezate_exec_host::systemd_actions::FIXED_TIMER_READ_DEADLINE`],
//! [`pezate_exec_host::systemd_actions::FIXED_START_DEADLINE`]); together
//! ([`pezate_exec_host::systemd_actions::FIXED_CHECK_WORST_CASE`]) they
//! are shorter than the time the command line waits for the answer. A
//! timer state not read in time is `check_timer_unreadable` (nothing was
//! started); a start not sent in time is `check_unit_failed_to_start`
//! with `deadline_exceeded`; a start sent and not answered in time is
//! `check_start_unconfirmed`. A timeout is never answered as started.
//!
//! The pause and a plan waiting (`awaiting_reboot`, `rolling_back`) do not
//! refuse it: the units only fetch, plan and scan, and change nothing on
//! the machine; a plan they lead to stops in `pending` for a person. Every
//! value logged or answered is the executor's own (fixed names and codes),
//! never text from the request, which carries nothing.

use std::time::{Duration, Instant};

use pezate_exec_host::systemd_actions::{FixedStart, FixedUnit};
use pezate_ipc::check::{
    start_unconfirmed_detail, timer_disabled_detail, timer_unreadable_detail, unit_failed_detail,
    CheckStarted, CHECK_INTERVAL_SECS, CHECK_RATE_LIMITED, CHECK_RATE_LIMITED_DETAIL,
    CHECK_START_UNCONFIRMED, CHECK_TIMER_DISABLED, CHECK_TIMER_UNREADABLE,
    CHECK_UNIT_FAILED_TO_START,
};
use serde_json::{json, Map, Value};

use crate::event_kind;
use crate::thin::Notes;

/// At most one accepted `check` in this long.
pub const INTERVAL: Duration = Duration::from_secs(CHECK_INTERVAL_SECS);

/// Most (uid, code) refusal counters kept at once.
pub const MAX_NOTED: usize = 256;

/// The only `UnitFileState` that lets `check` go on.
pub const ENABLED: &str = "enabled";

/// What a refusal's counter is kept under: the uid, the code and the
/// timer the refusal names, if any.
type Key = (u32, &'static str, Option<&'static str>);

/// The group of a key for its untracked count: its code.
fn code_of(k: &Key) -> &'static str {
    k.1
}

pub use crate::thin::Due;

/// The limit and the counters of refusals, in the executor's memory. The
/// counters are [`crate::thin::Notes`] keyed by (uid, code, timer), with
/// the window [`INTERVAL`], at most [`MAX_NOTED`] keys, and the untracked
/// counts per code.
#[derive(Debug)]
pub struct Gate {
    last: Option<Instant>,
    noted: Notes<Key, &'static str>,
}

impl Default for Gate {
    fn default() -> Gate {
        Gate {
            last: None,
            noted: Notes::new(INTERVAL, MAX_NOTED, code_of),
        }
    }
}

impl Gate {
    /// Whether a `check` may be accepted at `now`. Reads only.
    pub fn open(&self, now: Instant) -> bool {
        self.last
            .is_none_or(|t| now.saturating_duration_since(t) >= INTERVAL)
    }

    /// A `check` was accepted at `now`.
    pub fn accepted(&mut self, now: Instant) {
        self.last = Some(now);
    }

    /// A refusal of `uid` with `code` (naming `timer`, if any) at `now`:
    /// `Some` when its line is due, with the counts it adds; `None` when
    /// it is only counted. Nothing is settled until
    /// [`Gate::refusal_written`] or [`Gate::refusal_lost`].
    pub fn refusal_due(
        &mut self,
        uid: u32,
        code: &'static str,
        timer: Option<&'static str>,
        now: Instant,
    ) -> Option<Due> {
        self.noted.due((uid, code, timer), now)
    }

    /// The untracked counts held for the other codes, which the due line
    /// carries as `suppressed_untracked_by_code` ([`Notes::carried`]).
    /// Asked between [`Gate::refusal_due`] and [`Gate::refusal_written`]
    /// or [`Gate::refusal_lost`].
    pub fn refusal_carried(
        &self,
        uid: u32,
        code: &'static str,
        timer: Option<&'static str>,
    ) -> Vec<(&'static str, u64)> {
        self.noted.carried(&(uid, code, timer))
    }

    /// The due line was written at `now`: its window starts, its counts
    /// are cleared (also the code's untracked count and those of the other
    /// codes, which it carried).
    pub fn refusal_written(
        &mut self,
        uid: u32,
        code: &'static str,
        timer: Option<&'static str>,
        now: Instant,
    ) {
        self.noted.written((uid, code, timer), now);
    }

    /// The due line could not be written: it is counted with the others
    /// not written, and the next refusal is due. With no room for its
    /// counter, it is counted for its code ([`Due::untracked`]).
    pub fn refusal_lost(
        &mut self,
        uid: u32,
        code: &'static str,
        timer: Option<&'static str>,
        now: Instant,
    ) {
        self.noted.lost((uid, code, timer), now);
    }

    /// Move every time kept back by `d`, as if that much had passed.
    #[cfg(test)]
    pub fn backdate(&mut self, d: Duration) {
        let back = |t: Instant| t.checked_sub(d).unwrap_or(t);
        self.last = self.last.map(back);
        self.noted.backdate(d);
    }
}

/// The untracked counts carried for other codes, as the object
/// `suppressed_untracked_by_code` (code: count) of a `request_refused`
/// line. At most [`crate::thin::MAX_CARRIED`] entries.
pub fn by_code(carried: &[(&'static str, u64)]) -> Value {
    Value::Object(
        carried
            .iter()
            .map(|&(c, n)| (c.to_string(), json!(n)))
            .collect(),
    )
}

/// What `check` needs of the machine and the log.
pub trait CheckHost {
    /// The `UnitFileState` of the timer of `unit`, or the stable code of
    /// why it could not be read.
    fn timer_state(&mut self, unit: FixedUnit) -> Result<String, &'static str>;
    /// Start `unit` and look briefly at its job (the run is not waited
    /// for), or the stable code of why nothing was started (systemd
    /// refused the start, or it could not be sent in time). A start that
    /// was sent and not answered is [`FixedStart::Unconfirmed`].
    fn start(&mut self, unit: FixedUnit) -> Result<FixedStart, &'static str>;
    /// Write one audit event.
    fn log(&mut self, kind: &'static str, data: Value) -> Result<(), &'static str>;
}

/// The end of one `check`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// Both starts were asked for and neither was seen to fail (each job
    /// ended `done` or was still running at the look).
    Started(CheckStarted),
    /// Refused with a fixed code and the executor's own detail.
    Refused {
        /// One of [`pezate_ipc::check::CHECK_CODES`].
        code: &'static str,
        /// The detail.
        detail: String,
    },
    /// The audit log could not be written (its code).
    LogFailed(&'static str),
}

/// One check, its context and its time.
struct Run<'a> {
    gate: &'a mut Gate,
    now: Instant,
    base: &'a Map<String, Value>,
    uid: u32,
}

impl Run<'_> {
    fn event(&self, extra: Vec<(&str, Value)>) -> Value {
        let mut d = self.base.clone();
        for (k, v) in extra {
            d.insert(k.into(), v);
        }
        Value::Object(d)
    }

    /// A refusal before `check_requested`: its `request_refused` line
    /// (`code`, then `extra`) when due, then the answer.
    /// `timer` is the timer the refusal names, if any: each counted apart.
    fn refuse(
        &mut self,
        h: &mut dyn CheckHost,
        code: &'static str,
        timer: Option<&'static str>,
        detail: String,
        extra: Vec<(&str, Value)>,
    ) -> Answer {
        if let Some(due) = self.gate.refusal_due(self.uid, code, timer, self.now) {
            let mut fields = vec![("code", json!(code))];
            if let Some(t) = timer {
                fields.push(("timer", json!(t)));
            }
            fields.extend(extra);
            if due.suppressed > 0 {
                fields.push(("suppressed", json!(due.suppressed)));
            }
            if due.untracked > 0 {
                fields.push(("suppressed_untracked", json!(due.untracked)));
            }
            let carried = self.gate.refusal_carried(self.uid, code, timer);
            if !carried.is_empty() {
                fields.push(("suppressed_untracked_by_code", by_code(&carried)));
            }
            match h.log(event_kind::REQUEST_REFUSED, self.event(fields)) {
                Ok(()) => self.gate.refusal_written(self.uid, code, timer, self.now),
                Err(c) => {
                    self.gate.refusal_lost(self.uid, code, timer, self.now);
                    return Answer::LogFailed(c);
                }
            }
        }
        Answer::Refused { code, detail }
    }
}

/// Handle one `check` at `now`. `base` holds the context fields of the
/// events (`op`, `uid`).
pub fn run(
    gate: &mut Gate,
    now: Instant,
    base: &Map<String, Value>,
    uid: u32,
    h: &mut dyn CheckHost,
) -> Answer {
    let mut r = Run {
        gate,
        now,
        base,
        uid,
    };
    // 1. The limit, read only, before any call to systemd.
    if !r.gate.open(now) {
        return r.refuse(
            h,
            CHECK_RATE_LIMITED,
            None,
            CHECK_RATE_LIMITED_DETAIL.to_string(),
            vec![],
        );
    }
    // 2. The timers, read only.
    for u in FixedUnit::ALL {
        match h.timer_state(u) {
            Ok(s) if s == ENABLED => {}
            Ok(_) => {
                return r.refuse(
                    h,
                    CHECK_TIMER_DISABLED,
                    Some(u.timer()),
                    timer_disabled_detail(u.timer(), u.as_str()),
                    vec![],
                )
            }
            Err(c) => {
                return r.refuse(
                    h,
                    CHECK_TIMER_UNREADABLE,
                    Some(u.timer()),
                    timer_unreadable_detail(u.timer()),
                    vec![("error", json!(c))],
                )
            }
        }
    }
    // 3. Who asked, before anything starts.
    if let Err(c) = h.log(event_kind::CHECK_REQUESTED, r.event(vec![])) {
        return Answer::LogFailed(c);
    }
    r.gate.accepted(now);
    // 4. The starts, in order; the scanner only after the fetcher was not
    // seen to fail.
    let mut started: Vec<&'static str> = Vec::new();
    let mut running: Vec<&'static str> = Vec::new();
    for u in FixedUnit::ALL {
        // `Some`: the end of this check. The event, the refusal's code and
        // its detail; `true` when the start was sent and not answered, so
        // that neither "started" nor "not started" is said.
        let stop = match h.start(u) {
            Ok(FixedStart::Done) => None,
            Ok(FixedStart::Running) => {
                running.push(u.as_str());
                None
            }
            Ok(FixedStart::Failed(word)) => Some((false, word)),
            Ok(FixedStart::Unconfirmed(word)) => Some((true, word)),
            Err(code) => Some((false, code)),
        };
        if let Some((unconfirmed, code)) = stop {
            let e = r.event(vec![
                ("unit", json!(u.as_str())),
                ("code", json!(code)),
                ("started", json!(started)),
            ]);
            let (kind, refusal, detail) = if unconfirmed {
                (
                    event_kind::CHECK_START_UNCONFIRMED,
                    CHECK_START_UNCONFIRMED,
                    start_unconfirmed_detail(u.as_str(), code),
                )
            } else {
                (
                    event_kind::CHECK_UNIT_FAILED_TO_START,
                    CHECK_UNIT_FAILED_TO_START,
                    unit_failed_detail(u.as_str(), code),
                )
            };
            return match h.log(kind, e) {
                Ok(()) => Answer::Refused {
                    code: refusal,
                    detail,
                },
                Err(c) => Answer::LogFailed(c),
            };
        }
        started.push(u.as_str());
    }
    let logged = if running.is_empty() {
        h.log(
            event_kind::CHECK_STARTED,
            r.event(vec![("units", json!(started))]),
        )
    } else {
        h.log(
            event_kind::CHECK_RUNNING,
            r.event(vec![("units", json!(started)), ("running", json!(running))]),
        )
    };
    match logged {
        Ok(()) => Answer::Started(CheckStarted::new(
            started.into_iter().map(str::to_string).collect(),
        )),
        Err(c) => Answer::LogFailed(c),
    }
}

#[cfg(test)]
#[path = "check_now_tests.rs"]
mod tests;

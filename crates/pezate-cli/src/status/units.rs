// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The last run of the fetcher's and the scanner's units
//! ([`FETCH_UNIT`], [`SCAN_UNIT`]), so a person sees when fetching does
//! not run (for example after systemd's start limit, `start-limit-hit`),
//! and when the fetcher's and the scanner's timers ([`FETCH_TIMER`],
//! [`SCAN_TIMER`]) next start them. The same run also reads the
//! collector's and the planner's units ([`COLLECT_UNIT`],
//! [`PLAN_UNIT`]), which the fetcher's unit starts one after the other:
//! `pezate status` prints nothing of them, and `pezate dashboard` tells
//! from them when a search for updates has ended.
//!
//! Written from systemctl(1) (`show`, `-p`, `--timestamp=`), busctl(1)
//! (`get-property`), systemd.exec(5) (the `$SERVICE_RESULT` values),
//! systemd.service(5), systemd.timer(5) and org.freedesktop.systemd1(5)
//! (`ActiveState`, `Result`, `ExecMainStartTimestamp`,
//! `ExecMainExitTimestamp`, `InactiveExitTimestamp`, a timer's
//! `NextElapseUSecRealtime`, and the escaping of unit object paths) only.
//!
//! One run of `systemctl show` with a fixed argument list
//! ([`UNITS_ARGS`]), through the same runner as the executor's and the
//! planner's units ([`super::service`]): by absolute path, the
//! environment only `PATH` and `LANG=C`, no standard input (no terminal),
//! standard error discarded, [`super::service::TIMEOUT`] and at most
//! [`UNITS_MAX_OUTPUT`] bytes. Nothing is started, stopped or reset.
//!
//! The times are asked with `--timestamp=unix`, which systemctl(1)
//! documents as `@seconds-since-the-epoch` (added in systemd 251): one
//! fixed form that depends on neither the time zone nor the language. A
//! `systemctl` older than 251 refuses the option and fails, and the units
//! are then `unknown`. An unset time is printed as an empty value.
//!
//! The two timers' next starts are read apart, over D-Bus, and never
//! make the units above unknown: `systemctl show` prints a timer's
//! `NextElapseUSecRealtime` as a local date on some systemd versions even
//! with `--timestamp=unix`, where the property itself is one number. For
//! each timer one run of `busctl get-property` with a fixed argument
//! list ([`FETCH_TIMER_ARGS`], [`SCAN_TIMER_ARGS`]) by the absolute path
//! [`BUSCTL`], through the same runner, with at most
//! [`NEXT_MAX_OUTPUT`] bytes: the timer's object path is a constant
//! ([`FETCH_TIMER_PATH`], [`SCAN_TIMER_PATH`]), its unit name escaped as
//! org.freedesktop.systemd1(5) says. busctl(1) prints the value as its
//! type and the number, `t <microseconds since the epoch>`; only exactly
//! that ([`parse_next`]), with a value over 0 and not after 9999-12-31,
//! is kept, as whole seconds (less than one second is as 0). Anything
//! else (`t 0` for a timer with no calendar start, such as one not
//! active, a unit that is not loaded, an error, a missing `busctl`, any
//! other text) leaves that time unknown, and then no `Next fetch:` or
//! `Next scan:` line is printed. The next start is the realtime
//! (calendar) one only, which is what both packaged timers use
//! (`OnCalendar=`); the scanner's random delay (`RandomizedDelaySec=`) is
//! already in it.
//!
//! The answer is parsed strictly ([`parse`]): four blocks separated by one
//! empty line, one per unit, told apart by `Id`, each with exactly `Id`,
//! `ActiveState`, `Result`, `ExecMainStartTimestamp` and
//! `ExecMainExitTimestamp`, once each, and at most once
//! `InactiveExitTimestamp`, in any order. `ActiveState` and
//! `Result` must be 1 to 64 bytes of `a-z`, `0-9` and `-`, and are kept
//! only as words of closed lists ([`ACTIVE_STATES`], [`RESULT_WORDS`],
//! else `other`); a time must be empty or `@` and 1 to 19 digits not
//! after 9999-12-31. Anything else makes both units `unknown`; systemd's
//! own text is never printed. A unit that could not be read does not make
//! `status` fail.
//!
//! | Unit | Printed | JSON `result` |
//! |---|---|---|
//! | `activating` or `active` | `running since <time>` | `running` |
//! | `Result=start-limit-hit` | `previous run ended <time>; now: start-limit-hit` | `start-limit-hit` |
//! | no exit time, `Result=success` | `never ran` | `never_ran` |
//! | no exit time, another `Result` | `never ran; now: <result>` | the result |
//! | an exit time, `Result=success`, and no source was due in that run | `<time> nothing_due` | `nothing_due` |
//! | an exit time, `Result=success`, nothing due, and some source skipped while still failing | `<time> backing_off (<code>)` | `backing_off` |
//! | an exit time, `Result=success` | `<time> success` | `success` |
//! | an exit time, another `Result` | `<time> failed (<result>). Its log tells why: journalctl -u <unit>` | the result |
//! | not read | `unknown` | `unknown` |
//!
//! `nothing_due` and `backing_off` are only for the fetcher's unit
//! ([`fetch_idle`]): systemd says its last run succeeded, and the
//! collector's status file (read strictly, [`super::collector`]) holds
//! the fetcher's own record of a run that started within that run's
//! start and exit times and had no source due, so it fetched nothing.
//! When some source was skipped in it while still failing (failures in a
//! row, waiting out its backoff), the failure goes on and the line is
//! `backing_off` with the first such source's last failure code (one of
//! the fetcher's codes, checked by the reader; left out when the record
//! has none); else `nothing_due`. The record gives only times, counts and
//! that code. When the file is missing, refused, or holds no such
//! record, or one of another run (the collector has not run since, or
//! failed), the line stays `<time> success`: a failure is never turned
//! into `nothing_due`.
//!
//! `InactiveExitTimestamp` is when the unit last left the `inactive`
//! state. The fetcher's unit restarts itself while a first fill goes on
//! (`RestartForceExitStatus=3`); between those runs it waits to restart
//! rather than going `inactive`, so while it runs this time is the start
//! of the whole series of runs, where `ExecMainStartTimestamp` is the
//! start of the latest one. It is read for the first-fill line of
//! `status` only ([`super::collector::first_fill_started_line`]). A block
//! without it is read as before, with the time unknown.

use std::fmt::Write as _;
use std::path::Path;

use pezate_render::heading as h;
use pezate_render::ident;
use serde_json::{json, Value};

use super::service::{run_systemctl, SYSTEMCTL};

/// The fetcher's unit.
pub const FETCH_UNIT: &str = "pezate-fetch.service";
/// The scanner's unit.
pub const SCAN_UNIT: &str = "pezate-scan.service";
/// The collector's unit, started by the fetcher's unit when it ends
/// (`OnSuccess=` and `OnFailure=`).
pub const COLLECT_UNIT: &str = "pezated-collect.service";
/// The planner's unit, started by the collector's unit after a
/// successful run (`OnSuccess=`).
pub const PLAN_UNIT: &str = "pezated-plan.service";
/// The units of [`UNITS_ARGS`], in its order.
pub const UNITS: [&str; 4] = [FETCH_UNIT, SCAN_UNIT, COLLECT_UNIT, PLAN_UNIT];
/// The fetcher's timer.
pub const FETCH_TIMER: &str = "pezate-fetch.timer";
/// The scanner's timer.
pub const SCAN_TIMER: &str = "pezate-scan.timer";
/// `busctl`, by its absolute path only.
pub const BUSCTL: &str = "/usr/bin/busctl";
/// The object path of [`FETCH_TIMER`] (org.freedesktop.systemd1(5):
/// each byte of the name other than `A-Z`, `a-z` and `0-9` as `_` and
/// two lowercase hex digits).
pub const FETCH_TIMER_PATH: &str = "/org/freedesktop/systemd1/unit/pezate_2dfetch_2etimer";
/// The object path of [`SCAN_TIMER`], escaped as [`FETCH_TIMER_PATH`].
pub const SCAN_TIMER_PATH: &str = "/org/freedesktop/systemd1/unit/pezate_2dscan_2etimer";
/// The whole argument list of `busctl` for [`FETCH_TIMER`], fixed.
pub const FETCH_TIMER_ARGS: &[&str] = &[
    "get-property",
    "org.freedesktop.systemd1",
    FETCH_TIMER_PATH,
    "org.freedesktop.systemd1.Timer",
    "NextElapseUSecRealtime",
];
/// The whole argument list of `busctl` for [`SCAN_TIMER`], fixed.
pub const SCAN_TIMER_ARGS: &[&str] = &[
    "get-property",
    "org.freedesktop.systemd1",
    SCAN_TIMER_PATH,
    "org.freedesktop.systemd1.Timer",
    "NextElapseUSecRealtime",
];
/// The most bytes of `busctl`'s answer read; more is unknown.
pub const NEXT_MAX_OUTPUT: usize = 64;
/// The whole argument list, fixed.
pub const UNITS_ARGS: &[&str] = &[
    "show",
    "--no-pager",
    "--timestamp=unix",
    "-p",
    "Id",
    "-p",
    "ActiveState",
    "-p",
    "Result",
    "-p",
    "ExecMainStartTimestamp",
    "-p",
    "ExecMainExitTimestamp",
    "-p",
    "InactiveExitTimestamp",
    FETCH_UNIT,
    SCAN_UNIT,
    COLLECT_UNIT,
    PLAN_UNIT,
];
/// The most bytes of the answer read; more is unknown.
pub const UNITS_MAX_OUTPUT: usize = 4096;
/// The longest `ActiveState` or `Result` accepted.
const MAX_WORD: usize = 64;
/// The most digits of a time.
const MAX_DIGITS: usize = 19;

/// The `ActiveState` values of org.freedesktop.systemd1(5); any other is
/// [`OTHER`].
pub const ACTIVE_STATES: &[&str] = &[
    "active",
    "reloading",
    "inactive",
    "failed",
    "activating",
    "deactivating",
];

/// The failure words of a service's `Result` (systemd.exec(5),
/// org.freedesktop.systemd1(5)), the same list `pezate check` reports a
/// failed start with. With [`SUCCESS`] and [`OTHER`] they are every
/// result word shown.
pub const RESULT_WORDS: &[&str] = &[
    "start-limit-hit",
    "exit-code",
    "signal",
    "timeout",
    "resources",
    "oom-kill",
    "core-dump",
    "watchdog",
    "protocol",
    "exec-condition",
];
/// `Result=success`.
pub const SUCCESS: &str = "success";
/// A value outside the closed list.
pub const OTHER: &str = "other";
/// The `Result` after which systemd refused the start itself, so the
/// exit time is the previous run's.
pub const START_LIMIT_HIT: &str = "start-limit-hit";

/// The JSON `result` of a unit starting or running now.
pub const JSON_RUNNING: &str = "running";
/// The JSON `result` of a unit without an exit time and `success`.
pub const JSON_NEVER_RAN: &str = "never_ran";
/// The JSON `result` of a unit that could not be read.
pub const JSON_UNKNOWN: &str = "unknown";
/// The `result` (printed and in the JSON) of the fetcher's last run when
/// it succeeded with no source due ([`fetch_idle`]).
pub const NOTHING_DUE: &str = h::UNIT_NOTHING_DUE;
/// The `result` (printed and in the JSON) of the fetcher's last run when
/// it succeeded with no source due and some source still failing
/// ([`fetch_idle`]).
pub const BACKING_OFF: &str = h::UNIT_BACKING_OFF;

/// What systemd says of one unit's last run, in closed words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnitLast {
    /// `ActiveState`, a word of [`ACTIVE_STATES`] or [`OTHER`].
    pub active_state: &'static str,
    /// `Result`, [`SUCCESS`], a word of [`RESULT_WORDS`] or [`OTHER`].
    pub result: &'static str,
    /// `ExecMainStartTimestamp`, seconds since 1970; `None` when unset.
    pub started: Option<i64>,
    /// `ExecMainExitTimestamp`, seconds since 1970; `None` when unset.
    pub exited: Option<i64>,
    /// `InactiveExitTimestamp`, seconds since 1970; `None` when unset or
    /// not in the answer.
    pub left_inactive: Option<i64>,
}

impl UnitLast {
    /// The unit is starting or running now (`activating` or `active`;
    /// the packaged units are `Type=oneshot`, so they are `activating`
    /// while they run).
    pub fn running(&self) -> bool {
        matches!(self.active_state, "activating" | "active")
    }
}

/// The four units, and the auditor's path unit; `None` for a unit that
/// could not be read.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Units {
    /// [`FETCH_UNIT`].
    pub fetch: Option<UnitLast>,
    /// [`SCAN_UNIT`].
    pub scan: Option<UnitLast>,
    /// [`COLLECT_UNIT`].
    pub collect: Option<UnitLast>,
    /// [`PLAN_UNIT`].
    pub plan: Option<UnitLast>,
    /// [`super::audit_path::UNIT`], asked by its own run
    /// ([`super::audit_path::query`]).
    pub audit_path: Option<super::audit_path::PathState>,
    /// The fetcher's last run fetched nothing ([`fetch_idle`]).
    pub fetch_idle: Option<FetchIdle>,
    /// When [`FETCH_TIMER`] next starts the fetcher, seconds since 1970;
    /// `None` when not read.
    pub next_fetch: Option<i64>,
    /// When [`SCAN_TIMER`] next starts the scanner, seconds since 1970;
    /// `None` when not read.
    pub next_scan: Option<i64>,
}

/// Why the fetcher's last run, which succeeded, fetched nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchIdle {
    /// No source was due ([`NOTHING_DUE`]).
    NothingDue,
    /// No source was due, and some were skipped while still failing
    /// ([`BACKING_OFF`]); the first one's last failure code, a fetcher's
    /// code the reader checked, if the record has one.
    BackingOff(Option<String>),
}

/// Whether the run of the fetcher's unit `u` is the one `run` records
/// (the collector's `fetch_last_run`) and fetched nothing: `u` is not
/// running, ended with `Result=success` and has both times, `run.due` is
/// 0, and `run.started` lies within the unit's start and exit times (the
/// fetcher reads its clock after systemd started it and before it
/// exits, and whole seconds keep that order). Then
/// [`FetchIdle::BackingOff`] when `run.failing` is above 0, else
/// [`FetchIdle::NothingDue`]. `None` in any other case.
pub fn fetch_idle(
    u: Option<&UnitLast>,
    run: Option<&pezate_plan_model::collect_status::FetchLastRun>,
) -> Option<FetchIdle> {
    let (u, run) = (u?, run?);
    let (start, exit, at) = (u.started?, u.exited?, run.started_secs()?);
    let idle = !u.running() && u.result == SUCCESS && run.due == 0 && start <= at && at <= exit;
    if !idle {
        return None;
    }
    Some(if run.failing > 0 {
        FetchIdle::BackingOff(
            run.failing_code
                .clone()
                .filter(|c| pezate_plan_model::collect_status::is_fetch_failure(c)),
        )
    } else {
        FetchIdle::NothingDue
    })
}

/// Asks systemd about the four units in one run of `systemctl`, then about
/// the auditor's path unit, and about each timer's next start in one run
/// of `busctl`, read only. Each unit is `None` when `systemctl` is
/// missing, fails, takes too long or answers anything unexpected; each
/// next start is `None` likewise for its `busctl` run.
pub fn query() -> Units {
    let mut u = query_with(
        |p| p.is_file(),
        |p, a| {
            let max = if p == Path::new(BUSCTL) {
                NEXT_MAX_OUTPUT
            } else {
                UNITS_MAX_OUTPUT
            };
            run_systemctl(p, a, max)
        },
    );
    u.audit_path = super::audit_path::query();
    u
}

/// [`query`] with the file check and the runs given, for tests, as
/// [`super::service::query_planner_with`] takes them.
pub fn query_with(
    exists: impl Fn(&Path) -> bool,
    mut run: impl FnMut(&Path, &[&str]) -> Result<Vec<u8>, &'static str>,
) -> Units {
    let mut units = SYSTEMCTL
        .iter()
        .map(Path::new)
        .find(|p| exists(p))
        .and_then(|path| run(path, UNITS_ARGS).ok())
        .and_then(|out| parse(&out))
        .unwrap_or_default();
    let busctl = Path::new(BUSCTL);
    if exists(busctl) {
        units.next_fetch = run(busctl, FETCH_TIMER_ARGS)
            .ok()
            .and_then(|o| parse_next(&o));
        units.next_scan = run(busctl, SCAN_TIMER_ARGS)
            .ok()
            .and_then(|o| parse_next(&o));
    }
    units
}

/// A timer's next start, whole seconds since 1970, from `busctl`'s
/// answer to [`FETCH_TIMER_ARGS`] or [`SCAN_TIMER_ARGS`], as the module
/// says: exactly `t `, 1 to 20 digits and one newline, the time at
/// least one second after 1970 and not after 9999-12-31; else `None`.
pub fn parse_next(out: &[u8]) -> Option<i64> {
    if out.len() > NEXT_MAX_OUTPUT {
        return None;
    }
    let text = std::str::from_utf8(out).ok()?;
    let digits = text.strip_suffix('\n')?.strip_prefix("t ")?;
    if digits.is_empty() || digits.len() > 20 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let usec: u64 = digits.parse().ok()?;
    let secs = i64::try_from(usec / 1_000_000).ok()?;
    let max = pezate_ipc::utc::parse(pezate_ipc::utc::MAX)?;
    (secs > 0 && secs <= max).then_some(secs)
}

pub(super) fn word(v: &str) -> Option<&str> {
    let ok = !v.is_empty()
        && v.len() <= MAX_WORD
        && v.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    ok.then_some(v)
}

pub(super) fn closed(v: &str, list: &[&'static str]) -> &'static str {
    list.iter().copied().find(|w| *w == v).unwrap_or(OTHER)
}

fn result_word(v: &str) -> &'static str {
    if v == SUCCESS {
        SUCCESS
    } else {
        closed(v, RESULT_WORDS)
    }
}

/// A time of `--timestamp=unix`: `Some(None)` when empty (unset),
/// `Some(Some(secs))` for `@` and 1 to 19 digits, not after
/// [`pezate_ipc::utc::MAX`]; `@0` is unset too. `None` for anything else.
fn time(v: &str) -> Option<Option<i64>> {
    if v.is_empty() {
        return Some(None);
    }
    let digits = v.strip_prefix('@')?;
    if digits.is_empty() || digits.len() > MAX_DIGITS || !digits.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let secs: i64 = digits.parse().ok()?;
    let max = pezate_ipc::utc::parse(pezate_ipc::utc::MAX)?;
    if secs > max {
        return None;
    }
    Some((secs != 0).then_some(secs))
}

fn block(text: &str) -> Option<(&str, UnitLast)> {
    let (mut id, mut active, mut result, mut started, mut exited) = (None, None, None, None, None);
    let mut left_inactive = None;
    for line in text.split('\n') {
        let (key, value) = line.split_once('=')?;
        let fresh = match key {
            "Id" => {
                let v = UNITS.into_iter().find(|u| *u == value)?;
                id.replace(v).is_none()
            }
            "ActiveState" => active
                .replace(closed(word(value)?, ACTIVE_STATES))
                .is_none(),
            "Result" => result.replace(result_word(word(value)?)).is_none(),
            "ExecMainStartTimestamp" => started.replace(time(value)?).is_none(),
            "ExecMainExitTimestamp" => exited.replace(time(value)?).is_none(),
            "InactiveExitTimestamp" => left_inactive.replace(time(value)?).is_none(),
            _ => return None,
        };
        if !fresh {
            return None;
        }
    }
    Some((
        id?,
        UnitLast {
            active_state: active?,
            result: result?,
            started: started?,
            exited: exited?,
            left_inactive: left_inactive.flatten(),
        },
    ))
}

/// The four units from `systemctl show`'s answer to [`UNITS_ARGS`], or
/// `None` unless it is exactly four blocks as the module says, one for
/// each unit.
pub fn parse(out: &[u8]) -> Option<Units> {
    if out.len() > UNITS_MAX_OUTPUT {
        return None;
    }
    let text = std::str::from_utf8(out).ok()?;
    let body = text.strip_suffix('\n')?;
    let blocks: Vec<&str> = body.split("\n\n").collect();
    if blocks.len() != UNITS.len() {
        return None;
    }
    let (mut units, mut seen) = (Units::default(), Vec::new());
    for b in blocks {
        let (id, u) = block(b)?;
        if seen.contains(&id) {
            return None;
        }
        seen.push(id);
        let slot = match id {
            FETCH_UNIT => &mut units.fetch,
            SCAN_UNIT => &mut units.scan,
            COLLECT_UNIT => &mut units.collect,
            _ => &mut units.plan,
        };
        *slot = Some(u);
    }
    Some(units)
}

fn time_text(t: Option<i64>) -> String {
    t.map_or_else(
        || h::UNIT_UNKNOWN.to_string(),
        |t| ident(&pezate_ipc::utc::format(t)),
    )
}

/// The value after the label, from fixed words and a formatted time only.
/// `failed_log` is the fixed sentence after a run that ended with
/// another `Result` than `success` ([`h::FETCH_FAILED_LOG`] or
/// [`h::SCAN_FAILED_LOG`]).
pub fn value_text(u: Option<&UnitLast>, failed_log: &str) -> String {
    let Some(u) = u else {
        return h::UNIT_UNKNOWN.to_string();
    };
    let result = ident(u.result);
    if u.running() {
        return format!("{} {}", h::UNIT_RUNNING_SINCE, time_text(u.started));
    }
    let then = match u.exited {
        Some(t) => ident(&pezate_ipc::utc::format(t)),
        None => h::UNIT_NEVER_RAN.to_string(),
    };
    if u.result == START_LIMIT_HIT {
        // The result is now; the time is the end of the run before.
        let then = match u.exited {
            Some(_) => format!("{} {then}", h::UNIT_PREVIOUS_RUN_ENDED),
            None => then,
        };
        return format!("{then}; {}: {result}", h::UNIT_NOW);
    }
    match (u.exited, u.result) {
        (None, SUCCESS) => then,
        (None, _) => format!("{then}; {}: {result}", h::UNIT_NOW),
        (Some(_), SUCCESS) => format!("{then} {result}"),
        (Some(_), _) => format!("{then} {} ({result}). {failed_log}", h::UNIT_FAILED),
    }
}

/// Whether the scanner's line is the `start-limit-hit` one of
/// [`value_text`]: systemd refused to start the unit
/// (systemd.unit(5), `StartLimitIntervalSec=` and `StartLimitBurst=`).
fn scan_at_start_limit(u: &UnitLast) -> bool {
    !u.running() && u.result == START_LIMIT_HIT
}

/// When the fetcher's timer next starts it; `{time}` a UTC time.
pub const NEXT_FETCH: &str = "Next fetch: {time}";
/// When the scanner's timer next starts it; `{time}` a UTC time.
pub const NEXT_SCAN: &str = "Next scan: {time}";

/// `Last fetch: ...` and `Last scan: ...`, for a person, then, when the
/// scanner is at its start limit, [`super::texts::SCAN_START_LIMIT`],
/// then [`NEXT_FETCH`] and [`NEXT_SCAN`], each only when its timer's
/// next start was read, then the auditor's path unit's line when it has failed
/// ([`super::audit_path::human`]).
pub fn human(u: &Units) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "{}: {}", h::LAST_FETCH, fetch_value(u));
    let _ = writeln!(o, "{}: {}", h::LAST_SCAN, scan_value(u));
    if u.scan.as_ref().is_some_and(scan_at_start_limit) {
        let _ = writeln!(o, "{}", super::texts::scan_start_limit());
    }
    for line in next_lines(u) {
        let _ = writeln!(o, "{line}");
    }
    o.push_str(&super::audit_path::human(u.audit_path.as_ref()));
    o
}

/// The value of the `Last fetch:` line of [`human`]. `pezate dashboard`
/// shows it in its Flow pane.
pub fn fetch_value(u: &Units) -> String {
    let at = u
        .fetch
        .as_ref()
        .and_then(|f| f.exited)
        .map(|t| ident(&pezate_ipc::utc::format(t)));
    match (&u.fetch_idle, at) {
        (Some(FetchIdle::NothingDue), Some(t)) => format!("{t} {}", h::UNIT_NOTHING_DUE),
        (Some(FetchIdle::BackingOff(Some(code))), Some(t)) => {
            format!("{t} {} ({})", h::UNIT_BACKING_OFF, ident(code))
        }
        (Some(FetchIdle::BackingOff(None)), Some(t)) => format!("{t} {}", h::UNIT_BACKING_OFF),
        _ => value_text(u.fetch.as_ref(), h::FETCH_FAILED_LOG),
    }
}

/// The value of the `Last scan:` line of [`human`]. `pezate dashboard`
/// shows it in its Flow pane.
pub fn scan_value(u: &Units) -> String {
    value_text(u.scan.as_ref(), h::SCAN_FAILED_LOG)
}

/// The `Next fetch:` and `Next scan:` lines of [`human`], each only when
/// its time was read, without line ends.
pub fn next_lines(u: &Units) -> Vec<String> {
    [(NEXT_FETCH, u.next_fetch), (NEXT_SCAN, u.next_scan)]
        .into_iter()
        .filter_map(|(template, next)| {
            let time = ident(&pezate_ipc::utc::format(next?));
            Some(template.replace("{time}", &time))
        })
        .collect()
}

fn unit_json(name: &str, u: Option<&UnitLast>, idle: Option<&FetchIdle>) -> Value {
    match u {
        None => json!({
            "name": name,
            "active_state": null,
            "result": JSON_UNKNOWN,
            "exit_time": null,
        }),
        Some(u) => {
            let result = if u.running() {
                JSON_RUNNING
            } else if let (Some(i), Some(_)) = (idle, u.exited) {
                match i {
                    FetchIdle::NothingDue => NOTHING_DUE,
                    FetchIdle::BackingOff(_) => BACKING_OFF,
                }
            } else if u.exited.is_none() && u.result == SUCCESS {
                JSON_NEVER_RAN
            } else {
                u.result
            };
            json!({
                "name": name,
                "active_state": u.active_state,
                "result": result,
                "exit_time": u.exited.map(pezate_ipc::utc::format),
            })
        }
    }
}

/// The values of `next_fetch` and `next_scan` in `status --json`, with
/// their keys: each the UTC time of the timer's next start, or `null`
/// when it was not read.
pub fn next_json(u: &Units) -> [(&'static str, Value); 2] {
    let one = |t: Option<i64>| json!(t.map(pezate_ipc::utc::format));
    [
        ("next_fetch", one(u.next_fetch)),
        ("next_scan", one(u.next_scan)),
    ]
}

/// The value of `units` in `status --json`: one object per unit, the
/// fetcher's first.
pub fn json(u: &Units) -> Value {
    Value::Array(vec![
        unit_json(FETCH_UNIT, u.fetch.as_ref(), u.fetch_idle.as_ref()),
        unit_json(SCAN_UNIT, u.scan.as_ref(), None),
    ])
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    // 1795880522 is 2026-11-28T15:42:02Z.
    const OK: &[u8] = b"Id=pezate-fetch.service\nActiveState=inactive\nResult=success\n\
ExecMainStartTimestamp=@1795880400\nExecMainExitTimestamp=@1795880522\n\n\
Result=success\nExecMainExitTimestamp=@1795880600\nId=pezate-scan.service\n\
ExecMainStartTimestamp=@1795880590\nActiveState=inactive\n\n\
Id=pezated-collect.service\nActiveState=inactive\nResult=success\n\
ExecMainStartTimestamp=@1795880523\nExecMainExitTimestamp=@1795880530\n\n\
Id=pezated-plan.service\nActiveState=inactive\nResult=success\n\
ExecMainStartTimestamp=@1795880531\nExecMainExitTimestamp=@1795880540\n";

    /// The collector's and the planner's blocks of [`with`].
    const REST: &str = "Id=pezated-collect.service\nActiveState=inactive\nResult=success\n\
ExecMainStartTimestamp=\nExecMainExitTimestamp=\n\n\
Id=pezated-plan.service\nActiveState=inactive\nResult=success\n\
ExecMainStartTimestamp=\nExecMainExitTimestamp=\n";

    fn with(fetch: &str, scan: &str) -> Vec<u8> {
        format!("Id=pezate-fetch.service\n{fetch}\n\nId=pezate-scan.service\n{scan}\n\n{REST}")
            .into_bytes()
    }

    /// `query_with` through the runner fake; the runs asked for.
    fn ask(out: Result<Vec<u8>, &'static str>) -> (Units, Vec<(String, Vec<String>)>) {
        let runs = RefCell::new(Vec::new());
        let mut out = Some(out);
        let u = query_with(
            |p| p == Path::new("/usr/bin/systemctl"),
            |p, a| {
                runs.borrow_mut().push((
                    p.display().to_string(),
                    a.iter().map(|s| s.to_string()).collect(),
                ));
                out.take().unwrap()
            },
        );
        (u, runs.into_inner())
    }

    #[test]
    fn the_run_is_fixed_and_read_only() {
        let (_, runs) = ask(Ok(OK.to_vec()));
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].0, "/usr/bin/systemctl");
        assert_eq!(
            runs[0].1,
            [
                "show",
                "--no-pager",
                "--timestamp=unix",
                "-p",
                "Id",
                "-p",
                "ActiveState",
                "-p",
                "Result",
                "-p",
                "ExecMainStartTimestamp",
                "-p",
                "ExecMainExitTimestamp",
                "-p",
                "InactiveExitTimestamp",
                "pezate-fetch.service",
                "pezate-scan.service",
                "pezated-collect.service",
                "pezated-plan.service"
            ]
        );
        for w in ["start", "restart", "reset-failed", "stop", "kill", "enable"] {
            assert!(!UNITS_ARGS.contains(&w), "{w}");
        }
        // No systemctl: nothing is run, both unknown.
        let u = query_with(|_| false, |_, _| unreachable!());
        assert_eq!(u, Units::default());
    }

    /// `InactiveExitTimestamp` is read when it is there, at most once,
    /// and a block without it reads as before.
    #[test]
    fn the_time_the_unit_left_inactive() {
        let (u, _) = ask(Ok(OK.to_vec()));
        assert_eq!(u.fetch.unwrap().left_inactive, None);
        let both = with(
            "ActiveState=activating\nResult=success\nExecMainStartTimestamp=@1795880400\n\
ExecMainExitTimestamp=@1795880300\nInactiveExitTimestamp=@1795870000",
            "ActiveState=inactive\nResult=success\nExecMainStartTimestamp=\n\
ExecMainExitTimestamp=\nInactiveExitTimestamp=",
        );
        let u = parse(&both).unwrap();
        let f = u.fetch.unwrap();
        assert!(f.running());
        assert_eq!(f.left_inactive, Some(1_795_870_000));
        assert_eq!(f.started, Some(1_795_880_400));
        assert_eq!(u.scan.unwrap().left_inactive, None);
        for bad in [
            "InactiveExitTimestamp=@1\nInactiveExitTimestamp=@2",
            "InactiveExitTimestamp=1795870000",
            "InactiveExitTimestamp=@x",
        ] {
            let b = with(
                &format!(
                    "ActiveState=activating\nResult=success\nExecMainStartTimestamp=\n\
ExecMainExitTimestamp=\n{bad}"
                ),
                "ActiveState=inactive\nResult=success\nExecMainStartTimestamp=\nExecMainExitTimestamp=",
            );
            assert_eq!(parse(&b), None, "{bad}");
        }
    }

    #[test]
    fn success() {
        let (u, _) = ask(Ok(OK.to_vec()));
        assert_eq!(
            human(&u),
            "Last fetch: 2026-11-28T15:42:02Z success\nLast scan: 2026-11-28T15:43:20Z success\n"
        );
        let f = u.fetch.unwrap();
        assert_eq!(f.started, Some(1_795_880_400));
        assert_eq!(f.exited, Some(1_795_880_522));
    }

    /// The collector's and the planner's units are read in the same run,
    /// each once; `status` prints and gives in its JSON nothing of them.
    #[test]
    fn the_collector_and_the_planner_are_read_but_not_printed() {
        let (u, _) = ask(Ok(OK.to_vec()));
        let c = u.collect.unwrap();
        assert_eq!(
            (c.started, c.exited),
            (Some(1_795_880_523), Some(1_795_880_530))
        );
        let p = u.plan.unwrap();
        assert_eq!(
            (p.started, p.exited),
            (Some(1_795_880_531), Some(1_795_880_540))
        );
        assert!(!human(&u).contains("pezated-"), "{}", human(&u));
        assert!(!json(&u).to_string().contains("pezated-"));
        let ok = std::str::from_utf8(OK).unwrap();
        for bad in [
            ok.replace("pezated-plan.service", "pezated-collect.service"),
            ok.replace("pezated-plan.service", "pezated-exec.service"),
            ok.split("\n\nId=pezated-plan").next().unwrap().to_string() + "\n",
        ] {
            assert_eq!(parse(bad.as_bytes()), None, "{bad:?}");
        }
    }

    fn last_run(started: &str, due: u32) -> pezate_plan_model::collect_status::FetchLastRun {
        pezate_plan_model::collect_status::FetchLastRun {
            started: started.to_string(),
            due,
            failing: 0,
            failing_code: None,
        }
    }

    /// A fetcher's run that succeeded with no source due is `nothing_due`
    /// only when the collector's record is of that very run.
    #[test]
    fn a_run_with_nothing_due_is_not_called_success() {
        let (mut u, _) = ask(Ok(OK.to_vec()));
        let fetch = u.fetch;
        // The run lasted 1795880400 (15:40:00) to 1795880522 (15:42:02).
        let inside = last_run("2026-11-28T15:40:00Z", 0);
        assert_eq!(
            fetch_idle(fetch.as_ref(), Some(&inside)),
            Some(FetchIdle::NothingDue)
        );
        assert_eq!(
            fetch_idle(fetch.as_ref(), Some(&last_run("2026-11-28T15:42:02Z", 0))),
            Some(FetchIdle::NothingDue)
        );
        u.fetch_idle = Some(FetchIdle::NothingDue);
        assert_eq!(
            human(&u),
            "Last fetch: 2026-11-28T15:42:02Z nothing_due\n\
             Last scan: 2026-11-28T15:43:20Z success\n"
        );
        assert_eq!(
            json(&u)[0],
            json!({"name": "pezate-fetch.service", "active_state": "inactive",
                   "result": "nothing_due", "exit_time": "2026-11-28T15:42:02Z"})
        );
        assert_eq!(json(&u)[1]["result"], "success");
        assert_eq!(NOTHING_DUE, "nothing_due");

        // Not that run, or a source was due: success as before.
        for run in [
            last_run("2026-11-28T15:39:59Z", 0),
            last_run("2026-11-28T15:42:03Z", 0),
            last_run("2026-11-28T15:41:00Z", 1),
        ] {
            assert_eq!(fetch_idle(fetch.as_ref(), Some(&run)), None, "{run:?}");
        }
        // No record (missing or refused file, or an older collector).
        assert_eq!(fetch_idle(fetch.as_ref(), None), None);
        assert_eq!(fetch_idle(None, Some(&inside)), None);
        // A record that is not a time.
        assert_eq!(fetch_idle(fetch.as_ref(), Some(&last_run("x", 0))), None);
        // A failure is never turned into nothing_due.
        let f = |active_state, result, started, exited| UnitLast {
            active_state,
            result,
            started,
            exited,
            left_inactive: None,
        };
        let (s, e) = (Some(1_795_880_400), Some(1_795_880_522));
        for other in [
            f("failed", "exit-code", s, e),
            f("failed", "start-limit-hit", s, e),
            f("failed", OTHER, s, e),
            f("activating", SUCCESS, s, e),
            f("inactive", SUCCESS, None, e),
            f("inactive", SUCCESS, s, None),
        ] {
            assert_eq!(fetch_idle(Some(&other), Some(&inside)), None, "{other:?}");
        }
    }

    /// A run with nothing due in which a source was skipped while still
    /// failing is `backing_off` with that failure's code, never
    /// `nothing_due`.
    #[test]
    fn a_run_skipping_a_failing_source_is_backing_off() {
        let (mut u, _) = ask(Ok(OK.to_vec()));
        let run = |failing: u32, code: Option<&str>| {
            let mut r = last_run("2026-11-28T15:41:00Z", 0);
            r.failing = failing;
            r.failing_code = code.map(str::to_string);
            r
        };
        let idle = fetch_idle(
            u.fetch.as_ref(),
            Some(&run(1, Some("fetch_resolve_failed"))),
        );
        assert_eq!(
            idle,
            Some(FetchIdle::BackingOff(Some("fetch_resolve_failed".into())))
        );
        u.fetch_idle = idle;
        assert_eq!(
            human(&u),
            "Last fetch: 2026-11-28T15:42:02Z backing_off (fetch_resolve_failed)\n\
             Last scan: 2026-11-28T15:43:20Z success\n"
        );
        assert_eq!(json(&u)[0]["result"], "backing_off");
        assert_eq!(BACKING_OFF, "backing_off");
        // No code in the record: the word alone.
        u.fetch_idle = fetch_idle(u.fetch.as_ref(), Some(&run(2, None)));
        assert_eq!(u.fetch_idle, Some(FetchIdle::BackingOff(None)));
        assert!(human(&u).starts_with("Last fetch: 2026-11-28T15:42:02Z backing_off\n"));
        // A code that is not a fetcher's is never printed.
        assert_eq!(
            fetch_idle(u.fetch.as_ref(), Some(&run(1, Some("\u{1b}[31mx")))),
            Some(FetchIdle::BackingOff(None))
        );
        // A source due as well: the run fetched, success as before.
        let mut r = run(1, Some("fetch_resolve_failed"));
        r.due = 1;
        assert_eq!(fetch_idle(u.fetch.as_ref(), Some(&r)), None);
    }

    #[test]
    fn start_limit_hit_is_told_apart_from_the_previous_run() {
        let out = with(
            "ActiveState=failed\nResult=start-limit-hit\nExecMainStartTimestamp=@1795880400\n\
ExecMainExitTimestamp=@1795880522",
            "ActiveState=failed\nResult=start-limit-hit\nExecMainStartTimestamp=\n\
ExecMainExitTimestamp=",
        );
        let (u, _) = ask(Ok(out));
        assert_eq!(
            human(&u),
            format!(
                "Last fetch: previous run ended 2026-11-28T15:42:02Z; now: start-limit-hit\n\
                 Last scan: never ran; now: start-limit-hit\n{}\n",
                super::super::texts::scan_start_limit()
            )
        );
        assert_eq!(
            json(&u)[0],
            json!({"name": "pezate-fetch.service", "active_state": "failed",
                   "result": "start-limit-hit", "exit_time": "2026-11-28T15:42:02Z"})
        );
    }

    /// The sentence on the start limit follows the scanner's line only
    /// when systemd refused to start the scanner, never for another
    /// result or for the fetcher's start limit.
    #[test]
    fn the_scanner_start_limit_is_explained_only_then() {
        let sentence = super::super::texts::scan_start_limit();
        let at_limit = "ActiveState=failed\nResult=start-limit-hit\n\
ExecMainStartTimestamp=@1795880400\nExecMainExitTimestamp=@1795880522";
        let ok = "ActiveState=inactive\nResult=success\nExecMainStartTimestamp=@1795880400\n\
ExecMainExitTimestamp=@1795880522";
        let (u, _) = ask(Ok(with(ok, at_limit)));
        assert_eq!(
            human(&u),
            format!(
                "Last fetch: 2026-11-28T15:42:02Z success\n\
                 Last scan: previous run ended 2026-11-28T15:42:02Z; now: start-limit-hit\n\
                 {sentence}\n"
            )
        );
        // The JSON is unchanged.
        assert_eq!(json(&u)[1]["result"], "start-limit-hit");
        for scan in [
            ok,
            "ActiveState=failed\nResult=exit-code\nExecMainStartTimestamp=@1795880400\n\
ExecMainExitTimestamp=@1795880522",
            "ActiveState=failed\nResult=timeout\nExecMainStartTimestamp=@1795880400\n\
ExecMainExitTimestamp=@1795880522",
            "ActiveState=activating\nResult=start-limit-hit\nExecMainStartTimestamp=@1795880400\n\
ExecMainExitTimestamp=@1795880522",
            "ActiveState=inactive\nResult=success\nExecMainStartTimestamp=\n\
ExecMainExitTimestamp=",
        ] {
            let (u, _) = ask(Ok(with(ok, scan)));
            assert!(!human(&u).contains(&sentence), "{scan}");
        }
        // The fetcher at its start limit, the scanner not.
        let (u, _) = ask(Ok(with(at_limit, ok)));
        assert!(!human(&u).contains(&sentence));
        // Units that could not be read.
        assert!(!human(&Units::default()).contains(&sentence));
    }

    #[test]
    fn a_failure_with_an_exit_time_is_one_event() {
        let out = with(
            "ActiveState=failed\nResult=exit-code\nExecMainStartTimestamp=@1795880400\n\
ExecMainExitTimestamp=@1795880522",
            "ActiveState=failed\nResult=made-up-result\nExecMainStartTimestamp=@1795880400\n\
ExecMainExitTimestamp=@1795880522",
        );
        let (u, _) = ask(Ok(out));
        // The result word in brackets after "failed", then where the
        // reason is.
        assert_eq!(
            human(&u),
            "Last fetch: 2026-11-28T15:42:02Z failed (exit-code). \
             Its log tells why: journalctl -u pezate-fetch.service\n\
             Last scan: 2026-11-28T15:42:02Z failed (other). \
             Its log tells why: journalctl -u pezate-scan.service\n"
        );
        assert_eq!(json(&u)[0]["result"], "exit-code");
        assert!(!json(&u).to_string().contains("made-up"));
    }

    #[test]
    fn running() {
        let out = with(
            "ActiveState=activating\nResult=success\nExecMainStartTimestamp=@1795880400\n\
ExecMainExitTimestamp=@1795800000",
            "ActiveState=active\nResult=success\nExecMainStartTimestamp=\nExecMainExitTimestamp=",
        );
        let (u, _) = ask(Ok(out));
        assert_eq!(
            human(&u),
            "Last fetch: running since 2026-11-28T15:40:00Z\nLast scan: running since unknown\n"
        );
        assert_eq!(json(&u)[0]["result"], "running");
        assert_eq!(json(&u)[0]["active_state"], "activating");
    }

    #[test]
    fn never_ran() {
        let out = with(
            "ActiveState=inactive\nResult=success\nExecMainStartTimestamp=\nExecMainExitTimestamp=",
            "ActiveState=inactive\nResult=success\nExecMainStartTimestamp=@0\nExecMainExitTimestamp=@0",
        );
        let (u, _) = ask(Ok(out));
        assert_eq!(human(&u), "Last fetch: never ran\nLast scan: never ran\n");
        assert_eq!(json(&u)[1]["result"], "never_ran");
        assert_eq!(json(&u)[1]["exit_time"], Value::Null);
    }

    #[test]
    fn unreadable_is_unknown_and_never_fails() {
        for why in [
            super::super::service::unchecked::FAILED,
            super::super::service::unchecked::TIMEOUT,
            super::super::service::unchecked::TOO_LARGE,
            super::super::service::unchecked::NOT_STARTED,
        ] {
            let (u, _) = ask(Err(why));
            assert_eq!(u, Units::default());
            assert_eq!(human(&u), "Last fetch: unknown\nLast scan: unknown\n");
        }
        let ok = std::str::from_utf8(OK).unwrap();
        let bad = [
            String::new(),
            ok.trim_end_matches('\n').to_string(),
            ok.replace("\n\n", "\n"),
            format!("{ok}\n"),
            format!("{ok}\nId=pezate-fetch.service\n"),
            ok.replace("pezate-scan.service", "pezate-fetch.service"),
            ok.replace("pezate-scan.service", "other.service"),
            ok.replace(
                "Result=success\nExecMainExitTimestamp=@1795880600",
                "ExecMainExitTimestamp=@1795880600",
            ),
            ok.replacen("Result=success", "Result=success\nResult=success", 1),
            ok.replacen("Result=success", "Result=Success", 1),
            ok.replacen("Result=success", "Result=\u{1b}[31m", 1),
            ok.replacen("ActiveState=inactive", "ActiveState=", 1),
            ok.replacen("ActiveState=inactive", "ActiveState=in active", 1),
            ok.replacen("@1795880522", "Sat 2026-11-28 13:02:02 UTC", 1),
            ok.replacen("@1795880522", "1795880522", 1),
            ok.replacen("@1795880522", "@", 1),
            ok.replacen("@1795880522", "@-1", 1),
            ok.replacen("@1795880522", "@1795880522.5", 1),
            ok.replacen("@1795880522", "@99999999999999999999", 1),
            ok.replacen("@1795880522", "@253402300800", 1),
            ok.replacen(
                "Id=pezate-fetch.service\n",
                "Id=pezate-fetch.service\nSubState=dead\n",
                1,
            ),
            ok.replace('\n', "\r\n"),
            format!("{}\n", "a".repeat(UNITS_MAX_OUTPUT)),
        ];
        for b in &bad {
            let (u, _) = ask(Ok(b.clone().into_bytes()));
            assert_eq!(u, Units::default(), "{b:?}");
            assert!(parse(b.as_bytes()).is_none(), "{b:?}");
        }
        // The last second of 9999 is still a time.
        assert!(parse(ok.replacen("@1795880522", "@253402300799", 1).as_bytes()).is_some());
    }

    #[test]
    fn the_json_shape() {
        let (u, _) = ask(Ok(OK.to_vec()));
        assert_eq!(
            json(&u),
            json!([
                {"name": "pezate-fetch.service", "active_state": "inactive",
                 "result": "success", "exit_time": "2026-11-28T15:42:02Z"},
                {"name": "pezate-scan.service", "active_state": "inactive",
                 "result": "success", "exit_time": "2026-11-28T15:43:20Z"}
            ])
        );
        assert_eq!(
            json(&Units::default()),
            json!([
                {"name": "pezate-fetch.service", "active_state": null,
                 "result": "unknown", "exit_time": null},
                {"name": "pezate-scan.service", "active_state": null,
                 "result": "unknown", "exit_time": null}
            ])
        );
        // An ActiveState outside the list is `other`.
        let out = with(
            "ActiveState=maintenance\nResult=success\nExecMainStartTimestamp=\nExecMainExitTimestamp=",
            "ActiveState=inactive\nResult=success\nExecMainStartTimestamp=\nExecMainExitTimestamp=",
        );
        assert_eq!(json(&ask(Ok(out)).0)[0]["active_state"], "other");
    }

    /// The timers read are the packaged ones, each starting its service
    /// on a calendar time, and `systemctl show` does not name them.
    #[test]
    fn the_timers_are_the_packaged_ones() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/systemd");
        for timer in [FETCH_TIMER, SCAN_TIMER] {
            assert!(dir.join(timer).is_file(), "{timer}");
            assert!(!UNITS_ARGS.contains(&timer), "{timer}");
        }
        for (timer, service) in [(FETCH_TIMER, FETCH_UNIT), (SCAN_TIMER, SCAN_UNIT)] {
            let text = std::fs::read_to_string(dir.join(timer)).unwrap();
            assert!(text.contains(&format!("\nUnit={service}\n")), "{timer}");
            assert!(text.contains("\nOnCalendar="), "{timer}");
        }
    }

    /// A unit's object path as org.freedesktop.systemd1(5) says: below
    /// `/org/freedesktop/systemd1/unit/`, each byte of the name other
    /// than `A-Z`, `a-z` and `0-9` as `_` and two lowercase hex digits
    /// (a leading digit too, which neither timer has).
    fn object_path(unit: &str) -> String {
        let mut p = String::from("/org/freedesktop/systemd1/unit/");
        for (i, b) in unit.bytes().enumerate() {
            if b.is_ascii_alphabetic() || (i > 0 && b.is_ascii_digit()) {
                p.push(char::from(b));
            } else {
                p.push_str(&format!("_{b:02x}"));
            }
        }
        p
    }

    /// The fake busctl's answer for the fetcher's timer, then the
    /// scanner's; `None` when there is no busctl.
    type Busctl = Option<(Result<Vec<u8>, &'static str>, Result<Vec<u8>, &'static str>)>;

    /// `query_with` with a fake systemctl answering `out` and a fake
    /// busctl as `busctl` says; the runs asked for.
    fn ask_timers(
        out: Result<Vec<u8>, &'static str>,
        busctl: Busctl,
    ) -> (Units, Vec<(String, Vec<String>)>) {
        let runs = RefCell::new(Vec::new());
        let has_busctl = busctl.is_some();
        let (mut fetch, mut scan) = busctl.map_or((None, None), |(f, s)| (Some(f), Some(s)));
        let mut out = Some(out);
        let u = query_with(
            |p| p == Path::new("/usr/bin/systemctl") || (has_busctl && p == Path::new(BUSCTL)),
            |p, a| {
                runs.borrow_mut().push((
                    p.display().to_string(),
                    a.iter().map(|s| s.to_string()).collect(),
                ));
                if p != Path::new(BUSCTL) {
                    return out.take().unwrap();
                }
                if a == FETCH_TIMER_ARGS {
                    fetch.take().unwrap()
                } else {
                    assert_eq!(a, SCAN_TIMER_ARGS);
                    scan.take().unwrap()
                }
            },
        );
        (u, runs.into_inner())
    }

    /// busctl's answer for a next start `usec` microseconds after 1970.
    fn t(usec: &str) -> Result<Vec<u8>, &'static str> {
        Ok(format!("t {usec}\n").into_bytes())
    }

    /// Both timers waiting for their next start.
    fn both() -> Busctl {
        Some((t("1795884000000000"), t("1795950000647459")))
    }

    /// The object paths are the timers' names escaped, and each busctl
    /// run is fixed and only reads one property.
    #[test]
    fn the_busctl_runs_are_fixed_and_read_only() {
        assert_eq!(object_path(FETCH_TIMER), FETCH_TIMER_PATH);
        assert_eq!(object_path(SCAN_TIMER), SCAN_TIMER_PATH);
        assert_eq!(
            FETCH_TIMER_PATH,
            "/org/freedesktop/systemd1/unit/pezate_2dfetch_2etimer"
        );
        assert_eq!(
            SCAN_TIMER_PATH,
            "/org/freedesktop/systemd1/unit/pezate_2dscan_2etimer"
        );
        let (_, runs) = ask_timers(Ok(OK.to_vec()), both());
        assert_eq!(runs.len(), 3);
        assert_eq!(runs[0].0, "/usr/bin/systemctl");
        assert_eq!(runs[0].1, UNITS_ARGS);
        for (run, path) in runs[1..].iter().zip([
            "/org/freedesktop/systemd1/unit/pezate_2dfetch_2etimer",
            "/org/freedesktop/systemd1/unit/pezate_2dscan_2etimer",
        ]) {
            assert_eq!(run.0, "/usr/bin/busctl");
            assert_eq!(
                run.1,
                [
                    "get-property",
                    "org.freedesktop.systemd1",
                    path,
                    "org.freedesktop.systemd1.Timer",
                    "NextElapseUSecRealtime"
                ]
            );
        }
        for w in ["set-property", "call", "emit", "--address", "--machine"] {
            assert!(!FETCH_TIMER_ARGS.contains(&w), "{w}");
            assert!(!SCAN_TIMER_ARGS.contains(&w), "{w}");
        }
        // Without systemctl the timers are still read, and the units
        // are unknown.
        let runs = RefCell::new(Vec::new());
        let u = query_with(
            |p| p == Path::new(BUSCTL),
            |p, a| {
                runs.borrow_mut().push(p.display().to_string());
                assert_eq!(p, Path::new(BUSCTL));
                if a == FETCH_TIMER_ARGS {
                    t("1795884000000000")
                } else {
                    t("0")
                }
            },
        );
        assert_eq!(runs.into_inner(), [BUSCTL, BUSCTL]);
        assert_eq!(
            u,
            Units {
                next_fetch: Some(1_795_884_000),
                ..Units::default()
            }
        );
        // Without busctl: only systemctl is run and no time is read.
        let (u, runs) = ask_timers(Ok(OK.to_vec()), None);
        assert_eq!(runs.len(), 1);
        assert_eq!((u.next_fetch, u.next_scan), (None, None));
        assert!(u.fetch.is_some());
    }

    /// The next starts are read and printed after the scanner's line,
    /// and in the JSON.
    #[test]
    fn the_timers_next_starts_are_shown() {
        let (u, _) = ask_timers(Ok(OK.to_vec()), both());
        assert_eq!(u.next_fetch, Some(1_795_884_000));
        assert_eq!(u.next_scan, Some(1_795_950_000));
        assert!(u.fetch.is_some() && u.scan.is_some());
        let text = human(&u);
        assert_eq!(
            text,
            "Last fetch: 2026-11-28T15:42:02Z success\n\
             Last scan: 2026-11-28T15:43:20Z success\n\
             Next fetch: 2026-11-28T16:40:00Z\n\
             Next scan: 2026-11-29T11:00:00Z\n"
        );
        assert_eq!(
            next_json(&u),
            [
                ("next_fetch", json!("2026-11-28T16:40:00Z")),
                ("next_scan", json!("2026-11-29T11:00:00Z")),
            ]
        );
        // The form a VM gave.
        assert_eq!(parse_next(b"t 1798470069647459\n"), Some(1_798_470_069));
        // Only one of them read: only its line.
        let (u, _) = ask_timers(Ok(OK.to_vec()), Some((t("0"), t("1795950000000000"))));
        assert_eq!((u.next_fetch, u.next_scan), (None, Some(1_795_950_000)));
        let text = human(&u);
        assert!(
            !text.contains("Next fetch:") && text.contains("Next scan: "),
            "{text}"
        );
        // The units not read: the times still are.
        let (u, _) = ask_timers(Err("timeout"), both());
        assert_eq!(u.fetch, None);
        assert_eq!(u.next_fetch, Some(1_795_884_000));
    }

    /// Any answer but `t` and a time gives no line and `null`, and never
    /// makes the units unknown.
    #[test]
    fn a_timer_not_read_gives_no_line() {
        let max = pezate_ipc::utc::parse(pezate_ipc::utc::MAX).unwrap();
        assert_eq!(
            parse_next(format!("t {}\n", max * 1_000_000 + 999_999).as_bytes()),
            Some(max)
        );
        let after = format!("t {}\n", (max + 1) * 1_000_000);
        let long = format!("t 1{}\n", "0".repeat(70));
        let answers: Vec<Result<Vec<u8>, &'static str>> = vec![
            // No calendar start (not active, or monotonic only).
            t("0"),
            t("999999"),
            // Never elapses.
            t("18446744073709551615"),
            Ok(after.into_bytes()),
            Ok(long.into_bytes()),
            t("123456789012345678901"),
            t(""),
            t("-1"),
            t("+1795884000000000"),
            t("1795884000000000 "),
            t("1.5"),
            Ok(b"t 1795884000000000".to_vec()),
            Ok(b"t 1795884000000000\n\n".to_vec()),
            Ok(b"t  1795884000000000\n".to_vec()),
            Ok(b"u 1795884000000000\n".to_vec()),
            Ok(b"s \"Sat 2026-11-28 16:40:00 UTC\"\n".to_vec()),
            Ok(b"t 1795884000000000\nt 1795884000000000\n".to_vec()),
            Ok(b"T 1795884000000000\n".to_vec()),
            Ok(b"\xff\n".to_vec()),
            Ok(b"\x1b[2J\n".to_vec()),
            Ok(Vec::new()),
            // A missing unit, no bus or no busctl started: an error exit.
            Err("systemctl_failed"),
            Err("systemctl_timeout"),
            Err("not_started"),
            Err("output_too_large"),
        ];
        for answer in answers {
            let shown = format!("{answer:?}");
            let (u, _) = ask_timers(Ok(OK.to_vec()), Some((answer, t("0"))));
            assert_eq!((u.next_fetch, u.next_scan), (None, None), "{shown}");
            assert!(u.fetch.is_some() && u.scan.is_some(), "{shown}");
            let text = human(&u);
            assert!(!text.contains("Next "), "{shown}\n{text}");
            assert!(!text.contains('\u{1b}'), "{text}");
            assert_eq!(
                next_json(&u),
                [("next_fetch", Value::Null), ("next_scan", Value::Null)],
                "{shown}"
            );
        }
        // Nothing read at all: no line either.
        for out in [Err("timeout"), Ok(b"x".to_vec())] {
            let (u, _) = ask(out);
            assert_eq!((u.next_fetch, u.next_scan), (None, None));
            assert!(!human(&u).contains("Next "));
        }
    }

    #[test]
    fn the_failure_words_are_the_ones_check_reports() {
        assert_eq!(
            RESULT_WORDS,
            pezate_exec_host::systemd_actions::FIXED_FAILURE_WORDS
        );
        assert_eq!(OTHER, pezate_exec_host::systemd_actions::FIXED_OTHER);
    }

    #[test]
    fn the_words_are_fixed_ascii() {
        for t in h::UNIT_LINES_SCREEN
            .iter()
            .chain(RESULT_WORDS)
            .chain(ACTIVE_STATES)
            .chain(&[SUCCESS, OTHER, JSON_RUNNING, JSON_NEVER_RAN, JSON_UNKNOWN])
            .chain(&[NEXT_FETCH, NEXT_SCAN])
        {
            assert!(t.bytes().all(|b| (0x20..0x7f).contains(&b)), "{t}");
            assert_eq!(ident(t), *t);
        }
    }
}

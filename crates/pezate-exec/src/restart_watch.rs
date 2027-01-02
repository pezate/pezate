// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The watch after applying: units the procedure touched that restart by
//! themselves too often fail the second health check
//! ([`UNIT_RESTART_LOOP`]).
//!
//! Read from systemd's documented D-Bus interface only
//! (org.freedesktop.systemd1(5): the `Service` property `NRestarts` and
//! the `Unit` property `InvocationID`; systemd.service(5): `Restart=`;
//! systemd.unit(5); systemctl(1): `reset-failed` sets the restart counter
//! back to 0). A restart the procedure itself makes also sets the counter
//! back to 0, so the counts are never compared with the baseline taken
//! before the steps: the executor keeps an anchor when the steps and the
//! first health check passed ([`Anchor`]) and adds up what each later
//! look finds ([`Executor::restart_look`]):
//!
//! | now against the last look | counted |
//! |---|---|
//! | `NRestarts` the same or higher | the difference |
//! | `NRestarts` lower (someone restarted it or reset it) | the whole value now, and [`UnitRestarts::counter_reset`]: "at least" |
//! | `NRestarts` the same, another `InvocationID` | nothing; [`UnitRestarts::reinvoked`] (a person, a timer or a socket started it) |
//!
//! The units watched are the ones the procedure touched: those it
//! restarts or reloads last, the running services of the upgraded
//! packages, and the services restarted outside the procedure during the
//! run; never an ignored unit (`[healthcheck] ignore_units`). A unit that
//! reaches [`restart_loop_fail_at`] fails the check; fewer are reported
//! only. Nothing is filled in later: a watch without an anchor, one
//! across a reboot and one on a host that cannot read the counters is
//! reported as not watched ([`pezate_ipc::restart_watch::NOT_WATCHED_ALL`]),
//! never as passed because of the counts.

use super::*;
use pezate_ipc::restart_watch as rw;
use pezate_ipc::{RestartWatch, UnitRestarts};

/// The default check's verdict: a unit the procedure touched restarted by
/// itself [`restart_loop_fail_at`] times or more during the watch. One of
/// [`CHECK_VERDICTS`]: the rollback path follows, as for any failed
/// second check.
pub const UNIT_RESTART_LOOP: &str = "unit_restart_loop";

/// Restarts by itself of one unit during the watch that fail the check on
/// a host declared `PL0` or `PL1`. A fixed constant: no procedure, no
/// planner output and no setting changes it.
pub const RESTART_LOOP_FAIL: u32 = 3;

/// The same on any other host (`PL2`, `PL3`, and a level not declared or
/// not valid, which count as `PL2`): one restart by itself fails. The
/// anchor is taken after the settle of the first check, so a healthy
/// unit has no reason to restart by itself afterwards.
pub const RESTART_LOOP_FAIL_PROTECT2: u32 = 1;

/// The number of restarts by itself of one unit that fails the check
/// under `level`: [`RESTART_LOOP_FAIL`] only for a declared `PL0` or
/// `PL1`, else the stricter [`RESTART_LOOP_FAIL_PROTECT2`].
pub fn restart_loop_fail_at(level: Declaration) -> u32 {
    match level {
        Declaration::Declared(ProtectionLevel::Pl0 | ProtectionLevel::Pl1) => RESTART_LOOP_FAIL,
        _ => RESTART_LOOP_FAIL_PROTECT2,
    }
}

/// The number of restarts by itself of one unit that fails the watch, as
/// `show` tells it for the approval screen ([`Shown::restart_fail_at`]):
/// the same rule as the check, [`restart_loop_fail_at`] at `level`, and
/// the stricter of that and the level `kept` with the procedure's anchor
/// when it has one (a code not known counts as the strictest).
pub(crate) fn shown_fail_at(level: Declaration, kept: Option<&str>) -> u32 {
    let now = restart_loop_fail_at(level);
    kept.map_or(now, |c| now.min(fail_at_of_code(c)))
}

/// The level code kept in an anchor read back: the stricter side
/// ([`RESTART_LOOP_FAIL_PROTECT2`]) for a code that is not one.
fn fail_at_of_code(code: &str) -> u32 {
    Declaration::from_code(code).map_or(RESTART_LOOP_FAIL_PROTECT2, restart_loop_fail_at)
}

/// What [`Host::unit_restarts`] reads of a unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestartRead {
    /// A loaded service: its counter and its current run.
    Counted(RestartCount),
    /// Not a service, or not loaded: it has no restart counter (its
    /// state is still judged by the other default checks).
    NoCounter,
    /// The host cannot read restart counters at all.
    NotTold,
}

/// A service's restart counter and current run, as read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestartCount {
    /// `NRestarts`.
    pub restarts: u32,
    /// `InvocationID` as 32 lowercase hex digits; `None` when systemd
    /// gives none (empty, or all zero: no run yet). Two runs are told
    /// apart only when both are known.
    pub invocation: Option<String>,
}

/// Whether `s` is an invocation id as kept: 32 lowercase hex digits.
pub fn is_invocation_id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The restart counters when the steps and the first health check passed,
/// saved with the wait for the second check, and what each look added.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Anchor {
    /// The boot id then; `None` when it could not be read (no look can
    /// then tell it is on the same boot: not watched).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) boot: Option<String>,
    /// The protection level in force then ([`Declaration::code`]). The
    /// stricter of it and the level at the look decides.
    pub(crate) level: String,
    /// The watched services, sorted by name, at most
    /// [`MAX_WATCHED_UNITS`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) units: Vec<AnchorUnit>,
    /// Why nothing is counted, a code of
    /// [`pezate_ipc::restart_watch::NOT_WATCHED_ALL`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) not_watched: Option<String>,
    /// Not every unit restarted outside the procedure was known.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) outside_partial: bool,
}

/// One watched service in an [`Anchor`]: the last values read and what
/// was added up since the anchor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AnchorUnit {
    pub(crate) name: String,
    /// `NRestarts` at the last read.
    pub(crate) restarts: u32,
    /// `InvocationID` at the last read, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) invocation: Option<String>,
    /// Restarts by itself added up since the anchor.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub(crate) count: u32,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) counter_reset: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) reinvoked: bool,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

impl AnchorUnit {
    /// Add what `now` shows since the last read (the table of the module
    /// documentation). Never wraps.
    fn advance(&mut self, now: &RestartCount) {
        if now.restarts >= self.restarts {
            self.count = self.count.saturating_add(now.restarts - self.restarts);
            let other_run = matches!(
                (&self.invocation, &now.invocation),
                (Some(a), Some(b)) if a != b
            );
            if now.restarts == self.restarts && other_run {
                self.reinvoked = true;
            }
        } else {
            self.count = self.count.saturating_add(now.restarts);
            self.counter_reset = true;
        }
        self.restarts = now.restarts;
        if now.invocation.is_some() {
            self.invocation.clone_from(&now.invocation);
        }
    }

    fn seen(&self) -> bool {
        self.count > 0 || self.counter_reset || self.reinvoked
    }
}

impl<H: Host> Executor<H> {
    /// The anchor of the procedure at `idx`, when its steps and first
    /// health check passed: the restart counter of every service it
    /// touched ([`Baseline::operated`], [`Baseline::units`] and `outside`,
    /// the units restarted outside it during the run), without ignored
    /// units. An error means a counter could not be read; the run then
    /// fails as a first check that could not run does.
    pub(crate) fn take_anchor(
        &mut self,
        idx: usize,
        outside: Option<&pezate_ipc::RestartedOutside>,
    ) -> Result<Anchor, HostError> {
        let ignored = |u: &str| self.cfg.defaults.ignore_units.iter().any(|i| i == u);
        let mut names: BTreeSet<String> = BTreeSet::new();
        if let Some(b) = self.plans.get(idx).and_then(|e| e.baseline.as_ref()) {
            names.extend(b.operated.iter().map(|o| o.name.clone()));
            names.extend(b.units.iter().cloned());
        }
        let mut outside_partial = false;
        if let Some(o) = outside {
            outside_partial =
                o.skipped.is_some() || usize::try_from(o.count).map_or(true, |n| n > o.units.len());
            names.extend(
                o.units
                    .iter()
                    .filter(|u| pezate_ipc::is_unit_name(u))
                    .cloned(),
            );
        }
        names.retain(|n| !ignored(n));
        let mut anchor = Anchor {
            boot: self.host.boot_id().ok(),
            level: self.cfg.protection_level.code().to_string(),
            units: Vec::new(),
            not_watched: None,
            outside_partial,
        };
        if names.len() > MAX_WATCHED_UNITS {
            anchor.not_watched = Some(rw::NOT_WATCHED_TOO_MANY.to_string());
            return Ok(anchor);
        }
        for name in names {
            match self.host.unit_restarts(&name)? {
                RestartRead::Counted(c) => anchor.units.push(AnchorUnit {
                    name,
                    restarts: c.restarts,
                    invocation: c.invocation.filter(|i| is_invocation_id(i)),
                    count: 0,
                    counter_reset: false,
                    reinvoked: false,
                }),
                RestartRead::NoCounter => {}
                RestartRead::NotTold => {
                    anchor.units.clear();
                    anchor.not_watched = Some(rw::NOT_WATCHED_NOT_TOLD.to_string());
                    break;
                }
            }
        }
        Ok(anchor)
    }

    /// One look at the restart counters of the procedure at `idx`, against
    /// its anchor: adds up each unit's restarts, keeps the result with the
    /// wait ([`Verify::restarts`], for `status` and the audit log) and
    /// fails with [`UNIT_RESTART_LOOP`] when a unit reached the limit.
    /// An error other than that means a counter could not be read (the
    /// check did not run). Without an anchor, across a reboot or on a
    /// host that cannot tell, nothing new is counted and the result says
    /// why; counts added up before still decide.
    pub(crate) fn restart_look(&mut self, idx: usize) -> Result<(), HostError> {
        let level_now = restart_loop_fail_at(self.cfg.protection_level);
        let Some(v) = self.plans.get(idx).and_then(|e| e.verify.clone()) else {
            return Ok(());
        };
        let Some(mut a) = v.anchor else {
            self.keep_restarts(
                idx,
                None,
                RestartWatch {
                    fail_at: level_now,
                    watched: 0,
                    units: Vec::new(),
                    more: 0,
                    not_watched: Some(rw::NOT_WATCHED_NO_ANCHOR.to_string()),
                    outside_partial: false,
                },
            );
            return Ok(());
        };
        let fail_at = level_now.min(fail_at_of_code(&a.level));
        let mut not_watched = a.not_watched.clone();
        if not_watched.is_none() {
            let now = self.host.boot_id().ok();
            if v.rebooted || a.boot.is_none() || now != a.boot {
                not_watched = Some(rw::NOT_WATCHED_REBOOTED.to_string());
            }
        }
        if not_watched.is_none() {
            for i in 0..a.units.len() {
                let name = a.units[i].name.clone();
                match self.host.unit_restarts(&name)? {
                    RestartRead::Counted(c) => {
                        let c = RestartCount {
                            restarts: c.restarts,
                            invocation: c.invocation.filter(|i| is_invocation_id(i)),
                        };
                        a.units[i].advance(&c);
                    }
                    // No longer loaded: the unit checks judge it.
                    RestartRead::NoCounter => {}
                    RestartRead::NotTold => {
                        not_watched = Some(rw::NOT_WATCHED_NOT_TOLD.to_string());
                        break;
                    }
                }
            }
        }
        let mut seen: Vec<&AnchorUnit> = a.units.iter().filter(|u| u.seen()).collect();
        // The failing ones first, so that the list never leaves them out.
        seen.sort_by(|x, y| {
            (y.count >= fail_at)
                .cmp(&(x.count >= fail_at))
                .then_with(|| x.name.cmp(&y.name))
        });
        let failing = seen.iter().any(|u| u.count >= fail_at);
        let more = seen.len().saturating_sub(rw::MAX_RESTART_REPORTED);
        let watch = RestartWatch {
            fail_at,
            watched: u32::try_from(a.units.len()).unwrap_or(u32::MAX),
            units: seen
                .iter()
                .take(rw::MAX_RESTART_REPORTED)
                .map(|u| UnitRestarts {
                    unit: u.name.clone(),
                    count: u.count,
                    counter_reset: u.counter_reset,
                    reinvoked: u.reinvoked,
                })
                .collect(),
            more: u32::try_from(more).unwrap_or(u32::MAX),
            not_watched,
            outside_partial: a.outside_partial,
        };
        self.keep_restarts(idx, Some(a), watch);
        if failing {
            return Err(HostError {
                code: UNIT_RESTART_LOOP,
            });
        }
        Ok(())
    }

    /// Keep the anchor as advanced (when there is one) and the result of
    /// the last look with the wait of the procedure at `idx`.
    fn keep_restarts(&mut self, idx: usize, anchor: Option<Anchor>, watch: RestartWatch) {
        if let Some(v) = self.plans.get_mut(idx).and_then(|e| e.verify.as_mut()) {
            if anchor.is_some() {
                v.anchor = anchor;
            }
            v.restarts = Some(watch);
        }
    }

    /// The default checks of the second health check
    /// ([`Executor::default_gate`]), then the restart counters
    /// ([`Executor::restart_look`]). When the default checks found a
    /// verdict, the counters are still read, and a unit that restarted
    /// too often decides ([`UNIT_RESTART_LOOP`]): a one-shot service that
    /// keeps restarting stays `activating`, and its restarts are the
    /// better reason.
    pub(crate) fn second_gate(&mut self, idx: usize) -> Result<(), Gate> {
        match self.default_gate(idx) {
            Ok(()) => self.restart_look(idx).map_err(Gate::Failed),
            Err(Gate::Failed(e)) if CHECK_VERDICTS.contains(&e.code) => {
                match self.restart_look(idx) {
                    Err(r) if r.code == UNIT_RESTART_LOOP => Err(Gate::Failed(r)),
                    _ => Err(Gate::Failed(e)),
                }
            }
            other => other,
        }
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The watch after applying counts how often the units the procedure
//! touched restarted by themselves ([`RestartWatch`], the `status` field
//! `restart_watch`).
//!
//! The executor reads each watched service's `NRestarts` and
//! `InvocationID` (org.freedesktop.systemd1(5) declares both; systemctl(1)
//! says `reset-failed` sets the restart counter back to 0) once when the
//! first health check passed (the anchor) and again at the second health
//! check. What it reports is what it measured: the units touched by the
//! procedure, between those two reads only. A counter that went down was
//! reset by someone, so the count is then "at least".

use serde::{Deserialize, Serialize};

/// Most units kept in [`RestartWatch::units`].
pub const MAX_RESTART_REPORTED: usize = 16;

/// Why [`RestartWatch::not_watched`]: the watch began before the executor
/// kept an anchor (a procedure already `verifying` when the executor was
/// upgraded). Nothing is filled in afterwards: a count read now would not
/// say what happened since the steps.
pub const NOT_WATCHED_NO_ANCHOR: &str = "no_anchor";
/// Why [`RestartWatch::not_watched`]: the machine rebooted during the
/// watch (the counters start again at every boot), or the boot id could
/// not be read to tell.
pub const NOT_WATCHED_REBOOTED: &str = "rebooted";
/// Why [`RestartWatch::not_watched`]: the host cannot read restart counts.
pub const NOT_WATCHED_NOT_TOLD: &str = "not_told";
/// Why [`RestartWatch::not_watched`]: more units were touched than the
/// executor keeps in its anchor.
pub const NOT_WATCHED_TOO_MANY: &str = "too_many_units";

/// Every code of [`RestartWatch::not_watched`]. Stable: never renamed.
pub const NOT_WATCHED_ALL: &[&str] = &[
    NOT_WATCHED_NO_ANCHOR,
    NOT_WATCHED_REBOOTED,
    NOT_WATCHED_NOT_TOLD,
    NOT_WATCHED_TOO_MANY,
];

/// What the watch after applying saw of the units' own restarts, at the
/// last look ([`crate::PlanStatus::restart_watch`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestartWatch {
    /// How many restarts by itself of one unit fail the check (the
    /// executor's constant for the protection level; the stricter of the
    /// level when the watch began and the level now).
    pub fail_at: u32,
    /// How many units were watched.
    #[serde(default)]
    pub watched: u32,
    /// The units that restarted by themselves, or were started again by
    /// something else, during the watch, sorted by name, at most
    /// [`MAX_RESTART_REPORTED`]. Plain unit names the executor read.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub units: Vec<UnitRestarts>,
    /// How many more such units there were than listed.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub more: u32,
    /// Why the restarts were not counted, a code of [`NOT_WATCHED_ALL`].
    /// Absent when they were.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_watched: Option<String>,
    /// The units restarted outside the procedure during the run were not
    /// all known (more than listed, or not compared), so not all of them
    /// were watched.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub outside_partial: bool,
}

/// One unit in [`RestartWatch::units`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnitRestarts {
    /// The unit, a plain unit name read from systemd.
    pub unit: String,
    /// How many times it restarted by itself (`NRestarts` went up) during
    /// the watch. With [`UnitRestarts::counter_reset`], at least this.
    pub count: u32,
    /// Its restart counter went down: someone restarted it or ran
    /// `reset-failed`, and the restarts before that are not known.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub counter_reset: bool,
    /// It was started again without its counter going up (a person, a
    /// timer or a socket started it): not counted.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reinvoked: bool,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

impl RestartWatch {
    /// The units that reached [`RestartWatch::fail_at`].
    pub fn failing(&self) -> impl Iterator<Item = &UnitRestarts> {
        self.units.iter().filter(|u| u.count >= self.fail_at)
    }
}

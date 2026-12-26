// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `check` on `admin.sock` (`pezate check`): start the fetcher and the
//! discovery scanner once now, instead of waiting for their timers.
//!
//! The request carries nothing ([`crate::AdminRequest::Check`]). The
//! executor starts two fixed units and no other, in this order:
//! `pezate-fetch.service` (the collector and the planner follow it on
//! their own), then `pezate-scan.service`. It does not wait for their
//! runs; `pezate status` shows the result.
//!
//! The executor refuses, with these fixed codes and details it makes
//! itself:
//!
//! - [`CHECK_RATE_LIMITED`]: an earlier `check` was accepted less than
//!   [`CHECK_INTERVAL_SECS`] ago (one limit for everyone);
//! - [`CHECK_TIMER_DISABLED`]: the timer of either unit is not `enabled`
//!   (its `UnitFileState`); the detail is [`timer_disabled_detail`];
//! - [`CHECK_TIMER_UNREADABLE`]: that state could not be read;
//! - [`CHECK_UNIT_FAILED_TO_START`]: systemd refused a start; the detail
//!   names the unit and the stable code of the failure. When the fetcher
//!   failed, the scanner was not started;
//! - [`CHECK_START_UNCONFIRMED`]: a start was sent to systemd and its
//!   answer did not come in time (or the connection was lost), so it is
//!   not known whether the unit started; the detail is
//!   [`start_unconfirmed_detail`]. A unit after it was not started.

use serde::{Deserialize, Serialize};

/// The timer of a unit is not enabled on this machine.
pub const CHECK_TIMER_DISABLED: &str = "check_timer_disabled";
/// The state of a timer could not be read.
pub const CHECK_TIMER_UNREADABLE: &str = "check_timer_unreadable";
/// Less than [`CHECK_INTERVAL_SECS`] since the last accepted `check`.
pub const CHECK_RATE_LIMITED: &str = "check_rate_limited";
/// systemd refused to start a unit.
pub const CHECK_UNIT_FAILED_TO_START: &str = "check_unit_failed_to_start";
/// A start was sent and systemd's answer was not received in time: the
/// unit may have started, or not.
pub const CHECK_START_UNCONFIRMED: &str = "check_start_unconfirmed";

/// Every refusal code of `check`, in the order the executor checks.
pub const CHECK_CODES: [&str; 5] = [
    CHECK_RATE_LIMITED,
    CHECK_TIMER_DISABLED,
    CHECK_TIMER_UNREADABLE,
    CHECK_UNIT_FAILED_TO_START,
    CHECK_START_UNCONFIRMED,
];

/// At most one accepted `check` in this many seconds, for everyone.
pub const CHECK_INTERVAL_SECS: u64 = 600;

/// The fixed sentence of [`CheckStarted::wait`].
pub const CHECK_WAIT: &str = "This usually takes a few minutes. On a new server, the first fill of the vulnerability sources usually takes 2 to 3 hours (about 2.5 hours in our tests); most of this time is spent downloading data; pezate asks the AI only when there is something to plan from, and a plan made before the first fill ends is marked because it may miss fixes.";
/// The fixed sentence of [`CheckStarted::next`].
pub const CHECK_NEXT: &str = "Run `pezate status` to see the result.";

/// The detail of [`CHECK_TIMER_DISABLED`] for `timer`, which starts
/// `service`: one fixed sentence.
pub fn timer_disabled_detail(timer: &str, service: &str) -> String {
    format!(
        "{timer} is disabled on this machine; enable the timer, or to run it by hand: \
         sudo systemctl start {service}"
    )
}

/// The detail of [`CHECK_TIMER_UNREADABLE`] for `timer`.
pub fn timer_unreadable_detail(timer: &str) -> String {
    format!("the state of {timer} could not be read")
}

/// The detail of [`CHECK_RATE_LIMITED`].
pub const CHECK_RATE_LIMITED_DETAIL: &str =
    "pezate check runs at most once in 10 minutes; try again later";

/// The detail of [`CHECK_UNIT_FAILED_TO_START`]: the unit, then the
/// stable code of what systemd answered.
pub fn unit_failed_detail(unit: &str, code: &str) -> String {
    format!("{unit}: {code}")
}

/// The detail of [`CHECK_START_UNCONFIRMED`]: the unit, the stable code
/// of what happened to the start, then one fixed sentence. It says
/// neither that the unit started nor that it did not.
pub fn start_unconfirmed_detail(unit: &str, code: &str) -> String {
    format!(
        "{unit}: {code}; pezate asked systemd to start it but got no answer, so it cannot \
         tell whether the unit started. Check it with systemctl status {unit}, then run \
         pezate status."
    )
}

/// What `check` answers: the units whose start systemd queued, and two
/// fixed sentences ([`CHECK_WAIT`], [`CHECK_NEXT`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckStarted {
    /// The units started, in order.
    pub units: Vec<String>,
    /// How long it takes.
    pub wait: String,
    /// Where the result shows.
    pub next: String,
}

impl CheckStarted {
    /// The answer for `units`, with the fixed sentences.
    pub fn new(units: Vec<String>) -> CheckStarted {
        CheckStarted {
            units,
            wait: CHECK_WAIT.to_string(),
            next: CHECK_NEXT.to_string(),
        }
    }
}

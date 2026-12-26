// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The instance name, `<plan_id>_<N>`, and the time limit.

use pezate_plan_model::is_plan_id;

/// Parse the instance name systemd passes as `%i` (still escaped): the
/// plan id ([`is_plan_id`], which never holds `_`), one `_`, and the step
/// number `N`: `0`, or one or two digits without a leading zero. The whole
/// shape is `^pp-[a-z0-9-]{1,61}_(0|[1-9][0-9]?)$`, the one the polkit rule
/// allows. A backslash (a systemd escape, systemd.unit(5) "String
/// Escaping for Inclusion in Unit Names") is refused, never decoded.
pub fn parse(name: &str) -> Option<(String, usize)> {
    if name.contains('\\') {
        return None;
    }
    let (plan, n) = name.split_once('_')?;
    if !is_plan_id(plan) || n.contains('_') {
        return None;
    }
    let digits_ok = match n.as_bytes() {
        [b'0'] => true,
        [a] => a.is_ascii_digit(),
        [a, b] => (b'1'..=b'9').contains(a) && b.is_ascii_digit(),
        _ => false,
    };
    if !digits_ok {
        return None;
    }
    Some((plan.to_string(), n.parse().ok()?))
}

/// The time limit a script gets when the configuration sets none: 30
/// minutes.
pub const DEFAULT_RUNTIME_SECS: u64 = 30 * 60;
/// The longest time limit the configuration may set: 4 hours.
pub const MAX_RUNTIME_SECS: u64 = 4 * 3600;

/// The time limit for a script, from the configured value in seconds:
/// [`DEFAULT_RUNTIME_SECS`] when none is set, the value itself when it is
/// from 1 to [`MAX_RUNTIME_SECS`]. Zero or a value over the cap is refused
/// (`None`), rather than cut down: the limit shown at approval must be the
/// one that applies.
pub fn runtime_limit(configured: Option<u64>) -> Option<u64> {
    match configured {
        None => Some(DEFAULT_RUNTIME_SECS),
        Some(s) if (1..=MAX_RUNTIME_SECS).contains(&s) => Some(s),
        Some(_) => None,
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The journal line for a request refused while the state is from a newer
//! version (see [`crate::server`], "State from a newer version").
//!
//! The audit log cannot be written in that wait, so each refusal is
//! recorded as one fixed line on stderr instead:
//!
//! ```text
//! pezated-exec refused op=<op> code=state_from_newer_version
//! ```
//!
//! `<op>` is always one of [`KNOWN_OPS`], never text from the client; any
//! other name is written as `unknown`. A client may send refusals as fast
//! as it likes, so at most one line per op is written per [`WINDOW`]: the
//! refusals in between are counted, and the next line for that op adds
//! `suppressed=<n>`. The counters live in memory only (one per known op,
//! so their number is bounded) and are measured on a monotonic clock,
//! injected in tests.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Every op name a refusal line may carry, across the three sockets.
pub const KNOWN_OPS: &[&str] = &[
    "submit",
    "status",
    "result",
    "pending",
    "fetch",
    "list",
    "show",
    "show_second",
    "approve",
    "reject",
    "approve_dangerous",
    "show_rollback",
    "rollback",
    "show_keep",
    "keep",
    "pause",
    "resume",
    "hand_off",
    "check",
];

/// The op name written for anything not in [`KNOWN_OPS`].
pub const UNKNOWN_OP: &str = "unknown";

/// At most one line per op in this long.
pub const WINDOW: Duration = Duration::from_secs(60);

/// The op name to write: the entry of [`KNOWN_OPS`] equal to `name`, or
/// [`UNKNOWN_OP`]. The result is always one of the fixed strings.
pub fn op_name(name: &str) -> &'static str {
    KNOWN_OPS
        .iter()
        .find(|k| **k == name)
        .copied()
        .unwrap_or(UNKNOWN_OP)
}

/// The text of one line, without the journal priority prefix.
pub fn line(op: &str, suppressed: u64) -> String {
    let op = op_name(op);
    let code = pezate_ipc::warning::STATE_FROM_NEWER_VERSION;
    if suppressed == 0 {
        format!("pezated-exec refused op={op} code={code}")
    } else {
        format!("pezated-exec refused op={op} code={code} suppressed={suppressed}")
    }
}

/// A monotonic clock.
pub type Clock = Arc<dyn Fn() -> Instant + Send + Sync>;

/// The system's monotonic clock.
pub fn system_clock() -> Clock {
    Arc::new(Instant::now)
}

struct Entry {
    last: Instant,
    suppressed: u64,
}

/// The rate limit on refusal lines.
pub struct Limiter {
    clock: Clock,
    ops: Mutex<BTreeMap<&'static str, Entry>>,
}

impl Limiter {
    /// A limiter measuring time with `clock`.
    pub fn new(clock: Clock) -> Limiter {
        Limiter {
            clock,
            ops: Mutex::new(BTreeMap::new()),
        }
    }

    /// Count one refusal of `op`; the line to write, if one is due now.
    pub fn refused(&self, op: &str) -> Option<String> {
        let op = op_name(op);
        let now = (self.clock)();
        let mut ops = match self.ops.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        match ops.get_mut(op) {
            Some(e) if now.saturating_duration_since(e.last) < WINDOW => {
                e.suppressed = e.suppressed.saturating_add(1);
                None
            }
            Some(e) => {
                let n = e.suppressed;
                e.last = now;
                e.suppressed = 0;
                Some(line(op, n))
            }
            None => {
                ops.insert(
                    op,
                    Entry {
                        last: now,
                        suppressed: 0,
                    },
                );
                Some(line(op, 0))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    fn fake_clock() -> (Clock, Arc<Mutex<Instant>>) {
        let t = Arc::new(Mutex::new(Instant::now()));
        let c = t.clone();
        (Arc::new(move || *c.lock().unwrap()), t)
    }

    fn advance(t: &Arc<Mutex<Instant>>, d: Duration) {
        let mut g = t.lock().unwrap();
        *g += d;
    }

    #[test]
    fn the_line_for_each_op() {
        for op in KNOWN_OPS {
            assert_eq!(
                line(op, 0),
                format!("pezated-exec refused op={op} code=state_from_newer_version")
            );
        }
        assert_eq!(
            line("approve", 3),
            "pezated-exec refused op=approve code=state_from_newer_version suppressed=3"
        );
    }

    #[test]
    fn an_unknown_op_is_written_as_unknown() {
        for op in [
            "",
            "frobnicate",
            "approve ",
            "APPROVE",
            "approve\nx=1",
            "unknown",
        ] {
            assert_eq!(op_name(op), UNKNOWN_OP, "{op:?}");
            assert_eq!(
                line(op, 0),
                "pezated-exec refused op=unknown code=state_from_newer_version"
            );
        }
        let (c, _) = fake_clock();
        let l = Limiter::new(c);
        assert_eq!(
            l.refused("no_such_op").unwrap(),
            "pezated-exec refused op=unknown code=state_from_newer_version"
        );
    }

    #[test]
    fn a_burst_yields_one_line_then_the_count() {
        let (c, t) = fake_clock();
        let l = Limiter::new(c);
        let lines: Vec<String> = (0..10).filter_map(|_| l.refused("approve")).collect();
        assert_eq!(
            lines,
            vec!["pezated-exec refused op=approve code=state_from_newer_version".to_string()]
        );
        // Another op has its own counter.
        assert!(l.refused("submit").is_some());
        advance(&t, WINDOW - Duration::from_millis(1));
        assert_eq!(l.refused("approve"), None);
        advance(&t, Duration::from_millis(1));
        assert_eq!(
            l.refused("approve").unwrap(),
            "pezated-exec refused op=approve code=state_from_newer_version suppressed=10"
        );
        // The count starts again.
        advance(&t, WINDOW);
        assert_eq!(
            l.refused("approve").unwrap(),
            "pezated-exec refused op=approve code=state_from_newer_version"
        );
    }

    #[test]
    fn ten_refusals_then_sixty_seconds_carry_suppressed_nine() {
        let (c, t) = fake_clock();
        let l = Limiter::new(c);
        let n = (0..10).filter(|_| l.refused("reject").is_some()).count();
        assert_eq!(n, 1);
        advance(&t, WINDOW);
        assert_eq!(
            l.refused("reject").unwrap(),
            "pezated-exec refused op=reject code=state_from_newer_version suppressed=9"
        );
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `pezate list [--state <state>] [--json]`: read only, from one `list`
//! answer of the executor.
//!
//! # Text
//!
//! One header line, then one line per procedure in the executor's order,
//! the columns padded with spaces:
//!
//! ```text
//! PLAN_ID  STATE    CREATED               EXPIRES               SUMMARY
//! pp-1     pending  2026-11-21T03:00:00Z  2026-11-22T03:00:00Z  1 package: openssl
//! pp-2     done     2026-11-20T03:00:00Z  -                     3 packages: curl +2
//! ```
//!
//! - `CREATED` is the procedure's `created_at`; when the executor gave none
//!   (an older executor) it is the approval time followed by ` (approved)`;
//!   `-` when neither is a UTC time.
//! - `EXPIRES` is the procedure's `expires_at` as the executor gave it,
//!   only while the procedure can still be approved or applied (shown as
//!   `pending`, `awaiting_second` or `approved`, see [`expiry_matters`]);
//!   `-` in every other state, from an older executor and when it is not
//!   a UTC time. `--json` always has the value.
//! - `SUMMARY` is the executor's fixed-form summary of the package steps
//!   (`no package steps`, `1 package: <name>`, `<n> packages: <name>
//!   +<n-1>`, or `1 package` / `<n> packages` when the name was not a
//!   package name; [`pezate_ipc::package_summary`]); `-` from an older
//!   executor. It is never the planner's text.
//! - `STATE` of a `superseded` procedure is followed by the newer
//!   procedure that replaced it, `superseded (by <plan_id>)`, when the
//!   executor named one.
//! - `STATE` of an `awaiting_reboot` procedure that failed and that
//!   pezate set to roll back ([`crate::status::failed_awaiting_reboot`])
//!   is followed by [`ROLLED_BACK_AFTER_FAILURE`]: `awaiting_reboot
//!   (rollback set after a failure; reboot to finish)`.
//! - With no procedure (in the state asked), the one fixed line
//!   [`NO_PLANS`] and no header.
//! - The procedures of stage `apply_irreversible` (Depth-A (irreversible
//!   apply): restore points are turned off) come after the
//!   others, in a group of their own under
//!   [`crate::status::irreversible_heading`], in the same columns.
//!
//! - A procedure still waiting (`pending`, `awaiting_second`,
//!   `approved`) whose `expires_at` has passed by this machine's clock
//!   is shown as `expired` ([`crate::status::shown_state`]); display
//!   only, nothing is changed.
//! - Without `--state` ([`human_default`]), the procedures in
//!   `superseded` and those shown as `expired` are left out and one line
//!   after the others gives their numbers
//!   ([`crate::status::texts::hidden_line`]); when only those are there,
//!   [`NO_PLANS`] comes before it. With `--state superseded` or
//!   `--state expired` they are listed.
//! - `--state` selects by the state shown ([`select`]): the command asks
//!   the executor for every procedure and keeps those, in both forms.
//!
//! Every value goes through `pezate_render::ident`, as in `status`.
//!
//! # JSON
//!
//! With `--json`, exactly one JSON object on one line: `{"plans": [...]}`,
//! each element the object of `pezate status <plan_id> --json`
//! ([`crate::status::json_one`]), with `created_at`, `expires_at` and
//! `summary` (each string or null) and `cves_claimed` (number or null:
//! the executor's count of the CVE ids the package steps name; the text
//! form has no column for it). With no procedure, `{"plans": []}`.

use std::fmt::Write;

use pezate_ipc::{PlanStatus, State};
use pezate_render::ident;
use serde_json::{json, Value};

/// The text when there is no procedure to list.
pub const NO_PLANS: &str = "no plans";

/// After `awaiting_reboot` in the state column, for a procedure that
/// failed and that pezate set to roll back to its snapshot: the reboot
/// finishes the rollback.
///
/// What it claims (an assumption is written on the side where the
/// person loses data):
/// - measured: the executor reports `awaiting_reboot` with the code of
///   the failure ([`crate::status::failed_awaiting_reboot`]), so a
///   rollback was set after a failure;
/// - decided: a rollback to a snapshot takes effect at the next boot, so
///   it says "set", not "rolled back": until the reboot the failed
///   change still runs. Only the snapshot backend waits for a reboot (a
///   diff backup restores at once and never shows this).
pub const ROLLED_BACK_AFTER_FAILURE: &str = "(rollback set after a failure; reboot to finish)";

/// The column headers of the text form.
pub const HEADER: [&str; 5] = ["PLAN_ID", "STATE", "CREATED", "EXPIRES", "SUMMARY"];

/// The names `--state` takes: the procedure states as the executor names
/// them.
pub const STATE_NAMES: &[&str] = &[
    "pending",
    "awaiting_second",
    "approved",
    "running",
    "verifying",
    "done",
    "rejected",
    "expired",
    "invalid",
    "rolling_back",
    "rolled_back",
    "awaiting_reboot",
    "needs_attention",
    "superseded",
];

/// The state of `--state <name>`; anything but one of [`STATE_NAMES`] is
/// refused with a fixed message that does not echo the input.
pub fn parse_state(name: &str) -> Result<State, String> {
    STATE_NAMES
        .contains(&name)
        .then(|| serde_json::from_value(Value::String(name.to_string())).ok())
        .flatten()
        .ok_or_else(|| format!("--state is one of: {}", STATE_NAMES.join(", ")))
}

/// The answer as one JSON object.
pub fn json(plans: &[PlanStatus]) -> Value {
    json!({ "plans": plans.iter().map(crate::status::json_one).collect::<Vec<Value>>() })
}

/// The time column: the creation time, else the approval time marked as
/// such, else `-`.
fn time_text(p: &PlanStatus) -> String {
    fn utc(t: &Option<String>) -> Option<&str> {
        t.as_deref().filter(|t| pezate_ipc::utc::parse(t).is_some())
    }
    match (utc(&p.created_at), utc(&p.approved_at)) {
        (Some(c), _) => ident(c),
        (None, Some(a)) => format!("{} (approved)", ident(a)),
        (None, None) => "-".to_string(),
    }
}

/// Whether the expiry of a procedure shown in `state` still matters:
/// it can still be approved (`pending`, `awaiting_second`) or applied
/// (`approved`). These are the states that become `expired` once the
/// expiry passes ([`crate::status::shown_state`]); in any other state
/// the time no longer limits anything.
pub fn expiry_matters(state: State) -> bool {
    matches!(
        state,
        State::Pending | State::AwaitingSecond | State::Approved
    )
}

/// The expiry column: the procedure's expiry while it can still be
/// approved or applied as shown at `now` ([`expiry_matters`]), else `-`.
fn expires_text(p: &PlanStatus, now: Option<i64>) -> String {
    if !expiry_matters(crate::status::shown_state(p, now)) {
        return "-".to_string();
    }
    match p
        .expires_at
        .as_deref()
        .filter(|t| pezate_ipc::utc::parse(t).is_some())
    {
        Some(t) => ident(t),
        None => "-".to_string(),
    }
}

/// The state column: the state shown at `now`
/// ([`crate::status::shown_state`]: `expired` for a waiting procedure
/// past its expiry), and for a `superseded` procedure the newer one that
/// replaced it, `superseded (by <plan_id>)`, when the executor named one.
fn state_text(p: &PlanStatus, now: Option<i64>) -> String {
    let name = crate::status::state_name(crate::status::shown_state(p, now));
    if crate::status::failed_awaiting_reboot(p) {
        return format!("{name} {ROLLED_BACK_AFTER_FAILURE}");
    }
    match crate::status::superseded_by(p) {
        Some(id) => format!("{name} (by {})", ident(id)),
        None => name,
    }
}

/// The answer for a person to `list` without `--state`: [`human`] of
/// the procedures not in `superseded`, then one line with the number of
/// those left out ([`crate::status::texts::SUPERSEDED_HIDDEN`]), when
/// there are any.
pub fn human_default(plans: &[PlanStatus]) -> String {
    human_default_at(plans, crate::status::now())
}

/// [`human_default`] at `now` (seconds since 1970): the procedures in
/// `superseded` and those shown as `expired` are left out and counted
/// ([`crate::status::texts::hidden_line`]).
pub fn human_default_at(plans: &[PlanStatus], now: Option<i64>) -> String {
    use crate::status::hidden_kind;
    let (hidden, shown): (Vec<PlanStatus>, Vec<PlanStatus>) = plans
        .iter()
        .cloned()
        .partition(|p| hidden_kind(p, now).is_some());
    let mut o = human_at(&shown, now);
    let superseded = hidden
        .iter()
        .filter(|p| hidden_kind(p, now) == Some(State::Superseded))
        .count();
    if let Some(l) = crate::status::texts::hidden_line(superseded, hidden.len() - superseded) {
        let _ = writeln!(o, "{l}");
    }
    o
}

/// The procedures whose state shown at `now` is `state`
/// ([`crate::status::shown_state`]), for `--state`: `expired` also
/// selects the waiting ones past their expiry, and `pending` no longer
/// selects them.
pub fn select(plans: Vec<PlanStatus>, state: State, now: Option<i64>) -> Vec<PlanStatus> {
    plans
        .into_iter()
        .filter(|p| crate::status::shown_state(p, now) == state)
        .collect()
}

/// The answer for a person: every procedure given.
pub fn human(plans: &[PlanStatus]) -> String {
    human_at(plans, crate::status::now())
}

/// [`human`] at `now` (seconds since 1970).
pub fn human_at(plans: &[PlanStatus], now: Option<i64>) -> String {
    if plans.is_empty() {
        return format!("{NO_PLANS}\n");
    }
    let rows: Vec<[String; 5]> = plans
        .iter()
        .map(|p| {
            [
                ident(&p.plan_id),
                state_text(p, now),
                time_text(p),
                expires_text(p, now),
                p.summary.as_deref().map_or_else(|| "-".to_string(), ident),
            ]
        })
        .collect();
    let mut width = HEADER.map(str::len);
    for r in &rows {
        for (w, c) in width.iter_mut().zip(r) {
            *w = (*w).max(c.len());
        }
    }
    let mut o = String::new();
    let line = |o: &mut String, cells: [&str; 5]| {
        let mut l = String::new();
        for (i, c) in cells.iter().enumerate() {
            if i + 1 == cells.len() {
                l.push_str(c);
            } else {
                let _ = write!(l, "{c:<w$}  ", w = width[i]);
            }
        }
        let _ = writeln!(o, "{}", l.trim_end());
    };
    line(&mut o, HEADER);
    // Ordinary procedures first; Depth-A (irreversible apply) ones in a
    // group of their own after them, under their name and why.
    let gone = |p: &PlanStatus| crate::status::irreversible(p);
    for (r, _) in rows.iter().zip(plans).filter(|(_, p)| !gone(p)) {
        line(&mut o, [&r[0], &r[1], &r[2], &r[3], &r[4]]);
    }
    let count = plans.iter().filter(|p| gone(p)).count();
    if count > 0 {
        let _ = writeln!(o, "{}", crate::status::irreversible_heading(count));
        for (r, _) in rows.iter().zip(plans).filter(|(_, p)| gone(p)) {
            line(&mut o, [&r[0], &r[1], &r[2], &r[3], &r[4]]);
        }
    }
    o
}

#[cfg(test)]
#[path = "list_tests.rs"]
mod tests;

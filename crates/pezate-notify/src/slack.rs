// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The Slack body of the webhook (`format = "slack"`):
//! `{"mrkdwn":false,"text":"<fixed English sentences>"}`.
//!
//! `mrkdwn` is `false` so that Slack shows the text as it is, as plain
//! text: codes and states hold `_` (and Slack's markup would make a run
//! between two of them italic), and nothing in the
//! text is meant as markup. Slack documents this field of a message
//! payload as turning its markup off for `text`.
//!
//! The text is made only from the kind (one fixed sentence each), the
//! severity, the plan id, the state and the codes, all of which passed
//! [`Notification::check`] (plan ids, states and codes are lower-case
//! ASCII letters, digits, `-` and `_`). With `[notify] include`, one more
//! line lists the package names and CVE ids of `included`, which passed
//! the same check (Debian package names and `CVE-YYYY-NNNN`). The package
//! names are those of the plan's package steps: before a person approved
//! the plan (`awaiting_approval`, `audit_overdue`) they are only what the
//! planner (the AI) proposed, and the label says so; for a plan that did
//! not run (`failed`) it may never have been approved, and the label says
//! that too ([`packages_label`]). The CVE ids
//! (`cves_claimed`) are only the planner's claim, not checked against the
//! feeds, and the line says so (`CVES_LABEL`). Slack's
//! control characters (`&`, `<`, `>`) are escaped anyway, and the JSON is
//! written by `serde_json`.
//!
//! A payload about a plan with a diff backup (its codes hold
//! `diff_backup_partial`) gets one more line of the fixed sentences as
//! they are: after a rollback the rolled-back sentence, then the notice
//! that the diff backup does not restore everything; for a plan pezate
//! will not restore by itself (`diff_manual_restore_needed`), the line
//! and the command to run by hand.
//!
//! A payload about a plan of stage `apply_irreversible` (Depth-A
//! (irreversible apply): its codes hold [`APPLY_IRREVERSIBLE`]) gets one
//! more line, [`IRREVERSIBLE_LINE`]: restore points are turned
//! off, so pezate cannot roll the change back. It never says the
//! change can be undone.
//!
//! The template lives here rather than in `pezate-render`: that crate
//! makes untrusted text safe for a terminal, for the CLI; this text is
//! built from checked values only and is the notifier's alone.

use pezate_plan_model::notify::{Kind, Listed, Notification};

/// The executor's code of a plan of Depth-A (irreversible apply), with
/// `restore_disabled_by_admin` after it.
pub const APPLY_IRREVERSIBLE: &str = "apply_irreversible";

/// The line of a payload whose codes hold [`APPLY_IRREVERSIBLE`]. The
/// same words as `pezate status` (`pezate_render::heading`).
pub const IRREVERSIBLE_LINE: &str = "Depth-A (irreversible apply): Restore points are turned off on this host (snapshot.backend = \"none\"), so pezate takes no restore point and cannot roll this change back. If it goes wrong, recovering the host is up to you; pezate is provided without warranty (Apache License 2.0, sections 7 and 8).";

/// The label of the `cves_claimed` list: the ids come from the planner
/// (the AI) and are not checked, so the message must not show them as
/// fact.
const CVES_LABEL: &str = "CVEs the plan says it fixes (from the planner, not checked)";

/// The label of the `packages` list of a plan that was approved.
const PACKAGES_LABEL: &str = "Packages";
/// The label of the `packages` list of a plan that waits for approval:
/// the names are the planner's proposal, not an approved plan.
const PACKAGES_PROPOSED_LABEL: &str = "Packages the planner proposed (not approved yet)";
/// The label of the `packages` list of a plan that did not run: it may
/// have been refused or have expired before anyone approved it.
const PACKAGES_MAYBE_PROPOSED_LABEL: &str =
    "Packages the planner proposed (the plan may not have been approved)";

/// The label of the `packages` list in a payload of `kind`. Only the
/// kinds that follow an approval call the names those of the plan; each
/// new kind must choose here.
fn packages_label(kind: Kind) -> &'static str {
    match kind {
        Kind::AwaitingApproval | Kind::AuditOverdue => PACKAGES_PROPOSED_LABEL,
        Kind::AwaitingSecond
        | Kind::Done
        | Kind::RolledBack
        | Kind::AwaitingReboot
        | Kind::NeedsAttention
        | Kind::SecondCheckFailed
        | Kind::KeptAsIs
        | Kind::ApprovedPlanRejected
        | Kind::AutoApproved => PACKAGES_LABEL,
        Kind::Failed
        | Kind::FeedStale
        | Kind::OsSupportEnding
        | Kind::NotificationsLost
        | Kind::AiUnavailable
        | Kind::OsvRecordsSkipped
        | Kind::Paused
        | Kind::AutoApprovalOff
        | Kind::LogSpaceLow
        | Kind::NotificationsHeldBack => PACKAGES_MAYBE_PROPOSED_LABEL,
    }
}

/// The check marks a `done` payload's codes may end with: the words of
/// `pezate_ipc::check_mark::ALL`, the marks of a passed `unit_inactive`
/// check (kept the same as that list; the executor sends no other word
/// from it). In the text they are counted and listed as `Warnings: N
/// (...). See: pezate status <plan>.`, apart from the other codes
/// ([`warnings`]).
pub const CHECK_MARKS: &[&str] = &[
    "unit_stopped_failed",
    "unit_masked",
    "unit_can_be_triggered",
    "own_fetch_unreachable",
];

/// The command a `done` payload's warnings point to, after the plan id:
/// `pezate status <plan>` shows each warning with its unit.
pub const WARNINGS_SEE: &str = "pezate status";

/// The warnings of a payload: the [`CHECK_MARKS`] among the codes of a
/// [`Kind::Done`] payload, in their order (the executor sends each word
/// once); empty for any other kind. Their number is the `N` of the Slack
/// text's `Warnings: N (...)` and of the journal line's `warnings=N`
/// ([`crate::channel::journal_line`]). It counts the different marks, not
/// the units: `pezate status` shows one `Warning:` line per unit and
/// mark, so it may show more lines than `N`.
pub fn warnings(n: &Notification) -> Vec<&str> {
    if n.kind != Kind::Done {
        return Vec::new();
    }
    n.codes
        .iter()
        .map(String::as_str)
        .filter(|c| CHECK_MARKS.contains(c))
        .collect()
}

/// `pezate status <plan>` (or `pezate status` without a plan id), the
/// fixed command a payload's warnings point to. The plan id passed
/// [`Notification::check`].
pub fn warnings_see(n: &Notification) -> String {
    match n.plan_id.as_deref() {
        Some(p) => format!("{WARNINGS_SEE} {p}"),
        None => WARNINGS_SEE.to_string(),
    }
}

/// The fixed sentence of a kind; `{plan}` stands for the plan id.
fn sentence(kind: Kind) -> &'static str {
    match kind {
        Kind::AwaitingApproval => "Plan {plan} is waiting for approval.",
        Kind::AwaitingSecond => {
            "Plan {plan} passed the first approval; its marked steps wait for the second."
        }
        Kind::Done => "Plan {plan} was applied and checked.",
        Kind::Failed => "Plan {plan} did not run.",
        Kind::RolledBack => "Plan {plan} was rolled back.",
        Kind::AwaitingReboot => "The rollback of plan {plan} is set for the next reboot; pezate checks after the boot whether it took effect.",
        Kind::NeedsAttention => "Plan {plan} needs a person.",
        // Only when the payload says nothing more: [`second_check_sentence`]
        // writes every case it can tell apart.
        Kind::SecondCheckFailed => SECOND_CHECK_FAILED,
        Kind::FeedStale => "The vulnerability feeds are out of date.",
        Kind::OsSupportEnding => "Support for this OS release is ending.",
        Kind::NotificationsLost => "Some notifications were lost.",
        Kind::AiUnavailable => "The planner's AI step keeps failing; no new plans are being made.",
        Kind::OsvRecordsSkipped => {
            "The collector left out some vulnerability notices, so fixes for them may be \
             missing from plans (the code kernel_notices_skipped: Linux kernel notices among \
             them). Their IDs are in the collector's journal and audit log."
        }
        Kind::AuditOverdue => {
            "The plan auditor has not answered for plan {plan}. The plan cannot be approved \
             yet. Check: systemctl status pezated-audit.path."
        }
        Kind::KeptAsIs => {
            "Plan {plan} was kept as it is by a person's signed request; pezate did not roll it back."
        }
        Kind::Paused => {
            "The executor was paused: no new plan starts until pezate resume. A plan already \
             being verified still gets its second health check."
        }
        Kind::ApprovedPlanRejected => {
            "Plan {plan} had been approved and was rejected by a person before it ran; it will not run."
        }
        Kind::AutoApproved => {
            "Plan {plan} was automatically approved (a low-risk security update under the signed \
             policy) and runs next."
        }
        Kind::AutoApprovalOff => {
            "Automatic approval is off: every plan waits for a person. Only a newly signed \
             policy turns it on again."
        }
        Kind::LogSpaceLow => {
            "The executor's audit log is low on free space: no new plan starts until a person \
             moves old rotated audit files out of /var/log/pezate-exec. \
             pezate status, rollbacks and pause still answer."
        }
        Kind::NotificationsHeldBack => {
            "Some notifications were held back by the hourly limit ([notify] max_per_hour) \
             and will not be sent; the code held_back_N gives how many. Notifications that \
             need a person or report a rollback are not held back by this limit."
        }
    }
}

/// The sentence of a [`Kind::SecondCheckFailed`] payload whose state and
/// codes do not tell what pezate did after it ([`second_check_sentence`]).
///
/// Claims (an assumption is written on the side where the person loses
/// data): measured: the second health check failed (the payload's kind).
/// Nothing about a rollback: the payload does not say whether one
/// started, so it does not tell the person that one did.
pub const SECOND_CHECK_FAILED: &str = "The second health check of plan {plan} failed.";

/// [`Kind::SecondCheckFailed`] when the plan went on to `rolling_back`,
/// `rolled_back` or `awaiting_reboot`: pezate started a rollback.
///
/// Claims: measured: the check failed, and the state the executor sent
/// is one of a started rollback. It does not say how the rollback ended:
/// the next notification of the same plan says that.
pub const SECOND_CHECK_ROLLBACK_STARTED: &str =
    "The second health check of plan {plan} failed; pezate started a rollback.";

/// [`Kind::SecondCheckFailed`] when the plan went to `needs_attention`
/// with the code [`ROLLBACK_MANUAL_REQUIRED`] (`[rollback] mode =
/// "manual"`): pezate did not roll back, a person decides.
///
/// Claims: measured: the check failed, and the executor's reason is that
/// code. Decided: in that mode nothing is rolled back by pezate; the
/// command is the signed rollback a person runs.
pub const SECOND_CHECK_ROLLBACK_MANUAL: &str = "The second health check of plan {plan} \
     failed. pezate did not roll back because the rollback mode is manual. To roll back, \
     run: pezate rollback {plan}.";

/// [`Kind::SecondCheckFailed`] when the plan went to `needs_attention`
/// with one of [`NOTHING_PUT_BACK`] as its reason (`{code}`): pezate
/// could not roll back, and nothing was put back.
///
/// Claims: measured: the check failed, and the executor's reason is that
/// code. Decided: each code of [`NOTHING_PUT_BACK`] means that nothing
/// was switched or restored (the executor's class B). A reason not in
/// that list gets [`SECOND_CHECK_FAILED`] instead: the sentence never
/// says "nothing was put back" for a reason it does not know.
pub const SECOND_CHECK_ROLLBACK_NOT_DONE: &str = "The second health check of plan {plan} \
     failed, and pezate could not roll back ({code}): nothing was put back. See: pezate \
     status {plan}.";

/// The executor's reason when `[rollback] mode = "manual"` left a failed
/// plan for a person (`pezate_exec::ROLLBACK_MANUAL_REQUIRED`).
pub const ROLLBACK_MANUAL_REQUIRED: &str = "rollback_manual_required";

/// The executor's `needs_attention` reasons that mean nothing was
/// switched or restored (its class B, `pezate_exec::PLAN_ACTION_REASONS`,
/// without [`ROLLBACK_MANUAL_REQUIRED`], which has its own sentence),
/// written out here: the notifier does not link the executor's crate.
/// A test (the executor's crate as a dev-dependency only) pins it to that
/// list; a reason missing here only gets the shorter
/// [`SECOND_CHECK_FAILED`], never a claim that nothing was put back.
pub const NOTHING_PUT_BACK: &[&str] = {
    use pezate_plan_input::diff::codes as c;
    &[
        "rollback_waiting_package_manager_timeout",
        "check_definitions_changed",
        "rollback_not_recorded",
        "apply_failed_no_restore_point",
        "health_failed_no_restore_point",
        "diff_restore_busy",
        "accounts_invalid",
        "host_id_missing",
        "status_unreadable",
        "not_implemented",
        c::DIFF_ADDED_REMOVED,
        c::DIFF_KERNEL_BOOT,
        c::DIFF_DATA_PACKAGE,
        c::DIFF_CORE_PACKAGE,
        c::DIFF_PREVIOUS_DEB_MISSING,
        c::DIFF_STORE_FULL,
        c::DIFF_CONFFILE_UNSUPPORTED,
        c::DIFF_STATE_MOVED,
        c::DIFF_LEDGER_REJECTED,
        c::DIFF_COPY_MISMATCH,
        c::CONFFILE_PATH_CHANGED,
        c::BY_HAND_REFUSED,
    ]
};

/// The sentence of a [`Kind::SecondCheckFailed`] payload, chosen by the
/// state the plan went to and the executor's reason among its codes,
/// with the plan id (escaped by the caller) and the code filled in:
/// [`SECOND_CHECK_ROLLBACK_STARTED`], [`SECOND_CHECK_ROLLBACK_MANUAL`],
/// [`SECOND_CHECK_ROLLBACK_NOT_DONE`], or [`SECOND_CHECK_FAILED`] when
/// they do not tell.
fn second_check_sentence(n: &Notification, plan: &str) -> String {
    let has = |w: &str| n.codes.iter().any(|c| c == w);
    let s = match n.state.as_deref() {
        Some("rolling_back" | "rolled_back" | "awaiting_reboot") => {
            SECOND_CHECK_ROLLBACK_STARTED.to_string()
        }
        Some("needs_attention") if has(ROLLBACK_MANUAL_REQUIRED) => {
            SECOND_CHECK_ROLLBACK_MANUAL.to_string()
        }
        Some("needs_attention") => match n
            .codes
            .iter()
            .find(|c| NOTHING_PUT_BACK.contains(&c.as_str()))
        {
            Some(code) => SECOND_CHECK_ROLLBACK_NOT_DONE.replace("{code}", &escape(code)),
            None => SECOND_CHECK_FAILED.to_string(),
        },
        _ => SECOND_CHECK_FAILED.to_string(),
    };
    s.replace("{plan}", plan)
}

/// Escape Slack's control characters.
fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// The message text of a checked payload.
pub fn text(n: &Notification) -> String {
    let plan = n.plan_id.as_deref().map(escape).unwrap_or_default();
    let first = match n.kind {
        Kind::SecondCheckFailed => second_check_sentence(n, &plan),
        _ => sentence(n.kind).replace("{plan}", &plan),
    };
    let mut t = format!("pezate {}: {first}", n.severity.name());
    if let Some(state) = &n.state {
        t.push_str(&format!(" State: {}.", escape(state)));
    }
    // A `done` payload's codes end with its check marks: shown apart, as
    // its warnings, with the command that shows them per unit.
    let marks = warnings(n);
    let codes: Vec<String> = n
        .codes
        .iter()
        .filter(|c| !marks.contains(&c.as_str()))
        .map(|c| escape(c))
        .collect();
    if !codes.is_empty() {
        t.push_str(&format!(" Codes: {}.", codes.join(", ")));
    }
    if !marks.is_empty() {
        let marks: Vec<String> = marks.iter().map(|c| escape(c)).collect();
        t.push_str(&format!(
            " Warnings: {} ({}). See: {}.",
            marks.len(),
            marks.join(", "),
            escape(&warnings_see(n))
        ));
    }
    if n.codes.iter().any(|c| c == APPLY_IRREVERSIBLE) {
        t.push('\n');
        t.push_str(&escape(IRREVERSIBLE_LINE));
    }
    if let Some(d) = diff_line(n) {
        t.push('\n');
        t.push_str(&escape(&d));
    }
    if let Some(i) = &n.included {
        let lists: Vec<String> = [
            (packages_label(n.kind), &i.packages),
            (CVES_LABEL, &i.cves_claimed),
        ]
        .into_iter()
        .filter_map(|(label, l)| l.as_ref().map(|l| listed(label, l, i.truncated)))
        .collect();
        t.push('\n');
        t.push_str(&lists.join(" "));
    }
    t
}

/// The fixed sentences of a payload about a plan with a diff backup.
fn diff_line(n: &Notification) -> Option<String> {
    use pezate_plan_input::diff;
    let has = |w: &str| n.codes.iter().any(|c| c == w);
    if !has(diff::DIFF_BACKUP_PARTIAL) {
        return None;
    }
    let mut parts = Vec::new();
    if n.kind == Kind::RolledBack {
        parts.push(diff::ROLLED_BACK.to_string());
    }
    parts.push(diff::NOTICE.to_string());
    if has(diff::MANUAL_RESTORE_NEEDED) {
        if let Some(cmd) = n.plan_id.as_deref().and_then(diff::by_hand_command) {
            parts.push(format!("{} {cmd}", diff::MANUAL_RESTORE_LINE));
        }
    }
    Some(parts.join(" "))
}

/// One list of `included`: `<label>: a, b, and 3 more.`, `<label>:
/// none.`, or with `truncated` `<label>: 40, not listed (too long).`;
/// then `(<n> left out: not well formed)` when entries were dropped.
fn listed(label: &str, l: &Listed, truncated: bool) -> String {
    let mut s = if truncated {
        format!("{label}: {}, not listed (too long).", l.total)
    } else if l.items.is_empty() {
        format!("{label}: none.")
    } else {
        let items: Vec<String> = l.items.iter().map(|x| escape(x)).collect();
        let more = l.total.saturating_sub(l.items.len() as u64);
        if more > 0 {
            format!("{label}: {}, and {more} more.", items.join(", "))
        } else {
            format!("{label}: {}.", items.join(", "))
        }
    };
    if l.invalid > 0 {
        s.push_str(&format!(" ({} left out: not well formed)", l.invalid));
    }
    s
}

/// The body: `{"mrkdwn": false, "text": ...}` as JSON, so that Slack
/// does not read `_`, `*`, `~` or backticks in the text as markup. `Err`
/// (`bad_payload` and the like) when the payload does not pass its check.
pub fn body(n: &Notification) -> Result<Vec<u8>, &'static str> {
    n.check().map_err(|e| e.code)?;
    serde_json::to_vec(&serde_json::json!({ "mrkdwn": false, "text": text(n) }))
        .map_err(|_| "slack_body_failed")
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]
    use super::*;
    use crate::tests::note;

    #[test]
    fn every_kind_has_a_fixed_sentence() {
        for k in Kind::ALL {
            let s = sentence(*k);
            assert!(s.is_ascii() && s.ends_with('.'), "{s}");
            assert_eq!(s.contains("{plan}"), k.is_plan(), "{s}");
        }
    }

    #[test]
    fn the_text_of_payloads() {
        let mut n = note(3, Kind::SecondCheckFailed, "pp-7");
        n.codes = vec!["health_failed".to_string(), "unit_down".to_string()];
        assert_eq!(
            text(&n),
            "pezate warning: The second health check of plan pp-7 failed; pezate started a \
             rollback. State: rolling_back. Codes: health_failed, unit_down."
        );
        let mut n = note(4, Kind::NeedsAttention, "pp-8");
        n.counts = None;
        assert_eq!(
            text(&n),
            "pezate critical: Plan pp-8 needs a person. State: needs_attention."
        );
    }

    /// A failed second check says what pezate did after it only when the
    /// state and the reason tell: a rollback started, the manual mode, or
    /// a rollback that could not be done with nothing put back. Any other
    /// case says only that the check failed.
    #[test]
    fn a_failed_second_check_says_only_what_its_state_tells() {
        let with = |state: &str, codes: &[&str]| {
            let mut n = note(5, Kind::SecondCheckFailed, "pp-5");
            n.state = Some(state.to_string());
            n.codes = codes.iter().map(|c| c.to_string()).collect();
            n.check().unwrap();
            text(&n)
        };
        for state in ["rolling_back", "rolled_back", "awaiting_reboot"] {
            let t = with(state, &["second_check_failed", "unit_inactive"]);
            assert!(
                t.starts_with(
                    "pezate warning: The second health check of plan pp-5 failed; pezate \
                     started a rollback. State: "
                ),
                "{t}"
            );
        }
        assert_eq!(
            with(
                "needs_attention",
                &[
                    "rollback_manual_required",
                    "second_check_failed",
                    "unit_inactive"
                ]
            ),
            "pezate warning: The second health check of plan pp-5 failed. pezate did not roll \
             back because the rollback mode is manual. To roll back, run: pezate rollback \
             pp-5. State: needs_attention. Codes: rollback_manual_required, \
             second_check_failed, unit_inactive."
        );
        assert_eq!(
            with(
                "needs_attention",
                &["diff_state_moved", "second_check_failed", "unit_inactive"]
            ),
            "pezate warning: The second health check of plan pp-5 failed, and pezate could \
             not roll back (diff_state_moved): nothing was put back. See: pezate status pp-5. \
             State: needs_attention. Codes: diff_state_moved, second_check_failed, \
             unit_inactive."
        );
        // A reason that does not say nothing changed (here a restore that
        // may have changed the host): no rollback claim at all.
        for codes in [
            &["diff_restore_incomplete", "second_check_failed"][..],
            &["second_check_failed"][..],
        ] {
            let t = with("needs_attention", codes);
            assert!(
                t.starts_with(
                    "pezate warning: The second health check of plan pp-5 failed. State: \
                     needs_attention."
                ),
                "{t}"
            );
            for w in ["rollback", "roll back", "put back"] {
                assert!(!t.split(" Codes: ").next().unwrap().contains(w), "{t}");
            }
        }
        // Each code once, and never the manual one.
        assert!(!NOTHING_PUT_BACK.contains(&ROLLBACK_MANUAL_REQUIRED));
        for (i, c) in NOTHING_PUT_BACK.iter().enumerate() {
            assert!(!NOTHING_PUT_BACK[..i].contains(c), "{c}");
            assert!(pezate_plan_model::notify::is_code(c), "{c}");
        }
        for s in [
            SECOND_CHECK_FAILED,
            SECOND_CHECK_ROLLBACK_STARTED,
            SECOND_CHECK_ROLLBACK_MANUAL,
            SECOND_CHECK_ROLLBACK_NOT_DONE,
        ] {
            assert!(
                s.is_ascii() && s.ends_with('.') && s.contains("{plan}"),
                "{s}"
            );
        }
    }

    /// A pause does not tell the rollback mode, so its notice does not
    /// say what happens when a second check fails.
    #[test]
    fn the_pause_notice_makes_no_rollback_claim() {
        let s = sentence(Kind::Paused);
        assert!(s.ends_with("still gets its second health check."), "{s}");
        assert!(!s.contains("roll"), "{s}");
    }

    #[test]
    fn the_text_of_a_done_payload_with_warnings() {
        let mut n = note(2, Kind::Done, "pp-2");
        n.codes = vec![
            "x_code".to_string(),
            "unit_stopped_failed".to_string(),
            "unit_can_be_triggered".to_string(),
        ];
        assert_eq!(
            text(&n),
            "pezate info: Plan pp-2 was applied and checked. State: done. Codes: x_code. \
             Warnings: 2 (unit_stopped_failed, unit_can_be_triggered). \
             See: pezate status pp-2."
        );
        n.codes = vec!["unit_masked".to_string()];
        assert_eq!(
            text(&n),
            "pezate info: Plan pp-2 was applied and checked. State: done. \
             Warnings: 1 (unit_masked). See: pezate status pp-2."
        );
        assert!(body(&n).is_ok());
        // The fetch unit left out of the health check is a warning too.
        n.codes = vec!["x_code".to_string(), "own_fetch_unreachable".to_string()];
        assert_eq!(
            text(&n),
            "pezate info: Plan pp-2 was applied and checked. State: done. Codes: x_code. \
             Warnings: 1 (own_fetch_unreachable). See: pezate status pp-2."
        );
        // Only a done payload's marks are warnings.
        let mut r = note(3, Kind::RolledBack, "pp-3");
        r.codes = vec!["unit_masked".to_string()];
        assert!(text(&r).ends_with(" Codes: unit_masked."));
    }

    #[test]
    fn the_body_is_json_with_text_only() {
        let n = note(1, Kind::Done, "pp-1");
        let b = body(&n).unwrap();
        assert_eq!(
            String::from_utf8(b).unwrap(),
            r#"{"mrkdwn":false,"text":"pezate info: Plan pp-1 was applied and checked. State: done."}"#
        );
        // An unchecked payload is not turned into text.
        let mut bad = n.clone();
        bad.plan_id = Some("pp-\"<x>".to_string());
        assert!(body(&bad).is_err());
    }

    #[test]
    fn the_text_of_audit_overdue() {
        let mut n = note(5, Kind::AuditOverdue, "pp-9");
        n.codes = vec!["audit_overdue".to_string()];
        assert_eq!(
            text(&n),
            "pezate warning: The plan auditor has not answered for plan pp-9. The plan \
             cannot be approved yet. Check: systemctl status pezated-audit.path. \
             State: pending. Codes: audit_overdue."
        );
        assert!(body(&n).is_ok());
    }

    #[test]
    fn the_text_of_ai_unavailable() {
        let mut n = note(1, Kind::Done, "pp-1");
        n.kind = Kind::AiUnavailable;
        n.severity = Kind::AiUnavailable.severity();
        n.plan_id = None;
        n.state = None;
        n.counts = None;
        n.id = pezate_plan_model::notify::LOCAL_ID_BASE + 1;
        n.codes = vec![
            "ai_failed_repeatedly".to_string(),
            "no_recording".to_string(),
        ];
        assert_eq!(
            text(&n),
            "pezate warning: The planner's AI step keeps failing; no new plans are being \
             made. Codes: ai_failed_repeatedly, no_recording."
        );
        assert!(body(&n).is_ok());
    }

    #[test]
    fn the_text_of_notifications_held_back() {
        let mut n = note(1, Kind::Done, "pp-1");
        n.kind = Kind::NotificationsHeldBack;
        n.severity = Kind::NotificationsHeldBack.severity();
        n.plan_id = None;
        n.state = None;
        n.counts = None;
        n.id = pezate_plan_model::notify::LOCAL_ID_BASE + 1;
        n.codes = vec!["hourly_limit".to_string(), "held_back_4".to_string()];
        assert_eq!(
            text(&n),
            "pezate warning: Some notifications were held back by the hourly limit \
             ([notify] max_per_hour) and will not be sent; the code held_back_N gives how \
             many. Notifications that need a person or report a rollback are not held back \
             by this limit. Codes: hourly_limit, held_back_4."
        );
        assert!(body(&n).is_ok());
    }

    /// A plan with a diff backup: its fixed sentences as they are, on
    /// their own line; marked, the line and the command to run by hand.
    #[test]
    fn a_diff_backup_rollback_says_what_it_restored() {
        use pezate_plan_input::diff;
        let mut n = note(3, Kind::RolledBack, "pp-7");
        n.codes = vec!["unit_down".into(), diff::DIFF_BACKUP_PARTIAL.into()];
        assert_eq!(
            text(&n),
            format!(
                "pezate warning: Plan pp-7 was rolled back. State: rolled_back. \
                 Codes: unit_down, diff_backup_partial.\n{} {}",
                diff::ROLLED_BACK,
                diff::NOTICE
            )
        );
        let mut m = note(4, Kind::NeedsAttention, "pp-7");
        m.codes = vec![
            diff::DIFF_BACKUP_PARTIAL.into(),
            diff::MANUAL_RESTORE_NEEDED.into(),
        ];
        let t = text(&m);
        let last = t.lines().last().unwrap();
        assert_eq!(
            last,
            format!(
                "{} {} {}",
                diff::NOTICE,
                diff::MANUAL_RESTORE_LINE,
                diff::by_hand_command("pp-7").unwrap()
            )
        );
        assert!(!t.contains(diff::ROLLED_BACK));
        // Another method: as before.
        n.codes = vec!["unit_down".into()];
        assert!(!text(&n).contains('\n'));
        assert!(body(&m).is_ok());
    }

    /// Depth-A (irreversible apply): its fixed line after the codes,
    /// which says it cannot be rolled back and why; only for that exact
    /// word.
    #[test]
    fn an_irreversible_apply_says_so() {
        let mut n = note(5, Kind::AwaitingApproval, "pp-8");
        n.codes = vec![
            APPLY_IRREVERSIBLE.into(),
            "restore_disabled_by_admin".into(),
        ];
        let t = text(&n);
        assert_eq!(t.lines().last(), Some(IRREVERSIBLE_LINE));
        assert!(t.contains("Codes: apply_irreversible, restore_disabled_by_admin."));
        assert!(IRREVERSIBLE_LINE.contains("cannot roll this change back"));
        assert!(IRREVERSIBLE_LINE.contains("recovering the host is up to you"));
        assert!(!IRREVERSIBLE_LINE.contains("bears the loss"));
        assert!(body(&n).is_ok());
        n.codes = vec!["apply_irreversible_x".into(), "apply".into()];
        assert!(!text(&n).contains("irreversible apply"));
    }

    #[test]
    fn the_text_with_the_lists() {
        use pezate_plan_model::notify::Included;
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let mut n = note(3, Kind::RolledBack, "pp-7");
        n.codes = vec!["unit_down".to_string()];
        n.included = Included::build(
            Some(&s(&["openssl", "libssl3", "Bad<b>"])),
            Some(&s(&["CVE-2026-0001"])),
        );
        assert_eq!(
            text(&n),
            "pezate warning: Plan pp-7 was rolled back. State: rolled_back. Codes: unit_down.\n\
             Packages: libssl3, openssl. (1 left out: not well formed) \
             CVEs the plan says it fixes (from the planner, not checked): CVE-2026-0001."
        );
        // More than the cap, and only one list.
        let many: Vec<String> = (0..34)
            .map(|i| format!("CVE-2026-{:04}", 1000 + i))
            .collect();
        n.included = Included::build(None, Some(&many));
        let t = text(&n);
        let last = t.lines().nth(1).unwrap();
        assert!(
            last.starts_with(concat!(
                "CVEs the plan says it fixes (from the planner, not checked):",
                " CVE-2026-1000, CVE-2026-1001, "
            )),
            "{last}"
        );
        assert!(last.ends_with("CVE-2026-1031, and 2 more."), "{last}");
        assert_eq!(t.lines().count(), 2);
        // Truncated.
        n.included.as_mut().unwrap().truncate();
        assert!(text(&n).ends_with(&format!("\n{CVES_LABEL}: 34, not listed (too long).")));
        // An empty list.
        n.included = Included::build(Some(&[]), None);
        assert!(text(&n).ends_with("\nPackages: none."));
        // The body is JSON with the text; a bad entry is not made into text.
        assert!(body(&n).is_ok());
        n.included = Included::build(Some(&s(&["openssl"])), None);
        n.included
            .as_mut()
            .unwrap()
            .packages
            .as_mut()
            .unwrap()
            .items[0] = "<!here>".into();
        assert_eq!(body(&n), Err("bad_notify_included"));
    }

    #[test]
    fn the_package_label_before_approval_says_proposed() {
        use pezate_plan_model::notify::Included;
        let pkgs = Included::build(Some(&["openssl".to_string()]), None);
        for kind in [Kind::AwaitingApproval, Kind::AuditOverdue] {
            let mut n = note(5, kind, "pp-5");
            n.included = pkgs.clone();
            let t = text(&n);
            assert!(
                t.ends_with("\nPackages the planner proposed (not approved yet): openssl."),
                "{t}"
            );
            assert!(body(&n).is_ok());
        }
        let mut n = note(6, Kind::Failed, "pp-6");
        n.included = pkgs.clone();
        assert!(text(&n).ends_with(
            "\nPackages the planner proposed (the plan may not have been approved): openssl."
        ));
        // After an approval the names are those of the approved plan.
        for kind in [Kind::AwaitingSecond, Kind::Done, Kind::AutoApproved] {
            let mut n = note(7, kind, "pp-7");
            n.included = pkgs.clone();
            assert!(text(&n).ends_with("\nPackages: openssl."), "{kind:?}");
        }
        // Every kind about a plan has a label, and only the kinds that
        // follow an approval use the plain one.
        for k in Kind::ALL {
            let l = packages_label(*k);
            assert!(l.starts_with("Packages") && l.is_ascii(), "{l}");
            if *k == Kind::AwaitingApproval || *k == Kind::AuditOverdue || *k == Kind::Failed {
                assert_ne!(l, PACKAGES_LABEL);
            }
        }
    }

    /// Codes with `_` on both sides of a word (as Slack's markup reads
    /// italics) are sent with markup off, so the text shows as it is.
    #[test]
    fn the_body_turns_slack_markup_off() {
        let mut n = note(2, Kind::SecondCheckFailed, "pp-2");
        n.codes = vec!["health_failed".to_string(), "unit_down_now".to_string()];
        let v: serde_json::Value = serde_json::from_slice(&body(&n).unwrap()).unwrap();
        assert_eq!(v["mrkdwn"], serde_json::Value::Bool(false));
        assert_eq!(v.as_object().unwrap().len(), 2);
        assert!(v["text"].as_str().unwrap().contains(
            "plan pp-2 failed; pezate started a rollback. State: rolling_back. \
                       Codes: health_failed, unit_down_now."
        ));
    }

    #[test]
    fn slack_controls_are_escaped() {
        assert_eq!(escape("a<b>&c"), "a&lt;b&gt;&amp;c");
    }

    /// [`NOTHING_PUT_BACK`] is written out by hand (the shipped notifier
    /// does not link the executor's crate). Pinned here: it is the
    /// executor's class B, `pezate_exec::PLAN_ACTION_REASONS`, without
    /// `pezate_exec::ROLLBACK_MANUAL_REQUIRED` (its own sentence), in the
    /// same order, and the manual code is the same string on both sides.
    #[test]
    fn nothing_put_back_is_class_b_without_manual() {
        assert_eq!(
            ROLLBACK_MANUAL_REQUIRED,
            pezate_exec::ROLLBACK_MANUAL_REQUIRED
        );
        assert!(pezate_exec::PLAN_ACTION_REASONS.contains(&pezate_exec::ROLLBACK_MANUAL_REQUIRED));
        let class_b: Vec<&str> = pezate_exec::PLAN_ACTION_REASONS
            .iter()
            .copied()
            .filter(|r| *r != pezate_exec::ROLLBACK_MANUAL_REQUIRED)
            .collect();
        assert_eq!(NOTHING_PUT_BACK, class_b.as_slice());
    }
}

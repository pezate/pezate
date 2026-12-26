// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Fixed sentences after some refusals of the executor to `pezate show`
//! and `pezate approve` (with or without `--dangerous`): what the code
//! means for this plan and what a person can do. The refusal line itself,
//! `executor refused: <code> (<detail>)`, is kept as it is, first.
//!
//! - `target_not_available`: the host's package manager no longer offers
//!   the version the plan updates to ([`TARGET_NOT_AVAILABLE`]). The
//!   executor resolves the transaction again at `show`, `show_second` and
//!   both approvals, so all three commands can meet it; `rollback` and
//!   `keep` do not resolve and never do. When the executor's answer
//!   names the package steps concerned, one line with them comes
//!   between the refusal line and the sentence ([`not_offered_line`]).
//! - `expired`: the procedure's `expires_at` has passed ([`EXPIRED`]),
//!   with that time as `status` gives it (`expires_at`; `(unreadable)`
//!   when it cannot be told). The executor refuses so at `show`,
//!   `show_second` and both approvals.
//! - `not_awaiting_second`: `pezate approve --dangerous` for a plan that
//!   is not waiting for its second approval, usually because the first,
//!   `pezate approve`, was not done yet ([`NOT_AWAITING_SECOND`]).
//!
//! The texts are in the built-in translation tables under `refusal.`;
//! the command prints English, as it has no language setting yet.

use pezate_render::ident;

/// The refusal code of a target version the host does not offer.
pub const TARGET_NOT_AVAILABLE_CODE: &str = "target_not_available";

/// The sentence after `target_not_available`; `{plan_id}` is the plan.
pub const TARGET_NOT_AVAILABLE: &str = "The version this plan updates to is no longer offered \
     by apt on this host (for example, a repository was removed or changed), so the plan \
     cannot be applied. pezate makes a new plan at a later collection if an update is still \
     needed; you can reject this one with pezate reject {plan_id} --reason <text>.";

/// The line that names the packages of a `target_not_available`
/// refusal; `{packages}` is the list ([`not_offered_line`]).
pub const NOT_OFFERED: &str = "Not offered by apt on this host: {packages}";

/// The line for the packages a `target_not_available` refusal names
/// (`not_offered` of the executor's error answer): `<package> <version>`
/// for at most [`pezate_ipc::MAX_NOT_OFFERED`] of them, in the answer's
/// order, then ` and N more` when the answer holds or counts others.
/// `None` when it names none.
///
/// Every name and version is escaped like every value ([`ident`]); one
/// that is not a package name or version by its form
/// ([`pezate_ipc::is_package_token`]) is not printed, only counted.
pub fn not_offered_line(n: &pezate_ipc::NotOffered) -> Option<String> {
    let shown: Vec<String> = n
        .packages
        .iter()
        .filter(|p| {
            pezate_ipc::is_package_token(&p.name) && pezate_ipc::is_package_token(&p.version)
        })
        .take(pezate_ipc::MAX_NOT_OFFERED)
        .map(|p| format!("{} {}", ident(&p.name), ident(&p.version)))
        .collect();
    if shown.is_empty() {
        return None;
    }
    let more = u64::try_from(n.packages.len() - shown.len())
        .unwrap_or(u64::MAX)
        .saturating_add(u64::from(n.more));
    let list = if more > 0 {
        format!("{} and {more} more", shown.join(", "))
    } else {
        shown.join(", ")
    };
    Some(pezate_i18n::subst(NOT_OFFERED, &[("packages", &list)]))
}

/// The refusal line of the executor's error answer `e`, as the command
/// gives it (`executor refused: <code> (<detail>)`); for a
/// `target_not_available` answer that names packages, followed by
/// [`not_offered_line`] on a line of its own. [`with_advice`] then adds
/// the fixed sentence after both.
pub fn refusal_line(e: &pezate_ipc::ErrorBody) -> String {
    let line = format!(
        "executor refused: {} ({})",
        ident(&e.code),
        pezate_render::line(&e.detail)
    );
    let named = (e.code == TARGET_NOT_AVAILABLE_CODE)
        .then_some(e.not_offered.as_ref())
        .flatten()
        .and_then(not_offered_line);
    match named {
        Some(n) => format!("{line}\n{n}"),
        None => line,
    }
}

/// The refusal code of a procedure past its expiry.
pub const EXPIRED_CODE: &str = "expired";

/// The sentence after `expired`; `{time}` is the procedure's expiry.
pub const EXPIRED: &str = "This plan expired at {time}, so it can no longer be approved; plans \
     expire so that an old plan is not applied to a host that has changed since. pezate makes \
     a new plan at a later collection if an update is still needed.";

/// The refusal code of `pezate approve --dangerous` for a plan not
/// waiting for its second approval.
pub const NOT_AWAITING_SECOND_CODE: &str = "not_awaiting_second";

/// The sentence after `not_awaiting_second`: the order of the two
/// approvals; `{plan_id}` is the plan.
pub const NOT_AWAITING_SECOND: &str =
    "Run pezate approve {plan_id} first; --dangerous is the second approval, after it.";

/// The key and English text of each sentence.
pub const KEYED: &[(&str, &str)] = &[
    ("refusal.target_not_available", TARGET_NOT_AVAILABLE),
    ("refusal.not_offered", NOT_OFFERED),
    ("refusal.expired", EXPIRED),
    ("refusal.not_awaiting_second", NOT_AWAITING_SECOND),
];

/// The ASCII texts each translation keeps as they are.
pub const VERBATIM: &[&str] = &[
    "pezate reject {plan_id} --reason <text>",
    "apt",
    "pezate approve {plan_id}",
    "--dangerous",
];

/// Whether `e` is the executor's refusal with `code`, as the command
/// gives it (`executor refused: <code> (<detail>)`).
fn is_refusal(e: &str, code: &str) -> bool {
    e.strip_prefix("executor refused: ")
        .and_then(|r| r.strip_prefix(code))
        .is_some_and(|r| r.is_empty() || r.starts_with(" ("))
}

/// `e` followed by the fixed sentence of its code for `plan_id`, when
/// there is one; `e` as it is otherwise. `expires_at` gives the
/// procedure's expiry (asked only for `expired`).
pub fn with_advice(e: String, plan_id: &str, expires_at: &dyn Fn() -> Option<String>) -> String {
    if is_refusal(&e, TARGET_NOT_AVAILABLE_CODE) {
        let s = pezate_i18n::subst(TARGET_NOT_AVAILABLE, &[("plan_id", &ident(plan_id))]);
        return format!("{e}\n{s}");
    }
    if is_refusal(&e, EXPIRED_CODE) {
        let time = expires_at()
            .filter(|t| pezate_ipc::utc::parse(t).is_some())
            .map_or_else(
                || pezate_render::heading::TIME_UNREADABLE.to_string(),
                |t| ident(&t),
            );
        let s = pezate_i18n::subst(EXPIRED, &[("time", &time)]);
        return format!("{e}\n{s}");
    }
    if is_refusal(&e, NOT_AWAITING_SECOND_CODE) {
        let s = pezate_i18n::subst(NOT_AWAITING_SECOND, &[("plan_id", &ident(plan_id))]);
        return format!("{e}\n{s}");
    }
    e
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use pezate_i18n::Lang;

    const TRANSLATED: [Lang; 6] = [Lang::Zh, Lang::Fr, Lang::De, Lang::Es, Lang::Ja, Lang::Ko];

    #[test]
    fn every_language_has_exactly_the_refusal_keys() {
        let errors = pezate_i18n::check_keyed("refusal.", KEYED, VERBATIM);
        assert!(errors.is_empty(), "{errors:#?}");
    }

    /// The sentence follows the refusal line, with the real plan id.
    #[test]
    fn target_not_available_is_explained_with_the_plan_id() {
        let e = "executor refused: target_not_available (refused by the executor)".to_string();
        let t = with_advice(e.clone(), "pp-7", &|| None);
        assert_eq!(
            t,
            format!(
                "{e}\nThe version this plan updates to is no longer offered by apt on this \
                 host (for example, a repository was removed or changed), so the plan cannot \
                 be applied. pezate makes a new plan at a later collection if an update is \
                 still needed; you can reject this one with pezate reject pp-7 --reason <text>."
            )
        );
        assert!(t.is_ascii());
        // The plan id is escaped like every value.
        assert!(!with_advice(e.clone(), "pp-7\u{1b}[2J", &|| None).contains('\u{1b}'));
        // Other refusals, and a longer code, are left as they are.
        for other in [
            "executor refused: target_not_availablex (x)",
            "cannot connect to the executor",
        ] {
            assert_eq!(with_advice(other.to_string(), "pp-7", &|| None), other);
        }
        assert_eq!(
            with_advice(
                "executor refused: target_not_available".into(),
                "pp-1",
                &|| None
            )
            .lines()
            .count(),
            2
        );
    }

    fn answer(packages: &[(&str, &str)], more: u32) -> pezate_ipc::ErrorBody {
        pezate_ipc::ErrorBody {
            code: TARGET_NOT_AVAILABLE_CODE.into(),
            detail: "refused by the executor".into(),
            not_offered: Some(pezate_ipc::NotOffered {
                packages: packages
                    .iter()
                    .zip(1u32..)
                    .map(|((name, version), step)| pezate_ipc::NotOfferedPackage {
                        step,
                        name: (*name).into(),
                        version: (*version).into(),
                    })
                    .collect(),
                more,
            }),
        }
    }

    /// The packages come between the refusal line and the sentence.
    #[test]
    fn the_packages_not_offered_are_named_before_the_sentence() {
        let refused = "executor refused: target_not_available (refused by the executor)";
        let e = refusal_line(&answer(&[("libfoo", "1.2-3"), ("bar", "1:2.0~rc1+b1")], 0));
        assert_eq!(
            e,
            format!("{refused}\nNot offered by apt on this host: libfoo 1.2-3, bar 1:2.0~rc1+b1")
        );
        let t = with_advice(e.clone(), "pp-7", &|| None);
        let lines: Vec<&str> = t.lines().collect();
        assert_eq!(lines.len(), 3, "{t}");
        assert_eq!(lines[0], refused);
        assert_eq!(
            lines[1],
            "Not offered by apt on this host: libfoo 1.2-3, bar 1:2.0~rc1+b1"
        );
        assert!(lines[2].starts_with("The version this plan updates to is no longer offered"));
        assert!(lines[2].ends_with("pezate reject pp-7 --reason <text>."));
        // An answer without the field (an older executor), or one that
        // names none: the refusal line alone, as before.
        let mut old = answer(&[], 0);
        assert_eq!(refusal_line(&old), refused);
        old.not_offered = None;
        assert_eq!(refusal_line(&old), refused);
        // Another code never gets the line, whatever the answer holds.
        let mut other = answer(&[("libfoo", "1.2-3")], 0);
        other.code = "expired".into();
        assert_eq!(
            refusal_line(&other),
            "executor refused: expired (refused by the executor)"
        );
    }

    /// At most five are shown; the others are counted.
    #[test]
    fn more_than_five_packages_end_with_the_count_of_the_others() {
        let seven: Vec<(String, &str)> = (0..7).map(|i| (format!("pkg{i}"), "2.0")).collect();
        let seven: Vec<(&str, &str)> = seven.iter().map(|(n, v)| (n.as_str(), *v)).collect();
        // As the executor sends it: five and a count.
        let n = answer(&seven[..5], 2).not_offered.unwrap();
        assert_eq!(
            not_offered_line(&n).unwrap(),
            "Not offered by apt on this host: pkg0 2.0, pkg1 2.0, pkg2 2.0, pkg3 2.0, pkg4 2.0 \
             and 2 more"
        );
        // An answer that holds more than five is still cut to five.
        let n = answer(&seven, 0).not_offered.unwrap();
        assert!(not_offered_line(&n)
            .unwrap()
            .ends_with("pkg4 2.0 and 2 more"));
        // Exactly five: no count.
        let n = answer(&seven[..5], 0).not_offered.unwrap();
        assert!(not_offered_line(&n).unwrap().ends_with("pkg4 2.0"));
    }

    /// A name or version that is not one by its form is never printed.
    #[test]
    fn odd_names_are_counted_and_not_printed() {
        let n = answer(
            &[
                ("libfoo", "1.2-3"),
                ("evil\u{1b}[2J", "1.0"),
                ("two words", "1.0"),
                ("bar", "1.0\nexecutor refused: x"),
            ],
            0,
        )
        .not_offered
        .unwrap();
        let line = not_offered_line(&n).unwrap();
        assert_eq!(
            line,
            "Not offered by apt on this host: libfoo 1.2-3 and 3 more"
        );
        assert!(line.is_ascii());
        let none = answer(&[("evil\u{1b}[2J", "1.0")], 0).not_offered.unwrap();
        assert_eq!(not_offered_line(&none), None);
    }

    /// `expired`: the sentence with the expiry, as status gives it.
    #[test]
    fn expired_is_explained_with_the_expiry() {
        let e = "executor refused: expired (refused by the executor)".to_string();
        let t = with_advice(e.clone(), "pp-7", &|| Some("2026-12-18T03:00:00Z".into()));
        assert_eq!(
            t,
            format!(
                "{e}\nThis plan expired at 2026-12-18T03:00:00Z, so it can no longer be \
                 approved; plans expire so that an old plan is not applied to a host that has \
                 changed since. pezate makes a new plan at a later collection if an update is \
                 still needed."
            )
        );
        for unknown in [None, Some("yesterday".to_string())] {
            let t = with_advice(e.clone(), "pp-7", &|| unknown.clone());
            assert!(t.contains("expired at (unreadable), so"), "{t}");
        }
        // Asked only for `expired`.
        let other = "executor refused: expiredx (x)";
        let asked = std::cell::Cell::new(false);
        let f = || {
            asked.set(true);
            None
        };
        assert_eq!(with_advice(other.into(), "pp-7", &f), other);
        assert!(!asked.get());
    }

    /// `not_awaiting_second`: the order of the two approvals, with the
    /// real plan id, on the line after the refusal.
    #[test]
    fn not_awaiting_second_tells_the_order_of_the_approvals() {
        let e = "executor refused: not_awaiting_second (refused by the executor)".to_string();
        let t = with_advice(e.clone(), "pp-7", &|| None);
        assert_eq!(
            t,
            format!(
                "{e}\nRun pezate approve pp-7 first; --dangerous is the second approval, \
                 after it."
            )
        );
        assert!(!with_advice(e, "pp-7\u{1b}[2J", &|| None).contains('\u{1b}'));
        let other = "executor refused: not_awaiting_secondx (x)";
        assert_eq!(with_advice(other.into(), "pp-7", &|| None), other);
        for lang in TRANSLATED {
            let l = pezate_i18n::subst(NOT_AWAITING_SECOND, &[("plan_id", "pp-7")]);
            let t = pezate_i18n::tr_line(lang, KEYED, &l);
            assert_ne!(t, l, "{lang:?}");
            assert!(t.contains("pezate approve pp-7"), "{lang:?}: {t}");
            assert!(t.contains("--dangerous"), "{lang:?}: {t}");
        }
    }

    /// Every sentence is translated and keeps the command.
    #[test]
    fn every_sentence_is_translated() {
        let line = pezate_i18n::subst(TARGET_NOT_AVAILABLE, &[("plan_id", "pp-7")]);
        for lang in TRANSLATED {
            let t = pezate_i18n::tr_line(lang, KEYED, &line);
            assert_ne!(t, line, "{lang:?}");
            assert!(
                t.contains("pezate reject pp-7 --reason <text>"),
                "{lang:?}: {t}"
            );
            let l = pezate_i18n::subst(EXPIRED, &[("time", "2026-12-18T03:00:00Z")]);
            let t = pezate_i18n::tr_line(lang, KEYED, &l);
            assert_ne!(t, l, "{lang:?}");
            assert!(t.contains("2026-12-18T03:00:00Z"), "{lang:?}: {t}");
            let l = pezate_i18n::subst(NOT_OFFERED, &[("packages", "libfoo 1.2-3, bar 2.0")]);
            let t = pezate_i18n::tr_line(lang, KEYED, &l);
            assert_ne!(t, l, "{lang:?}");
            assert!(t.ends_with("libfoo 1.2-3, bar 2.0"), "{lang:?}: {t}");
        }
    }
}

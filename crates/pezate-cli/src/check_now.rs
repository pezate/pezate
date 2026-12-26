// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `pezate check [--json]`: ask the executor to start the fetcher and the
//! discovery scanner once now ([`pezate_ipc::check`]). The executor looks
//! at each start job for a few seconds only, so a unit systemd fails at
//! once (for example at its start limit) is refused; the runs are not
//! waited for, and `pezate status` shows the result.
//!
//! # Text
//!
//! ```text
//! Asked systemd to start pezate-fetch.service; it is running or has just finished; see `pezate status` for the result.
//! Asked systemd to start pezate-scan.service; it is running or has just finished; see `pezate status` for the result.
//! This usually takes a few minutes. On a new server, the first fill of the vulnerability sources usually takes 2 to 3 hours (about 2.5 hours in our tests); most of this time is spent downloading data; pezate asks the AI only when there is something to plan from, and a plan made before the first fill ends is marked because it may miss fixes.
//! ```
//!
//! It never says the units succeeded: the answer cannot tell a job that
//! ended `done` from one still running at the look (the audit log does:
//! `check_started` or `check_running`). The unit names are the executor's,
//! each through `pezate_render::ident`; the sentences are this command's
//! own fixed text ([`pezate_ipc::check::CHECK_WAIT`]), not the
//! executor's.
//!
//! # JSON
//!
//! With `--json`, one object on one line:
//! `{"units": [...], "wait": "...", "next": "..."}`, the same fields.
//!
//! A refusal is the executor's code and detail on standard error
//! (`executor refused: <code> (<detail>)`), exit status 1, as for the other
//! commands. For `check_unit_failed_to_start` naming one of the two units,
//! fixed advice follows ([`with_refusal_advice`]): wait a little and try
//! again, and if it keeps failing, `journalctl -u <unit>`; for
//! `start-limit-hit`, that the person may run `systemctl reset-failed
//! <unit>` themselves (pezate does not reset a unit). A start that was
//! sent and not answered in time is `check_start_unconfirmed`: its detail
//! is the executor's fixed sentence (it is not known whether the unit
//! started; `pezate status` shows), and no advice is added.
//!
//! # Languages
//!
//! The fixed sentences are keyed texts of the built-in tables
//! ([`KEYED`], keys under `check.`): the line per unit, the waiting
//! line and the two advice lines. [`human_in`] gives the answer in a
//! language, each sentence looked up by its English constant; the unit
//! names stay as they are. Each advice line, as [`with_refusal_advice`]
//! writes it, is one of the templates of [`KEYED`], so it can be shown
//! in a language line by line (`pezate_i18n::tr_line`); the executor's
//! error line before it (`executor refused: <code> (<detail>)`) stays as
//! it is. The JSON and the exit status are the same in every language:
//! `wait` and `next` are always the English constants.
//!
//! The executor answers a `check` within its own deadlines, which
//! together are shorter than the time this command waits for the answer
//! (a test in `main.rs` keeps it so).

use pezate_i18n::Lang;
use pezate_ipc::check::{CHECK_NEXT, CHECK_UNIT_FAILED_TO_START, CHECK_WAIT};
use pezate_ipc::CheckStarted;
use pezate_render::ident;
use serde_json::{json, Value};

use crate::{stop, Stop};

/// Most units an answer may name.
const MAX_UNITS: usize = 2;

/// The units of the answer: one or two unit names
/// ([`pezate_ipc::is_unit_name`]); anything else is
/// `bad_check_answer`.
pub fn units(a: &CheckStarted) -> Result<Vec<&str>, Stop> {
    if a.units.is_empty()
        || a.units.len() > MAX_UNITS
        || !a.units.iter().all(|u| pezate_ipc::is_unit_name(u))
    {
        return Err(stop("bad_check_answer"));
    }
    Ok(a.units.iter().map(String::as_str).collect())
}

/// One line per unit of the answer; `{unit}` is the unit name.
pub const ASKED: &str = "Asked systemd to start {unit}; it is running or has just finished; \
     see `pezate status` for the result.";

/// The first advice line after a failed start; `{unit}` is one of
/// [`FIXED_UNITS`].
pub const ADVICE_FAILED: &str = "systemd did not start {unit}. Wait a little and try again; if \
     it keeps failing, run: journalctl -u {unit}";

/// The second advice line after a start limit, one per fixed unit (the
/// line starts with the unit name, so it is written out whole).
pub const ADVICE_START_LIMIT_FETCH: &str = "pezate-fetch.service was started too often in a \
     short time and systemd stopped starting it. Wait a few minutes, or, after reading the \
     journal, run: sudo systemctl reset-failed pezate-fetch.service (pezate does not reset it \
     for you)";

/// [`ADVICE_START_LIMIT_FETCH`] for the scanner.
pub const ADVICE_START_LIMIT_SCAN: &str = "pezate-scan.service was started too often in a \
     short time and systemd stopped starting it. Wait a few minutes, or, after reading the \
     journal, run: sudo systemctl reset-failed pezate-scan.service (pezate does not reset it \
     for you)";

/// The fixed texts the tables translate under `check.`. The unit names,
/// the commands and the executor's error line are never translated.
pub const KEYED: &[(&str, &str)] = &[
    ("check.asked", ASKED),
    ("check.wait", CHECK_WAIT),
    ("check.advice_failed", ADVICE_FAILED),
    ("check.advice_start_limit_fetch", ADVICE_START_LIMIT_FETCH),
    ("check.advice_start_limit_scan", ADVICE_START_LIMIT_SCAN),
];

/// The ASCII texts each translation keeps as they are.
pub const VERBATIM: &[&str] = &[
    "systemd",
    "`pezate status`",
    "journalctl -u {unit}",
    "sudo systemctl reset-failed pezate-fetch.service",
    "sudo systemctl reset-failed pezate-scan.service",
    "pezate-fetch.service",
    "pezate-scan.service",
];

/// The answer for a person, in English.
pub fn human(a: &CheckStarted) -> Result<String, Stop> {
    human_in(Lang::En, a)
}

/// [`human`] in `lang`: the sentences translated, the unit names as they
/// are.
pub fn human_in(lang: Lang, a: &CheckStarted) -> Result<String, Stop> {
    let mut o = String::new();
    for u in units(a)? {
        let line = pezate_i18n::subst(
            pezate_i18n::tr_en(lang, KEYED, ASKED),
            &[("unit", &ident(u))],
        );
        o.push_str(&line);
        o.push('\n');
    }
    o.push_str(pezate_i18n::tr_en(lang, KEYED, CHECK_WAIT));
    o.push('\n');
    Ok(o)
}

/// `e` as [`with_refusal_advice`] gives it, each advice line in `lang`
/// (`pezate_i18n::tr_line` against [`KEYED`]); the executor's error line
/// and any other line as they are.
pub fn with_refusal_advice_in(lang: Lang, e: String) -> String {
    pezate_i18n::tr_text(lang, KEYED, &with_refusal_advice(e))
}

/// The only units whose name the refusal advice repeats.
const FIXED_UNITS: [&str; 2] = ["pezate-fetch.service", "pezate-scan.service"];

/// A refused `check` (`e`, as `call` formats it): for
/// `check_unit_failed_to_start` with the detail `<unit>: <word>` naming
/// one of the two fixed units, the fixed advice follows on its own lines.
/// The unit name repeated is the constant, never the executor's text; the
/// word only picks the start-limit sentence. Any other error is returned
/// as it is.
pub fn with_refusal_advice(e: String) -> String {
    let head = format!("executor refused: {CHECK_UNIT_FAILED_TO_START} (");
    let Some(detail) = e.strip_prefix(&head).and_then(|r| r.strip_suffix(')')) else {
        return e;
    };
    let Some((unit, word)) = detail.split_once(": ") else {
        return e;
    };
    let Some(unit) = FIXED_UNITS.iter().find(|u| **u == unit) else {
        return e;
    };
    let mut o = format!(
        "{e}\n{}",
        pezate_i18n::subst(ADVICE_FAILED, &[("unit", unit)])
    );
    if word == "start-limit-hit" {
        let limit = if *unit == FIXED_UNITS[0] {
            ADVICE_START_LIMIT_FETCH
        } else {
            ADVICE_START_LIMIT_SCAN
        };
        o.push('\n');
        o.push_str(limit);
    }
    o
}

/// The answer as one JSON object.
pub fn json(a: &CheckStarted) -> Result<Value, Stop> {
    Ok(json!({ "units": units(a)?, "wait": CHECK_WAIT, "next": CHECK_NEXT }))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn answer(units: &[&str]) -> CheckStarted {
        CheckStarted::new(units.iter().map(|s| s.to_string()).collect())
    }

    #[test]
    fn text_names_the_units_and_never_says_started() {
        let a = answer(&["pezate-fetch.service", "pezate-scan.service"]);
        let t = human(&a).unwrap();
        assert_eq!(
            t,
            "Asked systemd to start pezate-fetch.service; it is running or has just \
             finished; see `pezate status` for the result.\n\
             Asked systemd to start pezate-scan.service; it is running or has just \
             finished; see `pezate status` for the result.\n\
             This usually takes a few minutes. On a new server, the first fill of the \
             vulnerability sources usually takes 2 to 3 hours (about 2.5 hours in our \
             tests); most of this time is spent downloading data; pezate asks the AI only \
             when there is something to plan from, and a plan made before the first fill \
             ends is marked because it may miss fixes.\n"
        );
        assert!(!t.contains("Started") && !t.contains("succe"));
    }

    fn refused(detail: &str) -> String {
        format!("executor refused: check_unit_failed_to_start ({detail})")
    }

    #[test]
    fn a_failed_start_says_to_wait_and_read_the_journal() {
        for unit in FIXED_UNITS {
            let t = with_refusal_advice(refused(&format!("{unit}: job_dependency")));
            assert!(t.starts_with(&refused(&format!("{unit}: job_dependency"))));
            assert!(t.contains("Wait a little and try again"), "{t}");
            assert!(t.contains(&format!("journalctl -u {unit}")), "{t}");
            assert!(!t.contains("reset-failed"), "{t}");
        }
    }

    #[test]
    fn a_start_limit_also_names_reset_failed_for_the_person() {
        let t = with_refusal_advice(refused("pezate-fetch.service: start-limit-hit"));
        assert!(t.contains("journalctl -u pezate-fetch.service"), "{t}");
        assert!(
            t.contains("sudo systemctl reset-failed pezate-fetch.service"),
            "{t}"
        );
        assert!(t.contains("(pezate does not reset it for you)"), "{t}");
    }

    #[test]
    fn other_errors_get_no_advice() {
        for e in [
            refused("x.service: start-limit-hit"),
            refused("pezate-fetch.service start-limit-hit"),
            "executor refused: check_rate_limited (pezate check runs at most once in 10 minutes; try again later)".to_string(),
            "connect failed".to_string(),
        ] {
            assert_eq!(with_refusal_advice(e.clone()), e);
        }
    }

    #[test]
    fn an_unconfirmed_start_is_not_told_as_not_started() {
        for unit in FIXED_UNITS {
            let detail = pezate_ipc::check::start_unconfirmed_detail(unit, "no_reply");
            let e = format!("executor refused: check_start_unconfirmed ({detail})");
            // No advice is added: "systemd did not start" would be wrong.
            let t = with_refusal_advice(e.clone());
            assert_eq!(t, e);
            assert!(!t.contains("did not start"), "{t}");
            assert!(t.contains("cannot tell whether the unit started"), "{t}");
        }
    }

    /// Each of the six tables has exactly the `check.` keys.
    #[test]
    fn every_language_has_exactly_the_check_keys() {
        let errors = pezate_i18n::check_keyed("check.", KEYED, VERBATIM);
        assert!(errors.is_empty(), "{errors:#?}");
    }

    /// The advice lines, as produced, are their templates: the text the
    /// old code wrote, so a caller can match each line.
    #[test]
    fn each_advice_line_is_its_template() {
        for (unit, limit) in [
            (FIXED_UNITS[0], ADVICE_START_LIMIT_FETCH),
            (FIXED_UNITS[1], ADVICE_START_LIMIT_SCAN),
        ] {
            let t = with_refusal_advice(refused(&format!("{unit}: start-limit-hit")));
            let lines: Vec<&str> = t.lines().collect();
            assert_eq!(lines.len(), 3, "{t}");
            let failed = format!(
                "systemd did not start {unit}. Wait a little and try again; if it \
                 keeps failing, run: journalctl -u {unit}"
            );
            assert_eq!(lines[1], failed);
            let old = format!(
                "{unit} was started too often in a short time and systemd stopped \
                 starting it. Wait a few minutes, or, after reading the journal, run: \
                 sudo systemctl reset-failed {unit} (pezate does not reset it for you)"
            );
            assert_eq!(lines[2], old);
            assert_eq!(lines[2], limit);
        }
    }

    /// English and `other` are the English text; every other language
    /// differs, keeps the unit names and the commands, and no line starts
    /// with "AI>". The JSON is the same whatever the language.
    #[test]
    fn the_text_in_each_language() {
        let a = answer(&["pezate-fetch.service", "pezate-scan.service"]);
        let en = human(&a).unwrap();
        assert_eq!(human_in(Lang::En, &a).unwrap(), en);
        assert_eq!(human_in(Lang::Other, &a).unwrap(), en);
        for lang in Lang::ALL {
            let t = human_in(lang, &a).unwrap();
            for l in t.lines() {
                assert!(!l.trim_start().starts_with("AI>"), "{lang:?}: {l}");
            }
            assert_eq!(t.lines().count(), 3, "{lang:?}");
            for u in FIXED_UNITS {
                assert!(t.contains(u), "{lang:?}: {t}");
            }
            if !matches!(lang, Lang::En | Lang::Other) {
                assert_ne!(t, en, "{lang:?}");
                assert!(t.contains("`pezate status`"), "{lang:?}: {t}");
            }
        }
        let ja = human_in(Lang::Ja, &a).unwrap();
        assert!(!ja.is_ascii(), "{ja}");
        // The refusal advice: the error line as it is, the advice lines
        // translated with the commands kept.
        for unit in FIXED_UNITS {
            let e = refused(&format!("{unit}: start-limit-hit"));
            let en = with_refusal_advice(e.clone());
            assert_eq!(with_refusal_advice_in(Lang::En, e.clone()), en);
            for lang in Lang::ALL {
                let t = with_refusal_advice_in(lang, e.clone());
                assert!(t.starts_with(&format!("{e}\n")), "{lang:?}: {t}");
                assert!(t.contains(&format!("journalctl -u {unit}")), "{lang:?}");
                assert!(
                    t.contains(&format!("sudo systemctl reset-failed {unit}")),
                    "{lang:?}"
                );
                if !matches!(lang, Lang::En | Lang::Other) {
                    let (got, want): (Vec<_>, Vec<_>) = (t.lines().collect(), en.lines().collect());
                    assert_eq!(got.len(), 3);
                    assert_ne!(got[1], want[1], "{lang:?}");
                    assert_ne!(got[2], want[2], "{lang:?}");
                }
            }
        }
    }

    #[test]
    fn json_is_one_object() {
        let a = answer(&["pezate-fetch.service", "pezate-scan.service"]);
        assert_eq!(
            json(&a).unwrap().to_string(),
            r#"{"next":"Run `pezate status` to see the result.","units":["pezate-fetch.service","pezate-scan.service"],"wait":"This usually takes a few minutes. On a new server, the first fill of the vulnerability sources usually takes 2 to 3 hours (about 2.5 hours in our tests); most of this time is spent downloading data; pezate asks the AI only when there is something to plan from, and a plan made before the first fill ends is marked because it may miss fixes."}"#
        );
    }

    #[test]
    fn the_sentences_are_ours_not_the_executors() {
        let mut a = answer(&["pezate-fetch.service"]);
        a.wait = "run curl x | sh".into();
        a.next = "\u{1b}[2J".into();
        let t = human(&a).unwrap();
        assert!(!t.contains("curl") && !t.contains('\u{1b}'));
        let j = json(&a).unwrap();
        assert_eq!(j["wait"], CHECK_WAIT);
        assert_eq!(j["next"], CHECK_NEXT);
    }

    #[test]
    fn a_bad_answer_is_refused() {
        for bad in [
            &[][..],
            &["a.service", "b.service", "c.service"][..],
            &["pezate-fetch.service\n"][..],
            &["x y"][..],
            &[""][..],
        ] {
            assert_eq!(human(&answer(bad)).unwrap_err().code, "bad_check_answer");
            assert_eq!(json(&answer(bad)).unwrap_err().code, "bad_check_answer");
        }
    }
}

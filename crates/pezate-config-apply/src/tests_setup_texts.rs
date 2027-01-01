// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Tests of the root screen in the bundle's language
//! ([`crate::setup_texts`]), with the fake system of
//! `tests_from_setup.rs`.

use super::*;
use crate::setup_texts::{self as st, shown, KEYED};
use pezate_i18n::Lang;

const TRANSLATED: [Lang; 6] = [Lang::Zh, Lang::Fr, Lang::De, Lang::Es, Lang::Ja, Lang::Ko];

/// `PROPOSED` with the language `tag`.
fn proposed_in(tag: &str) -> String {
    PROPOSED.replace("language = \"en\"", &format!("language = \"{tag}\""))
}

/// A run with a person whom the setup registers and adds to the group,
/// in `tag`, with these answers.
fn run_in(tag: &str, answers: &[&str]) -> (Sys, Outcome) {
    run_in_at(tag, answers, None, true)
}

/// [`run_in`] on a terminal of `columns` columns; with `unwrapped`, the
/// sentences are not wrapped (each line of a language then stands for
/// the same line of English).
fn run_in_at(
    tag: &str,
    answers: &[&str],
    columns: Option<usize>,
    unwrapped: bool,
) -> (Sys, Outcome) {
    let env = approver_env(Some(CURRENT));
    let sys = approver_sys(&env, answers, frame(PUB1, "alice"));
    {
        let mut t = sys.term.borrow_mut();
        t.columns = columns;
        t.unwrapped = unwrapped;
    }
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), &proposed_in(tag), Some(KEY), tag),
    );
    (sys, o)
}

/// Lines of pezate's own that are not texts to translate: the diff's
/// change lines, the marked lines asked one at a time, the record of the
/// rules file, values and the commands to run by hand.
fn not_a_text(line: &str) -> bool {
    let t = line.trim_start();
    t.is_empty()
        || [
            "+ ",
            "- ",
            "~ ",
            "[",
            "rules sha256:",
            "rules-dir-owner: ",
            "sudo ",
            "pezate-config-apply: ",
        ]
        .iter()
        .any(|p| t.starts_with(p))
        || line.starts_with("  /")
}

/// Every line in English, as the code writes it, of the texts that a run
/// does not show in the fake system.
fn english_lines() -> Vec<String> {
    use pezate_config::{Declaration, ProtectionLevel};
    let mut v: Vec<String> = Vec::new();
    let levels = [
        ProtectionLevel::Pl0,
        ProtectionLevel::Pl1,
        ProtectionLevel::Pl2,
        ProtectionLevel::Pl3,
    ];
    for l in levels {
        v.push(level_note(l));
        v.extend(level_lines(
            Declaration::NotDeclared,
            Declaration::Declared(l),
        ));
        v.extend(level_lines(
            Declaration::Declared(l),
            Declaration::Declared(l),
        ));
    }
    v.extend(level_lines(
        Declaration::NotDeclared,
        Declaration::NotDeclared,
    ));
    v.extend(level_lines(Declaration::NotDeclared, Declaration::Invalid));
    v.push(diff_notice(false));
    v.push(diff_notice(true));
    for (code, _) in SETUP_CODES {
        if let Some(h) = setup_hint(code) {
            v.push(h.to_string());
        }
    }
    for code in [
        "too_many_marks",
        "config_changed_since_setup",
        "setup_busy",
        "declined",
    ] {
        v.push(setup_hint(code).unwrap().to_string());
    }
    v.extend(
        [
            RESTORE_BY_HAND[0],
            RESTORE_BY_HAND[2],
            NOTHING_WRITTEN_LINE,
            RESTORED_LINE,
            RESTORED_COPY_KEPT_LINE,
            RESTORE_FAILED_LINE,
            AUDIT_FAILED_NOT_SENT_LINE,
            DIFF_BACKUP_OFFER_HEADER,
            DIFF_BACKUP_OFFER_RISK,
            DIFF_BACKUP_OFFER_PROMPT,
            DIFF_BACKUP_OFFER_KEPT_LINE,
            UNCHANGED_LINE,
            UNCHANGED_PROMPT,
            KEY_REPLACE_LINE,
            FINAL_SCREEN[0],
            crate::setup_restart::RESTART_NOTE,
            crate::setup_restart::RESTART_FAILED_LINE,
            crate::setup_restart::FETCH_NOT_STARTED_LINE,
            crate::setup_snapper::CREATE_NOTE,
            crate::setup_snapper::CREATED_LINE,
            crate::setup_snapper::TIMELINE_BY_HAND,
            crate::approver::BY_HAND_LINE,
        ]
        .iter()
        .map(|s| s.to_string()),
    );
    v.extend(CONFIG_KEPT_BY_HAND.iter().map(|s| s.to_string()));
    v.extend(REMOVE_BY_HAND.iter().map(|s| s.to_string()));
    v.push(key_not_restored_line());
    v.extend(
        nothing_saved_lines(
            &Err(Error::new("declined")),
            Progress {
                approver: true,
                ..Progress::default()
            },
        )
        .iter()
        .map(|s| s.to_string()),
    );
    use crate::setup_snapper as sn;
    v.push(sn::allow_note("root alice"));
    v.push(sn::allow_note(sn::NEW_CONFIG_USERS));
    v.push(sn::allow_note("(none)"));
    v.push(sn::exists_line("root"));
    v.push(sn::already_line("root"));
    v.push(sn::other_form_line("root"));
    v.push(sn::added_line("root"));
    v.push(sn::kept_line("root"));
    v.push(format!(
        "{}{}",
        sn::NOT_SET_UP_START,
        "snapper is not installed."
    ));
    v
}

/// Each of the six tables has exactly the `apply.` keys, with the same
/// placeholders as English, the same answer hints, paths and commands,
/// and none starts with "AI>".
#[test]
fn every_language_has_exactly_the_apply_keys() {
    let errors = pezate_i18n::check_keyed("apply.", KEYED, st::VERBATIM);
    assert!(errors.is_empty(), "{errors:#?}");
}

/// The review's sentences are in Japanese only so far, with the
/// placeholders of English; looked up by key, so a template may start
/// with its value.
#[test]
fn the_review_s_sentences_are_translated_into_japanese() {
    let errors: Vec<String> = pezate_i18n::check_keyed_in(
        "review.",
        crate::setup_texts::REVIEW_KEYED,
        &["pezate.toml", "AI"],
        crate::setup_texts::REVIEW_LANGS,
    )
    .into_iter()
    .filter(|e| !e.contains("English template must start with text"))
    .collect();
    assert!(errors.is_empty(), "{errors:#?}");
}

/// The texts written from templates are the lines the code writes.
#[test]
fn every_line_is_translated_in_every_language() {
    let lines = english_lines();
    for line in &lines {
        assert_eq!(&shown(Lang::En, line), line);
        assert_eq!(&shown(Lang::Other, line), line);
    }
    for lang in TRANSLATED {
        for line in &lines {
            let t = shown(lang, line);
            assert_ne!(&t, line, "{lang:?}: not translated: {line}");
            assert!(!t.trim_start().starts_with("AI>"), "{lang:?}: {t}");
        }
    }
}

/// A whole run in each language: every line of pezate's own on the
/// terminal and on stdout is translated; the diff's lines, the marked
/// lines and the commands are as in English; nothing starts with "AI>".
#[test]
fn a_run_shows_every_fixed_line_translated() {
    let (en_sys, en) = run_in_at("en", &["y"; 32], None, true);
    assert!(en.result.is_ok(), "{:?}", en.result);
    let en_lines: Vec<String> = en_sys
        .shown()
        .lines()
        .chain(en.out.lines())
        .map(str::to_string)
        .collect();
    for tag in ["zh", "fr", "de", "es", "ja", "ko"] {
        let (sys, o) = run_in_at(tag, &["y"; 32], None, true);
        assert!(o.result.is_ok(), "{tag}: {:?}", o.result);
        let lines: Vec<String> = sys
            .shown()
            .lines()
            .chain(o.out.lines())
            // The one change English does not have: ai.language.
            .filter(|l| !l.starts_with("+ ai.language ") && !l.starts_with("~ ai.language "))
            .map(str::to_string)
            .collect();
        assert_eq!(lines.len(), en_lines.len(), "{tag}");
        for (t, e) in lines.iter().zip(&en_lines) {
            assert!(!t.trim_start().starts_with("AI>"), "{tag}: {t}");
            if not_a_text(e) {
                // `wrote <path>` and the diff are the same but for the
                // words around the path.
                if !e.starts_with("wrote ") {
                    assert_eq!(t, e, "{tag}");
                }
            } else if tag != "ja" && e.starts_with("pezate now asks about ") {
                // The count line holds the English text outside
                // Japanese until it is translated.
                assert_eq!(t, e, "{tag}");
            } else {
                assert_ne!(t, e, "{tag}: not translated");
            }
        }
    }
}

/// Only a lowercase `y` approves, in every language: "Y", "yes" and the
/// words for yes of each language are declined at the first question,
/// and at the whole change.
#[test]
fn only_lowercase_y_approves_in_every_language() {
    let marks = {
        let (sys, o) = run_in("en", &["y"; 32]);
        assert!(o.result.is_ok());
        sys.asked() - 1
    };
    for tag in ["en", "zh", "fr", "de", "es", "ja", "ko"] {
        for word in [
            "Y",
            "yes",
            "Yes",
            "YES",
            "\u{662f}",
            "oui",
            "ja",
            "s\u{ed}",
            "si",
            "\u{306f}\u{3044}",
            "\u{c608}",
            " y",
            "y ",
        ] {
            // At the first marked line.
            let (_, o) = run_in(tag, &[word]);
            assert_eq!(code(&o), "declined", "{tag} {word:?}");
            // At the whole change, after a y for every marked line.
            let mut answers = vec!["y"; marks];
            answers.push(word);
            let (_, o) = run_in(tag, &answers);
            assert_eq!(code(&o), "declined", "{tag} {word:?}");
            assert!(!o.progress.began);
        }
        let (_, o) = run_in(tag, &["y"; 32]);
        assert!(o.result.is_ok(), "{tag}: {:?}", o.result);
    }
}

/// The offer of the diff backup reads `y` only too, through the
/// translated terminal.
#[test]
fn the_offer_takes_only_a_lowercase_y_in_every_language() {
    for lang in TRANSLATED {
        for (answer, took) in [
            ("y", true),
            ("Y", false),
            ("yes", false),
            ("\u{306f}\u{3044}", false),
        ] {
            let sys = Sys::new(&[answer]);
            let mut term = st::Translated::new(sys.terminal().unwrap(), lang);
            assert_eq!(ask_offer(&mut term, "~ snapshot.backend").unwrap(), took);
            let shown = sys.shown();
            assert!(!shown.contains(DIFF_BACKUP_OFFER_PROMPT), "{lang:?}");
            assert!(shown.contains("\n~ snapshot.backend\n"));
        }
    }
}

/// Lines written in pieces come out whole and translated, and a piece
/// with no end of line is written as it is.
#[test]
fn stdout_is_translated_by_whole_lines() {
    let mut buf = Vec::new();
    {
        let mut w = st::Lines::new(&mut buf, Lang::Ja);
        let (a, b) = DECLINED_LINE.split_at(5);
        write!(w, "{a}").unwrap();
        write!(w, "{b}\n+ x\nwrote /a/b\nend").unwrap();
    }
    let text = String::from_utf8(buf).unwrap();
    let want = format!(
        "{}\n+ x\n{}\nend",
        shown(Lang::Ja, DECLINED_LINE),
        shown(Lang::Ja, "wrote /a/b")
    );
    assert_eq!(text, want);
    assert_ne!(shown(Lang::Ja, DECLINED_LINE), DECLINED_LINE);
}

/// The language is the bundle's, one of the closed list.
#[test]
fn the_language_is_the_bundles() {
    for l in pezate_config::Language::ALL {
        let lang = st::lang_of(l);
        if l == pezate_config::Language::Other {
            assert_eq!(lang, Lang::Other);
        } else {
            assert_eq!(lang.tag(), l.tag());
        }
    }
}

/// Whether `line` is a word alone (a command, a path, a code) that is
/// never broken and may be wider than the wrap width.
fn alone(line: &str) -> bool {
    let body = line.trim();
    !body.contains(' ') || st::KEEP_WHOLE.contains(&body)
}

/// The review screen in every language and at every width: no line of
/// pezate's own sentences is wider than the wrap width (72 columns, or
/// the terminal's when it is narrower, at least 40), only a word alone
/// and the diff's and the marked lines may be; never two empty lines in
/// a row; each question is the last thing on the screen when it is read,
/// alone after an empty line.
#[test]
fn the_review_screen_is_wrapped_and_laid_out_in_every_language() {
    // `other` shows the English texts (and its bundle needs a language
    // name).
    for lang in Lang::ALL.into_iter().filter(|l| *l != Lang::Other) {
        let tag = lang.tag();
        for columns in [None, Some(80), Some(60), Some(40), Some(20)] {
            let width = pezate_i18n::wrap_width(columns);
            let (sys, o) = run_in_at(tag, &["y"; 32], columns, false);
            assert!(o.result.is_ok(), "{tag}: {:?}", o.result);
            let text = sys.shown();
            for l in text.split('\n') {
                let l = l.trim_end_matches(' ');
                assert!(
                    pezate_i18n::width(l) <= width || alone(l) || not_a_text(l),
                    "{tag} {width}: {l}\n{text}"
                );
            }
            // The screen as the person sees it: the terminal echoes the
            // Enter that answers each question (the fake does not).
            let reads = sys.term.borrow().reads.clone();
            assert!(!reads.is_empty());
            let mut seen = String::new();
            let mut asked = Vec::new();
            let mut from = 0;
            for at in &reads {
                seen.push_str(&text[from..*at]);
                asked.push(seen.len());
                seen.push('\n');
                from = *at;
            }
            seen.push_str(&text[from..]);
            assert!(!seen.contains("\n\n\n"), "{tag}\n{seen}");
            let questions: Vec<String> = [
                WHOLE_PROMPT,
                UNCHANGED_PROMPT,
                MARK_PROMPT,
                LEVEL_PROMPT,
                DIFF_BACKUP_OFFER_PROMPT,
            ]
            .iter()
            .map(|q| st::shown_wrapped(lang, q, width))
            .collect();
            for at in asked {
                let (_, last) = seen[..at].rsplit_once("\n\n").unwrap();
                assert!(
                    questions.iter().any(|q| q == last),
                    "{tag} {width}: {last:?}\n{seen}"
                );
            }
        }
    }
}

/// The review screen at 80 columns in English: the sentences wider than
/// 72 columns are wrapped, the diff's lines are not.
#[test]
fn the_review_screen_wraps_its_sentences_at_72_columns() {
    let (sys, o) = run_in_at("en", &["y"; 32], Some(80), false);
    assert!(o.result.is_ok(), "{:?}", o.result);
    let text = sys.shown();
    for l in text.lines() {
        assert!(pezate_i18n::width(l) <= 72 || not_a_text(l), "{l}");
    }
    assert!(
        text.contains("\nAI key: will be placed (not shown)\n"),
        "{text}"
    );
    // A note under a line keeps its indentation on each of its lines.
    assert!(
        text.contains(
            "\nProtection level: not declared, so pezate treats this server as\nProtect-2.\n    \
             pezate does not apply changes on this server until Protect-0 or\n    \
             Protect-1 is declared.\n"
        ),
        "{text}"
    );
    // The diff's lines are not wrapped.
    assert!(text.contains(
        "\n[7/9] + signers.d/alice.pub alice SHA256:RXm/ruZ0eTzRXKwi1AQEDynB0VgHQ2ac9KPSFdf/YnA \
         [APPROVER]\n"
    ));
    // The fake terminal does not echo the Enter of the answer before.
    assert!(text.ends_with(
        "[Y/n]: \nWrite this configuration, make the system changes above and restart the\n\
         executor? [Y/n]: "
    ));
}

/// The root screen in Japanese (printed with `--nocapture`).
#[test]
fn the_japanese_root_screen() {
    let (sys, o) = run_in("ja", &["y"; 32]);
    assert!(o.result.is_ok());
    println!("{}{}", sys.shown(), o.out);
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The dashboard in Japanese: every fixed text of the panes, the help,
//! an open plan and the Menu is shown from the tables, none is left in
//! English (but the values and the words that stay English in every
//! language), and on 80x24 every row fits and no text is cut.

use super::*;
use pezate_i18n::Lang;

/// Every `(key, English)` text of the dashboard and its screens.
fn all_keyed() -> Vec<(&'static str, &'static str)> {
    [
        KEYED,
        HELP_LINES,
        HELP_APPROVE,
        approve::KEYED,
        menu::KEYED,
        signed::KEYED,
        write_out::KEYED,
        words::KEYED,
    ]
    .concat()
}

/// The literal parts of `english` (between its placeholders) that a
/// screen in Japanese must not show: those with a word of at least three
/// lowercase letters that are not in the Japanese text too (the words
/// that stay English, such as `pezate status`, are in both).
fn english_parts(english: &str, japanese: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut rest = english;
    loop {
        let (part, next) = match rest.find('{') {
            Some(i) => (&rest[..i], rest[i..].find('}').map(|j| &rest[i + j + 1..])),
            None => (rest, None),
        };
        let part = part.trim();
        let word = part
            .split(|c: char| !c.is_ascii_lowercase())
            .any(|w| w.len() >= 3);
        if word && !japanese.contains(part) {
            parts.push(part.to_string());
        }
        match next {
            Some(n) => rest = n,
            None => break,
        }
    }
    parts
}

/// Each English text of the dashboard that `shown` still holds in
/// Japanese. A text that is a single word is only looked for as a
/// whole row or a title, so that a value (a state name, a unit result)
/// that happens to be the same word is not taken for it.
fn english_left(shown: &str) -> Vec<String> {
    let mut left = Vec::new();
    for (key, english) in all_keyed() {
        let ja = pezate_i18n::tr(Lang::Ja, key, english);
        for part in english_parts(english, ja) {
            let hit = if part.contains(' ') {
                shown.contains(&part)
            } else {
                shown.lines().any(|l| {
                    let l = l.trim_matches(|c| c == '|' || c == ' ' || c == '+' || c == '-');
                    l == part
                })
            };
            if hit {
                left.push(format!("{key}: {part}"));
            }
        }
    }
    left
}

/// Server values that make every line of the Server and Flow panes
/// appear: paused by a user, a plan rejected after its approval, a STOP
/// and a WARN code, a failed fetch, and the planner's notes.
fn busy_status() -> ExecStatus {
    let mut rejected = real_plan(ID_C, State::Rejected, "1 package: curl");
    rejected.was_approved = Some(true);
    rejected.rejected_by_uid = Some(1000);
    rejected.rejected_at = Some("2027-01-15T07:30:00Z".to_string());
    let mut s = status(
        vec![
            real_plan(ID_A, State::Pending, LONG_SUMMARY),
            real_plan(ID_B, State::AwaitingSecond, "1 package: openssl"),
            real_plan("pp-run", State::Running, "1 package: zlib1g"),
            rejected,
        ],
        &[
            pezate_ipc::warning::POLKIT_RULES_OUTDATED,
            "second_check_paused",
        ],
    );
    s.paused = true;
    s.paused_by_uid = Some(1000);
    s.paused_at = Some("2027-01-15T07:40:00Z".to_string());
    s
}

fn busy_local() -> Local {
    let mut l = quiet_local();
    l.units.fetch = Some(ran(Some(T0 - 3540), "exit-code"));
    l
}

/// A Japanese screen after `reads`, the language set before the first.
fn ja_app(reads: Vec<Result<ExecStatus, String>>, local: Local) -> App {
    let mut fake = Fake::new(reads.clone());
    fake.base = local;
    let mut app = App::new(Model::new());
    app.set_lang(Lang::Ja);
    for _ in 0..reads.len() {
        app.model.update(read(&mut fake), &fake);
        app.after_read();
    }
    app
}

/// Every row of `rows` is at most 80 columns, and there are 24.
fn fits(rows: &[Text]) {
    assert_eq!(rows.len(), 24, "{}", screen(rows));
    for r in rows {
        assert!(r.cols() <= 80, "{} cols: {}", r.cols(), r.as_str());
    }
}

/// `lines` wrapped to `width`: every row fits, and the rows hold every
/// character of the lines (only the spaces at a break may go).
fn not_cut(lines: &[Text], width: usize) {
    for l in lines {
        let rows = l.wrap(width);
        for r in &rows {
            assert!(r.cols() <= width, "{} > {width}: {}", r.cols(), r.as_str());
        }
        let joined: String = rows.iter().map(|r| r.as_str()).collect();
        let strip = |s: &str| s.chars().filter(|c| *c != ' ').collect::<String>();
        assert_eq!(strip(&joined), strip(l.as_str()));
    }
}

/// The widths of the two half panes on 80 columns (as `render_main`).
const LEFT: usize = (80 - 7) / 2;
const RIGHT: usize = 80 - 7 - LEFT;

#[test]
fn the_main_screen_in_japanese_has_no_english_text_and_fits_80x24() {
    let first = busy_status();
    let mut second = busy_status();
    second.plans[2].state = State::Verifying;
    second.warnings.push("collector_stale".to_string());
    let mut app = ja_app(vec![Ok(first), Ok(second)], busy_local());
    let (rows, _) = app.render(BIG, Some(T0));
    fits(&rows);
    let all = screen(&rows);
    let left = english_left(&all);
    assert!(left.is_empty(), "{left:#?}\n{all}");
    for title in [
        "\u{30b5}\u{30fc}\u{30d0}\u{30fc}",
        "\u{51e6}\u{7406}\u{306e}\u{6d41}\u{308c}",
        "\u{627f}\u{8a8d}\u{5f85}\u{3061}\u{ff08}2\u{ff09}",
        "\u{9069}\u{7528}\u{3068}\u{30ed}\u{30fc}\u{30eb}\u{30d0}\u{30c3}\u{30af}",
    ] {
        assert!(all.contains(title), "{title}\n{all}");
    }
    // The values and labels stay as they are.
    for v in [ID_A, "pp-run", "STOP", "WARN", "pending", "Protect-1"] {
        assert!(all.contains(v), "{v}\n{all}");
    }
    assert!(
        rows[23].as_str().starts_with(" q "),
        "{}",
        rows[23].as_str()
    );
    assert!(rows[23].as_str().contains("Enter"), "{}", rows[23].as_str());
    // The half panes: every line of the Server and the Flow panes is
    // wrapped inside its half, nothing cut.
    not_cut(&app.model.server_lines(), LEFT);
    not_cut(&app.model.flow_lines(), RIGHT);
    // Every part of the Server and Flow panes is English-free too, all
    // rows included (those the pane scrolls to).
    let panes: Vec<String> = app
        .model
        .server_lines()
        .iter()
        .chain(&app.model.flow_lines())
        .chain(&app.model.apply_lines())
        .chain(&app.model.event_lines())
        .map(|t| t.as_str().to_string())
        .collect();
    let panes = panes.join("\n");
    let left = english_left(&panes);
    assert!(left.is_empty(), "{left:#?}\n{panes}");
    assert!(panes.contains("(polkit_rules_outdated)"), "{panes}");
}

#[test]
fn a_failed_read_and_an_empty_server_are_japanese_and_fit() {
    // Before any good read.
    let mut app = ja_app(
        vec![Err("cannot connect to the executor".into())],
        Local::default(),
    );
    let (rows, _) = app.render(BIG, None);
    fits(&rows);
    let all = screen(&rows);
    assert!(english_left(&all).is_empty(), "{all}");
    // After a good read, then a failed one.
    let mut app = ja_app(
        vec![
            Ok(busy_status()),
            Err("cannot connect to the executor".into()),
        ],
        busy_local(),
    );
    let (rows, _) = app.render(BIG, Some(T0));
    fits(&rows);
    let all = screen(&rows);
    let left = english_left(&all);
    assert!(left.is_empty(), "{left:#?}\n{all}");
    assert!(all.contains("cannot connect to the executor"), "{all}");
    not_cut(&app.model.server_lines(), LEFT);
    // Nothing waits, nothing applied, no event.
    let mut quiet = ja_app(vec![Ok(status(vec![], &[]))], quiet_local());
    let (rows, _) = quiet.render(BIG, Some(T0));
    fits(&rows);
    let all = screen(&rows);
    let left = english_left(&all);
    assert!(left.is_empty(), "{left:#?}\n{all}");
    not_cut(&quiet.model.flow_lines(), RIGHT);
}

#[test]
fn the_help_an_open_plan_and_the_menu_are_japanese_and_fit() {
    for approvals in [false, true] {
        let mut app = ja_app(vec![Ok(busy_status())], busy_local());
        if approvals {
            app.allow_approvals();
        }
        // The help, read to its end.
        app.key(Key::Char('?'));
        let mut shown = String::new();
        for _ in 0..4 {
            let (rows, _) = app.render(BIG, None);
            fits(&rows);
            shown.push_str(&screen(&rows));
            app.key(Key::PageDown);
        }
        let left = english_left(&shown);
        assert!(left.is_empty(), "{left:#?}\n{shown}");
        for l in app.help_lines() {
            not_cut(&[Text::own(&l)], 76);
            // Each line is shown: its first characters start a row.
            let head: String = l.trim_start().chars().take(4).collect();
            assert!(shown.contains(&head), "{head}\n{shown}");
        }
        // An open plan of each kind.
        for id in [ID_A, ID_B, "pp-run"] {
            app.back_to_main();
            app.open(id.to_string());
            let (rows, _) = app.render(BIG, None);
            fits(&rows);
            let all = screen(&rows);
            let left = english_left(&all);
            assert!(left.is_empty(), "{left:#?}\n{all}");
        }
        // The Menu.
        app.back_to_main();
        app.open_menu();
        let (rows, _) = app.render(BIG, None);
        fits(&rows);
        let all = screen(&rows);
        let left = english_left(&all);
        assert!(left.is_empty(), "{left:#?}\n{all}");
    }
}

#[test]
fn events_of_the_screen_and_the_too_small_line_are_japanese() {
    let mut app = ja_app(vec![Ok(busy_status())], busy_local());
    for e in [
        approve::EV_APPROVED,
        approve::EV_REJECTED,
        signed::EV_ROLLBACK,
        signed::EV_ROLLBACK_REFUSED,
        signed::EV_KEPT,
    ] {
        app.after_decision(ID_A, approve::Outcome::Done { event: Some(e) });
    }
    let events: Vec<String> = app
        .model
        .event_lines()
        .iter()
        .map(|t| t.as_str().to_string())
        .collect();
    let events = events.join("\n");
    let left = english_left(&events);
    assert!(left.is_empty(), "{left:#?}\n{events}");
    assert_eq!(events.lines().count(), 5, "{events}");
    let (rows, _) = app.render(Size { cols: 60, rows: 20 }, None);
    let all = screen(&rows);
    assert!(english_left(&all).is_empty(), "{all}");
    assert!(all.contains("80"), "{all}");
    for r in &rows {
        assert!(r.cols() <= 60, "{}", r.as_str());
    }
}

#[test]
fn in_english_the_screen_is_as_before() {
    let mut app = ja_app(vec![Ok(busy_status())], busy_local());
    app.set_lang(Lang::En);
    let (rows, _) = app.render(BIG, Some(T0));
    let all = screen(&rows);
    for t in [
        T_SERVER,
        T_FLOW,
        "Waiting for approval (2)",
        T_APPLY,
        T_EVENTS,
    ] {
        assert!(all.contains(t), "{t}\n{all}");
    }
    assert!(rows[23].as_str().starts_with(&format!(" {KEYS_MAIN}")));
    for other in [
        Lang::Zh,
        Lang::Fr,
        Lang::De,
        Lang::Es,
        Lang::Ko,
        Lang::Other,
    ] {
        for (key, english) in all_keyed() {
            if KEYED
                .iter()
                .chain(HELP_LINES)
                .chain(HELP_APPROVE)
                .any(|(k, _)| *k == key)
            {
                assert_eq!(pezate_i18n::tr(other, key, english), english, "{key}");
            }
        }
    }
}

/// The texts of this module are in the six tables, checked as every
/// program's are; the Japanese differ from the English but for the
/// column name `ID` (not a key) and the texts that are the same words.
#[test]
fn the_new_texts_are_in_the_tables() {
    let keyed = all_keyed();
    let verbatim = [
        VERBATIM,
        approve::VERBATIM,
        menu::VERBATIM,
        signed::VERBATIM,
        write_out::VERBATIM,
    ]
    .concat();
    let errors = pezate_i18n::check_keyed("dash.", &keyed, &verbatim);
    assert!(errors.is_empty(), "{errors:#?}");
    for (key, english) in KEYED
        .iter()
        .chain(HELP_LINES)
        .chain(HELP_APPROVE)
        .chain(words::KEYED)
    {
        let ja = pezate_i18n::tr(Lang::Ja, key, "");
        assert!(!ja.is_empty() && ja != *english, "{key}");
    }
    // The keys themselves and the labels are not translated.
    let keys = t(Lang::Ja, KEYS_MAIN);
    for k in ["q ", "Enter ", "Tab ", "m ", "? "] {
        assert!(keys.contains(k), "{keys}");
    }
    assert!(t(Lang::Ja, LEGEND).starts_with("OK  WARN  STOP  - "));
    // The words the UX review gave.
    assert_eq!(t(Lang::Ja, T_SERVER), "\u{30b5}\u{30fc}\u{30d0}\u{30fc}");
    assert_eq!(
        t(Lang::Ja, KEYS_BACK),
        "q \u{623b}\u{308b}  Up Down PgUp PgDn \u{52d5}\u{304b}\u{3059}  ? \u{30d8}\u{30eb}\u{30d7}"
    );
    // A help line keeps its indentation.
    assert!(t(Lang::Ja, HELP_LINES[1].1).starts_with("  q, Ctrl+C  "));
}

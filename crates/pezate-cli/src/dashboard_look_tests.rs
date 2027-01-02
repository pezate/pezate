// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The colour of the pane in use, the date of the last read, and the
//! display language asked once.

use std::cell::RefCell;

use pezate_term::{SGR_BOLD, SGR_CYAN, SGR_RESET};

use super::*;

/// Run the dashboard as `start` says.
fn go_start(tty: &Tty, fake: &mut Fake, start: Start<'_>) -> Tty {
    let first = read(fake);
    let clock = tty.clone();
    run_full::<_, _, approve::ReadOnly>(
        tty.clone(),
        fake,
        first,
        Duration::from_secs(5),
        move || clock.at(),
        None,
        start,
    )
    .unwrap()
}

fn coloured(lang: Lang) -> Start<'static> {
    Start {
        lang,
        colour: true,
        save_language: None,
    }
}

fn out_of(tty: &Tty) -> String {
    String::from_utf8_lossy(&tty.0.borrow().out).to_string()
}

/// `out` without its SGR sequences.
fn no_sgr(out: &str) -> String {
    [SGR_CYAN, SGR_BOLD, SGR_RESET]
        .iter()
        .fold(out.to_string(), |o, s| {
            o.replace(std::str::from_utf8(s).unwrap(), "")
        })
}

/// Every SGR of `out` is one of the three, and none is still on where
/// a row begins, where the cursor is shown or at the end.
fn attributes_never_left_on(out: &str) {
    let mut on = false;
    for p in out.split("\x1b[").skip(1) {
        let fin = p
            .find(|c: char| c.is_ascii_alphabetic() || c == '~')
            .unwrap();
        match (&p[..fin], &p[fin..=fin]) {
            ("36" | "1", "m") => on = true,
            ("0", "m") => on = false,
            (code, "m") => panic!("SGR {code}"),
            _ => assert!(!on, "{p:?}"),
        }
    }
    assert!(!on);
}

fn bold(text: &str) -> String {
    format!(
        "{}{text}{}",
        std::str::from_utf8(SGR_BOLD).unwrap(),
        std::str::from_utf8(SGR_RESET).unwrap()
    )
}

#[test]
fn the_pane_in_use_is_cyan_with_a_bold_title_and_keeps_its_mark() {
    let tty = Tty::new(BIG, script(&[b"\t", b"q"]));
    let mut fake = Fake::one(waiting_status());
    go_start(&tty, &mut fake, coloured(Lang::En));
    let out = out_of(&tty);
    attributes_never_left_on(&out);
    assert!(out.ends_with(std::str::from_utf8(TERMINAL_RESET).unwrap()));
    // The first screen: Waiting for approval; after Tab: Apply and
    // rollback. One title in bold on each.
    let screens: Vec<&str> = out.split("\x1b[1;1H\x1b[K").skip(1).collect();
    assert!(screens.len() >= 2);
    assert!(screens[0].contains(&bold("> Waiting for approval (2)")));
    let last = screens.last().unwrap();
    assert!(last.contains(&bold("> Apply and rollback")), "{last:?}");
    for s in &screens {
        assert_eq!(s.matches(std::str::from_utf8(SGR_BOLD).unwrap()).count(), 1);
    }
    // Without the sequences, the same rows as with no colour.
    let plain = Tty::new(BIG, script(&[b"\t", b"q"]));
    let mut fake = Fake::one(waiting_status());
    go(&plain, &mut fake, 5);
    assert_eq!(
        frames(no_sgr(&out).as_bytes()),
        frames(&plain.0.borrow().out)
    );
}

/// The marks of the main screen after `tabs` presses of Tab.
fn marks_after(tabs: usize) -> (Vec<Text>, Vec<Mark>) {
    let mut fake = Fake::one(waiting_status());
    let mut m = Model::new();
    m.update(read(&mut fake), &fake);
    let mut app = App::new(m);
    app.set_colour(true);
    app.after_read();
    for _ in 0..tabs {
        app.key(Key::Tab);
    }
    let (rows, _) = app.render(BIG, Some(T0));
    (rows, app.marks().to_vec())
}

fn marked(rows: &[Text], marks: &[Mark], look: Look) -> Vec<(usize, String)> {
    marks
        .iter()
        .filter(|m| m.look == look)
        .map(|m| (m.row, rows[m.row].as_str()[m.start..m.end].to_string()))
        .collect()
}

#[test]
fn only_the_top_and_side_lines_of_the_pane_in_use_are_marked() {
    // Tab order from Waiting: Apply, Events, Server, Flow.
    for (tabs, title, top, bottom) in [
        (0, "> Waiting for approval (2)", 9, 15),
        (1, "> Apply and rollback", 15, 19),
        (2, "> Recent events (seen by this screen)", 19, 22),
        (3, "> Server", 0, 9),
        (4, "> Flow", 0, 9),
    ] {
        let (rows, marks) = marks_after(tabs);
        assert_eq!(rows.len(), 24);
        let strong = marked(&rows, &marks, Look::Strong);
        assert_eq!(strong, [(top, title.to_string())], "{tabs}");
        let accent = marked(&rows, &marks, Look::Accent);
        for (row, part) in &accent {
            assert!(*row >= top && *row < bottom, "{tabs} {row}");
            if *row == top {
                assert!(
                    part.chars().all(|c| matches!(c, '+' | '-' | ' ')),
                    "{part:?}"
                );
            } else {
                assert_eq!(part, "|", "{tabs} {row}");
            }
        }
        // Each row below the top line has its two side lines.
        for row in top + 1..bottom {
            assert_eq!(
                accent.iter().filter(|(r, _)| *r == row).count(),
                2,
                "{tabs} {row}"
            );
        }
        // The line under the last pane and the line of keys: never.
        assert!(!marks.iter().any(|m| m.row >= 22));
        let top_line = rows[top].as_str();
        let covered: usize = marks
            .iter()
            .filter(|m| m.row == top)
            .map(|m| m.end - m.start)
            .sum();
        match tabs {
            // Server: from the left corner to the middle one; Flow: from
            // the middle one to the right corner.
            3 | 4 => {
                let mid = top_line[1..].find('+').unwrap() + 1;
                let want = if tabs == 3 {
                    mid + 1
                } else {
                    top_line.len() - mid
                };
                assert_eq!(covered, want, "{top_line}");
                for (row, r) in rows.iter().enumerate().take(9).skip(1) {
                    let at: Vec<usize> = marks
                        .iter()
                        .filter(|m| m.row == row)
                        .map(|m| m.start)
                        .collect();
                    let r = r.as_str();
                    let m = r[1..].find('|').unwrap() + 1;
                    if tabs == 3 {
                        assert_eq!(at, [0, m], "{r}");
                    } else {
                        assert_eq!(at, [m, r.len() - 1], "{r}");
                    }
                }
            }
            _ => assert_eq!(covered, top_line.len(), "{top_line}"),
        }
    }
}

#[test]
fn without_colour_there_are_no_marks_and_only_the_mark_shows_the_pane() {
    let mut fake = Fake::one(waiting_status());
    let mut m = Model::new();
    m.update(read(&mut fake), &fake);
    let mut app = App::new(m);
    app.after_read();
    let (rows, _) = app.render(BIG, Some(T0));
    assert!(app.marks().is_empty());
    assert!(rows
        .iter()
        .any(|r| r.as_str().contains("> Waiting for approval")));
    // Pages other than the main screen have none either.
    let (_, marks) = marks_after(0);
    assert!(!marks.is_empty());
    let mut app2 = App::new(Model::new());
    app2.set_colour(true);
    app2.key(Key::Char('?'));
    app2.render(BIG, Some(T0));
    assert!(app2.marks().is_empty());
    // NO_COLOR, as no-color.org: set and not empty.
    assert!(colour_allowed(None));
    assert!(colour_allowed(Some(std::ffi::OsStr::new(""))));
    assert!(!colour_allowed(Some(std::ffi::OsStr::new("1"))));
    assert!(!colour_allowed(Some(std::ffi::OsStr::new("0"))));
    // TERM=dumb, unset, and no terminal: the line form, no screen.
    for (plain, terminal, term) in [
        (false, true, Some("dumb")),
        (false, true, None),
        (false, false, Some("xterm")),
        (true, true, Some("xterm")),
    ] {
        assert_eq!(
            form(plain, terminal, term, Some(BIG)),
            Form::Lines { narrow: false },
            "{plain} {terminal} {term:?}"
        );
    }
}

#[test]
fn colour_is_reset_on_every_way_out() {
    for k in [&b"q"[..], b"\x03", b"\x1a", b"\x1c"] {
        let tty = Tty::new(BIG, script(&[k]));
        let mut fake = Fake::one(waiting_status());
        go_start(&tty, &mut fake, coloured(Lang::En));
        let s = tty.0.borrow();
        assert!(!s.raw, "{k:?}");
        assert!(s.out.ends_with(TERMINAL_RESET), "{k:?}");
        attributes_never_left_on(&String::from_utf8_lossy(&s.out));
    }
    // The end of input.
    let tty = Tty::new(BIG, Vec::new());
    let mut fake = Fake::one(waiting_status());
    go_start(&tty, &mut fake, coloured(Lang::En));
    assert!(tty.0.borrow().out.ends_with(TERMINAL_RESET));
    // A panic while reading.
    let mut steps = vec![Step::Sleep(Duration::from_secs(6))];
    steps.extend(script(&[b"q"]));
    let tty = Tty::new(BIG, steps);
    let mut fake = Fake::one(waiting_status());
    fake.panic_at = Some(3);
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        go_start(&tty, &mut fake, coloured(Lang::En));
    }));
    assert!(r.is_err());
    let s = tty.0.borrow();
    assert!(!s.raw);
    assert!(s.out.ends_with(TERMINAL_RESET));
    assert!(String::from_utf8_lossy(&s.out).contains(std::str::from_utf8(SGR_CYAN).unwrap()));
}

#[test]
fn the_time_of_the_last_read_has_its_date_in_utc_and_fits_80_columns() {
    for (lang, want) in [
        (Lang::En, "updated 2027-01-15 08:00:00Z"),
        (Lang::Ja, "\u{66f4}\u{65b0} 2027-01-15 08:00:00Z"),
    ] {
        let mut app = App::new(Model::new());
        app.set_lang(lang);
        app.set_colour(true);
        let (rows, _) = app.render(BIG, Some(T0));
        assert_eq!(rows.len(), 24);
        for r in &rows {
            assert!(pezate_i18n::width(r.as_str()) <= 80, "{}", r.as_str());
        }
        let bottom = rows[23].as_str();
        assert!(bottom.ends_with(want), "{bottom}");
        assert!(
            bottom.starts_with(&format!(" {}", t(lang, KEYS_MAIN))),
            "{bottom}"
        );
        // The help says that times are in UTC.
        let help = app.help_lines();
        assert!(
            help.iter().any(|l| l == t(lang, "Times are in UTC (Z).")),
            "{help:?}"
        );
    }
    assert_eq!(
        t(Lang::Ja, "Times are in UTC (Z)."),
        "\u{6642}\u{523b}\u{306f} UTC\u{ff08}\u{672b}\u{5c3e}\u{306e} Z\u{ff09}\u{3067}\u{3059}\u{3002}"
    );
    // Keys that leave no room for the word: the time alone; no room for
    // that either: nothing.
    let app = App::new(Model::new());
    let keys = "k".repeat(55);
    let line = app.key_line(80, &keys, Some(T0));
    assert!(
        line.as_str().ends_with(" 2027-01-15 08:00:00Z"),
        "{}",
        line.as_str()
    );
    assert!(!line.as_str().contains("updated"));
    let keys = "k".repeat(70);
    let line = app.key_line(80, &keys, Some(T0));
    assert_eq!(line.as_str().trim(), keys);
    // Wider than 80: the legend and the word come back.
    let line = app.key_line(120, t(Lang::En, KEYS_MAIN), Some(T0));
    assert!(line
        .as_str()
        .ends_with("OK  WARN  STOP  - no data    updated 2027-01-15 08:00:00Z"));
}

/// What a language page was given to save, and what it answers.
struct Saves {
    got: RefCell<Vec<Lang>>,
    answer: Result<(), &'static str>,
}

impl Saves {
    fn new(answer: Result<(), &'static str>) -> Saves {
        Saves {
            got: RefCell::new(Vec::new()),
            answer,
        }
    }
}

/// Run with the language asked; the screens drawn and what was saved.
fn ask(keys: Vec<Step>, saves: &Saves) -> Vec<Vec<String>> {
    ask_in(Lang::En, keys, saves)
}

/// [`ask`] with the screens in `lang` at the start.
fn ask_in(lang: Lang, keys: Vec<Step>, saves: &Saves) -> Vec<Vec<String>> {
    let tty = Tty::new(BIG, keys);
    let mut fake = Fake::one(waiting_status());
    let mut save = |l: Lang| {
        saves.got.borrow_mut().push(l);
        saves.answer
    };
    let start = Start {
        lang,
        colour: true,
        save_language: Some(&mut save),
    };
    go_start(&tty, &mut fake, start);
    let out = tty.0.borrow().out.clone();
    assert!(out.ends_with(TERMINAL_RESET));
    frames(no_sgr(&String::from_utf8_lossy(&out)).as_bytes())
}

fn has(frame: &[String], text: &str) -> bool {
    frame.iter().any(|r| r.contains(text))
}

#[test]
fn the_language_is_asked_first_and_saved_only_when_chosen() {
    // Down and Enter: Japanese, saved once, and the screens are in it.
    let saves = Saves::new(Ok(()));
    let all = ask(script(&[b"\x1b[B", b"\r", b"?", b"q", b"q"]), &saves);
    assert_eq!(*saves.got.borrow(), [Lang::Ja]);
    let first = &all[0];
    assert!(has(first, "- Language / "), "{first:#?}");
    assert!(has(first, "| > English "), "{first:#?}");
    assert!(has(first, "|   \u{65e5}\u{672c}\u{8a9e} "), "{first:#?}");
    assert!(has(first, "Choose the language of the pezate screens."));
    assert_eq!(first.len(), 24);
    for r in first {
        assert!(pezate_i18n::width(r) <= 80, "{r}");
    }
    let last_main = all
        .iter()
        .rev()
        .find(|f| has(f, "\u{66f4}\u{65b0} "))
        .unwrap();
    assert!(has(last_main, t(Lang::Ja, T_SERVER)));
    // Asked once: after the choice the page is never drawn again.
    let at = all
        .iter()
        .position(|f| has(f, "\u{66f4}\u{65b0} "))
        .unwrap();
    assert!(!all[at..].iter().any(|f| has(f, "- Language / ")));
    // Enter alone: English, saved too (so that it is not asked again).
    let saves = Saves::new(Ok(()));
    ask(script(&[b"\r", b"q"]), &saves);
    assert_eq!(*saves.got.borrow(), [Lang::En]);
}

#[test]
fn nothing_is_saved_without_a_choice_on_the_page() {
    for keys in [
        // Esc, q, Backspace: to the panes, nothing saved, not asked
        // again in this run.
        script(&[b"\x1b", b"\r", b"q"]),
        script(&[b"j", b"q", b"q"]),
        script(&[b"\x7f", b"q"]),
        // The keys that end, and the end of input.
        script(&[b"\x03"]),
        script(&[b"j", b"\x1a"]),
        Vec::new(),
        // Typed and pasted text is no choice.
        script(&[b"2", b"y", b"\x1b[200~ja\r\x1b[201~", b"\x1b"]),
    ] {
        let saves = Saves::new(Ok(()));
        let all = ask(keys, &saves);
        assert!(saves.got.borrow().is_empty());
        assert!(has(&all[0], "- Language / "));
        // Once the panes are shown, the page does not come back.
        assert!(!all
            .iter()
            .skip_while(|f| !has(f, "updated "))
            .any(|f| has(f, "- Language / ")));
    }
}

#[test]
fn a_save_that_fails_is_told_in_recent_events() {
    let saves = Saves::new(Err(crate::language::WRITE_FAILED));
    let all = ask(script(&[b"j", b"\r", b"q"]), &saves);
    assert_eq!(*saves.got.borrow(), [Lang::Ja]);
    let last = all.last().unwrap().join("\n");
    let line = crate::setup::not_saved_line_in(Lang::Ja, crate::language::WRITE_FAILED);
    assert!(last.contains(&line), "{last}");
}

#[test]
fn without_a_saver_the_language_is_never_asked() {
    let tty = Tty::new(BIG, script(&[b"\r", b"q"]));
    let mut fake = Fake::one(waiting_status());
    go_start(&tty, &mut fake, coloured(Lang::En));
    let all = frames(no_sgr(&out_of(&tty)).as_bytes());
    assert!(!all.iter().any(|f| has(f, "- Language / ")));
    assert!(has(&all[0], "> Waiting for approval"));
}

/// The rows of the language page drawn with the screens in `lang`, and
/// the cursor.
fn language_page(lang: Lang, size: Size) -> (Vec<String>, Option<(u16, u16)>) {
    let mut app = App::new(Model::new());
    app.set_lang(lang);
    assert!(app.ask_language(lang));
    let (rows, cursor) = app.render(size, None);
    (
        rows.iter().map(|r| r.as_str().to_string()).collect(),
        cursor,
    )
}

#[test]
fn the_language_page_starts_on_the_language_shown_now() {
    for (lang, at, name) in [
        (Lang::En, 0, "English"),
        (Lang::Ja, 1, "\u{65e5}\u{672c}\u{8a9e}"),
    ] {
        assert_eq!(language_offered(lang), Some(at));
        let (rows, cursor) = language_page(lang, BIG);
        let (row, col) = cursor.unwrap();
        // The cursor is on the row of that choice, whose mark is there,
        // though the lines above it wrap at 80 columns.
        let on = &rows[usize::from(row)];
        assert!(on.starts_with(&format!("| > {name} ")), "{on}");
        assert_eq!(col, 2);
        assert_eq!(rows.iter().filter(|r| r.starts_with("| > ")).count(), 1);
    }
    // Enter alone keeps the language the screens are in: a person whose
    // locale is Japanese saves Japanese and stays in it.
    let saves = Saves::new(Ok(()));
    let all = ask_in(Lang::Ja, script(&[b"\r", b"q"]), &saves);
    assert_eq!(*saves.got.borrow(), [Lang::Ja]);
    assert!(
        has(&all[0], "| > \u{65e5}\u{672c}\u{8a9e} "),
        "{:#?}",
        all[0]
    );
    assert!(has(all.last().unwrap(), t(Lang::Ja, T_SERVER)));
    // Up from Japanese, then Enter: English.
    let saves = Saves::new(Ok(()));
    ask_in(Lang::Ja, script(&[b"\x1b[A", b"\r", b"q"]), &saves);
    assert_eq!(*saves.got.borrow(), [Lang::En]);
}

#[test]
fn no_language_page_in_a_language_it_does_not_offer() {
    for lang in [
        Lang::De,
        Lang::Fr,
        Lang::Zh,
        Lang::Es,
        Lang::Ko,
        Lang::Other,
    ] {
        assert_eq!(language_offered(lang), None, "{lang:?}");
        let mut app = App::new(Model::new());
        assert!(!app.ask_language(lang));
        // Run with a saver: no page, and Enter and the rest save nothing.
        let saves = Saves::new(Ok(()));
        let all = ask_in(lang, script(&[b"\r", b"j", b"\r", b"q", b"q"]), &saves);
        assert!(saves.got.borrow().is_empty(), "{lang:?}");
        assert!(!all.iter().any(|f| has(f, "- Language / ")), "{lang:?}");
        assert!(has(&all[0], t(lang, T_SERVER)), "{lang:?} {:#?}", all[0]);
    }
}

#[test]
fn the_language_page_texts_are_in_english_and_japanese() {
    assert_eq!(LANGUAGE_TITLE, "Language / \u{8a00}\u{8a9e}");
    assert_eq!(
        LANGUAGE_HEADING,
        "Choose the language of the pezate screens. To change it later, run pezate setup."
    );
    assert_eq!(
        LANGUAGE_HEADING_JA,
        "pezate \u{306e}\u{753b}\u{9762}\u{306b}\u{4f7f}\u{3046}\u{8a00}\u{8a9e}\u{3092}\u{9078}\u{3093}\u{3067}\u{304f}\u{3060}\u{3055}\u{3044}\u{3002}\u{5f8c}\u{3067}\u{5909}\u{3048}\u{308b}\u{306b}\u{306f} pezate setup \u{3092}\u{5b9f}\u{884c}\u{3057}\u{307e}\u{3059}\u{3002}"
    );
    assert_eq!(
        LANGUAGE_LATER,
        "Esc: decide later. Nothing is saved, and you are asked again next time."
    );
    assert_eq!(
        LANGUAGE_LATER_JA,
        "Esc: \u{5f8c}\u{3067}\u{6c7a}\u{3081}\u{307e}\u{3059}\u{3002}\u{4f55}\u{3082}\u{4fdd}\u{5b58}\u{305b}\u{305a}\u{3001}\u{6b21}\u{306b}\u{958b}\u{3044}\u{305f}\u{3068}\u{304d}\u{306b}\u{3082}\u{3046}\u{4e00}\u{5ea6}\u{305f}\u{305a}\u{306d}\u{307e}\u{3059}\u{3002}"
    );
    assert_eq!(
        KEYS_LANGUAGE,
        "Up/Down Choose \u{9078}\u{3076}  Enter Save \u{4fdd}\u{5b58}  Esc Later \u{5f8c}\u{3067}"
    );
    assert_eq!(
        LANGUAGE_CHOICES,
        [
            (Lang::En, "English"),
            (Lang::Ja, "\u{65e5}\u{672c}\u{8a9e}")
        ]
    );
    // No "asked only once": a person who chose wrong can change it.
    for text in [LANGUAGE_HEADING, LANGUAGE_LATER] {
        assert!(!text.contains("once"), "{text}");
    }
    // On a screen wide enough not to wrap, each English line has its
    // Japanese line right under it, in the order of the page.
    let (rows, _) = language_page(
        Lang::En,
        Size {
            cols: 200,
            rows: 24,
        },
    );
    let inner: Vec<&str> = rows[1..rows.len() - 2]
        .iter()
        .map(|r| r.trim_start_matches("| ").trim_end_matches('|').trim_end())
        .collect();
    assert_eq!(
        inner[..8],
        [
            LANGUAGE_HEADING,
            LANGUAGE_HEADING_JA,
            "",
            "> English",
            "  \u{65e5}\u{672c}\u{8a9e}",
            "",
            LANGUAGE_LATER,
            LANGUAGE_LATER_JA,
        ]
    );
    assert!(
        rows[0].starts_with(&format!("+- {LANGUAGE_TITLE} -")),
        "{}",
        rows[0]
    );
    assert!(rows[rows.len() - 1].starts_with(&format!(" {KEYS_LANGUAGE}")));
}

#[test]
fn the_language_page_fits_80_by_24() {
    for lang in [Lang::En, Lang::Ja] {
        let (rows, _) = language_page(lang, BIG);
        assert_eq!(rows.len(), 24);
        for r in &rows {
            assert!(pezate_i18n::width(r) <= 80, "{r}");
        }
        // All of it is on the page: no "more", the keys whole, and every
        // word of the texts in the rows (they wrap, nothing is cut).
        assert!(
            rows[0].starts_with(&format!("+- {LANGUAGE_TITLE} -")),
            "{}",
            rows[0]
        );
        assert!(!rows[0].contains("more"), "{}", rows[0]);
        assert_eq!(rows[23], format!(" {KEYS_LANGUAGE}"));
        let body: String = rows[1..22]
            .iter()
            .map(|r| r.trim_start_matches("| ").trim_end_matches('|').trim_end())
            .collect::<Vec<_>>()
            .join(" ");
        for text in [LANGUAGE_HEADING, LANGUAGE_LATER] {
            for word in text.split(' ') {
                assert!(body.contains(word), "{word} in {body}");
            }
        }
        let joined: String = rows[1..22]
            .iter()
            .map(|r| r.trim_start_matches("| ").trim_end_matches('|').trim_end())
            .collect();
        for text in [LANGUAGE_HEADING_JA, LANGUAGE_LATER_JA] {
            for part in text.split(' ') {
                assert!(joined.contains(part), "{part} in {joined}");
            }
        }
    }
}

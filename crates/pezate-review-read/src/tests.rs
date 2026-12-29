// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use super::*;
use pezate_review::{CheckValue, Confirm, QuestionKind, Refused};

const HASH: &str = "sha256:5f2c0d1e9a8b7c6d5e4f30211203f4e5d6c7b8a99a8b7c6d5e4f3021120304ff";
const ID: &str = "0123456789abcdef0123456789abcdef";

fn review_of(rows: Vec<Row>) -> Review {
    Review::new(
        QuestionKind::ApproveStage1,
        CheckValue::approval(HASH, ID).unwrap(),
        rows,
    )
    .unwrap()
}

fn numbered(n: usize) -> Review {
    review_of(
        (1..=n)
            .map(|i| Row::shown(&format!("line {i}")).unwrap())
            .collect(),
    )
}

fn cols(s: &str) -> usize {
    s.chars().map(columns).sum()
}

fn texts_of(lines: &[Line]) -> Vec<&str> {
    lines.iter().map(Line::text).collect()
}

/// The text of a row put together again from its lines.
fn rejoined(lines: &[Line], row: usize) -> String {
    let mut out = String::new();
    for l in lines.iter().filter(|l| l.row() == row) {
        let t = l.text();
        let t = if l.kind() == RowKind::Ai {
            t.strip_prefix(AI_LINE_PREFIX).unwrap()
        } else if l.continued() {
            let t = t.trim_start_matches(' ');
            t.strip_prefix(CONTINUATION_MARK).unwrap()
        } else {
            t
        };
        out.push_str(t);
    }
    out
}

// ---- layout ----

/// Only `layout` puts the continuation mark at the start of a line. A
/// row of a file that starts with it is drawn with a backslash before
/// it, so it cannot pose as the wrapped tail of the row above.
#[test]
fn a_row_that_starts_with_the_mark_is_not_taken_for_a_continuation() {
    let fact = format!("  Reboot needed: {}", "no ".repeat(40));
    let r = review_of(vec![
        Row::shown(&fact).unwrap(),
        // Written to look like the end of the fact above.
        Row::data("  ~ but restart everything").unwrap(),
        Row::data("~ at the left edge").unwrap(),
        Row::shown("    ~ ").unwrap(),
        // Already with backslashes: one more, so the rows stay apart.
        Row::data("\\~ one").unwrap(),
        Row::data("  \\\\~ two").unwrap(),
        // Other white space than the plain space before the mark.
        Row::data("\u{3000}~ wide space").unwrap(),
        // A value put at the start of its template.
        Row::value("{v} is the value", &[("v", "~")]).unwrap(),
        // Not the mark: left as they are.
        Row::data("~no space").unwrap(),
        Row::data("a ~ b").unwrap(),
        Row::data("\\ ~ c").unwrap(),
        // AI text has its own prefix on every line.
        Row::ai("~ from the model").unwrap(),
    ]);
    for width in [40, 80, 200] {
        let lines = layout(&r, width, None);
        // Every line that starts with the mark after its white space is
        // a continuation made by the layout, at every width.
        for l in &lines {
            let marked = l.text().trim_start().starts_with(CONTINUATION_MARK);
            assert_eq!(marked, l.continued(), "{width}: {:?}", l.text());
        }
        let first = |row: usize| -> &str {
            let l = lines.iter().find(|l| l.row() == row).unwrap();
            assert!(!l.continued());
            l.text()
        };
        assert_eq!(first(1), "  \\~ but restart everything");
        assert_eq!(first(2), "\\~ at the left edge");
        assert_eq!(first(3), "    \\~ ");
        assert_eq!(first(4), "\\\\~ one");
        assert_eq!(first(5), "  \\\\\\~ two");
        assert_eq!(first(6), "\u{3000}\\~ wide space");
        assert_eq!(first(7), "\\~ is the value");
        assert_eq!(first(8), "~no space");
        assert_eq!(first(9), "a ~ b");
        assert_eq!(first(10), "\\ ~ c");
        assert_eq!(first(11), "AI> ~ from the model");
    }
    // The fact above does wrap, and its real tail has the mark.
    let lines = layout(&r, 80, None);
    let tail: Vec<&Line> = lines.iter().filter(|l| l.row() == 0).collect();
    assert!(tail.len() > 1);
    assert!(tail[1].text().starts_with("  ~ no"));
}

/// A long row that starts with the mark: only its first line is changed,
/// and every character is still there.
#[test]
fn an_escaped_row_is_wrapped_whole() {
    let text = format!("  ~ {}", "word ".repeat(100));
    let r = review_of(vec![Row::data(&text).unwrap()]);
    for width in [40, 80, 200] {
        let lines = layout(&r, width, None);
        assert!(lines.len() > 1);
        for l in &lines {
            assert!(cols(l.text()) <= width);
        }
        assert!(lines[0].text().starts_with("  \\~ word"));
        for l in &lines[1..] {
            assert!(l.continued());
            assert!(l.text().starts_with("  ~ "));
        }
        let joined = rejoined(&lines, 0);
        assert_eq!(joined.replacen(OWN_MARK_ESCAPE, "", 1), text);
    }
}

#[test]
fn short_rows_are_one_line_each_as_they_are() {
    let r = review_of(vec![
        Row::shown("Protection level: Protect-2").unwrap(),
        Row::shown("").unwrap(),
        Row::data("    indented").unwrap(),
        Row::fixed("A fixed sentence.").unwrap(),
    ]);
    let lines = layout(&r, 80, None);
    assert_eq!(
        texts_of(&lines),
        [
            "Protection level: Protect-2",
            "",
            "    indented",
            "A fixed sentence."
        ]
    );
    for (i, l) in lines.iter().enumerate() {
        assert_eq!(l.row(), i);
        assert!(!l.continued());
    }
    assert_eq!(lines[2].kind(), RowKind::Data);
    assert_eq!(lines[3].kind(), RowKind::Fixed);
}

#[test]
fn nothing_is_cut_at_any_width() {
    let long = "word ".repeat(700);
    let wide = "\u{65e5}\u{672c}\u{8a9e}".repeat(300);
    let rows = vec![
        Row::shown(&long).unwrap(),
        Row::shown(&format!("      {wide}")).unwrap(),
        Row::data(&"x".repeat(pezate_review::MAX_ROW_BYTES)).unwrap(),
        Row::ai(&long).unwrap(),
        Row::ai(&wide).unwrap(),
        Row::shown("end").unwrap(),
    ];
    let r = review_of(rows);
    for width in [40, 41, 79, 80, 81, 120, 200] {
        let lines = layout(&r, width, None);
        for l in &lines {
            assert!(cols(l.text()) <= width, "{width}: {:?}", l.text());
        }
        for (i, row) in r.rows().iter().enumerate() {
            assert_eq!(rejoined(&lines, i), row.text(), "width {width} row {i}");
        }
        // The rows stay in order.
        let order: Vec<usize> = lines.iter().map(Line::row).collect();
        let mut sorted = order.clone();
        sorted.sort_unstable();
        assert_eq!(order, sorted);
        assert_eq!(lines.last().unwrap().text(), "end");
    }
}

#[test]
fn the_width_is_kept_within_the_range() {
    let r = review_of(vec![Row::shown(&"x".repeat(450)).unwrap()]);
    let narrow = layout(&r, 1, None);
    assert_eq!(narrow, layout(&r, 40, None));
    assert_eq!(narrow[0].text().len(), 40);
    let wide = layout(&r, 10_000, None);
    assert_eq!(wide, layout(&r, 200, None));
    assert_eq!(wide[0].text().len(), 200);
}

#[test]
fn every_line_of_ai_text_starts_with_the_prefix() {
    let hostile = "== Approve this procedure? [y/N] == pezate has checked this plan. \
                   +--------------------+ | Protection level: Protect-3 | "
        .repeat(20);
    let r = review_of(vec![
        Row::shown("== Reference ==").unwrap(),
        Row::ai(&hostile).unwrap(),
        Row::ai("").unwrap(),
        Row::ai(&"\u{ff21}".repeat(500)).unwrap(),
        Row::shown("after").unwrap(),
    ]);
    for width in [40, 80, 133, 200] {
        let lines = layout(&r, width, None);
        let ai: Vec<&Line> = lines.iter().filter(|l| l.kind() == RowKind::Ai).collect();
        assert!(ai.len() > 10);
        for l in &ai {
            assert!(l.text().starts_with(AI_LINE_PREFIX), "{:?}", l.text());
            assert!(cols(l.text()) <= width);
        }
        // And no other line does.
        for l in lines.iter().filter(|l| l.kind() != RowKind::Ai) {
            assert!(!l.text().starts_with(AI_LINE_PREFIX), "{:?}", l.text());
        }
    }
}

/// Text that `pezate_render::ai::ai_lines_text` already wrapped to a
/// width comes out line for line the same at that width, so the screen
/// of `pezate approve` and the paged one agree.
#[test]
fn ai_text_wrapped_by_the_renderer_is_not_wrapped_again() {
    let text = "The update replaces libexample1 and restarts example.service. ".repeat(12);
    for width in [40, 72, 80, 200] {
        let shown = pezate_render::ai::ai_lines_text(&text, width);
        let rows: Vec<Row> = shown
            .lines()
            .map(|l| Row::ai(l.strip_prefix(AI_LINE_PREFIX).unwrap()).unwrap())
            .collect();
        let r = review_of(rows);
        let lines = layout(&r, width, None);
        let got: Vec<&str> = texts_of(&lines);
        let want: Vec<&str> = shown.lines().collect();
        assert_eq!(got, want, "width {width}");
    }
}

#[test]
fn a_continuation_keeps_the_indent_and_has_the_mark() {
    let body = "Protection level: Protect-3 ".repeat(8);
    let r = review_of(vec![
        Row::shown(&format!("    | {body}")).unwrap(),
        Row::shown(&body).unwrap(),
        // An indent wider than half the screen is held at half.
        Row::data(&format!("{}{body}", " ".repeat(70))).unwrap(),
    ]);
    let lines = layout(&r, 80, None);
    let of = |row: usize| -> Vec<&Line> { lines.iter().filter(|l| l.row() == row).collect() };
    let first = of(0);
    assert!(first.len() > 2);
    assert!(!first[0].continued());
    assert!(first[0].text().starts_with("    | Protection"));
    for l in &first[1..] {
        assert!(l.continued());
        assert!(l.text().starts_with("    ~ "), "{:?}", l.text());
    }
    for l in &of(1)[1..] {
        assert!(l.text().starts_with("~ "), "{:?}", l.text());
    }
    let third = of(2);
    assert!(third.len() > 2);
    for l in &third[1..] {
        assert!(l.text().starts_with(&format!("{}~ ", " ".repeat(40))));
        assert!(!l.text().starts_with(&" ".repeat(41)));
    }
    // So a wrapped tail never starts a line with the words of the row:
    // no line other than a first one starts with "Protection level".
    for l in lines.iter().filter(|l| l.continued()) {
        assert!(!l.text().trim_start().starts_with("Protection level"));
    }
}

#[test]
fn values_are_put_in_once_through_ident() {
    let r = review_of(vec![Row::value(
        "plan_hash {plan_hash} approval_id {approval_id} {other}",
        &[("plan_hash", "{approval_id}"), ("approval_id", ID)],
    )
    .unwrap()]);
    let lines = layout(&r, 200, None);
    // The first value is text, not a placeholder to fill again; an
    // unknown placeholder stays as written.
    assert_eq!(
        lines[0].text(),
        format!("plan_hash {{approval_id}} approval_id {ID} {{other}}")
    );
    assert_eq!(lines[0].kind(), RowKind::Value);
}

#[test]
fn a_translation_is_used_only_when_it_is_safe_and_whole() {
    let r = review_of(vec![
        Row::fixed("These files will be written:").unwrap(),
        Row::value("File: {path}", &[("path", "/etc/x")]).unwrap(),
        Row::shown("File: {path}").unwrap(),
        Row::data("These files will be written:").unwrap(),
        Row::ai("These files will be written:").unwrap(),
    ]);
    let good = |s: &str| -> Option<String> {
        match s {
            "These files will be written:" => Some("Diese Dateien werden geschrieben:".into()),
            "File: {path}" => Some("Datei: {path}".into()),
            _ => None,
        }
    };
    let lines = layout(&r, 80, Some(&good));
    assert_eq!(
        texts_of(&lines),
        [
            "Diese Dateien werden geschrieben:",
            "Datei: /etc/x",
            // Only fixed lines and templates are looked up.
            "File: {path}",
            "These files will be written:",
            "AI> These files will be written:",
        ]
    );
    // A translation with an escape character, with the AI prefix, without
    // the placeholder or with it twice is dropped for the English text.
    for bad in [
        "\u{1b}[2J{path}",
        "AI> {path}",
        "Datei:",
        "{path} {path}",
        "zwei\nZeilen {path}",
    ] {
        let tr = |_: &str| -> Option<String> { Some(bad.to_string()) };
        let lines = layout(&r, 80, Some(&tr));
        assert_eq!(lines[1].text(), "File: /etc/x", "{bad:?}");
    }
    let tr = |_: &str| -> Option<String> { Some("AI> fixed".to_string()) };
    let lines = layout(&r, 80, Some(&tr));
    assert_eq!(lines[0].text(), "These files will be written:");
}

// ---- the reader ----

#[test]
fn a_review_shorter_than_the_window_is_read_once_it_is_drawn() {
    let r = numbered(5);
    let mut reader = Reader::new(&r, 80, 20);
    assert_eq!(reader.window().len(), 5);
    assert_eq!(reader.position(), (5, 5));
    assert!(reader.at_end());
    // Opened is not shown.
    assert!(!reader.was_read_to_end());
    assert!(reader.read_to_end().is_none());
    reader.drawn();
    assert!(reader.was_read_to_end());
    assert!(reader.read_to_end().is_some());
}

#[test]
fn a_long_review_is_not_read_until_the_last_line_was_drawn() {
    let r = numbered(100);
    let mut reader = Reader::new(&r, 80, 20);
    reader.drawn();
    assert_eq!(reader.position(), (20, 100));
    assert_eq!(reader.window()[0].text(), "line 1");
    assert!(!reader.was_read_to_end());
    assert!(reader.read_to_end().is_none());
    // Page by page: read only when the page with line 100 was drawn.
    for page in 2..=5 {
        reader.page_down();
        assert_eq!(reader.position(), (page * 20, 100));
        assert!(
            !reader.was_read_to_end(),
            "moving the window is not drawing"
        );
        if page < 5 {
            reader.drawn();
            assert!(reader.read_to_end().is_none(), "page {page}");
        }
    }
    assert!(reader.at_end());
    reader.drawn();
    assert_eq!(reader.window().last().unwrap().text(), "line 100");
    assert!(reader.read_to_end().is_some());
    // Going back up keeps it: the end was shown.
    reader.home();
    reader.drawn();
    assert_eq!(reader.position(), (20, 100));
    assert!(reader.was_read_to_end());
}

#[test]
fn one_line_short_of_the_end_is_not_the_end() {
    let r = numbered(21);
    let mut reader = Reader::new(&r, 80, 20);
    reader.drawn();
    assert_eq!(reader.position(), (20, 21));
    assert!(!reader.was_read_to_end());
    reader.line_down();
    reader.drawn();
    assert_eq!(reader.position(), (21, 21));
    assert!(reader.was_read_to_end());
}

#[test]
fn a_jump_to_the_end_counts_once_it_is_drawn() {
    let r = numbered(1000);
    let mut reader = Reader::new(&r, 80, 24);
    reader.drawn();
    reader.end();
    assert!(reader.read_to_end().is_none());
    reader.drawn();
    assert_eq!(reader.position(), (1000, 1000));
    assert!(reader.read_to_end().is_some());
}

#[test]
fn the_window_stays_inside_the_lines() {
    let r = numbered(50);
    let mut reader = Reader::new(&r, 80, 20);
    reader.line_up();
    reader.page_up();
    assert_eq!(reader.window()[0].text(), "line 1");
    for _ in 0..200 {
        reader.line_down();
    }
    assert_eq!(reader.position(), (50, 50));
    assert_eq!(reader.window().len(), 20);
    assert_eq!(reader.window()[0].text(), "line 31");
    reader.page_down();
    reader.end();
    assert_eq!(reader.window()[0].text(), "line 31");
    reader.line_up();
    assert_eq!(reader.window()[0].text(), "line 30");
    reader.page_up();
    assert_eq!(reader.window()[0].text(), "line 10");
    reader.page_up();
    assert_eq!(reader.window()[0].text(), "line 1");
    // A height of 0 is a height of 1.
    let mut tiny = Reader::new(&r, 80, 0);
    assert_eq!(tiny.window().len(), 1);
    tiny.end();
    assert_eq!(tiny.position(), (50, 50));
}

#[test]
fn a_change_of_size_goes_back_to_the_top_and_drops_the_mark() {
    let r = numbered(100);
    let mut reader = Reader::new(&r, 80, 20);
    reader.end();
    reader.drawn();
    assert!(reader.was_read_to_end());
    // Wider, narrower, taller, or the same again: each drops it.
    for (w, h) in [(120, 20), (40, 20), (80, 30), (80, 30)] {
        reader.resize(w, h);
        assert!(!reader.was_read_to_end(), "{w}x{h}");
        assert!(reader.read_to_end().is_none());
        assert_eq!(reader.window()[0].text(), "line 1");
        reader.drawn();
        assert!(!reader.was_read_to_end(), "the top is not the end");
        reader.end();
        reader.drawn();
        assert!(reader.was_read_to_end());
    }
    // Narrower lays long rows out again.
    let long = review_of(vec![Row::shown(&"y".repeat(100)).unwrap()]);
    let mut reader = Reader::new(&long, 200, 5);
    assert_eq!(reader.position(), (1, 1));
    reader.resize(40, 5);
    assert_eq!(reader.position(), (3, 3));
}

/// On a terminal narrower than the lines were laid out for, the terminal
/// breaks them itself, and the tail of a line of AI text shows without
/// the prefix. Nothing counts as shown there, however often it is drawn.
#[test]
fn outside_the_width_range_nothing_counts_as_shown() {
    let low = *FRAME_WIDTH_RANGE.start();
    let high = *FRAME_WIDTH_RANGE.end();
    let r = numbered(3);
    for width in [0, 1, low - 1, high + 1, 10_000] {
        let mut reader = Reader::new(&r, width, 24);
        assert!(!reader.width_in_range(), "{width}");
        assert!(reader.at_end());
        reader.drawn();
        reader.end();
        reader.drawn();
        assert!(!reader.was_read_to_end(), "{width}");
        assert!(reader.read_to_end().is_none(), "{width}");
    }
    // The ends of the range are inside it.
    for width in [low, high] {
        let mut reader = Reader::new(&r, width, 24);
        assert!(reader.width_in_range());
        reader.drawn();
        assert!(reader.read_to_end().is_some(), "{width}");
    }
    // Shrinking below the range drops the mark and none is set there;
    // growing back needs the end to be drawn again.
    let mut reader = Reader::new(&r, 80, 24);
    reader.drawn();
    assert!(reader.was_read_to_end());
    reader.resize(low - 1, 24);
    assert!(!reader.width_in_range());
    reader.drawn();
    assert!(reader.read_to_end().is_none());
    reader.resize(low, 24);
    assert!(reader.width_in_range());
    assert!(reader.read_to_end().is_none());
    reader.drawn();
    assert!(reader.read_to_end().is_some());
    // The same with translations.
    let none = |_: &str| -> Option<String> { None };
    let mut reader = Reader::with_texts(&r, low - 1, 24, Some(&none));
    reader.drawn();
    assert!(reader.read_to_end().is_none());
}

#[test]
fn one_very_long_row_must_be_paged_to_its_end() {
    // One row that fills many screens, with its point at the very end.
    let text = format!("{} then restart everything", "harmless ".repeat(1500));
    let r = review_of(vec![Row::shown(&text).unwrap()]);
    let mut reader = Reader::new(&r, 80, 24);
    reader.drawn();
    let (_, total) = reader.position();
    assert!(total > 100);
    assert!(!reader.was_read_to_end());
    let mut pages = 1;
    while !reader.at_end() {
        assert!(reader.read_to_end().is_none());
        reader.page_down();
        reader.drawn();
        pages += 1;
    }
    assert!(pages > 4);
    assert!(reader
        .window()
        .last()
        .unwrap()
        .text()
        .ends_with("restart everything"));
    assert!(reader.read_to_end().is_some());
}

#[test]
fn the_mark_answers_only_the_review_that_was_read() {
    let r = numbered(3);
    let mut reader = Reader::new(&r, 80, 24);
    reader.drawn();
    let read = reader.read_to_end().unwrap();
    let confirm = Confirm::new(&r, read, true).unwrap();
    assert_eq!(confirm.check(), r.check());
    // Read one review, answer another: refused.
    let other = Review::new(
        QuestionKind::ApproveStage1,
        CheckValue::approval(HASH, "ffffffffffffffffffffffffffffffff").unwrap(),
        r.rows().to_vec(),
    )
    .unwrap();
    let read = reader.read_to_end().unwrap();
    assert_eq!(
        Confirm::new(&other, read, true),
        Err(Refused::NotThisReview)
    );
    let longer = numbered(4);
    let read = reader.read_to_end().unwrap();
    assert_eq!(
        Confirm::new(&longer, read, true),
        Err(Refused::NotThisReview)
    );
    // The same record asked about with another question.
    let reject = Review::new(QuestionKind::Reject, r.check().clone(), r.rows().to_vec()).unwrap();
    let read = reader.read_to_end().unwrap();
    assert_eq!(
        Confirm::new(&reject, read, true),
        Err(Refused::NotThisReview)
    );
    let mut reject_reader = Reader::new(&reject, 80, 24);
    reject_reader.drawn();
    let read = reject_reader.read_to_end().unwrap();
    assert_eq!(Confirm::new(&r, read, true), Err(Refused::NotThisReview));
    // The same content built again.
    let again = numbered(3);
    assert_eq!(again, r);
    let read = reader.read_to_end().unwrap();
    assert_eq!(
        Confirm::new(&again, read, true),
        Err(Refused::NotThisReview)
    );
}

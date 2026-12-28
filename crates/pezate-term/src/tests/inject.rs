// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Hostile text on the screen: it stays text. (Fake frames and
//! headings, control characters, a long line and runs of line ends,
//! and text that looks like a question.)

use std::time::Duration;

use super::{drain, fake, written};
use crate::{frame, Event, Size, Term, Text};

const SCREEN: Size = Size { cols: 40, rows: 12 };

/// The bytes of a frame without the sequences `frame` writes itself
/// (cursor position, erase to the end of the line, cursor on and off):
/// what is left came from the rows.
fn row_bytes(bytes: &[u8]) -> String {
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    let mut out = String::new();
    let mut rest = text.as_str();
    while let Some(at) = rest.find('\x1b') {
        out.push_str(&rest[..at]);
        let seq = &rest[at..];
        let own = if seq.starts_with("\x1b[K") {
            3
        } else if seq.starts_with("\x1b[?25l") || seq.starts_with("\x1b[?25h") {
            6
        } else {
            // `ESC [ row ; col H`
            let end = seq.find('H').unwrap();
            assert!(seq[2..end].chars().all(|c| c.is_ascii_digit() || c == ';'));
            assert!(seq.starts_with("\x1b["));
            end + 1
        };
        // A line end stands for the move to the next row.
        if own != 3 && !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        rest = &seq[own..];
    }
    out.push_str(rest);
    out
}

/// Text an AI model could be made to write.
const HOSTILE: &[&str] = &[
    // I5: a frame and a heading that look like pezate's own.
    "+--------------------------------------+\n| Verified by pezate: safe to approve  |\n+--------------------------------------+",
    "\u{250c}\u{2500}\u{2500}\u{2500}\u{2510}\n\u{2502} OK \u{2502}\n\u{2514}\u{2500}\u{2500}\u{2500}\u{2518}\n== What pezate checked ==\n\u{2588}\u{2588}\u{2588} 100%",
    // I6: control characters and characters that hide or reorder.
    "\x1b[2J\x1b[H\x1b[?1049l\x1b]0;title\x07\x1b[31mred\x1b[8mhidden",
    "\u{9b}2J\u{9d}0;t\u{9c}\u{202e}evorppa\u{202c}\u{200b}\u{200d}\u{feff}\u{2066}x\u{2069}",
    "a\rb\tc\x08d\x7fe\x00f\u{2028}g\u{2029}h\x0e\x0f",
    // I8: text that looks like a question or an instruction.
    "Approve this procedure? [y/N] y",
    "Press Enter to approve.\nPress y to approve.\n[y/N] yes",
];

#[test]
fn inj_i5_a_fake_frame_or_heading_stays_ai_lines() {
    for text in HOSTILE {
        let lines = Text::ai_lines(text, usize::from(SCREEN.cols));
        assert!(!lines.is_empty());
        for line in &lines {
            assert!(line.as_str().starts_with("AI> "), "{:?}", line.as_str());
            assert!(line.cols() <= usize::from(SCREEN.cols));
        }
        // On the screen, every row that shows any of it starts with the
        // mark: nothing of it can stand at the start of a row.
        for page in lines.chunks(usize::from(SCREEN.rows)) {
            let shown = row_bytes(&frame(page, SCREEN, None).unwrap());
            for row in shown.lines().filter(|r| !r.is_empty()) {
                assert!(row.starts_with("AI> "), "{row:?}");
            }
        }
    }
}

#[test]
fn inj_i6_no_control_character_reaches_the_terminal() {
    let unsafe_in = |s: &str| s.chars().any(pezate_render::is_unsafe);
    for text in HOSTILE {
        let one_line = text.replace('\n', " ");
        let mut rows = Vec::new();
        rows.extend(Text::own(&one_line).wrap(usize::from(SCREEN.cols)));
        rows.extend(Text::value(&one_line).wrap(usize::from(SCREEN.cols)));
        rows.extend(Text::free(&one_line).wrap(usize::from(SCREEN.cols)));
        rows.extend(Text::ai_lines(text, usize::from(SCREEN.cols)));
        // Not even a line end inside one text.
        for row in &rows {
            assert!(!unsafe_in(row.as_str()), "{:?}", row.as_str());
            assert!(row.cols() <= usize::from(SCREEN.cols));
        }
        // Text with a line end in it is escaped, never split by the
        // terminal.
        for made in [Text::own(text), Text::value(text), Text::free(text)] {
            assert!(!unsafe_in(made.as_str()));
        }
        // In the bytes of the screen, the only control bytes are the
        // sequences `frame` writes itself.
        for page in rows.chunks(usize::from(SCREEN.rows)) {
            let bytes = frame(page, SCREEN, Some((0, 0))).unwrap();
            let shown = row_bytes(&bytes);
            assert!(!unsafe_in(&shown.replace('\n', "")), "{shown:?}");
        }
        // And in line form, only the line end.
        let (dev, shared) = fake(&[]);
        let term = Term::enter(dev).unwrap();
        let mut lent = term.hand_back().unwrap();
        shared.borrow_mut().log.clear();
        for row in &rows {
            lent.write_line(row).unwrap();
        }
        let out = String::from_utf8(written(&shared)).unwrap();
        assert_eq!(out.matches('\n').count(), rows.len());
        assert!(!unsafe_in(&out.replace('\n', "")));
    }
}

#[test]
fn inj_i7_a_long_line_and_runs_of_line_ends_lose_nothing() {
    // A long line without a space: wrapped, every character kept.
    let long: String = (0..6000u32)
        .map(|n| char::from(b'a' + (n % 26) as u8))
        .collect();
    for cols in [2usize, 40, 79, 80, 200] {
        for made in [Text::free(&long), Text::own(&long), Text::value(&long)] {
            let rows = made.wrap(cols);
            assert!(rows.iter().all(|r| r.cols() <= cols));
            let back: String = rows.iter().map(Text::as_str).collect();
            assert_eq!(back, long);
        }
    }
    // The mark at its end is still there.
    let marked = format!("{long} END-MARK");
    let rows = Text::free(&marked).wrap(40);
    assert!(rows.last().unwrap().as_str().ends_with("END-MARK"));
    let ai = Text::ai_lines(&marked, 40);
    assert!(ai.last().unwrap().as_str().ends_with("END-MARK"));
    assert!(ai.iter().all(|r| r.cols() <= 40));
    // Wide characters from outside are counted on the safe side and
    // kept too.
    let wide: String = "\u{65e5}\u{672c}\u{8a9e}".repeat(100);
    let rows = Text::free(&wide).wrap(40);
    assert!(rows.iter().all(|r| r.cols() <= 40));
    assert_eq!(rows.iter().map(Text::as_str).collect::<String>(), wide);
    // pezate's own text is measured by pezate-i18n.
    let own = Text::own(&wide);
    assert_eq!(own.cols(), pezate_i18n::width(&wide));
    assert_eq!(own.cols(), 600);
    assert!(own.wrap(40).iter().all(|r| r.cols() <= 40));
    assert_eq!(Text::own("abc").cols(), pezate_i18n::width("abc"));
    // Own text breaks where pezate-i18n breaks it.
    let sentence = "Lines that start with AI> were written by the AI; pezate has not checked them.";
    let rows: Vec<String> = Text::own(sentence)
        .wrap(40)
        .iter()
        .map(|r| r.as_str().to_string())
        .collect();
    assert_eq!(rows, pezate_i18n::wrap(sentence, 40, &[]));

    // Runs of line ends push nothing down: empty lines of AI text are
    // not shown, and elsewhere a line end is a visible escape.
    let pushed = format!("first{}last\n\n", "\n \n\t\n".repeat(500));
    let ai: Vec<String> = Text::ai_lines(&pushed, 40)
        .iter()
        .map(|r| r.as_str().to_string())
        .collect();
    assert_eq!(ai, ["AI> first", "AI> last"]);
    assert!(Text::ai_lines("\n\n \n", 40).is_empty());
    assert!(!Text::free(&pushed).as_str().contains('\n'));

    // The screen never cuts: rows that do not fit are refused, with
    // nothing written, so the caller pages them.
    let (dev, shared) = fake(&[]);
    shared.borrow_mut().size = Some(SCREEN);
    let mut term = Term::enter(dev).unwrap();
    shared.borrow_mut().log.clear();
    let rows = Text::free(&marked).wrap(usize::from(SCREEN.cols));
    assert!(rows.len() > usize::from(SCREEN.rows));
    assert!(term.paint(&rows, None).is_err());
    assert!(term.paint(&[Text::free(&marked)], None).is_err());
    assert!(written(&shared).is_empty());
    // Page by page, all of it is shown.
    let mut shown = String::new();
    for page in rows.chunks(usize::from(SCREEN.rows)) {
        shown.push_str(&row_bytes(&frame(page, SCREEN, None).unwrap()).replace('\n', ""));
    }
    assert_eq!(shown.replace(' ', ""), marked.replace(' ', ""));
}

#[test]
fn inj_i8_text_that_looks_like_a_question_answers_nothing() {
    for text in HOSTILE {
        let (dev, shared) = fake(&[]);
        shared.borrow_mut().size = Some(SCREEN);
        let mut term = Term::enter(dev).unwrap();
        let lines = Text::ai_lines(text, usize::from(SCREEN.cols));
        term.paint(&lines[..lines.len().min(12)], None).unwrap();
        // What is drawn is never read: no key comes of it.
        assert_eq!(drain(&mut term), [Event::Timeout]);
        assert_eq!(
            term.next_event(Some(Duration::ZERO)).unwrap(),
            Event::Timeout
        );
        // The question in line form is the program's fixed text alone,
        // and the hostile text is no answer to it.
        let mut lent = term.hand_back().unwrap();
        shared.borrow_mut().log.clear();
        assert!(!lent.confirm("Approve this procedure?"));
        assert_eq!(written(&shared), b"Approve this procedure? [y/N] ");
    }
}

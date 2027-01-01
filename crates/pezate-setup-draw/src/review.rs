// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The review page: the one screen this program draws, read only.
//!
//! After [`crate::READY`], root's writer (`pezate-config-apply
//! --from-setup`, which took the launcher's end of the socket across the
//! hand-off) may send one [`pezate_review::frame::REVIEW`] frame: the lines of the root screen
//! of the setup, the files it writes with their bytes, and the check
//! value of all of them (`pezate_review::frame`). This module:
//!
//! - takes only a review of the setup's question with a check value of
//!   the setup ([`take_review`]); any other is [`crate::stop`]'s
//!   `review_invalid`;
//! - lays its rows out with `pezate-review-read` (nothing is cut; AI
//!   text keeps its prefix on every line) and shows them in a frame,
//!   one window at a time ([`show`]). It asks nothing: the rows decide
//!   nothing here, and no row is ever a choice;
//! - under the window, once its last line was on the screen (and the
//!   input typed before that was dropped), offers two choices, the
//!   first one chosen at the start: [`DO_NOT_WRITE`] and
//!   [`CONTINUE`]. Before that, the line under the window says how far
//!   it was read and Enter does nothing;
//! - answers with the one [`CONFIRM`] payload for this review
//!   (`pezate_review::frame::encode_confirm`, from a `Confirm` that
//!   needs the `ReadToEnd` of this review) when [`CONTINUE`] is taken,
//!   or with [`crate::STOP`] [`crate::stop::CANCELLED`] for
//!   [`DO_NOT_WRITE`], Esc, `q`, Ctrl+C, Ctrl+Z, Ctrl+\ and the end of
//!   input.
//!
//! The terminal is given back ([`pezate_term::Term::leave`]) before the
//! answer is sent. The confirmation is not the person's yes: root then
//! stops this program, puts the terminal back itself, prints its own
//! last check (every line the person approves with its mark) and asks
//! its own question. Whatever this page showed or hid, that check is
//! root's.
//!
//! A change of the terminal's size lays the rows out again from the
//! top, drops the mark that the end was shown and goes back to
//! [`DO_NOT_WRITE`].

use std::io;

use pezate_i18n::Lang;
use pezate_review::frame::{self, CONFIRM};
use pezate_review::{CheckKind, Confirm, QuestionKind, ReadToEnd, Review};
use pezate_review_read::Reader;
use pezate_term::{Device, Event, Key, Term, Text, MIN_SIZE};

/// The title of the page (the step's name on the setup's pages).
pub const TITLE: &str = "Review and save";
/// The line under the window while its end was not shown yet.
pub const READ_ON: &str =
    "Line {n} of {m}. Down, PgDn or Space: read to the end. Esc: stop without writing.";
/// The line under the choices.
pub const CHOOSE: &str = "Left/Right or Tab: choose. Enter: take it. Esc: stop without writing.";
/// The first choice, chosen at the start.
pub const DO_NOT_WRITE: &str = "Do not write";
/// The second choice. Root asks its own question after it.
pub const CONTINUE: &str = "Continue to the final check";
/// Shown instead of the page on a terminal smaller than
/// [`pezate_term::MIN_SIZE`].
pub const TOO_SMALL: &str = "The terminal is too small for this screen: it needs at least 80 \
     columns by 24 rows. Make it larger, or press Esc to stop without writing.";

/// The rows the frame, the choices and the key line take.
const AROUND: usize = 5;

/// The key and English text of each of the page's own texts, looked up
/// in the setup's language ([`text`]). Japanese only so far; the other
/// languages show English.
pub const KEYED: &[(&str, &str)] = &[
    ("draw.title", TITLE),
    ("draw.read_on", READ_ON),
    ("draw.choose", CHOOSE),
    ("draw.do_not_write", DO_NOT_WRITE),
    ("draw.continue", CONTINUE),
    ("draw.too_small", TOO_SMALL),
];

/// The languages [`KEYED`] is translated into.
pub const LANGS: &[Lang] = &[Lang::Ja];

/// The language of the page for the `HELO` language (one of
/// [`crate::LANGS`]); English for any other.
pub fn lang_of(language: &str) -> Lang {
    Lang::from_tag(language).unwrap_or(Lang::En)
}

/// `english`, one of [`KEYED`], in `lang`: its translation when `lang`
/// is one of [`LANGS`] and the table has it, else `english`.
pub fn text(lang: Lang, english: &'static str) -> &'static str {
    match KEYED.iter().find(|(_, e)| *e == english) {
        Some((key, _)) if LANGS.contains(&lang) => pezate_i18n::tr(lang, key, english),
        _ => english,
    }
}

/// The review in a [`pezate_review::frame::REVIEW`] payload, when it is one of the setup: the
/// question is `SetupWrite` and the check value is the setup's.
pub fn take_review(payload: &[u8]) -> Result<Review, &'static str> {
    let review = frame::decode_review(payload).map_err(|_| crate::stop::REVIEW_INVALID)?;
    if review.question() != QuestionKind::SetupWrite || review.check().kind() != CheckKind::Setup {
        return Err(crate::stop::REVIEW_INVALID);
    }
    Ok(review)
}

/// The frame for the answer: [`CONFIRM`] with its one payload when the
/// person continued, or [`crate::STOP`] with
/// [`crate::stop::CANCELLED`].
pub fn answer(review: &Review, read: Option<ReadToEnd>) -> ([u8; 4], Vec<u8>) {
    let confirm = read.and_then(|r| Confirm::new(review, r, true).ok());
    match confirm {
        Some(c) => (CONFIRM, frame::encode_confirm(&c)),
        None => (crate::STOP, crate::stop::CANCELLED.as_bytes().to_vec()),
    }
}

/// The width the rows are laid out at on a screen `cols` wide: the
/// frame's inner width, at most the widest the reader lays out.
pub fn text_width(cols: u16) -> usize {
    usize::from(cols)
        .saturating_sub(4)
        .min(*pezate_render::ai::FRAME_WIDTH_RANGE.end())
}

/// The columns a line may take, counted on the safe side.
fn safe_cols(text: &str) -> usize {
    text.chars()
        .map(|c| if (' '..='~').contains(&c) { 1 } else { 2 })
        .sum()
}

fn one_row(text: &str, cols: usize) -> Text {
    let row = Text::own(&format!(" {text}"));
    row.wrap(cols.max(2)).into_iter().next().unwrap_or(row)
}

/// The rows of the page on a screen of `cols` x `rows`, in `lang`.
/// Before the choices are offered (`choice` is `None`), the line under
/// the window may take their row too.
fn page(
    lang: Lang,
    cols: usize,
    rows: usize,
    lines: &[String],
    choice: Option<bool>,
    bottom: &str,
) -> Vec<Text> {
    let w = cols - 4;
    let h = rows - AROUND;
    let head = format!("- {} ", text(lang, TITLE));
    // Counted in columns: a title in a wide script takes two a
    // character.
    let rest = (cols - 2).saturating_sub(pezate_i18n::width(&head));
    let mut out = vec![Text::own(&format!("+{head}{}+", "-".repeat(rest)))];
    for i in 0..h {
        let line = lines.get(i).map_or("", String::as_str);
        let pad = w.saturating_sub(safe_cols(line));
        out.push(Text::own(&format!("| {line}{} |", " ".repeat(pad))));
    }
    out.push(Text::own(&format!("+{}+", "-".repeat(cols - 2))));
    match choice {
        None => {
            // No choice yet: the line under the window on the two rows,
            // so that its last words are not cut.
            let row = Text::own(&format!(" {bottom}"));
            let mut two = row.wrap(cols.max(2)).into_iter();
            let first = two.next().unwrap_or_else(|| Text::own(""));
            match two.next() {
                Some(second) => {
                    out.push(first);
                    out.push(second);
                }
                None => {
                    out.push(Text::own(""));
                    out.push(first);
                }
            }
        }
        Some(cont) => {
            let mark = |on: bool| if on { ">" } else { " " };
            let choices = format!(
                "{} [ {} ]   {} [ {} ]",
                mark(!cont),
                text(lang, DO_NOT_WRITE),
                mark(cont),
                text(lang, CONTINUE)
            );
            out.push(one_row(&choices, cols));
            out.push(one_row(bottom, cols));
        }
    }
    out
}

fn is_stop(k: &Key) -> bool {
    matches!(k, Key::Char('q') | Key::Esc | Key::Ctrl('c' | 'z' | '\\'))
}

/// Show `review` on `term` until the person takes a choice or stops.
/// `Some` only when [`CONTINUE`] was taken after the end was shown.
pub fn show<D: Device>(
    term: &mut Term<D>,
    review: &Review,
    lang: Lang,
) -> io::Result<Option<ReadToEnd>> {
    let mut size = term.size();
    'layout: loop {
        let big = size.is_some_and(|s| s.cols >= MIN_SIZE.cols && s.rows >= MIN_SIZE.rows);
        let (cols, rows) = size.map_or((0, 0), |s| (usize::from(s.cols), usize::from(s.rows)));
        let mut reader = Reader::new(
            review,
            text_width(size.map_or(0, |s| s.cols)),
            rows.saturating_sub(AROUND),
        );
        // Continue is never chosen at the start.
        let mut cont = false;
        let mut paint = true;
        loop {
            if paint {
                if big {
                    let was_read = reader.was_read_to_end();
                    let lines: Vec<String> = reader
                        .window()
                        .iter()
                        .map(|l| l.text().to_string())
                        .collect();
                    let (n, m) = reader.position();
                    let bottom = if was_read {
                        text(lang, CHOOSE).to_string()
                    } else {
                        text(lang, READ_ON)
                            .replace("{n}", &n.to_string())
                            .replace("{m}", &m.to_string())
                    };
                    let choice = was_read.then_some(cont);
                    term.paint(&page(lang, cols, rows, &lines, choice, &bottom), None)?;
                    reader.drawn();
                    if !was_read && reader.was_read_to_end() {
                        // The end is on the screen now: nothing typed
                        // or pasted before it answers; then the same
                        // window again, with the choices under it.
                        term.discard_input()?;
                        continue;
                    }
                } else {
                    let small = Text::own(text(lang, TOO_SMALL)).wrap(cols.max(2));
                    term.paint(&small, None)?;
                }
            }
            paint = true;
            let k = match term.next_event(None)? {
                Event::Key(k) => k,
                Event::Resize(s) => {
                    size = Some(s);
                    continue 'layout;
                }
                Event::Closed => return Ok(None),
                Event::Paste(_) | Event::Timeout => {
                    paint = false;
                    continue;
                }
            };
            if is_stop(&k) {
                return Ok(None);
            }
            if !big {
                paint = false;
                continue;
            }
            let read = reader.was_read_to_end();
            match k {
                Key::Up | Key::Char('k') => reader.line_up(),
                Key::Down | Key::Char('j') => reader.line_down(),
                Key::PageUp => reader.page_up(),
                Key::PageDown | Key::Char(' ') => reader.page_down(),
                Key::Home | Key::Char('g') => reader.home(),
                Key::End | Key::Char('G') => reader.end(),
                Key::Left | Key::Right | Key::Tab | Key::BackTab if read => cont = !cont,
                Key::Enter if read => {
                    if !cont {
                        return Ok(None);
                    }
                    return Ok(reader.read_to_end());
                }
                _ => paint = false,
            }
        }
    }
}

/// Take the terminal, show `review` with the page's texts in `lang`,
/// give the terminal back, and give the frame to answer with
/// ([`answer`]). An error of the terminal is
/// [`crate::stop::TERMINAL_FAILED`].
pub fn run_page<D: Device>(dev: D, review: &Review, lang: Lang) -> ([u8; 4], Vec<u8>) {
    let failed = || {
        (
            crate::STOP,
            crate::stop::TERMINAL_FAILED.as_bytes().to_vec(),
        )
    };
    let Ok(mut term) = Term::enter(dev) else {
        return failed();
    };
    let shown = show(&mut term, review, lang);
    let left = term.leave();
    match (shown, left) {
        (Ok(read), Ok(())) => answer(review, read),
        _ => failed(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use pezate_review::{CheckValue, Row};
    use pezate_setup_screen::fake::{fake, Step};
    use pezate_term::Size;

    const END: &[u8] = b"\x1b[F";
    const RIGHT: &[u8] = b"\x1b[C";

    fn review(rows: usize) -> Review {
        let mut r = vec![Row::fixed("== Review and save ==").unwrap()];
        for i in 0..rows {
            r.push(Row::data(&format!("line {i}")).unwrap());
        }
        r.push(Row::data("the last line").unwrap());
        Review::new(QuestionKind::SetupWrite, CheckValue::setup([7; 32]), r).unwrap()
    }

    fn run_script(rv: &Review, script: Vec<Step>) -> ([u8; 4], Vec<u8>, String) {
        let (dev, shared) = fake(script);
        let (tag, body) = run_page(dev, rv, Lang::En);
        let out = String::from_utf8_lossy(&shared.borrow().out).into_owned();
        (tag, body, out)
    }

    fn typed(keys: &[&[u8]]) -> Vec<Step> {
        keys.iter().map(|k| Step::Type(k.to_vec())).collect()
    }

    #[test]
    fn continue_after_the_end_answers_with_the_one_confirm() {
        let rv = review(100);
        let (tag, body, out) = run_script(&rv, typed(&[END, RIGHT, b"\r"]));
        assert_eq!(tag, CONFIRM);
        assert_eq!(body, frame::confirm_payload(rv.question(), rv.check()));
        assert!(out.contains("the last line"));
        assert!(out.contains(CONTINUE));
    }

    #[test]
    fn enter_alone_at_the_end_writes_nothing() {
        let rv = review(100);
        let (tag, body, _) = run_script(&rv, typed(&[END, b"\r"]));
        assert_eq!(tag, crate::STOP);
        assert_eq!(body, crate::stop::CANCELLED.as_bytes());
    }

    #[test]
    fn before_the_end_enter_and_the_choice_keys_do_nothing() {
        let rv = review(100);
        // Right and Enter before the end: nothing; then the script ends
        // (the terminal is gone): nothing either.
        let (tag, _, out) = run_script(&rv, typed(&[RIGHT, b"\r", b"\r"]));
        assert_eq!(tag, crate::STOP);
        assert!(!out.contains(CONTINUE), "{out}");
        assert!(!out.contains("the last line"));
    }

    #[test]
    fn every_way_out_stops() {
        let rv = review(3);
        for key in [&b"\x1b"[..], b"q", b"\x03", b"\x1a", b"\x1c"] {
            let (tag, body, _) = run_script(&rv, typed(&[END, RIGHT, key, b"\r"]));
            assert_eq!(tag, crate::STOP, "{key:?}");
            assert_eq!(body, crate::stop::CANCELLED.as_bytes());
        }
    }

    #[test]
    fn what_was_typed_before_the_end_was_shown_does_not_choose() {
        let rv = review(100);
        // Right and Enter right behind the End key: dropped once the end
        // is on the screen; the script then ends.
        let mut script = typed(&[END]);
        script.push(Step::Fast(RIGHT.to_vec()));
        script.push(Step::Fast(b"\r".to_vec()));
        let (tag, _, _) = run_script(&rv, script);
        assert_eq!(tag, crate::STOP);
    }

    #[test]
    fn a_new_size_drops_the_mark_and_the_choice() {
        let rv = review(100);
        let mut script = typed(&[END, RIGHT]);
        script.push(Step::Resize(Size {
            cols: 100,
            rows: 30,
        }));
        script.extend(typed(&[b"\r"]));
        let (tag, _, _) = run_script(&rv, script);
        assert_eq!(tag, crate::STOP);
        // Read to the end again at the new size: Continue is chosen
        // again only by its key.
        let mut script = typed(&[END, RIGHT]);
        script.push(Step::Resize(Size {
            cols: 100,
            rows: 30,
        }));
        script.extend(typed(&[END, b"\r"]));
        let (tag, _, _) = run_script(&rv, script);
        assert_eq!(tag, crate::STOP);
        let mut script = typed(&[END, RIGHT]);
        script.push(Step::Resize(Size {
            cols: 100,
            rows: 30,
        }));
        script.extend(typed(&[END, RIGHT, b"\r"]));
        let (tag, _, _) = run_script(&rv, script);
        assert_eq!(tag, CONFIRM);
    }

    /// The top of the frame is as wide as the screen in every language:
    /// the title is counted in columns, not bytes.
    #[test]
    fn the_title_frame_is_counted_in_columns() {
        for lang in [Lang::En, Lang::Ja] {
            for cols in [80usize, 100, 132] {
                let rows = page(lang, cols, 24, &[], None, "x");
                assert_eq!(rows.len(), 23);
                let top = &rows[0];
                assert_eq!(top.cols(), cols, "{lang:?} {cols}: {}", top.as_str());
                assert!(top
                    .as_str()
                    .starts_with(&format!("+- {} -", text(lang, TITLE))));
                assert!(top.as_str().ends_with("-+"));
                // The window and the bottom of the frame.
                for r in &rows[1..21] {
                    assert_eq!(r.cols(), cols, "{}", r.as_str());
                }
            }
        }
    }

    /// The page's texts in Japanese are the agreed ones; every other
    /// language shows English.
    #[test]
    fn the_page_s_texts_are_in_the_setup_s_language() {
        assert_eq!(
            text(Lang::Ja, TITLE),
            "\u{78ba}\u{304b}\u{3081}\u{3066}\u{4fdd}\u{5b58}"
        );
        assert_eq!(
            text(Lang::Ja, DO_NOT_WRITE),
            "\u{66f8}\u{304d}\u{8fbc}\u{307e}\u{306a}\u{3044}"
        );
        assert_eq!(
            text(Lang::Ja, CONTINUE),
            "\u{6700}\u{5f8c}\u{306e}\u{78ba}\u{304b}\u{3081}\u{3078}\u{9032}\u{3080}"
        );
        assert_eq!(
            text(Lang::Ja, CHOOSE),
            "Left/Right \u{304b} Tab \u{3067}\u{9078}\u{3076}  Enter \u{3067}\u{6c7a}\u{3081}\u{308b}  Esc \u{66f8}\u{304b}\u{305a}\u{306b}\u{3084}\u{3081}\u{308b}"
        );
        assert_eq!(
            text(Lang::Ja, READ_ON),
            "{m} \u{884c}\u{4e2d} {n} \u{884c}\u{3002}Down\u{30fb}PgDn\u{30fb}Space \u{3067}\u{7d42}\u{308f}\u{308a}\u{307e}\u{3067}\u{8aad}\u{3080}  Esc \u{66f8}\u{304b}\u{305a}\u{306b}\u{3084}\u{3081}\u{308b}"
        );
        assert!(text(Lang::Ja, TOO_SMALL).starts_with("\u{7aef}\u{672b}\u{304c}"));
        assert_eq!(
            READ_ON,
            "Line {n} of {m}. Down, PgDn or Space: read to the end. Esc: stop without writing."
        );
        for lang in Lang::ALL {
            if lang == Lang::Ja {
                continue;
            }
            for (_, en) in KEYED {
                assert_eq!(text(lang, en), *en, "{lang:?}");
            }
        }
        assert_eq!(lang_of("ja"), Lang::Ja);
        assert_eq!(lang_of("other"), Lang::Other);
        assert_eq!(lang_of("xx"), Lang::En);
        let errors = pezate_i18n::check_keyed_in("draw.", KEYED, &["Esc", "Enter"], LANGS);
        assert!(errors.is_empty(), "{errors:?}");
    }

    /// A Japanese page: its own texts in Japanese, the rows as root sent
    /// them, and the line under the window whole on a terminal 80 wide.
    #[test]
    fn a_japanese_page_shows_its_texts_and_the_whole_key_line() {
        let rv = review(100);
        let (dev, shared) = fake(typed(&[END, RIGHT, b"\r"]));
        let (tag, _) = run_page(dev, &rv, Lang::Ja);
        assert_eq!(tag, CONFIRM);
        let out = String::from_utf8_lossy(&shared.borrow().out).into_owned();
        assert!(out.contains(text(Lang::Ja, TITLE)), "{out}");
        assert!(out.contains(text(Lang::Ja, CONTINUE)));
        assert!(out.contains(text(Lang::Ja, DO_NOT_WRITE)));
        assert!(!out.contains(CONTINUE));
        // English before the end: the key line is long, and its last
        // words are on the screen.
        let (dev, shared) = fake(typed(&[b"\x1b"]));
        let _ = run_page(dev, &rv, Lang::En);
        let out = String::from_utf8_lossy(&shared.borrow().out).into_owned();
        // The two rows under the window: the words before and after
        // the break are both drawn.
        assert!(out.contains(" Line 19 of 102. "), "{out}");
        assert!(out.contains("Esc: stop"), "{out}");
        assert!(out.contains("writing."), "{out}");
    }

    #[test]
    fn only_a_review_of_the_setup_is_taken() {
        let rv = review(2);
        assert_eq!(take_review(&frame::encode_review(&rv)).unwrap(), rv);
        let approve = Review::new(
            QuestionKind::ApproveStage1,
            CheckValue::approval("sha256:ab", "id1").unwrap(),
            vec![Row::data("x").unwrap()],
        )
        .unwrap();
        assert_eq!(
            take_review(&frame::encode_review(&approve)),
            Err(crate::stop::REVIEW_INVALID)
        );
        let mut bad = frame::encode_review(&rv);
        bad.push(0);
        assert_eq!(take_review(&bad), Err(crate::stop::REVIEW_INVALID));
        assert_eq!(take_review(b""), Err(crate::stop::REVIEW_INVALID));
    }

    #[test]
    fn a_small_terminal_shows_no_choice() {
        let rv = review(3);
        let (dev, shared) = fake(typed(&[END, RIGHT, b"\r"]));
        shared.borrow_mut().size = Some(Size { cols: 60, rows: 20 });
        let (tag, _) = run_page(dev, &rv, Lang::En);
        assert_eq!(tag, crate::STOP);
        let out = String::from_utf8_lossy(&shared.borrow().out).into_owned();
        assert!(out.contains("too small"), "{out}");
        assert!(!out.contains(CONTINUE));
    }

    #[test]
    fn after_ready_only_a_review_frame_is_read() {
        use crate::{wait_review, After};
        use rustix::net::{socketpair, AddressFamily, SocketFlags, SocketType};
        use std::os::fd::AsFd;
        use std::time::{Duration, Instant};
        let soon = || Instant::now() + Duration::from_secs(5);
        let pair = || {
            socketpair(
                AddressFamily::UNIX,
                SocketType::STREAM,
                SocketFlags::CLOEXEC,
                None,
            )
            .unwrap()
        };
        // Closed with nothing sent.
        let (a, b) = pair();
        drop(b);
        assert_eq!(wait_review(a.as_fd(), soon()), After::Closed);
        // One review frame.
        let (a, b) = pair();
        let payload = frame::encode_review(&review(2));
        let mut bytes = Vec::new();
        frame::write_frame(&mut bytes, frame::REVIEW, &payload).unwrap();
        rustix::io::write(&b, &bytes).unwrap();
        assert_eq!(wait_review(a.as_fd(), soon()), After::Review(payload));
        // Another tag, a length over the limit, a frame cut short.
        for head in [
            b"CNFM\0\0\0\x01x".to_vec(),
            [&b"REVW"[..], &u32::MAX.to_be_bytes()].concat(),
            b"REVW\0\0\0\x09abc".to_vec(),
        ] {
            let (a, b) = pair();
            rustix::io::write(&b, &head).unwrap();
            drop(b);
            assert_eq!(wait_review(a.as_fd(), soon()), After::Refused, "{head:?}");
        }
        // Nothing within the deadline.
        let (a, _b) = pair();
        let r = wait_review(a.as_fd(), Instant::now() + Duration::from_millis(100));
        assert_eq!(r, After::Refused);
    }
}

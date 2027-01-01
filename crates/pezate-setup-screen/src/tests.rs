// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use pezate_i18n::Lang;
use pezate_term::Size;

use crate::fake::{fake, key, paste, typed, Fake, Shared, Step, COOKED};
use crate::texts as t;
use crate::{BackAsk, Block, Choice, Extra, Form, Page, Picked, Shown, Sink, Stopped, Until};

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

fn form(script: Vec<Step>) -> (Form<Fake>, Rc<RefCell<Shared>>) {
    let (dev, shared) = fake(script);
    (
        Form::enter(dev, Lang::En, "pezate setup", &[]).unwrap(),
        shared,
    )
}

fn page(lines: &[&str]) -> Page {
    Page {
        step: "A step".to_string(),
        body: lines.iter().map(|l| Block::Own((*l).to_string())).collect(),
        help: "What this step decides.".to_string(),
    }
}

fn choices(labels: &[&str]) -> Vec<Choice> {
    labels
        .iter()
        .map(|l| Choice {
            label: (*l).to_string(),
            detail: Vec::new(),
        })
        .collect()
}

struct Line(String);
impl Sink for Line {
    fn push(&mut self, c: char) {
        self.0.push(c);
    }
    fn pop(&mut self) {
        self.0.pop();
    }
    fn clear(&mut self) {
        self.0.clear();
    }
    fn shown(&self) -> Shown<'_> {
        Shown::Text(&self.0)
    }
}

struct Hidden(String);
impl Sink for Hidden {
    fn push(&mut self, c: char) {
        self.0.push(c);
    }
    fn pop(&mut self) {
        self.0.pop();
    }
    fn clear(&mut self) {
        self.0.clear();
    }
    fn shown(&self) -> Shown<'_> {
        Shown::Stars(self.0.chars().count())
    }
}

const SEND: Picked = Picked::Choice(1);
const DO_NOT_SEND: Picked = Picked::Choice(0);

/// The deciding page of the tests: "Do not send" first, where the
/// cursor starts.
fn decide(f: &mut Form<Fake>) -> Result<Picked, Stopped> {
    f.radio(
        &page(&["Send?"]),
        &choices(&["Do not send", "Send"]),
        0,
        None,
    )
}

#[test]
fn a_page_is_a_frame_with_the_band_the_text_and_the_keys() {
    let (mut f, s) = form(Vec::new());
    assert_eq!(f.read(&page(&["Hello."])), Err(Stopped));
    let s = s.borrow();
    let all = s.plain();
    let screen: Vec<&str> = all.lines().filter(|l| !l.is_empty()).collect();
    assert_eq!(screen.len(), 24, "{all}");
    assert_eq!(screen[0], format!("+{}+", "-".repeat(78)));
    assert!(screen[1].starts_with("| pezate setup"), "{}", screen[1]);
    assert!(screen[1].ends_with("A step |"), "{}", screen[1]);
    assert!(screen[3].starts_with("| Hello."), "{}", screen[3]);
    assert_eq!(
        screen[22].trim_end_matches([' ', '|']),
        format!("| {}", t::KEYS_READ)
    );
    assert_eq!(screen[23], screen[0]);
    assert!(screen.iter().all(|r| r.is_ascii() && r.len() == 80));
}

/// With one choice to make the mark moves with the cursor, and Enter
/// answers with the row the cursor is on; Space is not needed and does
/// nothing.
#[test]
fn the_mark_moves_with_the_cursor_and_enter_takes_its_row() {
    let c = choices(&["One", "Two", "Three"]);
    let (mut f, s) = form(typed(&[key::DOWN, key::DOWN, key::ENTER]));
    assert_eq!(
        f.radio(&page(&["Pick."]), &c, 0, None),
        Ok(Picked::Choice(2))
    );
    let text = s.borrow().plain();
    assert!(text.contains("> (*) Three"), "{text}");
    assert!(text.contains("> (*) Two"), "{text}");
    assert!(!text.contains("  (*) "), "{text}");
    assert!(!text.contains("> ( ) "), "{text}");
    let (mut f, _) = form(typed(&[key::DOWN, key::UP, key::UP, key::ENTER]));
    assert_eq!(
        f.radio(&page(&["Pick."]), &c, 0, None),
        Ok(Picked::Choice(0))
    );
    let (mut f, _) = form(typed(&[key::SPACE, key::DOWN, key::SPACE, key::ENTER]));
    assert_eq!(
        f.radio(&page(&["Pick."]), &c, 0, None),
        Ok(Picked::Choice(1))
    );
    // The key hints of the two kinds of list.
    assert!(text.contains(t::KEYS_RADIO), "{text}");
    let mut checked = [true];
    let (mut f, s) = form(Vec::new());
    assert_eq!(
        f.checks(&page(&["Pick."]), &c[..1], &mut checked),
        Err(Stopped)
    );
    assert!(s.borrow().plain().contains(t::KEYS_CHECKS));
}

#[test]
fn the_cursor_starts_where_the_program_says() {
    let (mut f, s) = form(typed(&[key::ENTER]));
    assert_eq!(decide(&mut f), Ok(DO_NOT_SEND));
    let text = s.borrow().plain();
    assert!(text.contains("> (*) Do not send"), "{text}");
    assert!(text.contains("  ( ) Send"), "{text}");
    let c = choices(&["One", "Two", "Three"]);
    let (mut f, _) = form(typed(&[key::ENTER]));
    assert_eq!(
        f.radio(&page(&["Pick."]), &c, 2, None),
        Ok(Picked::Choice(2))
    );
    // A start past the end is the last choice.
    let (mut f, _) = form(typed(&[key::ENTER]));
    assert_eq!(
        f.radio(&page(&["Pick."]), &c, 9, None),
        Ok(Picked::Choice(2))
    );
}

#[test]
fn an_extra_key_answers_without_a_choice_and_is_in_the_hints() {
    let c = choices(&["Do not send", "Send"]);
    let extra = Extra {
        key: 'v',
        hint: "v Exact bytes".to_string(),
    };
    let (mut f, s) = form(typed(&[key::DOWN, b"v"]));
    assert_eq!(
        f.radio(&page(&["Send?"]), &c, 0, Some(&extra)),
        Ok(Picked::Key)
    );
    let text = s.borrow().plain();
    assert!(
        text.contains(&format!("{}  v Exact bytes", t::KEYS_RADIO)),
        "{text}"
    );
    // Without it the letter is no key of the page.
    let (mut f, _) = form(typed(&[b"v", key::ENTER]));
    assert_eq!(f.radio(&page(&["Send?"]), &c, 0, None), Ok(DO_NOT_SEND));
}

#[test]
fn nothing_typed_before_the_page_was_shown_answers_it() {
    for ahead in [
        b"\r".to_vec(),
        b"\r\r\r".to_vec(),
        b"\x1b[B\r".to_vec(),
        b"\x1b[B".to_vec(),
        b"y\r".to_vec(),
    ] {
        // The script ends after the typed-ahead bytes: the page ends
        // without an answer.
        let (mut f, s) = form(vec![Step::Ahead(ahead.clone())]);
        assert_eq!(decide(&mut f), Err(Stopped), "{ahead:?}");
        assert!(s.borrow().discards >= 1);
        // And the cursor did not move: Enter after it does not send.
        let (mut f, _) = form(vec![
            Step::Ahead(ahead.clone()),
            Step::Type(key::ENTER.to_vec()),
        ]);
        assert_eq!(decide(&mut f), Ok(DO_NOT_SEND), "{ahead:?}");
    }
}

#[test]
fn a_paste_or_text_streaming_in_is_never_enter_or_a_choice() {
    // A paste with the keys of Send: ignored on a page of choices.
    let (mut f, _) = form(vec![
        Step::Type(paste("\x1b[B\r\n\r")),
        Step::Type(key::ENTER.to_vec()),
        Step::Type(key::ENTER.to_vec()),
    ]);
    assert_eq!(decide(&mut f), Ok(DO_NOT_SEND));
    // A terminal without bracketed paste: the line end of text that
    // streams in is followed by more bytes at once, so it is no Enter.
    let (mut f, _) = form(vec![
        Step::Type(b"\x1b[B".to_vec()),
        Step::Fast(b"\rmore".to_vec()),
    ]);
    assert_eq!(decide(&mut f), Err(Stopped));
    // A paste into a field never ends the field.
    let (mut f, _) = form(vec![
        Step::Type(paste("abc\rdef\n")),
        Step::Type(key::ENTER.to_vec()),
    ]);
    let mut line = Line(String::new());
    assert_eq!(f.field(&page(&["Name:"]), &mut line, None), Ok(()));
    assert!(line.0.starts_with("abc"), "{:?}", line.0);
    assert!(line.0.contains("def"), "{:?}", line.0);
}

/// A lone line feed is not Enter (the key reader gives it as Ctrl-J):
/// it answers no page, on its own or after the cursor was moved.
#[test]
fn a_lone_line_feed_never_answers_a_page() {
    for script in [
        typed(&[b"\n"]),
        typed(&[b"\n", b"\n", b"\n"]),
        typed(&[key::DOWN, b"\n"]),
        typed(&[key::DOWN, b"\n", b" \n"]),
    ] {
        let (mut f, _) = form(script);
        assert_eq!(decide(&mut f), Err(Stopped));
    }
    let c = choices(&["One", "Two"]);
    let mut checked = [true, false];
    let (mut f, _) = form(typed(&[b"\n"]));
    assert_eq!(
        f.checks(&page(&["Changes."]), &c, &mut checked),
        Err(Stopped)
    );
    assert_eq!(checked, [true, false]);
    let (mut f, _) = form(typed(&[b"abc", b"\n"]));
    let mut line = Line(String::new());
    assert_eq!(f.field(&page(&["Name:"]), &mut line, None), Err(Stopped));
    // At the question before stopping it answers nothing either.
    let (mut f, _) = form(typed(&[key::CTRL_C, key::DOWN, b"\n"]));
    assert_eq!(decide(&mut f), Err(Stopped));
    let (mut f, _) = form(typed(&[
        key::CTRL_C,
        key::DOWN,
        b"\n",
        key::UP,
        key::ENTER,
        key::ENTER,
    ]));
    assert_eq!(decide(&mut f), Ok(DO_NOT_SEND));
}

/// The byte 0x9B starts a control sequence like ESC [ (0x9B B is
/// Down): it moves the cursor like the key, and like the key it
/// answers nothing. Enter is still the only key that answers.
#[test]
fn an_eight_bit_control_sequence_never_answers_a_page() {
    let down: &[u8] = &[0x9b, b'B'];
    for script in [
        typed(&[down]),
        typed(&[down, down, down]),
        typed(&[&[0x9b], b"B"]),
        typed(&[&[0x9b, b'B', 0x9b, b'A', 0x9b, b'F']]),
        typed(&[down, b"\n"]),
        typed(&[&[0x9b, b'\r']]),
        typed(&[&[0x9b, b'B', b'\r']]),
    ] {
        let (mut f, _) = form(script);
        assert_eq!(decide(&mut f), Err(Stopped));
    }
    // It is the Down key: the mark is on "Send" and the screen says so
    // before Enter answers.
    let (mut f, s) = form(typed(&[down, key::ENTER]));
    assert_eq!(decide(&mut f), Ok(SEND));
    assert!(s.borrow().plain().contains("> (*) Send"));
    let c = choices(&["One", "Two"]);
    let mut checked = [true, true];
    let (mut f, _) = form(typed(&[down, key::ENTER]));
    assert_eq!(f.checks(&page(&["Changes."]), &c, &mut checked), Ok(()));
    assert_eq!(checked, [true, true]);
}

/// When the key reader dropped input (a sequence it does not know, one
/// too long, a paste on a page of choices), a key that came with it is
/// not taken: the page is drawn again and the input dropped first.
#[test]
fn a_key_that_came_with_dropped_input_is_not_taken() {
    let unknown: &[u8] = b"\x1b[12;40R";
    let long = [b"\x1b[".as_slice(), &[b'1'; 300], b"~"].concat();
    let enter = || Step::Type(key::ENTER.to_vec());
    let draws = |s: &Rc<RefCell<Shared>>| s.borrow().plain().matches("Send?").count();
    // A sequence that is too long takes the rest of its read with it:
    // a key in the same input gives no event.
    for (junk, pasted, takes_rest) in [
        (unknown.to_vec(), false, false),
        (long.clone(), false, true),
        (paste("y\r"), true, false),
    ] {
        // Keys in the same input, right behind it (no time passed) or
        // typed ahead of the page being drawn again: none is taken, so
        // Enter does not answer and Down does not move the mark.
        for behind in [
            vec![Step::Type([junk.as_slice(), key::ENTER].concat())],
            vec![Step::Type(
                [junk.as_slice(), key::DOWN, key::ENTER].concat(),
            )],
            vec![Step::Type(junk.clone()), Step::Fast(key::ENTER.to_vec())],
            vec![Step::Type(junk.clone()), Step::Ahead(key::ENTER.to_vec())],
        ] {
            // (The terminal stays for a second, then it is gone.)
            let idle = vec![Step::Idle(Duration::from_secs(1))];
            let (mut f, s) = form([behind.clone(), idle].concat());
            assert_eq!(decide(&mut f), Err(Stopped), "{junk:?}");
            // Drawn when shown and again after the drop, and the input
            // was dropped both times.
            assert!(draws(&s) >= 2, "{junk:?}");
            assert!(s.borrow().discards >= 2, "{junk:?}");
        }
        let mut downs = vec![
            vec![Step::Type([junk.as_slice(), key::DOWN].concat())],
            vec![Step::Type(junk.clone()), Step::Ahead(key::DOWN.to_vec())],
        ];
        if !pasted {
            // (A whole paste is told at once and the page drawn again
            // at once: a key that arrives after that is a key.)
            downs.push(vec![
                Step::Type(junk.clone()),
                Step::Fast(key::DOWN.to_vec()),
            ]);
        }
        for down in downs {
            let (mut f, _) = form([down, vec![enter()]].concat());
            assert_eq!(decide(&mut f), Ok(DO_NOT_SEND), "{junk:?}");
        }
        if !pasted && !takes_rest {
            // Down in the same input as a sequence the reader does not
            // know is a key of its own: it is the key not taken.
            let (mut f, s) = form(vec![
                Step::Type([junk.as_slice(), key::DOWN].concat()),
                enter(),
            ]);
            assert_eq!(decide(&mut f), Ok(DO_NOT_SEND));
            assert!(!s.borrow().plain().contains("(*) Send"));
        }
    }
    // Without dropped input the same keys do choose it.
    let (mut f, _) = form(typed(&[key::DOWN, key::ENTER]));
    assert_eq!(decide(&mut f), Ok(SEND));
}

/// After input was dropped the page is drawn again and the input
/// dropped at once, not only when the next key arrives: the first key
/// pressed after that, in a read of its own, counts. Nobody has to
/// press Enter twice.
#[test]
fn the_first_key_pressed_after_dropped_input_counts() {
    let long = [b"\x1b[".as_slice(), &[b'1'; 300], b"~"].concat();
    let long_string = [b"\x1b]0;".as_slice(), &[b'a'; 300], b"\x07"].concat();
    let enter = || Step::Type(key::ENTER.to_vec());
    let down = || Step::Type(key::DOWN.to_vec());
    let draws = |s: &Rc<RefCell<Shared>>| s.borrow().plain().matches("Send?").count();
    for junk in [
        // Text pasted on a terminal without the paste marks: its line
        // end is no Enter and is dropped.
        b"x\r".to_vec(),
        b"some text\r\nmore\r".to_vec(),
        // A sequence that is too long, alone and with keys behind it
        // in the same read.
        long.clone(),
        [long.as_slice(), key::DOWN, key::ENTER].concat(),
        long_string,
        // A sequence the reader does not know; a reply of the terminal.
        b"\x1b[12;40R".to_vec(),
        b"\x1b[?62;4c".to_vec(),
        // A paste on a page of choices, and one that is too long.
        paste("y\r"),
        paste(&"a".repeat(pezate_term::keys::PASTE_MAX + 1)),
    ] {
        // One Enter, pressed later: it answers, and with the row the
        // cursor started on.
        let (mut f, s) = form(vec![Step::Type(junk.clone()), enter()]);
        assert_eq!(decide(&mut f), Ok(DO_NOT_SEND), "{junk:?}");
        // The page was drawn again and the input dropped again before
        // that Enter was read.
        assert!(draws(&s) >= 2, "{junk:?}");
        assert!(s.borrow().discards >= 2, "{junk:?}");
        // The keys pressed later are keys: Down, then Enter, sends.
        let (mut f, _) = form(vec![Step::Type(junk.clone()), down(), enter()]);
        assert_eq!(decide(&mut f), Ok(SEND), "{junk:?}");
        // Nothing of the dropped input answered: without a key after
        // it there is no answer.
        let (mut f, _) = form(vec![Step::Type(junk.clone())]);
        assert_eq!(decide(&mut f), Err(Stopped), "{junk:?}");
    }
    // The same at a field and at boxes: one Enter after the drop.
    let (mut f, _) = form(vec![Step::Type(b"abc".to_vec()), Step::Type(long), enter()]);
    let mut line = Line(String::new());
    assert_eq!(f.field(&page(&["Name:"]), &mut line, None), Ok(()));
    assert_eq!(line.0, "abc");
    let c = choices(&["One", "Two"]);
    let mut checked = [true, false];
    let (mut f, _) = form(vec![Step::Type(b"\x1b[12;40R \r".to_vec()), enter()]);
    assert_eq!(f.checks(&page(&["Changes."]), &c, &mut checked), Ok(()));
    assert_eq!(checked, [true, false]);
}

/// Ctrl-C right behind dropped input still opens the question before
/// stopping (its cursor on going on); Esc there is not taken, and at
/// the question itself nothing right behind dropped input is taken.
#[test]
fn ctrl_c_behind_dropped_input_still_opens_the_stop_question() {
    let junk: &[u8] = b"\x1b[12;40R";
    for stop in [key::CTRL_C, b"\x04".as_slice(), b"\x1a", b"\x1c"] {
        let both = [junk, stop].concat();
        let (mut f, s) = form(vec![Step::Type(both.clone())]);
        assert_eq!(decide(&mut f), Err(Stopped), "{stop:?}");
        let text = s.borrow().screen_text();
        assert!(text.contains(t::STOP_QUESTION), "{text}");
        assert!(text.contains(&format!("> (*) {}", t::STOP_KEEP)), "{text}");
        // Enter there goes on, and the page takes its answer after it.
        let (mut f, _) = form(vec![
            Step::Type(both.clone()),
            Step::Type(key::ENTER.to_vec()),
            Step::Type(key::ENTER.to_vec()),
        ]);
        assert_eq!(decide(&mut f), Ok(DO_NOT_SEND), "{stop:?}");
        // Choosing to stop stops.
        let (mut f, _) = form(vec![
            Step::Type(both),
            Step::Type(key::DOWN.to_vec()),
            Step::Type(key::ENTER.to_vec()),
        ]);
        assert_eq!(decide(&mut f), Err(Stopped), "{stop:?}");
    }
    // Ctrl-C in the read of a sequence that was too long is no key.
    let long = [b"\x1b[".as_slice(), &[b'1'; 300], b"~", key::CTRL_C].concat();
    let (mut f, s) = form(vec![Step::Type(long)]);
    assert_eq!(decide(&mut f), Err(Stopped));
    assert!(!s.borrow().plain().contains(t::STOP_QUESTION));
    // Esc behind dropped input opens nothing.
    let (mut f, s) = form(vec![
        Step::Type(junk.to_vec()),
        Step::Fast(b"\x1b".to_vec()),
        Step::Type(key::ENTER.to_vec()),
    ]);
    assert_eq!(decide(&mut f), Ok(DO_NOT_SEND));
    assert!(!s.borrow().plain().contains(t::STOP_QUESTION));
    // At the question before stopping, Ctrl-C pressed again stops; one
    // right behind dropped input is not taken, and the question stays.
    let (mut f, s) = form(vec![
        Step::Type(key::CTRL_C.to_vec()),
        Step::Type([junk, key::CTRL_C].concat()),
        Step::Type(key::ENTER.to_vec()),
        Step::Type(key::ENTER.to_vec()),
    ]);
    assert_eq!(decide(&mut f), Ok(DO_NOT_SEND));
    assert!(s.borrow().plain().contains(t::STOP_QUESTION));
    // While the terminal is too small it is not taken either.
    let (mut f, _) = form(vec![
        Step::Resize(Size { cols: 60, rows: 10 }),
        Step::Type([junk, key::CTRL_C].concat()),
        Step::Resize(Size { cols: 80, rows: 24 }),
        Step::Type(key::ENTER.to_vec()),
    ]);
    assert_eq!(decide(&mut f), Ok(DO_NOT_SEND));
}

#[test]
fn enter_and_space_scroll_until_the_last_row_was_shown() {
    let lines: Vec<String> = (1..=40).map(|n| format!("Line {n}.")).collect();
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    let c = choices(&["No", "Yes"]);
    // 40 lines and two choices in a window of 18 rows: three pages.
    let (mut f, s) = form(typed(&[key::SPACE, key::ENTER]));
    assert_eq!(f.radio(&page(&refs), &c, 0, None), Err(Stopped));
    let text = s.borrow().plain();
    assert!(text.contains("( ) Yes"), "{text}");
    assert!(text.contains(" ^ "), "{text}");
    let (mut f, _) = form(typed(&[key::ENTER, key::ENTER, key::ENTER]));
    assert_eq!(f.radio(&page(&refs), &c, 0, None), Ok(Picked::Choice(0)));
    // More below is marked on the frame.
    let (mut f, s) = form(Vec::new());
    assert_eq!(f.read(&page(&refs)), Err(Stopped));
    assert!(s.borrow().plain().contains(" v -+"));
}

/// Enter and Space act on the row of the cursor only while that row
/// is in the window. When it is outside (the window was moved away),
/// the key only brings the row back into the window: no box is
/// checked or unchecked and nothing is chosen.
#[test]
fn enter_and_space_only_show_a_cursor_row_outside_the_window() {
    let lines: Vec<String> = (1..=40).map(|n| format!("Line {n}.")).collect();
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    let c = choices(&["First", "Second"]);
    let home: &[u8] = b"\x1b[H";
    // The end was shown, then the window went back to the top: the
    // boxes are 40 rows below it.
    for act in [key::SPACE, key::ENTER] {
        let mut checked = [true, false];
        let (mut f, s) = form(typed(&[key::END, key::DOWN, home, act]));
        assert_eq!(f.checks(&page(&refs), &c, &mut checked), Err(Stopped));
        assert_eq!(checked, [true, false], "{act:?}");
        // The key showed the row of the cursor.
        let screen = s.borrow().screen_text();
        assert!(screen.contains("> [ ] Second"), "{screen}");
    }
    // The same key again, now on a row that is seen, acts.
    let mut checked = [true, false];
    let (mut f, _) = form(typed(&[
        key::END,
        key::DOWN,
        home,
        key::SPACE,
        key::SPACE,
        home,
        key::ENTER,
        key::ENTER,
    ]));
    assert_eq!(f.checks(&page(&refs), &c, &mut checked), Ok(()));
    assert_eq!(checked, [true, true]);
    // With one choice to make: Enter does not answer with a row that
    // is not in the window.
    let (mut f, s) = form(typed(&[
        key::END,
        key::DOWN,
        key::PAGE_UP,
        key::PAGE_UP,
        key::ENTER,
    ]));
    assert_eq!(f.radio(&page(&refs), &c, 0, None), Err(Stopped));
    assert!(s.borrow().screen_text().contains("> (*) Second"));
    let (mut f, _) = form(typed(&[
        key::END,
        key::DOWN,
        key::PAGE_UP,
        key::PAGE_UP,
        key::ENTER,
        key::ENTER,
    ]));
    assert_eq!(f.radio(&page(&refs), &c, 0, None), Ok(Picked::Choice(1)));
    // A field that was scrolled away is shown again before Enter ends
    // it.
    let mut line = Line(String::new());
    let (mut f, _) = form(typed(&[b"abc", key::PAGE_UP, key::PAGE_UP, key::ENTER]));
    assert_eq!(f.field(&page(&refs), &mut line, None), Err(Stopped));
    let mut line = Line(String::new());
    let (mut f, _) = form(typed(&[
        b"abc",
        key::PAGE_UP,
        key::PAGE_UP,
        key::ENTER,
        key::ENTER,
    ]));
    assert_eq!(f.field(&page(&refs), &mut line, None), Ok(()));
    assert_eq!(line.0, "abc");
}

#[test]
fn boxes_are_checked_and_unchecked_with_space() {
    let c = choices(&["First", "Second", "Third"]);
    let mut checked = [true, true, false];
    let (mut f, s) = form(typed(&[
        key::SPACE,
        key::DOWN,
        key::DOWN,
        key::SPACE,
        key::ENTER,
    ]));
    assert_eq!(f.checks(&page(&["Changes."]), &c, &mut checked), Ok(()));
    assert_eq!(checked, [false, true, true]);
    let text = s.borrow().plain();
    assert!(text.contains("  [ ] First"), "{text}");
    assert!(text.contains("> [x] Third"), "{text}");
    // Moving alone checks nothing.
    let mut checked = [false, false, false];
    let (mut f, _) = form(typed(&[key::DOWN, key::DOWN, key::ENTER]));
    assert_eq!(f.checks(&page(&["Changes."]), &c, &mut checked), Ok(()));
    assert_eq!(checked, [false, false, false]);
}

/// A page of 40 lines and 12 choices: 64 rows in a window of 18 (its
/// top at 0, 18, 36 and at the end 46). The first rows of the choices
/// are 41, 43, ... 63: only the last two windows show any.
fn long_page() -> (Page, Vec<Choice>) {
    let lines: Vec<String> = (1..=40).map(|n| format!("Line {n}.")).collect();
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    let labels: Vec<String> = (1..=12).map(|n| format!("Change {n}")).collect();
    let labels: Vec<&str> = labels.iter().map(String::as_str).collect();
    (page(&refs), choices(&labels))
}

fn start_checks() -> [bool; 12] {
    let mut checked = [false; 12];
    for (n, c) in checked.iter_mut().enumerate() {
        *c = n % 2 == 0;
    }
    checked
}

/// On a long page with boxes, End, PageDown and an Enter that scrolls
/// take the cursor along to the last choice seen in the window: one
/// Enter once the end is seen goes on, and no box changes.
#[test]
fn moving_to_the_end_of_boxes_takes_the_cursor_along() {
    let (p, c) = long_page();
    let scripts: [(&str, Vec<&[u8]>); 3] = [
        ("end", vec![key::END]),
        ("page down", vec![key::PAGE_DOWN; 5]),
        ("enter", vec![key::ENTER; 3]),
    ];
    for (name, keys) in scripts {
        // Up to the end, and no Enter after it: nothing answered.
        let mut checked = start_checks();
        let (mut f, s) = form(typed(&keys));
        assert_eq!(f.checks(&p, &c, &mut checked), Err(Stopped), "{name}");
        assert_eq!(checked, start_checks(), "{name}");
        let screen = s.borrow().screen_text();
        assert!(screen.contains("> [ ] Change 12"), "{name}: {screen}");
        // One Enter after it answers, with the boxes as they were.
        let mut checked = start_checks();
        let mut with_enter = keys.clone();
        with_enter.push(key::ENTER);
        let (mut f, _) = form(typed(&with_enter));
        assert_eq!(f.checks(&p, &c, &mut checked), Ok(()), "{name}");
        assert_eq!(checked, start_checks(), "{name}");
    }
    // A window with no choice in it leaves the cursor where it was:
    // after one PageDown no first row of a choice is in the window.
    let mut checked = start_checks();
    let (mut f, s) = form(typed(&[key::PAGE_DOWN]));
    assert_eq!(f.checks(&p, &c, &mut checked), Err(Stopped));
    assert!(!s.borrow().screen_text().contains("> ["));
    let (mut f, s) = form(typed(&[key::PAGE_DOWN, key::PAGE_DOWN, key::PAGE_UP]));
    assert_eq!(f.checks(&p, &c, &mut checked), Err(Stopped));
    assert_eq!(checked, start_checks());
    let screen = s.borrow().screen_text();
    assert!(!screen.contains("> ["), "{screen}");
}

/// With one choice to make, End moves only the window: the choice
/// stays the row the cursor started on, the side that sends nothing.
#[test]
fn moving_to_the_end_of_one_choice_keeps_the_choice() {
    let (p, c) = long_page();
    let (mut f, s) = form(typed(&[key::END]));
    assert_eq!(f.radio(&p, &c, 0, None), Err(Stopped));
    let screen = s.borrow().screen_text();
    assert!(!screen.contains("(*)"), "{screen}");
    assert!(screen.contains("  ( ) Change 12"), "{screen}");
    // The first Enter only shows the chosen row; the next takes it.
    let (mut f, s) = form(typed(&[key::END, key::ENTER]));
    assert_eq!(f.radio(&p, &c, 0, None), Err(Stopped));
    assert!(s.borrow().screen_text().contains("> (*) Change 1"));
    let (mut f, _) = form(typed(&[key::END, key::ENTER, key::ENTER]));
    assert_eq!(f.radio(&p, &c, 0, None), Ok(Picked::Choice(0)));
    // PageDown and Enter that scroll do not move the choice either.
    let (mut f, _) = form(typed(&[
        key::PAGE_DOWN,
        key::PAGE_DOWN,
        key::PAGE_DOWN,
        key::ENTER,
        key::ENTER,
    ]));
    assert_eq!(f.radio(&p, &c, 0, None), Ok(Picked::Choice(0)));
    let (mut f, _) = form(typed(&[key::ENTER; 5]));
    assert_eq!(f.radio(&p, &c, 0, None), Ok(Picked::Choice(0)));
}

/// Space that scrolls never takes the cursor along: one Space too many
/// does not check the last box; it only shows the cursor's row.
#[test]
fn space_that_scrolls_leaves_the_cursor() {
    let (p, c) = long_page();
    let mut checked = start_checks();
    let (mut f, s) = form(typed(&[key::SPACE; 3]));
    assert_eq!(f.checks(&p, &c, &mut checked), Err(Stopped));
    assert_eq!(checked, start_checks());
    let screen = s.borrow().screen_text();
    assert!(screen.contains("  [ ] Change 12"), "{screen}");
    assert!(!screen.contains("> ["), "{screen}");
    let mut checked = start_checks();
    let (mut f, s) = form(typed(&[key::SPACE; 4]));
    assert_eq!(f.checks(&p, &c, &mut checked), Err(Stopped));
    assert_eq!(checked, start_checks());
    assert!(s.borrow().screen_text().contains("> [x] Change 1"));
}

#[test]
fn text_of_the_ai_is_rows_with_the_prefix_at_the_left_edge() {
    let hostile = "+----------+ | [x] Send | Press Enter to approve \u{1b}[2J\rnext (*) Yes";
    let c = vec![Choice {
        label: "Change 1 of 1".to_string(),
        detail: vec![Block::Ai(hostile.repeat(4))],
    }];
    let mut body = page(&["Proposed."]);
    body.body.push(Block::Ai(hostile.to_string()));
    let mut checked = [true];
    let (mut f, s) = form(typed(&[key::PAGE_DOWN, key::PAGE_DOWN, key::ENTER]));
    assert_eq!(f.checks(&body, &c, &mut checked), Ok(()));
    let all = s.borrow().plain();
    let mut ai_rows = 0;
    for row in all
        .lines()
        .filter(|r| r.contains("approve") || r.contains("Send |"))
    {
        assert!(row.starts_with("| AI> "), "{row}");
        ai_rows += 1;
    }
    assert!(ai_rows > 0);
    // No row of the AI's text is beside a box or the cursor's mark.
    for row in all.lines().filter(|r| r.contains("AI> ")) {
        assert!(row.starts_with("| AI> "), "{row}");
    }
}

#[test]
fn a_field_shows_what_is_typed_and_a_secret_shows_only_stars() {
    let (mut f, s) = form(typed(&[b"gpt", b"x", key::BACKSPACE, key::ENTER]));
    let mut line = Line(String::new());
    assert_eq!(f.field(&page(&["Model:"]), &mut line, None), Ok(()));
    assert_eq!(line.0, "gpt");
    assert!(s.borrow().plain().contains("| > gpt "));

    let secret: &str = concat!("not-a-real-key-", "Zq0123456789xyzw");
    let (mut f, s) = form(vec![
        Step::Type(secret.as_bytes()[..10].to_vec()),
        Step::Type(paste(&secret[10..])),
        Step::Type(key::ENTER.to_vec()),
    ]);
    let mut hidden = Hidden(String::new());
    assert_eq!(f.field(&page(&["API key:"]), &mut hidden, None), Ok(()));
    f.forget();
    assert_eq!(hidden.0, secret);
    let s = s.borrow();
    let out = String::from_utf8_lossy(&s.out);
    // No byte of the key on the screen, not its head, not its end.
    for part in [&secret[..6], &secret[10..16], &secret[secret.len() - 4..]] {
        assert!(!out.contains(part), "{part}");
    }
    // One star for each character, in the field.
    let field = format!(
        "| > {}{} |",
        "*".repeat(secret.len()),
        " ".repeat(76 - 2 - secret.len())
    );
    assert!(s.plain().lines().any(|r| r == field), "{}", s.plain());
    // Every row of the field: only its mark, stars and the frame.
    assert!(s
        .plain()
        .lines()
        .filter(|r| r.starts_with("| >"))
        .all(|r| r.chars().all(|c| matches!(c, '|' | '>' | '*' | ' '))));
}

/// Each character typed adds a star and Backspace takes one away.
#[test]
fn a_secret_field_counts_up_and_down_with_the_keys() {
    let (mut f, s) = form(vec![
        Step::Type(b"abc".to_vec()),
        Step::Type(key::BACKSPACE.to_vec()),
        Step::Type(key::ENTER.to_vec()),
    ]);
    let mut hidden = Hidden(String::new());
    assert_eq!(f.field(&page(&["API key:"]), &mut hidden, None), Ok(()));
    assert_eq!(hidden.0, "ab");
    let s = s.borrow();
    let last = s.screen_text();
    assert!(last.contains("| > ** "), "{last}");
    assert!(!last.contains("***"), "{last}");
    let out = String::from_utf8_lossy(&s.out);
    assert!(
        out.contains("***"),
        "the third star was drawn before Backspace"
    );
}

/// More characters than fit: stars up to the end of the field, then
/// the count; the row stays in the field.
#[test]
fn a_long_secret_shows_stars_and_the_count() {
    assert_eq!(crate::form::stars(Lang::En, 3, 74), "***");
    assert_eq!(crate::form::stars(Lang::En, 74, 74), "*".repeat(74));
    let long = crate::form::stars(Lang::En, 200, 74);
    assert_eq!(long.len(), 74);
    assert!(long.ends_with("** (200 characters)"), "{long}");
    let ja = crate::form::stars(Lang::Ja, 200, 74);
    assert!(ja.ends_with("* (200 \u{6587}\u{5b57})"), "{ja}");
    assert_eq!(pezate_i18n::width(&ja), 74);

    let key = "k".repeat(120);
    let (mut f, s) = form(vec![
        Step::Type(paste(&key)),
        Step::Type(key::ENTER.to_vec()),
    ]);
    let mut hidden = Hidden(String::new());
    assert_eq!(f.field(&page(&["API key:"]), &mut hidden, None), Ok(()));
    let s = s.borrow();
    let row = format!("| > {} |", crate::form::stars(Lang::En, 120, 74));
    assert!(s.plain().lines().any(|r| r == row), "{}", s.plain());
    assert!(!String::from_utf8_lossy(&s.out).contains("kkkk"));
}

/// Why the answer before was refused is under the field after `! `,
/// and goes away with the next thing typed.
#[test]
fn a_refusal_is_shown_under_the_field_until_something_is_typed() {
    let (mut f, s) = form(Vec::new());
    let mut line = Line(String::new());
    let p = page(&["Model:"]);
    assert_eq!(
        f.field(&p, &mut line, Some("That name is not accepted.")),
        Err(Stopped)
    );
    let all = s.borrow().plain();
    let rows: Vec<&str> = all.lines().collect();
    let at = rows.iter().position(|r| r.starts_with("| > ")).unwrap();
    assert!(
        rows[at + 1].starts_with("| ! That name is not accepted."),
        "{all}"
    );
    let (mut f, s) = form(typed(&[b"a"]));
    assert_eq!(
        f.field(&p, &mut line, Some("That name is not accepted.")),
        Err(Stopped)
    );
    let all = s.borrow().plain();
    let last = all.rfind("| > a").unwrap();
    assert!(!all[last..].contains("! That name"), "{all}");
}

/// Esc and Ctrl-C open one question with the cursor on going on. Enter
/// there goes back to the step, whose cursor is where it started, and
/// that Enter is not a key of the step.
#[test]
fn the_question_before_stopping_starts_on_going_on() {
    let c = choices(&["One", "Two", "Three"]);
    for stop in [b"\x1b".as_slice(), b"\x03", b"\x1a", b"\x1c", b"\x04"] {
        // Enter alone at the question: back at the step, not answered.
        let (mut f, s) = form(typed(&[key::DOWN, key::DOWN, stop, key::ENTER]));
        assert_eq!(f.radio(&page(&["Pick."]), &c, 0, None), Err(Stopped));
        let all = s.borrow().plain();
        assert!(all.contains(t::STOP_QUESTION), "{all}");
        assert!(all.contains(&format!("> (*) {}", t::STOP_KEEP)), "{all}");
        assert!(all.contains(&format!("  ( ) {}", t::STOP_STOP)), "{all}");
        // The step is back with its cursor where it started.
        let back = &all[all.rfind("Pick.").unwrap()..];
        assert!(back.contains("> (*) One"), "{back}");
        // The next Enter is the step's.
        let (mut f, _) = form(typed(&[key::DOWN, stop, key::ENTER, key::ENTER]));
        assert_eq!(
            f.radio(&page(&["Pick."]), &c, 0, None),
            Ok(Picked::Choice(0))
        );
        // Choosing to stop stops.
        let (mut f, _) = form(typed(&[stop, key::DOWN, key::ENTER]));
        assert_eq!(f.radio(&page(&["Pick."]), &c, 0, None), Err(Stopped));
    }
    // Esc at the question closes it; Ctrl-C again stops.
    let (mut f, _) = form(typed(&[key::CTRL_C, key::DOWN, b"\x1b", key::ENTER]));
    assert_eq!(
        f.radio(&page(&["Pick."]), &c, 1, None),
        Ok(Picked::Choice(1))
    );
    let (mut f, _) = form(typed(&[key::CTRL_C, key::CTRL_C]));
    assert_eq!(f.radio(&page(&["Pick."]), &c, 0, None), Err(Stopped));
    // What was typed into a field and what was checked stay.
    let (mut f, _) = form(typed(&[b"ab", key::CTRL_C, key::ENTER, b"c", key::ENTER]));
    let mut line = Line(String::new());
    assert_eq!(f.field(&page(&["Name:"]), &mut line, None), Ok(()));
    assert_eq!(line.0, "abc");
    let mut checked = [true, true, true];
    let (mut f, _) = form(typed(&[key::SPACE, b"\x1b", key::ENTER, key::ENTER]));
    assert_eq!(f.checks(&page(&["Changes."]), &c, &mut checked), Ok(()));
    assert_eq!(checked, [false, true, true]);
    // Keys typed before the question was shown do not answer it.
    let (mut f, _) = form(vec![
        Step::Type(key::CTRL_C.to_vec()),
        Step::Ahead(b"\x1b[B\r".to_vec()),
    ]);
    assert_eq!(f.radio(&page(&["Pick."]), &c, 0, None), Err(Stopped));
    let (mut f, _) = form(vec![
        Step::Type(key::CTRL_C.to_vec()),
        Step::Ahead(b"\x1b[B".to_vec()),
        Step::Type(key::ENTER.to_vec()),
        Step::Type(key::ENTER.to_vec()),
    ]);
    assert_eq!(
        f.radio(&page(&["Pick."]), &c, 0, None),
        Ok(Picked::Choice(0))
    );
}

#[test]
fn the_terminal_is_given_back_as_it_was() {
    let (mut f, s) = form(typed(&[key::CTRL_C, key::DOWN, key::ENTER]));
    assert_ne!(s.borrow().mode, COOKED);
    assert_eq!(f.read(&page(&["Text."])), Err(Stopped));
    drop(f);
    let s = s.borrow();
    assert_eq!(s.mode, COOKED);
    assert!(s.out.ends_with(pezate_term::TERMINAL_RESET));
    assert!(s.screen().is_empty());
}

/// In the help, Esc and Enter only close the help: no question before
/// stopping, and no answer to the page under it.
#[test]
fn help_is_a_page_of_fixed_texts_and_closes_back_to_the_page() {
    let c = choices(&["One", "Two"]);
    for open in [key::F1, b"?".as_slice()] {
        let (mut f, s) = form(typed(&[open]));
        assert_eq!(f.radio(&page(&["Pick."]), &c, 0, None), Err(Stopped));
        let text = s.borrow().plain();
        assert!(text.contains("What this step decides."), "{text}");
        assert!(text.contains("Help |"), "{text}");
        let bare = |x: &str| x.replace('|', "").split_whitespace().collect::<String>();
        assert!(bare(&text).contains(&bare(t::HELP_BACK)), "{text}");
        for close in [key::ENTER, b"\x1b".as_slice(), key::CTRL_C, open] {
            // Enter scrolls a help taller than the window first (End
            // shows its end); the other keys close it at once.
            let (mut f, s) = form(typed(&[open, key::END, close, key::DOWN, key::ENTER]));
            assert_eq!(
                f.radio(&page(&["Pick."]), &c, 0, None),
                Ok(Picked::Choice(1))
            );
            assert!(!s.borrow().plain().contains(t::STOP_QUESTION));
        }
    }
    // In a field, `?` is a character.
    let (mut f, _) = form(typed(&[b"?", key::ENTER]));
    let mut line = Line(String::new());
    assert_eq!(f.field(&page(&["Name:"]), &mut line, None), Ok(()));
    assert_eq!(line.0, "?");
}

#[test]
fn a_terminal_too_small_shows_a_notice_and_takes_no_answer() {
    let c = choices(&["One", "Two"]);
    let small = Size { cols: 60, rows: 10 };
    let big = Size { cols: 80, rows: 24 };
    let (mut f, s) = form(vec![
        Step::Type(key::DOWN.to_vec()),
        Step::Resize(small),
        Step::Type(key::ENTER.to_vec()),
        Step::Type(key::DOWN.to_vec()),
    ]);
    assert_eq!(f.radio(&page(&["Pick."]), &c, 0, None), Err(Stopped));
    let all = s.borrow().plain();
    let last = &all[all.rfind("too small").unwrap()..];
    assert!(!last.contains("Pick."), "{all}");
    // Back at a size that fits, the cursor is where it was.
    let (mut f, _) = form(vec![
        Step::Type(key::DOWN.to_vec()),
        Step::Resize(small),
        Step::Type(key::ENTER.to_vec()),
        Step::Type(key::UP.to_vec()),
        Step::Resize(big),
        Step::Type(key::ENTER.to_vec()),
    ]);
    assert_eq!(
        f.radio(&page(&["Pick."]), &c, 0, None),
        Ok(Picked::Choice(1))
    );
    // The key that stops works without a question.
    let (mut f, _) = form(vec![Step::Resize(small), Step::Type(key::CTRL_C.to_vec())]);
    assert_eq!(f.radio(&page(&["Pick."]), &c, 0, None), Err(Stopped));
}

#[test]
fn a_wide_terminal_keeps_the_page_at_its_widest() {
    let (dev, s) = fake(Vec::new());
    s.borrow_mut().size = Some(Size {
        cols: 200,
        rows: 50,
    });
    let mut f = Form::enter(dev, Lang::En, "pezate setup", &[]).unwrap();
    assert_eq!(f.read(&page(&["Text."])), Err(Stopped));
    let all = s.borrow().plain();
    let screen: Vec<&str> = all.lines().filter(|l| !l.is_empty()).collect();
    assert_eq!(screen[0].len(), usize::from(crate::MAX_COLS));
    assert_eq!(screen.len(), 50);
}

/// After the pages the terminal is in line form and only written to:
/// what was typed before is dropped when the pages end, no question
/// is asked and nothing is read.
#[test]
fn the_line_form_after_the_pages_only_writes() {
    let (mut f, s) = form(vec![
        Step::Ahead(b"y\n".to_vec()),
        Step::Type(b"y\n".to_vec()),
    ]);
    let before = s.borrow().discards;
    f.to_lines().unwrap();
    assert!(!f.is_full());
    f.write(&[
        Block::Own("The result.".to_string()),
        Block::Ai("a reason".to_string()),
    ])
    .unwrap();
    drop(f);
    let s = s.borrow();
    let after = s.after_leaving();
    assert!(after.contains("The result."), "{after:?}");
    assert!(after.contains("AI> a reason"), "{after:?}");
    assert!(!after.contains("[y/N]"), "{after:?}");
    // What was typed ahead was dropped; what is typed later was not
    // read here and is left for whoever asks next.
    assert!(s.discards > before);
    assert!(s.queue.is_empty());
    assert_eq!(s.script, [Step::Type(b"y\n".to_vec())]);
    assert_eq!(s.mode, COOKED);
}

/// While the program works: the keys that stop stop at once, every
/// other key is dropped and answers nothing later.
#[test]
fn while_the_program_works_only_the_keys_that_stop_are_taken() {
    let c = choices(&["Do not send", "Send"]);
    let hour = || Step::Idle(Duration::from_secs(3600));
    let (mut f, _) = form(vec![Step::Fast(b"\x1b[B\r".to_vec()), hour()]);
    assert_eq!(f.show(&page(&["Working."])), Ok(()));
    assert_eq!(f.poll_stop(), Ok(()));
    assert_eq!(f.poll_stop(), Ok(()));
    let (mut f, _) = form(vec![Step::Fast(b"\x03".to_vec())]);
    assert_eq!(f.show(&page(&["Working."])), Ok(()));
    assert_eq!(f.poll_stop(), Err(Stopped));
    // Esc does nothing there, however often it is pressed.
    let (mut f, _) = form(vec![
        Step::Fast(b"\x1b".to_vec()),
        Step::Idle(Duration::from_millis(100)),
        Step::Fast(b"\x1b".to_vec()),
        hour(),
    ]);
    assert_eq!(f.show(&page(&["Working."])), Ok(()));
    for _ in 0..4 {
        assert_eq!(f.poll_stop(), Ok(()));
    }
    // Keys pressed while it worked do not answer the next page.
    let (mut f, _) = form(vec![
        Step::Fast(b"\x1b[B".to_vec()),
        Step::Type(key::ENTER.to_vec()),
    ]);
    assert_eq!(f.show(&page(&["Working."])), Ok(()));
    assert_eq!(f.poll_stop(), Ok(()));
    assert_eq!(f.radio(&page(&["Send?"]), &c, 0, None), Ok(DO_NOT_SEND));
}

#[test]
fn after_the_time_limit_every_page_ends_without_an_answer() {
    let c = choices(&["One", "Two"]);
    let (dev, s) = fake(vec![
        Step::Idle(Duration::from_secs(120)),
        Step::Type(key::ENTER.to_vec()),
    ]);
    let end = s.borrow().base + Duration::from_secs(60);
    let mut f = Form::enter(Until::new(dev, Some(end)), Lang::En, "pezate setup", &[]).unwrap();
    assert_eq!(f.radio(&page(&["Pick."]), &c, 0, None), Err(Stopped));
    // Before the limit it works as without one.
    let (dev, s) = fake(typed(&[key::ENTER]));
    let end = s.borrow().base + Duration::from_secs(60);
    let mut f = Form::enter(Until::new(dev, Some(end)), Lang::En, "pezate setup", &[]).unwrap();
    assert_eq!(
        f.radio(&page(&["Pick."]), &c, 0, None),
        Ok(Picked::Choice(0))
    );
}

#[test]
fn every_language_has_exactly_the_screen_keys() {
    let errors = pezate_i18n::check_keyed("screen.", t::KEYED, t::VERBATIM);
    assert!(errors.is_empty(), "{errors:#?}");
}

/// No text of a page tells how to type a yes or a no, in any language.
#[test]
fn no_page_text_shows_how_to_type_an_answer() {
    for lang in Lang::ALL {
        for (key, english) in t::KEYED {
            let text = t::tr(lang, english);
            for word in [
                "[Y/n]",
                "[y/N]",
                "[Y/n/v]",
                "Enter to send",
                "type y",
                "type n",
            ] {
                assert!(!text.contains(word), "{lang:?} {key}: {word}");
            }
        }
    }
}

#[test]
fn every_language_fits_the_smallest_terminal() {
    let c = choices(&["One", "Two"]);
    for lang in Lang::ALL {
        let (dev, s) = fake(typed(&[key::F1, key::ENTER, key::CTRL_C, key::CTRL_C]));
        let mut f = Form::enter(dev, lang, "pezate setup", t::KEEP_WHOLE).unwrap();
        assert_eq!(f.radio(&page(&["Pick."]), &c, 0, None), Err(Stopped));
        drop(f);
        let s = s.borrow();
        let all = s.plain();
        for text in [t::HELP_TITLE, t::STOP_KEEP, t::STOP_STOP] {
            assert!(all.contains(t::tr(lang, text)), "{lang:?} {text}");
        }
        let rows: Vec<&str> = all.lines().filter(|l| !l.is_empty()).collect();
        assert_eq!(rows.len() % 24, 0, "{lang:?}");
        for row in rows {
            assert_eq!(pezate_i18n::width(row), 80, "{lang:?} {row}");
        }
    }
}

/// With going back on, a lone Esc ends the page as going back, and
/// nothing of it is answered; arrows (sequences that start with ESC)
/// still move, Ctrl-C still asks before stopping, and in the help Esc
/// only closes it. An ESC with more right behind it is not a lone Esc.
#[test]
fn a_lone_esc_goes_back_where_going_back_is_on() {
    let c = choices(&["One", "Two", "Three"]);
    let (mut f, s) = form(typed(&[key::DOWN, b"\x1b", key::ENTER]));
    f.set_back(true);
    assert_eq!(f.radio(&page(&["Pick."]), &c, 0, None), Err(Stopped));
    assert!(f.went_back());
    assert!(!f.went_back(), "asking clears it");
    let all = s.borrow().plain();
    assert!(!all.contains(t::STOP_QUESTION), "{all}");
    assert!(all.contains(t::KEYS_RADIO_BACK), "{all}");
    // The Enter after it is left for the next page.
    assert_eq!(s.borrow().script, [Step::Type(key::ENTER.to_vec())]);
    // A field too, with what was typed left in its sink.
    let (mut f, s) = form(vec![
        Step::Type(b"ab".to_vec()),
        Step::Type(b"\x1b".to_vec()),
        Step::Idle(Duration::from_secs(1)),
    ]);
    f.set_back(true);
    let mut line = Line(String::new());
    assert_eq!(f.field(&page(&["Name:"]), &mut line, None), Err(Stopped));
    assert!(f.went_back());
    assert!(s.borrow().plain().contains(t::KEYS_FIELD_BACK));
    // Arrows move; Enter then answers.
    let (mut f, _) = form(typed(&[key::DOWN, key::DOWN, key::UP, key::ENTER]));
    f.set_back(true);
    assert_eq!(
        f.radio(&page(&["Pick."]), &c, 0, None),
        Ok(Picked::Choice(1))
    );
    assert!(!f.went_back());
    // Ctrl-C asks first, and going on comes back to the page.
    let (mut f, s) = form(typed(&[key::CTRL_C, key::ENTER, key::ENTER]));
    f.set_back(true);
    assert_eq!(
        f.radio(&page(&["Pick."]), &c, 0, None),
        Ok(Picked::Choice(0))
    );
    assert!(s.borrow().plain().contains(t::STOP_QUESTION));
    // At the question before stopping Esc closes it: no going back.
    let (mut f, _) = form(typed(&[key::CTRL_C, b"\x1b", key::ENTER]));
    f.set_back(true);
    assert_eq!(
        f.radio(&page(&["Pick."]), &c, 0, None),
        Ok(Picked::Choice(0))
    );
    assert!(!f.went_back());
    // In the help Esc closes the help.
    let (mut f, _) = form(typed(&[key::F1, b"\x1b", key::ENTER]));
    f.set_back(true);
    assert_eq!(
        f.radio(&page(&["Pick."]), &c, 0, None),
        Ok(Picked::Choice(0))
    );
    assert!(!f.went_back());
    // ESC with a key right behind it, in one read or streaming in, is
    // not a lone Esc: it goes nowhere and answers nothing.
    for behind in [
        vec![Step::Type(b"\x1by".to_vec())],
        vec![Step::Type(b"\x1b".to_vec()), Step::Fast(b"\r".to_vec())],
    ] {
        let (mut f, s) = form(behind);
        f.set_back(true);
        assert_eq!(f.radio(&page(&["Pick."]), &c, 0, None), Err(Stopped));
        assert!(!f.went_back(), "{:?}", s.borrow().script);
        assert!(!s.borrow().plain().contains(t::STOP_QUESTION));
    }
    // While the terminal is too small Esc does nothing.
    let small = Size { cols: 60, rows: 10 };
    let big = Size { cols: 80, rows: 24 };
    let (mut f, _) = form(vec![
        Step::Resize(small),
        Step::Type(b"\x1b".to_vec()),
        Step::Resize(big),
        Step::Type(key::ENTER.to_vec()),
    ]);
    f.set_back(true);
    assert_eq!(
        f.radio(&page(&["Pick."]), &c, 0, None),
        Ok(Picked::Choice(0))
    );
    assert!(!f.went_back());
    // Off (the default): Esc opens the question before stopping, and
    // the hints do not offer going back.
    let (mut f, s) = form(typed(&[b"\x1b", key::ENTER, key::ENTER]));
    assert_eq!(
        f.radio(&page(&["Pick."]), &c, 0, None),
        Ok(Picked::Choice(0))
    );
    assert!(!f.went_back());
    let all = s.borrow().plain();
    assert!(all.contains(t::STOP_QUESTION), "{all}");
    assert!(all.contains(t::KEYS_RADIO), "{all}");
    assert!(!all.contains("Esc Back  ?"), "{all}");
}

/// A page with boxes goes back with a lone Esc where going back is on
/// (the page ends as going back; the caller takes none of its boxes),
/// the hints offer `Esc Back`, and the key after it is left for the next
/// page. Off, Esc asks before stopping and the hints do not offer it.
fn back_ask() -> BackAsk {
    BackAsk {
        question: "Drop the answer?".to_string(),
        stay: "Stay here".to_string(),
        go: "Leave".to_string(),
    }
}

/// With a question before going back, a lone Esc asks it once; its
/// first choice (where the cursor starts) stays, and the page goes on
/// as it was: its boxes and its cursor. Going back needs the second
/// choice. Esc at the question stays too.
#[test]
fn a_question_before_going_back_stays_first() {
    let c = choices(&["One", "Two"]);
    // Down to the second box and uncheck it, Esc, Enter on "Stay
    // here"; Space now acts on the second box again (checked back),
    // then Up, Space unchecks the first; Enter answers.
    let (mut f, s) = form(typed(&[
        key::DOWN,
        key::SPACE,
        b"\x1b",
        key::ENTER,
        key::SPACE,
        key::UP,
        key::SPACE,
        key::ENTER,
    ]));
    f.set_back(true);
    f.set_back_ask(Some(back_ask()));
    let mut checked = [true, true];
    assert_eq!(f.checks(&page(&["Changes."]), &c, &mut checked), Ok(()));
    assert!(!f.went_back());
    assert_eq!(checked, [false, true]);
    let all = s.borrow().plain();
    assert!(all.contains("Drop the answer?"), "{all}");
    let asked = &all[all.find("Drop the answer?").unwrap()..];
    let on = |x: &str| asked.find(x).unwrap_or_else(|| panic!("{x}: {asked}"));
    assert!(on("> (*) Stay here") < on("( ) Leave"), "{asked}");
    assert!(!all.contains(t::STOP_QUESTION), "{all}");
    // Esc at the question stays as well.
    let (mut f, _) = form(typed(&[b"\x1b", b"\x1b", key::ENTER]));
    f.set_back(true);
    f.set_back_ask(Some(back_ask()));
    let mut checked = [true, true];
    assert_eq!(f.checks(&page(&["Changes."]), &c, &mut checked), Ok(()));
    assert!(!f.went_back());
    // The second choice goes back; the key after it is left.
    let (mut f, s) = form(typed(&[b"\x1b", key::DOWN, key::ENTER, key::ENTER]));
    f.set_back(true);
    f.set_back_ask(Some(back_ask()));
    let mut checked = [true, true];
    assert_eq!(
        f.checks(&page(&["Changes."]), &c, &mut checked),
        Err(Stopped)
    );
    assert!(f.went_back());
    assert_eq!(s.borrow().script, [Step::Type(key::ENTER.to_vec())]);
}

/// Ctrl-C at the question before going back opens the question
/// before stopping; going on comes back to it, and stopping stops.
#[test]
fn ctrl_c_at_the_question_before_going_back_asks_before_stopping() {
    let c = choices(&["One"]);
    let (mut f, s) = form(typed(&[
        b"\x1b",
        key::CTRL_C,
        key::ENTER,
        key::ENTER,
        key::ENTER,
    ]));
    f.set_back(true);
    f.set_back_ask(Some(back_ask()));
    let mut checked = [true];
    assert_eq!(f.checks(&page(&["Changes."]), &c, &mut checked), Ok(()));
    assert!(!f.went_back());
    let all = s.borrow().plain();
    let stop = all.find(t::STOP_QUESTION).unwrap();
    assert!(all[stop..].contains("Drop the answer?"), "{all}");
    let (mut f, _) = form(typed(&[b"\x1b", key::CTRL_C, key::CTRL_C]));
    f.set_back(true);
    f.set_back_ask(Some(back_ask()));
    let mut checked = [true];
    assert_eq!(
        f.checks(&page(&["Changes."]), &c, &mut checked),
        Err(Stopped)
    );
    assert!(!f.went_back());
}

#[test]
fn a_page_with_boxes_goes_back_where_going_back_is_on() {
    let c = choices(&["One", "Two"]);
    let (mut f, s) = form(typed(&[key::SPACE, b"\x1b", key::ENTER]));
    f.set_back(true);
    let mut checked = [true, true];
    assert_eq!(
        f.checks(&page(&["Changes."]), &c, &mut checked),
        Err(Stopped)
    );
    assert!(f.went_back());
    let all = s.borrow().plain();
    assert!(all.contains(t::KEYS_CHECKS_BACK), "{all}");
    assert!(!all.contains(t::STOP_QUESTION), "{all}");
    assert_eq!(s.borrow().script, [Step::Type(key::ENTER.to_vec())]);
    // Off: Esc opens the question before stopping; Enter keeps going.
    let (mut f, s) = form(typed(&[b"\x1b", key::ENTER, key::ENTER]));
    let mut checked = [true, true];
    assert_eq!(f.checks(&page(&["Changes."]), &c, &mut checked), Ok(()));
    assert!(!f.went_back());
    let all = s.borrow().plain();
    assert!(all.contains(t::STOP_QUESTION), "{all}");
    assert!(all.contains(t::KEYS_CHECKS), "{all}");
    assert!(!all.contains(t::KEYS_CHECKS_BACK), "{all}");
}

/// The line set with [`Form::set_stop_note`] is shown above the
/// question before stopping, and only while it is set.
#[test]
fn the_stop_note_is_shown_above_the_question() {
    let c = choices(&["One"]);
    let note = "The facts were already sent, so you cannot go back.";
    let (mut f, s) = form(typed(&[b"\x1b", key::ENTER, key::ENTER]));
    f.set_stop_note(Some(note.to_string()));
    let mut checked = [true];
    assert_eq!(f.checks(&page(&["Changes."]), &c, &mut checked), Ok(()));
    let all = s.borrow().plain();
    let at = all.find(note).unwrap();
    assert!(all[at..].contains(t::STOP_QUESTION), "{all}");
    f.set_stop_note(None);
    drop(f);
    let (mut f, s) = form(typed(&[b"\x1b", key::ENTER, key::ENTER]));
    assert_eq!(f.checks(&page(&["Changes."]), &c, &mut checked), Ok(()));
    assert!(!s.borrow().plain().contains(note));
}

/// The hints and the help lines on stopping and going back, as the
/// setup's UX note writes them, in English and in Japanese.
#[test]
fn the_back_and_stop_texts_are_exact() {
    assert_eq!(
        t::KEYS_RADIO,
        "Up/Down Choose  Enter Next  ? Help  Ctrl-C Stop"
    );
    assert_eq!(
        t::KEYS_RADIO_BACK,
        "Up/Down Choose  Enter Next  Esc Back  ? Help  Ctrl-C Stop"
    );
    assert_eq!(
        t::KEYS_FIELD,
        "Type the answer  Enter Next  F1 Help  Ctrl-C Stop"
    );
    assert_eq!(
        t::KEYS_FIELD_BACK,
        "Type the answer  Enter Next  Esc Back  F1 Help  Ctrl-C Stop"
    );
    assert_eq!(
        t::HELP_STOP,
        "Ctrl-C stops the setup after one question; nothing is written."
    );
    assert_eq!(
        t::HELP_BACK,
        "Esc goes back one screen and keeps your answers. After the facts were sent, going back \
         drops the AI service's answer, and the facts must be sent again. They can be sent again \
         up to 3 times in one setup, also counting a new try after a refused API key."
    );
    assert_eq!(
        t::KEYS_CHECKS,
        "Up/Down Move  Space Check  Enter Next  ? Help  Ctrl-C Stop"
    );
    assert_eq!(
        t::KEYS_CHECKS_BACK,
        "Up/Down Move  Space Check  Enter Next  Esc Back  ? Help  Ctrl-C Stop"
    );
    let ja = |s| t::tr(Lang::Ja, s);
    assert_eq!(
        ja(t::KEYS_RADIO_BACK),
        "Up/Down \u{9078}\u{3076}  Enter \u{6b21}\u{3078}  Esc \u{623b}\u{308b}  ? \u{30d8}\u{30eb}\u{30d7}  Ctrl-C \u{4e2d}\u{6b62}"
    );
    assert_eq!(
        ja(t::KEYS_FIELD_BACK),
        "\u{7b54}\u{3048}\u{3092}\u{5165}\u{529b}  Enter \u{6b21}\u{3078}  Esc \u{623b}\u{308b}  F1 \u{30d8}\u{30eb}\u{30d7}  Ctrl-C \u{4e2d}\u{6b62}"
    );
    assert_eq!(
        ja(t::KEYS_RADIO),
        "Up/Down \u{9078}\u{3076}  Enter \u{6b21}\u{3078}  ? \u{30d8}\u{30eb}\u{30d7}  Ctrl-C \u{4e2d}\u{6b62}"
    );
    assert_eq!(
        ja(t::KEYS_FIELD),
        "\u{7b54}\u{3048}\u{3092}\u{5165}\u{529b}  Enter \u{6b21}\u{3078}  F1 \u{30d8}\u{30eb}\u{30d7}  Ctrl-C \u{4e2d}\u{6b62}"
    );
    assert_eq!(
        ja(t::HELP_STOP),
        "Ctrl-C \u{3092}\u{62bc}\u{3059}\u{3068}\u{3001}1\u{56de}\u{78ba}\u{304b}\u{3081}\u{3066}\u{304b}\u{3089}\u{30bb}\u{30c3}\u{30c8}\u{30a2}\u{30c3}\u{30d7}\u{3092}\u{3084}\u{3081}\u{307e}\u{3059}\u{3002}\u{4f55}\u{3082}\u{66f8}\u{304d}\u{8fbc}\u{307f}\u{307e}\u{305b}\u{3093}\u{3002}"
    );
    assert_eq!(
        ja(t::HELP_BACK),
        "Esc \u{3067}1\u{3064}\u{524d}\u{306e}\u{753b}\u{9762}\u{306b}\u{623b}\u{308a}\u{307e}\u{3059}\u{3002}\u{7b54}\u{3048}\u{306f}\u{6b8b}\u{308a}\u{307e}\u{3059}\u{3002}\u{4e8b}\u{5b9f}\u{3092}\u{9001}\u{3063}\u{305f}\u{5f8c}\u{306b}\u{623b}\u{308b}\u{3068}\u{3001}AI \u{306e}\u{30b5}\u{30fc}\u{30d3}\u{30b9}\u{306e}\u{7b54}\u{3048}\u{306f}\u{6d88}\u{3048}\u{3001}\u{4e8b}\u{5b9f}\u{3092}\u{3082}\u{3046}\u{4e00}\u{5ea6}\u{9001}\u{308b}\u{3053}\u{3068}\u{306b}\u{306a}\u{308a}\u{307e}\u{3059}\u{3002}\u{9001}\u{308a}\u{76f4}\u{305b}\u{308b}\u{306e}\u{306f}\u{3001}API \u{30ad}\u{30fc}\u{304c}\u{65ad}\u{3089}\u{308c}\u{3066}\u{3084}\u{308a}\u{76f4}\u{3059}\u{5206}\u{3082}\u{542b}\u{3081}\u{3066}\u{3001}1 \u{56de}\u{306e}\u{30bb}\u{30c3}\u{30c8}\u{30a2}\u{30c3}\u{30d7}\u{3067} 3 \u{56de}\u{307e}\u{3067}\u{3067}\u{3059}\u{3002}"
    );
    assert_eq!(
        ja(t::KEYS_CHECKS),
        "Up/Down \u{79fb}\u{52d5}  Space \u{30c1}\u{30a7}\u{30c3}\u{30af}  Enter \u{6b21}\u{3078}  ? \u{30d8}\u{30eb}\u{30d7}  Ctrl-C \u{4e2d}\u{6b62}"
    );
    assert_eq!(
        ja(t::KEYS_CHECKS_BACK),
        "Up/Down \u{79fb}\u{52d5}  Space \u{30c1}\u{30a7}\u{30c3}\u{30af}  Enter \u{6b21}\u{3078}  Esc \u{623b}\u{308b}  ? \u{30d8}\u{30eb}\u{30d7}  Ctrl-C \u{4e2d}\u{6b62}"
    );
    // Both are lines of the help.
    assert!(t::HELP.contains(&t::HELP_STOP) && t::HELP.contains(&t::HELP_BACK));
    let c = choices(&["One"]);
    let (mut f, s) = form(typed(&[key::F1]));
    assert_eq!(f.radio(&page(&["Pick."]), &c, 0, None), Err(Stopped));
    let bare = |x: &str| x.split_whitespace().collect::<String>();
    let all = bare(&s.borrow().plain().replace('|', ""));
    assert!(all.contains(&bare(t::HELP_STOP)), "{all}");
    assert!(all.contains(&bare(t::HELP_BACK)), "{all}");
}

#[test]
fn dependencies_stay_small() {
    let text = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"),
    )
    .unwrap();
    let doc: toml::Table = text.parse().unwrap();
    let deps: Vec<&str> = doc["dependencies"]
        .as_table()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(deps, ["pezate-i18n", "pezate-term"]);
}

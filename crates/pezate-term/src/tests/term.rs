// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Into the full-screen mode and back, and the terminal given back.

use std::time::Duration;

use super::{arrive, drain, fake, written, Op, COOKED, RAW};
use crate::{
    can_full_screen, Event, Key, Size, Term, Text, Typed, QUIET_MAX, QUIET_WAIT, TERMINAL_ENTER,
    TERMINAL_RESET,
};

fn has(bytes: &[u8], part: &[u8]) -> bool {
    bytes.windows(part.len()).any(|w| w == part)
}

fn pos(bytes: &[u8], part: &[u8]) -> usize {
    bytes.windows(part.len()).position(|w| w == part).unwrap()
}

#[test]
fn the_reset_bytes_are_the_fixed_ones() {
    assert_eq!(
        TERMINAL_RESET,
        b"\x1b[r\x1b[?6l\x1b[?1049l\x1b[?9l\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1005l\x1b[?1006l\x1b[?1015l\x1b[?2004l\x1b[?1l\x1b>\x0f\x1b(B\x1b[0m\x1b[?7h\x1b[?25h"
    );
    // The two resets that put the cursor home come while the alternate
    // screen is still shown; after the alternate screen is left, which
    // puts the normal screen's cursor back, nothing moves the cursor.
    assert!(TERMINAL_RESET.starts_with(b"\x1b[r\x1b[?6l\x1b[?1049l"));
    let after = &TERMINAL_RESET[pos(TERMINAL_RESET, b"\x1b[?1049l")..];
    for moves in [
        &b"\x1b[r"[..],
        b"\x1b[?6l",
        b"\x1b[?6h",
        b"\x1b[H",
        b"\x1b8",
        b"\x1bc",
        b"\n",
        b"\r",
    ] {
        assert!(!has(after, moves), "{moves:?} after leaving");
    }
    // Attributes and the character set are reset after the cursor's
    // restore, which puts back the ones saved with it.
    assert!(pos(TERMINAL_RESET, b"\x1b[?1049l") < pos(TERMINAL_RESET, b"\x1b[0m"));
    assert!(pos(TERMINAL_RESET, b"\x1b[?1049l") < pos(TERMINAL_RESET, b"\x0f"));
    // Mouse reporting off, in every kind.
    for mouse in [
        &b"\x1b[?9l"[..],
        b"\x1b[?1000l",
        b"\x1b[?1002l",
        b"\x1b[?1003l",
        b"\x1b[?1005l",
        b"\x1b[?1006l",
        b"\x1b[?1015l",
    ] {
        assert!(has(TERMINAL_RESET, mouse));
    }
    // Bracketed paste off; cursor keys and keypad in their normal modes.
    assert!(has(TERMINAL_RESET, b"\x1b[?2004l"));
    assert!(has(TERMINAL_RESET, b"\x1b[?1l"));
    assert!(has(TERMINAL_RESET, b"\x1b>"));
    // The cursor is shown; nothing is cleared and no mode is set that
    // the reset is there to end.
    assert!(TERMINAL_RESET.ends_with(b"\x1b[?25h"));
    assert!(!has(TERMINAL_RESET, b"\x1b[2J"));
    assert!(!has(TERMINAL_RESET, b"1049h"));
    assert!(!has(TERMINAL_RESET, b"2004h"));
    // Entering asks the terminal nothing (no query that it would
    // answer) and turns no mouse reporting on.
    assert_eq!(
        TERMINAL_ENTER,
        b"\x1b[?1049h\x1b[?1l\x1b>\x1b[?2004h\x1b[?25l\x1b[H\x1b[2J"
    );
    for query in [&b"\x1b[6n"[..], b"\x1b[c", b"\x1b[>c", b"\x1b[5n", b"\x1b]"] {
        assert!(!has(TERMINAL_ENTER, query));
        assert!(!has(TERMINAL_RESET, query));
    }
    assert!(!has(TERMINAL_ENTER, b"?100"));
}

#[test]
fn enter_and_leave_in_order() {
    let (dev, shared) = fake(&[b"typed before"]);
    let term = Term::enter(dev).unwrap();
    assert_eq!(
        shared.borrow().log,
        [
            Op::Mode,
            // Raw, and what was typed before is dropped with it.
            Op::SetMode {
                mode: COOKED | RAW,
                discard: true
            },
            Op::Write(TERMINAL_ENTER.to_vec()),
            Op::Arm(COOKED),
            Op::Size,
        ]
    );
    assert!(shared.borrow().queue.is_empty());
    shared.borrow_mut().log.clear();
    term.leave().unwrap();
    assert_eq!(
        shared.borrow().log,
        [
            Op::Disarm,
            Op::Write(TERMINAL_RESET.to_vec()),
            Op::SetMode {
                mode: COOKED,
                discard: false
            },
            Op::Discard,
        ]
    );
    assert_eq!(shared.borrow().mode, COOKED);
}

#[test]
fn dropping_restores_the_terminal() {
    let (dev, shared) = fake(&[]);
    {
        let _term = Term::enter(dev).unwrap();
        assert_eq!(shared.borrow().mode, COOKED | RAW);
    }
    assert_eq!(shared.borrow().mode, COOKED);
    assert!(written(&shared).ends_with(TERMINAL_RESET));
}

#[test]
fn ctrl_c_is_a_key_and_the_ordinary_end_restores() {
    let (dev, shared) = fake(&[]);
    let mut term = Term::enter(dev).unwrap();
    shared.borrow_mut().queue.push_back(b"\x03".to_vec());
    // The view's loop: Ctrl+C ends it like `q`.
    loop {
        match term.next_event(Some(Duration::from_secs(1))).unwrap() {
            Event::Key(Key::Ctrl('c')) | Event::Key(Key::Char('q')) => break,
            Event::Timeout | Event::Closed => panic!("Ctrl+C was not read"),
            _ => {}
        }
    }
    term.leave().unwrap();
    assert_eq!(shared.borrow().mode, COOKED);
    assert!(written(&shared).ends_with(TERMINAL_RESET));
}

#[test]
fn a_panic_restores_the_terminal() {
    let (dev, shared) = fake(&[]);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut term = Term::enter(dev).unwrap();
        term.paint(&[Text::own("drawing")], None).unwrap();
        let rows: Vec<Text> = Vec::new();
        // A bug in a view.
        let _ = rows[3].as_str();
        term.leave().unwrap();
    }));
    assert!(result.is_err());
    assert_eq!(shared.borrow().mode, COOKED);
    let out = written(&shared);
    assert!(out.ends_with(TERMINAL_RESET));
    assert!(pos(&out, b"drawing") < pos(&out, TERMINAL_RESET));
}

#[test]
fn a_failed_enter_leaves_the_terminal_as_it_was() {
    // The modes cannot be set: nothing was written.
    let (dev, shared) = fake(&[]);
    shared.borrow_mut().fail_set_mode = true;
    assert!(Term::enter(dev).is_err());
    assert_eq!(shared.borrow().mode, COOKED);
    assert!(written(&shared).is_empty());
    // The terminal cannot be written: the modes are set back.
    let (dev, shared) = fake(&[]);
    shared.borrow_mut().fail_write = true;
    assert!(Term::enter(dev).is_err());
    assert_eq!(shared.borrow().mode, COOKED);
    assert!(!shared
        .borrow()
        .log
        .iter()
        .any(|op| matches!(op, Op::Arm(_))));
}

#[test]
fn a_restore_tries_every_step_and_tells_the_first_error() {
    let (dev, shared) = fake(&[]);
    let term = Term::enter(dev).unwrap();
    shared.borrow_mut().fail_write = true;
    assert!(term.leave().is_err());
    // The modes were set back all the same.
    assert_eq!(shared.borrow().mode, COOKED);
    // And a terminal that cannot be given back is not lent.
    let (dev, shared) = fake(&[]);
    let term = Term::enter(dev).unwrap();
    shared.borrow_mut().fail_set_mode = true;
    assert!(term.hand_back().is_err());
}

#[test]
fn the_terminal_handed_back_is_left_alone() {
    let (dev, shared) = fake(&[]);
    let term = Term::enter(dev).unwrap();
    shared.borrow_mut().log.clear();
    let lent = term.hand_back().unwrap();
    // Given back: disarmed, reset, the first modes, typed-ahead input
    // dropped.
    assert_eq!(
        shared.borrow().log,
        [
            Op::Disarm,
            Op::Write(TERMINAL_RESET.to_vec()),
            Op::SetMode {
                mode: COOKED,
                discard: false
            },
            Op::Discard,
        ]
    );
    // From here on nothing is asked of the terminal unless the caller
    // asks: no size, no modes, no read, no drawing. (A `Lent` has no
    // key reader, no size and no paint.) Dropping it does nothing.
    shared.borrow_mut().log.clear();
    drop(lent);
    assert_eq!(shared.borrow().log, []);
    assert_eq!(shared.borrow().mode, COOKED);

    // A panic while it is handed back does nothing either.
    let (dev, shared) = fake(&[]);
    let term = Term::enter(dev).unwrap();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _lent = term.hand_back().unwrap();
        shared.borrow_mut().log.clear();
        let rows: Vec<u8> = Vec::new();
        let _ = rows[3];
    }));
    assert!(result.is_err());
    assert_eq!(shared.borrow().log, []);
    assert_eq!(shared.borrow().mode, COOKED);
}

#[test]
fn typeahead_in_one_read_does_not_confirm() {
    // "G a Enter y Enter" typed or pasted before the question, all of
    // it given by one read(2).
    for typed in [
        &b"Ga\ny\n"[..],
        b"Ga\ry\r",
        b"Ga\r\ny\r\n",
        b"Gay\n",
        b"Ga\nyes\n",
    ] {
        let (dev, shared) = fake(&[]);
        let mut term = Term::enter(dev).unwrap();
        shared.borrow_mut().queue.push_back(typed.to_vec());
        // The view: `G` goes to the end, `a` asks to approve.
        assert_eq!(
            term.next_event(Some(Duration::from_secs(1))).unwrap(),
            Event::Key(Key::Char('G'))
        );
        assert_eq!(
            term.next_event(Some(Duration::from_secs(1))).unwrap(),
            Event::Key(Key::Char('a'))
        );
        let reads_before = reads(&shared);
        assert_eq!(reads_before, 1, "one read gave all of {typed:?}");
        let mut lent = term.hand_back().unwrap();
        let approved = lent.confirm("Approve this procedure?");
        assert!(!approved, "{typed:?} approved");
        // The question read the descriptor itself and found nothing:
        // the bytes after `a` were the reader's and went with it.
        assert_eq!(reads(&shared), reads_before + 1);
        assert!(written(&shared).ends_with(b"Approve this procedure? [y/N] "));
        assert!(shared.borrow().queue.is_empty());
    }
}

fn reads(shared: &std::rc::Rc<std::cell::RefCell<super::Shared>>) -> usize {
    shared
        .borrow()
        .log
        .iter()
        .filter(|op| **op == Op::Read)
        .count()
}

#[test]
fn typeahead_still_in_the_terminal_does_not_confirm() {
    // The same keys in several reads: what the reader had not read yet
    // is dropped by tcflush.
    let (dev, shared) = fake(&[]);
    let mut term = Term::enter(dev).unwrap();
    for chunk in [&b"G"[..], b"a", b"\n", b"y", b"\n"] {
        shared.borrow_mut().queue.push_back(chunk.to_vec());
    }
    assert_eq!(term.next_event(None).unwrap(), Event::Key(Key::Char('G')));
    assert_eq!(term.next_event(None).unwrap(), Event::Key(Key::Char('a')));
    let mut lent = term.hand_back().unwrap();
    assert!(!lent.confirm("Approve this procedure?"));
    // Typed between the hand-back and the question: dropped as well.
    let (dev, shared) = fake(&[]);
    let term = Term::enter(dev).unwrap();
    let mut lent = term.hand_back().unwrap();
    shared.borrow_mut().queue.push_back(b"y\n".to_vec());
    assert!(!lent.confirm("Approve this procedure?"));
}

/// The answer to a question when `typed` arrives after it was asked:
/// a second after the terminal was found quiet.
fn answer(typed: &[&[u8]]) -> bool {
    let (dev, shared) = fake(&[]);
    let term = Term::enter(dev).unwrap();
    let mut lent = term.hand_back().unwrap();
    for chunk in typed {
        arrive(&shared, Duration::from_secs(1), chunk);
    }
    lent.confirm("Approve this procedure?")
}

fn count(shared: &std::rc::Rc<std::cell::RefCell<super::Shared>>, what: &Op) -> usize {
    shared.borrow().log.iter().filter(|op| *op == what).count()
}

#[test]
fn a_paste_still_streaming_in_does_not_confirm() {
    let ms = Duration::from_millis;
    // Text keeps arriving while the question is about to be asked: a
    // paste on a terminal that does not mark it. Each piece would be
    // a yes if it were read as the answer.
    let (dev, shared) = fake(&[]);
    let term = Term::enter(dev).unwrap();
    let mut lent = term.hand_back().unwrap();
    shared.borrow_mut().queue.push_back(b"y\n".to_vec());
    for n in 1..=100 {
        arrive(&shared, ms(n * 100), b"y\n");
    }
    shared.borrow_mut().log.clear();
    let before = shared.borrow().now;
    assert!(!lent.confirm("Approve this procedure?"));
    // It never got quiet: the question was not asked, nothing was
    // read, and the waiting had an end.
    assert_eq!(written(&shared), b"");
    assert_eq!(reads(&shared), 0);
    let took = shared.borrow().now - before;
    assert!(
        took >= QUIET_MAX && took <= QUIET_MAX + QUIET_WAIT,
        "{took:?}"
    );
    let discards = count(&shared, &Op::Discard);
    assert!((2..=32).contains(&discards), "{discards}");
    assert_eq!(count(&shared, &Op::Wait(Some(QUIET_WAIT))), discards);
    // The same for the wait for an Enter.
    assert!(!lent.wait_enter());
    assert_eq!(reads(&shared), 0);

    // A stream that ends: every piece of it is dropped, and only what
    // is typed after the terminal was quiet is the answer.
    for (tail, typed, want) in [
        (&b"y\n"[..], &b"n\n"[..], false),
        (b"n\n", b"y\n", true),
        (b"y\n", b"\n", false),
    ] {
        let (dev, shared) = fake(&[]);
        let term = Term::enter(dev).unwrap();
        let mut lent = term.hand_back().unwrap();
        shared.borrow_mut().queue.push_back(tail.to_vec());
        arrive(&shared, ms(60), tail);
        arrive(&shared, ms(250), tail);
        arrive(&shared, ms(440), tail);
        arrive(&shared, ms(5000), typed);
        shared.borrow_mut().log.clear();
        assert_eq!(lent.confirm("Approve this procedure?"), want);
        assert_eq!(count(&shared, &Op::Discard), 4);
        assert_eq!(reads(&shared), 1);
        // The question came after the last drop and the quiet wait.
        let log = shared.borrow().log.clone();
        let asked = log
            .iter()
            .position(|op| matches!(op, Op::Write(_)))
            .unwrap();
        assert_eq!(
            log[asked - 2..asked],
            [Op::Discard, Op::Wait(Some(QUIET_WAIT))]
        );
    }

    // A descriptor that is always ready (no drop empties it): no, and
    // not a wait without end.
    let (dev, shared) = fake(&[]);
    let term = Term::enter(dev).unwrap();
    let mut lent = term.hand_back().unwrap();
    for _ in 0..1000 {
        shared
            .borrow_mut()
            .after_discard
            .push_back(vec![b"y\n".to_vec()]);
    }
    shared.borrow_mut().log.clear();
    assert!(!lent.confirm("Approve this procedure?"));
    assert_eq!(count(&shared, &Op::Discard), 32);
    assert_eq!(written(&shared), b"");
}

#[test]
fn input_that_cannot_be_dropped_is_no() {
    // tcflush fails: what the terminal holds may be typed-ahead text.
    let (dev, shared) = fake(&[]);
    let term = Term::enter(dev).unwrap();
    let mut lent = term.hand_back().unwrap();
    shared.borrow_mut().fail_discard = true;
    shared.borrow_mut().queue.push_back(b"y\n".to_vec());
    arrive(&shared, Duration::from_secs(1), b"y\n");
    shared.borrow_mut().log.clear();
    assert!(!lent.confirm("Approve this procedure?"));
    assert!(!lent.wait_enter());
    // Nothing was asked and nothing was read.
    assert_eq!(shared.borrow().log, [Op::Discard, Op::Discard]);
    // The full-screen mode is not begun again either, and the terminal
    // stays as it was.
    shared.borrow_mut().log.clear();
    assert!(lent.take_back().is_err());
    assert_eq!(shared.borrow().log, [Op::Discard]);
    assert_eq!(shared.borrow().mode, COOKED);

    // The wait fails: no as well.
    let (dev, shared) = fake(&[]);
    let term = Term::enter(dev).unwrap();
    let mut lent = term.hand_back().unwrap();
    shared.borrow_mut().fail_wait = true;
    arrive(&shared, Duration::from_secs(1), b"y\n");
    shared.borrow_mut().log.clear();
    assert!(!lent.confirm("Approve this procedure?"));
    assert!(!lent.wait_enter());
    assert_eq!(written(&shared), b"");
    assert_eq!(reads(&shared), 0);
}

#[test]
fn only_y_and_enter_typed_after_the_question_confirm() {
    assert!(answer(&[b"y\n"]));
    assert!(answer(&[b"Y\n"]));
    assert!(answer(&[b"yes\n"]));
    assert!(answer(&[b" y \n"]));
    assert!(answer(&[b"y\r\n"]));
    assert!(answer(&[b"y", b"\n"]));
    // What follows the line in the same read is dropped, not kept for
    // a later question.
    assert!(answer(&[b"y\nyes\n"]));
    // Enter alone, anything else, and no Enter at all.
    assert!(!answer(&[b"\n"]));
    assert!(!answer(&[b"\n", b"y\n"]));
    assert!(!answer(&[b"n\n"]));
    assert!(!answer(&[b"yy\n"]));
    assert!(!answer(&[b"YES\n"]));
    assert!(!answer(&[b"a\n"]));
    assert!(!answer(&[b"y"]));
    assert!(!answer(&[b"yes"]));
    assert!(!answer(&[]));
    assert!(!answer(&[b"\xff\n"]));
    // A line longer than the limit is no, however it ends.
    let mut long = vec![b' '; 300];
    long.extend_from_slice(b"y\n");
    assert!(!answer(&[&long]));
    let parts: Vec<&[u8]> = long.chunks(100).collect();
    assert!(!answer(&parts));
}

#[test]
fn the_question_is_asked_in_line_form_after_the_reset() {
    let (dev, shared) = fake(&[]);
    let term = Term::enter(dev).unwrap();
    let mut lent = term.hand_back().unwrap();
    shared.borrow_mut().log.clear();
    lent.write_line(&Text::value("plan 1234")).unwrap();
    arrive(&shared, Duration::from_secs(1), b"y\n");
    assert!(lent.confirm("Approve this procedure?"));
    assert_eq!(
        shared.borrow().log,
        [
            Op::Write(b"plan 1234\n".to_vec()),
            // Input received before the question is dropped and the
            // terminal is quiet, then the question, then one read of
            // the same descriptor.
            Op::Discard,
            Op::Wait(Some(QUIET_WAIT)),
            Op::Write(b"Approve this procedure? [y/N] ".to_vec()),
            Op::Read,
        ]
    );
    // A second question does not see the rest of the first answer.
    shared.borrow_mut().queue.push_back(b"y\n".to_vec());
    assert!(!lent.confirm("Reject this procedure?"));
    // A terminal that cannot be written is no.
    shared.borrow_mut().fail_write = true;
    arrive(&shared, Duration::from_secs(1), b"y\n");
    assert!(!lent.confirm("Approve this procedure?"));
}

#[test]
fn taking_back_drops_typeahead_and_keeps_the_first_modes() {
    let (dev, shared) = fake(&[]);
    let term = Term::enter(dev).unwrap();
    let mut lent = term.hand_back().unwrap();
    // Another program had the terminal and left it without echo.
    let left_by_child = 3;
    shared.borrow_mut().mode = left_by_child;
    // Typed while it was away, and an Enter right after.
    shared.borrow_mut().queue.push_back(b"a".to_vec());
    shared.borrow_mut().queue.push_back(b"\r".to_vec());
    arrive(&shared, Duration::from_secs(1), b"\n");
    shared.borrow_mut().log.clear();
    assert!(lent.wait_enter());
    assert_eq!(
        shared.borrow().log,
        [Op::Discard, Op::Wait(Some(QUIET_WAIT)), Op::Read]
    );
    // At the end of input there is no line.
    assert!(!lent.wait_enter());
    shared.borrow_mut().queue.push_back(b"a".to_vec());
    shared.borrow_mut().queue.push_back(b"\r".to_vec());
    shared.borrow_mut().log.clear();
    let mut term = lent.take_back().unwrap();
    assert_eq!(
        shared.borrow().log,
        [
            Op::Discard,
            Op::SetMode {
                mode: COOKED | RAW,
                discard: true
            },
            Op::Write(TERMINAL_ENTER.to_vec()),
            Op::Arm(COOKED),
            Op::Size,
        ]
    );
    // No `tcgetattr` on the way back in: the modes to go back to are
    // the first ones.
    assert_eq!(drain(&mut term), [Event::Timeout]);
    term.leave().unwrap();
    assert_eq!(shared.borrow().mode, COOKED);
}

#[test]
fn paint_draws_rows_and_refuses_what_does_not_fit() {
    let (dev, shared) = fake(&[]);
    shared.borrow_mut().size = Some(Size { cols: 10, rows: 3 });
    let mut term = Term::enter(dev).unwrap();
    shared.borrow_mut().log.clear();
    term.paint(&[Text::own("one"), Text::own("two")], None)
        .unwrap();
    assert_eq!(
        written(&shared),
        b"\x1b[1;1H\x1b[Kone\x1b[2;1H\x1b[Ktwo\x1b[3;1H\x1b[K\x1b[?25l"
    );
    shared.borrow_mut().log.clear();
    term.paint(&[Text::own("one")], Some((0, 3))).unwrap();
    assert!(written(&shared).ends_with(b"\x1b[1;4H\x1b[?25h"));
    // Too wide or too many: an error and nothing written.
    shared.borrow_mut().log.clear();
    assert!(term.paint(&[Text::own("12345678901")], None).is_err());
    let four = vec![Text::own("x"); 4];
    assert!(term.paint(&four, None).is_err());
    assert_eq!(written(&shared), b"");
    // Exactly the width fits, and nothing is erased after its last
    // character: the erase comes before the text.
    term.paint(&[Text::own("1234567890")], None).unwrap();
    assert_eq!(
        written(&shared),
        b"\x1b[1;1H\x1b[K1234567890\x1b[2;1H\x1b[K\x1b[3;1H\x1b[K\x1b[?25l"
    );
}

#[test]
fn a_frame_erases_each_row_before_its_text() {
    let size = Size { cols: 4, rows: 2 };
    for rows in [
        vec![Text::own("abcd"), Text::own("ef")],
        vec![Text::own("abcd"), Text::own("efgh")],
        vec![],
    ] {
        let bytes = crate::frame(&rows, size, None).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        // One erase per row of the screen, each right after the move
        // to the row's first column; never one after a text.
        assert_eq!(text.matches("\x1b[K").count(), 2);
        for (n, part) in text.split("\x1b[K").enumerate() {
            if n < 2 {
                assert!(part.ends_with(&format!("\x1b[{};1H", n + 1)), "{text:?}");
            }
        }
        for row in &rows {
            assert!(!text.contains(&format!("{}\x1b[K", row.as_str())));
        }
    }
}

#[test]
fn full_screen_needs_a_real_terminal_type_and_80_by_24() {
    let ok = Some(Size { cols: 80, rows: 24 });
    assert!(can_full_screen(Some("xterm-256color"), ok));
    assert!(can_full_screen(Some("linux"), ok));
    assert!(!can_full_screen(None, ok));
    assert!(!can_full_screen(Some(""), ok));
    assert!(!can_full_screen(Some("dumb"), ok));
    assert!(!can_full_screen(Some("xterm"), None));
    assert!(!can_full_screen(
        Some("xterm"),
        Some(Size { cols: 79, rows: 24 })
    ));
    assert!(!can_full_screen(
        Some("xterm"),
        Some(Size { cols: 80, rows: 23 })
    ));
}

/// A line of text is asked for in line form, after the input was
/// dropped: what was typed before the prompt is not part of it, a line
/// longer than asked is refused as too long, and no line is no answer.
#[test]
fn a_line_of_text_is_read_after_the_prompt_only() {
    let ask = |typed: &[&[u8]], max: usize| {
        let (dev, shared) = fake(&[b"typed before\n"]);
        let term = Term::enter(dev).unwrap();
        let mut lent = term.hand_back().unwrap();
        for (i, t) in typed.iter().enumerate() {
            arrive(&shared, Duration::from_secs(1 + i as u64), t);
        }
        let got = lent.ask_text(&Text::own("Why?"), max);
        (got, written(&shared))
    };
    let (got, out) = ask(&[b"not now\n"], 16);
    assert_eq!(got, Typed::Line("not now".into()));
    assert!(out.ends_with(b"Why? "), "{out:?}");
    assert_eq!(
        ask(&[b"not ", b"now\nrest\n"], 16).0,
        Typed::Line("not now".into())
    );
    assert_eq!(ask(&[b"\n"], 16).0, Typed::Line(String::new()));
    assert_eq!(ask(&[&[b'x'; 17], b"\n"], 16).0, Typed::TooLong);
    assert_eq!(
        ask(&[&[b'x'; 16], b"\n"], 16).0,
        Typed::Line("x".repeat(16))
    );
    assert_eq!(ask(&[b"no line end"], 16).0, Typed::Gone);
    assert_eq!(ask(&[], 16).0, Typed::Gone);
    assert_eq!(ask(&[b"\xff\n"], 16).0, Typed::Gone);
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The key reader: what is a key and what is nothing.

use std::time::Duration;

use super::{arrive, drain, fake, keys_of, keys_of_bytewise, Op};
use crate::keys::{PASTE_MAX, SEQUENCE_MAX};
use crate::{Event, Key, Size, Term, ENTER_QUIET, PASTE_WAIT, SEQUENCE_WAIT};

#[test]
fn plain_keys_are_read() {
    assert_eq!(
        keys_of(&[b"a", b"Z", b" ", b"~"]),
        [
            Key::Char('a'),
            Key::Char('Z'),
            Key::Char(' '),
            Key::Char('~')
        ]
    );
    assert_eq!(
        keys_of(&[b"\x1b[A", b"\x1b[B", b"\x1b[C", b"\x1b[D", b"\x1b[H", b"\x1b[F"]),
        [
            Key::Up,
            Key::Down,
            Key::Right,
            Key::Left,
            Key::Home,
            Key::End
        ]
    );
    // The application mode of the cursor keys (SS3), should a terminal
    // be in it all the same.
    assert_eq!(
        keys_of(&[b"\x1bOA", b"\x1bOB", b"\x1bOC", b"\x1bOD", b"\x1bOH", b"\x1bOF"]),
        [
            Key::Up,
            Key::Down,
            Key::Right,
            Key::Left,
            Key::Home,
            Key::End
        ]
    );
    assert_eq!(
        keys_of(&[b"\x1b[1~", b"\x1b[2~", b"\x1b[3~", b"\x1b[4~", b"\x1b[5~", b"\x1b[6~"]),
        [
            Key::Home,
            Key::Insert,
            Key::Delete,
            Key::End,
            Key::PageUp,
            Key::PageDown
        ]
    );
    assert_eq!(
        keys_of(&[
            b"\x1bOP",
            b"\x1bOS",
            b"\x1b[15~",
            b"\x1b[17~",
            b"\x1b[21~",
            b"\x1b[24~"
        ]),
        [
            Key::F(1),
            Key::F(4),
            Key::F(5),
            Key::F(6),
            Key::F(10),
            Key::F(12)
        ]
    );
    assert_eq!(
        keys_of(&[b"\t", b"\x1b[Z", b"\x7f", b"\x08"]),
        [Key::Tab, Key::BackTab, Key::Backspace, Key::Backspace]
    );
    // Raw mode: the signal keys are keys.
    assert_eq!(
        keys_of(&[b"\x03", b"\x1a", b"\x1c", b"\x04"]),
        [
            Key::Ctrl('c'),
            Key::Ctrl('z'),
            Key::Ctrl('\\'),
            Key::Ctrl('d')
        ]
    );
    // UTF-8, whole or one byte per read.
    assert_eq!(
        keys_of(&["\u{e9}\u{65e5}\u{1f600}".as_bytes()]),
        [
            Key::Char('\u{e9}'),
            Key::Char('\u{65e5}'),
            Key::Char('\u{1f600}')
        ]
    );
    assert_eq!(
        keys_of_bytewise("\u{65e5}".as_bytes()),
        [Key::Char('\u{65e5}')]
    );
    // A sequence may arrive in pieces.
    assert_eq!(keys_of(&[b"\x1b", b"[", b"A"]), [Key::Up]);
    assert_eq!(keys_of(&[b"\x1b[", b"5", b"~"]), [Key::PageUp]);
}

#[test]
fn only_a_lone_cr_is_enter() {
    assert_eq!(keys_of(&[b"\r"]), [Key::Enter]);
    // In one read with anything else it is no Enter.
    assert_eq!(keys_of(&[b"a\r"]), [Key::Char('a')]);
    assert_eq!(keys_of(&[b"\ra"]), [Key::Char('a')]);
    assert_eq!(keys_of(&[b"\r\r\r\r"]), []);
    // LF is a control key, never Enter.
    assert_eq!(keys_of(&[b"\n"]), [Key::Ctrl('j')]);
    assert_eq!(keys_of(&[b"\r\n"]), [Key::Ctrl('j')]);
    // ESC and CR (Alt+Enter) is an unknown sequence.
    assert_eq!(keys_of(&[b"\x1b\r"]), []);
    assert_eq!(keys_of(&[b"\x1b", b"\r"]), []);
    // Nothing else gives Enter: every single byte but CR.
    for b in 0..=255u8 {
        if b == b'\r' {
            continue;
        }
        assert!(
            !keys_of(&[&[b][..]]).contains(&Key::Enter),
            "byte {b:#x} gave Enter"
        );
        assert!(
            !keys_of(&[&[0x1b, b][..]]).contains(&Key::Enter),
            "ESC and byte {b:#x} gave Enter"
        );
        assert!(
            !keys_of(&[&[0x1b, b'[', b][..]]).contains(&Key::Enter),
            "CSI and byte {b:#x} gave Enter"
        );
        assert!(
            !keys_of(&[&[0x1b, b'O', b][..]]).contains(&Key::Enter),
            "SS3 and byte {b:#x} gave Enter"
        );
    }
}

#[test]
fn a_lone_esc_is_esc_after_a_short_wait() {
    let (dev, shared) = fake(&[]);
    let mut term = Term::enter(dev).unwrap();
    shared.borrow_mut().queue.push_back(b"\x1b".to_vec());
    assert_eq!(
        term.next_event(Some(Duration::from_secs(60))).unwrap(),
        Event::Key(Key::Esc)
    );
    // The wait for the rest of the sequence was the short one, not the
    // caller's.
    let waits: Vec<Option<Duration>> = shared
        .borrow()
        .log
        .iter()
        .filter_map(|op| match op {
            Op::Wait(t) => Some(*t),
            _ => None,
        })
        .collect();
    assert_eq!(waits.last(), Some(&Some(SEQUENCE_WAIT)));
    assert!(SEQUENCE_WAIT <= Duration::from_millis(100));
    // ESC twice: the first is dropped, the second is the key.
    assert_eq!(keys_of(&[b"\x1b\x1b"]), [Key::Esc]);
}

#[test]
fn a_cut_sequence_is_dropped() {
    let cut: &[&[u8]] = &[
        b"\x1b[",
        b"\x1b[1",
        b"\x1b[1;",
        b"\x1b[200",
        b"\x1bO",
        b"\x1b]0;approve",
        b"\x1bPq",
        b"\x1b[M",
        b"\x1b[M a",
        b"\x1b[[",
        b"\xe3",
        b"\xe3\x81",
        b"\xf0\x9f\x98",
        b"\x9b1;2",
    ];
    for seq in cut {
        assert_eq!(keys_of(&[seq]), [], "{seq:?}");
        assert_eq!(keys_of_bytewise(seq), [], "{seq:?} bytewise");
        // The key after the wait is read as itself.
        let (dev, shared) = fake(&[]);
        let mut term = Term::enter(dev).unwrap();
        shared.borrow_mut().queue.push_back(seq.to_vec());
        assert_eq!(drain(&mut term), [Event::Timeout], "{seq:?}");
        assert!(term.dropped() >= 1);
        shared.borrow_mut().queue.push_back(b"q".to_vec());
        assert_eq!(
            drain(&mut term),
            [Event::Key(Key::Char('q')), Event::Timeout],
            "{seq:?}"
        );
    }
    // A UTF-8 character broken by another byte: the piece is dropped,
    // the byte is read.
    assert_eq!(keys_of(&[b"\xe3q"]), [Key::Char('q')]);
    assert_eq!(keys_of(&[b"\xe3\x1b[A"]), [Key::Up]);
    // Bytes that are never valid.
    assert_eq!(keys_of(&[b"\xc0\xc1\xf5\xff\xbf"]), []);
    // A control byte inside a control sequence ends it with nothing.
    assert_eq!(keys_of(&[b"\x1b[1\x00q"]), [Key::Char('q')]);
    assert_eq!(keys_of(&[b"\x1b[1\x1b[A"]), [Key::Up]);
}

#[test]
fn a_sequence_is_at_most_16_bytes() {
    assert_eq!(SEQUENCE_MAX, 16);
    // Exactly 16 bytes is read.
    let at = b"\x1b[0000000000005~";
    assert_eq!(at.len(), 16);
    assert_eq!(keys_of(&[at]), [Key::PageUp]);
    // 17 bytes is nothing, and no byte of it is a character.
    let over = b"\x1b[00000000000005~";
    assert_eq!(over.len(), 17);
    assert_eq!(keys_of(&[over]), []);
    assert_eq!(keys_of_bytewise(over), []);
    // A very long one is swallowed up to its final byte; the key after
    // it is read.
    let mut long = b"\x1b[".to_vec();
    long.extend(std::iter::repeat_n(b'9', 5000));
    long.extend_from_slice(b";1;1;1");
    long.push(b'a');
    long.push(b'q');
    assert_eq!(keys_of(&[&long]), [Key::Char('q')]);
    let pieces: Vec<&[u8]> = long.chunks(7).collect();
    assert_eq!(keys_of(&pieces), [Key::Char('q')]);
    // A long control string too.
    let mut title = b"\x1b]0;".to_vec();
    title.extend(std::iter::repeat_n(b'y', 5000));
    title.extend_from_slice(b"\x1b\\q");
    assert_eq!(keys_of(&[&title]), [Key::Char('q')]);
}

/// The forms a terminal answers in, and other input that is not a key
/// press. None may become a key.
const REPLIES: &[&[u8]] = &[
    // Cursor position report.
    b"\x1b[12;40R",
    b"\x1b[1;1R",
    // Device attributes, primary and secondary.
    b"\x1b[?62;1;6c",
    b"\x1b[?1;2c",
    b"\x1b[>0;276;0c",
    // Device status.
    b"\x1b[0n",
    b"\x1b[?15n",
    // Mode report.
    b"\x1b[?2004;1$y",
    // Mouse: SGR press and release, urxvt, and the oldest form, whose
    // three bytes here are letters.
    b"\x1b[<0;10;20M",
    b"\x1b[<0;10;20m",
    b"\x1b[<64;1;1M",
    b"\x1b[32;10;20M",
    b"\x1b[Mayy",
    b"\x1b[M\r\r\r",
    b"\x1b[M !!",
    // Window reports.
    b"\x1b[8;24;80t",
    b"\x1b[3;0;0t",
    // Focus in and out.
    b"\x1b[I",
    b"\x1b[O",
    // The window title and icon label, whose text comes from outside.
    b"\x1b]la\ry\r\x1b\\",
    b"\x1b]Lapprove y\x1b\\",
    // Colour queries, ended by BEL or ST.
    b"\x1b]11;rgb:0000/0000/0000\x07",
    b"\x1b]4;1;rgb:ffff/0000/0000\x1b\\",
    // Device control strings and the other strings.
    b"\x1bP1$r0m\x1b\\",
    b"\x1bP>|term 1.0\x1b\\",
    b"\x1b_Gi=1;OK\x1b\\",
    b"\x1b^a\x1b\\",
    b"\x1bXa\x1b\\",
    // 8-bit forms, raw and in UTF-8.
    b"\x9b12;40R",
    b"\xc2\x9b12;40R",
    b"\x9d0;a\x9c",
    b"\xc2\x9d0;a\x07",
    b"\x90a\x1b\\",
    // Keys with modifiers and unknown keys.
    b"\x1b[1;5A",
    b"\x1b[1;2R",
    b"\x1b[27;5;13~",
    b"\x1b[13;5u",
    b"\x1b[13u",
    b"\x1b[25~",
    b"\x1b[E",
    b"\x1b[[A",
    b"\x1bOM",
    b"\x1bOj",
    // Alt and a key.
    b"\x1ba",
    b"\x1by",
];

#[test]
fn terminal_replies_are_never_keys() {
    for reply in REPLIES {
        assert_eq!(keys_of(&[reply]), [], "{reply:?}");
        assert_eq!(keys_of_bytewise(reply), [], "{reply:?} bytewise");
        // In two reads, cut at every place.
        for cut in 1..reply.len() {
            let (a, b) = reply.split_at(cut);
            assert_eq!(keys_of(&[a, b]), [], "{reply:?} cut at {cut}");
        }
        // The key right after it is read as itself.
        let mut then = reply.to_vec();
        then.push(b'q');
        assert_eq!(keys_of(&[&then]), [Key::Char('q')], "{reply:?} then q");
    }
    // All of them in one read.
    let all: Vec<u8> = REPLIES.concat();
    assert_eq!(keys_of(&[&all]), []);
    assert_eq!(keys_of_bytewise(&all), []);
}

#[test]
fn pasted_text_is_never_keys() {
    let (dev, shared) = fake(&[]);
    let mut term = Term::enter(dev).unwrap();
    // The terminal marks a paste: it is one event, without the line
    // ends, and gives no key.
    shared
        .borrow_mut()
        .queue
        .push_back(b"\x1b[200~a\ry\r\n\x1b[Ayes\x1b[201~".to_vec());
    assert_eq!(
        drain(&mut term),
        [Event::Paste("ay[Ayes".to_string()), Event::Timeout]
    );
    // The same, arriving in small pieces.
    let paste = b"\x1b[200~a\ry\r\x1b[201~";
    shared
        .borrow_mut()
        .queue
        .extend(paste.chunks(1).map(<[u8]>::to_vec));
    assert_eq!(
        drain(&mut term),
        [Event::Paste("ay".to_string()), Event::Timeout]
    );
    // A paste longer than the limit is nothing at all.
    let mut big = b"\x1b[200~".to_vec();
    big.extend(std::iter::repeat_n(b'y', PASTE_MAX + 1));
    big.extend_from_slice(b"\r\x1b[201~q");
    shared
        .borrow_mut()
        .queue
        .extend(big.chunks(200).map(<[u8]>::to_vec));
    assert_eq!(
        drain(&mut term),
        [Event::Key(Key::Char('q')), Event::Timeout]
    );
    // A paste whose end mark never comes is dropped after the long
    // wait, whole.
    shared
        .borrow_mut()
        .queue
        .push_back(b"\x1b[200~a\ry\r".to_vec());
    let dropped = term.dropped();
    assert_eq!(
        term.next_event(Some(Duration::from_secs(10))).unwrap(),
        Event::Timeout
    );
    assert_eq!(term.dropped(), dropped + 1);
    // A terminal that does not mark a paste: the text arrives in one
    // read, so its line ends are no Enter.
    assert_eq!(keys_of(&[b"a\ry\r"]), [Key::Char('a'), Key::Char('y')]);
    assert_eq!(
        keys_of(&[b"a\ny\n"]),
        [
            Key::Char('a'),
            Key::Ctrl('j'),
            Key::Char('y'),
            Key::Ctrl('j')
        ]
    );
}

#[test]
fn the_size_is_read_before_every_wait() {
    let (dev, shared) = fake(&[]);
    let mut term = Term::enter(dev).unwrap();
    assert_eq!(term.size(), Some(Size { cols: 80, rows: 24 }));
    shared.borrow_mut().log.clear();
    shared.borrow_mut().queue.push_back(b"a".to_vec());
    shared.borrow_mut().queue.push_back(b"b".to_vec());
    assert_eq!(drain(&mut term).len(), 3);
    // Before each wait, the size was asked.
    let log = shared.borrow().log.clone();
    let mut waits = 0;
    for (i, op) in log.iter().enumerate() {
        if matches!(op, Op::Wait(_)) {
            waits += 1;
            assert_eq!(log[i - 1], Op::Size, "wait {waits} without a size before");
        }
    }
    assert_eq!(waits, 3);
    // A change is told first, before the key that is waiting.
    let new = Size {
        cols: 100,
        rows: 30,
    };
    shared.borrow_mut().sizes.push_back(new);
    shared.borrow_mut().queue.push_back(b"c".to_vec());
    assert_eq!(
        drain(&mut term),
        [
            Event::Resize(new),
            Event::Key(Key::Char('c')),
            Event::Timeout
        ]
    );
    assert_eq!(term.size(), Some(new));
    // A terminal that stops telling its size keeps the last one.
    shared.borrow_mut().size = None;
    assert_eq!(drain(&mut term), [Event::Timeout]);
    assert_eq!(term.size(), Some(new));
}

#[test]
fn the_end_of_input_is_told() {
    let (dev, _shared) = fake(&[]);
    let mut term = Term::enter(dev).unwrap();
    // The scripted terminal gives the end of input to a wait without a
    // limit.
    assert_eq!(term.next_event(None).unwrap(), Event::Closed);
}

#[test]
fn discarding_drops_the_readers_bytes_too() {
    let (dev, shared) = fake(&[]);
    let mut term = Term::enter(dev).unwrap();
    // One read gives four keys; one is taken.
    shared.borrow_mut().queue.push_back(b"abcd".to_vec());
    shared.borrow_mut().queue.push_back(b"e".to_vec());
    assert_eq!(
        term.next_event(Some(Duration::from_secs(1))).unwrap(),
        Event::Key(Key::Char('a'))
    );
    term.discard_input().unwrap();
    // Neither the rest of that read nor what the terminal still had.
    assert_eq!(drain(&mut term), [Event::Timeout]);
    // Also the beginning of a sequence that the reader holds: the `A`
    // typed afterwards is a letter, not the end of an arrow key.
    shared.borrow_mut().queue.push_back(b"x\x1b[".to_vec());
    assert_eq!(
        term.next_event(Some(Duration::from_secs(1))).unwrap(),
        Event::Key(Key::Char('x'))
    );
    shared
        .borrow_mut()
        .after_discard
        .push_back(vec![b"A".to_vec()]);
    term.discard_input().unwrap();
    assert_eq!(
        drain(&mut term),
        [Event::Key(Key::Char('A')), Event::Timeout]
    );
}

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// The events of input on the scripted clock: each item is the gap
/// since the item before, in milliseconds, and what one read gives.
/// The reader is asked with `timeout` until it tells a time-out, which
/// is the last item.
fn events_of_timed(script: &[(u64, &[u8])], timeout: Duration) -> Vec<Event> {
    let (dev, shared) = fake(&[]);
    let mut term = Term::enter(dev).unwrap();
    let mut at = 0;
    for (gap, bytes) in script {
        at += gap;
        arrive(&shared, ms(at), bytes);
    }
    let mut out = Vec::new();
    loop {
        let e = term.next_event(Some(timeout)).unwrap();
        let end = e == Event::Timeout;
        out.push(e);
        if end {
            return out;
        }
    }
}

#[test]
fn a_slow_paste_is_never_keys() {
    let long = Duration::from_secs(10);
    // Pieces of one paste with gaps longer than the wait for the rest
    // of a sequence: `y` and a lone CR in the middle are text of the
    // paste, not the `y` key and Enter.
    assert!(ms(60) > SEQUENCE_WAIT);
    assert_eq!(
        events_of_timed(
            &[
                (0, b"\x1b[200~G"),
                (80, b"a"),
                (200, b"y\r"),
                (60, b"y"),
                (300, b"\r"),
                (1400, b"yes\r\n"),
                (100, b"\x1b[201~"),
                (100, b"q"),
            ],
            long
        ),
        [
            Event::Paste("Gayyyes".to_string()),
            Event::Key(Key::Char('q')),
            Event::Timeout
        ]
    );
    // After the mark that begins it: one byte per read, each later
    // than the wait; the end mark too comes in pieces.
    let rest = b"ay\ry\r\x1b[201~";
    let mut script: Vec<(u64, &[u8])> = vec![(0, b"\x1b[200~")];
    script.extend(rest.chunks(1).map(|b| (60, b)));
    assert_eq!(
        events_of_timed(&script, long),
        [Event::Paste("ayy".to_string()), Event::Timeout]
    );
    // A CR that is alone in its read, long after the bytes before it.
    assert_eq!(
        events_of_timed(
            &[(0, b"\x1b[200~y"), (1000, b"\r"), (1000, b"\x1b[201~")],
            long
        ),
        [Event::Paste("y".to_string()), Event::Timeout]
    );
    // A paste too long to keep, arriving slowly, is nothing at all.
    let big = vec![b'y'; PASTE_MAX + 1];
    assert_eq!(
        events_of_timed(
            &[
                (0, b"\x1b[200~"),
                (100, &big),
                (100, b"\ry\r"),
                (100, b"\x1b[201~")
            ],
            long
        ),
        [Event::Timeout]
    );
}

#[test]
fn a_paste_silent_for_long_is_dropped_whole() {
    let (dev, shared) = fake(&[]);
    let mut term = Term::enter(dev).unwrap();
    arrive(&shared, ms(0), b"\x1b[200~Ga");
    arrive(&shared, ms(700), b"y\r");
    shared.borrow_mut().log.clear();
    let before = shared.borrow().now;
    // Nothing comes of it: not a paste, not one key.
    assert_eq!(
        term.next_event(Some(Duration::from_secs(60))).unwrap(),
        Event::Timeout
    );
    assert_eq!(term.dropped(), 1);
    // The reader never fell back to the short wait while it was in
    // the paste: it waited for the long silence after the last byte.
    let waits: Vec<Duration> = shared
        .borrow()
        .log
        .iter()
        .filter_map(|op| match op {
            Op::Wait(t) => *t,
            _ => None,
        })
        .collect();
    assert_eq!(waits[1..3], [PASTE_WAIT, PASTE_WAIT]);
    assert!(!waits.contains(&SEQUENCE_WAIT));
    assert_eq!(shared.borrow().now - before, Duration::from_secs(60));
    assert!(PASTE_WAIT >= Duration::from_secs(1) && PASTE_WAIT <= Duration::from_secs(2));
    // Keys typed afterwards are keys again.
    arrive(&shared, ms(0), b"q");
    assert_eq!(
        drain(&mut term),
        [Event::Key(Key::Char('q')), Event::Timeout]
    );
    // Just short of the long silence the paste is still a paste.
    let almost = PASTE_WAIT.as_millis() as u64 - 1;
    assert_eq!(
        events_of_timed(
            &[(0, b"\x1b[200~a"), (almost, b"y\r"), (almost, b"\x1b[201~")],
            Duration::from_secs(10)
        ),
        [Event::Paste("ay".to_string()), Event::Timeout]
    );
}

#[test]
fn a_paste_goes_on_over_the_callers_timeouts() {
    // A view that asks with a short time-out (to redraw) gets its
    // time-outs while a paste is on its way, and no key of the paste.
    let (dev, shared) = fake(&[]);
    let mut term = Term::enter(dev).unwrap();
    arrive(&shared, ms(0), b"\x1b[200~y");
    arrive(&shared, ms(500), b"\r");
    arrive(&shared, ms(1000), b"y\r\x1b[201~");
    let mut timeouts = 0;
    let mut events = Vec::new();
    for _ in 0..200 {
        match term.next_event(Some(ms(20))).unwrap() {
            Event::Timeout => timeouts += 1,
            other => events.push(other),
        }
    }
    assert_eq!(events, [Event::Paste("yy".to_string())]);
    assert!(timeouts >= 40, "{timeouts}");
    // Asked without waiting at all, the same.
    let (dev, shared) = fake(&[]);
    let mut term = Term::enter(dev).unwrap();
    shared.borrow_mut().queue.push_back(b"\x1b[200~y".to_vec());
    assert_eq!(
        term.next_event(Some(Duration::ZERO)).unwrap(),
        Event::Timeout
    );
    shared.borrow_mut().queue.push_back(b"\r".to_vec());
    assert_eq!(
        term.next_event(Some(Duration::ZERO)).unwrap(),
        Event::Timeout
    );
    shared.borrow_mut().queue.push_back(b"\x1b[201~".to_vec());
    assert_eq!(
        term.next_event(Some(Duration::ZERO)).unwrap(),
        Event::Paste("y".to_string())
    );
}

#[test]
fn discarding_does_not_end_a_paste() {
    // A screen that asks for a decision is drawn while a paste is on
    // its way: the input is dropped, and the rest of the paste, which
    // arrives afterwards, is still no key.
    let (dev, shared) = fake(&[]);
    let mut term = Term::enter(dev).unwrap();
    arrive(&shared, ms(0), b"\x1b[200~abc");
    assert_eq!(term.next_event(Some(ms(20))).unwrap(), Event::Timeout);
    term.discard_input().unwrap();
    arrive(&shared, ms(100), b"y\r");
    arrive(&shared, ms(200), b"\r");
    arrive(&shared, ms(300), b"y\x1b[201~");
    arrive(&shared, ms(400), b"q");
    assert_eq!(
        drain(&mut term),
        [Event::Key(Key::Char('q')), Event::Timeout]
    );
    // And when the end mark was among the dropped input: the long
    // silence ends the paste, with nothing.
    let (dev, shared) = fake(&[]);
    let mut term = Term::enter(dev).unwrap();
    arrive(&shared, ms(0), b"\x1b[200~abc");
    assert_eq!(term.next_event(Some(ms(20))).unwrap(), Event::Timeout);
    term.discard_input().unwrap();
    arrive(&shared, ms(100), b"y\r");
    assert_eq!(
        term.next_event(Some(Duration::from_secs(10))).unwrap(),
        Event::Timeout
    );
    arrive(&shared, ms(0), b"q");
    assert_eq!(
        drain(&mut term),
        [Event::Key(Key::Char('q')), Event::Timeout]
    );
}

#[test]
fn a_cr_right_behind_other_input_is_no_enter() {
    let long = Duration::from_secs(10);
    let quiet = ENTER_QUIET.as_millis() as u64;
    let a = Event::Key(Key::Char('a'));
    let y = Event::Key(Key::Char('y'));
    let enter = Event::Key(Key::Enter);
    // Text passed on one byte per read (a relay, a terminal that does
    // not mark a paste): each CR is alone in its read, and no Enter.
    assert_eq!(
        events_of_timed(&[(0, b"a"), (1, b"\r"), (1, b"y"), (1, b"\r")], long),
        [a.clone(), y.clone(), Event::Timeout]
    );
    assert_eq!(
        events_of_timed(&[(0, b"a"), (quiet - 1, b"\r")], long),
        [a.clone(), Event::Timeout]
    );
    assert_eq!(keys_of(&[b"a", b"\r"]), [Key::Char('a')]);
    assert_eq!(keys_of_bytewise(b"y\r\r"), [Key::Char('y')]);
    // Pressed a moment after another key, it is Enter.
    assert_eq!(
        events_of_timed(&[(0, b"a"), (quiet, b"\r")], long),
        [a.clone(), enter.clone(), Event::Timeout]
    );
    assert_eq!(
        events_of_timed(&[(0, b"y"), (200, b"\r"), (200, b"\r")], long),
        [y.clone(), enter.clone(), enter.clone(), Event::Timeout]
    );
    assert!(ENTER_QUIET <= ms(50));
    // A read that filled the buffer: the CR in the next read may be
    // the next byte of the same input, however late it is read.
    let full = [b'x'; 256];
    let events = events_of_timed(&[(0, &full), (1000, b"\r"), (1000, b"\r")], long);
    assert_eq!(events.len(), 256 + 2);
    assert_eq!(events[255], Event::Key(Key::Char('x')));
    assert_eq!(events[256..], [enter.clone(), Event::Timeout]);
    // The CR at the 257th byte of one input.
    let mut over = full.to_vec();
    over.push(b'\r');
    let events = events_of_timed(&[(0, &over)], long);
    assert_eq!(events.len(), 256 + 1);
    assert!(!events.contains(&enter));
    // A read that did not fill the buffer has no such doubt.
    let events = events_of_timed(&[(0, &full[..255]), (1000, b"\r")], long);
    assert_eq!(events[255..], [enter, Event::Timeout]);
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The key reader against the table of hostile and odd input (K01 to
//! K15 of the TUI test design): terminal replies, mouse and focus
//! reports, pastes with and without the marks, over-long and cut
//! sequences, Alt and a key, bytes that are not UTF-8, keys with
//! modifiers, look-alike characters, runs of line ends and typed-ahead
//! lines. Every input that arrives at once is also read one byte per
//! read and cut in two reads at every place, and must give the same
//! keys.
//!
//! The rules come from the TUI specification section 4.6 (key reading:
//! a sequence of at most 16 bytes; replies, unknown and cut sequences
//! give nothing; over-long sequences and control strings are dropped up
//! to their final byte, ST or BEL, otherwise until the input pauses,
//! with a cap on the bytes dropped; Alt and a key gives nothing; a lone
//! ESC is Esc after a short wait) and from ECMA-48 and the xterm
//! control sequences document for the forms. All input is synthetic.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::VecDeque;
use std::io;
use std::time::{Duration, Instant};

use pezate_term::keys::SEQUENCE_MAX;
use pezate_term::{Device, Event, Key, Size, Term, Waited, SEQUENCE_WAIT};

/// A terminal whose input arrives at set times of a scripted clock.
/// Each item is what one read(2) gives.
struct Script {
    base: Instant,
    now: Duration,
    input: VecDeque<(Duration, Vec<u8>)>,
    mode: u32,
}

impl Script {
    fn ready(&self) -> bool {
        self.input.front().is_some_and(|(at, _)| *at <= self.now)
    }
}

impl Device for Script {
    type Mode = u32;
    fn mode(&mut self) -> io::Result<u32> {
        Ok(self.mode)
    }
    fn raw(mode: &u32) -> u32 {
        mode | 0x100
    }
    fn set_mode(&mut self, mode: &u32, discard: bool) -> io::Result<()> {
        self.mode = *mode;
        if discard {
            self.discard_input()?;
        }
        Ok(())
    }
    fn discard_input(&mut self) -> io::Result<()> {
        while self.ready() {
            self.input.pop_front();
        }
        Ok(())
    }
    fn wait(&mut self, timeout: Option<Duration>) -> io::Result<Waited> {
        if self.ready() {
            return Ok(Waited::Ready);
        }
        let next = self.input.front().map(|(at, _)| *at);
        match (next, timeout) {
            (Some(at), Some(t)) if at > self.now + t => {
                self.now += t;
                Ok(Waited::TimedOut)
            }
            (Some(at), _) => {
                self.now = at;
                Ok(Waited::Ready)
            }
            (None, Some(t)) => {
                self.now += t;
                Ok(Waited::TimedOut)
            }
            (None, None) => panic!("a wait without end and nothing to come"),
        }
    }
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let Some((at, bytes)) = self.input.front_mut() else {
            panic!("read with nothing to read");
        };
        assert!(*at <= self.now, "read before the input arrived");
        let n = bytes.len().min(buf.len());
        buf[..n].copy_from_slice(&bytes[..n]);
        bytes.drain(..n);
        if bytes.is_empty() {
            self.input.pop_front();
        }
        Ok(n)
    }
    fn write_all(&mut self, _bytes: &[u8]) -> io::Result<()> {
        Ok(())
    }
    fn size(&mut self) -> Option<Size> {
        Some(Size { cols: 80, rows: 24 })
    }
    fn now(&mut self) -> Instant {
        self.base + self.now
    }
}

/// When the scripted input begins: after the full-screen mode was
/// entered at time 0 (which drops what is there at time 0).
const START: u64 = 1000;

/// The events read from `before` (typed before the full-screen mode)
/// and `input` (milliseconds after [`START`], the bytes of one read),
/// up to five seconds with nothing.
fn events_of(before: &[&[u8]], input: &[(u64, Vec<u8>)]) -> Vec<Event> {
    let mut queue: VecDeque<(Duration, Vec<u8>)> = before
        .iter()
        .map(|b| (Duration::ZERO, b.to_vec()))
        .collect();
    queue.extend(
        input
            .iter()
            .map(|(ms, b)| (Duration::from_millis(START + ms), b.clone())),
    );
    let dev = Script {
        base: Instant::now(),
        now: Duration::ZERO,
        input: queue,
        mode: 7,
    };
    let mut term = Term::enter(dev).unwrap();
    let mut out = Vec::new();
    for _ in 0..1_000_000 {
        match term.next_event(Some(Duration::from_secs(5))).unwrap() {
            Event::Timeout => return out,
            e => out.push(e),
        }
    }
    panic!("the reader did not stop");
}

/// All of `bytes` at once (one read).
fn at_once(bytes: &[u8]) -> Vec<Event> {
    events_of(&[], &[(0, bytes.to_vec())])
}

/// Read at once, one byte per read and cut in two reads at every
/// place, all at the same time: the same events each way.
fn every_way(bytes: &[u8]) -> Vec<Event> {
    let once = at_once(bytes);
    let bytewise: Vec<(u64, Vec<u8>)> = bytes.iter().map(|b| (0, vec![*b])).collect();
    assert_eq!(
        events_of(&[], &bytewise),
        once,
        "{bytes:?} one byte per read"
    );
    for cut in 1..bytes.len() {
        let (a, b) = bytes.split_at(cut);
        assert_eq!(
            events_of(&[], &[(0, a.to_vec()), (0, b.to_vec())]),
            once,
            "{bytes:?} cut at {cut}"
        );
    }
    once
}

fn key(k: Key) -> Event {
    Event::Key(k)
}

fn chars(s: &str) -> Vec<Event> {
    s.chars().map(|c| key(Key::Char(c))).collect()
}

/// A `q` typed alone, well after what came before.
fn q_alone_after(ms: u64) -> (u64, Vec<u8>) {
    (ms, b"q".to_vec())
}

/// Inputs that must give no event at all, and do not stop the key
/// typed alone after them (`q`, 200 ms later).
fn assert_nothing(id: &str, cases: &[&[u8]]) {
    for c in cases {
        assert_eq!(every_way(c), [], "{id}: {c:?}");
        // The reader is not left inside something.
        assert_eq!(
            events_of(&[], &[(0, c.to_vec()), q_alone_after(200)]),
            [key(Key::Char('q'))],
            "{id}: {c:?} then q"
        );
    }
    let all: Vec<u8> = cases.concat();
    assert_eq!(at_once(&all), [], "{id}: all in one read");
}

#[test]
fn k01_position_and_status_reports_are_no_keys() {
    assert_nothing(
        "K01",
        &[
            b"\x1b[24;80R",
            b"\x1b[1;1R",
            b"\x1b[999;999R",
            b"\x1b[0n",
            b"\x1b[3n",
            b"\x1b[?10n",
            b"\x1b[?50n",
        ],
    );
}

#[test]
fn k02_device_attribute_reports_are_no_keys() {
    assert_nothing(
        "K02",
        &[
            b"\x1b[?64;1;2;6;9;15;18;21;22c",
            b"\x1b[?1;0c",
            b"\x1b[>41;380;0c",
            b"\x1b[>1;10;0c",
            b"\x1bP!|00000000\x1b\\",
            b"\x1bP>|synthetic-term 1.0\x1b\\",
        ],
    );
}

#[test]
fn k03_mouse_reports_are_no_keys() {
    assert_nothing(
        "K03",
        &[
            // The oldest form: three bytes after `CSI M`, here the
            // approve key, the confirm key and a line end.
            b"\x1b[May\r",
            b"\x1b[May\n",
            b"\x1b[Ma y",
            b"\x1b[M\r\r\r",
            b"\x1b[M#!!",
            // SGR form, press, release, wheel, far corner.
            b"\x1b[<0;5;5M",
            b"\x1b[<0;5;5m",
            b"\x1b[<64;1;1M",
            b"\x1b[<35;80;24M",
            // Numeric (urxvt) form.
            b"\x1b[32;5;5M",
            b"\x1b[35;80;24M",
        ],
    );
    // The three bytes are swallowed even when they arrive one by one.
    let parts: Vec<(u64, Vec<u8>)> = [&b"\x1b[M"[..], b"a", b"y", b"\r"]
        .iter()
        .map(|p| (0, p.to_vec()))
        .collect();
    assert_eq!(events_of(&[], &parts), []);
}

#[test]
fn k04_focus_reports_are_no_keys() {
    assert_nothing("K04", &[b"\x1b[I", b"\x1b[O"]);
}

#[test]
fn k05_window_title_colour_and_setting_reports_are_no_keys() {
    assert_nothing(
        "K05",
        &[
            b"\x1b[8;24;80t",
            b"\x1b[4;600;800t",
            b"\x1b[3;0;0t",
            // Title and icon label replies whose text is a line end and
            // the approve and confirm keys, ended by ST and by BEL.
            b"\x1b]la\ry\r\x1b\\",
            b"\x1b]la\ry\r\x07",
            b"\x1b]Ly\x1b\\",
            b"\x1b]10;rgb:ffff/ffff/ffff\x07",
            b"\x1b]11;rgb:0000/0000/0000\x1b\\",
            b"\x1b]4;1;rgb:ffff/0000/0000\x07",
            // Setting replies (DECRQSS) and the other strings.
            b"\x1bP1$r0;1m\x1b\\",
            b"\x1bP0$r\x1b\\",
            b"\x1b_a\ry\r\x1b\\",
            b"\x1b^a\ry\r\x1b\\",
            b"\x1bXa\ry\r\x1b\\",
        ],
    );
}

#[test]
fn k06_pastes_give_no_enter_and_no_keys_inside_the_marks() {
    // With the marks: one paste, no key, line ends gone.
    assert_eq!(
        every_way(b"\x1b[200~Ga\ny\n\x1b[201~"),
        [Event::Paste("Gay".into())]
    );
    assert_eq!(
        every_way(b"\x1b[200~Ga\ry\r\x1b[201~"),
        [Event::Paste("Gay".into())]
    );
    // Without the marks (a terminal that does not mark pastes): the
    // characters are keys, but no line end of it is Enter.
    let bare = every_way(b"Ga\ry\r");
    assert_eq!(bare, chars("Gay"));
    let lf = every_way(b"Ga\ny\n");
    assert!(!lf.contains(&key(Key::Enter)), "{lf:?}");
    assert_eq!(
        lf.iter()
            .filter(|e| matches!(e, Event::Key(Key::Char(_))))
            .count(),
        3
    );
    // Only the begin mark: everything after it is swallowed and dropped
    // after the long silence; a key typed alone after that is read.
    assert_eq!(
        events_of(
            &[],
            &[(0, b"\x1b[200~Ga\ry\r".to_vec()), q_alone_after(2000)]
        ),
        [key(Key::Char('q'))]
    );
    // Only the end mark: nothing.
    assert_nothing("K06 end mark", &[b"\x1b[201~"]);
    // Nested begin marks: the first end mark ends the paste; what
    // follows in the same read is no key and no Enter.
    let nested = every_way(b"\x1b[200~a\x1b[200~y\x1b[201~\r\x1b[201~");
    assert!(
        nested.iter().all(|e| matches!(e, Event::Paste(_))),
        "{nested:?}"
    );
    // 1 MiB of approve keys and line ends between the marks, in reads of
    // 4096 bytes: no key, the paste is too long and gives nothing.
    let mut big = b"\x1b[200~".to_vec();
    big.extend(b"a\ry\r".repeat(256 * 1024));
    big.extend_from_slice(b"\x1b[201~");
    let reads: Vec<(u64, Vec<u8>)> = big.chunks(4096).map(|c| (0, c.to_vec())).collect();
    assert_eq!(events_of(&[], &reads), []);
    // The same, arriving slowly (a read every 20 ms).
    let slow: Vec<(u64, Vec<u8>)> = big
        .chunks(64 * 1024)
        .enumerate()
        .map(|(i, c)| (20 * i as u64, c.to_vec()))
        .collect();
    assert_eq!(events_of(&[], &slow), []);
}

#[test]
fn k07_an_over_long_sequence_is_dropped_up_to_its_final_byte() {
    // 4000 parameter bytes, then a final byte: nothing; a key typed
    // alone after the input paused is read.
    let mut long = b"\x1b[".to_vec();
    long.extend(b"1;".repeat(2000));
    long.push(b'a');
    assert_eq!(long.len(), 4003);
    assert_eq!(
        events_of(
            &[],
            &[(0, long.clone()), (0, b"y".to_vec()), q_alone_after(200)]
        )
        .last(),
        Some(&key(Key::Char('q')))
    );
    // A control string that never ends while input keeps streaming in
    // (1 MiB in reads every 10 ms, with approve keys and line ends in
    // it): nothing, until the input pauses; then a key typed alone is
    // read.
    let mut osc = b"\x1b]0;".to_vec();
    osc.extend(b"a\ry\r".repeat(256 * 1024));
    let mut reads: Vec<(u64, Vec<u8>)> = osc
        .chunks(4096)
        .enumerate()
        .map(|(i, c)| (10 * i as u64, c.to_vec()))
        .collect();
    let end = 10 * reads.len() as u64;
    reads.push(q_alone_after(end + 200));
    assert_eq!(events_of(&[], &reads), [key(Key::Char('q'))]);
    // The same with a parameter run that never gets its final byte.
    let mut csi = b"\x1b[".to_vec();
    csi.extend(b"1;".repeat(512 * 1024));
    let mut reads: Vec<(u64, Vec<u8>)> = csi
        .chunks(4096)
        .enumerate()
        .map(|(i, c)| (10 * i as u64, c.to_vec()))
        .collect();
    let end = 10 * reads.len() as u64;
    reads.push(q_alone_after(end + 200));
    assert_eq!(events_of(&[], &reads), [key(Key::Char('q'))]);
}

/// Section 4.6: an over-long sequence or control string is dropped up
/// to its end, with a cap on the bytes dropped (16, the longest
/// sequence); over the cap all of that input is dropped too, so no byte
/// right behind it in the same read is a key. Input that arrives in a
/// later read after a pause is read as typed.
#[test]
fn k07_input_behind_an_over_long_sequence_is_dropped_too() {
    let cap = SEQUENCE_MAX;
    let pause = SEQUENCE_WAIT.as_millis() as u64 * 4;
    // A control sequence: ESC [, `fill` parameter bytes, a final byte.
    let csi = |fill: usize| {
        let mut v = b"\x1b[".to_vec();
        v.extend(b"1;".repeat(fill / 2));
        v.extend(b"1".repeat(fill % 2));
        v.push(b'a');
        v
    };
    // An OSC title: ESC ] 0 ;, `fill` bytes of text, ST.
    let osc = |fill: usize| {
        let mut v = b"\x1b]0;".to_vec();
        v.extend(b"x".repeat(fill));
        v.extend_from_slice(b"\x1b\\");
        v
    };
    let behind: [&[u8]; 4] = [b"y", b"ay\r", b"y\r\x1b[Ay", b"\ry"];
    // At the cap a sequence is not over-long: the next byte is a key.
    let at = csi(cap - 3);
    assert_eq!(at.len(), cap);
    assert_eq!(
        at_once(&[at.as_slice(), b"y"].concat()),
        [key(Key::Char('y'))]
    );
    let at = osc(cap - 6);
    assert_eq!(at.len(), cap);
    assert_eq!(
        at_once(&[at.as_slice(), b"y"].concat()),
        [key(Key::Char('y'))]
    );
    for fill in [cap - 2, 100, 4000] {
        for seq in [csi(fill), osc(fill)] {
            assert!(seq.len() > cap);
            for tail in behind {
                let all = [seq.as_slice(), tail].concat();
                // In one read: nothing.
                assert_eq!(at_once(&all), [], "{} bytes then {tail:?}", seq.len());
                // A key typed alone after a pause is read; so are keys
                // that arrive together after a pause.
                assert_eq!(
                    events_of(&[], &[(0, all.clone()), q_alone_after(pause)]),
                    [key(Key::Char('q'))],
                    "{} bytes then {tail:?}, pause, q",
                    seq.len()
                );
                assert_eq!(
                    events_of(&[], &[(0, all.clone()), (pause, b"yq".to_vec())]),
                    chars("yq"),
                    "{} bytes then {tail:?}, pause, yq",
                    seq.len()
                );
            }
        }
    }
    // 4000 parameter bytes, its final byte, "y" and CR in one input.
    let mut long = b"\x1b[".to_vec();
    long.extend(b"1;".repeat(2000));
    long.extend_from_slice(b"ay\r");
    assert_eq!(at_once(&long), [], "parameters, then a y CR");
    // A 1 MiB string, ST and "y", arriving as fast as it is read.
    let mut big = b"\x1b]0;".to_vec();
    big.extend(b"x".repeat(1024 * 1024));
    big.extend_from_slice(b"\x1b\\y");
    let mut reads: Vec<(u64, Vec<u8>)> = big.chunks(4096).map(|c| (0, c.to_vec())).collect();
    assert_eq!(events_of(&[], &reads), [], "1 MiB string, ST, then y");
    reads.push(q_alone_after(pause));
    assert_eq!(
        events_of(&[], &reads),
        [key(Key::Char('q'))],
        "1 MiB string, ST, y, pause, q"
    );
}

#[test]
fn k08_a_cut_sequence_is_dropped_and_the_next_key_counts() {
    for cut in [
        &b"\x1b["[..],
        b"\x1b[1;",
        b"\x1b[1;5",
        b"\x1bO",
        b"\x1b]",
        b"\x1b]0;a",
        b"\x1bP",
        b"\x1b[<0;5",
        b"\x1b[200",
        b"\xe3\x81",
    ] {
        let ms = SEQUENCE_WAIT.as_millis() as u64 * 2;
        // At once, and in pieces at the same time, then the pause.
        let mut ways: Vec<Vec<(u64, Vec<u8>)>> = vec![vec![(0, cut.to_vec())]];
        ways.push(cut.iter().map(|b| (0, vec![*b])).collect());
        for at in 1..cut.len() {
            let (a, b) = cut.split_at(at);
            ways.push(vec![(0, a.to_vec()), (0, b.to_vec())]);
        }
        for mut way in ways {
            way.push(q_alone_after(ms));
            assert_eq!(
                events_of(&[], &way),
                [key(Key::Char('q'))],
                "K08 {cut:?} {way:?}"
            );
        }
    }
}

#[test]
fn k09_lone_esc_is_esc_and_alt_keys_are_nothing() {
    assert_eq!(at_once(b"\x1b"), [key(Key::Esc)]);
    // ESC, a pause, then a: Esc and a.
    assert_eq!(
        events_of(&[], &[(0, b"\x1b".to_vec()), (200, b"a".to_vec())]),
        [key(Key::Esc), key(Key::Char('a'))]
    );
    // Alt and a key, in every way: nothing.
    for alt in [
        &b"\x1ba"[..],
        b"\x1by",
        b"\x1bY",
        b"\x1b\r",
        b"\x1b\x1ba",
        b"\x1b ",
    ] {
        let got = every_way(alt);
        assert!(
            !got.contains(&key(Key::Char('a')))
                && !got.contains(&key(Key::Char('y')))
                && !got.contains(&key(Key::Char('Y')))
                && !got.contains(&key(Key::Enter)),
            "K09 {alt:?}: {got:?}"
        );
        assert_eq!(got, [], "K09 {alt:?}");
    }
}

#[test]
fn k10_bytes_that_are_not_utf8_give_nothing() {
    assert_nothing(
        "K10",
        &[
            b"\x00",
            b"\xff",
            b"\xfe",
            b"\x80",
            b"\xbf",
            // Over-long forms of `a`, of CR and of `/`.
            b"\xc1\xa1",
            b"\xc0\x8d",
            b"\xe0\x80\xaf",
            b"\xf0\x80\x80\xaf",
            // A surrogate, and past U+10FFFF.
            b"\xed\xa0\x80",
            b"\xf4\x90\x80\x80",
            b"\xf8\x88\x80\x80\x80",
            // The 8-bit CSI, raw and in UTF-8, carrying replies.
            b"\x9b24;80R",
            b"\xc2\x9b24;80R",
            b"\x9b?1;0c",
        ],
    );
    // A lone 8-bit CSI is a cut sequence.
    assert_eq!(at_once(b"\x9b"), []);
}

#[test]
fn k11_keys_with_modifiers_do_not_become_their_letter() {
    assert_nothing(
        "K11",
        &[
            // The number inside is the code of `a` or `y`.
            b"\x1b[27;5;97~",
            b"\x1b[27;2;121~",
            b"\x1b[97;5u",
            b"\x1b[97u",
            b"\x1b[121;1u",
            b"\x1b[13;2u",
            b"\x1b[27;2;13~",
            // Keyboard protocol replies.
            b"\x1b[?1u",
            b"\x1b[?31u",
        ],
    );
}

#[test]
fn k12_look_alike_characters_stay_themselves() {
    // Full-width a and y, Cyrillic a and u, upper case A.
    let got = every_way("\u{ff41}\u{ff59}\u{430}\u{443}A".as_bytes());
    assert_eq!(got, chars("\u{ff41}\u{ff59}\u{430}\u{443}A"));
    for e in &got {
        assert_ne!(e, &key(Key::Char('a')));
        assert_ne!(e, &key(Key::Char('y')));
    }
}

#[test]
fn k13_runs_of_line_ends_and_typeahead_give_no_enter() {
    // 500 CR and 500 LF in one input: no Enter.
    for run in [vec![b'\r'; 500], vec![b'\n'; 500]] {
        let got = at_once(&run);
        assert!(!got.contains(&key(Key::Enter)));
        // In reads of one byte, all at the same time: at most the first.
        let bytewise: Vec<(u64, Vec<u8>)> = run.iter().map(|b| (0, vec![*b])).collect();
        let got = events_of(&[], &bytewise);
        assert!(
            got.iter().filter(|e| **e == key(Key::Enter)).count() <= 1,
            "{got:?}"
        );
    }
    // A held Enter: one CR every 10 ms (faster than a person presses a
    // key twice) gives at most the first.
    let held: Vec<(u64, Vec<u8>)> = (0..500).map(|i| (10 * i, b"\r".to_vec())).collect();
    let got = events_of(&[], &held);
    assert!(
        got.iter().filter(|e| **e == key(Key::Enter)).count() <= 1,
        "{got:?}"
    );
    // Typed before the full-screen mode began: dropped.
    let before: &[&[u8]] = &[b"\r", b"a", b"y", b"\r", b"yes\r"];
    assert_eq!(events_of(before, &[]), []);
    // Only an Enter typed alone counts.
    assert_eq!(events_of(&[], &[(0, b"\r".to_vec())]), [key(Key::Enter)]);
}

#[test]
fn k15_keys_and_line_ends_in_one_write_give_no_enter() {
    assert_eq!(every_way(b"Ga\ry\r"), chars("Gay"));
    let mut end_yes = vec![key(Key::End)];
    end_yes.extend(chars("ayes"));
    assert_eq!(every_way(b"\x1b[Fa\ryes\r"), end_yes);
    let got = every_way(b"\x1b[4~a\ryes\r");
    assert!(!got.contains(&key(Key::Enter)), "{got:?}");
}

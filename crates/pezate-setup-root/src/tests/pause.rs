// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The pause before ssh-keygen is read with echo off, and what is typed
//! there is never shown or kept: the read over a fake terminal that
//! echoes as a real one does while `ECHO` is on, and the launcher's
//! steps over the fake host.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use super::{os, Fake};
use crate::approver;
use crate::flow::{run, End, KEY_READY_TOO_MANY};
use crate::pause::{wait_enter, RawTerm, Waited};
use crate::real;

/// The decided text, written out (no line end; the trailing space stays).
const TYPED: &str = "ssh-keygen has not started yet, so what you typed was discarded (it was \
     not shown). Type the passphrase only after ssh-keygen asks for it. Now press Enter alone > ";

/// A synthetic passphrase (never a real one), typed at the pause by
/// mistake.
const SECRET: &str = "correct-horse-TYPED-BY-MISTAKE";

/// The settings of the fake terminal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Mode {
    echo: bool,
    canon: bool,
    isig: bool,
}

const COOKED: Mode = Mode {
    echo: true,
    canon: true,
    isig: true,
};

const QUIET: Mode = Mode {
    echo: false,
    canon: false,
    isig: false,
};

/// A terminal that shows every byte read while echo is on, as a real one
/// shows what is typed.
struct FakeTerm {
    mode: Mode,
    /// Typed before the read starts: dropped by `flush_input`, else read
    /// first.
    ahead: VecDeque<u8>,
    /// Typed after the prompt.
    input: VecDeque<u8>,
    /// Everything on the screen: what was written and what was echoed.
    screen: Vec<u8>,
    /// Each call, in order.
    calls: Vec<String>,
    /// The mode in force at each read.
    read_modes: Vec<Mode>,
    /// `next_byte` fails once the input is used up (else: end of input).
    fail_read: bool,
    /// `flush_input` fails.
    fail_flush: bool,
    /// `set_mode` fails from this call on (counted from 1).
    fail_set_from: Option<usize>,
    sets: usize,
    /// `next_byte` panics.
    panic_read: bool,
}

impl FakeTerm {
    fn typing(input: &[u8]) -> FakeTerm {
        FakeTerm {
            mode: COOKED,
            ahead: VecDeque::new(),
            input: input.iter().copied().collect(),
            screen: Vec::new(),
            calls: Vec::new(),
            read_modes: Vec::new(),
            fail_read: false,
            fail_flush: false,
            fail_set_from: None,
            sets: 0,
            panic_read: false,
        }
    }

    fn screen(&self) -> String {
        String::from_utf8_lossy(&self.screen).into_owned()
    }
}

impl RawTerm for FakeTerm {
    type Mode = Mode;

    fn get_mode(&mut self) -> Result<Mode, ()> {
        self.calls.push("get".into());
        Ok(self.mode)
    }

    fn set_mode(&mut self, mode: &Mode) -> Result<(), ()> {
        self.sets += 1;
        if self.fail_set_from.is_some_and(|n| self.sets >= n) {
            self.calls.push("set failed".into());
            return Err(());
        }
        self.calls
            .push(if mode.echo { "set echo" } else { "set quiet" }.into());
        self.mode = *mode;
        Ok(())
    }

    fn quiet_mode(mode: &Mode) -> Mode {
        assert_eq!(*mode, COOKED);
        QUIET
    }

    fn flush_input(&mut self) -> Result<(), ()> {
        self.calls.push("flush".into());
        if self.fail_flush {
            return Err(());
        }
        self.ahead.clear();
        Ok(())
    }

    fn next_byte(&mut self) -> Result<Option<u8>, ()> {
        assert!(!self.panic_read, "the read panics");
        if self.calls.last().map(String::as_str) != Some("read") {
            self.calls.push("read".into());
        }
        self.read_modes.push(self.mode);
        let b = self.ahead.pop_front().or_else(|| self.input.pop_front());
        match b {
            Some(b) => {
                if self.mode.echo {
                    self.screen.push(b);
                }
                Ok(Some(b))
            }
            None if self.fail_read => Err(()),
            None => Ok(None),
        }
    }

    fn put(&mut self, b: &[u8]) -> Result<(), ()> {
        self.calls.push("put".into());
        self.screen.extend_from_slice(b);
        Ok(())
    }
}

// ------------------------------------------------------------- the read

#[test]
fn the_texts_are_the_decided_ones() {
    assert_eq!(approver::KEY_READY_TYPED_PROMPT, TYPED);
    assert!(TYPED.ends_with(" > "));
    assert!(TYPED.bytes().all(|b| (0x20..0x7f).contains(&b)));
    assert_eq!(approver::KEY_READY_TRIES, 3);
    assert_eq!(KEY_READY_TOO_MANY, "too_many_tries");
}

#[test]
fn enter_alone_goes_on() {
    for enter in [&b"\n"[..], b"\r"] {
        let mut t = FakeTerm::typing(enter);
        assert_eq!(wait_enter(&mut t, "Q: "), Waited::Enter);
        // The prompt, then the line end the launcher writes itself.
        assert_eq!(t.screen(), "Q: \n");
        assert_eq!(t.mode, COOKED);
    }
}

#[test]
fn echo_is_off_for_the_read_and_back_after_it() {
    let mut t = FakeTerm::typing(format!("{SECRET}\n").as_bytes());
    assert_eq!(wait_enter(&mut t, "Q: "), Waited::Typed);
    // Echo goes off before the input is dropped and the prompt is
    // written, and comes back before the line end.
    assert_eq!(
        t.calls,
        [
            "get",
            "set quiet",
            "flush",
            "put",
            "read",
            "set echo",
            "put"
        ]
    );
    assert!(!t.read_modes.is_empty());
    assert!(
        t.read_modes.iter().all(|m| *m == QUIET),
        "{:?}",
        t.read_modes
    );
    assert_eq!(t.mode, COOKED);
}

#[test]
fn what_is_typed_is_on_no_output() {
    let mut t = FakeTerm::typing(format!("{SECRET}\n").as_bytes());
    assert_eq!(wait_enter(&mut t, "Q: "), Waited::Typed);
    assert_eq!(t.screen(), "Q: \n");
    // Not a byte of it, in any part.
    for part in SECRET.split('-') {
        assert!(!t.screen().contains(part), "{}", t.screen());
    }
    // What the host hands on has no place for it: one of three values.
    assert_eq!(std::mem::size_of::<Waited>(), 1);
    // A fake that echoes would have shown it with echo left on.
    let mut loud = FakeTerm::typing(format!("{SECRET}\n").as_bytes());
    assert_eq!(loud.next_byte(), Ok(Some(SECRET.as_bytes()[0])));
    assert_eq!(loud.screen(), &SECRET[..1]);
}

#[test]
fn input_typed_ahead_is_dropped() {
    // A passphrase and Enter typed before the pause: dropped, and the
    // Enter typed after the prompt answers.
    let mut t = FakeTerm::typing(b"\n");
    t.ahead = format!("{SECRET}\n").bytes().collect();
    assert_eq!(wait_enter(&mut t, "Q: "), Waited::Enter);
    assert_eq!(t.screen(), "Q: \n");
    assert!(t.ahead.is_empty());
    // An Enter typed ahead does not answer: the read waits for the next
    // line (here the end of input).
    let mut t = FakeTerm::typing(b"");
    t.ahead = b"\n".iter().copied().collect();
    assert_eq!(wait_enter(&mut t, "Q: "), Waited::End);
    // The drop comes with echo off and before the prompt.
    let at = |w: &str| t.calls.iter().position(|c| c == w).unwrap();
    assert!(at("set quiet") < at("flush") && at("flush") < at("put"));
    // When the input cannot be dropped, nothing is asked or read.
    let mut t = FakeTerm::typing(b"\n");
    t.fail_flush = true;
    assert_eq!(wait_enter(&mut t, "Q: "), Waited::End);
    assert_eq!(t.calls, ["get", "set quiet", "flush", "set echo"]);
    assert_eq!(t.screen(), "");
}

#[test]
fn erased_characters_and_keys_that_are_no_characters_leave_an_empty_line() {
    for (input, want) in [
        // Typed, then erased with backspace or Ctrl-U.
        (&b"ab\x7f\x08\n"[..], Waited::Enter),
        (b"abc\x15\n", Waited::Enter),
        (b"abc\x15d\n", Waited::Typed),
        // Backspace on an empty line.
        (b"\x7f\x7f\n", Waited::Enter),
        // An arrow key, a function key, the paste markers alone.
        (b"\x1b[A\n", Waited::Enter),
        (b"\x1bOP\n", Waited::Enter),
        (b"\x1b[200~\x1b[201~\n", Waited::Enter),
        (b"\x1b[200~x\x1b[201~\n", Waited::Typed),
        // Other control bytes (Ctrl-Z and Ctrl-\ arrive as bytes).
        (b"\x1a\x1c\x00\n", Waited::Enter),
        // A space is a character.
        (b" \n", Waited::Typed),
        // One character of three bytes, erased by one backspace.
        (b"\xe3\x81\x82\x7f\n", Waited::Enter),
        (b"\xe3\x81\x82\n", Waited::Typed),
        // Ctrl-D on a line that is not empty does nothing.
        (b"a\x04\n", Waited::Typed),
    ] {
        let mut t = FakeTerm::typing(input);
        assert_eq!(wait_enter(&mut t, "Q: "), want, "{input:?}");
        assert_eq!(t.screen(), "Q: \n", "{input:?}");
        assert_eq!(t.mode, COOKED);
    }
}

#[test]
fn the_settings_come_back_on_every_way_out() {
    // Ctrl-C, Ctrl-D on an empty line, the end of input (also after some
    // bytes), a read error: the end, with no line end written.
    for input in [&b"\x03"[..], b"ab\x03", b"\x04", b"", b"no end"] {
        let mut t = FakeTerm::typing(input);
        assert_eq!(wait_enter(&mut t, "Q: "), Waited::End, "{input:?}");
        assert_eq!(t.mode, COOKED, "{input:?}");
        assert_eq!(t.calls.last().unwrap(), "set echo", "{input:?}");
        assert_eq!(t.screen(), "Q: ", "{input:?}");
    }
    let mut t = FakeTerm::typing(SECRET.as_bytes());
    t.fail_read = true;
    assert_eq!(wait_enter(&mut t, "Q: "), Waited::End);
    assert_eq!(t.mode, COOKED);
    assert_eq!(t.screen(), "Q: ");
    // Echo cannot be turned off: nothing is asked or read.
    let mut t = FakeTerm::typing(b"\n");
    t.fail_set_from = Some(1);
    assert_eq!(wait_enter(&mut t, "Q: "), Waited::End);
    assert_eq!(t.calls, ["get", "set failed", "set failed"]);
    assert_eq!(t.screen(), "");
    // The settings cannot be put back: never a line that goes on.
    let mut t = FakeTerm::typing(b"\n");
    t.fail_set_from = Some(2);
    assert_eq!(wait_enter(&mut t, "Q: "), Waited::End);
    // A panic in the read: the guard puts them back.
    let mut t = FakeTerm::typing(b"\n");
    t.panic_read = true;
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| wait_enter(&mut t, "Q: ")));
    assert!(r.is_err());
    assert_eq!(t.mode, COOKED);
    assert_eq!(t.calls.last().unwrap(), "set echo");
}

#[test]
fn the_real_byte_read_ends_at_the_deadline_and_at_end_of_file() {
    use std::io::Write;
    use std::os::fd::AsFd;
    let far = Instant::now() + Duration::from_secs(5);
    let (r, w) = rustix::pipe::pipe().unwrap();
    let mut w = std::fs::File::from(w);
    w.write_all(b"a\n").unwrap();
    assert_eq!(real::read_byte(r.as_fd(), far), Ok(Some(b'a')));
    assert_eq!(real::read_byte(r.as_fd(), far), Ok(Some(b'\n')));
    // Nothing comes: an error at the deadline, not a line.
    assert_eq!(
        real::read_byte(r.as_fd(), Instant::now() + Duration::from_millis(50)),
        Err(())
    );
    drop(w);
    assert_eq!(real::read_byte(r.as_fd(), far), Ok(None));
}

// ------------------------------------------------------------- the flow

#[test]
fn a_line_that_is_not_empty_is_asked_again_as_enter_alone() {
    for typed in [1, 2] {
        let mut h = Fake::new();
        h.typed = typed;
        assert_eq!(run(&mut h, &os(&["en"])), End::Refused("handoff_failed"));
        let mut want = vec![approver::KEY_READY_PROMPT];
        want.resize(1 + typed as usize, TYPED);
        assert_eq!(h.prompts, want);
        // ssh-keygen ran only after Enter alone.
        assert_eq!(h.keys[0], "key_child 1000 Create");
        // Each prompt is a paragraph of its own, its question alone on
        // the last line.
        let screen = String::from_utf8_lossy(&h.screen).into_owned();
        let shown = |p: &str| crate::texts::step_prompt(pezate_i18n::Lang::En, p, Some(80));
        assert!(
            screen.contains(&format!(
                "{}\n\n{}\n",
                shown(approver::KEY_READY_PROMPT),
                shown(TYPED)
            )),
            "{screen}"
        );
        assert!(
            screen.contains("\n\nPress Enter to start ssh-keygen > \n\n"),
            "{screen}"
        );
    }
}

#[test]
fn three_lines_that_are_not_empty_stop_the_setup() {
    let mut h = Fake::new();
    h.typed = 3;
    let end = run(&mut h, &os(&["en"]));
    assert_eq!(end, End::Stopped("too_many_tries".into()));
    assert_eq!(end.exit_code(), 29);
    assert_eq!(h.prompts, [approver::KEY_READY_PROMPT, TYPED, TYPED]);
    // ssh-keygen never ran and nothing was handed off.
    assert!(h.keys.is_empty(), "{:?}", h.keys);
    assert!(!h.started("hand_off") && h.handed.is_none());
    // The stop line names the reason and nothing that was typed.
    let lines = crate::last_lines::lines(&end, false, &h.reasons);
    assert_eq!(lines[0], "pezate-setup-root: setup stopped: too_many_tries");
    assert_eq!(lines[1], crate::last_lines::NOTHING_SAVED_LINE);
}

#[test]
fn the_end_of_input_after_a_line_that_is_not_empty_cancels() {
    let mut h = Fake::new();
    h.typed = 1;
    h.ready = false;
    assert_eq!(run(&mut h, &os(&["en"])), End::Stopped("cancelled".into()));
    assert_eq!(h.prompts, [approver::KEY_READY_PROMPT, TYPED]);
    assert!(h.keys.is_empty(), "{:?}", h.keys);
}

#[test]
fn the_new_prompt_is_translated() {
    for lang in [
        pezate_i18n::Lang::Zh,
        pezate_i18n::Lang::Fr,
        pezate_i18n::Lang::De,
        pezate_i18n::Lang::Es,
        pezate_i18n::Lang::Ja,
        pezate_i18n::Lang::Ko,
    ] {
        let shown = crate::texts::shown(lang, TYPED);
        // Only Japanese is translated yet; the other tables hold the
        // English text.
        if lang == pezate_i18n::Lang::Ja {
            assert_ne!(shown, TYPED, "{lang:?}");
        } else {
            assert_eq!(shown, TYPED, "{lang:?}");
        }
        // The cursor stays on the prompt's line, after a space.
        assert!(shown.ends_with(' ') && !shown.contains('\n'), "{lang:?}");
    }
    assert_eq!(crate::texts::shown(pezate_i18n::Lang::En, TYPED), TYPED);
}

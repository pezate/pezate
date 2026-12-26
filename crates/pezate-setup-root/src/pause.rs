// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The launcher's pause before ssh-keygen makes a new approval key
//! ([`crate::approver::KEY_READY_PROMPT`]): a line that only Enter
//! answers.
//!
//! A person may take the pause for ssh-keygen's own question and type
//! the passphrase there. So the line is read with `ECHO`, `ECHONL`,
//! `ICANON` and `ISIG` off (termios(3)), byte by byte: nothing typed is
//! shown, no byte of it is kept (only whether the line holds a character
//! is counted), and none is written anywhere. Input typed before the
//! prompt is dropped first (`tcflush(TCIFLUSH)`, tcflush(3)), once echo
//! is off. The settings in force before are put back on every way out of
//! [`wait_enter`]: Enter, Ctrl-C, Ctrl-D, the end of input, an error, the
//! deadline, and a panic (a drop guard). A signal that ends the launcher
//! cannot be caught here without `unsafe`; `ISIG` is off for the read so
//! that Ctrl-C, Ctrl-\ and Ctrl-Z arrive as bytes instead (Ctrl-C stops
//! the setup; the other two are dropped).
//!
//! Behaviour taken from termios(3) and tcflush(3) only.

/// How one read of the pause ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Waited {
    /// Enter alone (or a line whose characters were all erased again).
    Enter,
    /// A line with at least one character. They were not shown and are
    /// gone; none was kept.
    Typed,
    /// The end of input, Ctrl-C, Ctrl-D on an empty line, an error or
    /// the deadline.
    End,
}

/// The byte-level terminal [`wait_enter`] works on: the launcher's
/// terminal, and a fake in the tests.
pub trait RawTerm {
    /// The terminal's settings.
    type Mode: Clone;
    /// Read the settings in force.
    fn get_mode(&mut self) -> Result<Self::Mode, ()>;
    /// Put settings in force.
    fn set_mode(&mut self, mode: &Self::Mode) -> Result<(), ()>;
    /// `mode` with echo, the terminal's own line editing and its signal
    /// keys off.
    fn quiet_mode(mode: &Self::Mode) -> Self::Mode;
    /// Drop input typed but not read yet (`tcflush(TCIFLUSH)`).
    fn flush_input(&mut self) -> Result<(), ()>;
    /// One byte; `Ok(None)` at the end of input.
    fn next_byte(&mut self) -> Result<Option<u8>, ()>;
    /// Write all of `b`.
    fn put(&mut self, b: &[u8]) -> Result<(), ()>;
}

/// Puts the saved settings back when dropped (also when unwinding from
/// a panic), unless [`ModeGuard::restore`] already did.
struct ModeGuard<'a, R: RawTerm + ?Sized> {
    term: &'a mut R,
    saved: Option<R::Mode>,
}

impl<R: RawTerm + ?Sized> ModeGuard<'_, R> {
    fn restore(&mut self) -> Result<(), ()> {
        match self.saved.take() {
            Some(m) => self.term.set_mode(&m),
            None => Ok(()),
        }
    }
}

impl<R: RawTerm + ?Sized> Drop for ModeGuard<'_, R> {
    fn drop(&mut self) {
        if let Some(m) = self.saved.take() {
            // Best effort: nothing more can be done here.
            let _ = self.term.set_mode(&m);
        }
    }
}

/// Where the line is in an escape sequence (ECMA-48: `ESC [` starts a
/// control sequence, ended by a byte 0x40 to 0x7E; `ESC O` takes one
/// more byte; any other byte after `ESC` ends it).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Esc {
    None,
    Started,
    Csi,
    Ss3,
}

/// What one byte does to the line.
enum Got {
    Go,
    Done,
    Stop,
}

/// The line being typed: the number of characters on it, and nothing of
/// them.
struct Line {
    chars: usize,
    esc: Esc,
}

impl Line {
    /// Take one byte. It is counted or dropped, never kept.
    fn feed(&mut self, b: u8) -> Got {
        match self.esc {
            Esc::Started => {
                self.esc = match b {
                    b'[' => Esc::Csi,
                    b'O' => Esc::Ss3,
                    _ => Esc::None,
                };
                return Got::Go;
            }
            Esc::Csi => {
                // Parameter and intermediate bytes go on; a final byte
                // (or anything else) ends the sequence.
                if !(0x20..=0x3f).contains(&b) {
                    self.esc = Esc::None;
                }
                return Got::Go;
            }
            Esc::Ss3 => {
                self.esc = Esc::None;
                return Got::Go;
            }
            Esc::None => {}
        }
        match b {
            b'\r' | b'\n' => return Got::Done,
            // Ctrl-C: the setup stops.
            0x03 => return Got::Stop,
            // Ctrl-D: the end of input on an empty line, else nothing.
            0x04 if self.chars == 0 => return Got::Stop,
            // Backspace: the last character.
            0x08 | 0x7f => self.chars = self.chars.saturating_sub(1),
            // Ctrl-U: the whole line.
            0x15 => self.chars = 0,
            0x1b => self.esc = Esc::Started,
            // Other control bytes are no characters, and a byte that
            // continues a UTF-8 character (10xxxxxx) adds none.
            0x00..=0x1f | 0x80..=0xbf => {}
            _ => self.chars = self.chars.saturating_add(1),
        }
        Got::Go
    }
}

/// Turn echo, line editing and the signal keys off, drop what was typed
/// ahead, write `prompt` (no line end), then read one line byte by byte
/// without showing or keeping any of it: [`Waited::Enter`] for Enter
/// alone, [`Waited::Typed`] when the line holds a character (backspace,
/// 0x08 or 0x7F, takes the last one away, Ctrl-U, 0x15, all of them;
/// escape sequences and other control bytes are no characters),
/// [`Waited::End`] for Ctrl-C (0x03), Ctrl-D (0x04) on an empty line,
/// the end of input and every error. The settings in force before are
/// put back on every way out ([`ModeGuard`]); when that fails,
/// [`Waited::End`]. After a line, a line end is written once the settings
/// are back (the person's Enter was not echoed).
pub fn wait_enter<R: RawTerm + ?Sized>(term: &mut R, prompt: &str) -> Waited {
    let Ok(saved) = term.get_mode() else {
        return Waited::End;
    };
    let quiet = R::quiet_mode(&saved);
    let mut guard = ModeGuard {
        term,
        saved: Some(saved),
    };
    if guard.term.set_mode(&quiet).is_err() {
        return Waited::End;
    }
    // Echo is off before the input is dropped and the prompt is shown:
    // nothing typed ahead of or after it is echoed.
    let got = read_quiet(guard.term, prompt);
    let back = guard.restore();
    let Some(typed) = got else {
        return Waited::End;
    };
    let line = guard.term.put(b"\n");
    match (back, line, typed) {
        (Ok(()), Ok(()), false) => Waited::Enter,
        (Ok(()), Ok(()), true) => Waited::Typed,
        _ => Waited::End,
    }
}

/// `Some(whether the line holds a character)` for a line, `None` for
/// every other end.
fn read_quiet<R: RawTerm + ?Sized>(term: &mut R, prompt: &str) -> Option<bool> {
    term.flush_input().ok()?;
    term.put(prompt.as_bytes()).ok()?;
    let mut line = Line {
        chars: 0,
        esc: Esc::None,
    };
    loop {
        let b = term.next_byte().ok()??;
        match line.feed(b) {
            Got::Go => {}
            Got::Done => return Some(line.chars > 0),
            Got::Stop => return None,
        }
    }
}

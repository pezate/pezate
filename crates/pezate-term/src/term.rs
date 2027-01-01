// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The full-screen mode and the way out of it.
//!
//! A [`Term`] is the terminal in full-screen mode: alternate screen,
//! raw modes, the key reader. A [`Lent`] is the same terminal given
//! back, in the modes it had before: for a question in line form, or
//! for another program (ssh-keygen asking for a passphrase). The two
//! are different types and one is made from the other, so while the
//! terminal is given back there is no key reader to call, no screen to
//! draw and no size to read; a [`Lent`] that is dropped, or a panic
//! while one exists, does nothing to the terminal, which is already as
//! it was.
//!
//! Nothing here runs on a signal and no thread is started: the size is
//! read again before every wait ([`Term::next_event`]).

use std::io;
use std::time::{Duration, Instant};

use crate::device::{Device, Size};
use crate::keys::{Key, Out, Parser};
use crate::text::{frame_marked, Mark, Text};

/// Written when the full-screen mode begins (console_codes(4) and the
/// xterm control sequences): enter the alternate screen; cursor keys
/// and keypad in their normal modes; bracketed paste on, so that pasted
/// text arrives marked and is never read as keys; hide the cursor; home
/// and clear.
pub const TERMINAL_ENTER: &[u8] = b"\x1b[?1049h\x1b[?1l\x1b>\x1b[?2004h\x1b[?25l\x1b[H\x1b[2J";

/// Written when the terminal is given back, in this order
/// (console_codes(4) and the xterm control sequences):
///
/// - `ESC [ r`: the scrolling region is the whole screen;
/// - `ESC [ ? 6 l`: origin mode off. Both of these put the cursor home,
///   so they are written while the alternate screen is still shown:
///   there they move only the cursor of the screen that is about to go;
/// - `ESC [ ? 1049 l`: leave the alternate screen. It puts the cursor
///   back where [`TERMINAL_ENTER`]'s `ESC [ ? 1049 h` saved it (as
///   DECRC does), and nothing after it moves the cursor: the shell's
///   next prompt comes below what was on the normal screen, not over
///   its top lines;
/// - `ESC [ ? 9 l`, `? 1000 l`, `? 1002 l`, `? 1003 l`, `? 1005 l`,
///   `? 1006 l`, `? 1015 l`: every kind of mouse reporting and of mouse
///   coordinates off;
/// - `ESC [ ? 2004 l`: bracketed paste off;
/// - `ESC [ ? 1 l`, `ESC >`: cursor keys and keypad in their normal
///   modes;
/// - `SI`, `ESC ( B`: G0, and G0 the ASCII set;
/// - `ESC [ 0 m`: all attributes off (after the restore of the cursor,
///   which also puts back the attributes and the character set saved
///   with it);
/// - `ESC [ ? 7 h`: autowrap on;
/// - `ESC [ ? 25 h`: show the cursor.
///
/// The screen is not cleared: what was there before comes back, with the
/// cursor where it was. No `ESC 7` / `ESC 8` pair is used (as the setup's
/// root part does after ssh-keygen): the cursor to go back to was saved
/// by `ESC [ ? 1049 h` itself, and a second save on the alternate screen
/// would overwrite it on a terminal that keeps one saved cursor for both
/// screens.
pub const TERMINAL_RESET: &[u8] = b"\x1b[r\x1b[?6l\x1b[?1049l\x1b[?9l\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1005l\x1b[?1006l\x1b[?1015l\x1b[?2004l\x1b[?1l\x1b>\x0f\x1b(B\x1b[0m\x1b[?7h\x1b[?25h";

/// How long the reader waits for the rest of a sequence that has begun.
/// An `ESC` with nothing after it for this long is the Esc key; any
/// other beginning is dropped.
pub const SEQUENCE_WAIT: Duration = Duration::from_millis(50);

/// How long a bracketed paste may be silent before the reader gives it
/// up. Until then every byte after the mark that begins a paste is
/// swallowed, however slowly it arrives (a slow line, a large paste);
/// after this long with no byte, all of the paste is dropped.
pub const PASTE_WAIT: Duration = Duration::from_millis(1500);

/// A `CR` is the Enter key only when no other input was read for this
/// long before it. Text that a terminal or a relay passes on one byte
/// at a time comes faster than a person presses two keys.
pub const ENTER_QUIET: Duration = Duration::from_millis(30);

/// How long the terminal must send nothing, after its input was
/// dropped, before [`Lent::confirm`] asks its question.
pub const QUIET_WAIT: Duration = Duration::from_millis(200);

/// The longest [`Lent::confirm`] goes on dropping input that keeps
/// arriving. A terminal that is not quiet by then is answered no.
pub const QUIET_MAX: Duration = Duration::from_secs(2);

/// How many times at most the input is dropped while waiting for the
/// terminal to be quiet (a descriptor that is always ready, like one
/// at its end of input, would turn the wait into a busy loop).
const QUIET_TRIES: u32 = 32;

/// The longest answer line [`Lent::confirm`] reads, in bytes.
pub const LINE_MAX: usize = 256;

/// The smallest screen the full-screen views are drawn on.
pub const MIN_SIZE: Size = Size { cols: 80, rows: 24 };

/// Whether a terminal of type `term` (the `TERM` variable) and of
/// `size` can show the full-screen views: `TERM` is set, not empty and
/// not `dumb`, and the size is known and at least [`MIN_SIZE`].
pub fn can_full_screen(term: Option<&str>, size: Option<Size>) -> bool {
    let term_ok = matches!(term, Some(t) if !t.is_empty() && t != "dumb");
    let size_ok = matches!(size, Some(s) if s.cols >= MIN_SIZE.cols && s.rows >= MIN_SIZE.rows);
    term_ok && size_ok
}

/// What [`Term::next_event`] gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A key.
    Key(Key),
    /// Pasted text (never keys), without its control characters. It is
    /// text from outside: show it only through [`Text`].
    Paste(String),
    /// The size of the terminal changed.
    Resize(Size),
    /// The time passed with no key.
    Timeout,
    /// The terminal is gone (end of input).
    Closed,
}

struct Inner<D: Device> {
    dev: D,
    saved: D::Mode,
}

impl<D: Device> Inner<D> {
    /// Give the terminal back: reset bytes, saved modes, typed-ahead
    /// input dropped. Every step is tried; the first error is told.
    fn restore(&mut self) -> io::Result<()> {
        self.dev.disarm();
        let wrote = self.dev.write_all(TERMINAL_RESET);
        let set = self.dev.set_mode(&self.saved, false);
        let dropped = self.dev.discard_input();
        wrote.and(set).and(dropped)
    }
}

/// The terminal in full-screen mode. Dropping it gives the terminal
/// back, also when a panic unwinds; on the real terminal a panic gives
/// it back before the panic's message is printed.
pub struct Term<D: Device> {
    inner: Option<Inner<D>>,
    parser: Parser,
    buf: [u8; 256],
    pos: usize,
    len: usize,
    alone: bool,
    /// When the last input was read.
    last_input: Option<Instant>,
    /// The last read filled the buffer: what the next one gives may be
    /// the rest of the same input.
    last_full: bool,
    size: Option<Size>,
}

impl<D: Device> Term<D> {
    /// Begin the full-screen mode on `dev`: remember its modes, make it
    /// raw (input typed before is dropped), write [`TERMINAL_ENTER`].
    /// On an error the terminal is left as it was.
    pub fn enter(mut dev: D) -> io::Result<Term<D>> {
        let saved = dev.mode()?;
        Term::enter_from(dev, saved)
    }

    fn enter_from(mut dev: D, saved: D::Mode) -> io::Result<Term<D>> {
        let raw = D::raw(&saved);
        dev.set_mode(&raw, true)?;
        let mut inner = Inner { dev, saved };
        if let Err(e) = inner.dev.write_all(TERMINAL_ENTER) {
            let _ = inner.restore();
            return Err(e);
        }
        inner.dev.arm(&inner.saved);
        let size = inner.dev.size();
        Ok(Term {
            inner: Some(inner),
            parser: Parser::new(),
            buf: [0; 256],
            pos: 0,
            len: 0,
            alone: false,
            last_input: None,
            last_full: false,
            size,
        })
    }

    fn gone() -> io::Error {
        io::Error::new(io::ErrorKind::NotConnected, "the terminal was given back")
    }

    /// The size read at the last wait, `None` when the terminal does
    /// not tell.
    pub fn size(&self) -> Option<Size> {
        self.size
    }

    /// How many sequences, characters and pastes the reader dropped.
    pub fn dropped(&self) -> u64 {
        self.parser.dropped()
    }

    /// The next key, paste or change of size, or [`Event::Timeout`]
    /// after `timeout` (`None` waits without end).
    ///
    /// Before every wait the size is read again (`TIOCGWINSZ`); a
    /// change is told first. Input is read with read(2) on the
    /// terminal's descriptor, by this call and in this thread only.
    ///
    /// A `CR` is [`Key::Enter`] only when it was the single byte of its
    /// read, the read before it did not fill the buffer (the `CR` may
    /// be the next byte of the same input), and no other input was
    /// read within [`ENTER_QUIET`] before it. An Enter pressed that
    /// close behind another key is lost and has to be pressed again.
    ///
    /// Between the paste marks the reader swallows every byte until
    /// the mark that ends the paste, over as many calls as it takes:
    /// while a paste is on its way, [`Event::Timeout`] is told when
    /// `timeout` has passed, and the next call goes on swallowing. A
    /// paste that is silent for [`PASTE_WAIT`] is dropped whole.
    ///
    /// A sequence longer than the parser reads (`keys::SEQUENCE_MAX`)
    /// is swallowed to its end over as many reads as it takes, and
    /// with it every byte left in the read that held its end; when
    /// that read filled the buffer, also what the next reads give,
    /// until one does not fill it or nothing arrives for
    /// [`SEQUENCE_WAIT`]. A key typed right behind such a sequence is
    /// lost and has to be pressed again; [`Term::dropped`] counts it.
    pub fn next_event(&mut self, timeout: Option<Duration>) -> io::Result<Event> {
        let start = self.inner.as_mut().ok_or_else(Self::gone)?.dev.now();
        // A time too far away to count is no limit.
        let deadline = timeout.and_then(|t| start.checked_add(t));
        loop {
            let inner = self.inner.as_mut().ok_or_else(Self::gone)?;
            if let Some(now) = inner.dev.size() {
                if self.size != Some(now) {
                    self.size = Some(now);
                    return Ok(Event::Resize(now));
                }
            }
            while self.pos < self.len {
                let b = self.buf[self.pos];
                self.pos += 1;
                match self.parser.feed(b, self.alone) {
                    Some(Out::Key(k)) => return Ok(Event::Key(k)),
                    Some(Out::Paste(p)) => return Ok(Event::Paste(p)),
                    None => {}
                }
            }
            if !self.last_full {
                // The read is over. One that filled the buffer may go
                // on in the next read.
                self.parser.read_ended();
            }
            let now = inner.dev.now();
            let left = deadline.map(|d| d.saturating_duration_since(now));
            let pending = self.parser.pending();
            let in_paste = self.parser.in_paste();
            let wait = if in_paste {
                // Up to the end of the long silence, but not past the
                // caller's time.
                let rest = PASTE_WAIT.saturating_sub(silent_for(self.last_input, now));
                Some(left.map_or(rest, |l| l.min(rest)))
            } else if pending {
                Some(SEQUENCE_WAIT)
            } else {
                left
            };
            match inner.dev.wait(wait)? {
                Waited::Ready => {
                    let n = inner.dev.read(&mut self.buf)?;
                    if n == 0 {
                        self.parser.reset();
                        return Ok(Event::Closed);
                    }
                    let now = inner.dev.now();
                    let quick = silent_for(self.last_input, now) < ENTER_QUIET;
                    self.pos = 0;
                    self.len = n.min(self.buf.len());
                    self.alone = n == 1 && !pending && !self.last_full && !quick;
                    self.last_full = n >= self.buf.len();
                    self.last_input = Some(now);
                }
                Waited::TimedOut if in_paste => {
                    let now = inner.dev.now();
                    if silent_for(self.last_input, now) >= PASTE_WAIT {
                        // All of the paste is dropped; no key comes of
                        // it.
                        let _ = self.parser.expire();
                    } else if deadline.is_some_and(|d| now >= d) {
                        // Still inside the paste: the next call goes
                        // on swallowing.
                        return Ok(Event::Timeout);
                    }
                }
                Waited::TimedOut if pending => {
                    if let Some(k) = self.parser.expire() {
                        return Ok(Event::Key(k));
                    }
                }
                Waited::TimedOut => return Ok(Event::Timeout),
                Waited::Interrupted => {}
            }
        }
    }

    /// Drop everything typed or pasted so far: what the reader holds
    /// and what the terminal has received (`tcflush(TCIFLUSH)`). Call
    /// it after drawing a screen that asks for a decision, so that
    /// nothing typed before the screen was there answers it. The bytes
    /// the reader held are overwritten with zeros (best effort, as far
    /// as safe code can): call it also after a secret was typed.
    ///
    /// A paste that has begun stays a paste: the rest of it, which may
    /// arrive after this call, is swallowed up to its end mark (or
    /// [`PASTE_WAIT`] of silence) and gives nothing.
    pub fn discard_input(&mut self) -> io::Result<()> {
        let inner = self.inner.as_mut().ok_or_else(Self::gone)?;
        self.parser.discard();
        self.pos = 0;
        self.len = 0;
        // What was read may have been a secret (a key typed into a
        // field that shows nothing): the reader keeps no copy of it.
        self.buf.fill(0);
        std::hint::black_box(&mut self.buf);
        inner.dev.discard_input()
    }

    /// Put `rows` on the screen ([`crate::frame`]). An error and nothing drawn
    /// when the size is not known or the rows do not fit.
    pub fn paint(&mut self, rows: &[Text], cursor: Option<(u16, u16)>) -> io::Result<()> {
        self.paint_marked(rows, &[], cursor)
    }

    /// [`Term::paint`] with the parts of rows named by `marks` drawn
    /// with their look ([`frame_marked`]).
    pub fn paint_marked(
        &mut self,
        rows: &[Text],
        marks: &[Mark],
        cursor: Option<(u16, u16)>,
    ) -> io::Result<()> {
        let inner = self.inner.as_mut().ok_or_else(Self::gone)?;
        let size = self.size.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "the terminal's size is not known",
            )
        })?;
        let bytes = frame_marked(rows, marks, size, cursor)?;
        inner.dev.write_all(&bytes)
    }

    /// Give the terminal back for a while: leave the alternate screen,
    /// set the remembered modes, drop the reader's bytes and the input
    /// the terminal has received. The reader does not exist until
    /// [`Lent::take_back`].
    ///
    /// On an error the terminal was still given back as far as it
    /// could be, and it cannot be taken back: the caller ends.
    pub fn hand_back(mut self) -> io::Result<Lent<D>> {
        let mut inner = self.inner.take().ok_or_else(Self::gone)?;
        // The reader's bytes go with `self`.
        inner.restore()?;
        Ok(Lent {
            dev: inner.dev,
            saved: inner.saved,
        })
    }

    /// End the full-screen mode. Dropping does the same without telling
    /// an error.
    pub fn leave(mut self) -> io::Result<()> {
        match self.inner.take() {
            Some(mut inner) => inner.restore(),
            None => Ok(()),
        }
    }
}

impl<D: Device> Drop for Term<D> {
    fn drop(&mut self) {
        if let Some(mut inner) = self.inner.take() {
            let _ = inner.restore();
        }
    }
}

/// How long no input was read: from `last` to `now`. Without any input
/// so far, longer than every wait.
fn silent_for(last: Option<Instant>, now: Instant) -> Duration {
    last.map_or(Duration::MAX, |t| now.saturating_duration_since(t))
}

/// How a wait ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Waited {
    /// Input can be read, or the terminal is gone (the read tells).
    Ready,
    /// The time passed.
    TimedOut,
    /// A signal ended the wait early.
    Interrupted,
}

/// The answer of [`Lent::ask_text`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Typed {
    /// One line, without its line end.
    Line(String),
    /// More bytes than asked for came before the line end.
    TooLong,
    /// No answer: the end of input, an error, a line that is not
    /// UTF-8, or a terminal that did not get quiet.
    Gone,
}

/// The terminal given back: line form, the modes it had before the
/// full-screen mode. Only what is called here touches it; nothing is
/// done when it is dropped.
///
/// While another program has the terminal (ssh-keygen reading a
/// passphrase), call nothing here: this type reads and draws only when
/// asked, and never touches the modes.
pub struct Lent<D: Device> {
    dev: D,
    saved: D::Mode,
}

impl<D: Device> Lent<D> {
    /// Write `line` and a line end.
    pub fn write_line(&mut self, line: &Text) -> io::Result<()> {
        let mut bytes = line.as_str().as_bytes().to_vec();
        bytes.push(b'\n');
        self.dev.write_all(&bytes)
    }

    /// One line from the terminal's descriptor, without its line end:
    /// `None` at the end of input, on an error, when the line has no
    /// line end or is longer than [`LINE_MAX`]. What follows the line
    /// end in the same read is dropped.
    fn read_line(&mut self) -> Option<Vec<u8>> {
        self.read_line_max(LINE_MAX).ok()
    }

    /// One line of at most `max` bytes, without its line end, as
    /// [`Lent::read_line`] reads it: `Err(true)` as soon as more than
    /// `max` bytes came before a line end (the rest stays unread),
    /// `Err(false)` at the end of input and on an error.
    fn read_line_max(&mut self, max: usize) -> Result<Vec<u8>, bool> {
        let mut line = Vec::new();
        let mut buf = [0u8; LINE_MAX];
        loop {
            let n = match self.dev.read(&mut buf) {
                Ok(0) | Err(_) => return Err(false),
                Ok(n) => n.min(buf.len()),
            };
            let end = buf[..n].iter().position(|b| *b == b'\n');
            line.extend_from_slice(&buf[..end.unwrap_or(n)]);
            if line.len() > max {
                line.fill(0);
                return Err(true);
            }
            if end.is_some() {
                return Ok(line);
            }
        }
    }

    /// Drop the input the terminal has received until it sends nothing
    /// more: drop (`tcflush(TCIFLUSH)`), wait [`QUIET_WAIT`], and when
    /// something arrived in that time, drop again. `true` when a wait
    /// passed with no input. `false` when the input cannot be dropped,
    /// the wait fails, or the terminal is not quiet within
    /// [`QUIET_MAX`]: text is still streaming in (a paste), and what
    /// comes next was not typed as an answer.
    fn settle(&mut self) -> bool {
        let start = self.dev.now();
        for _ in 0..QUIET_TRIES {
            if self.dev.discard_input().is_err() {
                return false;
            }
            match self.dev.wait(Some(QUIET_WAIT)) {
                Ok(Waited::TimedOut) => return true,
                Ok(Waited::Ready | Waited::Interrupted) => {}
                Err(_) => return false,
            }
            if self.dev.now().saturating_duration_since(start) >= QUIET_MAX {
                return false;
            }
        }
        false
    }

    /// Ask `question` with ` [y/N] ` after it and read one line from
    /// the terminal's descriptor: yes only for `y`, `Y` or `yes` and
    /// the Enter that ends the line (white space around ignored).
    /// Anything else is no: Enter alone, the end of input, an error.
    ///
    /// Before the question the input is dropped until the terminal is
    /// quiet (`tcflush(TCIFLUSH)`, a wait of [`QUIET_WAIT`], and again
    /// while input keeps arriving, for at most [`QUIET_MAX`]), and the
    /// key reader's own bytes were dropped when the terminal was given
    /// back: nothing typed or pasted before the question is its
    /// answer, also when a paste is still streaming in. When the input
    /// cannot be dropped, or the terminal does not get quiet, the
    /// question is not asked and the answer is no. The question is a
    /// fixed text of the program.
    ///
    /// A decision that matters is asked only here: not through a key
    /// of the full-screen reader, and not through another reader of
    /// standard input, whose buffer may hold bytes typed before.
    pub fn confirm(&mut self, question: &'static str) -> bool {
        if !self.settle() {
            return false;
        }
        let asked = Text::own(question);
        if self
            .dev
            .write_all(format!("{} [y/N] ", asked.as_str()).as_bytes())
            .is_err()
        {
            return false;
        }
        match self.read_line() {
            Some(line) => matches!(String::from_utf8_lossy(&line).trim(), "y" | "Y" | "yes"),
            None => false,
        }
    }

    /// Ask for one line of free text: drop the input until the
    /// terminal is quiet, as [`Lent::confirm`] does, write `prompt` and
    /// a space, and read one line from the terminal's descriptor, of at
    /// most `max` bytes without its line end (the terminal's own line
    /// editing and echo are on: this is not for a secret). What was
    /// typed or pasted before the prompt is never part of the answer.
    /// [`Typed::Gone`], and no prompt, when the input cannot be dropped
    /// or the terminal does not get quiet.
    ///
    /// The answer is text from outside: it is not checked here, and it
    /// is shown only through [`Text`].
    pub fn ask_text(&mut self, prompt: &Text, max: usize) -> Typed {
        if !self.settle() {
            return Typed::Gone;
        }
        if self
            .dev
            .write_all(format!("{} ", prompt.as_str()).as_bytes())
            .is_err()
        {
            return Typed::Gone;
        }
        match self.read_line_max(max) {
            Ok(line) => match String::from_utf8(line) {
                Ok(text) => Typed::Line(text),
                Err(_) => Typed::Gone,
            },
            Err(true) => Typed::TooLong,
            Err(false) => Typed::Gone,
        }
    }

    /// Wait for a line (an Enter) typed from now on; what was typed
    /// before is dropped first, as [`Lent::confirm`] does, and what
    /// the line holds is ignored. `true` when such a line was read;
    /// `false`, without waiting for a line, when the input cannot be
    /// dropped or the terminal does not get quiet, and at the end of
    /// input.
    #[must_use]
    pub fn wait_enter(&mut self) -> bool {
        self.settle() && self.read_line().is_some()
    }

    /// Begin the full-screen mode again: input typed while the terminal
    /// was given back is dropped, and the modes to go back to stay the
    /// ones remembered at the first [`Term::enter`].
    ///
    /// An error when the input cannot be dropped: the terminal is left
    /// as it was, in line form, and the caller ends.
    pub fn take_back(mut self) -> io::Result<Term<D>> {
        self.dev.discard_input()?;
        Term::enter_from(self.dev, self.saved)
    }

    /// The device, for good.
    pub fn into_device(self) -> D {
        self.dev
    }
}

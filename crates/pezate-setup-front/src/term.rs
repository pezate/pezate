// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The terminal the launcher handed over (the first descriptor of
//! `HELO`): a new open of `/dev/tty` made by the launcher, not the
//! front's controlling terminal (the front runs in its own session).
//!
//! The key is read with `ECHO` and `ICANON` off (termios(3), tty_ioctl(4)):
//! the front reads it byte by byte and writes one `*` for each character
//! accepted ([`read_masked`]), never a byte of the key. The settings in
//! force before are put back as soon as the key is read, on every way
//! out: Enter, Ctrl-C, Ctrl-D, a read error, the deadline, and a panic
//! (a drop guard). A signal that ends the front (SIGTERM, SIGHUP,
//! SIGKILL) cannot be caught here without `unsafe`; the launcher then
//! puts back the settings it saved at its start, as for every end of the
//! front.

use std::os::fd::{AsFd, OwnedFd};
use std::time::{Duration, Instant};

use rustix::io::Errno;
use rustix::termios::{
    self, LocalModes, OptionalActions, QueueSelector, SpecialCodeIndex, Termios,
};

use crate::secret::Secret;

/// The longest line read for an ordinary answer; a longer one is read to
/// its end and cut to this length (never answered as an empty line).
pub const LINE_MAX: usize = 4096;

/// What the dialogue needs from the terminal.
pub trait Term {
    /// Write all of `s`.
    fn write(&mut self, s: &str) -> Result<(), ()>;
    /// Read one line, without its end. `Ok(None)` at the end of input,
    /// also when it ends a line that has no newline yet ([`line_of`]).
    fn read_line(&mut self) -> Result<Option<String>, ()>;
    /// Wait until what was written has reached the terminal
    /// (`tcdrain(3)`): the question is on the screen before its answer
    /// is read.
    fn flush_output(&mut self) -> Result<(), ()>;
    /// Wait `d`, so that input typed meanwhile is dropped by the next
    /// [`Term::flush_input`]. The tests' fake does not wait.
    fn wait(&mut self, d: Duration);
    /// The terminal's width in columns, when it can tell.
    fn width(&mut self) -> Option<usize>;
    /// Turn echo off, then write `prompt`, then read one line with echo
    /// off, writing one `*` for each character and never a byte of the
    /// line ([`read_masked`]), into a buffer of `max + 1` bytes that is
    /// wiped when dropped. A line longer than `max` gives a buffer of
    /// `max + 1` bytes (the caller refuses it). `Ok(None)` at the end of
    /// input, Ctrl-C, and Ctrl-D on an empty line.
    fn read_secret(&mut self, prompt: &str, max: usize) -> Result<Option<Secret>, ()>;
    /// Drop input typed but not read yet (`tcflush(TCIFLUSH)`).
    fn flush_input(&mut self) -> Result<(), ()>;
    /// Whether it is a terminal (isatty(3)): a question that Enter
    /// alone answers with yes is not read from anything else.
    fn is_terminal(&mut self) -> bool;
}

/// The real terminal. While the front holds it, `ISIG` is off, so
/// Ctrl-C and Ctrl-\ send no signal (to the launcher's process group,
/// which owns the terminal) but arrive as input, which answers no
/// question with yes. The settings found at the start are put back when
/// it is dropped (and by the launcher in any case). Every read waits at
/// most until the front's deadline.
pub struct Tty {
    fd: OwnedFd,
    saved: Option<Termios>,
    deadline: Instant,
}

impl Tty {
    /// Take the terminal: `ISIG` off. `Err` when it is not a terminal or
    /// the setting fails.
    pub fn new(fd: OwnedFd, deadline: Instant) -> Result<Tty, ()> {
        let saved = termios::tcgetattr(&fd).map_err(|_| ())?;
        let mut quiet = saved.clone();
        quiet.local_modes.remove(LocalModes::ISIG);
        termios::tcsetattr(&fd, OptionalActions::Now, &quiet).map_err(|_| ())?;
        Ok(Tty {
            fd,
            saved: Some(saved),
            deadline,
        })
    }

    fn read_byte(&self) -> Result<Option<u8>, ()> {
        let mut b = [0u8; 1];
        loop {
            crate::real::wait_readable(self.fd.as_fd(), self.deadline).map_err(|_| ())?;
            match rustix::io::read(&self.fd, &mut b) {
                Ok(0) => return Ok(None),
                Ok(_) => return Ok(Some(b[0])),
                Err(Errno::INTR | Errno::AGAIN) => continue,
                Err(_) => return Err(()),
            }
        }
    }
}

impl RawTerm for Tty {
    type Mode = Termios;

    fn get_mode(&mut self) -> Result<Termios, ()> {
        termios::tcgetattr(&self.fd).map_err(|_| ())
    }

    fn set_mode(&mut self, mode: &Termios) -> Result<(), ()> {
        termios::tcsetattr(&self.fd, OptionalActions::Now, mode).map_err(|_| ())
    }

    fn key_mode(mode: &Termios) -> Termios {
        let mut quiet = mode.clone();
        // Byte by byte (no line editing by the terminal) and no echo;
        // ECHONL would echo the newline only, the front writes it. ISIG
        // is left as it is (off while the front holds the terminal, see
        // [`Tty`]): Ctrl-C arrives as a byte and stops the key.
        quiet
            .local_modes
            .remove(LocalModes::ECHO | LocalModes::ECHONL | LocalModes::ICANON);
        // A read returns as soon as one byte is there (termios(3),
        // noncanonical mode, MIN > 0 and TIME == 0).
        quiet.special_codes[SpecialCodeIndex::VMIN] = 1;
        quiet.special_codes[SpecialCodeIndex::VTIME] = 0;
        quiet
    }

    fn next_byte(&mut self) -> Result<Option<u8>, ()> {
        self.read_byte()
    }

    fn put(&mut self, b: &[u8]) -> Result<(), ()> {
        match std::str::from_utf8(b) {
            Ok(s) => self.write(s),
            Err(_) => Err(()),
        }
    }
}

impl Term for Tty {
    fn write(&mut self, s: &str) -> Result<(), ()> {
        let mut b = s.as_bytes();
        while !b.is_empty() {
            match rustix::io::write(&self.fd, b) {
                Ok(0) => return Err(()),
                Ok(n) => b = &b[n..],
                Err(Errno::INTR | Errno::AGAIN) => continue,
                Err(_) => return Err(()),
            }
        }
        Ok(())
    }

    fn read_line(&mut self) -> Result<Option<String>, ()> {
        line_of(|| self.read_byte())
    }

    fn flush_output(&mut self) -> Result<(), ()> {
        termios::tcdrain(&self.fd).map_err(|_| ())
    }

    fn wait(&mut self, d: Duration) {
        std::thread::sleep(d);
    }

    fn width(&mut self) -> Option<usize> {
        termios::tcgetwinsize(&self.fd)
            .ok()
            .map(|w| usize::from(w.ws_col))
            .filter(|c| *c > 0)
    }

    fn read_secret(&mut self, prompt: &str, max: usize) -> Result<Option<Secret>, ()> {
        read_masked(self, prompt, max)
    }

    fn flush_input(&mut self) -> Result<(), ()> {
        termios::tcflush(&self.fd, QueueSelector::IFlush).map_err(|_| ())
    }

    fn is_terminal(&mut self) -> bool {
        termios::isatty(&self.fd)
    }
}

impl Drop for Tty {
    fn drop(&mut self) {
        if let Some(t) = self.saved.take() {
            // Best effort: the launcher restores its own copy anyway.
            let _ = termios::tcsetattr(&self.fd, OptionalActions::Now, &t);
        }
    }
}

/// One line from `next`, without its `\n` and a `\r` before it. A line
/// too long to keep is cut to [`LINE_MAX`] bytes, never taken as an
/// empty one (Enter alone answers yes to some questions). The end of
/// input gives `Ok(None)` even after some bytes: a line that has no
/// `\n` (`\r` or `y` and then the end) was not finished, and is never
/// taken as an answer.
pub fn line_of(mut next: impl FnMut() -> Result<Option<u8>, ()>) -> Result<Option<String>, ()> {
    let mut line = Vec::new();
    loop {
        match next()? {
            None => return Ok(None),
            Some(b'\n') => break,
            Some(b) => {
                if line.len() < LINE_MAX {
                    line.push(b);
                }
            }
        }
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    Ok(Some(String::from_utf8_lossy(&line).into_owned()))
}

/// The byte-level terminal [`read_masked`] works on: the real [`Tty`],
/// and a fake in the tests.
pub trait RawTerm {
    /// The terminal's settings.
    type Mode: Clone;
    /// Read the settings in force.
    fn get_mode(&mut self) -> Result<Self::Mode, ()>;
    /// Put settings in force.
    fn set_mode(&mut self, mode: &Self::Mode) -> Result<(), ()>;
    /// `mode` with echo and the terminal's own line editing off, for the
    /// key.
    fn key_mode(mode: &Self::Mode) -> Self::Mode;
    /// One byte; `Ok(None)` at the end of input.
    fn next_byte(&mut self) -> Result<Option<u8>, ()>;
    /// Write all of `b` (ASCII only).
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
            // Best effort: the launcher restores its own copy anyway.
            let _ = self.term.set_mode(&m);
        }
    }
}

/// Erases one `*` (backspace, space, backspace).
const RUB_OUT: &[u8] = b"\x08 \x08";

/// Where [`read_masked`] is in an escape sequence (ECMA-48: `ESC [`
/// starts a control sequence, ended by a byte 0x40 to 0x7E; `ESC O`
/// takes one more byte; any other byte after `ESC` ends it).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Esc {
    None,
    Started,
    Csi,
    Ss3,
}

/// What [`read_masked`] does with one byte.
enum Got {
    Go,
    Done,
    Stop,
}

/// The key being typed: at most `max + 1` bytes in a buffer allocated
/// once and wiped when dropped (one byte more than allowed is kept so
/// that the caller refuses a key that is too long), and the number of
/// stars on the screen.
struct Masked {
    buf: Secret,
    len: usize,
    stars: usize,
    esc: Esc,
    max: usize,
}

impl Masked {
    fn new(max: usize) -> Masked {
        Masked {
            buf: Secret::zeroed(max + 1),
            len: 0,
            stars: 0,
            esc: Esc::None,
            max,
        }
    }

    /// Whether `b` continues a UTF-8 character (10xxxxxx): it adds no
    /// star.
    fn continues(b: u8) -> bool {
        b & 0xc0 == 0x80
    }

    /// Take one byte; what to write goes to `out`.
    fn feed(&mut self, b: u8, out: &mut Vec<u8>) -> Got {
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
                // (or anything else) ends the sequence. Bracketed-paste
                // markers (ESC [ 200 ~, ESC [ 201 ~) and arrows end here.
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
            b'\r' | b'\n' => Got::Done,
            // Ctrl-C: the key is dropped and the setup stops.
            0x03 => Got::Stop,
            // Ctrl-D: the end of input on an empty line, else nothing.
            0x04 if self.len == 0 => Got::Stop,
            0x08 | 0x7f => {
                self.rub_out_one(out);
                Got::Go
            }
            // Ctrl-U: the whole line.
            0x15 => {
                while self.len > 0 {
                    self.rub_out_one(out);
                }
                Got::Go
            }
            0x1b => {
                self.esc = Esc::Started;
                Got::Go
            }
            // Other control bytes are not part of a key.
            0x00..=0x1f => Got::Go,
            _ => {
                if self.len > self.max {
                    // Already one byte too many: the rest is dropped, and
                    // no star is written.
                    return Got::Go;
                }
                let lead = !Masked::continues(b);
                self.buf.as_mut()[self.len] = b;
                self.len += 1;
                if lead && self.len <= self.max {
                    out.push(b'*');
                    self.stars += 1;
                }
                Got::Go
            }
        }
    }

    /// Remove the last character (all its bytes) and its star, if it had
    /// one.
    fn rub_out_one(&mut self, out: &mut Vec<u8>) {
        if self.len == 0 {
            return;
        }
        let mut start = self.len - 1;
        while start > 0 && Masked::continues(self.buf.as_ref()[start]) {
            start -= 1;
        }
        let starred = start < self.max && !Masked::continues(self.buf.as_ref()[start]);
        crate::secret::wipe(&mut self.buf.as_mut()[start..self.len]);
        self.len = start;
        if starred && self.stars > 0 {
            self.stars -= 1;
            out.extend_from_slice(RUB_OUT);
        }
    }
}

/// Turn echo and line editing off, write `prompt`, then read the key byte
/// by byte, writing one `*` for each character accepted (typed or
/// pasted) and never a byte of the key: backspace (0x08, 0x7F) removes
/// the last character and erases its star, Ctrl-U (0x15) all of them,
/// Enter ends the key, Ctrl-C (0x03) and Ctrl-D (0x04) on an empty line
/// stop (`Ok(None)`, as the end of input does). Escape sequences (ESC,
/// with ECMA-48 control sequences such as arrows and the
/// bracketed-paste markers) and other control bytes are dropped whole
/// and never reach the key. At most `max + 1` bytes are kept (a longer
/// key gives `max + 1` bytes, which the caller refuses), and at most
/// `max` stars are written. The settings in force before are put back on
/// every way out ([`ModeGuard`]); when that fails, `Err`. A newline is
/// written after them.
///
/// Behaviour taken from termios(3) and tty_ioctl(4) only.
pub fn read_masked<R: RawTerm + ?Sized>(
    term: &mut R,
    prompt: &str,
    max: usize,
) -> Result<Option<Secret>, ()> {
    let saved = term.get_mode()?;
    let quiet = R::key_mode(&saved);
    let mut guard = ModeGuard {
        term,
        saved: Some(saved),
    };
    guard.term.set_mode(&quiet)?;
    // Echo is off before the prompt is shown: nothing typed ahead of or
    // after it is echoed.
    let got = read_masked_line(guard.term, prompt, max);
    let back = guard.restore();
    // The line ends once the settings are back (the stars stay on it).
    let line = guard.term.put(b"\n");
    match (got, back, line) {
        (Ok(k), Ok(()), Ok(())) => Ok(k),
        _ => Err(()),
    }
}

fn read_masked_line<R: RawTerm + ?Sized>(
    term: &mut R,
    prompt: &str,
    max: usize,
) -> Result<Option<Secret>, ()> {
    term.put(prompt.as_bytes())?;
    let mut m = Masked::new(max);
    let mut out = Vec::with_capacity(16);
    loop {
        let Some(b) = term.next_byte()? else {
            if m.len == 0 {
                return Ok(None);
            }
            break;
        };
        out.clear();
        let got = m.feed(b, &mut out);
        if !out.is_empty() {
            term.put(&out)?;
        }
        match got {
            Got::Go => {}
            Got::Done => break,
            Got::Stop => return Ok(None),
        }
    }
    Ok(Some(m.buf.prefix(m.len)))
}

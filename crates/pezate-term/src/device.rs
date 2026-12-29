// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The terminal as a device: its modes, its input queue, its size, and
//! reading and writing on its own descriptors.
//!
//! [`Tty`] is the real one. Everything it does is a system call on the
//! descriptor it was given: read(2) for input (never the standard
//! library's buffered `Stdin`, whose buffer would keep bytes that
//! `tcflush` cannot reach), poll(2) for the waits, write(2) for output,
//! and the termios calls of termios(3) and ioctl_tty(2) (`tcgetattr`,
//! `tcsetattr`, `tcflush(TCIFLUSH)`, `TIOCGWINSZ`).

use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::sync::{Mutex, Once};
use std::time::{Duration, Instant};

use crate::term::Waited;

use rustix::event::{poll, PollFd, PollFlags};
use rustix::termios::{
    tcflush, tcgetattr, tcgetwinsize, tcsetattr, OptionalActions, QueueSelector, SpecialCodeIndex,
    Termios,
};

/// The size of the terminal in character cells.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Size {
    /// Columns.
    pub cols: u16,
    /// Rows.
    pub rows: u16,
}

/// What [`crate::Term`] needs of a terminal. Tests give a scripted one.
pub trait Device {
    /// The terminal's modes (termios).
    type Mode: Clone;

    /// The modes now (`tcgetattr`).
    fn mode(&mut self) -> io::Result<Self::Mode>;

    /// `mode` made raw: no echo, no line editing, no signal keys, no
    /// translation of input or output, one byte at a time.
    fn raw(mode: &Self::Mode) -> Self::Mode;

    /// Set the modes (`tcsetattr`). With `discard`, input received and
    /// not read yet is dropped at the same time (`TCSAFLUSH`).
    fn set_mode(&mut self, mode: &Self::Mode, discard: bool) -> io::Result<()>;

    /// Drop input received and not read yet (`tcflush(TCIFLUSH)`).
    fn discard_input(&mut self) -> io::Result<()>;

    /// Wait until input can be read, at most `timeout` (`None` waits
    /// without end).
    fn wait(&mut self, timeout: Option<Duration>) -> io::Result<Waited>;

    /// One read(2): 0 at the end of input.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize>;

    /// Write all of `bytes`.
    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()>;

    /// The size now (`TIOCGWINSZ`), `None` when the terminal does not
    /// tell or tells zero.
    fn size(&mut self) -> Option<Size>;

    /// The time now, by a clock that never goes back
    /// (`CLOCK_MONOTONIC`). Tests give a scripted one.
    fn now(&mut self) -> Instant {
        Instant::now()
    }

    /// The full-screen mode is on and `saved` is what to go back to:
    /// from now on a panic gives the terminal back before its message
    /// is printed.
    fn arm(&mut self, _saved: &Self::Mode) {}

    /// The terminal was given back: a panic leaves it alone.
    fn disarm(&mut self) {}
}

/// A terminal by its descriptors.
#[derive(Debug)]
pub struct Tty {
    input: OwnedFd,
    output: OwnedFd,
}

impl Tty {
    /// The terminal on standard input and standard output. An error
    /// when either is not a terminal, or when they are not the same
    /// terminal (keys would be read from one and the screen drawn on
    /// another). The descriptors are duplicated: the standard
    /// library's `Stdin` and its buffer are not used.
    pub fn stdio() -> io::Result<Tty> {
        let stdin = io::stdin();
        let stdout = io::stdout();
        if !rustix::termios::isatty(&stdin) || !rustix::termios::isatty(&stdout) {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "not a terminal"));
        }
        let tty = Tty {
            input: stdin.as_fd().try_clone_to_owned()?,
            output: stdout.as_fd().try_clone_to_owned()?,
        };
        if !same_device(&tty.input, &tty.output) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "input and output are not the same terminal",
            ));
        }
        Ok(tty)
    }

    /// A terminal by the descriptor its input is read from and the one
    /// its output is written to.
    pub fn from_fds(input: OwnedFd, output: OwnedFd) -> Tty {
        Tty { input, output }
    }
}

/// Whether `a` and `b` are the same character device: both are one,
/// with the same device number (`st_rdev` of fstat(2); a terminal's
/// number names the terminal). `false` when either cannot be asked.
fn same_device(a: &OwnedFd, b: &OwnedFd) -> bool {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let device = |fd: &OwnedFd| {
        let meta = std::fs::File::from(fd.try_clone().ok()?).metadata().ok()?;
        meta.file_type().is_char_device().then(|| meta.rdev())
    };
    matches!((device(a), device(b)), (Some(a), Some(b)) if a == b)
}

#[cfg(test)]
pub(crate) fn same_device_for_test(a: &OwnedFd, b: &OwnedFd) -> bool {
    same_device(a, b)
}

/// write(2) until all of `bytes` is written.
fn write_fd(fd: &OwnedFd, mut bytes: &[u8]) -> io::Result<()> {
    while !bytes.is_empty() {
        match rustix::io::write(fd, bytes) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => bytes = &bytes[n..],
            Err(rustix::io::Errno::INTR) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

impl Device for Tty {
    type Mode = Termios;

    fn mode(&mut self) -> io::Result<Termios> {
        Ok(tcgetattr(&self.input)?)
    }

    fn raw(mode: &Termios) -> Termios {
        let mut raw = mode.clone();
        raw.make_raw();
        // read(2) returns as soon as one byte is there (termios(3),
        // non-canonical mode with MIN 1 and TIME 0).
        raw.special_codes[SpecialCodeIndex::VMIN] = 1;
        raw.special_codes[SpecialCodeIndex::VTIME] = 0;
        raw
    }

    fn set_mode(&mut self, mode: &Termios, discard: bool) -> io::Result<()> {
        let how = if discard {
            OptionalActions::Flush
        } else {
            OptionalActions::Now
        };
        Ok(tcsetattr(&self.input, how, mode)?)
    }

    fn discard_input(&mut self) -> io::Result<()> {
        Ok(tcflush(&self.input, QueueSelector::IFlush)?)
    }

    fn wait(&mut self, timeout: Option<Duration>) -> io::Result<Waited> {
        let ms = match timeout {
            None => -1,
            // Rounded up, so that a wait never ends early.
            Some(t) => i32::try_from(t.as_nanos().div_ceil(1_000_000)).unwrap_or(i32::MAX),
        };
        let mut fds = [PollFd::new(&self.input, PollFlags::IN)];
        match poll(&mut fds, ms) {
            Ok(0) => Ok(Waited::TimedOut),
            Ok(_) => Ok(Waited::Ready),
            // A signal: the caller looks at the clock and waits again.
            Err(rustix::io::Errno::INTR) => Ok(Waited::Interrupted),
            Err(e) => Err(e.into()),
        }
    }

    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            match rustix::io::read(&self.input, &mut *buf) {
                Ok(n) => return Ok(n),
                Err(rustix::io::Errno::INTR) => {}
                Err(e) => return Err(e.into()),
            }
        }
    }

    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        write_fd(&self.output, bytes)
    }

    fn size(&mut self) -> Option<Size> {
        let w = tcgetwinsize(&self.output).ok()?;
        if w.ws_col == 0 || w.ws_row == 0 {
            return None;
        }
        Some(Size {
            cols: w.ws_col,
            rows: w.ws_row,
        })
    }

    fn arm(&mut self, saved: &Termios) {
        let (Ok(input), Ok(output)) = (self.input.try_clone(), self.output.try_clone()) else {
            return;
        };
        if let Ok(mut armed) = ARMED.lock() {
            *armed = Some(Armed {
                input,
                output,
                saved: saved.clone(),
            });
        }
        HOOK.call_once(|| {
            let before = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| {
                restore_armed();
                before(info);
            }));
        });
    }

    fn disarm(&mut self) {
        if let Ok(mut armed) = ARMED.lock() {
            *armed = None;
        }
    }
}

/// The terminal a panic gives back.
struct Armed {
    input: OwnedFd,
    output: OwnedFd,
    saved: Termios,
}

static ARMED: Mutex<Option<Armed>> = Mutex::new(None);
static HOOK: Once = Once::new();

/// Give back the armed terminal, once: the reset bytes, then the saved
/// modes. Nothing when none is armed or the lock is held (a panic while
/// arming).
fn restore_armed() {
    let Ok(mut armed) = ARMED.try_lock() else {
        return;
    };
    if let Some(a) = armed.take() {
        let _ = write_fd(&a.output, crate::TERMINAL_RESET);
        let _ = tcsetattr(&a.input, OptionalActions::Now, &a.saved);
    }
}

#[cfg(test)]
pub(crate) fn restore_armed_for_test() {
    restore_armed();
}

#[cfg(test)]
pub(crate) fn is_armed_for_test() -> bool {
    ARMED.lock().map(|a| a.is_some()).unwrap_or(false)
}

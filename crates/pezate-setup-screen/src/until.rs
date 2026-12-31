// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! A terminal that ends at a set time.

use std::io;
use std::time::{Duration, Instant};

use pezate_term::{Device, Size, Waited};

/// The terminal `D` until `end`: from then on every read gives the end
/// of input and no wait goes past it, so a page or a question in line
/// form that is still open then ends as if the terminal had gone, and
/// is answered with nothing. The time is `D`'s own clock
/// ([`Device::now`]).
pub struct Until<D: Device> {
    dev: D,
    end: Option<Instant>,
}

impl<D: Device> Until<D> {
    /// `dev` until `end`; `None` sets no end.
    pub fn new(dev: D, end: Option<Instant>) -> Until<D> {
        Until { dev, end }
    }

    /// The time left; `None` without an end.
    fn left(&mut self) -> Option<Duration> {
        let end = self.end?;
        Some(end.saturating_duration_since(self.dev.now()))
    }
}

impl<D: Device> Device for Until<D> {
    type Mode = D::Mode;

    fn mode(&mut self) -> io::Result<D::Mode> {
        self.dev.mode()
    }

    fn raw(mode: &D::Mode) -> D::Mode {
        D::raw(mode)
    }

    fn set_mode(&mut self, mode: &D::Mode, discard: bool) -> io::Result<()> {
        self.dev.set_mode(mode, discard)
    }

    fn discard_input(&mut self) -> io::Result<()> {
        self.dev.discard_input()
    }

    fn wait(&mut self, timeout: Option<Duration>) -> io::Result<Waited> {
        let Some(left) = self.left() else {
            return self.dev.wait(timeout);
        };
        if left.is_zero() {
            // The read that follows gives the end of input.
            return Ok(Waited::Ready);
        }
        match timeout {
            Some(t) if t <= left => self.dev.wait(Some(t)),
            _ => match self.dev.wait(Some(left))? {
                // The end came before the caller's own time.
                Waited::TimedOut => Ok(Waited::Ready),
                other => Ok(other),
            },
        }
    }

    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let Some(left) = self.left() else {
                return self.dev.read(buf);
            };
            if left.is_zero() {
                return Ok(0);
            }
            // Never a read that could block past the end.
            match self.dev.wait(Some(left))? {
                Waited::Ready => return self.dev.read(buf),
                Waited::TimedOut => return Ok(0),
                Waited::Interrupted => {}
            }
        }
    }

    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.dev.write_all(bytes)
    }

    fn size(&mut self) -> Option<Size> {
        self.dev.size()
    }

    fn now(&mut self) -> Instant {
        self.dev.now()
    }

    fn arm(&mut self, saved: &D::Mode) {
        self.dev.arm(saved);
    }

    fn disarm(&mut self) {
        self.dev.disarm();
    }
}

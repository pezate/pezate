// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The system calls of the binary: hardening, the control socket on fd 0
//! and fd 1, and the AI part's socket.

use std::io::{self, IoSliceMut, Read, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use std::time::Instant;

use rustix::event::{poll, PollFd, PollFlags};
use rustix::io::Errno;
use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, Shutdown};

use crate::flow::{AiLink, Start};
use crate::frame::{self, FrameError};
use crate::secret::Secret;

/// `PR_SET_DUMPABLE` 0 (execve(2) set it back to 1), `RLIMIT_CORE` 0,
/// then: neither the real nor the effective uid or gid is 0, there is no
/// supplementary group (the launcher's helper lowered it to
/// `pezate-setup` with an empty group list; its name is checked there,
/// against `/etc/passwd`, which the front does not read), and fd 0 and
/// fd 1 are the same socket. Called first in `main`.
pub fn harden() -> Result<(), ()> {
    use rustix::process::{set_dumpable_behavior, setrlimit, DumpableBehavior, Resource, Rlimit};
    set_dumpable_behavior(DumpableBehavior::NotDumpable).map_err(|_| ())?;
    setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )
    .map_err(|_| ())?;
    use rustix::process::{getegid, geteuid, getgid, getgroups, getuid};
    if getuid().is_root()
        || geteuid().is_root()
        || getgid().as_raw() == 0
        || getegid().as_raw() == 0
        || !getgroups().map_err(|_| ())?.is_empty()
    {
        return Err(());
    }
    let a = rustix::fs::fstat(io::stdin()).map_err(|_| ())?;
    let b = rustix::fs::fstat(io::stdout()).map_err(|_| ())?;
    let socket = |st: &rustix::fs::Stat| {
        rustix::fs::FileType::from_raw_mode(st.st_mode) == rustix::fs::FileType::Socket
    };
    if !socket(&a) || !socket(&b) || a.st_dev != b.st_dev || a.st_ino != b.st_ino {
        return Err(());
    }
    Ok(())
}

/// Whether the environment's names are `PATH` and `TERM` at most (what
/// the launcher gives). Only the names are looked at.
pub fn env_ok(names: &[std::ffi::OsString]) -> bool {
    names.iter().all(|n| n == "PATH" || n == "TERM")
}

/// Reads and writes on a descriptor without a user-space buffer.
pub struct FdIo<F: AsFd>(pub F);

impl<F: AsFd> Read for FdIo<F> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            match rustix::io::read(&self.0, buf) {
                Err(Errno::INTR) => continue,
                r => return r.map_err(Into::into),
            }
        }
    }
}

impl<F: AsFd> Write for FdIo<F> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        loop {
            match rustix::net::send(&self.0, buf, rustix::net::SendFlags::NOSIGNAL) {
                Err(Errno::INTR) => continue,
                r => return r.map_err(Into::into),
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// `MSG_CTRUNC` of recvmsg(2): the control data was cut short (Linux's
/// value; rustix 0.38 names no constant for it, and keeps unknown bits).
pub const MSG_CTRUNC: u32 = 0x8;

/// Wait until `fd` is readable or `deadline` passed (`TimedOut`).
pub fn wait_readable(fd: BorrowedFd<'_>, deadline: Instant) -> io::Result<()> {
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let ms = i32::try_from(left.as_millis().max(1)).unwrap_or(i32::MAX);
        let mut fds = [PollFd::new(&fd, PollFlags::IN)];
        match poll(&mut fds, ms) {
            Ok(0) => return Err(io::ErrorKind::TimedOut.into()),
            Ok(_) => return Ok(()),
            Err(Errno::INTR) => continue,
            Err(e) => return Err(e.into()),
        }
    }
}

/// Reads that wait at most until a deadline.
pub struct Timed<'a> {
    /// The descriptor.
    pub fd: BorrowedFd<'a>,
    /// When to give up.
    pub deadline: Instant,
}

impl Read for Timed<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            wait_readable(self.fd, self.deadline)?;
            match rustix::io::read(self.fd, buf) {
                Err(Errno::INTR | Errno::AGAIN) => continue,
                r => return r.map_err(Into::into),
            }
        }
    }
}

/// What `HELO` carried.
#[derive(Debug)]
pub struct Hello {
    /// The language.
    pub language: pezate_config::Language,
    /// The terminal.
    pub tty: OwnedFd,
    /// The front's end of the socket pair to the AI part.
    pub ai: OwnedFd,
}

/// Receive `HELO` on `sock`: the first bytes with `recvmsg(2)` and room
/// for exactly two descriptors (`MSG_CMSG_CLOEXEC`, so neither survives
/// an exec), the rest of the frame with plain reads. Exactly two
/// descriptors must come; any other number refuses.
pub fn receive_hello(sock: BorrowedFd<'_>) -> Result<Hello, FrameError> {
    let mut h = [0u8; 8];
    let mut space = [0u8; rustix::cmsg_space!(ScmRights(2))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let got = loop {
        match rustix::net::recvmsg(
            sock,
            &mut [IoSliceMut::new(&mut h)],
            &mut control,
            RecvFlags::CMSG_CLOEXEC,
        ) {
            Err(Errno::INTR) => continue,
            r => break r.map_err(|_| FrameError::Io)?,
        }
    };
    let mut fds: Vec<OwnedFd> = Vec::new();
    let mut others = false;
    for m in control.drain() {
        match m {
            RecvAncillaryMessage::ScmRights(it) => fds.extend(it),
            _ => others = true,
        }
    }
    if got.bytes == 0 {
        return Err(FrameError::Io);
    }
    if got.flags.bits() & MSG_CTRUNC != 0 {
        return Err(FrameError::Protocol);
    }
    let mut io = FdIo(sock);
    io.read_exact(&mut h[got.bytes..])
        .map_err(|_| FrameError::Io)?;
    let (_, payload) = frame::after_header(&mut io, h, &[frame::HELLO])?;
    if others || fds.len() != 2 {
        return Err(FrameError::Protocol);
    }
    let language = frame::hello_language(payload.as_ref()).ok_or(FrameError::Protocol)?;
    let ai = fds.pop().ok_or(FrameError::Protocol)?;
    let tty = fds.pop().ok_or(FrameError::Protocol)?;
    Ok(Hello { language, tty, ai })
}

/// Receive `FACT`, then `CONF` or `NOCF`.
pub fn receive_rest<R: Read + ?Sized>(
    r: &mut R,
    language: pezate_config::Language,
) -> Result<Start, FrameError> {
    let (_, facts) = frame::read_frame(r, &[frame::FACTS])?;
    let (tag, config) = frame::read_frame(r, &[frame::CONFIG, frame::NO_CONFIG])?;
    Ok(Start {
        language,
        facts: facts.as_ref().to_vec(),
        config: (tag == frame::CONFIG).then(|| config.as_ref().to_vec()),
    })
}

/// The AI part's socket. The answer is read until `deadline`.
pub struct AiSocket {
    /// The front's end of the socket pair.
    pub fd: OwnedFd,
    /// The end of the front ([`crate::FRONT_DEADLINE`] from its start).
    pub front_end: Instant,
    /// When the answer must have come: set by the first
    /// [`AiLink::receive`], so that a notice before the answer (`ARTY`)
    /// does not give the answer more time.
    pub answer_by: Option<Instant>,
}

impl AiLink for AiSocket {
    fn send(&mut self, tag: [u8; 4], payload: &[u8]) -> Result<(), ()> {
        frame::write_frame(&mut FdIo(self.fd.as_fd()), tag, payload).map_err(|_| ())
    }

    fn finish_sending(&mut self) -> Result<(), ()> {
        rustix::net::shutdown(&self.fd, Shutdown::Write).map_err(|_| ())
    }

    fn time_left(&self) -> std::time::Duration {
        self.front_end.saturating_duration_since(Instant::now())
    }

    fn answer_within(&mut self, within: std::time::Duration) -> bool {
        let deadline = *self
            .answer_by
            .get_or_insert_with(|| (Instant::now() + crate::ANSWER_TIMEOUT).min(self.front_end));
        let asked = Instant::now();
        let until = (asked + within).min(deadline);
        // Readable (a frame, or the end of the stream), the time for
        // the answer over, or a wait that ended early for any other
        // reason: `receive` tells which.
        wait_readable(self.fd.as_fd(), until).is_ok()
            || Instant::now() >= deadline
            || asked.elapsed() < within / 2
    }

    fn receive(&mut self) -> Result<([u8; 4], Secret), FrameError> {
        let deadline = *self
            .answer_by
            .get_or_insert_with(|| (Instant::now() + crate::ANSWER_TIMEOUT).min(self.front_end));
        frame::read_frame(
            &mut Timed {
                fd: self.fd.as_fd(),
                deadline,
            },
            &[frame::AI_PROPOSAL, frame::AI_REFUSED, frame::AI_RETRY],
        )
    }
}

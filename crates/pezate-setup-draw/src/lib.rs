// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `pezate-setup-draw`: the draw-only part of the first-time setup.
//!
//! The setup's last screens belong to its root part. So that they can be
//! shown on full-screen pages without drawing code in a root program,
//! `pezate-setup-root` starts this program for them: a process that only
//! draws what it is given and decides nothing. It is started after every
//! part that talked to the AI (the front and the AI part) was stopped
//! and no `pezate-setup` process was left, so it never held their memory
//! or their descriptors, and this crate links no code that speaks to the
//! AI part or reads what the AI wrote.
//!
//! The launcher starts it as `/usr/libexec/pezate/pezate-setup-draw`
//! through its helper `pezate-setup-lower`, lowered to the system user
//! `pezate-setup` (with `PR_SET_NO_NEW_PRIVS`, `RLIMIT_CORE` 0 and in a
//! session of its own), with no argv, the environment `PATH` and maybe
//! `TERM`, fd 0 and fd 1 its end of a socket pair the launcher made for
//! it (`pezate-setup-draw/1`) and fd 2 `/dev/null`. It:
//!
//! 1. first of all sets `PR_SET_DUMPABLE` to 0 and `RLIMIT_CORE` to 0,
//!    refuses to run with uid or gid 0 or with supplementary groups, and
//!    checks that fd 0 and fd 1 are the same socket ([`harden`]:
//!    [`not_dumpable`], then [`started_lowered`]);
//! 2. refuses any argument and any environment variable but `PATH` and
//!    `TERM` ([`env_ok`]), and refuses to run with any descriptor above 2
//!    open ([`extra_fds`]): whatever started it gave it nothing but the
//!    socket;
//! 3. only then sends [`DUMPABLE`] with the payload [`PROTOCOL`]; the
//!    launcher checks `/proc` itself before it answers;
//! 4. receives [`HELLO`] with `recvmsg(2)` and exactly one descriptor,
//!    the terminal ([`receive_hello`]; any other number refuses, as does
//!    a control message cut short). The terminal is never made the
//!    controlling terminal;
//! 5. answers [`READY`] when that descriptor is a terminal that can show
//!    full-screen pages ([`can_draw`]), or [`STOP`] with one of
//!    [`stop::ALL`] when it is not;
//! 6. waits for root's writer (`pezate-config-apply --from-setup`, which
//!    took the launcher's end of the socket across the hand-off): the
//!    socket closed (nothing to show), or one `REVW` frame
//!    ([`wait_review`]). A review is shown read only on the one page of
//!    [`review`], and answered once with `CNFM` or [`STOP`]
//!    ([`stop::CANCELLED`], [`stop::REVIEW_INVALID`],
//!    [`stop::TERMINAL_FAILED`]); then it waits until it is stopped or
//!    the socket is closed ([`wait_closed`]).
//!
//! Until a review comes, the program writes nothing to the terminal and
//! reads nothing from it. It decides nothing: root's writer prints its
//! own last check and asks its own question after it. The exit status
//! is 0 (the socket was closed), 1 (it said why it cannot draw) or 2
//! (anything else). It prints nothing.
//!
//! The frames are the launcher's (`pezate_setup_root::draw`): a 4-byte
//! ASCII tag, the payload length as a 4-byte big-endian unsigned number,
//! then the payload. The tags, limits and languages here are this
//! crate's own copies; the tests check that they agree. The program does
//! not link the launcher's crate: that one is root's.
//!
//! Behaviour taken from the manual pages only: prctl(2)
//! (`PR_SET_DUMPABLE`), execve(2) (the dumpable attribute is reset to
//! 1), setrlimit(2), proc(5) (`/proc/self/fd`), unix(7) (`SCM_RIGHTS`),
//! recvmsg(2) (`MSG_CTRUNC`, `MSG_CMSG_CLOEXEC`), poll(2), isatty(3),
//! ioctl_tty(2) (`TIOCGWINSZ`).

// The checks answer `Err(())` on purpose: the program maps every failure
// to one exit status and shows nothing else.
#![allow(clippy::result_unit_err)]

use std::io::{self, IoSliceMut, Read, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;
use std::time::{Duration, Instant};

use pezate_term::Device;
use rustix::event::{poll, PollFd, PollFlags};
use rustix::io::Errno;
use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags};

pub mod review;

#[cfg(test)]
mod tests;

/// The protocol name and version.
pub const PROTOCOL: &str = "pezate-setup-draw/1";

/// draw -> root: "I set PR_SET_DUMPABLE to 0"; payload [`PROTOCOL`].
pub const DUMPABLE: [u8; 4] = *b"DMPS";
/// root -> draw: `pezate-setup-draw/1 lang=<lang>` and one descriptor.
pub const HELLO: [u8; 4] = *b"HELO";
/// draw -> root: the terminal is held and can show the pages. Empty.
pub const READY: [u8; 4] = *b"REDY";
/// draw -> root: the pages cannot be shown; the payload is one of
/// [`stop::ALL`].
pub const STOP: [u8; 4] = *b"STOP";

/// Largest `HELO` payload.
pub const HELLO_MAX: usize = 64;
/// Largest `STOP` payload.
pub const STOP_MAX: usize = 64;

/// The languages of the setup, as the launcher checks its argv.
pub const LANGS: &[&str] = &["en", "zh", "fr", "de", "es", "ja", "ko", "other"];

/// How long the launcher has to send `HELO` after `DMPS`.
pub const HELLO_TIMEOUT: Duration = Duration::from_secs(30);
/// How long the program lives at most.
pub const DRAW_DEADLINE: Duration = Duration::from_secs(60 * 60);

/// The reasons of a [`STOP`].
pub mod stop {
    /// The descriptor that came with `HELO` is not a terminal.
    pub const NOT_A_TERMINAL: &str = "not_a_terminal";
    /// `TERM` or the terminal's size does not allow full-screen pages.
    pub const NO_FULL_SCREEN: &str = "no_full_screen";
    /// The person left the review page without continuing
    /// ([`crate::review`]).
    pub const CANCELLED: &str = "cancelled";
    /// The review sent is not one of the setup, or cannot be read.
    pub const REVIEW_INVALID: &str = "review_invalid";
    /// The terminal could not be taken or given back.
    pub const TERMINAL_FAILED: &str = "terminal_failed";
    /// The closed list.
    pub const ALL: &[&str] = &[
        NOT_A_TERMINAL,
        NO_FULL_SCREEN,
        CANCELLED,
        REVIEW_INVALID,
        TERMINAL_FAILED,
    ];
}

/// The largest payload of `tag`.
pub fn limit(tag: [u8; 4]) -> Option<usize> {
    match &tag {
        b"DMPS" => Some(PROTOCOL.len()),
        b"HELO" => Some(HELLO_MAX),
        b"REDY" => Some(0),
        b"STOP" => Some(STOP_MAX),
        _ => None,
    }
}

/// `PR_SET_DUMPABLE` 0 (execve(2) set it back to 1) and `RLIMIT_CORE`
/// 0, soft and hard: no core file, and no process of another uid that
/// is not root may attach to this one or read its memory.
pub fn not_dumpable() -> Result<(), ()> {
    use rustix::process::{set_dumpable_behavior, setrlimit, DumpableBehavior, Resource, Rlimit};
    set_dumpable_behavior(DumpableBehavior::NotDumpable).map_err(|_| ())?;
    setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )
    .map_err(|_| ())
}

/// Whether the program was started the way the launcher starts it:
/// neither the real nor the effective uid or gid is 0, there is no
/// supplementary group (the launcher's helper lowered it to
/// `pezate-setup` with an empty group list; its name is checked there,
/// against `/etc/passwd`, which this program does not read), and fd 0
/// and fd 1 are the same socket.
pub fn started_lowered() -> Result<(), ()> {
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

/// [`not_dumpable`], then [`started_lowered`]. Called first in `main`.
pub fn harden() -> Result<(), ()> {
    not_dumpable()?;
    started_lowered()
}

/// Whether the environment's names are `PATH` and `TERM` at most (what
/// the launcher gives). Only the names are looked at.
pub fn env_ok(names: &[std::ffi::OsString]) -> bool {
    names.iter().all(|n| n == "PATH" || n == "TERM")
}

/// The descriptors above 2 that are open in this process, from
/// `<proc>/self/fd` (proc(5); `/proc` in the program). The descriptor of
/// the directory being read is in the listing too; it is closed when the
/// listing ends, and a number whose entry is gone by then is left out.
/// `Err` when the directory cannot be read or holds a name that is not a
/// number.
///
/// Right after the start, every descriptor above 2 was inherited (one
/// that is close-on-exec does not survive execve(2), and nothing was
/// opened yet), so the program refuses unless this is empty: it was
/// given the socket on fd 0 and fd 1 and nothing else, in particular no
/// descriptor of the front or of the AI part.
pub fn extra_fds(proc: &Path) -> Result<Vec<i32>, ()> {
    let dir = proc.join("self").join("fd");
    let mut seen = Vec::new();
    for e in std::fs::read_dir(&dir).map_err(|_| ())? {
        let e = e.map_err(|_| ())?;
        let n = e
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<i32>().ok())
            .ok_or(())?;
        if n > 2 {
            seen.push(n);
        }
    }
    // The listing's own descriptor is closed now. Only an entry that is
    // gone is left out; one that cannot be looked at counts as open.
    seen.retain(|n| {
        !matches!(
            std::fs::symlink_metadata(dir.join(n.to_string())),
            Err(e) if e.kind() == io::ErrorKind::NotFound
        )
    });
    seen.sort_unstable();
    Ok(seen)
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

/// Write one frame, refusing a payload over the tag's limit.
pub fn write_frame<W: Write + ?Sized>(w: &mut W, tag: [u8; 4], payload: &[u8]) -> io::Result<()> {
    if limit(tag).is_none_or(|max| payload.len() > max) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let n =
        u32::try_from(payload.len()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let mut frame = Vec::with_capacity(8 + payload.len());
    frame.extend_from_slice(&tag);
    frame.extend_from_slice(&n.to_be_bytes());
    frame.extend_from_slice(payload);
    w.write_all(&frame)?;
    w.flush()
}

/// Wait until `fd` is readable (data, or the end of the stream) or
/// `deadline` passed (`TimedOut`).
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
struct Timed<'a> {
    fd: BorrowedFd<'a>,
    deadline: Instant,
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

/// `MSG_CTRUNC` of recvmsg(2): the control data was cut short (Linux's
/// value; rustix 0.38 names no constant for it, and keeps unknown bits).
pub const MSG_CTRUNC: u32 = 0x8;

/// Why `HELO` was not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelloError {
    /// Another tag, a payload that is not the fixed form, or not exactly
    /// one descriptor.
    Protocol,
    /// The socket closed or failed, or the time ran out.
    Io,
}

/// What `HELO` carried.
#[derive(Debug)]
pub struct Hello {
    /// The language, one of [`LANGS`].
    pub language: &'static str,
    /// The terminal.
    pub tty: OwnedFd,
}

/// The `HELO` payload's language: `pezate-setup-draw/1 lang=<lang>` with
/// `<lang>` one of [`LANGS`].
pub fn hello_language(payload: &[u8]) -> Option<&'static str> {
    let s = std::str::from_utf8(payload).ok()?;
    let lang = s.strip_prefix(PROTOCOL)?.strip_prefix(" lang=")?;
    LANGS.iter().find(|l| **l == lang).copied()
}

/// Receive `HELO` on `sock` until `deadline`: the first bytes with
/// `recvmsg(2)` and room for two descriptors (`MSG_CMSG_CLOEXEC`, so
/// none survives an exec), the rest of the frame with plain reads
/// (read(2) takes no descriptor). Exactly one descriptor must come:
/// none, two, or a control message cut short (more than two) refuses,
/// and every descriptor received is closed.
pub fn receive_hello(sock: BorrowedFd<'_>, deadline: Instant) -> Result<Hello, HelloError> {
    let mut h = [0u8; 8];
    let mut space = [0u8; rustix::cmsg_space!(ScmRights(2))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    wait_readable(sock, deadline).map_err(|_| HelloError::Io)?;
    let got = loop {
        match rustix::net::recvmsg(
            sock,
            &mut [IoSliceMut::new(&mut h)],
            &mut control,
            RecvFlags::CMSG_CLOEXEC,
        ) {
            Err(Errno::INTR) => continue,
            r => break r.map_err(|_| HelloError::Io)?,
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
        return Err(HelloError::Io);
    }
    if got.flags.bits() & MSG_CTRUNC != 0 {
        return Err(HelloError::Protocol);
    }
    let mut io = Timed { fd: sock, deadline };
    io.read_exact(&mut h[got.bytes..])
        .map_err(|_| HelloError::Io)?;
    let len = u32::from_be_bytes([h[4], h[5], h[6], h[7]]) as usize;
    if h[..4] != HELLO || len > HELLO_MAX {
        return Err(HelloError::Protocol);
    }
    let mut payload = vec![0; len];
    io.read_exact(&mut payload).map_err(|_| HelloError::Io)?;
    if others || fds.len() != 1 {
        return Err(HelloError::Protocol);
    }
    let language = hello_language(&payload).ok_or(HelloError::Protocol)?;
    let tty = fds.pop().ok_or(HelloError::Protocol)?;
    Ok(Hello { language, tty })
}

/// Whether the full-screen pages can be shown on `tty` with this `TERM`:
/// it is a terminal (isatty(3)), and its type and size pass
/// `pezate_term::can_full_screen`. Otherwise the reason for [`STOP`].
/// Nothing is written to the terminal and nothing is read from it.
pub fn can_draw(tty: &OwnedFd, term: Option<&str>) -> Result<(), &'static str> {
    if !rustix::termios::isatty(tty) {
        return Err(stop::NOT_A_TERMINAL);
    }
    let size = match (tty.try_clone(), tty.try_clone()) {
        (Ok(input), Ok(output)) => pezate_term::Tty::from_fds(input, output).size(),
        _ => None,
    };
    if pezate_term::can_full_screen(term, size) {
        Ok(())
    } else {
        Err(stop::NO_FULL_SCREEN)
    }
}

/// Wait until the launcher closes the socket. `true` when it did before
/// `deadline`; `false` when anything came instead, on an error and when
/// the time ran out.
pub fn wait_closed(sock: BorrowedFd<'_>, deadline: Instant) -> bool {
    let mut one = [0u8; 1];
    matches!(Timed { fd: sock, deadline }.read(&mut one), Ok(0))
}

/// What came after [`READY`].
#[derive(Debug, PartialEq, Eq)]
pub enum After {
    /// The socket was closed before a byte came: no review.
    Closed,
    /// One whole `REVW`-tagged frame's payload
    /// (`pezate_review::frame::read_frame`: the tag and the limit are
    /// checked before the payload is read).
    Review(Vec<u8>),
    /// Anything else: another tag, a length over the limit, a frame cut
    /// short, an error, or the time ran out.
    Refused,
}

/// Wait for a review on `sock` until `deadline` (see [`After`]).
pub fn wait_review(sock: BorrowedFd<'_>, deadline: Instant) -> After {
    use pezate_review::frame::{read_frame, REVIEW};
    if wait_readable(sock, deadline).is_err() {
        return After::Refused;
    }
    // The end of the stream before any byte: closed, no review.
    let mut one = [0u8; 1];
    match rustix::net::recv(sock, &mut one, rustix::net::RecvFlags::PEEK) {
        Ok(0) => return After::Closed,
        Ok(_) => {}
        Err(_) => return After::Refused,
    }
    match read_frame(&mut Timed { fd: sock, deadline }, REVIEW) {
        Ok(p) => After::Review(p),
        Err(_) => After::Refused,
    }
}

/// The program after [`harden`]: `args` is the number of arguments
/// after `argv[0]`, `names` the environment's names, `term` the value of
/// `TERM`, `proc` the process file system, `sock_in` and `sock_out` fd 0
/// and fd 1. Returns the exit status.
pub fn run(
    args: usize,
    names: &[std::ffi::OsString],
    term: Option<&str>,
    proc: &Path,
    sock_in: BorrowedFd<'_>,
    sock_out: BorrowedFd<'_>,
) -> u8 {
    let started = Instant::now();
    if args != 0 || !env_ok(names) || extra_fds(proc) != Ok(Vec::new()) {
        return 2;
    }
    let mut out = FdIo(sock_out);
    if write_frame(&mut out, DUMPABLE, PROTOCOL.as_bytes()).is_err() {
        return 2;
    }
    let Ok(hello) = receive_hello(sock_in, started + HELLO_TIMEOUT) else {
        return 2;
    };
    if let Err(reason) = can_draw(&hello.tty, term) {
        return match write_frame(&mut out, STOP, reason.as_bytes()) {
            Ok(()) => 1,
            Err(_) => 2,
        };
    }
    if write_frame(&mut out, READY, &[]).is_err() {
        return 2;
    }
    // The terminal stays held, untouched, until root's writer sends the
    // review or closes the socket.
    let deadline = started + DRAW_DEADLINE;
    let payload = match wait_review(sock_in, deadline) {
        After::Closed => return 0,
        After::Refused => return 2,
        After::Review(p) => p,
    };
    let (tag, body) = match review::take_review(&payload) {
        Ok(rv) => {
            let (Ok(input), Ok(output)) = (hello.tty.try_clone(), hello.tty.try_clone()) else {
                return 2;
            };
            review::run_page(
                pezate_term::Tty::from_fds(input, output),
                &rv,
                review::lang_of(hello.language),
            )
        }
        Err(reason) => (STOP, reason.as_bytes().to_vec()),
    };
    drop(payload);
    let sent = if tag == STOP {
        write_frame(&mut out, STOP, &body).is_ok()
    } else {
        pezate_review::frame::write_frame(&mut out, tag, &body).is_ok()
    };
    if !sent {
        return 2;
    }
    // Root stops this program next; until then, nothing more.
    let closed = wait_closed(sock_in, deadline);
    drop(hello);
    if closed {
        0
    } else {
        2
    }
}

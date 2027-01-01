// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The system calls behind [`crate::flow::Host`] (the launcher) and
//! [`crate::lower::Creds`] (the helper). Every descriptor this crate opens
//! is close-on-exec; the only descriptors a child receives are its fd 0
//! to 2, set by std's `Command`. The one exception is the lock, which
//! `pezate-config-apply` inherits at the hand-off ([`crate::LOCK_FD_ENV`]).

use std::ffi::OsString;
use std::io::{self, IsTerminal, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use rustix::event::{poll, PollFd, PollFlags};
use rustix::fs::{self as rfs, FileType, FlockOperation, Mode, OFlags, ResolveFlags};
use rustix::io::{Errno, FdFlags};
use rustix::net::{
    socketpair, AddressFamily, SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketFlags,
    SocketType,
};
use rustix::process::{Pid, Signal, WaitOptions};

use crate::account::{Human, SetupUser};
use crate::approver::{self, KeyMode, KeyState};
use crate::ctl;
use crate::lower::{Creds, Ids, Role};
use crate::pause::Waited;
use crate::procs;
use crate::secret::Secret;
use crate::stop::Stopper;
use crate::{Paths, BUNDLE_MAX, CHILD_PATH, FACTS_MAX};

const NO_LINKS: ResolveFlags = ResolveFlags::NO_SYMLINKS.union(ResolveFlags::NO_MAGICLINKS);
const BELOW: ResolveFlags = NO_LINKS.union(ResolveFlags::BENEATH);
/// [`BELOW`] and no mount point crossed (`RESOLVE_NO_XDEV`, openat2(2)).
/// Where `openat2` answers `ENOSYS`, `pezate_safe_open`'s walk does not
/// support this flag and answers `ENOSYS` too, so the open fails.
const BELOW_SAME_MOUNT: ResolveFlags = BELOW.union(ResolveFlags::NO_XDEV);

fn is_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 255
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

/// Split an absolute path into its directory and last component, both
/// `[A-Za-z0-9._-]` components only.
fn split(path: &str) -> Option<(String, &str)> {
    let rest = path.strip_prefix('/')?;
    let (dir, name) = rest.rsplit_once('/').unwrap_or(("", rest));
    if !is_name(name) || !(dir.is_empty() || dir.split('/').all(is_name)) {
        return None;
    }
    Some((
        if dir.is_empty() {
            ".".into()
        } else {
            dir.into()
        },
        name,
    ))
}

fn root_owned(st: &rfs::Stat, owner: u32) -> bool {
    st.st_uid == owner && st.st_mode & 0o022 == 0
}

/// Open the directory of `path` from `/` with no link in any component,
/// owned by `owner` and not writable by group or others.
fn open_dir(dir: &str, owner: u32) -> Result<OwnedFd, Errno> {
    let root = rfs::open(
        "/",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let fd = pezate_safe_open::openat2(
        &root,
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        NO_LINKS,
    )?;
    let st = rfs::fstat(&fd)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory || !root_owned(&st, owner) {
        return Err(Errno::PERM);
    }
    Ok(fd)
}

/// Read `path`: no link in any component, the file and its directory
/// owned by `owner` and not writable by group or others, a regular file,
/// at most `max` bytes. `Ok(None)` when it does not exist.
pub fn read_owned_file(path: &str, owner: u32, max: usize) -> Result<Option<Vec<u8>>, ()> {
    read_owned_file_with(path, owner, max, false).map_err(|_| ())
}

/// Why [`read_owned_file_with`] refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadFail {
    /// Group or others may not read the file, and that was required.
    NotPublic,
    /// Any other reason.
    Other,
}

/// [`read_owned_file`]; with `public`, the file must also be readable by
/// group and others (mode bits `0o044`, the rule of `pezate-config-apply`
/// for `pezate.toml`).
pub fn read_owned_file_with(
    path: &str,
    owner: u32,
    max: usize,
    public: bool,
) -> Result<Option<Vec<u8>>, ReadFail> {
    let (dir, name) = split(path).ok_or(ReadFail::Other)?;
    let dir = match open_dir(&dir, owner) {
        Ok(d) => d,
        Err(Errno::NOENT) => return Ok(None),
        Err(_) => return Err(ReadFail::Other),
    };
    let fd = match pezate_safe_open::openat2(
        &dir,
        name,
        OFlags::RDONLY | OFlags::NOCTTY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        BELOW,
    ) {
        Ok(f) => f,
        Err(Errno::NOENT) => return Ok(None),
        Err(_) => return Err(ReadFail::Other),
    };
    let st = rfs::fstat(&fd).map_err(|_| ReadFail::Other)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile || !root_owned(&st, owner) {
        return Err(ReadFail::Other);
    }
    if public && st.st_mode & 0o044 != 0o044 {
        return Err(ReadFail::NotPublic);
    }
    let max64 = max as u64;
    if u64::try_from(st.st_size).map_or(true, |n| n > max64) {
        return Err(ReadFail::Other);
    }
    let mut buf = Vec::new();
    std::fs::File::from(fd)
        .take(max64 + 1)
        .read_to_end(&mut buf)
        .map_err(|_| ReadFail::Other)?;
    if buf.len() > max {
        return Err(ReadFail::Other);
    }
    Ok(Some(buf))
}

/// A reader on a descriptor that gives up at `deadline`.
struct Timed<'a> {
    fd: &'a OwnedFd,
    deadline: Instant,
}

impl Read for Timed<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let left = self.deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let ms = i32::try_from(left.as_millis().max(1)).unwrap_or(i32::MAX);
            let mut fds = [PollFd::new(self.fd, PollFlags::IN)];
            match poll(&mut fds, ms) {
                Ok(0) => return Err(io::ErrorKind::TimedOut.into()),
                Ok(_) => {}
                Err(Errno::INTR) => continue,
                Err(e) => return Err(e.into()),
            }
            match rustix::io::read(self.fd, buf) {
                Ok(n) => return Ok(n),
                Err(Errno::INTR | Errno::AGAIN) => continue,
                Err(e) => return Err(e.into()),
            }
        }
    }
}

/// Whether `fd` becomes readable (data, or the end of the stream)
/// within `wait`: poll(2) with `POLLIN`; nothing is read. An error
/// counts as readable, so that the read that follows reports it.
pub fn readable_within(fd: BorrowedFd<'_>, wait: Duration) -> bool {
    let deadline = Instant::now() + wait;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return false;
        }
        let ms = i32::try_from(left.as_millis().max(1)).unwrap_or(i32::MAX);
        let mut fds = [PollFd::new(&fd, PollFlags::IN)];
        match poll(&mut fds, ms) {
            Ok(0) => return false,
            Ok(_) => return true,
            Err(Errno::INTR) => {}
            Err(_) => return true,
        }
    }
}

/// A writer on a descriptor, straight to `write(2)` (std's `Stdout` would
/// report a closed fd 1 as success).
pub struct FdWriter<F: AsFd>(pub F);

impl<F: AsFd> Write for FdWriter<F> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        loop {
            match rustix::io::write(&self.0, buf) {
                Err(Errno::INTR) => continue,
                r => return r.map_err(Into::into),
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Clear `O_NONBLOCK` on `fd` (fcntl(2) `F_GETFL`, `F_SETFL`), so that a
/// write to it blocks rather than stop short with `EAGAIN`.
pub fn clear_nonblock<F: AsFd>(fd: F) -> Result<(), ()> {
    let flags = rfs::fcntl_getfl(&fd).map_err(|_| ())?;
    if flags.contains(OFlags::NONBLOCK) {
        rfs::fcntl_setfl(&fd, flags - OFlags::NONBLOCK).map_err(|_| ())?;
    }
    Ok(())
}

/// Write [`crate::TERMINAL_RESET`] to `w`, all of it.
pub fn write_reset<W: Write>(w: &mut W) -> io::Result<()> {
    write_bytes(w, crate::TERMINAL_RESET)
}

/// Write `bytes` to `w`, all of them.
pub fn write_bytes<W: Write>(w: &mut W, bytes: &[u8]) -> io::Result<()> {
    w.write_all(bytes)?;
    w.flush()
}

/// Read from `fd` (the terminal, in canonical mode) until a line end, by
/// `deadline`; what was read is dropped. `true` when a line end came;
/// `false` for end of file, an error or the deadline (termios(3): a read
/// in canonical mode returns at most one line, and 0 at end of file).
pub fn read_line_end(fd: BorrowedFd<'_>, deadline: Instant) -> bool {
    let mut buf = [0u8; 256];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return false;
        }
        let ms = i32::try_from(left.as_millis().max(1)).unwrap_or(i32::MAX);
        let mut fds = [PollFd::new(&fd, PollFlags::IN)];
        match poll(&mut fds, ms) {
            Ok(0) => return false,
            Ok(_) => {}
            Err(Errno::INTR) => continue,
            Err(_) => return false,
        }
        match rustix::io::read(fd, &mut buf) {
            Ok(0) => return false,
            Ok(n) => {
                if buf[..n].contains(&b'\n') {
                    return true;
                }
            }
            Err(Errno::INTR | Errno::AGAIN) => continue,
            Err(_) => return false,
        }
    }
}

/// One byte from `fd`, by `deadline`. `Ok(None)` at end of file; `Err`
/// for an error or the deadline (termios(3): in noncanonical mode with
/// MIN 1 and TIME 0, a read returns as soon as one byte is there).
pub fn read_byte(fd: BorrowedFd<'_>, deadline: Instant) -> Result<Option<u8>, ()> {
    let mut b = [0u8; 1];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(());
        }
        let ms = i32::try_from(left.as_millis().max(1)).unwrap_or(i32::MAX);
        let mut fds = [PollFd::new(&fd, PollFlags::IN)];
        match poll(&mut fds, ms) {
            Ok(0) => return Err(()),
            Ok(_) => {}
            Err(Errno::INTR) => continue,
            Err(_) => return Err(()),
        }
        match rustix::io::read(fd, &mut b) {
            Ok(0) => return Ok(None),
            Ok(_) => return Ok(Some(b[0])),
            Err(Errno::INTR | Errno::AGAIN) => continue,
            Err(_) => return Err(()),
        }
    }
}

/// Write all of `b` to standard output, after anything std buffered.
fn put_stdout(b: &[u8]) -> Result<(), ()> {
    let mut out = io::stdout().lock();
    out.write_all(b).map_err(|_| ())?;
    out.flush().map_err(|_| ())
}

/// `mode` for the launcher's pause ([`crate::pause`]): `ECHO`, `ECHONL`,
/// `ICANON` and `ISIG` off, and a read that returns as soon as one byte
/// is there (termios(3), noncanonical mode, MIN 1 and TIME 0).
pub fn pause_mode(mode: &rustix::termios::Termios) -> rustix::termios::Termios {
    use rustix::termios::{LocalModes, SpecialCodeIndex};
    let mut quiet = mode.clone();
    quiet
        .local_modes
        .remove(LocalModes::ECHO | LocalModes::ECHONL | LocalModes::ICANON | LocalModes::ISIG);
    quiet.special_codes[SpecialCodeIndex::VMIN] = 1;
    quiet.special_codes[SpecialCodeIndex::VTIME] = 0;
    quiet
}

/// The launcher's terminal for its pause: fd 0 for the settings and the
/// reads (each at most until `deadline`), standard output for the
/// writes.
struct PauseTerm {
    deadline: Instant,
}

impl crate::pause::RawTerm for PauseTerm {
    type Mode = rustix::termios::Termios;

    fn get_mode(&mut self) -> Result<Self::Mode, ()> {
        rustix::termios::tcgetattr(io::stdin()).map_err(|_| ())
    }

    fn set_mode(&mut self, mode: &Self::Mode) -> Result<(), ()> {
        rustix::termios::tcsetattr(io::stdin(), rustix::termios::OptionalActions::Now, mode)
            .map_err(|_| ())
    }

    fn quiet_mode(mode: &Self::Mode) -> Self::Mode {
        pause_mode(mode)
    }

    fn flush_input(&mut self) -> Result<(), ()> {
        rustix::termios::tcflush(io::stdin(), rustix::termios::QueueSelector::IFlush)
            .map_err(|_| ())
    }

    fn next_byte(&mut self) -> Result<Option<u8>, ()> {
        read_byte(io::stdin().as_fd(), self.deadline)
    }

    fn put(&mut self, b: &[u8]) -> Result<(), ()> {
        put_stdout(b)
    }
}

/// The bytes [`crate::flow::Host::restore_terminal`] writes for
/// `screen`, on a terminal of `rows` lines (`None` when its size is not
/// known).
pub fn reset_bytes(screen: crate::Screen, rows: Option<u16>) -> Vec<u8> {
    match screen {
        crate::Screen::Clear => crate::terminal_clear(rows),
        crate::Screen::Keep => crate::TERMINAL_RESTORE.to_vec(),
    }
}

/// Open the terminal anew for the front: `open(path, O_RDWR | O_NOCTTY |
/// O_CLOEXEC)` (`/dev/tty` in production, tty(4): the process's
/// controlling terminal), which must be a character device. A new open
/// file description, so its file status flags are the front's own
/// (open(2), fcntl(2)). That descriptor is the one returned.
///
/// `like` (the launcher's fd 0) must be that same controlling terminal,
/// not another terminal and not a non-terminal. The descriptor opened from
/// `/dev/tty` cannot tell: on Linux it fstats as `/dev/tty` itself (5, 0),
/// not as the terminal behind it, so its `st_rdev` is not compared.
/// Instead `like` must pass [`is_controlling_terminal`]: a character
/// device, a terminal (isatty(3)), `tcgetsid(like)` equal to our own
/// `getsid(0)` (tcgetsid(3): it fails when the descriptor is not the
/// calling process's controlling terminal), and its `st_rdev` equal to
/// the `tty_nr` field of `stat_path` (`/proc/self/stat` in production,
/// proc(5)). No controlling terminal, a read or parse failure, or
/// `tty_nr` 0 is a refusal.
pub fn open_terminal(path: &str, stat_path: &str, like: BorrowedFd<'_>) -> Result<OwnedFd, ()> {
    let fd = rfs::open(
        path,
        OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| ())?;
    let a = rfs::fstat(&fd).map_err(|_| ())?;
    if FileType::from_raw_mode(a.st_mode) != FileType::CharacterDevice {
        return Err(());
    }
    let b = rfs::fstat(like).map_err(|_| ())?;
    if !rustix::termios::isatty(like) {
        return Err(());
    }
    let tty_sid = rustix::termios::tcgetsid(like).map_err(|_| ())?;
    let our_sid = rustix::process::getsid(None).map_err(|_| ())?;
    let tty_nr = read_tty_nr(stat_path).ok_or(())?;
    if !is_controlling_terminal(&b, tty_sid == our_sid, tty_nr) {
        return Err(());
    }
    Ok(fd)
}

/// The longest `/proc/self/stat` read: the line is a few hundred bytes
/// (proc(5)), and `comm` is at most 16.
const PROC_STAT_MAX: u64 = 4096;

/// Read `path` (a `/proc/[pid]/stat` file, proc(5)) and return its
/// `tty_nr` field; `None` on any failure.
fn read_tty_nr(path: &str) -> Option<u32> {
    let f = std::fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    f.take(PROC_STAT_MAX + 1).read_to_end(&mut buf).ok()?;
    if buf.len() as u64 > PROC_STAT_MAX {
        return None;
    }
    tty_nr_from_stat(&buf)
}

/// Field 7 (`tty_nr`) of a `/proc/[pid]/stat` line, proc(5). Field 2,
/// `comm`, is in parentheses and may itself hold spaces and `)`, so the
/// fields are counted from after the last `)`: state, ppid, pgrp,
/// session, tty_nr. proc(5) prints `tty_nr` with `%d`; the bits are
/// returned as they are. `None` when the line does not have that shape.
pub fn tty_nr_from_stat(line: &[u8]) -> Option<u32> {
    let close = line.iter().rposition(|&c| c == b')')?;
    let open = line.iter().position(|&c| c == b'(')?;
    if open >= close {
        return None;
    }
    let pid = std::str::from_utf8(&line[..open]).ok()?.trim_end();
    if pid.is_empty() || !pid.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let rest = std::str::from_utf8(&line[close + 1..]).ok()?;
    let mut fields = rest.split_ascii_whitespace();
    let state = fields.next()?;
    if state.len() != 1 {
        return None;
    }
    for _ in 0..3 {
        // ppid, pgrp, session
        fields.next()?.parse::<i64>().ok()?;
    }
    let nr = fields.next()?.parse::<i32>().ok()?;
    Some(nr as u32)
}

/// Split a `tty_nr` value into (major, minor), as proc(5) lays it out:
/// the major number in bits 15 to 8, the minor number in bits 31 to 20
/// (its high part) and 7 to 0 (its low part).
pub fn decode_tty_nr(nr: u32) -> (u32, u32) {
    let major = (nr >> 8) & 0xff;
    let minor = (nr & 0xff) | ((nr >> 12) & 0x000f_ff00);
    (major, minor)
}

/// The decision of [`open_terminal`] on the launcher's fd 0, given its
/// fstat(2), whether `tcgetsid` on it gave our own session, and the
/// process's `tty_nr`: a character device, our session's terminal, a
/// controlling terminal at all (`tty_nr` not 0), and the same major and
/// minor numbers (makedev(3)).
pub fn is_controlling_terminal(st: &rfs::Stat, same_session: bool, tty_nr: u32) -> bool {
    if FileType::from_raw_mode(st.st_mode) != FileType::CharacterDevice
        || !same_session
        || tty_nr == 0
    {
        return false;
    }
    let (major, minor) = decode_tty_nr(tty_nr);
    rfs::major(st.st_rdev) == major && rfs::minor(st.st_rdev) == minor
}

/// Read until end of file, at most `max` bytes, before `deadline`.
/// `Err(true)` when there was more than `max`, `Err(false)` on another
/// failure.
pub fn read_capped(fd: &OwnedFd, max: usize, deadline: Instant) -> Result<Vec<u8>, bool> {
    let mut out = Vec::new();
    let mut r = Timed { fd, deadline };
    let mut chunk = [0u8; 8192];
    loop {
        match r.read(&mut chunk) {
            Ok(0) => return Ok(out),
            Ok(n) => {
                if out.len() + n > max {
                    return Err(true);
                }
                out.extend_from_slice(&chunk[..n]);
            }
            Err(_) => return Err(false),
        }
    }
}

/// Put `bundle` in a new pipe (close-on-exec), with room for all of it so
/// that the write cannot block, and return the read end. pipe(7): the
/// capacity can be raised with `F_SETPIPE_SZ`. The bundle never touches a
/// file.
pub fn bundle_pipe(bundle: &[u8]) -> Result<OwnedFd, &'static str> {
    if bundle.is_empty() || bundle.len() > BUNDLE_MAX {
        return Err("bundle_too_large");
    }
    let (r, w) =
        rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).map_err(|_| "handoff_failed")?;
    let _ = rustix::pipe::fcntl_setpipe_size(&w, bundle.len().max(4096));
    let size = rustix::pipe::fcntl_getpipe_size(&w).map_err(|_| "handoff_failed")?;
    if size < bundle.len() {
        return Err("bundle_too_large");
    }
    rfs::fcntl_setfl(&w, OFlags::NONBLOCK).map_err(|_| "handoff_failed")?;
    FdWriter(&w)
        .write_all(bundle)
        .map_err(|_| "handoff_failed")?;
    drop(w);
    Ok(r)
}

/// The frame `pezate-setup-launcher/1` in a new pipe whose read end is
/// fd 3, not close-on-exec, so that `pezate-config-apply` finds it there.
/// The workspace forbids `unsafe`, so no descriptor can be made from the
/// number 3: the read end is duplicated with `F_DUPFD_CLOEXEC` from 3
/// (fcntl(2): the lowest free number at or above 3), which must answer
/// 3, then `FD_CLOEXEC` is cleared on it. The caller frees 3 first.
pub fn launcher_pipe(frame: &[u8]) -> Result<OwnedFd, &'static str> {
    if frame.is_empty() || frame.len() > approver::LAUNCHER_MAX {
        return Err("handoff_failed");
    }
    let (r, w) =
        rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).map_err(|_| "handoff_failed")?;
    // A pipe holds at least 4096 bytes (pipe(7)), so this cannot block.
    FdWriter(&w)
        .write_all(frame)
        .map_err(|_| "handoff_failed")?;
    drop(w);
    let r = if r.as_raw_fd() == 3 {
        r
    } else {
        rustix::io::fcntl_dupfd_cloexec(&r, 3).map_err(|_| "handoff_failed")?
    };
    if r.as_raw_fd() != 3 {
        return Err("handoff_failed");
    }
    rustix::io::fcntl_setfd(&r, FdFlags::empty()).map_err(|_| "handoff_failed")?;
    Ok(r)
}

/// Open `home` from `/` with no link in any component: a directory owned
/// by `uid`, not writable by group or others.
fn open_home(home: &str, uid: u32) -> Result<OwnedFd, ()> {
    let rel = home.strip_prefix('/').ok_or(())?;
    let rel = rel.strip_suffix('/').unwrap_or(rel);
    if rel.is_empty() || !rel.split('/').all(is_name) {
        return Err(());
    }
    open_dir(rel, uid).map_err(|_| ())
}

/// The directory of the approval key, [`approver::KEY_DIR`] below `home`,
/// each component opened below the last one with no link, a directory
/// owned by `uid` and not writable by group or others. `Ok(None)` when
/// one is missing.
pub fn open_key_dir(home: &str, uid: u32) -> Result<Option<OwnedFd>, ()> {
    let mut dir = open_home(home, uid)?;
    for name in approver::KEY_DIR.split('/') {
        let next = match pezate_safe_open::openat2(
            &dir,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            BELOW,
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(_) => return Err(()),
        };
        let st = rfs::fstat(&next).map_err(|_| ())?;
        if FileType::from_raw_mode(st.st_mode) != FileType::Directory || !root_owned(&st, uid) {
            return Err(());
        }
        dir = next;
    }
    Ok(Some(dir))
}

/// What `name` in `dir` is, by `fstatat(..., AT_SYMLINK_NOFOLLOW)`: the
/// file is never opened. `Ok(None)` when it does not exist,
/// `Ok(Some(true))` for a regular file, `Ok(Some(false))` for anything
/// else.
fn kind_of(dir: &OwnedFd, name: &str) -> Result<Option<bool>, ()> {
    match rfs::statat(dir, name, rfs::AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => Ok(Some(
            FileType::from_raw_mode(st.st_mode) == FileType::RegularFile,
        )),
        Err(Errno::NOENT) => Ok(None),
        Err(_) => Err(()),
    }
}

/// [`crate::flow::Host::key_state`] on the real system.
pub fn key_state(home: &str, uid: u32) -> Result<KeyState, ()> {
    let Some(dir) = open_key_dir(home, uid)? else {
        return Ok(KeyState::Neither);
    };
    Ok(
        match (
            kind_of(&dir, approver::KEY_NAME)?,
            kind_of(&dir, approver::PUB_NAME)?,
        ) {
            (None, None) => KeyState::Neither,
            (Some(true), Some(true)) => KeyState::Both,
            (Some(true), None) => KeyState::PrivateOnly,
            (None, Some(true)) => KeyState::PublicOnly,
            _ => KeyState::NotRegular,
        },
    )
}

/// Whether the absolute `path` (ssh-keygen) is a program root may let
/// the person run, by `fstatat(..., AT_SYMLINK_NOFOLLOW)` in its
/// directory, which is opened from `/` with no link and must be root's
/// and not writable by group or others; the file itself must pass
/// [`program_mode_ok`]. Nothing is opened for reading or run.
pub fn program_ok(path: &str) -> bool {
    let Some((dir, name)) = split(path) else {
        return false;
    };
    let Ok(dir) = open_dir(&dir, 0) else {
        return false;
    };
    rfs::statat(&dir, name, rfs::AtFlags::SYMLINK_NOFOLLOW)
        .is_ok_and(|st| program_mode_ok(st.st_uid, st.st_mode))
}

/// Whether a file of owner `uid` and `st_mode` `mode` is a program the
/// key step may run: a regular file owned by root, with no write bit for
/// group or others (`0o022`), and executable (any of `0o111`).
pub fn program_mode_ok(uid: u32, mode: u32) -> bool {
    FileType::from_raw_mode(mode) == FileType::RegularFile
        && uid == 0
        && mode & 0o022 == 0
        && mode & 0o111 != 0
}

/// Whether `f_type` (statfs(2)) is FUSE's.
#[allow(clippy::unnecessary_cast)]
fn on_fuse(st: &rfs::StatFs) -> bool {
    // f_type's width differs between architectures.
    st.f_type as i64 == approver::FUSE_SUPER_MAGIC
}

/// Read the person's public key, [`approver::PUB_NAME`] in
/// [`open_key_dir`]. First opened with `O_PATH | O_NOFOLLOW | O_CLOEXEC`
/// below the directory with no link (open(2): the file itself is not
/// opened, so neither a FIFO, a device nor a file system that serves the
/// open can make it wait or act), then `fstat`: a regular file owned by
/// `uid`, not writable by group or others, at most
/// [`approver::PUBKEY_MAX`] bytes, and `fstatfs`: not on FUSE. Only then
/// opened again for reading with `O_RDONLY | O_NONBLOCK | O_NOCTTY |
/// O_NOFOLLOW | O_CLOEXEC`, and `fstat` must show the same file (device
/// and inode) and the same checks. Both opens also carry
/// `RESOLVE_NO_XDEV` (openat2(2)): a file mounted over the name (a bind
/// mount) is refused. The private key is not opened. Where the kernel
/// has no openat2 (`ENOSYS`), [`approver::PubReadError::NoOpenat2`];
/// any other failure is [`approver::PubReadError::Unusable`].
pub fn read_user_pub(home: &str, uid: u32) -> Result<Vec<u8>, approver::PubReadError> {
    use approver::PubReadError::{NoOpenat2, Unusable};
    let opened = |e: Errno| {
        if e == Errno::NOSYS {
            NoOpenat2
        } else {
            Unusable
        }
    };
    let dir = open_key_dir(home, uid)
        .map_err(|()| Unusable)?
        .ok_or(Unusable)?;
    let max = approver::PUBKEY_MAX as u64;
    let usable = |st: &rfs::Stat| {
        FileType::from_raw_mode(st.st_mode) == FileType::RegularFile
            && root_owned(st, uid)
            && u64::try_from(st.st_size).is_ok_and(|n| n <= max)
    };
    let path = pezate_safe_open::openat2(
        &dir,
        approver::PUB_NAME,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        BELOW_SAME_MOUNT,
    )
    .map_err(opened)?;
    let looked = rfs::fstat(&path).map_err(|_| Unusable)?;
    if !usable(&looked) || on_fuse(&rfs::fstatfs(&path).map_err(|_| Unusable)?) {
        return Err(Unusable);
    }
    drop(path);
    let fd = pezate_safe_open::openat2(
        &dir,
        approver::PUB_NAME,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        BELOW_SAME_MOUNT,
    )
    .map_err(opened)?;
    let st = rfs::fstat(&fd).map_err(|_| Unusable)?;
    if !usable(&st) || st.st_dev != looked.st_dev || st.st_ino != looked.st_ino {
        return Err(Unusable);
    }
    let mut buf = Vec::new();
    std::fs::File::from(fd)
        .take(max + 1)
        .read_to_end(&mut buf)
        .map_err(|_| Unusable)?;
    if buf.len() > approver::PUBKEY_MAX {
        return Err(Unusable);
    }
    Ok(buf)
}

/// The device and inode `st` shows.
#[allow(clippy::unnecessary_cast)]
fn file_id(st: &rfs::Stat) -> (u64, u64) {
    // st_dev's and st_ino's widths differ between architectures.
    (st.st_dev as u64, st.st_ino as u64)
}

/// `name` in the key directory `dir`, by `fstatat(...,
/// AT_SYMLINK_NOFOLLOW)`: it must be a regular file owned by `uid`. The
/// file is not opened.
fn key_file_stat(dir: &OwnedFd, name: &str, uid: u32) -> Result<rfs::Stat, ()> {
    let st = rfs::statat(dir, name, rfs::AtFlags::SYMLINK_NOFOLLOW).map_err(|_| ())?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile || st.st_uid != uid {
        return Err(());
    }
    Ok(st)
}

/// The device and inode of the private key, [`approver::KEY_NAME`] in
/// [`open_key_dir`], by `fstatat(..., AT_SYMLINK_NOFOLLOW)`: it must be a
/// regular file owned by `uid`. The file is not opened. `Err` otherwise.
pub fn private_key_id(home: &str, uid: u32) -> Result<(u64, u64), ()> {
    let dir = open_key_dir(home, uid)?.ok_or(())?;
    key_file_stat(&dir, approver::KEY_NAME, uid).map(|st| file_id(&st))
}

/// [`private_key_id`] for the public key, [`approver::PUB_NAME`].
pub fn public_key_id(home: &str, uid: u32) -> Result<(u64, u64), ()> {
    let dir = open_key_dir(home, uid)?.ok_or(())?;
    key_file_stat(&dir, approver::PUB_NAME, uid).map(|st| file_id(&st))
}

/// Whether the private key (a regular file owned by `uid`, as for
/// [`private_key_id`]) has no permission bit for group or others (mode
/// 0600 or narrower), by `fstatat(..., AT_SYMLINK_NOFOLLOW)`. The file
/// is not opened.
pub fn private_key_closed(home: &str, uid: u32) -> Result<bool, ()> {
    let dir = open_key_dir(home, uid)?.ok_or(())?;
    key_file_stat(&dir, approver::KEY_NAME, uid).map(|st| st.st_mode & 0o077 == 0)
}

/// `name` in the key directory `dir`, held with `O_PATH | O_NOFOLLOW`
/// (open(2): the file itself is not opened, and nothing of it can be
/// read through the descriptor) when it is a regular file of `uid` with
/// the device and inode `id`.
fn hold_key_file(dir: &OwnedFd, name: &str, uid: u32, id: (u64, u64)) -> Option<OwnedFd> {
    let fd = pezate_safe_open::openat2(
        dir,
        name,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        BELOW,
    )
    .ok()?;
    let st = rfs::fstat(&fd).ok()?;
    let ours = FileType::from_raw_mode(st.st_mode) == FileType::RegularFile
        && st.st_uid == uid
        && file_id(&st) == id;
    ours.then_some(fd)
}

/// Delete the key pair ssh-keygen made in this run, as the person (the
/// helper `pezate-setup-lower keydrop` calls this after it checked that
/// it runs as them; root does not). `ids` holds the device and inode of
/// both files as the launcher saw them right after ssh-keygen ended.
///
/// The key directory is opened with no link ([`open_key_dir`]). Both
/// names are first held with `O_PATH | O_NOFOLLOW` and `fstat` on each
/// descriptor must show a regular file of `uid` with the device and
/// inode of `ids`; if either is another file, or missing, nothing is
/// deleted ([`approver::KeyDrop::NotOurs`]). A held file's inode number
/// cannot be given to another file meanwhile. Right before each
/// `unlinkat` the name is looked at again (`fstatat(...,
/// AT_SYMLINK_NOFOLLOW)`) and must still be that file; after it, the
/// held descriptor must show no link left (`st_nlink` 0), which tells
/// that the name removed was the held file's and its only one. unlink(2)
/// takes a name, not a descriptor, so a file put at the name between
/// the last look and the call would be removed instead; that, and a
/// second link to the key, end as [`approver::KeyDrop::Failed`] and
/// stop the setup. The private key goes first. Neither file is opened
/// for reading.
pub fn drop_key(home: &str, uid: u32, ids: approver::KeyIds) -> approver::KeyDrop {
    use approver::KeyDrop;
    let Ok(Some(dir)) = open_key_dir(home, uid) else {
        return KeyDrop::Failed;
    };
    let files = [
        (approver::KEY_NAME, ids.private),
        (approver::PUB_NAME, ids.public),
    ];
    let mut held = Vec::new();
    for (name, id) in files {
        match hold_key_file(&dir, name, uid, id) {
            Some(fd) => held.push((name, id, fd)),
            None => return KeyDrop::NotOurs,
        }
    }
    for (name, id, fd) in held {
        match key_file_stat(&dir, name, uid) {
            Ok(st) if file_id(&st) == id => {}
            _ => return KeyDrop::Failed,
        }
        if rfs::unlinkat(&dir, name, rfs::AtFlags::empty()).is_err() {
            return KeyDrop::Failed;
        }
        if !rfs::fstat(&fd).is_ok_and(|st| st.st_nlink == 0) {
            return KeyDrop::Failed;
        }
    }
    KeyDrop::Done
}

/// Run `pezate-setup-lower <role> <extra...>` (`keypass` or `keydrop`)
/// as `person` and wait for it, at most `timeout`: std lowers the child
/// (an empty supplementary group list when the caller is root, then the
/// gid, then the uid), the environment is `PATH` alone, the directory
/// `/`, and fd 0, 1 and 2 are `/dev/null`: the child talks to nobody,
/// and nothing it prints is read. No shell is involved. The helper
/// makes a session of its own (`setsid`), so its process group has its
/// pid as number; when the wait runs out, that group and the pid are
/// killed. The pid is waited for in every case (it cannot have been
/// reused before that), so no child of this call is left.
pub fn run_quiet(
    lower: &str,
    role: Role,
    extra: &[String],
    person: SetupUser,
    timeout: Duration,
) -> approver::ChildEnd {
    use approver::ChildEnd;
    let mut cmd = Command::new(lower);
    cmd.arg(role.name())
        .args(extra)
        .env_clear()
        .env("PATH", CHILD_PATH)
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .gid(person.gid)
        .uid(person.uid);
    let Ok(child) = cmd.spawn() else {
        return ChildEnd::NotStarted;
    };
    let raw = child.id();
    // Dropping a std Child neither kills nor waits.
    drop(child);
    let Some(pid) = i32::try_from(raw).ok().and_then(Pid::from_raw) else {
        return ChildEnd::NotStarted;
    };
    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
    loop {
        let options = if timed_out {
            WaitOptions::empty()
        } else {
            WaitOptions::NOHANG
        };
        match rustix::process::waitpid(Some(pid), options) {
            Ok(Some(_)) if timed_out => return ChildEnd::TimedOut,
            Ok(Some(st)) => {
                return match st.exit_status() {
                    Some(n) => ChildEnd::Exited(n),
                    None => ChildEnd::Signalled,
                };
            }
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Ok(None) => {
                // Not waited for yet, so the pid is still the child's,
                // and a group with this number can only be its own.
                let _ = rustix::process::kill_process_group(pid, Signal::Kill);
                let _ = rustix::process::kill_process(pid, Signal::Kill);
                timed_out = true;
            }
            Err(Errno::INTR) => {}
            Err(_) => return ChildEnd::NotStarted,
        }
    }
}

/// Make the approval key's directories as the person (the helper runs
/// as them): [`approver::KEY_DIR`] below `home`, each created 0700 when
/// missing and opened below the last one with no link, a directory owned
/// by `uid` and not writable by group or others.
pub fn make_key_dir(home: &str, uid: u32) -> Result<(), ()> {
    let mut dir = open_home(home, uid)?;
    for name in approver::KEY_DIR.split('/') {
        match rfs::mkdirat(&dir, name, Mode::from_raw_mode(0o700)) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(_) => return Err(()),
        }
        let next = pezate_safe_open::openat2(
            &dir,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            BELOW,
        )
        .map_err(|_| ())?;
        let st = rfs::fstat(&next).map_err(|_| ())?;
        if FileType::from_raw_mode(st.st_mode) != FileType::Directory || !root_owned(&st, uid) {
            return Err(());
        }
        dir = next;
    }
    Ok(())
}

/// Send the [`ctl::HELLO`] frame with the two descriptors.
pub fn send_hello(
    sock: &OwnedFd,
    lang: &str,
    tty: &OwnedFd,
    ai: &OwnedFd,
) -> Result<(), &'static str> {
    let payload = ctl::hello_payload(lang);
    let mut frame = ctl::header(ctl::HELLO, payload.len())
        .map_err(|_| "front_failed")?
        .to_vec();
    frame.extend_from_slice(payload.as_bytes());
    let fds = [tty.as_fd(), ai.as_fd()];
    let mut space = [0u8; rustix::cmsg_space!(ScmRights(2))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !control.push(SendAncillaryMessage::ScmRights(&fds)) {
        return Err("front_failed");
    }
    let sent = loop {
        match rustix::net::sendmsg(
            sock,
            &[io::IoSlice::new(&frame)],
            &mut control,
            SendFlags::NOSIGNAL,
        ) {
            Err(Errno::INTR) => continue,
            r => break r.map_err(|_| "front_failed")?,
        }
    };
    FdWriter(sock)
        .write_all(&frame[sent..])
        .map_err(|_| "front_failed")
}

/// Send the [`crate::draw::HELLO`] frame with exactly one descriptor,
/// the terminal.
pub fn send_draw_hello(sock: &OwnedFd, lang: &str, tty: &OwnedFd) -> Result<(), ()> {
    let payload = crate::draw::hello_payload(lang);
    let mut frame = ctl::header(crate::draw::HELLO, payload.len())
        .map_err(|_| ())?
        .to_vec();
    frame.extend_from_slice(payload.as_bytes());
    let fds = [tty.as_fd()];
    let mut space = [0u8; rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !control.push(SendAncillaryMessage::ScmRights(&fds)) {
        return Err(());
    }
    let sent = loop {
        match rustix::net::sendmsg(
            sock,
            &[io::IoSlice::new(&frame)],
            &mut control,
            SendFlags::NOSIGNAL,
        ) {
            Err(Errno::INTR) => continue,
            r => break r.map_err(|_| ())?,
        }
    };
    FdWriter(sock).write_all(&frame[sent..]).map_err(|_| ())
}

/// Send the [`ctl::AI_SOCKET`] frame with exactly one descriptor, the
/// front's end of the socket pair to a new AI role.
pub fn send_ai_socket(sock: &OwnedFd, ai: &OwnedFd) -> Result<(), ()> {
    let frame = ctl::header(ctl::AI_SOCKET, 0).map_err(|_| ())?;
    let fds = [ai.as_fd()];
    let mut space = [0u8; rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !control.push(SendAncillaryMessage::ScmRights(&fds)) {
        return Err(());
    }
    let sent = loop {
        match rustix::net::sendmsg(
            sock,
            &[io::IoSlice::new(&frame)],
            &mut control,
            SendFlags::NOSIGNAL,
        ) {
            Err(Errno::INTR) => continue,
            r => break r.map_err(|_| ())?,
        }
    };
    FdWriter(sock).write_all(&frame[sent..]).map_err(|_| ())
}

/// Whether the launcher holds nothing a new part could reach or meet:
/// none of `sockets` (its ends of the socket pairs of the front, of the
/// AI role and of an earlier draw-only role) is open, and no child it
/// started is still to be waited for (`known`). True after
/// [`crate::stop::stop_all`]: [`Stopper::kill_known`] closes the
/// sockets and [`Stopper::reap_all`] waits for every child. The
/// draw-only role is started only then, so that no descriptor of the AI
/// side exists in the process that starts it.
pub fn nothing_held(sockets: &[&Option<OwnedFd>], known: &[u32]) -> bool {
    sockets.iter().all(|s| s.is_none()) && known.is_empty()
}

/// The launcher on the real system.
pub struct RealHost {
    paths: Paths,
    lock: Option<OwnedFd>,
    termios: Option<rustix::termios::Termios>,
    /// Children started and not yet waited for.
    known: Vec<u32>,
    ctl: Option<OwnedFd>,
    ai_front: Option<OwnedFd>,
    ai_child: Option<OwnedFd>,
    front: Option<u32>,
    ai: Option<u32>,
    /// The launcher's end of the draw-only role's socket pair.
    draw_ctl: Option<OwnedFd>,
    draw: Option<u32>,
    /// The terminal's size (columns, rows) read before the role was
    /// started, passed to the writer ([`crate::DRAW_SIZE_ENV`]).
    draw_size: Option<(u16, u16)>,
    /// See [`Host::set_key_kept`].
    key_kept: bool,
    /// See [`Host::say_reason`].
    reasons: Vec<String>,
    /// See [`Host::set_language`]; English until then.
    lang: pezate_i18n::Lang,
}

impl RealHost {
    /// Whether an approval key made in this run stays
    /// ([`Host::set_key_kept`]).
    pub fn key_kept(&self) -> bool {
        self.key_kept
    }

    /// The approval key step's held lines ([`Host::say_reason`]), in
    /// order.
    pub fn reasons(&self) -> &[String] {
        &self.reasons
    }

    /// The language of the lines ([`Host::set_language`]).
    pub fn lang(&self) -> pezate_i18n::Lang {
        self.lang
    }

    /// With the given paths ([`Paths::production`] in the binary).
    pub fn new(paths: Paths) -> RealHost {
        RealHost {
            paths,
            lock: None,
            termios: None,
            known: Vec::new(),
            ctl: None,
            ai_front: None,
            ai_child: None,
            front: None,
            ai: None,
            draw_ctl: None,
            draw: None,
            draw_size: None,
            key_kept: false,
            reasons: Vec::new(),
            lang: pezate_i18n::Lang::En,
        }
    }

    /// Start the helper for `role`, lowered to `user` by std (an empty
    /// supplementary group list, then the gid, then the uid), with a
    /// cleared environment and exactly these three descriptors.
    fn spawn(
        &mut self,
        role: Role,
        user: SetupUser,
        stdin: Stdio,
        stdout: Stdio,
        term: Option<&str>,
    ) -> Result<u32, ()> {
        self.spawn_with(role, user, stdin, stdout, Stdio::null(), term)
    }

    /// [`RealHost::spawn`] with a given stderr (the key child's is the
    /// terminal).
    fn spawn_with(
        &mut self,
        role: Role,
        user: SetupUser,
        stdin: Stdio,
        stdout: Stdio,
        stderr: Stdio,
        term: Option<&str>,
    ) -> Result<u32, ()> {
        let mut cmd = Command::new(&self.paths.lower);
        cmd.arg(role.name())
            .env_clear()
            .env("PATH", CHILD_PATH)
            .current_dir("/")
            .stdin(stdin)
            .stdout(stdout)
            .stderr(stderr)
            .gid(user.gid)
            .uid(user.uid);
        if let Some(t) = term {
            cmd.env("TERM", t);
        }
        let child = cmd.spawn().map_err(|_| ())?;
        let pid = child.id();
        // Dropping a std Child neither kills nor waits; the stop sequence
        // waits for every child.
        drop(child);
        self.known.push(pid);
        Ok(pid)
    }

    /// Wait for `pid` until `deadline`; its exit status if it exited.
    fn wait_for(&mut self, pid: u32, deadline: Instant) -> Option<rustix::process::WaitStatus> {
        let p = Pid::from_raw(i32::try_from(pid).ok()?)?;
        loop {
            match rustix::process::waitpid(Some(p), WaitOptions::NOHANG) {
                Ok(Some(st)) => {
                    self.known.retain(|k| *k != pid);
                    return Some(st);
                }
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(Errno::INTR) => {}
                _ => return None,
            }
        }
    }

    fn proc(&self) -> &Path {
        Path::new(&self.paths.proc)
    }
}

impl Stopper for RealHost {
    fn kill_known(&mut self) {
        // Only pids not yet waited for: they cannot have been reused.
        for pid in &self.known {
            if let Some(p) = i32::try_from(*pid).ok().and_then(Pid::from_raw) {
                let _ = rustix::process::kill_process(p, Signal::Kill);
            }
        }
        self.ctl = None;
        self.ai_front = None;
        self.ai_child = None;
        self.draw_ctl = None;
        // The role was sent SIGKILL with the others: its pid names no
        // role any more (the checks of the role in /proc answer no).
        self.draw = None;
    }

    fn sweep(&mut self, user: SetupUser) {
        if let Ok(pid) = self.spawn(Role::Sweep, user, Stdio::null(), Stdio::null(), None) {
            let deadline = Instant::now() + crate::REAP_TIMEOUT;
            if self.wait_for(pid, deadline).is_none() {
                if let Some(p) = i32::try_from(pid).ok().and_then(Pid::from_raw) {
                    let _ = rustix::process::kill_process(p, Signal::Kill);
                }
            }
        }
    }

    fn reap_all(&mut self) -> Result<(), ()> {
        let deadline = Instant::now() + crate::REAP_TIMEOUT;
        loop {
            match rustix::process::wait(WaitOptions::NOHANG) {
                Ok(Some((pid, _))) => {
                    let raw = pid.as_raw_nonzero().get();
                    self.known.retain(|k| i32::try_from(*k) != Ok(raw));
                }
                Ok(None) => {
                    if Instant::now() >= deadline {
                        return Err(());
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(Errno::CHILD) => {
                    self.known.clear();
                    return Ok(());
                }
                Err(Errno::INTR) => {}
                Err(_) => return Err(()),
            }
        }
    }

    fn remaining(&mut self, uid: u32) -> Result<usize, ()> {
        procs::uid_pids(self.proc(), uid, None)
            .map(|v| v.len())
            .map_err(|_| ())
    }
}

impl crate::flow::Host for RealHost {
    fn paths(&self) -> &Paths {
        &self.paths
    }

    fn harden(&mut self) -> Result<(), ()> {
        use rustix::process::DumpableBehavior;
        let l = rustix::process::Rlimit {
            current: Some(0),
            maximum: Some(0),
        };
        rustix::process::setrlimit(rustix::process::Resource::Core, l).map_err(|_| ())?;
        rustix::process::set_dumpable_behavior(DumpableBehavior::NotDumpable).map_err(|_| ())?;
        match rustix::process::dumpable_behavior() {
            Ok(DumpableBehavior::NotDumpable) => Ok(()),
            _ => Err(()),
        }
    }

    fn inherited_fds(&mut self) -> Result<Vec<i32>, ()> {
        inherited_fds(self.proc())
    }

    fn ids(&self) -> (u32, u32) {
        (
            rustix::process::getuid().as_raw(),
            rustix::process::geteuid().as_raw(),
        )
    }

    fn env(&self, name: &str) -> Option<OsString> {
        std::env::var_os(name)
    }

    fn terminals(&self) -> bool {
        io::stdin().is_terminal() && io::stdout().is_terminal()
    }

    fn read_root_file(&mut self, path: &str, max: usize) -> Result<Option<Vec<u8>>, ()> {
        read_owned_file(path, 0, max)
    }

    fn read_config(&mut self, path: &str, max: usize) -> Result<Option<Vec<u8>>, &'static str> {
        read_owned_file_with(path, 0, max, true).map_err(|e| match e {
            ReadFail::NotPublic => "config_not_public",
            ReadFail::Other => "config_unreadable",
        })
    }

    fn exists(&mut self, path: &str) -> Result<bool, ()> {
        match rfs::lstat(path) {
            Ok(_) => Ok(true),
            Err(Errno::NOENT) => Ok(false),
            Err(_) => Err(()),
        }
    }

    fn lock(&mut self) -> Result<(), &'static str> {
        let (dir, name) = split(&self.paths.lock).ok_or("lock_unsafe")?;
        let dir = open_dir(&dir, 0).map_err(|_| "lock_unsafe")?;
        let fd = pezate_safe_open::openat2(
            &dir,
            name,
            OFlags::RDWR | OFlags::CREATE | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NOCTTY,
            Mode::from_raw_mode(0o600),
            BELOW,
        )
        .map_err(|_| "lock_unsafe")?;
        let st = rfs::fstat(&fd).map_err(|_| "lock_unsafe")?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
            || st.st_uid != 0
            || st.st_mode & 0o077 != 0
        {
            return Err("lock_unsafe");
        }
        match rfs::flock(&fd, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => {
                self.lock = Some(fd);
                Ok(())
            }
            Err(Errno::WOULDBLOCK) => Err("setup_busy"),
            Err(_) => Err("lock_unsafe"),
        }
    }

    fn become_subreaper(&mut self) -> Result<(), ()> {
        rustix::process::set_child_subreaper(Some(rustix::process::getpid())).map_err(|_| ())
    }

    fn save_terminal(&mut self) {
        self.termios = rustix::termios::tcgetattr(io::stdin()).ok();
    }

    fn restore_terminal(&mut self, screen: crate::Screen) -> Result<(), ()> {
        use rustix::termios::{tcflush, tcsetattr, OptionalActions, QueueSelector};
        // Anything std buffered goes first, so the reset is the last
        // thing before the writer's output.
        let mut ok = io::stdout().lock().flush().is_ok();
        for fd in [
            io::stdin().as_fd(),
            io::stdout().as_fd(),
            io::stderr().as_fd(),
        ] {
            ok &= clear_nonblock(fd).is_ok();
        }
        ok &= self
            .termios
            .as_ref()
            .is_some_and(|t| tcsetattr(io::stdin(), OptionalActions::Now, t).is_ok());
        ok &= tcflush(io::stdin(), QueueSelector::IFlush).is_ok();
        // The number of lines, for the clear that scrolls the screen up
        // (TIOCGWINSZ, tty_ioctl(4)); unknown when it cannot be read.
        let rows = rustix::termios::tcgetwinsize(io::stdout())
            .ok()
            .map(|w| w.ws_row);
        ok &= write_bytes(
            &mut FdWriter(io::stdout().as_fd()),
            &reset_bytes(screen, rows),
        )
        .is_ok();
        if ok {
            Ok(())
        } else {
            Err(())
        }
    }

    fn set_key_kept(&mut self, kept: bool) {
        self.key_kept = kept;
    }

    fn say_reason(&mut self, line: &str) {
        self.reasons.push(crate::texts::shown(self.lang, line));
    }

    fn flush_input(&mut self) {
        let _ = rustix::termios::tcflush(io::stdin(), rustix::termios::QueueSelector::IFlush);
    }

    fn wait_for_enter(&mut self, prompt: &str) -> Waited {
        let prompt = crate::texts::step_prompt(self.lang, prompt, columns());
        let deadline = Instant::now() + approver::KEY_TIMEOUT;
        if !rustix::termios::isatty(io::stdin()) {
            // Not a terminal: there is no echo to turn off. Any line
            // goes on, as before.
            if put_stdout(prompt.as_bytes()).is_err() {
                return Waited::End;
            }
            return if read_line_end(io::stdin().as_fd(), deadline) {
                Waited::Enter
            } else {
                Waited::End
            };
        }
        crate::pause::wait_enter(&mut PauseTerm { deadline }, &prompt)
    }

    fn run_inspect(&mut self, user: SetupUser) -> Result<Vec<u8>, &'static str> {
        let (r, w) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)
            .map_err(|_| "inspect_failed")?;
        let pid = self
            .spawn(Role::Inspect, user, Stdio::null(), Stdio::from(w), None)
            .map_err(|()| "inspect_failed")?;
        let deadline = Instant::now() + crate::INSPECT_TIMEOUT;
        let facts = match read_capped(&r, FACTS_MAX, deadline) {
            Ok(f) => f,
            Err(true) => return Err("facts_too_large"),
            Err(false) => return Err("inspect_failed"),
        };
        match self.wait_for(pid, deadline) {
            Some(st) if st.exit_status() == Some(0) => Ok(facts),
            _ => Err("inspect_failed"),
        }
    }

    fn start_front(&mut self, user: SetupUser, term: Option<&str>) -> Result<(), &'static str> {
        let pair = || {
            socketpair(
                AddressFamily::UNIX,
                SocketType::STREAM,
                SocketFlags::CLOEXEC,
                None,
            )
            .map_err(|_| "front_failed")
        };
        let (root_end, front_end) = pair()?;
        let (ai_front, ai_child) = pair()?;
        rustix::net::sockopt::set_socket_timeout(
            &root_end,
            rustix::net::sockopt::Timeout::Send,
            Some(Duration::from_secs(60)),
        )
        .map_err(|_| "front_failed")?;
        let front_in = front_end.try_clone().map_err(|_| "front_failed")?;
        let pid = self
            .spawn(
                Role::Front,
                user,
                Stdio::from(front_in),
                Stdio::from(front_end),
                term,
            )
            .map_err(|()| "front_failed")?;
        self.front = Some(pid);
        self.ctl = Some(root_end);
        self.ai_front = Some(ai_front);
        self.ai_child = Some(ai_child);
        Ok(())
    }

    fn front_recv(
        &mut self,
        allowed: &[[u8; 4]],
        timeout: Duration,
    ) -> Result<([u8; 4], Secret), ctl::ReadError> {
        let fd = self.ctl.as_ref().ok_or(ctl::ReadError::Closed)?;
        let mut r = Timed {
            fd,
            deadline: Instant::now() + timeout,
        };
        ctl::read_frame(&mut r, allowed)
    }

    fn front_not_dumpable(&mut self, user: SetupUser) -> bool {
        self.front.is_some_and(|pid| {
            procs::not_dumpable(self.proc(), pid, user.uid, 0)
                && procs::runs(self.proc(), pid, &self.paths.front)
        })
    }

    fn front_send(
        &mut self,
        lang: &str,
        facts: &[u8],
        config: Option<&[u8]>,
    ) -> Result<(), &'static str> {
        let sock = self.ctl.as_ref().ok_or("front_failed")?;
        let ai = self.ai_front.take().ok_or("front_failed")?;
        // Not a duplicate of fd 0: that would share the open file
        // description, and O_NONBLOCK set by the front would reach the
        // launcher and pezate-config-apply.
        let tty = open_terminal("/dev/tty", "/proc/self/stat", io::stdin().as_fd())
            .map_err(|()| "front_failed")?;
        send_hello(sock, lang, &tty, &ai)?;
        drop(tty);
        drop(ai);
        let mut w = FdWriter(sock);
        ctl::write_frame(&mut w, ctl::FACTS, facts).map_err(|_| "front_failed")?;
        match config {
            Some(c) => ctl::write_frame(&mut w, ctl::CONFIG, c),
            None => ctl::write_frame(&mut w, ctl::NO_CONFIG, &[]),
        }
        .map_err(|_| "front_failed")
    }

    fn start_ai(&mut self, user: SetupUser) -> Result<(), &'static str> {
        let end = self.ai_child.take().ok_or("child_failed")?;
        let end_in = end.try_clone().map_err(|_| "child_failed")?;
        let pid = self
            .spawn(Role::Ai, user, Stdio::from(end_in), Stdio::from(end), None)
            .map_err(|()| "child_failed")?;
        self.ai = Some(pid);
        Ok(())
    }

    fn ai_not_dumpable(&mut self, user: SetupUser) -> bool {
        let Some(pid) = self.ai else {
            return false;
        };
        let deadline = Instant::now() + crate::DUMPABLE_TIMEOUT;
        loop {
            // The helper is not dumpable and runs as the user too before
            // its exec: only the AI role's own program counts.
            if procs::not_dumpable(self.proc(), pid, user.uid, 0)
                && procs::runs(self.proc(), pid, &self.paths.ai)
            {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn stop_ai(&mut self, user: SetupUser) -> Result<(), &'static str> {
        let survived = "setup_child_survived";
        let pid = self.ai.take().ok_or(survived)?;
        // Only a pid not yet waited for: it cannot have been reused.
        if self.known.contains(&pid) {
            if let Some(p) = i32::try_from(pid).ok().and_then(Pid::from_raw) {
                let _ = rustix::process::kill_process(p, Signal::Kill);
            }
            let deadline = Instant::now() + crate::REAP_TIMEOUT;
            if self.wait_for(pid, deadline).is_none() {
                return Err(survived);
            }
        }
        // Whatever the old role left (a child of its own, or a process
        // that took its uid) keeps the new one from starting.
        let front = self.front.ok_or(survived)?;
        match procs::uid_pids(self.proc(), user.uid, None) {
            Ok(pids) if pids == [front] => Ok(()),
            _ => Err(survived),
        }
    }

    fn new_ai_socket(&mut self) -> Result<(), &'static str> {
        if self.ai_front.is_some() || self.ai_child.is_some() || self.ai.is_some() {
            return Err("child_failed");
        }
        let (ai_front, ai_child) = socketpair(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC,
            None,
        )
        .map_err(|_| "child_failed")?;
        self.ai_front = Some(ai_front);
        self.ai_child = Some(ai_child);
        Ok(())
    }

    fn front_send_ai(&mut self) -> Result<(), &'static str> {
        let sock = self.ctl.as_ref().ok_or("front_failed")?;
        let ai = self.ai_front.take().ok_or("front_failed")?;
        send_ai_socket(sock, &ai).map_err(|()| "front_failed")
    }

    fn draw_wanted(&mut self, term: Option<&str>) -> bool {
        let size = rustix::termios::tcgetwinsize(io::stdout())
            .ok()
            .map(|w| (w.ws_col, w.ws_row));
        // Before any role holds the terminal: the size the writer pages
        // root's last check by, whatever the role sets later.
        self.draw_size = size;
        crate::draw::wanted(term, size, program_ok(&self.paths.draw))
    }

    fn start_draw(&mut self, user: SetupUser, term: Option<&str>) -> Result<(), ()> {
        // Every earlier child was stopped and waited for, and its
        // sockets closed: the role can inherit or be sent nothing of
        // the AI side, as no such descriptor is left in this process.
        if !nothing_held(
            &[&self.ctl, &self.ai_front, &self.ai_child, &self.draw_ctl],
            &self.known,
        ) {
            return Err(());
        }
        // Made here and nowhere else: both ends close-on-exec; the
        // role's end reaches it as its fd 0 and fd 1 only.
        let (root_end, draw_end) = socketpair(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC,
            None,
        )
        .map_err(|_| ())?;
        rustix::net::sockopt::set_socket_timeout(
            &root_end,
            rustix::net::sockopt::Timeout::Send,
            Some(Duration::from_secs(60)),
        )
        .map_err(|_| ())?;
        let draw_in = draw_end.try_clone().map_err(|_| ())?;
        let pid = self.spawn(
            Role::Draw,
            user,
            Stdio::from(draw_in),
            Stdio::from(draw_end),
            term,
        )?;
        self.draw = Some(pid);
        self.draw_ctl = Some(root_end);
        Ok(())
    }

    fn draw_spoke(&mut self, wait: Duration) -> bool {
        match self.draw_ctl.as_ref() {
            Some(fd) => readable_within(fd.as_fd(), wait),
            None => true,
        }
    }

    fn draw_recv(
        &mut self,
        allowed: &[[u8; 4]],
        timeout: Duration,
    ) -> Result<([u8; 4], Vec<u8>), ctl::ReadError> {
        let fd = self.draw_ctl.as_ref().ok_or(ctl::ReadError::Closed)?;
        let mut r = Timed {
            fd,
            deadline: Instant::now() + timeout,
        };
        crate::draw::read_frame(&mut r, allowed)
    }

    fn draw_not_dumpable(&mut self, user: SetupUser) -> bool {
        self.draw.is_some_and(|pid| {
            procs::not_dumpable(self.proc(), pid, user.uid, 0)
                && procs::runs(self.proc(), pid, &self.paths.draw)
        })
    }

    fn draw_hello(&mut self, lang: &str) -> Result<(), ()> {
        let sock = self.draw_ctl.as_ref().ok_or(())?;
        // A new open file description, as for the front: flags the role
        // sets on it do not reach the launcher's descriptors.
        let tty = open_terminal("/dev/tty", "/proc/self/stat", io::stdin().as_fd())?;
        send_draw_hello(sock, lang, &tty)
    }

    fn draw_alone(&mut self, user: SetupUser) -> bool {
        self.draw.is_some_and(|pid| {
            procs::uid_pids(self.proc(), user.uid, None).is_ok_and(|pids| pids == [pid])
        })
    }

    fn key_state(&mut self, human: &Human) -> Result<KeyState, ()> {
        key_state(&human.home, human.uid)
    }

    fn ssh_keygen_ok(&mut self) -> bool {
        program_ok(&self.paths.ssh_keygen)
    }

    fn private_key_id(&mut self, human: &Human) -> Result<(u64, u64), ()> {
        private_key_id(&human.home, human.uid)
    }

    fn public_key_id(&mut self, human: &Human) -> Result<(u64, u64), ()> {
        public_key_id(&human.home, human.uid)
    }

    fn private_key_closed(&mut self, human: &Human) -> Result<bool, ()> {
        private_key_closed(&human.home, human.uid)
    }

    fn run_keypass(&mut self, human: &Human) -> Result<approver::Passphrase, &'static str> {
        let person = SetupUser {
            uid: human.uid,
            gid: human.gid,
        };
        let end = run_quiet(
            &self.paths.lower,
            Role::KeyPass,
            &[],
            person,
            approver::KEYPASS_TIMEOUT,
        );
        // Whatever the child left behind is the subreaper's to wait for.
        if self.reap_all().is_err() {
            return Err("setup_child_survived");
        }
        approver::keypass_result(end).map_err(|()| "approval_key_failed")
    }

    fn run_keydrop(
        &mut self,
        human: &Human,
        ids: approver::KeyIds,
    ) -> Result<approver::KeyDrop, &'static str> {
        let person = SetupUser {
            uid: human.uid,
            gid: human.gid,
        };
        let end = run_quiet(
            &self.paths.lower,
            Role::KeyDrop,
            &crate::lower::drop_args(ids),
            person,
            approver::KEYPASS_TIMEOUT,
        );
        if self.reap_all().is_err() {
            return Err("setup_child_survived");
        }
        Ok(approver::keydrop_result(end))
    }

    fn run_key_child(
        &mut self,
        human: &Human,
        mode: KeyMode,
    ) -> Result<Option<Vec<u8>>, &'static str> {
        const FAILED: &str = "approval_key_failed";
        let person = SetupUser {
            uid: human.uid,
            gid: human.gid,
        };
        let role = match mode {
            KeyMode::Create => Role::KeyGen,
            KeyMode::Check => Role::KeyCheck,
        };
        let deadline = Instant::now() + approver::KEY_TIMEOUT;
        // The terminal is the key child's fd 0 and 2 (ssh-keygen asks
        // there); with -y, its fd 1 is a pipe to here.
        let (stdout, pipe) = match mode {
            KeyMode::Create => (Stdio::inherit(), None),
            KeyMode::Check => {
                let (r, w) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)
                    .map_err(|_| FAILED)?;
                (Stdio::from(w), Some(r))
            }
        };
        let pid = self
            .spawn_with(
                role,
                person,
                Stdio::inherit(),
                stdout,
                Stdio::inherit(),
                None,
            )
            .map_err(|()| FAILED)?;
        let printed = match &pipe {
            None => None,
            Some(r) => read_capped(r, approver::PUBKEY_MAX, deadline).ok(),
        };
        drop(pipe);
        let status = self.wait_for(pid, deadline);
        let ok = status.is_some_and(|st| st.exit_status() == Some(0));
        if status.is_none() {
            self.kill_known();
        }
        // Whatever the child left behind is the subreaper's to wait for.
        if self.reap_all().is_err() {
            return Err("setup_child_survived");
        }
        if !ok {
            return Err(FAILED);
        }
        match mode {
            KeyMode::Create => Ok(None),
            KeyMode::Check => printed.map(Some).ok_or(FAILED),
        }
    }

    fn read_user_pub(&mut self, human: &Human) -> Result<Vec<u8>, approver::PubReadError> {
        read_user_pub(&human.home, human.uid)
    }

    fn hand_off(
        &mut self,
        mut bundle: Secret,
        term: Option<&str>,
        sudo_uid: Option<u32>,
        launcher: &[u8],
        draw: bool,
    ) -> &'static str {
        // fd 3 is the launcher's frame: the lock moves out of the way
        // first (to 10 or above), so that 3 is free.
        let Some(lock) = self.lock.take() else {
            return "handoff_failed";
        };
        match rustix::io::fcntl_dupfd_cloexec(&lock, 10) {
            Ok(moved) => {
                drop(lock);
                self.lock = Some(moved);
            }
            Err(_) => {
                self.lock = Some(lock);
                return "handoff_failed";
            }
        }
        let fd3 = match launcher_pipe(launcher) {
            Ok(fd) => fd,
            Err(code) => return code,
        };
        let pipe = bundle_pipe(bundle.as_ref());
        bundle.wipe();
        drop(bundle);
        let r = match pipe {
            Ok(r) => r,
            Err(code) => return code,
        };
        // The writer inherits the lock (see the crate documentation, "The
        // lock across the hand-off") and fd 3; everything else stays
        // close-on-exec.
        let Some(lock) = self.lock.as_ref() else {
            return "handoff_failed";
        };
        if rustix::io::fcntl_setfd(lock, FdFlags::empty()).is_err() {
            return "handoff_failed";
        }
        let lock_fd = lock.as_raw_fd().to_string();
        // The role's socket, when it is kept: at 10 or above (away from
        // 0 to 3 and from the lock, which holds a lower free number
        // already), the only other descriptor without FD_CLOEXEC.
        let kept = match (draw, self.draw_ctl.as_ref()) {
            (false, _) => None,
            (true, None) => {
                let _ = rustix::io::fcntl_setfd(lock, FdFlags::CLOEXEC);
                return "handoff_failed";
            }
            (true, Some(sock)) => match rustix::io::fcntl_dupfd_cloexec(sock, 10)
                .and_then(|fd| rustix::io::fcntl_setfd(&fd, FdFlags::empty()).map(|()| fd))
            {
                Ok(fd) => Some(fd),
                Err(_) => {
                    let _ = rustix::io::fcntl_setfd(lock, FdFlags::CLOEXEC);
                    return "handoff_failed";
                }
            },
        };
        let mut cmd = Command::new(&self.paths.config_apply);
        cmd.args(hand_off_args(kept.as_ref().map(|fd| fd.as_raw_fd())))
            .env_clear()
            .envs(hand_off_env(
                &lock_fd,
                term,
                sudo_uid,
                kept.as_ref().and(self.draw_size),
            ))
            .current_dir("/")
            .stdin(Stdio::from(r));
        let _err = cmd.exec();
        let _ = rustix::io::fcntl_setfd(lock, FdFlags::CLOEXEC);
        drop(kept);
        drop(fd3);
        "handoff_failed"
    }

    fn say(&mut self, line: &str) {
        let line = crate::texts::shown(self.lang, line);
        let mut out = io::stdout().lock();
        let _ = writeln!(out, "{line}");
        let _ = out.flush();
    }

    fn say_step(&mut self, line: &str) {
        let text = crate::texts::step_text(self.lang, line, columns());
        let mut out = io::stdout().lock();
        let _ = writeln!(out, "{text}");
        let _ = out.flush();
    }

    fn set_language(&mut self, lang: &'static str) {
        self.lang = crate::texts::lang_of(lang);
    }
}

/// The width of the terminal on standard output in columns
/// (`TIOCGWINSZ`, tty_ioctl(4)); `None` when it cannot be read or is 0.
/// Only the wrapping of the approval key step's lines depends on it.
fn columns() -> Option<usize> {
    rustix::termios::tcgetwinsize(io::stdout())
        .ok()
        .map(|w| usize::from(w.ws_col))
        .filter(|c| *c > 0)
}

/// The arguments of `pezate-config-apply`: `--from-setup`, and
/// `--draw-fd <n>` when the draw-only role's socket is kept on `n`.
pub fn hand_off_args(draw_fd: Option<i32>) -> Vec<String> {
    let mut args = vec!["--from-setup".to_string()];
    if let Some(n) = draw_fd {
        args.push("--draw-fd".to_string());
        args.push(n.to_string());
    }
    args
}

/// The whole environment of `pezate-config-apply --from-setup` (it is
/// started with a cleared one): `PATH`, the lock's descriptor
/// ([`crate::LOCK_FD_ENV`]), `TERM` when it passed its check, and
/// `SUDO_UID` when sudo(8) named a human uid that passed
/// [`crate::account::check_sudo`], so the writer's record names who ran
/// the setup, and, when the draw-only role's socket is kept, the
/// terminal's size read before the role was started
/// ([`crate::DRAW_SIZE_ENV`]).
pub fn hand_off_env(
    lock_fd: &str,
    term: Option<&str>,
    sudo_uid: Option<u32>,
    draw_size: Option<(u16, u16)>,
) -> Vec<(&'static str, String)> {
    let mut env = vec![
        ("PATH", CHILD_PATH.to_string()),
        (crate::LOCK_FD_ENV, lock_fd.to_string()),
    ];
    if let Some(t) = term {
        env.push(("TERM", t.to_string()));
    }
    if let Some(u) = sudo_uid {
        env.push(("SUDO_UID", u.to_string()));
    }
    if let Some((c, r)) = draw_size {
        env.push((crate::DRAW_SIZE_ENV, format!("{c}x{r}")));
    }
    env
}

/// The helper on the real system.
pub struct RealCreds {
    paths: Paths,
}

impl RealCreds {
    /// With the given paths ([`Paths::production`] in the binary).
    pub fn new(paths: Paths) -> RealCreds {
        RealCreds { paths }
    }
}

fn status_line<'a>(status: &'a str, key: &str) -> Option<&'a str> {
    status.lines().find_map(|l| l.strip_prefix(key))
}

/// The ids in a `/proc/<pid>/status` text (proc(5): `Uid:`, `Gid:` with
/// four numbers each, `Groups:` with the supplementary gids, `CapEff:`,
/// `CapPrm:` and `CapAmb:` in hexadecimal).
pub fn status_ids(status: &str) -> Option<Ids> {
    let four = |key: &str| -> Option<[u32; 4]> {
        let v: Vec<u32> = status_line(status, key)?
            .split_ascii_whitespace()
            .map(|s| s.parse().ok())
            .collect::<Option<_>>()?;
        v.try_into().ok()
    };
    let groups = status_line(status, "Groups:")?
        .split_ascii_whitespace()
        .count();
    let cap = |key: &str| u64::from_str_radix(status_line(status, key)?.trim(), 16).ok();
    Some(Ids {
        uids: four("Uid:")?,
        gids: four("Gid:")?,
        groups,
        caps: [cap("CapEff:")?, cap("CapPrm:")?, cap("CapAmb:")?],
    })
}

/// The descriptors in `/proc/self/fd` above 2 whose `fdinfo` flags lack
/// `O_CLOEXEC`. The descriptor of the directory read is itself
/// close-on-exec (std opens it so).
pub fn inherited_fds(proc: &Path) -> Result<Vec<i32>, ()> {
    const O_CLOEXEC: u32 = 0o2_000_000;
    let mut out = Vec::new();
    let fd_dir = proc.join("self").join("fd");
    for e in std::fs::read_dir(&fd_dir).map_err(|_| ())? {
        let e = e.map_err(|_| ())?;
        let Some(n) = e.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) else {
            return Err(());
        };
        if n <= 2 {
            continue;
        }
        let info =
            match std::fs::read_to_string(proc.join("self").join("fdinfo").join(n.to_string())) {
                Ok(i) => i,
                // The directory's own descriptor is gone once read_dir ends.
                Err(e) if e.raw_os_error() == Some(2) => continue,
                Err(_) => return Err(()),
            };
        let flags = status_line(&info, "flags:")
            .and_then(|f| u32::from_str_radix(f.trim(), 8).ok())
            .ok_or(())?;
        if flags & O_CLOEXEC == 0 {
            out.push(n);
        }
    }
    Ok(out)
}

impl Creds for RealCreds {
    fn paths(&self) -> &Paths {
        &self.paths
    }

    fn threads(&mut self) -> Result<usize, ()> {
        let s = std::fs::read_to_string(Path::new(&self.paths.proc).join("self/status"))
            .map_err(|_| ())?;
        status_line(&s, "Threads:")
            .and_then(|t| t.trim().parse().ok())
            .ok_or(())
    }

    fn ppid(&self) -> u32 {
        rustix::process::getppid().map_or(0, |p| p.as_raw_nonzero().get().unsigned_abs())
    }

    fn read_root_file(&mut self, path: &str, max: usize) -> Result<Option<Vec<u8>>, ()> {
        read_owned_file(path, 0, max)
    }

    fn uids_of(&mut self, pid: u32) -> Result<[u32; 4], ()> {
        let status = Path::new(&self.paths.proc)
            .join(pid.to_string())
            .join("status");
        let s = std::fs::read_to_string(status).map_err(|_| ())?;
        procs::status_uids(&s).ok_or(())
    }

    fn ids(&mut self) -> Result<Ids, ()> {
        let s = std::fs::read_to_string(Path::new(&self.paths.proc).join("self/status"))
            .map_err(|_| ())?;
        status_ids(&s).ok_or(())
    }

    fn can_regain_root(&mut self) -> bool {
        let r = rustix::process::Uid::ROOT;
        rustix::thread::set_thread_res_uid(r, r, r).is_ok()
    }

    fn setsid(&mut self) -> Result<(), ()> {
        rustix::process::setsid().map(|_| ()).map_err(|_| ())
    }

    fn no_new_privs(&mut self) -> Result<(), ()> {
        rustix::thread::set_no_new_privs(true).map_err(|_| ())?;
        match rustix::thread::no_new_privs() {
            Ok(true) => Ok(()),
            _ => Err(()),
        }
    }

    fn limit_nproc(&mut self, n: u64) -> Result<(), ()> {
        let l = rustix::process::Rlimit {
            current: Some(n),
            maximum: Some(n),
        };
        rustix::process::setrlimit(rustix::process::Resource::Nproc, l).map_err(|_| ())
    }

    fn no_core(&mut self) -> Result<(), ()> {
        let l = rustix::process::Rlimit {
            current: Some(0),
            maximum: Some(0),
        };
        rustix::process::setrlimit(rustix::process::Resource::Core, l).map_err(|_| ())
    }

    fn not_dumpable(&mut self) -> Result<(), ()> {
        rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
            .map_err(|_| ())
    }

    fn die_with_parent(&mut self) -> Result<(), ()> {
        rustix::process::set_parent_process_death_signal(Some(Signal::Kill)).map_err(|_| ())
    }

    fn inherited_fds(&mut self) -> Result<Vec<i32>, ()> {
        inherited_fds(Path::new(&self.paths.proc))
    }

    fn chdir_root(&mut self) -> Result<(), ()> {
        std::env::set_current_dir("/").map_err(|_| ())
    }

    fn make_key_dir(&mut self, home: &str, uid: u32) -> Result<(), ()> {
        make_key_dir(home, uid)
    }

    fn drop_key(&mut self, home: &str, uid: u32, ids: approver::KeyIds) -> approver::KeyDrop {
        drop_key(home, uid, ids)
    }

    fn exec(&mut self, program: &str, args: &[&str], env: &[(&str, &str)]) {
        let mut cmd = Command::new(program);
        cmd.args(args).env_clear();
        for (k, v) in env {
            cmd.env(k, v);
        }
        let _err = cmd.exec();
    }

    fn sweep(&mut self, uid: u32) -> bool {
        let me = std::process::id();
        let proc = Path::new(&self.paths.proc).to_path_buf();
        for _ in 0..10 {
            let Ok(pids) = procs::uid_pids(&proc, uid, Some(me)) else {
                return false;
            };
            if pids.is_empty() {
                return true;
            }
            // kill(2): pid -1 sends the signal to every process this one
            // may signal (those of its own uid, as it has no capability),
            // except itself and init. No pid is read and then signalled,
            // so a reused pid cannot be hit. rustix spells kill(-1) as the
            // process group of pid 1, as its documentation of
            // `kill_process_group` says; no unsafe code is needed.
            let _ = rustix::process::kill_process_group(Pid::INIT, Signal::Kill);
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }
}

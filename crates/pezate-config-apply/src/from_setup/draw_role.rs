// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The draw-only role of the setup across the hand-off: how
//! `--from-setup --draw-fd <n>` takes the socket the launcher kept open
//! for it, checks it, talks over it with deadlines, and stops the role.
//!
//! The launcher (`pezate-setup-root`) makes the socket pair, starts the
//! role (`pezate-setup-draw`, lowered to the system user
//! [`SETUP_USER`], a child of the launcher) and, when the role said it
//! is ready, executes this program in the same process with exactly one
//! more descriptor open across execve(2): its own end of that pair,
//! whose number it passes as the argument of [`DRAW_FD_OPTION`]. The
//! role stays a child of this process (the pid does not change across
//! execve(2)), and the launcher is its child subreaper, which execve(2)
//! keeps (prctl(2)).
//!
//! # Taking the socket ([`take`])
//!
//! The workspace forbids `unsafe`, so the descriptor cannot be used by
//! its number. A duplicate of it is taken with pidfd_getfd(2) from this
//! process itself, close-on-exec (pidfd_getfd(2) sets `FD_CLOEXEC` on the
//! new descriptor). The inherited number stays open, as the lock's does;
//! once the role is stopped, its other end is closed and the socket is
//! shut down ([`RealRole::stop`]), so nothing a program run later could
//! inherit leads anywhere. Then, in this order, anything else means the
//! role is not used:
//!
//! - the descriptor is a socket (fstat(2)), of the domain `AF_UNIX` and
//!   the type `SOCK_STREAM` (`SO_DOMAIN`, `SO_TYPE`, socket(7));
//! - its `SO_PEERCRED` (unix(7)) names this process and uid 0. For a
//!   pair made by socketpair(2) the kernel gives the credentials of the
//!   process that made the pair: the launcher, which is this process
//!   before the execve(2). A socket another process connected names that
//!   process instead. So the socket is one root made itself;
//! - this process has exactly one child (`PPid:` in
//!   `/proc/<pid>/status`, proc(5)); its user ids are all the uid of
//!   [`SETUP_USER`] in the account database, not 0; `/proc/<pid>/exe`
//!   is [`DRAW_PROGRAM`]; and it is the only process with that uid.
//!   The launcher stopped every other part of the setup before it
//!   started the role, and checked the same before it executed this.
//!
//! When a check fails, every process of [`SETUP_USER`] is stopped as
//! [`stop_uid`] does, the terminal is put back, and the root screen is
//! shown in line form ([`Taken::Fallback`]). When even that cannot be
//! done (no uid of [`SETUP_USER`], a process that stays), the setup
//! asks nothing and writes nothing ([`Taken::Failed`]).
//!
//! # Talking ([`RealRole`])
//!
//! Writes are `send(2)` with `MSG_DONTWAIT | MSG_NOSIGNAL`, reads
//! `recv(2)` with `MSG_DONTWAIT`, each after poll(2) until its deadline:
//! a role that reads nothing or says nothing holds root up no longer
//! than the deadline. No control message is ever read: no descriptor
//! comes from the role.
//!
//! # Stopping ([`stop_uid`], [`RealRole::stop`])
//!
//! Up to [`STOP_ROUNDS`] rounds: `SIGKILL` the role through a pidfd
//! opened before the first round, while it was a child of this process
//! not waited for yet (so its pid could not name another process); when
//! no pidfd could be opened, by its pid in the first round only, as a
//! reaped pid may be reused ([`child_signal`]); for every other process whose user ids include the uid,
//! open a pidfd (pidfd_open(2)), read its ids again and send `SIGKILL`
//! through the pidfd (pidfd_send_signal(2)), so a pid that was reused in
//! between is not signalled; wait for children until `ECHILD` or
//! [`REAP_TIMEOUT`]; count the processes with the uid (one whose status
//! cannot be read counts). Then the terminal is put back: the settings
//! it had when the socket was taken (before the review was sent), made
//! a known good form ([`known_good_modes`], [`KNOWN_GOOD_CODES`]: the
//! role held the terminal before that, and could have turned echo or
//! the end of a line off, or upper case into lower case), output
//! resumed (`TCOON`), typed-ahead input dropped, and [`TERMINAL_RESET`].
//!
//! Behaviour taken from the manual pages only: unix(7), socket(7),
//! socketpair(2), execve(2), fcntl(2) (`FD_CLOEXEC`), pidfd_open(2),
//! pidfd_getfd(2), pidfd_send_signal(2), kill(2), waitpid(2), poll(2),
//! send(2), recv(2), shutdown(2), proc(5), passwd(5), termios(3), stty(1)
//! (the settings of `sane`).

use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rustix::event::{poll, PollFd, PollFlags};
use rustix::io::Errno;
use rustix::net::{RecvFlags, SendFlags};
use rustix::process::{Pid, Signal};
use rustix::termios::{InputModes, LocalModes, OutputModes, SpecialCodeIndex, Termios};

use super::review::{DrawRole, ReadEnd};

/// The option after `--from-setup` that names the descriptor of the
/// role's socket.
pub const DRAW_FD_OPTION: &str = "--draw-fd";
/// The role's program (`pezate_setup_root::Paths::production().draw`;
/// a test holds them equal).
pub const DRAW_PROGRAM: &str = "/usr/libexec/pezate/pezate-setup-draw";
/// The system user the role runs as (`pezate_setup_root::SETUP_USER`).
pub const SETUP_USER: &str = "pezate-setup";
/// The bytes written to the terminal after the role, with the screen
/// cleared (`pezate_setup_root::TERMINAL_RESET`; a test holds them
/// equal).
pub const TERMINAL_RESET: &[u8] =
    b"\x1b[?1049l\x0f\x1b(B\x1b[0m\x1b]104\x07\x1b]110\x07\x1b]111\x07\x1b[r\x1b[?6l\x1b[?7h\x1b[?25h\x1b[H\x1b[2J";
/// The rounds of [`stop_uid`] (the launcher's `STOP_ROUNDS`).
pub const STOP_ROUNDS: usize = 3;
/// How long one round waits for children (the launcher's
/// `REAP_TIMEOUT`).
pub const REAP_TIMEOUT: Duration = Duration::from_secs(5);
/// The largest account database read.
pub const PASSWD_MAX: u64 = 4 * 1024 * 1024;

/// The argument of [`DRAW_FD_OPTION`]: a descriptor number above 2,
/// decimal digits only.
pub fn fd_number(s: &str) -> Option<u32> {
    if s.is_empty() || s.len() > 9 || !s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.parse::<u32>().ok().filter(|n| *n > 2)
}

/// The uid of `name` in `passwd` (the text of the account database,
/// passwd(5)); `None` when it is not there exactly once, or is 0.
pub fn passwd_uid(passwd: &str, name: &str) -> Option<u32> {
    let mut found = None;
    for line in passwd.lines() {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() != 7 || f[0] != name {
            continue;
        }
        if found.is_some() {
            return None;
        }
        let uid: u32 = f[2].parse().ok()?;
        found = Some(uid);
    }
    found.filter(|u| *u != 0)
}

/// The four user ids of a `/proc/<pid>/status` text (`Uid:`).
pub fn status_uids(status: &str) -> Option<[u32; 4]> {
    let line = status.lines().find_map(|l| l.strip_prefix("Uid:"))?;
    let v: Vec<u32> = line
        .split_ascii_whitespace()
        .map(|s| s.parse().ok())
        .collect::<Option<_>>()?;
    v.try_into().ok()
}

/// The parent pid of a `/proc/<pid>/status` text (`PPid:`).
pub fn status_ppid(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("PPid:"))?
        .trim()
        .parse()
        .ok()
}

/// One process of `/proc`: its pid and its status text (`None` when it
/// could not be read for another reason than being gone).
struct Proc {
    pid: u32,
    status: Option<String>,
}

fn procs(proc: &Path) -> Result<Vec<Proc>, ()> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(proc).map_err(|_| ())? {
        let e = e.map_err(|_| ())?;
        let Some(pid) = e.file_name().to_str().and_then(|n| {
            (!n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
                .then(|| n.parse::<u32>().ok())
                .flatten()
        }) else {
            continue;
        };
        match std::fs::read_to_string(e.path().join("status")) {
            Ok(s) => out.push(Proc {
                pid,
                status: Some(s),
            }),
            // Gone between the listing and the read.
            Err(err) if matches!(err.raw_os_error(), Some(2 | 3)) => {}
            Err(_) => out.push(Proc { pid, status: None }),
        }
    }
    Ok(out)
}

fn has_uid(status: &str, uid: u32) -> bool {
    status_uids(status).is_some_and(|ids| ids.contains(&uid))
}

/// The processes whose user ids include `uid`; one whose status could
/// not be read counts. `Err` when `/proc` could not be read.
pub fn count_uid(proc: &Path, uid: u32) -> Result<usize, ()> {
    Ok(procs(proc)?
        .iter()
        .filter(|p| p.status.as_deref().is_none_or(|s| has_uid(s, uid)))
        .count())
}

/// The pid of the one child of `me` in `/proc`, when there is exactly
/// one and its status was read.
pub fn only_child(proc: &Path, me: u32) -> Option<u32> {
    let all = procs(proc).ok()?;
    let mut kids = all.iter().filter(|p| {
        p.status
            .as_deref()
            .is_none_or(|s| status_ppid(s) == Some(me))
    });
    let one = kids.next()?;
    if kids.next().is_some() || one.status.is_none() {
        return None;
    }
    Some(one.pid)
}

fn pid_of(n: u32) -> Option<Pid> {
    i32::try_from(n).ok().and_then(Pid::from_raw)
}

/// Stop every process whose user ids include `uid` (see the module
/// documentation); `child` is the role, a child of this process not
/// waited for yet. `Ok` when none is left.
pub fn stop_uid(proc: &Path, uid: u32, child: Option<u32>) -> Result<(), ()> {
    if uid == 0 {
        return Err(());
    }
    // The role is a child not waited for yet: its pid names it until it
    // is reaped, so a pidfd opened now holds it. After the first round
    // reaped it, its raw pid may name another process: it is never used
    // again ([`child_signal`]).
    let child_pid = child.and_then(pid_of);
    let child_fd = child_pid
        .and_then(|p| rustix::process::pidfd_open(p, rustix::process::PidfdFlags::empty()).ok());
    for round in 0..STOP_ROUNDS {
        match child_signal(round, child_pid.is_some(), child_fd.is_some()) {
            ChildSignal::Pidfd => {
                if let Some(fd) = child_fd.as_ref() {
                    let _ = rustix::process::pidfd_send_signal(fd, Signal::Kill);
                }
            }
            ChildSignal::Pid => {
                if let Some(p) = child_pid {
                    let _ = rustix::process::kill_process(p, Signal::Kill);
                }
            }
            ChildSignal::Nothing => {}
        }
        for p in procs(proc).unwrap_or_default() {
            if !p.status.as_deref().is_some_and(|s| has_uid(s, uid)) {
                continue;
            }
            let Some(pid) = pid_of(p.pid) else { continue };
            let Ok(fd) = rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty())
            else {
                continue;
            };
            // Read again now that the pidfd holds this process: a pid
            // reused since the listing is not signalled.
            let again = std::fs::read_to_string(proc.join(p.pid.to_string()).join("status"));
            if again.is_ok_and(|s| has_uid(&s, uid)) {
                let _ = rustix::process::pidfd_send_signal(&fd, Signal::Kill);
            }
        }
        let reaped = reap_all();
        if reaped.is_ok() && count_uid(proc, uid) == Ok(0) {
            return Ok(());
        }
    }
    Err(())
}

/// How [`stop_uid`] signals the role in one round.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChildSignal {
    /// Through the pidfd opened before the first round: it names the
    /// role even after the role was reaped (a signal then does nothing).
    Pidfd,
    /// By its raw pid: only in the first round, before anything was
    /// reaped, when no pidfd could be opened.
    Pid,
    /// Not at all: the raw pid may name another process by now.
    Nothing,
}

/// How round `round` (from 0) of [`stop_uid`] signals the role: `child`
/// when there is one, `pidfd` when a pidfd was opened for it.
pub fn child_signal(round: usize, child: bool, pidfd: bool) -> ChildSignal {
    match (child, pidfd, round) {
        (false, _, _) => ChildSignal::Nothing,
        (true, true, _) => ChildSignal::Pidfd,
        (true, false, 0) => ChildSignal::Pid,
        (true, false, _) => ChildSignal::Nothing,
    }
}

/// Wait for children until `ECHILD`, for at most [`REAP_TIMEOUT`].
fn reap_all() -> Result<(), ()> {
    let deadline = Instant::now() + REAP_TIMEOUT;
    loop {
        match rustix::process::wait(rustix::process::WaitOptions::NOHANG) {
            Ok(Some(_)) => {}
            Ok(None) => {
                if Instant::now() >= deadline {
                    return Err(());
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(Errno::CHILD) => return Ok(()),
            Err(Errno::INTR) => {}
            Err(_) => return Err(()),
        }
    }
}

/// The terminal as it was when the socket was taken, to put back after
/// the role.
struct SavedTty {
    fd: OwnedFd,
    termios: Option<Termios>,
}

impl SavedTty {
    fn open() -> Option<SavedTty> {
        use rustix::fs::{FileType, Mode, OFlags};
        let fd = rustix::fs::open(
            "/dev/tty",
            OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .ok()?;
        let st = rustix::fs::fstat(&fd).ok()?;
        if FileType::from_raw_mode(st.st_mode) != FileType::CharacterDevice {
            return None;
        }
        let termios = rustix::termios::tcgetattr(&fd).ok();
        Some(SavedTty { fd, termios })
    }

    /// The saved settings in their known good form ([`known_good`]),
    /// output resumed, typed-ahead input dropped, [`TERMINAL_RESET`].
    fn restore(&self) -> Result<(), ()> {
        use rustix::termios::{tcflow, tcflush, tcsetattr, Action, OptionalActions, QueueSelector};
        let mut ok = self.termios.as_ref().is_some_and(|t| {
            let mut t = t.clone();
            known_good(&mut t);
            tcsetattr(&self.fd, OptionalActions::Now, &t).is_ok()
        });
        ok &= tcflow(&self.fd, Action::OOn).is_ok();
        ok &= tcflush(&self.fd, QueueSelector::IFlush).is_ok();
        ok &= write_all(self.fd.as_fd(), TERMINAL_RESET).is_ok();
        if ok {
            Ok(())
        } else {
            Err(())
        }
    }
}

/// The modes root's questions are read with, whatever the role left:
/// lines (`ICANON`) ended by Enter (`ICRNL`, no `IGNCR` or `INLCR`),
/// echoed (`ECHO`, `ECHOE`, `ECHOK`), the signal characters on (`ISIG`,
/// `IEXTEN`), input taken as typed (no `IUCLC`, which makes `Y` a `y`,
/// no `ISTRIP`), output as written (`OPOST` with `ONLCR`; no `OLCUC`,
/// `OCRNL`, `ONOCR`, `ONLRET`, no `FLUSHO`, which drops it, no
/// `XCASE`, `TOSTOP` or `EXTPROC`). The other bits stay as saved
/// (`IXON` among them). termios(3).
pub fn known_good_modes(
    input: InputModes,
    output: OutputModes,
    local: LocalModes,
) -> (InputModes, OutputModes, LocalModes) {
    let input = (input | InputModes::ICRNL)
        - (InputModes::IUCLC | InputModes::IGNCR | InputModes::INLCR | InputModes::ISTRIP);
    let output = (output | OutputModes::OPOST | OutputModes::ONLCR)
        - (OutputModes::OLCUC | OutputModes::OCRNL | OutputModes::ONOCR | OutputModes::ONLRET);
    let local = (local
        | LocalModes::ICANON
        | LocalModes::ECHO
        | LocalModes::ECHOE
        | LocalModes::ECHOK
        | LocalModes::ISIG
        | LocalModes::IEXTEN)
        - (LocalModes::FLUSHO | LocalModes::XCASE | LocalModes::TOSTOP | LocalModes::EXTPROC);
    (input, output, local)
}

/// The special characters root's questions are read with, the values
/// of `stty sane` (stty(1)): Ctrl+C interrupts, Ctrl+\ quits, Ctrl+U
/// erases the line, Ctrl+D ends input, no extra end of line, one byte
/// at a time. The erase character is kept when it is DEL or Ctrl+H
/// ([`known_good_erase`]).
pub const KNOWN_GOOD_CODES: &[(SpecialCodeIndex, u8)] = &[
    (SpecialCodeIndex::VINTR, 0x03),
    (SpecialCodeIndex::VQUIT, 0x1c),
    (SpecialCodeIndex::VKILL, 0x15),
    (SpecialCodeIndex::VEOF, 0x04),
    (SpecialCodeIndex::VTIME, 0),
    (SpecialCodeIndex::VMIN, 1),
    (SpecialCodeIndex::VSTART, 0x11),
    (SpecialCodeIndex::VSTOP, 0x13),
    (SpecialCodeIndex::VSUSP, 0x1a),
    (SpecialCodeIndex::VEOL, 0),
    (SpecialCodeIndex::VREPRINT, 0x12),
    (SpecialCodeIndex::VDISCARD, 0x0f),
    (SpecialCodeIndex::VWERASE, 0x17),
    (SpecialCodeIndex::VLNEXT, 0x16),
    (SpecialCodeIndex::VEOL2, 0),
];

/// The erase character root's questions are read with: the saved one
/// when it is DEL or Ctrl+H, else DEL.
pub fn known_good_erase(saved: u8) -> u8 {
    if saved == 0x08 {
        0x08
    } else {
        0x7f
    }
}

/// `t` in the known good form: [`known_good_modes`],
/// [`KNOWN_GOOD_CODES`] and [`known_good_erase`].
fn known_good(t: &mut Termios) {
    let (i, o, l) = known_good_modes(t.input_modes, t.output_modes, t.local_modes);
    t.input_modes = i;
    t.output_modes = o;
    t.local_modes = l;
    for (index, value) in KNOWN_GOOD_CODES {
        t.special_codes[*index] = *value;
    }
    t.special_codes[SpecialCodeIndex::VERASE] =
        known_good_erase(t.special_codes[SpecialCodeIndex::VERASE]);
}

fn write_all(fd: std::os::fd::BorrowedFd<'_>, mut bytes: &[u8]) -> Result<(), ()> {
    while !bytes.is_empty() {
        match rustix::io::write(fd, bytes) {
            Ok(0) => return Err(()),
            Ok(n) => bytes = &bytes[n..],
            Err(Errno::INTR) => {}
            Err(_) => return Err(()),
        }
    }
    Ok(())
}

/// The role as [`take`] checked it.
pub struct RealRole {
    sock: OwnedFd,
    pid: u32,
    uid: u32,
    tty: Option<SavedTty>,
    proc: PathBuf,
}

/// What [`take`] found.
pub enum Taken {
    /// The checks passed: the role is used for the review.
    Role(RealRole),
    /// A check failed; every process of [`SETUP_USER`] was stopped and
    /// the terminal put back. The root screen is shown in line form.
    Fallback,
    /// A check failed and the role could not be stopped, or the
    /// terminal not put back: nothing is asked and nothing is written.
    Failed,
}

/// The checks of the module documentation on the duplicate `sock`:
/// the pid of the role when they pass. `creator` is the uid the pair
/// must have been made by (0; the tests' own uid in the tests).
fn checked(sock: &OwnedFd, proc: &Path, me: u32, uid: u32, creator: u32) -> Option<u32> {
    use rustix::fs::FileType;
    use rustix::net::{sockopt, AddressFamily, SocketType};
    let st = rustix::fs::fstat(sock).ok()?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Socket {
        return None;
    }
    if sockopt::get_socket_domain(sock).ok()? != AddressFamily::UNIX
        || sockopt::get_socket_type(sock).ok()? != SocketType::STREAM
    {
        return None;
    }
    let cred = sockopt::get_socket_peercred(sock).ok()?;
    if u32::try_from(cred.pid.as_raw_nonzero().get()).ok()? != me || cred.uid.as_raw() != creator {
        return None;
    }
    let child = only_child(proc, me)?;
    let status = std::fs::read_to_string(proc.join(child.to_string()).join("status")).ok()?;
    if status_uids(&status)? != [uid; 4] {
        return None;
    }
    let exe = std::fs::read_link(proc.join(child.to_string()).join("exe")).ok()?;
    if exe != Path::new(DRAW_PROGRAM) {
        return None;
    }
    (count_uid(proc, uid).ok()? == 1).then_some(child)
}

/// Take the role's socket, inherited as descriptor `n` (see the module
/// documentation). Call once, as root, after fd 3 was read.
pub fn take(n: u32) -> Taken {
    let proc = PathBuf::from("/proc");
    let passwd = std::fs::File::open("/etc/passwd").ok().and_then(|f| {
        use std::io::Read;
        let mut s = String::new();
        f.take(PASSWD_MAX).read_to_string(&mut s).ok().map(|_| s)
    });
    let Some(uid) = passwd.as_deref().and_then(|p| passwd_uid(p, SETUP_USER)) else {
        return Taken::Failed;
    };
    let me = rustix::process::getpid();
    let me_raw = u32::try_from(me.as_raw_nonzero().get()).unwrap_or(0);
    let tty = SavedTty::open();
    let sock = i32::try_from(n).ok().and_then(|raw| {
        let own = rustix::process::pidfd_open(me, rustix::process::PidfdFlags::empty()).ok()?;
        rustix::process::pidfd_getfd(&own, raw, rustix::process::PidfdGetfdFlags::empty()).ok()
    });
    let pid = match (&sock, &tty) {
        (Some(s), Some(t)) if t.termios.is_some() => checked(s, &proc, me_raw, uid, 0),
        _ => None,
    };
    match (sock, tty, pid) {
        (Some(sock), Some(tty), Some(pid)) => Taken::Role(RealRole {
            sock,
            pid,
            uid,
            tty: Some(tty),
            proc,
        }),
        (sock, tty, _) => {
            if let Some(s) = sock.as_ref() {
                let _ = rustix::net::shutdown(s, rustix::net::Shutdown::ReadWrite);
            }
            let stopped = stop_uid(&proc, uid, None);
            let restored = tty.as_ref().map_or(Err(()), SavedTty::restore);
            match (stopped, restored) {
                (Ok(()), Ok(())) => Taken::Fallback,
                _ => Taken::Failed,
            }
        }
    }
}

/// Wait until `fd` is ready for `flags` or `deadline` passed.
fn ready(
    fd: std::os::fd::BorrowedFd<'_>,
    flags: PollFlags,
    deadline: Instant,
) -> Result<(), ReadEnd> {
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(ReadEnd::Timeout);
        }
        let ms = i32::try_from(left.as_millis().max(1)).unwrap_or(i32::MAX);
        let mut fds = [PollFd::new(&fd, flags)];
        match poll(&mut fds, ms) {
            Ok(0) => return Err(ReadEnd::Timeout),
            Ok(_) => return Ok(()),
            Err(Errno::INTR) => {}
            Err(_) => return Err(ReadEnd::Closed),
        }
    }
}

impl DrawRole for RealRole {
    fn send(&mut self, mut bytes: &[u8], deadline: Instant) -> Result<(), ()> {
        let flags = SendFlags::DONTWAIT | SendFlags::NOSIGNAL;
        while !bytes.is_empty() {
            ready(self.sock.as_fd(), PollFlags::OUT, deadline).map_err(|_| ())?;
            match rustix::net::send(&self.sock, bytes, flags) {
                Ok(0) => return Err(()),
                Ok(n) => bytes = &bytes[n.min(bytes.len())..],
                Err(Errno::INTR | Errno::AGAIN) => {}
                Err(_) => return Err(()),
            }
        }
        Ok(())
    }

    fn read_exact(&mut self, buf: &mut [u8], deadline: Instant) -> Result<(), ReadEnd> {
        let mut at = 0;
        while at < buf.len() {
            ready(self.sock.as_fd(), PollFlags::IN, deadline)?;
            match rustix::net::recv(&self.sock, &mut buf[at..], RecvFlags::DONTWAIT) {
                Ok(0) => return Err(ReadEnd::Closed),
                Ok(n) => at += n.min(buf.len() - at),
                Err(Errno::INTR | Errno::AGAIN) => {}
                Err(_) => return Err(ReadEnd::Closed),
            }
        }
        Ok(())
    }

    fn stop(&mut self) -> Result<(), ()> {
        let stopped = stop_uid(&self.proc, self.uid, Some(self.pid));
        let _ = rustix::net::shutdown(&self.sock, rustix::net::Shutdown::ReadWrite);
        let restored = self.tty.as_ref().map_or(Err(()), SavedTty::restore);
        stopped.and(restored)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use rustix::net::{socketpair, AddressFamily, SocketFlags, SocketType};

    const SETUP_UID: u32 = 4242;
    const ROLE: u32 = 777_001;

    fn me() -> u32 {
        u32::try_from(rustix::process::getpid().as_raw_nonzero().get()).unwrap()
    }

    fn my_uid() -> u32 {
        rustix::process::geteuid().as_raw()
    }

    /// A `/proc` of its own: each process with its parent, its four user
    /// ids and its program.
    struct FakeProc(PathBuf);

    impl FakeProc {
        fn new(name: &str) -> FakeProc {
            let dir = std::env::temp_dir()
                .join(format!("pezate-draw-role-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            FakeProc(dir)
        }

        fn add(&self, pid: u32, ppid: u32, uid: [u32; 4], exe: &str) {
            let d = self.0.join(pid.to_string());
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(
                d.join("status"),
                format!(
                    "Name:\tx\nPPid:\t{ppid}\nUid:\t{}\t{}\t{}\t{}\n",
                    uid[0], uid[1], uid[2], uid[3]
                ),
            )
            .unwrap();
            std::os::unix::fs::symlink(exe, d.join("exe")).unwrap();
        }

        /// The role alone, as the launcher leaves it.
        fn role_alone(name: &str) -> FakeProc {
            let p = FakeProc::new(name);
            p.add(1, 0, [0; 4], "/sbin/init");
            p.add(ROLE, me(), [SETUP_UID; 4], DRAW_PROGRAM);
            p
        }
    }

    impl Drop for FakeProc {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn pair(kind: SocketType) -> (OwnedFd, OwnedFd) {
        socketpair(AddressFamily::UNIX, kind, SocketFlags::CLOEXEC, None).unwrap()
    }

    #[test]
    fn the_fd_argument_is_a_number_above_2() {
        assert_eq!(fd_number("10"), Some(10));
        assert_eq!(fd_number("3"), Some(3));
        for bad in [
            "",
            "0",
            "1",
            "2",
            "-5",
            "+5",
            " 5",
            "5 ",
            "1e3",
            "1234567890",
            "x",
        ] {
            assert_eq!(fd_number(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn the_setup_user_is_found_once_and_not_root() {
        let one = "root:x:0:0::/root:/bin/sh\npezate-setup:x:991:991::/:/usr/sbin/nologin\n";
        assert_eq!(passwd_uid(one, SETUP_USER), Some(991));
        let twice = format!("{one}pezate-setup:x:992:992::/:/usr/sbin/nologin\n");
        assert_eq!(passwd_uid(&twice, SETUP_USER), None);
        assert_eq!(
            passwd_uid("pezate-setup:x:0:0::/:/bin/sh\n", SETUP_USER),
            None
        );
        assert_eq!(passwd_uid("root:x:0:0::/root:/bin/sh\n", SETUP_USER), None);
        assert_eq!(
            passwd_uid("pezate-setup:x:abc:1::/:/bin/sh\n", SETUP_USER),
            None
        );
    }

    #[test]
    fn a_stream_pair_of_this_process_with_the_role_alone_passes() {
        let p = FakeProc::role_alone("pass");
        let (a, _b) = pair(SocketType::STREAM);
        assert_eq!(checked(&a, &p.0, me(), SETUP_UID, my_uid()), Some(ROLE));
    }

    #[test]
    fn a_wrong_socket_is_refused() {
        let p = FakeProc::role_alone("socket");
        // Not made by root (in the tests: not by this uid).
        let (a, _b) = pair(SocketType::STREAM);
        assert_eq!(checked(&a, &p.0, me(), SETUP_UID, my_uid() + 1), None);
        // Made by another process: the pid in SO_PEERCRED is not this one.
        assert_eq!(checked(&a, &p.0, me() + 1, SETUP_UID, my_uid()), None);
        // Not a stream.
        let (d, _e) = pair(SocketType::DGRAM);
        assert_eq!(checked(&d, &p.0, me(), SETUP_UID, my_uid()), None);
        let (s, _t) = pair(SocketType::SEQPACKET);
        assert_eq!(checked(&s, &p.0, me(), SETUP_UID, my_uid()), None);
        // Not a socket.
        let f = OwnedFd::from(std::fs::File::open(p.0.join("1/status")).unwrap());
        assert_eq!(checked(&f, &p.0, me(), SETUP_UID, my_uid()), None);
        // Not AF_UNIX.
        let inet = rustix::net::socket(AddressFamily::INET, SocketType::STREAM, None).unwrap();
        assert_eq!(checked(&inet, &p.0, me(), SETUP_UID, my_uid()), None);
    }

    #[test]
    fn a_role_that_is_not_the_one_started_is_refused() {
        let (a, _b) = pair(SocketType::STREAM);
        type Case<'a> = (&'a str, &'a dyn Fn(&FakeProc));
        let cases: [Case<'_>; 6] = [
            ("another program", &|p| {
                p.add(ROLE, me(), [SETUP_UID; 4], "/bin/sh")
            }),
            ("root", &|p| p.add(ROLE, me(), [0; 4], DRAW_PROGRAM)),
            ("one id another", &|p| {
                p.add(
                    ROLE,
                    me(),
                    [SETUP_UID, SETUP_UID, 0, SETUP_UID],
                    DRAW_PROGRAM,
                )
            }),
            ("another user", &|p| {
                p.add(ROLE, me(), [SETUP_UID + 1; 4], DRAW_PROGRAM)
            }),
            ("two children", &|p| {
                p.add(ROLE, me(), [SETUP_UID; 4], DRAW_PROGRAM);
                p.add(ROLE + 1, me(), [5000; 4], "/bin/sh");
            }),
            ("another process of the user", &|p| {
                p.add(ROLE, me(), [SETUP_UID; 4], DRAW_PROGRAM);
                p.add(ROLE + 1, 1, [SETUP_UID; 4], DRAW_PROGRAM);
            }),
        ];
        for (i, (name, setup)) in cases.iter().enumerate() {
            let p = FakeProc::new(&format!("case{i}"));
            p.add(1, 0, [0; 4], "/sbin/init");
            setup(&p);
            assert_eq!(checked(&a, &p.0, me(), SETUP_UID, my_uid()), None, "{name}");
        }
        // No child at all.
        let p = FakeProc::new("nochild");
        p.add(1, 0, [0; 4], "/sbin/init");
        assert_eq!(checked(&a, &p.0, me(), SETUP_UID, my_uid()), None);
    }

    #[test]
    fn a_process_whose_status_cannot_be_read_counts() {
        let p = FakeProc::new("count");
        p.add(1, 0, [0; 4], "/sbin/init");
        p.add(50, 1, [SETUP_UID; 4], "/x");
        p.add(51, 1, [SETUP_UID, 1, 1, 1], "/x");
        // A directory without a status file: read fails (not "gone").
        std::fs::create_dir_all(p.0.join("52")).unwrap();
        std::fs::create_dir_all(p.0.join("52/status")).unwrap();
        assert_eq!(count_uid(&p.0, SETUP_UID), Ok(3));
        assert_eq!(count_uid(&p.0, 12345), Ok(1));
    }

    fn role_on(sock: OwnedFd) -> RealRole {
        RealRole {
            sock,
            pid: 0,
            uid: 0,
            tty: None,
            proc: PathBuf::from("/nonexistent"),
        }
    }

    #[test]
    fn send_gives_up_at_its_deadline_when_the_role_reads_nothing() {
        let (a, _b) = pair(SocketType::STREAM);
        let mut role = role_on(a);
        // Far more than a socket buffer holds.
        let bytes = vec![0u8; 64 * 1024 * 1024];
        let start = Instant::now();
        let r = role.send(&bytes, start + Duration::from_millis(300));
        assert_eq!(r, Err(()));
        let took = start.elapsed();
        assert!(took >= Duration::from_millis(250), "{took:?}");
        assert!(took < Duration::from_secs(10), "{took:?}");
    }

    #[test]
    fn send_to_a_closed_role_fails_without_a_signal() {
        let (a, b) = pair(SocketType::STREAM);
        drop(b);
        let mut role = role_on(a);
        let r = role.send(b"REVW", Instant::now() + Duration::from_secs(5));
        assert_eq!(r, Err(()));
    }

    #[test]
    fn a_read_ends_at_its_deadline_or_at_the_end_of_the_stream() {
        let (a, b) = pair(SocketType::STREAM);
        let mut role = role_on(a);
        let mut buf = [0u8; 8];
        let start = Instant::now();
        let r = role.read_exact(&mut buf, start + Duration::from_millis(200));
        assert_eq!(r, Err(ReadEnd::Timeout));
        assert!(start.elapsed() >= Duration::from_millis(150));
        // Half a header, then the end.
        rustix::io::write(&b, b"CNFM").unwrap();
        drop(b);
        let r = role.read_exact(&mut buf, Instant::now() + Duration::from_secs(5));
        assert_eq!(r, Err(ReadEnd::Closed));
        // Whole bytes are read whole.
        let (a, b) = pair(SocketType::STREAM);
        let mut role = role_on(a);
        rustix::io::write(&b, b"CNFM").unwrap();
        rustix::io::write(&b, &[0, 0, 0, 1]).unwrap();
        role.read_exact(&mut buf, Instant::now() + Duration::from_secs(5))
            .unwrap();
        assert_eq!(&buf, b"CNFM\0\0\0\x01");
    }

    #[test]
    fn stopping_the_role_of_root_s_own_uid_is_refused() {
        assert_eq!(stop_uid(Path::new("/nonexistent"), 0, None), Err(()));
    }

    /// After the first round, the role is signalled through its pidfd
    /// only: its raw pid, once reaped, may name another process.
    #[test]
    fn the_raw_pid_is_signalled_in_the_first_round_only() {
        assert_eq!(child_signal(0, true, false), ChildSignal::Pid);
        for round in 1..STOP_ROUNDS {
            assert_eq!(child_signal(round, true, false), ChildSignal::Nothing);
        }
        for round in 0..STOP_ROUNDS {
            assert_eq!(child_signal(round, true, true), ChildSignal::Pidfd);
            assert_eq!(child_signal(round, false, true), ChildSignal::Nothing);
            assert_eq!(child_signal(round, false, false), ChildSignal::Nothing);
        }
    }

    /// What a role left on the terminal (echo off, Enter not ending a
    /// line, upper case read as lower case, output dropped) is undone
    /// before root asks; the bits it did not touch stay.
    #[test]
    fn the_terminal_is_put_back_in_a_known_good_form() {
        let input = InputModes::IXON | InputModes::IUCLC | InputModes::IGNCR | InputModes::INLCR;
        let output = OutputModes::OLCUC | OutputModes::OCRNL;
        let local = LocalModes::FLUSHO | LocalModes::XCASE;
        let (i, o, l) = known_good_modes(input, output, local);
        assert!(i.contains(InputModes::ICRNL | InputModes::IXON));
        assert!(!i.intersects(InputModes::IUCLC | InputModes::IGNCR | InputModes::INLCR));
        assert!(o.contains(OutputModes::OPOST | OutputModes::ONLCR));
        assert!(!o.intersects(OutputModes::OLCUC | OutputModes::OCRNL));
        assert!(l.contains(
            LocalModes::ICANON | LocalModes::ECHO | LocalModes::ECHOE | LocalModes::ISIG
        ));
        assert!(!l.intersects(LocalModes::FLUSHO | LocalModes::XCASE));
        // A form already good is kept as it is.
        let good = known_good_modes(i, o, l);
        assert_eq!(good, (i, o, l));
        // No special character is a letter: `y`, `Y`, `n` reach root's
        // question as typed.
        for (_, v) in KNOWN_GOOD_CODES {
            assert!(!v.is_ascii_alphanumeric(), "{v}");
        }
        assert_eq!(known_good_erase(b'y'), 0x7f);
        assert_eq!(known_good_erase(0x08), 0x08);
        assert_eq!(known_good_erase(0x7f), 0x7f);
    }

    #[test]
    fn the_copies_are_the_launcher_s() {
        assert_eq!(TERMINAL_RESET, pezate_setup_root::TERMINAL_RESET);
        assert_eq!(SETUP_USER, pezate_setup_root::SETUP_USER);
        assert_eq!(DRAW_PROGRAM, pezate_setup_root::Paths::production().draw);
        assert_eq!(STOP_ROUNDS, pezate_setup_root::STOP_ROUNDS);
        assert_eq!(REAP_TIMEOUT, pezate_setup_root::REAP_TIMEOUT);
        assert_eq!(
            super::super::DRAW_FALLBACK_LINE,
            pezate_setup_root::draw::FALLBACK_LINE
        );
    }
}

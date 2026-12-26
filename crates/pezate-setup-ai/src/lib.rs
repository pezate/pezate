// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `pezate-setup-ai`: the AI part of the first-time setup.
//!
//! `pezate-setup-root` starts it as `/usr/libexec/pezate/pezate-setup-ai`
//! through its helper `pezate-setup-lower`, lowered to the system user
//! `pezate-setup`, with no argv, the environment `PATH` only, fd 0 and
//! fd 1 its end of the socket pair to the front, and fd 2 `/dev/null`.
//! It has no terminal. It:
//!
//! 0. first of all sets `PR_SET_DUMPABLE` to 0 (execve(2) set it back to
//!    1; the launcher waits for `/proc` to show it before it goes on) and
//!    `RLIMIT_CORE` to 0, and checks that fd 0 is a socket and fd 1 the
//!    same socket ([`harden`]);
//! 1. refuses any argument ([`ARGV_UNEXPECTED`]) and an environment with
//!    any variable but `PATH` ([`ENV_UNEXPECTED`]): OpenSSL reads some
//!    variables itself;
//! 2. reads the request from the front ([`pipe`]): the endpoint and model
//!    the person chose, the language, the key and the facts the person
//!    agreed to send, then end of file, within its deadlines
//!    ([`RequestReader`]). All of it is checked before anything is sent;
//! 3. asks the model for a proposal ([`call`]), with the fixed, public
//!    system prompt ([`prompt::SYSTEM_PROMPT`]) and the facts in a data
//!    block of the user message, at most [`call::MAX_CALLS`] exchanges
//!    within [`call::TOTAL`]: one more for a transport failure before
//!    anything was sent, or for an answer not in the proposal's form
//!    (the same request again, after telling the front,
//!    [`pipe::RETRY`]);
//! 4. reads the answer strictly (`pezate_setup_proposal::read`) and
//!    returns to the front either the accepted proposal or a fixed
//!    refusal code, then exits.
//!
//! It writes no file, logs nothing (stderr is `/dev/null`, and it writes
//! nothing there either), never puts the key into any output or refusal,
//! and links no executor, IPC, configuration writer or root crate. Every
//! refusal is a fixed code ([`pipe::Refusal`]).
//!
//! Behaviour taken from the manual pages only: prctl(2)
//! (`PR_SET_DUMPABLE`), execve(2), getrlimit(2), fstat(2), unix(7).

use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::os::fd::BorrowedFd;

use pezate_config::ai::Endpoint;

pub mod call;
// The HTTPS client shared with the notifier, the fetcher and the
// planner: one file, compiled into each crate that uses it, whose only
// bypass (the test addresses and CA) is `#[cfg(test)]`.
#[path = "../../pezate-notify/src/https.rs"]
pub mod https;
pub mod net;
pub mod pipe;
pub mod prompt;
pub mod secret;

use call::{Clock, Transport};
use pipe::Refusal;

/// The program was given an argument (the launcher gives none).
pub const ARGV_UNEXPECTED: &str = "setup_ai_argv_unexpected";
/// The environment holds a variable other than `PATH`.
pub const ENV_UNEXPECTED: &str = "setup_ai_env_unexpected";
/// `PR_SET_DUMPABLE` or `RLIMIT_CORE` could not be set.
pub const HARDEN_FAILED: &str = "setup_ai_harden_failed";
/// fd 0 is not a socket, or fd 1 is not the same socket (the launcher
/// gives one end of a socket pair as both, never a terminal or a file).
pub const NOT_SOCKET: &str = "setup_ai_not_socket";

/// How the run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// The proposal was written to the front.
    Proposed,
    /// The refusal was written to the front.
    Refused(Refusal),
    /// The answer could not be written.
    Unwritable,
}

impl End {
    /// The exit status: 0, 1 or 2.
    pub fn status(self) -> u8 {
        match self {
            End::Proposed => 0,
            End::Refused(_) => 1,
            End::Unwritable => 2,
        }
    }
}

/// Step 0: not dumpable, no core file, fd 0 a socket and fd 1 the same
/// socket.
pub fn harden() -> Result<(), Refusal> {
    use rustix::process::{set_dumpable_behavior, setrlimit, DumpableBehavior, Resource, Rlimit};
    set_dumpable_behavior(DumpableBehavior::NotDumpable)
        .map_err(|_| Refusal::code(HARDEN_FAILED))?;
    setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )
    .map_err(|_| Refusal::code(HARDEN_FAILED))?;
    let not = |_| Refusal::code(NOT_SOCKET);
    let a = rustix::fs::fstat(io::stdin()).map_err(not)?;
    let b = rustix::fs::fstat(io::stdout()).map_err(not)?;
    let socket = |st: &rustix::fs::Stat| {
        rustix::fs::FileType::from_raw_mode(st.st_mode) == rustix::fs::FileType::Socket
    };
    if !socket(&a) || !socket(&b) || a.st_dev != b.st_dev || a.st_ino != b.st_ino {
        return Err(Refusal::code(NOT_SOCKET));
    }
    Ok(())
}

/// Whether the environment's names are `PATH` at most. Only the names
/// are looked at.
pub fn env_ok(names: &[OsString]) -> bool {
    names.iter().all(|n| n == "PATH")
}

/// Write the answer and say how the run ended.
pub fn finish<W: Write>(output: &mut W, answer: Result<&[u8], Refusal>) -> End {
    match pipe::write_answer(output, answer) {
        Err(_) => End::Unwritable,
        Ok(()) => match answer {
            Ok(_) => End::Proposed,
            Err(r) => End::Refused(r),
        },
    }
}

/// Makes the transport to a checked endpoint, or says why not.
pub type Connect<'a> = dyn FnMut(&Endpoint) -> Result<Box<dyn Transport>, &'static str> + 'a;

/// Steps 1 to 4. `args` are the arguments after `argv[0]` (there must be
/// none); `env_names` are the names of the process environment;
/// `connect` makes the transport to the checked endpoint
/// ([`net::Https::new`] outside the tests).
pub fn run<R: Read, W: Write>(
    input: &mut R,
    output: &mut W,
    args: &[OsString],
    env_names: &[OsString],
    connect: &mut Connect<'_>,
    clock: &mut dyn Clock,
) -> End {
    if !args.is_empty() {
        return finish(output, Err(Refusal::code(ARGV_UNEXPECTED)));
    }
    if !env_ok(env_names) {
        return finish(output, Err(Refusal::code(ENV_UNEXPECTED)));
    }
    let req = match pipe::read_request(input) {
        Ok(r) => r,
        Err(r) => return finish(output, Err(r)),
    };
    let mut t = match connect(&req.endpoint) {
        Ok(t) => t,
        Err(code) => return finish(output, Err(Refusal::code(code))),
    };
    // The front is told before the format retry. A notice that cannot
    // be written changes nothing here: the answer that follows cannot be
    // written either.
    let mut retrying = || {
        let _ = pipe::write_frame(output, pipe::RETRY, b"");
    };
    let mut answer = call::ask(&req, t.as_mut(), clock, &mut retrying);
    drop(req);
    let end = finish(output, answer.as_deref().map_err(|r| *r));
    if let Ok(a) = answer.as_mut() {
        secret::wipe(a);
    }
    end
}

/// fd 1 written with no buffer in this process.
#[derive(Debug)]
pub struct FdIo<'a>(pub BorrowedFd<'a>);

/// fd 0 read with no buffer in this process (so no copy of the key is
/// left in a library's buffer) and with the request's deadlines: the
/// first byte by `first_by`, everything after it within `rest` of that
/// byte. A passed deadline is [`io::ErrorKind::TimedOut`]
/// (`setup_ai_request_timeout`).
#[derive(Debug)]
pub struct RequestReader<'a> {
    fd: BorrowedFd<'a>,
    first_by: std::time::Instant,
    rest: std::time::Duration,
    by: Option<std::time::Instant>,
}

impl<'a> RequestReader<'a> {
    /// A reader of `fd` whose first byte must come by `first_by`.
    pub fn new(
        fd: BorrowedFd<'a>,
        first_by: std::time::Instant,
        rest: std::time::Duration,
    ) -> Self {
        RequestReader {
            fd,
            first_by,
            rest,
            by: None,
        }
    }
}

impl Read for RequestReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        use rustix::event::{poll, PollFd, PollFlags};
        let by = self.by.unwrap_or(self.first_by);
        loop {
            let left = by.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            // poll(2) takes milliseconds; round up so it never spins.
            let ms = i32::try_from(left.as_millis().saturating_add(1)).unwrap_or(i32::MAX);
            let mut fds = [PollFd::new(&self.fd, PollFlags::IN)];
            match poll(&mut fds, ms) {
                Ok(0) => continue,
                Ok(_) => break,
                Err(rustix::io::Errno::INTR) => continue,
                Err(e) => return Err(e.into()),
            }
        }
        let n = rustix::io::read(self.fd, buf).map_err(io::Error::from)?;
        if n > 0 && self.by.is_none() {
            self.by = Some(std::time::Instant::now() + self.rest);
        }
        Ok(n)
    }
}

impl Write for FdIo<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        rustix::io::write(self.0, buf).map_err(io::Error::from)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests;

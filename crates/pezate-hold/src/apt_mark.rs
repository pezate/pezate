// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Starting `apt-mark`, the one program the helper runs.
//!
//! Written from apt-mark(8) (APT 2.8.4) and dpkg(1) (dpkg 1.22.6) only:
//! apt-mark(8) documents `hold` ("mark a package as held back, which will
//! prevent the package from being automatically installed, upgraded or
//! removed") and `unhold` ("remove a previously set hold"), and dpkg(1)
//! that the selection state, `hold` among them, is kept in
//! `/var/lib/dpkg/status`. No source of apt or dpkg was read. What
//! apt-mark writes besides the status and what is left after it is killed
//! are not documented there; the helper does not rely on any of it: it
//! reads the status again after each call and requires the change to be
//! exactly the one name.
//!
//! Observed on a test VM (not documented in those pages): apt-mark starts
//! `dpkg --set-selections` as a child to change a selection, and it takes
//! dpkg's two locks, `/var/lib/dpkg/lock-frontend` and
//! `/var/lib/dpkg/lock`. When another program holds them (an unattended
//! upgrade, say), apt-mark fails at once, within one to three seconds,
//! without waiting for them. So the helper looks at both locks itself
//! just before it leaves the copy of the approval ([`crate::dpkg_lock`],
//! `dpkg_busy`).
//!
//! The call is exactly `/usr/bin/apt-mark hold -- <name>` or
//! `/usr/bin/apt-mark unhold -- <name>`: an absolute path, three
//! arguments, no `-o`, `-c` or `-f`. A name passed the Debian name rule,
//! so it never starts with `-`; the `--` before it is a second guard, so
//! that the name is never read as an option even if that check changes.
//! Neither apt-mark(8) nor apt.conf(5) (which describes the command line
//! parser shared by the APT tools) mentions `--`; it is relied on as the
//! general end-of-options convention (POSIX Utility Syntax Guideline 10).
//! Observed with APT 2.8.4 (not documented): `apt-mark showhold --version`
//! prints the version, `apt-mark showhold -- --version` takes `--version`
//! as a package name and prints nothing. It is run directly (no shell), with an empty
//! environment except `PATH=/usr/sbin:/usr/bin` and `LANG=C`, stdin from
//! `/dev/null` and the working directory `/`. Only the exit status is
//! used; stdout and stderr are read to the end so that the program never
//! blocks on a full pipe, at most [`Limits::max_output`] bytes of each are
//! hashed, and all of it is dropped.
//!
//! After [`Limits::timeout`] the program is sent SIGTERM; after
//! [`Limits::grace`] more, SIGKILL. Either way the call is a time-out
//! (`ErrorKind::TimedOut`).

use std::io::{ErrorKind, Read};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// The program.
pub const APT_MARK: &str = "/usr/bin/apt-mark";
/// `PATH` given to it.
pub const CHILD_PATH: &str = "/usr/sbin:/usr/bin";
/// The whole environment it gets.
pub const CHILD_ENV: &[(&str, &str)] = &[("PATH", CHILD_PATH), ("LANG", "C")];

/// Bounds on one call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Longest wait before SIGTERM.
    pub timeout: Duration,
    /// Longest wait after SIGTERM before SIGKILL.
    pub grace: Duration,
    /// Most bytes of stdout, and of stderr, hashed.
    pub max_output: usize,
}

/// The production bounds: 60 seconds, then 5, and 64 KiB.
pub const LIMITS: Limits = Limits {
    timeout: Duration::from_secs(60),
    grace: Duration::from_secs(5),
    max_output: 64 * 1024,
};

/// What one call gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOutput {
    /// The exit status; `None` if ended by a signal.
    pub status: Option<i32>,
    /// [`pezate_plan_model::hash_bytes`] of the start of stdout, a NUL
    /// byte and the start of stderr.
    pub output_hash: String,
}

/// Runs a program.
pub trait Runner {
    /// Run `program` with `args` and exactly the environment `env`,
    /// within `limits`. A time-out is `ErrorKind::TimedOut`.
    fn run(
        &mut self,
        program: &str,
        args: &[String],
        env: &[(&str, &str)],
        limits: Limits,
    ) -> std::io::Result<RunOutput>;
}

/// The real runner: [`std::process::Command`], no shell.
#[derive(Debug, Default)]
pub struct CommandRunner;

fn reader<R: Read + Send + 'static>(
    pipe: Option<R>,
    cap: usize,
) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut kept = Vec::new();
        let Some(mut p) = pipe else {
            return kept;
        };
        let mut buf = [0u8; 8192];
        loop {
            match p.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let room = cap.saturating_sub(kept.len());
                    kept.extend_from_slice(buf.get(..n.min(room)).unwrap_or(&[]));
                }
            }
        }
        kept
    })
}

/// Wait for `child` until `deadline`; `None` if it is still running.
fn wait_until(
    child: &mut Child,
    deadline: Instant,
) -> std::io::Result<Option<std::process::ExitStatus>> {
    loop {
        if let Some(st) = child.try_wait()? {
            return Ok(Some(st));
        }
        if Instant::now() >= deadline {
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

impl Runner for CommandRunner {
    fn run(
        &mut self,
        program: &str,
        args: &[String],
        env: &[(&str, &str)],
        limits: Limits,
    ) -> std::io::Result<RunOutput> {
        let mut child = Command::new(program)
            .args(args)
            .env_clear()
            .envs(env.iter().copied())
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let out = reader(child.stdout.take(), limits.max_output);
        let err = reader(child.stderr.take(), limits.max_output);
        let status = match wait_until(&mut child, Instant::now() + limits.timeout)? {
            Some(st) => st,
            None => {
                let pid = rustix::process::Pid::from_child(&child);
                let _ = rustix::process::kill_process(pid, rustix::process::Signal::Term);
                if wait_until(&mut child, Instant::now() + limits.grace)?.is_none() {
                    // SIGKILL.
                    let _ = child.kill();
                    let _ = child.wait();
                }
                // The readers are left to end on their own: a process the
                // program started may still hold the pipes open.
                drop((out, err));
                return Err(ErrorKind::TimedOut.into());
            }
        };
        let stdout = out.join().map_err(|_| std::io::Error::other("reader"))?;
        let stderr = err.join().map_err(|_| std::io::Error::other("reader"))?;
        let mut both = stdout;
        both.push(0);
        both.extend_from_slice(&stderr);
        Ok(RunOutput {
            status: status.code(),
            output_hash: pezate_plan_model::hash_bytes(&both),
        })
    }
}

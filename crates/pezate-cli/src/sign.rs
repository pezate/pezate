// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Signing with the human's SSH key, through `ssh-keygen -Y sign`.
//!
//! The private key never passes through pezate: `ssh-keygen` reads it and
//! asks for its passphrase on the terminal itself. pezate never reads the
//! key file or the passphrase.
//!
//! ssh-agent is not used: every `ssh-keygen` started here runs without
//! the variables of [`AGENT_VARS`], so a key that an agent holds is not
//! used without its passphrase being typed.
//!
//! A wrong passphrase is asked for again, by running `ssh-keygen` again
//! with the same bytes, up to three runs in all
//! ([`pezate_approval::signing`]). For that the standard error of a
//! signing run is read from a pipe (at most 8 KiB are kept) and compared
//! with one fixed line. That of a run followed by another is dropped;
//! that of the run that ends the signing is shown once on this command's
//! standard error, after the line "ssh-keygen said:", with control
//! characters replaced. It is never logged or put in the error.
//!
//! Before a key is used, [`require_passphrase`] asks `ssh-keygen` whether
//! the key opens with an empty passphrase, and refuses it if so. Written
//! from the ssh-keygen(1) manual page only (`-y`, `-P`, `-f`, `-Y sign`),
//! not from its source.
//!
//! Before a person is asked to sign, [`require_terminal`] looks whether
//! the terminal `ssh-keygen` asks on, [`TERMINAL`], can be opened, and
//! refuses with [`NO_TERMINAL`] when it cannot: `ssh-keygen` would then
//! look for the passphrase on its standard input, which holds the record
//! to sign, and fail with words about a wrong passphrase.

use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use pezate_approval::signing::{self, Attempt};

use crate::{stop, Stop};

/// The variables removed from the environment of every `ssh-keygen`
/// started here: the agent's socket (a key held by an agent would sign
/// without the passphrase being typed), the askpass program and its
/// switch, and the displays an askpass program would use.
pub const AGENT_VARS: [&str; 5] = [
    "SSH_AUTH_SOCK",
    "SSH_ASKPASS",
    "SSH_ASKPASS_REQUIRE",
    "DISPLAY",
    "WAYLAND_DISPLAY",
];

/// The refusal of a key that opens with an empty passphrase.
pub const NO_PASSPHRASE: &str = "approval_key_no_passphrase";

/// The refusal of a login without a terminal that can be opened.
pub const NO_TERMINAL: &str = "approval_key_no_terminal";

/// The controlling terminal of the process, where `ssh-keygen` asks for
/// the passphrase (tty(4): opening it fails when the process has none).
pub const TERMINAL: &str = "/dev/tty";

/// Refuse with [`NO_TERMINAL`] when [`TERMINAL`] cannot be opened for
/// reading and writing.
///
/// Standard input can be a terminal in a session that has no controlling
/// terminal. `ssh-keygen -Y sign` then cannot ask for the passphrase on
/// the terminal, and its standard input is the record to sign, not the
/// person. The terminal is opened and closed at once: nothing is read
/// from it or written to it. Written from ssh-keygen(1) and tty(4) only.
pub fn require_terminal() -> Result<(), Stop> {
    require_terminal_at(Path::new(TERMINAL))
}

/// [`require_terminal`] with the terminal at `path`. Tests give a path
/// of their own here and never open [`TERMINAL`].
pub fn require_terminal_at(path: &Path) -> Result<(), Stop> {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map(drop)
        .map_err(|_| stop(NO_TERMINAL))
}

/// How long [`require_passphrase`] waits for `ssh-keygen`.
pub const PASSPHRASE_TIMEOUT: Duration = Duration::from_secs(10);

/// How often the child is looked at while waiting.
const POLL: Duration = Duration::from_millis(20);

/// The command of [`require_passphrase`]: `<program> -y -P '' -f <key>`,
/// without a shell, standard input, output and error on `/dev/null`, the
/// variables of [`AGENT_VARS`] removed, in a process group of its own.
///
/// `-y` reads the private key and prints its public key; `-P` gives the
/// passphrase, here always the empty one, so `ssh-keygen` never asks and
/// a real passphrase never goes on a command line (where
/// `/proc/<pid>/cmdline` would show it).
///
/// The child is not made a session leader (setsid(2) between fork and
/// exec needs unsafe code, which this workspace forbids). Its own process
/// group is not the terminal's foreground group, so a read from the
/// terminal would stop it rather than take typed input, and the timeout
/// kills the whole group.
pub(crate) fn passphrase_command(program: &str, key: &Path) -> Command {
    let mut c = Command::new(program);
    c.args(["-y", "-P", "", "-f"])
        .arg(key)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for v in AGENT_VARS {
        c.env_remove(v);
    }
    std::os::unix::process::CommandExt::process_group(&mut c, 0);
    c
}

/// Refuse the key at `key` when it has no passphrase: run
/// [`passphrase_command`] as the caller and wait at most
/// [`PASSPHRASE_TIMEOUT`].
///
/// Exit status 0 means the key opened with the empty passphrase:
/// [`NO_PASSPHRASE`]. Any other end means the key has a passphrase, or
/// cannot be opened without one (a missing file, a public key whose
/// private half is elsewhere); the signing that follows asks for the
/// passphrase, or fails. What `ssh-keygen` prints is never read: its
/// words differ between versions. `ssh_keygen_not_found` when the
/// program cannot be started; `ssh_keygen_failed` when it does not end
/// in time (its process group is killed first).
pub fn require_passphrase(program: &str, key: &Path) -> Result<(), Stop> {
    require_passphrase_within(program, key, PASSPHRASE_TIMEOUT)
}

/// [`require_passphrase`] with the wait `timeout`.
pub(crate) fn require_passphrase_within(
    program: &str,
    key: &Path,
    timeout: Duration,
) -> Result<(), Stop> {
    let mut child = passphrase_command(program, key)
        .spawn()
        .map_err(|_| stop("ssh_keygen_not_found"))?;
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(POLL),
            _ => {
                kill_group(&mut child);
                return Err(stop("ssh_keygen_failed"));
            }
        }
    };
    if status.code() == Some(0) {
        return Err(stop(NO_PASSPHRASE));
    }
    Ok(())
}

/// Kill `child` and every member of its process group (its pid, as it
/// was started with `process_group(0)`), then reap it.
fn kill_group(child: &mut std::process::Child) {
    if let Some(pid) = i32::try_from(child.id())
        .ok()
        .and_then(rustix::process::Pid::from_raw)
    {
        let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::Kill);
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Largest signature accepted back from ssh-keygen.
const MAX_SIG: usize = pezate_approval::MAX_SIGNATURE;

/// Sign an approval record `message` (namespace
/// [`pezate_approval::NAMESPACE`]) with the private key at `key`. The message goes on
/// standard input; the armoured signature comes back on standard output.
pub fn sign(program: &str, key: &Path, message: &[u8]) -> Result<Vec<u8>, Stop> {
    sign_in(program, pezate_approval::NAMESPACE, key, message)
}

/// Sign a manual rollback record (namespace
/// [`pezate_approval::ROLLBACK_NAMESPACE`]), as [`sign`] does.
pub fn sign_rollback(program: &str, key: &Path, message: &[u8]) -> Result<Vec<u8>, Stop> {
    sign_in(program, pezate_approval::ROLLBACK_NAMESPACE, key, message)
}

/// Sign a keep record (namespace [`pezate_approval::KEEP_NAMESPACE`]), as
/// [`sign`] does.
pub fn sign_keep(program: &str, key: &Path, message: &[u8]) -> Result<Vec<u8>, Stop> {
    sign_in(program, pezate_approval::KEEP_NAMESPACE, key, message)
}

/// The command of a signature in `namespace` with the key at `key`:
/// without a shell, the variables of [`AGENT_VARS`] removed, so that
/// `ssh-keygen` asks for the passphrase on the terminal every time.
///
/// Its standard error is a pipe, read to tell a wrong passphrase from
/// any other failure and shown only for the run that ends the signing,
/// with control characters replaced ([`pezate_approval::signing`]).
/// `ssh-keygen` asks for the passphrase on the controlling terminal, not
/// on its standard error.
pub(crate) fn sign_command(program: &str, namespace: &str, key: &Path) -> Command {
    let mut c = Command::new(program);
    c.args(["-q", "-Y", "sign", "-n", namespace])
        .args(["-O", "hashalg=sha512", "-f"])
        .arg(key)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for v in AGENT_VARS {
        c.env_remove(v);
    }
    c
}

/// Sign `message`, asking for the passphrase again after a wrong one:
/// [`sign_in_on`] with whether this command's standard input is a
/// terminal, and each text written to this command's standard error.
fn sign_in(program: &str, namespace: &str, key: &Path, message: &[u8]) -> Result<Vec<u8>, Stop> {
    let terminal = std::io::IsTerminal::is_terminal(&std::io::stdin());
    sign_in_on(program, namespace, key, message, terminal, &mut |line| {
        writeln!(std::io::stderr(), "{line}").is_ok()
    })
}

/// Sign `message` in `namespace` with the key at `key`: run
/// [`sign_command`] at most [`pezate_approval::signing::SIGN_ATTEMPTS`]
/// times, as [`pezate_approval::signing::sign_with_retries`] decides. It
/// is run again only after a wrong passphrase and only when `terminal`;
/// `say` shows the fixed line before each further run and, when the
/// signing ends on a run that exited with a status other than 0, what
/// that run wrote to its standard error
/// ([`pezate_approval::signing::said_text`]). Every run gets the same
/// `message`; nothing is asked or fetched again.
///
/// `ssh_keygen_not_found` when the program cannot be started;
/// `ssh_keygen_failed` for any other failure and after the last wrong
/// passphrase. What `ssh-keygen` wrote to its standard error goes to
/// `say` only: it is not logged or put in the error.
pub(crate) fn sign_in_on(
    program: &str,
    namespace: &str,
    key: &Path,
    message: &[u8],
    terminal: bool,
    say: &mut dyn FnMut(&str) -> bool,
) -> Result<Vec<u8>, Stop> {
    let mut not_found = false;
    let key_bytes = std::os::unix::ffi::OsStrExt::as_bytes(key.as_os_str());
    let signed = signing::sign_with_retries(
        key_bytes,
        terminal,
        &mut || match sign_once(program, namespace, key, message) {
            Some(a) => a,
            None => {
                not_found = true;
                Attempt::Stopped
            }
        },
        say,
    );
    match signed {
        Ok(sig) => Ok(sig),
        Err(_) if not_found => Err(stop("ssh_keygen_not_found")),
        Err(_) => Err(stop("ssh_keygen_failed")),
    }
}

/// One run of [`sign_command`] with `message` on its standard input.
/// `None` when the program cannot be started.
///
/// When `message` could not be written in full (`ssh-keygen` ended
/// before it read it all, as it may after a wrong passphrase), the run
/// is still waited for, and a status other than 0 is answered with its
/// standard error as for any run; a status of 0 is then
/// [`Attempt::Stopped`], as whatever it signed was not all of `message`.
///
/// Its standard error is read on a thread of its own while the message
/// is written and the signature read, so a run that writes much there
/// does not wait for this process. Of it at most
/// [`pezate_approval::signing::MAX_STDERR`] + 1 bytes are kept (one more
/// than the limit, so that too much is never taken for the one line of a
/// wrong passphrase); the rest is read and dropped. A standard error
/// that could not be read is [`Attempt::Stopped`].
fn sign_once(program: &str, namespace: &str, key: &Path, message: &[u8]) -> Option<Attempt> {
    let mut child = sign_command(program, namespace, key).spawn().ok()?;
    let reader = child
        .stderr
        .take()
        .map(|pipe| std::thread::spawn(move || read_capped(pipe, signing::MAX_STDERR + 1)));
    let wrote = match child.stdin.take() {
        Some(mut stdin) => stdin.write_all(message).is_ok(),
        None => false,
    };
    let out = child.wait_with_output();
    let stderr = reader.and_then(|r| r.join().ok()).flatten();
    let Ok(out) = out else {
        return Some(Attempt::Stopped);
    };
    Some(match out.status.code() {
        Some(0) if wrote && !out.stdout.is_empty() && out.stdout.len() <= MAX_SIG => {
            Attempt::Signed(out.stdout)
        }
        Some(0) | None => Attempt::Stopped,
        Some(code) => match stderr {
            Some(stderr) => Attempt::Exited { code, stderr },
            None => Attempt::Stopped,
        },
    })
}

/// The first `max` bytes of `pipe`; what follows them is read to the
/// end and dropped. `None` when a read failed.
fn read_capped(mut pipe: impl Read, max: usize) -> Option<Vec<u8>> {
    let mut kept = Vec::new();
    let limit = u64::try_from(max).unwrap_or(u64::MAX);
    (&mut pipe).take(limit).read_to_end(&mut kept).ok()?;
    std::io::copy(&mut pipe, &mut std::io::sink()).ok()?;
    Some(kept)
}

#[cfg(test)]
#[path = "sign_tests.rs"]
mod tests;

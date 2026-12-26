// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Asking again after a wrong passphrase, for every command that signs.
//!
//! The commands that sign (`pezate approve`, `pezate approve --dangerous`,
//! `pezate rollback`, `pezate keep` and `pezate-config-apply
//! --auto-policy`) start `ssh-keygen -Y sign` themselves, each in its own
//! way, and all of them decide here ([`sign_with_retries`]) whether a run
//! that failed is started again, and what of its standard error is shown
//! when it is not. Like the rest of this crate, this module does no I/O:
//! the caller runs `ssh-keygen` and writes the text.
//!
//! pezate never reads a passphrase. `ssh-keygen` asks for it on the
//! terminal itself, once per run, so asking again is running it again,
//! with the same bytes on its standard input.
//!
//! A run is started again only when it clearly ended on a wrong
//! passphrase ([`wrong_passphrase`]): it exited (no signal) with a status
//! other than 0, and the whole of its standard error is one fixed line
//! that names the key as it was given to `-f`. Anything else ends the
//! signing at once, as it did before.
//!
//! The standard error of a run that will be started again is dropped.
//! That of the run that ends the signing is shown once, after the fixed
//! line [`SAID_LINE`], cut and made harmless for a terminal
//! ([`said_text`]). It goes to the person's terminal only, through the
//! same writer as the line before a further run; it is not part of the
//! error, so no caller can put it in a log.
//!
//! ssh-keygen(1) documents `-Y sign` and that the program asks for the
//! passphrase, but not the words it prints when the passphrase is wrong.
//! The line was observed from OpenSSH 9.6p1 on a key made for the
//! purpose (ed25519 and RSA, with and without `-q`), not taken from its
//! source. A version that prints other words is never run again: the
//! signing then fails after one passphrase, as before.

/// How many times `ssh-keygen` is run for one signature at most: the
/// first run and two more.
pub const SIGN_ATTEMPTS: u32 = 3;

/// The start of the line of a wrong passphrase, before the key's path.
pub const WRONG_PASSPHRASE_HEAD: &[u8] = b"Load key \"";

/// The rest of that line, after the key's path.
pub const WRONG_PASSPHRASE_TAIL: &[u8] =
    b"\": incorrect passphrase supplied to decrypt private key";

/// The most of a child's standard error a caller needs to keep: more
/// than the line with the longest path (`PATH_MAX`, 4096). A caller that
/// read more than this passes more than this, or nothing of it; either
/// is not the line.
pub const MAX_STDERR: usize = 8 * 1024;

/// How one run of `ssh-keygen -Y sign` ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Attempt {
    /// It exited with status 0 and printed this signature.
    Signed(Vec<u8>),
    /// It exited with a status other than 0.
    Exited {
        /// The exit status.
        code: i32,
        /// All it wrote to its standard error.
        stderr: Vec<u8>,
    },
    /// Any other end: it could not be started, was killed by a signal or
    /// after a timeout, could not be written to or read from, or printed
    /// no usable signature. Never run again.
    Stopped,
}

/// Whether a run that exited with `code` and wrote `stderr` ended on a
/// wrong passphrase for the key given to `-f` as `key`: `code` is not 0,
/// and `stderr` is exactly [`WRONG_PASSPHRASE_HEAD`], `key`,
/// [`WRONG_PASSPHRASE_TAIL`] and one line end (`\r\n` or `\n`). Nothing
/// is searched for inside `stderr`: a second line, a warning before it or
/// a prompt in front of it (which `ssh-keygen` writes there when it has
/// no terminal to ask on) is not a match.
pub fn wrong_passphrase(key: &[u8], code: i32, stderr: &[u8]) -> bool {
    if code == 0 {
        return false;
    }
    let line = stderr
        .strip_suffix(b"\r\n")
        .or_else(|| stderr.strip_suffix(b"\n"));
    line.and_then(|l| l.strip_prefix(WRONG_PASSPHRASE_HEAD))
        .and_then(|l| l.strip_suffix(WRONG_PASSPHRASE_TAIL))
        == Some(key)
}

/// The line shown before run `next` (2 or 3) of [`SIGN_ATTEMPTS`]. It
/// names no path and nothing `ssh-keygen` printed.
pub fn retry_line(next: u32) -> String {
    format!(
        "The passphrase did not unlock the approval key. Try again ({next} of {SIGN_ATTEMPTS}):"
    )
}

/// The fixed line before what `ssh-keygen` wrote to its standard error
/// in the run that ended a signing.
pub const SAID_LINE: &str = "ssh-keygen said:";

/// What is shown of `stderr`, the standard error of the run that ended a
/// signing: [`SAID_LINE`], a line end, then at most the first
/// [`MAX_STDERR`] bytes of `stderr` with one line end at their end
/// removed (the writer adds one). `None` when `stderr` is empty.
///
/// Of those bytes only printable ASCII (space to `~`) and the line feed
/// are kept. A carriage return right before a line feed is dropped;
/// every other byte (the escape character, every other control
/// character, a carriage return elsewhere, DEL and every byte above
/// ASCII) becomes `?`, so nothing `ssh-keygen` or a file name it prints
/// can move the cursor, change colours or overwrite a line.
pub fn said_text(stderr: &[u8]) -> Option<String> {
    if stderr.is_empty() {
        return None;
    }
    let cut = stderr.get(..MAX_STDERR).unwrap_or(stderr);
    let mut text = String::with_capacity(SAID_LINE.len() + 1 + cut.len());
    text.push_str(SAID_LINE);
    text.push('\n');
    for (i, &b) in cut.iter().enumerate() {
        match b {
            b'\r' if cut.get(i + 1) == Some(&b'\n') => {}
            b'\n' | b' '..=b'~' => text.push(char::from(b)),
            _ => text.push('?'),
        }
    }
    if cut.ends_with(b"\n") {
        text.pop();
    }
    Some(text)
}

/// Get one signature, running `attempt` at most [`SIGN_ATTEMPTS`] times.
///
/// `attempt` runs `ssh-keygen -Y sign` once, with the key path `key`
/// (the bytes given to `-f`) and the same bytes to sign every time; it is
/// the only thing run again. Nothing is asked, fetched or built again
/// between two runs.
///
/// It is run again only when all of these hold: `terminal` (the answers
/// of this command came from a terminal), fewer than [`SIGN_ATTEMPTS`]
/// runs were made, the run ended as [`Attempt::Exited`] on a wrong
/// passphrase ([`wrong_passphrase`]), and `say` could show
/// [`retry_line`] (it answers whether it wrote the text).
///
/// `say` writes a text and a line end to the person's terminal, and
/// nowhere else. When a run ended as [`Attempt::Exited`] and is not
/// followed by another, `say` is given [`said_text`] of its standard
/// error, once: after any failure other than a wrong passphrase, and
/// after the last wrong passphrase. The standard error of a run that is
/// followed by another is dropped, and [`Attempt::Stopped`] shows
/// nothing.
///
/// `Err` holds how many runs were made, the only thing about them a
/// caller may log: never what `ssh-keygen` wrote.
pub fn sign_with_retries(
    key: &[u8],
    terminal: bool,
    attempt: &mut dyn FnMut() -> Attempt,
    say: &mut dyn FnMut(&str) -> bool,
) -> Result<Vec<u8>, u32> {
    let mut made = 0;
    loop {
        made += 1;
        match attempt() {
            Attempt::Signed(sig) => return Ok(sig),
            Attempt::Exited { code, stderr } => {
                let again =
                    terminal && made < SIGN_ATTEMPTS && wrong_passphrase(key, code, &stderr);
                if again && say(&retry_line(made + 1)) {
                    continue;
                }
                if let Some(text) = said_text(&stderr) {
                    let _ = say(&text);
                }
                return Err(made);
            }
            Attempt::Stopped => return Err(made),
        }
    }
}

#[cfg(test)]
#[path = "signing_tests.rs"]
mod tests;

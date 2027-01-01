// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The draw-only role and `pezate-setup-draw/1`, the socket between
//! `pezate-setup-root` and that role (`pezate-setup-draw`).
//!
//! The role is a second unprivileged program of the setup. It exists so
//! that screens which belong to the root part can be shown on full-screen
//! pages without linking any drawing code into a root program, and
//! without keeping alive a process that talked to the AI:
//!
//! - it is started only after every earlier child (the inspector, the
//!   front and the AI role) was stopped and `/proc` showed no
//!   `pezate-setup` process ([`crate::stop::stop_all`]), and the count is
//!   taken once more right before the start ([`start`]): with a process
//!   left, nothing is started and nothing is written
//!   (`setup_child_survived`);
//! - it is a new process of a program of its own
//!   ([`crate::Paths::draw`]), started like every other part through
//!   `pezate-setup-lower` (lowered to `pezate-setup`, a session of its
//!   own, `PR_SET_NO_NEW_PRIVS`, a cleared environment with `PATH` and
//!   maybe `TERM`). It never held the front's memory, and its program
//!   links no code that speaks to the AI role;
//! - its only descriptors are its end of a socket pair that the launcher
//!   made for it (fd 0 and fd 1; fd 2 is `/dev/null`) and the terminal it
//!   is sent. The socket pairs of the front and of the AI role were
//!   closed when those were stopped, and the launcher refuses to start
//!   the role while it still holds one ([`crate::real::nothing_held`]).
//!   The role itself refuses to run with any descriptor above 2 open;
//! - it sets `PR_SET_DUMPABLE` to 0 first thing in its `main` (execve(2)
//!   sets the attribute back to 1) and says so; the launcher checks
//!   `/proc` itself ([`crate::procs::not_dumpable`], and that the process
//!   runs [`crate::Paths::draw`]) before it sends the terminal.
//!
//! The frames are those of [`crate::ctl`]: a 4-byte ASCII tag, the
//! payload length as a 4-byte big-endian unsigned number, then the
//! payload. The order:
//!
//! 1. role -> root [`DUMPABLE`] with the payload [`PROTOCOL`] exactly,
//!    within [`crate::DUMPABLE_TIMEOUT`] of the start;
//! 2. root -> role [`HELLO`] with the payload `pezate-setup-draw/1
//!    lang=<lang>` and, in the same `sendmsg`, `SCM_RIGHTS` with exactly
//!    one descriptor: the terminal, a new `open("/dev/tty")` by the
//!    launcher as for the front ([`crate::real::open_terminal`]);
//! 3. role -> root [`READY`] (empty) once it holds exactly that one
//!    descriptor, it is a terminal, and the terminal can show full-screen
//!    pages; or [`STOP`] with a reason code when it cannot, within
//!    [`crate::DRAW_READY_TIMEOUT`];
//! 4. after [`READY`] the launcher reads `/proc` once more: the role must
//!    be the only process with the uid of `pezate-setup`
//!    ([`Host::draw_alone`]) and must still be not dumpable, not traced
//!    and running its program. A process of that uid could have been
//!    started between the count before the start and the moment the role
//!    cleared its dumpable attribute; nothing is handed to the role
//!    while one is there.
//!
//! The role is started after the approval key step, when no process of
//! the setup but the role is left, so that no other process holds the
//! terminal while ssh-keygen reads the passphrase on it. When it is
//! ready, the launcher keeps its own end of the socket across the
//! hand-off ([`crate::flow::Host::hand_off`]: moved to 10 or above,
//! `FD_CLOEXEC` cleared on exactly that descriptor, its number passed as
//! `--draw-fd <n>`), and `pezate-config-apply --from-setup` takes it
//! (`pezate_config_apply::from_setup::draw_role`). No frame of this
//! launcher follows [`READY`]: the next one on the socket is the
//! writer's `REVW` (`pezate_review::frame`), answered by `CNFM` or
//! [`STOP`]. The role draws that review read only; the writer stops it,
//! puts the terminal back, prints its own last check and asks its own
//! question. When the hand-off fails, the launcher stops the role
//! ([`stop`]) before its last lines.
//!
//! When the role cannot be started, or anything in the order above goes
//! another way, the launcher stops it ([`stop`]) and the setup goes on
//! in line form, as it does on a terminal that cannot show the pages
//! ([`wanted`]). Only a `pezate-setup` process that cannot be stopped
//! ends the setup.
//!
//! # What the person sees while the role starts
//!
//! A role that works answers at once, and nothing is printed. Two fixed
//! lines of the launcher cover the other cases:
//!
//! - while the launcher waits for [`DUMPABLE`], the terminal is still
//!   its own (it is sent only with [`HELLO`]). When that wait passes
//!   [`crate::DRAW_NOTICE_AFTER`], the launcher prints [`OPENING_LINE`]
//!   once, so that a cleared screen does not stand still without a
//!   word. Nothing is printed while it waits for [`READY`]: the role
//!   holds the terminal then;
//! - when the role was started and the setup goes on in line form
//!   after all ([`Started::Fallback`]), the caller prints
//!   [`FALLBACK_LINE`] after the terminal was put back and before the
//!   first question.
//!
//! What is typed while the launcher waits answers no later question:
//! putting the terminal back drops typed-ahead input
//! ([`Host::restore_terminal`]).

use std::io::Read;

use crate::account::SetupUser;
use crate::ctl::ReadError;
use crate::flow::Host;
use crate::stop::stop_all;
use crate::Screen;

/// The protocol name and version.
pub const PROTOCOL: &str = "pezate-setup-draw/1";

/// role -> root: "I set PR_SET_DUMPABLE to 0".
pub const DUMPABLE: [u8; 4] = *b"DMPS";
/// root -> role: the language and the terminal's descriptor.
pub const HELLO: [u8; 4] = *b"HELO";
/// role -> root: it holds the terminal and can show the pages.
pub const READY: [u8; 4] = *b"REDY";
/// role -> root: it cannot show the pages; the payload is a reason code
/// ([`crate::ctl::reason_ok`]).
pub const STOP: [u8; 4] = *b"STOP";

/// The largest payload of `tag` that the root accepts or sends on this
/// socket.
pub fn limit(tag: [u8; 4]) -> Option<usize> {
    match &tag {
        b"DMPS" => Some(PROTOCOL.len()),
        b"HELO" => Some(64),
        b"REDY" => Some(0),
        b"STOP" => Some(64),
        _ => None,
    }
}

/// The payload of [`HELLO`].
pub fn hello_payload(lang: &str) -> String {
    format!("{PROTOCOL} lang={lang}")
}

/// Read one frame of this socket whose tag must be in `allowed`. A tag
/// outside it or a length over its [`limit`] is
/// [`ReadError::Protocol`], and nothing more is read.
pub fn read_frame<R: Read>(
    r: &mut R,
    allowed: &[[u8; 4]],
) -> Result<([u8; 4], Vec<u8>), ReadError> {
    let mut h = [0; 8];
    r.read_exact(&mut h)?;
    let mut tag = [0; 4];
    tag.copy_from_slice(&h[..4]);
    let len = u32::from_be_bytes([h[4], h[5], h[6], h[7]]) as usize;
    if !allowed.contains(&tag) || limit(tag).is_none_or(|max| len > max) {
        return Err(ReadError::Protocol);
    }
    let mut payload = vec![0; len];
    r.read_exact(&mut payload)?;
    Ok((tag, payload))
}

/// Printed once when the wait for [`DUMPABLE`] passes
/// [`crate::DRAW_NOTICE_AFTER`]. The ten seconds are
/// [`crate::DUMPABLE_TIMEOUT`] (a test holds the number in the text
/// equal to it).
pub const OPENING_LINE: &str = "Opening the next screen. This can take up to 10 seconds.";

/// Printed before the first question when the role was started and the
/// setup goes on in line form after all ([`Started::Fallback`]).
pub const FALLBACK_LINE: &str =
    "The full-screen view did not start. The setup continues here as text.";

/// The smallest terminal, in columns and rows, on which the role is
/// started: the smallest one the full-screen pages are drawn on (a test
/// of `pezate-setup-draw` holds it equal to the pages' own value).
pub const MIN_COLUMNS: u16 = 80;
/// See [`MIN_COLUMNS`].
pub const MIN_ROWS: u16 = 24;

/// Whether the role is started at all: `TERM` passed its character rule
/// and is not `dumb`, the terminal's size (`columns`, `rows`; `None`
/// when unknown) is at least [`MIN_COLUMNS`] by [`MIN_ROWS`], and
/// [`crate::Paths::draw`] is a program root may start (`program`:
/// [`crate::real::program_ok`]). Otherwise the setup stays in line form
/// and no process is started.
pub fn wanted(term: Option<&str>, size: Option<(u16, u16)>, program: bool) -> bool {
    let term_ok = term.is_some_and(|t| crate::args::term_ok(t) && t != "dumb");
    let size_ok = size.is_some_and(|(c, r)| c >= MIN_COLUMNS && r >= MIN_ROWS);
    term_ok && size_ok && program
}

/// How [`start`] ended when the setup goes on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Started {
    /// The role runs as `pezate-setup`, is not dumpable and not traced,
    /// holds the terminal and said [`READY`]. It is the only
    /// `pezate-setup` process: `/proc` was read again after [`READY`]
    /// and showed no other process of that uid ([`Host::draw_alone`]).
    /// The caller hands it to the writer with the hand-off, or
    /// [`stop`]s it before root reads the terminal again and before
    /// anything is written.
    Ready,
    /// No role runs and none was started ([`wanted`]). The screens stay
    /// in line form, and nothing is said about it.
    LineForm,
    /// No role runs: one was started, could not be taken and was
    /// stopped again (no `pezate-setup` process is left and the terminal
    /// was put back). The screens stay in line form; the caller prints
    /// [`FALLBACK_LINE`] before the first question.
    Fallback,
}

/// Start the draw-only role. Call only after [`stop_all`] succeeded.
///
/// `Err` with the code to refuse with: `setup_child_survived` when a
/// `pezate-setup` process is counted before the start (nothing is
/// started) or when a role that could not be started cannot be stopped
/// again, `terminal_unwritable` when the terminal cannot be put back
/// after that. The caller writes nothing then.
pub fn start<H: Host + ?Sized>(
    h: &mut H,
    user: SetupUser,
    lang: &str,
    term: Option<&str>,
) -> Result<Started, &'static str> {
    if !h.draw_wanted(term) {
        return Ok(Started::LineForm);
    }
    // The role must be the only pezate-setup process: one that talked
    // to the AI and is still there could act on it (same uid) or draw
    // beside it. The stop sequence counted already; this is the count
    // right before the start.
    if h.remaining(user.uid) != Ok(0) {
        return Err("setup_child_survived");
    }
    if confirmed(h, user, lang, term) {
        return Ok(Started::Ready);
    }
    stop(h, user)?;
    Ok(Started::Fallback)
}

/// The start itself, in the order of the module documentation. `false`
/// when any step went another way; whatever was started is then still to
/// be stopped.
fn confirmed<H: Host + ?Sized>(h: &mut H, user: SetupUser, lang: &str, term: Option<&str>) -> bool {
    if h.start_draw(user, term).is_err() {
        return false;
    }
    // The terminal is still the launcher's: say once that the next
    // screen is on its way when the role is slow to speak. Nothing is
    // read from the socket here, so the frame is read whole below; the
    // two waits together are DUMPABLE_TIMEOUT.
    let mut wait = crate::DUMPABLE_TIMEOUT;
    if !h.draw_spoke(crate::DRAW_NOTICE_AFTER) {
        h.say(OPENING_LINE);
        wait = wait.saturating_sub(crate::DRAW_NOTICE_AFTER);
    }
    match h.draw_recv(&[DUMPABLE], wait) {
        Ok((_, p)) if p == PROTOCOL.as_bytes() => {}
        _ => return false,
    }
    // The role says it; /proc must agree before it gets the terminal.
    if !h.draw_not_dumpable(user) {
        return false;
    }
    if h.draw_hello(lang).is_err() {
        return false;
    }
    if !matches!(
        h.draw_recv(&[READY, STOP], crate::DRAW_READY_TIMEOUT),
        Ok((tag, p)) if tag == READY && p.is_empty()
    ) {
        return false;
    }
    // Counted again now that the role is ready: a process of the same
    // uid started since the count before the start (it could have
    // attached to the role before the role cleared its dumpable
    // attribute) means the role is stopped with it, and the setup goes
    // on in line form. The role itself is looked at once more as well.
    h.draw_alone(user) && h.draw_not_dumpable(user)
}

/// Stop the role (and anything else of `pezate-setup`), check that no
/// such process is left and put the terminal back with a cleared screen:
/// the role held the terminal, so nothing it left may stand beside what
/// root prints next. Both are tried; `setup_child_survived` comes before
/// `terminal_unwritable`.
pub fn stop<H: Host + ?Sized>(h: &mut H, user: SetupUser) -> Result<(), &'static str> {
    let stopped = stop_all(h, user);
    let restored = h.restore_terminal(Screen::Clear);
    stopped?;
    restored.map_err(|()| "terminal_unwritable")
}

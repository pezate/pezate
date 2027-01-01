// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `pezate-setup-ctl/1`: the control socket between `pezate-setup-root`
//! and the front (`pezate-setup-front`).
//!
//! The front's fd 0 and fd 1 are both its end of one `AF_UNIX`
//! `SOCK_STREAM` socket pair; fd 2 is `/dev/null`. Its environment holds
//! `PATH` and, when it passed the character rule, `TERM`. It has no argv
//! beyond `argv[0]`.
//!
//! Every message is a frame: a 4-byte ASCII tag, the payload length as a
//! 4-byte big-endian unsigned number, then the payload. A frame with an
//! unknown tag, a payload over the tag's limit, or out of the order below
//! ends the setup (`protocol_error`): every child is stopped and nothing
//! is written.
//!
//! The order:
//!
//! 1. front -> root [`DUMPABLE`] with the payload [`PROTOCOL`] exactly,
//!    within [`crate::DUMPABLE_TIMEOUT`] of the start. The front sends it
//!    only after `prctl(PR_SET_DUMPABLE, 0)` succeeded, as the first
//!    thing in `main` (execve(2) sets the dumpable attribute back to 1, so
//!    the launcher cannot set it for the child). The root then checks
//!    `/proc/<pid>/status` itself ([`crate::procs::not_dumpable`]) and
//!    only then starts the AI role.
//! 2. root -> front [`HELLO`] with the payload `pezate-setup-ctl/1
//!    lang=<lang>` and, in the same `sendmsg`, `SCM_RIGHTS` with exactly
//!    two descriptors: first the terminal (a new `open("/dev/tty",
//!    O_RDWR | O_NOCTTY | O_CLOEXEC)` by the launcher, made only when its
//!    fd 0 is that controlling terminal; its own open file description, so flags the
//!    front sets on it, such as `O_NONBLOCK`, do not reach the launcher's
//!    descriptors; it is not the front's controlling terminal), then the front's
//!    end of the socket pair to the AI role. The front must read the first
//!    bytes of this frame with `recvmsg` and room for two descriptors.
//! 3. root -> front [`FACTS`]: the inspector's output, unchanged
//!    (`pezate-setup-facts/1`, at most [`crate::FACTS_MAX`] bytes).
//! 4. root -> front [`CONFIG`] (the current `/etc/pezate/pezate.toml`,
//!    unchanged, at most [`crate::CONFIG_MAX`] bytes, sent only when the
//!    file is readable by group and others, see [`crate::Paths::config`]) or
//!    [`NO_CONFIG`] (empty payload) when there is no such file.
//! 5. front -> root at most [`crate::AI_RENEW_MAX`] times
//!    [`AI_AGAIN`] (empty): the person went back from the page of the
//!    changes after the facts were sent, and the front closed its end of
//!    the socket to the AI role. The root then stops that AI role (SIGKILL
//!    and `waitpid`), checks in `/proc` that the front is the only
//!    `pezate-setup` process left, makes a new socket pair, starts a new
//!    AI role on it, checks it as in item 1, and only then sends root ->
//!    front [`AI_SOCKET`] (empty) with, in the same `sendmsg`,
//!    `SCM_RIGHTS` with exactly one descriptor: the front's end of the new
//!    pair. Any failure there stops every child and nothing is written;
//!    one [`AI_AGAIN`] more than the limit is `protocol_error`. Then
//! 6. front -> root exactly one of: [`BUNDLE`] (the bundle
//!    `pezate-setup-bundle/1`, 1 to [`crate::BUNDLE_MAX`] bytes), or
//!    [`STOP`] with a reason code `[a-z0-9_]{1,64}` (for example
//!    `no_key`, `declined`, `ai_unreachable`, `proposal_invalid`,
//!    `cancelled`). After [`AI_REFUSED`] alone, the reason may be followed
//!    by a detail: ` ai=<code>` and optionally ` status=<nnn>` (the AI
//!    part's refusal code and the HTTP status, three digits), the whole
//!    payload at most 64 bytes ([`parse_stop`]). After that the root
//!    reads nothing more and stops every child, so the front does not
//!    need to exit by itself.
//!
//! The root never parses the facts, the configuration or the bundle.

use std::io::{self, Read, Write};

/// The protocol name and version.
pub const PROTOCOL: &str = "pezate-setup-ctl/1";

/// front -> root: "I set PR_SET_DUMPABLE to 0".
pub const DUMPABLE: [u8; 4] = *b"DMPS";
/// root -> front: language and the two descriptors.
pub const HELLO: [u8; 4] = *b"HELO";
/// root -> front: the inspector's facts.
pub const FACTS: [u8; 4] = *b"FACT";
/// root -> front: the current configuration file.
pub const CONFIG: [u8; 4] = *b"CONF";
/// root -> front: there is no configuration file.
pub const NO_CONFIG: [u8; 4] = *b"NOCF";
/// front -> root: the bundle for `pezate-config-apply --from-setup`.
pub const BUNDLE: [u8; 4] = *b"BNDL";
/// front -> root: the setup stopped; the payload is the reason code.
pub const STOP: [u8; 4] = *b"STOP";
/// front -> root: stop the AI role and start a new one (empty).
pub const AI_AGAIN: [u8; 4] = *b"AINW";
/// root -> front: the socket to the new AI role (empty, one descriptor).
pub const AI_SOCKET: [u8; 4] = *b"AISK";

/// The largest payload of `tag` that the root accepts or sends.
pub fn limit(tag: [u8; 4]) -> Option<usize> {
    match &tag {
        b"DMPS" => Some(PROTOCOL.len()),
        b"HELO" => Some(64),
        b"FACT" => Some(crate::FACTS_MAX),
        b"CONF" => Some(crate::CONFIG_MAX),
        b"NOCF" => Some(0),
        b"BNDL" => Some(crate::BUNDLE_MAX),
        b"STOP" => Some(64),
        b"AINW" | b"AISK" => Some(0),
        _ => None,
    }
}

/// The frame header for `tag` and a payload of `len` bytes.
pub fn header(tag: [u8; 4], len: usize) -> io::Result<[u8; 8]> {
    let n = u32::try_from(len).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let mut h = [0; 8];
    h[..4].copy_from_slice(&tag);
    h[4..].copy_from_slice(&n.to_be_bytes());
    Ok(h)
}

/// Write one frame.
pub fn write_frame<W: Write>(w: &mut W, tag: [u8; 4], payload: &[u8]) -> io::Result<()> {
    w.write_all(&header(tag, payload.len())?)?;
    w.write_all(payload)?;
    w.flush()
}

/// What [`read_frame`] can answer besides a frame.
#[derive(Debug, PartialEq, Eq)]
pub enum ReadError {
    /// The other side closed the socket (before or inside a frame).
    Closed,
    /// The tag is not in `allowed`, or the length is over its limit.
    Protocol,
    /// The read timed out.
    Timeout,
    /// Another error.
    Io,
}

impl From<io::Error> for ReadError {
    fn from(e: io::Error) -> ReadError {
        match e.kind() {
            io::ErrorKind::UnexpectedEof => ReadError::Closed,
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => ReadError::Timeout,
            _ => ReadError::Io,
        }
    }
}

/// Read one frame whose tag must be in `allowed`. The payload buffer is
/// allocated once at its final size (a bundle may hold the API key; no
/// growing copy is left behind) and handed over in a
/// [`crate::secret::Secret`].
pub fn read_frame<R: Read>(
    r: &mut R,
    allowed: &[[u8; 4]],
) -> Result<([u8; 4], crate::secret::Secret), ReadError> {
    let mut h = [0; 8];
    r.read_exact(&mut h)?;
    let mut tag = [0; 4];
    tag.copy_from_slice(&h[..4]);
    let len = u32::from_be_bytes([h[4], h[5], h[6], h[7]]) as usize;
    if !allowed.contains(&tag) || limit(tag).is_none_or(|max| len > max) {
        return Err(ReadError::Protocol);
    }
    let mut payload = crate::secret::Secret::zeroed(len);
    r.read_exact(payload.as_mut())?;
    Ok((tag, payload))
}

/// A stop reason code: `[a-z0-9_]{1,64}`.
pub fn reason_ok(r: &[u8]) -> bool {
    (1..=64).contains(&r.len())
        && r.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

/// The reason of a `STOP` after the AI part gave no proposal; the only
/// one that may carry a detail.
pub const AI_REFUSED: &str = "ai_refused";

/// The detail of a `STOP` with the reason [`AI_REFUSED`], as checked by
/// [`parse_stop`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AiDetail {
    /// The AI part's refusal code, one of [`crate::aistop::AI_CODES`].
    pub code: &'static str,
    /// The HTTP status, when the code comes with one.
    pub status: Option<u16>,
}

/// A `STOP` frame, as [`parse_stop`] read it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stop {
    /// The reason code (it passed [`reason_ok`]).
    pub reason: String,
    /// The detail, only for [`AI_REFUSED`] and only when every part of it
    /// was checked.
    pub ai: Option<AiDetail>,
}

/// Read a `STOP` payload. A reason alone ([`reason_ok`]) is taken as it
/// is. [`AI_REFUSED`] followed by a space and more is taken with the
/// detail when the rest is exactly `ai=<code>` or `ai=<code>
/// status=<nnn>`, the code one of [`crate::aistop::AI_CODES`], the
/// status three ASCII digits that fit the code
/// ([`crate::aistop::status_fits`]); with any other rest, the reason is
/// taken without a detail (nothing of the rest is kept or shown). Any
/// other payload is `None` (`protocol_error`, as before).
pub fn parse_stop(p: &[u8]) -> Option<Stop> {
    if reason_ok(p) {
        return Some(Stop {
            reason: String::from_utf8_lossy(p).into_owned(),
            ai: None,
        });
    }
    let rest = p.strip_prefix(AI_REFUSED.as_bytes())?.strip_prefix(b" ")?;
    Some(Stop {
        reason: AI_REFUSED.to_string(),
        ai: ai_detail(rest),
    })
}

fn ai_detail(rest: &[u8]) -> Option<AiDetail> {
    let s = std::str::from_utf8(rest).ok()?;
    let mut parts = s.split(' ');
    let (code, kind) = crate::aistop::known(parts.next()?.strip_prefix("ai=")?)?;
    let status = match parts.next() {
        None => None,
        Some(p) => {
            let n = p.strip_prefix("status=")?;
            if n.len() != 3 || !n.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            Some(n.parse::<u16>().ok()?)
        }
    };
    if parts.next().is_some() || !crate::aistop::status_fits(kind, status) {
        return None;
    }
    Some(AiDetail { code, status })
}

/// The payload of [`HELLO`].
pub fn hello_payload(lang: &str) -> String {
    format!("{PROTOCOL} lang={lang}")
}

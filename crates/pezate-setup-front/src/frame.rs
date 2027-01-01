// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The frames of both sockets, `pezate-setup-ctl/1` (to the launcher)
//! and `pezate-setup-ai/1` (to the AI part): a 4-byte ASCII tag, the
//! payload length as a 4-byte big-endian unsigned number, then the
//! payload.
//!
//! The tags and limits are this crate's own copies of the launcher's
//! (`pezate_setup_root::ctl`) and the AI part's (`pezate_setup_ai::pipe`);
//! the tests check that they agree. The front does not link either
//! crate: one is root's, the other talks to the network.

use std::io::{self, Read, Write};

use crate::secret::Secret;

/// The control protocol's name and version.
pub const CTL_PROTOCOL: &str = "pezate-setup-ctl/1";

/// front -> root: "I set PR_SET_DUMPABLE to 0"; payload [`CTL_PROTOCOL`].
pub const DUMPABLE: [u8; 4] = *b"DMPS";
/// root -> front: `pezate-setup-ctl/1 lang=<lang>` and two descriptors.
pub const HELLO: [u8; 4] = *b"HELO";
/// root -> front: the inspector's output, unchanged.
pub const FACTS: [u8; 4] = *b"FACT";
/// root -> front: the current configuration file.
pub const CONFIG: [u8; 4] = *b"CONF";
/// root -> front: there is no configuration file.
pub const NO_CONFIG: [u8; 4] = *b"NOCF";
/// front -> root: the bundle `pezate-setup-bundle/1`.
pub const BUNDLE: [u8; 4] = *b"BNDL";
/// front -> root: stop the AI part and start a new one, after the
/// person went back from the page of the changes (the facts were
/// sent). Empty. The front closed its end of the socket to the old AI
/// part before it sends this.
pub const AI_AGAIN: [u8; 4] = *b"AINW";
/// root -> front: the socket to the new AI part, the answer to
/// [`AI_AGAIN`]. Empty, with exactly one descriptor (`SCM_RIGHTS`).
pub const AI_SOCKET: [u8; 4] = *b"AISK";
/// front -> root: the setup stopped; the payload is the reason code,
/// followed for `ai_refused` by the detail [`stop_detail`].
pub const STOP: [u8; 4] = *b"STOP";

/// front -> AI: the endpoint.
pub const AI_ENDPOINT: [u8; 4] = *b"AEND";
/// front -> AI: the model name.
pub const AI_MODEL: [u8; 4] = *b"AMOD";
/// front -> AI: the language.
pub const AI_LANGUAGE: [u8; 4] = *b"ALNG";
/// front -> AI: the API key.
pub const AI_KEY: [u8; 4] = *b"AKEY";
/// front -> AI: the facts the person agreed to send.
pub const AI_FACTS: [u8; 4] = *b"AFCT";
/// AI -> front: the proposal the AI part accepted.
pub const AI_PROPOSAL: [u8; 4] = *b"PROP";
/// AI -> front: a fixed refusal code.
pub const AI_REFUSED: [u8; 4] = *b"RFSD";
/// AI -> front: the first answer was not in the proposal's form and the
/// AI part sends the same request once more. Empty; at most once, before
/// [`AI_PROPOSAL`] or [`AI_REFUSED`].
pub const AI_RETRY: [u8; 4] = *b"ARTY";

/// Largest facts document (the launcher's and the inspector's limit).
pub const FACTS_MAX: usize = 256 * 1024;
/// Largest configuration file the launcher passes on.
pub const CONFIG_MAX: usize = 256 * 1024;
/// Largest bundle (`pezate-setup-bundle/1`).
pub const BUNDLE_MAX: usize = 64 * 1024;
/// Largest `HELO` payload.
pub const HELLO_MAX: usize = 64;
/// Largest `STOP` payload.
pub const STOP_MAX: usize = 64;
/// Largest refusal payload of the AI part.
pub const REFUSED_MAX: usize = 128;

/// The largest payload of `tag` on either socket.
pub fn limit(tag: [u8; 4]) -> Option<usize> {
    match &tag {
        b"DMPS" => Some(CTL_PROTOCOL.len()),
        b"HELO" => Some(HELLO_MAX),
        b"FACT" => Some(FACTS_MAX),
        b"CONF" => Some(CONFIG_MAX),
        b"NOCF" => Some(0),
        b"BNDL" => Some(BUNDLE_MAX),
        b"STOP" => Some(STOP_MAX),
        b"AINW" | b"AISK" => Some(0),
        b"AEND" => Some(2048),
        b"AMOD" => Some(pezate_config::ai::MODEL_MAX_BYTES),
        b"ALNG" => Some(6 + 4 * pezate_config::ai::LANGUAGE_NAME_MAX_CHARS),
        b"AKEY" => Some(512),
        b"AFCT" => Some(FACTS_MAX),
        b"PROP" => Some(pezate_setup_proposal::MAX_BYTES),
        b"RFSD" => Some(REFUSED_MAX),
        b"ARTY" => Some(0),
        _ => None,
    }
}

/// The header of a frame.
pub fn header(tag: [u8; 4], len: usize) -> io::Result<[u8; 8]> {
    let n = u32::try_from(len).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let mut h = [0; 8];
    h[..4].copy_from_slice(&tag);
    h[4..].copy_from_slice(&n.to_be_bytes());
    Ok(h)
}

/// Write one frame, refusing a payload over the tag's limit.
pub fn write_frame<W: Write + ?Sized>(w: &mut W, tag: [u8; 4], payload: &[u8]) -> io::Result<()> {
    if limit(tag).is_none_or(|max| payload.len() > max) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    w.write_all(&header(tag, payload.len())?)?;
    w.write_all(payload)?;
    w.flush()
}

/// Read one frame whose tag is in `allowed`, of at most its limit. The
/// payload is read into a buffer of its final size, wiped when dropped.
pub fn read_frame<R: Read + ?Sized>(
    r: &mut R,
    allowed: &[[u8; 4]],
) -> Result<([u8; 4], Secret), FrameError> {
    let mut h = [0; 8];
    r.read_exact(&mut h).map_err(|_| FrameError::Io)?;
    after_header(r, h, allowed)
}

/// The rest of [`read_frame`] once the header is read.
pub fn after_header<R: Read + ?Sized>(
    r: &mut R,
    h: [u8; 8],
    allowed: &[[u8; 4]],
) -> Result<([u8; 4], Secret), FrameError> {
    let mut tag = [0; 4];
    tag.copy_from_slice(&h[..4]);
    let len = u32::from_be_bytes([h[4], h[5], h[6], h[7]]) as usize;
    if !allowed.contains(&tag) || limit(tag).is_none_or(|max| len > max) {
        return Err(FrameError::Protocol);
    }
    let mut payload = Secret::zeroed(len);
    r.read_exact(payload.as_mut()).map_err(|_| FrameError::Io)?;
    Ok((tag, payload))
}

/// Why a frame could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// Another tag, or a length over the tag's limit.
    Protocol,
    /// The socket closed or failed.
    Io,
}

/// The `HELO` payload's language: `pezate-setup-ctl/1 lang=<lang>` with
/// `<lang>` one of [`pezate_config::Language`]'s tags.
pub fn hello_language(payload: &[u8]) -> Option<pezate_config::Language> {
    let s = std::str::from_utf8(payload).ok()?;
    let lang = s.strip_prefix(CTL_PROTOCOL)?.strip_prefix(" lang=")?;
    pezate_config::Language::from_tag(lang)
}

/// Whether `p` is a well-formed refusal of the AI part:
/// `code[ field=<name>][ item=<n>][ status=<nnn>]`, the code
/// `[a-z0-9_]{1,64}`, the name `[a-z0-9_.-]+`, the number digits, the
/// status exactly three digits, at most [`REFUSED_MAX`] bytes. Only such
/// a payload is shown.
pub fn refusal_ok(p: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(p) else {
        return false;
    };
    if s.is_empty() || s.len() > REFUSED_MAX {
        return false;
    }
    let mut parts = s.split(' ');
    let code_ok = parts.next().is_some_and(|c| {
        (1..=64).contains(&c.len())
            && c.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    });
    code_ok
        && parts.all(|p| {
            if let Some(f) = p.strip_prefix("field=") {
                !f.is_empty()
                    && f.bytes().all(|b| {
                        b.is_ascii_lowercase() || b.is_ascii_digit() || b"_.-".contains(&b)
                    })
            } else if let Some(n) = p.strip_prefix("item=") {
                !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())
            } else if let Some(n) = p.strip_prefix("status=") {
                status_ok(n)
            } else {
                false
            }
        })
}

fn status_ok(n: &str) -> bool {
    n.len() == 3 && n.bytes().all(|b| b.is_ascii_digit())
}

/// The detail of the `STOP` frame after an AI refusal, made from a
/// refusal that passed [`refusal_ok`]: `ai=<code>`, and ` status=<nnn>`
/// when the refusal carries an HTTP status. The field and item are left
/// out. `None` when the refusal does not pass [`refusal_ok`] or the whole
/// `STOP` payload `ai_refused <detail>` would be over [`STOP_MAX`]; the
/// launcher then gets the reason alone. The launcher checks the code
/// against its own closed list and the status against the code, and
/// shows nothing it cannot check (`pezate_setup_root::ctl::parse_stop`).
pub fn stop_detail(refusal: &[u8]) -> Option<String> {
    if !refusal_ok(refusal) {
        return None;
    }
    let s = std::str::from_utf8(refusal).ok()?;
    let mut parts = s.split(' ');
    let mut d = format!("ai={}", parts.next()?);
    if let Some(n) = parts.find_map(|p| p.strip_prefix("status=")) {
        d.push_str(" status=");
        d.push_str(n);
    }
    (crate::texts::stop::AI_REFUSED.len() + 1 + d.len() <= STOP_MAX).then_some(d)
}

/// Whether `d` has the form [`stop_detail`] gives: `ai=<code>`, the code
/// `[a-z0-9_]{1,64}`, then optionally ` status=<nnn>`.
pub fn stop_detail_ok(d: &str) -> bool {
    let mut parts = d.split(' ');
    let code_ok = parts
        .next()
        .and_then(|c| c.strip_prefix("ai="))
        .is_some_and(|c| {
            (1..=64).contains(&c.len())
                && c.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        });
    let status = parts.next();
    code_ok
        && parts.next().is_none()
        && status.is_none_or(|p| p.strip_prefix("status=").is_some_and(status_ok))
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `pezate-setup-ai/1`: what the front and the AI part say over the
//! socket pair `pezate-setup-root` made for them.
//!
//! The AI part's fd 0 and fd 1 are both its end of one `AF_UNIX`
//! `SOCK_STREAM` socket pair; the front got the other end from the
//! launcher (`pezate-setup-ctl/1`, the second descriptor of `HELO`).
//! fd 2 is `/dev/null`. The AI part has no terminal and no argv beyond
//! `argv[0]`; its environment is `PATH` only.
//!
//! Every message is a frame, as on the launcher's control socket: a
//! 4-byte ASCII tag, the payload length as a 4-byte big-endian unsigned
//! number, then the payload. The front sends exactly these five frames,
//! in this order, once the person has agreed to send the facts:
//!
//! 1. [`ENDPOINT`]: the `[ai] endpoint` the person chose, 1 to
//!    [`ENDPOINT_MAX`] bytes, checked by
//!    `pezate_config::ai::parse_endpoint` (the rule of a hand-written
//!    file);
//! 2. [`MODEL`]: the model name, checked by
//!    `pezate_config::ai::model_name_ok`;
//! 3. [`LANGUAGE`]: the `ai.language` value (`en`, `zh`, `fr`, `de`,
//!    `es`, `ja`, `ko`), or `other` and one space and the language name
//!    the person typed, checked by `pezate_config::ai::language_name_ok`;
//! 4. [`KEY`]: the API key, 1 to [`KEY_MAX`] bytes of printable ASCII
//!    without spaces;
//! 5. [`FACTS`]: the facts the person agreed to send, exactly the bytes
//!    the consent screen showed, 1 to [`FACTS_MAX`] bytes ([`facts_ok`]).
//!
//! Then the front shuts down its writing side (`shutdown(SHUT_WR)`): the
//! AI part reads end of file after [`FACTS`], and refuses any byte after
//! it ([`REQUEST_BAD`]).
//!
//! The facts and the trailing newline: the inspector's output
//! (`pezate-setup-facts/1`) is one line ended by one `\n`. The front
//! strips exactly that one trailing `\n` and nothing else, then shows the
//! remaining bytes on the consent screen and sends the same bytes as
//! [`FACTS`]. So the bytes the person saw, the bytes of [`FACTS`] and the
//! data line of the request (between [`crate::prompt::FACTS_BEGIN`] and
//! [`crate::prompt::FACTS_END`]) are the same bytes. The AI part keeps
//! refusing any newline in them ([`facts_ok`]). A test of the front
//! checks the three together.
//!
//! Time: the AI part is started before the person's dialogue, so it
//! waits for the first byte of the request up to [`FIRST_BYTE_WAIT`] (the
//! launcher's limit on the whole dialogue). From that byte on, the rest
//! of the request and the end of file must come within
//! [`REQUEST_TIMEOUT`], so the key is never held while a request hangs
//! half sent ([`REQUEST_TIMEOUT_CODE`]).
//!
//! A frame with another tag, out of this order, empty, or over its limit
//! ends the exchange with [`REQUEST_BAD`]. Every check is made before
//! anything is sent to the model. The AI part may first send one
//! [`RETRY`] frame, with an empty payload, right before it sends the same
//! request to the model once more because the first answer was not in
//! the proposal's form (`crate::call::FORMAT_RETRY`); it sends it at most
//! once. It then answers with exactly one frame and exits:
//!
//! - [`PROPOSAL`]: the model's answer, byte for byte, after it passed the
//!   strict reader `pezate_setup_proposal::read` as a `propose`
//!   (at most `pezate_setup_proposal::MAX_BYTES`). The front reads it
//!   again with the same reader;
//! - [`REFUSED`]: a fixed code `[a-z0-9_]{1,64}`, optionally followed by
//!   ` field=<name>`, ` item=<n>` and, when the endpoint answered an HTTP
//!   status other than 200, ` status=<nnn>` (the status, exactly three
//!   digits; [`Refusal::payload`]). Every part is a constant of this
//!   program or of the crates it uses, or a number; nothing comes from
//!   the model's text, the facts or the key, and nothing of the answer's
//!   body or reason phrase.

use std::io::{self, Read, Write};

use pezate_ai_client::ai_key::{self, ApiKey};
use pezate_config::ai::{language_name_ok, model_name_ok, parse_endpoint, Endpoint};
use pezate_config::Language;

use crate::prompt::{FACTS_BEGIN, FACTS_END};
use crate::secret::Secret;

/// The protocol name and version.
pub const PROTOCOL: &str = "pezate-setup-ai/1";

/// front -> AI: the endpoint.
pub const ENDPOINT: [u8; 4] = *b"AEND";
/// front -> AI: the model name.
pub const MODEL: [u8; 4] = *b"AMOD";
/// front -> AI: the language.
pub const LANGUAGE: [u8; 4] = *b"ALNG";
/// front -> AI: the API key.
pub const KEY: [u8; 4] = *b"AKEY";
/// front -> AI: the facts.
pub const FACTS: [u8; 4] = *b"AFCT";
/// AI -> front: the accepted proposal.
pub const PROPOSAL: [u8; 4] = *b"PROP";
/// AI -> front: the refusal code.
pub const REFUSED: [u8; 4] = *b"RFSD";
/// AI -> front: the first answer was not in the proposal's form and the
/// same request is sent once more. Empty; at most once, before
/// [`PROPOSAL`] or [`REFUSED`].
pub const RETRY: [u8; 4] = *b"ARTY";

/// Longest endpoint, in bytes (the configuration's own limit).
pub const ENDPOINT_MAX: usize = 2048;
/// Longest language payload: `other`, a space and 32 characters of at
/// most 4 bytes each.
pub const LANGUAGE_MAX: usize = 6 + 4 * pezate_config::ai::LANGUAGE_NAME_MAX_CHARS;
/// Longest key, in bytes (the setup's key rule).
pub const KEY_MAX: usize = 512;
/// Largest facts payload, in bytes (the launcher's limit on the
/// inspector's output).
pub const FACTS_MAX: usize = 256 * 1024;
/// How long the AI part waits for the first byte of the request: the
/// launcher's limit on the front's whole dialogue.
pub const FIRST_BYTE_WAIT: std::time::Duration = std::time::Duration::from_secs(60 * 60);
/// How long the rest of the request may take after its first byte.
pub const REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(600);
/// The word that must not appear in the facts in any ASCII case: the
/// common part of both data-block markers. It is not the facts' own
/// schema name (`pezate-setup-facts/1`), which every facts document
/// holds and so cannot be refused.
pub const MARKER_WORD: &str = "PEZATE-UNTRUSTED-DATA";
/// Deepest nesting of the facts accepted.
pub const FACTS_DEPTH: usize = 8;
/// Longest refusal payload.
pub const REFUSED_MAX: usize = 128;

/// A frame of the request is missing, out of order, of another tag,
/// empty or over its limit, or the socket failed.
pub const REQUEST_BAD: &str = "setup_ai_request_bad";
/// The request did not arrive in time ([`FIRST_BYTE_WAIT`],
/// [`REQUEST_TIMEOUT`]).
pub const REQUEST_TIMEOUT_CODE: &str = "setup_ai_request_timeout";
/// The language is not one of the closed list, or the name typed for
/// `other` breaks its rule.
pub const LANGUAGE_BAD: &str = "setup_ai_language_bad";
/// The key is not printable ASCII without spaces.
pub const KEY_BAD: &str = "setup_ai_key_bad";
/// The facts have a byte outside printable ASCII or a backslash, hold
/// the marker word in any case, or are not exactly one JSON object.
pub const FACTS_BAD: &str = "setup_ai_facts_bad";

/// Why the AI part answered no proposal. Only fixed texts and a number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal {
    /// The fixed code.
    pub code: &'static str,
    /// A fixed field name, when known.
    pub field: Option<&'static str>,
    /// The position of the change concerned, from 0, when known.
    pub index: Option<usize>,
    /// The HTTP status the endpoint answered, when the refusal comes
    /// from one (100 to 999; the status line's three digits).
    pub status: Option<u16>,
}

impl Refusal {
    /// A refusal with its code only.
    pub const fn code(code: &'static str) -> Refusal {
        Refusal {
            code,
            field: None,
            index: None,
            status: None,
        }
    }

    /// The refusal for an HTTP status other than 200: `code` and, when
    /// `status` has three digits, the status.
    pub fn http(code: &'static str, status: u16) -> Refusal {
        Refusal {
            status: (100..=999).contains(&status).then_some(status),
            ..Refusal::code(code)
        }
    }

    /// The payload of the [`REFUSED`] frame: `code[ field=<f>][ item=<n>][
    /// status=<nnn>]`.
    pub fn payload(&self) -> String {
        let mut s = self.code.to_string();
        if let Some(f) = self.field {
            s.push_str(" field=");
            s.push_str(f);
        }
        if let Some(i) = self.index {
            s.push_str(&format!(" item={i}"));
        }
        if let Some(n) = self.status.filter(|n| (100..=999).contains(n)) {
            s.push_str(&format!(" status={n}"));
        }
        s
    }
}

/// Whether `p` is a well-formed [`REFUSED`] payload. The front may use
/// the same rule.
pub fn refusal_payload_ok(p: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(p) else {
        return false;
    };
    if s.len() > REFUSED_MAX {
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
                n.len() == 3 && n.bytes().all(|b| b.is_ascii_digit())
            } else {
                false
            }
        })
}

/// A checked request.
pub struct Request {
    /// The endpoint the person chose.
    pub endpoint: Endpoint,
    /// The model name.
    pub model: String,
    /// The language of the texts the model writes.
    pub language: Language,
    /// The name typed for [`Language::Other`].
    pub language_name: Option<String>,
    /// The key, for the `Authorization` header only.
    pub key: ApiKey,
    /// The facts, one line.
    pub facts: String,
}

impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Request")
            .field("endpoint", &self.endpoint)
            .field("model", &self.model)
            .field("language", &self.language)
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

/// The largest payload of `tag`.
pub fn limit(tag: [u8; 4]) -> Option<usize> {
    match &tag {
        b"AEND" => Some(ENDPOINT_MAX),
        b"AMOD" => Some(pezate_config::ai::MODEL_MAX_BYTES),
        b"ALNG" => Some(LANGUAGE_MAX),
        b"AKEY" => Some(KEY_MAX),
        b"AFCT" => Some(FACTS_MAX),
        b"PROP" => Some(pezate_setup_proposal::MAX_BYTES),
        b"RFSD" => Some(REFUSED_MAX),
        _ => None,
    }
}

/// Write one frame.
pub fn write_frame<W: Write>(w: &mut W, tag: [u8; 4], payload: &[u8]) -> io::Result<()> {
    let n =
        u32::try_from(payload.len()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let mut h = [0; 8];
    h[..4].copy_from_slice(&tag);
    h[4..].copy_from_slice(&n.to_be_bytes());
    w.write_all(&h)?;
    w.write_all(payload)?;
    w.flush()
}

/// Read one frame that must be of `tag`, 1 byte to its limit long. The
/// payload is read into a buffer of its final size that is wiped when
/// dropped (it may be the key).
pub fn read_frame<R: Read>(r: &mut R, tag: [u8; 4]) -> Result<Secret, Refusal> {
    let bad = Refusal::code(REQUEST_BAD);
    let mut h = [0; 8];
    r.read_exact(&mut h).map_err(io_refusal)?;
    let len = u32::from_be_bytes([h[4], h[5], h[6], h[7]]) as usize;
    if h[..4] != tag || len == 0 || limit(tag).is_none_or(|max| len > max) {
        return Err(bad);
    }
    let mut payload = Secret::zeroed(len);
    r.read_exact(payload.bytes_mut()).map_err(io_refusal)?;
    Ok(payload)
}

/// A failed read: [`REQUEST_TIMEOUT_CODE`] for a passed deadline, else
/// [`REQUEST_BAD`].
fn io_refusal(e: io::Error) -> Refusal {
    if e.kind() == io::ErrorKind::TimedOut {
        Refusal::code(REQUEST_TIMEOUT_CODE)
    } else {
        Refusal::code(REQUEST_BAD)
    }
}

/// The end of the request: the next read must find end of file.
pub fn read_end<R: Read>(r: &mut R) -> Result<(), Refusal> {
    let mut one = [0u8; 1];
    loop {
        match r.read(&mut one) {
            Ok(0) => return Ok(()),
            Ok(_) => return Err(Refusal::code(REQUEST_BAD)),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(io_refusal(e)),
        }
    }
}

/// The facts as text, under the inspector's own rule for its output:
/// every byte printable ASCII (0x20 to 0x7E) and none a backslash. That
/// refuses every line break and control character, every non-ASCII
/// character (U+2028, U+0085, direction controls, zero-width and
/// fullwidth forms) and every JSON escape that could spell one. They must
/// not hold [`MARKER_WORD`] in any ASCII case (so neither
/// [`FACTS_BEGIN`] nor [`FACTS_END`] can appear), and must be exactly one
/// JSON object (no repeated key, nested at most [`FACTS_DEPTH`] levels).
/// Nothing else in them is looked at: they reach the model as data only.
pub fn facts_ok(bytes: &[u8]) -> Option<&str> {
    if !bytes
        .iter()
        .all(|b| (0x20..=0x7e).contains(b) && *b != b'\\')
    {
        return None;
    }
    let word = MARKER_WORD.as_bytes();
    if bytes
        .windows(word.len())
        .any(|w| w.eq_ignore_ascii_case(word))
    {
        return None;
    }
    // Both markers hold the word.
    debug_assert!(FACTS_BEGIN.contains(MARKER_WORD) && FACTS_END.contains(MARKER_WORD));
    let text = std::str::from_utf8(bytes).ok()?;
    pezate_model::json::check(text, FACTS_DEPTH).ok()?;
    if !text.trim_start().starts_with('{') {
        return None;
    }
    Some(text)
}

fn utf8(s: &Secret) -> Result<&str, Refusal> {
    std::str::from_utf8(s.bytes()).map_err(|_| Refusal::code(REQUEST_BAD))
}

/// Read and check the five frames of the request and the end of file
/// after them. The first problem is the refusal; nothing is sent to the
/// model before all of it passed.
pub fn read_request<R: Read>(r: &mut R) -> Result<Request, Refusal> {
    let endpoint = read_frame(r, ENDPOINT)?;
    let endpoint = parse_endpoint(utf8(&endpoint)?).map_err(|code| Refusal {
        code,
        field: Some("ai.endpoint"),
        index: None,
        status: None,
    })?;

    let model = read_frame(r, MODEL)?;
    let model = utf8(&model)?;
    if !model_name_ok(model) {
        return Err(Refusal {
            code: pezate_config::ai::MODEL_BAD,
            field: Some("ai.model"),
            index: None,
            status: None,
        });
    }
    let model = model.to_string();

    let lang = read_frame(r, LANGUAGE)?;
    let lang = utf8(&lang)?;
    let (language, language_name) = match lang.strip_prefix("other ") {
        Some(name) if language_name_ok(name) => (Language::Other, Some(name.to_string())),
        Some(_) => return Err(Refusal::code(LANGUAGE_BAD)),
        None => match Language::from_tag(lang) {
            Some(Language::Other) | None => return Err(Refusal::code(LANGUAGE_BAD)),
            Some(l) => (l, None),
        },
    };

    let key = read_frame(r, KEY)?;
    if !key.bytes().iter().all(|c| (0x21..=0x7e).contains(c)) {
        return Err(Refusal::code(KEY_BAD));
    }
    // The same rule as the key file, without its trailing newline. The
    // code of a refusal there is fixed; it is not passed on.
    let key = ai_key::parse(key.bytes()).map_err(|_| Refusal::code(KEY_BAD))?;

    let facts = read_frame(r, FACTS)?;
    read_end(r)?;
    let facts = facts_ok(facts.bytes())
        .ok_or(Refusal::code(FACTS_BAD))?
        .to_string();

    Ok(Request {
        endpoint,
        model,
        language,
        language_name,
        key,
        facts,
    })
}

/// Write the answer: the proposal, or the refusal.
pub fn write_answer<W: Write>(w: &mut W, answer: Result<&[u8], Refusal>) -> io::Result<()> {
    match answer {
        Ok(p) => write_frame(w, PROPOSAL, p),
        Err(r) => write_frame(w, REFUSED, r.payload().as_bytes()),
    }
}

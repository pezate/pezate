// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The one call to the model, with its limits.
//!
//! Written from the providers' public API reference for the OpenAI-
//! compatible Chat Completions endpoint (the request fields `model`,
//! `messages`, `max_tokens`, `stream`) and from HTTP/1.0 as RFC 1945
//! describes it.
//!
//! - One proposal is asked for. There is no question round.
//! - At most [`MAX_CALLS`] exchanges in all, the transport retry and the
//!   format retry included, so at most one of the two can happen.
//! - The format retry: when the answer's content fails the strict reader
//!   for its form only ([`FORMAT_RETRY`]: not UTF-8, not JSON, too deep,
//!   a repeated key, not an object, or not of the proposal's schema), the
//!   same request is sent once more, byte for byte: the same body (the
//!   facts the person agreed to send, as they were read; nothing of the
//!   first answer), to the same endpoint and host, with the same model and
//!   key. Before it, the front is told ([`crate::pipe::RETRY`]) so that it
//!   can say so. The second answer is read the same way; when it fails
//!   too, the refusal is its own code. The second request gets the time
//!   that is left before [`TOTAL`]: its connect stage and its round trip
//!   are cut to end by then, so [`TOTAL`] is never passed. It is sent
//!   only when at least [`FORMAT_RETRY_MIN_LEFT`] is left; a timeout of
//!   it is the transport's own code, as for any exchange. A content refusal (a change pezate
//!   does not allow, such as `proposal_weakening`), an answer over the
//!   size limit (`proposal_too_large`), an `ask` and an answer that holds
//!   the key are never sent again. When a format failure cannot be asked
//!   again (both exchanges were used, or less than
//!   [`FORMAT_RETRY_MIN_LEFT`] is left), the refusal is [`UNREADABLE`].
//! - The transport retry is allowed only for a failure before any
//!   request byte was written whose cause may pass, as the planner counts
//!   it, after [`RETRY_WAIT`]: a lookup that failed (`ai_resolve_failed`),
//!   a TCP connect that failed (`ai_connect_failed`), or the connect
//!   stage's deadline (`ai_connect_timeout`). A name lookup has no
//!   deadline of its own: it runs inside the connect stage, so a lookup
//!   that is still running at [`CONNECT_TIMEOUT`] ends as the connect
//!   deadline, and is retried as such. An address that is refused, a TLS failure,
//!   anything after the request started to go out and every HTTP status
//!   (429 and 5xx too) end the call: the provider may already have done,
//!   and charged, the work.
//! - Time: each exchange has [`CONNECT_TIMEOUT`] for the lookup, the TCP
//!   connect and the TLS handshake, and [`ROUND_TRIP`] more to send the
//!   request and read the answer. All of it must end within [`TOTAL`] of
//!   the start; the first exchange and a transport retry that would not
//!   fit in full are not started ([`DEADLINE`]); the format retry is cut
//!   to the time left.
//! - The answer: the envelope is read by `pezate_ai_client::chat`; a
//!   content that holds the key in any ASCII case is refused
//!   ([`ANSWER_HAS_KEY`]); then the
//!   content is read by `pezate_setup_proposal::read`; a `propose` is
//!   accepted, an `ask` is refused ([`ASK_REFUSED`]), and any other
//!   problem is refused with the reader's fixed code.
//!
//! The key goes into the request head only (`Authorization: Bearer`),
//! in one buffer that is overwritten with zeros once the exchange is
//! over. It is never formatted, logged or part of a refusal.

use std::time::{Duration, Instant};

use pezate_ai_client::chat::read_answer;
use pezate_ai_client::transport::{request_bytes, status_code, Wiped};
use pezate_setup_proposal::Proposal;

use crate::pipe::{Refusal, Request};
use crate::prompt::{user_message, SYSTEM_PROMPT};

/// Most exchanges with the endpoint in one setup: the proposal and one
/// retry, of the transport or of the format.
pub const MAX_CALLS: u32 = 2;
/// The connect stage's limit of one exchange.
pub const CONNECT_TIMEOUT: Duration = pezate_ai_client::transport::CONNECT_TIMEOUT;
/// Sending the request and reading the answer, after the connect stage.
pub const ROUND_TRIP: Duration = Duration::from_secs(120);
/// The whole call, retry and wait included, from the start.
pub const TOTAL: Duration = Duration::from_secs(150);
/// The least time left before [`TOTAL`] for the format retry to be
/// sent; with less, the call stops with [`UNREADABLE`].
pub const FORMAT_RETRY_MIN_LEFT: Duration = Duration::from_secs(30);
/// The wait before the retry.
pub const RETRY_WAIT: Duration = pezate_ai_client::transport::RETRY_WAITS[0];
/// The output limit sent with the request, in tokens. A proposal is at
/// most 64 KiB.
pub const MAX_TOKENS: u32 = 16_000;
/// Largest request body, in bytes: the facts at their limit, escaped,
/// and the fixed texts.
pub const MAX_REQUEST_BODY: usize = 2 * crate::pipe::FACTS_MAX + 64 * 1024;

/// One more exchange would not end within [`TOTAL`].
pub const DEADLINE: &str = "setup_ai_deadline";
/// [`MAX_CALLS`] exchanges were made.
pub const CALLS_EXHAUSTED: &str = "setup_ai_calls_exhausted";
/// The model asked questions; this version takes one proposal only.
pub const ASK_REFUSED: &str = "setup_ai_ask_refused";
/// The answer holds the API key. A hostile endpoint knows the key, and
/// could make it a name or a text of the proposal, which would then be
/// shown on the screen or written to the world-readable configuration.
pub const ANSWER_HAS_KEY: &str = "setup_ai_answer_has_key";
/// The request body is over [`MAX_REQUEST_BODY`] or could not be made.
pub const REQUEST_TOO_LARGE: &str = "setup_ai_request_too_large";
/// The answer failed the strict reader for its form
/// ([`FORMAT_RETRY`]), and the request could not be sent once more: both
/// exchanges were used (the transport retry), or less than
/// [`FORMAT_RETRY_MIN_LEFT`] was left.
pub const UNREADABLE: &str = "setup_ai_answer_unreadable";

/// The strict reader's codes for an answer that is not in the form of a
/// proposal; only these are asked for again (once).
pub const FORMAT_RETRY: &[&str] = &[
    pezate_setup_proposal::codes::NOT_UTF8,
    pezate_setup_proposal::codes::NOT_JSON,
    pezate_setup_proposal::codes::TOO_DEEP,
    pezate_setup_proposal::codes::DUPLICATE_KEY,
    pezate_setup_proposal::codes::NOT_OBJECT,
    pezate_setup_proposal::codes::UNKNOWN_KEY,
    pezate_setup_proposal::codes::MISSING_KEY,
    pezate_setup_proposal::codes::BAD_TYPE,
    pezate_setup_proposal::codes::BAD_SCHEMA,
    pezate_setup_proposal::codes::BAD_KIND,
];

/// The deadlines of one exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct By {
    /// The lookup, the TCP connect and the TLS handshake.
    pub connect_by: Instant,
    /// Sending the request and reading the answer.
    pub done_by: Instant,
}

/// What one exchange gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Exchanged {
    /// A 200 without `Content-Encoding`, and its body.
    Body(Vec<u8>),
    /// Another status; its body was not read.
    Status(u16),
    /// The exchange failed.
    Failed {
        /// The fixed code.
        code: &'static str,
        /// Whether it may be sent again: nothing was written and the
        /// cause may pass.
        retry: bool,
    },
}

/// One HTTPS exchange with the endpoint. The real one is
/// [`crate::net::Https`]; the tests use a fake.
pub trait Transport {
    /// Send `wire` (head and body) and read the answer by `by`.
    fn exchange(&mut self, wire: &[u8], by: By) -> Exchanged;
}

/// The clock and the wait, so that the tests need not wait.
pub trait Clock {
    /// Now.
    fn now(&mut self) -> Instant;
    /// Wait `d`.
    fn sleep(&mut self, d: Duration);
}

/// The system's monotonic clock.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&mut self) -> Instant {
        Instant::now()
    }
    fn sleep(&mut self, d: Duration) {
        std::thread::sleep(d);
    }
}

/// The request body for `req`: one system message (always
/// [`SYSTEM_PROMPT`]), one user message ([`user_message`]), the fixed
/// output limit and no streaming. Nothing else: no sampling settings, no
/// choice count, no tools, no user id.
pub fn request_body(req: &Request) -> Result<Vec<u8>, Refusal> {
    let user = user_message(req.language, req.language_name.as_deref(), &req.facts);
    let body = serde_json::json!({
        "model": req.model,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user},
        ],
        "max_tokens": MAX_TOKENS,
        "stream": false,
    });
    let bytes = serde_json::to_vec(&body).map_err(|_| Refusal::code(REQUEST_TOO_LARGE))?;
    if bytes.len() > MAX_REQUEST_BODY {
        return Err(Refusal::code(REQUEST_TOO_LARGE));
    }
    Ok(bytes)
}

/// Ask the model for a proposal (see the module documentation).
/// Returns the answer's content, byte for byte, when it is an accepted
/// `propose`. `retrying` is called once, right before the format retry.
pub fn ask(
    req: &Request,
    t: &mut dyn Transport,
    clock: &mut dyn Clock,
    retrying: &mut dyn FnMut(),
) -> Result<Vec<u8>, Refusal> {
    let start = clock.now();
    let end = start + TOTAL;
    // Made once: a retry of either kind sends these same bytes.
    let body = request_body(req)?;
    let host = req.endpoint.host.as_str();
    let path = req.endpoint.request_path();
    let mut calls: u32 = 0;
    let mut asked_again = false;
    loop {
        if calls >= MAX_CALLS {
            return Err(Refusal::code(CALLS_EXHAUSTED));
        }
        let now = clock.now();
        let left = end.saturating_duration_since(now);
        if !asked_again && left < CONNECT_TIMEOUT + ROUND_TRIP {
            return Err(Refusal::code(DEADLINE));
        }
        let wire: Wiped = request_bytes(host, &path, req.key.bytes(), &body)
            .map_err(|e| Refusal::code(e.code))?;
        calls += 1;
        // The format retry gets the time that is left, never more; every
        // other exchange fits in full (checked above).
        let connect_by = now + CONNECT_TIMEOUT.min(left);
        let by = By {
            connect_by,
            done_by: (connect_by + ROUND_TRIP).min(end),
        };
        let got = t.exchange(wire.bytes(), by);
        drop(wire);
        match got {
            Exchanged::Failed { retry: true, .. } if calls < MAX_CALLS => {
                let left = end.saturating_duration_since(clock.now());
                clock.sleep(RETRY_WAIT.min(left));
                continue;
            }
            Exchanged::Failed { code, .. } => return Err(Refusal::code(code)),
            // The status's three digits go with the code; nothing of the
            // answer (its reason phrase or body) does.
            Exchanged::Status(s) => return Err(Refusal::http(status_code(s), s)),
            Exchanged::Body(mut b) => {
                let r = accept(&b, req.key.bytes());
                crate::secret::wipe(&mut b);
                let format = matches!(&r, Err(e) if FORMAT_RETRY.contains(&e.code));
                if !format || asked_again {
                    return r;
                }
                let left = end.saturating_duration_since(clock.now());
                if calls >= MAX_CALLS || left < FORMAT_RETRY_MIN_LEFT {
                    return Err(Refusal::code(UNREADABLE));
                }
                asked_again = true;
                retrying();
            }
        }
    }
}

/// Read the body of a 200: the envelope, then the proposal.
///
/// An answer whose content holds `key`, compared in any ASCII case, is
/// refused ([`ANSWER_HAS_KEY`]). The content is compared after the
/// envelope's JSON string was unescaped, so `\u0073k-...` is caught too.
/// This is a guard up to display: it catches the key as the person would
/// see it on the screen or in the written file, not every encoding a
/// model could choose (split, reversed, base64 and the like).
///
/// The content is overwritten with zeros when it is refused; the caller
/// overwrites the body and an accepted content once it is written.
pub fn accept(body: &[u8], key: &[u8]) -> Result<Vec<u8>, Refusal> {
    let answer = read_answer(body).map_err(|e| Refusal::code(e.code))?;
    let mut text = answer.text.into_bytes();
    let has_key = key.is_empty() || text.windows(key.len()).any(|w| w.eq_ignore_ascii_case(key));
    let result = if has_key {
        Err(Refusal::code(ANSWER_HAS_KEY))
    } else {
        match pezate_setup_proposal::read(&text) {
            Ok(Proposal::Propose(_)) => Ok(()),
            Ok(Proposal::Ask(_)) => Err(Refusal::code(ASK_REFUSED)),
            Err(e) => Err(Refusal {
                code: e.code,
                field: e.field,
                index: e.index,
                status: None,
            }),
        }
    };
    match result {
        Ok(()) => Ok(text),
        Err(r) => {
            crate::secret::wipe(&mut text);
            Err(r)
        }
    }
}

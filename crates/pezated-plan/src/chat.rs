// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The request body and the answer envelope of an OpenAI-compatible Chat
//! Completions endpoint.
//!
//! Written from the providers' public API reference for the Chat
//! Completions endpoint (the request fields `model`, `messages`,
//! `max_tokens`, `stream`; the answer fields `choices[].message.content`,
//! `choices[].message.refusal`, `choices[].finish_reason`,
//! `usage.prompt_tokens`, `usage.completion_tokens`).
//!
//! The request ([`request_body`]) is one fixed shape: one system message,
//! one user message, a fixed output limit ([`MAX_TOKENS`]) and no
//! streaming. Nothing else is sent: no sampling settings, no choice count,
//! no response format, no tools, no reasoning settings, no user id. The
//! system message is the planner's fixed instructions only, taken as a
//! [`SystemPrompt`] that can be made from this crate's own
//! [`crate::system_prompt`] text and nothing else; the facts stay in the
//! user message, so a provider that joins system messages together cannot
//! lift them to the instruction position.
//!
//! The answer ([`read_answer`]) is read strictly: a size limit, the strict
//! JSON check (one value, no duplicate keys, nesting at most
//! [`MAX_ANSWER_DEPTH`]), exactly one choice, then only the fields above.
//! Unknown fields are ignored so that a provider adding fields does not
//! break the reader. The content text is returned as it was received; checking it is the job of
//! `accept`. Every refusal is a fixed code ([`ModelError`]); no error ever
//! carries any part of the answer.

use pezate_model::{ModelError, Request};
use serde::Serialize;

// The answer envelope, its limits and its codes.
pub use pezate_ai_client::chat::{
    read_answer, ChatAnswer, AI_ANSWER_TRUNCATED, AI_CHOICES_MANY, AI_CHOICES_MISSING,
    AI_CHOICE_BAD, AI_CONTENT_BAD, AI_CONTENT_MISSING, AI_FINISH_REASON, AI_FINISH_REASON_BAD,
    AI_MODEL_REFUSED, AI_RESPONSE_DUPLICATE_KEY, AI_RESPONSE_NOT_JSON, AI_RESPONSE_NOT_OBJECT,
    AI_RESPONSE_TOO_DEEP, AI_RESPONSE_TOO_LARGE, AI_USAGE_BAD, MAX_ANSWER_BODY, MAX_ANSWER_DEPTH,
};

/// The output limit sent with every request, in tokens. A constant, not a
/// setting, so the cost of one call has a fixed upper bound.
pub const MAX_TOKENS: u32 = 16_000;

/// Largest request body, in bytes. Well under the cost bound of about
/// 800 KB of input; the facts alone are limited to
/// [`crate::MAX_FACTS_BYTES`], so a normal request never comes near it.
pub const MAX_REQUEST_BODY: usize = 256 * 1024;

/// The request body is over [`MAX_REQUEST_BODY`].
pub const AI_REQUEST_TOO_LARGE: &str = "ai_request_too_large";
/// The model name is empty.
pub const AI_MODEL_MISSING: &str = "ai_model_missing";
/// The model name is longer than 128 bytes or has a byte other than an
/// ASCII letter, a digit or one of `._-:/` (the rule `build_request` uses).
pub const AI_MODEL_BAD: &str = "ai_model_bad";
/// The request's system text is not the fixed system prompt given.
pub const AI_REQUEST_SYSTEM_MISMATCH: &str = "ai_request_system_mismatch";
/// The request could not be encoded.
pub const AI_REQUEST_ENCODE: &str = "ai_request_encode";

fn err(code: &'static str) -> ModelError {
    ModelError { code }
}

/// The system message of a request: one of the fixed texts of
/// [`crate::system_prompt_for`]. It has no public constructor that takes text,
/// so no caller string can reach the system role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemPrompt {
    text: &'static str,
}

impl SystemPrompt {
    /// The fixed system prompt, with script steps described when `scripts`
    /// is true; the same text as [`crate::system_prompt`]`(scripts)`.
    pub fn fixed(scripts: bool) -> Self {
        SystemPrompt {
            text: crate::system_prompt(scripts),
        }
    }

    /// The fixed system prompt of [`crate::system_prompt_for`]`(scripts,
    /// source_fields)`.
    pub fn fixed_for(scripts: bool, source_fields: bool) -> Self {
        SystemPrompt {
            text: crate::system_prompt_for(scripts, source_fields),
        }
    }

    /// The fixed system prompt whose text is `text`, or `None` when it is
    /// none of them.
    pub fn of_text(text: &str) -> Option<Self> {
        [false, true]
            .into_iter()
            .flat_map(|s| [(s, false), (s, true)])
            .map(|(s, k)| Self::fixed_for(s, k))
            .find(|p| p.text == text)
    }

    /// The text.
    pub fn text(self) -> &'static str {
        self.text
    }
}

#[derive(Serialize)]
struct Body<'a> {
    model: &'a str,
    messages: [Message<'a>; 2],
    max_tokens: u32,
    stream: bool,
}

#[derive(Serialize)]
struct Message<'a> {
    role: &'static str,
    content: &'a str,
}

/// The exact request body for `req`:
///
/// `{"model":..,"messages":[{"role":"system","content":..},{"role":"user","content":..}],"max_tokens":16000,"stream":false}`
///
/// The system content is `system`'s fixed text. `req.system` must be the
/// same text (it is what the audit log records), or the request is refused
/// with `ai_request_system_mismatch`; it is never sent itself.
/// `max_tokens` is always [`MAX_TOKENS`]; `req.max_output_tokens` is not
/// sent. A body over [`MAX_REQUEST_BODY`] is refused with
/// `ai_request_too_large`.
///
/// Zeroing is best effort only: the body is not a secret (the audit log
/// keeps its text in full), so an oversized body is overwritten before it
/// is dropped and the caller may overwrite a sent one, but copies made by
/// the allocator or the encoder are not chased.
pub fn request_body(system: SystemPrompt, req: &Request) -> Result<Vec<u8>, ModelError> {
    if req.model.is_empty() {
        return Err(err(AI_MODEL_MISSING));
    }
    if !crate::prompt::model_name_ok(&req.model) {
        return Err(err(AI_MODEL_BAD));
    }
    if req.system != system.text {
        return Err(err(AI_REQUEST_SYSTEM_MISMATCH));
    }
    let body = Body {
        model: &req.model,
        messages: [
            Message {
                role: "system",
                content: system.text,
            },
            Message {
                role: "user",
                content: &req.user,
            },
        ],
        max_tokens: MAX_TOKENS,
        stream: false,
    };
    let mut bytes = serde_json::to_vec(&body).map_err(|_| err(AI_REQUEST_ENCODE))?;
    if bytes.len() > MAX_REQUEST_BODY {
        bytes.fill(0);
        return Err(err(AI_REQUEST_TOO_LARGE));
    }
    Ok(bytes)
}

#[cfg(test)]
#[path = "chat_tests.rs"]
mod tests;

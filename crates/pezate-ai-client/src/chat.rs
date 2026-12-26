// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The answer envelope of an OpenAI-compatible Chat Completions endpoint.
//!
//! Written from the providers' public API reference for the Chat
//! Completions endpoint (the answer fields `choices[].message.content`,
//! `choices[].message.refusal`, `choices[].finish_reason`,
//! `usage.prompt_tokens`, `usage.completion_tokens`).
//!
//! The answer ([`read_answer`]) is read strictly: a size limit, the strict
//! JSON check (one value, no duplicate keys, nesting at most
//! [`MAX_ANSWER_DEPTH`]), exactly one choice, then only the fields above.
//! Unknown fields are ignored so that a provider adding fields does not
//! break the reader. The content text is returned as it was received; checking it is the job of
//! the caller. Every refusal is a fixed code ([`ModelError`]); no error ever
//! carries any part of the answer.

use pezate_model::json::{check, Strict};
use pezate_model::ModelError;
use serde_json::{Map, Value};

/// Largest answer body, in bytes.
pub const MAX_ANSWER_BODY: usize = 1024 * 1024;

/// Deepest nesting accepted in the answer envelope.
pub const MAX_ANSWER_DEPTH: usize = 8;

/// The answer body is over [`MAX_ANSWER_BODY`].
pub const AI_RESPONSE_TOO_LARGE: &str = "ai_response_too_large";
/// The answer body is not UTF-8, not JSON, or more than one value.
pub const AI_RESPONSE_NOT_JSON: &str = "ai_response_not_json";
/// The answer is nested deeper than [`MAX_ANSWER_DEPTH`].
pub const AI_RESPONSE_TOO_DEEP: &str = "ai_response_too_deep";
/// A key appears twice in one object of the answer.
pub const AI_RESPONSE_DUPLICATE_KEY: &str = "ai_response_duplicate_key";
/// The answer is not a JSON object.
pub const AI_RESPONSE_NOT_OBJECT: &str = "ai_response_not_object";
/// `choices` is missing, not an array, or empty.
pub const AI_CHOICES_MISSING: &str = "ai_choices_missing";
/// `choices` has more than one element. One is asked for (no `n` is
/// sent), so more is not an answer to this request.
pub const AI_CHOICES_MANY: &str = "ai_choices_many";
/// `choices[0]` is not an object, or its `message` is missing or not an
/// object.
pub const AI_CHOICE_BAD: &str = "ai_choice_bad";
/// `message.refusal` is present and is neither null nor the empty string.
pub const AI_MODEL_REFUSED: &str = "ai_model_refused";
/// `finish_reason` is missing, null or not a string.
pub const AI_FINISH_REASON_BAD: &str = "ai_finish_reason_bad";
/// `finish_reason` is `length`: the answer was cut at the output limit.
pub const AI_ANSWER_TRUNCATED: &str = "ai_answer_truncated";
/// `finish_reason` is a string other than `stop` and `length`.
pub const AI_FINISH_REASON: &str = "ai_finish_reason";
/// `message.content` is missing or null.
pub const AI_CONTENT_MISSING: &str = "ai_content_missing";
/// `message.content` is present but not a string.
pub const AI_CONTENT_BAD: &str = "ai_content_bad";
/// `usage` is not an object, or a token count in it is not a
/// non-negative integer that fits in 64 bits.
pub const AI_USAGE_BAD: &str = "ai_usage_bad";

/// The answer the envelope carried.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatAnswer {
    /// `choices[0].message.content`, exactly as received. Untrusted.
    pub text: String,
    /// `usage.prompt_tokens`, or 0 when not reported.
    pub input_tokens: u64,
    /// `usage.completion_tokens`, or 0 when not reported.
    pub output_tokens: u64,
    /// Whether `usage` or one of its two counts was missing or null.
    pub usage_missing: bool,
}

fn err(code: &'static str) -> ModelError {
    ModelError { code }
}

/// Read the body of a 200 answer. See the module documentation for what
/// is read and in which order; the first problem found is the code.
pub fn read_answer(body: &[u8]) -> Result<ChatAnswer, ModelError> {
    if body.len() > MAX_ANSWER_BODY {
        return Err(err(AI_RESPONSE_TOO_LARGE));
    }
    let text = std::str::from_utf8(body).map_err(|_| err(AI_RESPONSE_NOT_JSON))?;
    check(text, MAX_ANSWER_DEPTH).map_err(|e| {
        err(match e {
            Strict::TooDeep => AI_RESPONSE_TOO_DEEP,
            Strict::DuplicateKey => AI_RESPONSE_DUPLICATE_KEY,
            Strict::Syntax | Strict::Multiple | Strict::Trailing => AI_RESPONSE_NOT_JSON,
        })
    })?;
    let value: Value = serde_json::from_str(text).map_err(|_| err(AI_RESPONSE_NOT_JSON))?;
    let Value::Object(mut top) = value else {
        return Err(err(AI_RESPONSE_NOT_OBJECT));
    };

    let (input_tokens, output_tokens, usage_missing) = read_usage(top.get("usage"))?;

    // Exactly one choice. The count is checked before the element, so
    // several choices are refused whatever the first one looks like.
    let mut choice = match top.remove("choices") {
        Some(Value::Array(mut choices)) => match choices.len() {
            0 => return Err(err(AI_CHOICES_MISSING)),
            1 => match choices.swap_remove(0) {
                Value::Object(c) => c,
                _ => return Err(err(AI_CHOICE_BAD)),
            },
            _ => return Err(err(AI_CHOICES_MANY)),
        },
        _ => return Err(err(AI_CHOICES_MISSING)),
    };
    let mut message = match choice.remove("message") {
        Some(Value::Object(m)) => m,
        _ => return Err(err(AI_CHOICE_BAD)),
    };

    // A refusal wins over everything else, whatever finish_reason says.
    // Absent, null and the empty string all mean "no refusal": at least
    // one OpenAI-compatible layer documents this field as always empty,
    // and refusing on "" would turn away every answer it gives. Any other
    // value (a non-empty string, or anything that is not a string) is a
    // refusal.
    if !matches!(message.get("refusal"), None | Some(Value::Null))
        && message.get("refusal") != Some(&Value::String(String::new()))
    {
        return Err(err(AI_MODEL_REFUSED));
    }
    match choice.get("finish_reason") {
        Some(Value::String(r)) if r == "stop" => {}
        Some(Value::String(r)) if r == "length" => return Err(err(AI_ANSWER_TRUNCATED)),
        Some(Value::String(_)) => return Err(err(AI_FINISH_REASON)),
        _ => return Err(err(AI_FINISH_REASON_BAD)),
    }
    let text = match message.remove("content") {
        Some(Value::String(s)) => s,
        None | Some(Value::Null) => return Err(err(AI_CONTENT_MISSING)),
        Some(_) => return Err(err(AI_CONTENT_BAD)),
    };
    Ok(ChatAnswer {
        text,
        input_tokens,
        output_tokens,
        usage_missing,
    })
}

/// `(prompt_tokens, completion_tokens, missing)`. A missing or null
/// `usage`, or a missing or null count, reads as 0 and sets `missing`.
fn read_usage(usage: Option<&Value>) -> Result<(u64, u64, bool), ModelError> {
    let usage: &Map<String, Value> = match usage {
        None | Some(Value::Null) => return Ok((0, 0, true)),
        Some(Value::Object(u)) => u,
        Some(_) => return Err(err(AI_USAGE_BAD)),
    };
    let count = |name: &str| -> Result<Option<u64>, ModelError> {
        match usage.get(name) {
            None | Some(Value::Null) => Ok(None),
            Some(v) => v.as_u64().map(Some).ok_or(err(AI_USAGE_BAD)),
        }
    };
    let input = count("prompt_tokens")?;
    let output = count("completion_tokens")?;
    Ok((
        input.unwrap_or(0),
        output.unwrap_or(0),
        input.is_none() || output.is_none(),
    ))
}

#[cfg(test)]
#[path = "chat_tests.rs"]
mod tests;

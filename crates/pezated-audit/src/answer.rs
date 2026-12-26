// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Reading the model's answer, strictly and without repair.
//!
//! The answer must be exactly one JSON object `{"marks":[...]}`, each mark
//! exactly `{"step":N,"line":L,"kind":K}` with no other key, no key twice,
//! nothing before or after the object but JSON whitespace. Every mark must
//! fit the procedure: a step that exists, a line of its canonical script
//! (0 for the whole step, and only 0 for a step without a script), a kind
//! of [`crate::prompt::MODEL_KINDS`]; at most
//! [`pezate_ipc::MAX_AUDIT_MARKS`] marks together with the auditor's own,
//! and no mark twice. Anything else refuses the whole answer: a mark is
//! never dropped, moved or guessed, as the planner never repairs its
//! model's answer either.

use pezate_ipc::{AuditMark, MarkKind, MAX_AUDIT_MARKS};
use pezate_model::json::{self, Strict};
use serde::Deserialize;

use crate::prompt::MODEL_KINDS;

/// Not one JSON value.
pub const ANSWER_NOT_JSON: &str = "answer_not_json";
/// Text after the JSON value, or a second value.
pub const ANSWER_TRAILING_TEXT: &str = "answer_trailing_text";
/// Nested deeper than the answer's form.
pub const ANSWER_TOO_DEEP: &str = "answer_too_deep";
/// A key twice in one object.
pub const ANSWER_DUPLICATE_KEY: &str = "answer_duplicate_key";
/// Not the answer's form: a missing or unknown key, or a wrong type.
pub const ANSWER_BAD_SHAPE: &str = "answer_bad_shape";
/// A kind that is not one of the model's kinds.
pub const ANSWER_UNKNOWN_KIND: &str = "answer_unknown_kind";
/// More marks than may be sent.
pub const ANSWER_TOO_MANY_MARKS: &str = "answer_too_many_marks";
/// A step the procedure does not have.
pub const ANSWER_BAD_STEP: &str = "answer_bad_step";
/// A line the step does not have.
pub const ANSWER_BAD_LINE: &str = "answer_bad_line";
/// The same mark twice.
pub const ANSWER_DUPLICATE_MARK: &str = "answer_duplicate_mark";

/// Every code [`parse`] gives.
pub const ANSWER_CODES: &[&str] = &[
    ANSWER_NOT_JSON,
    ANSWER_TRAILING_TEXT,
    ANSWER_TOO_DEEP,
    ANSWER_DUPLICATE_KEY,
    ANSWER_BAD_SHAPE,
    ANSWER_UNKNOWN_KIND,
    ANSWER_TOO_MANY_MARKS,
    ANSWER_BAD_STEP,
    ANSWER_BAD_LINE,
    ANSWER_DUPLICATE_MARK,
];

/// The nesting of the form: object, array, object.
const DEPTH: usize = 3;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Answer {
    marks: Vec<RawMark>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMark {
    step: u32,
    line: u32,
    kind: String,
}

fn kind_of(code: &str) -> Option<MarkKind> {
    MODEL_KINDS.iter().copied().find(|k| k.code() == code)
}

/// Read the model's answer `text` for a procedure of the given shape
/// ([`crate::prompt::shape`]). `own` is the number of marks the auditor
/// adds itself, which share the limit. Returns the marks in the order
/// given, or the code of the first fault.
pub fn parse(
    text: &str,
    shape: &[Option<usize>],
    own: usize,
) -> Result<Vec<AuditMark>, &'static str> {
    json::check(text, DEPTH).map_err(|e| match e {
        Strict::Syntax => ANSWER_NOT_JSON,
        Strict::Multiple | Strict::Trailing => ANSWER_TRAILING_TEXT,
        Strict::TooDeep => ANSWER_TOO_DEEP,
        Strict::DuplicateKey => ANSWER_DUPLICATE_KEY,
    })?;
    let a: Answer = serde_json::from_str(text).map_err(|_| ANSWER_BAD_SHAPE)?;
    if a.marks.len() > MAX_AUDIT_MARKS || a.marks.len() + own > MAX_AUDIT_MARKS {
        return Err(ANSWER_TOO_MANY_MARKS);
    }
    let mut out: Vec<AuditMark> = Vec::with_capacity(a.marks.len());
    for m in &a.marks {
        let kind = kind_of(&m.kind).ok_or(ANSWER_UNKNOWN_KIND)?;
        let lines = shape.get(m.step as usize).ok_or(ANSWER_BAD_STEP)?;
        let line_ok = match lines {
            Some(n) => m.line as usize <= *n,
            None => m.line == 0,
        };
        if !line_ok {
            return Err(ANSWER_BAD_LINE);
        }
        let mark = AuditMark {
            step: m.step,
            line: m.line,
            kind,
        };
        if out.contains(&mark) {
            return Err(ANSWER_DUPLICATE_MARK);
        }
        out.push(mark);
    }
    Ok(out)
}

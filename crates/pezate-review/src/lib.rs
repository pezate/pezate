// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! What a person is shown before confirming, and the answer.
//!
//! Two parts of pezate take part in a confirmation. The deciding part
//! knows what will be done (the approval record to sign, the files to
//! write) and makes one [`Review`]: the lines to draw, each with its kind,
//! the check value of what the lines describe, and the kind of question.
//! The drawing part shows those lines, lets the person page through them,
//! and gives back one [`Answer`]: a [`Confirm`], or [`Answer::Stop`].
//!
//! The rules the types keep:
//!
//! - A [`Review`] is made once, by [`Review::new`], and cannot be changed:
//!   no line can be added, dropped or reordered afterwards.
//! - Every line is display text. A line with a character that is not safe
//!   on a terminal ([`pezate_render::is_unsafe`]) is refused; nothing is
//!   escaped here. Escaping is the work of `pezate-render`, done by
//!   whoever made the line, and this is the second check behind it.
//! - Text written by an AI model goes in [`RowKind::Ai`] rows only. No row
//!   of another kind may start with the AI line prefix, and the row itself
//!   carries no colour or attribute: how a kind looks is decided by the
//!   code that draws it.
//! - The question asked is chosen by [`QuestionKind`], in code. It is
//!   never built from the rows.
//! - A [`Confirm`] takes its check value from the [`Review`] it answers.
//!   The drawing part has no place to write a hash of its own.
//! - A [`Confirm`] needs a [`ReadToEnd`] made for the same review: the
//!   last line of what is being confirmed was put on the screen.
//! - A [`Confirm`] and a [`ReadToEnd`] carry the kind of question of
//!   their review. A yes to "reject this plan" is not a yes to "approve
//!   this plan", though both name the same record.
//! - There is no type here that carries a secret: no key, no passphrase,
//!   no file content as bytes.
//!
//! What a confirmation does **not** do: it does not approve anything. An
//! approval is bound by the person's signature over the approval record,
//! which the executor verifies; the check value only stops the wrong
//! record from being signed after another one was read. This crate has no
//! function that decides an approval, and compares check values only with
//! `==`.
//!
//! [`frame`] holds the byte form of both messages, for the case where the
//! two parts are two processes.

pub mod frame;

#[cfg(test)]
mod tests;

use std::sync::atomic::{AtomicUsize, Ordering};

use pezate_render::ai::AI_LINE_PREFIX;

/// The number the next [`Review`] made in this process gets.
static NEXT_SERIAL: AtomicUsize = AtomicUsize::new(0);

/// The most rows of one [`Review`].
pub const MAX_ROWS: usize = 65_536;
/// The most bytes of one row: its text and, for a [`RowKind::Value`] row,
/// its values and their names.
pub const MAX_ROW_BYTES: usize = 16 * 1024;
/// The most bytes of one [`Review`] in its byte form
/// ([`frame::encode_review`]). The same limit holds when the review never
/// leaves the process. A review over a limit is not shown cut short: it is
/// not made at all.
pub const MAX_REVIEW_BYTES: usize = 1024 * 1024;
/// The most values of one [`RowKind::Value`] row.
pub const MAX_VALUES: usize = 8;
/// The most bytes of the name of a value.
pub const MAX_NAME_BYTES: usize = 32;
/// The most bytes of each identifier of [`CheckValue::Approval`].
pub const MAX_ID_BYTES: usize = 128;

/// Why a [`Review`], a [`Row`], a [`CheckValue`] or a [`Confirm`] was
/// refused. [`Refused::code`] is a fixed word; nothing of the refused text
/// is repeated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// A review needs at least one row.
    NoRows,
    /// More than [`MAX_ROWS`] rows.
    TooManyRows,
    /// A row over [`MAX_ROW_BYTES`].
    RowTooLong,
    /// The review is over [`MAX_REVIEW_BYTES`].
    TooLarge,
    /// A character that is not safe on a terminal.
    UnsafeCharacter,
    /// A row that is not [`RowKind::Ai`] starts with the AI line prefix.
    AiPrefix,
    /// The values of a [`RowKind::Value`] row: too many, a bad name, a name
    /// twice, a value that is not printable ASCII, or a placeholder of the
    /// template that is not there exactly once.
    BadValues,
    /// An identifier of a check value is empty, too long or not printable
    /// ASCII without spaces.
    BadCheckValue,
    /// The check value is not of the kind the question needs.
    WrongCheckKind,
    /// The [`ReadToEnd`] was made for another review.
    NotThisReview,
    /// The person did not answer yes.
    NotConfirmed,
}

impl Refused {
    /// The fixed word of this refusal.
    pub fn code(self) -> &'static str {
        match self {
            Refused::NoRows => "review_empty",
            Refused::TooManyRows => "review_too_many_rows",
            Refused::RowTooLong => "review_row_too_long",
            Refused::TooLarge => "review_too_large",
            Refused::UnsafeCharacter => "review_unsafe_character",
            Refused::AiPrefix => "review_ai_prefix",
            Refused::BadValues => "review_bad_values",
            Refused::BadCheckValue => "review_bad_check_value",
            Refused::WrongCheckKind => "review_wrong_check_kind",
            Refused::NotThisReview => "review_not_read",
            Refused::NotConfirmed => "review_not_confirmed",
        }
    }
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for Refused {}

/// What a row is, which decides how it is drawn and whether it is
/// translated. The drawing code alone decides colours and attributes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowKind {
    /// A fixed sentence of pezate, the whole line in English. The drawing
    /// part may look the whole line up in its translation table.
    Fixed,
    /// A fixed template of pezate with named values. The drawing part may
    /// look the template up; each value is put in through
    /// `pezate_render::ident`.
    Value,
    /// Content that is never translated: a line of a file, of a diff, a
    /// name.
    Data,
    /// Text written by an AI model, without the AI line prefix. The
    /// drawing part puts the prefix at the start of every line it draws
    /// for this row.
    Ai,
    /// One finished line of the screen `pezate show` prints: a fact pezate
    /// found or a part of the plan being approved, already translated and
    /// escaped by the code that made the screen. Never text written by an
    /// AI model.
    Shown,
}

/// One line to draw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    kind: RowKind,
    text: String,
    values: Vec<(String, String)>,
}

fn any_unsafe(s: &str) -> bool {
    s.chars().any(pezate_render::is_unsafe)
}

/// Printable ASCII, the space included.
fn printable_ascii(s: &str) -> bool {
    s.bytes().all(|b| (b' '..=b'~').contains(&b))
}

fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_NAME_BYTES
        && s.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
}

impl Row {
    fn plain(kind: RowKind, text: &str) -> Result<Row, Refused> {
        let row = Row {
            kind,
            text: text.to_string(),
            values: Vec::new(),
        };
        row.check()?;
        Ok(row)
    }

    /// A fixed sentence of pezate ([`RowKind::Fixed`]).
    pub fn fixed(text: &str) -> Result<Row, Refused> {
        Row::plain(RowKind::Fixed, text)
    }

    /// Content that is not translated ([`RowKind::Data`]).
    pub fn data(text: &str) -> Result<Row, Refused> {
        Row::plain(RowKind::Data, text)
    }

    /// Text written by an AI model ([`RowKind::Ai`]), without the AI line
    /// prefix.
    pub fn ai(text: &str) -> Result<Row, Refused> {
        Row::plain(RowKind::Ai, text)
    }

    /// One finished line of the `pezate show` screen ([`RowKind::Shown`]).
    pub fn shown(text: &str) -> Result<Row, Refused> {
        Row::plain(RowKind::Shown, text)
    }

    /// A fixed template with its values ([`RowKind::Value`]). Each name is
    /// 1 to [`MAX_NAME_BYTES`] of `a-z` and `_`, and `{name}` must be in
    /// the template exactly once. Each value is printable ASCII (it is
    /// something a person compares exactly) and does not start with the
    /// AI line prefix.
    pub fn value(template: &str, values: &[(&str, &str)]) -> Result<Row, Refused> {
        let row = Row {
            kind: RowKind::Value,
            text: template.to_string(),
            values: values
                .iter()
                .map(|(n, v)| (n.to_string(), v.to_string()))
                .collect(),
        };
        row.check()?;
        Ok(row)
    }

    /// Every rule of one row. Run by each constructor, and so again when a
    /// row is read from its byte form.
    fn check(&self) -> Result<(), Refused> {
        if self.bytes() > MAX_ROW_BYTES {
            return Err(Refused::RowTooLong);
        }
        if any_unsafe(&self.text) {
            return Err(Refused::UnsafeCharacter);
        }
        if self.kind != RowKind::Ai && self.text.starts_with(AI_LINE_PREFIX) {
            return Err(Refused::AiPrefix);
        }
        if self.kind != RowKind::Value {
            return if self.values.is_empty() {
                Ok(())
            } else {
                Err(Refused::BadValues)
            };
        }
        if self.values.len() > MAX_VALUES {
            return Err(Refused::BadValues);
        }
        for (i, (name, value)) in self.values.iter().enumerate() {
            if !valid_name(name) || !printable_ascii(value) {
                return Err(Refused::BadValues);
            }
            // A value put at the start of its line must not turn the
            // line into one that reads as AI text.
            if value.starts_with(AI_LINE_PREFIX) {
                return Err(Refused::AiPrefix);
            }
            if self.values[..i].iter().any(|(n, _)| n == name) {
                return Err(Refused::BadValues);
            }
            let placeholder = format!("{{{name}}}");
            if self.text.matches(&placeholder).count() != 1 {
                return Err(Refused::BadValues);
            }
        }
        Ok(())
    }

    /// The bytes counted against [`MAX_ROW_BYTES`].
    fn bytes(&self) -> usize {
        self.values
            .iter()
            .fold(self.text.len(), |n, (name, value)| {
                n.saturating_add(name.len()).saturating_add(value.len())
            })
    }

    /// The kind of this row.
    pub fn kind(&self) -> RowKind {
        self.kind
    }

    /// The text: the line itself, or the template of a
    /// [`RowKind::Value`] row.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// The named values of a [`RowKind::Value`] row; empty for any other
    /// kind.
    pub fn values(&self) -> &[(String, String)] {
        &self.values
    }
}

/// The value that ties a [`Confirm`] to what its [`Review`] described.
///
/// It tells one review from another. It is not a proof of anything: an
/// approval is decided by the signature over the approval record, never by
/// this value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckValue(Check);

#[derive(Debug, Clone, PartialEq, Eq)]
enum Check {
    Approval {
        plan_hash: String,
        approval_id: String,
    },
    Setup {
        h: [u8; 32],
    },
}

/// Which kind a [`CheckValue`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckKind {
    /// The `plan_hash` and `approval_id` of an approval record.
    Approval,
    /// The 32-byte value of what the setup is about to write.
    Setup,
}

fn valid_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_ID_BYTES && s.bytes().all(|b| b.is_ascii_graphic())
}

impl CheckValue {
    /// The check value of an approval: the `plan_hash` and the
    /// `approval_id` of the record that would be signed. Each is 1 to
    /// [`MAX_ID_BYTES`] of printable ASCII without spaces.
    pub fn approval(plan_hash: &str, approval_id: &str) -> Result<CheckValue, Refused> {
        if !valid_id(plan_hash) || !valid_id(approval_id) {
            return Err(Refused::BadCheckValue);
        }
        Ok(CheckValue(Check::Approval {
            plan_hash: plan_hash.to_string(),
            approval_id: approval_id.to_string(),
        }))
    }

    /// The check value of a setup: the 32 bytes the deciding part computed
    /// over what it is about to write.
    pub fn setup(h: [u8; 32]) -> CheckValue {
        CheckValue(Check::Setup { h })
    }

    /// Which kind this is.
    pub fn kind(&self) -> CheckKind {
        match self.0 {
            Check::Approval { .. } => CheckKind::Approval,
            Check::Setup { .. } => CheckKind::Setup,
        }
    }

    /// The `plan_hash` and the `approval_id`, when this is
    /// [`CheckKind::Approval`].
    pub fn approval_ids(&self) -> Option<(&str, &str)> {
        match &self.0 {
            Check::Approval {
                plan_hash,
                approval_id,
            } => Some((plan_hash, approval_id)),
            Check::Setup { .. } => None,
        }
    }

    /// The 32 bytes, when this is [`CheckKind::Setup`].
    pub fn setup_bytes(&self) -> Option<&[u8; 32]> {
        match &self.0 {
            Check::Setup { h } => Some(h),
            Check::Approval { .. } => None,
        }
    }
}

/// What the person is asked after reading. The words of the question
/// belong to the code that asks, chosen by this kind; no row of the review
/// takes part in them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuestionKind {
    /// Approve stage 1 of a plan.
    ApproveStage1,
    /// Reject a plan.
    Reject,
    /// Let the setup write the configuration.
    SetupWrite,
}

impl QuestionKind {
    /// The kind of check value a review with this question carries.
    pub fn check_kind(self) -> CheckKind {
        match self {
            QuestionKind::ApproveStage1 | QuestionKind::Reject => CheckKind::Approval,
            QuestionKind::SetupWrite => CheckKind::Setup,
        }
    }
}

/// Everything the drawing part is given: the question, the check value and
/// the rows, in order. Made once and never changed.
///
/// Two reviews are equal (`==`) when they ask the same question about the
/// same check value with the same rows. Each review made also has a
/// serial number of its own within the process, which is not part of
/// that comparison and not part of the byte form: it is what a
/// [`ReadToEnd`] names, so that the mark of one review does not answer
/// another one built again from the same content. A clone is the same
/// review and keeps the number.
#[derive(Debug, Clone)]
pub struct Review {
    question: QuestionKind,
    check: CheckValue,
    rows: Vec<Row>,
    serial: usize,
}

impl PartialEq for Review {
    fn eq(&self, other: &Review) -> bool {
        self.question == other.question && self.check == other.check && self.rows == other.rows
    }
}

impl Eq for Review {}

impl Review {
    /// Make a review, or refuse it whole. Nothing is cut to fit: a review
    /// with no row, with more than [`MAX_ROWS`] rows, or over
    /// [`MAX_REVIEW_BYTES`] in its byte form is refused, and so is a check
    /// value of the wrong kind for the question. Each row was already
    /// checked when it was made.
    pub fn new(
        question: QuestionKind,
        check: CheckValue,
        rows: Vec<Row>,
    ) -> Result<Review, Refused> {
        if check.kind() != question.check_kind() {
            return Err(Refused::WrongCheckKind);
        }
        if rows.is_empty() {
            return Err(Refused::NoRows);
        }
        if rows.len() > MAX_ROWS {
            return Err(Refused::TooManyRows);
        }
        let mut review = Review {
            question,
            check,
            rows,
            serial: 0,
        };
        if frame::review_len(&review) > MAX_REVIEW_BYTES {
            return Err(Refused::TooLarge);
        }
        // One number for each review made. It only tells the reviews of
        // one process apart, so wrapping around after `usize::MAX` of
        // them is of no concern.
        review.serial = NEXT_SERIAL.fetch_add(1, Ordering::Relaxed);
        Ok(review)
    }

    /// The kind of question to ask after the rows were read.
    pub fn question(&self) -> QuestionKind {
        self.question
    }

    /// The check value of what the rows describe.
    pub fn check(&self) -> &CheckValue {
        &self.check
    }

    /// The rows, in the order to draw them.
    pub fn rows(&self) -> &[Row] {
        &self.rows
    }

    /// The bytes of all rows, compared by a [`ReadToEnd`] next to the
    /// serial number, the question, the check value and the number of
    /// rows.
    fn row_bytes(&self) -> usize {
        self.rows
            .iter()
            .fold(0usize, |n, r| n.saturating_add(r.bytes()))
    }
}

/// The last row of one review was put on the screen.
///
/// Reaching the end by a jump counts: what this records is that the end of
/// what is being confirmed was shown, not that every page was looked at.
/// Its use is to keep a key typed or pasted before the content appeared
/// from confirming it.
///
/// It names the review it was made for: its serial number within the
/// process, the kind of its question, its check value and the size of
/// its rows. So it cannot be used with another review, not even one that
/// asks another question about the same record or one built again from
/// the same content, and it cannot be copied.
#[derive(Debug, PartialEq, Eq)]
pub struct ReadToEnd {
    serial: usize,
    question: QuestionKind,
    check: CheckValue,
    rows: usize,
    row_bytes: usize,
}

impl ReadToEnd {
    /// State that the last row of `review` was drawn.
    ///
    /// Only the paging state of `pezate-review-read` calls this, at the
    /// moment its window holding the last line was drawn; a test of that
    /// crate reads the sources of the workspace and fails when any other
    /// code names this function.
    pub fn last_row_was_drawn(review: &Review) -> ReadToEnd {
        ReadToEnd {
            serial: review.serial,
            question: review.question,
            check: review.check.clone(),
            rows: review.rows.len(),
            row_bytes: review.row_bytes(),
        }
    }

    fn is_for(&self, review: &Review) -> bool {
        self.serial == review.serial
            && self.question == review.question
            && self.check == review.check
            && self.rows == review.rows.len()
            && self.row_bytes == review.row_bytes()
    }
}

/// The answer "yes" to one review: the kind of its question and its check
/// value exactly as they were given, that its last row was shown, and
/// that the person answered yes to that question.
///
/// Holding a `Confirm` approves nothing. For an approval, the caller goes
/// on to the signature only when [`Confirm::question`] is the question it
/// asked and [`Confirm::check`] equals the check value of the record it is
/// about to sign, and the signature is what the executor accepts.
#[derive(Debug, PartialEq, Eq)]
pub struct Confirm {
    question: QuestionKind,
    check: CheckValue,
    read: ReadToEnd,
}

impl Confirm {
    /// The answer to `review`. `read` must have been made for this review;
    /// `yes` is whether the person answered yes to the question, and
    /// anything else is refused: there is no `Confirm` that says no (that
    /// is [`Answer::Stop`]).
    ///
    /// The kind of question and the check value are copied from
    /// `review`; the caller cannot give either.
    pub fn new(review: &Review, read: ReadToEnd, yes: bool) -> Result<Confirm, Refused> {
        if !read.is_for(review) {
            return Err(Refused::NotThisReview);
        }
        if !yes {
            return Err(Refused::NotConfirmed);
        }
        Ok(Confirm {
            question: review.question,
            check: review.check.clone(),
            read,
        })
    }

    /// The kind of question the person answered yes to.
    pub fn question(&self) -> QuestionKind {
        self.question
    }

    /// The check value of the review that was answered.
    pub fn check(&self) -> &CheckValue {
        &self.check
    }

    /// The record that the last row was shown.
    pub fn read(&self) -> &ReadToEnd {
        &self.read
    }
}

/// What the drawing part gives back.
#[derive(Debug, PartialEq, Eq)]
pub enum Answer {
    /// The person read to the end and answered yes.
    Confirm(Confirm),
    /// Anything else: the person left, answered no, or the review could
    /// not be shown.
    Stop,
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The byte form of a [`Review`] and of a [`Confirm`], for the case where
//! the deciding part and the drawing part are two processes. (An approval
//! in `pezate` is one process and hands the types over as they are.)
//!
//! On a stream, each message is a frame: a 4-byte ASCII tag ([`REVIEW`] or
//! [`CONFIRM`]), the payload length as a 4-byte big-endian unsigned
//! number, then the payload. [`read_frame`] refuses any other tag and a
//! length over the limit of the tag before it reads the payload.
//!
//! The payload of [`REVIEW`], every number big-endian:
//!
//! ```text
//! "pezate-review/1\n"
//! question      1 byte   1 approve stage 1, 2 reject, 3 setup write
//! check value   1 byte   1 approval, 2 setup
//!   approval:   1 byte length, plan_hash, 1 byte length, approval_id
//!   setup:      32 bytes
//! rows          4 bytes  the number of rows
//! each row:     1 byte   1 fixed, 2 value, 3 data, 4 AI, 5 shown
//!               4 bytes  length, then the text (UTF-8)
//!   value rows: 1 byte   the number of values, then for each:
//!               1 byte length, name, 4 bytes length, value
//! ```
//!
//! Nothing may follow the last row. [`decode_review`] refuses a payload
//! that is cut short, has bytes left over, an unknown number where a kind
//! is expected, a length over its limit, or text that is not UTF-8, and
//! then builds the review through [`Review::new`], so every rule of the
//! types holds for a decoded review too.
//!
//! The payload of [`CONFIRM`]:
//!
//! ```text
//! "pezate-confirm/1\n"
//! question      1 byte   as above: the question that was answered
//! check value   as above
//! read          1 byte   1: the last row was shown
//! yes           1 byte   1: the person answered yes
//! ```
//!
//! There is one valid payload for each question and check value, and no
//! decoder for it. The deciding part computes that payload itself with
//! [`confirm_payload`] from the question and the check value it sent, and
//! takes the answer only when the bytes it received are equal to it. A
//! payload that is cut short, longer, for another question (a yes to
//! "reject" where "approve" was asked, about the same record), for
//! another check value, or with another byte for "read" or "yes" is then
//! simply not equal.
//!
//! Neither payload has a place for a secret: a row is display text, and
//! the check value is a hash or an identifier.

use std::io::{self, Read, Write};

use crate::{
    Check, CheckValue, Confirm, QuestionKind, Refused, Review, Row, RowKind, MAX_ID_BYTES,
    MAX_NAME_BYTES, MAX_REVIEW_BYTES, MAX_ROWS, MAX_ROW_BYTES, MAX_VALUES,
};

/// The tag of a frame that holds a review.
pub const REVIEW: [u8; 4] = *b"REVW";
/// The tag of a frame that holds the answer yes.
pub const CONFIRM: [u8; 4] = *b"CNFM";

/// The first bytes of a [`REVIEW`] payload.
pub const REVIEW_MAGIC: &[u8] = b"pezate-review/1\n";
/// The first bytes of a [`CONFIRM`] payload.
pub const CONFIRM_MAGIC: &[u8] = b"pezate-confirm/1\n";

/// The most bytes of a [`CONFIRM`] payload: the magic, the question, the
/// largest check value and the two last bytes fit.
pub const MAX_CONFIRM_BYTES: usize = 512;

/// The largest payload of `tag`, or `None` for a tag that is not one of
/// this crate's.
pub fn limit(tag: [u8; 4]) -> Option<usize> {
    match &tag {
        b"REVW" => Some(MAX_REVIEW_BYTES),
        b"CNFM" => Some(MAX_CONFIRM_BYTES),
        _ => None,
    }
}

/// Why a frame or a payload was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// The stream ended before or inside the frame.
    Closed,
    /// Reading or writing failed.
    Io(io::ErrorKind),
    /// The tag is not the expected one.
    Tag,
    /// The length is over the limit of the tag, or of a field.
    TooLong,
    /// The payload does not start with the expected first bytes.
    Magic,
    /// The payload ends inside a field.
    Short,
    /// Bytes follow the last field.
    Trailing,
    /// A number that names a kind is not a known one.
    UnknownKind,
    /// A text is not UTF-8.
    NotUtf8,
    /// The fields were read, and the types refused what they hold.
    Refused(Refused),
}

impl FrameError {
    /// The fixed word of this refusal.
    pub fn code(self) -> &'static str {
        match self {
            FrameError::Closed => "review_frame_closed",
            FrameError::Io(_) => "review_frame_io",
            FrameError::Tag => "review_frame_tag",
            FrameError::TooLong => "review_frame_too_long",
            FrameError::Magic => "review_frame_magic",
            FrameError::Short => "review_frame_short",
            FrameError::Trailing => "review_frame_trailing",
            FrameError::UnknownKind => "review_frame_unknown_kind",
            FrameError::NotUtf8 => "review_frame_not_utf8",
            FrameError::Refused(r) => r.code(),
        }
    }
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for FrameError {}

fn io_error(e: &io::Error) -> FrameError {
    if e.kind() == io::ErrorKind::UnexpectedEof {
        FrameError::Closed
    } else {
        FrameError::Io(e.kind())
    }
}

/// Write one frame. A payload over the limit of `tag` is not written.
pub fn write_frame<W: Write>(w: &mut W, tag: [u8; 4], payload: &[u8]) -> Result<(), FrameError> {
    let max = limit(tag).ok_or(FrameError::Tag)?;
    if payload.len() > max {
        return Err(FrameError::TooLong);
    }
    let n = u32::try_from(payload.len()).map_err(|_| FrameError::TooLong)?;
    let mut header = [0u8; 8];
    header[..4].copy_from_slice(&tag);
    header[4..].copy_from_slice(&n.to_be_bytes());
    w.write_all(&header).map_err(|e| io_error(&e))?;
    w.write_all(payload).map_err(|e| io_error(&e))?;
    w.flush().map_err(|e| io_error(&e))
}

/// Read one frame with the tag `tag` and give its payload.
///
/// The tag and the length are checked before a byte of the payload is
/// read, and no more than the stated length is read, so the bytes of a
/// following frame stay in `r`.
pub fn read_frame<R: Read>(r: &mut R, tag: [u8; 4]) -> Result<Vec<u8>, FrameError> {
    let max = limit(tag).ok_or(FrameError::Tag)?;
    let mut header = [0u8; 8];
    r.read_exact(&mut header).map_err(|e| io_error(&e))?;
    if header[..4] != tag {
        return Err(FrameError::Tag);
    }
    let n = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
    let n = usize::try_from(n).map_err(|_| FrameError::TooLong)?;
    if n > max {
        return Err(FrameError::TooLong);
    }
    // Grows as the bytes arrive: a header that promises much and sends
    // nothing reserves nothing.
    let mut payload = Vec::new();
    let got = r
        .take(n as u64)
        .read_to_end(&mut payload)
        .map_err(|e| io_error(&e))?;
    if got != n {
        return Err(FrameError::Closed);
    }
    Ok(payload)
}

fn question_byte(q: QuestionKind) -> u8 {
    match q {
        QuestionKind::ApproveStage1 => 1,
        QuestionKind::Reject => 2,
        QuestionKind::SetupWrite => 3,
    }
}

fn kind_byte(k: RowKind) -> u8 {
    match k {
        RowKind::Fixed => 1,
        RowKind::Value => 2,
        RowKind::Data => 3,
        RowKind::Ai => 4,
        RowKind::Shown => 5,
    }
}

fn check_len(c: &CheckValue) -> usize {
    match &c.0 {
        Check::Approval {
            plan_hash,
            approval_id,
        } => 1 + 1 + plan_hash.len() + 1 + approval_id.len(),
        Check::Setup { .. } => 1 + 32,
    }
}

/// A length that the types already hold under 256.
fn len_u8(n: usize) -> u8 {
    u8::try_from(n).unwrap_or(u8::MAX)
}

/// A length that the types already hold under [`MAX_ROW_BYTES`].
fn len_u32(n: usize) -> [u8; 4] {
    u32::try_from(n).unwrap_or(u32::MAX).to_be_bytes()
}

fn push_check(out: &mut Vec<u8>, c: &CheckValue) {
    match &c.0 {
        Check::Approval {
            plan_hash,
            approval_id,
        } => {
            out.push(1);
            out.push(len_u8(plan_hash.len()));
            out.extend_from_slice(plan_hash.as_bytes());
            out.push(len_u8(approval_id.len()));
            out.extend_from_slice(approval_id.as_bytes());
        }
        Check::Setup { h } => {
            out.push(2);
            out.extend_from_slice(h);
        }
    }
}

/// The number of bytes [`encode_review`] gives for `review`, counted
/// without building them.
pub(crate) fn review_len(review: &Review) -> usize {
    let mut n = REVIEW_MAGIC.len() + 1 + check_len(review.check()) + 4;
    for row in review.rows() {
        n = n.saturating_add(1 + 4).saturating_add(row.text().len());
        if row.kind() == RowKind::Value {
            n = n.saturating_add(1);
            for (name, value) in row.values() {
                n = n
                    .saturating_add(1 + 4)
                    .saturating_add(name.len())
                    .saturating_add(value.len());
            }
        }
    }
    n
}

/// The payload of a [`REVIEW`] frame. Never over [`MAX_REVIEW_BYTES`]: a
/// larger review cannot be made.
pub fn encode_review(review: &Review) -> Vec<u8> {
    let mut out = Vec::with_capacity(review_len(review));
    out.extend_from_slice(REVIEW_MAGIC);
    out.push(question_byte(review.question()));
    push_check(&mut out, review.check());
    out.extend_from_slice(&len_u32(review.rows().len()));
    for row in review.rows() {
        out.push(kind_byte(row.kind()));
        out.extend_from_slice(&len_u32(row.text().len()));
        out.extend_from_slice(row.text().as_bytes());
        if row.kind() == RowKind::Value {
            out.push(len_u8(row.values().len()));
            for (name, value) in row.values() {
                out.push(len_u8(name.len()));
                out.extend_from_slice(name.as_bytes());
                out.extend_from_slice(&len_u32(value.len()));
                out.extend_from_slice(value.as_bytes());
            }
        }
    }
    out
}

/// The bytes not read yet.
struct Fields<'a> {
    rest: &'a [u8],
}

impl<'a> Fields<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], FrameError> {
        if n > self.rest.len() {
            return Err(FrameError::Short);
        }
        let (head, tail) = self.rest.split_at(n);
        self.rest = tail;
        Ok(head)
    }

    fn byte(&mut self) -> Result<u8, FrameError> {
        Ok(self.take(1)?[0])
    }

    fn number(&mut self) -> Result<usize, FrameError> {
        let b = self.take(4)?;
        usize::try_from(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
            .map_err(|_| FrameError::TooLong)
    }

    /// A text of `n` bytes, at most `max`. The limit is checked before
    /// the bytes are looked at.
    fn text(&mut self, n: usize, max: usize) -> Result<&'a str, FrameError> {
        if n > max {
            return Err(FrameError::TooLong);
        }
        std::str::from_utf8(self.take(n)?).map_err(|_| FrameError::NotUtf8)
    }
}

fn read_check(f: &mut Fields<'_>) -> Result<CheckValue, FrameError> {
    match f.byte()? {
        1 => {
            let n = usize::from(f.byte()?);
            let plan_hash = f.text(n, MAX_ID_BYTES)?;
            let n = usize::from(f.byte()?);
            let approval_id = f.text(n, MAX_ID_BYTES)?;
            CheckValue::approval(plan_hash, approval_id).map_err(FrameError::Refused)
        }
        2 => {
            let mut h = [0u8; 32];
            h.copy_from_slice(f.take(32)?);
            Ok(CheckValue::setup(h))
        }
        _ => Err(FrameError::UnknownKind),
    }
}

fn read_row(f: &mut Fields<'_>) -> Result<Row, FrameError> {
    let kind = f.byte()?;
    let n = f.number()?;
    let text = f.text(n, MAX_ROW_BYTES)?;
    let row = match kind {
        1 => Row::fixed(text),
        2 => {
            let count = usize::from(f.byte()?);
            if count > MAX_VALUES {
                return Err(FrameError::TooLong);
            }
            let mut values = Vec::with_capacity(count);
            for _ in 0..count {
                let n = usize::from(f.byte()?);
                let name = f.text(n, MAX_NAME_BYTES)?;
                let n = f.number()?;
                let value = f.text(n, MAX_ROW_BYTES)?;
                values.push((name, value));
            }
            Row::value(text, &values)
        }
        3 => Row::data(text),
        4 => Row::ai(text),
        5 => Row::shown(text),
        _ => return Err(FrameError::UnknownKind),
    };
    row.map_err(FrameError::Refused)
}

/// Read the payload of a [`REVIEW`] frame. See the module text for what
/// is refused; nothing is repaired and nothing is skipped.
pub fn decode_review(payload: &[u8]) -> Result<Review, FrameError> {
    if payload.len() > MAX_REVIEW_BYTES {
        return Err(FrameError::TooLong);
    }
    let mut f = Fields { rest: payload };
    if f.take(REVIEW_MAGIC.len()).ok() != Some(REVIEW_MAGIC) {
        return Err(FrameError::Magic);
    }
    let question = match f.byte()? {
        1 => QuestionKind::ApproveStage1,
        2 => QuestionKind::Reject,
        3 => QuestionKind::SetupWrite,
        _ => return Err(FrameError::UnknownKind),
    };
    let check = read_check(&mut f)?;
    let count = f.number()?;
    if count > MAX_ROWS {
        return Err(FrameError::TooLong);
    }
    // Each row takes at least 5 bytes, so a count the payload cannot hold
    // is refused before anything is reserved for it.
    if count > f.rest.len() / 5 {
        return Err(FrameError::Short);
    }
    let mut rows = Vec::with_capacity(count);
    for _ in 0..count {
        rows.push(read_row(&mut f)?);
    }
    if !f.rest.is_empty() {
        return Err(FrameError::Trailing);
    }
    Review::new(question, check, rows).map_err(FrameError::Refused)
}

/// The one payload of a [`CONFIRM`] frame that answers yes to a review
/// that asks `question` about the check value `check`: the question, the
/// value as it is, "the last row was shown" and "yes".
///
/// The deciding part calls this with the question and the check value it
/// sent and compares the result with the bytes it received, with `==`. It
/// decides nothing by itself: for an approval the signature does.
pub fn confirm_payload(question: QuestionKind, check: &CheckValue) -> Vec<u8> {
    let mut out = Vec::with_capacity(CONFIRM_MAGIC.len() + 1 + check_len(check) + 2);
    out.extend_from_slice(CONFIRM_MAGIC);
    out.push(question_byte(question));
    push_check(&mut out, check);
    out.push(1);
    out.push(1);
    out
}

/// The payload of the [`CONFIRM`] frame for `confirm`, as the drawing
/// part sends it. A [`Confirm`] exists only when the last row was shown
/// and the person answered yes, so these are the bytes of
/// [`confirm_payload`] for its question and its check value.
pub fn encode_confirm(confirm: &Confirm) -> Vec<u8> {
    confirm_payload(confirm.question(), confirm.check())
}

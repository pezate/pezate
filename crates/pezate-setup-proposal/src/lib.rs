// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The setup proposal `pezate-setup-proposal/1`: what the AI may answer
//! during first-time setup, how strictly it is read, which settings it
//! may change, and how a chosen set of changes is merged into
//! `pezate.toml`.
//!
//! The AI's answer is untrusted data. It is read by the unprivileged
//! parts of setup (the AI part and the front), each with the same rules,
//! so a part that was taken over cannot pass something the next one
//! would not. Root never reads the proposal: it reads the machine-written
//! configuration with `pezate_config::parse_for` and builds its own diff.
//! The rules:
//!
//! - [`read`]: the strict reader. One JSON object of at most
//!   [`MAX_BYTES`], nested at most [`MAX_NESTING`] levels below the top,
//!   with no repeated key, no unknown key, every value of its type and
//!   range, and every text within the character rules of [`text`]. The
//!   first problem refuses the whole answer with a fixed code
//!   ([`codes`]).
//! - [`table`]: which settings the AI may propose ([`Field`]), which only
//!   a person may set (signers, group, endpoint and model, key, protection
//!   level, ...) and which setup does not touch at all. A change to any
//!   field that is not a [`Field`] is refused by name.
//! - [`apply`]: the merge of chosen changes into the current
//!   configuration. The result is written by the machine writer
//!   ([`write_toml`]) and read back with `pezate_config::parse_for`, the
//!   same validation as a hand-written file, with the same codes. Any
//!   problem refuses the whole merge; nothing is applied in part.
//!
//! This crate does no I/O and has no network or AI code.

use std::fmt;

pub mod codes;
mod json;
mod merge;
mod read;
pub mod table;
pub mod text;
mod ucd;
mod write;

pub use merge::{apply, Applied, Inventory, Merged};
pub use read::{read, Change, Choice, Op, Proposal, Propose, Question, Value};
pub use table::{Field, Mark, Rule};
pub use write::{write_toml, SETUP_HEADER};

/// The `schema` every proposal carries.
pub const SCHEMA: &str = "pezate-setup-proposal/1";

/// Largest proposal accepted, in bytes.
pub const MAX_BYTES: usize = 64 * 1024;

/// Deepest nesting of objects and arrays below the top-level object. The
/// top-level object is level 0; the option objects of a question are at
/// level 4 (`{"questions":[{"options":[{...}]}]}`).
// Open question: the design says "depth 4"; counted with the top-level
// value as 1, its own `ask` example is 5 deep. This crate reads it as
// four levels below the top, the strictest count that admits the
// design's example.
pub const MAX_NESTING: usize = 4;

/// Most questions in one `ask`.
pub const MAX_QUESTIONS: usize = 4;

/// Fewest options in one question.
pub const MIN_OPTIONS: usize = 2;

/// Most options in one question.
pub const MAX_OPTIONS: usize = 6;

/// Longest display text (`text`, `reason`, `summary`), in characters.
pub const MAX_TEXT_CHARS: usize = 400;

/// Longest `id` of a question or an option, in bytes (`[a-z0-9]`).
pub const MAX_ID_BYTES: usize = 8;

/// Most changes in one `propose`.
// Open question: the design gives no number. Root shows at most 20
// marked lines; 64 changes leave room for unmarked ones while keeping
// the screen reviewable.
pub const MAX_CHANGES: usize = 64;

/// Longest name value of a change (a package, a unit, a key), in bytes.
pub const MAX_NAME_BYTES: usize = 255;

/// Why a proposal or a merge was refused.
///
/// `code` is one of [`codes`] or, when the merged configuration failed
/// the validation of a hand-written file, the code of that validation
/// (`pezate_config::Error::code`) with its field. Nothing in it comes
/// from the AI's text, so it may be shown, logged and sent back to the
/// AI as is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Error {
    /// The fixed code.
    pub code: &'static str,
    /// Where: a key of the proposal (`changes.value`) or a setting
    /// (`allow.units`), when known.
    pub field: Option<&'static str>,
    /// The position of the question or change concerned, from 0, when
    /// the problem is in one of them.
    pub index: Option<usize>,
}

impl Error {
    pub(crate) fn new(code: &'static str) -> Self {
        Error {
            code,
            field: None,
            index: None,
        }
    }

    pub(crate) fn at(code: &'static str, field: &'static str) -> Self {
        Error {
            code,
            field: Some(field),
            index: None,
        }
    }

    pub(crate) fn item(mut self, index: usize) -> Self {
        self.index = Some(index);
        self
    }
}

impl From<pezate_config::Error> for Error {
    fn from(e: pezate_config::Error) -> Self {
        Error {
            code: e.code,
            field: e.field,
            index: None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code)?;
        match (self.field, self.index) {
            (Some(field), Some(i)) => write!(f, " ({field}, item {i})"),
            (Some(field), None) => write!(f, " ({field})"),
            (None, Some(i)) => write!(f, " (item {i})"),
            (None, None) => Ok(()),
        }
    }
}

impl std::error::Error for Error {}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_merge;
#[cfg(test)]
mod tests_read;
#[cfg(test)]
mod tests_text;

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The fixed refusal codes of this crate. They are stable: the front
//! sends them back to the AI, and they go to the screen and the logs.
//! A merge that fails the configuration's own validation carries that
//! validation's code instead (see [`crate::Error`]).

/// The answer is larger than [`crate::MAX_BYTES`].
pub const TOO_LARGE: &str = "proposal_too_large";
/// The answer is not UTF-8.
pub const NOT_UTF8: &str = "proposal_not_utf8";
/// Not JSON, more than one value, or text after the value.
pub const NOT_JSON: &str = "proposal_not_json";
/// Nested deeper than [`crate::MAX_NESTING`].
pub const TOO_DEEP: &str = "proposal_too_deep";
/// A key appears twice in one object.
pub const DUPLICATE_KEY: &str = "proposal_duplicate_key";
/// The top-level value, a question, an option or a change is not an
/// object.
pub const NOT_OBJECT: &str = "proposal_not_object";
/// A key that this kind of object does not have.
pub const UNKNOWN_KEY: &str = "proposal_unknown_key";
/// A key that this kind of object must have is missing.
pub const MISSING_KEY: &str = "proposal_missing_key";
/// A key holds a value of another JSON type than its own.
pub const BAD_TYPE: &str = "proposal_bad_type";
/// `schema` is not [`crate::SCHEMA`].
pub const BAD_SCHEMA: &str = "proposal_bad_schema";
/// `kind` is not `ask` or `propose`.
pub const BAD_KIND: &str = "proposal_bad_kind";
/// No question, or more than [`crate::MAX_QUESTIONS`].
pub const QUESTIONS_COUNT: &str = "proposal_questions_count";
/// Fewer than [`crate::MIN_OPTIONS`] or more than [`crate::MAX_OPTIONS`]
/// options.
pub const OPTIONS_COUNT: &str = "proposal_options_count";
/// An `id` that is not 1 to [`crate::MAX_ID_BYTES`] of `[a-z0-9]`.
pub const BAD_ID: &str = "proposal_bad_id";
/// Two questions, or two options of one question, with the same `id`.
pub const DUPLICATE_ID: &str = "proposal_duplicate_id";
/// A text that is empty, only white space, or longer than
/// [`crate::MAX_TEXT_CHARS`].
pub const TEXT_LENGTH: &str = "proposal_text_length";
/// A text with a character of [`crate::text::refused_char`]: a control
/// character, a terminal escape, a C1 control, a character that changes
/// the direction of text or shows nothing, or more than
/// [`crate::text::MAX_COMBINING_RUN`] combining marks in a row.
pub const TEXT_CHAR: &str = "proposal_text_char";
/// No change, or more than [`crate::MAX_CHANGES`].
pub const CHANGES_COUNT: &str = "proposal_changes_count";
/// `field` names no setting setup knows.
pub const UNKNOWN_FIELD: &str = "proposal_unknown_field";
/// `field` names a setting the AI may not propose: one only a person
/// sets (signers, group, endpoint and model, key, protection level,
/// official repositories, language) or one setup does not touch.
pub const FIELD_NOT_PROPOSABLE: &str = "proposal_field_not_proposable";
/// `field` names a setting this version cannot hold the proposed value
/// of (`approval.mode`).
pub const FIELD_NOT_SUPPORTED: &str = "proposal_field_not_supported";
/// `op` is not one this field takes.
pub const BAD_OP: &str = "proposal_bad_op";
/// `value` is not of the field's type, range or character set.
pub const BAD_VALUE: &str = "proposal_bad_value";
/// A change that would weaken a setting the AI may only strengthen
/// (`approval.second_signer = "same"`).
pub const WEAKENING: &str = "proposal_weakening";
/// The same change twice.
pub const DUPLICATE_CHANGE: &str = "proposal_duplicate_change";
/// Changes that contradict each other: adding and removing one value,
/// or setting one field twice.
pub const CONFLICTING_CHANGE: &str = "proposal_conflicting_change";
/// A name that the machine did not find on this host (a package, a
/// unit, a port, a snapper configuration).
pub const NOT_IN_INVENTORY: &str = "proposal_not_in_inventory";
/// The current configuration holds a value the machine writer cannot
/// write back (an invalid `host.protection_level`).
pub const BASE_NOT_WRITABLE: &str = "proposal_base_not_writable";
/// The written configuration did not read back as the merged one. A
/// fault of this crate; nothing is applied.
pub const WRITE_MISMATCH: &str = "proposal_write_mismatch";

/// Every code above.
pub const ALL: &[&str] = &[
    TOO_LARGE,
    NOT_UTF8,
    NOT_JSON,
    TOO_DEEP,
    DUPLICATE_KEY,
    NOT_OBJECT,
    UNKNOWN_KEY,
    MISSING_KEY,
    BAD_TYPE,
    BAD_SCHEMA,
    BAD_KIND,
    QUESTIONS_COUNT,
    OPTIONS_COUNT,
    BAD_ID,
    DUPLICATE_ID,
    TEXT_LENGTH,
    TEXT_CHAR,
    CHANGES_COUNT,
    UNKNOWN_FIELD,
    FIELD_NOT_PROPOSABLE,
    FIELD_NOT_SUPPORTED,
    BAD_OP,
    BAD_VALUE,
    WEAKENING,
    DUPLICATE_CHANGE,
    CONFLICTING_CHANGE,
    NOT_IN_INVENTORY,
    BASE_NOT_WRITABLE,
    WRITE_MISMATCH,
];

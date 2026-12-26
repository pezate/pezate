// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Result codes and the exit status of each. Every failure has its own
//! status, so the executor (and a person reading `systemctl status`) can
//! tell them apart without reading any output.

/// Every code the helper can end with, and its exit status. Only
/// `rolled_back` and `already_rolled_back` exit 0. Defined with the result
/// format in `pezate_rollback_core::codes`, which the executor reads.
pub use pezate_rollback_core::codes::HELPER_CODES as CODES;

/// The exit status for `code`; 1 for a code not in [`CODES`].
pub fn exit_code(code: &str) -> u8 {
    CODES
        .iter()
        .find(|(c, _)| *c == code)
        .map_or(1, |(_, n)| *n)
}

/// Whether `code` is one of the two successes.
pub fn is_success(code: &str) -> bool {
    matches!(code, "rolled_back" | "already_rolled_back")
}

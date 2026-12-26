// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The closed argv: exactly one language value. Neither `argv[0]` nor
//! `/proc/self/exe` is read.

use std::ffi::OsString;

/// The languages of the setup's language menu, in its order (1 to 8).
pub const LANGS: &[&str] = &["en", "zh", "fr", "de", "es", "ja", "ko", "other"];

/// Check the arguments after `argv[0]`. Returns the language value, or
/// `usage` for anything but exactly one value from [`LANGS`].
pub fn parse(args: &[OsString]) -> Result<&'static str, &'static str> {
    let [only] = args else {
        return Err("usage");
    };
    let only = only.to_str().ok_or("usage")?;
    LANGS.iter().find(|l| **l == only).copied().ok_or("usage")
}

/// `TERM` passed on only when it is `[A-Za-z0-9._+-]{1,64}`; otherwise it
/// is dropped.
pub fn term_ok(t: &str) -> bool {
    (1..=64).contains(&t.len())
        && t.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'+' | b'-'))
}

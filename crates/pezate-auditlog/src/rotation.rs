// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! File names of the executor's audit log and its rotations.
//!
//! One rule, shared by the writer (the executor) and every reader (the
//! `pezate audit` command), so that a file the writer creates is always a
//! file the readers accept, and the other way round:
//!
//! - the first file is `audit.jsonl` ([`FIRST_LOG_NAME`]), rotation 0;
//! - the n-th rotation is `audit.<n>.jsonl`, where `n` is written in ASCII
//!   decimal digits, has no leading zero, and has at most
//!   [`MAX_ROTATION_DIGITS`] digits, so it runs from 1 to [`MAX_ROTATION`].
//!
//! Every other name is not a log file: `audit.0.jsonl`, `audit.01.jsonl`,
//! `audit.+1.jsonl`, `audit.1234567.jsonl`, names with non-ASCII digits,
//! other suffixes, and paths.
//!
//! As a regular expression: `^audit(\.[1-9][0-9]{0,5})?\.jsonl$`.

/// The base name of the log files.
pub const LOG_BASE_NAME: &str = "audit";
/// The suffix of the log files, after the base name and the rotation
/// number.
pub const LOG_SUFFIX: &str = ".jsonl";
/// The first log file's name (rotation 0).
pub const FIRST_LOG_NAME: &str = "audit.jsonl";
/// Most digits in a rotation number.
pub const MAX_ROTATION_DIGITS: usize = 6;
/// Highest rotation number: the largest number of
/// [`MAX_ROTATION_DIGITS`] digits. A writer must stop rotating (and
/// refuse to write) rather than create a higher one.
pub const MAX_ROTATION: u32 = 999_999;

/// Which file of the log a name is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RotationIndex {
    /// The first file, [`FIRST_LOG_NAME`].
    Current,
    /// `audit.<n>.jsonl`, with `n` from 1 to [`MAX_ROTATION`].
    Rotated(u32),
}

impl RotationIndex {
    /// The rotation number: 0 for [`RotationIndex::Current`], `n` for
    /// [`RotationIndex::Rotated`].
    pub fn number(self) -> u32 {
        match self {
            RotationIndex::Current => 0,
            RotationIndex::Rotated(n) => n,
        }
    }
}

/// The file name of rotation number `n`: [`FIRST_LOG_NAME`] for 0,
/// `audit.<n>.jsonl` otherwise. `None` above [`MAX_ROTATION`], since
/// [`parse_rotation_name`] would refuse that name.
pub fn rotation_name(n: u32) -> Option<String> {
    match n {
        0 => Some(FIRST_LOG_NAME.to_string()),
        1..=MAX_ROTATION => Some(format!("{LOG_BASE_NAME}.{n}{LOG_SUFFIX}")),
        _ => None,
    }
}

/// Which file of the log `name` is, or `None` if it is not a log file
/// name under the rule in the module documentation.
pub fn parse_rotation_name(name: &str) -> Option<RotationIndex> {
    if name == FIRST_LOG_NAME {
        return Some(RotationIndex::Current);
    }
    let digits = name
        .strip_prefix(LOG_BASE_NAME)?
        .strip_prefix('.')?
        .strip_suffix(LOG_SUFFIX)?;
    // Checked byte by byte: `u32::from_str` also takes a leading `+`.
    if digits.is_empty()
        || digits.len() > MAX_ROTATION_DIGITS
        || digits.starts_with('0')
        || !digits.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let n: u32 = digits.parse().ok()?;
    (1..=MAX_ROTATION)
        .contains(&n)
        .then_some(RotationIndex::Rotated(n))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn accepted_names() {
        let cases = [
            ("audit.jsonl", RotationIndex::Current),
            ("audit.1.jsonl", RotationIndex::Rotated(1)),
            ("audit.9.jsonl", RotationIndex::Rotated(9)),
            ("audit.10.jsonl", RotationIndex::Rotated(10)),
            ("audit.100000.jsonl", RotationIndex::Rotated(100_000)),
            ("audit.999999.jsonl", RotationIndex::Rotated(MAX_ROTATION)),
        ];
        for (name, want) in cases {
            assert_eq!(parse_rotation_name(name), Some(want), "{name}");
        }
    }

    #[test]
    fn refused_names() {
        for name in [
            // Empty and near misses.
            "",
            "audit",
            "audit.",
            "audit..jsonl",
            ".jsonl",
            "audit.jsonl.",
            // Leading zero, and zero itself.
            "audit.0.jsonl",
            "audit.00.jsonl",
            "audit.01.jsonl",
            "audit.0999999.jsonl",
            // Too many digits.
            "audit.1000000.jsonl",
            "audit.1234567.jsonl",
            "audit.4294967296.jsonl",
            // Signs, spaces and other characters in the number.
            "audit.+1.jsonl",
            "audit.-1.jsonl",
            "audit. 1.jsonl",
            "audit.1 .jsonl",
            "audit.1a.jsonl",
            "audit.0x1.jsonl",
            "audit.1.2.jsonl",
            // Non-ASCII digits (fullwidth one, Arabic-Indic one,
            // superscript one).
            "audit.\u{ff11}.jsonl",
            "audit.\u{0661}.jsonl",
            "audit.\u{00b9}.jsonl",
            // Other suffixes and base names.
            "audit.json",
            "audit.1.json",
            "audit.1.jsonl.gz",
            "audit.jsonl.1",
            "audit.1.jsonl~",
            "audit.1.JSONL",
            "Audit.jsonl",
            "facts.jsonl",
            "facts.1.jsonl",
            "auditx.1.jsonl",
            "audit1.jsonl",
            // Paths.
            "../audit.jsonl",
            "./audit.1.jsonl",
            "dir/audit.1.jsonl",
        ] {
            assert_eq!(parse_rotation_name(name), None, "{name:?}");
        }
    }

    #[test]
    fn names_of_numbers() {
        assert_eq!(rotation_name(0).as_deref(), Some(FIRST_LOG_NAME));
        assert_eq!(rotation_name(1).as_deref(), Some("audit.1.jsonl"));
        assert_eq!(
            rotation_name(MAX_ROTATION).as_deref(),
            Some("audit.999999.jsonl")
        );
        assert_eq!(rotation_name(MAX_ROTATION + 1), None);
        assert_eq!(rotation_name(u32::MAX), None);
    }

    #[test]
    fn constants_agree() {
        assert_eq!(FIRST_LOG_NAME, format!("{LOG_BASE_NAME}{LOG_SUFFIX}"));
        assert_eq!(
            MAX_ROTATION.to_string().len(),
            MAX_ROTATION_DIGITS,
            "MAX_ROTATION has MAX_ROTATION_DIGITS digits"
        );
        assert!(MAX_ROTATION.checked_add(1).unwrap().to_string().len() > MAX_ROTATION_DIGITS);
    }

    #[test]
    fn round_trip() {
        let numbers = (0..=1_100u32)
            .chain([9_999, 10_000, 99_999, 100_000, 123_456])
            .chain(MAX_ROTATION - 10..=MAX_ROTATION);
        for n in numbers {
            let name = rotation_name(n).unwrap();
            let index = parse_rotation_name(&name).unwrap();
            assert_eq!(index.number(), n, "{name}");
            assert_eq!(index == RotationIndex::Current, n == 0, "{name}");
        }
        // And from the name side: every accepted name is the name of
        // its own number.
        for name in ["audit.jsonl", "audit.7.jsonl", "audit.999999.jsonl"] {
            let n = parse_rotation_name(name).unwrap().number();
            assert_eq!(rotation_name(n).as_deref(), Some(name));
        }
    }

    #[test]
    fn order_follows_number() {
        assert!(RotationIndex::Current < RotationIndex::Rotated(1));
        assert!(RotationIndex::Rotated(9) < RotationIndex::Rotated(10));
    }
}

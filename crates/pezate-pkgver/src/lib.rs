// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Package name rules and version comparison for Debian (dpkg) and RPM.
//!
//! The comparison functions match the ordering documented in Debian Policy
//! 5.6.12 and rpm-version(7). They take untrusted input: every function checks
//! the allowed characters and lengths first, and returns an error instead of
//! guessing.

use std::cmp::Ordering;
use std::fmt;

pub mod deb;
pub mod kernel;
pub mod rpm;

/// Upper bound for a package name, in bytes.
pub const MAX_NAME_LEN: usize = 128;
/// Upper bound for a version string, in bytes.
pub const MAX_VERSION_LEN: usize = 256;

/// The package format a name or version belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// Debian and Ubuntu (`.deb`, dpkg).
    Deb,
    /// Fedora, RHEL and derivatives (`.rpm`).
    Rpm,
}

/// Why a name or version was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The string is empty.
    Empty,
    /// The string is longer than the allowed maximum.
    TooLong {
        /// The allowed maximum, in bytes.
        max: usize,
    },
    /// The string contains a byte that the format does not allow here.
    BadChar {
        /// Offset of the first bad byte.
        at: usize,
    },
    /// The string breaks a structural rule of the format.
    Malformed(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Empty => write!(f, "empty"),
            Error::TooLong { max } => write!(f, "longer than {max} bytes"),
            Error::BadChar { at } => write!(f, "character not allowed at byte {at}"),
            Error::Malformed(why) => write!(f, "malformed: {why}"),
        }
    }
}

impl Error {
    /// The stable code of the refusal: `empty`, `too_long`, `bad_char` or
    /// `malformed`. Logs and the wire use these; the text of
    /// [`Display`](fmt::Display) may change.
    pub fn code(&self) -> &'static str {
        match self {
            Error::Empty => "empty",
            Error::TooLong { .. } => "too_long",
            Error::BadChar { .. } => "bad_char",
            Error::Malformed(_) => "malformed",
        }
    }
}

impl std::error::Error for Error {}

/// Check a package name for the given format.
pub fn check_name(format: Format, name: &str) -> Result<(), Error> {
    match format {
        Format::Deb => deb::check_name(name),
        Format::Rpm => rpm::check_name(name),
    }
}

/// Compare two versions for the given format. Both are checked first.
pub fn compare(format: Format, a: &str, b: &str) -> Result<Ordering, Error> {
    match format {
        Format::Deb => deb::compare(a, b),
        Format::Rpm => rpm::compare(a, b),
    }
}

pub(crate) fn check_len(s: &str, max: usize) -> Result<(), Error> {
    if s.is_empty() {
        return Err(Error::Empty);
    }
    if s.len() > max {
        return Err(Error::TooLong { max });
    }
    Ok(())
}

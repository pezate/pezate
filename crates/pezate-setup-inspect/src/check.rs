// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The character and length rules of each value. A value that does not
//! fit is dropped (and counted); it is never cut, escaped or repaired.
//! Every rule is a subset of printable ASCII without `"`, `\` or a
//! blank, so a checked value can be written into JSON as it is.

use pezate_unit_policy::{is_refused_unit, UNIT_TYPES};

fn all(s: &str, ok: impl Fn(u8) -> bool) -> bool {
    s.bytes().all(ok)
}

/// `ID`, `VERSION_ID`, `VERSION_CODENAME` of os-release(5):
/// `[a-z0-9._-]{1,32}`. os-release(5) allows only these characters in
/// `ID`; the same rule is used for the other two.
pub fn os_value(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && all(s, |b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

/// A package name: `[a-z0-9][a-z0-9+.-]{1,99}`. Written from Debian
/// Policy 5.6.7 (at least two characters, lower case letters, digits,
/// `+`, `-` and `.`, starting with a letter or digit), with a length
/// limit of 100.
pub fn package_name(s: &str) -> bool {
    let b = s.as_bytes();
    (2..=100).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && all(s, |c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'+' | b'.' | b'-')
        })
}

/// A package version: `[A-Za-z0-9.+~:-]{1,128}` (the characters Debian
/// Policy 5.6.12 allows in epoch, upstream version and revision; the
/// structure itself is not checked, only the characters and the length).
pub fn package_version(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && all(s, |c| {
            c.is_ascii_alphanumeric() || matches!(c, b'.' | b'+' | b'~' | b':' | b'-')
        })
}

/// A unit name that may be written: [`unit_shape`] and not a unit pezate
/// refuses ([`is_refused_unit`]).
pub fn unit_name(s: &str) -> bool {
    unit_shape(s) && !is_refused_unit(s)
}

/// The shape of a unit name: `[A-Za-z0-9:_.@-]{1,255}`, at most one `@`
/// with a non-empty prefix before it, ending with `.` and a known unit
/// type ([`UNIT_TYPES`]). Written from systemd.unit(5) (ASCII letters
/// and digits, `:`, `-`, `_`, `.` and `\`, 255 characters at most, a type
/// suffix); `\` is not allowed here, so the rule is narrower.
pub fn unit_shape(s: &str) -> bool {
    if !(1..=255).contains(&s.len())
        || !all(s, |c| {
            c.is_ascii_alphanumeric() || matches!(c, b':' | b'_' | b'.' | b'@' | b'-')
        })
    {
        return false;
    }
    let Some((stem, kind)) = s.rsplit_once('.') else {
        return false;
    };
    if stem.is_empty() || !UNIT_TYPES.contains(&kind) {
        return false;
    }
    if let Some((prefix, rest)) = stem.split_once('@') {
        if prefix.is_empty() || rest.contains('@') {
            return false;
        }
    }
    true
}

/// A snapper configuration name: `[A-Za-z0-9_-]{1,64}`.
pub fn snapper_config(s: &str) -> bool {
    (1..=64).contains(&s.len()) && all(s, |c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
}

/// Whether `s` can be written between JSON quotes as it is: printable
/// ASCII without `"` and `\`. Every rule above implies this; the writer
/// checks it again.
pub fn json_plain(s: &str) -> bool {
    all(s, |c| (0x21..=0x7e).contains(&c) && c != b'"' && c != b'\\')
}

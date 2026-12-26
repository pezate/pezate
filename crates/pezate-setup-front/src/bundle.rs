// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The bundle `pezate-setup-bundle/1` handed to the launcher, which
//! carries it unread to `pezate-config-apply --from-setup` (its reader,
//! `parse_bundle`, is the contract): one JSON object with exactly the
//! keys `base_sha256`, `config_toml`, `language` and `ai_key`.
//!
//! - `base_sha256`: `sha256:` and the lower-case hex SHA-256 of the
//!   current `pezate.toml` exactly as the launcher passed it, or `none`
//!   when there was no file. The writer refuses the bundle if the file
//!   changed since.
//! - `config_toml`: the machine-written configuration (printable ASCII
//!   and newlines only).
//! - `language`: the `ai.language` tag.
//! - `ai_key`: the key the person typed. The key reaches the root writer
//!   only this way, through the launcher's pipe, never a file; the
//!   writer places it in `/etc/pezate/ai.d/api-key`.
//!
//! The bytes are built in one buffer of their final size, wiped when
//! dropped, so no copy of the key is left in a growing string.

use sha2::{Digest, Sha256};

use crate::frame::BUNDLE_MAX;
use crate::secret::Secret;

/// `base_sha256` when there was no `pezate.toml`.
pub const BASE_NONE: &str = "none";

/// `base_sha256` of `current`.
pub fn base_sha256(current: Option<&[u8]>) -> String {
    match current {
        None => BASE_NONE.to_string(),
        Some(b) => {
            let mut s = String::from("sha256:");
            for byte in Sha256::digest(b) {
                s.push_str(&format!("{byte:02x}"));
            }
            s
        }
    }
}

/// The JSON string escape of one byte of printable ASCII or `\n`; `None`
/// for any other byte.
fn escaped(b: u8) -> Option<&'static [u8]> {
    match b {
        b'"' => Some(b"\\\""),
        b'\\' => Some(b"\\\\"),
        b'\n' => Some(b"\\n"),
        0x20..=0x7e => Some(&[]),
        _ => None,
    }
}

fn string_len(s: &[u8]) -> Option<usize> {
    let mut n = 2;
    for &b in s {
        n += match escaped(b)? {
            [] => 1,
            e => e.len(),
        };
    }
    Some(n)
}

fn put(out: &mut [u8], at: &mut usize, bytes: &[u8]) {
    out[*at..*at + bytes.len()].copy_from_slice(bytes);
    *at += bytes.len();
}

fn put_string(out: &mut [u8], at: &mut usize, s: &[u8]) {
    put(out, at, b"\"");
    for &b in s {
        match escaped(b) {
            Some([]) | None => put(out, at, &[b]),
            Some(e) => put(out, at, e),
        }
    }
    put(out, at, b"\"");
}

/// Why no bundle was built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BundleError {
    /// A byte that is not printable ASCII (or a newline in the TOML).
    Bytes,
    /// Over [`BUNDLE_MAX`].
    TooLarge,
}

/// Build the bundle. `key` is printable ASCII without spaces (checked
/// when it was read).
pub fn build(
    base: &str,
    config_toml: &str,
    language: &str,
    key: &Secret,
) -> Result<Secret, BundleError> {
    let k = key.as_ref();
    if k.iter().any(|b| !(0x21..=0x7e).contains(b))
        || language.bytes().any(|b| !b.is_ascii_lowercase())
        || base
            .bytes()
            .any(|b| !(0x21..=0x7e).contains(&b) || b == b'"')
    {
        return Err(BundleError::Bytes);
    }
    let parts: [(&[u8], &[u8]); 4] = [
        (b"{\"base_sha256\":", base.as_bytes()),
        (b",\"config_toml\":", config_toml.as_bytes()),
        (b",\"language\":", language.as_bytes()),
        (b",\"ai_key\":", k),
    ];
    let mut len = 1;
    for (head, value) in parts {
        len += head.len() + string_len(value).ok_or(BundleError::Bytes)?;
    }
    if len > BUNDLE_MAX {
        return Err(BundleError::TooLarge);
    }
    let mut out = Secret::zeroed(len);
    let mut at = 0;
    for (head, value) in parts {
        put(out.as_mut(), &mut at, head);
        put_string(out.as_mut(), &mut at, value);
    }
    put(out.as_mut(), &mut at, b"}");
    debug_assert_eq!(at, len);
    Ok(out)
}

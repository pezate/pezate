// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The shape of a clearsigned `InRelease`, checked before `gpgv` sees the
//! bytes (RFC 4880 section 7, RFC 9580 section 7, as gpgv(1) reads it).
//! Only the shape is checked; no value is read from this outer text.
//! [`signed_text`] rebuilds the signed text only to compare it with the
//! text `gpgv` printed; it is never parsed.
//!
//! Accepted, and nothing else:
//!
//! ```text
//! -----BEGIN PGP SIGNED MESSAGE-----     first line, exactly once
//! Hash: <names>                          zero or more armor headers
//!                                        one empty line
//! <text lines>                           a line starting with '-' must be "- " escaped
//! -----BEGIN PGP SIGNATURE-----          exactly once
//! <armor lines>                          none starts with "-----"
//! -----END PGP SIGNATURE-----            exactly once
//! <only spaces, TABs and newlines>
//! ```
//!
//! The bytes must be UTF-8 and hold no CR and no NUL. Because every text
//! line starting with `-` must be dash-escaped, a second
//! `-----BEGIN PGP SIGNED MESSAGE-----` line, or text after a second
//! signature, cannot hide in the text.

use crate::{Code, Refusal};

const BEGIN_MESSAGE: &str = "-----BEGIN PGP SIGNED MESSAGE-----";
const BEGIN_SIGNATURE: &str = "-----BEGIN PGP SIGNATURE-----";
const END_SIGNATURE: &str = "-----END PGP SIGNATURE-----";

fn bad(why: &'static str) -> Refusal {
    Refusal::new(Code::InreleaseMalformed, why)
}

fn valid_hash_header(line: &str) -> bool {
    let Some(names) = line.strip_prefix("Hash: ") else {
        return false;
    };
    !names.is_empty()
        && names
            .split(',')
            .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_alphanumeric()))
}

/// Check the shape described in the module documentation.
/// `Err` is [`Code::InreleaseMalformed`] with a fixed word as detail.
pub fn check(bytes: &[u8]) -> Result<(), Refusal> {
    let text = std::str::from_utf8(bytes).map_err(|_| bad("not_utf8"))?;
    if text.contains('\r') || text.contains('\0') {
        return Err(bad("cr_or_nul"));
    }
    let mut lines = text.split('\n');
    if lines.next() != Some(BEGIN_MESSAGE) {
        return Err(bad("no_leading_header"));
    }
    // Armor headers up to the empty line.
    loop {
        match lines.next() {
            None => return Err(bad("truncated")),
            Some("") => break,
            Some(l) if valid_hash_header(l) => {}
            Some(_) => return Err(bad("armor_header")),
        }
    }
    // The signed text.
    let mut text_lines = 0usize;
    loop {
        match lines.next() {
            None => return Err(bad("no_signature")),
            Some(BEGIN_SIGNATURE) => break,
            Some(l) if l.starts_with('-') && !l.starts_with("- ") => {
                return Err(bad("unescaped_dash_line"))
            }
            Some(_) => text_lines += 1,
        }
    }
    if text_lines == 0 {
        return Err(bad("empty_text"));
    }
    // The armored signature.
    let mut armor_lines = 0usize;
    loop {
        match lines.next() {
            None => return Err(bad("no_signature_end")),
            Some(END_SIGNATURE) => break,
            Some(l) if l.starts_with("-----") => return Err(bad("armor_line")),
            Some(_) => armor_lines += 1,
        }
    }
    if armor_lines == 0 {
        return Err(bad("empty_signature"));
    }
    for l in lines {
        if !l.chars().all(|c| c == ' ' || c == '\t') {
            return Err(bad("text_after_signature"));
        }
    }
    Ok(())
}

/// The signed text of a clearsigned file of the shape [`check`] accepts,
/// as the cleartext signature framework defines it (RFC 4880 section
/// 7.1, RFC 9580 section 7.2): the lines between the empty line after the
/// armor headers and `-----BEGIN PGP SIGNATURE-----`, each with its
/// dash-escape (`"- "`) removed and its trailing spaces and TABs removed
/// (they are not part of what is signed), each followed by a newline, the
/// last one included, which is how gpgv(1) prints it with `--output`.
/// `Err` is [`check`]'s refusal.
pub fn signed_text(bytes: &[u8]) -> Result<Vec<u8>, Refusal> {
    check(bytes)?;
    let text = std::str::from_utf8(bytes).map_err(|_| bad("not_utf8"))?;
    let mut lines = text.split('\n');
    lines.next();
    for l in lines.by_ref() {
        if l.is_empty() {
            break;
        }
    }
    let mut out = Vec::with_capacity(bytes.len());
    for l in lines {
        if l == BEGIN_SIGNATURE {
            break;
        }
        let l = l.strip_prefix("- ").unwrap_or(l);
        out.extend_from_slice(l.trim_end_matches([' ', '\t']).as_bytes());
        out.push(b'\n');
    }
    Ok(out)
}

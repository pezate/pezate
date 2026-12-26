// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The check of a script step's texts against what the procedure declares.
//!
//! The procedure binds each script step's texts by hash and size
//! ([`ScriptStep`]), and the procedure is what a person signs (through
//! `plan_hash`). The texts themselves travel apart from it: for each
//! script step, the canonical script, its data sections `d1`..`dn` and the
//! human form. The declared sizes and hashes are worth nothing until they
//! are checked against these bytes. [`verify_scripts`] does exactly that,
//! and it is the one implementation of the check: whatever holds the
//! texts (the executor on receipt, before showing and before running, and
//! anything that runs a script step) calls it.
//!
//! The texts are taken as borrowed views ([`ScriptTexts`]), so the check
//! does not depend on how they are carried or stored. It only compares
//! bytes and hashes; it does not read the scripts.

use crate::{
    hash_bytes, Procedure, ScriptStep, Step, MAX_DATA_BYTES, MAX_DATA_SECTIONS,
    MAX_SCRIPT_BUNDLE_BYTES, MAX_SCRIPT_BYTES, MAX_SCRIPT_STEPS,
};

/// The texts of one script step, borrowed from wherever they are held.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptTexts<'a> {
    /// Index of the script step in the procedure.
    pub step: u32,
    /// The canonical script (`level-b-canon/1`).
    pub canon: &'a str,
    /// The data sections, `d1`, `d2`, ... in order.
    pub data: Vec<DataText<'a>>,
    /// The human form.
    pub human: &'a str,
}

/// One data section of a script step, borrowed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataText<'a> {
    /// `d1`, `d2`, ...
    pub name: &'a str,
    /// The section's bytes.
    pub content: &'a str,
}

impl ScriptTexts<'_> {
    /// The bytes of the texts: canonical script, human form and data.
    pub fn bytes(&self) -> u64 {
        let data: usize = self.data.iter().map(|d| d.content.len()).sum();
        (self.canon.len() + self.human.len() + data) as u64
    }
}

/// Why the scripts of a procedure do not match it. `code` is stable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScriptsError {
    /// Stable code, one of [`SCRIPT_CODES`].
    pub code: &'static str,
    /// Index of the step the error is about, if any.
    pub step: Option<usize>,
}

impl std::fmt::Display for ScriptsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code)?;
        if let Some(s) = self.step {
            write!(f, " (step {s})")?;
        }
        Ok(())
    }
}

impl std::error::Error for ScriptsError {}

/// Too many bundles, a text or data section over its limit, or all of
/// them together over [`MAX_SCRIPT_BUNDLE_BYTES`].
pub const SCRIPT_BUNDLE_TOO_LARGE: &str = "script_bundle_too_large";
/// A text with a character the script format does not allow (only
/// printable ASCII, tab and newline).
pub const SCRIPT_BUNDLE_BAD_TEXT: &str = "script_bundle_bad_text";
/// Two bundles for the same step.
pub const SCRIPT_BUNDLE_DUPLICATE: &str = "script_bundle_duplicate";
/// A bundle for a step that is not a script step.
pub const SCRIPT_BUNDLE_EXTRA: &str = "script_bundle_extra";
/// A script step without a bundle.
pub const SCRIPT_BUNDLE_MISSING: &str = "script_bundle_missing";
/// The canonical script's size is not the declared `canon_bytes`.
pub const SCRIPT_CANON_BYTES_MISMATCH: &str = "script_canon_bytes_mismatch";
/// The canonical script's hash is not the declared `canon_sha256`.
pub const SCRIPT_CANON_SHA256_MISMATCH: &str = "script_canon_sha256_mismatch";
/// The human form's size is not the declared `human_bytes`.
pub const SCRIPT_HUMAN_BYTES_MISMATCH: &str = "script_human_bytes_mismatch";
/// The human form's hash is not the declared `human_sha256`.
pub const SCRIPT_HUMAN_SHA256_MISMATCH: &str = "script_human_sha256_mismatch";
/// Fewer data sections than the step declares.
pub const SCRIPT_DATA_MISSING: &str = "script_data_missing";
/// More data sections than the step declares.
pub const SCRIPT_DATA_EXTRA: &str = "script_data_extra";
/// A data section's name is not the declared one.
pub const SCRIPT_DATA_NAME_MISMATCH: &str = "script_data_name_mismatch";
/// A data section's size is not the declared `bytes`.
pub const SCRIPT_DATA_BYTES_MISMATCH: &str = "script_data_bytes_mismatch";
/// A data section's hash is not the declared `sha256`.
pub const SCRIPT_DATA_SHA256_MISMATCH: &str = "script_data_sha256_mismatch";

/// Every code [`verify_scripts`] gives.
pub const SCRIPT_CODES: &[&str] = &[
    SCRIPT_BUNDLE_TOO_LARGE,
    SCRIPT_BUNDLE_BAD_TEXT,
    SCRIPT_BUNDLE_DUPLICATE,
    SCRIPT_BUNDLE_EXTRA,
    SCRIPT_BUNDLE_MISSING,
    SCRIPT_CANON_BYTES_MISMATCH,
    SCRIPT_CANON_SHA256_MISMATCH,
    SCRIPT_HUMAN_BYTES_MISMATCH,
    SCRIPT_HUMAN_SHA256_MISMATCH,
    SCRIPT_DATA_MISSING,
    SCRIPT_DATA_EXTRA,
    SCRIPT_DATA_NAME_MISMATCH,
    SCRIPT_DATA_BYTES_MISMATCH,
    SCRIPT_DATA_SHA256_MISMATCH,
];

fn err(code: &'static str, step: Option<usize>) -> ScriptsError {
    ScriptsError { code, step }
}

/// The script format's characters: printable ASCII, tab and newline.
fn text_ok(s: &str) -> bool {
    s.bytes()
        .all(|b| b == b'\t' || b == b'\n' || (0x20..=0x7e).contains(&b))
}

/// The limits that need no procedure: how many bundles, how many data
/// sections, the size of each text, of each section and of all together
/// (the same limits as the procedure format's), and the characters.
pub fn check_bounds(bundles: &[ScriptTexts<'_>]) -> Result<(), ScriptsError> {
    if bundles.len() > MAX_SCRIPT_STEPS {
        return Err(err(SCRIPT_BUNDLE_TOO_LARGE, None));
    }
    let mut total: u64 = 0;
    for b in bundles {
        let at = Some(b.step as usize);
        let texts_fit = b.canon.len() <= MAX_SCRIPT_BYTES && b.human.len() <= MAX_SCRIPT_BYTES;
        let data_fits = b.data.len() <= MAX_DATA_SECTIONS
            && b.data.iter().all(|d| d.content.len() <= MAX_DATA_BYTES);
        if !texts_fit || !data_fits {
            return Err(err(SCRIPT_BUNDLE_TOO_LARGE, at));
        }
        // Each part is bounded above, so the sum cannot overflow.
        total += b.bytes();
        if total > MAX_SCRIPT_BUNDLE_BYTES {
            return Err(err(SCRIPT_BUNDLE_TOO_LARGE, at));
        }
        let texts = [b.canon, b.human]
            .into_iter()
            .chain(b.data.iter().map(|d| d.content));
        let names = b.data.iter().map(|d| d.name);
        if !texts.chain(names).all(text_ok) {
            return Err(err(SCRIPT_BUNDLE_BAD_TEXT, at));
        }
    }
    Ok(())
}

/// Check one bundle against the step that declares it. The sizes are
/// compared before the hashes, so a size that differs is named as such.
fn check_one(i: usize, s: &ScriptStep, b: &ScriptTexts<'_>) -> Result<(), ScriptsError> {
    let at = Some(i);
    let same = |bytes: &str, n: u64, sha: &str, on_size: &'static str, on_hash: &'static str| {
        if bytes.len() as u64 != n {
            Err(err(on_size, at))
        } else if hash_bytes(bytes.as_bytes()) != sha {
            Err(err(on_hash, at))
        } else {
            Ok(())
        }
    };
    same(
        b.canon,
        s.canon_bytes,
        &s.canon_sha256,
        SCRIPT_CANON_BYTES_MISMATCH,
        SCRIPT_CANON_SHA256_MISMATCH,
    )?;
    same(
        b.human,
        s.human_bytes,
        &s.human_sha256,
        SCRIPT_HUMAN_BYTES_MISMATCH,
        SCRIPT_HUMAN_SHA256_MISMATCH,
    )?;
    if b.data.len() < s.data.len() {
        return Err(err(SCRIPT_DATA_MISSING, at));
    }
    if b.data.len() > s.data.len() {
        return Err(err(SCRIPT_DATA_EXTRA, at));
    }
    for (d, r) in b.data.iter().zip(&s.data) {
        if d.name != r.name {
            return Err(err(SCRIPT_DATA_NAME_MISMATCH, at));
        }
        same(
            d.content,
            r.bytes,
            &r.sha256,
            SCRIPT_DATA_BYTES_MISMATCH,
            SCRIPT_DATA_SHA256_MISMATCH,
        )?;
    }
    Ok(())
}

/// Check the scripts held with a procedure against what its script steps
/// declare, byte for byte: exactly one bundle for each script step and
/// none for any other step; for each, the size and hash of the canonical
/// script and of the human form, and the name, size and hash of every
/// data section, taken from the real bytes.
///
/// The order of the checks is fixed: [`check_bounds`] first, then, bundle
/// by bundle in the given order, a duplicate step and then a step that is
/// not a script step; then, script step by script step in procedure
/// order, a missing bundle and then the texts (canonical script, human
/// form, data sections; each size before its hash).
///
/// `procedure` must already have passed [`crate::validate`] (the declared
/// values are then well formed and within the limits); [`check_bounds`]
/// runs here again, so the real bytes are bounded too. A procedure
/// without script steps takes no bundles.
pub fn verify_scripts(
    procedure: &Procedure,
    bundles: &[ScriptTexts<'_>],
) -> Result<(), ScriptsError> {
    check_bounds(bundles)?;
    for (k, b) in bundles.iter().enumerate() {
        if bundles[..k].iter().any(|e| e.step == b.step) {
            return Err(err(SCRIPT_BUNDLE_DUPLICATE, Some(b.step as usize)));
        }
        let is_script = procedure
            .steps
            .get(b.step as usize)
            .is_some_and(|s| matches!(s, Step::LevelB(_)));
        if !is_script {
            return Err(err(SCRIPT_BUNDLE_EXTRA, Some(b.step as usize)));
        }
    }
    for (i, step) in procedure.steps.iter().enumerate() {
        let Step::LevelB(s) = step else {
            continue;
        };
        let b = bundles
            .iter()
            .find(|b| b.step as usize == i)
            .ok_or(err(SCRIPT_BUNDLE_MISSING, Some(i)))?;
        check_one(i, s, b)?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "scripts_tests.rs"]
mod tests;

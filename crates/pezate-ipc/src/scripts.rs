// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The scripts of script steps (Level-B), as `submit` carries them beside the
//! procedure.
//!
//! The procedure binds each script step's texts by hash and size
//! ([`pezate_plan_model::ScriptStep`]), and the procedure is what a person
//! signs (through `plan_hash`). The texts themselves travel here, in
//! `submit`'s `scripts` field: for each script step, the canonical script,
//! its data sections `d1`..`dn` and the human form. The declared sizes and
//! hashes are worth nothing until they are checked against these bytes.
//! The check itself lives with the procedure format
//! ([`pezate_plan_model::verify_scripts`]), so that everything that holds
//! the texts applies the same one; [`verify_scripts`] here only hands it
//! these bundles.
//!
//! This module only compares bytes and hashes. It does not read the
//! scripts: the executor and everything on its side never link the script
//! parser (`pezated-exec/tests/no_l3_parse.rs`).

use pezate_plan_model::{DataText, Procedure, ScriptTexts, MAX_SCRIPT_BUNDLE_BYTES};
use serde::{Deserialize, Serialize};

use crate::Error;

// The codes and the error are the procedure format's, where the check is.
pub use pezate_plan_model::scripts::{
    ScriptsError, SCRIPT_BUNDLE_BAD_TEXT, SCRIPT_BUNDLE_DUPLICATE, SCRIPT_BUNDLE_EXTRA,
    SCRIPT_BUNDLE_MISSING, SCRIPT_BUNDLE_TOO_LARGE, SCRIPT_CANON_BYTES_MISMATCH,
    SCRIPT_CANON_SHA256_MISMATCH, SCRIPT_CODES, SCRIPT_DATA_BYTES_MISMATCH, SCRIPT_DATA_EXTRA,
    SCRIPT_DATA_MISSING, SCRIPT_DATA_NAME_MISMATCH, SCRIPT_DATA_SHA256_MISMATCH,
    SCRIPT_HUMAN_BYTES_MISMATCH, SCRIPT_HUMAN_SHA256_MISMATCH,
};

/// The texts of one script step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScriptBundle {
    /// Index of the script step in the procedure.
    pub step: u32,
    /// The canonical script (`level-b-canon/1`): what the runner would run.
    pub canon: String,
    /// The data sections, `d1`, `d2`, ... in order.
    pub data: Vec<DataSection>,
    /// The human form, as the planner's model wrote it. Reference only.
    pub human: String,
}

/// One data section of a script step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DataSection {
    /// `d1`, `d2`, ...
    pub name: String,
    /// The section's bytes.
    pub content: String,
}

impl ScriptBundle {
    /// The bytes of the bundle: canonical script, human form and data.
    pub fn bytes(&self) -> u64 {
        let data: usize = self.data.iter().map(|d| d.content.len()).sum();
        (self.canon.len() + self.human.len() + data) as u64
    }

    /// The bundle as borrowed texts, for the check in the procedure format
    /// ([`pezate_plan_model::verify_scripts`]).
    pub fn texts(&self) -> ScriptTexts<'_> {
        ScriptTexts {
            step: self.step,
            canon: &self.canon,
            data: self
                .data
                .iter()
                .map(|d| DataText {
                    name: &d.name,
                    content: &d.content,
                })
                .collect(),
            human: &self.human,
        }
    }
}

/// Largest stored form of the scripts of one procedure
/// ([`encode_scripts`]): every text escaped at most to twice its size, plus
/// room for the field names.
pub const MAX_STORED_SCRIPTS: usize = 2 * MAX_SCRIPT_BUNDLE_BYTES as usize + 64 * 1024;

/// Every bundle as borrowed texts ([`ScriptBundle::texts`]), in order.
pub fn texts(bundles: &[ScriptBundle]) -> Vec<ScriptTexts<'_>> {
    bundles.iter().map(ScriptBundle::texts).collect()
}

/// The limits that need no procedure
/// ([`pezate_plan_model::scripts::check_bounds`] on these bundles).
pub fn check_bounds(bundles: &[ScriptBundle]) -> Result<(), ScriptsError> {
    pezate_plan_model::scripts::check_bounds(&texts(bundles))
}

/// Check the scripts carried with a procedure against what its script
/// steps declare: [`pezate_plan_model::verify_scripts`] on these bundles,
/// the one implementation of the check.
pub fn verify_scripts(procedure: &Procedure, bundles: &[ScriptBundle]) -> Result<(), ScriptsError> {
    pezate_plan_model::verify_scripts(procedure, &texts(bundles))
}

/// The stored form of the scripts of one procedure: JSON, at most
/// [`MAX_STORED_SCRIPTS`] bytes.
pub fn encode_scripts(bundles: &[ScriptBundle]) -> Result<Vec<u8>, Error> {
    let out = serde_json::to_vec(bundles).map_err(|_| Error::BadRequest)?;
    if out.len() > MAX_STORED_SCRIPTS {
        return Err(Error::TooLarge);
    }
    Ok(out)
}

/// Read the stored form back, as strictly as a request: the size, the
/// nesting, no duplicate keys, no unknown fields, and [`check_bounds`].
pub fn parse_scripts(bytes: &[u8]) -> Result<Vec<ScriptBundle>, Error> {
    if bytes.len() > MAX_STORED_SCRIPTS {
        return Err(Error::TooLarge);
    }
    crate::check_depth(bytes)?;
    crate::check_no_duplicates(bytes)?;
    let b: Vec<ScriptBundle> = serde_json::from_slice(bytes).map_err(|_| Error::BadRequest)?;
    check_bounds(&b).map_err(bounds_error)?;
    Ok(b)
}

/// The socket error for a bounds failure: over a limit is `too_large`, a
/// bad character `bad_field`.
pub(crate) fn bounds_error(e: ScriptsError) -> Error {
    if e.code == SCRIPT_BUNDLE_TOO_LARGE {
        Error::TooLarge
    } else {
        Error::BadField
    }
}

#[cfg(test)]
#[path = "scripts_tests.rs"]
mod tests;

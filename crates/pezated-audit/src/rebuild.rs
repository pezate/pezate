// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The auditor's own check of every script step, without any model.
//!
//! For each script step (Level-B) of the procedure, with the one bundle the
//! executor stored for it:
//!
//! 1. the bundle must be what the step binds: the canonical form's
//!    version, and the size and hash of the canonical script, of the human
//!    form and of every data section, named `d1`, `d2`, ... in order;
//! 2. the human form, read again by the rule-based parser and written
//!    canonically ([`pezate_l3_parse::parse`], then
//!    [`pezate_l3_parse::write_canon`]), must give the canonical script
//!    and the data sections byte for byte; otherwise the step gets a
//!    [`MarkKind::CanonMismatch`] mark;
//! 3. the canonical script must be read by the strict reader
//!    ([`pezate_l3_parse::parse_canon`]) and its effects extracted
//!    ([`pezate_l3_parse::effects`]); otherwise the step gets a
//!    [`MarkKind::Unreadable`] mark.
//!
//! A missing bundle, two bundles for one step, or a bundle that is not
//! what the step binds (1) gives an `unreadable` mark only. Every mark is
//! on line 0, the whole step.

use pezate_ipc::{AuditMark, MarkKind, ScriptBundle};
use pezate_l3_parse::{self as l3, DataId};
use pezate_plan_model::{hash_bytes, Procedure, ScriptStep, Step, LEVEL_B_CANON_VERSION};

use crate::prompt::bundle_of;

/// Whether `b` is exactly what `s` binds.
fn bound(s: &ScriptStep, b: &ScriptBundle) -> bool {
    let same = |text: &str, n: u64, sha: &str| {
        text.len() as u64 == n && hash_bytes(text.as_bytes()) == sha
    };
    s.canon_version == LEVEL_B_CANON_VERSION
        && same(&b.canon, s.canon_bytes, &s.canon_sha256)
        && same(&b.human, s.human_bytes, &s.human_sha256)
        && b.data.len() == s.data.len()
        && b.data
            .iter()
            .zip(&s.data)
            .all(|(d, r)| d.name == r.name && same(&d.content, r.bytes, &r.sha256))
}

/// The bundle's data sections as the parser takes them, if they are named
/// `d1`, `d2`, ... in order.
fn sections(b: &ScriptBundle) -> Option<Vec<l3::DataSection>> {
    b.data
        .iter()
        .enumerate()
        .map(|(k, d)| {
            let id = DataId(k);
            (d.name == l3::data_name(id)).then(|| l3::DataSection {
                id,
                bytes: d.content.as_bytes().to_vec(),
            })
        })
        .collect()
}

/// The marks of one script step `i` (see the module documentation).
fn check_step(i: u32, s: &ScriptStep, b: Option<&ScriptBundle>) -> Vec<AuditMark> {
    let mark = |kind| AuditMark {
        step: i,
        line: 0,
        kind,
    };
    let Some(b) = b.filter(|b| bound(s, b)) else {
        return vec![mark(MarkKind::Unreadable)];
    };
    let Some(data) = sections(b) else {
        return vec![mark(MarkKind::Unreadable)];
    };
    let mut out = Vec::new();
    let rebuilt = l3::parse(b.human.as_bytes()).map(|t| l3::write_canon(&t));
    let same = rebuilt.is_ok_and(|c| c.text == b.canon && c.data == data);
    if !same {
        out.push(mark(MarkKind::CanonMismatch));
    }
    let readable = l3::parse_canon(b.canon.as_bytes(), &data)
        .ok()
        .is_some_and(|t| l3::effects(&t).is_ok());
    if !readable {
        out.push(mark(MarkKind::Unreadable));
    }
    out
}

/// The auditor's own marks for every script step of `proc`, in step
/// order.
pub fn check(proc: &Procedure, scripts: &[ScriptBundle]) -> Vec<AuditMark> {
    let mut out = Vec::new();
    for (i, step) in proc.steps.iter().enumerate() {
        if let Step::LevelB(s) = step {
            // A procedure has far fewer steps than u32::MAX.
            let Ok(n) = u32::try_from(i) else { continue };
            out.extend(check_step(n, s, bundle_of(scripts, i)));
        }
    }
    out
}

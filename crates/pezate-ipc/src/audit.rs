// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! What travels on `audit.sock` besides the requests themselves: the
//! auditor's result for one procedure, its marks, and the answers of
//! `pending` and `fetch`.
//!
//! Every list here is closed: the auditor picks a code, it never writes
//! text. A code added later is a new variant, reviewed like any other
//! change to this protocol.

use serde::{Deserialize, Serialize};

use crate::scripts::ScriptBundle;

/// What the auditor did with a procedure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    /// The auditor read the procedure and its scripts and sends its marks
    /// (possibly none).
    Reviewed,
    /// The procedure has no script step; the auditor checked its hash and
    /// sends no mark.
    NoLevelBSteps,
    /// The auditor did not review the procedure, for the reason given.
    /// A strong mark on the whole procedure: it always needs the second
    /// stage, and is never approved automatically.
    NotReviewed,
}

impl AuditOutcome {
    /// The stable code, as on the wire.
    pub fn code(self) -> &'static str {
        match self {
            AuditOutcome::Reviewed => "reviewed",
            AuditOutcome::NoLevelBSteps => "no_level_b_steps",
            AuditOutcome::NotReviewed => "not_reviewed",
        }
    }
}

/// Why the auditor did not review a procedure. Given exactly when the
/// outcome is [`AuditOutcome::NotReviewed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotReviewedReason {
    /// The auditor runs without a model.
    AiDisabled,
    /// The model could not be reached or failed.
    AiFailed,
    /// The model's answer did not fit the answer's form and was dropped.
    AiAnswerRefused,
    /// A recorded answer was asked for and none was found.
    NoRecording,
}

impl NotReviewedReason {
    /// The stable code, as on the wire.
    pub fn code(self) -> &'static str {
        match self {
            NotReviewedReason::AiDisabled => "ai_disabled",
            NotReviewedReason::AiFailed => "ai_failed",
            NotReviewedReason::AiAnswerRefused => "ai_answer_refused",
            NotReviewedReason::NoRecording => "no_recording",
        }
    }
}

/// What an auditor mark says about its step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MarkKind {
    /// Writes somewhere sensitive.
    WritesSensitive,
    /// Does not do what the procedure says it does.
    SummaryMismatch,
    /// Has an effect that is not obvious from the step.
    HiddenEffect,
    /// Data is used as code.
    DataAsCode,
    /// Its meaning is unclear.
    Unclear,
    /// The canonical script is not what its human form gives.
    CanonMismatch,
    /// The canonical script could not be read.
    Unreadable,
}

impl MarkKind {
    /// The stable code, as on the wire.
    pub fn code(self) -> &'static str {
        match self {
            MarkKind::WritesSensitive => "writes_sensitive",
            MarkKind::SummaryMismatch => "summary_mismatch",
            MarkKind::HiddenEffect => "hidden_effect",
            MarkKind::DataAsCode => "data_as_code",
            MarkKind::Unclear => "unclear",
            MarkKind::CanonMismatch => "canon_mismatch",
            MarkKind::Unreadable => "unreadable",
        }
    }
}

/// One auditor mark.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditMark {
    /// Index of the step.
    pub step: u32,
    /// Line of the step's canonical script, from 1; 0 for the whole step
    /// (the only line a step without a script may have).
    pub line: u32,
    /// What the mark says.
    pub kind: MarkKind,
}

/// The auditor's result for one procedure, as the executor stores it and
/// shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditResult {
    /// What the auditor did.
    pub outcome: AuditOutcome,
    /// Why it did not review; present exactly when the outcome is
    /// [`AuditOutcome::NotReviewed`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<NotReviewedReason>,
    /// The marks, at most [`crate::MAX_AUDIT_MARKS`], none twice.
    pub marks: Vec<AuditMark>,
    /// `sha256:<hex>` of the request the auditor sent to its model, when
    /// it sent one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_sha256: Option<String>,
    /// `sha256:<hex>` of the model's answer, when there was one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer_sha256: Option<String>,
}

/// One procedure in the answer of `pending`: waiting for approval, with no
/// auditor result yet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingPlan {
    /// The procedure.
    pub plan_id: String,
    /// Hash of the stored procedure.
    pub plan_hash: String,
}

/// The answer of `fetch`: the stored procedure and the scripts of its
/// script steps, as the executor stored them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fetched {
    /// The stored procedure, canonical JSON.
    pub plan: String,
    /// Its hash.
    pub plan_hash: String,
    /// The scripts of its script steps; empty when it has none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scripts: Vec<ScriptBundle>,
}

/// Bounds of a result that need no procedure: at most
/// [`crate::MAX_AUDIT_MARKS`] marks, and no mark twice.
pub(crate) fn marks_ok(marks: &[AuditMark]) -> bool {
    let mut sorted = marks.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    marks.len() <= crate::MAX_AUDIT_MARKS && sorted.len() == marks.len()
}

#[cfg(test)]
#[path = "audit_tests.rs"]
mod tests;

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Taking the model's answer: extraction, re-encoding, checks.
//!
//! The design limits AI output to JSON of the fixed form and discards
//! anything else. So the rule is strict:
//!
//! - The answer, without surrounding whitespace, is exactly one JSON
//!   object; or it is exactly one Markdown fence (a first line of three
//!   backquotes, optionally followed by `json`, and a last line of three
//!   backquotes) whose body is exactly one JSON object. Nothing may stand
//!   outside the object or the fence.
//! - Prose around the JSON is refused (`extra_text`); a second object or a
//!   second fence is refused (`multiple_blocks`). Nothing is cut out of a
//!   longer answer.
//!
//! The object is then read into the `procedure/v1` types (unknown keys
//! refused), re-encoded to the canonical form, and that form is parsed and
//! validated with `pezate-plan-model`. Whitespace and key order are the only
//! things re-encoding changes, and the canonical bytes are what is
//! submitted and hashed; a well-formed answer that is not canonical is
//! therefore accepted. Any other difference is a refusal; the answer is
//! never repaired.
//!
//! One thing of the answer is changed, from the planner's facts and
//! never from the answer's text: the target version of a package upgrade
//! is set to the newest version in the host's apt lists, and an upgrade
//! those lists cannot serve is left out ([`crate::candidate`]). The
//! procedure records each replaced version (`to_replaced`).
//!
//! Script steps are the one place where the answer's form differs from
//! the procedure's: the model writes `{"op":"level_b","script":SCRIPT}`, and
//! before the typed parse each such step is read by the script parser and
//! replaced by the [`pezate_plan_model::ScriptStep`] that binds its bundle
//! ([`crate::script`]). When scripts are turned away, the refusal carries
//! faults and the caller may ask the model again
//! ([`crate::PlanError::is_retryable`], [`crate::follow_up`]).

use pezate_plan_model::{Procedure, Step};
use serde::Serialize;

use crate::check::check_facts;
use crate::json::{self, Strict};
use crate::script::{self, ScriptBundle};
use crate::{Facts, PlanError, Request, Response, Tokens};

/// Largest answer text accepted, in bytes.
pub const MAX_RESPONSE_TEXT: usize = pezate_plan_model::MAX_BYTES + 1024;

/// What is recorded with each plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PlanMeta {
    /// The plan id.
    pub plan_id: String,
    /// Hash of the canonical procedure.
    pub plan_hash: String,
    /// Model name.
    pub model: String,
    /// `sha256:` of the canonical request.
    pub request_sha256: String,
    /// `sha256:` of the answer text.
    pub response_sha256: String,
    /// Input tokens of the model call.
    pub input_tokens: u64,
    /// Output tokens of the model call.
    pub output_tokens: u64,
    /// How many times the model was asked again before this answer
    /// ([`crate::MAX_SCRIPT_RETRIES`] at most). [`accept`] sets 0; the
    /// caller that asked again sets it.
    pub retries: u32,
}

/// An accepted procedure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Planned {
    /// The procedure.
    pub procedure: pezate_plan_model::Procedure,
    /// Its canonical bytes: what is submitted.
    pub bytes: Vec<u8>,
    /// Metadata, token counts included.
    pub meta: PlanMeta,
    /// The bundle of each script step, in step order: what the
    /// [`pezate_plan_model::ScriptStep`]s of [`Planned::procedure`] bind.
    /// Submitted beside the procedure ([`crate::submit_with_scripts`]);
    /// while [`crate::SCRIPTS_EXECUTABLE`] is false, a procedure with
    /// script steps is not submitted.
    pub scripts: Vec<ScriptBundle>,
    /// The upgrade steps of the answer that were left out of
    /// [`Planned::procedure`] because the host's apt lists cannot serve
    /// them ([`crate::candidate`]). Their packages are in the
    /// procedure's `affected_not_planned`.
    pub refused_steps: Vec<crate::candidate::RefusedStep>,
}

fn is_fence(line: &str) -> bool {
    line.trim_end().starts_with("```")
}

/// Find the one procedure JSON in an answer, by the rule in the module
/// documentation. Returns the JSON text.
pub fn extract(text: &str) -> Result<&str, PlanError> {
    if text.len() > MAX_RESPONSE_TEXT {
        return Err(PlanError::new("response_too_large"));
    }
    let t = text.trim_matches(|c: char| c.is_ascii_whitespace());
    let body = if t.starts_with("```") {
        let (first, rest) = t.split_once('\n').ok_or(PlanError::new("bad_fence"))?;
        if !matches!(first.trim_end(), "```" | "```json") {
            return Err(PlanError::new("bad_fence"));
        }
        let inner = rest
            .strip_suffix("```")
            .ok_or(PlanError::new("extra_text"))?;
        if !(inner.is_empty() || inner.ends_with('\n')) {
            return Err(PlanError::new("bad_fence"));
        }
        if inner.lines().any(is_fence) {
            return Err(PlanError::new("multiple_blocks"));
        }
        inner
    } else {
        if t.lines().any(is_fence) {
            return Err(PlanError::new("extra_text"));
        }
        t
    };
    let first = body.trim_start().as_bytes().first().copied();
    match json::check(body, pezate_plan_model::MAX_DEPTH) {
        Ok(()) if first == Some(b'{') => Ok(body),
        Ok(()) => Err(PlanError::new("not_an_object")),
        Err(Strict::Multiple) => Err(PlanError::new("multiple_blocks")),
        Err(Strict::Trailing) => Err(PlanError::new("extra_text")),
        Err(Strict::Syntax) if first != Some(b'{') => Err(PlanError::new("extra_text")),
        Err(Strict::Syntax) => Err(PlanError::new("bad_json")),
        Err(Strict::TooDeep) => Err(PlanError::new("too_deep")),
        Err(Strict::DuplicateKey) => Err(PlanError::new("duplicate_key")),
    }
}

/// Check the model's answer to `req` and return the accepted procedure.
///
/// Every refusal carries the call's token counts.
pub fn accept(facts: &Facts, req: &Request, resp: &Response) -> Result<Planned, PlanError> {
    let tokens = Tokens {
        input_tokens: resp.input_tokens,
        output_tokens: resp.output_tokens,
    };
    let (procedure, bytes, scripts, refused_steps) =
        take(facts, resp).map_err(|e| e.with_tokens(tokens))?;
    let plan_hash = pezate_plan_model::hash_bytes(&bytes);
    let req_bytes = pezate_plan_model::canonical_of(req)
        .map_err(|_| PlanError::new("serialize").with_tokens(tokens))?;
    Ok(Planned {
        meta: PlanMeta {
            plan_id: procedure.plan_id.clone(),
            plan_hash,
            model: req.model.clone(),
            request_sha256: pezate_plan_model::hash_bytes(&req_bytes),
            response_sha256: pezate_plan_model::hash_bytes(resp.text.as_bytes()),
            input_tokens: tokens.input_tokens,
            output_tokens: tokens.output_tokens,
            retries: 0,
        },
        procedure,
        bytes,
        scripts,
        refused_steps,
    })
}

type Taken = (
    Procedure,
    Vec<u8>,
    Vec<ScriptBundle>,
    Vec<crate::candidate::RefusedStep>,
);

fn take(facts: &Facts, resp: &Response) -> Result<Taken, PlanError> {
    let body = extract(&resp.text)?;
    // extract has checked that the body is one JSON object.
    let mut answer: serde_json::Value =
        serde_json::from_str(body).map_err(|_| PlanError::new("bad_json"))?;
    let scripts = script::take_scripts(&mut answer, facts)?;
    let mut read: Procedure =
        serde_json::from_value(answer).map_err(|_| PlanError::new("bad_procedure"))?;
    // The target versions come from the host's apt lists when they were
    // read (crate::candidate): the newest version replaces the one the
    // answer wrote, and an upgrade the lists cannot serve is left out.
    let outcome = crate::candidate::apply(facts, &mut read.steps)?;
    let refused = outcome.refused.clone();
    // A refusal below names a step by its index in the answer, as the
    // model wrote it, also when steps before it were left out.
    let (procedure, bytes, scripts) = finish(facts, read, scripts, outcome).map_err(|mut e| {
        let in_answer = |mut i: usize| {
            for r in &refused {
                if r.step <= i {
                    i += 1;
                }
            }
            i
        };
        e.step = e.step.map(in_answer);
        for f in &mut e.faults {
            f.step = in_answer(f.step);
        }
        e
    })?;
    Ok((procedure, bytes, scripts, refused))
}

/// The rest of [`take`], once the target versions are set: the
/// planner's marks, the canonical bytes and every check.
fn finish(
    facts: &Facts,
    mut read: Procedure,
    mut scripts: Vec<ScriptBundle>,
    outcome: crate::candidate::Outcome,
) -> Result<(Procedure, Vec<u8>, Vec<ScriptBundle>), PlanError> {
    // A script step's bundle follows its step.
    for b in &mut scripts {
        b.step -= outcome.refused.iter().filter(|r| r.step < b.step).count();
    }
    read.to_replaced = outcome.replaced;
    // The marks are the planner's, never the model's.
    read.notices_incomplete = facts.notices_incomplete;
    read.osv_upstream_old_hours = facts.osv_upstream_old_hours;
    // From the facts and the steps, never from the answer's text: the
    // affected packages no upgrade step covers (crate::not_planned).
    read.affected_not_planned = crate::not_planned::summary(facts, &read.steps);
    // From the facts and the steps, never from the answer: the upgrades
    // whose `to` is not compared with the fixed version (crate::check).
    read.fixed_unverified = crate::check::fixed_unverified(facts, &read.steps);
    let bytes = pezate_plan_model::canonical(&read).map_err(|e| PlanError::new(e.code))?;
    // The same strict parse the executor applies to what it receives.
    let procedure = pezate_plan_model::parse(&bytes).map_err(|e| PlanError::new(e.code))?;
    if procedure != read {
        return Err(PlanError::new("not_canonical"));
    }
    check_procedure(&procedure, facts)?;
    check_bundles(&procedure, &scripts)?;
    Ok((procedure, bytes, scripts))
}

/// The shape checks of `pezate-plan-model` and the checks against the
/// facts. A refusal of the script limits (`too_many_level_b_steps`,
/// `script_bundle_too_large`) carries a fault, so the model may be asked
/// to write fewer script steps.
pub(crate) fn check_procedure(procedure: &Procedure, facts: &Facts) -> Result<(), PlanError> {
    let ctx = pezate_plan_model::Context {
        format: facts.pkg_format,
    };
    pezate_plan_model::validate(procedure, &ctx).map_err(|e| PlanError {
        step: e.step,
        faults: script::format_fault(&e).into_iter().collect(),
        ..PlanError::new(e.code)
    })?;
    check_facts(procedure, facts)
}

/// Every script step binds exactly the bundle made for it, and every
/// bundle belongs to a script step. They were made together, so a
/// difference is a bug of this crate: `bundle_mismatch`.
fn check_bundles(procedure: &Procedure, scripts: &[ScriptBundle]) -> Result<(), PlanError> {
    let mut bundles = scripts.iter();
    for (i, step) in procedure.steps.iter().enumerate() {
        let Step::LevelB(s) = step else {
            continue;
        };
        match bundles.next() {
            Some(b) if b.step == i && b.matches(s) => {}
            _ => return Err(PlanError::at_step("bundle_mismatch", i)),
        }
    }
    if bundles.next().is_some() {
        return Err(PlanError::new("bundle_mismatch"));
    }
    Ok(())
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Script steps (Level-B): reading the scripts the model writes.
//!
//! The model writes a script step as `{"op":"level_b","script":SCRIPT}`, where
//! SCRIPT is the human form: a bash script as one JSON string. That is the
//! answer's form only. The procedure that is hashed, signed and submitted
//! carries a [`ScriptStep`] instead, which binds the script by hash and
//! size; the texts themselves travel beside it as the bundle
//! ([`ScriptBundle`]).
//!
//! For each script step of an answer, in this order:
//!
//! 1. [`pezate_l3_parse::parse`] reads the human form by fixed rules.
//! 2. [`pezate_l3_parse::write_canon`] writes the canonical form and the
//!    data sections (the here-document bodies).
//! 3. [`pezate_l3_parse::parse_canon`] reads the canonical form back, and
//!    writing that tree again must give the same bytes (a fixed point).
//! 4. [`pezate_l3_parse::effects`] extracts what the canonical tree
//!    touches.
//! 5. The [`ScriptStep`] is filled from the bytes: the canonical text, the
//!    human form and each data section, by SHA-256 and size.
//!
//! A script turned away at any stage gives a [`ScriptFault`]: the step
//! index, a stable code, a fixed sentence and, from the parser, a line and
//! a column. Nothing in a fault comes from the answer: the code and the
//! sentence are `&'static str` from the parser's table or from this
//! module, and the position is two numbers. So a fault can be sent back to
//! the model ([`follow_up`]) without sending any of the model's own text.
//!
//! The bundles travel to the executor in the submit message
//! ([`ScriptBundle::wire`], [`crate::submit_with_scripts`]), which checks
//! them against the procedure on receipt. Script steps are not submitted
//! yet, though: the executor refuses them until the runner and the
//! trial-run check exist, so the planner stops before sending
//! ([`crate::submit`] refuses `level_b_not_yet_executable`).

use pezate_l3_parse::{
    effects, parse, parse_canon, write_canon, DataSection, Effects, Flag, Rejection, ValRef,
    CANON_VERSION,
};
use pezate_plan_model::{
    hash_bytes, DataRef, ScriptStep, Step, MAX_SCRIPT_BYTES, MAX_SCRIPT_STEPS,
};
use serde_json::Value;

use crate::check::{package_allowed, unit_allowed};
use crate::{Facts, PlanError, Request};

/// How many times the model is asked again after its scripts were turned
/// away. With the first call, at most three calls per plan.
pub const MAX_SCRIPT_RETRIES: usize = 2;

/// Why a script step was turned away, in a form that can be sent back to
/// the model. Every field is fixed text or a number: nothing in it comes
/// from the answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScriptFault {
    /// Index of the step in the procedure.
    pub step: usize,
    /// Stable code: a code of [`pezate_l3_parse::Reason`], or one of this
    /// module (`script_empty`, `canon_too_large`, `canon_not_fixed_point`;
    /// from the allow lists `script_unit_not_allowed`,
    /// `script_package_not_allowed`, `script_dynamic_unit`,
    /// `script_dynamic_package`) or of the procedure format (`too_many_level_b_steps`,
    /// `script_bundle_too_large`).
    pub code: &'static str,
    /// A fixed English sentence for the code.
    pub message: &'static str,
    /// Line in the script, from 1, when the parser gave one.
    pub line: Option<usize>,
    /// Column in the script, from 1, when the parser gave one.
    pub column: Option<usize>,
}

impl ScriptFault {
    fn new(step: usize, code: &'static str, message: &'static str) -> Self {
        ScriptFault {
            step,
            code,
            message,
            line: None,
            column: None,
        }
    }

    fn rejected(step: usize, r: &Rejection) -> Self {
        ScriptFault {
            line: Some(r.pos.line),
            column: Some(r.pos.column),
            ..ScriptFault::new(step, r.reason.code(), r.reason.message())
        }
    }
}

/// The fixed sentence of `script_empty`.
pub(crate) const MSG_EMPTY: &str = "the script is empty";
/// The fixed sentence of `canon_too_large`. The number is
/// [`MAX_SCRIPT_BYTES`] (checked by a test).
pub(crate) const MSG_CANON_TOO_LARGE: &str =
    "the canonical form of the script is larger than 65536 bytes; write a shorter script";
/// The fixed sentence of `canon_not_fixed_point`.
pub(crate) const MSG_NOT_FIXED_POINT: &str =
    "the script could not be written in the canonical form and read back unchanged; write it in a simpler form";
/// The fixed sentence of `too_many_level_b_steps`. The number is
/// [`MAX_SCRIPT_STEPS`] (checked by a test).
pub(crate) const MSG_TOO_MANY: &str =
    "a procedure may have at most 4 Level-B steps; use fewer Level-B steps";
/// The fixed sentence of `script_unit_not_allowed`.
pub(crate) const MSG_UNIT_NOT_ALLOWED: &str =
    "the script acts on a unit that is not in allow.units of the facts; act only on the units listed there";
/// The fixed sentence of `script_package_not_allowed`.
pub(crate) const MSG_PACKAGE_NOT_ALLOWED: &str =
    "the script names a package that is not an affected package of the advisories in the facts, or that allow.packages does not permit, or it upgrades every package; name only the affected packages that are allowed";
/// The fixed sentence of `script_dynamic_unit`.
pub(crate) const MSG_DYNAMIC_UNIT: &str =
    "the script names a unit that is known only at run time, which cannot be checked against allow.units; write each unit name literally";
/// The fixed sentence of `script_dynamic_package`.
pub(crate) const MSG_DYNAMIC_PACKAGE: &str =
    "the script names a package that is known only at run time, which cannot be checked against the advisories; write each package name literally";
/// The fixed sentence of `script_bundle_too_large`. The number is
/// [`pezate_plan_model::MAX_SCRIPT_BUNDLE_BYTES`] (checked by a test).
pub(crate) const MSG_BUNDLE_TOO_LARGE: &str =
    "the scripts and data of all Level-B steps are larger than 1048576 bytes together; use fewer or smaller Level-B steps";

/// The scripts of one script step, as the planner made them: what the
/// [`ScriptStep`] of the same index binds by hash and size.
///
/// It travels to the executor beside the procedure, in the form of
/// [`ScriptBundle::wire`]. While script steps are not submitted, it is
/// kept in memory only, and its hashes are logged (`script_bundle_made`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptBundle {
    /// Index of the step in the procedure.
    pub step: usize,
    /// The canonical script (`level-b-canon/1`): what would be signed and run.
    pub canon: String,
    /// The data sections, `d1`, `d2`, ... in order.
    pub data: Vec<DataSection>,
    /// The human form, as the model wrote it. Reference only.
    pub human: String,
    /// What the canonical script touches.
    pub effects: Effects,
}

impl ScriptBundle {
    /// The script step that binds this bundle.
    pub fn script_step(&self) -> ScriptStep {
        ScriptStep {
            canon_version: CANON_VERSION.to_string(),
            canon_sha256: hash_bytes(self.canon.as_bytes()),
            canon_bytes: self.canon.len() as u64,
            human_sha256: hash_bytes(self.human.as_bytes()),
            human_bytes: self.human.len() as u64,
            data: self
                .data
                .iter()
                .map(|d| DataRef {
                    name: d.name(),
                    sha256: hash_bytes(&d.bytes),
                    bytes: d.bytes.len() as u64,
                })
                .collect(),
        }
    }

    /// Whether `step` binds exactly this bundle: the same version, and the
    /// hash and size of every text and data section, the sizes taken from
    /// the bytes themselves.
    pub fn matches(&self, step: &ScriptStep) -> bool {
        *step == self.script_step()
    }

    /// The bundle as the submit message carries it. `None` if a data
    /// section is not UTF-8, which the parser's character check (printable
    /// ASCII, tab and newline) never lets through.
    pub fn wire(&self) -> Option<pezate_ipc::ScriptBundle> {
        Some(pezate_ipc::ScriptBundle {
            step: u32::try_from(self.step).ok()?,
            canon: self.canon.clone(),
            data: self
                .data
                .iter()
                .map(|d| {
                    Some(pezate_ipc::DataSection {
                        name: d.name(),
                        content: String::from_utf8(d.bytes.clone()).ok()?,
                    })
                })
                .collect::<Option<Vec<_>>>()?,
            human: self.human.clone(),
        })
    }

    /// The bytes of the bundle: canonical script, human form and data.
    pub fn bytes(&self) -> u64 {
        let data: usize = self.data.iter().map(|d| d.bytes.len()).sum();
        (self.canon.len() + self.human.len() + data) as u64
    }
}

/// Read one script, by the stages in the module documentation.
pub(crate) fn build(step: usize, human: &str) -> Result<ScriptBundle, ScriptFault> {
    if human.is_empty() {
        return Err(ScriptFault::new(step, "script_empty", MSG_EMPTY));
    }
    let tree = parse(human.as_bytes()).map_err(|r| ScriptFault::rejected(step, &r))?;
    let canon = write_canon(&tree);
    if canon.text.len() > MAX_SCRIPT_BYTES {
        return Err(ScriptFault::new(
            step,
            "canon_too_large",
            MSG_CANON_TOO_LARGE,
        ));
    }
    // The fixed point: the strict reader takes the canonical form, and
    // writing what it read gives the same bytes. A position here would be
    // in the canonical text, which the model never saw, so none is given.
    let not_fixed = || ScriptFault::new(step, "canon_not_fixed_point", MSG_NOT_FIXED_POINT);
    let reread = parse_canon(canon.text.as_bytes(), &canon.data).map_err(|_| not_fixed())?;
    if write_canon(&reread) != canon {
        return Err(not_fixed());
    }
    // The effects of the tree that is signed, as the approval screen will
    // derive them again on its own.
    let fx = effects(&reread).map_err(|r| ScriptFault::new(step, r.code(), r.message()))?;
    Ok(ScriptBundle {
        step,
        canon: canon.text,
        data: canon.data,
        human: human.to_string(),
        effects: fx,
    })
}

/// The verbs that may name every package (a [`ValRef::All`] package)
/// without changing any: they refresh the package metadata only.
const METADATA_VERBS: &[&str] = &["update", "makecache"];

/// The package name of a package operand: for deb, `name=version` names
/// `name`. An RPM operand is taken whole, so `name-version-release` is
/// refused unless it is itself an affected name (the closing side; RPM
/// facts are not gathered yet).
fn package_name(operand: &str, format: pezate_pkgver::Format) -> &str {
    match format {
        pezate_pkgver::Format::Deb => operand.split_once('=').map_or(operand, |(n, _)| n),
        pezate_pkgver::Format::Rpm => operand,
    }
}

/// Check the effects of a script against the allow lists, as the typed
/// steps are checked ([`crate::check`]), so that a script step is no way
/// around them. Every unit must be in `allow.units` (`systemctl
/// daemon-reload`, which names no unit, is the only verb for all units);
/// every package must be an affected package that the allow lists permit,
/// and a verb on every package is accepted only for the metadata verbs.
/// A unit or package known only at run time cannot be checked, so it is
/// refused, as are the flags `dynamic_unit`, `dynamic_package` and
/// `all_packages`.
///
/// The faults hold no position: the effects do not carry one. Each code
/// is given at most once per step.
pub(crate) fn check_effects(b: &ScriptBundle, facts: &Facts) -> Vec<ScriptFault> {
    let fx = &b.effects;
    let mut unit = false;
    let mut dyn_unit = fx.flags.contains(&Flag::DynamicUnit);
    for t in &fx.units {
        match &t.target {
            ValRef::Lit(name) => unit |= !unit_allowed(name, facts),
            ValRef::All => unit |= t.verb != "daemon-reload",
            ValRef::Dynamic => dyn_unit = true,
        }
    }
    let mut package = fx.flags.contains(&Flag::AllPackages);
    let mut dyn_package = fx.flags.contains(&Flag::DynamicPackage);
    for t in &fx.packages {
        match &t.target {
            ValRef::Lit(op) => {
                package |= package_allowed(package_name(op, facts.pkg_format), facts).is_err()
            }
            ValRef::All => package |= !METADATA_VERBS.contains(&t.verb.as_str()),
            ValRef::Dynamic => dyn_package = true,
        }
    }
    [
        (unit, "script_unit_not_allowed", MSG_UNIT_NOT_ALLOWED),
        (dyn_unit, "script_dynamic_unit", MSG_DYNAMIC_UNIT),
        (
            package,
            "script_package_not_allowed",
            MSG_PACKAGE_NOT_ALLOWED,
        ),
        (dyn_package, "script_dynamic_package", MSG_DYNAMIC_PACKAGE),
    ]
    .into_iter()
    .filter(|(hit, _, _)| *hit)
    .map(|(_, code, message)| ScriptFault::new(b.step, code, message))
    .collect()
}

fn is_l3(step: &Value) -> bool {
    step.get("op").and_then(Value::as_str) == Some("level_b")
}

/// Turn the script steps of an answer (`{"op":"level_b","script":SCRIPT}`) into
/// [`ScriptStep`]s in place, and return their bundles in step order.
///
/// Refusals: `level_b_disabled` when the facts do not offer script
/// steps ([`Facts::offers_scripts`]);
/// `too_many_level_b_steps` over [`MAX_SCRIPT_STEPS`] (before any script is
/// read); `bad_level_b_step` for a script step of any other form (the model
/// never writes hashes); `script_refused` when any script is turned away,
/// by the parser or by the allow lists ([`check_effects`]), with the
/// faults of each such step. Anything that is not a script step is
/// left for the typed parse, which reports it.
pub(crate) fn take_scripts(
    answer: &mut Value,
    facts: &Facts,
) -> Result<Vec<ScriptBundle>, PlanError> {
    let Some(steps) = answer.get_mut("steps").and_then(Value::as_array_mut) else {
        return Ok(Vec::new());
    };
    let at: Vec<usize> = steps
        .iter()
        .enumerate()
        .filter(|(_, s)| is_l3(s))
        .map(|(i, _)| i)
        .collect();
    let Some(&first) = at.first() else {
        return Ok(Vec::new());
    };
    if !facts.offers_scripts() {
        return Err(PlanError::at_step("level_b_disabled", first));
    }
    if let Some(&extra) = at.get(MAX_SCRIPT_STEPS) {
        return Err(PlanError::with_faults(
            "too_many_level_b_steps",
            vec![ScriptFault::new(
                extra,
                "too_many_level_b_steps",
                MSG_TOO_MANY,
            )],
        ));
    }
    let mut bundles = Vec::new();
    let mut faults = Vec::new();
    for &i in &at {
        let script = match steps[i].as_object() {
            Some(o) if o.len() == 2 => o.get("script").and_then(Value::as_str),
            _ => None,
        };
        let Some(script) = script else {
            return Err(PlanError::at_step("bad_level_b_step", i));
        };
        match build(i, script) {
            Ok(b) => {
                faults.extend(check_effects(&b, facts));
                bundles.push(b);
            }
            Err(f) => faults.push(f),
        }
    }
    if !faults.is_empty() {
        return Err(PlanError::with_faults("script_refused", faults));
    }
    for b in &bundles {
        steps[b.step] = serde_json::to_value(Step::LevelB(b.script_step()))
            .map_err(|_| PlanError::new("serialize"))?;
    }
    Ok(bundles)
}

/// The fault for a refusal of the procedure format that the model can fix
/// by writing fewer or smaller script steps, if `e` is one.
pub(crate) fn format_fault(e: &pezate_plan_model::Error) -> Option<ScriptFault> {
    let step = e.step.unwrap_or(0);
    match e.code {
        "too_many_level_b_steps" => Some(ScriptFault::new(step, e.code, MSG_TOO_MANY)),
        "script_bundle_too_large" => Some(ScriptFault::new(step, e.code, MSG_BUNDLE_TOO_LARGE)),
        _ => None,
    }
}

/// The fixed first line of the follow-up block.
pub const REFUSED_BEGIN: &str = "BEGIN REFUSED\n";
/// The fixed last line of the follow-up block.
pub const REFUSED_END: &str = "END REFUSED\n";

/// The request that asks the model again after its scripts were turned
/// away: `base` (the first request of the plan, never a previous
/// follow-up) with a REFUSED block after the facts.
///
/// The block holds the attempt number and, for each fault, the step index,
/// the code, the fixed sentence and the line and column. It holds nothing
/// from the previous answer: not its scripts, not its other text. So the
/// request depends only on the facts, the constants of this crate, the
/// attempt and the faults.
///
/// `retry` counts from 1 to [`MAX_SCRIPT_RETRIES`].
pub fn follow_up(base: &Request, retry: usize, faults: &[ScriptFault]) -> Request {
    use std::fmt::Write;
    let mut block = String::from("\n");
    block.push_str(REFUSED_BEGIN);
    let _ = writeln!(
        block,
        "Attempt {} of {}. The script parser refused the previous answer for the reasons below. Write the whole procedure again as one JSON object, without these forms.",
        retry + 1,
        MAX_SCRIPT_RETRIES + 1
    );
    for f in faults {
        let _ = write!(block, "- step {}: {}", f.step, f.code);
        if let (Some(l), Some(c)) = (f.line, f.column) {
            let _ = write!(block, " at line {l}, column {c}");
        }
        let _ = writeln!(block, ": {}", f.message);
    }
    block.push_str(REFUSED_END);
    let mut req = base.clone();
    req.user.push_str(&block);
    req
}

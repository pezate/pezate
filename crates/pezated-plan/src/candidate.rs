// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The target version of an upgrade, set from the host's apt lists.
//!
//! The model writes each upgrade's target version (`to`), and until the
//! lists were read the planner only checked that it is at least the
//! fixed version. A version apt no longer has (a later one replaced it)
//! passed that check and was refused by the executor afterwards
//! (`target_not_available`), for the whole procedure.
//!
//! So, after the answer is read and before it is checked, each package
//! upgrade step is looked at with the newest version the apt lists hold
//! for its package ([`crate::AdvisoryFact::apt_newest`], read by
//! [`crate::apt_lists`]). `fixed` below is the package's highest fixed
//! version over all its open CVEs ([`crate::AdvisoryFact::fixed`]).
//!
//! 1. The newest version is known, is at least `fixed` and is above the
//!    installed version: the step's `to` becomes that version, unless
//!    the version the model wrote is itself in the lists, byte for byte,
//!    for the package and its architecture
//!    ([`crate::AdvisoryFact::apt_listed`]), is at least `fixed` and is
//!    above the installed version. Such a target stays: apt's own choice
//!    can be lower than the newest version (a pin, a default release, a
//!    phased update), and a plan that passed before the lists were read
//!    must not be rewritten into one the executor refuses. A version
//!    that is set comes from the facts, never from the answer. When it
//!    is another text than the one the model wrote, the procedure says
//!    so in `to_replaced` ([`pezate_plan_model::ToReplaced`]: the step,
//!    the version the model wrote, the version used), which the plan
//!    hash and the approval signature cover and the screens show.
//! 2. The package is not in the lists ([`NO_CANDIDATE`]), or its newest
//!    version is below `fixed` ([`CANDIDATE_BELOW_FIXED`]): the step is
//!    refused and left out of the procedure. No upgrade step names the
//!    package any more, so the procedure lists it in
//!    `affected_not_planned` ([`crate::not_planned`]) and the screens
//!    say that it stays vulnerable; the next run looks again. When no
//!    step that changes anything is left, the whole answer is refused
//!    with the code, at the step.
//! 3. The newest version is not known: nothing changes here, and the
//!    check of before applies (`to` at least `fixed`, `crate::check`).
//!
//! A version Ubuntu's archive is still phasing in
//! (`Phased-Update-Percentage` below 100 in every list that carries it)
//! is never the newest version here: apt offers it to a share of the
//! machines only. The newest version that is not phased is used by rule
//! 1 when it fixes the package. When it does not, and a phased version
//! is above it, the answer is "not known" (rule 3), not a refusal: the
//! phased version may be the one apt picks on this host
//! ([`crate::Facts::set_apt_newest`]).
//!
//! Every comparison is the Debian ordering of `pezate-pkgver` (Debian
//! Policy 5.6.12: epoch, `~`), never a comparison of text.
//!
//! A step is only looked at once it passed the checks that do not
//! depend on its target (`crate::check::upgrade_fact`); any other step
//! is left as it is and refused by those checks under its own code. Two
//! kinds of package are left to their own rules: a kernel meta package,
//! and a package whose fixed version is its source's
//! ([`FixedIsSource::Own`]), for which the planner cannot tell whether a
//! version brings the fix.
//!
//! The executor checks the target against apt again
//! (`target_not_available`): apt's own choice can be lower than the
//! newest version in the lists (a pin, a default release).

use std::cmp::Ordering;

use pezate_plan_model::{PackageAction, Step, ToReplaced};

use crate::apt_lists::AptNewest;
use crate::check::{against_fixed, upgrade_fact};
use crate::{Facts, FixedIsSource, PlanError};

/// The refusal of an upgrade step whose package the apt lists do not
/// hold for the installed architecture.
pub const NO_CANDIDATE: &str = "no_candidate";
/// The refusal of an upgrade step whose package's newest version in the
/// apt lists is below its highest fixed version.
pub const CANDIDATE_BELOW_FIXED: &str = "candidate_below_fixed";

/// An upgrade step left out of the procedure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedStep {
    /// Index of the step in the answer (before any step was left out).
    pub step: usize,
    /// The package, as the facts name it.
    pub package: String,
    /// [`NO_CANDIDATE`] or [`CANDIDATE_BELOW_FIXED`].
    pub code: &'static str,
}

/// What [`apply`] did.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Outcome {
    /// The procedure's `to_replaced`, by the indexes of the steps that
    /// are left.
    pub replaced: Vec<ToReplaced>,
    /// The steps left out, by their indexes in the answer.
    pub refused: Vec<RefusedStep>,
}

/// What to do with one step.
enum Verdict {
    Keep,
    Use(String),
    Refuse(String, &'static str),
}

fn verdict(step: &Step, facts: &Facts) -> Verdict {
    let Step::Package(pk) = step else {
        return Verdict::Keep;
    };
    if pk.action != PackageAction::Upgrade || facts.kernel_meta.iter().any(|m| m.package == pk.name)
    {
        return Verdict::Keep;
    }
    let Ok(Some(rec)) = upgrade_fact(pk, facts) else {
        return Verdict::Keep;
    };
    if rec.fixed_is_source == Some(FixedIsSource::Own) {
        return Verdict::Keep;
    }
    // A target that is not a version is refused by the procedure's own
    // validation, under its code; it is never put into `to_replaced`.
    let written_ok = pk
        .to
        .as_deref()
        .is_some_and(|to| pezate_pkgver::compare(facts.pkg_format, to, to).is_ok());
    if !written_ok {
        return Verdict::Keep;
    }
    match &rec.apt_newest {
        AptNewest::Unknown => Verdict::Keep,
        AptNewest::NotListed => Verdict::Refuse(rec.package.clone(), NO_CANDIDATE),
        AptNewest::Known(newest) => match against_fixed(rec, newest, facts) {
            Ok(Ordering::Less) => Verdict::Refuse(rec.package.clone(), CANDIDATE_BELOW_FIXED),
            Ok(_) => {
                // The version the model wrote is in a list, fixes the
                // package and is above the installed one: it stays. apt
                // may pick it rather than the newest (a pin, a default
                // release, a phased update), and the executor checks.
                let written = pk.to.as_deref().unwrap_or_default();
                let above_installed = |v: &str| {
                    pezate_pkgver::compare(facts.pkg_format, v, &rec.installed)
                        .is_ok_and(Ordering::is_gt)
                };
                if rec.apt_listed.iter().any(|v| v == written)
                    && against_fixed(rec, written, facts).is_ok_and(Ordering::is_ge)
                    && above_installed(written)
                {
                    return Verdict::Keep;
                }
                let above = pezate_pkgver::compare(facts.pkg_format, newest, &rec.installed)
                    .is_ok_and(Ordering::is_gt);
                if above {
                    Verdict::Use(newest.clone())
                } else {
                    Verdict::Keep
                }
            }
            // Not comparable (another epoch than the installed one's
            // for a package of FixedIsSource::Epoch): as unknown.
            Err(_) => Verdict::Keep,
        },
    }
}

/// Whether a step changes the host by itself: anything but the
/// snapshot, a health check and a unit action.
fn changes_something(step: &Step) -> bool {
    !matches!(step, Step::Snapshot {} | Step::Check(_) | Step::Unit(_))
}

/// Apply the rules of the module documentation to `steps`, in place.
///
/// The answer is refused, with the code of the first step left out and
/// at that step, when steps were left out and none of the steps that
/// remain changes anything (only the snapshot, checks and unit actions).
pub(crate) fn apply(facts: &Facts, steps: &mut Vec<Step>) -> Result<Outcome, PlanError> {
    let mut out = Outcome::default();
    let mut kept: Vec<Step> = Vec::with_capacity(steps.len());
    for (i, mut step) in std::mem::take(steps).into_iter().enumerate() {
        match verdict(&step, facts) {
            Verdict::Keep => kept.push(step),
            Verdict::Use(newest) => {
                if let Step::Package(pk) = &mut step {
                    let written = pk.to.replace(newest.clone());
                    if let Some(proposed) = written.filter(|w| *w != newest) {
                        out.replaced.push(ToReplaced {
                            step: kept.len(),
                            proposed,
                            used: newest,
                        });
                    }
                }
                kept.push(step);
            }
            Verdict::Refuse(package, code) => out.refused.push(RefusedStep {
                step: i,
                package,
                code,
            }),
        }
    }
    *steps = kept;
    if let Some(first) = out.refused.first() {
        if !steps.iter().any(changes_something) {
            return Err(PlanError::at_step(first.code, first.step));
        }
    }
    Ok(out)
}

/// The data of the `upgrade_step_refused` audit events: one per step
/// left out (`plan_id`, `step` as in the answer, `package`, `code`).
pub fn events(plan_id: &str, refused: &[RefusedStep]) -> Vec<serde_json::Value> {
    refused
        .iter()
        .map(|r| {
            serde_json::json!({
                "plan_id": plan_id,
                "step": r.step,
                "package": r.package,
                "code": r.code,
            })
        })
        .collect()
}

#[cfg(test)]
#[path = "candidate_tests.rs"]
mod tests;

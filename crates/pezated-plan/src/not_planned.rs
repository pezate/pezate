// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The affected packages a procedure leaves out.
//!
//! A model that was misled can write a valid procedure that simply does
//! not upgrade one of the affected packages; every step it wrote passes
//! the checks, and nothing would tell the person who approves. So after
//! the answer is read, the planner computes, from the facts and the
//! procedure's steps only (never from the answer's text), which affected
//! packages no upgrade step covers, and writes the result into the
//! procedure's `affected_not_planned`, over whatever the answer says
//! ([`pezate_plan_model::AffectedNotPlanned`]). It is in the signed
//! bytes, and `pezate show` and `pezate approve` show it.
//!
//! A step covers a package by the rule the checks use to tie a package
//! step to its fact (`crate::check`): a package step whose `name` equals
//! the fact's `package`, byte for byte. Only an upgrade covers it: a hold
//! or an unhold leaves the package at its vulnerable version. The
//! running kernel's summary ([`crate::Facts::running_kernel`]) is not an
//! affected package here, as no step may act on it.
//!
//! The full list goes to the planner's audit log
//! ([`crate::event_kind::AFFECTED_NOT_PLANNED`], [`events`]); the
//! procedure holds the count and the first
//! [`pezate_plan_model::MAX_NOT_PLANNED_LISTED`] names.

use pezate_plan_model::{
    AffectedNotPlanned, NotPlannedPackage, PackageAction, Step, MAX_NOT_PLANNED_LISTED,
    MAX_NOT_PLANNED_OPEN_CVES, MAX_NOT_PLANNED_TOTAL,
};

use crate::{AdvisoryFact, Facts};

/// Most packages in one `affected_not_planned` audit event.
pub const NOT_PLANNED_PER_EVENT: usize = 64;

/// How many of the CVEs of `a` that have a fix are open: those listed
/// and those left out of the list. At least 1 (a fact always lists one).
fn open_cves(a: &AdvisoryFact) -> u64 {
    let n = u64::try_from(a.cves.len().saturating_add(a.cves_omitted)).unwrap_or(u64::MAX);
    n.clamp(1, MAX_NOT_PLANNED_OPEN_CVES)
}

/// The affected packages of `facts` that no upgrade step of `steps`
/// names, sorted by name, once each.
pub fn left_out<'a>(facts: &'a Facts, steps: &[Step]) -> Vec<&'a AdvisoryFact> {
    let mut out: Vec<&AdvisoryFact> = facts
        .advisories
        .iter()
        .filter(|a| {
            !steps.iter().any(|s| {
                matches!(s, Step::Package(pk)
                    if pk.action == PackageAction::Upgrade && pk.name == a.package)
            })
        })
        .collect();
    out.sort_by(|x, y| x.package.cmp(&y.package));
    out.dedup_by(|x, y| x.package == y.package);
    out
}

/// The procedure's `affected_not_planned` for `steps`: the count and
/// the first [`MAX_NOT_PLANNED_LISTED`] names with their open CVEs.
/// `None` when every affected package is covered.
pub fn summary(facts: &Facts, steps: &[Step]) -> Option<AffectedNotPlanned> {
    let all = left_out(facts, steps);
    if all.is_empty() {
        return None;
    }
    let total = u64::try_from(all.len())
        .unwrap_or(u64::MAX)
        .min(MAX_NOT_PLANNED_TOTAL);
    Some(AffectedNotPlanned {
        total,
        packages: all
            .iter()
            .take(MAX_NOT_PLANNED_LISTED)
            .map(|a| NotPlannedPackage {
                name: a.package.clone(),
                open_cves: open_cves(a),
            })
            .collect(),
    })
}

/// The data of the `affected_not_planned` audit events for `steps`:
/// every affected package left out (`package`, `installed`, `fixed`,
/// `open_cves`), in name order, at most [`NOT_PLANNED_PER_EVENT`] per
/// event, each with `plan_id`, `total`, `part` (from 1) and `parts`.
/// Empty when every affected package is covered.
pub fn events(facts: &Facts, steps: &[Step]) -> Vec<serde_json::Value> {
    let all = left_out(facts, steps);
    let total = all.len();
    let chunks: Vec<&[&AdvisoryFact]> = all.chunks(NOT_PLANNED_PER_EVENT).collect();
    let parts = chunks.len();
    chunks
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let packages: Vec<serde_json::Value> = c
                .iter()
                .map(|a| {
                    serde_json::json!({
                        "package": a.package,
                        "installed": a.installed,
                        "fixed": a.fixed,
                        "open_cves": open_cves(a),
                    })
                })
                .collect();
            serde_json::json!({
                "plan_id": facts.header.plan_id,
                "total": total,
                "part": i + 1,
                "parts": parts,
                "packages": packages,
            })
        })
        .collect()
}

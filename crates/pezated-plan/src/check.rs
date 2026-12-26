// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Checks of a validated procedure against the facts the model was given.
//!
//! These repeat, before submitting, what the executor will check again on
//! its own (the executor trusts none of this): the header the planner
//! chose, packages only from the affected advisories at their installed
//! versions, units and file places from the allow lists, and never a
//! refused place (`pezate_plan_model::paths`, the list the executor uses,
//! so the two cannot drift), and fixed operations only from both the
//! fixed tables (`pezate_plan_model::fixed`) and the operator's lists. A
//! model that was misled into writing something else is
//! refused here, and a human is told; the procedure is not changed.
//!
//! The running kernel's summary ([`crate::Facts::running_kernel`]) is
//! information for the human only: no package step or script effect may
//! act on the running image for it ([`STEP_FROM_RUNNING_KERNEL`],
//! `package_not_affected`), and since it lists no CVE ids, no step can
//! give one of its CVEs as a reason (`unknown_cve`).
//!
//! A step on a kernel meta package of [`crate::Facts::kernel_meta`] has
//! its own rule ([`check_kernel_meta`]): an upgrade only, from its
//! installed version to a higher version of the meta package, for its
//! CVEs only. Its `to` is never compared with the kernel's fixed version,
//! whose format is not the meta package's. Such a procedure is never
//! applied by pezate: the executor hands off every package step on a
//! kernel package (`outside_restore_scope`), and a hand-off never waits
//! for approval, so it never reaches automatic approval.
//!
//! An upgrade of an affected package whose fixed version is its
//! source's ([`crate::AdvisoryFact::fixed_is_source`]: a binary with a
//! version of its own, found affected by its source's version) depends
//! on how its version relates to its source's:
//!
//! - [`FixedIsSource::Epoch`] (its version is `<epoch>:<source
//!   version>`, optionally with `+b<digits>`): `to` must have the
//!   installed version's epoch ([`EPOCH_MISMATCH`]), and the part after
//!   that epoch, without a `+b<digits>` suffix, must be at least `fixed`
//!   (`below_fixed`), as for any package. Written from Debian Policy
//!   5.6.12 (the epoch is the part before the first colon).
//! - [`FixedIsSource::Own`]: `to` must be above the installed version
//!   (`not_newer`) and is never compared with `fixed`, which is not a
//!   version of that package. Whether the version it names brings the
//!   fixed source is not checked here: the planner has no archive data
//!   for it. The procedure lists the step in `fixed_unverified`
//!   ([`fixed_unverified`]), so the approval screen says so and the
//!   executor never approves it automatically.
//!
//! Before these checks, the target version of an upgrade is set from
//! the host's apt lists when they were read ([`crate::candidate`]): the
//! version the model wrote is replaced by the newest version in the
//! lists when that one fixes the package, and a step whose package the
//! lists cannot fix is left out of the procedure. When the lists say
//! nothing about a package, the rules above are all there is.
//!
//! The scanner's summary (`scan`) is information for the human only. A
//! package step, or a script's effect, on a package that only the
//! summary's `packages_changed` names is refused as
//! [`STEP_FROM_SCAN_FACTS`]. A file step is held to `allow.file_paths`
//! whatever the summary says (`refused_path`, `path_not_allowed`).
//!
//! Known limits (both fail closed: a plan is refused, never let through):
//!
//! - A package's fact carries the highest `fixed` of all its open
//!   records ([`AdvisoryFact::fixed`]). One wrong record whose `fixed` is
//!   too high, above any version the distribution has released, makes
//!   every upgrade of that package `below_fixed` until the record is
//!   corrected. The planner logs which record set each package's highest
//!   `fixed` (`fixed_sources`, [`crate::event_kind::FIXED_SOURCES`]) so
//!   such a record can be found.
//! - A step may give as its reason only the CVE ids listed in the fact
//!   ([`AdvisoryFact::cves`], at most [`crate::MAX_FACT_CVES`]). A
//!   step justified only by a CVE beyond those listed (counted in
//!   `cves_omitted`) is `unknown_cve`, although the CVE is open.

use std::cmp::Ordering;

use pezate_plan_model::{fixed, CheckKind, PackageAction, Procedure, Step};
use pezate_unit_policy::unit_full_name;

use crate::{AdvisoryFact, Facts, FixedIsSource, PlanError};

/// The refusal of an upgrade of a package of
/// [`FixedIsSource::Epoch`] whose `to` has another epoch than the
/// installed version: only a `to` with that epoch is compared with the
/// fixed source version.
pub(crate) const EPOCH_MISMATCH: &str = "epoch_mismatch";

pub(crate) fn check_facts(p: &Procedure, facts: &Facts) -> Result<(), PlanError> {
    let h = &facts.header;
    if p.plan_id != h.plan_id {
        return Err(PlanError::new("wrong_plan_id"));
    }
    if p.host_id != h.host_id {
        return Err(PlanError::new("wrong_host"));
    }
    if p.created_at != h.created_at || p.expires_at != h.expires_at {
        return Err(PlanError::new("wrong_times"));
    }
    if p.inventory_hash != h.inventory_hash {
        return Err(PlanError::new("wrong_inventory"));
    }
    for (i, step) in p.steps.iter().enumerate() {
        check_step(step, facts).map_err(|code| PlanError::at_step(code, i))?;
    }
    Ok(())
}

fn check_step(step: &Step, facts: &Facts) -> Result<(), &'static str> {
    let allow = &facts.allow;
    match step {
        Step::Snapshot {} => Ok(()),
        Step::Check(c) => match (c.kind, &c.profile) {
            (CheckKind::ConfigTest, Some(p)) if !allow.healthcheck_profiles.contains(p) => {
                Err("healthcheck_profile_not_allowed")
            }
            _ => Ok(()),
        },
        Step::Package(pk) => {
            if let Some(meta) = facts.kernel_meta.iter().find(|m| m.package == pk.name) {
                return check_kernel_meta(pk, meta, facts);
            }
            let Some(rec) = upgrade_fact(pk, facts)? else {
                return Ok(());
            };
            let to = pk.to.as_deref().ok_or("missing_to")?;
            // A package whose version is one of its own was found
            // affected by its source's version; `fixed` is the source's,
            // not a version of this package. Unless the package's version
            // is the source's with an epoch added, which version of it
            // brings the fixed source is not known to the planner: the
            // upgrade must only be above the installed version, as for a
            // kernel meta package, and the procedure says the fixed
            // version was not verified (fixed_unverified).
            if rec.fixed_is_source == Some(FixedIsSource::Own) {
                let ord = pezate_pkgver::compare(facts.pkg_format, to, &rec.installed)
                    .map_err(|_| "bad_version")?;
                if ord != Ordering::Greater {
                    return Err("not_newer");
                }
                return Ok(());
            }
            // The package's highest fixed version, which covers every
            // open CVE of it, listed or omitted.
            if against_fixed(rec, to, facts)? == Ordering::Less {
                return Err("below_fixed");
            }
            Ok(())
        }
        // The executor refuses such a stop at V1 and V2 whatever
        // `allow.units` says, so it is not offered for approval.
        Step::Unit(u)
            if u.action == pezate_plan_model::UnitAction::Stop
                && pezate_unit_policy::is_protected_stop_unit(&u.name) =>
        {
            Err(pezate_unit_policy::STOP_OF_PROTECTED_UNIT)
        }
        Step::Unit(u) => {
            if unit_allowed(&u.name, facts) {
                Ok(())
            } else {
                Err("unit_not_allowed")
            }
        }
        Step::File(f) => {
            if pezate_plan_model::paths::refused(&f.path) {
                return Err("refused_path");
            }
            let under = allow.file_paths.iter().any(|d| {
                let d = d.trim_end_matches('/');
                !d.is_empty()
                    && f.path
                        .strip_prefix(d)
                        .is_some_and(|rest| rest.starts_with('/'))
            });
            if under {
                Ok(())
            } else {
                Err("path_not_allowed")
            }
        }
        // A script step was read by the parser and made from its bundle
        // (crate::script), which `accept` checks against this step; the
        // units and packages of its effects were checked against the same
        // lists ([`unit_allowed`], [`package_allowed`]) when it was read.
        // The executor still refuses script steps, so they are not
        // submitted yet (crate::submit).
        Step::LevelB(_) => Ok(()),
        // TODO: the facts do not carry `[allow] sshd_options`,
        // `sysctl_keys`, `modules_block` nor the current values of the
        // allowed kernel parameters yet, and the prompt does not offer the
        // fixed operations. Until they do, the operator's lists are empty
        // here, so every fixed operation is refused (as the executor's
        // default would). Then pass the lists and current values from the
        // facts.
        Step::SshdOption(_) | Step::Sysctl(_) | Step::ModuleBlock(_) => {
            fixed_allowed(step, &FixedAllow::default(), &facts.advisories)
        }
    }
}

/// The fact of the affected package an upgrade step names, once the
/// step passed the checks that do not look at its target version: the
/// package is affected and allowed ([`package_allowed`]), `from` is the
/// installed version, and its CVEs are some of the listed ones.
/// `Ok(None)` for a hold or an unhold, which has no target. Not for a
/// kernel meta package ([`check_kernel_meta`]).
pub(crate) fn upgrade_fact<'a>(
    pk: &pezate_plan_model::PackageStep,
    facts: &'a Facts,
) -> Result<Option<&'a AdvisoryFact>, &'static str> {
    package_allowed(&pk.name, facts)?;
    // One fact per package (crate::facts::AdvisoryFact).
    let Some(rec) = facts.advisories.iter().find(|a| a.package == pk.name) else {
        return Err("package_not_affected");
    };
    if pk.from != rec.installed {
        return Err("from_mismatch");
    }
    if pk.action != PackageAction::Upgrade {
        return Ok(None);
    }
    if pk.to.is_none() {
        return Err("missing_to");
    }
    if pk.cves.is_empty() {
        return Err("no_cves");
    }
    if !pk.cves.iter().all(|c| rec.cves.contains(c)) {
        return Err("unknown_cve");
    }
    Ok(Some(rec))
}

/// How `version`, a version of the package of `rec`, compares with the
/// package's highest fixed version: by the Debian ordering of
/// `pezate-pkgver` (epoch, `~`), never as text. For a package of
/// [`FixedIsSource::Epoch`] the part after the epoch is compared
/// ([`after_epoch`]). Not for [`FixedIsSource::Own`], whose `fixed` is
/// not a version of the package.
pub(crate) fn against_fixed(
    rec: &AdvisoryFact,
    version: &str,
    facts: &Facts,
) -> Result<Ordering, &'static str> {
    let v = match rec.fixed_is_source {
        Some(FixedIsSource::Epoch) => after_epoch(version, &rec.installed, facts)?,
        _ => version,
    };
    pezate_pkgver::compare(facts.pkg_format, v, &rec.fixed).map_err(|_| "bad_version")
}

/// For a package of [`FixedIsSource::Epoch`]: the part of `to` to
/// compare with the source's fixed version, that is `to` after its epoch
/// and without a binary-only rebuild suffix `+b<digits>`
/// (`crate::widen::without_binnmu`). `to` must have the epoch of
/// `installed` ([`EPOCH_MISMATCH`]). Debian versions only (Debian Policy
/// 5.6.12: the epoch is the part before the first colon, 0 when there is
/// none); such facts come only from a Debian source-keyed feed.
fn after_epoch<'a>(to: &'a str, installed: &str, facts: &Facts) -> Result<&'a str, &'static str> {
    if facts.pkg_format != pezate_pkgver::Format::Deb {
        return Err("bad_version");
    }
    let epoch = |v: &str| {
        pezate_pkgver::deb::parse(v)
            .map(|p| p.epoch)
            .map_err(|_| "bad_version")
    };
    if epoch(to)? != epoch(installed)? {
        return Err(EPOCH_MISMATCH);
    }
    let rest = to.split_once(':').map_or(to, |(_, r)| r);
    Ok(crate::widen::without_binnmu(rest))
}

/// The steps of `steps` whose `to` the planner does not compare with the
/// fixed version: the package upgrades of an affected package of
/// [`FixedIsSource::Own`] (not a kernel meta package, which has its own
/// rule). The procedure's `fixed_unverified`, set by the planner from the
/// facts over whatever the answer says.
pub(crate) fn fixed_unverified(facts: &Facts, steps: &[Step]) -> Vec<usize> {
    steps
        .iter()
        .enumerate()
        .filter(|(_, s)| {
            let Step::Package(pk) = s else {
                return false;
            };
            pk.action == PackageAction::Upgrade
                && !facts.kernel_meta.iter().any(|m| m.package == pk.name)
                && facts
                    .advisories
                    .iter()
                    .any(|a| a.package == pk.name && a.fixed_is_source == Some(FixedIsSource::Own))
        })
        .map(|(i, _)| i)
        .collect()
}

/// The refusal of a hold or unhold of a kernel meta package
/// ([`crate::Facts::kernel_meta`]): only its upgrade is offered.
pub(crate) const KERNEL_META_UPGRADE_ONLY: &str = "kernel_meta_upgrade_only";

/// A package step on the kernel meta package `meta`: allowed by
/// `allow.packages` or `allow.packages_all_security` like any package,
/// an upgrade ([`KERNEL_META_UPGRADE_ONLY`]) from its installed version,
/// for some of its listed CVEs, to a version of the meta package above
/// the installed one (`not_newer`, as the procedure's own validation
/// says first). The kernel's fixed
/// version ([`crate::kernel::KernelMetaFact::kernel_fixed`]) is never
/// compared with `to` or `from`: the meta package's version format is not
/// the kernel's. The procedure is handed off by the executor, never
/// applied by pezate (see the module documentation).
fn check_kernel_meta(
    pk: &pezate_plan_model::PackageStep,
    meta: &crate::kernel::KernelMetaFact,
    facts: &Facts,
) -> Result<(), &'static str> {
    let allow = &facts.allow;
    if !(allow.packages_all_security || allow.packages.contains(&pk.name)) {
        return Err("package_not_allowed");
    }
    if pk.action != PackageAction::Upgrade {
        return Err(KERNEL_META_UPGRADE_ONLY);
    }
    if pk.from != meta.installed {
        return Err("from_mismatch");
    }
    let to = pk.to.as_deref().ok_or("missing_to")?;
    if pk.cves.is_empty() {
        return Err("no_cves");
    }
    if !pk.cves.iter().all(|c| meta.cves.contains(c)) {
        return Err("unknown_cve");
    }
    let ord =
        pezate_pkgver::compare(facts.pkg_format, to, &meta.installed).map_err(|_| "bad_version")?;
    if ord != Ordering::Greater {
        return Err("not_newer");
    }
    Ok(())
}

/// The operator's lists for the fixed operations (`[allow]
/// sshd_options`, `sysctl_keys`, `modules_block`, already checked against
/// the tables by `pezate-config`), and the current values of the allowed
/// kernel parameters when they were read.
#[derive(Debug, Clone, Default)]
pub(crate) struct FixedAllow<'a> {
    pub sshd_options: &'a [String],
    pub sysctl_keys: &'a [String],
    pub modules_block: &'a [String],
    /// `(key, current value)`; a key not listed was not read.
    pub sysctl_current: &'a [(String, String)],
}

/// Whether a fixed-operation step is allowed: its key or module is in
/// the fixed table and in the operator's list (both: the list only
/// narrows the table), its value is one the table allows, a kernel
/// parameter's value is stricter than the current one when that is known
/// (`not_stricter`), and each CVE is listed in the `cves` of one of the
/// advisories (an omitted one is `unknown_cve`). Other steps
/// are not looked at.
pub(crate) fn fixed_allowed(
    step: &Step,
    allow: &FixedAllow<'_>,
    advisories: &[AdvisoryFact],
) -> Result<(), &'static str> {
    let listed = |list: &[String], key: &str| list.iter().any(|k| k == key);
    let cves = match step {
        Step::SshdOption(s) => {
            fixed::check_sshd_option(&s.key, &s.value).map_err(|e| e.code)?;
            if !listed(allow.sshd_options, &s.key) {
                return Err("sshd_option_not_allowed");
            }
            &s.cves
        }
        Step::Sysctl(s) => {
            fixed::check_sysctl(&s.key, &s.value).map_err(|e| e.code)?;
            if !listed(allow.sysctl_keys, &s.key) {
                return Err("sysctl_key_not_allowed");
            }
            let entry = fixed::sysctl_entry(&s.key).ok_or(fixed::FIXED_KEY_NOT_IN_TABLE)?;
            let current = allow
                .sysctl_current
                .iter()
                .find(|(k, _)| *k == s.key)
                .map(|(_, v)| v.as_str());
            if let Some(cur) = current {
                match entry.stricter(cur, &s.value) {
                    Some(true) => {}
                    Some(false) => return Err("not_stricter"),
                    None => return Err("sysctl_current_unknown"),
                }
            }
            &s.cves
        }
        Step::ModuleBlock(s) => {
            fixed::check_module_block(&s.module).map_err(|e| e.code)?;
            if !listed(allow.modules_block, &s.module) {
                return Err("module_not_allowed");
            }
            &s.cves
        }
        _ => return Ok(()),
    };
    if cves.is_empty() {
        return Err("no_cves");
    }
    if !cves
        .iter()
        .all(|c| advisories.iter().any(|a| a.cves.contains(c)))
    {
        return Err("unknown_cve");
    }
    Ok(())
}

/// Whether a unit step, or a script step's effects, may act on `name`:
/// it is in `allow.units`. Both sides are compared by the name systemctl
/// acts on ([`unit_full_name`]: `nginx` is `nginx.service`), so `nginx`
/// and `nginx.service` match each other but `nginx.socket` matches
/// neither. A name that is not a valid unit name once completed is never
/// allowed, on either side.
pub(crate) fn unit_allowed(name: &str, facts: &Facts) -> bool {
    let Some(name) = full_unit_name(name) else {
        return false;
    };
    facts
        .allow
        .units
        .iter()
        .any(|u| full_unit_name(u).is_some_and(|u| u == name))
}

/// `unit` completed by [`unit_full_name`], if that is a valid unit name
/// ([`pezate_plan_model::check_unit_name`]).
fn full_unit_name(unit: &str) -> Option<String> {
    let full = unit_full_name(unit);
    pezate_plan_model::check_unit_name(&full).ok()?;
    Some(full)
}

/// The refusal of a package that the model can only have taken from the
/// discovery scanner's summary: it is in `scan.packages_changed` and no
/// advisory names it. The summary is information for the human only, so
/// a step on such a package is refused under its own code, which tells
/// the reviewer where the name came from. The package would be refused
/// anyway (`package_not_affected`); this code only makes the reason
/// plain.
pub(crate) const STEP_FROM_SCAN_FACTS: &str = "step_from_scan_facts";

/// The refusal of a step on the running kernel's image that no advisory
/// record names, when the running kernel's summary
/// ([`crate::Facts::running_kernel`]) says a reboot is the remedy
/// ([`crate::kernel::RunningKernelFact::reboot_fixes`]): a fixed kernel is
/// already installed and a reboot into it fixes the CVEs, which no
/// procedure proposes; reinstalling or holding the running image fixes
/// nothing. A summary with no fixed kernel installed gives
/// `package_not_affected` instead: its remedy is installing the fixed
/// kernel, a package upgrade of another package.
pub(crate) const STEP_FROM_RUNNING_KERNEL: &str = "step_from_running_kernel";

/// Whether a package step, or a script step's effects, may name the
/// package `name`: an affected package of the advisories (the running
/// kernel's summary does not count; [`STEP_FROM_RUNNING_KERNEL`] when its
/// remedy is a reboot), and allowed by
/// `allow.packages` or `allow.packages_all_security`. A name that is not
/// affected is [`STEP_FROM_SCAN_FACTS`] when the scanner's summary lists
/// it among `packages_changed`, else `package_not_affected`. An affected
/// name stays allowed whether or not the summary lists it.
pub(crate) fn package_allowed(name: &str, facts: &Facts) -> Result<(), &'static str> {
    if !facts.advisories.iter().any(|a| a.package == name) {
        // Only a summary whose remedy is a reboot: with no fixed kernel
        // installed, the running image is not the one to change (the
        // fixed kernel is another package), so it is refused as any name
        // that is not affected.
        if facts
            .running_kernel
            .as_ref()
            .is_some_and(|k| k.reboot_fixes && k.package == name)
        {
            return Err(STEP_FROM_RUNNING_KERNEL);
        }
        if in_packages_changed(name, facts) {
            return Err(STEP_FROM_SCAN_FACTS);
        }
        return Err("package_not_affected");
    }
    let allow = &facts.allow;
    if !(allow.packages_all_security || allow.packages.iter().any(|p| p == name)) {
        return Err("package_not_allowed");
    }
    Ok(())
}

/// Whether `name` is listed in the scanner's summary as a package whose
/// files changed. Only a present summary carries the list
/// ([`Facts::scan`]); an empty or missing list matches nothing.
fn in_packages_changed(name: &str, facts: &Facts) -> bool {
    facts
        .scan
        .as_ref()
        .is_some_and(|s| s.packages_changed.iter().any(|p| p == name))
}

#[cfg(test)]
#[path = "check_fixed_tests.rs"]
mod fixed_tests;

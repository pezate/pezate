// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Machine marks: steps that need second-stage approval.
//!
//! Marks are computed from the procedure alone, by the executor and again by
//! the CLI, never taken from the planner or the auditor. The auditor may add
//! marks (only making things stricter); it can never remove a machine mark.
//!
//! Marks from the resolution come from the facts the executor measured
//! while resolving ([`crate::origin`]): an installed version found only in
//! a configured source that is not official ([`Reason::CustomPackage`]) or
//! installed files that differ from what the package shipped
//! ([`Reason::PackageFilesChanged`]). What could not be measured is marked
//! too. Facts only add marks; nothing here removes one.
//!
//! An installed version found in no list at all (only in the dpkg status,
//! [`OriginKind::NotInRepository`]) is not a mark: a version that left the
//! lists is what every host that is behind on updates has, and nothing on
//! the host tells an old official build from a local rebuild. It is shown
//! as a fact, and automatic approval refuses it ([`dpkg_only`]).

use pezate_ipc::{AuditMark, AuditOutcome, AuditResult, NotReviewedReason};
use pezate_plan_model::{PackageStep, Procedure, Step, UnitAction, UnitStep};
use serde::{Deserialize, Serialize};

use crate::origin::{FilesKind, OriginKind};
use crate::{Change, Resolution};

/// Why a step is marked. Stable codes for the screen and the audit log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// Changes pezate itself.
    Pezate,
    /// Changes repository configuration or signing keys.
    RepositoryOrKeys,
    /// Could cut off remote access (SSH).
    RemoteAccess,
    /// Changes the firewall.
    Firewall,
    /// Enables a unit (it will start at boot).
    EnablesUnit,
    /// Changes how names resolve (`/etc/hosts`, `/etc/resolv.conf`).
    NameResolution,
    /// Stops networking.
    Network,
    /// Stops auditing or confinement.
    AuditOff,
    /// The dependency resolution installs a package not installed before.
    NewPackage,
    /// A script step. Until script parsing exists every script step is
    /// marked.
    Script,
    /// Marked by the auditor only.
    Auditor,
    /// The upgrade replaces an installed build found only in a configured
    /// source that is not official (or whose origin could not be
    /// measured): local changes may be lost. A version found in no list
    /// at all is not marked ([`dpkg_only`]).
    CustomPackage,
    /// Installed files of the package differ from what it shipped (or
    /// could not be measured); the upgrade overwrites them.
    PackageFilesChanged,
    /// apt preferences pin packages by a pattern, so the executor cannot
    /// tell whether the transaction changes a pinned package.
    PinnedByPattern,
    /// Sets an sshd option (a fixed operation): the value pezate writes
    /// wins over the administrator's own settings. Always with
    /// [`Reason::RemoteAccess`].
    SshdOption,
    /// Sets a kernel parameter (a fixed operation), now and at boot.
    KernelParameter,
    /// Keeps a kernel module from loading (a fixed operation): whatever
    /// uses it stops working.
    ModuleBlock,
}

/// One mark.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mark {
    /// Step index.
    pub step: usize,
    /// Why.
    pub reason: Reason,
}

const SSH_UNITS: &[&str] = &["ssh.service", "sshd.service", "ssh.socket", "sshd.socket"];
const NETWORK_UNITS: &[&str] = &[
    "NetworkManager.service",
    "systemd-networkd.service",
    "networking.service",
    "systemd-resolved.service",
];
const AUDIT_UNITS: &[&str] = &["auditd.service", "apparmor.service", "fail2ban.service"];
const FIREWALL_UNITS: &[&str] = &[
    "ufw.service",
    "firewalld.service",
    "nftables.service",
    "iptables.service",
    "ip6tables.service",
    "netfilter-persistent.service",
];

fn package_marks(p: &PackageStep) -> Vec<Reason> {
    let mut out = Vec::new();
    let n = p.name.as_str();
    if n == "pezate" || n.starts_with("pezate-") {
        out.push(Reason::Pezate);
    }
    if n.contains("keyring") || n.ends_with("-release") || n == "gpg-pubkey" {
        out.push(Reason::RepositoryOrKeys);
    }
    out
}

fn unit_marks(u: &UnitStep) -> Vec<Reason> {
    let mut out = Vec::new();
    let n = u.name.as_str();
    let base = n.split('@').next().unwrap_or(n);
    if base == "pezate" || base.starts_with("pezated") || base.starts_with("pezate-") {
        out.push(Reason::Pezate);
    }
    let stops = matches!(u.action, UnitAction::Stop | UnitAction::Disable);
    // Restarting ssh with a broken configuration also locks people out.
    let ssh = SSH_UNITS.contains(&n) || base == "ssh" || base == "sshd";
    if ssh && (stops || u.action == UnitAction::Restart) {
        out.push(Reason::RemoteAccess);
    }
    if stops && NETWORK_UNITS.contains(&n) {
        out.push(Reason::Network);
    }
    if stops && AUDIT_UNITS.contains(&n) {
        out.push(Reason::AuditOff);
    }
    if FIREWALL_UNITS.contains(&n) {
        out.push(Reason::Firewall);
    }
    if u.action == UnitAction::Enable {
        out.push(Reason::EnablesUnit);
    }
    out
}

fn file_marks(path: &str) -> Vec<Reason> {
    let firewall = [
        "/etc/ufw/",
        "/etc/firewalld/",
        "/etc/nftables",
        "/etc/iptables/",
    ];
    let mut out = Vec::new();
    if firewall.iter().any(|p| path.starts_with(p)) {
        out.push(Reason::Firewall);
    }
    if path == "/etc/hosts.allow" || path == "/etc/hosts.deny" {
        out.push(Reason::RemoteAccess);
    }
    if path == "/etc/hosts" || path == "/etc/resolv.conf" {
        out.push(Reason::NameResolution);
    }
    out
}

/// The marks from what the executor measured about one change. Only an
/// upgrade of an installed package is looked at; facts the host did not
/// measure (absent) add nothing, measured-but-unknown is marked.
///
/// Only [`OriginKind`] and [`FilesKind`], which the executor measured, are
/// read: no field of the plan or of the AI's output changes the result.
/// [`OriginKind::NotInRepository`] is not a mark ([`dpkg_only`]).
pub fn fact_marks(c: &Change) -> Vec<Reason> {
    let mut out = Vec::new();
    if c.from.is_none() {
        return out;
    }
    if let Some(o) = &c.origin {
        // Every kind is named, so that a new one must be placed here.
        match o.kind {
            OriginKind::OtherRepository | OriginKind::Unknown => {
                out.push(Reason::CustomPackage);
            }
            OriginKind::Archive | OriginKind::SeenBefore | OriginKind::NotInRepository => {}
        }
    }
    if let Some(f) = &c.files {
        if matches!(f.kind, FilesKind::Changed | FilesKind::Unknown) {
            out.push(Reason::PackageFilesChanged);
        }
    }
    out
}

/// Whether the installed version of an upgraded package was found only in
/// the dpkg status: in no verified list and not seen in an official list
/// before ([`OriginKind::NotInRepository`]). Decided from the measured
/// kind alone. Such a change is not marked ([`fact_marks`]); the screen
/// counts it and automatic approval refuses it
/// ([`crate::auto::AUTO_INSTALLED_NOT_IN_LISTS`]).
pub fn dpkg_only(c: &Change) -> bool {
    c.from.is_some()
        && c.origin
            .as_ref()
            .is_some_and(|o| o.kind == OriginKind::NotInRepository)
}

/// Whether a change of `res` has a fact mark of its own build or files
/// ([`Reason::CustomPackage`] or [`Reason::PackageFilesChanged`]), the
/// changes that `repositories.custom_packages = "refuse"` refuses. A pin
/// by a pattern is not counted, and neither is an installed version found
/// only in the dpkg status ([`dpkg_only`]).
pub fn has_custom_change(res: &Resolution) -> bool {
    res.changes.iter().any(|c| {
        fact_marks(c)
            .iter()
            .any(|r| matches!(r, Reason::CustomPackage | Reason::PackageFilesChanged))
    })
}

/// The step a change's fact marks go on: the upgrade step of the same
/// package, or `None` (then the first upgrade step, where the whole
/// transaction is applied).
pub fn change_step(proc: &Procedure, c: &Change) -> Option<usize> {
    proc.steps.iter().position(|s| {
        matches!(s, Step::Package(p)
            if p.action == pezate_plan_model::PackageAction::Upgrade && p.name == c.name)
    })
}

/// The machine marks of a procedure, sorted. Packages the dependency
/// resolution adds are marked on the first upgrade step, where the whole
/// transaction is applied.
pub fn machine_marks(proc: &Procedure, resolution: Option<&Resolution>) -> Vec<Mark> {
    let mut out = Vec::new();
    for (i, step) in proc.steps.iter().enumerate() {
        let reasons = match step {
            Step::Snapshot {} | Step::Check(_) => vec![],
            Step::Package(p) => package_marks(p),
            Step::Unit(u) => unit_marks(u),
            Step::File(f) => file_marks(&f.path),
            Step::LevelB(_) => vec![Reason::Script],
            // The fixed operations always go to the second stage.
            Step::SshdOption(_) => vec![Reason::SshdOption, Reason::RemoteAccess],
            Step::Sysctl(_) => vec![Reason::KernelParameter],
            Step::ModuleBlock(_) => vec![Reason::ModuleBlock],
        };
        out.extend(reasons.into_iter().map(|reason| Mark { step: i, reason }));
    }
    let first_upgrade = proc.steps.iter().position(
        |s| matches!(s, Step::Package(p) if p.action == pezate_plan_model::PackageAction::Upgrade),
    );
    if let (Some(res), Some(i)) = (resolution, first_upgrade) {
        for c in &res.changes {
            let as_step = PackageStep {
                action: pezate_plan_model::PackageAction::Upgrade,
                name: c.name.clone(),
                from: c.from.clone().unwrap_or_default(),
                to: c.to.clone(),
                cves: vec![],
            };
            let mut reasons = package_marks(&as_step);
            if c.from.is_none() {
                reasons.push(Reason::NewPackage);
            }
            out.extend(reasons.into_iter().map(|reason| Mark { step: i, reason }));
            let at = change_step(proc, c).unwrap_or(i);
            out.extend(
                fact_marks(c)
                    .into_iter()
                    .map(|reason| Mark { step: at, reason }),
            );
        }
        if res.pins_by_pattern {
            out.push(Mark {
                step: i,
                reason: Reason::PinnedByPattern,
            });
        }
    }
    out.sort();
    out.dedup();
    out
}

/// All marks for the screen: machine marks, plus auditor marks on steps the
/// machine did not mark (shown separately), and the plan-wide mark of a
/// procedure the auditor did not review.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Marks {
    /// Computed from the procedure.
    pub machine: Vec<Mark>,
    /// Steps only the auditor marked.
    pub auditor_only: Vec<usize>,
    /// The auditor marked more than half of the steps: shown as a warning,
    /// since a poisoned input could aim to make the second stage a formality.
    pub auditor_heavy: bool,
    /// Every auditor mark on a step of the procedure, with its kind and
    /// line, sorted, each once.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub auditor: Vec<AuditMark>,
    /// The auditor did not review the procedure, for this reason: a strong
    /// mark on the whole procedure. It always needs the second stage
    /// ([`Marks::needs_second`]) and is never approved automatically.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_reviewed: Option<NotReviewedReason>,
}

impl Marks {
    /// Combine machine marks with the auditor's, given as step indices
    /// only (indices out of range are ignored; they cannot remove
    /// anything). Kinds, lines and the outcome are left out: see
    /// [`Marks::audited`].
    pub fn new(proc: &Procedure, auditor: &[usize], resolution: Option<&Resolution>) -> Marks {
        let machine = machine_marks(proc, resolution);
        let n = proc.steps.len();
        let mut auditor_only: Vec<usize> = auditor
            .iter()
            .copied()
            .filter(|&i| i < n && !machine.iter().any(|m| m.step == i))
            .collect();
        auditor_only.sort_unstable();
        auditor_only.dedup();
        let mut auditor_all: Vec<usize> = auditor.iter().copied().filter(|&i| i < n).collect();
        auditor_all.sort_unstable();
        auditor_all.dedup();
        Marks {
            machine,
            auditor_only,
            auditor_heavy: auditor_all.len() * 2 > n,
            auditor: Vec::new(),
            not_reviewed: None,
        }
    }

    /// Combine machine marks with the auditor's result: its marks (steps,
    /// kinds and lines) and, when it did not review the procedure, the
    /// plan-wide mark.
    pub fn audited(
        proc: &Procedure,
        audit: &AuditResult,
        resolution: Option<&Resolution>,
    ) -> Marks {
        let n = proc.steps.len();
        let mut all: Vec<AuditMark> = audit
            .marks
            .iter()
            .copied()
            .filter(|m| (m.step as usize) < n)
            .collect();
        all.sort_unstable();
        all.dedup();
        let steps: Vec<usize> = all.iter().map(|m| m.step as usize).collect();
        let mut marks = Marks::new(proc, &steps, resolution);
        marks.auditor = all;
        marks.not_reviewed = match audit.outcome {
            // A result without its reason never passes the executor's
            // check; should one reach here, it still counts as not
            // reviewed.
            AuditOutcome::NotReviewed => Some(audit.reason.unwrap_or(NotReviewedReason::AiFailed)),
            AuditOutcome::Reviewed | AuditOutcome::NoLevelBSteps => None,
        };
        marks
    }

    /// Indices of every step that needs stage 2, sorted.
    pub fn second_stage(&self) -> Vec<usize> {
        let mut v: Vec<usize> = self.machine.iter().map(|m| m.step).collect();
        v.extend(&self.auditor_only);
        v.sort_unstable();
        v.dedup();
        v
    }

    /// Whether stage 2 is needed: some step is marked, or the auditor did
    /// not review the procedure.
    pub fn needs_second(&self) -> bool {
        self.not_reviewed.is_some() || !self.second_stage().is_empty()
    }
}

#[cfg(test)]
#[path = "marks_fixed_tests.rs"]
mod fixed_tests;

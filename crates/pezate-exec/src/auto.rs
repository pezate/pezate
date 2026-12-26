// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Automatic approval of low-risk security updates, on a host declared
//! `PL0` only (`approval.mode = "auto-low-risk"`).
//!
//! The decision is the executor's alone, from facts it reads itself; no
//! claim of the planner or the auditor (CVEs, KEV, risk, a field saying
//! "safe") is ever read. It is made once, when a procedure starts waiting
//! for approval ([`crate::Executor::auto_decide`]): a procedure that does
//! not pass then waits for a person, and never becomes automatic later.
//! Every condition is checked again just before step 0, and some once more
//! after the packages were applied. Any doubt keeps the procedure for a
//! person.
//!
//! What passes, all of it:
//!
//! 1. the configuration says `auto-low-risk`, automatic approval is not
//!    stopped, the executor is not paused, the host does not look like a
//!    copy of another machine ([`AUTO_HOST_CLONED`]), and a valid signed
//!    policy for this host, protection level and restore backend is
//!    installed (the host reads and checks it:
//!    [`crate::Host::auto_policy`]);
//! 2. the host is declared `PL0`, and the executor rolls back by itself
//!    (`[rollback] mode = "auto"`, else [`AUTO_ROLLBACK_MANUAL`]);
//! 3. fewer than [`AUTO_MAX_PER_DAY`] automatic applies started in the
//!    last 24 hours (counted by the host from the audit log);
//! 4. the procedure's shape ([`check_shape`]): the snapshot, package
//!    upgrades, restarts of `.service` units the packages of the
//!    transaction ship, and checks of the closed kinds [`AUTO_CHECK_KINDS`]
//!    only; no mark of the executor or the auditor, a procedure the
//!    auditor reviewed, and whose result came before the procedure was
//!    marked overdue for it ([`AUTO_AUDIT_OVERDUE`]), and that lists no
//!    step in `fixed_unverified` ([`AUTO_FIXED_UNVERIFIED`]);
//! 5. the transaction: upgrades only (no new package, no removal), no
//!    package on hold, no installed version that is only in the dpkg
//!    status ([`AUTO_INSTALLED_NOT_IN_LISTS`]), no boot part, no package of [`AUTO_DATA_PACKAGES`]
//!    by its binary or its source name, at most [`AUTO_MAX_SOURCES`]
//!    source packages and [`AUTO_MAX_BINARIES`] binary packages;
//! 6. the security-update gate ([`SecurityGate`]): every package comes
//!    only from the distribution's signed security archive, and the gate
//!    gives, for each, its source name and the SHA-256 of its `.deb` from
//!    the signed stanza ([`AutoPackage`]). The source name the data list
//!    is matched with comes from the gate's facts only.
//!
//! Just before step 0, after the checks again, the package manager is
//! asked to put the transaction's `.deb` files in its cache
//! ([`crate::Host::diff_fetch`]) and the real files are compared with the
//! SHA-256 of each [`AutoPackage`] ([`check_debs`]); once more right
//! before the transaction is applied. A procedure is never applied
//! automatically without that comparison: [`SecurityGate::debs`] has no
//! default, and an approval whose packages carry no SHA-256 never
//! passes it. After the apply, dpkg's status must name the same source
//! for every package ([`check_installed`]).
//!
//! Above `PL0` nothing is approved automatically yet (`not_pl0`). The
//! judgement such a host will rest on instead of the list of names is
//! [`crate::data_judge`]: it is asked for every transaction of a host
//! not declared `PL0`, after the security-update gate, and never on a
//! `PL0` host.
//!
//! [`NotYet`] (the gate until one is installed) answers "not a security
//! update" for every transaction, so nothing is approved automatically
//! with it.

use serde::{Deserialize, Serialize};

use crate::Resolution;

/// Most automatic applies started in any 24 hours, whatever their result.
/// Fixed here; no policy or setting widens it.
pub const AUTO_MAX_PER_DAY: usize = 3;
/// Most source packages one automatic transaction may upgrade.
pub const AUTO_MAX_SOURCES: usize = 2;
/// Most binary packages one automatic transaction may upgrade.
pub const AUTO_MAX_BINARIES: usize = 32;

/// Packages that hold data, by name: a pattern ending in `*` matches by
/// prefix, any other exactly. A transaction with one of them, by its
/// binary or its source name, waits for a person (rolling a database back
/// can lose what was written meanwhile). Fixed in the code: nothing
/// removes a name or narrows the list. Matching too much only keeps a
/// procedure for a person.
///
/// This is the one list of such names: the same constant the diff
/// backup sorts packages with
/// ([`pezate_plan_input::diff::classify::DIFF_DATA_PACKAGES`]), so the
/// automatic-approval gate, the judgement of whether a package holds
/// data ([`crate::data_judge`]) and the diff backup can never differ on
/// a name.
pub const AUTO_DATA_PACKAGES: &[&str] = pezate_plan_input::diff::classify::DIFF_DATA_PACKAGES;

/// Whether `name` (a binary or a source package name) is on
/// [`AUTO_DATA_PACKAGES`].
pub fn is_data_package(name: &str) -> bool {
    AUTO_DATA_PACKAGES
        .iter()
        .any(|p| pezate_plan_input::diff::classify::matches(p, name))
}

/// The `check` kinds an automatic procedure may hold: `unit_active` of a
/// unit it restarts, `port`, and `config_test` (a profile root wrote).
pub const AUTO_CHECK_KINDS: &[pezate_plan_model::CheckKind] = &[
    pezate_plan_model::CheckKind::UnitActive,
    pezate_plan_model::CheckKind::Port,
    pezate_plan_model::CheckKind::ConfigTest,
];

/// The fixed text `status` gives while `approval.mode` is `auto-low-risk`,
/// whether or not automatic approval is in force at that moment.
pub const DATA_PACKAGE_NOTICE: &str = "Automatic approval may apply an update to a package that holds data if it is not on pezate's fixed list. Use it only on a host you can rebuild (Protect-0).";

// The codes. Stable: the audit log, `status` and notifications use them.

/// `approval.mode` is not `auto-low-risk` (never logged per procedure).
pub const AUTO_MODE_OFF: &str = "auto_mode_off";
/// Automatic approval was stopped (a failure); only a new signed policy
/// lifts it.
pub const AUTO_STOPPED: &str = "auto_stopped";
/// The executor is paused.
pub const AUTO_PAUSED: &str = "auto_paused";
/// The host looks like a copy of another machine: its machine-id
/// changed since the executor's first start
/// ([`crate::Executor::set_host_id_cloned`]). The policy and the state
/// came with the copy, so nothing is approved automatically, and an
/// automatic approval the copy carries is taken back before step 0. A
/// person may still approve.
pub const AUTO_HOST_CLONED: &str = "auto_host_cloned";
/// The record of automatic approval in the audit log cannot be read:
/// counted as stopped, with the day's cap reached.
pub const AUTO_STATE_UNREADABLE: &str = "auto_state_unreadable";
/// [`AUTO_MAX_PER_DAY`] reached.
pub const AUTO_DAILY_CAP: &str = "auto_daily_cap";
/// The host is not declared `PL0`.
pub const NOT_PL0: &str = "not_pl0";
/// The executor does not roll back by itself (`[rollback] mode =
/// "manual"`): a change applied without a person must be rolled back
/// without one.
pub const AUTO_ROLLBACK_MANUAL: &str = "auto_rollback_manual";
/// No policy is installed.
pub const POLICY_MISSING: &str = "policy_missing";
/// The policy's time is over (or the clock cannot be read).
pub const POLICY_EXPIRED: &str = "policy_expired";
/// The policy or its place is not of its shape, or its validity is longer
/// than allowed, or it was issued in the future.
pub const POLICY_INVALID: &str = "policy_invalid";
/// No key of `signers.d` made the policy's signature.
pub const POLICY_SIGNER_UNKNOWN: &str = "policy_signer_unknown";
/// The policy is for another host.
pub const POLICY_HOST_MISMATCH: &str = "policy_host_mismatch";
/// The policy names another protection level.
pub const POLICY_LEVEL_MISMATCH: &str = "policy_level_mismatch";
/// The policy names another restore backend.
pub const POLICY_BACKEND_MISMATCH: &str = "policy_backend_mismatch";
/// The policy says automatic approval is off.
pub const POLICY_DISABLED: &str = "policy_disabled";
/// The policy was issued before the host last left `PL0`.
pub const POLICY_LEVEL_LOWERED: &str = "policy_level_lowered";
/// The policy was issued before the newest policy the executor has
/// already accepted.
pub const POLICY_OLDER_THAN_ACCEPTED: &str = "policy_older_than_accepted";
/// The policy in force is not the one the procedure was approved under.
pub const POLICY_CHANGED: &str = "policy_changed";
/// The host's OS is not one automatic approval knows.
pub const OS_NOT_SUPPORTED: &str = "os_not_supported";
/// The host holds (a rollback waits for a reboot, the state lies inside
/// the snapshot, the polkit rules are not applied, ...).
pub const AUTO_HOST_BLOCKED: &str = "auto_host_blocked";
/// A step other than the snapshot, an upgrade, a restart or a check.
pub const AUTO_STEP_NOT_ALLOWED: &str = "auto_step_not_allowed";
/// A check of a kind outside [`AUTO_CHECK_KINDS`], or a `unit_active`
/// of a unit the procedure does not restart.
pub const AUTO_CHECK_KIND: &str = "auto_check_kind";
/// Too many packages ([`AUTO_MAX_SOURCES`], [`AUTO_MAX_BINARIES`]).
pub const AUTO_TOO_MANY_PACKAGES: &str = "auto_too_many_packages";
/// A restart of a unit no package of the transaction ships.
pub const AUTO_UNIT_NOT_IN_RESULT: &str = "auto_unit_not_in_result";
/// A script step.
pub const AUTO_LEVEL_B_STEP: &str = "auto_level_b_step";
/// The stage is not ordinary Depth-A: Depth-A (irreversible apply), on a
/// host where restore points are turned off, is never approved
/// automatically ([`check_stage`]).
pub const AUTO_IRREVERSIBLE_APPLY: &str = "auto_irreversible_apply";
/// A step marked by the executor or the auditor.
pub const AUTO_MARKED: &str = "auto_marked";
/// The auditor did not review the procedure.
pub const AUTO_NOT_REVIEWED: &str = "auto_not_reviewed";
/// The procedure was marked overdue for the auditor's result
/// ([`crate::AUDIT_OVERDUE`]) before the result came: it waits for a
/// person, whatever the result.
pub const AUTO_AUDIT_OVERDUE: &str = "auto_audit_overdue";
/// The procedure lists an upgrade step in `fixed_unverified`: the
/// planner could not compare its target version with the fixed version.
/// The list is the planner's and can only keep a procedure for a person:
/// a procedure without it is not taken to have every fixed version
/// verified (nothing here reads the planner's CVE claims), and the other
/// conditions still apply to it.
pub const AUTO_FIXED_UNVERIFIED: &str = "auto_fixed_unverified";
/// A package of [`AUTO_DATA_PACKAGES`]; above `PL0`, a package the
/// executor judged to hold data ([`crate::data_judge`]).
pub const AUTO_DATA_PACKAGE: &str = "auto_data_package";
/// Above `PL0`: the executor cannot tell whether a package holds data
/// ([`crate::data_judge`]), so a person decides.
pub const AUTO_DATA_UNKNOWN: &str = "auto_data_unknown";
/// Gate 1 found a boot part (or another boot refusal).
pub const AUTO_BOOT_PART: &str = "auto_boot_part";
/// The transaction installs a new package.
pub const AUTO_NEW_PACKAGE: &str = "auto_new_package";
/// The transaction removes a package.
pub const AUTO_REMOVAL: &str = "auto_removal";
/// A package of the transaction is on hold.
pub const AUTO_HOLD: &str = "auto_hold";
/// The transaction could not be resolved (the host's code is the detail).
pub const AUTO_RESOLVE_FAILED: &str = "auto_resolve_failed";
/// A package is not (only) from the distribution's security archive.
pub const AUTO_NOT_SECURITY_ORIGIN: &str = "auto_not_security_origin";
/// The installed version of an upgraded package is only in the dpkg
/// status: in no verified list, and not seen in an official list before
/// ([`crate::marks::dpkg_only`]; the detail names the package). Automatic
/// approval does not pass such a version, because the executor cannot
/// tell an old official build that left the archive from a local build.
/// It is not a mark: a plain `pezate approve` by a person can approve
/// the procedure.
pub const AUTO_INSTALLED_NOT_IN_LISTS: &str = "auto_installed_not_in_lists";
/// The same name and version is offered by another origin too.
pub const AUTO_OTHER_ORIGIN_SAME_VERSION: &str = "auto_other_origin_same_version";
/// A package list does not match its signed hash.
pub const AUTO_SHA256_MISMATCH: &str = "auto_sha256_mismatch";
/// A package list could not be read to the end.
pub const AUTO_LISTS_UNREADABLE: &str = "auto_lists_unreadable";
/// A release file is not of its shape.
pub const AUTO_INRELEASE_MALFORMED: &str = "auto_inrelease_malformed";
/// The distribution's keyring is not safe to use.
pub const AUTO_KEYRING_UNSAFE: &str = "auto_keyring_unsafe";
/// The signature check could not be run or failed.
pub const AUTO_GPGV_FAILED: &str = "auto_gpgv_failed";
/// The `.deb` files in the package manager's cache, right before the
/// apply, are not the ones the signed stanzas name (missing, or another
/// SHA-256).
pub const AUTO_DEB_UNVERIFIED: &str = "auto_deb_unverified";
/// The facts of the security-update gate differ from the decision's.
pub const AUTO_FACTS_CHANGED: &str = "auto_facts_changed";
/// The check after the apply found a difference; the run fails, is
/// rolled back and automatic approval stops.
pub const AUTO_POST_CHECK_FAILED: &str = "auto_post_check_failed";
/// A start found an automatic procedure that began to apply and has no
/// end in the audit log.
pub const AUTO_UNFINISHED_AT_START: &str = "auto_unfinished_at_start";
/// The planner's audit chain restarted (its genesis changed).
pub const AUDIT_CHAIN_RESTARTED: &str = "audit_chain_restarted";
/// An automatic procedure failed after it started, for a reason other
/// than the ones named in [`AUTO_STOP_REASONS`] (its own `status` gives
/// its code).
pub const AUTO_PLAN_FAILED: &str = "auto_plan_failed";

/// Why automatic approval stopped, as `status` and the notification
/// `auto_approval_off` give it with [`AUTO_STOPPED`]: a closed list.
pub const AUTO_STOP_REASONS: &[&str] = &[
    AUDIT_CHAIN_RESTARTED,
    AUTO_UNFINISHED_AT_START,
    AUTO_POST_CHECK_FAILED,
    AUTO_DEB_UNVERIFIED,
    AUTO_FACTS_CHANGED,
    AUTO_PLAN_FAILED,
];

/// The reason of [`AUTO_STOP_REASONS`] for a stop recorded with `code`:
/// the code itself when it is in the list, [`AUTO_PLAN_FAILED`] for any
/// other. `None` for [`AUTO_STATE_UNREADABLE`], which is given as its own
/// code instead of [`AUTO_STOPPED`].
pub fn stop_reason(code: &str) -> Option<&'static str> {
    if code == AUTO_STATE_UNREADABLE {
        return None;
    }
    Some(
        AUTO_STOP_REASONS
            .iter()
            .copied()
            .find(|r| *r == code)
            .unwrap_or(AUTO_PLAN_FAILED),
    )
}

/// The details of [`AUTO_POST_CHECK_FAILED`]: which check after the apply.
/// The gate's facts are not the decision's, or dpkg's status names
/// another source package than the gate's facts.
pub const POST_FACTS: &str = "security_gate";
/// The installed versions are not the transaction's.
pub const POST_VERSIONS: &str = "installed_versions";
/// A name of [`AUTO_DATA_PACKAGES`] after the apply.
pub const POST_DATA_PACKAGE: &str = "data_package";

/// Why a procedure is not approved automatically: a fixed code and, for
/// some, a detail of a fixed shape (a package or unit name, a host code).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// One of the codes above.
    pub code: &'static str,
    /// A package or unit name, or a host's code.
    pub detail: Option<String>,
}

impl Refusal {
    /// A refusal with no detail.
    pub fn new(code: &'static str) -> Refusal {
        Refusal { code, detail: None }
    }

    /// A refusal naming `detail`.
    pub fn at(code: &'static str, detail: &str) -> Refusal {
        Refusal {
            code,
            detail: Some(detail.to_string()),
        }
    }
}

/// One package as the security-update gate found it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoPackage {
    /// Binary package name.
    pub name: String,
    /// Its source package name (the binary name when it names none).
    pub source: String,
    /// The version installed by the transaction.
    pub version: String,
    /// The architecture.
    pub arch: String,
    /// The SHA-256 of its `.deb` (64 lowercase hex digits) from the
    /// signed stanza: the real file must have it just before the apply
    /// ([`check_debs`]). Empty in an approval saved before it existed,
    /// which then never passes.
    #[serde(default)]
    pub sha256: String,
    /// The size of its `.deb` from the signed stanza, compared with the
    /// real file with the SHA-256 (kept here, so that the check just
    /// before the apply needs no scan of the lists). 0 in an approval
    /// saved before it existed, which then never passes.
    #[serde(default)]
    pub size: u64,
    /// The `Date` of the signed security `InRelease` the pass rests on,
    /// seconds since the epoch; recorded, not checked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub date: Option<i64>,
}

/// What the security-update gate measured for a transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateFacts {
    /// Every package of the transaction.
    pub packages: Vec<AutoPackage>,
    /// `sha256:<hex>` of everything the gate used, for the audit log.
    pub facts_sha256: String,
    /// The native architecture the gate used (fixed at build time, never
    /// from input), recorded.
    pub native_arch: String,
    /// How many entries of `gpgv`'s home directories could not be
    /// removed so far, recorded (not part of `facts_sha256`).
    pub homedir_leftovers: u64,
}

/// The file in the package manager's cache that holds a package's
/// `.deb` (the one named after the package, its version and its
/// architecture), as read just before the apply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DebSeen {
    /// The file's name in the cache.
    pub file: String,
    /// Its size.
    pub size: u64,
    /// Binary package name.
    pub name: String,
    /// The version.
    pub version: String,
    /// The architecture.
    pub arch: String,
    /// SHA-256 of the file's bytes (64 lowercase hex digits).
    pub sha256: String,
}

/// One package as dpkg's status has it installed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installed {
    /// Binary package name.
    pub name: String,
    /// The architecture.
    pub arch: String,
    /// The installed version.
    pub version: String,
    /// The source package name dpkg's status gives.
    pub source: String,
}

/// The security-update gate: whether every package of a transaction comes
/// only from the distribution's signed security archive, the real `.deb`
/// files, and what dpkg installed. Every method is required: a gate
/// cannot be installed without the reads the checks before and after
/// the apply compare.
pub trait SecurityGate {
    /// The facts, or why not.
    fn check(&mut self, res: &Resolution) -> Result<GateFacts, Refusal>;
    /// The file of the package manager's cache that holds the `.deb` of
    /// each of `packages` (at most one each, named after the package),
    /// hashed now; the executor compares it with [`AutoPackage::sha256`]
    /// and [`AutoPackage::size`] ([`check_debs`]). Must not depend on an
    /// earlier [`SecurityGate::check`].
    fn debs(&mut self, packages: &[AutoPackage]) -> Result<Vec<DebSeen>, Refusal>;
    /// dpkg's status now for `packages` (after the apply).
    fn installed(&mut self, packages: &[AutoPackage]) -> Result<Vec<Installed>, Refusal>;
    /// Whether this gate can find a security update at all ([`NotYet`]
    /// cannot, nor a gate on an OS it does not know).
    fn ready(&self) -> bool {
        true
    }
}

/// The gate until one is installed: no transaction is a security update,
/// so automatic approval never approves anything.
#[derive(Debug, Clone, Copy, Default)]
pub struct NotYet;

impl SecurityGate for NotYet {
    fn check(&mut self, _res: &Resolution) -> Result<GateFacts, Refusal> {
        Err(Refusal::new(AUTO_NOT_SECURITY_ORIGIN))
    }
    fn debs(&mut self, _packages: &[AutoPackage]) -> Result<Vec<DebSeen>, Refusal> {
        Err(Refusal::new(AUTO_DEB_UNVERIFIED))
    }
    fn installed(&mut self, _packages: &[AutoPackage]) -> Result<Vec<Installed>, Refusal> {
        Err(Refusal::new(AUTO_NOT_SECURITY_ORIGIN))
    }
    fn ready(&self) -> bool {
        false
    }
}

/// Whether `s` is 64 lowercase hex digits.
pub fn is_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The real `.deb` files against the approval: every package must carry
/// a SHA-256 and a size ([`AutoPackage::sha256`], [`AutoPackage::size`]),
/// `seen` must hold a file for it (same name, version and architecture),
/// and every such file must have exactly that size and SHA-256. No
/// package at all refuses too. Else [`AUTO_DEB_UNVERIFIED`] naming the
/// package.
pub fn check_debs(packages: &[AutoPackage], seen: &[DebSeen]) -> Result<(), Refusal> {
    if packages.is_empty() {
        return Err(Refusal::new(AUTO_DEB_UNVERIFIED));
    }
    for p in packages {
        let mut files = seen
            .iter()
            .filter(|d| d.name == p.name && d.version == p.version && d.arch == p.arch)
            .peekable();
        let ok = is_hex64(&p.sha256)
            && p.size > 0
            && files.peek().is_some()
            && files.all(|d| d.sha256 == p.sha256 && d.size == p.size);
        if !ok {
            return Err(Refusal::at(AUTO_DEB_UNVERIFIED, &p.name));
        }
    }
    Ok(())
}

/// dpkg's status after the apply against the gate's facts: every package
/// installed at its version and architecture, with the source name the
/// gate gave. Else [`POST_FACTS`] (a different source) or
/// [`POST_VERSIONS`] (not installed at that version).
pub fn check_installed(
    packages: &[AutoPackage],
    installed: &[Installed],
) -> Result<(), &'static str> {
    for p in packages {
        let Some(i) = installed
            .iter()
            .find(|i| i.name == p.name && i.arch == p.arch)
        else {
            return Err(POST_VERSIONS);
        };
        if i.version != p.version {
            return Err(POST_VERSIONS);
        }
        if i.source != p.source {
            return Err(POST_FACTS);
        }
    }
    Ok(())
}

/// The policy in force, as the host read and checked it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyInForce {
    /// `sha256:<hex>` of the policy file's bytes.
    pub policy_sha256: String,
    /// Its id.
    pub policy_id: String,
    /// When it ends.
    pub not_after: String,
    /// Automatic applies started in the last 24 hours.
    pub count_24h: usize,
}

/// An automatic approval, saved with the procedure instead of a person's
/// signed records. Nothing but [`crate::Executor::auto_decide`] writes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoApproval {
    /// The policy's hash.
    pub policy_sha256: String,
    /// The policy's id.
    pub policy_id: String,
    /// When the policy ends.
    pub not_after: String,
    /// When the decision was made, from the executor's clock.
    pub decided_at: String,
    /// The protection level declared then (always `PL0`).
    pub protection_level: String,
    /// The gate's facts' hash.
    pub facts_sha256: String,
    /// The packages, as the gate found them.
    pub packages: Vec<AutoPackage>,
    /// Automatic applies in the 24 hours before the decision.
    pub count_24h: usize,
    /// The native architecture the gate used.
    #[serde(default)]
    pub native_arch: String,
    /// `gpgv`'s home directory entries left unremoved at the decision.
    #[serde(default)]
    pub homedir_leftovers: u64,
    /// The check after the apply: `ok`, or the detail of
    /// [`AUTO_POST_CHECK_FAILED`]. Absent before it ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_check: Option<String>,
    /// The version of the rule set the packages were judged with not to
    /// hold data ([`crate::data_judge::DATA_RULES`]). Absent on a `PL0`
    /// host, where the fixed list of names decides.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_rules: Option<String>,
}

/// What became of the automatic decision, when it did not approve.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoteKind {
    /// Not approved when it started waiting.
    NotEligible,
    /// Approved, then taken back just before step 0: it waits for a
    /// person again.
    Withdrawn,
}

/// Why the procedure is not (or no longer) approved automatically, saved
/// with it for the audit log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoNote {
    /// Not eligible, or withdrawn.
    pub kind: NoteKind,
    /// The code.
    pub code: String,
    /// Its detail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// When, from the executor's clock.
    pub at: String,
}

/// A detail as kept: a plain name of at most 128 bytes
/// (`[A-Za-z0-9.+:~_@-]`), or nothing.
pub fn clean_detail(d: Option<&str>) -> Option<String> {
    d.filter(|s| {
        !s.is_empty()
            && s.len() <= 128
            && s.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b".+:~_@-".contains(&c))
    })
    .map(str::to_string)
}

/// The stage of the depth decision: only an ordinary Depth-A procedure
/// (no saved stage, or exactly [`pezate_ipc::Stage::Apply`]) may be
/// approved automatically. Depth-A (irreversible apply) and every other
/// stage refuse ([`AUTO_IRREVERSIBLE_APPLY`]); the value is compared
/// whole, never by its name.
pub fn check_stage(stage: Option<pezate_ipc::Stage>) -> Result<(), Refusal> {
    match stage {
        None | Some(pezate_ipc::Stage::Apply) => Ok(()),
        Some(pezate_ipc::Stage::ApplyIrreversible | pezate_ipc::Stage::HandOff) => {
            Err(Refusal::new(AUTO_IRREVERSIBLE_APPLY))
        }
    }
}

/// The procedure's own shape (condition 4 of the module documentation)
/// that needs nothing from the host: the step kinds, the restarts, the
/// checks, the marks and the auditor's outcome. The restarted units must
/// be shipped by the transaction's packages; that is checked by the
/// caller with the transaction ([`restarts`] gives them).
pub fn check_shape(
    proc: &pezate_plan_model::Procedure,
    audit: &pezate_ipc::AuditResult,
    marked: bool,
) -> Result<(), Refusal> {
    use pezate_plan_model::{PackageAction, Step, UnitAction};
    if audit.outcome == pezate_ipc::AuditOutcome::NotReviewed {
        return Err(Refusal::new(AUTO_NOT_REVIEWED));
    }
    if marked || !audit.marks.is_empty() {
        return Err(Refusal::new(AUTO_MARKED));
    }
    if !proc.fixed_unverified.is_empty() {
        return Err(Refusal::new(AUTO_FIXED_UNVERIFIED));
    }
    let units = restarts(proc);
    let mut upgrades = 0usize;
    for step in &proc.steps {
        match step {
            Step::Snapshot {} => {}
            Step::Package(p) if p.action == PackageAction::Upgrade => upgrades += 1,
            Step::Unit(u) if u.action == UnitAction::Restart => {}
            Step::Check(c) => {
                if !AUTO_CHECK_KINDS.contains(&c.kind) {
                    return Err(Refusal::new(AUTO_CHECK_KIND));
                }
                if c.kind == pezate_plan_model::CheckKind::UnitActive
                    && !c.name.as_ref().is_some_and(|n| units.contains(n))
                {
                    return Err(Refusal::new(AUTO_CHECK_KIND));
                }
            }
            Step::LevelB(_) => return Err(Refusal::new(AUTO_LEVEL_B_STEP)),
            _ => return Err(Refusal::new(AUTO_STEP_NOT_ALLOWED)),
        }
    }
    if upgrades == 0 {
        return Err(Refusal::new(AUTO_STEP_NOT_ALLOWED));
    }
    Ok(())
}

/// The units the procedure restarts, sorted, no duplicates.
pub fn restarts(proc: &pezate_plan_model::Procedure) -> Vec<String> {
    let mut v: Vec<String> = proc
        .steps
        .iter()
        .filter_map(|s| match s {
            pezate_plan_model::Step::Unit(u) => Some(u.name.clone()),
            _ => None,
        })
        .collect();
    v.sort_unstable();
    v.dedup();
    v
}

/// The transaction's own shape (condition 5, without the source names):
/// upgrades only, nothing held, no data package by binary name, at most
/// [`AUTO_MAX_BINARIES`] packages.
pub fn check_transaction(res: &Resolution, held: &[String]) -> Result<(), Refusal> {
    for c in &res.changes {
        if c.to.is_none() {
            return Err(Refusal::at(AUTO_REMOVAL, &c.name));
        }
        if c.from.is_none() {
            return Err(Refusal::at(AUTO_NEW_PACKAGE, &c.name));
        }
        if held.contains(&c.name) {
            return Err(Refusal::at(AUTO_HOLD, &c.name));
        }
        if is_data_package(&c.name) {
            return Err(Refusal::at(AUTO_DATA_PACKAGE, &c.name));
        }
    }
    if res.changes.len() > AUTO_MAX_BINARIES {
        return Err(Refusal::new(AUTO_TOO_MANY_PACKAGES));
    }
    Ok(())
}

/// The gate's facts against the transaction: one package for each change
/// (same name, version and architecture), no data package by source name,
/// at most [`AUTO_MAX_SOURCES`] source packages.
pub fn check_facts(res: &Resolution, facts: &GateFacts) -> Result<(), Refusal> {
    let mut want: Vec<(&str, &str, &str)> = res
        .changes
        .iter()
        .map(|c| {
            (
                c.name.as_str(),
                c.to.as_deref().unwrap_or(""),
                c.arch.as_str(),
            )
        })
        .collect();
    let mut got: Vec<(&str, &str, &str)> = facts
        .packages
        .iter()
        .map(|p| (p.name.as_str(), p.version.as_str(), p.arch.as_str()))
        .collect();
    want.sort_unstable();
    got.sort_unstable();
    if want != got {
        return Err(Refusal::new(AUTO_NOT_SECURITY_ORIGIN));
    }
    if let Some(p) = facts.packages.iter().find(|p| is_data_package(&p.source)) {
        return Err(Refusal::at(AUTO_DATA_PACKAGE, &p.source));
    }
    let mut sources: Vec<&str> = facts.packages.iter().map(|p| p.source.as_str()).collect();
    sources.sort_unstable();
    sources.dedup();
    if sources.len() > AUTO_MAX_SOURCES {
        return Err(Refusal::new(AUTO_TOO_MANY_PACKAGES));
    }
    Ok(())
}

#[cfg(test)]
#[path = "auto_tests.rs"]
mod tests;

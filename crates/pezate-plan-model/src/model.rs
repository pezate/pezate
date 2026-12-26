// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The types of `procedure/v1`.
//!
//! Every struct refuses unknown fields. No map types are used, so a duplicate
//! key can never silently replace an earlier one.

use serde::{Deserialize, Serialize};

/// The schema name every procedure must carry.
pub const SCHEMA: &str = "procedure/v1";

/// A procedure: an ordered list of steps for one host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Procedure {
    /// Must be [`SCHEMA`].
    pub schema: String,
    /// `pp-` followed by lowercase letters, digits and `-`.
    pub plan_id: String,
    /// The random identifier created at install time (32 lowercase hex).
    pub host_id: String,
    /// When the planner made it, `YYYY-MM-DDTHH:MM:SSZ`.
    pub created_at: String,
    /// After this the procedure must not run, `YYYY-MM-DDTHH:MM:SSZ`.
    pub expires_at: String,
    /// Hash of the installed packages the planner saw.
    pub inventory_hash: String,
    /// The steps, in order. The first must be a snapshot.
    pub steps: Vec<Step>,
    /// The AI's explanation. Reference only: the executor never reads it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explain: Option<String>,
    /// Set by the planner, never by the model (the planner overwrites
    /// whatever the answer says): the procedure was made while the first
    /// fill of a vulnerability source was going on, so not all notices
    /// had been read and the procedure may miss fixes. It is part of the
    /// procedure's bytes, so the plan hash and the approval signature
    /// cover it, and `pezate show` and `pezate approve` warn from it
    /// whatever the collector says later. The executor does not act on it.
    /// Left out when false.
    #[serde(default, skip_serializing_if = "is_false")]
    pub notices_incomplete: bool,
    /// Set by the planner, never by the model (the planner overwrites
    /// whatever the answer says): the feed the procedure was made from
    /// was read from the Ubuntu OSV source while its index had stopped
    /// moving (the collector's `osv_upstream_old`), and this is how old
    /// the newest entry of that index was when the procedure was made, in
    /// whole hours, at most [`MAX_UPSTREAM_OLD_HOURS`]. A package the
    /// procedure leaves alone may only lack a newer notice. Like
    /// `notices_incomplete` it is part of the procedure's bytes, so the
    /// plan hash and the approval signature cover it, and `pezate show`
    /// and `pezate approve` warn from it. The executor does not act on
    /// it. Left out when the feed was fresh.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub osv_upstream_old_hours: Option<u64>,
    /// Set by the planner, never by the model (the planner overwrites
    /// whatever the answer says): the affected packages, from the facts
    /// the planner computed, that no upgrade step of this procedure
    /// covers. They stay vulnerable after it runs. Like
    /// `notices_incomplete` it is part of the procedure's bytes, so the
    /// plan hash and the approval signature cover it, and `pezate show`
    /// and `pezate approve` show it. The executor does not act on it.
    /// Left out when every affected package is covered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub affected_not_planned: Option<AffectedNotPlanned>,
    /// Set by the planner, never by the model (the planner overwrites
    /// whatever the answer says): the indexes, in increasing order, of
    /// the upgrade steps whose `to` the planner could not compare with
    /// the fixed version, because the package has a version of its own
    /// and the fixed version is its source package's. Each names a
    /// package upgrade step (refused as `bad_fixed_unverified`). Like
    /// `notices_incomplete` it is part of the procedure's bytes, so the
    /// plan hash and the approval signature cover it; `pezate show` and
    /// `pezate approve` say "fixed version not verified" for each such
    /// step, and the executor never approves such a procedure
    /// automatically. Only its presence is acted on: an empty list is
    /// not taken to mean every `to` was verified. Left out when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fixed_unverified: Vec<usize>,
    /// Set by the planner, never by the model (the planner overwrites
    /// whatever the answer says): the upgrade steps whose target version
    /// the planner replaced with the newest version in this host's apt
    /// lists, in increasing step order, once per step
    /// ([`ToReplaced`]; refused as `bad_to_replaced`). Like
    /// `notices_incomplete` it is part of the procedure's bytes, so the
    /// plan hash and the approval signature cover it; `pezate show` and
    /// `pezate approve` say so under each such step. The executor does
    /// not act on it. Left out when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub to_replaced: Vec<ToReplaced>,
}

/// One upgrade step whose target version the planner replaced
/// ([`Procedure::to_replaced`]).
///
/// Bounds (refused as `bad_to_replaced`): `step` names a package upgrade
/// step; `used` is that step's `to`, byte for byte; `proposed` is a
/// version of the host's format (so at most 256 bytes of the version
/// characters) and is not the same text as `used`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToReplaced {
    /// Index of the step.
    pub step: usize,
    /// The target version the AI proposed.
    pub proposed: String,
    /// The version the step now has as `to`: the newest version in the
    /// host's apt lists when the planner read them.
    pub used: String,
}

/// The affected packages a procedure leaves out
/// ([`Procedure::affected_not_planned`]).
///
/// Bounds (refused as `bad_affected_not_planned`): `total` is 1 to
/// [`MAX_NOT_PLANNED_TOTAL`]; `packages` holds exactly the first
/// `min(total, MAX_NOT_PLANNED_LISTED)` names in byte order, each a valid
/// package name of the host's format, without repeats, with 1 to
/// [`MAX_NOT_PLANNED_OPEN_CVES`] open CVEs; and no upgrade step of the
/// procedure names a listed package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AffectedNotPlanned {
    /// How many affected packages the procedure leaves out, listed or not.
    pub total: u64,
    /// The first of them by name, at most [`MAX_NOT_PLANNED_LISTED`].
    pub packages: Vec<NotPlannedPackage>,
}

/// One affected package a procedure leaves out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotPlannedPackage {
    /// The package name, as installed.
    pub name: String,
    /// How many of its CVEs that have a fixed version are open
    /// (the installed version is below the fix).
    pub open_cves: u64,
}

/// Most names in [`AffectedNotPlanned::packages`]. The screens say how
/// many more there are.
pub const MAX_NOT_PLANNED_LISTED: usize = 20;
/// Largest [`AffectedNotPlanned::total`].
pub const MAX_NOT_PLANNED_TOTAL: u64 = 4096;
/// Largest [`NotPlannedPackage::open_cves`]. The planner writes no more
/// than this.
pub const MAX_NOT_PLANNED_OPEN_CVES: u64 = 65_536;

/// Largest [`Procedure::osv_upstream_old_hours`]: ten years. The planner
/// writes no more than this; a larger value is refused as
/// `bad_osv_upstream_old_hours`.
pub const MAX_UPSTREAM_OLD_HOURS: u64 = 10 * 366 * 24;

/// Whether `b` is false (the default of a flag left out).
fn is_false(b: &bool) -> bool {
    !*b
}

/// One step. Standard steps (Level-A) are `snapshot`, `package`, `unit`, `file`
/// and `check`; the fixed operations of Level-A are `sshd_option`, `sysctl` and
/// `module_block` (their values are bound by the tables in
/// [`crate::fixed`]); `level_b` is a Level-B (script) step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Step {
    /// Take a snapshot to roll back to.
    Snapshot {},
    /// Change a package from the configured official repositories.
    Package(PackageStep),
    /// Act on a systemd unit.
    Unit(UnitStep),
    /// Replace or create one file.
    File(FileStep),
    /// Run a read-only check.
    Check(CheckStep),
    /// Run an approved script step.
    LevelB(ScriptStep),
    /// Set one sshd option to a value from [`crate::fixed::SSHD_TABLE`].
    SshdOption(SshdOptionStep),
    /// Set one kernel parameter to a value from
    /// [`crate::fixed::SYSCTL_TABLE`], now and at boot.
    Sysctl(SysctlStep),
    /// Keep one kernel module of [`crate::fixed::MODULE_TABLE`] from
    /// loading.
    ModuleBlock(ModuleBlockStep),
}

/// An `sshd_option` step: set `key` to `value` in the one sshd file that
/// pezate owns. Both must be spelled exactly as in
/// [`crate::fixed::SSHD_TABLE`], and the value must match the grammar of
/// that key. The procedure must reload the ssh unit afterwards and check
/// that it is active.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshdOptionStep {
    /// The option, spelled as in the table (`LoginGraceTime`).
    pub key: String,
    /// The value, always a string (`"0"`).
    pub value: String,
    /// The CVEs this mitigates: 1 to [`crate::MAX_CVES`].
    pub cves: Vec<String>,
}

/// A `sysctl` step: set the kernel parameter `key` to `value`, now and
/// at boot. The value must be one the table allows for that key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SysctlStep {
    /// The parameter, dotted, spelled as in the table
    /// (`kernel.unprivileged_bpf_disabled`).
    pub key: String,
    /// The value, always a string (`"2"`).
    pub value: String,
    /// The CVEs this mitigates: 1 to [`crate::MAX_CVES`].
    pub cves: Vec<String>,
}

/// A `module_block` step: keep `module` from loading, automatically or
/// explicitly. Modules already loaded stay loaded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModuleBlockStep {
    /// The module, spelled as in the table (with `_`, never `-`).
    pub module: String,
    /// The CVEs this mitigates: 1 to [`crate::MAX_CVES`].
    pub cves: Vec<String>,
}

/// What to do with a package.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageAction {
    /// Upgrade from `from` to `to`.
    Upgrade,
    /// Hold at the current version.
    Hold,
    /// Release a hold.
    Unhold,
}

/// A package step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageStep {
    /// The action.
    pub action: PackageAction,
    /// Package name.
    pub name: String,
    /// The version the planner saw installed.
    pub from: String,
    /// The target version (upgrade only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    /// The CVEs this step addresses.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cves: Vec<String>,
}

/// What to do with a unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnitAction {
    /// Restart.
    Restart,
    /// Reload.
    Reload,
    /// Stop.
    Stop,
    /// Enable. Parsed so the refusal is clear, but refused by
    /// [`crate::validate`] (`unit_action_not_in_level_a`): not Level-A in v1.
    Enable,
    /// Disable. Parsed so the refusal is clear, but refused by
    /// [`crate::validate`] (`unit_action_not_in_level_a`): not Level-A in v1.
    Disable,
}

/// A unit step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnitStep {
    /// The action.
    pub action: UnitAction,
    /// Unit name, such as `nginx.service`.
    pub name: String,
}

/// A file step: write `content` to `path`.
///
/// The planner sends the whole new content, not a patch, so what is approved
/// is exactly what is written. The approval screen shows the difference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileStep {
    /// Absolute, normalised path.
    pub path: String,
    /// Hash of the current content; absent when creating a new file. When
    /// absent, the executor creates the file exclusively (`O_CREAT|O_EXCL`)
    /// and refuses if anything already exists at the path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_sha256: Option<String>,
    /// The new content.
    pub content: String,
}

/// Which kind of check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckKind {
    /// A unit is active. Needs `name`.
    UnitActive,
    /// A unit is stopped: loaded (or masked) and `inactive` or `failed`,
    /// with no process left in it. Needs `name`. It tells only that the
    /// unit is stopped now, not that nothing can start it again.
    UnitInactive,
    /// Something listens on a local TCP port. Needs `port`.
    Port,
    /// Removed: the executor has no HTTP client (it has no network). Parsed
    /// so the refusal is clear, but always refused by [`crate::validate`]
    /// (`http_check_removed`). An HTTP check is written by root as a
    /// health-check profile and named with [`CheckKind::ConfigTest`].
    Http,
    /// A health-check profile that root wrote in
    /// `/etc/pezate/healthcheck.d/<profile>.toml` and listed in the
    /// configuration, run by the health-check unit. Needs `profile`. The
    /// procedure names the profile only; what runs is never in the plan.
    ConfigTest,
}

/// A check step. Which fields are required depends on `kind`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckStep {
    /// The kind of check.
    pub kind: CheckKind,
    /// Unit name, for `unit_active` and `unit_inactive`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Port, for `port`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Only for the removed `http` kind; refused with any kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Only for the removed `http` kind; refused with any kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect: Option<u16>,
    /// Health-check profile name, for `config_test`
    /// ([`crate::is_healthcheck_profile`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
}

/// A script step (Level-B). The scripts themselves travel beside the procedure
/// (the bundle) and are bound here by hash and size, so the plan hash, and
/// with it the approval, covers them. What the trial run wrote is not part
/// of the procedure: it is recorded with the approval.
///
/// The canonical form and the data sections are what the runner runs; the
/// human form is what the AI wrote, kept for reference and bound too, so a
/// swapped copy is noticed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScriptStep {
    /// The version of the canonical form; must be [`LEVEL_B_CANON_VERSION`].
    pub canon_version: String,
    /// Hash of the bytes of the canonical script text alone.
    pub canon_sha256: String,
    /// Size of the canonical script text, in bytes.
    pub canon_bytes: u64,
    /// Hash of the bytes of the human form (the script the AI wrote).
    pub human_sha256: String,
    /// Size of the human form, in bytes.
    pub human_bytes: u64,
    /// The data sections, in order: `d1`, `d2`, ...
    pub data: Vec<DataRef>,
}

/// One data section of a script step, bound by hash and size.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DataRef {
    /// `d1` for the first section, `d2` for the second, and so on.
    pub name: String,
    /// Hash of the section's bytes.
    pub sha256: String,
    /// Size of the section, in bytes.
    pub bytes: u64,
}

/// The version of the canonical script form a script step may carry. A copy
/// of `pezate_l3_parse::CANON_VERSION`, so that this crate does not link the
/// parser; a test in pezate-l3-parse checks that the two agree.
pub const LEVEL_B_CANON_VERSION: &str = "level-b-canon/1";

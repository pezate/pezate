// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Which settings a setup proposal may change.
//!
//! Every name a change may give in `field` is looked up in [`rule`]:
//!
//! - [`Rule::Proposable`]: the AI may propose it; it is a [`Field`], and
//!   takes the operations of [`Field::ops`] with values of
//!   [`Field::kind`].
//! - [`Rule::PersonOnly`]: only a person sets it, by a fixed question of
//!   setup or a choice on the root screen, never from the AI's answer:
//!   who approves (`approval.signers`, the keys in `signers.d`), the
//!   `pezate-admin` group, the AI endpoint, models, limits and key, the
//!   host's protection level, the official repositories, the language,
//!   and starting the first fetch now. [`PERSON_ONLY`] lists them with
//!   the mark the root screen shows; each is confirmed line by line.
//! - [`Rule::NotInSetup`]: setup leaves it as it is (written by hand
//!   only): `allow.file_paths`, `level_b.sources`, `snapshot.backend`,
//!   `scan.paths`, every `notify.*`. The diff backup in particular is
//!   never the AI's to propose: on a host declared `PL0` whose `/` is not
//!   btrfs, the root end of setup (`pezate-config-apply --from-setup`)
//!   proposes it itself, from its own fixed code, and a person approves
//!   it there.
//! - [`Rule::NotSupported`]: the AI may in principle propose it, but this
//!   version cannot hold the value (`approval.mode`).
//!
//! A name with none of these rules is unknown. Any name in the tables
//! `ai`, `host`, `notify` and `repositories` that is not listed is
//! treated like the listed ones of its table, never as unknown, so a
//! new key there can never slip through as proposable.

/// The mark of a line on the difference screens. A marked line is never
/// chosen by default and is confirmed on its own on the root screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Mark {
    /// More can be done than before (a package, a unit, a key).
    Widen,
    /// A protection is turned off (`level_b.enabled = false`,
    /// `packages_all_security = false`).
    Narrow,
    /// Protection, rollback or watching becomes weaker.
    Lower,
    /// An entry that is there now is taken out.
    Remove,
    /// Where data is sent changes (the AI endpoint, model, key).
    Destination,
    /// Who may approve changes (a signer key).
    Approver,
    /// A user is put in the `pezate-admin` group.
    Group,
    /// A unit is started now.
    Start,
}

impl Mark {
    /// The fixed English label shown on both screens.
    pub fn label(self) -> &'static str {
        match self {
            Mark::Widen => "[WIDEN]",
            Mark::Narrow => "[NARROW]",
            Mark::Lower => "[LOWER]",
            Mark::Remove => "[REMOVE]",
            Mark::Destination => "[DESTINATION]",
            Mark::Approver => "[APPROVER]",
            Mark::Group => "[GROUP]",
            Mark::Start => "[START]",
        }
    }
}

/// What a proposal may do with a field name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    /// The AI may propose it.
    Proposable(Field),
    /// Only a person sets it; the root screen shows it with this mark
    /// (none for the language) and asks for each line on its own.
    PersonOnly(Option<Mark>),
    /// Setup does not change it.
    NotInSetup,
    /// This version cannot hold a proposed value.
    NotSupported,
}

/// What a field holds, and so which values a change of it takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A list of names, changed by `add` and `remove`.
    Names(NameSet),
    /// A list of port numbers 1 to 65535, changed by `add` and `remove`.
    Ports,
    /// `true` or `false`, changed by `set`.
    Bool,
    /// An integer in the range, changed by `set`.
    Number {
        /// Smallest value.
        min: u32,
        /// Largest value.
        max: u32,
    },
    /// One of the words, changed by `set`.
    Word(&'static [&'static str]),
    /// One name, changed by `set`.
    Name(NameSet),
}

/// The characters a name value may have. The reader checks only this;
/// the merge then checks the name against the host's inventory or the
/// fixed tables, and the configuration's own validation checks it
/// exactly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameSet {
    /// A package: `[A-Za-z0-9._+-]`.
    Package,
    /// A systemd unit: `[A-Za-z0-9:_.@\-]` and `\` (for `\x2d` escapes).
    Unit,
    /// A key of a fixed table (sshd option, sysctl key, module):
    /// `[A-Za-z0-9._/-]`.
    TableKey,
    /// A snapper configuration or a health-check profile:
    /// `[a-zA-Z0-9._-]`.
    Plain,
}

impl NameSet {
    pub(crate) fn allows(self, b: u8) -> bool {
        b.is_ascii_alphanumeric()
            || match self {
                NameSet::Package => matches!(b, b'.' | b'_' | b'+' | b'-'),
                NameSet::Unit => matches!(b, b':' | b'_' | b'.' | b'@' | b'-' | b'\\'),
                NameSet::TableKey => matches!(b, b'.' | b'_' | b'/' | b'-'),
                NameSet::Plain => matches!(b, b'.' | b'_' | b'-'),
            }
    }
}

/// A setting the AI may propose (table A of the setup design).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Field {
    /// `allow.packages`: only packages installed on the host.
    AllowPackages,
    /// `allow.packages_all_security`.
    AllowPackagesAllSecurity,
    /// `allow.units`: only units found on the host that the unit policy
    /// allows.
    AllowUnits,
    /// `allow.sshd_options`: only names of the fixed table.
    AllowSshdOptions,
    /// `allow.sysctl_keys`: only names of the fixed table.
    AllowSysctlKeys,
    /// `allow.modules_block`: only names of the fixed table.
    AllowModulesBlock,
    /// `level_b.enabled`.
    LevelBEnabled,
    /// `approval.second_signer`: only towards `other`.
    ApprovalSecondSigner,
    /// `rollback.mode`.
    RollbackMode,
    /// `snapshot.config`: only snapper configurations found on the host.
    SnapshotConfig,
    /// `snapshot.retain_days`.
    SnapshotRetainDays,
    /// `healthcheck.ignore_ports`: only ports found listening.
    HealthcheckIgnorePorts,
    /// `healthcheck.ignore_units`: only units found on the host.
    HealthcheckIgnoreUnits,
    /// `healthcheck.profiles`.
    HealthcheckProfiles,
    /// `healthcheck.net_profiles`.
    HealthcheckNetProfiles,
    /// `healthcheck.settle`, in seconds.
    HealthcheckSettle,
    /// `healthcheck.second_check_after`, in seconds.
    HealthcheckSecondCheckAfter,
}

/// Every [`Field`], in the order changes are merged.
pub const FIELDS: &[Field] = &[
    Field::AllowPackages,
    Field::AllowPackagesAllSecurity,
    Field::AllowUnits,
    Field::AllowSshdOptions,
    Field::AllowSysctlKeys,
    Field::AllowModulesBlock,
    Field::LevelBEnabled,
    Field::ApprovalSecondSigner,
    Field::RollbackMode,
    Field::SnapshotConfig,
    Field::SnapshotRetainDays,
    Field::HealthcheckIgnorePorts,
    Field::HealthcheckIgnoreUnits,
    Field::HealthcheckProfiles,
    Field::HealthcheckNetProfiles,
    Field::HealthcheckSettle,
    Field::HealthcheckSecondCheckAfter,
];

/// The operations of a list field.
pub const LIST_OPS: &[crate::Op] = &[crate::Op::Add, crate::Op::Remove];
/// The operation of a single-value field.
pub const SET_OP: &[crate::Op] = &[crate::Op::Set];

impl Field {
    /// The setting's name, as in `pezate.toml` and in `field`.
    pub fn as_str(self) -> &'static str {
        match self {
            Field::AllowPackages => "allow.packages",
            Field::AllowPackagesAllSecurity => "allow.packages_all_security",
            Field::AllowUnits => "allow.units",
            Field::AllowSshdOptions => "allow.sshd_options",
            Field::AllowSysctlKeys => "allow.sysctl_keys",
            Field::AllowModulesBlock => "allow.modules_block",
            Field::LevelBEnabled => "level_b.enabled",
            Field::ApprovalSecondSigner => "approval.second_signer",
            Field::RollbackMode => "rollback.mode",
            Field::SnapshotConfig => "snapshot.config",
            Field::SnapshotRetainDays => "snapshot.retain_days",
            Field::HealthcheckIgnorePorts => "healthcheck.ignore_ports",
            Field::HealthcheckIgnoreUnits => "healthcheck.ignore_units",
            Field::HealthcheckProfiles => "healthcheck.profiles",
            Field::HealthcheckNetProfiles => "healthcheck.net_profiles",
            Field::HealthcheckSettle => "healthcheck.settle",
            Field::HealthcheckSecondCheckAfter => "healthcheck.second_check_after",
        }
    }

    /// What the field holds.
    pub fn kind(self) -> Kind {
        match self {
            Field::AllowPackages => Kind::Names(NameSet::Package),
            Field::AllowUnits | Field::HealthcheckIgnoreUnits => Kind::Names(NameSet::Unit),
            Field::AllowSshdOptions | Field::AllowSysctlKeys | Field::AllowModulesBlock => {
                Kind::Names(NameSet::TableKey)
            }
            Field::HealthcheckProfiles | Field::HealthcheckNetProfiles => {
                Kind::Names(NameSet::Plain)
            }
            Field::HealthcheckIgnorePorts => Kind::Ports,
            Field::AllowPackagesAllSecurity | Field::LevelBEnabled => Kind::Bool,
            Field::ApprovalSecondSigner => Kind::Word(&["same", "other"]),
            Field::RollbackMode => Kind::Word(&["auto", "manual"]),
            Field::SnapshotConfig => Kind::Name(NameSet::Plain),
            // Up to the rollback helper's window: a larger value would be
            // read as it, with a warning, so a setup never proposes one.
            Field::SnapshotRetainDays => Kind::Number {
                min: 1,
                max: pezate_config::RETAIN_DAYS_MAX,
            },
            Field::HealthcheckSettle => Kind::Number {
                min: 0,
                max: pezate_config::SETTLE_MAX_SECS as u32,
            },
            Field::HealthcheckSecondCheckAfter => Kind::Number {
                min: pezate_config::SECOND_CHECK_MIN_SECS as u32,
                max: pezate_config::SECOND_CHECK_MAX_SECS as u32,
            },
        }
    }

    /// The operations the field takes.
    pub fn ops(self) -> &'static [crate::Op] {
        match self.kind() {
            Kind::Names(_) | Kind::Ports => LIST_OPS,
            Kind::Bool | Kind::Number { .. } | Kind::Word(_) | Kind::Name(_) => SET_OP,
        }
    }
}

/// The settings only a person sets, with the mark the root screen shows.
/// The names that are not settings of `pezate.toml` (`signers.d`,
/// `group.pezate-admin`, `start.pezate-fetch`, the key) stand for the
/// steps of setup that only take a person's choice; they are listed so
/// that a proposal naming them is refused as not proposable.
pub const PERSON_ONLY: &[(&str, Option<Mark>)] = &[
    ("approval.signers", Some(Mark::Approver)),
    ("signers.d", Some(Mark::Approver)),
    ("group.pezate-admin", Some(Mark::Group)),
    ("start.pezate-fetch", Some(Mark::Start)),
    ("ai.provider", Some(Mark::Destination)),
    ("ai.endpoint", Some(Mark::Destination)),
    ("ai.model", Some(Mark::Destination)),
    ("ai.auditor_model", Some(Mark::Destination)),
    ("ai.ca_file", Some(Mark::Destination)),
    ("ai.timeout_sec", Some(Mark::Destination)),
    ("ai.retries", Some(Mark::Destination)),
    ("ai.api_key", Some(Mark::Destination)),
    ("ai.key_file", Some(Mark::Destination)),
    ("ai.language", None),
    ("ai.language_name", None),
    ("host.protection_level", Some(Mark::Lower)),
    ("repositories.official", Some(Mark::Lower)),
];

/// The settings setup leaves as they are.
pub const NOT_IN_SETUP: &[&str] = &[
    "allow.file_paths",
    "level_b.sources",
    "snapshot.backend",
    "scan.paths",
];

/// The settings this version cannot hold a proposed value of.
// Open question: table A lets the AI propose `approval.mode = "dry-run"`,
// but this version of the configuration refuses that value
// (`not_supported`) and has no way to hold it, so a proposal of it is
// refused with its own code until the configuration supports it.
pub const NOT_SUPPORTED: &[&str] = &["approval.mode"];

/// Tables whose every key is kept from the AI: `ai` and the key are
/// where data goes, `host` and `repositories` are a person's decision,
/// `notify` is not touched by setup.
const PERSON_TABLES: &[(&str, &str, Rule)] = &[
    ("ai.", "ai", Rule::PersonOnly(Some(Mark::Destination))),
    ("host.", "host", Rule::PersonOnly(Some(Mark::Lower))),
    (
        "repositories.",
        "repositories",
        Rule::PersonOnly(Some(Mark::Lower)),
    ),
    ("notify.", "notify", Rule::NotInSetup),
];

/// The rule for a field name, or `None` for a name setup does not know.
pub fn rule(name: &str) -> Option<Rule> {
    if let Some(f) = FIELDS.iter().find(|f| f.as_str() == name) {
        return Some(Rule::Proposable(*f));
    }
    if let Some((_, mark)) = PERSON_ONLY.iter().find(|(n, _)| *n == name) {
        return Some(Rule::PersonOnly(*mark));
    }
    if NOT_IN_SETUP.contains(&name) {
        return Some(Rule::NotInSetup);
    }
    if NOT_SUPPORTED.contains(&name) {
        return Some(Rule::NotSupported);
    }
    PERSON_TABLES
        .iter()
        .find(|(prefix, _, _)| name.starts_with(prefix))
        .map(|(_, _, r)| *r)
}

/// The fixed name of a field that is not proposable, for the error's
/// `field`: the listed name, or the name of its table for a key of
/// `ai`, `host`, `notify` or `repositories` that is not listed; never
/// the AI's own string.
pub(crate) fn static_name(name: &str) -> Option<&'static str> {
    PERSON_ONLY
        .iter()
        .map(|(n, _)| *n)
        .chain(NOT_IN_SETUP.iter().copied())
        .chain(NOT_SUPPORTED.iter().copied())
        .find(|n| *n == name)
        .or_else(|| {
            PERSON_TABLES
                .iter()
                .find(|(prefix, _, _)| name.starts_with(prefix))
                .map(|(_, table, _)| *table)
        })
}

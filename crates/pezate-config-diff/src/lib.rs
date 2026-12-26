// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The structural diff of two `pezate.toml` configurations, shown to a
//! person before they approve a change of the configuration.
//!
//! Both sides are [`pezate_config::Config`] values, already read by
//! `pezate_config::parse_for`: this crate never reads TOML or any other
//! text. [`diff`] compares them key by key, and list entry by list entry,
//! and gives an ordered list of [`Change`]s. Each change carries a mark
//! from a closed set ([`Mark`]) decided by fixed rules from the values
//! before and after; nothing a proposal or an AI says is used.
//!
//! - [`Mark::Widen`]: more can be done than before (an allow-list entry
//!   is added, a limit is raised).
//! - [`Mark::Lower`]: a protection, a check, rollback or watching becomes
//!   weaker (the protection level, the second-signer rule, the health
//!   checks).
//! - [`Mark::Remove`]: an entry that is there now is taken out.
//! - [`Mark::Narrow`]: a capability that protects is turned off (Level-B,
//!   upgrading every package with a security update).
//! - [`Mark::Destination`]: where data is sent changes (the AI endpoint
//!   and model, the notification targets).
//! - no mark: everything else.
//!
//! Where the rules leave a case open, the change is marked rather than
//! left plain, so that a person is asked. Every key of the
//! configuration is compared, not only the keys that setup may propose:
//! the screen that uses this diff must show whatever the new file would
//! change, whoever wrote it.
//!
//! The rules follow the setup design's table A (the marks per key) and
//! its root screen (the marks confirmed one line at a time). [`rule`]
//! documents each key; [`KEYS`] lists them in output order.
//!
//! Values are kept as they are in [`Change`], and every form meant for a
//! person or a program ([`Diff::to_text`], [`Diff::to_json`]) escapes
//! them with `pezate_render::ident`, so the output is printable ASCII
//! with no control, bidirectional or invisible character, and nothing is
//! cut short.
//!
//! This crate does no I/O, has no network or AI code and no `unsafe`.

use std::collections::BTreeSet;

use pezate_config::{Config, Declaration};

mod render;

#[cfg(test)]
mod tests;

/// The schema name of the JSON form ([`Diff::to_json`]).
pub const SCHEMA: &str = "pezate-config-diff/1";

/// The most marked lines one approval screen shows. The caller refuses a
/// diff with more ([`Diff::marked_count`]) and asks for the change to be
/// split, so each marked line is still read.
pub const MAX_MARKED_LINES: usize = 20;

/// The note shown under a [`Mark::Widen`] change of
/// `allow.packages_all_security` to `true`.
pub const NOTE_ALL_SECURITY: &str = "Packages not named in allow.packages may also be upgraded.";

/// The mark of a change. A closed set; each is shown by a fixed label.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Mark {
    /// More can be done than before.
    Widen,
    /// A protection, check, rollback or watching becomes weaker.
    Lower,
    /// An entry that is there now is taken out.
    Remove,
    /// A capability that protects is turned off (`level_b.enabled = false`,
    /// `allow.packages_all_security = false`).
    Narrow,
    /// Where data is sent changes.
    Destination,
}

impl Mark {
    /// Every mark.
    pub const ALL: [Mark; 5] = [
        Mark::Widen,
        Mark::Lower,
        Mark::Remove,
        Mark::Narrow,
        Mark::Destination,
    ];

    /// The fixed code, as in the JSON form: `WIDEN`, `LOWER`, `REMOVE`,
    /// `NARROW`, `DESTINATION`.
    pub const fn code(self) -> &'static str {
        match self {
            Mark::Widen => "WIDEN",
            Mark::Lower => "LOWER",
            Mark::Remove => "REMOVE",
            Mark::Narrow => "NARROW",
            Mark::Destination => "DESTINATION",
        }
    }

    /// The fixed label of the text form: the code in brackets.
    pub const fn label(self) -> &'static str {
        match self {
            Mark::Widen => "[WIDEN]",
            Mark::Lower => "[LOWER]",
            Mark::Remove => "[REMOVE]",
            Mark::Narrow => "[NARROW]",
            Mark::Destination => "[DESTINATION]",
        }
    }
}

/// What a change does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Op {
    /// A list entry or a value that was not there is added.
    Add,
    /// A value is replaced.
    Change,
    /// A list entry or a value that was there is taken out.
    Remove,
}

impl Op {
    /// The fixed code, as in the JSON form: `add`, `change`, `remove`.
    pub const fn code(self) -> &'static str {
        match self {
            Op::Add => "add",
            Op::Change => "change",
            Op::Remove => "remove",
        }
    }

    /// The first character of the line in the text form.
    pub const fn sign(self) -> char {
        match self {
            Op::Add => '+',
            Op::Change => '~',
            Op::Remove => '-',
        }
    }
}

/// One value of a change.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Value {
    /// A string from the configuration (a name, a path, a model, a host).
    /// Untrusted: always escaped and quoted when shown.
    Text(String),
    /// A fixed word: an enum spelling of the configuration (`manual`,
    /// `snapper`, `PL1`, ...) or one of this crate's words
    /// ([`OS_SOURCES`], [`LISTED`]).
    Word(&'static str),
    /// A number.
    Number(u64),
    /// `true` or `false`.
    Bool(bool),
}

/// The word for `repositories.official` when the file has no such line:
/// the sources the OS installed.
pub const OS_SOURCES: &str = "os-sources";
/// The word for `repositories.official` when the file lists the
/// repositories (the entries follow as their own changes).
pub const LISTED: &str = "listed";

/// One change of one key or of one list entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// The configuration key, one of [`KEYS`] (`allow.packages`).
    pub key: &'static str,
    /// What the change does.
    pub op: Op,
    /// The value before; `None` for an [`Op::Add`], or for a key that
    /// was not set.
    pub before: Option<Value>,
    /// The value after; `None` for an [`Op::Remove`], or for a key that
    /// is no longer set.
    pub after: Option<Value>,
    /// The mark, or `None` for a plain change.
    pub mark: Option<Mark>,
}

impl Change {
    /// The fixed note shown under this change, if any.
    pub fn note(&self) -> Option<&'static str> {
        (self.key == "allow.packages_all_security" && self.after == Some(Value::Bool(true)))
            .then_some(NOTE_ALL_SECURITY)
    }
}

/// Whether there was a current configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Current {
    /// The diff is from the current configuration.
    Present,
    /// There was none; the diff is from the built-in defaults (what a
    /// missing file means to every component).
    Missing,
}

/// The whole diff, in output order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diff {
    /// Whether there was a current configuration.
    pub current: Current,
    /// The changes, in the order of [`KEYS`]; within one list, the
    /// removed entries first, then the added ones, each in byte order.
    pub changes: Vec<Change>,
}

impl Diff {
    /// No change at all: the new file would act exactly as the current one.
    pub fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }

    /// The marked changes, in order.
    pub fn marked(&self) -> impl Iterator<Item = &Change> {
        self.changes.iter().filter(|c| c.mark.is_some())
    }

    /// How many changes carry a mark (compare with [`MAX_MARKED_LINES`]).
    pub fn marked_count(&self) -> usize {
        self.marked().count()
    }

    /// The text form for a terminal, in English, one change per line.
    /// Printable ASCII and `\n` only.
    pub fn to_text(&self) -> String {
        render::text(self)
    }

    /// The JSON form (`pezate-config-diff/1`), one line, ASCII only. Keys
    /// are stable; text values are escaped as in [`Diff::to_text`].
    pub fn to_json(&self) -> String {
        render::json(self)
    }
}

/// Every key the diff may name, in output order (the order of the tables
/// in `pezate.toml`).
pub const KEYS: &[&str] = &[
    "approval.mode",
    "approval.signers",
    "approval.second_signer",
    "allow.packages",
    "allow.packages_all_security",
    "allow.units",
    "allow.file_paths",
    "allow.sshd_options",
    "allow.sysctl_keys",
    "allow.modules_block",
    "level_b.enabled",
    "level_b.sources",
    "snapshot.backend",
    "snapshot.config",
    "snapshot.retain_days",
    "rollback.mode",
    "healthcheck.second_check_after",
    "healthcheck.profiles",
    "healthcheck.net_profiles",
    "healthcheck.settle",
    "healthcheck.ignore_ports",
    "healthcheck.ignore_units",
    "ai.provider",
    "ai.endpoint",
    "ai.model",
    "ai.auditor_model",
    "ai.ca_file",
    "ai.timeout_sec",
    "ai.retries",
    "ai.language",
    "ai.language_name",
    "scan.paths",
    "notify.email",
    "notify.journal",
    "notify.spool",
    "notify.webhook",
    "notify.webhook_url_file",
    "notify.webhook_key_file",
    "notify.allowed_hosts",
    "notify.allow_private",
    "notify.timeout_sec",
    "notify.retries",
    "notify.max_per_hour",
    "notify.format",
    "notify.include",
    "repositories.official",
    "repositories.custom_packages",
    "host.protection_level",
];

/// The rule of one key, in words, for documentation and review. Every
/// key of [`KEYS`] has one.
///
/// | Key | Marks |
/// |---|---|
/// | `approval.mode` | to anything but `manual`: Lower |
/// | `approval.signers` | any change: Lower (who may approve changes) |
/// | `approval.second_signer` | `other` to `same`: Lower |
/// | `allow.packages`, `allow.units`, `allow.file_paths`, `allow.sshd_options`, `allow.sysctl_keys`, `allow.modules_block` | add: Widen; remove: Remove |
/// | `allow.packages_all_security` | to `true`: Widen (with [`NOTE_ALL_SECURITY`]); to `false`: Narrow |
/// | `level_b.enabled` | to `true`: Widen; to `false`: Narrow |
/// | `level_b.sources` | any change: Widen (what is trusted changes) |
/// | `snapshot.backend` | to a method that does not restore everything (`diff-backup`, `none`): Lower |
/// | `snapshot.config` | any change: Lower |
/// | `snapshot.retain_days`, `healthcheck.second_check_after`, `healthcheck.settle` | shorter: Lower |
/// | `rollback.mode` | `auto` to `manual`: Lower |
/// | `healthcheck.profiles`, `healthcheck.net_profiles` | add: Widen; remove: Lower |
/// | `healthcheck.ignore_ports`, `healthcheck.ignore_units` | add: Lower; remove: Remove |
/// | `ai.provider`, `ai.endpoint`, `ai.model`, `ai.auditor_model`, `ai.ca_file`, `ai.timeout_sec`, `ai.retries` | any change: Destination |
/// | `ai.language`, `ai.language_name` | plain (Remove when a set value is taken out) |
/// | `scan.paths` | add: Widen; remove: Lower |
/// | `notify.email`, `notify.webhook_url_file`, `notify.webhook_key_file`, `notify.format` | any change: Destination |
/// | `notify.webhook`, `notify.allow_private` | to `true`: Destination; `notify.webhook` to `false`: Lower |
/// | `notify.journal`, `notify.spool` | to `false`: Lower |
/// | `notify.allowed_hosts` | add: Destination; remove: Remove |
/// | `notify.timeout_sec`, `notify.retries`, `notify.max_per_hour` | raised: Widen; lowered: Lower |
/// | `notify.include` | add: Widen; remove: Remove |
/// | `repositories.official` | from or to the OS sources: Lower; add: Lower; remove: Remove |
/// | `repositories.custom_packages` | `refuse` to `mark`: Lower |
/// | `host.protection_level` | a lower effective level: Lower |
pub fn rule(key: &str) -> Option<&'static str> {
    Some(match key {
        "approval.mode" => "to anything but manual: LOWER",
        "approval.signers" => "any change: LOWER",
        "approval.second_signer" => "other to same: LOWER",
        "allow.packages"
        | "allow.units"
        | "allow.file_paths"
        | "allow.sshd_options"
        | "allow.sysctl_keys"
        | "allow.modules_block" => "add: WIDEN; remove: REMOVE",
        "allow.packages_all_security" | "level_b.enabled" => "to true: WIDEN; to false: NARROW",
        "level_b.sources" => "any change: WIDEN",
        "snapshot.backend" => "to diff-backup or none: LOWER",
        "snapshot.config" => "any change: LOWER",
        "snapshot.retain_days" | "healthcheck.second_check_after" | "healthcheck.settle" => {
            "shorter: LOWER"
        }
        "rollback.mode" => "auto to manual: LOWER",
        "healthcheck.profiles" | "healthcheck.net_profiles" => "add: WIDEN; remove: LOWER",
        "healthcheck.ignore_ports" | "healthcheck.ignore_units" => "add: LOWER; remove: REMOVE",
        "ai.provider" | "ai.endpoint" | "ai.model" | "ai.auditor_model" | "ai.ca_file"
        | "ai.timeout_sec" | "ai.retries" => "any change: DESTINATION",
        "ai.language" | "ai.language_name" => "plain; a set value taken out: REMOVE",
        "scan.paths" => "add: WIDEN; remove: LOWER",
        "notify.email"
        | "notify.webhook_url_file"
        | "notify.webhook_key_file"
        | "notify.format" => "any change: DESTINATION",
        "notify.webhook" => "to true: DESTINATION; to false: LOWER",
        "notify.allow_private" => "to true: DESTINATION",
        "notify.journal" | "notify.spool" => "to false: LOWER",
        "notify.allowed_hosts" => "add: DESTINATION; remove: REMOVE",
        "notify.timeout_sec" | "notify.retries" | "notify.max_per_hour" => {
            "raised: WIDEN; lowered: LOWER"
        }
        "notify.include" => "add: WIDEN; remove: REMOVE",
        "repositories.official" => "from or to the OS sources: LOWER; add: LOWER; remove: REMOVE",
        "repositories.custom_packages" => "refuse to mark: LOWER",
        "host.protection_level" => "a lower effective level: LOWER",
        _ => return None,
    })
}

/// Compare the current configuration (`None` when there is no file) with
/// the proposed one.
///
/// With no current configuration the diff is taken from the built-in
/// defaults, which is what a missing file means to every component, and
/// [`Diff::current`] says so. `Err` only if the defaults could not be
/// made, which [`pezate_config::parse`] of an empty file never does.
pub fn diff(current: Option<&Config>, proposed: &Config) -> Result<Diff, pezate_config::Error> {
    let defaults;
    let (base, state) = match current {
        Some(c) => (c, Current::Present),
        None => {
            defaults = pezate_config::parse(b"")?;
            (&defaults, Current::Missing)
        }
    };
    Ok(Diff {
        current: state,
        changes: compare(base, proposed),
    })
}

/// The changes, in the order of [`KEYS`].
///
/// Every field of [`Config`] and of each of its tables is named below in
/// a pattern with no `..`, on the side before (`b`), and each binding is
/// compared with the same field after (`a`). A field added to the
/// configuration then fails the build here until it is named, and a
/// named field that is not compared is an unused variable, which the
/// lint refuses: no key can be written without a line on the screen.
fn compare(b: &Config, a: &Config) -> Vec<Change> {
    use pezate_config::{
        Ai, Allow, Approval, Healthcheck, HealthcheckProfile, Host, LevelB, Notify, Repositories,
        Rollback, Scan, Snapshot,
    };
    use Mark::{Destination, Lower, Narrow, Remove, Widen};
    let Config {
        approval,
        allow,
        level_b,
        snapshot,
        rollback: rollback_table,
        healthcheck,
        ai,
        scan,
        notify,
        repositories,
        host,
    } = b;
    let mut o = Out::default();

    // [approval]
    {
        let Approval {
            mode: b_mode,
            signers,
            second_signer,
        } = approval;
        let aa = &a.approval;
        o.word(
            "approval.mode",
            mode(*b_mode),
            mode(aa.mode),
            (aa.mode != pezate_config::Mode::Manual).then_some(Lower),
        );
        o.text("approval.signers", signers, &aa.signers, Some(Lower));
        o.word(
            "approval.second_signer",
            second(*second_signer),
            second(aa.second_signer),
            (aa.second_signer == pezate_config::SecondSigner::Same).then_some(Lower),
        );
    }

    // [allow]
    {
        let Allow {
            packages,
            packages_all_security,
            units,
            file_paths,
            sshd_options,
            sysctl_keys,
            modules_block,
        } = allow;
        let aa = &a.allow;
        o.names(
            "allow.packages",
            packages,
            &aa.packages,
            Some(Widen),
            Remove,
        );
        o.flag(
            "allow.packages_all_security",
            *packages_all_security,
            aa.packages_all_security,
            Some(Widen),
            Some(Narrow),
        );
        o.names("allow.units", units, &aa.units, Some(Widen), Remove);
        o.names(
            "allow.file_paths",
            file_paths,
            &aa.file_paths,
            Some(Widen),
            Remove,
        );
        o.names(
            "allow.sshd_options",
            sshd_options,
            &aa.sshd_options,
            Some(Widen),
            Remove,
        );
        o.names(
            "allow.sysctl_keys",
            sysctl_keys,
            &aa.sysctl_keys,
            Some(Widen),
            Remove,
        );
        o.names(
            "allow.modules_block",
            modules_block,
            &aa.modules_block,
            Some(Widen),
            Remove,
        );
    }

    // [level_b]
    {
        let LevelB { enabled, sources } = level_b;
        o.flag(
            "level_b.enabled",
            *enabled,
            a.level_b.enabled,
            Some(Widen),
            Some(Narrow),
        );
        o.text("level_b.sources", sources, &a.level_b.sources, Some(Widen));
    }

    // [snapshot]
    {
        let Snapshot {
            backend,
            config,
            retain_days,
        } = snapshot;
        let a_s = &a.snapshot;
        o.word(
            "snapshot.backend",
            backend.as_str(),
            a_s.backend.as_str(),
            (!restores_everything(a_s.backend)).then_some(Lower),
        );
        o.text("snapshot.config", config, &a_s.config, Some(Lower));
        o.number(
            "snapshot.retain_days",
            u64::from(*retain_days),
            u64::from(a_s.retain_days),
            None,
            Some(Lower),
        );
    }

    // [rollback]
    {
        let Rollback { mode: b_mode } = rollback_table;
        o.word(
            "rollback.mode",
            rollback(*b_mode),
            rollback(a.rollback.mode),
            (a.rollback.mode == pezate_config::RollbackMode::Manual).then_some(Lower),
        );
    }

    // [healthcheck]
    {
        let Healthcheck {
            second_check_after,
            profiles,
            settle,
            ignore_ports,
            ignore_units,
        } = healthcheck;
        let ah = &a.healthcheck;
        o.number(
            "healthcheck.second_check_after",
            *second_check_after,
            ah.second_check_after,
            None,
            Some(Lower),
        );
        let names = |list: &[HealthcheckProfile], net_only: bool| -> Vec<String> {
            list.iter()
                .filter(|HealthcheckProfile { name: _, net }| !net_only || *net)
                .map(|HealthcheckProfile { name, net: _ }| name.clone())
                .collect()
        };
        o.names(
            "healthcheck.profiles",
            &names(profiles, false),
            &names(&ah.profiles, false),
            Some(Widen),
            Lower,
        );
        o.names(
            "healthcheck.net_profiles",
            &names(profiles, true),
            &names(&ah.profiles, true),
            Some(Widen),
            Lower,
        );
        o.number("healthcheck.settle", *settle, ah.settle, None, Some(Lower));
        o.set(
            "healthcheck.ignore_ports",
            ignore_ports.iter().map(|p| Value::Number(u64::from(*p))),
            ah.ignore_ports.iter().map(|p| Value::Number(u64::from(*p))),
            Some(Lower),
            Remove,
        );
        o.names(
            "healthcheck.ignore_units",
            ignore_units,
            &ah.ignore_units,
            Some(Lower),
            Remove,
        );
    }

    // [ai]
    {
        let Ai {
            provider: b_provider,
            endpoint,
            model,
            auditor_model,
            ca_file,
            timeout_sec,
            retries,
            language,
            language_name,
        } = ai;
        let ai = &a.ai;
        o.value(
            "ai.provider",
            b_provider.map(provider),
            ai.provider.map(provider),
            Some(Destination),
        );
        o.value(
            "ai.endpoint",
            endpoint.clone().map(Value::Text),
            ai.endpoint.clone().map(Value::Text),
            Some(Destination),
        );
        o.text("ai.model", model, &ai.model, Some(Destination));
        o.text(
            "ai.auditor_model",
            auditor_model,
            &ai.auditor_model,
            Some(Destination),
        );
        o.value(
            "ai.ca_file",
            ca_file.clone().map(Value::Text),
            ai.ca_file.clone().map(Value::Text),
            Some(Destination),
        );
        o.number(
            "ai.timeout_sec",
            u64::from(*timeout_sec),
            u64::from(ai.timeout_sec),
            Some(Destination),
            Some(Destination),
        );
        o.number(
            "ai.retries",
            u64::from(*retries),
            u64::from(ai.retries),
            Some(Destination),
            Some(Destination),
        );
        o.text("ai.language", language, &ai.language, None);
        o.value(
            "ai.language_name",
            language_name.clone().map(Value::Text),
            ai.language_name.clone().map(Value::Text),
            None,
        );
    }

    // [scan]
    {
        let Scan { paths } = scan;
        o.names("scan.paths", paths, &a.scan.paths, Some(Widen), Lower);
    }

    // [notify]
    {
        let Notify {
            email,
            journal,
            spool,
            webhook,
            webhook_url_file,
            webhook_key_file,
            allowed_hosts,
            allow_private,
            timeout_sec,
            retries,
            max_per_hour,
            format: b_format,
            include: b_include,
        } = notify;
        let an = &a.notify;
        o.text("notify.email", email, &an.email, Some(Destination));
        o.flag("notify.journal", *journal, an.journal, None, Some(Lower));
        o.flag("notify.spool", *spool, an.spool, None, Some(Lower));
        o.flag(
            "notify.webhook",
            *webhook,
            an.webhook,
            Some(Destination),
            Some(Lower),
        );
        o.text(
            "notify.webhook_url_file",
            webhook_url_file,
            &an.webhook_url_file,
            Some(Destination),
        );
        o.text(
            "notify.webhook_key_file",
            webhook_key_file,
            &an.webhook_key_file,
            Some(Destination),
        );
        o.set(
            "notify.allowed_hosts",
            allowed_hosts.iter().map(|h| Value::Text(h.to_string())),
            an.allowed_hosts.iter().map(|h| Value::Text(h.to_string())),
            Some(Destination),
            Remove,
        );
        o.flag(
            "notify.allow_private",
            *allow_private,
            an.allow_private,
            Some(Destination),
            None,
        );
        for (key, before, after) in [
            ("notify.timeout_sec", *timeout_sec, an.timeout_sec),
            ("notify.retries", *retries, an.retries),
            ("notify.max_per_hour", *max_per_hour, an.max_per_hour),
        ] {
            o.number(
                key,
                u64::from(before),
                u64::from(after),
                Some(Widen),
                Some(Lower),
            );
        }
        o.word(
            "notify.format",
            format(*b_format),
            format(an.format),
            Some(Destination),
        );
        o.set(
            "notify.include",
            b_include.iter().map(|i| Value::Word(include(*i))),
            an.include.iter().map(|i| Value::Word(include(*i))),
            Some(Widen),
            Remove,
        );
    }

    // [repositories]
    {
        let Repositories {
            official,
            custom_packages,
        } = repositories;
        let ar = &a.repositories;
        let source = |o: &Option<Vec<String>>| if o.is_some() { LISTED } else { OS_SOURCES };
        // Leaving or taking the OS sources changes the official set in a
        // way this diff cannot list: always Lower.
        o.word(
            "repositories.official",
            source(official),
            source(&ar.official),
            Some(Lower),
        );
        let none = Vec::new();
        o.names(
            "repositories.official",
            official.as_ref().unwrap_or(&none),
            ar.official.as_ref().unwrap_or(&none),
            Some(Lower),
            Remove,
        );
        o.word(
            "repositories.custom_packages",
            custom_packages.as_str(),
            ar.custom_packages.as_str(),
            (ar.custom_packages == pezate_config::CustomPackages::Mark).then_some(Lower),
        );
    }

    // [host]
    {
        let Host { protection_level } = host;
        let (bp, ap) = (*protection_level, a.host.protection_level);
        o.value(
            "host.protection_level",
            level(bp),
            level(ap),
            (ap.effective() < bp.effective()).then_some(Lower),
        );
    }

    o.0
}

/// The changes found so far.
#[derive(Default)]
struct Out(Vec<Change>);

impl Out {
    /// One value that may be unset. `mark` is used for any difference; a
    /// set value that is taken out is at least [`Mark::Remove`].
    fn value(
        &mut self,
        key: &'static str,
        before: Option<Value>,
        after: Option<Value>,
        mark: Option<Mark>,
    ) {
        if before == after {
            return;
        }
        let op = match (&before, &after) {
            (None, _) => Op::Add,
            (_, None) => Op::Remove,
            _ => Op::Change,
        };
        let mark = mark.or((op == Op::Remove).then_some(Mark::Remove));
        self.0.push(Change {
            key,
            op,
            before,
            after,
            mark,
        });
    }

    fn text(&mut self, key: &'static str, before: &str, after: &str, mark: Option<Mark>) {
        if before != after {
            self.value(
                key,
                Some(Value::Text(before.to_owned())),
                Some(Value::Text(after.to_owned())),
                mark,
            );
        }
    }

    fn word(
        &mut self,
        key: &'static str,
        before: &'static str,
        after: &'static str,
        mark: Option<Mark>,
    ) {
        self.value(
            key,
            Some(Value::Word(before)),
            Some(Value::Word(after)),
            mark,
        );
    }

    /// A switch: `on` marks a change to `true`, `off` a change to `false`.
    fn flag(
        &mut self,
        key: &'static str,
        before: bool,
        after: bool,
        on: Option<Mark>,
        off: Option<Mark>,
    ) {
        let mark = if after { on } else { off };
        self.value(
            key,
            Some(Value::Bool(before)),
            Some(Value::Bool(after)),
            mark,
        );
    }

    /// A number: `up` marks a larger value, `down` a smaller one.
    fn number(
        &mut self,
        key: &'static str,
        before: u64,
        after: u64,
        up: Option<Mark>,
        down: Option<Mark>,
    ) {
        let mark = if after > before { up } else { down };
        self.value(
            key,
            Some(Value::Number(before)),
            Some(Value::Number(after)),
            mark,
        );
    }

    fn names(
        &mut self,
        key: &'static str,
        before: &[String],
        after: &[String],
        add: Option<Mark>,
        remove: Mark,
    ) {
        self.set(
            key,
            before.iter().cloned().map(Value::Text),
            after.iter().cloned().map(Value::Text),
            add,
            remove,
        );
    }

    /// A list compared as a set: the order of the entries and repeated
    /// entries do not matter. Removed entries first, then added ones,
    /// each in the order of [`Value`].
    fn set(
        &mut self,
        key: &'static str,
        before: impl Iterator<Item = Value>,
        after: impl Iterator<Item = Value>,
        add: Option<Mark>,
        remove: Mark,
    ) {
        let before: BTreeSet<Value> = before.collect();
        let after: BTreeSet<Value> = after.collect();
        for v in before.difference(&after) {
            self.0.push(Change {
                key,
                op: Op::Remove,
                before: Some(v.clone()),
                after: None,
                mark: Some(remove),
            });
        }
        for v in after.difference(&before) {
            self.0.push(Change {
                key,
                op: Op::Add,
                before: None,
                after: Some(v.clone()),
                mark: add,
            });
        }
    }
}

fn mode(m: pezate_config::Mode) -> &'static str {
    match m {
        pezate_config::Mode::Manual => "manual",
        pezate_config::Mode::AutoLowRisk => "auto-low-risk",
        pezate_config::Mode::AutoKev => "auto-kev",
    }
}

fn second(s: pezate_config::SecondSigner) -> &'static str {
    match s {
        pezate_config::SecondSigner::Same => "same",
        pezate_config::SecondSigner::Other => "other",
    }
}

fn rollback(m: pezate_config::RollbackMode) -> &'static str {
    match m {
        pezate_config::RollbackMode::Auto => "auto",
        pezate_config::RollbackMode::Manual => "manual",
    }
}

fn provider(p: pezate_config::AiProvider) -> Value {
    Value::Word(match p {
        pezate_config::AiProvider::Internal => "internal",
        pezate_config::AiProvider::Local => "local",
        pezate_config::AiProvider::Anthropic => "anthropic",
        pezate_config::AiProvider::OpenAi => "openai",
    })
}

fn format(f: pezate_config::NotifyFormat) -> &'static str {
    match f {
        pezate_config::NotifyFormat::Pezate => "pezate",
        pezate_config::NotifyFormat::Slack => "slack",
    }
}

fn include(i: pezate_config::NotifyInclude) -> &'static str {
    match i {
        pezate_config::NotifyInclude::Packages => "packages",
        pezate_config::NotifyInclude::Cves => "cves",
    }
}

/// `None` when no level is declared; the invalid value itself was never
/// kept, so it shows as the fixed code `invalid`.
fn level(d: Declaration) -> Option<Value> {
    match d {
        Declaration::NotDeclared => None,
        d => Some(Value::Word(d.code())),
    }
}

/// Whether a restore method puts the whole system back: only the
/// snapshot. Every variant named, so that a new method is decided here.
fn restores_everything(b: pezate_config::SnapshotBackend) -> bool {
    match b {
        pezate_config::SnapshotBackend::Snapper => true,
        pezate_config::SnapshotBackend::DiffBackup | pezate_config::SnapshotBackend::None => false,
    }
}

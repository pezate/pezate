// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Strict parsing and validation of `/etc/pezate/pezate.toml`.
//!
//! This file holds pezate's safety settings: the allow lists, the approval
//! mode, the second-signer rule and Level-B. Reading it wrongly would shift those
//! protections silently, so this crate is strict rather than convenient:
//!
//! - the raw bytes are checked first (size, UTF-8, no BOM, no NUL);
//! - a key that another key replaced is refused by name, whatever its
//!   value, with its own code ([`REPLACED_KEY`], see [`REPLACED_KEYS`]);
//!   only the protective components skip it
//!   ([`parse_dropping_replaced_for`]);
//! - an approval setting that this version does not support
//!   (`approval.mode = "dry-run"`, `approval.maintenance_window`) is
//!   refused by name with its own code ([`NOT_SUPPORTED`], see
//!   [`NOT_SUPPORTED_SETTINGS`]); the protective components skip it too;
//! - the document is read into structs only, and every struct refuses
//!   unknown keys; unknown tables are refused too;
//! - every missing field takes the safe default;
//! - every value is validated after parsing, and the first problem refuses
//!   the whole file.
//!
//! This crate does no I/O. Opening the file (no symlinks, owner and mode
//! checks) is done by the caller, which then hands the bytes to [`parse`].
//! The exceptions are the optional modules `secret_file` (feature
//! `secret-files`), which reads the webhook's secret files for the
//! notifier and `pezate-config-apply`, and `ai_key_file` (same feature),
//! which looks at where the AI key file is placed without opening it, and
//! `notify_status` (same feature), the notifier's status file that
//! `pezate status` reads; the executor does not enable it.
//!
//! The file is `root:root 0644` and never holds a secret (AI keys,
//! webhook URLs and keys): each secret lives in its own file,
//! `root:<the component's group> 0640`; see [`Notify`] and [`webhook`].
//! The one old key that held a secret, `notify.slack_webhook`, is refused
//! unless empty ([`SECRET_IN_CONFIG`]).

use std::fmt;

use pezate_pkgver::Format;
use serde::Deserialize;

pub mod ai;
#[cfg(feature = "secret-files")]
pub mod ai_key_file;
pub mod applied;
pub mod approval_key;
pub mod level_offer;
#[cfg(feature = "secret-files")]
pub mod notify_status;
mod raw;
#[cfg(feature = "secret-files")]
pub mod secret_file;
mod validate;
pub mod webhook;

pub use validate::{
    MAX_ENTRIES, MAX_HEALTHCHECK_PROFILES, MAX_PATH, REFUSED_UNITS, REFUSED_UNIT_PREFIXES,
};

/// Largest configuration file accepted, in bytes.
pub const MAX_BYTES: usize = 256 * 1024;

/// Why the configuration was refused.
///
/// Only a stable code and the name of the field are kept. The input and the
/// TOML parser's message are never kept, since both can echo file content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Error {
    /// Stable, machine-readable reason.
    pub code: &'static str,
    /// The field the error is about, as `table.key`, if known.
    pub field: Option<&'static str>,
}

impl Error {
    pub(crate) fn new(code: &'static str) -> Self {
        Error { code, field: None }
    }

    pub(crate) fn at(code: &'static str, field: &'static str) -> Self {
        Error {
            code,
            field: Some(field),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.field {
            Some(field) => write!(f, "{} ({})", self.code, field)?,
            None => f.write_str(self.code)?,
        }
        match self.hint() {
            Some(h) => write!(f, ": {h}"),
            None => Ok(()),
        }
    }
}

impl Error {
    /// A fixed English sentence that says what to do, for the codes that
    /// have one ([`SECRET_IN_CONFIG`], [`CONFIG_SECTION_RENAMED`],
    /// [`REPLACED_KEY`], [`NOT_SUPPORTED`],
    /// [`AUTO_APPROVAL_NEEDS_RESTORE_POINT`],
    /// [`AUTO_APPROVAL_NEEDS_AUTO_ROLLBACK`]). Never holds file content.
    pub fn hint(&self) -> Option<&'static str> {
        match self.code {
            SECRET_IN_CONFIG => Some(SECRET_IN_CONFIG_HINT),
            CONFIG_SECTION_RENAMED => RENAMED_SECTIONS
                .iter()
                .find(|(table, _)| Some(*table) == self.field)
                .map(|(_, hint)| *hint),
            REPLACED_KEY => REPLACED_KEYS
                .iter()
                .find(|(field, _)| Some(*field) == self.field)
                .map(|(_, hint)| *hint),
            NOT_SUPPORTED => NOT_SUPPORTED_SETTINGS
                .iter()
                .find(|s| Some(s.field) == self.field)
                .map(|s| s.hint),
            AUTO_APPROVAL_NEEDS_RESTORE_POINT => Some(AUTO_APPROVAL_NEEDS_RESTORE_POINT_HINT),
            AUTO_APPROVAL_NEEDS_AUTO_ROLLBACK => Some(AUTO_APPROVAL_NEEDS_AUTO_ROLLBACK_HINT),
            _ => None,
        }
    }
}

/// The code of a configuration that still holds a key another key
/// replaced (one of [`REPLACED_KEYS`]), whatever its value. The field
/// names the old key; [`Error::hint`] names its replacement.
///
/// The old key is never read as its replacement: in particular
/// `snapshot.allow_without_snapshot = true` never selects
/// `snapshot.backend = "none"`.
pub const REPLACED_KEY: &str = "replaced_key";

/// Keys that pezate read once and now refuses, as `table.key`, each with
/// the fixed sentence [`Error::hint`] gives for it.
///
/// A replaced key is refused by name before the generic refusal of
/// unknown keys, so the operator learns that the line is obsolete rather
/// than misspelt. No struct accepts any of these keys.
pub const REPLACED_KEYS: &[(&str, &str)] = &[(
    "snapshot.allow_without_snapshot",
    "snapshot.allow_without_snapshot was replaced by snapshot.backend = \"none\" \
(not recommended: changes cannot be rolled back); delete the line, and set \
backend only if you mean it",
)];

/// The code of a configuration that still has a table that was renamed
/// (one of [`RENAMED_SECTIONS`]). The field names the old table;
/// [`Error::hint`] names the new one.
///
/// The old table is refused by its name alone: nothing in it is read,
/// it is never read as the new table, and it never falls back to the
/// defaults without a word. Checked first, on the plain table.
pub const CONFIG_SECTION_RENAMED: &str = "config_section_renamed";

/// Tables that pezate read once under another name and now refuses, each
/// with the fixed sentence [`Error::hint`] gives for it.
pub const RENAMED_SECTIONS: &[(&str, &str)] = &[(
    "l3",
    "the [l3] table was renamed [level_b] (Level-B, script steps): change \
the line [l3] to [level_b]; pezate does not read anything in the old table",
)];

/// The code of a configuration that writes an approval setting this
/// version does not support (one of [`NOT_SUPPORTED_SETTINGS`]). The field
/// names the setting; [`Error::hint`] says what to do.
///
/// Checked on the plain table, before the shape and the struct parse, so
/// the setting gets this code whatever the type or shape of its value.
pub const NOT_SUPPORTED: &str = "not_supported";

/// An approval setting that this version does not support.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotSupported {
    /// The key, as `table.key`.
    pub field: &'static str,
    /// The one string value that is not supported, or `None` when the key
    /// is not supported with any value.
    pub value: Option<&'static str>,
    /// The fixed sentence [`Error::hint`] gives for it.
    pub hint: &'static str,
}

/// The approval settings that this version refuses as [`NOT_SUPPORTED`].
///
/// Only [`parse_dropping_replaced_for`] (the protective components) drops
/// them instead: they only decide how procedures are approved, which the
/// rollback helper and the notifier never do. Dropping `approval.mode`
/// leaves the default, `manual`.
pub const NOT_SUPPORTED_SETTINGS: &[NotSupported] = &[
    NotSupported {
        field: "approval.mode",
        value: Some("dry-run"),
        hint: "approval.mode = \"dry-run\" is not supported in this version; \
use mode = \"manual\" (the default) or delete the line",
    },
    NotSupported {
        field: "approval.maintenance_window",
        value: None,
        hint: "approval.maintenance_window is not supported in this version; \
delete the line",
    },
];

/// The code of a configuration that sets an automatic approval mode
/// together with `snapshot.backend = "none"`: a change that cannot be
/// rolled back is never approved without a person.
///
/// The check runs after every check of the tables, so for `auto-kev`,
/// itself refused (`auto_approval_not_available`), that code comes first.
pub const AUTO_APPROVAL_NEEDS_RESTORE_POINT: &str = "auto_approval_needs_restore_point";

/// What [`Error::hint`] says for [`AUTO_APPROVAL_NEEDS_RESTORE_POINT`].
pub const AUTO_APPROVAL_NEEDS_RESTORE_POINT_HINT: &str =
    "automatic approval needs a restore point; with snapshot.backend = \"none\" \
every procedure needs a person's approval (approval.mode = \"manual\")";

/// The code of a configuration that sets an automatic approval mode
/// together with `[rollback] mode = "manual"`: a change applied without a
/// person is always rolled back without one when it fails.
///
/// Checked right after [`AUTO_APPROVAL_NEEDS_RESTORE_POINT`], so for
/// `auto-kev` that code and `auto_approval_not_available` come first.
pub const AUTO_APPROVAL_NEEDS_AUTO_ROLLBACK: &str = "auto_approval_needs_auto_rollback";

/// What [`Error::hint`] says for [`AUTO_APPROVAL_NEEDS_AUTO_ROLLBACK`].
pub const AUTO_APPROVAL_NEEDS_AUTO_ROLLBACK_HINT: &str =
    "automatic approval needs automatic rollback; with rollback.mode = \"manual\" \
every procedure needs a person's approval (approval.mode = \"manual\")";

/// The code of a configuration that holds a secret (a non-empty
/// `notify.slack_webhook`). `pezate.toml` is `root:root 0644`, readable by
/// every user, and never holds a secret.
pub const SECRET_IN_CONFIG: &str = "secret_in_config";

/// What [`Error::hint`] says for [`SECRET_IN_CONFIG`].
pub const SECRET_IN_CONFIG_HINT: &str =
    "pezate.toml is readable by every user and never holds a secret; \
put each secret in its own file (the webhook URL and key in /etc/pezate/notify.d, \
named by notify.webhook_url_file and notify.webhook_key_file)";

impl std::error::Error for Error {}

/// The keys of `pezate.toml` that may name a secret file, as `table.key`.
///
/// `pezate.toml` is `root:root 0644` and never holds a secret; each secret
/// lives in its own file below `/etc/pezate` (the webhook's in
/// `/etc/pezate/notify.d`), and only these keys say where. Each is read as
/// an absolute, normalised path strictly below `/etc/pezate/`, so an
/// inline secret (a URL or a key) is refused as `bad_path` or
/// `outside_config_dir` at parse time.
///
/// This is the one list. A test walks every key the reader accepts and
/// fails on a secret-like name (`key`, `token`, `webhook`, ...) that is
/// neither here nor in the test's short list of known non-secret keys.
pub const SECRET_FILE_FIELDS: &[&str] = &["notify.webhook_url_file", "notify.webhook_key_file"];

/// How procedures are approved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    /// Every procedure needs a signed approval. The default.
    Manual,
    /// Automatic approval of low-risk security updates, only on a host
    /// declared `PL0` and only while a signed policy is installed (the
    /// executor decides; otherwise every procedure needs a person).
    AutoLowRisk,
    /// Automatic approval for KEV-listed vulnerabilities. Known but refused
    /// by [`parse`] in this version.
    AutoKev,
}

/// Who may give the second stage of a two-stage approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SecondSigner {
    /// The same key may sign both stages. The default.
    Same,
    /// The second stage needs a different key.
    Other,
}

/// The `[approval]` table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approval {
    /// Approval mode. Default `manual`. `auto-low-risk` is accepted;
    /// `auto-kev` is refused.
    pub mode: Mode,
    /// Directory of the approvers' public keys, strictly below
    /// `/etc/pezate/`. Default `/etc/pezate/signers.d/`.
    pub signers: String,
    /// Second-stage rule. Default `same`.
    pub second_signer: SecondSigner,
}

/// The `[allow]` table: what procedures may touch. Everything is empty or
/// off by default.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Allow {
    /// Packages that may be upgraded, held or unheld (exact names).
    pub packages: Vec<String>,
    /// Whether any package with a security update may be upgraded.
    /// Default `false`.
    pub packages_all_security: bool,
    /// Units that unit steps may act on (exact names). Never a refused
    /// unit, a never-start unit or a target (`pezate-unit-policy`).
    pub units: Vec<String>,
    /// Directories under which Level-A file steps may write (whole components).
    /// Never `/`, never a refused place; the executor still refuses the
    /// refused places below an allowed directory.
    pub file_paths: Vec<String>,
    /// sshd options that `sshd_option` steps may set (exact spelling).
    /// Each must be in `pezate_plan_model::fixed::SSHD_TABLE`; the values
    /// stay those of the table. Default empty: no `sshd_option` step.
    pub sshd_options: Vec<String>,
    /// Kernel parameters that `sysctl` steps may set (exact spelling).
    /// Each must be in `pezate_plan_model::fixed::SYSCTL_TABLE`; the
    /// values stay those of the table. Default empty: no `sysctl` step.
    pub sysctl_keys: Vec<String>,
    /// Kernel modules that `module_block` steps may block (exact
    /// spelling). Each must be in `pezate_plan_model::fixed::MODULE_TABLE`.
    /// Default empty: no `module_block` step.
    pub modules_block: Vec<String>,
}

/// The `[level_b]` table: script steps run by the runner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LevelB {
    /// The administrator's setting for Level-B, default `true`. This version
    /// never runs Level-B steps whatever it says: the planner does not send
    /// them and the executor refuses a plan that has one
    /// (`level_b_unsupported`). It is kept for later versions.
    pub enabled: bool,
    /// Directory describing trusted sources, strictly below
    /// `/etc/pezate/`. Default `/etc/pezate/sources.d/`.
    pub sources: String,
}

/// How a restore point is made before a procedure runs
/// (`snapshot.backend`).
///
/// `None` comes only from the configuration's string `"none"`: a missing
/// file, an empty file, a missing key and every failure to make a
/// snapshot keep [`SnapshotBackend::Snapper`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SnapshotBackend {
    /// btrfs with snapper. The default.
    Snapper,
    /// No restore point: changes are applied without one and cannot be
    /// rolled back by pezate. Not recommended; only when written
    /// explicitly. Never with automatic approval
    /// ([`AUTO_APPROVAL_NEEDS_RESTORE_POINT`]).
    None,
    /// Diff backup (`diff-backup`), for a host declared `PL0` whose `/`
    /// is not btrfs with snapper: before a procedure runs, a root helper
    /// copies the previous packages and their conffiles; a rollback
    /// installs them again. Experimental, and only part of the system is
    /// put back. Only when written. With an automatic approval mode it is
    /// read, not refused: every procedure still needs a person's
    /// approval ([`AUTO_RESTORE_PARTIAL`]).
    DiffBackup,
}

/// The word of a configuration that sets `approval.mode =
/// "auto-low-risk"` with `snapshot.backend = "diff-backup"`: not an
/// error, but nothing is approved automatically (the diff backup puts
/// back only part of the system). Shown by `status` and in the
/// executor's start record.
pub const AUTO_RESTORE_PARTIAL: &str = "auto_restore_partial";

impl Snapshot {
    /// Whether this configuration asks for automatic approval that the
    /// backend turns into manual approval ([`AUTO_RESTORE_PARTIAL`]).
    pub fn auto_restore_partial(&self, mode: Mode) -> bool {
        self.backend == SnapshotBackend::DiffBackup && mode != Mode::Manual
    }
}

impl SnapshotBackend {
    /// The configuration's spelling: `snapper`, `none` or `diff-backup`.
    pub fn as_str(self) -> &'static str {
        match self {
            SnapshotBackend::Snapper => "snapper",
            SnapshotBackend::None => "none",
            SnapshotBackend::DiffBackup => "diff-backup",
        }
    }
}

/// The `[snapshot]` table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    /// Method. Default `snapper`; `none` and `diff-backup` only when
    /// written.
    pub backend: SnapshotBackend,
    /// Name of the snapper configuration. Default `root`.
    pub config: String,
    /// Days to keep pezate's snapshots, as written: 1 to 365, default 7.
    /// Only 1 to [`RETAIN_DAYS_MAX`] is in effect: a larger value, which
    /// earlier versions accepted, is read as [`RETAIN_DAYS_MAX`]
    /// ([`Snapshot::retain_days_in_effect`]) and warned about
    /// ([`Snapshot::problem`], [`RETAIN_DAYS_ROUNDED`]), never refused.
    /// No component deletes or keeps snapshots by it yet.
    pub retain_days: u32,
}

/// The largest `snapshot.retain_days` in effect, in days: the root
/// rollback helper refuses a snapshot older than this many days
/// (`pezate-rollback`'s `MAX_AGE_SECS`, which a test there keeps equal
/// to this value times 86400). The helper never reads the configuration
/// for it, so the window cannot be widened from the file.
pub const RETAIN_DAYS_MAX: u32 = 7;

/// The code of a `snapshot.retain_days` above [`RETAIN_DAYS_MAX`]
/// (8 to 365): [`Snapshot::problem`].
///
/// It never refuses the file: a configuration that earlier versions
/// accepted must not stop the executor from starting. The value is read
/// as [`RETAIN_DAYS_MAX`], and the executor's `status` and
/// `pezate-config-apply` warn with this code.
pub const RETAIN_DAYS_ROUNDED: &str = "retain_days_rounded";

impl Snapshot {
    /// `retain_days` as it takes effect: at most [`RETAIN_DAYS_MAX`].
    pub fn retain_days_in_effect(&self) -> u32 {
        self.retain_days.min(RETAIN_DAYS_MAX)
    }

    /// [`RETAIN_DAYS_ROUNDED`] at `snapshot.retain_days` when the value
    /// written is above [`RETAIN_DAYS_MAX`], for the executor's `status`
    /// and a checking tool to report.
    pub fn problem(&self) -> Option<Error> {
        (self.retain_days > RETAIN_DAYS_MAX)
            .then(|| Error::at(RETAIN_DAYS_ROUNDED, "snapshot.retain_days"))
    }
}

/// Whether the executor rolls back by itself after a failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RollbackMode {
    /// After a failed step (a failed health check, for example) the
    /// executor starts the rollback helper itself. The default.
    #[default]
    Auto,
    /// The executor starts nothing; the procedure waits for a person in
    /// `needs_attention` (`rollback_manual_required`).
    Manual,
}

/// The `[rollback]` table. In both modes the switch takes effect at the
/// next boot; pezate never reboots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rollback {
    /// Mode. Default `auto`.
    pub mode: RollbackMode,
}

/// Default of [`Healthcheck::second_check_after`]: 5 minutes.
pub const SECOND_CHECK_DEFAULT_SECS: u64 = 300;
/// Shortest [`Healthcheck::second_check_after`] accepted. Tests and
/// scenarios may shorten the wait to this, but the second check can never
/// be set to nothing: there is no switch to turn it off.
pub const SECOND_CHECK_MIN_SECS: u64 = 30;
/// Longest [`Healthcheck::second_check_after`] accepted (one day): no
/// other procedure starts while a procedure waits for its second check.
pub const SECOND_CHECK_MAX_SECS: u64 = 86_400;

/// Default of [`Healthcheck::settle`]: one minute.
pub const SETTLE_DEFAULT_SECS: u64 = 60;
/// Longest [`Healthcheck::settle`] accepted.
pub const SETTLE_MAX_SECS: u64 = 300;
/// Most entries of [`Healthcheck::ignore_ports`] and of
/// [`Healthcheck::ignore_units`], each.
pub const MAX_IGNORED: usize = 256;

/// The `[healthcheck]` table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Healthcheck {
    /// How long after the first health check (right after apply) the
    /// second one runs, in seconds. Written as an integer of seconds or as
    /// a string of digits with one unit, `s`, `m` or `h` (`"5m"`,
    /// `"90s"`, `"1h"`). [`SECOND_CHECK_MIN_SECS`] to
    /// [`SECOND_CHECK_MAX_SECS`]; default [`SECOND_CHECK_DEFAULT_SECS`].
    /// Zero is refused (there is no way to turn the second check off).
    pub second_check_after: u64,
    /// The health-check profiles a procedure may name in a `config_test`
    /// check, in the order written: `profiles`, each marked `net` when it
    /// is also in `net_profiles`. Each profile is defined by root in
    /// `/etc/pezate/healthcheck.d/<name>.toml` and runs in
    /// `pezate-healthcheck@<name>.service`, or in
    /// `pezate-healthcheck-net@<name>.service` (loopback only) when `net`.
    /// Empty by default. Changing either list changes the polkit rules, so
    /// `pezate-config-apply` must run again.
    pub profiles: Vec<HealthcheckProfile>,
    /// How long the default health checks wait, in seconds, for a watched
    /// unit still `activating` or a recorded port not listening yet,
    /// before they decide. Written as [`Healthcheck::second_check_after`]
    /// is; 0 to [`SETTLE_MAX_SECS`], default [`SETTLE_DEFAULT_SECS`]. Only
    /// root sets it; a procedure cannot.
    pub settle: u64,
    /// Ports the default health checks leave out of the baseline (1 to
    /// 65535, no duplicates, at most [`MAX_IGNORED`]), sorted.
    pub ignore_ports: Vec<u16>,
    /// Units the default health checks never watch (unit names as in
    /// `allow.units`, no duplicates, at most [`MAX_IGNORED`]), sorted.
    pub ignore_units: Vec<String>,
}

/// One health-check profile of [`Healthcheck::profiles`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthcheckProfile {
    /// The name ([`pezate_plan_model::is_healthcheck_profile`]).
    pub name: String,
    /// Runs in the unit that reaches loopback
    /// (`pezate-healthcheck-net@<name>.service`).
    pub net: bool,
}

impl HealthcheckProfile {
    /// The unit that runs this profile.
    pub fn unit(&self) -> String {
        // The name was checked by validation; an invalid one gives no unit
        // name that the rules or the executor could use.
        pezate_plan_model::healthcheck_unit_name(&self.name, self.net).unwrap_or_default()
    }
}

/// The values an `ai.provider` line may hold.
///
/// This version speaks one protocol, the OpenAI-compatible Chat
/// Completions API, named `openai`; [`ai::check`] refuses every other
/// value ([`ai::PROVIDER_NOT_SUPPORTED`]). [`parse`] still reads the old
/// values, so that a component that never reads `[ai]` (the executor, the
/// root rollback helper, the notifier) is not stopped by an old provider
/// value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AiProvider {
    /// An AI server inside the organisation.
    Internal,
    /// A model on this host.
    Local,
    /// Anthropic's API.
    Anthropic,
    /// OpenAI's API.
    #[serde(rename = "openai")]
    OpenAi,
}

/// The `[ai]` table. The executor does not use it.
///
/// [`parse`] checks only the types and shapes below, so that a component
/// that never reads this table is not stopped by it, except for an
/// `endpoint` with a query or a fragment, which every component refuses
/// ([`ai::ENDPOINT_QUERY`]). The rules of the
/// analyzer's endpoint are stricter and live in [`ai::check`], which only
/// the components that use or report on the AI settings call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ai {
    /// The `provider` line, if the file has one. [`ai::check`] accepts
    /// only [`AiProvider::OpenAi`]; no line is also valid.
    pub provider: Option<AiProvider>,
    /// `https://` endpoint. There is no safe default, so it may be absent.
    /// Never with a query or a fragment ([`ai::ENDPOINT_QUERY`]), here
    /// already, since they could carry a secret.
    pub endpoint: Option<String>,
    /// Model name; may be empty.
    pub model: String,
    /// Auditor model name; empty means the same model.
    pub auditor_model: String,
    /// CA bundle for the endpoint, if any; strictly below `/etc/pezate/`.
    /// [`ai::check`] refuses it in this version.
    pub ca_file: Option<String>,
    /// Request timeout in seconds, 1..=600 here and
    /// [`ai::TIMEOUT_MIN_SECS`]..=[`ai::TIMEOUT_MAX_SECS`] in
    /// [`ai::check`]. Default [`AI_TIMEOUT_DEFAULT_SECS`].
    pub timeout_sec: u32,
    /// Retries, 0..=10 here and 0..=[`ai::RETRIES_MAX`] in [`ai::check`].
    /// Default 2.
    pub retries: u32,
    /// The `language` line, as written; `en` ([`Language::En`]) when
    /// the file has none. Read as any string here; [`ai::language`] maps
    /// it to a [`Language`] by the closed list, and [`ai::check`] refuses
    /// any other value.
    pub language: String,
    /// The `language_name` line, as written, if the file has one. Only
    /// with `language = "other"`; [`ai::check`] holds its rules.
    pub language_name: Option<String>,
}

/// The language of the text that people read: the setup dialogue and the
/// explanation the model writes. A closed list; the order is the order of
/// the setup's language menu, 1 to 8.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Language {
    /// English, `en`. The default.
    #[default]
    En,
    /// Chinese, `zh` (Simplified Chinese).
    Zh,
    /// French, `fr`.
    Fr,
    /// German, `de`.
    De,
    /// Spanish, `es`.
    Es,
    /// Japanese, `ja`.
    Ja,
    /// Korean, `ko`.
    Ko,
    /// Another language, `other`, named by `ai.language_name`.
    Other,
}

impl Language {
    /// Every value, in the order of the setup's language menu.
    pub const ALL: [Language; 8] = [
        Language::En,
        Language::Zh,
        Language::Fr,
        Language::De,
        Language::Es,
        Language::Ja,
        Language::Ko,
        Language::Other,
    ];

    /// The value as written in `ai.language`.
    pub const fn tag(self) -> &'static str {
        match self {
            Language::En => "en",
            Language::Zh => "zh",
            Language::Fr => "fr",
            Language::De => "de",
            Language::Es => "es",
            Language::Ja => "ja",
            Language::Ko => "ko",
            Language::Other => "other",
        }
    }

    /// The value written as `tag`, compared byte for byte: no other case,
    /// no spaces, no aliases.
    pub fn from_tag(tag: &str) -> Option<Language> {
        Language::ALL.into_iter().find(|l| l.tag() == tag)
    }
}

/// The `[scan]` table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scan {
    /// Directories scanned for programs. `*` may stand for one whole path
    /// component. Defaults to a built-in list of program directories.
    pub paths: Vec<String>,
}

/// Default of [`Ai::timeout_sec`]: how long sending a request to the
/// model and reading its answer may take, in seconds. A model writing a
/// whole plan answer can take minutes; 30 was too short for real models.
/// The one source of the default: the planner, what setup writes for a
/// file with no value, and `pezate.toml.example` (checked by a test).
pub const AI_TIMEOUT_DEFAULT_SECS: u32 = 180;

/// Default of [`Notify::timeout_sec`].
pub const NOTIFY_TIMEOUT_DEFAULT_SECS: u32 = 10;
/// Longest [`Notify::timeout_sec`].
pub const NOTIFY_TIMEOUT_MAX_SECS: u32 = 60;
/// Default of [`Notify::retries`].
pub const NOTIFY_RETRIES_DEFAULT: u32 = 3;
/// Most [`Notify::retries`].
pub const NOTIFY_RETRIES_MAX: u32 = 5;
/// Default of [`Notify::max_per_hour`].
pub const NOTIFY_MAX_PER_HOUR_DEFAULT: u32 = 30;
/// Largest [`Notify::max_per_hour`].
pub const NOTIFY_MAX_PER_HOUR_MAX: u32 = 600;

/// The body format of the webhook.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NotifyFormat {
    /// The `pezate-notify/1` payload, signed. The default.
    #[default]
    Pezate,
    /// A Slack incoming-webhook message made from the same fixed fields.
    Slack,
}

/// Identifiers a webhook payload may carry besides codes (off by default,
/// each capped at
/// [`webhook::MAX_INCLUDED`]). The executor adds the plan's package names
/// or CVE ids to each payload about a plan, and the notifier's webhook
/// sends only the lists this setting names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NotifyInclude {
    /// Package names (`packages`).
    Packages,
    /// CVE ids (`cves`).
    Cves,
}

/// The `[notify]` table.
///
/// `pezate.toml` is `root:root 0644` and never holds a secret: the
/// executor, the planner and the notifier each read it as their own user.
/// Each secret lives in its own file, `root:<the component's group> 0640`.
/// The webhook's URL and key are read from [`Notify::webhook_url_file`]
/// and [`Notify::webhook_key_file`] (by default in `/etc/pezate/notify.d`,
/// see [`webhook`]); this file holds only where they are.
///
/// The old key `slack_webhook` is still known, but only empty: a Slack
/// webhook URL is itself a secret, so any other value is refused with
/// [`SECRET_IN_CONFIG`]. Use `webhook = true` with `format = "slack"` and
/// the URL in the webhook's URL file instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notify {
    /// Address to notify; empty means none.
    pub email: String,
    /// The executor writes one fixed-form line to the journal for each
    /// notification (`pezate-notify/1`). Default `true`.
    pub journal: bool,
    /// The executor writes each notification to its spool directory for
    /// the local notifier. Default `true`.
    pub spool: bool,
    /// The notifier also sends each notification to the webhook. Default
    /// `false`. When true, `allowed_hosts` must not be empty.
    pub webhook: bool,
    /// The file holding the webhook URL, strictly below `/etc/pezate/`.
    /// Default [`webhook::DEFAULT_URL_FILE`].
    pub webhook_url_file: String,
    /// The file holding the signing key, strictly below `/etc/pezate/`,
    /// not the same as `webhook_url_file`. Default
    /// [`webhook::DEFAULT_KEY_FILE`].
    pub webhook_key_file: String,
    /// Hosts the webhook URL may name, compared exactly (ASCII case does
    /// not matter; no wildcards), at most [`webhook::MAX_ALLOWED_HOSTS`],
    /// no duplicates. An IP literal is accepted only with
    /// `allow_private` and only when it is a private address.
    pub allowed_hosts: Vec<webhook::Host>,
    /// Whether the webhook may reach private addresses (10/8, 172.16/12,
    /// 192.168/16, 100.64/10, fc00::/7). Default `false`. Loopback,
    /// link-local and metadata addresses are refused even then.
    pub allow_private: bool,
    /// Timeout of one delivery, in seconds, 1 to
    /// [`NOTIFY_TIMEOUT_MAX_SECS`]. Default [`NOTIFY_TIMEOUT_DEFAULT_SECS`].
    pub timeout_sec: u32,
    /// Retries of a failed delivery, 0 to [`NOTIFY_RETRIES_MAX`]. Default
    /// [`NOTIFY_RETRIES_DEFAULT`].
    pub retries: u32,
    /// Deliveries per hour, at most; 1 to [`NOTIFY_MAX_PER_HOUR_MAX`].
    /// Default [`NOTIFY_MAX_PER_HOUR_DEFAULT`]. The notifier applies it to
    /// every channel, the journal included.
    pub max_per_hour: u32,
    /// The webhook body. Default [`NotifyFormat::Pezate`].
    pub format: NotifyFormat,
    /// Identifiers to add to payloads about a plan (`"packages"`,
    /// `"cves"`), sorted, no duplicates. Empty by default. The journal
    /// lines never carry them.
    pub include: Vec<NotifyInclude>,
}

/// The `[repositories]` table: which apt repositories are official.
///
/// One set, used everywhere pezate asks "is this from the official
/// repositories": the executor's check for locally rebuilt packages (a
/// version found only elsewhere is marked) and, when it exists, the
/// automatic-approval gate. Keeping one set means the two cannot drift.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Repositories {
    /// apt list file name prefixes of the official repositories, as apt
    /// names the files in `/var/lib/apt/lists` (the URI without its scheme,
    /// then `dists/<suite>`, with `/` turned into `_`; for example
    /// `deb.debian.org_debian_dists_bookworm` also covers
    /// `bookworm-updates` and `bookworm-security` of that URI). `None`
    /// (the default) means the sources the OS installed:
    /// `/etc/apt/sources.list` and the `debian.sources` or
    /// `ubuntu.sources` file in `/etc/apt/sources.list.d/`, not other
    /// files there (repositories added later are not official). An empty
    /// list means no repository is official: every upgrade is marked.
    pub official: Option<Vec<String>>,
    /// What the executor does with an upgrade that would replace a
    /// locally built package or overwrite changed package files. Default
    /// [`CustomPackages::Mark`].
    pub custom_packages: CustomPackages,
}

/// `repositories.custom_packages`: what the executor does with an upgrade
/// of a package whose installed version is found only in a configured
/// source that is not official (`custom_package`) or whose installed
/// files differ from what it shipped (`package_files_changed`), including
/// when either could not be measured. A pin by a pattern
/// (`pinned_by_pattern`) is not counted, and neither is an installed
/// version found only in the dpkg status: one that left the lists cannot
/// be told apart between an old official build and a local rebuild.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CustomPackages {
    /// The step is marked and needs the second stage. The default.
    #[default]
    Mark,
    /// The procedure is refused (`custom_package_refused`), when it
    /// arrives, at `show` and at each approval, and just before it runs.
    Refuse,
}

impl CustomPackages {
    /// The configuration's spelling: `mark` or `refuse`.
    pub fn as_str(self) -> &'static str {
        match self {
            CustomPackages::Mark => "mark",
            CustomPackages::Refuse => "refuse",
        }
    }
}

/// The whole, validated configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// `[approval]`.
    pub approval: Approval,
    /// `[allow]`.
    pub allow: Allow,
    /// `[level_b]`.
    pub level_b: LevelB,
    /// `[snapshot]`.
    pub snapshot: Snapshot,
    /// `[rollback]`.
    pub rollback: Rollback,
    /// `[healthcheck]`.
    pub healthcheck: Healthcheck,
    /// `[ai]`.
    pub ai: Ai,
    /// `[scan]`.
    pub scan: Scan,
    /// `[notify]`.
    pub notify: Notify,
    /// `[repositories]`.
    pub repositories: Repositories,
    /// `[host]`.
    pub host: Host,
}

pub use pezate_plan_model::protection_level::{Declaration, ProtectionLevel};

/// The code of a `host.protection_level` that is not exactly one of
/// `"PL0"` to `"PL3"` (another string, another case, spaces, a bare
/// number, another type): [`Host::problem`].
///
/// It never refuses the file: the readers that share this parse (the
/// planner, the notifier, the rollback helper) must not stop on it. The
/// strict path ([`parse_for`]) keeps it as [`Declaration::Invalid`], which
/// the executor treats as `PL2` (it does not apply changes); the
/// protective path ([`parse_dropping_replaced_for`]) drops the key and
/// reports it with the other dropped keys.
pub const BAD_PROTECTION_LEVEL: &str = pezate_plan_model::protection_level::BAD_PROTECTION_LEVEL;

/// The `[host]` table: what the host declares about itself.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Host {
    /// `protection_level`, `"PL0"` to `"PL3"`, the higher the more
    /// important the machine. [`Declaration::NotDeclared`] (the default)
    /// when the file has no such line, [`Declaration::Invalid`] when its
    /// value is not one of the four names. Both are treated as `PL2`.
    /// pezate applies procedures only on hosts declared `PL0` or `PL1`;
    /// this is a usage fence (root can rewrite the line), not a security
    /// boundary.
    pub protection_level: Declaration,
}

impl Host {
    /// [`BAD_PROTECTION_LEVEL`] at `host.protection_level` when the value
    /// was not one of the four names, for a checking tool to report.
    pub fn problem(&self) -> Option<Error> {
        (self.protection_level == Declaration::Invalid)
            .then(|| Error::at(BAD_PROTECTION_LEVEL, "host.protection_level"))
    }
}

/// Parse and validate the configuration of a Debian-family host.
///
/// Same as [`parse_for`] with [`Format::Deb`].
pub fn parse(bytes: &[u8]) -> Result<Config, Error> {
    parse_for(bytes, Format::Deb)
}

/// Parse and validate the configuration; package names are checked by the
/// rules of `format`.
///
/// A key of [`REPLACED_KEYS`] is refused as [`REPLACED_KEY`], whatever its
/// value. A setting of [`NOT_SUPPORTED_SETTINGS`] is refused as
/// [`NOT_SUPPORTED`].
pub fn parse_for(bytes: &[u8], format: Format) -> Result<Config, Error> {
    let text = check_raw(bytes)?;
    parse_text(text, format)
}

/// [`parse_for`] after the byte checks: the one reading path.
fn parse_text(text: &str, format: Format) -> Result<Config, Error> {
    // First as a plain table, to check the shape; then into the structs.
    // Both parses read the same text with the same parser.
    let table: toml::Table = toml::from_str(text).map_err(|_| Error::new("bad_toml"))?;
    if let Some(table_name) = renamed_in(&table).first() {
        return Err(Error::at(CONFIG_SECTION_RENAMED, table_name));
    }
    if let Some(field) = replaced_in(&table).first() {
        return Err(Error::at(REPLACED_KEY, field));
    }
    if let Some(field) = not_supported_in(&table).first() {
        return Err(Error::at(NOT_SUPPORTED, field));
    }
    check_shape(&table)?;
    let doc: raw::Doc = toml::from_str(text).map_err(|_| Error::new("bad_toml"))?;
    validate::validate(doc, format)
}

/// [`parse_dropping_replaced_for`] with [`Format::Deb`].
pub fn parse_dropping_replaced(bytes: &[u8]) -> Result<(Config, Vec<&'static str>), Error> {
    parse_dropping_replaced_for(bytes, Format::Deb)
}

/// Like [`parse_for`], but a key of [`REPLACED_KEYS`] is dropped, whatever
/// its value, instead of refused, and so is a setting of
/// [`NOT_SUPPORTED_SETTINGS`]. Returns the configuration and the keys
/// dropped, as `table.key` (a renamed table by its old name alone, such
/// as `l3`): first those of [`RENAMED_SECTIONS`], then those of
/// [`REPLACED_KEYS`], then those
/// of [`NOT_SUPPORTED_SETTINGS`], each in the order of its list, then
/// `host` or `host.protection_level` (see below). [`dropped_reason`] says
/// why each one was dropped.
///
/// Only for the protective components (the root rollback helper, the
/// notifier): a key that means nothing any more, or an approval setting
/// they never use, must not stop a rollback or a notification. Each
/// caller records the keys it dropped. Every changing component uses
/// [`parse`] or [`parse_for`], so the operator learns to delete the line.
/// A dropped key is never read as its replacement, and a dropped
/// `approval.mode` leaves the default, `manual`.
///
/// The reading is [`parse_for`]'s own: the bytes get the same checks, the
/// text is read as a plain table, the dropped keys are removed from that
/// table, the table is written back to TOML text, and that text is read by
/// the same path as [`parse_for`] (shape, structs, every typed check). So
/// every other key reads exactly as it would in a file without the
/// dropped lines, and every other problem is the same error.
///
/// Of the `[host]` table, which these components never use, the whole
/// table is dropped (returned last as `host`) when it holds an unknown key
/// or is not a table; otherwise a `host.protection_level` that is not a
/// level ([`BAD_PROTECTION_LEVEL`]) is dropped and returned last.
pub fn parse_dropping_replaced_for(
    bytes: &[u8],
    format: Format,
) -> Result<(Config, Vec<&'static str>), Error> {
    let text = check_raw(bytes)?;
    let mut table: toml::Table = toml::from_str(text).map_err(|_| Error::new("bad_toml"))?;
    let mut found = renamed_in(&table);
    found.extend(replaced_in(&table));
    found.extend(not_supported_in(&table));
    found.extend(host_dropped_in(&table));
    if found.is_empty() {
        return Ok((parse_text(text, format)?, found));
    }
    for field in &found {
        match field.split_once('.') {
            Some((t, key)) => {
                if let Some(toml::Value::Table(t)) = table.get_mut(t) {
                    t.remove(key);
                }
            }
            // A whole table (`host`).
            None => {
                table.remove(*field);
            }
        }
    }
    // The shape first, as `parse_text` does, so that only a table of the
    // accepted shape is written back.
    check_shape(&table)?;
    let without = toml::to_string(&table).map_err(|_| Error::new("bad_toml"))?;
    Ok((parse_text(&without, format)?, found))
}

/// Why [`parse_dropping_replaced_for`] dropped `field`, one of the keys it
/// returns: the code the strict path ([`parse_for`]) gives that key.
///
/// - [`CONFIG_SECTION_RENAMED`] for a table of [`RENAMED_SECTIONS`]
///   (dropped whole, nothing in it read);
/// - [`REPLACED_KEY`] for a key of [`REPLACED_KEYS`] (another key
///   replaced it);
/// - [`NOT_SUPPORTED`] for a setting of [`NOT_SUPPORTED_SETTINGS`];
/// - [`BAD_PROTECTION_LEVEL`] for `host.protection_level`;
/// - `bad_toml` for `host`, the whole table (an unknown key in it, or not
///   a table).
///
/// Only a key of the first kind was replaced by another key; the
/// protective components name the others by this reason, never as
/// replaced. Any other `field` (never returned) also gives `bad_toml`.
pub fn dropped_reason(field: &str) -> &'static str {
    if RENAMED_SECTIONS.iter().any(|(t, _)| *t == field) {
        CONFIG_SECTION_RENAMED
    } else if REPLACED_KEYS.iter().any(|(f, _)| *f == field) {
        REPLACED_KEY
    } else if NOT_SUPPORTED_SETTINGS.iter().any(|s| s.field == field) {
        NOT_SUPPORTED
    } else if field == "host.protection_level" {
        BAD_PROTECTION_LEVEL
    } else {
        "bad_toml"
    }
}

/// The renamed tables ([`RENAMED_SECTIONS`]) that `doc` has, by their old
/// name, whatever they hold.
fn renamed_in(doc: &toml::Table) -> Vec<&'static str> {
    RENAMED_SECTIONS
        .iter()
        .filter(|(t, _)| doc.contains_key(*t))
        .map(|(t, _)| *t)
        .collect()
}

/// What the protective components drop of the `[host]` table, which they
/// never use:
///
/// - `host`, the whole table, when it is not a table or holds any key
///   other than `protection_level` (a typo such as `protection`): the
///   strict path refuses that file as `bad_toml`, and a rollback or a
///   notification must not stop on it;
/// - otherwise `host.protection_level` when its value is not one of the
///   four names, of any type or shape ([`BAD_PROTECTION_LEVEL`]);
/// - otherwise nothing.
fn host_dropped_in(doc: &toml::Table) -> Vec<&'static str> {
    let Some(host) = doc.get("host") else {
        return Vec::new();
    };
    let toml::Value::Table(t) = host else {
        return vec!["host"];
    };
    if t.keys().any(|k| k != "protection_level") {
        return vec!["host"];
    }
    match t.get("protection_level") {
        Some(v) if validate::protection_level(Some(v)) == Declaration::Invalid => {
            vec!["host.protection_level"]
        }
        _ => Vec::new(),
    }
}

/// The keys of [`REPLACED_KEYS`] present in `doc`, with any value.
///
/// Checked before [`check_shape`] and the struct parse, so the key gets
/// [`REPLACED_KEY`] even when its value has the wrong type or shape.
fn replaced_in(doc: &toml::Table) -> Vec<&'static str> {
    REPLACED_KEYS
        .iter()
        .map(|(field, _)| *field)
        .filter(|field| {
            field.split_once('.').is_some_and(|(table, key)| {
                matches!(doc.get(table), Some(toml::Value::Table(t)) if t.contains_key(key))
            })
        })
        .collect()
}

/// The settings of [`NOT_SUPPORTED_SETTINGS`] present in `doc`: the key
/// with any value, or, for a setting with a `value`, the key with exactly
/// that string.
///
/// Checked before [`check_shape`] and the struct parse, like
/// [`replaced_in`].
fn not_supported_in(doc: &toml::Table) -> Vec<&'static str> {
    NOT_SUPPORTED_SETTINGS
        .iter()
        .filter(|s| {
            s.field.split_once('.').is_some_and(|(table, key)| {
                let Some(toml::Value::Table(t)) = doc.get(table) else {
                    return false;
                };
                match (t.get(key), s.value) {
                    (None, _) => false,
                    (Some(_), None) => true,
                    (Some(v), Some(want)) => v.as_str() == Some(want),
                }
            })
        })
        .map(|s| s.field)
        .collect()
}

/// Every top-level value must be a table, and no value inside those tables
/// may be a table or hold one.
///
/// serde would otherwise accept other spellings that TOML users do not
/// expect: a struct written as an array (`allow = []`, filled by position)
/// or an enum written as a table (`mode = { manual = {} }`).
fn check_shape(doc: &toml::Table) -> Result<(), Error> {
    fn holds_table(v: &toml::Value) -> bool {
        match v {
            toml::Value::Table(_) => true,
            toml::Value::Array(a) => a.iter().any(holds_table),
            _ => false,
        }
    }
    for value in doc.values() {
        let toml::Value::Table(t) = value else {
            return Err(Error::new("bad_toml"));
        };
        if t.values().any(holds_table) {
            return Err(Error::new("bad_toml"));
        }
    }
    Ok(())
}

/// Checks on the bytes before any TOML parsing.
fn check_raw(bytes: &[u8]) -> Result<&str, Error> {
    if bytes.len() > MAX_BYTES {
        return Err(Error::new("too_large"));
    }
    if bytes.starts_with(&[0xef, 0xbb, 0xbf]) {
        return Err(Error::new("bom"));
    }
    if bytes.contains(&0) {
        return Err(Error::new("nul"));
    }
    std::str::from_utf8(bytes).map_err(|_| Error::new("not_utf8"))
}

#[cfg(test)]
mod ai_tests;
#[cfg(test)]
mod backend_tests;
#[cfg(test)]
mod example_tests;
#[cfg(test)]
mod fixed_tests;
#[cfg(test)]
mod host_tests;
#[cfg(test)]
mod renamed_tests;
#[cfg(test)]
mod secret_key_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod unsupported_tests;

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The file as written, before validation.
//!
//! Every struct refuses unknown keys and fills missing keys with the safe
//! default. Integers are read as `i64` so that out-of-range values get a
//! precise error code from validation rather than a generic TOML error.

use serde::Deserialize;

use crate::{
    AiProvider, CustomPackages, Mode, NotifyFormat, RollbackMode, SecondSigner, SnapshotBackend,
};

pub(crate) const DEFAULT_SIGNERS: &str = "/etc/pezate/signers.d/";
pub(crate) const DEFAULT_SOURCES: &str = "/etc/pezate/sources.d/";
pub(crate) const DEFAULT_SCAN: &[&str] = &[
    "/bin",
    "/sbin",
    "/usr/bin",
    "/usr/sbin",
    "/usr/local/bin",
    "/usr/local/sbin",
    "/home/*/bin",
    "/opt",
];

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub(crate) struct Doc {
    pub approval: Approval,
    pub allow: Allow,
    pub level_b: LevelB,
    pub snapshot: Snapshot,
    pub rollback: Rollback,
    pub healthcheck: Healthcheck,
    pub ai: Ai,
    pub scan: Scan,
    pub notify: Notify,
    pub repositories: Repositories,
    pub host: Host,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub(crate) struct Approval {
    pub mode: Mode,
    pub signers: String,
    pub second_signer: SecondSigner,
}

impl Default for Approval {
    fn default() -> Self {
        Approval {
            mode: Mode::Manual,
            signers: DEFAULT_SIGNERS.to_string(),
            second_signer: SecondSigner::Same,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub(crate) struct Allow {
    pub packages: Vec<String>,
    pub packages_all_security: bool,
    pub units: Vec<String>,
    pub file_paths: Vec<String>,
    pub sshd_options: Vec<String>,
    pub sysctl_keys: Vec<String>,
    pub modules_block: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub(crate) struct LevelB {
    pub enabled: bool,
    pub sources: String,
}

impl Default for LevelB {
    fn default() -> Self {
        LevelB {
            // The setting defaults to on; this version never runs Level-B
            // steps whatever it says (see `LevelB::enabled`).
            enabled: true,
            sources: DEFAULT_SOURCES.to_string(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub(crate) struct Snapshot {
    pub backend: SnapshotBackend,
    pub config: String,
    pub retain_days: i64,
}

impl Default for Snapshot {
    fn default() -> Self {
        Snapshot {
            backend: SnapshotBackend::Snapper,
            config: "root".to_string(),
            retain_days: 7,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub(crate) struct Rollback {
    pub mode: RollbackMode,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub(crate) struct Healthcheck {
    /// An integer or a string; validation reads it.
    pub second_check_after: toml::Value,
    pub profiles: Vec<String>,
    pub net_profiles: Vec<String>,
    /// An integer or a string; validation reads it.
    pub settle: toml::Value,
    pub ignore_ports: Vec<i64>,
    pub ignore_units: Vec<String>,
}

impl Default for Healthcheck {
    fn default() -> Self {
        Healthcheck {
            second_check_after: toml::Value::Integer(crate::SECOND_CHECK_DEFAULT_SECS as i64),
            profiles: Vec::new(),
            net_profiles: Vec::new(),
            settle: toml::Value::Integer(crate::SETTLE_DEFAULT_SECS as i64),
            ignore_ports: Vec::new(),
            ignore_units: Vec::new(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub(crate) struct Ai {
    pub provider: Option<AiProvider>,
    pub endpoint: Option<String>,
    pub model: String,
    pub auditor_model: String,
    pub ca_file: Option<String>,
    pub timeout_sec: i64,
    pub retries: i64,
    pub language: String,
    pub language_name: Option<String>,
}

impl Default for Ai {
    fn default() -> Self {
        Ai {
            provider: None,
            endpoint: None,
            model: String::new(),
            auditor_model: String::new(),
            ca_file: None,
            timeout_sec: i64::from(crate::AI_TIMEOUT_DEFAULT_SECS),
            retries: 2,
            language: crate::Language::En.tag().to_string(),
            language_name: None,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub(crate) struct Scan {
    pub paths: Vec<String>,
}

impl Default for Scan {
    fn default() -> Self {
        Scan {
            paths: DEFAULT_SCAN.iter().map(|s| s.to_string()).collect(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub(crate) struct Notify {
    pub slack_webhook: String,
    pub email: String,
    pub journal: bool,
    pub spool: bool,
    pub webhook: bool,
    pub webhook_url_file: String,
    pub webhook_key_file: String,
    pub allowed_hosts: Vec<String>,
    pub allow_private: bool,
    pub timeout_sec: i64,
    pub retries: i64,
    pub max_per_hour: i64,
    pub format: NotifyFormat,
    pub include: Vec<String>,
}

impl Default for Notify {
    fn default() -> Self {
        Notify {
            slack_webhook: String::new(),
            email: String::new(),
            // Both stay on the host: the journal line holds only checked
            // codes and numbers, and the spool is read by the local
            // notifier alone.
            journal: true,
            spool: true,
            // Off by default: the webhook is the only way out of the host.
            webhook: false,
            webhook_url_file: crate::webhook::DEFAULT_URL_FILE.to_string(),
            webhook_key_file: crate::webhook::DEFAULT_KEY_FILE.to_string(),
            allowed_hosts: Vec::new(),
            allow_private: false,
            timeout_sec: i64::from(crate::NOTIFY_TIMEOUT_DEFAULT_SECS),
            retries: i64::from(crate::NOTIFY_RETRIES_DEFAULT),
            max_per_hour: i64::from(crate::NOTIFY_MAX_PER_HOUR_DEFAULT),
            format: NotifyFormat::Pezate,
            include: Vec::new(),
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub(crate) struct Repositories {
    pub official: Option<Vec<String>>,
    pub custom_packages: CustomPackages,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub(crate) struct Host {
    /// Any value; validation reads it, so that a wrong type gets the same
    /// code as a wrong name.
    pub protection_level: Option<toml::Value>,
}

/// Every table and key the reader accepts, in file order, for the tests
/// of `pezate.toml.example`: the tables, and the keys of each table in
/// the same order.
///
/// Each struct is destructured without `..`, so adding a field to any
/// struct above fails to compile until it is added here too, and then the
/// example test fails until the key is documented in the example.
#[cfg(test)]
pub(crate) fn keys() -> (Vec<&'static str>, Vec<Vec<&'static str>>) {
    macro_rules! fields {
        ($t:ident { $($f:ident),* $(,)? }) => {{
            let $t { $($f: _),* } = $t::default();
            vec![$(stringify!($f)),*]
        }};
    }
    let tables = fields!(Doc {
        approval,
        allow,
        level_b,
        snapshot,
        rollback,
        healthcheck,
        ai,
        scan,
        notify,
        repositories,
        host,
    });
    let keys = vec![
        fields!(Approval {
            mode,
            signers,
            second_signer,
        }),
        fields!(Allow {
            packages,
            packages_all_security,
            units,
            file_paths,
            sshd_options,
            sysctl_keys,
            modules_block,
        }),
        fields!(LevelB { enabled, sources }),
        fields!(Snapshot {
            backend,
            config,
            retain_days,
        }),
        fields!(Rollback { mode }),
        fields!(Healthcheck {
            second_check_after,
            profiles,
            net_profiles,
            settle,
            ignore_ports,
            ignore_units,
        }),
        fields!(Ai {
            provider,
            endpoint,
            model,
            auditor_model,
            ca_file,
            timeout_sec,
            retries,
            language,
            language_name,
        }),
        fields!(Scan { paths }),
        fields!(Notify {
            slack_webhook,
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
            format,
            include,
        }),
        fields!(Repositories {
            official,
            custom_packages,
        }),
        fields!(Host { protection_level }),
    ];
    (tables, keys)
}

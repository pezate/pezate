// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The notifier's settings: `[notify]` of `/etc/pezate/pezate.toml` and,
//! when `webhook = true`, the webhook's secret files.
//!
//! Read once at the start of each run ([`load`]):
//!
//! 1. `pezate.toml` with [`pezate_config::secret_file::read_in`] and
//!    [`secret_file::Rule::Plain`] (no link, root-owned, not writable by
//!    group or others), then [`pezate_config::parse`], the executor's own
//!    validation. The notifier runs as `pezate-notify`, in no other group,
//!    so the file must be readable by others (root:root 0644, as the
//!    package installs it). That is why it holds no secret: the webhook's
//!    URL and key are in their own files, `root:pezate-notify` 0640;
//! 2. with `webhook = true`, those two files with
//!    [`pezate_config::secret_file::load_webhook`]: the gid of
//!    `pezate-notify` is looked up in `/etc/group`, and each file must be
//!    root's, of that group, mode 0640 or stricter, no link, size capped;
//!    the URL must pass the SSRF rules and the key must be long enough.
//!
//! A key that another key replaced ([`pezate_config::REPLACED_KEYS`],
//! such as `snapshot.allow_without_snapshot`) is dropped, not refused
//! ([`pezate_config::parse_dropping_replaced`], which reads the rest of
//! the file exactly as [`pezate_config::parse`] does): it means nothing
//! any more and must not turn notifications off. So is an approval
//! setting this version does not support
//! ([`pezate_config::NOT_SUPPORTED_SETTINGS`]), which the notifier never
//! uses, and a `[host]` table it cannot read. Each one is kept in
//! [`Loaded::dropped_keys`] and logged by the run: a replaced key as
//! `notify_config_replaced_key`, any other as `notify_config_dropped_key`
//! with its reason; every other setting is used.
//!
//! Nothing here stops the run: whatever is wrong is kept as an
//! [`Invalid`] and logged by the run (`notify_config_invalid`), and the
//! journal keeps working:
//!
//! - an unreadable or refused `pezate.toml`: the defaults (webhook off,
//!   [`crate::limit::MAX_PER_HOUR`]); code `config_unreadable` with the
//!   reader's code as `reason`, or the validation's code and field;
//! - a bad webhook setup: the webhook stays off, every other setting
//!   (`max_per_hour`) is used; the code and the field of the file.

use std::path::Path;

use pezate_config::secret_file::{self, Rule};
use pezate_config::webhook::{Webhook, NOTIFY_GROUP};
use pezate_config::{NotifyFormat, NotifyInclude};

use crate::limit::MAX_PER_HOUR;

/// Where the configuration is, as configured paths name it.
pub const CONFIG_PATH: &str = "/etc/pezate/pezate.toml";

/// Why the settings could not be used as written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Invalid {
    /// Stable code: `config_unreadable`, a code of
    /// [`pezate_config::Error`], or a code of the secret files'
    /// checks.
    pub code: &'static str,
    /// The field it is about, if known (for the secret files,
    /// `notify.webhook_url_file` or `notify.webhook_key_file`).
    pub field: Option<&'static str>,
    /// For `config_unreadable`: the reader's code.
    pub reason: Option<&'static str>,
}

/// The webhook's settings: the checked destination and key, and the
/// `[notify]` values the channel uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebhookSettings {
    /// The checked URL and key.
    pub webhook: Webhook,
    /// `notify.allow_private`, for the check of every resolved address.
    pub allow_private: bool,
    /// `notify.timeout_sec`: the whole of one delivery.
    pub timeout_sec: u32,
    /// `notify.retries`: later attempts of a failed delivery.
    pub retries: u32,
    /// `notify.format`.
    pub format: NotifyFormat,
    /// `notify.include`: the lists of a payload's `included` the webhook
    /// may send; any other is dropped from the body.
    pub include: Vec<NotifyInclude>,
}

/// The settings of one run.
#[derive(Debug, Clone)]
pub struct Loaded {
    /// Deliveries per hour, at most.
    pub max_per_hour: usize,
    /// The checked webhook, when it is on and its files are good.
    pub webhook: Option<WebhookSettings>,
    /// What was wrong, if anything.
    pub invalid: Option<Invalid>,
    /// Keys found in `pezate.toml` and dropped, as `table.key` (or `host`):
    /// those of [`pezate_config::REPLACED_KEYS`], the settings of
    /// [`pezate_config::NOT_SUPPORTED_SETTINGS`] and the `[host]` drops
    /// (see [`pezate_config::parse_dropping_replaced`] and
    /// [`pezate_config::dropped_reason`]).
    pub dropped_keys: Vec<&'static str>,
}

impl Loaded {
    fn defaults(invalid: Invalid) -> Loaded {
        Loaded {
            max_per_hour: MAX_PER_HOUR,
            webhook: None,
            invalid: Some(invalid),
            dropped_keys: Vec::new(),
        }
    }
}

/// Read the settings. `base` stands for `/etc/pezate` (it is that in
/// production); every directory below it and the files must belong to
/// `owner` (root in production). `group_file` is `/etc/group`.
pub fn load(base: &str, owner: u32, group_file: &Path) -> Loaded {
    let bytes = match secret_file::read_in(
        base,
        CONFIG_PATH,
        owner,
        Rule::Plain,
        pezate_config::MAX_BYTES as u64,
    ) {
        Ok(b) => b,
        Err(reason) => {
            return Loaded::defaults(Invalid {
                code: "config_unreadable",
                field: None,
                reason: Some(reason),
            })
        }
    };
    let (cfg, dropped_keys) = match pezate_config::parse_dropping_replaced(&bytes) {
        Ok(c) => c,
        Err(e) => {
            return Loaded::defaults(Invalid {
                code: e.code,
                field: e.field,
                reason: None,
            })
        }
    };
    let n = &cfg.notify;
    let max_per_hour = usize::try_from(n.max_per_hour).unwrap_or(MAX_PER_HOUR);
    if !n.webhook {
        return Loaded {
            max_per_hour,
            webhook: None,
            invalid: None,
            dropped_keys,
        };
    }
    let gid = secret_file::group_gid(group_file, NOTIFY_GROUP);
    match secret_file::load_webhook(n, base, owner, gid) {
        Ok(w) => Loaded {
            max_per_hour,
            webhook: Some(WebhookSettings {
                webhook: w,
                allow_private: n.allow_private,
                timeout_sec: n.timeout_sec,
                retries: n.retries,
                format: n.format,
                include: n.include.clone(),
            }),
            invalid: None,
            dropped_keys,
        },
        Err(e) => Loaded {
            max_per_hour,
            webhook: None,
            invalid: Some(Invalid {
                code: e.code,
                field: e.field,
                reason: None,
            }),
            dropped_keys,
        },
    }
}

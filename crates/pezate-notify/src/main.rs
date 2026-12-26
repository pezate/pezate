// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `pezate-notify`: one run of the notifier (see [`pezate_notify`]).
//!
//! Every path comes from an argument `--name value` or, when absent, from
//! the environment variable `PEZATE_NOTIFY_<NAME>` (upper case, `-` as
//! `_`), or else the default below. The network is used only by the
//! webhook ([`pezate_notify::webhook`]); no proxy variable is read.
//!
//! | name | default |
//! |---|---|
//! | `spool-dir` | `/run/pezate-exec/notify` (owned by `pezate-exec`) |
//! | `audit-log` | `/var/lib/pezate-notify/audit.jsonl` |
//! | `audit-genesis` | `/var/lib/pezate-notify/audit.genesis` |
//! | `cursor` | `/var/lib/pezate-notify/cursor.json` |
//! | `collect-status` | `/var/lib/pezate-collect/status/collect-status.json` (owned by `pezate-collect`) |
//! | `plan-status` | `/var/lib/pezate/status/plan-status.json` (owned by `pezate`) |
//! | `host-id` | `/run/pezate-exec/host_id` (published by the executor, owned by `pezate-exec`) |
//! | `passwd` | `/etc/passwd` (where the three uids are looked up) |
//! | `group` | `/etc/group` (where the gid of `pezate-notify` is looked up) |
//! | `config-dir` | `/etc/pezate` (holds `pezate.toml` and the webhook's files; root's) |
//! | `status-dir` | `/run/pezate-notify-status` (where `notify-status.json` is written for `pezate status`) |
//! | `now` | the clock; `YYYY-MM-DDTHH:MM:SSZ` |
//!
//! The settings (`[notify]` of `pezate.toml` and the webhook's secret
//! files) are read at the start ([`pezate_notify::config`]); whatever is
//! wrong with them is logged as `notify_config_invalid` and the journal
//! keeps working. A key that another key replaced is dropped and logged
//! as `notify_config_replaced_key`; a setting dropped for another reason
//! (such as `not_supported`) as `notify_config_dropped_key`. With a good webhook setup the webhook channel is added
//! (if its TLS client cannot be set up, `notify_config_invalid` with
//! `webhook_tls_setup` and the journal goes on alone).
//!
//! At the end of every run, also one that failed, the notifier writes its
//! status file for `pezate status` ([`pezate_notify::status`]): whether
//! the settings could not be used, with only a listed code and field. If
//! it cannot be written, one fixed line goes to standard error and
//! nothing else changes.
//!
//! Exit status: 0 the run went through (refused files and failed
//! deliveries are in the audit log), 1 bad setup, an audit log that cannot
//! be opened or written, or a cursor that cannot be written.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use pezate_notify::channel::{Channel, Journal};
use pezate_notify::run::{run_channels, Settings};
use pezate_notify::webhook::Webhook;
use pezate_plan_model::collect_status::{passwd_uid, COLLECTOR_USER};
use pezate_plan_model::plan_status::{PLANNER_USER, PLAN_STATUS_DIR, PLAN_STATUS_FILE};

/// The executor's user, who alone may own the spool and the host id file.
const EXEC_USER: &str = pezate_plan_model::host_id::EXEC_USER;

struct Args(Vec<(String, String)>);

impl Args {
    fn parse() -> Result<Self, String> {
        let mut out = Vec::new();
        let mut it = std::env::args().skip(1);
        while let Some(k) = it.next() {
            let name = k
                .strip_prefix("--")
                .ok_or_else(|| "arguments are --name value".to_string())?;
            let v = it.next().ok_or_else(|| format!("--{name} needs a value"))?;
            out.push((name.to_string(), v));
        }
        Ok(Args(out))
    }

    fn get(&self, name: &str) -> Option<String> {
        if let Some((_, v)) = self.0.iter().rev().find(|(k, _)| k == name) {
            return Some(v.clone());
        }
        let env = format!(
            "PEZATE_NOTIFY_{}",
            name.to_ascii_uppercase().replace('-', "_")
        );
        std::env::var(env).ok()
    }

    fn path(&self, name: &str, default: &str) -> PathBuf {
        PathBuf::from(self.get(name).unwrap_or_else(|| default.to_string()))
    }
}

fn main_run() -> Result<(), String> {
    let args = Args::parse()?;
    let now = match args.get("now") {
        Some(s) => pezate_notify::clock::parse(&s).ok_or("--now must be YYYY-MM-DDTHH:MM:SSZ")?,
        None => std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| "clock before 1970")?
            .as_secs()
            .try_into()
            .map_err(|_| "clock out of range")?,
    };
    let own_uid = fs::metadata("/proc/self")
        .map_err(|_| "cannot read /proc/self")?
        .uid();
    let passwd = args.path("passwd", "/etc/passwd");
    let journal = std::env::var_os("JOURNAL_STREAM").is_some();
    let config_dir = args
        .get("config-dir")
        .unwrap_or_else(|| pezate_config::secret_file::BASE.to_string());
    let loaded = pezate_notify::config::load(
        &config_dir,
        0,
        &args.path("group", pezate_config::secret_file::GROUP_FILE),
    );
    let mut config_invalid = loaded.invalid;
    let mut webhook = match loaded.webhook.map(Webhook::new) {
        Some(Ok(w)) => Some(w),
        Some(Err(code)) => {
            config_invalid = Some(pezate_notify::config::Invalid {
                code,
                field: None,
                reason: None,
            });
            None
        }
        None => None,
    };
    let settings = Settings {
        spool_dir: args.path("spool-dir", "/run/pezate-exec/notify"),
        exec_uid: passwd_uid(Path::new(&passwd), EXEC_USER),
        audit_log: args.path("audit-log", "/var/lib/pezate-notify/audit.jsonl"),
        audit_genesis: args.path("audit-genesis", "/var/lib/pezate-notify/audit.genesis"),
        cursor: args.path("cursor", "/var/lib/pezate-notify/cursor.json"),
        own_uid,
        collect_status: args.path(
            "collect-status",
            "/var/lib/pezate-collect/status/collect-status.json",
        ),
        collect_uid: passwd_uid(Path::new(&passwd), COLLECTOR_USER),
        plan_status: args.path(
            "plan-status",
            &format!("{PLAN_STATUS_DIR}/{PLAN_STATUS_FILE}"),
        ),
        plan_uid: passwd_uid(Path::new(&passwd), PLANNER_USER),
        host_id_file: args.path("host-id", pezate_plan_model::host_id::HOST_ID_FILE),
        max_per_hour: loaded.max_per_hour,
        config_invalid,
        config_dropped_keys: loaded.dropped_keys,
        // After the settings were read, the only files opened through
        // pezate-safe-open.
        openat2_fallback: pezate_safe_open::fallback_used(),
        journal,
    };
    let mut journal_channel = Journal::new(std::io::stderr(), journal);
    let mut channels: Vec<&mut dyn Channel> = vec![&mut journal_channel];
    if let Some(w) = webhook.as_mut() {
        channels.push(w);
    }
    let r = run_channels(&settings, now, &mut channels);
    // Whatever the run did; a failure to write changes nothing.
    pezate_notify::status::write_or_log(
        &args.path("status-dir", pezate_notify::status::NOTIFY_STATUS_DIR),
        now,
        settings.config_invalid.as_ref(),
        &mut std::io::stderr(),
    );
    let r = r?;
    if !journal {
        eprintln!(
            "pezate-notify: sent {}, refused {}, lost {}, collapsed {}, over the hourly limit {}, failed {}, to retry {}",
            r.sent.len(),
            r.refused,
            r.lost,
            r.collapsed,
            r.over_limit,
            r.failed,
            r.pending
        );
    }
    Ok(())
}

fn main() -> ExitCode {
    match main_run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("pezate-notify: {msg}");
            ExitCode::from(1)
        }
    }
}

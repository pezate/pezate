// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The machine writer of `pezate.toml`.
//!
//! It writes every setting of [`Config`], in one fixed order (the order
//! of the configuration's tables and keys), with one fixed layout: a
//! header comment, one table per section, lists one entry per line. The
//! same configuration always gives the same bytes. Every string is a
//! TOML basic string in which anything but printable ASCII is escaped,
//! so the output is ASCII only and no value can leave its line.
//! Settings without a value (`ai.endpoint` unset, no
//! `repositories.official`, no declared protection level) are left out,
//! which reads back as the same "not set".
//!
//! Read back with `pezate_config::parse_for`, the output gives a
//! configuration equal to the one written; the merge checks that every
//! time.

use std::fmt::Write as _;

use pezate_config::{
    Ai, AiProvider, Allow, Approval, Config, Declaration, Healthcheck, HealthcheckProfile, Host,
    LevelB, Mode, Notify, NotifyFormat, NotifyInclude, Repositories, Rollback, RollbackMode, Scan,
    SecondSigner, Snapshot,
};

use crate::{codes, Error};

/// The first line of a file written by setup. A second setup run looks
/// for it to tell a file it wrote from one written by hand; it is never
/// used by the validation.
pub const SETUP_HEADER: &str =
    "# Written by pezate setup. See /usr/share/doc/pezate/pezate.toml.example.";

/// Write `config`. Refused only when the configuration holds a value
/// that cannot be written back: an invalid `host.protection_level`
/// (the configuration keeps no trace of what was written there).
pub fn write_toml(config: &Config) -> Result<String, Error> {
    // Every struct is taken apart field by field, with no `..`: a field
    // added to the configuration breaks this build instead of being
    // dropped from the file without a word.
    let Config {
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
    } = config;
    let mut w = Writer(String::new());
    w.0.push_str(SETUP_HEADER);
    w.0.push('\n');

    let Approval {
        mode: approval_mode,
        signers,
        second_signer,
    } = approval;
    w.table("approval");
    w.word("mode", mode(*approval_mode));
    w.string("signers", signers);
    w.word(
        "second_signer",
        match second_signer {
            SecondSigner::Same => "same",
            SecondSigner::Other => "other",
        },
    );

    let Allow {
        packages,
        packages_all_security,
        units,
        file_paths,
        sshd_options,
        sysctl_keys,
        modules_block,
    } = allow;
    w.table("allow");
    w.strings("packages", packages);
    w.boolean("packages_all_security", *packages_all_security);
    w.strings("units", units);
    w.strings("file_paths", file_paths);
    w.strings("sshd_options", sshd_options);
    w.strings("sysctl_keys", sysctl_keys);
    w.strings("modules_block", modules_block);

    let LevelB { enabled, sources } = level_b;
    w.table("level_b");
    w.boolean("enabled", *enabled);
    w.string("sources", sources);

    let Snapshot {
        backend,
        config: snapper_config,
        retain_days,
    } = snapshot;
    w.table("snapshot");
    w.word("backend", backend.as_str());
    w.string("config", snapper_config);
    w.number("retain_days", u64::from(*retain_days));

    let Rollback {
        mode: rollback_mode,
    } = rollback;
    w.table("rollback");
    w.word(
        "mode",
        match rollback_mode {
            RollbackMode::Auto => "auto",
            RollbackMode::Manual => "manual",
        },
    );

    let Healthcheck {
        second_check_after,
        profiles,
        settle,
        ignore_ports,
        ignore_units,
    } = healthcheck;
    w.table("healthcheck");
    w.number("second_check_after", *second_check_after);
    let mut names = Vec::with_capacity(profiles.len());
    let mut net = Vec::new();
    for HealthcheckProfile { name, net: on_net } in profiles {
        names.push(name.clone());
        if *on_net {
            net.push(name.clone());
        }
    }
    w.strings("profiles", &names);
    w.strings("net_profiles", &net);
    w.number("settle", *settle);
    let ports: Vec<u64> = ignore_ports.iter().map(|p| u64::from(*p)).collect();
    w.numbers("ignore_ports", &ports);
    w.strings("ignore_units", ignore_units);

    let Ai {
        provider: ai_provider,
        endpoint,
        model,
        auditor_model,
        ca_file,
        timeout_sec: ai_timeout_sec,
        retries: ai_retries,
        language,
        language_name,
    } = ai;
    w.table("ai");
    if let Some(p) = ai_provider {
        w.word("provider", provider(*p));
    }
    if let Some(e) = endpoint {
        w.string("endpoint", e);
    }
    w.string("model", model);
    w.string("auditor_model", auditor_model);
    if let Some(c) = ca_file {
        w.string("ca_file", c);
    }
    w.number("timeout_sec", u64::from(*ai_timeout_sec));
    w.number("retries", u64::from(*ai_retries));
    // Always written, the default `en` too: the configuration keeps the
    // line as written, so writing it every time reads back exactly.
    w.string("language", language);
    if let Some(n) = language_name {
        w.string("language_name", n);
    }

    let Scan { paths } = scan;
    w.table("scan");
    w.strings("paths", paths);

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
        format,
        include,
    } = notify;
    w.table("notify");
    w.string("email", email);
    w.boolean("journal", *journal);
    w.boolean("spool", *spool);
    w.boolean("webhook", *webhook);
    w.string("webhook_url_file", webhook_url_file);
    w.string("webhook_key_file", webhook_key_file);
    let hosts: Vec<String> = allowed_hosts.iter().map(host_name).collect();
    w.strings("allowed_hosts", &hosts);
    w.boolean("allow_private", *allow_private);
    w.number("timeout_sec", u64::from(*timeout_sec));
    w.number("retries", u64::from(*retries));
    w.number("max_per_hour", u64::from(*max_per_hour));
    w.word(
        "format",
        match format {
            NotifyFormat::Pezate => "pezate",
            NotifyFormat::Slack => "slack",
        },
    );
    let include: Vec<String> = include
        .iter()
        .map(|i| {
            match i {
                NotifyInclude::Packages => "packages",
                NotifyInclude::Cves => "cves",
            }
            .to_string()
        })
        .collect();
    w.strings("include", &include);

    let Repositories {
        official,
        custom_packages,
    } = repositories;
    w.table("repositories");
    if let Some(list) = official {
        w.strings("official", list);
    }
    w.word("custom_packages", custom_packages.as_str());

    let Host { protection_level } = host;
    w.table("host");
    match protection_level {
        Declaration::NotDeclared => {}
        Declaration::Declared(l) => w.string("protection_level", l.as_str()),
        Declaration::Invalid => {
            return Err(Error::at(codes::BASE_NOT_WRITABLE, "host.protection_level"))
        }
    }
    Ok(w.0)
}

fn mode(m: Mode) -> &'static str {
    match m {
        Mode::Manual => "manual",
        Mode::AutoLowRisk => "auto-low-risk",
        Mode::AutoKev => "auto-kev",
    }
}

fn provider(p: AiProvider) -> &'static str {
    match p {
        AiProvider::Internal => "internal",
        AiProvider::Local => "local",
        AiProvider::Anthropic => "anthropic",
        AiProvider::OpenAi => "openai",
    }
}

/// A host as `notify.allowed_hosts` takes it: an IPv6 address without
/// brackets.
fn host_name(h: &pezate_config::webhook::Host) -> String {
    use pezate_config::webhook::Host;
    match h {
        Host::Name(n) => n.clone(),
        Host::V4(a) => a.to_string(),
        Host::V6(a) => a.to_string(),
    }
}

struct Writer(String);

impl Writer {
    fn table(&mut self, name: &str) {
        let _ = write!(self.0, "\n[{name}]\n");
    }

    fn word(&mut self, key: &str, word: &str) {
        self.string(key, word);
    }

    fn string(&mut self, key: &str, value: &str) {
        let _ = write!(self.0, "{key} = ");
        quote(&mut self.0, value);
        self.0.push('\n');
    }

    fn boolean(&mut self, key: &str, value: bool) {
        let _ = writeln!(self.0, "{key} = {value}");
    }

    fn number(&mut self, key: &str, value: u64) {
        let _ = writeln!(self.0, "{key} = {value}");
    }

    fn strings(&mut self, key: &str, list: &[String]) {
        if list.is_empty() {
            let _ = writeln!(self.0, "{key} = []");
            return;
        }
        let _ = writeln!(self.0, "{key} = [");
        for s in list {
            self.0.push_str("    ");
            quote(&mut self.0, s);
            self.0.push_str(",\n");
        }
        self.0.push_str("]\n");
    }

    fn numbers(&mut self, key: &str, list: &[u64]) {
        if list.is_empty() {
            let _ = writeln!(self.0, "{key} = []");
            return;
        }
        let _ = writeln!(self.0, "{key} = [");
        for n in list {
            let _ = writeln!(self.0, "    {n},");
        }
        self.0.push_str("]\n");
    }
}

/// A TOML basic string: `"` and `\` escaped, every character outside
/// printable ASCII written as `\uXXXX` or `\UXXXXXXXX`.
fn quote(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            ' '..='~' => out.push(c),
            c if u32::from(c) <= 0xffff => {
                let _ = write!(out, "\\u{:04X}", u32::from(c));
            }
            c => {
                let _ = write!(out, "\\U{:08X}", u32::from(c));
            }
        }
    }
    out.push('"');
}

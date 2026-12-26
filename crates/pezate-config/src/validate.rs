// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Checks on every value after parsing.

use pezate_pkgver::Format;

use crate::raw;
use crate::{
    Ai, Allow, Approval, Config, Error, Healthcheck, HealthcheckProfile, LevelB, Mode, Notify,
    NotifyInclude, Repositories, Scan, Snapshot,
};

/// Most entries in one list.
pub const MAX_ENTRIES: usize = 1000;
/// Longest path, in bytes (the same limit as the procedure format).
pub const MAX_PATH: usize = pezate_plan_model::MAX_PATH;
/// Longest URL, in bytes.
const MAX_URL: usize = 2048;
/// Longest model name, in bytes: the analyzer's own limit, so that a
/// name accepted here is never refused later for its length.
const MAX_MODEL: usize = crate::ai::MODEL_MAX_BYTES;

pub(crate) fn validate(doc: raw::Doc, format: Format) -> Result<Config, Error> {
    let approval = approval(doc.approval)?;
    let allow = allow(doc.allow, format)?;
    let level_b = LevelB {
        enabled: doc.level_b.enabled,
        sources: dir_path(doc.level_b.sources, "level_b.sources")?,
    };
    let snapshot = snapshot(doc.snapshot)?;
    let healthcheck = Healthcheck {
        second_check_after: second_check_after(&doc.healthcheck.second_check_after)?,
        profiles: healthcheck_profiles(&doc.healthcheck)?,
        settle: settle(&doc.healthcheck.settle)?,
        ignore_ports: ignore_ports(&doc.healthcheck.ignore_ports)?,
        ignore_units: ignore_units(&doc.healthcheck.ignore_units)?,
    };
    let ai = ai(doc.ai)?;
    let scan = scan(doc.scan)?;
    let notify = notify(doc.notify)?;
    let repositories = repositories(doc.repositories)?;
    let host = crate::Host {
        protection_level: protection_level(doc.host.protection_level.as_ref()),
    };
    auto_approval_restore_point(approval.mode, snapshot.backend)?;
    auto_approval_rollback(approval.mode, doc.rollback.mode)?;
    Ok(Config {
        approval,
        allow,
        level_b,
        snapshot,
        rollback: crate::Rollback {
            mode: doc.rollback.mode,
        },
        healthcheck,
        ai,
        scan,
        notify,
        repositories,
        host,
    })
}

/// `host.protection_level`: absent, or exactly one of `"PL0"` to `"PL3"`.
/// Anything else (another string, another case, another type) is
/// [`crate::Declaration::Invalid`], never an error: see
/// [`crate::BAD_PROTECTION_LEVEL`].
pub(crate) fn protection_level(v: Option<&toml::Value>) -> crate::Declaration {
    use crate::Declaration;
    match v {
        None => Declaration::NotDeclared,
        Some(v) => v
            .as_str()
            .and_then(crate::ProtectionLevel::parse)
            .map_or(Declaration::Invalid, Declaration::Declared),
    }
}

/// Longest list name prefix (one file name component).
const MAX_LIST_PREFIX: usize = 255;

/// `repositories.official`: list file name prefixes, each one file name
/// component of the characters apt uses in list names (ASCII letters,
/// digits, `.`, `_`, `-`, `%` from its quoting, `:` of a port, `+`, `~`).
fn repositories(r: raw::Repositories) -> Result<Repositories, Error> {
    const F: &str = "repositories.official";
    let custom_packages = r.custom_packages;
    let Some(list) = r.official else {
        return Ok(Repositories {
            official: None,
            custom_packages,
        });
    };
    if list.len() > MAX_ENTRIES {
        return Err(Error::at("too_many_entries", F));
    }
    for p in &list {
        let ok = !p.is_empty()
            && p.len() <= MAX_LIST_PREFIX
            && p.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(b, b'.' | b'_' | b'-' | b'%' | b':' | b'+' | b'~')
            });
        if !ok {
            return Err(Error::at("bad_list_prefix", F));
        }
    }
    let mut seen = list.clone();
    seen.sort();
    seen.dedup();
    if seen.len() != list.len() {
        return Err(Error::at("duplicate_entry", F));
    }
    Ok(Repositories {
        official: Some(list),
        custom_packages,
    })
}

/// Most health-check profiles: each one is a unit name in the polkit rules.
pub const MAX_HEALTHCHECK_PROFILES: usize = 64;

/// `healthcheck.profiles` and `healthcheck.net_profiles`: names of
/// [`pezate_plan_model::is_healthcheck_profile`], at most
/// [`MAX_HEALTHCHECK_PROFILES`], no duplicates, and every net profile also
/// in `profiles` (so that a typo in one list cannot add a profile).
fn healthcheck_profiles(h: &raw::Healthcheck) -> Result<Vec<HealthcheckProfile>, Error> {
    for (f, list) in [
        ("healthcheck.profiles", &h.profiles),
        ("healthcheck.net_profiles", &h.net_profiles),
    ] {
        if list.len() > MAX_HEALTHCHECK_PROFILES {
            return Err(Error::at("too_many_entries", f));
        }
        if !list
            .iter()
            .all(|p| pezate_plan_model::is_healthcheck_profile(p))
        {
            return Err(Error::at("bad_healthcheck_profile", f));
        }
        let mut seen = list.clone();
        seen.sort();
        seen.dedup();
        if seen.len() != list.len() {
            return Err(Error::at("duplicate_entry", f));
        }
    }
    if !h.net_profiles.iter().all(|n| h.profiles.contains(n)) {
        return Err(Error::at(
            "net_profile_not_listed",
            "healthcheck.net_profiles",
        ));
    }
    Ok(h.profiles
        .iter()
        .map(|name| HealthcheckProfile {
            name: name.clone(),
            net: h.net_profiles.contains(name),
        })
        .collect())
}

/// `healthcheck.second_check_after`: an integer of seconds, or a string of
/// 1 to 6 ASCII digits (no sign, no leading zero) followed by exactly one
/// of `s`, `m`, `h`. Nothing else (no spaces, no fractions, no compound
/// `"1m30s"`, no bare digits in a string).
fn second_check_after(v: &toml::Value) -> Result<u64, Error> {
    const F: &str = "healthcheck.second_check_after";
    let secs = duration(v, F)?;
    if secs < crate::SECOND_CHECK_MIN_SECS {
        return Err(Error::at("second_check_too_short", F));
    }
    if secs > crate::SECOND_CHECK_MAX_SECS {
        return Err(Error::at("second_check_too_long", F));
    }
    Ok(secs)
}

/// `healthcheck.settle`: written as `second_check_after`, 0 to
/// [`crate::SETTLE_MAX_SECS`].
fn settle(v: &toml::Value) -> Result<u64, Error> {
    const F: &str = "healthcheck.settle";
    let secs = duration(v, F)?;
    if secs > crate::SETTLE_MAX_SECS {
        return Err(Error::at("settle_too_long", F));
    }
    Ok(secs)
}

/// `healthcheck.ignore_ports`: 1 to 65535, no duplicates, at most
/// [`crate::MAX_IGNORED`]; returned sorted.
fn ignore_ports(list: &[i64]) -> Result<Vec<u16>, Error> {
    const F: &str = "healthcheck.ignore_ports";
    if list.len() > crate::MAX_IGNORED {
        return Err(Error::at("too_many_entries", F));
    }
    let mut out = Vec::new();
    for p in list {
        match u16::try_from(*p) {
            Ok(p) if p > 0 => out.push(p),
            _ => return Err(Error::at("bad_port", F)),
        }
    }
    out.sort_unstable();
    let n = out.len();
    out.dedup();
    if out.len() != n {
        return Err(Error::at("duplicate_entry", F));
    }
    Ok(out)
}

/// `healthcheck.ignore_units`: unit names, no duplicates, at most
/// [`crate::MAX_IGNORED`]; returned sorted.
fn ignore_units(list: &[String]) -> Result<Vec<String>, Error> {
    const F: &str = "healthcheck.ignore_units";
    if list.len() > crate::MAX_IGNORED {
        return Err(Error::at("too_many_entries", F));
    }
    if !list.iter().all(|u| is_unit_name(u)) {
        return Err(Error::at("bad_unit_name", F));
    }
    let mut out = list.to_vec();
    out.sort();
    out.dedup();
    if out.len() != list.len() {
        return Err(Error::at("duplicate_entry", F));
    }
    Ok(out)
}

/// A duration: an integer of seconds, or a string of 1 to 6 ASCII digits
/// (no sign, no leading zero) followed by exactly one of `s`, `m`, `h`.
fn duration(v: &toml::Value, field: &'static str) -> Result<u64, Error> {
    let bad = Error::at("bad_duration", field);
    let secs: u64 = match v {
        toml::Value::Integer(n) => u64::try_from(*n).map_err(|_| bad)?,
        toml::Value::String(s) => {
            let (num, unit) = s.split_at(s.len().saturating_sub(1));
            let mult = match unit {
                "s" => 1,
                "m" => 60,
                "h" => 3600,
                _ => return Err(bad),
            };
            let digits_ok = (1..=6).contains(&num.len())
                && num.bytes().all(|b| b.is_ascii_digit())
                && !(num.len() > 1 && num.starts_with('0'));
            if !digits_ok {
                return Err(bad);
            }
            num.parse::<u64>().map_err(|_| bad)?.saturating_mul(mult)
        }
        _ => return Err(bad),
    };
    Ok(secs)
}

/// An automatic approval mode needs a restore point: with
/// `snapshot.backend = "none"` it is
/// [`crate::AUTO_APPROVAL_NEEDS_RESTORE_POINT`]. Run after every table is
/// checked, so `auto_approval_not_available` comes first for `auto-kev`.
pub(crate) fn auto_approval_restore_point(
    mode: Mode,
    backend: crate::SnapshotBackend,
) -> Result<(), Error> {
    let automatic = match mode {
        Mode::Manual => false,
        Mode::AutoLowRisk | Mode::AutoKev => true,
    };
    if automatic && backend == crate::SnapshotBackend::None {
        return Err(Error::at(
            crate::AUTO_APPROVAL_NEEDS_RESTORE_POINT,
            "approval.mode",
        ));
    }
    Ok(())
}

/// An automatic approval mode needs automatic rollback: with
/// `[rollback] mode = "manual"` it is
/// [`crate::AUTO_APPROVAL_NEEDS_AUTO_ROLLBACK`]. Run right after
/// [`auto_approval_restore_point`].
pub(crate) fn auto_approval_rollback(
    mode: Mode,
    rollback: crate::RollbackMode,
) -> Result<(), Error> {
    if mode != Mode::Manual && rollback != crate::RollbackMode::Auto {
        return Err(Error::at(
            crate::AUTO_APPROVAL_NEEDS_AUTO_ROLLBACK,
            "approval.mode",
        ));
    }
    Ok(())
}

fn approval(a: raw::Approval) -> Result<Approval, Error> {
    match a.mode {
        // `auto-low-risk` is read; whether it is in force is the
        // executor's decision (a host declared PL0 and a signed policy).
        // A procedure the auditor did not review is never approved
        // automatically: the executor refuses it.
        Mode::Manual | Mode::AutoLowRisk => {}
        // Approval by the KEV list stays refused: whether a fix is for a
        // listed vulnerability is the analyser's claim, not a fact the
        // executor can check.
        Mode::AutoKev => return Err(Error::at("auto_approval_not_available", "approval.mode")),
    }
    Ok(Approval {
        mode: a.mode,
        signers: dir_path(a.signers, "approval.signers")?,
        second_signer: a.second_signer,
    })
}

/// A name in `allow.sshd_options`, `allow.sysctl_keys` or
/// `allow.modules_block` that is not in the fixed table of its operation.
pub(crate) const NOT_IN_FIXED_TABLE: &str = "not_in_fixed_table";

fn allow(a: raw::Allow, format: Format) -> Result<Allow, Error> {
    const P: &str = "allow.packages";
    const U: &str = "allow.units";
    const F: &str = "allow.file_paths";
    list_shape(&a.packages, P)?;
    for p in &a.packages {
        pezate_pkgver::check_name(format, p).map_err(|_| Error::at("bad_package_name", P))?;
    }
    list_shape(&a.units, U)?;
    for u in &a.units {
        if !is_unit_name(u) {
            return Err(Error::at("bad_unit_name", U));
        }
        // Each entry becomes a polkit rule, so a typo here must not let
        // pezate start a root shell, the emergency or rescue mode, or a
        // target (close to `systemctl isolate`; `reboot.target`).
        if unit_refused(u) || pezate_unit_policy::is_never_start_unit(u) {
            return Err(Error::at("unit_refused", U));
        }
    }
    list_shape(&a.file_paths, F)?;
    for p in &a.file_paths {
        if p == "/" {
            return Err(Error::at("root_path", F));
        }
        if !is_path(p, Trailing::No, Star::No) {
            return Err(Error::at("bad_path", F));
        }
        if pezate_plan_model::paths::refused(p) {
            return Err(Error::at("refused_path", F));
        }
    }
    // The fixed operations: the configuration only narrows the tables in
    // the source, it can never name anything outside them.
    use pezate_plan_model::fixed;
    fixed_list(&a.sshd_options, "allow.sshd_options", |k| {
        fixed::sshd_entry(k).is_some()
    })?;
    fixed_list(&a.sysctl_keys, "allow.sysctl_keys", |k| {
        fixed::sysctl_entry(k).is_some()
    })?;
    fixed_list(
        &a.modules_block,
        "allow.modules_block",
        fixed::is_blockable_module,
    )?;
    Ok(Allow {
        packages: a.packages,
        packages_all_security: a.packages_all_security,
        units: a.units,
        file_paths: a.file_paths,
        sshd_options: a.sshd_options,
        sysctl_keys: a.sysctl_keys,
        modules_block: a.modules_block,
    })
}

/// A list of names of one fixed operation: the usual list shape, and
/// every name in that operation's fixed table (`in_table`).
fn fixed_list(
    list: &[String],
    field: &'static str,
    in_table: fn(&str) -> bool,
) -> Result<(), Error> {
    list_shape(list, field)?;
    if list.iter().all(|k| in_table(k)) {
        Ok(())
    } else {
        Err(Error::at(NOT_IN_FIXED_TABLE, field))
    }
}

fn snapshot(s: raw::Snapshot) -> Result<Snapshot, Error> {
    let config_ok = !s.config.is_empty()
        && s.config.len() <= 64
        && s.config
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
        && !s.config.starts_with(['.', '-']);
    if !config_ok {
        return Err(Error::at("bad_snapshot_config", "snapshot.config"));
    }
    Ok(Snapshot {
        backend: s.backend,
        config: s.config,
        // 8 to 365, which earlier versions accepted, is kept as written
        // and never refused: it is read as `RETAIN_DAYS_MAX` with a
        // warning (`Snapshot::problem`).
        retain_days: in_range(
            s.retain_days,
            1,
            365,
            "bad_retain_days",
            "snapshot.retain_days",
        )?,
    })
}

fn ai(a: raw::Ai) -> Result<Ai, Error> {
    if let Some(e) = &a.endpoint {
        if !is_https_url(e) {
            return Err(Error::at("bad_endpoint", "ai.endpoint"));
        }
        // A query or a fragment could carry a secret (`?key=...`), and
        // the file is readable by every local user and handed to the
        // setup's unprivileged parts: refused here too, with the code of
        // the analyzer's own rule (`ai::check`).
        if e.contains(['?', '#']) {
            return Err(Error::at(crate::ai::ENDPOINT_QUERY, "ai.endpoint"));
        }
    }
    if !is_model(&a.model) {
        return Err(Error::at("bad_model", "ai.model"));
    }
    if !is_model(&a.auditor_model) {
        return Err(Error::at("bad_model", "ai.auditor_model"));
    }
    if let Some(c) = &a.ca_file {
        if !is_path(c, Trailing::No, Star::No) {
            return Err(Error::at("bad_ca_file", "ai.ca_file"));
        }
        if !in_config_dir(c) {
            return Err(Error::at("outside_config_dir", "ai.ca_file"));
        }
    }
    Ok(Ai {
        provider: a.provider,
        endpoint: a.endpoint,
        model: a.model,
        auditor_model: a.auditor_model,
        ca_file: a.ca_file,
        timeout_sec: in_range(a.timeout_sec, 1, 600, "bad_timeout", "ai.timeout_sec")?,
        retries: in_range(a.retries, 0, 10, "bad_retries", "ai.retries")?,
        language: a.language,
        language_name: a.language_name,
    })
}

fn scan(s: raw::Scan) -> Result<Scan, Error> {
    const S: &str = "scan.paths";
    list_shape(&s.paths, S)?;
    for p in &s.paths {
        if !is_path(p, Trailing::No, Star::Component) {
            return Err(Error::at("bad_scan_path", S));
        }
    }
    Ok(Scan { paths: s.paths })
}

fn notify(n: raw::Notify) -> Result<Notify, Error> {
    // The file is readable by every user and never holds a secret; a
    // Slack webhook URL is one. Only the empty value of the old key reads.
    if !n.slack_webhook.is_empty() {
        return Err(Error::at(crate::SECRET_IN_CONFIG, "notify.slack_webhook"));
    }
    let email_ok = n.email.len() <= 254 && n.email.bytes().all(|c| (0x21..=0x7e).contains(&c));
    if !email_ok {
        return Err(Error::at("bad_notify", "notify.email"));
    }
    let url_file = secret_path(n.webhook_url_file, "notify.webhook_url_file")?;
    let key_file = secret_path(n.webhook_key_file, "notify.webhook_key_file")?;
    if url_file == key_file {
        return Err(Error::at("webhook_files_same", "notify.webhook_key_file"));
    }
    let allowed_hosts = allowed_hosts(&n.allowed_hosts, n.allow_private)?;
    if n.webhook && allowed_hosts.is_empty() {
        return Err(Error::at(
            "webhook_without_allowed_hosts",
            "notify.allowed_hosts",
        ));
    }
    Ok(Notify {
        email: n.email,
        journal: n.journal,
        spool: n.spool,
        webhook: n.webhook,
        webhook_url_file: url_file,
        webhook_key_file: key_file,
        allowed_hosts,
        allow_private: n.allow_private,
        timeout_sec: in_range(
            n.timeout_sec,
            1,
            crate::NOTIFY_TIMEOUT_MAX_SECS,
            "bad_timeout",
            "notify.timeout_sec",
        )?,
        retries: in_range(
            n.retries,
            0,
            crate::NOTIFY_RETRIES_MAX,
            "bad_retries",
            "notify.retries",
        )?,
        max_per_hour: in_range(
            n.max_per_hour,
            1,
            crate::NOTIFY_MAX_PER_HOUR_MAX,
            "bad_max_per_hour",
            "notify.max_per_hour",
        )?,
        format: n.format,
        include: include(&n.include)?,
    })
}

/// A secret file's path: absolute, normalised, no trailing `/`, strictly
/// below `/etc/pezate/` (a refused place for `file` steps, so no
/// procedure can replace the secret).
fn secret_path(s: String, field: &'static str) -> Result<String, Error> {
    if !is_path(&s, Trailing::No, Star::No) {
        return Err(Error::at("bad_path", field));
    }
    if !in_config_dir(&s) {
        return Err(Error::at("outside_config_dir", field));
    }
    Ok(s)
}

/// `notify.allowed_hosts`: each a [`crate::webhook::Host`], at most
/// [`crate::webhook::MAX_ALLOWED_HOSTS`], no duplicates (ASCII case does
/// not matter). An IP literal needs `allow_private` and a private address,
/// as in the URL.
fn allowed_hosts(list: &[String], allow_private: bool) -> Result<Vec<crate::webhook::Host>, Error> {
    const F: &str = "notify.allowed_hosts";
    if list.len() > crate::webhook::MAX_ALLOWED_HOSTS {
        return Err(Error::at("too_many_entries", F));
    }
    let mut out = Vec::with_capacity(list.len());
    for h in list {
        let host = crate::webhook::Host::parse(h).map_err(|_| Error::at("bad_allowed_host", F))?;
        if let Some(ip) = host.ip() {
            if !allow_private {
                return Err(Error::at("bad_allowed_host", F));
            }
            match crate::webhook::check_address(ip, false) {
                Err("notify_address_private") => {}
                _ => return Err(Error::at("bad_allowed_host", F)),
            }
        }
        if out.contains(&host) {
            return Err(Error::at("duplicate_entry", F));
        }
        out.push(host);
    }
    Ok(out)
}

/// `notify.include`: `"packages"` and `"cves"`, each at most once; sorted.
fn include(list: &[String]) -> Result<Vec<NotifyInclude>, Error> {
    const F: &str = "notify.include";
    let mut out = Vec::new();
    for i in list {
        let v = match i.as_str() {
            "packages" => NotifyInclude::Packages,
            "cves" => NotifyInclude::Cves,
            _ => return Err(Error::at("bad_include", F)),
        };
        if out.contains(&v) {
            return Err(Error::at("duplicate_entry", F));
        }
        out.push(v);
    }
    out.sort_unstable();
    Ok(out)
}

/// At most [`MAX_ENTRIES`] entries, each one only once.
fn list_shape(list: &[String], field: &'static str) -> Result<(), Error> {
    if list.len() > MAX_ENTRIES {
        return Err(Error::at("too_many_entries", field));
    }
    let mut sorted: Vec<&str> = list.iter().map(String::as_str).collect();
    sorted.sort_unstable();
    if sorted.windows(2).any(|w| w[0] == w[1]) {
        return Err(Error::at("duplicate_entry", field));
    }
    Ok(())
}

fn in_range(
    v: i64,
    lo: u32,
    hi: u32,
    code: &'static str,
    field: &'static str,
) -> Result<u32, Error> {
    u32::try_from(v)
        .ok()
        .filter(|n| (lo..=hi).contains(n))
        .ok_or(Error::at(code, field))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Trailing {
    /// A trailing `/` is allowed (directories).
    Allowed,
    /// No trailing `/`.
    No,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Star {
    /// `*` may be a whole component.
    Component,
    /// No `*` at all.
    No,
}

/// Absolute, normalised path of plain ASCII, never `/` itself: no empty,
/// `.` or `..` components, at most [`MAX_PATH`] bytes, and only the
/// characters the procedure format allows in a path.
///
/// The rule itself is `pezate_plan_model::check_path`, shared so that a
/// configured path can match a path in a procedure. This is a thin wrapper
/// that keeps the two differences of this crate:
///
/// - a trailing `/` is refused unless `trailing` is [`Trailing::Allowed`]
///   (the procedure format always allows it);
/// - with [`Star::Component`], `*` may stand for one whole component; such
///   a component is checked as if it were a plain one-character name.
///
/// A NUL can never appear (refused on the raw bytes, and not in the
/// character set).
fn is_path(s: &str, trailing: Trailing, star: Star) -> bool {
    if trailing == Trailing::No && s.ends_with('/') {
        return false;
    }
    if star == Star::Component && s.contains('*') {
        let mut parts = Vec::new();
        for comp in s.split('/') {
            if comp == "*" {
                // Same length, so the length limit is unchanged.
                parts.push("x");
            } else if comp.contains('*') {
                return false;
            } else {
                parts.push(comp);
            }
        }
        return pezate_plan_model::check_path(&parts.join("/")).is_ok();
    }
    pezate_plan_model::check_path(s).is_ok()
}

/// An absolute, normalised directory path; a trailing `/` is allowed.
fn dir_path(s: String, field: &'static str) -> Result<String, Error> {
    if !is_path(&s, Trailing::Allowed, Star::No) {
        return Err(Error::at("bad_dir_path", field));
    }
    if !in_config_dir(&s) {
        return Err(Error::at("outside_config_dir", field));
    }
    Ok(s)
}

/// The directory that holds pezate's own trust: approvers' keys, trusted
/// sources and the AI CA. It is a refused place for `file` steps
/// (`pezate_plan_model::paths`), so a procedure can never write there. Anything
/// that decides trust must live strictly below it; otherwise an allowed
/// `file_paths` entry could cover it and a file step could add a key.
const CONFIG_DIR: &str = "/etc/pezate/";

/// Is an already normalised path strictly below [`CONFIG_DIR`] (whole
/// components; `/etc/pezate` itself and `/etc/pezatex/...` are not)?
fn in_config_dir(s: &str) -> bool {
    s.strip_prefix(CONFIG_DIR)
        .is_some_and(|rest| !rest.is_empty() && rest != "/")
}

/// systemd unit names: `pezate_plan_model::check_unit_name`, shared so
/// that a configured unit can match a unit in a procedure.
fn is_unit_name(s: &str) -> bool {
    pezate_plan_model::check_unit_name(s).is_ok()
}

/// Units that `allow.units` may never name, and prefixes of such names:
/// the one shared list of `pezate-unit-policy`, which `pezate-l3-parse`
/// uses for procedures as well. Compared by base name (the name without
/// its type suffix and without any `@instance` part), so `dbus`,
/// `dbus.service` and `dbus.socket` are all refused.
///
/// Changes to these lists need a security review.
pub use pezate_unit_policy::{REFUSED_UNITS, REFUSED_UNIT_PREFIXES};

/// Whether `unit` (already a valid unit name) is one of the units that
/// keep logging, permission checks or rollback working.
fn unit_refused(unit: &str) -> bool {
    pezate_unit_policy::is_refused_unit(unit)
}

/// `https://` URL of printable ASCII without spaces, at most 2048 bytes,
/// with a host and no user information (credentials do not belong here).
fn is_https_url(s: &str) -> bool {
    if s.len() > MAX_URL || !s.bytes().all(|c| (0x21..=0x7e).contains(&c)) {
        return false;
    }
    let Some(rest) = s.strip_prefix("https://") else {
        return false;
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    !authority.is_empty() && !authority.contains('@') && !authority.starts_with(':')
}

/// A model name: empty, or printable ASCII without spaces.
fn is_model(s: &str) -> bool {
    s.len() <= MAX_MODEL && s.bytes().all(|c| (0x21..=0x7e).contains(&c))
}

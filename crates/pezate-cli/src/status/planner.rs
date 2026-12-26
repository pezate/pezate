// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The planner's part of `pezate status`: its AI backend, its key and its
//! network restrictions.
//!
//! The planner (`pezated-plan`) asks one OpenAI-compatible endpoint over
//! HTTPS. This command tells a person what it sends, where, whether it
//! can run at all, and whether its unit was changed, from four facts it
//! may read itself (never through the executor, never the key):
//!
//! - the configuration `/etc/pezate/pezate.toml` (`root:root 0644`), read
//!   as the executor reads it and checked with the planner's own rules
//!   for `[ai]` ([`pezate_config::ai::check`]);
//! - the planner's status file `plan-status.json`
//!   ([`pezate_plan_model::plan_status`]), owned by the planner's user:
//!   the last attempt's time, result code and backend name;
//! - the planner's unit, asked read only through `systemctl show`
//!   ([`service::query_planner`]);
//! - the key file `/etc/pezate/ai.d/api-key`, never opened: only its type,
//!   owner and mode ([`pezate_config::ai_key_file`]). Its directory is
//!   0700 root, so only root can see the file; for anyone else the unit's
//!   exit status and the status file tell whether it is missing.
//!
//! Each warning is a code from [`h::STATUS_WARNINGS`] with its fixed
//! sentence, and for some a value in brackets that was checked before it
//! is printed: a result code (`^[a-z][a-z0-9_]*$`), a configuration field,
//! the endpoint's host (a DNS name that passed `ai::check`) or a time of
//! the status file. Never the file contents, the key, its length or a
//! hash of it.
//!
//! | Code | When | Value |
//! |---|---|---|
//! | `planner_network_rules_changed` | `IPAddressDeny` or `IPAddressAllow` in effect cover other addresses than the packaged ones ([`pezate_plan_model::planner_unit`]) | none |
//! | `planner_tls_env_set` | the last result is `ai_tls_env_set` (the planner found such a variable in its own environment and refused to use the AI), or the unit's `Environment` sets a variable that [`pezate_plan_model::planner_unit::is_tls_env_name`] names | `ai_tls_env_set` when from the last result |
//! | `planner_unit_unchecked` | the unit's network restrictions or environment could not be read: no `systemctl`, it failed or timed out, its answer was over 16 KiB or not in the expected form, the unit is not loaded, or a rule held a word not understood | the reason ([`service::unchecked`]) |
//! | `planner_oom_killed` | the unit's `Result` is `oom-kill` ([`service::RESULT_OOM_KILL`]): its last run was killed for using more memory than it may (systemd.service(5)), so that run made no plan. Only that word of `Result` gives it; no other value is turned into it | none |
//! | `ai_key_not_placed` | the key file is missing (as root), or, when it cannot be seen, the last start was skipped by the unit's `ConditionPathExists=` on the key file (`ConditionResult=no` after a check), failed with `243/CREDENTIALS` (an older unit without that line) or the last result is `ai_key_missing` | none |
//! | `ai_key_refused` | the last result is another `ai_key_` code or `ai_credentials_dir_bad` | the code |
//! | `ai_key_file_mode` | the key file or its directory has another type, owner or mode | none |
//! | `ai_config_refused` | `ai::check` refuses `[ai]` | the code, and the field if known |
//! | `ai_endpoint_not_set` | `[ai] endpoint` is not set | none |
//! | `ai_budget_exceeded` | the last result is `ai_budget_run` or `ai_budget_day` | `run` or `day` |
//! | `ai_budget_state_bad` | the last result is `ai_budget_state_bad` | none |
//! | `ai_resolver_not_stub` | the last result is `ai_resolver_not_stub`: the name could not be resolved and `/etc/resolv.conf` does not name systemd-resolved's stub | none |
//! | `ai_backend_recorded` | the last attempt used the `recorded` backend | none |
//! | `ai_last_attempt_failed` | the last result is anything but `accepted` or `protection_level_not_preview`: every failure of the AI stage, also those a warning above tells more about, except `ai_endpoint_missing` while `ai_endpoint_not_set` is given (the same fact, said once). A planner that did not ask a model because the host is not declared `PL0` or `PL1` did not fail; the executor's `protection_level_not_preview` warning tells about that host | the code |
//! | `ai_sending` | the host is declared `PL0` or `PL1` (`Declaration::applies`, the planner's own rule from the same shared parse: elsewhere the planner asks no model and sends nothing), an endpoint is set and the last attempt did not use recorded answers | `host <host>, last attempt <time>, result <code>` (`last attempt none` before the first one with the endpoint) |
//! | `planner_network_not_narrowed` | always in this version: it is about the unit's sandbox, not about sending, so it stays on hosts not declared `PL0` or `PL1` | none |
//!
//! The first three are printed first (under the preview heading,
//! [`h::STATUS_PREVIEW`]), before the executor's state
//! ([`h::PLANNER_STRONG_WARNINGS`]); the others after the collector's
//! part. `status --json` has them as `planner_warnings`, objects with
//! `code` and `detail` (string or null), and the unit's values as
//! `planner_service` ([`service::planner_json`]). Apart from the unit
//! (`planner_unit_unchecked`), a fact that cannot be read adds no
//! warning. Warnings never change the exit code.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use pezate_config::ai_key_file::{self, KeyFile};
use pezate_plan_model::plan_status::{self, PlanStatus};
use pezate_render::heading as h;
use pezate_render::ident;
use serde_json::{json, Value};

use super::service::{self, PlannerUnit};

/// `planner_network_rules_changed`.
pub const NETWORK_RULES_CHANGED: &str = "planner_network_rules_changed";
/// `planner_tls_env_set`.
pub const TLS_ENV_SET: &str = "planner_tls_env_set";
/// `planner_unit_unchecked`.
pub const UNIT_UNCHECKED: &str = "planner_unit_unchecked";
/// `planner_oom_killed`.
pub const OOM_KILLED: &str = "planner_oom_killed";
/// `ai_key_not_placed`.
pub const KEY_NOT_PLACED: &str = "ai_key_not_placed";
/// `ai_key_refused`.
pub const KEY_REFUSED: &str = "ai_key_refused";
/// `ai_key_file_mode`.
pub const KEY_FILE_MODE: &str = "ai_key_file_mode";
/// `ai_config_refused`.
pub const CONFIG_REFUSED: &str = "ai_config_refused";
/// `ai_endpoint_not_set`.
pub const ENDPOINT_NOT_SET: &str = "ai_endpoint_not_set";
/// `ai_budget_exceeded`.
pub const BUDGET_EXCEEDED: &str = "ai_budget_exceeded";
/// `ai_budget_state_bad`.
pub const BUDGET_STATE_BAD: &str = "ai_budget_state_bad";
/// `ai_resolver_not_stub`.
pub const RESOLVER_NOT_STUB: &str = "ai_resolver_not_stub";
/// `ai_backend_recorded`.
pub const BACKEND_RECORDED: &str = "ai_backend_recorded";
/// `ai_last_attempt_failed`.
pub const LAST_ATTEMPT_FAILED: &str = "ai_last_attempt_failed";
/// `ai_sending`.
pub const SENDING: &str = "ai_sending";
/// `planner_network_not_narrowed`.
pub const NETWORK_NOT_NARROWED: &str = "planner_network_not_narrowed";

/// Every code of this part, in the order they are given.
pub const ALL: &[&str] = &[
    NETWORK_RULES_CHANGED,
    TLS_ENV_SET,
    UNIT_UNCHECKED,
    OOM_KILLED,
    KEY_NOT_PLACED,
    KEY_REFUSED,
    KEY_FILE_MODE,
    CONFIG_REFUSED,
    ENDPOINT_NOT_SET,
    BUDGET_EXCEEDED,
    BUDGET_STATE_BAD,
    RESOLVER_NOT_STUB,
    BACKEND_RECORDED,
    LAST_ATTEMPT_FAILED,
    SENDING,
    NETWORK_NOT_NARROWED,
];

/// The planner's result codes read here, as `pezated-plan` writes them in
/// `plan-status.json` (its tests check the same strings).
pub mod result {
    /// No credentials directory, or no key in it.
    pub const KEY_MISSING: &str = "ai_key_missing";
    /// The prefix of every key code.
    pub const KEY_PREFIX: &str = "ai_key_";
    /// `$CREDENTIALS_DIRECTORY` is not usable.
    pub const CREDENTIALS_DIR_BAD: &str = "ai_credentials_dir_bad";
    /// The run's limit of calls.
    pub const BUDGET_RUN: &str = "ai_budget_run";
    /// The 24-hour limit of calls.
    pub const BUDGET_DAY: &str = "ai_budget_day";
    /// The file of calls cannot be used.
    pub const BUDGET_STATE_BAD: &str = "ai_budget_state_bad";
    /// The planner's own environment held a TLS variable.
    pub const TLS_ENV_SET: &str = "ai_tls_env_set";
    /// No `[ai] endpoint` was configured when the planner last ran.
    pub const ENDPOINT_MISSING: &str = "ai_endpoint_missing";
    /// The name could not be resolved and the resolver configuration does
    /// not name systemd-resolved's stub.
    pub const RESOLVER_NOT_STUB: &str = "ai_resolver_not_stub";
    /// An accepted procedure.
    pub const ACCEPTED: &str = pezate_plan_model::plan_status::ACCEPTED;
    /// The backend name of recorded answers.
    pub const BACKEND_RECORDED: &str = "recorded";
    /// The backend name of the OpenAI-compatible endpoint.
    pub const BACKEND_CHAT: &str = "chat_completions";
}

/// The planner's user, who alone may own its status file.
pub const PLANNER_USER: &str = plan_status::PLANNER_USER;
/// Where the planner writes its status file.
pub fn plan_status_path() -> PathBuf {
    Path::new(plan_status::PLAN_STATUS_DIR).join(plan_status::PLAN_STATUS_FILE)
}

/// What the configuration says about `[ai]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AiConfig {
    /// The file could not be read or is refused as a whole (the executor
    /// tells about that): nothing is said here.
    Unknown,
    /// `ai::check` refused `[ai]`: the code and the field.
    Refused(&'static str, Option<&'static str>),
    /// No endpoint.
    NoEndpoint,
    /// The endpoint's host, checked.
    Endpoint(String),
}

impl AiConfig {
    /// From the configuration's bytes.
    pub fn from_bytes(bytes: Option<&[u8]>) -> AiConfig {
        let Some(cfg) = bytes.and_then(|b| pezate_config::parse(b).ok()) else {
            return AiConfig::Unknown;
        };
        match pezate_config::ai::check(&cfg.ai) {
            Ok(Some(e)) => AiConfig::Endpoint(e.host),
            Ok(None) => AiConfig::NoEndpoint,
            Err(e) => AiConfig::Refused(e.code, e.field),
        }
    }
}

/// Whether the planner plans (and so may ask the model) on this host:
/// `[host] protection_level` declares `PL0` or `PL1`, by
/// [`pezate_config::Declaration::applies`] on the same shared parse the
/// planner uses. `false` when the configuration cannot be read or is
/// refused: the planner then stops before asking a model, too.
pub fn host_plans(bytes: Option<&[u8]>) -> bool {
    bytes
        .and_then(|b| pezate_config::parse(b).ok())
        .is_some_and(|c| c.host.protection_level.applies())
}

/// The facts this part is made of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Facts {
    /// The configuration's `[ai]`.
    pub config: AiConfig,
    /// The host is declared `PL0` or `PL1` ([`host_plans`]): only then
    /// does the planner send anything, and only then is `ai_sending`
    /// given.
    pub plans: bool,
    /// The planner's status file, when present and valid.
    pub plan_status: Option<PlanStatus>,
    /// The planner's unit, or why systemd gave no usable answer.
    pub unit: Result<PlannerUnit, &'static str>,
    /// The key file.
    pub key_file: KeyFile,
}

/// One warning: a code of [`ALL`] and a checked value, if any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Warning {
    /// The code.
    pub code: &'static str,
    /// The value in brackets.
    pub detail: Option<String>,
}

fn warn(code: &'static str, detail: Option<String>) -> Warning {
    Warning { code, detail }
}

/// The facts of this host, read now.
pub fn load() -> Facts {
    let bytes = super::config::read_current(Path::new(pezate_plan_model::config_hash::CONFIG_PATH));
    let owner =
        pezate_plan_model::collect_status::passwd_uid(Path::new("/etc/passwd"), PLANNER_USER);
    Facts {
        config: AiConfig::from_bytes(bytes.as_deref()),
        plans: host_plans(bytes.as_deref()),
        plan_status: owner.and_then(|uid| read_plan_status(&plan_status_path(), uid)),
        unit: service::query_planner(),
        key_file: ai_key_file::check(pezate_config::secret_file::BASE, 0, 0),
    }
}

/// The planner's status file at `path`, owned by `owner`, read strictly
/// as the notifier reads it; `None` when missing or refused.
pub fn read_plan_status(path: &Path, owner: u32) -> Option<PlanStatus> {
    plan_status::read_file(path, owner).ok().flatten()
}

/// A result code fit to print: the status file's own rule.
fn code_value(s: &str) -> Option<String> {
    plan_status::is_result(s).then(|| s.to_string())
}

/// The warnings of `f`, in the order of [`ALL`].
pub fn warnings(f: &Facts) -> Vec<Warning> {
    let mut out = Vec::new();
    let unit = f.unit.as_ref().ok().filter(|u| u.loaded());
    let ps = f.plan_status.as_ref();
    let last = ps.map_or("", |p| p.last_result.as_str());
    if unit.and_then(PlannerUnit::network_rules_match) == Some(false) {
        out.push(warn(NETWORK_RULES_CHANGED, None));
    }
    if last == result::TLS_ENV_SET {
        out.push(warn(TLS_ENV_SET, code_value(last)));
    } else if unit.is_some_and(|u| u.tls_env) {
        out.push(warn(TLS_ENV_SET, None));
    }
    // Never silent: when the unit could not be read, the two warnings
    // above could not be given either.
    if let Some(why) = service::planner_unchecked(&f.unit) {
        out.push(warn(UNIT_UNCHECKED, Some(why.to_string())));
    }
    if unit.is_some_and(PlannerUnit::oom_killed) {
        out.push(warn(OOM_KILLED, None));
    }
    let backend = ps.and_then(|p| p.backend.as_deref());
    let not_placed = match f.key_file {
        KeyFile::NotPlaced => true,
        KeyFile::Placed | KeyFile::BadMode => false,
        KeyFile::Unknown(_) => {
            unit.is_some_and(PlannerUnit::key_missing) || last == result::KEY_MISSING
        }
    };
    if not_placed {
        out.push(warn(KEY_NOT_PLACED, None));
    }
    let key_refused = last != result::KEY_MISSING
        && (last.starts_with(result::KEY_PREFIX) || last == result::CREDENTIALS_DIR_BAD);
    if key_refused {
        out.push(warn(KEY_REFUSED, code_value(last)));
    }
    if f.key_file == KeyFile::BadMode {
        out.push(warn(KEY_FILE_MODE, None));
    }
    match &f.config {
        AiConfig::Refused(code, field) => {
            let d = match field {
                Some(fl) => format!("{code}, {fl}"),
                None => code.to_string(),
            };
            out.push(warn(CONFIG_REFUSED, Some(d)));
        }
        AiConfig::NoEndpoint => out.push(warn(ENDPOINT_NOT_SET, None)),
        AiConfig::Unknown | AiConfig::Endpoint(_) => {}
    }
    // With no endpoint now, a last attempt that failed for the missing
    // endpoint is what `ai_endpoint_not_set` already says.
    let told_no_endpoint = f.config == AiConfig::NoEndpoint && last == result::ENDPOINT_MISSING;
    match last {
        result::BUDGET_RUN => out.push(warn(BUDGET_EXCEEDED, Some("run".into()))),
        result::BUDGET_DAY => out.push(warn(BUDGET_EXCEEDED, Some("day".into()))),
        result::BUDGET_STATE_BAD => out.push(warn(BUDGET_STATE_BAD, None)),
        result::RESOLVER_NOT_STUB => out.push(warn(RESOLVER_NOT_STUB, None)),
        _ => {}
    }
    let recorded = backend == Some(result::BACKEND_RECORDED);
    if recorded {
        out.push(warn(BACKEND_RECORDED, None));
    }
    // Every failed last attempt, also one a warning above explains: the
    // AI stage is not working, whatever the cause. The code is printed
    // only when it passes the status file's own rule (it always does in
    // a file that was read). A run that asked no model because of the
    // protection level is not a failure: the executor's
    // `protection_level_not_preview` warning tells about that host.
    if ps.is_some()
        && last != result::ACCEPTED
        && !plan_status::is_not_attempted(last)
        && !told_no_endpoint
    {
        out.push(warn(
            LAST_ATTEMPT_FAILED,
            Some(code_value(last).unwrap_or_else(|| plan_status::OTHER_FAILURE.to_string())),
        ));
    }
    // On a host not declared PL0 or PL1 the planner stops before it
    // reads `[ai]` and sends nothing, so there is nothing to tell.
    if let (AiConfig::Endpoint(host), false, true) = (&f.config, recorded, f.plans) {
        // The time and the result of the last attempt with the endpoint,
        // so that the line is never read as "sending works".
        let detail = match ps {
            Some(p) if backend == Some(result::BACKEND_CHAT) => format!(
                "host {host}, last attempt {}, result {}",
                p.last_attempt,
                code_value(&p.last_result)
                    .unwrap_or_else(|| plan_status::OTHER_FAILURE.to_string())
            ),
            _ => format!("host {host}, last attempt none"),
        };
        out.push(warn(SENDING, Some(detail)));
    }
    out.push(warn(NETWORK_NOT_NARROWED, None));
    out
}

fn line(o: &mut String, w: &Warning) {
    let text = h::STATUS_WARNINGS
        .iter()
        .find(|(c, _)| *c == w.code)
        .map_or("", |(_, t)| *t);
    let _ = write!(o, "{}: {}: {text}", h::WARNING, w.code);
    if let Some(d) = &w.detail {
        let _ = write!(o, " ({})", ident(d));
    }
    o.push('\n');
}

/// The strong warnings ([`h::PLANNER_STRONG_WARNINGS`]), one line each,
/// printed first, right under the preview heading.
pub fn human_first(ws: &[Warning]) -> String {
    let mut o = String::new();
    for w in ws
        .iter()
        .filter(|w| h::PLANNER_STRONG_WARNINGS.contains(&w.code))
    {
        line(&mut o, w);
    }
    o
}

/// The other warnings, one line each, after the collector's part.
pub fn human_rest(ws: &[Warning]) -> String {
    let mut o = String::new();
    for w in ws
        .iter()
        .filter(|w| !h::PLANNER_STRONG_WARNINGS.contains(&w.code))
    {
        line(&mut o, w);
    }
    o
}

/// The value of `planner_warnings` in `status --json`.
pub fn json_warnings(ws: &[Warning]) -> Value {
    Value::Array(
        ws.iter()
            .map(|w| json!({"code": w.code, "detail": w.detail}))
            .collect(),
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::status::service::{self, unchecked, PlannerUnit};

    /// The unit as `query_planner` gives it from `out`.
    fn parse_planner(out: &[u8]) -> Result<PlannerUnit, &'static str> {
        service::parse_planner(out).ok_or(unchecked::UNEXPECTED)
    }

    const PACKAGED_DENY: &str = "127.0.0.0/8 ::1/128 169.254.0.0/16 fe80::/64 224.0.0.0/4 \
        ff00::/8 0.0.0.0/8 240.0.0.0/4 ::/128 fd00:ec2::254/128 169.254.169.254/32 10.0.0.0/8 \
        172.16.0.0/12 192.168.0.0/16 100.64.0.0/10 fc00::/7 fe80::/10";

    fn unit_text(result: &str, status: u32, deny: &str, allow: &str, env: &str) -> Vec<u8> {
        format!(
            "LoadState=loaded\nResult={result}\nExecMainStatus={status}\n\
             IPAddressDeny={deny}\nIPAddressAllow={allow}\nEnvironment={env}\n\
             ConditionResult=yes\nConditionTimestampMonotonic=81234567\n"
        )
        .into_bytes()
    }

    /// `systemctl show` after the packaged unit's start was skipped by
    /// `ConditionPathExists=`: Result and ExecMainStatus keep earlier
    /// values.
    fn skipped_unit_text() -> Vec<u8> {
        format!(
            "LoadState=loaded\nResult=success\nExecMainStatus=0\n\
             IPAddressDeny={PACKAGED_DENY}\nIPAddressAllow=127.0.0.53/32\nEnvironment=\n\
             ConditionResult=no\nConditionTimestampMonotonic=123456789\n"
        )
        .into_bytes()
    }

    fn good_unit() -> PlannerUnit {
        parse_planner(&unit_text("success", 0, PACKAGED_DENY, "127.0.0.53/32", "")).unwrap()
    }

    fn status(result: &str, backend: Option<&str>) -> PlanStatus {
        let p = PlanStatus::next(None, "2026-11-26T03:00:00Z", result).with_backend(backend);
        p.check().unwrap();
        p
    }

    /// An endpoint set, a key placed, a good unit, one accepted run.
    fn good() -> Facts {
        Facts {
            config: AiConfig::Endpoint("api.example.invalid".into()),
            plans: true,
            plan_status: Some(status("accepted", Some("chat_completions"))),
            unit: Ok(good_unit()),
            key_file: KeyFile::Placed,
        }
    }

    fn codes(f: &Facts) -> Vec<&'static str> {
        warnings(f).iter().map(|w| w.code).collect()
    }

    fn detail(f: &Facts, code: &str) -> Option<String> {
        warnings(f)
            .into_iter()
            .find(|w| w.code == code)
            .and_then(|w| w.detail)
    }

    #[test]
    fn a_good_setup_tells_what_is_sent_and_that_the_network_is_open() {
        let f = good();
        assert_eq!(codes(&f), [SENDING, NETWORK_NOT_NARROWED]);
        assert_eq!(
            detail(&f, SENDING).unwrap(),
            "host api.example.invalid, last attempt 2026-11-26T03:00:00Z, result accepted"
        );
        let text = human_rest(&warnings(&f));
        let sending = h::STATUS_WARNINGS
            .iter()
            .find(|(c, _)| *c == SENDING)
            .unwrap()
            .1;
        assert!(text.starts_with(&format!(
            "Warning: ai_sending: {sending} (host api.example.invalid, last attempt 2026-11-26T03:00:00Z, result accepted)\n"
        )));
        for what in [
            "package names and versions",
            "CVE IDs",
            "allowed services",
            "scan summary",
            "host ID",
        ] {
            assert!(sending.contains(what), "{what}");
        }
        assert_eq!(human_first(&warnings(&f)), "");
    }

    #[test]
    fn sending_before_the_first_attempt_says_none() {
        let mut f = good();
        f.plan_status = None;
        assert_eq!(
            detail(&f, SENDING).unwrap(),
            "host api.example.invalid, last attempt none"
        );
    }

    /// A planner that asked no model because the host is not declared
    /// PL0 or PL1 did not fail: no `ai_last_attempt_failed`; the
    /// executor's `protection_level_not_preview` warning tells about the
    /// host.
    #[test]
    fn a_run_skipped_for_the_protection_level_is_not_a_failed_attempt() {
        let mut f = good();
        f.plan_status = Some(status(
            pezate_plan_model::protection_level::PROTECTION_LEVEL_NOT_PREVIEW,
            None,
        ));
        assert_eq!(codes(&f), [SENDING, NETWORK_NOT_NARROWED]);
        assert_eq!(
            detail(&f, SENDING).unwrap(),
            "host api.example.invalid, last attempt none"
        );
        // Any other result still is.
        f.plan_status = Some(status("ai_timeout", Some("chat_completions")));
        assert!(codes(&f).contains(&LAST_ATTEMPT_FAILED));
    }

    #[test]
    fn the_network_is_never_said_to_be_narrowed() {
        let f = Facts {
            config: AiConfig::Unknown,
            plans: false,
            plan_status: None,
            unit: Ok(good_unit()),
            key_file: KeyFile::Unknown("permission"),
        };
        assert_eq!(codes(&f), [NETWORK_NOT_NARROWED]);
        let f = Facts {
            unit: Err(unchecked::NO_SYSTEMCTL),
            ..f
        };
        assert_eq!(codes(&f), [UNIT_UNCHECKED, NETWORK_NOT_NARROWED]);
    }

    #[test]
    fn changed_network_rules_are_a_strong_warning_first() {
        let mut f = good();
        // A drop-in that clears the deny list.
        f.unit = parse_planner(&unit_text("success", 0, "", "127.0.0.53/32", ""));
        assert_eq!(codes(&f)[0], NETWORK_RULES_CHANGED);
        let first = human_first(&warnings(&f));
        assert!(first.starts_with("Warning: planner_network_rules_changed: "));
        assert!(!human_rest(&warnings(&f)).contains(NETWORK_RULES_CHANGED));
        // One that opens everything.
        f.unit = parse_planner(&unit_text(
            "success",
            0,
            PACKAGED_DENY,
            "127.0.0.53/32 0.0.0.0/0",
            "",
        ));
        assert_eq!(codes(&f)[0], NETWORK_RULES_CHANGED);
        // One that drops a private range.
        let fewer = PACKAGED_DENY.replace(" 10.0.0.0/8", "");
        f.unit = parse_planner(&unit_text("success", 0, &fewer, "127.0.0.53/32", ""));
        assert_eq!(codes(&f)[0], NETWORK_RULES_CHANGED);
    }

    #[test]
    fn the_packaged_rules_match_in_any_order_and_merged_form() {
        let mut f = good();
        assert!(!codes(&f).contains(&NETWORK_RULES_CHANGED));
        // Reversed, and with systemd merging fe80::/64 and the metadata
        // address into the ranges that cover them.
        let mut words: Vec<&str> = PACKAGED_DENY
            .split(' ')
            .filter(|w| !w.is_empty() && *w != "fe80::/64" && *w != "169.254.169.254/32")
            .collect();
        words.reverse();
        f.unit = parse_planner(&unit_text(
            "success",
            0,
            &words.join(" "),
            "127.0.0.53/32",
            "",
        ));
        assert_eq!(f.unit.as_ref().unwrap().network_rules_match(), Some(true));
        assert!(!codes(&f).contains(&NETWORK_RULES_CHANGED));
        // Written as full addresses.
        f.unit = parse_planner(&unit_text(
            "success",
            0,
            &PACKAGED_DENY.replace("fd00:ec2::254/128", "fd00:0ec2:0:0:0:0:0:0254/128"),
            "127.0.0.53",
            "",
        ));
        assert_eq!(f.unit.as_ref().unwrap().network_rules_match(), Some(true));
    }

    /// The two strong warnings above cannot be given when the unit could
    /// not be read: that is a strong warning of its own, with why.
    #[test]
    fn an_unreadable_rule_or_a_missing_unit_is_a_strong_warning() {
        let unchecked_why = |f: &Facts| {
            assert_eq!(codes(f)[0], UNIT_UNCHECKED);
            assert!(!codes(f).contains(&NETWORK_RULES_CHANGED));
            let first = human_first(&warnings(f));
            assert!(
                first.starts_with("Warning: planner_unit_unchecked: "),
                "{first}"
            );
            assert!(first.contains("systemctl cat pezated-plan.service"));
            assert!(!human_rest(&warnings(f)).contains(UNIT_UNCHECKED));
            detail(f, UNIT_UNCHECKED).unwrap()
        };
        let mut f = good();
        assert!(!codes(&f).contains(&UNIT_UNCHECKED));
        // A word of the deny list not understood.
        f.unit = parse_planner(&unit_text("success", 0, "localhost", "127.0.0.53/32", ""));
        assert!(f.unit.as_ref().unwrap().ip_deny.is_none());
        assert_eq!(unchecked_why(&f), "network_rules_unreadable");
        // The unit is not installed.
        f.unit = Ok(PlannerUnit {
            load_state: "not-found".into(),
            ..good_unit()
        });
        f.unit.as_mut().unwrap().ip_deny = Some(vec![]);
        assert_eq!(unchecked_why(&f), "unit_not_loaded");
        // systemctl missing, failed, too long an answer, another form.
        for why in unchecked::ALL
            .iter()
            .filter(|w| **w != unchecked::NOT_LOADED && **w != unchecked::RULES_UNREADABLE)
        {
            f.unit = Err(*why);
            assert_eq!(unchecked_why(&f), *why);
            let first = human_first(&warnings(&f));
            assert!(first.ends_with(&format!(" ({why})\n")), "{first}");
        }
        let mut huge = unit_text("success", 0, PACKAGED_DENY, "127.0.0.53/32", "");
        huge.resize(service::PLANNER_MAX_OUTPUT + 1, b'\n');
        f.unit = service::query_planner_with(|_| true, |_, _| Ok(huge));
        assert_eq!(unchecked_why(&f), "output_too_large");
        f.unit = parse_planner(b"LoadState=loaded\n");
        assert_eq!(unchecked_why(&f), "unexpected_output");
        // The key's warnings still come from the rest.
        f.key_file = KeyFile::NotPlaced;
        assert!(codes(&f).contains(&KEY_NOT_PLACED));
    }

    #[test]
    fn tls_variables_in_the_environment_are_a_strong_warning() {
        let mut f = good();
        for env in [
            "SSL_CERT_FILE=/tmp/x",
            "LANG=C SSL_CERT_DIR=/x",
            "\"OPENSSL_CONF=/a b\"",
            "A=1 'SSL_X=1'",
        ] {
            f.unit = parse_planner(&unit_text(
                "success",
                0,
                PACKAGED_DENY,
                "127.0.0.53/32",
                env,
            ));
            assert_eq!(codes(&f)[0], TLS_ENV_SET, "{env}");
            let first = human_first(&warnings(&f));
            // The variable's value is never printed.
            assert!(
                !first.contains("/tmp/x") && !first.contains("/a b"),
                "{first}"
            );
            assert!(first.starts_with("Warning: planner_tls_env_set: "));
            assert_eq!(detail(&f, TLS_ENV_SET), None);
        }
        f.unit = parse_planner(&unit_text(
            "success",
            0,
            PACKAGED_DENY,
            "127.0.0.53/32",
            "SSLKEYLOGFILE=/tmp/keys",
        ));
        assert_eq!(codes(&f)[0], TLS_ENV_SET);
        assert!(!human_first(&warnings(&f)).contains("/tmp/keys"));
        for env in [
            "",
            "LANG=C",
            "MY_SSL_X=1",
            "SSL_ALONE",
            "XOPENSSL_CONF=1",
            "SSLKEYLOGFILE",
        ] {
            f.unit = parse_planner(&unit_text(
                "success",
                0,
                PACKAGED_DENY,
                "127.0.0.53/32",
                env,
            ));
            assert!(!codes(&f).contains(&TLS_ENV_SET), "{env}");
        }
    }

    /// The planner checks its own environment, which also holds what
    /// `EnvironmentFile=` or a wrapper set: its refusal is the same strong
    /// warning, with the code.
    #[test]
    fn the_planners_own_tls_refusal_is_a_strong_warning() {
        let mut f = good();
        f.plan_status = Some(status("ai_tls_env_set", Some("chat_completions")));
        assert_eq!(codes(&f)[0], TLS_ENV_SET);
        assert_eq!(detail(&f, TLS_ENV_SET).as_deref(), Some("ai_tls_env_set"));
        let first = human_first(&warnings(&f));
        assert!(
            first.starts_with("Warning: planner_tls_env_set: ")
                && first.ends_with(" (ai_tls_env_set)\n"),
            "{first}"
        );
        assert!(!human_rest(&warnings(&f)).contains(TLS_ENV_SET));
        assert!(!codes(&f).contains(&KEY_REFUSED));
        // Told once, even when the unit says so too.
        f.unit = parse_planner(&unit_text(
            "exit-code",
            1,
            PACKAGED_DENY,
            "127.0.0.53/32",
            "SSL_CERT_FILE=/x",
        ));
        assert_eq!(codes(&f).iter().filter(|c| **c == TLS_ENV_SET).count(), 1);
        // Another result says nothing about it.
        f.unit = Ok(good_unit());
        f.plan_status = Some(status("ai_timeout", Some("chat_completions")));
        assert!(!codes(&f).contains(&TLS_ENV_SET));
    }

    #[test]
    fn a_missing_key_is_told_by_the_file_or_by_the_unit() {
        // As root: the file is not there.
        let mut f = good();
        f.key_file = KeyFile::NotPlaced;
        assert!(codes(&f).contains(&KEY_NOT_PLACED));
        assert_eq!(detail(&f, KEY_NOT_PLACED), None);
        // Not root: the last start failed with 243/CREDENTIALS.
        f.key_file = KeyFile::Unknown("permission");
        assert!(!codes(&f).contains(&KEY_NOT_PLACED));
        f.unit = parse_planner(&unit_text(
            "exit-code",
            243,
            PACKAGED_DENY,
            "127.0.0.53/32",
            "",
        ));
        assert!(codes(&f).contains(&KEY_NOT_PLACED));
        // Another exit status is not the key.
        f.unit = parse_planner(&unit_text(
            "exit-code",
            1,
            PACKAGED_DENY,
            "127.0.0.53/32",
            "",
        ));
        assert!(!codes(&f).contains(&KEY_NOT_PLACED));
        // Or the planner wrote ai_key_missing.
        f.plan_status = Some(status("ai_key_missing", Some("chat_completions")));
        assert!(codes(&f).contains(&KEY_NOT_PLACED));
        assert!(!codes(&f).contains(&KEY_REFUSED));
        // Root seeing the file placed wins over an older failed start.
        f.key_file = KeyFile::Placed;
        f.plan_status = None;
        f.unit = parse_planner(&unit_text(
            "exit-code",
            243,
            PACKAGED_DENY,
            "127.0.0.53/32",
            "",
        ));
        assert!(!codes(&f).contains(&KEY_NOT_PLACED));
        // Not root, the packaged unit: the start was skipped by
        // ConditionPathExists= on the key file, the unit is not failed and
        // Result stays success.
        f.key_file = KeyFile::Unknown("permission");
        f.unit = parse_planner(&skipped_unit_text());
        assert!(f.unit.as_ref().unwrap().condition_skipped());
        assert!(codes(&f).contains(&KEY_NOT_PLACED));
        // A normal run with the condition met is not the key.
        f.unit = Ok(good_unit());
        assert!(!codes(&f).contains(&KEY_NOT_PLACED));
        let text = h::STATUS_WARNINGS
            .iter()
            .find(|(c, _)| *c == KEY_NOT_PLACED)
            .unwrap()
            .1;
        assert!(text.contains("243/CREDENTIALS"));
        assert!(text.contains("/etc/pezate/ai.d/api-key"));
    }

    #[test]
    fn a_refused_key_shows_only_its_code() {
        for code in [
            "ai_key_empty",
            "ai_key_newline",
            "ai_key_bad_char",
            "ai_key_too_large",
            "ai_key_not_file",
            "ai_key_link",
            "ai_key_writable",
            "ai_key_read_failed",
            "ai_credentials_dir_bad",
        ] {
            let mut f = good();
            f.plan_status = Some(status(code, Some("chat_completions")));
            assert_eq!(detail(&f, KEY_REFUSED).as_deref(), Some(code), "{code}");
            assert!(!codes(&f).contains(&KEY_NOT_PLACED));
            let text = human_rest(&warnings(&f));
            assert!(text.contains("Warning: ai_key_refused: "));
            assert!(text.contains(&format!("({code})\n")));
        }
    }

    /// `Result=oom-kill` of the planner's unit, and that word only, gives
    /// `planner_oom_killed`, after the strong warnings, without a value.
    #[test]
    fn a_planner_killed_for_memory_is_told() {
        let mut f = good();
        f.unit = parse_planner(&unit_text(
            "oom-kill",
            9,
            PACKAGED_DENY,
            "127.0.0.53/32",
            "",
        ));
        assert_eq!(codes(&f), [OOM_KILLED, SENDING, NETWORK_NOT_NARROWED]);
        assert_eq!(detail(&f, OOM_KILLED), None);
        let ws = warnings(&f);
        assert_eq!(human_first(&ws), "");
        let text = human_rest(&ws);
        assert!(
            text.starts_with(
                "Warning: planner_oom_killed: the planner ran out of memory and was killed on \
                 its last run, so it made no plan. Check its log: \
                 journalctl -u pezated-plan.service\n"
            ),
            "{text}"
        );
        assert_eq!(
            json_warnings(&ws)[0],
            json!({"code": "planner_oom_killed", "detail": null})
        );
        // Every other Result word, a word systemd does not list, and a
        // unit not loaded: no such warning.
        for other in crate::status::units::RESULT_WORDS
            .iter()
            .copied()
            .filter(|w| *w != service::RESULT_OOM_KILL)
            .chain(["success", "oom-killed", "oom", "out-of-memory"])
        {
            f.unit = parse_planner(&unit_text(other, 1, PACKAGED_DENY, "127.0.0.53/32", ""));
            assert!(!codes(&f).contains(&OOM_KILLED), "{other}");
        }
        f.unit = parse_planner(
            &String::from_utf8(unit_text("oom-kill", 9, "", "", ""))
                .unwrap()
                .replace("LoadState=loaded", "LoadState=not-found")
                .into_bytes(),
        );
        assert!(!codes(&f).contains(&OOM_KILLED));
        f.unit = Err(unchecked::TIMEOUT);
        assert!(!codes(&f).contains(&OOM_KILLED));
        assert!(crate::status::units::RESULT_WORDS.contains(&service::RESULT_OOM_KILL));
    }

    #[test]
    fn a_bad_key_file_mode_is_told() {
        let mut f = good();
        f.key_file = KeyFile::BadMode;
        assert!(codes(&f).contains(&KEY_FILE_MODE));
        assert!(!codes(&f).contains(&KEY_NOT_PLACED));
    }

    #[test]
    fn the_ai_settings_are_checked_with_the_planners_rules() {
        let cfg = |ai: &str| AiConfig::from_bytes(Some(format!("[ai]\n{ai}\n").as_bytes()));
        assert_eq!(
            cfg("endpoint = \"https://api.example.invalid/v1\"\nmodel = \"m\""),
            AiConfig::Endpoint("api.example.invalid".into())
        );
        assert_eq!(AiConfig::from_bytes(Some(b"")), AiConfig::NoEndpoint);
        assert_eq!(
            cfg("endpoint = \"https://api.example.invalid:8443/v1\""),
            AiConfig::Refused("ai_endpoint_port", Some("ai.endpoint"))
        );
        assert_eq!(
            cfg("provider = \"anthropic\""),
            AiConfig::Refused("ai_provider_not_supported", Some("ai.provider"))
        );
        // A file the shared parse refuses is not this part's to tell.
        assert_eq!(AiConfig::from_bytes(Some(b"[nope]\n")), AiConfig::Unknown);
        assert_eq!(AiConfig::from_bytes(None), AiConfig::Unknown);

        let mut f = good();
        f.config = cfg("endpoint = \"https://api.example.invalid/v1/chat/completions\"");
        let d = detail(&f, CONFIG_REFUSED).unwrap();
        assert!(d.starts_with("ai_endpoint_full_path"), "{d}");
        // The URL itself is never printed.
        assert!(!human_rest(&warnings(&f)).contains("example.invalid"));
        assert!(!codes(&f).contains(&SENDING));
        f.config = AiConfig::NoEndpoint;
        assert!(codes(&f).contains(&ENDPOINT_NOT_SET));
        assert!(!codes(&f).contains(&SENDING));
    }

    #[test]
    fn the_call_limits_are_told_with_which_one() {
        let mut f = good();
        f.plan_status = Some(status("ai_budget_run", Some("chat_completions")));
        assert_eq!(detail(&f, BUDGET_EXCEEDED).as_deref(), Some("run"));
        f.plan_status = Some(status("ai_budget_day", Some("chat_completions")));
        assert_eq!(detail(&f, BUDGET_EXCEEDED).as_deref(), Some("day"));
        assert!(human_rest(&warnings(&f)).contains("Warning: ai_budget_exceeded: "));
        f.plan_status = Some(status("ai_budget_state_bad", Some("chat_completions")));
        assert!(codes(&f).contains(&BUDGET_STATE_BAD));
        assert!(!codes(&f).contains(&BUDGET_EXCEEDED));
        f.plan_status = Some(status("ai_timeout", Some("chat_completions")));
        assert!(!codes(&f).contains(&BUDGET_EXCEEDED));
        assert!(!codes(&f).contains(&BUDGET_STATE_BAD));
    }

    #[test]
    fn recorded_answers_are_told_instead_of_sending() {
        let mut f = good();
        f.plan_status = Some(status("accepted", Some("recorded")));
        assert!(codes(&f).contains(&BACKEND_RECORDED));
        assert!(!codes(&f).contains(&SENDING));
        // A file written before backends were recorded says nothing.
        f.plan_status = Some(status("accepted", None));
        assert!(!codes(&f).contains(&BACKEND_RECORDED));
        assert_eq!(
            detail(&f, SENDING).unwrap(),
            "host api.example.invalid, last attempt none"
        );
    }

    #[test]
    fn every_code_has_a_fixed_ascii_sentence_and_json_has_them_all() {
        for code in ALL {
            let (_, text) = h::STATUS_WARNINGS
                .iter()
                .find(|(c, _)| c == code)
                .unwrap_or_else(|| panic!("no sentence for {code}"));
            assert!(text.bytes().all(|b| (0x20..0x7f).contains(&b)), "{text}");
        }
        for code in h::PLANNER_STRONG_WARNINGS {
            assert!(ALL.contains(code));
        }
        let f = Facts {
            config: AiConfig::Refused("bad_timeout", Some("ai.timeout_sec")),
            ..good()
        };
        let v = json_warnings(&warnings(&f));
        assert_eq!(
            v[0],
            json!({"code": "ai_config_refused", "detail": "bad_timeout, ai.timeout_sec"})
        );
        assert_eq!(
            v.as_array().unwrap().last().unwrap(),
            &json!({"code": "planner_network_not_narrowed", "detail": null})
        );
    }

    #[test]
    fn the_status_file_is_read_strictly_and_by_owner() {
        let dir = std::env::temp_dir().join(format!("pezate-cli-ai-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("plan-status.json");
        let me = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata("/proc/self").unwrap());
        assert_eq!(read_plan_status(&path, me), None);
        let s = status("ai_key_empty", Some("chat_completions"));
        std::fs::write(&path, s.encode().unwrap()).unwrap();
        assert_eq!(read_plan_status(&path, me), Some(s));
        assert_eq!(read_plan_status(&path, me.wrapping_add(1)), None);
        std::fs::write(&path, b"{\"last_result\":\"x\"}").unwrap();
        assert_eq!(read_plan_status(&path, me), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Every failure code of the AI stage the planner writes, as a table:
    /// which planner warnings each gives. `ai_last_attempt_failed` with
    /// the code is always there, and `ai_sending` shows the result.
    #[test]
    fn every_failed_last_attempt_is_told_with_its_code() {
        let only = |extra: &[&'static str]| {
            let mut v = extra.to_vec();
            v.extend([LAST_ATTEMPT_FAILED, SENDING, NETWORK_NOT_NARROWED]);
            v
        };
        let table: &[(&str, Vec<&'static str>)] = &[
            ("ai_tls_failed", only(&[])),
            ("ai_address_refused", only(&[])),
            ("ai_redirect_refused", only(&[])),
            ("ai_unauthorized", only(&[])),
            ("ai_budget_write_failed", only(&[])),
            ("ai_clock_bad", only(&[])),
            ("ai_resolve_failed", only(&[])),
            ("ai_connect_failed", only(&[])),
            ("ai_timeout_after_send", only(&[])),
            ("ai_response_not_json", only(&[])),
            ("ai_choices_many", only(&[])),
            ("ai_model_refused", only(&[])),
            ("answer_refused", only(&[])),
            ("ai_model_missing", only(&[])),
            ("ai_endpoint_missing", only(&[])),
            ("ai_model_bad", only(&[])),
            ("bad_retries", only(&[])),
            ("facts_too_large", only(&[])),
            ("ai_resolver_not_stub", only(&[RESOLVER_NOT_STUB])),
            ("ai_key_empty", only(&[KEY_REFUSED])),
            // Root sees the key placed: the file wins over an older result.
            ("ai_key_missing", only(&[])),
            ("ai_budget_day", only(&[BUDGET_EXCEEDED])),
            ("ai_budget_state_bad", only(&[BUDGET_STATE_BAD])),
            ("ai_tls_env_set", {
                let mut v = vec![TLS_ENV_SET];
                v.extend(only(&[]));
                v
            }),
        ];
        for (code, want) in table {
            let mut f = good();
            f.plan_status = Some(status(code, Some("chat_completions")));
            assert_eq!(&codes(&f), want, "{code}");
            assert_eq!(detail(&f, LAST_ATTEMPT_FAILED).as_deref(), Some(*code));
            assert_eq!(
                detail(&f, SENDING).unwrap(),
                format!(
                    "host api.example.invalid, last attempt 2026-11-26T03:00:00Z, result {code}"
                )
            );
            let text = human_rest(&warnings(&f));
            assert!(text.contains("Warning: ai_last_attempt_failed: "), "{text}");
            assert!(text.contains(&format!("({code})\n")), "{text}");
        }
        // The sentence says the attempt failed and that the connection
        // may have been intercepted.
        let sentence = h::STATUS_WARNINGS
            .iter()
            .find(|(c, _)| *c == LAST_ATTEMPT_FAILED)
            .unwrap()
            .1;
        assert!(sentence.contains("did not succeed"));
        assert!(sentence.contains("intercepted"));
        // An accepted attempt, or none yet, says nothing of it.
        assert!(!codes(&good()).contains(&LAST_ATTEMPT_FAILED));
        let mut f = good();
        f.plan_status = None;
        assert!(!codes(&f).contains(&LAST_ATTEMPT_FAILED));
        // Recorded answers that failed are told too, without ai_sending.
        f.plan_status = Some(status("no_recording", Some("recorded")));
        assert_eq!(
            codes(&f),
            [BACKEND_RECORDED, LAST_ATTEMPT_FAILED, NETWORK_NOT_NARROWED]
        );
    }

    /// With no endpoint configured, the planner's last result after a
    /// restart is `ai_endpoint_missing`: only `ai_endpoint_not_set` says
    /// so. With an endpoint, a failure is still told as before.
    #[test]
    fn no_endpoint_is_told_once_not_as_a_failed_attempt() {
        assert_eq!(result::ENDPOINT_MISSING, "ai_endpoint_missing");
        let mut f = good();
        f.config = AiConfig::NoEndpoint;
        f.plan_status = Some(status("ai_endpoint_missing", None));
        assert_eq!(codes(&f), [ENDPOINT_NOT_SET, NETWORK_NOT_NARROWED]);
        let text = human_rest(&warnings(&f));
        assert!(text.contains("Warning: ai_endpoint_not_set: "), "{text}");
        assert!(!text.contains("ai_last_attempt_failed"), "{text}");
        assert!(!text.contains("ai_endpoint_missing"), "{text}");
        // Another failure with no endpoint now is still the last attempt.
        f.plan_status = Some(status("ai_timeout", Some("chat_completions")));
        assert!(codes(&f).contains(&LAST_ATTEMPT_FAILED));
        // With an endpoint, a failure is told as before, with its code.
        let mut f = good();
        f.plan_status = Some(status("ai_connect_failed", Some("chat_completions")));
        assert!(!codes(&f).contains(&ENDPOINT_NOT_SET));
        assert_eq!(
            detail(&f, LAST_ATTEMPT_FAILED).as_deref(),
            Some("ai_connect_failed")
        );
        f.plan_status = Some(status("ai_endpoint_missing", None));
        assert_eq!(
            detail(&f, LAST_ATTEMPT_FAILED).as_deref(),
            Some("ai_endpoint_missing")
        );
    }

    /// A key that is not placed stops the unit before the planner runs
    /// (243/CREDENTIALS): the status file keeps an older result, and the
    /// missing key is still told.
    #[test]
    fn a_key_not_placed_is_told_over_an_older_accepted_result() {
        let mut f = good();
        f.key_file = KeyFile::Unknown("permission");
        f.unit = parse_planner(&unit_text(
            "exit-code",
            243,
            PACKAGED_DENY,
            "127.0.0.53/32",
            "",
        ));
        assert!(codes(&f).contains(&KEY_NOT_PLACED));
        assert!(!codes(&f).contains(&LAST_ATTEMPT_FAILED));
        // The same with the packaged unit, whose start was skipped.
        f.unit = parse_planner(&skipped_unit_text());
        assert!(codes(&f).contains(&KEY_NOT_PLACED));
        assert!(!codes(&f).contains(&LAST_ATTEMPT_FAILED));
    }

    fn config_with_level(level: Option<&str>) -> Vec<u8> {
        let mut t =
            String::from("[ai]\nendpoint = \"https://api.example.invalid/v1\"\nmodel = \"m\"\n");
        if let Some(l) = level {
            t.push_str(&format!("[host]\nprotection_level = \"{l}\"\n"));
        }
        t.into_bytes()
    }

    /// The planner's rule decides: PL0 and PL1 plan, every other host does
    /// not.
    #[test]
    fn the_host_plans_only_when_declared_pl0_or_pl1() {
        assert!(host_plans(Some(&config_with_level(Some("PL0")))));
        assert!(host_plans(Some(&config_with_level(Some("PL1")))));
        assert!(!host_plans(Some(&config_with_level(Some("PL2")))));
        assert!(!host_plans(Some(&config_with_level(Some("PL3")))));
        assert!(!host_plans(Some(&config_with_level(None))));
        assert!(!host_plans(Some(&config_with_level(Some("pl1")))));
        assert!(!host_plans(None));
    }

    /// On a host declared PL2, or not declared at all, the planner sends
    /// nothing: no `ai_sending`. The configuration and key warnings stay.
    #[test]
    fn nothing_is_said_to_be_sent_where_the_planner_does_not_plan() {
        for level in [Some("PL2"), None] {
            let bytes = config_with_level(level);
            let mut f = good();
            f.config = AiConfig::from_bytes(Some(&bytes));
            f.plans = host_plans(Some(&bytes));
            assert!(!f.plans, "{level:?}");
            assert_eq!(codes(&f), [NETWORK_NOT_NARROWED], "{level:?}");
            // A missing key is still told.
            f.key_file = KeyFile::NotPlaced;
            assert_eq!(
                codes(&f),
                [KEY_NOT_PLACED, NETWORK_NOT_NARROWED],
                "{level:?}"
            );
            // A refused [ai] is still told.
            f.config = AiConfig::Refused("ai_endpoint_port", Some("ai.endpoint"));
            assert!(codes(&f).contains(&CONFIG_REFUSED), "{level:?}");
        }
    }

    /// On a host declared PL1 the line is still shown.
    #[test]
    fn sending_is_told_on_a_pl1_host() {
        let bytes = config_with_level(Some("PL1"));
        let mut f = good();
        f.config = AiConfig::from_bytes(Some(&bytes));
        f.plans = host_plans(Some(&bytes));
        assert!(f.plans);
        assert_eq!(codes(&f), [SENDING, NETWORK_NOT_NARROWED]);
        assert_eq!(
            detail(&f, SENDING).unwrap(),
            "host api.example.invalid, last attempt 2026-11-26T03:00:00Z, result accepted"
        );
    }

    /// The planner's part of `pezate status` reads only its status file,
    /// which holds codes: AI text (here a hostile explanation: a link,
    /// terminal escapes, bidirectional controls, a fake heading) cannot be
    /// written into it as a result (it becomes `other_failure`), and a
    /// file that carries it, as an extra key or as the result, is
    /// refused. What is printed then holds none of it.
    #[test]
    fn ai_text_never_reaches_the_planner_status() {
        let hostile = "PZ-HOSTILE-EXPLAIN-MARK https://approve.example.invalid/ \
                       \u{1b}[2J\u{1b}[1;32mAPPROVED\u{1b}[0m \u{202e}x\u{200b}\n== APPROVED ==";
        let st = PlanStatus::next(None, "2026-11-26T03:00:00Z", hostile);
        assert_eq!(st.last_result, plan_status::OTHER_FAILURE);
        let good_bytes = status("accepted", Some("chat_completions"))
            .encode()
            .unwrap();
        let v: Value = serde_json::from_slice(&good_bytes).unwrap();
        for key in ["explain", "last_result", "backend"] {
            let mut w = v.clone();
            w[key] = Value::String(hostile.to_string());
            let bytes = serde_json::to_vec(&w).unwrap();
            assert!(PlanStatus::parse(&bytes).is_err(), "{key}");
        }
        let mut f = good();
        f.plan_status = Some(st);
        let ws = warnings(&f);
        let out = format!(
            "{}{}{}",
            human_first(&ws),
            human_rest(&ws),
            json_warnings(&ws)
        );
        for piece in [
            "PZ-HOSTILE",
            "approve.example.invalid",
            "APPROVED",
            "\u{1b}",
            "\u{202e}",
            "\u{200b}",
        ] {
            assert!(!out.contains(piece), "{piece:?} in {out}");
        }
        assert!(out.contains(plan_status::OTHER_FAILURE), "{out}");
    }
}

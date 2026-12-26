// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The kinds of event the notifier writes to its audit log.
//!
//! Each line of the notifier's audit log ([`pezate_auditlog`]) has an
//! `event` field. Its value is always one of the constants below. These
//! names are stable: tests, scenario checks and log readers may match on
//! them, and they are never renamed. New kinds may be added.
//!
//! | Kind | Written when |
//! |---|---|
//! | `audit_genesis_created` | the first start made the genesis value (`genesis`); always the log's first line ([`crate::audit`]) |
//! | `notify_config_invalid` | the settings could not be used as written (`code`, `field` or `null`, `reason` or `null`; see [`crate::config`]); the journal still works |
//! | `notify_config_replaced_key` | `pezate.toml` holds a key that another key replaced (`field`, as `table.key`, one of [`pezate_config::REPLACED_KEYS`]); it was dropped and every other setting is used (see [`crate::config`]) |
//! | `notify_config_dropped_key` | `pezate.toml` holds a setting the notifier dropped for another reason than a replacement (`field`, as `table.key` or `host`; `reason`, the code the strict reader refuses it with, [`pezate_config::dropped_reason`]: `not_supported`, `bad_protection_level` or `bad_toml`); every other setting is used (see [`crate::config`]) |
//! | `openat2_fallback` | once per run, after `notify_config_invalid`, when `openat2` answered `ENOSYS` while the settings were read and the files were opened by [`pezate_safe_open`]'s component walk, with the same checks (`code` `openat2_fallback`; see [`crate::run::Settings::openat2_fallback`]); nothing is refused |
//! | `notify_cursor_reset` | the cursor file could not be used (`code`: `cursor_missing` when the log exists but the cursor does not, or why it was refused); the run goes on as a first run |
//! | `notify_spool_missing` | the spool directory does not exist (`dir`) |
//! | `notify_spool_refused` | the spool directory was refused (`dir`, `code`) |
//! | `notify_refused` | a spool file was refused and skipped (`file`, `code`) |
//! | `notify_gap` | ids are missing between the cursor and the next file (`from`, `to`, `count`) |
//! | `notify_cursor_ahead` | every spool id is below the cursor (`cursor`, `highest`); nothing is handled |
//! | `collect_status_refused` | the collector's status file was refused (`code`) |
//! | `plan_status_refused` | the planner's status file was refused (`code`) |
//! | `notify_fact` | a fact of the collector's or the planner's status is to be told (`kind`, `codes`); the payload's `audit` points here |
//! | `notify_sent` | a payload was delivered (`id`, `kind`, `channel`; on the webhook also `attempt`, `target_host`, `http_status`, `ms`, `body_sha256`, never the URL path or the key) |
//! | `notify_send_failed` | a payload could not be delivered on a channel that does not retry (`id`, or `null` when it had none yet, `kind`, `channel`, `code`; with `code` `host_id_unknown` also `reason`, the host id file's refusal code) |
//! | `notify_failed` | one attempt on a channel that retries (the webhook) failed (`id`, `kind`, `channel`, `code`, `attempt` from 1, `next_attempt`: the earliest time of the next, or `null` after the last) |
//! | `notify_gave_up` | a delivery on a channel that retries will not be tried again (`id`, `kind`, `channel`, `code`, `attempts`); `code` is the last failure's, `channel_off` when the channel is no longer configured, or `pending_full` when more than [`crate::cursor::MAX_PENDING`] wait (the least severe are given up first, the oldest first among them) |
//! | `notify_deferred` | after a failure, a channel's other deliveries of the run were kept for the next run without an attempt (`channel`, `count`, `code`: the failure's) |
//! | `notify_suppressed` | payloads were not delivered by the rate limit (`count`, `reason`: `collapsed` or `hourly_limit`) |
//! | `notify_cursor_write_failed` | the cursor could not be written (`code`); the run exits 1 |
//!
//! No line carries text from a spool file or the status file: only names
//! fixed by this crate, ids, counts, checked kinds and codes.

/// The first start created the audit log's genesis value.
pub const AUDIT_GENESIS_CREATED: &str = pezate_auditlog::start::GENESIS_CREATED;
/// The settings could not be used as written.
pub const NOTIFY_CONFIG_INVALID: &str = "notify_config_invalid";
/// A key that another key replaced was dropped from the settings.
pub const NOTIFY_CONFIG_REPLACED_KEY: &str = "notify_config_replaced_key";
/// A setting was dropped from the settings for another reason than a
/// replacement (for example `not_supported`).
pub const NOTIFY_CONFIG_DROPPED_KEY: &str = "notify_config_dropped_key";
/// The settings' files were opened by the component walk, as `openat2`
/// answered `ENOSYS`. Equal to [`pezate_safe_open::FALLBACK_CODE`].
pub const OPENAT2_FALLBACK: &str = "openat2_fallback";
/// The cursor could not be used; the run starts over.
pub const NOTIFY_CURSOR_RESET: &str = "notify_cursor_reset";
/// The spool directory does not exist.
pub const NOTIFY_SPOOL_MISSING: &str = "notify_spool_missing";
/// The spool directory was refused.
pub const NOTIFY_SPOOL_REFUSED: &str = "notify_spool_refused";
/// A spool file was refused.
pub const NOTIFY_REFUSED: &str = "notify_refused";
/// Ids are missing.
pub const NOTIFY_GAP: &str = "notify_gap";
/// The spool's ids are all below the cursor.
pub const NOTIFY_CURSOR_AHEAD: &str = "notify_cursor_ahead";
/// The collector's status file was refused.
pub const COLLECT_STATUS_REFUSED: &str = "collect_status_refused";
/// The planner's status file was refused.
pub const PLAN_STATUS_REFUSED: &str = "plan_status_refused";
/// A collector or planner fact is to be told.
pub const NOTIFY_FACT: &str = "notify_fact";
/// A payload was delivered.
pub const NOTIFY_SENT: &str = "notify_sent";
/// A payload could not be delivered.
pub const NOTIFY_SEND_FAILED: &str = "notify_send_failed";
/// One attempt on a channel that retries failed.
pub const NOTIFY_FAILED: &str = "notify_failed";
/// A delivery will not be tried again.
pub const NOTIFY_GAVE_UP: &str = "notify_gave_up";
/// Deliveries were kept for the next run without an attempt.
pub const NOTIFY_DEFERRED: &str = "notify_deferred";
/// Payloads were held back by the rate limit.
pub const NOTIFY_SUPPRESSED: &str = "notify_suppressed";
/// The cursor could not be written.
pub const NOTIFY_CURSOR_WRITE_FAILED: &str = "notify_cursor_write_failed";

/// Every kind, in the order of the table above.
pub const ALL: &[&str] = &[
    AUDIT_GENESIS_CREATED,
    NOTIFY_CONFIG_INVALID,
    NOTIFY_CONFIG_REPLACED_KEY,
    NOTIFY_CONFIG_DROPPED_KEY,
    OPENAT2_FALLBACK,
    NOTIFY_CURSOR_RESET,
    NOTIFY_SPOOL_MISSING,
    NOTIFY_SPOOL_REFUSED,
    NOTIFY_REFUSED,
    NOTIFY_GAP,
    NOTIFY_CURSOR_AHEAD,
    COLLECT_STATUS_REFUSED,
    PLAN_STATUS_REFUSED,
    NOTIFY_FACT,
    NOTIFY_SENT,
    NOTIFY_SEND_FAILED,
    NOTIFY_FAILED,
    NOTIFY_GAVE_UP,
    NOTIFY_DEFERRED,
    NOTIFY_SUPPRESSED,
    NOTIFY_CURSOR_WRITE_FAILED,
];

/// Whether `s` is one of [`ALL`].
pub fn is_known(s: &str) -> bool {
    ALL.contains(&s)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]
    use super::*;

    #[test]
    fn all_unique_and_valid() {
        for (i, k) in ALL.iter().enumerate() {
            assert!(!ALL[..i].contains(k), "duplicate kind {k}");
            assert!(pezate_auditlog::is_event(k), "not a valid event {k}");
            assert!(is_known(k));
        }
    }

    #[test]
    fn fallback_kind_is_the_shared_code() {
        assert_eq!(OPENAT2_FALLBACK, pezate_safe_open::FALLBACK_CODE);
    }

    /// Every audit call names its kind through a constant of this module
    /// (no string literal), and every constant is used.
    #[test]
    fn run_logs_only_listed_kinds() {
        let src = [include_str!("run.rs"), include_str!("audit.rs")].concat();
        let calls: Vec<&str> = src
            .match_indices(".record(")
            .map(|(i, _)| {
                let rest = &src[i + ".record(".len()..];
                rest[..rest.find(',').unwrap()].trim()
            })
            .filter(|c| *c != "event")
            .collect();
        for c in &calls {
            let name = c
                .strip_prefix("event_kind::")
                .unwrap_or_else(|| panic!("audit kind not from event_kind: {c}"));
            assert!(
                ALL.iter().any(|k| k.to_ascii_uppercase() == name),
                "unlisted constant {name}"
            );
        }
        for k in ALL {
            let constant = format!("event_kind::{}", k.to_ascii_uppercase());
            assert!(calls.contains(&constant.as_str()), "{k} is never logged");
        }
    }
}

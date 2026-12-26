// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The kinds of event the planner writes to its audit log.
//!
//! Each line of the planner's audit log ([`pezate_auditlog`]) has an
//! `event` field. Its value is always one of the constants below. These
//! names are stable: tests, scenario checks and log readers may match on
//! them, and they are never renamed. New kinds may be added.
//!
//! | Kind | Written when |
//! |---|---|
//! | `audit_genesis_created` | the first start made the genesis value (`genesis`); always the log's first line ([`pezate_auditlog::start`]) |
//! | `model_request` | before a model call: the full request (`model`, `system`, `user`, `max_output_tokens`), `request_sha256` and `attempt` (1 for the first call); for the endpoint also `sent`, what goes on the wire: `body_sha256` and `body_bytes` of the exact body bytes, and the `max_tokens` and `stream` it carries |
//! | `model_backend` | once per run, before the first `model_request`: which backend (`backend`: `chat_completions` or `recorded`); for `chat_completions` the endpoint's host (`endpoint_host`; not its path), `model`, `timeout_sec`, `retries`, `connect_timeout_sec`; for `recorded` the directory (`recordings`). Never anything about the key |
//! | `model_setup_failed` | the backend could not be made, so nothing was sent (`backend`, `code`: `ai_tls_env_set`, the key's code, `ai_endpoint_missing`, `ai_model_missing` or `ai_tls_setup`); the run ends with exit status 1 |
//! | `model_transport_retry` | an exchange with the endpoint failed before any request byte was written and is tried again (`attempt`, `try` from 1, `code`, `wait_sec`) |
//! | `model_budget_exceeded` | a call limit was reached, so no exchange was started (`scope`: `run` or `day`, `used`, `limit`, `window_reopens_at` for `day`); see [`crate::ai_budget`] |
//! | `model_error` | the model call failed (`code`, `attempt`; with `chat_completions` also `http_status` when there was one and `tries`, both integers, and the run's token totals `run_input_tokens` and `run_output_tokens` with the worst case of an exchange whose answer was not read) |
//! | `model_response` | the model answered (`response_sha256`, size, the text when at most 32 KiB, tokens, `attempt`; with `chat_completions` also `finish_reason`, `usage_missing` (the tokens are then the worst case), `http_status`, `body_bytes`, `tries`, `run_input_tokens`, `run_output_tokens`) |
//! | `plan_retry` | scripts in the answer were turned away and the model is asked again (`code`, `retry` from 1, `max_retries`, `faults`: each `step`, `code`, `line`, `column`); the next `model_request` is the follow-up |
//! | `plan_refused` | the answer was refused (`code`, `step`, `record`, tokens, `retries`, and `faults` when scripts were turned away) |
//! | `script_bundle_made` | before `plan_made`, once per script step of the accepted answer: `step`, the hashes and sizes the step binds, `effects` (the parser's text form) and `flags` |
//! | `affected_not_planned` | before `plan_made`, when the accepted procedure leaves out affected packages (no upgrade step names them; [`crate::not_planned`]): every such package (`package`, `installed`, `fixed`, `open_cves`), in name order, with `plan_id`, `total`, `part` from 1 and `parts`, at most 64 packages per line ([`crate::not_planned::events`]); the procedure itself holds the count and the first 20 |
//! | `apt_lists_read` | before the first `model_request`, once per run that asks the model (the lists are read before the `planning_unchanged` decision, whose key covers what they say, but a run that skips the model does not log the reading): the reading of the host's apt lists for the newest version of each affected package ([`crate::apt_lists`]): `plan_id`, `state` (`read` or `unknown`), `code` (why unknown, else null), `complete`, `lists_used`, `lists_not_automatic`, `lists_skipped`, `bytes`, and how many affected packages are `packages_known`, `packages_not_listed`, `packages_unknown`; counts and fixed codes only, never a name or a version from the lists |
//! | `upgrade_step_refused` | before `plan_made`, once per upgrade step of the accepted answer that was left out of the procedure because the apt lists cannot serve it ([`crate::candidate`]): `plan_id`, `step` (its index in the answer), `package`, `code` (`no_candidate` or `candidate_below_fixed`); the package is then in `affected_not_planned` |
//! | `plan_made` | the answer was accepted; the plan's metadata (with `retries`) |
//! | `plan_submitted` | the executor accepted the submission (`plan_id`; for Depth-A (irreversible apply), on a host where restore points are turned off, also `stage` `apply_irreversible` and `stage_reasons` with `restore_disabled_by_admin`) |
//! | `plan_stored_for_hand_off` | the executor accepted the submission but stored it for a person to run, never to be applied by pezate (stage 2): `plan_id`, `reasons` (the executor's codes, such as `outside_restore_scope` or `restore_point_unavailable`). The person writes it out with `pezate hand-off` |
//! | `submit_failed` | the submission failed (`code`, `executor_code`) |
//! | `executor_config_stale` | right after `submit_failed`, when the executor refused with `config_stale`: it still uses an older configuration than the one this run used (`plan_id`, `config_sha256` of the bytes this run read); restart `pezated-exec` once no procedure runs |
//! | `submit_withheld` | the plan was not sent, as the executor cannot run it yet (`code` `level_b_not_yet_executable`) |
//! | `feed_read` | with `--feed-dir`, once per feed read, before anything else is logged (`source`, `sha256` of the feed file as read, `input_sha256`, `records`); `sha256` equals the collector's `feed_written` `sha256` for the same file |
//! | `feeds_stale` | with `--feed-dir`, after the `feed_read` lines, when the feeds are stale ([`crate::feeds::stale`]): `warnings`, each `code`, `source`, `detail`; planning goes on and the person who approves sees it in `pezate status` |
//! | `openat2_fallback` | once per run, after the `feed_read` and `feeds_stale` lines, when `openat2` answered `ENOSYS` and the feeds were opened by [`pezate_safe_open`]'s component walk ([`crate::feeds::fallback_event`]): `code` `openat2_fallback`; nothing is refused, the line says which way files were opened |
//! | `plan_status_written` | after a model call, the status file was written (`file`, `sha256`, `result`, `consecutive_ai_failures`); see [`crate::status_file`] |
//! | `plan_status_skipped` | the status directory does not exist, so no status file was written (`dir`, `code` `status_dir_missing`) |
//! | `plan_status_reset` | the previous status file could not be used (`file`, `code`); the count starts again |
//! | `plan_status_failed` | the status file could not be written (`file`, `code`); the run goes on |
//! | `fixed_sources` | when there is something to plan, right after `request_written`, or before the first `model_request`: for each affected package, which record set its highest `fixed` (`plan_id`, `part` from 1, `parts`, `packages`: each `package`, `fixed`, `cve`), at most 64 packages per line ([`crate::fixed_sources`]); never part of a request |
//! | `planning_skipped` | the host is not declared `PL0` or `PL1` in `[host] protection_level` (declared `PL2` or higher, not declared, or invalid), so no model is asked and no plan is made (`reason` `protection_level_not_preview`, `protection_level`: the declaration's code, `PL0` to `PL3`, `not_declared` or `invalid`, never the value read from the file; `effective_protection_level`; `protection_level_declared`); the run ends with exit status 0 |
//! | `planning_unchanged` | the request is the same as the one that made the plan the previous run submitted, that call was less than 23 hours ago, and the executor, asked on `plan.sock` (`status`), still shows that plan as `pending`, so no model is asked, no call is counted and no plan file is written ([`crate::last_request`]): `plan_id` of this run, `previous_plan_id`, `consecutive_skips` from 1, `unchanged_key` (`sha256:...`, the key compared), `last_call_at` and `previous_plan_state` `pending`; the run ends with exit status 0. When the model is asked instead, `model_backend` carries `last_request` (`model_setup_failed` does not: the record is consulted only once the backend is made, so a setup failure ends the run before that decision), why: `previous_not_plan`, `request_changed`, `recall_after_23h`, `clock_went_back`, `previous_plan_not_waiting`, `previous_plan_state_unknown`, `key_unavailable`, `ai_last_request_missing` or `ai_last_request_bad`; with the last two before it, `previous_plan_state` (the executor's state word, such as `rejected`, `expired` or `done`, or the failure's code, such as `unknown_plan` or `connect_failed`); and `last_request_write` `ai_last_request_write_failed` when the record could not be marked |
//! | `request_written` | `--write-request` wrote the request file (`plan_id`, `request_key`, `request_sha256`, `inventory_hash`); the body is in the file, not the log |

/// The model backend of the run.
pub const MODEL_BACKEND: &str = "model_backend";
/// The model backend could not be made.
pub const MODEL_SETUP_FAILED: &str = "model_setup_failed";
/// A failed exchange is tried again.
pub const MODEL_TRANSPORT_RETRY: &str = "model_transport_retry";
/// A call limit was reached.
pub const MODEL_BUDGET_EXCEEDED: &str = "model_budget_exceeded";

/// The first start created the audit log's genesis value. Equal to
/// [`pezate_auditlog::start::GENESIS_CREATED`], as in every daemon's log.
pub const AUDIT_GENESIS_CREATED: &str = pezate_auditlog::start::GENESIS_CREATED;
/// The request about to be sent to a model, in full.
pub const MODEL_REQUEST: &str = "model_request";
/// The model call failed.
pub const MODEL_ERROR: &str = "model_error";
/// The model answered.
pub const MODEL_RESPONSE: &str = "model_response";
/// Scripts were turned away; the model is asked again.
pub const PLAN_RETRY: &str = "plan_retry";
/// The model's answer was refused.
pub const PLAN_REFUSED: &str = "plan_refused";
/// The bundle of one script step was made.
pub const SCRIPT_BUNDLE_MADE: &str = "script_bundle_made";
/// The accepted procedure leaves out affected packages.
pub const AFFECTED_NOT_PLANNED: &str = "affected_not_planned";
/// The model's answer was accepted as a plan.
pub const PLAN_MADE: &str = "plan_made";
/// The plan was submitted to the executor.
pub const PLAN_SUBMITTED: &str = "plan_submitted";
/// The executor stored the plan for a person to run (stage 2).
pub const PLAN_STORED_FOR_HAND_OFF: &str = "plan_stored_for_hand_off";
/// The submission to the executor failed.
pub const SUBMIT_FAILED: &str = "submit_failed";
/// The executor refused the submission as made from another
/// configuration than the one it loaded (`config_stale`). Equal to
/// [`pezate_plan_model::config_hash::EXECUTOR_CONFIG_STALE`].
pub const EXECUTOR_CONFIG_STALE: &str = "executor_config_stale";
/// The plan was not sent: the executor cannot run it yet.
pub const SUBMIT_WITHHELD: &str = "submit_withheld";
/// A feed of the collector was read.
pub const FEED_READ: &str = "feed_read";
/// The feeds read are stale.
pub const FEEDS_STALE: &str = "feeds_stale";
/// The feeds were opened by the component walk, as `openat2` answered
/// `ENOSYS`. Equal to [`pezate_safe_open::FALLBACK_CODE`].
pub const OPENAT2_FALLBACK: &str = "openat2_fallback";
/// The planner's status file was written.
pub const PLAN_STATUS_WRITTEN: &str = "plan_status_written";
/// The status directory does not exist.
pub const PLAN_STATUS_SKIPPED: &str = "plan_status_skipped";
/// The previous status file could not be used.
pub const PLAN_STATUS_RESET: &str = "plan_status_reset";
/// The status file could not be written.
pub const PLAN_STATUS_FAILED: &str = "plan_status_failed";
/// Which record set each affected package's highest `fixed`.
pub const FIXED_SOURCES: &str = "fixed_sources";
/// The request was written to a file instead of being sent.
pub const REQUEST_WRITTEN: &str = "request_written";

/// The host's apt lists were read for the newest versions.
pub const APT_LISTS_READ: &str = "apt_lists_read";
/// An upgrade step was left out: the apt lists cannot serve it.
pub const UPGRADE_STEP_REFUSED: &str = "upgrade_step_refused";

/// No model was asked: the host is not declared `PL0` or `PL1`.
pub const PLANNING_SKIPPED: &str = "planning_skipped";
/// No model was asked: nothing changed since the plan waiting for
/// approval ([`crate::last_request`]).
pub const PLANNING_UNCHANGED: &str = "planning_unchanged";

/// Every kind, in the order of the table above.
pub const ALL: &[&str] = &[
    AUDIT_GENESIS_CREATED,
    MODEL_REQUEST,
    MODEL_ERROR,
    MODEL_RESPONSE,
    PLAN_RETRY,
    PLAN_REFUSED,
    SCRIPT_BUNDLE_MADE,
    AFFECTED_NOT_PLANNED,
    PLAN_MADE,
    PLAN_SUBMITTED,
    PLAN_STORED_FOR_HAND_OFF,
    SUBMIT_FAILED,
    EXECUTOR_CONFIG_STALE,
    SUBMIT_WITHHELD,
    FEED_READ,
    FEEDS_STALE,
    OPENAT2_FALLBACK,
    PLAN_STATUS_WRITTEN,
    PLAN_STATUS_SKIPPED,
    PLAN_STATUS_RESET,
    PLAN_STATUS_FAILED,
    FIXED_SOURCES,
    APT_LISTS_READ,
    UPGRADE_STEP_REFUSED,
    PLANNING_SKIPPED,
    PLANNING_UNCHANGED,
    REQUEST_WRITTEN,
    MODEL_BACKEND,
    MODEL_SETUP_FAILED,
    MODEL_TRANSPORT_RETRY,
    MODEL_BUDGET_EXCEEDED,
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
    fn all_unique_and_snake_case() {
        for (i, k) in ALL.iter().enumerate() {
            assert!(!ALL[..i].contains(k), "duplicate kind {k}");
            assert!(pezate_auditlog::is_event(k), "not a valid event {k}");
            assert!(
                k.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
                "not snake_case: {k}"
            );
            assert!(!k.starts_with('_') && !k.ends_with('_') && !k.contains("__"));
        }
    }

    #[test]
    fn fallback_kind_is_the_shared_code() {
        assert_eq!(OPENAT2_FALLBACK, pezate_safe_open::FALLBACK_CODE);
        assert_eq!(
            EXECUTOR_CONFIG_STALE,
            pezate_plan_model::config_hash::EXECUTOR_CONFIG_STALE
        );
    }

    /// Every audit call in the binary (and the status file it writes)
    /// names its kind through a constant of this module (no string
    /// literal), and every constant is used there. The binary tests also
    /// check each logged line against [`is_known`].
    #[test]
    fn binary_logs_only_listed_kinds() {
        let src = [include_str!("run.rs"), include_str!("status_file.rs")].concat();
        let calls: Vec<&str> = src
            .match_indices("audit(")
            .map(|(i, _)| {
                let rest = &src[i + "audit(".len()..];
                rest[..rest.find(',').unwrap()].trim()
            })
            .collect();
        assert!(calls.len() >= ALL.len(), "{calls:?}");
        for c in &calls {
            let name = c
                .strip_prefix("event_kind::")
                .unwrap_or_else(|| panic!("audit kind not from event_kind: {c}"));
            // Constants are named after their value in upper case.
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

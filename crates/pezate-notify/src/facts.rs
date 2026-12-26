// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The facts the notifier tells: the collector's from `collect-status.json`
//! (read strictly with [`pezate_plan_model::collect_status::read_file`],
//! the same reader as `pezate status`), the same rules as the CLI's
//! warnings of the same names:
//!
//! - `feed_stale`: a source whose last success is older than
//!   [`FEED_STALE_SECS`]. Its codes are the last result codes of the
//!   stale sources that are not `written` (why the collector fails), each
//!   once, as [`collector_code`] gives them (a code that is not on its
//!   closed list is sent as [`OTHER_FAILURE`]). It also holds when the file itself is old
//!   ([`CollectStatus::is_old`]: the fetcher's timer, which starts the
//!   collector, has stopped), with the code
//!   [`STATUS_STALE`]
//!   first;
//! - `os_support_ending`: the OS support fact is `ending_soon` or `ended`
//!   (also `ending_soon` whose end has passed since). Its code is
//!   `os_support_ending_soon` or `os_support_ended`;
//! - `osv_records_skipped`: a source's last import left out notices
//!   (`last_import.skipped` above 0; the CLI's `Skipped notices` line).
//!   Its codes are the skip codes of those sources (`record_too_large`,
//!   `too_many_cves`), each once, then `skipped_<n>`, the total, and,
//!   when some are for a Linux kernel package (`kernel_skipped`), the
//!   code `kernel_notices_skipped` and `kernel_<n>`. Only counts and
//!   codes: the IDs stay in the collector's journal and audit log;
//!
//! and the planner's from `plan-status.json` (read strictly with
//! [`pezate_plan_model::plan_status::read_file`], owned by `pezate`):
//!
//! - `ai_unavailable`: [`PlanStatus::ai_unavailable`] gives a reason: the
//!   AI step failed
//!   [`AI_FAILURES_THRESHOLD`](pezate_plan_model::plan_status::AI_FAILURES_THRESHOLD)
//!   times in a row (`ai_failed_repeatedly`), or it is failing and has not
//!   succeeded for
//!   [`AI_NO_SUCCESS_SECS`](pezate_plan_model::plan_status::AI_NO_SUCCESS_SECS)
//!   (`ai_no_success_24h`). Its codes are the
//!   reasons, then the last failure's code as [`planner_code`] gives it
//!   (a code that is not on its closed list is sent as [`OTHER_FAILURE`]).
//!
//! The status files are written by unprivileged services (the collector
//! parses downloaded advisories, the planner talks to an AI model), and
//! their reader checks a result code for its form only. A service that
//! was taken over could so put any short lower-case words in a
//! notification that leaves the host. Only the codes of the closed lists
//! here are sent as they are; `pezate status` still shows the code
//! itself.
//!
//! Each is told at most once per [`REPEAT_SECS`] while it holds; when it
//! no longer holds, its time in the cursor is cleared, so the next time
//! it holds is told at once.

use pezate_plan_model::collect_status::{
    is_fetch_failure, is_osv_fallback_reason, is_skip_code, CollectStatus, FEED_FIRST_FILL,
    FEED_STALE_SECS, SOURCE_OFF, STATUS_STALE, WRITTEN,
};
use pezate_plan_model::notify::{is_code, Kind, MAX_CODES};
use pezate_plan_model::os_support::{ENDED, ENDING_SOON};
use pezate_plan_model::plan_status::{PlanStatus, ACCEPTED, ANSWER_REFUSED};

use crate::clock;

/// A fact is told again after this many seconds while it holds.
pub const REPEAT_SECS: i64 = 24 * 3600;
/// The code of an OS support fact `ending_soon`.
pub const OS_SUPPORT_ENDING_SOON: &str = "os_support_ending_soon";
/// The code of an OS support fact `ended`.
pub const OS_SUPPORT_ENDED: &str = "os_support_ended";
/// The code of an `osv_records_skipped` fact some of whose notices are
/// for a Linux kernel package (the CLI's warning of the same name).
pub const KERNEL_NOTICES_SKIPPED: &str = "kernel_notices_skipped";

/// The code sent in place of a status file's result code that is not on
/// the closed list of its writer ([`collector_code`], [`planner_code`]).
pub const OTHER_FAILURE: &str = "other_failure";

/// The collector's result codes that a `feed_stale` fact may carry as
/// they are, besides the fetcher's failure codes ([`is_fetch_failure`])
/// and the reasons for leaving the OSV input ([`is_osv_fallback_reason`]):
/// whether the fetcher's files vouch for the input, why the input file
/// could not be used, and the reader's limits.
pub const COLLECTOR_CODES: &[&str] = &[
    OTHER_FAILURE,
    SOURCE_OFF,
    FEED_FIRST_FILL,
    "fetch_state_missing",
    "fetch_state_unusable",
    "fetch_no_success",
    "fetch_time_future",
    "fetch_record_missing",
    "fetch_record_unusable",
    "fetch_record_mismatch",
    "fetch_manifest_unusable",
    "fetch_manifest_incomplete",
    "fetch_manifest_missing",
    "fetch_file_mismatch",
    "release_unknown",
    "feed_invalid",
    "source_missing",
    "source_not_file",
    "source_unreadable",
    "source_writable",
    "source_wrong_owner",
    "gzip_input_too_large",
    "gzip_header",
    "gzip_corrupt",
    "gzip_truncated",
    "gzip_crc",
    "gzip_length",
    "gzip_trailing",
    "gzip_too_large",
    "gzip_ratio",
    "bad_json",
    "not_utf8",
    "duplicate_key",
    "too_deep",
    "too_large",
    "too_many_items",
    "too_many_records",
    "too_many_feed_records",
    "value_too_large",
    "string_too_long",
];

/// The planner's result codes that an `ai_unavailable` fact may carry as
/// they are: the refusal of an answer, the model call's failure codes, and
/// the codes of a run stopped before the call (its settings, key, budget
/// or request).
pub const PLANNER_CODES: &[&str] = &[
    OTHER_FAILURE,
    ANSWER_REFUSED,
    "no_recording",
    "ai_address_refused",
    "ai_answer_truncated",
    "ai_bad_response",
    "ai_body_too_large",
    "ai_budget_day",
    "ai_budget_run",
    "ai_budget_state_bad",
    "ai_budget_write_failed",
    "ai_ca_file_not_supported",
    "ai_calls_override_refused",
    "ai_choice_bad",
    "ai_choices_many",
    "ai_choices_missing",
    "ai_chunked_refused",
    "ai_clock_bad",
    "ai_connect_failed",
    "ai_connect_timeout",
    "ai_content_bad",
    "ai_content_encoding",
    "ai_content_missing",
    "ai_endpoint_full_path",
    "ai_endpoint_ip_literal",
    "ai_endpoint_missing",
    "ai_endpoint_not_https",
    "ai_endpoint_port",
    "ai_endpoint_query",
    "ai_endpoint_userinfo",
    "ai_finish_reason",
    "ai_finish_reason_bad",
    "ai_head_too_large",
    "ai_http_status",
    "ai_key_link",
    "ai_key_missing",
    "ai_key_read_failed",
    "ai_language_name_bad",
    "ai_language_name_missing",
    "ai_language_name_unused",
    "ai_language_not_supported",
    "ai_last_request_bad",
    "ai_last_request_missing",
    "ai_last_request_override_refused",
    "ai_last_request_write_failed",
    "ai_model_bad",
    "ai_model_missing",
    "ai_model_refused",
    "ai_now_override_refused",
    "ai_provider_not_supported",
    "ai_rate_limited",
    "ai_redirect_refused",
    "ai_request_bad_header",
    "ai_request_encode",
    "ai_request_system_mismatch",
    "ai_request_too_large",
    "ai_resolve_failed",
    "ai_resolver_not_stub",
    "ai_response_duplicate_key",
    "ai_response_not_json",
    "ai_response_not_object",
    "ai_response_too_deep",
    "ai_response_too_large",
    "ai_run_deadline",
    "ai_send_failed",
    "ai_server_error",
    "ai_timeout",
    "ai_timeout_after_send",
    "ai_tls_env_set",
    "ai_tls_failed",
    "ai_tls_setup",
    "ai_unauthorized",
    "ai_usage_bad",
];

/// The code a `feed_stale` fact carries for a source's result code `c`:
/// `c` itself when it is on the collector's closed list
/// ([`COLLECTOR_CODES`], the fetcher's failure codes, the reasons for
/// leaving the OSV input), else [`OTHER_FAILURE`].
pub fn collector_code(c: &str) -> &str {
    if COLLECTOR_CODES.contains(&c) || is_fetch_failure(c) || is_osv_fallback_reason(c) {
        c
    } else {
        OTHER_FAILURE
    }
}

/// The code an `ai_unavailable` fact carries for the planner's result
/// code `c`: `c` itself when it is on [`PLANNER_CODES`], else
/// [`OTHER_FAILURE`].
pub fn planner_code(c: &str) -> &str {
    if PLANNER_CODES.contains(&c) {
        c
    } else {
        OTHER_FAILURE
    }
}

/// The code of an `osv_records_skipped` fact that tells how many notices
/// were left out: `skipped_<n>`, decimal.
pub fn skipped_code(n: u64) -> String {
    format!("skipped_{n}")
}

/// The code that tells how many of them are for a Linux kernel package:
/// `kernel_<n>`, decimal.
pub fn kernel_code(n: u64) -> String {
    format!("kernel_{n}")
}

/// One fact that holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fact {
    /// [`Kind::FeedStale`], [`Kind::OsSupportEnding`],
    /// [`Kind::OsvRecordsSkipped`] or [`Kind::AiUnavailable`].
    pub kind: Kind,
    /// Its codes, checked, each once.
    pub codes: Vec<String>,
}

/// The collector's fact kinds, in the order they are told.
pub const KINDS: &[Kind] = &[
    Kind::FeedStale,
    Kind::OsSupportEnding,
    Kind::OsvRecordsSkipped,
];
/// The planner's fact kinds.
pub const PLAN_KINDS: &[Kind] = &[Kind::AiUnavailable];

/// The planner's facts of `s` that hold at `now` (seconds since 1970).
pub fn derive_plan(s: &PlanStatus, now: i64) -> Vec<Fact> {
    let why = s.ai_unavailable(now);
    if why.is_empty() {
        return Vec::new();
    }
    let mut codes: Vec<String> = why.iter().map(|c| (*c).to_string()).collect();
    let last = &s.last_result;
    if last != ACCEPTED && is_code(last) {
        let c = planner_code(last).to_string();
        if !codes.contains(&c) {
            codes.push(c);
        }
    }
    vec![Fact {
        kind: Kind::AiUnavailable,
        codes,
    }]
}

/// The facts of `s` that hold at `now` (seconds since 1970).
pub fn derive(s: &CollectStatus, now: i64) -> Vec<Fact> {
    let mut out = Vec::new();
    let mut stale = s.is_old(now);
    let mut codes: Vec<String> = Vec::new();
    if stale {
        codes.push(STATUS_STALE.to_string());
    }
    for e in &s.sources {
        let Some(t) = e.last_success.as_deref().and_then(clock::parse) else {
            continue;
        };
        if now - t > FEED_STALE_SECS {
            stale = true;
            let c = &e.last_result;
            if c != WRITTEN && is_code(c) {
                let c = collector_code(c).to_string();
                if !codes.contains(&c) && codes.len() < MAX_CODES {
                    codes.push(c);
                }
            }
        }
    }
    if stale {
        out.push(Fact {
            kind: Kind::FeedStale,
            codes,
        });
    }
    if let Some(f) = &s.os_support {
        let passed = f
            .deciding_eol()
            .and_then(clock::day_of)
            .is_some_and(|d| d < now.div_euclid(86_400));
        let code = if f.status == ENDED || (f.status == ENDING_SOON && passed) {
            Some(OS_SUPPORT_ENDED)
        } else if f.status == ENDING_SOON {
            Some(OS_SUPPORT_ENDING_SOON)
        } else {
            None
        };
        if let Some(c) = code {
            out.push(Fact {
                kind: Kind::OsSupportEnding,
                codes: vec![c.to_string()],
            });
        }
    }
    if let Some(f) = skipped(s) {
        out.push(f);
    }
    out
}

/// The `osv_records_skipped` fact of `s`, when a source's last import
/// left out notices. The file's values are checked, and counted again
/// with saturation.
fn skipped(s: &CollectStatus) -> Option<Fact> {
    let (mut total, mut kernel) = (0u64, 0u64);
    let mut codes: Vec<String> = Vec::new();
    for i in s.sources.iter().filter_map(|e| e.last_import.as_ref()) {
        if i.skipped == 0 {
            continue;
        }
        total = total.saturating_add(i.skipped);
        kernel = kernel.saturating_add(i.kernel_skipped.unwrap_or(0));
        if let Some(c) = i.skipped_code.as_ref().filter(|c| is_skip_code(c)) {
            if !codes.contains(c) {
                codes.push(c.clone());
            }
        }
    }
    if total == 0 {
        return None;
    }
    codes.push(skipped_code(total));
    if kernel > 0 {
        codes.push(KERNEL_NOTICES_SKIPPED.to_string());
        codes.push(kernel_code(kernel));
    }
    codes.truncate(MAX_CODES);
    Some(Fact {
        kind: Kind::OsvRecordsSkipped,
        codes,
    })
}

/// Whether a fact last told at `last` is due at `now`.
pub fn due(last: Option<&str>, now: i64) -> bool {
    match last.and_then(clock::parse) {
        None => true,
        // A time in the future (the clock went back) is not trusted.
        Some(t) => now - t >= REPEAT_SECS || t > now,
    }
}

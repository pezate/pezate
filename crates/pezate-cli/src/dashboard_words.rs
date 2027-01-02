// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The fixed words of the top line, the Menu's descriptions, the
//! warnings and values of the Server and Flow panes, the Details page
//! and the help's list of commands of `pezate dashboard`, each with its
//! key in the tables of `pezate-i18n` (under `dash.`). The codes, the
//! labels `OK`, `WARN` and `STOP`, the commands and the times stay as
//! they are in every language.

use pezate_i18n::Lang;

/// The top line: run fetch.
pub const TOP_RUN_FETCH: &str =
    "Running: looking for updates since {time}, 1/3 download (may take 10+ min)";
/// The top line: run collect.
pub const TOP_RUN_COLLECT: &str = "Running: looking for updates since {time}, 2/3 reading the data";
/// The top line: run plan.
pub const TOP_RUN_PLAN: &str = "Running: looking for updates since {time}, 3/3 planning";
/// The top line: run first fill.
pub const TOP_RUN_FIRST_FILL: &str =
    "Running: first fill of the security data since {time} (2 to 3 hours)";
/// The top line: run apply.
pub const TOP_RUN_APPLY: &str = "Running: applying a plan. See the Apply pane.";
/// The top line: run rollback.
pub const TOP_RUN_ROLLBACK: &str = "Running: rolling back a plan. See the Apply pane.";
/// The top line: end new.
pub const TOP_END_NEW: &str = "OK Search finished at {time}: {n} new, listed below.";
/// The top line: end none.
pub const TOP_END_NONE: &str = "OK Search finished at {time}: no new plan.";
/// The top line: end none warn.
pub const TOP_END_NONE_WARN: &str =
    "WARN Search finished at {time}: no new plan, with warnings (see Flow).";
/// The top line: end recent.
pub const TOP_END_RECENT: &str =
    "OK Search ended {time}: data is recent, not downloaded again. No new plan.";
/// The top line: end backing off.
pub const TOP_END_BACKING_OFF: &str =
    "WARN Nothing downloaded: it failed earlier. Retries wait up to a day.";
/// The top line: end resolve.
pub const TOP_END_RESOLVE: &str =
    "WARN Search ended {time}: no download, name not found. Check the DNS.";
/// The top line: end connect.
pub const TOP_END_CONNECT: &str =
    "WARN Search ended {time}: no download, no connection. Check the network.";
/// The top line: end fetch failed.
pub const TOP_END_FETCH_FAILED: &str =
    "WARN Search ended {time}: a download failed, so results may be out of date.";
/// The top line: end collect failed.
pub const TOP_END_COLLECT_FAILED: &str =
    "STOP Search stopped at {time}: reading the data failed. See Flow.";
/// The top line: end plan failed.
pub const TOP_END_PLAN_FAILED: &str =
    "STOP Search stopped at {time}: the planner failed. See Flow.";
/// The top line: end plan not run (a search asked for from this screen,
/// or chosen there while it went on, whose planner did not run).
pub const TOP_END_PLAN_NOT_RUN: &str =
    "WARN Search ended {time}: the planning step did not run. See Flow.";
/// Row 1 of the description of read in full.
pub const ABOUT_READ_IN_FULL_1: &str =
    "Shows the whole plan. You can approve it after reading to the end.";
/// Row 2 of the description of read in full.
pub const ABOUT_READ_IN_FULL_2: &str = "Opening it is recorded in the audit log.";
/// Row 3 of the description of read in full.
pub const ABOUT_READ_IN_FULL_3: &str = "Approving needs your approval key.";
/// Row 1 of the description of reject.
pub const ABOUT_REJECT_1: &str =
    "Rejects this plan, so pezate never applies it. This cannot be undone.";
/// Row 2 of the description of reject.
pub const ABOUT_REJECT_2: &str = "You are asked for a reason, then for y.";
/// Row 1 of the description of reject hand off.
pub const ABOUT_REJECT_HAND_OFF_1: &str =
    "Rejects this plan, so it can no longer be written out as files.";
/// Row 2 of the description of reject hand off.
pub const ABOUT_REJECT_HAND_OFF_2: &str =
    "Files already written stay. You are asked for a reason, then for y.";
/// Row 1 of the description of second.
pub const ABOUT_SECOND_1: &str = "Gives the second approval this plan waits for.";
/// Row 2 of the description of second.
pub const ABOUT_SECOND_2: &str = "Each marked step is asked in turn. Answering no only goes back.";
/// Row 3 of the description of second.
pub const ABOUT_SECOND_3: &str = "Needs an approval key.";
/// Row 1 of the description of rollback.
pub const ABOUT_ROLLBACK_1: &str =
    "Puts the server back to the restore point taken before this plan.";
/// Row 2 of the description of rollback.
pub const ABOUT_ROLLBACK_2: &str =
    "It can take up to 28 minutes, and a reboot may be needed to finish.";
/// Row 3 of the description of rollback.
pub const ABOUT_ROLLBACK_3: &str = "You read the details first. Needs your approval key.";
/// Row 1 of the description of keep.
pub const ABOUT_KEEP_1: &str =
    "Closes this plan without rolling back. Check the server yourself first.";
/// Row 2 of the description of keep.
pub const ABOUT_KEEP_2: &str = "After this, no older plan can be rolled back by hand.";
/// Row 3 of the description of keep.
pub const ABOUT_KEEP_3: &str = "You choose a reason. Needs your approval key.";
/// Row 1 of the description of write out.
pub const ABOUT_WRITE_OUT_1: &str =
    "Writes the steps into a folder you choose, for you to run by hand.";
/// Row 2 of the description of write out.
pub const ABOUT_WRITE_OUT_2: &str = "Nothing is run. pezate cannot undo what you run yourself.";
/// Row 1 of the description of planner.
pub const ABOUT_PLANNER_1: &str = "Shows how to read what the planner sent to the AI and got back.";
/// Row 2 of the description of planner.
pub const ABOUT_PLANNER_2: &str = "Reading it needs root. This screen shows the command to type.";
/// Row 1 of the description of details.
pub const ABOUT_DETAILS_1: &str =
    "Shows everything pezate knows about this server, warnings first.";
/// Row 2 of the description of details.
pub const ABOUT_DETAILS_2: &str = "It is the same as pezate status. Nothing is changed.";
/// Row 1 of the description of pause.
pub const ABOUT_PAUSE_1: &str = "Keeps approved plans from starting until you resume.";
/// Row 2 of the description of pause.
pub const ABOUT_PAUSE_2: &str =
    "A plan that is already running is not stopped. You are asked for y first.";
/// Row 1 of the description of resume.
pub const ABOUT_RESUME_1: &str = "Lets approved plans start again.";
/// Row 2 of the description of resume.
pub const ABOUT_RESUME_2: &str = "One can start right away. You are asked for y first.";
/// Row 1 of the description of check.
pub const ABOUT_CHECK_1: &str = "Downloads the security data and looks for updates now.";
/// Row 2 of the description of check.
pub const ABOUT_CHECK_2: &str = "It runs in the background. You are asked for y first.";
/// Row 3 of the description of check.
pub const ABOUT_CHECK_3: &str = "Progress and the result appear at the top of the dashboard.";
/// Row 1 of the description of check running.
pub const ABOUT_CHECK_RUNNING_1: &str = "pezate is already looking for updates.";
/// Row 1 of the description of all plans.
pub const ABOUT_ALL_PLANS_1: &str =
    "Lists the plans with their state. Open one to see its details.";
/// Row 2 of the description of all plans.
pub const ABOUT_ALL_PLANS_2: &str = "Press f to choose which state to list.";
/// Row 1 of the description of hand offs.
pub const ABOUT_HAND_OFFS_1: &str = "Lists the plans pezate wrote but does not run.";
/// Row 2 of the description of hand offs.
pub const ABOUT_HAND_OFFS_2: &str = "You can write each one out as files, or reject it.";
/// Row 1 of the description of integrity.
pub const ABOUT_INTEGRITY_1: &str = "Lists the programs the last scan found on this server.";
/// Row 2 of the description of integrity.
pub const ABOUT_INTEGRITY_2: &str =
    "Those outside packages, in places others can write to, come first.";
/// Row 1 of the description of audit.
pub const ABOUT_AUDIT_1: &str = "Checks the audit log for inconsistencies.";
/// Row 2 of the description of audit.
pub const ABOUT_AUDIT_2: &str = "It cannot prove that nothing was rewritten.";
/// Row 3 of the description of audit.
pub const ABOUT_AUDIT_3: &str = "It only reads; nothing is changed.";
/// The second line after a search was started.
pub const CHECK_STARTED_MORE: &str = "You can keep using the dashboard or close it.";
/// A search goes on: nothing was sent.
pub const CHECK_ALREADY: &str =
    "Already looking for updates, since {time}. Nothing new was started.";
/// The words of the warning `feed_never`.
pub const W_FEED_NEVER: &str = "No data from a source yet";
/// The words of the warning `feed_stale`.
pub const W_FEED_STALE: &str = "Data from a source is old";
/// The words of the warning `feed_first_fill_in_progress`.
pub const W_FEED_FIRST_FILL_IN_PROGRESS: &str = "First fill: 2 to 3 hours";
/// The words of the warning `collect_failing`.
pub const W_COLLECT_FAILING: &str = "Import failed; using old data";
/// The words of the warning `fetch_resolve_failing`.
pub const W_FETCH_RESOLVE_FAILING: &str = "Source name not found (DNS)";
/// The words of the warning `lang_osv_index_stale`.
pub const W_LANG_OSV_INDEX_STALE: &str = "Language data is old";
/// The words of the warning `kernel_notices_skipped`.
pub const W_KERNEL_NOTICES_SKIPPED: &str = "Kernel notices were left out";
/// The words of the warning `collector_status_missing`.
pub const W_COLLECTOR_STATUS_MISSING: &str = "Collector has not run yet";
/// The words of the warning `collector_status_invalid`.
pub const W_COLLECTOR_STATUS_INVALID: &str = "Collector status not usable";
/// The words of the warning `collector_status_stale`.
pub const W_COLLECTOR_STATUS_STALE: &str = "Collector has not run lately";
/// The words of the warning `osv_upstream_old`.
pub const W_OSV_UPSTREAM_OLD: &str = "Ubuntu source looks stopped";
/// The words of the warning `osv_fallback_to_usn`.
pub const W_OSV_FALLBACK_TO_USN: &str = "Using the other Ubuntu source";
/// The words of the warning `feed_data_old`.
pub const W_FEED_DATA_OLD: &str = "No recent advisories (info)";
/// The words of the warning `feed_time_in_future`.
pub const W_FEED_TIME_IN_FUTURE: &str = "Clock does not match";
/// The words of the warning `os_support_ending_soon`.
pub const W_OS_SUPPORT_ENDING_SOON: &str = "OS support ends soon";
/// The words of the warning `os_support_ended`.
pub const W_OS_SUPPORT_ENDED: &str = "OS support has ended";
/// The words of the warning `os_support_unknown`.
pub const W_OS_SUPPORT_UNKNOWN: &str = "OS support end not known";
/// The words of the warning `os_support_stale`.
pub const W_OS_SUPPORT_STALE: &str = "OS support check is old";
/// The words of the warning `planner_network_rules_changed`.
pub const W_PLANNER_NETWORK_RULES_CHANGED: &str = "Planner network rules changed";
/// The words of the warning `planner_tls_env_set`.
pub const W_PLANNER_TLS_ENV_SET: &str = "TLS variable set; AI not used";
/// The words of the warning `planner_unit_unchecked`.
pub const W_PLANNER_UNIT_UNCHECKED: &str = "Planner limits not checked";
/// The words of the warning `planner_oom_killed`.
pub const W_PLANNER_OOM_KILLED: &str = "Planner ran out of memory";
/// The words of the warning `ai_key_not_placed`.
pub const W_AI_KEY_NOT_PLACED: &str = "AI API key is missing";
/// The words of the warning `ai_key_refused`.
pub const W_AI_KEY_REFUSED: &str = "AI API key cannot be used";
/// The words of the warning `ai_key_file_mode`.
pub const W_AI_KEY_FILE_MODE: &str = "API key file: wrong access";
/// The words of the warning `ai_config_refused`.
pub const W_AI_CONFIG_REFUSED: &str = "AI settings cannot be used";
/// The words of the warning `ai_endpoint_not_set`.
pub const W_AI_ENDPOINT_NOT_SET: &str = "AI service is not set";
/// The words of the warning `ai_budget_exceeded`.
pub const W_AI_BUDGET_EXCEEDED: &str = "AI usage limit reached";
/// The words of the warning `ai_budget_state_bad`.
pub const W_AI_BUDGET_STATE_BAD: &str = "AI usage record is broken";
/// The words of the warning `ai_resolver_not_stub`.
pub const W_AI_RESOLVER_NOT_STUB: &str = "AI name not found (DNS)";
/// The words of the warning `ai_backend_recorded`.
pub const W_AI_BACKEND_RECORDED: &str = "Recorded AI answers in use";
/// The words of the warning `ai_last_attempt_failed`.
pub const W_AI_LAST_ATTEMPT_FAILED: &str = "Last AI attempt failed";
/// The words of the warning `notify_config_fallback`.
pub const W_NOTIFY_CONFIG_FALLBACK: &str = "Notification settings not used";
/// The words of the warning `state_from_newer_version`.
pub const W_STATE_FROM_NEWER_VERSION: &str = "State is from a newer pezate";
/// The words of the warning `state_inside_snapshot`.
pub const W_STATE_INSIDE_SNAPSHOT: &str = "State would be rolled back too";
/// The words of the warning `state_location_unknown`.
pub const W_STATE_LOCATION_UNKNOWN: &str = "State location not checked";
/// The words of the warning `journal_inside_snapshot`.
pub const W_JOURNAL_INSIDE_SNAPSHOT: &str = "Journal would be rolled back";
/// The words of the warning `signer_keys_may_have_reverted`.
pub const W_SIGNER_KEYS_MAY_HAVE_REVERTED: &str = "Check the approver keys";
/// The words of the warning `no_approver_keys`.
pub const W_NO_APPROVER_KEYS: &str = "No approver key";
/// The words of the warning `polkit_rules_not_applied`.
pub const W_POLKIT_RULES_NOT_APPLIED: &str = "polkit rules not applied";
/// The words of the warning `polkit_rules_outdated`.
pub const W_POLKIT_RULES_OUTDATED: &str = "polkit rules are out of date";
/// The words of the warning `units_not_running_after_rollback`.
pub const W_UNITS_NOT_RUNNING_AFTER_ROLLBACK: &str = "Services down after rollback";
/// The words of the warning `units_starting_after_rollback`.
pub const W_UNITS_STARTING_AFTER_ROLLBACK: &str = "Services still starting";
/// The words of the warning `host_id_cloned`.
pub const W_HOST_ID_CLONED: &str = "Machine ID has changed";
/// The words of the warning `planner_chain_restarted`.
pub const W_PLANNER_CHAIN_RESTARTED: &str = "Planner log was restarted";
/// The words of the warning `openat2_fallback`.
pub const W_OPENAT2_FALLBACK: &str = "Files opened the slower way";
/// The words of the warning `second_check_paused`.
pub const W_SECOND_CHECK_PAUSED: &str = "Health check goes on in pause";
/// The words of the warning `runner_host_id_missing`.
pub const W_RUNNER_HOST_ID_MISSING: &str = "Script steps are refused";
/// The words of the warning `runner_host_id_untrusted`.
pub const W_RUNNER_HOST_ID_UNTRUSTED: &str = "Runner ID file was changed";
/// The words of the warning `running_kernel_older`.
pub const W_RUNNING_KERNEL_OLDER: &str = "Reboot for the new kernel";
/// The words of the warning `executor_config_stale`.
pub const W_EXECUTOR_CONFIG_STALE: &str = "Executor uses old settings";
/// The words of the warning `snapshot_not_permitted`.
pub const W_SNAPSHOT_NOT_PERMITTED: &str = "snapper refuses pezate";
/// The words of the warning `btrfs_not_found`.
pub const W_BTRFS_NOT_FOUND: &str = "btrfs-progs not installed";
/// The words of the warning `rollback_outcome_unknown`.
pub const W_ROLLBACK_OUTCOME_UNKNOWN: &str = "Rollback result not known";
/// The words of the warning `backend_none_not_ready`.
pub const W_BACKEND_NONE_NOT_READY: &str = "No restore point: not applied";
/// The words of the warning `auto_restore_partial`.
pub const W_AUTO_RESTORE_PARTIAL: &str = "Every plan needs approval";
/// The words of the warning `diff_manual_restore_needed`.
pub const W_DIFF_MANUAL_RESTORE_NEEDED: &str = "Restore by hand needed";
/// The words of the warning `diff_backup_chosen_over_snapshot`.
pub const W_DIFF_BACKUP_CHOSEN_OVER_SNAPSHOT: &str = "Only part can be restored";
/// The words of the warning `retain_days_rounded`.
pub const W_RETAIN_DAYS_ROUNDED: &str = "Snapshots kept 7 days at most";
/// The words of the warning `host_rolled_back_not_applying`.
pub const W_HOST_ROLLED_BACK_NOT_APPLYING: &str = "From a snapshot; not applying";
/// The words of the warning `protection_level_not_preview`.
pub const W_PROTECTION_LEVEL_NOT_PREVIEW: &str = "Not applied at this level";
/// The words of the warning `budget_exceeded_applies_per_day`.
pub const W_BUDGET_EXCEEDED_APPLIES_PER_DAY: &str = "Daily limit of plans reached";
/// The words of the warning `budget_exceeded_rollbacks_per_day`.
pub const W_BUDGET_EXCEEDED_ROLLBACKS_PER_DAY: &str = "Daily rollback limit reached";
/// The words of the warning `boot_inventory_changed`.
pub const W_BOOT_INVENTORY_CHANGED: &str = "/boot changed during a plan";
/// The words of the warning `boot_changed_while_awaiting_reboot`.
pub const W_BOOT_CHANGED_WHILE_AWAITING_REBOOT: &str = "Do not reboot yet: /boot";
/// The words of the warning `boot_watch_unavailable`.
pub const W_BOOT_WATCH_UNAVAILABLE: &str = "Check /boot before a reboot";
/// The words of the warning `boot_watch_partial`.
pub const W_BOOT_WATCH_PARTIAL: &str = "Part of /boot not checked";
/// The words of the warning `too_many_superseded`.
pub const W_TOO_MANY_SUPERSEDED: &str = "Plans replaced too often";
/// The words of the warning `consecutive_auto_rollbacks`.
pub const W_CONSECUTIVE_AUTO_ROLLBACKS: &str = "Paused after 2 rollbacks";
/// The words of the value `fetch_resolve_failed`.
pub const V_FETCH_RESOLVE_FAILED: &str = "name not found (DNS)";
/// The words of the value `fetch_connect_failed`.
pub const V_FETCH_CONNECT_FAILED: &str = "could not connect";
/// The words of the value `fetch_timeout`.
pub const V_FETCH_TIMEOUT: &str = "timed out";
/// The words of the value `fetch_address_refused`.
pub const V_FETCH_ADDRESS_REFUSED: &str = "address not allowed";
/// The words of the value `fetch_tls_failed`.
pub const V_FETCH_TLS_FAILED: &str = "TLS check failed";
/// The words of the value `backing_off`.
pub const V_BACKING_OFF: &str = "waiting to retry";
/// The words of the value `nothing_due`.
pub const V_NOTHING_DUE: &str = "nothing to fetch yet";
/// The words of the value `success`.
pub const V_SUCCESS: &str = "done";
/// The words of the value `running`.
pub const V_RUNNING: &str = "running";
/// The Details page: read at.
pub const DETAILS_READ_AT: &str = "Read at {time}. Press r to read it again.";
/// The Details page: warnings now.
pub const DETAILS_WARNINGS: &str = "Warnings now: {n}";
/// The Details page: no warnings.
pub const DETAILS_NONE: &str = "No warnings.";
/// The Details page: below.
pub const DETAILS_BELOW: &str = "Below is the same text as pezate status.";
/// The Details page: keys.
pub const KEYS_DETAILS: &str = "q Back  Up Down PgUp PgDn Move  r Read again  ? Help";
/// The help: Enter on Server or Flow.
pub const HELP_ENTER_DETAILS: &str = "On Server or Flow, Enter opens Details.";
/// The help: where the commands are.
pub const HELP_COMMANDS_AT: &str = "The commands and where to find them are at the end (End or G).";
/// The help: the line over the commands.
pub const HELP_COMMANDS_HEAD: &str = "Commands, and where they are on this screen:";
/// The help: the line under the commands.
pub const HELP_JSON: &str = "For scripts, --json is for the command line only.";
/// The help: its last line.
pub const HELP_ALL_COMMANDS: &str = "All commands: pezate help (or man pezate)";
/// A place in the help's list of commands.
pub const HELP_AT_MENU: &str = "Menu: {item}";
/// A place in the help's list of commands.
pub const HELP_AT_A_MENU: &str = "a on an open plan; Menu: {item}";
/// A place in the help's list of commands.
pub const HELP_AT_X_MENU: &str = "x on an open plan; Menu: {item}";
/// A place in the help's list of commands.
pub const HELP_AT_A_Y: &str = "a on an open plan, then y";
/// A place in the help's list of commands.
pub const HELP_AT_HELP: &str = "This help";
/// A place in the help's list of commands.
pub const HELP_AT_NOT_HERE: &str = "Not here: leave this screen and type it";

/// The key and English text of each text of this module.
pub const KEYED: &[(&str, &str)] = &[
    ("dash.top_run_fetch", TOP_RUN_FETCH),
    ("dash.top_run_collect", TOP_RUN_COLLECT),
    ("dash.top_run_plan", TOP_RUN_PLAN),
    ("dash.top_run_first_fill", TOP_RUN_FIRST_FILL),
    ("dash.top_run_apply", TOP_RUN_APPLY),
    ("dash.top_run_rollback", TOP_RUN_ROLLBACK),
    ("dash.top_end_new", TOP_END_NEW),
    ("dash.top_end_none", TOP_END_NONE),
    ("dash.top_end_none_warn", TOP_END_NONE_WARN),
    ("dash.top_end_recent", TOP_END_RECENT),
    ("dash.top_end_backing_off", TOP_END_BACKING_OFF),
    ("dash.top_end_resolve", TOP_END_RESOLVE),
    ("dash.top_end_connect", TOP_END_CONNECT),
    ("dash.top_end_fetch_failed", TOP_END_FETCH_FAILED),
    ("dash.top_end_collect_failed", TOP_END_COLLECT_FAILED),
    ("dash.top_end_plan_failed", TOP_END_PLAN_FAILED),
    ("dash.top_end_plan_not_run", TOP_END_PLAN_NOT_RUN),
    ("dash.about_read_in_full_1", ABOUT_READ_IN_FULL_1),
    ("dash.about_read_in_full_2", ABOUT_READ_IN_FULL_2),
    ("dash.about_read_in_full_3", ABOUT_READ_IN_FULL_3),
    ("dash.about_reject_1", ABOUT_REJECT_1),
    ("dash.about_reject_2", ABOUT_REJECT_2),
    ("dash.about_reject_hand_off_1", ABOUT_REJECT_HAND_OFF_1),
    ("dash.about_reject_hand_off_2", ABOUT_REJECT_HAND_OFF_2),
    ("dash.about_second_1", ABOUT_SECOND_1),
    ("dash.about_second_2", ABOUT_SECOND_2),
    ("dash.about_second_3", ABOUT_SECOND_3),
    ("dash.about_rollback_1", ABOUT_ROLLBACK_1),
    ("dash.about_rollback_2", ABOUT_ROLLBACK_2),
    ("dash.about_rollback_3", ABOUT_ROLLBACK_3),
    ("dash.about_keep_1", ABOUT_KEEP_1),
    ("dash.about_keep_2", ABOUT_KEEP_2),
    ("dash.about_keep_3", ABOUT_KEEP_3),
    ("dash.about_write_out_1", ABOUT_WRITE_OUT_1),
    ("dash.about_write_out_2", ABOUT_WRITE_OUT_2),
    ("dash.about_planner_1", ABOUT_PLANNER_1),
    ("dash.about_planner_2", ABOUT_PLANNER_2),
    ("dash.about_details_1", ABOUT_DETAILS_1),
    ("dash.about_details_2", ABOUT_DETAILS_2),
    ("dash.about_pause_1", ABOUT_PAUSE_1),
    ("dash.about_pause_2", ABOUT_PAUSE_2),
    ("dash.about_resume_1", ABOUT_RESUME_1),
    ("dash.about_resume_2", ABOUT_RESUME_2),
    ("dash.about_check_1", ABOUT_CHECK_1),
    ("dash.about_check_2", ABOUT_CHECK_2),
    ("dash.about_check_3", ABOUT_CHECK_3),
    ("dash.about_check_running_1", ABOUT_CHECK_RUNNING_1),
    ("dash.about_all_plans_1", ABOUT_ALL_PLANS_1),
    ("dash.about_all_plans_2", ABOUT_ALL_PLANS_2),
    ("dash.about_hand_offs_1", ABOUT_HAND_OFFS_1),
    ("dash.about_hand_offs_2", ABOUT_HAND_OFFS_2),
    ("dash.about_integrity_1", ABOUT_INTEGRITY_1),
    ("dash.about_integrity_2", ABOUT_INTEGRITY_2),
    ("dash.about_audit_1", ABOUT_AUDIT_1),
    ("dash.about_audit_2", ABOUT_AUDIT_2),
    ("dash.about_audit_3", ABOUT_AUDIT_3),
    ("dash.check_started_more", CHECK_STARTED_MORE),
    ("dash.check_already", CHECK_ALREADY),
    ("dash.w_feed_never", W_FEED_NEVER),
    ("dash.w_feed_stale", W_FEED_STALE),
    (
        "dash.w_feed_first_fill_in_progress",
        W_FEED_FIRST_FILL_IN_PROGRESS,
    ),
    ("dash.w_collect_failing", W_COLLECT_FAILING),
    ("dash.w_fetch_resolve_failing", W_FETCH_RESOLVE_FAILING),
    ("dash.w_lang_osv_index_stale", W_LANG_OSV_INDEX_STALE),
    ("dash.w_kernel_notices_skipped", W_KERNEL_NOTICES_SKIPPED),
    (
        "dash.w_collector_status_missing",
        W_COLLECTOR_STATUS_MISSING,
    ),
    (
        "dash.w_collector_status_invalid",
        W_COLLECTOR_STATUS_INVALID,
    ),
    ("dash.w_collector_status_stale", W_COLLECTOR_STATUS_STALE),
    ("dash.w_osv_upstream_old", W_OSV_UPSTREAM_OLD),
    ("dash.w_osv_fallback_to_usn", W_OSV_FALLBACK_TO_USN),
    ("dash.w_feed_data_old", W_FEED_DATA_OLD),
    ("dash.w_feed_time_in_future", W_FEED_TIME_IN_FUTURE),
    ("dash.w_os_support_ending_soon", W_OS_SUPPORT_ENDING_SOON),
    ("dash.w_os_support_ended", W_OS_SUPPORT_ENDED),
    ("dash.w_os_support_unknown", W_OS_SUPPORT_UNKNOWN),
    ("dash.w_os_support_stale", W_OS_SUPPORT_STALE),
    (
        "dash.w_planner_network_rules_changed",
        W_PLANNER_NETWORK_RULES_CHANGED,
    ),
    ("dash.w_planner_tls_env_set", W_PLANNER_TLS_ENV_SET),
    ("dash.w_planner_unit_unchecked", W_PLANNER_UNIT_UNCHECKED),
    ("dash.w_planner_oom_killed", W_PLANNER_OOM_KILLED),
    ("dash.w_ai_key_not_placed", W_AI_KEY_NOT_PLACED),
    ("dash.w_ai_key_refused", W_AI_KEY_REFUSED),
    ("dash.w_ai_key_file_mode", W_AI_KEY_FILE_MODE),
    ("dash.w_ai_config_refused", W_AI_CONFIG_REFUSED),
    ("dash.w_ai_endpoint_not_set", W_AI_ENDPOINT_NOT_SET),
    ("dash.w_ai_budget_exceeded", W_AI_BUDGET_EXCEEDED),
    ("dash.w_ai_budget_state_bad", W_AI_BUDGET_STATE_BAD),
    ("dash.w_ai_resolver_not_stub", W_AI_RESOLVER_NOT_STUB),
    ("dash.w_ai_backend_recorded", W_AI_BACKEND_RECORDED),
    ("dash.w_ai_last_attempt_failed", W_AI_LAST_ATTEMPT_FAILED),
    ("dash.w_notify_config_fallback", W_NOTIFY_CONFIG_FALLBACK),
    (
        "dash.w_state_from_newer_version",
        W_STATE_FROM_NEWER_VERSION,
    ),
    ("dash.w_state_inside_snapshot", W_STATE_INSIDE_SNAPSHOT),
    ("dash.w_state_location_unknown", W_STATE_LOCATION_UNKNOWN),
    ("dash.w_journal_inside_snapshot", W_JOURNAL_INSIDE_SNAPSHOT),
    (
        "dash.w_signer_keys_may_have_reverted",
        W_SIGNER_KEYS_MAY_HAVE_REVERTED,
    ),
    ("dash.w_no_approver_keys", W_NO_APPROVER_KEYS),
    (
        "dash.w_polkit_rules_not_applied",
        W_POLKIT_RULES_NOT_APPLIED,
    ),
    ("dash.w_polkit_rules_outdated", W_POLKIT_RULES_OUTDATED),
    (
        "dash.w_units_not_running_after_rollback",
        W_UNITS_NOT_RUNNING_AFTER_ROLLBACK,
    ),
    (
        "dash.w_units_starting_after_rollback",
        W_UNITS_STARTING_AFTER_ROLLBACK,
    ),
    ("dash.w_host_id_cloned", W_HOST_ID_CLONED),
    ("dash.w_planner_chain_restarted", W_PLANNER_CHAIN_RESTARTED),
    ("dash.w_openat2_fallback", W_OPENAT2_FALLBACK),
    ("dash.w_second_check_paused", W_SECOND_CHECK_PAUSED),
    ("dash.w_runner_host_id_missing", W_RUNNER_HOST_ID_MISSING),
    (
        "dash.w_runner_host_id_untrusted",
        W_RUNNER_HOST_ID_UNTRUSTED,
    ),
    ("dash.w_running_kernel_older", W_RUNNING_KERNEL_OLDER),
    ("dash.w_executor_config_stale", W_EXECUTOR_CONFIG_STALE),
    ("dash.w_snapshot_not_permitted", W_SNAPSHOT_NOT_PERMITTED),
    ("dash.w_btrfs_not_found", W_BTRFS_NOT_FOUND),
    (
        "dash.w_rollback_outcome_unknown",
        W_ROLLBACK_OUTCOME_UNKNOWN,
    ),
    ("dash.w_backend_none_not_ready", W_BACKEND_NONE_NOT_READY),
    ("dash.w_auto_restore_partial", W_AUTO_RESTORE_PARTIAL),
    (
        "dash.w_diff_manual_restore_needed",
        W_DIFF_MANUAL_RESTORE_NEEDED,
    ),
    (
        "dash.w_diff_backup_chosen_over_snapshot",
        W_DIFF_BACKUP_CHOSEN_OVER_SNAPSHOT,
    ),
    ("dash.w_retain_days_rounded", W_RETAIN_DAYS_ROUNDED),
    (
        "dash.w_host_rolled_back_not_applying",
        W_HOST_ROLLED_BACK_NOT_APPLYING,
    ),
    (
        "dash.w_protection_level_not_preview",
        W_PROTECTION_LEVEL_NOT_PREVIEW,
    ),
    (
        "dash.w_budget_exceeded_applies_per_day",
        W_BUDGET_EXCEEDED_APPLIES_PER_DAY,
    ),
    (
        "dash.w_budget_exceeded_rollbacks_per_day",
        W_BUDGET_EXCEEDED_ROLLBACKS_PER_DAY,
    ),
    ("dash.w_boot_inventory_changed", W_BOOT_INVENTORY_CHANGED),
    (
        "dash.w_boot_changed_while_awaiting_reboot",
        W_BOOT_CHANGED_WHILE_AWAITING_REBOOT,
    ),
    ("dash.w_boot_watch_unavailable", W_BOOT_WATCH_UNAVAILABLE),
    ("dash.w_boot_watch_partial", W_BOOT_WATCH_PARTIAL),
    ("dash.w_too_many_superseded", W_TOO_MANY_SUPERSEDED),
    (
        "dash.w_consecutive_auto_rollbacks",
        W_CONSECUTIVE_AUTO_ROLLBACKS,
    ),
    ("dash.v_fetch_resolve_failed", V_FETCH_RESOLVE_FAILED),
    ("dash.v_fetch_connect_failed", V_FETCH_CONNECT_FAILED),
    ("dash.v_fetch_timeout", V_FETCH_TIMEOUT),
    ("dash.v_fetch_address_refused", V_FETCH_ADDRESS_REFUSED),
    ("dash.v_fetch_tls_failed", V_FETCH_TLS_FAILED),
    ("dash.v_backing_off", V_BACKING_OFF),
    ("dash.v_nothing_due", V_NOTHING_DUE),
    ("dash.v_success", V_SUCCESS),
    ("dash.v_running", V_RUNNING),
    ("dash.details_read_at", DETAILS_READ_AT),
    ("dash.details_warnings", DETAILS_WARNINGS),
    ("dash.details_none", DETAILS_NONE),
    ("dash.details_below", DETAILS_BELOW),
    ("dash.keys_details", KEYS_DETAILS),
    ("dash.help_enter_details", HELP_ENTER_DETAILS),
    ("dash.help_commands_at", HELP_COMMANDS_AT),
    ("dash.help_commands_head", HELP_COMMANDS_HEAD),
    ("dash.help_json", HELP_JSON),
    ("dash.help_all_commands", HELP_ALL_COMMANDS),
    ("dash.help_at_menu", HELP_AT_MENU),
    ("dash.help_at_a_menu", HELP_AT_A_MENU),
    ("dash.help_at_x_menu", HELP_AT_X_MENU),
    ("dash.help_at_a_y", HELP_AT_A_Y),
    ("dash.help_at_help", HELP_AT_HELP),
    ("dash.help_at_not_here", HELP_AT_NOT_HERE),
];

/// The words of each warning code, in the order of the tables.
pub const WARNING_WORDS: &[(&str, &str)] = &[
    ("feed_never", W_FEED_NEVER),
    ("feed_stale", W_FEED_STALE),
    ("feed_first_fill_in_progress", W_FEED_FIRST_FILL_IN_PROGRESS),
    ("collect_failing", W_COLLECT_FAILING),
    ("fetch_resolve_failing", W_FETCH_RESOLVE_FAILING),
    ("lang_osv_index_stale", W_LANG_OSV_INDEX_STALE),
    ("kernel_notices_skipped", W_KERNEL_NOTICES_SKIPPED),
    ("collector_status_missing", W_COLLECTOR_STATUS_MISSING),
    ("collector_status_invalid", W_COLLECTOR_STATUS_INVALID),
    ("collector_status_stale", W_COLLECTOR_STATUS_STALE),
    ("osv_upstream_old", W_OSV_UPSTREAM_OLD),
    ("osv_fallback_to_usn", W_OSV_FALLBACK_TO_USN),
    ("feed_data_old", W_FEED_DATA_OLD),
    ("feed_time_in_future", W_FEED_TIME_IN_FUTURE),
    ("os_support_ending_soon", W_OS_SUPPORT_ENDING_SOON),
    ("os_support_ended", W_OS_SUPPORT_ENDED),
    ("os_support_unknown", W_OS_SUPPORT_UNKNOWN),
    ("os_support_stale", W_OS_SUPPORT_STALE),
    (
        "planner_network_rules_changed",
        W_PLANNER_NETWORK_RULES_CHANGED,
    ),
    ("planner_tls_env_set", W_PLANNER_TLS_ENV_SET),
    ("planner_unit_unchecked", W_PLANNER_UNIT_UNCHECKED),
    ("planner_oom_killed", W_PLANNER_OOM_KILLED),
    ("ai_key_not_placed", W_AI_KEY_NOT_PLACED),
    ("ai_key_refused", W_AI_KEY_REFUSED),
    ("ai_key_file_mode", W_AI_KEY_FILE_MODE),
    ("ai_config_refused", W_AI_CONFIG_REFUSED),
    ("ai_endpoint_not_set", W_AI_ENDPOINT_NOT_SET),
    ("ai_budget_exceeded", W_AI_BUDGET_EXCEEDED),
    ("ai_budget_state_bad", W_AI_BUDGET_STATE_BAD),
    ("ai_resolver_not_stub", W_AI_RESOLVER_NOT_STUB),
    ("ai_backend_recorded", W_AI_BACKEND_RECORDED),
    ("ai_last_attempt_failed", W_AI_LAST_ATTEMPT_FAILED),
    ("notify_config_fallback", W_NOTIFY_CONFIG_FALLBACK),
    ("state_from_newer_version", W_STATE_FROM_NEWER_VERSION),
    ("state_inside_snapshot", W_STATE_INSIDE_SNAPSHOT),
    ("state_location_unknown", W_STATE_LOCATION_UNKNOWN),
    ("journal_inside_snapshot", W_JOURNAL_INSIDE_SNAPSHOT),
    (
        "signer_keys_may_have_reverted",
        W_SIGNER_KEYS_MAY_HAVE_REVERTED,
    ),
    ("no_approver_keys", W_NO_APPROVER_KEYS),
    ("polkit_rules_not_applied", W_POLKIT_RULES_NOT_APPLIED),
    ("polkit_rules_outdated", W_POLKIT_RULES_OUTDATED),
    (
        "units_not_running_after_rollback",
        W_UNITS_NOT_RUNNING_AFTER_ROLLBACK,
    ),
    (
        "units_starting_after_rollback",
        W_UNITS_STARTING_AFTER_ROLLBACK,
    ),
    ("host_id_cloned", W_HOST_ID_CLONED),
    ("planner_chain_restarted", W_PLANNER_CHAIN_RESTARTED),
    ("openat2_fallback", W_OPENAT2_FALLBACK),
    ("second_check_paused", W_SECOND_CHECK_PAUSED),
    ("runner_host_id_missing", W_RUNNER_HOST_ID_MISSING),
    ("runner_host_id_untrusted", W_RUNNER_HOST_ID_UNTRUSTED),
    ("running_kernel_older", W_RUNNING_KERNEL_OLDER),
    ("executor_config_stale", W_EXECUTOR_CONFIG_STALE),
    ("snapshot_not_permitted", W_SNAPSHOT_NOT_PERMITTED),
    ("btrfs_not_found", W_BTRFS_NOT_FOUND),
    ("rollback_outcome_unknown", W_ROLLBACK_OUTCOME_UNKNOWN),
    ("backend_none_not_ready", W_BACKEND_NONE_NOT_READY),
    ("auto_restore_partial", W_AUTO_RESTORE_PARTIAL),
    ("diff_manual_restore_needed", W_DIFF_MANUAL_RESTORE_NEEDED),
    (
        "diff_backup_chosen_over_snapshot",
        W_DIFF_BACKUP_CHOSEN_OVER_SNAPSHOT,
    ),
    ("retain_days_rounded", W_RETAIN_DAYS_ROUNDED),
    (
        "host_rolled_back_not_applying",
        W_HOST_ROLLED_BACK_NOT_APPLYING,
    ),
    (
        "protection_level_not_preview",
        W_PROTECTION_LEVEL_NOT_PREVIEW,
    ),
    (
        "budget_exceeded_applies_per_day",
        W_BUDGET_EXCEEDED_APPLIES_PER_DAY,
    ),
    (
        "budget_exceeded_rollbacks_per_day",
        W_BUDGET_EXCEEDED_ROLLBACKS_PER_DAY,
    ),
    ("boot_inventory_changed", W_BOOT_INVENTORY_CHANGED),
    (
        "boot_changed_while_awaiting_reboot",
        W_BOOT_CHANGED_WHILE_AWAITING_REBOOT,
    ),
    ("boot_watch_unavailable", W_BOOT_WATCH_UNAVAILABLE),
    ("boot_watch_partial", W_BOOT_WATCH_PARTIAL),
    ("too_many_superseded", W_TOO_MANY_SUPERSEDED),
    ("consecutive_auto_rollbacks", W_CONSECUTIVE_AUTO_ROLLBACKS),
];

/// The words of each value of the Flow pane (a fetch failure code, or
/// the last run of a unit).
pub const VALUE_WORDS: &[(&str, &str)] = &[
    ("fetch_resolve_failed", V_FETCH_RESOLVE_FAILED),
    ("fetch_connect_failed", V_FETCH_CONNECT_FAILED),
    ("fetch_timeout", V_FETCH_TIMEOUT),
    ("fetch_address_refused", V_FETCH_ADDRESS_REFUSED),
    ("fetch_tls_failed", V_FETCH_TLS_FAILED),
    ("backing_off", V_BACKING_OFF),
    ("nothing_due", V_NOTHING_DUE),
    ("success", V_SUCCESS),
    ("running", V_RUNNING),
];

/// The description of each Menu entry, by its name: one to three rows,
/// the first a whole sentence.
pub const ABOUT: &[(&str, &[&str])] = &[
    (
        "read_in_full",
        &[
            ABOUT_READ_IN_FULL_1,
            ABOUT_READ_IN_FULL_2,
            ABOUT_READ_IN_FULL_3,
        ],
    ),
    ("reject", &[ABOUT_REJECT_1, ABOUT_REJECT_2]),
    (
        "reject_hand_off",
        &[ABOUT_REJECT_HAND_OFF_1, ABOUT_REJECT_HAND_OFF_2],
    ),
    ("second", &[ABOUT_SECOND_1, ABOUT_SECOND_2, ABOUT_SECOND_3]),
    (
        "rollback",
        &[ABOUT_ROLLBACK_1, ABOUT_ROLLBACK_2, ABOUT_ROLLBACK_3],
    ),
    ("keep", &[ABOUT_KEEP_1, ABOUT_KEEP_2, ABOUT_KEEP_3]),
    ("write_out", &[ABOUT_WRITE_OUT_1, ABOUT_WRITE_OUT_2]),
    ("planner", &[ABOUT_PLANNER_1, ABOUT_PLANNER_2]),
    ("details", &[ABOUT_DETAILS_1, ABOUT_DETAILS_2]),
    ("pause", &[ABOUT_PAUSE_1, ABOUT_PAUSE_2]),
    ("resume", &[ABOUT_RESUME_1, ABOUT_RESUME_2]),
    ("check", &[ABOUT_CHECK_1, ABOUT_CHECK_2, ABOUT_CHECK_3]),
    ("check_running", &[ABOUT_CHECK_RUNNING_1, ABOUT_CHECK_3]),
    ("all_plans", &[ABOUT_ALL_PLANS_1, ABOUT_ALL_PLANS_2]),
    ("hand_offs", &[ABOUT_HAND_OFFS_1, ABOUT_HAND_OFFS_2]),
    ("integrity", &[ABOUT_INTEGRITY_1, ABOUT_INTEGRITY_2]),
    ("audit", &[ABOUT_AUDIT_1, ABOUT_AUDIT_2, ABOUT_AUDIT_3]),
];

/// The help's list of commands: each command and where it is on this
/// screen, as a place template and the Menu entry it names (empty for
/// none).
pub const COMMANDS: &[(&str, &str, &str)] = &[
    ("pezate status", HELP_AT_MENU, super::menu::DETAILS),
    ("pezate list", HELP_AT_MENU, super::menu::ALL_PLANS),
    (
        "pezate show <id>",
        HELP_AT_A_MENU,
        super::menu::READ_IN_FULL,
    ),
    ("pezate approve <id>", HELP_AT_A_Y, ""),
    (
        "pezate approve --dangerous <id>",
        HELP_AT_MENU,
        super::menu::SECOND,
    ),
    ("pezate reject <id>", HELP_AT_X_MENU, super::menu::REJECT),
    ("pezate rollback <id>", HELP_AT_MENU, super::menu::ROLLBACK),
    ("pezate keep <id>", HELP_AT_MENU, super::menu::KEEP),
    ("pezate hand-off <id>", HELP_AT_MENU, super::menu::WRITE_OUT),
    ("pezate pause", HELP_AT_MENU, super::menu::PAUSE),
    ("pezate resume", HELP_AT_MENU, super::menu::RESUME),
    ("pezate check", HELP_AT_MENU, super::menu::CHECK),
    ("pezate integrity", HELP_AT_MENU, super::menu::INTEGRITY),
    ("pezate audit", HELP_AT_MENU, super::menu::AUDIT),
    (
        "pezate audit --planner <id>",
        HELP_AT_MENU,
        super::menu::PLANNER,
    ),
    ("pezate --version, pezate help", HELP_AT_HELP, ""),
    ("pezate setup", HELP_AT_NOT_HERE, ""),
];

/// More places of a command of [`COMMANDS`], each on a row of its own
/// under the command's row, with the same place template and the Menu
/// entry it names. Only with the commands offered: the entry is not
/// there without them.
pub const COMMANDS_ALSO: &[(&str, &str, &str)] = &[
    // Its `hand_offs` are the list of this entry.
    ("pezate status", HELP_AT_MENU, super::menu::HAND_OFFS),
    // A stored hand-off is rejected from its entry in this list.
    ("pezate reject <id>", HELP_AT_MENU, super::menu::HAND_OFFS),
];

/// `english`, a text of [`KEYED`], in `lang`.
pub fn t(lang: Lang, english: &'static str) -> &'static str {
    pezate_i18n::tr_en(lang, KEYED, english)
}

/// The words of the warning `code` in `lang`, if it has words.
pub fn warning(lang: Lang, code: &str) -> Option<&'static str> {
    WARNING_WORDS
        .iter()
        .find(|(c, _)| *c == code)
        .map(|(_, en)| t(lang, en))
}

/// The words of the value `code` in `lang`, if it has words.
pub fn value(lang: Lang, code: &str) -> Option<&'static str> {
    VALUE_WORDS
        .iter()
        .find(|(c, _)| *c == code)
        .map(|(_, en)| t(lang, en))
}

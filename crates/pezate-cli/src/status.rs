// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `pezate status [<plan_id>] [--json]`: read only, from one `status`
//! answer of the executor.
//!
//! # Text
//!
//! For a person, every `status` (with or without a plan id, also when the
//! executor cannot be reached) starts with one fixed line,
//! [`h::STATUS_PREVIEW`]: this version is a preview for PL0 and PL1
//! machines. The JSON never has it.
//!
//! # JSON
//!
//! With `--json` the command prints exactly one JSON object on one line,
//! with no colours and nothing else on standard output. Keys are stable and
//! always present; an unknown value is `null`.
//!
//! Without a plan id:
//!
//! | Key | Type | Meaning |
//! |---|---|---|
//! | `paused` | bool | new work is stopped |
//! | `pause_reason` | string or null | why the executor paused itself (`consecutive_auto_rollbacks`: two automatic rollbacks in a row; only `pezate resume` clears it); `null` for a person's pause, when running, and from an older executor |
//! | `paused_by_uid` | number or null | while paused by a person's `pezate pause`: that request's uid; `null` when the executor paused itself, when running, from an older executor, and when who began the pause cannot be known (`paused` true with `paused_at` null) |
//! | `paused_at` | string or null | while paused: when the pause in force began, from the executor's clock; `null` when running, from an older executor and when it is not a UTC time. `null` while `paused` is true also for a pause the executor read from a state saved before a pause kept its origin: who or what began it cannot be known (the text form prints `Paused since (unknown) by (unknown)`); a pause the executor made itself always has a time and `paused_by_uid` `null` |
//! | `running` | string or null | the plan id running or rolling back |
//! | `log` | object | the audit log head: `file` (string), `seq` (number or null while empty), `hash` (string) |
//! | `plans` | array | one object per procedure: `plan_id`, `state`, `reason`, `failure`, `approved_by`, `second_check_due`, `units_not_running`, `units_starting`, `boot_refusal`, `kernel_release`, `landing_detail`, `kept_as_is`, `check_marks`, `created_at`, `expires_at`, `summary`, `cves_claimed`, `rejected_by_uid`, `rejected_at`, `was_approved`, `diff_backup`, `restore_class`, `superseded_by`, `supersedes`, `left_behind`, `left_behind_unread`, `failed_units_new`, `failed_units_notice`, `failed_units_again`, `restart_watch` (each as in the table below) |
//! | `warnings` | array of strings | codes the executor reports (`pezate_ipc::warning`: `state_from_newer_version`, `state_inside_snapshot`, `state_location_unknown`, `journal_inside_snapshot`, `signer_keys_may_have_reverted`, `no_approver_keys`, `polkit_rules_not_applied`, `polkit_rules_outdated`, `second_check_paused`, `units_not_running_after_rollback`, `units_starting_after_rollback`, `host_id_cloned`, `runner_host_id_missing`, `runner_host_id_untrusted`, `running_kernel_older`, `planner_chain_restarted`, `snapshot_not_permitted`, `btrfs_not_found`, `rollback_outcome_unknown`, `backend_none_not_ready`, `auto_restore_partial`, `diff_manual_restore_needed`, `diff_backup_chosen_over_snapshot`, `retain_days_rounded`, `host_rolled_back_not_applying`, `protection_level_not_preview`, `budget_exceeded_applies_per_day`, `budget_exceeded_rollbacks_per_day`, `consecutive_auto_rollbacks`, `boot_inventory_changed`, `boot_changed_while_awaiting_reboot`, `boot_watch_unavailable`, `boot_watch_partial`, `openat2_fallback`), then `executor_config_stale`, which this command adds when `/etc/pezate/pezate.toml` now differs from what the executor loaded ([`config`]); empty when none |
//! | `limits_reopen_at` | string or null | while a count limit is reached (`budget_exceeded_applies_per_day`, `budget_exceeded_rollbacks_per_day`): when the window reopens, from the executor's clock; `null` otherwise, when it cannot be told, and when it is not a UTC time (the text form then prints `(unreadable)`) |
//! | `held_for_review` | string or null | while the executor warns `package_in_reviewed_plan`: the id of the waiting procedure under review that made it refuse a newer one for the same packages; `null` otherwise, when it is not a plan id, and from an older executor |
//! | `config_sha256` | string or null | `sha256:<hex>` of the configuration the executor loaded at its start |
//! | `config_loaded_at` | string or null | when it loaded it, from the executor's clock; `null` when it is not a UTC time |
//! | `protection_level` | string or null | what the configuration the executor loaded declares in `[host] protection_level`: `PL0` to `PL3`, `not_declared` or `invalid` (both treated as `PL2`); `null` from an older executor or for any other value |
//! | `restore_backend` | string or null | the restore method the executor runs with, as it answers it (`pezate_ipc::RESTORE_BACKENDS`: `snapper`, `none`, `diff-backup`): what it made of `snapshot.backend` in the configuration it loaded at its start, not whether a restore point can be taken here; `null` from an older executor, while the executor is not reached and for any other value. This command never reads it from `/etc/pezate/pezate.toml` itself. Without `--json`, the line `Restore method: <word>` after `Protection level:`, and no such line when `null` |
//! | `auto_approval` | object or null | only when the configuration asks for automatic approval: `in_force` (bool: automatic approval can approve, the policy in force and `gate_ready`), `policy_in_force` (bool: the signed policy is in force), `gate_ready` (bool: the executor's security-update gate can find a security update on this host: false on a system other than Ubuntu 24.04, with the archive keyring or gpgv missing, and from an older executor; looked at with every read of the policy, so as of `read_at` or later), `code` (why not, a fixed code, or null; `auto_gate_not_ready` when the policy is in force but the gate is not ready; `policy_expired` also when the policy in force ended since it was read), `stop_reason` (with `code` `auto_stopped`, why automatic approval stopped, a fixed code: `audit_chain_restarted`, `auto_unfinished_at_start`, `auto_post_check_failed`, `auto_deb_unverified`, `auto_facts_changed` or `auto_plan_failed`; null otherwise and from an older executor), `not_after` (when the policy in force ends, or null), `read_at` (when the executor last read the policy, at least every minute, or null), `count_24h` (automatic applies started in the last 24 hours), `max_24h` (the most); `null` otherwise and from an older executor |
//! | `planner_chain_restarted_at` | string or null | when the executor last saw the planner's audit chain start again (warning `planner_chain_restarted`), from its clock; `null` when it is not a UTC time |
//! | `boot_check` | object or null | the executor's last look at the boot configuration (gate 1): `eligible` (bool), `code` and `detail` (strings or null, set when not eligible); `null` before its first look and from an older executor |
//! | `audit_log_space` | object or null | while the free space of the file system holding the executor's audit log is low: from when it goes below the floor the executor keeps (the larger of 256 MiB and 2 percent of its size) until it is at least the floor plus 64 MiB again: `code` (always `log_space_low`), `free_bytes` and `floor_bytes` (numbers, from the executor's last reading); nothing new starts then. `null` otherwise and from an older executor. Without `--json`, the line `Audit log space: low (log_space_low): <free> MiB free, floor <floor> MiB.` and what to do |
//! | `hand_offs` | array | one object per stored hand-off (a procedure pezate prepared for a person to run and never applies), at most `pezate_ipc::hand_off::MAX_HAND_OFF` (16), each as in the hand-off table below; empty when there are none |
//!
//! With a plan id:
//!
//! | Key | Type | Meaning |
//! |---|---|---|
//! | `plan_id` | string | the procedure |
//! | `state` | string | its state (`pending`, `verifying`, `awaiting_reboot`, ...) |
//! | `reason` | string or null | why it stopped, a code |
//! | `failure` | string or null | the code of the failure that stopped the run |
//! | `plan_hash` | string | hash of the stored procedure |
//! | `approved_at` | string or null | when the approval completed |
//! | `approved_by` | string or null | how the approval completed: `automatic` (the executor approved it under the signed automatic-approval policy; no person signed) or `signature` (a person's signed approval); `null` when not approved, from an older executor and for any other value. Without `--json`, `Approved by: approved automatically (signed policy, no person signed)` or `Approved by: a person's signed approval`, and `approved automatically` on the procedure's line of `status` |
//! | `snapshot` | string or null | the snapshot number taken before running |
//! | `rollback` | string or null | how the rollback ended (`rolled_back`, or the code that needs a person) |
//! | `awaiting_reboot` | bool | the rollback is set to take effect at the next reboot; pezate checks after the boot that it did |
//! | `second_check_due` | string or null | in `verifying`: when the second health check is due, from the executor's clock |
//! | `units_not_running` | array of strings | in `rolled_back`: the units of the baseline not active after the reboot (pezate never starts them), at most 32; empty otherwise |
//! | `units_starting` | array of strings | in `rolled_back`: the units of the baseline still starting after the reboot (not running yet; never also in `units_not_running`), at most 32; empty otherwise |
//! | `unexpected_changes` | object or null | the package state after the apply differed from the transaction: `total` (number) and `changes` (at most 32 objects: `name`, `kind` (`version`, `held_added`, `held_removed`, `ambiguous_added`, `ambiguous_removed`), `before`, `after`, `expected`, each string or null, and `after_state`, null or the state the package manager left the package in when it is not installed after the apply: `half-installed`, `unpacked`, `half-configured`, `triggers-awaited` or `triggers-pending`) |
//!
//! | `boot_refusal` | object or null | why gate 1 (the boot configuration check) made the procedure `invalid` before it ran: `code` (also the `reason`), `detail`, `class`, `package` (each string or null) |
//! | `kernel_release` | string or null | after a rollback that ended in `rollback_kernel_mismatch`: the running kernel's release |
//! | `landing_detail` | string or null | in `needs_attention` with `reason` `rollback_unverified`: why the audit log did not confirm the rollback, one of `pezate_exec::LANDING_DETAILS` (`no_rollback_result`, `audit_log_mismatch`, `logged_after_state`, ...); `null` otherwise, and for a value not in that list |
//! | `check_marks` | array of objects | the procedure's `unit_inactive` checks that passed with marks or without their process list read, the last look at each unit, at most 32: `unit` (a unit name), `marks` (codes of `pezate_ipc::check_mark::ALL`: `unit_stopped_failed`, `unit_masked`, `unit_can_be_triggered`, `own_fetch_unreachable` (on `pezate-fetch.service`, not of a check: the default check `failed_units_increased` did not count its failure because no source could be reached); any other value is left out) and, only when the processes were not read, `processes_read` (a word of `pezate_ipc::processes_read::ALL`: `not_loaded`, systemd no longer had the stopped unit loaded; any other value is left out); an entry left with no mark and no `processes_read` is dropped. A notice only: the procedure did not fail or roll back for it. Without `--json`, one `Warning: <mark>: ...` line per mark ([`mark_sentence`]), except `unit_stopped_failed` in a procedure `rolling_back`, `rolled_back` or `awaiting_reboot` (still in the JSON), then one `Processes not read (<word>): <unit> ...` line per word (`pezate_render::heading::PROCESSES_NOT_READ`); empty when there are none |
//! | `restart_watch` | object or null | after the second health check: how often the units the procedure touched restarted by themselves during the watch after applying, as the executor counted `NRestarts` from the anchor it kept when the first check passed ([`restart_watch_json`]): `fail_at` (number: restarts by itself of one unit that fail the check, the executor's constant `pezate_exec::RESTART_LOOP_FAIL` (3) on a host declared PL0 or PL1, else 1), `watched` (number of units), `units` (at most 16, the failing ones first, then by name: `unit`, `count`, `counter_reset` (bool: the counter went down, so the count is at least that), `reinvoked` (bool: started again without restarting by itself)), `more` (number not listed), `not_watched` (`no_anchor`, `rebooted`, `not_told`, `too_many_units`, or `null` when counted) and `outside_partial` (bool: not every unit restarted outside the procedure was known); `null` before the second check and from an older executor. Without `--json`, one line per listed unit ([`restart_watch_lines`]): `Check failed: unit_restart_loop: ...` for a unit that reached `fail_at`, `Warning: unit_restarted_during_watch: ...` for fewer, `Warning: unit_restarted_outside_during_watch: ...` when it was started again or its counter went down, then `Warning: restart_count_not_watched: ...` when nothing was counted and `Warning: restart_count_partial: ...` |
//! | `created_at` | string or null | when the planner made the procedure (its `created_at`), from the executor's answer; `null` from an older executor and when it is not a UTC time |
//! | `expires_at` | string or null | the procedure's expiry (its `expires_at`), from the executor's answer: after it a waiting procedure can no longer be approved or started; `null` from an older executor and when it is not a UTC time. Without `--json`, `status <plan_id>` prints `Expires at: <time>` after `plan_hash` (`(unreadable)` in place of a time that is not a UTC time) and `pezate list` has it in its `EXPIRES` column |
//! | `cves_claimed` | number or null | how many CVE ids the procedure's package steps say they fix, each id counted once, as the executor counted them in the procedure it stored (at most `pezate_ipc::MAX_CVES_CLAIMED`): the planner's claim, not checked by the host, and the number of ids `pezate show` lists under `CVEs the plan says it fixes`; 0 when they name none; `null` from an older executor and for a larger number. Never worked out from anything else. Without `--json`, `status <plan_id>` prints `CVEs the plan says it fixes: <n>` after `Expires at:`, and no such line when `null`; the text of `status` and of `pezate list` does not show it |
//! | `rejected_by_uid` | number or null | in `rejected`: the uid of the person who rejected it; `null` otherwise, when not kept, and from an older executor |
//! | `rejected_at` | string or null | in `rejected`: when, from the executor's clock; `null` otherwise and when it is not a UTC time |
//! | `was_approved` | bool or null | in `rejected`: whether it was `approved` (both stages signed) when rejected; `null` otherwise and when not kept. Without `--json`, a rejected approved plan is also told at the top: `Approved plan <id> was rejected by <user> at <time>` |
//! | `summary` | string or null | the executor's fixed-form summary of the package steps, never the planner's text: `no package steps`, `1 package: <name>`, `<n> packages: <name> +<n-1>` (the first package step's name), or `1 package` / `<n> packages` when that name is not a package name (`pezate_ipc::package_summary`); `null` from an older executor |
//! | `kept_as_is` | object or null | for a `done` procedure a person kept as it is (`pezate keep`; its `reason` is `kept_as_is`), not one pezate applied and checked to the end: `at`, `person_reason` (`fixed_by_hand` or `accepted_as_is`), `reason` (the code it had stopped for), `signer_fingerprint`, `second_signer_fingerprint` (string or null), `approval_id`; `null` otherwise |
//! | `diff_backup` | object or null | for a procedure whose restore point is a diff backup: `copied_at` (when it was saved; empty when not of the time form), `snapshot_available` (`true` when its approved notice holds the sentence that a snapshot method was available; left out when `false`), `safety_lost` (the code of the mark `restore_safety_lost`, when marked), `drift` (the `drift: <name>:<arch> <want>-><now>` lines, at most 32, left out when empty). Without `--json`, the lines of [`diff_lines`]; `null` otherwise |
//! | `restore_class` | string or null | in `needs_attention`: the display class of its `reason` from the executor crate's fixed table ([`pezate_exec::restore_class`]), `recovery_required`, `rollback_failed` or `state_unknown` (also for a reason the table does not hold, or none); `null` in any other state. Without `--json`, the class of the `Needs attention: <class>: <sentence>` line ([`restore_class`]) |
//! | `superseded_by` | string or null | in `superseded` (a waiting procedure replaced by a newer one for one of its packages, before it was approved; nothing of it was applied): the id of the newer procedure; `null` otherwise, when it is not a plan id, and from an older executor |
//! | `supersedes` | array of strings | the ids of the waiting procedures this one replaced when the executor accepted it (at most 32; only plan ids); empty when none and from an older executor |
//! | `left_behind` | array of numbers or null | in `needs_attention` with `reason` `rollback_outcome_unknown`: the snapper snapshot numbers the root rollback helper listed after its failed switch as newer than every snapshot before it (ascending, at most 8), which the switch may have left; any snapshot someone else took meanwhile is in it too. pezate deletes none of them. Empty when it listed none; `null` when it could not list them (see `left_behind_unread`), otherwise, for a value not of that shape, and from an older executor. Without `--json`, the line `Snapshots newer than before the rollback: <numbers>` (or `none`, or `unknown (<reason>)`) and a sentence that the default subvolume must never be deleted ([`left_behind_lines`]) |
//! | `failed_units_new` | object or null | when the default check `failed_units_increased` failed: `units` (the units failed after the steps whose names were not failed before them, sorted, at most 16, each a unit name with its type), `total` (how many there are) and `notice` (`failed_units_names_unavailable` when only the counts were compared, `failed_units_names_truncated` when more units had failed than were listed, or null); `null` otherwise and from an older executor. Without `--json`, the line `Newly failed units: <names>` with each name shown escaped ([`failed_units_new_line`]) |
//! | `failed_units_notice` | string or null | when the default check `failed_units_increased` passed without comparing every name of the failed units: `failed_units_names_unavailable` (only the counts were compared: the baseline holds no complete list, for example one saved by an older version or with more failed units than it keeps) or `failed_units_names_truncated` (more units had failed than were listed; the names listed were compared); `null` otherwise, when the check failed (`failed_units_new` carries the notice), and from an older executor. Without `--json`, the line `Failed units compared: <what> (<notice>)` ([`failed_units_notice_line`]) |
//! | `failed_units_again` | object or null | `unit_failed_again`, a notice only and never a failure of the check: units that were `failed` before the steps and were found `failed` again at a health check in another run (their `InvocationID` differs from the one read before the steps, and both were read): `units` (sorted, at most 16, each a unit name with its type) and `total` (how many there are); a unit whose run had no id or could not be read, before or at the check, is never in it. `null` when none was found and from an older executor. Without `--json`, the line `Warning: unit_failed_again: <names> ...` with each name shown escaped ([`failed_units_again_line`]) |
//! | `left_behind_unread` | string or null | with `left_behind`: why the numbers are missing (`list_failed`, `timeout`) or not all there (`too_many`: the lowest 8 are given, and the text form adds `and more (too_many)`); `null` otherwise |
//!
//! With the plan id of a stored hand-off, and in each object of
//! `hand_offs`:
//!
//! | Key | Type | Meaning |
//! |---|---|---|
//! | `plan_id` | string or null | the plan id; `null` when it is not a plan id |
//! | `stage` | string | always `hand_off` |
//! | `state` | string | `stored`, `expired` or `rejected` |
//! | `reasons` | array of strings | why it is a hand-off, codes of `pezate_ipc::hand_off::REASONS` (`outside_restore_scope`, `restore_point_unavailable`, `new_package_unverified`, `level_b_not_run`, `protection_level`, `off_host_effect`, `writable_by_others`); `unknown` for any other value |
//! | `plan_hash` | string or null | hash of the stored procedure; `null` when it is not `sha256:<hex>` |
//! | `stored_at` | string or null | when the executor stored it, from its clock; `null` when it is not a UTC time |
//! | `expires_at` | string or null | the procedure's `expires_at`; `null` when it is not a UTC time |
//! | `details` | array of objects | the fixed details of the executor's causes (what its boot check found): `cause` and `detail`, both codes of 1 to 64 bytes of `[a-z0-9_]`; a pair with any other value is left out; empty when there are none |
//! | `fetched` | number | how many times it was fetched with `pezate hand-off` |
//!
//! `status` never prints the procedure itself; `pezate hand-off
//! <plan_id> --out <dir>` writes it out.
//!
//! `units_not_running`, `units_starting`, `boot_refusal`,
//! `kernel_release`, `landing_detail`, `check_marks`, `created_at`,
//! `expires_at`, `summary`, `left_behind`, `left_behind_unread`, `diff_backup`,
//! `restart_watch` and `restore_class` are in the plan objects
//! of both forms (the text of `status`
//! does not show the last two; `pezate list` does, see [`crate::list`]). Without `--json`, the detail follows the reason in
//! parentheses: `rollback_unverified (logged_after_state)`.
//!
//! Without a plan id, [`json_report`] adds the collector's part, read from
//! the collector's status file by this command and not from the executor
//! (see [`collector`]):
//!
//! | Key | Type | Meaning |
//! |---|---|---|
//! | `collector` | object or null | the `pezate-collect-status/1` file as read (`schema`, `written`, `sources`, `os_support`), or `null` when it is missing or refused |
//! | `collector_warnings` | array of objects | `code` (one of [`collector::ALL`]), `source` and `detail` (each string or null); separate from the executor's `warnings` |
//! | `executor_refused` | string or null | `executor_busy` when the executor refused the connection because one of its connection limits was full (the command exits with status 4; the executor's fields of the first table are then `null` and `warnings` is empty, as when it could not be reached, and `executor_service` is `null`: systemd is not asked); `null` when the executor answered or could not be reached |
//! | `executor_service` | object or null | when the executor's default socket could not be connected to: systemd's `load_state`, `active_state`, `sub_state` and `result` (strings) for `pezated-exec.service`, asked read only ([`service`]); `null` when the executor answered or the state is not known |
//! | `planner_warnings` | array of objects | the planner's AI warnings, `code` (one of [`planner::ALL`]) and `detail` (string or null), read by this command from the configuration, the planner's status file, its unit and the key file's owner and mode ([`planner`]) |
//! | `notifier_warnings` | array of objects | `notify_config_fallback` (one of [`notifier::ALL`]) when the notifier runs with the webhook off because its settings could not be used, `code` and `detail` (string or null: the notifier's code and field, each from a fixed list or `other`, or `unknown` when its status file was refused), read by this command from the notifier's status file ([`notifier`]) |
//! | `units` | array of objects | the last run of `pezate-fetch.service` and of `pezate-scan.service`, in that order, read only from systemd ([`units`]): `name`; `active_state` (`active`, `reloading`, `inactive`, `failed`, `activating`, `deactivating`, else `other`; `null` when not read); `result` (`success`, a failure word such as `start-limit-hit` or `exit-code`, `other`, `running` while it starts or runs, `never_ran` without an exit time, `unknown` when not read); `exit_time` (`YYYY-MM-DDTHH:MM:SSZ` of the main process's last exit, the run before when `result` is `start-limit-hit`, or `null`). Never fails the command |
//! | `audit_path` | object | the auditor's path unit, read only from systemd ([`audit_path`]): `name` (`pezated-audit.path`); `load_state` (`loaded`, `not-found`, `error`, `masked`, else `other`; `null` when not read); `active_state` (as in `units`; `null` when not read); `failed` (bool: `true` when `loaded` and `failed`, so it no longer watches for new plans and plans are audited only by `pezated-audit.timer`; `null` when not read). Never fails the command |
//! | `next_fetch`, `next_scan` | string or null | when `pezate-fetch.timer` and `pezate-scan.timer` next start the fetcher and the scanner (`YYYY-MM-DDTHH:MM:SSZ`), read only from systemd with one `busctl get-property` of the timer's `NextElapseUSecRealtime` each ([`units::next_json`], [`units::parse_next`]); `null` when the timer is not loaded or not active, has no calendar start, or could not be read. Without `--json`, the lines `Next fetch: <time>` and `Next scan: <time>` after `Last scan:`, each left out when its value is `null`. Never fails the command |
//! | `planner_service` | object | systemd's `load_state`, `result` and `exec_main_status` for `pezated-plan.service`, whether its last start was skipped by an unmet condition (`condition_skipped`, bool: the key file was missing), whether its network restrictions are the packaged ones (`network_rules_packaged`, bool or null), whether its `Environment=` sets a TLS variable such as `SSL_CERT_FILE` or `SSLKEYLOGFILE` (`tls_env_set`), each `null` when systemd gave no usable answer, and `unchecked`: why the unit could not be checked, or `null` |
//!
//! When the executor cannot be reached the collector's part is still
//! printed: `paused`, `running`, `log`, `plans` and `hand_offs` are
//! then `null` and `warnings` is empty. The command still fails (the exit code is
//! unchanged). When the executor refused the connection because a limit
//! was full, the JSON has the same shape and `executor_refused` is
//! `executor_busy` (exit status 4); otherwise `executor_refused` is
//! `null`.
//! Before the collector's part a person then sees
//! `Warning: executor_stopped: ...` when the unit is `failed` (for
//! example `start-limit-hit`) or `Warning: executor_not_running: ...` when
//! it is `inactive`, both only when it is `loaded` (not when
//! `not-found`); with a plan id the same line goes to standard error.
//!
//! `second_check_due` is in the plan objects of both forms. It is the
//! executor's deadline; the check runs then unless the executor is paused
//! (pause holds it; it runs at once after `resume` if due).
//!
//! Without `--json` the labels come from `pezate_render::heading` and every
//! value goes through `pezate_render::ident`. A `verifying` procedure's
//! deadline is followed by the time left by this machine's clock, `(in
//! <n>s)`, or `(due now)` once passed.
//!
//! Without `--json`, a procedure still waiting (`pending`,
//! `awaiting_second`, `approved`) whose `expires_at` has passed by this
//! machine's clock is shown as `expired` ([`shown_state`]; display only,
//! nothing is changed). The procedures in `superseded` (replaced by a
//! newer one before they were approved; the planner remakes a plan with
//! the same content every run) and in `expired` are not listed one by
//! one: one line after the others gives their numbers
//! ([`texts::hidden_line`]: `  superseded: <n> (pezate list --state
//! superseded)`, `  expired: <m> (pezate list --state expired)` or
//! `  superseded: <n>, expired: <m> (pezate list --state <state>)`), and
//! `Plans: <n>` still counts them. The JSON keeps every procedure, with
//! the executor's own state.

use std::fmt::Write;

use pezate_ipc::hand_off::{HandOffStatus, MAX_HAND_OFF, REASONS};
use pezate_ipc::{ExecStatus, PlanStatus, State};
use pezate_render::heading as h;
use pezate_render::ident;
use serde_json::{json, Value};

use crate::{stop, Stop};

pub mod audit_path;
pub mod collector;
pub mod config;
pub mod notifier;
pub mod planner;
pub mod service;
pub mod texts;
pub mod units;
pub mod who;

/// What to show: everything, or one procedure. A plan id is checked
/// before anything is sent.
pub fn target(plan_id: Option<&str>) -> Result<Option<&str>, Stop> {
    match plan_id {
        None => Ok(None),
        Some(id) if pezate_plan_model::is_plan_id(id) => Ok(Some(id)),
        Some(_) => Err(stop("bad_plan_id")),
    }
}

/// The procedure `plan_id` in the answer.
pub fn find<'a>(s: &'a ExecStatus, plan_id: &str) -> Result<&'a PlanStatus, Stop> {
    s.plans
        .iter()
        .find(|p| p.plan_id == plan_id)
        .ok_or(stop("unknown_plan"))
}

/// The stored hand-off `plan_id` in the answer, if it is one.
pub fn find_hand_off<'a>(s: &'a ExecStatus, plan_id: &str) -> Option<&'a HandOffStatus> {
    s.hand_offs.iter().find(|x| x.plan_id == plan_id)
}

/// The hand-offs shown: at most [`MAX_HAND_OFF`], whatever the answer
/// holds.
fn hand_offs_shown(s: &ExecStatus) -> &[HandOffStatus] {
    s.hand_offs.get(..MAX_HAND_OFF).unwrap_or(&s.hand_offs)
}

/// A hand-off's plan id, only when it is a plan id.
fn hand_off_id(x: &HandOffStatus) -> Option<&str> {
    Some(x.plan_id.as_str()).filter(|i| pezate_plan_model::is_plan_id(i))
}

/// A time from the executor, only when it is `YYYY-MM-DDTHH:MM:SSZ`.
fn utc_time(t: &str) -> Option<&str> {
    pezate_ipc::utc::parse(t).map(|_| t)
}

/// A hand-off's hash, only when it is `sha256:<hex>`.
fn hand_off_hash(x: &HandOffStatus) -> Option<&str> {
    Some(x.plan_hash.as_str()).filter(|v| pezate_plan_model::is_sha256(v))
}

/// A hand-off's reasons: each a code of [`REASONS`], or `unknown` for
/// any other value (never printed as received).
fn hand_off_reasons(x: &HandOffStatus) -> Vec<&'static str> {
    x.reasons
        .iter()
        .map(|r| {
            REASONS
                .iter()
                .copied()
                .find(|k| *k == r)
                .unwrap_or("unknown")
        })
        .collect()
}

/// A hand-off's details whose cause and detail are both codes
/// (`[a-z0-9_]`, 1 to 64 bytes); any other pair is left out.
fn hand_off_details(x: &HandOffStatus) -> impl Iterator<Item = (&str, &str)> {
    x.details
        .iter()
        .filter(|d| crate::hand_off::is_code(&d.cause) && crate::hand_off::is_code(&d.detail))
        .map(|d| (d.cause.as_str(), d.detail.as_str()))
}

/// One stored hand-off as one JSON object, every key present: the same
/// object in `hand_offs` and for `status <plan_id>`. Never the procedure.
pub fn hand_off_json(x: &HandOffStatus) -> Value {
    json!({
        "plan_id": hand_off_id(x),
        "stage": "hand_off",
        "state": x.state.code(),
        "reasons": hand_off_reasons(x),
        "details": hand_off_details(x)
            .map(|(c, d)| json!({"cause": c, "detail": d}))
            .collect::<Vec<Value>>(),
        "plan_hash": hand_off_hash(x),
        "stored_at": utc_time(&x.stored_at),
        "expires_at": utc_time(&x.expires_at),
        "fetched": x.fetched,
    })
}

/// A checked value for a person, or `unknown`.
fn or_unknown(v: Option<&str>) -> &str {
    v.unwrap_or("unknown")
}

/// Reason codes joined by `sep`, or `-` when there are none.
fn reasons_text(x: &HandOffStatus, sep: &str) -> String {
    let r = hand_off_reasons(x);
    if r.is_empty() {
        "-".to_string()
    } else {
        r.join(sep)
    }
}

/// `yes (<n> times)` or `no`.
fn fetched_text(n: u32) -> String {
    match n {
        0 => "no".to_string(),
        1 => "yes (1 time)".to_string(),
        n => format!("yes ({n} times)"),
    }
}

/// The line of one stored hand-off in the hand-offs section of `status`
/// (without its indent): `<plan_id>  <state>  reasons=<codes>
/// expires_at=<time>  fetched=yes|no`, every value checked.
pub fn hand_off_row(x: &HandOffStatus) -> String {
    format!(
        "{}  {}  reasons={}  expires_at={}  fetched={}",
        or_unknown(hand_off_id(x)),
        x.state.code(),
        reasons_text(x, ","),
        or_unknown(utc_time(&x.expires_at)),
        if x.fetched > 0 { "yes" } else { "no" },
    )
}

/// The stored hand-offs of `s` that are shown, each with its plan id
/// only when it is a plan id.
pub fn hand_offs_listed(s: &ExecStatus) -> Vec<(&HandOffStatus, Option<&str>)> {
    hand_offs_shown(s)
        .iter()
        .map(|x| (x, hand_off_id(x)))
        .collect()
}

/// The hand-offs section of `status` for a person: the count and the
/// limit, one line per hand-off, then the hint when there is one.
fn hand_offs_text(s: &ExecStatus) -> String {
    let mut o = String::new();
    let _ = writeln!(
        o,
        "{}: {} of {MAX_HAND_OFF}",
        h::HAND_OFFS,
        s.hand_offs.len()
    );
    for x in hand_offs_shown(s) {
        let _ = writeln!(o, "  {}", hand_off_row(x));
    }
    let more = s.hand_offs.len().saturating_sub(MAX_HAND_OFF);
    if more > 0 {
        let _ = writeln!(o, "  (+{more} more)");
    }
    if !s.hand_offs.is_empty() {
        let _ = writeln!(o, "  {}", h::HAND_OFF_HINT);
    }
    o
}

/// `pezate show <plan_id>` for a hand-off, which the executor refuses
/// to show: the fixed lines of `pezate_render::hand_off::show_lines`,
/// with the reasons, causes and details of the stored hand-off `x` from
/// `status` (checked codes only), or without reasons when `status` did
/// not list it. The plan id is the hand-off's, checked, or `id` escaped.
pub fn show_hand_off(id: &str, x: Option<&HandOffStatus>) -> String {
    let shown_id = x
        .and_then(hand_off_id)
        .map_or_else(|| ident(id).to_string(), str::to_string);
    let reasons = x.map(hand_off_reasons);
    let causes: Vec<String> = x.map_or_else(Vec::new, |x| {
        x.causes
            .iter()
            .filter(|c| crate::hand_off::is_code(c))
            .cloned()
            .collect()
    });
    let details: Vec<(String, String)> = x.map_or_else(Vec::new, |x| {
        hand_off_details(x)
            .map(|(c, d)| (c.to_string(), d.to_string()))
            .collect()
    });
    let mut o = String::new();
    for l in pezate_render::hand_off::show_lines(&shown_id, reasons.as_deref(), &causes, &details) {
        let _ = writeln!(o, "{l}");
    }
    o
}

/// One stored hand-off for a person: its summary from `status`, never
/// the procedure.
pub fn human_hand_off(x: &HandOffStatus) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "{} {}", h::HAND_OFF, or_unknown(hand_off_id(x)));
    let _ = writeln!(o, "{}: {}", h::STATE, x.state.code());
    let _ = writeln!(o, "{}: {}", h::HAND_OFF_REASONS, reasons_text(x, " "));
    // The same form as under the reasons in a written hand-off.
    for (c, d) in hand_off_details(x) {
        let _ = writeln!(o, "{} {d} ({c})", pezate_render::hand_off::FOUND);
    }
    let _ = writeln!(
        o,
        "{}: {}",
        h::HAND_OFF_STORED_AT,
        or_unknown(utc_time(&x.stored_at))
    );
    let _ = writeln!(
        o,
        "{}: {}",
        h::HAND_OFF_EXPIRES_AT,
        or_unknown(utc_time(&x.expires_at))
    );
    let _ = writeln!(o, "{}: {}", h::HAND_OFF_FETCHED, fetched_text(x.fetched));
    let _ = writeln!(o, "{} {}", h::PLAN_HASH, or_unknown(hand_off_hash(x)));
    let _ = writeln!(o, "{}", h::HAND_OFF_HINT);
    o
}

/// The state shown for `p` at `now` (seconds since 1970): `expired` for a
/// procedure still waiting (`pending`, `awaiting_second`, `approved`)
/// whose `expires_at` has passed, since the executor no longer approves
/// or starts it; its own state otherwise, and when either time is not
/// known. For display only: nothing is changed.
pub fn shown_state(p: &PlanStatus, now: Option<i64>) -> State {
    let waiting = matches!(
        p.state,
        State::Pending | State::AwaitingSecond | State::Approved
    );
    let passed = match (
        p.expires_at.as_deref().and_then(pezate_ipc::utc::parse),
        now,
    ) {
        (Some(at), Some(now)) => now >= at,
        _ => false,
    };
    if waiting && passed {
        State::Expired
    } else {
        p.state
    }
}

/// Whether `status` and `list` without `--state` leave `p` out (counted
/// on one line, [`texts::hidden_line`]): `superseded`, or `expired` as
/// shown ([`shown_state`]).
pub fn hidden_kind(p: &PlanStatus, now: Option<i64>) -> Option<State> {
    match shown_state(p, now) {
        s @ (State::Superseded | State::Expired) => Some(s),
        _ => None,
    }
}

/// The current time, seconds since 1970.
pub fn now() -> Option<i64> {
    now_secs()
}

pub(crate) fn state_name(s: State) -> String {
    match serde_json::to_value(s) {
        Ok(Value::String(n)) => n,
        _ => "unknown".to_string(),
    }
}

fn seq_text(seq: Option<u64>) -> String {
    seq.map_or_else(|| "null".to_string(), |n| n.to_string())
}

/// The whole status as one JSON object.
pub fn json_all(s: &ExecStatus) -> Value {
    let plans: Vec<Value> = s
        .plans
        .iter()
        .map(|p| {
            let v = json!({
                "plan_id": p.plan_id,
                "state": state_name(p.state),
                "reason": p.reason,
                "failure": p.failure,
                "approved_by": approved_by(p),
                "second_check_due": p.second_check_due,
                "units_not_running": capped(&p.units_not_running),
                "units_starting": capped(&p.units_starting),
                "boot_refusal": boot_refusal_json(p),
                "kernel_release": p.kernel_release,
                "landing_detail": landing_detail(p),
                "kept_as_is": kept_json(p),
                "check_marks": check_marks_json(p),
                "created_at": created_at(p),
                "expires_at": expires_at(p),
                "summary": p.summary,
                "rejected_by_uid": rejected_by_uid(p),
                "rejected_at": rejected_at(p),
                "was_approved": was_approved(p),
                "diff_backup": diff_backup_json(p),
                "restore_class": restore_class(p).map(pezate_exec::RestoreClass::code),
                "superseded_by": superseded_by(p),
                "supersedes": supersedes(p),
            });
            with_restart_watch(with_left_behind(v, p), p)
        })
        .collect();
    json!({
        "paused": s.paused,
        "pause_reason": pause_reason(s),
        "paused_by_uid": s.paused_by_uid.filter(|_| s.paused),
        "paused_at": s.paused_at.as_deref().filter(|_| s.paused).and_then(utc_time),
        "limits_reopen_at": s.limits_reopen_at.as_deref().and_then(utc_time),
        "running": s.running,
        "log": {
            "file": s.log.file,
            "seq": s.log.seq,
            "hash": s.log.hash,
        },
        "plans": plans,
        "warnings": s.warnings,
        "config_sha256": s.config_sha256,
        "config_loaded_at": s.config_loaded_at.as_deref().and_then(utc_time),
        "protection_level": crate::check::known_protection_level(s.protection_level.as_deref()),
        "restore_backend": pezate_ipc::known_restore_backend(s.restore_backend.as_deref()),
        "auto_approval": s.auto_approval.as_ref().map(|a| json!({
            // Automatic approval can approve: the policy in force and a
            // gate that can find a security update.
            "in_force": a.in_force && a.gate_ready,
            "policy_in_force": a.in_force,
            "gate_ready": a.gate_ready,
            "code": if a.in_force && !a.gate_ready {
                Some(h::AUTO_GATE_NOT_READY)
            } else {
                a.code.as_deref().filter(|c| is_fixed_code(c))
            },
            "stop_reason": stop_reason(a),
            "not_after": a.not_after.as_deref().and_then(utc_time),
            "read_at": a.read_at.as_deref().and_then(utc_time),
            "count_24h": a.count_24h,
            "max_24h": a.max_24h,
        })),
        "planner_chain_restarted_at": s
            .planner_chain_restarted_at
            .as_deref()
            .and_then(utc_time),
        // While SHOW_ELIGIBLE is off a passed check is shown as not checked
        // here too, as in the human output, so the JSON promises no more.
        "boot_check": s
            .boot_check
            .as_ref()
            .filter(|b| !b.eligible || h::SHOW_ELIGIBLE)
            .map(|b| json!({
            "eligible": b.eligible,
            "code": b.code,
            "detail": b.detail,
        })),
        "hand_offs": hand_offs_shown(s).iter().map(hand_off_json).collect::<Vec<Value>>(),
        "held_for_review": held_for_review(s),
        // Only while low; the code is the fixed one, never the text the
        // executor sent.
        "audit_log_space": s.audit_log_space.as_ref().map(|l| json!({
            "code": pezate_ipc::LOG_SPACE_LOW,
            "free_bytes": l.free_bytes,
            "floor_bytes": l.floor_bytes,
        })),
    })
}

/// The `Rollback:` value for a host that passed gate 1.
fn eligible_text(show: bool) -> &'static str {
    if show {
        h::ROLLBACK_ELIGIBLE
    } else {
        h::ROLLBACK_NOT_CHECKED
    }
}

/// Why the audit log did not confirm a rollback: the executor's
/// `landing_detail`, only for a procedure in `needs_attention` with
/// `reason` [`pezate_exec::ROLLBACK_UNVERIFIED`] and only when it is one
/// of the fixed [`pezate_exec::LANDING_DETAILS`] (anything else is
/// dropped).
pub fn landing_detail(p: &PlanStatus) -> Option<&'static str> {
    if p.state != State::NeedsAttention
        || p.reason.as_deref() != Some(pezate_exec::ROLLBACK_UNVERIFIED)
    {
        return None;
    }
    let d = p.landing_detail.as_deref()?;
    pezate_exec::LANDING_DETAILS
        .iter()
        .copied()
        .find(|known| *known == d)
}

/// Why the executor could not look at /boot at the end of the steps, as
/// a code to show: the answer's `boot_inventory_after_unavailable` when
/// it is one of the fixed [`pezate_exec::BOOT_LOOK_FAILURES`] that apply
/// there (not the switch-only [`pezate_exec::BOOT_SWITCH_NO_BOOT_ID`]),
/// [`pezate_exec::BOOT_INVENTORY_NOT_TAKEN`] for any other value (never
/// text from the answer), `None` when absent.
pub fn boot_after_unread(p: &PlanStatus) -> Option<&'static str> {
    let c = p.boot_inventory_after_unavailable.as_deref()?;
    Some(
        pezate_exec::BOOT_LOOK_FAILURES
            .iter()
            .copied()
            .filter(|known| *known != pezate_exec::BOOT_SWITCH_NO_BOOT_ID)
            .find(|known| *known == c)
            .unwrap_or(pezate_exec::BOOT_INVENTORY_NOT_TAKEN),
    )
}

/// The `unit_inactive` marks of a procedure as shown: entries whose unit
/// is a unit name ([`pezate_ipc::is_unit_name`]), with only the marks of
/// [`pezate_ipc::check_mark::ALL`], in that order, each once; an entry
/// left with none is dropped; at most [`pezate_ipc::MAX_CHECK_MARKS`].
pub fn shown_check_marks(p: &PlanStatus) -> Vec<(&str, Vec<&'static str>)> {
    p.check_marks
        .iter()
        .filter(|c| pezate_ipc::is_unit_name(&c.unit))
        .filter_map(|c| {
            let marks: Vec<&'static str> = pezate_ipc::check_mark::ALL
                .iter()
                .copied()
                .filter(|m| c.marks.iter().any(|x| x == m))
                .collect();
            (!marks.is_empty()).then_some((c.unit.as_str(), marks))
        })
        .take(pezate_ipc::MAX_CHECK_MARKS)
        .collect()
}

/// The units of `p` whose `unit_inactive` check passed without its
/// process list read, with the word of why: entries whose unit is a unit
/// name ([`pezate_ipc::is_unit_name`]) and whose `processes_read` is a
/// word of [`pezate_ipc::processes_read::ALL`]; any other is left out; at
/// most [`pezate_ipc::MAX_CHECK_MARKS`].
pub fn shown_processes_read(p: &PlanStatus) -> Vec<(&str, &'static str)> {
    p.check_marks
        .iter()
        .filter(|c| pezate_ipc::is_unit_name(&c.unit))
        .filter_map(|c| known_processes_read(c).map(|w| (c.unit.as_str(), w)))
        .take(pezate_ipc::MAX_CHECK_MARKS)
        .collect()
}

/// `c`'s `processes_read` when it is a word of
/// [`pezate_ipc::processes_read::ALL`].
fn known_processes_read(c: &pezate_ipc::CheckMarks) -> Option<&'static str> {
    pezate_ipc::processes_read::ALL
        .iter()
        .copied()
        .find(|w| c.processes_read.as_deref() == Some(*w))
}

/// The JSON `check_marks`: in the order given, each entry whose unit is a
/// unit name with its known marks ([`shown_check_marks`]) and, when
/// known, its `processes_read` ([`shown_processes_read`]); an entry with
/// neither is dropped; at most [`pezate_ipc::MAX_CHECK_MARKS`].
fn check_marks_json(p: &PlanStatus) -> Value {
    Value::Array(
        p.check_marks
            .iter()
            .filter(|c| pezate_ipc::is_unit_name(&c.unit))
            .filter_map(|c| {
                let marks: Vec<&'static str> = pezate_ipc::check_mark::ALL
                    .iter()
                    .copied()
                    .filter(|m| c.marks.iter().any(|x| x == m))
                    .collect();
                let w = known_processes_read(c);
                if marks.is_empty() && w.is_none() {
                    return None;
                }
                let mut o = json!({"unit": c.unit, "marks": marks});
                if let Some(w) = w {
                    o["processes_read"] = json!(w);
                }
                Some(o)
            })
            .take(pezate_ipc::MAX_CHECK_MARKS)
            .collect(),
    )
}

/// One line per word of [`pezate_ipc::processes_read::ALL`] that some
/// unit of `p` has ([`shown_processes_read`]):
/// `Processes not read (<word>): <unit> ...`.
fn processes_read_lines(p: &PlanStatus) -> Vec<String> {
    let shown = shown_processes_read(p);
    pezate_ipc::processes_read::ALL
        .iter()
        .filter_map(|w| {
            let units: Vec<String> = shown
                .iter()
                .filter(|(_, x)| x == w)
                .map(|(u, _)| (*u).to_string())
                .collect();
            (!units.is_empty())
                .then(|| format!("{} ({w}): {}", h::PROCESSES_NOT_READ, names_text(&units)))
        })
        .collect()
}

/// The fixed sentence for a `unit_inactive` mark (a code of
/// [`pezate_ipc::check_mark::ALL`]) on `unit`; `None` for any other code.
pub fn mark_sentence(mark: &str, unit: &str) -> Option<String> {
    use pezate_ipc::check_mark as m;
    let unit = ident(unit);
    let s = match mark {
        m::UNIT_CAN_BE_TRIGGERED => format!(
            "unit {unit} is stopped, but a socket, path or timer unit can start it again; \
             to keep it stopped, make a plan that also stops that unit"
        ),
        m::UNIT_STOPPED_FAILED => {
            format!("unit {unit} is stopped, but stopping it ended in the failed state")
        }
        m::UNIT_MASKED => {
            format!("unit {unit} is stopped and masked; the plan did not mask it")
        }
        m::OWN_FETCH_UNREACHABLE => format!(
            "{unit} failed because no source could be reached, and the health \
             check did not count it against this plan. Check the network and \
             journalctl -u {unit}."
        ),
        _ => return None,
    };
    Some(format!("Warning: {mark}: {s}"))
}

/// `count` restarts as a person reads them: `1 time`, `<n> times`, with
/// `at least ` before it when the counter went down meanwhile.
fn times_text(count: u32, at_least: bool) -> String {
    let n = if count == 1 {
        "1 time".to_string()
    } else {
        format!("{count} times")
    };
    if at_least {
        format!("at least {n}")
    } else {
        n
    }
}

/// The fixed sentence of a code of
/// [`pezate_ipc::restart_watch::NOT_WATCHED_ALL`]; `None` for any other.
fn not_watched_sentence(code: &str) -> Option<&'static str> {
    use pezate_ipc::restart_watch as rw;
    Some(match code {
        rw::NOT_WATCHED_NO_ANCHOR => {
            "the watch began before this version of pezate kept the restart counters"
        }
        rw::NOT_WATCHED_REBOOTED => {
            "the host rebooted during the watch, or its boot id could not be read"
        }
        rw::NOT_WATCHED_NOT_TOLD => "the host could not read the restart counters",
        rw::NOT_WATCHED_TOO_MANY => "the plan touched more units than pezate watches",
        _ => return None,
    })
}

/// The lines of the watch after applying ([`PlanStatus::restart_watch`]),
/// saying only what the executor counted: the units the procedure
/// touched, between the first and the second health check. One line per
/// listed unit (plain unit names only): `Check failed: unit_restart_loop`
/// when it reached the limit, else `Warning: unit_restarted_during_watch`
/// when it restarted by itself, and `Warning:
/// unit_restarted_outside_during_watch` when it was started again or its
/// counter went down; then `(+<n> more)`, why nothing was counted, and
/// that not every unit restarted outside the procedure was watched.
pub fn restart_watch_lines(p: &PlanStatus) -> Vec<String> {
    let Some(w) = &p.restart_watch else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for u in w.units.iter().filter(|u| pezate_ipc::is_unit_name(&u.unit)) {
        let unit = ident(&u.unit);
        let times = times_text(u.count, u.counter_reset);
        if u.count >= w.fail_at && u.count > 0 {
            out.push(format!(
                "Check failed: {}: unit {unit} restarted by itself {times} during the watch after applying (the check fails at {})",
                pezate_exec::UNIT_RESTART_LOOP,
                w.fail_at
            ));
        } else if u.count > 0 {
            out.push(format!(
                "Warning: unit_restarted_during_watch: unit {unit} restarted by itself {times} during the watch after applying (the check fails at {})",
                w.fail_at
            ));
        }
        if u.reinvoked {
            out.push(format!(
                "Warning: unit_restarted_outside_during_watch: unit {unit} was started again during the watch without restarting by itself (by a person, a timer or a socket); not counted"
            ));
        } else if u.counter_reset {
            out.push(format!(
                "Warning: unit_restarted_outside_during_watch: the restart counter of unit {unit} went down during the watch (someone restarted it or ran reset-failed), so restarts by itself before that are not known"
            ));
        }
    }
    if w.more > 0 {
        out.push(format!("  (+{} more)", w.more));
    }
    if let Some(s) = w.not_watched.as_deref().and_then(not_watched_sentence) {
        out.push(format!(
            "Warning: restart_count_not_watched: the restart count was not watched: {s}"
        ));
    }
    if w.outside_partial {
        out.push(
            "Warning: restart_count_partial: not every unit restarted outside the plan during the apply was known, so not all of them were watched".to_string(),
        );
    }
    out
}

/// The `restart_watch` object of the JSON forms, every key present, with
/// only plain unit names (at most
/// [`pezate_ipc::restart_watch::MAX_RESTART_REPORTED`]) and a known
/// `not_watched` code (else `null`); `null` when the executor gave none.
fn restart_watch_json(p: &PlanStatus) -> Value {
    use pezate_ipc::restart_watch as rw;
    let Some(w) = &p.restart_watch else {
        return Value::Null;
    };
    let units: Vec<Value> = w
        .units
        .iter()
        .filter(|u| pezate_ipc::is_unit_name(&u.unit))
        .take(rw::MAX_RESTART_REPORTED)
        .map(|u| {
            json!({
                "unit": u.unit,
                "count": u.count,
                "counter_reset": u.counter_reset,
                "reinvoked": u.reinvoked,
            })
        })
        .collect();
    json!({
        "fail_at": w.fail_at,
        "watched": w.watched,
        "units": units,
        "more": w.more,
        "not_watched": w
            .not_watched
            .as_deref()
            .filter(|c| rw::NOT_WATCHED_ALL.contains(c)),
        "outside_partial": w.outside_partial,
    })
}

/// The lines of a procedure with a diff backup, the fixed sentences as
/// they are: when it was saved and until when it can be restored, the
/// approved notice (with the sentence on a snapshot method available
/// when it held it), the drift found, then after a restore [`ROLLED_BACK`], or for
/// one pezate will not restore by itself the line and the command to run
/// by hand (and the line on a package manager stopped in the middle when
/// a restore did not finish). Nothing for another method.
///
/// [`ROLLED_BACK`]: pezate_exec::diff::ROLLED_BACK
pub fn diff_lines(p: &PlanStatus) -> Vec<String> {
    use pezate_exec::diff;
    let Some(d) = &p.diff_backup else {
        return Vec::new();
    };
    let mut out = vec![format!(
        "Restore: diff-backup, saved at {}, can be restored until {}",
        if d.copied_at.is_empty() {
            "-".to_string()
        } else {
            ident(&d.copied_at).to_string()
        },
        diff::kept_until(&d.copied_at).map_or_else(|| "-".to_string(), |t| ident(&t).to_string())
    )];
    out.push(diff::notice_text(d.snapshot_available));
    out.extend(d.drift.iter().map(|l| format!("  {}", ident(l))));
    match (&d.safety_lost, p.state) {
        (_, State::RolledBack) => out.push(diff::ROLLED_BACK.to_string()),
        (Some(code), _) => {
            out.push(diff::MANUAL_RESTORE_LINE.to_string());
            if let Some(cmd) = diff::by_hand_command(&p.plan_id) {
                out.push(cmd);
            }
            if code == diff::DIFF_RESTORE_INCOMPLETE {
                out.push(diff::DPKG_STOPPED_LINE.to_string());
            }
        }
        (None, _) => {}
    }
    out
}

/// The `diff_backup` object of the JSON forms: for a procedure whose
/// restore point is a diff backup, `copied_at` (empty when not of the
/// time form), `snapshot_available` (left out when `false`),
/// `safety_lost` (the mark's code, left out when not marked) and `drift`
/// (at most [`pezate_ipc::MAX_REPORTED`] lines, left out when empty);
/// `null` for another restore method.
fn diff_backup_json(p: &PlanStatus) -> Value {
    let Some(d) = &p.diff_backup else {
        return Value::Null;
    };
    let mut o = serde_json::Map::new();
    o.insert(
        "copied_at".into(),
        json!(utc_time(&d.copied_at).unwrap_or_default()),
    );
    if d.snapshot_available {
        o.insert("snapshot_available".into(), json!(true));
    }
    if let Some(c) = &d.safety_lost {
        o.insert("safety_lost".into(), json!(c));
    }
    if !d.drift.is_empty() {
        o.insert("drift".into(), json!(capped(&d.drift)));
    }
    Value::Object(o)
}

/// Whether `p` is rolled back or on the way back: `rolling_back`,
/// `rolled_back`, or `awaiting_reboot` (a rollback set for the next boot).
fn rolled_back_or_rolling(p: &PlanStatus) -> bool {
    matches!(
        p.state,
        State::RollingBack | State::RolledBack | State::AwaitingReboot
    )
}

/// Whether `mark` gets a `Warning:` line for `p`. In a procedure rolled
/// back or rolling back, [`pezate_ipc::check_mark::UNIT_STOPPED_FAILED`]
/// does not: the plan's line already says it was rolled back and why, and
/// a unit stopped by the plan says nothing about the host after the
/// rollback. The mark stays in `check_marks` of the JSON.
fn mark_printed(p: &PlanStatus, mark: &str) -> bool {
    !(mark == pezate_ipc::check_mark::UNIT_STOPPED_FAILED && rolled_back_or_rolling(p))
}

/// One `Warning:` line per shown mark of `p` ([`shown_check_marks`]) that
/// is printed for its state ([`mark_printed`]).
fn check_mark_lines(p: &PlanStatus) -> Vec<String> {
    shown_check_marks(p)
        .into_iter()
        .flat_map(|(unit, marks)| {
            marks
                .into_iter()
                .filter(|m| mark_printed(p, m))
                .filter_map(move |m| mark_sentence(m, unit))
        })
        .collect()
}

/// The reason for a person: the code, then the landing detail in
/// parentheses when there is one ([`landing_detail`]).
fn reason_text(p: &PlanStatus, r: &str) -> String {
    match landing_detail(p) {
        Some(d) => format!("{} ({d})", ident(r)),
        None => ident(r).to_string(),
    }
}

/// A plan's keep as JSON, every key present; `null` when a person did not
/// keep it, and for one not `done`.
fn kept_json(p: &PlanStatus) -> Value {
    kept(p).map_or(Value::Null, |k| {
        json!({
            "at": k.at,
            "person_reason": k.person_reason,
            "reason": k.reason,
            "signer_fingerprint": k.signer_fingerprint,
            "second_signer_fingerprint": k.second_signer_fingerprint,
            "approval_id": k.approval_id,
        })
    })
}

/// The keep of a `done` plan.
fn kept(p: &PlanStatus) -> Option<&pezate_ipc::KeptAsIsStatus> {
    p.kept_as_is.as_ref().filter(|_| p.state == State::Done)
}

/// `Kept as is by a person: <time> (<person_reason>), stopped for
/// <reason>, signed by <fingerprint>[ and <fingerprint>]`, every value
/// escaped; `None` when a person did not keep it.
pub fn kept_line(p: &PlanStatus) -> Option<String> {
    let k = kept(p)?;
    let mut line = format!(
        "{}: {} ({}), stopped for {}, signed by {}",
        h::KEPT_BY_PERSON,
        ident(&k.at),
        ident(&k.person_reason),
        ident(&k.reason),
        ident(&k.signer_fingerprint)
    );
    if let Some(f) = &k.second_signer_fingerprint {
        let _ = write!(line, " and {}", ident(f));
    }
    Some(line)
}

/// `Last kept as is: <time> (<plan_id>)`: the latest keep among the
/// plans the executor still lists; `None` when there is none.
pub fn last_kept_line(s: &ExecStatus) -> Option<String> {
    let (p, k) = s
        .plans
        .iter()
        .filter_map(|p| kept(p).map(|k| (p, k)))
        .max_by(|a, b| a.1.at.cmp(&b.1.at))?;
    Some(format!(
        "{}: {} ({})",
        h::LAST_KEPT,
        ident(&k.at),
        ident(&p.plan_id)
    ))
}

/// A plan's gate-1 refusal as JSON, every key present.
fn boot_refusal_json(p: &PlanStatus) -> Value {
    p.boot_refusal.as_ref().map_or(Value::Null, |b| {
        json!({
            "code": b.code,
            "detail": b.detail,
            "class": b.class,
            "package": b.package,
        })
    })
}

/// The heading of the approval lines.
const APPROVAL: &str = "Approval";
/// The heading of how a procedure's approval completed.
const APPROVED_BY: &str = "Approved by";
/// The heading of the restore method the executor answers
/// ([`pezate_ipc::ExecStatus::restore_backend`]); its value is one of
/// [`pezate_ipc::RESTORE_BACKENDS`].
const RESTORE_METHOD: &str = "Restore method";
/// The heading of how many CVE ids the procedure's package steps name
/// ([`pezate_ipc::PlanStatus::cves_claimed`]), in `status <plan_id>`.
const CVES_CLAIMED: &str = "CVEs the plan says it fixes";

/// Whether `c` is a fixed code the executor sends: lowercase words.
fn is_fixed_code(c: &str) -> bool {
    !c.is_empty()
        && c.len() <= 64
        && c.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Why automatic approval stopped: the reason, one of the closed list
/// [`pezate_exec::auto::AUTO_STOP_REASONS`], only with the code
/// `auto_stopped` and while not in force; `None` otherwise (also for a
/// code not in the list, and from an older executor, which does not send
/// it).
fn stop_reason(a: &pezate_ipc::AutoApprovalStatus) -> Option<&'static str> {
    if a.in_force || a.code.as_deref() != Some(pezate_exec::auto::AUTO_STOPPED) {
        return None;
    }
    let r = a.stop_reason.as_deref()?;
    pezate_exec::auto::AUTO_STOP_REASONS
        .iter()
        .copied()
        .find(|k| *k == r)
}

/// How approval works now, from fixed words and checked values only.
fn auto_approval_text(a: &pezate_ipc::AutoApprovalStatus) -> String {
    // The policy is in force but the gate cannot find a security update
    // on this host: never said to be automatic.
    if a.in_force && !a.gate_ready {
        return format!(
            "manual ({}): {}",
            h::AUTO_GATE_NOT_READY,
            h::AUTO_GATE_NOT_READY_LINE
        );
    }
    if a.in_force {
        let until = a
            .not_after
            .as_deref()
            .and_then(utc_time)
            .unwrap_or(h::TIME_UNREADABLE);
        return format!(
            "automatic for low-risk security updates (policy until {until}; {} of {} in 24 hours)",
            a.count_24h, a.max_24h
        );
    }
    match a.code.as_deref() {
        Some(c) if is_fixed_code(c) => match stop_reason(a) {
            Some(r) => format!("manual (automatic approval not in force: {c} ({r}))"),
            None => format!("manual (automatic approval not in force: {c})"),
        },
        Some(_) => "manual (automatic approval not in force)".to_string(),
        None => "manual (automatic approval not read yet)".to_string(),
    }
}

/// The value of the `Rollback:` line: from the executor's last look
/// at the boot configuration; `not checked` when it gave none, and also
/// when it passed while [`h::SHOW_ELIGIBLE`] is off, because a passed
/// check is not yet trusted enough to be shown as eligible. On a
/// rolled-back host (detail `next_update_pins`) whose status also carries
/// the `host_rolled_back_not_applying` warning, the line stops after the
/// brackets: the warning above already ends with
/// [`h::ROLLED_BACK_FIX`], and the sentence is printed once.
pub fn rollback_text(s: &ExecStatus) -> String {
    match &s.boot_check {
        None => h::ROLLBACK_NOT_CHECKED.to_string(),
        Some(b) if b.eligible => eligible_text(h::SHOW_ELIGIBLE).to_string(),
        Some(b) => {
            let line = h::rollback_not_eligible(
                &ident(b.code.as_deref().unwrap_or("unknown")).to_string(),
                &ident(b.detail.as_deref().unwrap_or("unknown")).to_string(),
            );
            let warned = s
                .warnings
                .iter()
                .any(|w| w == pezate_ipc::warning::HOST_ROLLED_BACK_NOT_APPLYING);
            match line.strip_suffix(h::ROLLBACK_NOT_ELIGIBLE_END_ROLLED_BACK) {
                Some(head) if warned && b.detail.as_deref() == Some("next_update_pins") => {
                    head.trim_end().to_string()
                }
                _ => line,
            }
        }
    }
}

/// The executor's refusal code for dpkg's updates journal directory
/// that failed its checks (a link, a wrong owner or mode) or could not
/// be read (`pezated_exec::dbus::DPKG_UPDATES_UNREADABLE`;
/// this crate does not depend on the daemon crate).
pub const DPKG_UPDATES_UNREADABLE: &str = "dpkg_updates_unreadable";

/// The sentences about a procedure a person should read with its state:
/// why gate 1 refused it, a stop of a protected-stop unit
/// ([`h::PROTECTED_STOP_REFUSED`]), a refusal because dpkg left packages
/// part-way ([`h::DPKG_INTERRUPTED_REFUSED`]) or because dpkg's updates
/// journal could not be read ([`h::DPKG_UPDATES_UNREADABLE_REFUSED`]),
/// and a rollback whose
/// running kernel has no modules in the restored system. Every value from the executor
/// is escaped.
pub fn boot_sentences(p: &PlanStatus) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(b) = &p.boot_refusal {
        let e = |v: &Option<String>| v.as_deref().map(|v| ident(v).to_string());
        let (detail, class, package) = (e(&b.detail), e(&b.class), e(&b.package));
        if let Some(t) = h::boot_refusal(
            &b.code,
            detail.as_deref(),
            class.as_deref(),
            package.as_deref(),
        ) {
            out.push(t);
        }
    }
    if p.reason.as_deref() == Some(pezate_exec::STOP_OF_PROTECTED_UNIT) {
        out.push(h::PROTECTED_STOP_REFUSED.to_string());
    }
    if p.reason.as_deref() == Some(pezate_exec::DPKG_INTERRUPTED) {
        out.push(h::DPKG_INTERRUPTED_REFUSED.to_string());
    }
    // The executor's code for an updates journal it could not read
    // (pezated-exec's `DPKG_UPDATES_UNREADABLE`).
    if p.reason.as_deref() == Some(DPKG_UPDATES_UNREADABLE) {
        out.push(h::DPKG_UPDATES_UNREADABLE_REFUSED.to_string());
    }
    let mismatch = p.reason.as_deref() == Some("rollback_kernel_mismatch")
        || p.rollback.as_deref() == Some("rollback_kernel_mismatch");
    if mismatch {
        let release = p.kernel_release.as_deref().unwrap_or("unknown");
        out.push(
            h::KERNEL_MISMATCH
                .replace("{plan}", &ident(&p.plan_id).to_string())
                .replace("{release}", &ident(release).to_string()),
        );
    }
    out
}

/// Whether `p` failed and pezate rolled it back, and the reboot that
/// finishes the rollback is awaited: `awaiting_reboot` with the code of
/// the failure that stopped the run (a rollback a person asked for has
/// none).
pub fn failed_awaiting_reboot(p: &PlanStatus) -> bool {
    p.state == State::AwaitingReboot && p.failure.as_deref().is_some_and(is_fixed_code)
}

/// [`texts::FAILED_ROLLED_BACK`] for `p` when [`failed_awaiting_reboot`]:
/// what happened and what to do next; `None` otherwise.
pub fn failed_rolled_back_text(p: &PlanStatus) -> Option<String> {
    let f = p.failure.as_deref().filter(|_| failed_awaiting_reboot(p))?;
    Some(texts::failed_rolled_back(f))
}

/// The display class of a procedure in `needs_attention`, from the
/// executor crate's fixed table only ([`pezate_exec::restore_class`]): a
/// reason it does not hold, or none, is `state_unknown`. `None` for a
/// procedure in any other state.
pub fn restore_class(p: &PlanStatus) -> Option<pezate_exec::RestoreClass> {
    (p.state == State::NeedsAttention).then(|| pezate_exec::restore_class(p.reason.as_deref()))
}

/// The lines of `status` under the warnings, one per procedure in
/// `needs_attention`: `Needs attention: <plan_id> <class>: <sentence>`,
/// the class and sentence fixed, the plan id escaped.
pub fn needs_attention_lines(s: &ExecStatus) -> Vec<String> {
    s.plans
        .iter()
        .filter_map(|p| {
            restore_class(p).map(|c| {
                format!(
                    "{}: {} {}: {}",
                    h::NEEDS_ATTENTION,
                    ident(&p.plan_id),
                    c.code(),
                    c.text()
                )
            })
        })
        .collect()
}

/// `status --json` without a plan id: [`json_all`] of the executor's
/// answer (all `null` when it could not be had) and the collector's part.
pub fn json_report(s: Option<&ExecStatus>, c: &collector::Collector) -> Value {
    json_report_with(s, false, c)
}

/// [`json_report`], with `executor_refused`: [`pezate_ipc::EXECUTOR_BUSY`]
/// when `busy` (the executor refused the connection because one of its
/// connection limits was full, so there is no answer and every field of
/// the executor is `null`, as when it could not be reached), `null`
/// otherwise. The key is always there, so that a script can tell a busy
/// executor from one that could not be reached without reading the exit
/// status.
pub fn json_report_with(s: Option<&ExecStatus>, busy: bool, c: &collector::Collector) -> Value {
    let refused = (s.is_none() && busy).then_some(pezate_ipc::EXECUTOR_BUSY);
    let mut v = match s {
        Some(s) => json_all(s),
        None => json!({
            "paused": null,
            "pause_reason": null,
            "paused_by_uid": null,
            "paused_at": null,
            "limits_reopen_at": null,
            "running": null,
            "log": null,
            "plans": null,
            "warnings": [],
            "config_sha256": null,
            "config_loaded_at": null,
            "protection_level": null,
            "restore_backend": null,
            "planner_chain_restarted_at": null,
            "boot_check": null,
            "hand_offs": null,
            "held_for_review": null,
        }),
    };
    if let Some(o) = v.as_object_mut() {
        o.insert("collector".into(), collector::json_status(c));
        o.insert("collector_warnings".into(), collector::json_warnings(c));
        o.insert("executor_refused".into(), json!(refused));
    }
    v
}

/// `status` without a plan id for a person: [`human_all`] of the
/// executor's answer, when there is one, then the collector's section.
pub fn human_report(s: Option<&ExecStatus>, c: &collector::Collector) -> String {
    let mut o = s.map_or_else(String::new, human_all);
    o.push_str(&collector::human(c));
    o
}

/// The preview heading ([`h::STATUS_PREVIEW`]) as its own line: the first
/// output of every `status` for a person, before any warning, also when
/// the executor cannot be reached. Never in the JSON.
pub fn preview_heading() -> String {
    format!("{}\n", h::STATUS_PREVIEW)
}

/// `status` without a plan id for a person, whole and in order: the
/// preview heading, the planner's strong warnings, the collector's
/// strong warnings ([`collector::human_first`]), when the executor
/// could not be reached its heading ([`service::down_lines`]), the
/// executor's unit (when it was asked), [`human_report`], the first-fill
/// line before the collector's first status file
/// ([`collector::first_fill_started_line`]), the fetcher's and
/// the scanner's last runs ([`units::human`], with the auditor's path
/// unit's line when it has failed, [`audit_path::human`]), the planner's
/// other warnings, the notifier's and the integrity line.
pub fn human_status(
    s: Option<&ExecStatus>,
    c: &collector::Collector,
    svc: Option<&service::ServiceState>,
    runs: &units::Units,
    ai_warnings: &[planner::Warning],
    notify_warnings: &[notifier::Warning],
    i: &crate::integrity::Integrity,
) -> String {
    human_status_with(s, false, c, svc, runs, ai_warnings, notify_warnings, i)
}

/// [`human_status`]; with `busy` (the executor refused the connection
/// with [`pezate_ipc::EXECUTOR_BUSY`], so `s` is `None`) the executor's
/// heading is [`service::busy_lines`] instead of
/// [`service::down_lines`].
#[allow(clippy::too_many_arguments)]
pub fn human_status_with(
    s: Option<&ExecStatus>,
    busy: bool,
    c: &collector::Collector,
    svc: Option<&service::ServiceState>,
    runs: &units::Units,
    ai_warnings: &[planner::Warning],
    notify_warnings: &[notifier::Warning],
    i: &crate::integrity::Integrity,
) -> String {
    let mut o = preview_heading();
    o.push_str(&planner::human_first(ai_warnings));
    o.push_str(&collector::human_first(c));
    // Not reached: the executor's heading says so, with the reason and
    // the fix when its unit tells them; or that it was busy.
    if s.is_none() {
        if busy {
            o.push_str(&service::busy_lines());
        } else {
            o.push_str(&service::down_lines(svc));
        }
    }
    o.push_str(&service::human(svc));
    o.push_str(&human_report(s, c));
    if let Some(l) = collector::first_fill_started_line(c, runs.fetch.as_ref()) {
        o.push_str(&l);
        o.push('\n');
    }
    o.push_str(&units::human(runs));
    o.push_str(&planner::human_rest(ai_warnings));
    o.push_str(&notifier::human(notify_warnings));
    o.push_str(&crate::integrity::status_line(i));
    o
}

/// The procedure's creation time, only when it is a UTC time.
fn created_at(p: &PlanStatus) -> Option<&str> {
    p.created_at.as_deref().and_then(utc_time)
}

/// The procedure's expiry, only when it is a UTC time.
fn expires_at(p: &PlanStatus) -> Option<&str> {
    p.expires_at.as_deref().and_then(utc_time)
}

/// In `rejected`: who rejected the procedure.
fn rejected_by_uid(p: &PlanStatus) -> Option<u32> {
    p.rejected_by_uid.filter(|_| p.state == State::Rejected)
}

/// How the approval completed, one of the fixed words
/// ([`pezate_ipc::APPROVED_AUTOMATICALLY`],
/// [`pezate_ipc::APPROVED_BY_SIGNATURE`]); any other value is left out.
fn approved_by(p: &PlanStatus) -> Option<&'static str> {
    [
        pezate_ipc::APPROVED_AUTOMATICALLY,
        pezate_ipc::APPROVED_BY_SIGNATURE,
    ]
    .into_iter()
    .find(|w| p.approved_by.as_deref() == Some(*w))
}

/// The text of [`approved_by`], from fixed words only.
fn approved_by_text(p: &PlanStatus) -> Option<&'static str> {
    approved_by(p).map(|w| {
        if w == pezate_ipc::APPROVED_AUTOMATICALLY {
            APPROVED_AUTOMATICALLY_TEXT
        } else {
            "a person's signed approval"
        }
    })
}

/// What a procedure approved automatically is called in the text.
const APPROVED_AUTOMATICALLY_TEXT: &str =
    "approved automatically (signed policy, no person signed)";

/// In `rejected`: when, only a UTC time.
fn rejected_at(p: &PlanStatus) -> Option<&str> {
    p.rejected_at
        .as_deref()
        .filter(|_| p.state == State::Rejected)
        .and_then(utc_time)
}

/// In `rejected`: whether it was approved then.
fn was_approved(p: &PlanStatus) -> Option<bool> {
    p.was_approved.filter(|_| p.state == State::Rejected)
}

/// Whether `p` is Depth-A (irreversible apply), compared as a whole
/// value.
pub fn irreversible(p: &PlanStatus) -> bool {
    p.stage == Some(pezate_ipc::Stage::ApplyIrreversible)
}

/// The stage of `p` as a code: `apply_irreversible`, else `apply`.
pub fn stage_code(p: &PlanStatus) -> &'static str {
    if irreversible(p) {
        pezate_ipc::Stage::ApplyIrreversible.code()
    } else {
        pezate_ipc::Stage::Apply.code()
    }
}

/// The stage reasons of `p` as shown: for Depth-A (irreversible apply),
/// `restore_disabled_by_admin` always, then the executor's other codes
/// of [`pezate_ipc::hand_off::IRREVERSIBLE_REASONS`]; none otherwise.
pub fn stage_reasons(p: &PlanStatus) -> Vec<&'static str> {
    if !irreversible(p) {
        return Vec::new();
    }
    let mut out = vec![pezate_ipc::hand_off::RESTORE_DISABLED_BY_ADMIN];
    for r in &p.stage_reasons {
        if let Some(c) = pezate_ipc::hand_off::IRREVERSIBLE_REASONS
            .iter()
            .find(|c| **c == r.as_str())
        {
            if !out.contains(c) {
                out.push(c);
            }
        }
    }
    out
}

/// The line of `status` and `list` above the group of Depth-A
/// (irreversible apply) procedures: the name, the count and why.
pub fn irreversible_heading(count: usize) -> String {
    format!(
        "{}: {count} ({})\n{}",
        h::DEPTH_A_IRREVERSIBLE,
        pezate_ipc::hand_off::RESTORE_DISABLED_BY_ADMIN,
        h::IRREVERSIBLE_APPLY_WHY
    )
}

/// One procedure as one JSON object.
pub fn json_one(p: &PlanStatus) -> Value {
    with_restart_watch(with_left_behind(json_one_rest(p), p), p)
}

/// `left_behind` and `left_behind_unread` ([`left_behind`]) and
/// `cves_claimed` (the executor's count, only within its bound) added to
/// the plan object `v`.
fn with_left_behind(mut v: Value, p: &PlanStatus) -> Value {
    if let Some(m) = v.as_object_mut() {
        let lb = left_behind(p);
        m.insert("left_behind".into(), json!(lb.and_then(|(n, _)| n)));
        m.insert("left_behind_unread".into(), json!(lb.and_then(|(_, u)| u)));
        m.insert(
            "cves_claimed".into(),
            json!(pezate_ipc::known_cves_claimed(p.cves_claimed)),
        );
        m.insert("failed_units_new".into(), failed_units_new_json(p));
        m.insert("failed_units_notice".into(), json!(failed_units_notice(p)));
        m.insert("failed_units_again".into(), failed_units_again_json(p));
    }
    v
}

/// `restart_watch` ([`restart_watch_json`]) added to the plan object `v`.
fn with_restart_watch(mut v: Value, p: &PlanStatus) -> Value {
    if let Some(m) = v.as_object_mut() {
        m.insert("restart_watch".into(), restart_watch_json(p));
    }
    v
}

/// [`json_one`] without the fields of [`with_left_behind`].
fn json_one_rest(p: &PlanStatus) -> Value {
    json!({
        "plan_id": p.plan_id,
        "state": state_name(p.state),
        "stage": stage_code(p),
        "stage_reasons": stage_reasons(p),
        "reason": p.reason,
        "failure": p.failure,
        "plan_hash": p.plan_hash,
        "approved_at": p.approved_at,
        "approved_by": approved_by(p),
        "snapshot": p.snapshot,
        "rollback": p.rollback,
        "awaiting_reboot": p.state == State::AwaitingReboot,
        "second_check_due": p.second_check_due,
        "units_not_running": capped(&p.units_not_running),
        "units_starting": capped(&p.units_starting),
        "boot_refusal": boot_refusal_json(p),
        "kernel_release": p.kernel_release,
        "landing_detail": landing_detail(p),
        "kept_as_is": kept_json(p),
        "check_marks": check_marks_json(p),
        "created_at": created_at(p),
        "expires_at": expires_at(p),
        "summary": p.summary,
        "superseded_by": superseded_by(p),
        "supersedes": supersedes(p),
        "rejected_by_uid": rejected_by_uid(p),
        "rejected_at": rejected_at(p),
        "was_approved": was_approved(p),
        "diff_backup": diff_backup_json(p),
        "restore_class": restore_class(p).map(pezate_exec::RestoreClass::code),
        "unexpected_changes": p.unexpected_changes.as_ref().map(|u| json!({
            "total": u.total,
            "changes": u.changes.iter().take(pezate_ipc::MAX_REPORTED).map(|d| json!({
                "name": d.name,
                "kind": kind_name(d.kind),
                "before": d.before,
                "after": d.after,
                "after_state": d.after_state.map(pezate_ipc::PartwayState::as_str),
                "expected": d.expected,
            })).collect::<Vec<Value>>(),
        })),
    })
}

/// A list from the executor, at most [`pezate_ipc::MAX_REPORTED`] long
/// whatever the answer holds.
fn capped(names: &[String]) -> &[String] {
    names.get(..pezate_ipc::MAX_REPORTED).unwrap_or(names)
}

fn kind_name(k: pezate_ipc::DeltaKind) -> String {
    match serde_json::to_value(k) {
        Ok(Value::String(n)) => n,
        _ => "unknown".to_string(),
    }
}

/// Names for a person: at most [`h::STATUS_LIST_MAX`], each escaped,
/// separated by spaces, then `(+<n> more)` when there are more.
fn names_text(names: &[String]) -> String {
    let mut out: Vec<String> = names
        .iter()
        .take(h::STATUS_LIST_MAX)
        .map(|n| ident(n).to_string())
        .collect();
    if names.len() > h::STATUS_LIST_MAX {
        out.push(format!("(+{} more)", names.len() - h::STATUS_LIST_MAX));
    }
    out.join(" ")
}

/// Seconds since 1970 by this machine's clock, if it reads after 1970.
fn now_secs() -> Option<i64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
}

/// A second check's deadline and the time left at `now`: `<due> (in
/// <n>s)`, `<due> (due now)`, or the deadline alone when a time cannot be
/// read.
fn due_text(due: &str, now: Option<i64>) -> String {
    let left = pezate_ipc::utc::parse(due).zip(now).map(|(d, n)| d - n);
    match left {
        Some(n) if n > 0 => format!("{} (in {n}s)", ident(due)),
        Some(_) => format!("{} (due now)", ident(due)),
        None => ident(due).to_string(),
    }
}

/// Why the executor paused itself, only while paused and only a code it
/// is known to give ([`pezate_exec::CONSECUTIVE_AUTO_ROLLBACKS`]);
/// anything else is dropped.
pub fn pause_reason(s: &ExecStatus) -> Option<&'static str> {
    let r = s.pause_reason.as_deref().filter(|_| s.paused)?;
    [pezate_exec::CONSECUTIVE_AUTO_ROLLBACKS]
        .into_iter()
        .find(|k| *k == r)
}

/// The procedure under review that holds back a newer one
/// ([`ExecStatus::held_for_review`]): only while the executor warns
/// `package_in_reviewed_plan`, and only an id of a plan id's form.
pub fn held_for_review(s: &ExecStatus) -> Option<&str> {
    s.held_for_review.as_deref().filter(|id| {
        pezate_plan_model::is_plan_id(id)
            && s.warnings
                .iter()
                .any(|w| w == pezate_ipc::warning::PACKAGE_IN_REVIEWED_PLAN)
    })
}

/// What a failed rollback switch may have left, checked again here: only
/// for a procedure in `needs_attention` with `rollback_outcome_unknown`,
/// and only a pair of the shape [`pezate_ipc::left_behind_shape`] accepts
/// (numbers only, ascending, at most 8; a closed word). `None` otherwise,
/// including when the executor read none; then nothing is shown.
pub fn left_behind(p: &PlanStatus) -> Option<(Option<&[u32]>, Option<&str>)> {
    let numbers = p.left_behind.as_deref();
    let unread = p.left_behind_unread.as_deref();
    let shown = p.state == State::NeedsAttention
        && p.reason.as_deref() == Some(pezate_exec::ROLLBACK_OUTCOME_UNKNOWN)
        && (numbers.is_some() || unread.is_some())
        && pezate_ipc::left_behind_shape(numbers, unread);
    shown.then_some((numbers, unread))
}

/// The lines of [`left_behind`] for a person: [`h::LEFT_BEHIND`] with the
/// numbers (or none, or unknown and why), then the sentence that says
/// pezate deletes none and the default subvolume must not be deleted. No
/// line gives a command with a number in it.
pub fn left_behind_lines(p: &PlanStatus) -> Vec<String> {
    let Some((numbers, unread)) = left_behind(p) else {
        return Vec::new();
    };
    match numbers {
        None => vec![
            format!(
                "{}: {} ({})",
                h::LEFT_BEHIND,
                h::LEFT_BEHIND_UNKNOWN,
                unread.unwrap_or_default()
            ),
            h::LEFT_BEHIND_UNREAD_HINT.to_string(),
        ],
        Some([]) => vec![format!("{}: {}", h::LEFT_BEHIND, h::LEFT_BEHIND_NONE)],
        Some(ns) => {
            let shown: Vec<String> = ns.iter().map(u32::to_string).collect();
            let mut line = format!("{}: {}", h::LEFT_BEHIND, shown.join(" "));
            if let Some(u) = unread {
                let _ = write!(line, " {} ({u})", h::LEFT_BEHIND_MORE);
            }
            vec![line, h::LEFT_BEHIND_HINT.to_string()]
        }
    }
}

/// What failed the default check `failed_units_increased`, checked again
/// here: only names of [`pezate_ipc::is_typed_unit_name`]'s form, at most
/// [`pezate_ipc::MAX_FAILED_NEW`], and a notice of
/// [`pezate_ipc::FAILED_UNITS_NAMES_NOTICES`].
pub fn failed_units_new(p: &PlanStatus) -> Option<(Vec<&str>, u32, Option<&str>)> {
    let f = p.failed_units_new.as_ref()?;
    let units = f
        .units
        .iter()
        .map(String::as_str)
        .filter(|n| pezate_ipc::is_typed_unit_name(n))
        .take(pezate_ipc::MAX_FAILED_NEW)
        .collect();
    let notice = f
        .notice
        .as_deref()
        .filter(|n| pezate_ipc::FAILED_UNITS_NAMES_NOTICES.contains(n));
    Some((units, f.total, notice))
}

/// [`failed_units_new`] as the plan object's `failed_units_new`.
fn failed_units_new_json(p: &PlanStatus) -> Value {
    match failed_units_new(p) {
        Some((units, total, notice)) => json!({"units": units, "total": total, "notice": notice}),
        None => Value::Null,
    }
}

/// The line of [`failed_units_new`] for a person: [`h::FAILED_UNITS_NEW`]
/// with each name escaped ([`ident`]), `and <n> more` for those not
/// listed, `none` (failed by count alone) or `unknown` (only the counts
/// were compared) when no name is listed, then the notice.
pub fn failed_units_new_line(p: &PlanStatus) -> Option<String> {
    let (units, total, notice) = failed_units_new(p)?;
    let mut parts: Vec<String> = units.iter().map(|n| ident(n)).collect();
    let listed = u32::try_from(units.len()).unwrap_or(u32::MAX);
    if total > listed {
        parts.push(format!("and {} more", total - listed));
    }
    if parts.is_empty() {
        let unknown = notice == Some(pezate_ipc::FAILED_UNITS_NAMES_UNAVAILABLE);
        parts.push(if unknown { "unknown" } else { "none" }.to_string());
    }
    if let Some(n) = notice {
        parts.push(format!("({n})"));
    }
    Some(format!("{}: {}", h::FAILED_UNITS_NEW, parts.join(" ")))
}

/// Why the default check `failed_units_increased` passed without
/// comparing every name, checked again here: one of
/// [`pezate_ipc::FAILED_UNITS_NAMES_NOTICES`]. `None` when it did not
/// say so, and when the check failed ([`failed_units_new`] carries the
/// notice then).
pub fn failed_units_notice(p: &PlanStatus) -> Option<&str> {
    if p.failed_units_new.is_some() {
        return None;
    }
    p.failed_units_notice
        .as_deref()
        .filter(|n| pezate_ipc::FAILED_UNITS_NAMES_NOTICES.contains(n))
}

/// The line of [`failed_units_notice`] for a person:
/// [`h::FAILED_UNITS_COMPARED`], what was compared, and the notice.
pub fn failed_units_notice_line(p: &PlanStatus) -> Option<String> {
    let n = failed_units_notice(p)?;
    let what = if n == pezate_ipc::FAILED_UNITS_NAMES_UNAVAILABLE {
        h::FAILED_UNITS_COMPARED_COUNT
    } else {
        h::FAILED_UNITS_COMPARED_SOME
    };
    Some(format!("{}: {what} ({n})", h::FAILED_UNITS_COMPARED))
}

/// [`pezate_ipc::UNIT_FAILED_AGAIN`], checked again here: only names of
/// [`pezate_ipc::is_typed_unit_name`]'s form, at most
/// [`pezate_ipc::MAX_FAILED_NEW`], with the executor's total. `None` when
/// it found none.
pub fn failed_units_again(p: &PlanStatus) -> Option<(Vec<&str>, u32)> {
    let f = p.failed_units_again.as_ref()?;
    let units = f
        .units
        .iter()
        .map(String::as_str)
        .filter(|n| pezate_ipc::is_typed_unit_name(n))
        .take(pezate_ipc::MAX_FAILED_NEW)
        .collect();
    Some((units, f.total))
}

/// [`failed_units_again`] as the plan object's `failed_units_again`.
fn failed_units_again_json(p: &PlanStatus) -> Value {
    match failed_units_again(p) {
        Some((units, total)) => json!({"units": units, "total": total}),
        None => Value::Null,
    }
}

/// The line of [`failed_units_again`] for a person: `Warning:
/// unit_failed_again:`, each name escaped ([`ident`]), `and <n> more` for
/// those not listed, then that it is not a failure of the check.
pub fn failed_units_again_line(p: &PlanStatus) -> Option<String> {
    let (units, total) = failed_units_again(p)?;
    let mut parts: Vec<String> = units.iter().map(|n| ident(n)).collect();
    let listed = u32::try_from(units.len()).unwrap_or(u32::MAX);
    if total > listed {
        parts.push(format!("and {} more", total - listed));
    }
    if parts.is_empty() {
        return None;
    }
    Some(format!(
        "Warning: {}: {} (failed before the apply too, and failed again in another run; not a failure of the check)",
        pezate_ipc::UNIT_FAILED_AGAIN,
        parts.join(" ")
    ))
}

/// The newer procedure that replaced `p`, only for a `superseded` one and
/// only an id of a plan id's form.
pub fn superseded_by(p: &PlanStatus) -> Option<&str> {
    p.superseded_by
        .as_deref()
        .filter(|id| p.state == State::Superseded && pezate_plan_model::is_plan_id(id))
}

/// The waiting procedures `p` replaced when it was accepted: only ids of
/// a plan id's form, at most [`pezate_ipc::MAX_REPORTED`].
pub fn supersedes(p: &PlanStatus) -> Vec<&str> {
    p.supersedes
        .iter()
        .map(String::as_str)
        .filter(|id| pezate_plan_model::is_plan_id(id))
        .take(pezate_ipc::MAX_REPORTED)
        .collect()
}

/// `Warning: <code>: <sentence>`, one line per code, the sentence from
/// [`h::STATUS_WARNINGS`]; a code not listed there is printed alone,
/// escaped. Used by `status` and by `show` and `approve`.
pub fn warning_lines(codes: &[String]) -> String {
    warning_lines_with(codes, None)
}

/// [`warning_lines`], with the procedure under review named in the
/// sentence of `package_in_reviewed_plan`
/// ([`h::package_in_reviewed_plan`]) when `held` gives it; without it
/// that code is printed alone, like any code with no sentence.
pub fn warning_lines_with(codes: &[String], held: Option<&str>) -> String {
    let mut o = String::new();
    for w in codes {
        if let (true, Some(id)) = (w == pezate_ipc::warning::PACKAGE_IN_REVIEWED_PLAN, held) {
            let text = h::package_in_reviewed_plan(&ident(id));
            let _ = writeln!(o, "{}: {}: {text}", h::WARNING, ident(w));
            continue;
        }
        match h::STATUS_WARNINGS.iter().find(|(c, _)| c == w) {
            Some((c, text)) => {
                let _ = writeln!(o, "{}: {c}: {text}", h::WARNING);
            }
            None => {
                let _ = writeln!(o, "{}: {}", h::WARNING, ident(w));
            }
        }
    }
    o
}

/// The whole status for a person.
pub fn human_all(s: &ExecStatus) -> String {
    human_all_at(s, now_secs())
}

/// [`human_all`], with the time left computed at `now` (seconds since
/// 1970).
pub fn human_all_at(s: &ExecStatus, now: Option<i64>) -> String {
    human_all_named(s, now, &|uid| {
        who::name_of(std::path::Path::new(who::PASSWD), uid)
    })
}

/// The first lines of [`human_all_named`]: who paused and who rejected
/// an approved procedure ([`who::head_lines`]), the `Executor:` line and
/// the `Protection level:` line. `pezate dashboard` shows them in its
/// Server pane, the same text as `status`.
pub fn head_lines(s: &ExecStatus, names: &dyn Fn(u32) -> Option<String>) -> String {
    let mut o = String::new();
    let rejected: Vec<who::RejectedApproved<'_>> = s
        .plans
        .iter()
        .filter(|p| p.state == State::Rejected && p.was_approved == Some(true))
        .map(|p| who::RejectedApproved {
            plan_id: &p.plan_id,
            by_uid: p.rejected_by_uid,
            at: p.rejected_at.as_deref(),
        })
        .collect();
    o.push_str(&who::head_lines(
        s.paused,
        s.paused_at.as_deref(),
        s.paused_by_uid,
        &rejected,
        names,
    ));
    let rolled_back = s
        .warnings
        .iter()
        .any(|w| w == pezate_ipc::warning::HOST_ROLLED_BACK_NOT_APPLYING);
    let mode = match (s.paused, pause_reason(s)) {
        (true, Some(r)) => format!("paused ({r})"),
        // The warning below says why and what to do.
        (true, None) if rolled_back => format!(
            "paused ({}; see below)",
            pezate_ipc::warning::HOST_ROLLED_BACK_NOT_APPLYING
        ),
        (true, None) => "paused".to_string(),
        (false, _) => "running".to_string(),
    };
    let _ = writeln!(o, "{}: {mode}", h::EXECUTOR);
    let level = crate::check::known_protection_level(s.protection_level.as_deref());
    let _ = writeln!(
        o,
        "{}: {}",
        h::PROTECTION_LEVEL,
        h::protection_level_value(level.as_deref())
    );
    o
}

/// [`human_all_at`], with `names` giving a uid's user name (the passwd
/// file in the command; a fixed table in tests).
pub fn human_all_named(
    s: &ExecStatus,
    now: Option<i64>,
    names: &dyn Fn(u32) -> Option<String>,
) -> String {
    let mut o = head_lines(s, names);
    // Only a word of the fixed list, and only when the executor gave
    // one: never read from the configuration file here.
    if let Some(b) = pezate_ipc::known_restore_backend(s.restore_backend.as_deref()) {
        let _ = writeln!(o, "{RESTORE_METHOD}: {b}");
    }
    if let Some(a) = &s.auto_approval {
        let _ = writeln!(o, "{APPROVAL}: {}", auto_approval_text(a));
        let _ = writeln!(o, "{APPROVAL}: {}", pezate_exec::auto::DATA_PACKAGE_NOTICE);
    }
    if let Some(l) = &s.audit_log_space {
        let _ = writeln!(
            o,
            "{}",
            h::audit_log_space_line(l.free_bytes, l.floor_bytes)
        );
    }
    o.push_str(&warning_lines_with(&s.warnings, held_for_review(s)));
    for l in needs_attention_lines(s) {
        let _ = writeln!(o, "{l}");
    }
    if let Some(t) = &s.limits_reopen_at {
        // Only a UTC time is printed; anything else is a fixed mark.
        let shown = utc_time(t).unwrap_or(h::TIME_UNREADABLE);
        let _ = writeln!(o, "{}: {}", h::LIMITS_REOPEN_AT, shown);
    }
    let _ = writeln!(o, "{}: {}", h::ROLLBACK_LINE, rollback_text(s));
    if let Some(r) = &s.running {
        let _ = writeln!(o, "{}: {}", h::RUNNING_PLAN, ident(r));
    }
    let _ = writeln!(
        o,
        "{}: file={} seq={} hash={}",
        h::LOG_HEAD,
        ident(&s.log.file),
        seq_text(s.log.seq),
        ident(&s.log.hash)
    );
    // Where the record begins: the genesis made at the first start.
    if let Some(g) = &s.log.genesis {
        let _ = writeln!(o, "{}: {}", h::LOG_GENESIS, ident(g));
    }
    let _ = writeln!(o, "{}: {}", h::PLANS, s.plans.len());
    if let Some(l) = last_kept_line(s) {
        let _ = writeln!(o, "{l}");
    }
    // Ordinary procedures first; Depth-A (irreversible apply) ones in a
    // group of their own after them, under their name and why. The
    // `superseded` ones are left out and counted on one line
    // ([`texts::SUPERSEDED_HIDDEN`]): `pezate list --state superseded`
    // lists them.
    let (hidden, shown): (Vec<&PlanStatus>, Vec<&PlanStatus>) =
        s.plans.iter().partition(|p| hidden_kind(p, now).is_some());
    let (gone, plain): (Vec<&PlanStatus>, Vec<&PlanStatus>) =
        shown.into_iter().partition(|p| irreversible(p));
    plan_rows(&mut o, &plain, now);
    if !gone.is_empty() {
        let _ = writeln!(o, "{}", irreversible_heading(gone.len()));
        plan_rows(&mut o, &gone, now);
    }
    let superseded = hidden
        .iter()
        .filter(|p| hidden_kind(p, now) == Some(State::Superseded))
        .count();
    if let Some(l) = texts::hidden_line(superseded, hidden.len() - superseded) {
        let _ = writeln!(o, "  {l}");
    }
    o.push_str(&hand_offs_text(s));
    o
}

/// The rows of `status` for `plans`, in their order.
fn plan_rows(o: &mut String, plans: &[&PlanStatus], now: Option<i64>) {
    for p in plans {
        let mut line = format!(
            "  {}  {}",
            ident(&p.plan_id),
            state_name(shown_state(p, now))
        );
        if let Some(r) = &p.reason {
            let _ = write!(
                line,
                "  {}={}",
                h::REASON.to_ascii_lowercase(),
                reason_text(p, r)
            );
        }
        if let Some(f) = &p.failure {
            let _ = write!(line, "  {}={}", h::FAILURE.to_ascii_lowercase(), ident(f));
        }
        if let Some(d) = &p.second_check_due {
            let _ = write!(line, "  second_check_due={}", due_text(d, now));
        }
        if approved_by(p) == Some(pezate_ipc::APPROVED_AUTOMATICALLY) {
            line.push_str("  approved automatically");
        }
        if let Some(id) = superseded_by(p) {
            let _ = write!(line, "  {}={}", h::SUPERSEDED_BY, ident(id));
        }
        let _ = writeln!(o, "{line}");
        if let Some(l) = kept_line(p) {
            let _ = writeln!(o, "    {l}");
        }
        // A refusal may be two lines (the reason, then the fix).
        for t in boot_sentences(p).iter().flat_map(|t| t.lines()) {
            let _ = writeln!(o, "    {t}");
        }
        if let Some(t) = failed_rolled_back_text(p) {
            let _ = writeln!(o, "    {t}");
        }
        for l in restart_watch_lines(p) {
            let _ = writeln!(o, "    {l}");
        }
        for l in left_behind_lines(p) {
            let _ = writeln!(o, "    {l}");
        }
        if let Some(l) = failed_units_new_line(p) {
            let _ = writeln!(o, "    {l}");
        }
        if let Some(l) = failed_units_notice_line(p) {
            let _ = writeln!(o, "    {l}");
        }
        if let Some(l) = failed_units_again_line(p) {
            let _ = writeln!(o, "    {l}");
        }
        if !p.units_not_running.is_empty() {
            let _ = writeln!(
                o,
                "    {}: {}",
                h::UNITS_NOT_RUNNING,
                names_text(&p.units_not_running)
            );
        }
        if !p.units_starting.is_empty() {
            let _ = writeln!(
                o,
                "    {}: {}",
                h::UNITS_STARTING,
                names_text(&p.units_starting)
            );
        }
        for l in check_mark_lines(p)
            .into_iter()
            .chain(processes_read_lines(p))
        {
            let _ = writeln!(o, "    {l}");
        }
    }
}

/// One procedure for a person.
pub fn human_one(p: &PlanStatus) -> String {
    human_one_at(p, now_secs())
}

/// [`human_one`], with the time left computed at `now` (seconds since
/// 1970).
pub fn human_one_at(p: &PlanStatus, now: Option<i64>) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "{} {}", h::PROCEDURE, ident(&p.plan_id));
    if irreversible(p) {
        let _ = writeln!(
            o,
            "{} ({})",
            h::DEPTH_A_IRREVERSIBLE,
            stage_reasons(p).join(", ")
        );
        let _ = writeln!(o, "{}", h::IRREVERSIBLE_APPLY_WHY);
    }
    let _ = writeln!(o, "{}: {}", h::STATE, state_name(p.state));
    let opt = |o: &mut String, label: &str, v: &Option<String>| {
        if let Some(v) = v {
            let _ = writeln!(o, "{label}: {}", ident(v));
        }
    };
    if let Some(r) = &p.reason {
        let _ = writeln!(o, "{}: {}", h::REASON, reason_text(p, r));
    }
    if let Some(c) = restore_class(p) {
        let _ = writeln!(o, "{}: {}: {}", h::NEEDS_ATTENTION, c.code(), c.text());
    }
    opt(&mut o, h::FAILURE, &p.failure);
    if let Some(id) = superseded_by(p) {
        let _ = writeln!(o, "{}: {}", h::SUPERSEDED_BY, ident(id));
    }
    let replaced = supersedes(p);
    if !replaced.is_empty() {
        let ids: Vec<String> = replaced.iter().map(|id| ident(id).to_string()).collect();
        let _ = writeln!(o, "{}: {}", h::SUPERSEDES, ids.join(" "));
    }
    if let Some(l) = kept_line(p) {
        let _ = writeln!(o, "{l}");
    }
    for t in boot_sentences(p) {
        let _ = writeln!(o, "{t}");
    }
    if let Some(t) = failed_rolled_back_text(p) {
        let _ = writeln!(o, "{t}");
    }
    for l in left_behind_lines(p) {
        let _ = writeln!(o, "{l}");
    }
    if let Some(l) = failed_units_new_line(p) {
        let _ = writeln!(o, "{l}");
    }
    if let Some(l) = failed_units_notice_line(p) {
        let _ = writeln!(o, "{l}");
    }
    if let Some(l) = failed_units_again_line(p) {
        let _ = writeln!(o, "{l}");
    }
    let _ = writeln!(o, "{} {}", h::PLAN_HASH, ident(&p.plan_hash));
    if let Some(t) = &p.expires_at {
        // Only a UTC time is printed; anything else is a fixed mark.
        let shown = utc_time(t).unwrap_or(h::TIME_UNREADABLE);
        let _ = writeln!(o, "{}: {shown}", h::HAND_OFF_EXPIRES_AT);
    }
    // Only a number within the bound, and only when the executor gave
    // one.
    if let Some(n) = pezate_ipc::known_cves_claimed(p.cves_claimed) {
        let _ = writeln!(o, "{CVES_CLAIMED}: {n}");
    }
    opt(&mut o, h::APPROVED_AT, &p.approved_at);
    if let Some(t) = approved_by_text(p) {
        let _ = writeln!(o, "{APPROVED_BY}: {t}");
    }
    opt(&mut o, h::SNAPSHOT, &p.snapshot);
    opt(&mut o, h::ROLLBACK_RESULT, &p.rollback);
    for l in diff_lines(p) {
        let _ = writeln!(o, "{l}");
    }
    for l in restart_watch_lines(p) {
        let _ = writeln!(o, "{l}");
    }
    if let Some(u) = &p.unexpected_changes {
        let _ = writeln!(o, "{}: {}", h::UNEXPECTED_CHANGES, u.total);
        let shown = u.changes.iter().take(h::STATUS_LIST_MAX);
        for d in shown {
            let v = |x: &Option<String>| {
                x.as_deref()
                    .map_or("-".to_string(), |s| ident(s).to_string())
            };
            let mut line = format!(
                "  {} {} {} -> {}",
                ident(&d.name),
                kind_name(d.kind),
                v(&d.before),
                v(&d.after)
            );
            if let Some(s) = d.after_state {
                let _ = write!(line, " (left {})", s.as_str());
            }
            if let Some(e) = &d.expected {
                let _ = write!(line, " (expected {})", ident(e));
            }
            let _ = writeln!(o, "{line}");
        }
        let listed = u.changes.len().min(h::STATUS_LIST_MAX);
        let more = usize::try_from(u.total)
            .unwrap_or(usize::MAX)
            .saturating_sub(listed);
        if more > 0 {
            let _ = writeln!(o, "  (+{more} more)");
        }
    }
    if !p.units_not_running.is_empty() {
        let _ = writeln!(
            o,
            "{}: {}",
            h::UNITS_NOT_RUNNING,
            names_text(&p.units_not_running)
        );
    }
    if !p.units_starting.is_empty() {
        let _ = writeln!(
            o,
            "{}: {}",
            h::UNITS_STARTING,
            names_text(&p.units_starting)
        );
    }
    if let Some(c) = boot_after_unread(p) {
        let _ = writeln!(o, "{}", h::boot_after_unread(c));
    }
    for l in check_mark_lines(p)
        .into_iter()
        .chain(processes_read_lines(p))
    {
        let _ = writeln!(o, "{l}");
    }
    if let Some(d) = &p.second_check_due {
        let _ = writeln!(o, "{}: {}", h::SECOND_CHECK_DUE, due_text(d, now));
    }
    let waiting = p.state == State::AwaitingReboot;
    let _ = writeln!(
        o,
        "{}: {}",
        h::AWAITING_REBOOT,
        if waiting { "yes" } else { "no" }
    );
    if waiting {
        let _ = writeln!(o, "{}", h::REBOOT_WARNING);
    }
    o
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use pezate_ipc::LogPosition;

    /// pp-2 of the fixture with every mark on cups.service, an unknown
    /// mark, and an entry whose unit is not a unit name.
    fn marked() -> ExecStatus {
        let mut s = fixture();
        s.plans[1].check_marks = vec![
            pezate_ipc::CheckMarks {
                unit: "cups.service".into(),
                marks: vec![
                    "unit_can_be_triggered".into(),
                    "made_up".into(),
                    "unit_stopped_failed".into(),
                    "unit_masked".into(),
                ],
                processes_read: None,
            },
            pezate_ipc::CheckMarks {
                unit: "x\u{1b}[2J.service".into(),
                marks: vec!["unit_masked".into()],
                processes_read: None,
            },
            pezate_ipc::CheckMarks {
                unit: "ssh.service".into(),
                marks: vec!["made_up".into()],
                processes_read: None,
            },
        ];
        s
    }

    fn watched(units: Vec<pezate_ipc::UnitRestarts>) -> ExecStatus {
        let mut s = fixture();
        s.plans[1].restart_watch = Some(pezate_ipc::RestartWatch {
            fail_at: 3,
            watched: 4,
            units,
            more: 2,
            not_watched: None,
            outside_partial: true,
        });
        s
    }

    fn restarts(unit: &str, count: u32, reset: bool, again: bool) -> pezate_ipc::UnitRestarts {
        pezate_ipc::UnitRestarts {
            unit: unit.into(),
            count,
            counter_reset: reset,
            reinvoked: again,
        }
    }

    #[test]
    fn restart_watch_lines_say_what_was_counted() {
        let s = watched(vec![
            restarts("nginx.service", 4, false, false),
            restarts("cron.service", 1, true, false),
            restarts("atd.service", 0, false, true),
            restarts("x\u{1b}[2J.service", 9, false, false),
        ]);
        let p = &s.plans[1];
        assert_eq!(
            restart_watch_lines(p),
            [
                "Check failed: unit_restart_loop: unit nginx.service restarted by itself 4 times during the watch after applying (the check fails at 3)",
                "Warning: unit_restarted_during_watch: unit cron.service restarted by itself at least 1 time during the watch after applying (the check fails at 3)",
                "Warning: unit_restarted_outside_during_watch: the restart counter of unit cron.service went down during the watch (someone restarted it or ran reset-failed), so restarts by itself before that are not known",
                "Warning: unit_restarted_outside_during_watch: unit atd.service was started again during the watch without restarting by itself (by a person, a timer or a socket); not counted",
                "  (+2 more)",
                "Warning: restart_count_partial: not every unit restarted outside the plan during the apply was known, so not all of them were watched",
            ]
        );
        let one = human_one_at(p, None);
        assert!(
            one.contains("\nCheck failed: unit_restart_loop: unit nginx.service"),
            "{one}"
        );
        assert!(!one.contains("\u{1b}"), "{one}");
        let all = human_all(&s);
        assert!(
            all.contains("\n    Check failed: unit_restart_loop: "),
            "{all}"
        );
        // None given: no line.
        assert!(restart_watch_lines(&fixture().plans[1]).is_empty());
    }

    #[test]
    fn restart_watch_not_watched_is_said() {
        use pezate_ipc::restart_watch as rw;
        for code in rw::NOT_WATCHED_ALL {
            let mut s = watched(Vec::new());
            let w = s.plans[1].restart_watch.as_mut().unwrap();
            w.not_watched = Some((*code).to_string());
            w.more = 0;
            w.outside_partial = false;
            let lines = restart_watch_lines(&s.plans[1]);
            assert_eq!(lines.len(), 1, "{code}");
            assert!(
                lines[0].starts_with(
                    "Warning: restart_count_not_watched: the restart count was not watched: "
                ),
                "{lines:?}"
            );
            assert_eq!(json_one(&s.plans[1])["restart_watch"]["not_watched"], *code);
        }
        let mut s = watched(Vec::new());
        s.plans[1].restart_watch.as_mut().unwrap().not_watched = Some("made_up".into());
        assert!(!restart_watch_lines(&s.plans[1])
            .iter()
            .any(|l| l.contains("not watched")));
        assert_eq!(
            json_one(&s.plans[1])["restart_watch"]["not_watched"],
            Value::Null
        );
    }

    #[test]
    fn restart_watch_in_json() {
        let s = watched(vec![
            restarts("nginx.service", 4, false, false),
            restarts("bad name", 1, false, false),
        ]);
        let want = json!({
            "fail_at": 3,
            "watched": 4,
            "units": [{ "unit": "nginx.service", "count": 4, "counter_reset": false, "reinvoked": false }],
            "more": 2,
            "not_watched": null,
            "outside_partial": true,
        });
        assert_eq!(json_one(&s.plans[1])["restart_watch"], want);
        assert_eq!(json_all(&s)["plans"][1]["restart_watch"], want);
        assert_eq!(json_all(&s)["plans"][0]["restart_watch"], Value::Null);
        assert_eq!(json_one(&s.plans[0])["restart_watch"], Value::Null);
    }

    #[test]
    fn check_marks_in_json() {
        let s = marked();
        let want = json!([{
            "unit": "cups.service",
            "marks": ["unit_stopped_failed", "unit_masked", "unit_can_be_triggered"],
        }]);
        assert_eq!(json_all(&s)["plans"][1]["check_marks"], want);
        assert_eq!(json_one(&s.plans[1])["check_marks"], want);
        // Always present: an empty list when there are none.
        assert_eq!(json_all(&s)["plans"][0]["check_marks"], json!([]));
        assert_eq!(json_one(&s.plans[0])["check_marks"], json!([]));
    }

    #[test]
    fn check_marks_in_text() {
        let mut s = marked();
        // Every mark is printed for a procedure that was not rolled back.
        s.plans[1].state = State::Done;
        let lines = |t: String| -> Vec<String> {
            t.lines()
                .filter(|l| l.contains("Warning: unit_"))
                .map(|l| l.trim().to_string())
                .collect()
        };
        let want = vec![
            "Warning: unit_stopped_failed: unit cups.service is stopped, but stopping it ended in the failed state".to_string(),
            "Warning: unit_masked: unit cups.service is stopped and masked; the plan did not mask it".to_string(),
            "Warning: unit_can_be_triggered: unit cups.service is stopped, but a socket, path or timer unit can start it again; to keep it stopped, make a plan that also stops that unit".to_string(),
        ];
        assert_eq!(lines(human_one_at(&s.plans[1], None)), want);
        let all = human_all_at(&s, None);
        assert_eq!(lines(all.clone()), want);
        // Under its plan, indented, after the plan's line.
        let at = all.find("  pp-2  ").unwrap();
        assert!(
            all[at..].contains("\n    Warning: unit_stopped_failed: "),
            "{all}"
        );
        assert!(!all.contains("made_up") && !all.contains('\u{1b}'), "{all}");
        // None for a plan without marks, and for an unknown code.
        assert!(lines(human_one_at(&s.plans[0], None)).is_empty());
        assert_eq!(mark_sentence("made_up", "cups.service"), None);
        for m in pezate_ipc::check_mark::ALL {
            assert!(mark_sentence(m, "a.service").is_some(), "{m}");
        }
        assert_eq!(
            mark_sentence("own_fetch_unreachable", "pezate-fetch.service").unwrap(),
            "Warning: own_fetch_unreachable: pezate-fetch.service failed because no \
             source could be reached, and the health check did not count it against \
             this plan. Check the network and journalctl -u pezate-fetch.service."
        );
    }

    /// Units whose check passed without their process list read: in the
    /// JSON beside the marks (only when known), and one line per word.
    #[test]
    fn processes_not_read_in_json_and_text() {
        let mut s = marked();
        s.plans[1].state = State::Done;
        s.plans[1].check_marks[0].processes_read = Some("not_loaded".into());
        let c = |unit: &str, w: &str| pezate_ipc::CheckMarks {
            unit: unit.into(),
            marks: vec![],
            processes_read: Some(w.into()),
        };
        s.plans[1].check_marks.extend([
            c("ftp.service", "not_loaded"),
            c("x\u{1b}[2J.service", "not_loaded"),
            c("web.service", "made_up"),
        ]);
        let want = json!([
            {
                "unit": "cups.service",
                "marks": ["unit_stopped_failed", "unit_masked", "unit_can_be_triggered"],
                "processes_read": "not_loaded",
            },
            {"unit": "ftp.service", "marks": [], "processes_read": "not_loaded"},
        ]);
        assert_eq!(json_all(&s)["plans"][1]["check_marks"], want);
        assert_eq!(json_one(&s.plans[1])["check_marks"], want);
        let line = "Processes not read (not_loaded): cups.service ftp.service";
        let one = human_one_at(&s.plans[1], None);
        assert!(one.contains(&format!("\n{line}\n")), "{one}");
        // After the marks' lines.
        assert!(one.find("Warning: unit_").unwrap() < one.find(line).unwrap());
        let all = human_all_at(&s, None);
        assert!(all.contains(&format!("\n    {line}\n")), "{all}");
        for t in [&one, &all] {
            assert!(!t.contains("made_up") && !t.contains('\u{1b}'), "{t}");
            assert_eq!(t.matches(h::PROCESSES_NOT_READ).count(), 1, "{t}");
        }
        // None for a plan without it.
        assert!(!human_one_at(&s.plans[0], None).contains(h::PROCESSES_NOT_READ));
        assert!(!marked().plans[1].check_marks.is_empty());
        assert!(!human_one_at(&marked().plans[1], None).contains(h::PROCESSES_NOT_READ));
        // An older executor's entry, without it, has no such key.
        assert!(json_one(&marked().plans[1])["check_marks"][0]
            .get("processes_read")
            .is_none());
    }

    /// A procedure rolled back (or rolling back, or waiting for the
    /// reboot of its rollback) with `unit_stopped_failed`: no Warning line
    /// for that mark, the other marks as before, the plan's line still
    /// says it was rolled back and why, and the JSON keeps the mark.
    #[test]
    fn a_rolled_back_plan_does_not_warn_of_a_unit_stopped_failed() {
        let warned = |t: &str, m: &str| t.contains(&format!("Warning: {m}: "));
        for state in [State::RollingBack, State::RolledBack, State::AwaitingReboot] {
            let mut s = marked();
            s.plans[1].state = state;
            s.plans[1].reason = Some("failed_units_increased".into());
            let all = human_all_at(&s, None);
            let one = human_one_at(&s.plans[1], None);
            for t in [&all, &one] {
                assert!(!warned(t, "unit_stopped_failed"), "{state:?} {t}");
                assert!(warned(t, "unit_masked"), "{state:?} {t}");
                assert!(warned(t, "unit_can_be_triggered"), "{state:?} {t}");
            }
            let name = state_name(state);
            assert!(
                all.contains(&format!("  pp-2  {name}  reason=failed_units_increased")),
                "{all}"
            );
            assert!(one.contains(&format!("State: {name}\n")), "{one}");
            assert!(one.contains("Reason: failed_units_increased\n"), "{one}");
            let want = json!([
                "unit_stopped_failed",
                "unit_masked",
                "unit_can_be_triggered"
            ]);
            assert_eq!(json_all(&s)["plans"][1]["check_marks"][0]["marks"], want);
            assert_eq!(json_one(&s.plans[1])["check_marks"][0]["marks"], want);
        }
        // A done procedure still warns.
        let mut s = marked();
        s.plans[1].state = State::Done;
        assert!(warned(&human_all_at(&s, None), "unit_stopped_failed"));
        assert!(warned(
            &human_one_at(&s.plans[1], None),
            "unit_stopped_failed"
        ));
    }

    const HASH: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn who_paused_and_who_rejected_are_at_the_top() {
        let names = |uid: u32| (uid == 1000).then(|| "alice".to_string());
        let mut s = fixture();
        s.paused = true;
        s.paused_by_uid = Some(1000);
        s.paused_at = Some("2026-11-21T04:00:00Z".into());
        s.plans[0].state = State::Rejected;
        s.plans[0].rejected_by_uid = Some(1001);
        s.plans[0].rejected_at = Some("2026-11-21T05:00:00Z".into());
        s.plans[0].was_approved = Some(true);
        let t = human_all_named(&s, None, &names);
        assert!(
            t.starts_with(
                "Paused since 2026-11-21T04:00:00Z by alice\n\
                 Approved plan pp-1 was rejected by 1001 at 2026-11-21T05:00:00Z\n\
                 Executor: paused"
            ),
            "{t}"
        );
        let v = json_all(&s);
        assert_eq!(v["paused_by_uid"], 1000);
        assert_eq!(v["paused_at"], "2026-11-21T04:00:00Z");
        assert_eq!(v["plans"][0]["rejected_by_uid"], 1001);
        assert_eq!(v["plans"][0]["rejected_at"], "2026-11-21T05:00:00Z");
        assert_eq!(v["plans"][0]["was_approved"], true);
        assert_eq!(json_one(&s.plans[0])["was_approved"], true);
        // A plan rejected before approval is not told at the top.
        s.plans[0].was_approved = Some(false);
        assert!(!human_all_named(&s, None, &names).contains("Approved plan"));
        // Running: no pause line, and the JSON says null.
        s.paused = false;
        let t = human_all_named(&s, None, &names);
        assert!(!t.contains("Paused since"), "{t}");
        assert!(json_all(&s)["paused_at"].is_null());
        // Not rejected: the plan's fields are null.
        s.plans[0].state = State::Pending;
        assert!(json_all(&s)["plans"][0]["rejected_by_uid"].is_null());
    }

    /// The text without the head line the fixture's pause gives (paused,
    /// with no time: [`who::PAUSE_ORIGIN_UNKNOWN`]), for tests of the
    /// lines below it.
    fn no_head(t: String) -> String {
        t.strip_prefix("Paused since (unknown) by (unknown)\n")
            .map_or(t.clone(), str::to_string)
    }

    /// A pause the executor made itself and one whose origin cannot be
    /// known (read from a state saved before a pause kept its origin) are
    /// told apart: the first has a time, the second none.
    #[test]
    fn a_pause_of_unknown_origin_is_not_the_executors() {
        let names = |_: u32| None;
        let mut s = fixture();
        s.paused = true;
        s.paused_by_uid = None;
        s.paused_at = Some("2026-11-21T04:00:00Z".into());
        let t = human_all_named(&s, None, &names);
        assert!(
            t.starts_with("Paused since 2026-11-21T04:00:00Z by the executor\n"),
            "{t}"
        );
        s.paused_at = None;
        let t = human_all_named(&s, None, &names);
        assert!(
            t.starts_with("Paused since (unknown) by (unknown)\nExecutor: paused\n"),
            "{t}"
        );
        assert!(!t.contains("Paused since (unknown) by the executor"), "{t}");
        let v = json_all(&s);
        assert_eq!(v["paused"], true);
        assert!(v["paused_at"].is_null() && v["paused_by_uid"].is_null());
    }

    fn fixture() -> ExecStatus {
        ExecStatus {
            held_for_review: None,
            auto_approval: None,
            audit_log_space: None,
            restore_backend: None,
            version: "0.0.0".into(),
            host_id: "0".repeat(32),
            paused: true,
            running: None,
            log: LogPosition {
                file: "audit.jsonl".into(),
                seq: Some(7),
                hash: HASH.into(),
                genesis: None,
            },
            plans: vec![
                PlanStatus {
                    plan_id: "pp-1".into(),
                    plan_hash: HASH.into(),
                    state: State::Pending,
                    stage: None,
                    stage_reasons: Vec::new(),
                    reason: None,
                    failure: None,
                    approved_at: None,
                    approved_by: None,
                    snapshot: None,
                    rollback: None,
                    second_check_due: None,
                    rejected_by_uid: None,
                    rejected_at: None,
                    was_approved: None,
                    unexpected_changes: None,
                    units_not_running: vec![],
                    units_starting: vec![],
                    units_restarted_outside: None,
                    restart_watch: None,
                    boot_refusal: None,
                    kernel_release: None,
                    landing_detail: None,
                    boot_inventory_after_unavailable: None,
                    kept_as_is: None,
                    diff_backup: None,
                    check_marks: vec![],
                    created_at: None,
                    expires_at: None,
                    summary: None,
                    superseded_by: None,
                    supersedes: vec![],
                    left_behind: None,
                    left_behind_unread: None,
                    cves_claimed: None,
                    failed_units_new: None,
                    failed_units_notice: None,
                    failed_units_again: None,
                },
                PlanStatus {
                    plan_id: "pp-2".into(),
                    plan_hash: HASH.into(),
                    state: State::AwaitingReboot,
                    stage: None,
                    stage_reasons: Vec::new(),
                    reason: Some("check_failed".into()),
                    failure: Some("check_failed".into()),
                    approved_at: Some("2026-11-22T03:00:00Z".into()),
                    approved_by: Some("signature".into()),
                    snapshot: Some("42".into()),
                    rollback: Some("rolled_back".into()),
                    second_check_due: None,
                    rejected_by_uid: None,
                    rejected_at: None,
                    was_approved: None,
                    unexpected_changes: None,
                    units_not_running: vec![],
                    units_starting: vec![],
                    units_restarted_outside: None,
                    restart_watch: None,
                    boot_refusal: None,
                    kernel_release: None,
                    landing_detail: None,
                    boot_inventory_after_unavailable: None,
                    kept_as_is: None,
                    diff_backup: None,
                    check_marks: vec![],
                    created_at: Some("2026-11-21T03:00:00Z".into()),
                    expires_at: Some("2026-11-23T03:00:00Z".into()),
                    summary: Some("3 packages: openssl +2".into()),
                    superseded_by: None,
                    supersedes: vec![],
                    left_behind: None,
                    left_behind_unread: None,
                    cves_claimed: None,
                    failed_units_new: None,
                    failed_units_notice: None,
                    failed_units_again: None,
                },
            ],
            warnings: vec![],
            config_sha256: None,
            config_loaded_at: None,
            protection_level: None,
            planner_chain_restarted_at: None,
            audit_overdue: None,
            snapshot_check: None,
            btrfs_check: None,
            boot_check: None,
            pause_reason: None,
            paused_by_uid: None,
            paused_at: None,
            limits_reopen_at: None,
            hand_offs: Vec::new(),
        }
    }

    #[test]
    fn plan_ids_are_checked_before_sending() {
        assert_eq!(target(None), Ok(None));
        assert_eq!(target(Some("pp-1")), Ok(Some("pp-1")));
        for bad in ["", "PP 1", "pp-1\u{1b}[2J", "../x", &"a".repeat(600)] {
            assert_eq!(target(Some(bad)), Err(stop("bad_plan_id")), "{bad:?}");
        }
    }

    #[test]
    fn an_unknown_plan_is_an_error() {
        let s = fixture();
        assert_eq!(find(&s, "pp-9").unwrap_err().code, "unknown_plan");
        assert_eq!(find(&s, "pp-2").unwrap().state, State::AwaitingReboot);
    }

    /// A kept procedure: the line in both forms of the text and the
    /// object in the JSON, every value escaped; never on a procedure not
    /// `done`.
    #[test]
    fn a_kept_procedure_says_so() {
        let mut s = fixture();
        s.plans[0].state = State::Done;
        s.plans[0].reason = Some(pezate_exec::KEPT_AS_IS.into());
        s.plans[0].kept_as_is = Some(pezate_ipc::KeptAsIsStatus {
            at: "2026-11-22T04:00:00Z".into(),
            person_reason: "fixed_by_hand".into(),
            reason: "rollback_manual_required".into(),
            signer_fingerprint: "SHA256:a\u{1b}[2J".into(),
            second_signer_fingerprint: Some("SHA256:b".into()),
            approval_id: "1".repeat(32),
        });
        let line = kept_line(&s.plans[0]).unwrap();
        assert!(line.starts_with(
            "Kept as is by a person: 2026-11-22T04:00:00Z (fixed_by_hand), stopped for rollback_manual_required, signed by SHA256:a"
        ));
        assert!(line.ends_with(" and SHA256:b"));
        assert!(!line.contains('\u{1b}'));
        assert!(human_one_at(&s.plans[0], None).contains(&line));
        let all = human_all_at(&s, None);
        assert!(all.contains(&format!("    {line}\n")), "{all}");
        assert!(all.contains("Last kept as is: 2026-11-22T04:00:00Z (pp-1)\n"));
        let j = json_one(&s.plans[0]);
        assert_eq!(j["kept_as_is"]["person_reason"], "fixed_by_hand");
        assert_eq!(j["kept_as_is"]["second_signer_fingerprint"], "SHA256:b");
        assert_eq!(
            json_all(&s)["plans"][0]["kept_as_is"]["approval_id"],
            "1".repeat(32)
        );
        // Not done: nothing said.
        s.plans[0].state = State::NeedsAttention;
        assert!(kept_line(&s.plans[0]).is_none());
        assert!(json_one(&s.plans[0])["kept_as_is"].is_null());
        assert!(last_kept_line(&s).is_none());
    }

    #[test]
    fn json_all_has_stable_keys() {
        let v = json_all(&fixture());
        let want = json!({
            "paused": true,
            "pause_reason": null,
            "paused_by_uid": null,
            "paused_at": null,
            "limits_reopen_at": null,
            "running": null,
            "log": {"file": "audit.jsonl", "seq": 7, "hash": HASH},
            "plans": [
                {"plan_id": "pp-1", "state": "pending", "reason": null, "failure": null,
                 "approved_by": null, "second_check_due": null, "units_not_running": [], "units_starting": [],
                 "boot_refusal": null, "kernel_release": null,
                 "landing_detail": null, "kept_as_is": null, "check_marks": [],
                 "restart_watch": null,
                 "created_at": null, "expires_at": null, "summary": null,
                 "cves_claimed": null,
                 "rejected_by_uid": null, "rejected_at": null, "was_approved": null,
                 "diff_backup": null, "restore_class": null,
                 "superseded_by": null, "supersedes": [],
                 "left_behind": null, "left_behind_unread": null,
                 "failed_units_new": null, "failed_units_notice": null,
                 "failed_units_again": null},
                {"plan_id": "pp-2", "state": "awaiting_reboot",
                 "reason": "check_failed", "failure": "check_failed",
                 "approved_by": "signature", "second_check_due": null, "units_not_running": [], "units_starting": [],
                 "boot_refusal": null, "kernel_release": null,
                 "landing_detail": null, "kept_as_is": null, "check_marks": [],
                 "restart_watch": null,
                 "created_at": "2026-11-21T03:00:00Z", "expires_at": "2026-11-23T03:00:00Z",
                 "summary": "3 packages: openssl +2",
                 "cves_claimed": null,
                 "rejected_by_uid": null, "rejected_at": null, "was_approved": null,
                 "diff_backup": null, "restore_class": null,
                 "superseded_by": null, "supersedes": [],
                 "left_behind": null, "left_behind_unread": null,
                 "failed_units_new": null, "failed_units_notice": null,
                 "failed_units_again": null},
            ],
            "warnings": [],
            "config_sha256": null,
            "config_loaded_at": null,
            "protection_level": null,
            "restore_backend": null,
            "auto_approval": null,
            "planner_chain_restarted_at": null,
            "boot_check": null,
            "hand_offs": [],
            "audit_log_space": null,
            "held_for_review": null,
        });
        assert_eq!(v, want);
        let line = v.to_string();
        assert!(!line.contains('\n') && !line.contains('\u{1b}'));
    }

    #[test]
    fn json_one_has_stable_keys() {
        let s = fixture();
        let v = json_one(find(&s, "pp-2").unwrap());
        let want = json!({
            "plan_id": "pp-2",
            "state": "awaiting_reboot",
            "stage": "apply",
            "stage_reasons": [],
            "reason": "check_failed",
            "failure": "check_failed",
            "plan_hash": HASH,
            "approved_at": "2026-11-22T03:00:00Z",
            "approved_by": "signature",
            "snapshot": "42",
            "rollback": "rolled_back",
            "awaiting_reboot": true,
            "second_check_due": null,
            "units_not_running": [],
            "units_starting": [],
            "boot_refusal": null,
            "kernel_release": null,
            "landing_detail": null,
            "kept_as_is": null,
            "check_marks": [],
            "restart_watch": null,
            "created_at": "2026-11-21T03:00:00Z",
            "expires_at": "2026-11-23T03:00:00Z",
            "summary": "3 packages: openssl +2",
            "cves_claimed": null,
            "rejected_by_uid": null,
            "rejected_at": null,
            "was_approved": null,
            "diff_backup": null,
            "restore_class": null,
            "unexpected_changes": null,
            "superseded_by": null,
            "supersedes": [],
            "left_behind": null,
            "left_behind_unread": null,
            "failed_units_new": null,
            "failed_units_notice": null,
            "failed_units_again": null,
        });
        assert_eq!(v, want);
        let v = json_one(find(&s, "pp-1").unwrap());
        assert_eq!(v["approved_at"], Value::Null);
        assert_eq!(v["awaiting_reboot"], json!(false));
        assert_eq!(v["created_at"], Value::Null);
        assert_eq!(v["expires_at"], Value::Null);
        assert_eq!(v["summary"], Value::Null);
        assert_eq!(v.as_object().unwrap().len(), 38);
    }

    #[test]
    fn human_all_uses_the_labels() {
        let s = no_head(human_all(&fixture()));
        assert!(s.starts_with("Executor: paused\n"), "{s}");
        assert!(s.contains(&format!(
            "{}: file=audit.jsonl seq=7 hash={HASH}\n",
            h::LOG_HEAD
        )));
        assert!(s.contains(&format!("{}: 2\n", h::PLANS)));
        assert!(s.contains("  pp-1  pending\n"), "{s}");
        assert!(
            s.contains("  pp-2  awaiting_reboot  reason=check_failed  failure=check_failed\n"),
            "{s}"
        );
        assert!(!s.contains(h::RUNNING_PLAN));
        // The genesis, when the executor knows it.
        assert!(!s.contains(h::LOG_GENESIS));
        let mut f = fixture();
        f.log.genesis = Some(HASH.into());
        let s = no_head(human_all(&f));
        assert!(
            s.contains(&format!(
                "{}: file=audit.jsonl seq=7 hash={HASH}\n{}: {HASH}\n",
                h::LOG_HEAD,
                h::LOG_GENESIS
            )),
            "{s}"
        );

        let mut f = fixture();
        f.paused = false;
        f.running = Some("pp-2".into());
        f.log.seq = None;
        f.plans.clear();
        let s = no_head(human_all(&f));
        assert!(s.starts_with("Executor: running\n"), "{s}");
        assert!(s.contains("Running plan: pp-2\n"));
        assert!(s.contains("seq=null"));
        assert!(s.contains("Plans: 0\n"));
    }

    #[test]
    fn human_one_uses_the_labels_and_warns_while_a_reboot_is_awaited() {
        let f = fixture();
        let s = human_one(find(&f, "pp-2").unwrap());
        for want in [
            "Procedure pp-2\n".to_string(),
            "State: awaiting_reboot\n".into(),
            "Reason: check_failed\n".into(),
            "Failure: check_failed\n".into(),
            format!("plan_hash {HASH}\nExpires at: 2026-11-23T03:00:00Z\n"),
            "Approved at: 2026-11-22T03:00:00Z\n".into(),
            "Snapshot: 42\n".into(),
            "Rollback result: rolled_back\n".into(),
            "Awaiting reboot: yes\n".into(),
            format!("{}\n", h::REBOOT_WARNING),
        ] {
            assert!(s.contains(&want), "missing {want:?}\n{s}");
        }
        let s = human_one(find(&f, "pp-1").unwrap());
        assert!(s.contains("Awaiting reboot: no\n"));
        for absent in [
            h::REASON,
            h::FAILURE,
            h::APPROVED_AT,
            h::SNAPSHOT,
            h::ROLLBACK_RESULT,
            h::REBOOT_WARNING,
            h::HAND_OFF_EXPIRES_AT,
        ] {
            assert!(!s.contains(&format!("{absent}:")), "{absent}\n{s}");
        }
        // An expiry that is not a UTC time is a fixed mark, never the
        // executor's text.
        let mut p = find(&f, "pp-2").unwrap().clone();
        p.expires_at = Some("2026-11-23 03:00\u{1b}[2J".into());
        let s = human_one(&p);
        assert!(
            s.contains(&format!("Expires at: {}\n", h::TIME_UNREADABLE)),
            "{s}"
        );
        assert!(!s.contains('\u{1b}'), "{s}");
    }

    /// Without `--json`, `status` lists only the procedures that are not
    /// `superseded`, then one line with how many were left out; `Plans:`
    /// still counts all, and the JSON keeps every one.
    #[test]
    fn status_shows_the_current_plans_and_counts_the_superseded() {
        let mut f = fixture();
        let base = f.plans[0].clone();
        f.plans.clear();
        for i in 1..=5 {
            let mut p = base.clone();
            p.plan_id = format!("pp-{i}");
            p.state = State::Superseded;
            p.superseded_by = Some(format!("pp-{}", i + 1));
            f.plans.push(p);
        }
        let mut current = base.clone();
        current.plan_id = "pp-6".into();
        current.state = State::Pending;
        current.superseded_by = None;
        f.plans.push(current);
        let s = no_head(human_all(&f));
        let rows: Vec<&str> = s
            .lines()
            .skip_while(|l| !l.starts_with("Plans: "))
            .collect();
        assert_eq!(
            rows[..3],
            [
                "Plans: 6",
                "  pp-6  pending",
                "  superseded: 5 (pezate list --state superseded)"
            ],
            "{s}"
        );
        assert!(!s.contains("  pp-1  "), "{s}");
        assert_eq!(json_all(&f)["plans"].as_array().unwrap().len(), 6);
        // With none superseded, no such line.
        f.plans.retain(|p| p.state != State::Superseded);
        assert!(!human_all(&f).contains("superseded:"));
    }

    /// A waiting procedure past its expiry shows as `expired` in
    /// `status` and is left out and counted with the superseded ones; the
    /// JSON keeps the executor's state.
    #[test]
    fn status_shows_a_plan_past_its_expiry_as_expired_and_hides_it() {
        let now = pezate_ipc::utc::parse("2026-12-19T00:00:00Z");
        let mut f = fixture();
        let base = f.plans[0].clone();
        f.plans.clear();
        let mut old = base.clone();
        old.plan_id = "pp-1".into();
        old.state = State::Pending;
        old.expires_at = Some("2026-12-18T03:00:00Z".into());
        let mut fresh = old.clone();
        fresh.plan_id = "pp-2".into();
        fresh.expires_at = Some("2026-12-20T03:00:00Z".into());
        let mut gone = old.clone();
        gone.plan_id = "pp-3".into();
        gone.state = State::Superseded;
        f.plans = vec![old, fresh, gone];
        let s = no_head(human_all_at(&f, now));
        assert!(!s.contains("  pp-1  "), "{s}");
        assert!(s.contains("  pp-2  pending"), "{s}");
        assert!(
            s.contains("  superseded: 1, expired: 1 (pezate list --state <state>)\n"),
            "{s}"
        );
        assert_eq!(shown_state(&f.plans[0], now), State::Expired);
        assert_eq!(shown_state(&f.plans[0], None), State::Pending);
        assert_eq!(json_all(&f)["plans"][0]["state"], "pending");
    }

    /// A superseded procedure and the one that replaced it name each
    /// other, in text and JSON; the two warnings print their fixed
    /// sentences, the one for a procedure under review with its id.
    #[test]
    fn superseded_plans_and_their_warnings_are_shown() {
        let mut f = fixture();
        f.plans[0].state = State::Superseded;
        f.plans[0].superseded_by = Some("pp-3".into());
        let mut newer = f.plans[0].clone();
        newer.plan_id = "pp-3".into();
        newer.state = State::Pending;
        newer.superseded_by = None;
        newer.supersedes = vec!["pp-1".into(), "pp 0".into(), "pp-0".into()];
        f.plans.push(newer);
        let s = no_head(human_all(&f));
        // The superseded one is only counted in the list of procedures.
        assert!(!s.contains("  pp-1  "), "{s}");
        assert!(s.contains("  pp-3  pending\n"), "{s}");
        assert!(
            s.contains("  superseded: 1 (pezate list --state superseded)\n"),
            "{s}"
        );
        let one = human_one(find(&f, "pp-1").unwrap());
        assert!(one.contains("State: superseded\n"), "{one}");
        assert!(one.contains("superseded_by: pp-3\n"), "{one}");
        assert!(!one.contains("supersedes:"), "{one}");
        let one = human_one(find(&f, "pp-3").unwrap());
        assert!(one.contains("supersedes: pp-1 pp-0\n"), "{one}");
        assert!(!one.contains("superseded_by:"), "{one}");
        let v = json_all(&f);
        assert_eq!(v["plans"][0]["superseded_by"], "pp-3");
        assert_eq!(v["plans"][0]["supersedes"], json!([]));
        assert_eq!(v["plans"][2]["superseded_by"], Value::Null);
        assert_eq!(v["plans"][2]["supersedes"], json!(["pp-1", "pp-0"]));
        assert_eq!(v["held_for_review"], Value::Null);
        // An id on a procedure in another state, or one that is not a
        // plan id, is not shown.
        let mut g = fixture();
        g.plans[0].superseded_by = Some("pp-3".into());
        assert!(!human_all(&g).contains("superseded_by"));
        g.plans[0].state = State::Superseded;
        g.plans[0].superseded_by = Some("pp-3\u{1b}[2J".into());
        assert!(!human_all(&g).contains("superseded_by"));
        assert!(!human_all(&g).contains("\u{1b}"));
        assert_eq!(json_all(&g)["plans"][0]["superseded_by"], Value::Null);

        // The warnings.
        let mut f = fixture();
        f.warnings = vec![
            pezate_ipc::warning::TOO_MANY_SUPERSEDED.into(),
            pezate_ipc::warning::PACKAGE_IN_REVIEWED_PLAN.into(),
        ];
        f.held_for_review = Some("pp-1".into());
        let s = human_all(&f);
        assert!(s.contains(
            "Warning: too_many_superseded: Procedures for the same packages were replaced too often (8 in 24 hours); pezate keeps the older one. Check the planner in pezate status.\n"
        ), "{s}");
        assert!(s.contains(
            "Warning: package_in_reviewed_plan: A newer procedure for the same packages is held back while pp-1 is being reviewed. Approve or reject pp-1, or wait: the hold ends at most one hour after pp-1 was shown.\n"
        ), "{s}");
        assert_eq!(json_all(&f)["held_for_review"], "pp-1");
        // Without a usable id the code is printed alone; without the
        // warning the id is not reported.
        f.held_for_review = Some("pp-1\u{1b}[2J".into());
        let s = human_all(&f);
        assert!(s.contains("Warning: package_in_reviewed_plan\n"), "{s}");
        assert!(!s.contains("is being reviewed"), "{s}");
        assert_eq!(json_all(&f)["held_for_review"], Value::Null);
        f.held_for_review = Some("pp-1".into());
        f.warnings.clear();
        assert_eq!(json_all(&f)["held_for_review"], Value::Null);
        assert_eq!(
            pezate_exec::MAX_SUPERSEDED_PER_DAY.to_string(),
            "8",
            "the sentence names the limit"
        );
    }

    #[test]
    fn a_cloned_host_is_warned_in_text_and_json() {
        let mut f = fixture();
        f.warnings = vec![pezate_ipc::warning::HOST_ID_CLONED.into()];
        assert_eq!(json_all(&f)["warnings"], json!(["host_id_cloned"]));
        let s = no_head(human_all(&f));
        // Under the executor and protection level lines.
        let line = s.lines().nth(2).unwrap();
        assert!(line.starts_with("Warning: host_id_cloned: "), "{line}");
        for part in [
            "machine-id changed since pezate first started",
            "copied from another machine",
            "carry the same host id",
            "check before approving",
            "reinstall pezate's state",
        ] {
            assert!(line.contains(part), "{part}: {line}");
        }
    }

    /// The executor's times at the top of `status` are printed only when
    /// they are UTC times: anything else is `(unreadable)` on the screen
    /// and null in the JSON, never the value received.
    #[test]
    fn executor_times_that_are_not_utc_are_never_printed() {
        let good = "2026-11-23T04:00:00Z";
        let hostile = [
            "",
            "tomorrow",
            "2026-11-23 04:00:00",
            "2026-02-30T04:00:00Z",
            "2026-11-23T04:00:00Z\u{1b}[31m",
            "\u{202e}2026-11-23T04:00:00Z",
            "2026-11-23T04:00:00Z\nWarning: forged",
            "2026-11-23T04:00:\u{200b}0Z",
        ];
        let line = |s: &str| {
            s.lines()
                .find(|l| l.starts_with("Limits reopen at"))
                .map(str::to_string)
        };
        let mut f = fixture();
        // Absent: no line, null.
        assert_eq!(line(&human_all_at(&f, None)), None);
        assert_eq!(json_all(&f)["limits_reopen_at"], Value::Null);
        // A UTC time: as is.
        f.limits_reopen_at = Some(good.into());
        f.config_loaded_at = Some(good.into());
        f.planner_chain_restarted_at = Some(good.into());
        assert_eq!(
            line(&human_all_at(&f, None)).as_deref(),
            Some("Limits reopen at: 2026-11-23T04:00:00Z")
        );
        let v = json_all(&f);
        for k in [
            "limits_reopen_at",
            "config_loaded_at",
            "planner_chain_restarted_at",
        ] {
            assert_eq!(v[k], good, "{k}");
        }
        for bad in hostile {
            f.limits_reopen_at = Some(bad.into());
            f.config_loaded_at = Some(bad.into());
            f.planner_chain_restarted_at = Some(bad.into());
            let t = no_head(human_all_at(&f, None));
            assert_eq!(
                line(&t).as_deref(),
                Some("Limits reopen at: (unreadable)"),
                "{bad:?}"
            );
            assert!(!t.contains("forged") && !t.contains("tomorrow"), "{t}");
            assert!(
                !t.chars()
                    .any(|c| c == '\u{1b}' || c == '\u{202e}' || c == '\u{200b}'),
                "{t:?}"
            );
            let v = json_all(&f);
            for k in [
                "limits_reopen_at",
                "config_loaded_at",
                "planner_chain_restarted_at",
            ] {
                assert_eq!(v[k], Value::Null, "{k} {bad:?}");
            }
            let one_line = serde_json::to_string(&v).unwrap();
            assert!(!one_line.contains("forged") && !one_line.contains("tomorrow"));
        }
    }

    #[test]
    fn a_pause_for_automatic_rollbacks_and_a_reached_limit_are_shown() {
        let mut f = fixture();
        f.pause_reason = Some(pezate_exec::CONSECUTIVE_AUTO_ROLLBACKS.into());
        f.limits_reopen_at = Some("2026-11-23T04:00:00Z".into());
        f.warnings = vec![
            pezate_ipc::warning::BUDGET_EXCEEDED_ROLLBACKS_PER_DAY.into(),
            pezate_ipc::warning::CONSECUTIVE_AUTO_ROLLBACKS.into(),
        ];
        let v = json_all(&f);
        assert_eq!(v["pause_reason"], "consecutive_auto_rollbacks");
        assert_eq!(v["limits_reopen_at"], "2026-11-23T04:00:00Z");
        let s = no_head(human_all(&f));
        let lines: Vec<&str> = s.lines().collect();
        assert_eq!(lines[0], "Executor: paused (consecutive_auto_rollbacks)");
        assert!(lines[2].starts_with("Warning: budget_exceeded_rollbacks_per_day: 3 rollbacks"));
        assert!(lines[3].contains("pezate resume"), "{}", lines[3]);
        assert_eq!(lines[4], "Limits reopen at: 2026-11-23T04:00:00Z");
        // A reason not known, or one while running, is dropped.
        f.pause_reason = Some("other\u{1b}".into());
        assert_eq!(json_all(&f)["pause_reason"], Value::Null);
        assert!(no_head(human_all(&f)).starts_with("Executor: paused\n"));
        f.pause_reason = Some(pezate_exec::CONSECUTIVE_AUTO_ROLLBACKS.into());
        f.paused = false;
        assert_eq!(json_all(&f)["pause_reason"], Value::Null);
        assert!(no_head(human_all(&f)).starts_with("Executor: running\n"));
    }

    #[test]
    fn warnings_are_in_the_top_section_and_the_json() {
        let mut f = fixture();
        f.warnings = pezate_ipc::warning::ALL
            .iter()
            .map(|w| w.to_string())
            .collect();
        f.warnings.push("new_code\u{1b}".into());
        f.held_for_review = Some("pp-1".into());
        let v = json_all(&f);
        assert_eq!(
            v["warnings"],
            json!([
                "state_from_newer_version",
                "state_inside_snapshot",
                "state_location_unknown",
                "journal_inside_snapshot",
                "signer_keys_may_have_reverted",
                "no_approver_keys",
                "polkit_rules_not_applied",
                "polkit_rules_outdated",
                "second_check_paused",
                "units_not_running_after_rollback",
                "units_starting_after_rollback",
                "host_id_cloned",
                "runner_host_id_missing",
                "runner_host_id_untrusted",
                "running_kernel_older",
                "planner_chain_restarted",
                "snapshot_not_permitted",
                "btrfs_not_found",
                "rollback_outcome_unknown",
                "backend_none_not_ready",
                "auto_restore_partial",
                "diff_manual_restore_needed",
                "diff_backup_chosen_over_snapshot",
                "retain_days_rounded",
                "host_rolled_back_not_applying",
                "protection_level_not_preview",
                "budget_exceeded_applies_per_day",
                "budget_exceeded_rollbacks_per_day",
                "consecutive_auto_rollbacks",
                "boot_inventory_changed",
                "boot_changed_while_awaiting_reboot",
                "boot_watch_unavailable",
                "boot_watch_partial",
                "package_in_reviewed_plan",
                "too_many_superseded",
                "openat2_fallback",
                "new_code\u{1b}"
            ])
        );
        let s = no_head(human_all(&f));
        let n = pezate_ipc::warning::ALL.len();
        let top: Vec<&str> = s.lines().take(n + 3).collect();
        // Paused for no reason of its own, on a rolled-back host: the
        // warning below says why.
        assert_eq!(
            top[0],
            "Executor: paused (host_rolled_back_not_applying; see below)"
        );
        assert_eq!(top[1], "Protection level: not reported by the executor");
        // Every code the executor can send has its fixed sentence; the
        // one about a procedure under review names that procedure.
        for (i, w) in pezate_ipc::warning::ALL.iter().enumerate() {
            if *w == pezate_ipc::warning::PACKAGE_IN_REVIEWED_PLAN {
                let text = h::package_in_reviewed_plan("pp-1");
                assert_eq!(top[i + 2], format!("{}: {w}: {text}", h::WARNING));
                continue;
            }
            let (_, text) = h::STATUS_WARNINGS
                .iter()
                .find(|(c, _)| c == w)
                .unwrap_or_else(|| panic!("no sentence for {w}"));
            assert_eq!(top[i + 2], format!("{}: {w}: {text}", h::WARNING));
        }
        // An unknown code is shown alone, escaped.
        assert!(
            top[n + 2].starts_with("Warning: new_code"),
            "{}",
            top[n + 2]
        );
        assert!(!s.contains('\u{1b}'));
        assert!(top[n + 2].len() < 40);
        // None: no line.
        assert!(!no_head(human_all(&fixture())).contains(h::WARNING));
    }

    /// The approval lines: only when automatic approval is asked for,
    /// from fixed words and checked values only.
    #[test]
    fn status_shows_how_plans_are_approved() {
        assert!(!human_all(&fixture()).contains("Approval:"));
        let mut f = fixture();
        let mut a = pezate_ipc::AutoApprovalStatus {
            in_force: true,
            gate_ready: true,
            code: None,
            stop_reason: None,
            not_after: Some("2026-12-20T00:00:00Z".into()),
            read_at: Some("2026-11-29T00:00:00Z".into()),
            count_24h: 1,
            max_24h: 3,
        };
        f.auto_approval = Some(a.clone());
        let s = human_all(&f);
        assert!(s.contains(
            "Approval: automatic for low-risk security updates (policy until \
             2026-12-20T00:00:00Z; 1 of 3 in 24 hours)"
        ));
        assert!(s.contains(pezate_exec::auto::DATA_PACKAGE_NOTICE));
        a.in_force = false;
        a.not_after = None;
        a.code = Some("auto_stopped".into());
        f.auto_approval = Some(a.clone());
        assert!(human_all(&f)
            .contains("Approval: manual (automatic approval not in force: auto_stopped)"));
        a.code = Some("x\u{1b}[2J".into());
        f.auto_approval = Some(a);
        let s = human_all(&f);
        assert!(s.contains("Approval: manual (automatic approval not in force)\n"));
        assert!(!s.contains('\u{1b}'));
    }

    /// A stop of automatic approval says why, in the text and the JSON,
    /// for each reason of the closed list; no reason otherwise.
    #[test]
    fn status_shows_why_automatic_approval_stopped() {
        let mut f = fixture();
        let stopped = pezate_ipc::AutoApprovalStatus {
            in_force: false,
            gate_ready: true,
            code: Some(pezate_exec::auto::AUTO_STOPPED.into()),
            stop_reason: None,
            not_after: None,
            read_at: Some("2026-11-29T00:00:00Z".into()),
            count_24h: 1,
            max_24h: 3,
        };
        for r in [
            "audit_chain_restarted",
            "auto_unfinished_at_start",
            "auto_post_check_failed",
            "auto_deb_unverified",
            "auto_facts_changed",
            "auto_plan_failed",
        ] {
            assert!(pezate_exec::auto::AUTO_STOP_REASONS.contains(&r));
            f.auto_approval = Some(pezate_ipc::AutoApprovalStatus {
                stop_reason: Some(r.into()),
                ..stopped.clone()
            });
            let s = human_all(&f);
            assert!(
                s.contains(&format!(
                    "Approval: manual (automatic approval not in force: auto_stopped ({r}))\n"
                )),
                "{s}"
            );
            let v = json_all(&f);
            assert_eq!(v["auto_approval"]["code"], "auto_stopped");
            assert_eq!(v["auto_approval"]["stop_reason"], r);
        }
        assert_eq!(pezate_exec::auto::AUTO_STOP_REASONS.len(), 6);
        // From an older executor: no reason, the line as before.
        f.auto_approval = Some(stopped.clone());
        assert!(human_all(&f)
            .contains("Approval: manual (automatic approval not in force: auto_stopped)\n"));
        assert_eq!(json_all(&f)["auto_approval"]["stop_reason"], Value::Null);
        // A code not in the list, or one that is not a code: not shown.
        for bad in ["some_new_reason", "x\u{1b}[2J"] {
            f.auto_approval = Some(pezate_ipc::AutoApprovalStatus {
                stop_reason: Some(bad.into()),
                ..stopped.clone()
            });
            let s = human_all(&f);
            assert!(s.contains("not in force: auto_stopped)\n"), "{s}");
            assert!(!s.contains(bad));
            assert_eq!(json_all(&f)["auto_approval"]["stop_reason"], Value::Null);
        }
        // Not stopped: no reason, even if one is sent.
        for (in_force, code) in [
            (true, None),
            (false, Some(pezate_exec::auto::POLICY_MISSING)),
            (false, Some(pezate_exec::auto::AUTO_STATE_UNREADABLE)),
        ] {
            f.auto_approval = Some(pezate_ipc::AutoApprovalStatus {
                in_force,
                code: code.map(str::to_string),
                stop_reason: Some("audit_chain_restarted".into()),
                not_after: Some("2026-12-20T00:00:00Z".into()),
                ..stopped.clone()
            });
            let s = human_all(&f);
            assert!(!s.contains("audit_chain_restarted"), "{s}");
            assert_eq!(json_all(&f)["auto_approval"]["stop_reason"], Value::Null);
        }
    }

    /// With the policy in force but no gate that can find a security
    /// update on this host (another system, a missing root, or an older
    /// executor), `status` says no update qualifies yet and
    /// every procedure waits for a person, with the fixed word; never
    /// that automatic approval is active. The JSON says the same.
    #[test]
    fn status_never_claims_automatic_approval_before_the_gate() {
        let mut f = fixture();
        let a = pezate_ipc::AutoApprovalStatus {
            in_force: true,
            gate_ready: false,
            code: None,
            stop_reason: None,
            not_after: Some("2026-12-20T00:00:00Z".into()),
            read_at: Some("2026-11-29T00:00:00Z".into()),
            count_24h: 0,
            max_24h: 3,
        };
        f.auto_approval = Some(a.clone());
        let s = human_all(&f);
        assert!(
            s.contains(
                "Approval: manual (auto_gate_not_ready): Automatic approval is configured, \
                 but no update qualifies yet: every procedure waits for a person.\n"
            ),
            "{s}"
        );
        assert!(!s.contains("automatic for low-risk"), "{s}");
        let v = json_all(&f);
        let j = &v["auto_approval"];
        assert_eq!(j["in_force"], json!(false));
        assert_eq!(j["policy_in_force"], json!(true));
        assert_eq!(j["gate_ready"], json!(false));
        assert_eq!(j["code"], "auto_gate_not_ready");
        assert!(h::AUTO_GATE_NOT_READY_LINE.is_ascii());
        // An older executor sends no gate_ready: read as not ready.
        let old: pezate_ipc::AutoApprovalStatus = serde_json::from_value(json!({
            "in_force": true, "count_24h": 0, "max_24h": 3
        }))
        .unwrap();
        assert!(!old.gate_ready);
        f.auto_approval = Some(old);
        assert!(human_all(&f).contains("(auto_gate_not_ready)"));
        // With a gate that is ready: as before.
        f.auto_approval = Some(pezate_ipc::AutoApprovalStatus {
            gate_ready: true,
            ..a
        });
        assert!(human_all(&f).contains("Approval: automatic for low-risk"));
        assert_eq!(json_all(&f)["auto_approval"]["in_force"], json!(true));
    }

    /// A procedure approved automatically says so, in the JSON and the
    /// text, from fixed words only; a person's approval says that.
    #[test]
    fn an_automatic_approval_is_told_apart_from_a_person() {
        let mut f = fixture();
        f.plans[0].state = State::Approved;
        f.plans[0].approved_at = Some("2026-11-22T03:00:00Z".into());
        f.plans[0].approved_by = Some(pezate_ipc::APPROVED_AUTOMATICALLY.into());
        assert_eq!(json_one(&f.plans[0])["approved_by"], "automatic");
        assert_eq!(json_all(&f)["plans"][0]["approved_by"], "automatic");
        assert!(human_one(&f.plans[0])
            .contains("Approved by: approved automatically (signed policy, no person signed)\n"));
        let all = human_all(&f);
        let line = all.lines().find(|l| l.contains("pp-1")).unwrap();
        assert!(line.ends_with("  approved automatically"), "{line}");
        f.plans[0].approved_by = Some(pezate_ipc::APPROVED_BY_SIGNATURE.into());
        assert_eq!(json_one(&f.plans[0])["approved_by"], "signature");
        assert!(human_one(&f.plans[0]).contains("Approved by: a person's signed approval\n"));
        assert!(!human_all(&f).contains("approved automatically"));
        // Any other value is left out.
        f.plans[0].approved_by = Some("x\u{1b}[2J".into());
        assert_eq!(json_one(&f.plans[0])["approved_by"], Value::Null);
        assert!(!human_one(&f.plans[0]).contains("Approved by"));
        f.plans[0].approved_by = None;
        assert_eq!(json_all(&f)["plans"][0]["approved_by"], Value::Null);
    }

    /// The declared protection level at the top, from fixed words only;
    /// a host that is not declared PL0 or PL1 also gets the warning that
    /// changes are not applied on this host.
    /// Depth-A (irreversible apply) procedures are listed after the
    /// others, in a group under its name, the reason and why; one alone
    /// starts with them; the JSON names the stage and the reason.
    #[test]
    fn status_lists_irreversible_plans_apart() {
        let mut s = fixture();
        s.plans[0].stage = Some(pezate_ipc::Stage::ApplyIrreversible);
        s.plans[0].stage_reasons = vec!["restore_disabled_by_admin".into()];
        let t = human_all_at(&s, None);
        let first = s.plans[0].plan_id.clone();
        let second = s.plans[1].plan_id.clone();
        let group = t
            .find("Depth-A (irreversible apply): 1 (restore_disabled_by_admin)\n")
            .unwrap();
        let row = |id: &str| t.find(&format!("  {id}  ")).unwrap();
        assert!(row(&second) < group && group < row(&first), "{t}");
        assert!(t[group..].contains(h::IRREVERSIBLE_APPLY_WHY), "{t}");
        let one = human_one_at(&s.plans[0], None);
        let mut lines = one.lines();
        assert_eq!(
            lines.next(),
            Some(format!("{} {first}", h::PROCEDURE).as_str())
        );
        assert_eq!(
            lines.next(),
            Some("Depth-A (irreversible apply) (restore_disabled_by_admin)")
        );
        assert_eq!(lines.next(), Some(h::IRREVERSIBLE_APPLY_WHY));
        let v = json_one(&s.plans[0]);
        assert_eq!(v["stage"], "apply_irreversible");
        assert_eq!(v["stage_reasons"], json!(["restore_disabled_by_admin"]));
        // No group without such a procedure, and none for another stage.
        s.plans[0].stage = Some(pezate_ipc::Stage::HandOff);
        assert!(!human_all_at(&s, None).contains("irreversible"));
        assert_eq!(json_one(&s.plans[0])["stage"], "apply");
        // What is said never claims the change can be undone.
        for t in [h::IRREVERSIBLE_APPLY_WHY, h::IRREVERSIBLE_APPLY_LINE] {
            let low = t.to_ascii_lowercase();
            assert!(low.contains("cannot roll this change back"), "{t}");
            assert!(
                !low.contains("can be rolled back") && !low.contains("can roll"),
                "{t}"
            );
            assert!(t.is_ascii());
        }
    }

    #[test]
    fn status_shows_low_audit_log_space_in_text_and_json() {
        let mut f = fixture();
        assert!(!human_all(&f).contains("Audit log space"));
        assert_eq!(json_all(&f)["audit_log_space"], Value::Null);
        f.audit_log_space = Some(pezate_ipc::AuditLogSpace {
            code: "log_space_low".into(),
            free_bytes: 100 * 1024 * 1024 + 5,
            floor_bytes: 256 * 1024 * 1024,
        });
        let t = human_all(&f);
        assert!(
            t.contains(
                "Audit log space: low (log_space_low): 100 MiB free, floor 256 MiB. \
                 Nothing new starts. Free space on that file system, for example by moving \
                 rotated audit files out of /var/log/pezate-exec, oldest first (audit.jsonl, \
                 then audit.1.jsonl, ...), never the current or newest rotated file, and \
                 keeping them for pezate audit; see pezate(1).\n"
            ),
            "{t}"
        );
        assert_eq!(
            json_all(&f)["audit_log_space"],
            json!({"code": "log_space_low", "free_bytes": 104_857_605_u64,
                   "floor_bytes": 268_435_456_u64})
        );
        // Any code the executor sent is shown as the fixed one.
        f.audit_log_space.as_mut().unwrap().code = "x\u{1b}[31m".into();
        assert_eq!(json_all(&f)["audit_log_space"]["code"], "log_space_low");
        assert!(!human_all(&f).contains('\u{1b}'));
    }

    /// The restore method is the executor's word, shown only when it is
    /// one of the fixed list; an older executor's answer has no line and
    /// `null`, and nothing here reads the configuration file for it.
    #[test]
    fn status_shows_the_restore_method_only_as_the_executor_names_it() {
        for w in pezate_ipc::RESTORE_BACKENDS {
            let mut f = fixture();
            f.restore_backend = Some(w.into());
            let s = no_head(human_all(&f));
            let lines: Vec<&str> = s.lines().collect();
            assert!(lines[1].starts_with("Protection level: "), "{s}");
            assert_eq!(lines[2], format!("Restore method: {w}"));
            assert_eq!(json_all(&f)["restore_backend"], json!(w));
        }
        // An older executor (no field), and a value that is not a known
        // word: never the raw value, no line, null.
        let long = "snapper".repeat(40);
        for other in [
            None,
            Some(""),
            Some("zfs"),
            Some("Snapper"),
            Some("lvm"),
            Some("diff-backup\u{1b}[2J"),
            Some("none\nExecutor: running"),
            Some(long.as_str()),
        ] {
            let mut f = fixture();
            f.restore_backend = other.map(str::to_string);
            let s = human_all(&f);
            assert!(!s.contains("Restore method"), "{other:?}\n{s}");
            assert!(!s.contains('\u{1b}'), "{other:?}");
            assert_eq!(s, human_all(&fixture()), "{other:?}");
            assert_eq!(json_all(&f)["restore_backend"], Value::Null, "{other:?}");
        }
    }

    /// The two values over the wire, for both ages of the executor: the
    /// answer of one that does not know them (no such keys) reads and
    /// prints exactly as before with `null` for both; the answer of one
    /// that sends them reads and shows them.
    #[test]
    fn answers_of_an_older_and_a_newer_executor_both_read() {
        let read = |s: &ExecStatus| -> (Vec<u8>, ExecStatus) {
            let line = pezate_ipc::encode_ok(s).unwrap();
            let back = pezate_ipc::parse_response::<ExecStatus>(&line)
                .unwrap()
                .result
                .unwrap();
            (line, back)
        };
        // An older executor: the keys are not in its answer.
        let (line, old) = read(&fixture());
        let text = String::from_utf8(line).unwrap();
        assert!(!text.contains("restore_backend"), "{text}");
        assert!(!text.contains("cves_claimed"), "{text}");
        assert_eq!(old, fixture());
        let all = human_all(&old);
        assert!(!all.contains("Restore method"), "{all}");
        let v = json_all(&old);
        assert_eq!(v["restore_backend"], Value::Null);
        for p in v["plans"].as_array().unwrap() {
            assert_eq!(p["cves_claimed"], Value::Null);
        }
        for p in &old.plans {
            assert!(!human_one(p).contains("CVEs the plan says"));
        }
        // A newer executor: the keys are in its answer and are shown.
        let mut f = fixture();
        f.restore_backend = Some("diff-backup".into());
        f.plans[0].cves_claimed = Some(0);
        f.plans[1].cves_claimed = Some(12);
        let (line, new) = read(&f);
        let text = String::from_utf8(line).unwrap();
        assert!(
            text.contains(r#""restore_backend":"diff-backup""#),
            "{text}"
        );
        assert!(text.contains(r#""cves_claimed":0"#), "{text}");
        assert!(text.contains(r#""cves_claimed":12"#), "{text}");
        assert!(human_all(&new).contains("\nRestore method: diff-backup\n"));
        let v = json_all(&new);
        assert_eq!(v["restore_backend"], json!("diff-backup"));
        assert_eq!(v["plans"][0]["cves_claimed"], json!(0));
        assert_eq!(v["plans"][1]["cves_claimed"], json!(12));
        assert!(human_one(&new.plans[1]).contains("\nCVEs the plan says it fixes: 12\n"));
        // Nothing else of the text changes with them.
        let without = |t: String| -> String {
            t.lines()
                .filter(|l| !l.starts_with("Restore method: "))
                .filter(|l| !l.starts_with("CVEs the plan says it fixes: "))
                .map(|l| format!("{l}\n"))
                .collect()
        };
        assert_eq!(without(human_all(&new)), human_all(&old));
        for (a, b) in new.plans.iter().zip(&old.plans) {
            assert_eq!(without(human_one(a)), human_one(b));
        }
    }

    /// The count of CVE ids is the executor's number, shown only within
    /// its bound; an older executor's answer has no line and `null`.
    #[test]
    fn status_one_shows_the_count_of_cve_ids_only_as_the_executor_gives_it() {
        let f = fixture();
        let base = find(&f, "pp-2").unwrap().clone();
        for n in [0, 1, 7, pezate_ipc::MAX_CVES_CLAIMED] {
            let mut p = base.clone();
            p.cves_claimed = Some(n);
            let s = human_one(&p);
            assert!(
                s.contains(&format!(
                    "Expires at: 2026-11-23T03:00:00Z\nCVEs the plan says it fixes: {n}\n"
                )),
                "{s}"
            );
            assert_eq!(json_one(&p)["cves_claimed"], json!(n));
            let mut all = f.clone();
            all.plans = vec![p.clone()];
            assert_eq!(json_all(&all)["plans"][0]["cves_claimed"], json!(n));
            // The list of all procedures does not show it.
            assert!(!human_all(&all).contains("CVEs the plan says"));
        }
        // An older executor (no field) and a number over the bound: no
        // line, null, and nothing else changes.
        for other in [None, Some(pezate_ipc::MAX_CVES_CLAIMED + 1), Some(u64::MAX)] {
            let mut p = base.clone();
            p.cves_claimed = other;
            assert_eq!(human_one(&p), human_one(&base), "{other:?}");
            assert!(!human_one(&p).contains("CVEs the plan says"));
            assert_eq!(json_one(&p)["cves_claimed"], Value::Null, "{other:?}");
        }
    }

    #[test]
    fn status_shows_the_protection_level() {
        let w = pezate_ipc::warning::PROTECTION_LEVEL_NOT_PREVIEW;
        for (code, line, warned) in [
            (Some("PL0"), "Protection level: Protect-0", false),
            (Some("PL1"), "Protection level: Protect-1", false),
            (Some("PL2"), "Protection level: Protect-2", true),
            (Some("PL3"), "Protection level: Protect-3", true),
            (
                Some("not_declared"),
                "Protection level: not declared (treated as Protect-2)",
                true,
            ),
            (
                Some("invalid"),
                "Protection level: invalid (treated as Protect-2)",
                true,
            ),
            // Never the executor's raw value.
            (
                Some("PL1\u{1b}[2J"),
                "Protection level: not reported by the executor",
                false,
            ),
            (
                None,
                "Protection level: not reported by the executor",
                false,
            ),
        ] {
            let mut f = fixture();
            f.protection_level = code.map(str::to_string);
            if warned {
                f.warnings = vec![w.into()];
            }
            let s = no_head(human_all(&f));
            let lines: Vec<&str> = s.lines().collect();
            assert_eq!(lines[1], line, "{code:?}");
            assert_eq!(
                s.contains("changes are not applied on this host"),
                warned,
                "{code:?}"
            );
            if warned {
                assert!(lines[2].starts_with(&format!("Warning: {w}: ")), "{s}");
            }
            let j = json_all(&f);
            let want = code.filter(|c| pezate_plan_model::protection_level::CODES.contains(c));
            assert_eq!(j["protection_level"], json!(want), "{code:?}");
        }
    }

    /// A form A host after a rollback. The executor's warning is
    /// shown with its fixed sentence at the top and in the JSON, and a
    /// plan refused for `next_update_pins` says the same under the plan.
    #[test]
    fn a_rolled_back_host_says_it_takes_no_more_plans() {
        let code = pezate_ipc::warning::HOST_ROLLED_BACK_NOT_APPLYING;
        assert_eq!(code, "host_rolled_back_not_applying");
        let mut f = fixture();
        f.warnings = vec![code.into()];
        f.boot_check = Some(pezate_ipc::BootCheck {
            eligible: false,
            code: Some("rollback_ineffective_subvol_pinned".into()),
            detail: Some("next_update_pins".into()),
        });
        f.plans[0].state = State::Invalid;
        f.plans[0].reason = Some("rollback_ineffective_subvol_pinned".into());
        f.plans[0].boot_refusal = Some(pezate_ipc::BootRefused {
            code: "rollback_ineffective_subvol_pinned".into(),
            detail: Some("next_update_pins".into()),
            class: None,
            package: None,
        });
        let v = json_all(&f);
        assert_eq!(v["warnings"], json!([code]));
        assert_eq!(v["boot_check"]["detail"], json!("next_update_pins"));
        let s = no_head(human_all(&f));
        let lines: Vec<&str> = s.lines().collect();
        assert_eq!(
            lines[2],
            format!("Warning: {code}: {}", h::HOST_ROLLED_BACK_HINT)
        );
        assert!(lines[2].contains("rolled back and now runs from a snapshot"));
        // The warning and the refusal under the plan end with one sentence.
        assert!(lines[2].ends_with(h::ROLLED_BACK_FIX));
        assert!(lines[2].contains("this version of pezate does not apply plans on this host"));
        assert!(s.contains(&format!(
            "    {} (rollback_ineffective_subvol_pinned: next_update_pins).\n    {}\n",
            h::ROLLED_BACK_REFUSAL,
            h::ROLLED_BACK_FIX
        )));
    }

    /// After a rollback the long sentence of what a rolled-back host
    /// means is printed once in the status of the host: at the end of
    /// the warning, not again at the end of the `Rollback:` line. Without
    /// the warning (an older executor), the line keeps it.
    #[test]
    fn a_rolled_back_host_prints_the_fix_sentence_once() {
        let code = pezate_ipc::warning::HOST_ROLLED_BACK_NOT_APPLYING;
        let mut f = fixture();
        f.warnings = vec![code.into()];
        f.boot_check = Some(pezate_ipc::BootCheck {
            eligible: false,
            code: Some("rollback_ineffective_subvol_pinned".into()),
            detail: Some("next_update_pins".into()),
        });
        let s = human_all(&f);
        let start = "After a rollback this version of pezate does not apply plans";
        assert!(h::ROLLED_BACK_FIX.starts_with(start));
        assert_eq!(s.matches(start).count(), 1, "{s}");
        assert!(s.contains(&format!("Warning: {code}: {}\n", h::HOST_ROLLED_BACK_HINT)));
        assert!(s.contains(
            "\nRollback: not eligible on this host (rollback_ineffective_subvol_pinned: next_update_pins).\n"
        ));
        f.warnings.clear();
        let s = human_all(&f);
        assert_eq!(s.matches(start).count(), 1, "{s}");
        assert!(s.contains(&format!(
            "\nRollback: not eligible on this host (rollback_ineffective_subvol_pinned: next_update_pins). {}\n",
            h::ROLLED_BACK_FIX
        )));
    }

    #[test]
    fn polkit_warnings_tell_the_command_to_run() {
        for code in [
            pezate_ipc::warning::POLKIT_RULES_NOT_APPLIED,
            pezate_ipc::warning::POLKIT_RULES_OUTDATED,
        ] {
            let mut f = fixture();
            f.warnings = vec![code.to_string()];
            assert_eq!(json_all(&f)["warnings"], json!([code]));
            let s = no_head(human_all(&f));
            let line = s.lines().nth(2).unwrap();
            assert!(line.starts_with(&format!("Warning: {code}: ")), "{line}");
            assert!(line.contains("Run: sudo pezate-config-apply"), "{line}");
        }
    }

    fn verifying() -> ExecStatus {
        let mut f = fixture();
        f.plans[0].state = State::Verifying;
        f.plans[0].approved_at = Some("2026-11-22T03:00:00Z".into());
        f.plans[0].snapshot = Some("42".into());
        f.plans[0].second_check_due = Some("2026-11-22T03:05:00Z".into());
        f
    }

    #[test]
    fn verifying_shows_the_deadline_and_the_time_left() {
        let f = verifying();
        let due = pezate_ipc::utc::parse("2026-11-22T03:05:00Z").unwrap();
        let v = json_all(&f);
        assert_eq!(v["plans"][0]["state"], "verifying");
        assert_eq!(v["plans"][0]["second_check_due"], "2026-11-22T03:05:00Z");
        let v = json_one(&f.plans[0]);
        assert_eq!(v["state"], "verifying");
        assert_eq!(v["second_check_due"], "2026-11-22T03:05:00Z");
        assert_eq!(v["awaiting_reboot"], json!(false));

        let s = human_all_at(&f, Some(due - 200));
        assert!(
            s.contains("  pp-1  verifying  second_check_due=2026-11-22T03:05:00Z (in 200s)\n"),
            "{s}"
        );
        let s = human_one_at(&f.plans[0], Some(due - 200));
        assert!(s.contains("State: verifying\n"), "{s}");
        assert!(
            s.contains("Second check due: 2026-11-22T03:05:00Z (in 200s)\n"),
            "{s}"
        );
        for now in [Some(due), Some(due + 60)] {
            let s = human_one_at(&f.plans[0], now);
            assert!(s.contains("Second check due: 2026-11-22T03:05:00Z (due now)\n"));
        }
        let s = human_one_at(&f.plans[0], None);
        assert!(
            s.contains("Second check due: 2026-11-22T03:05:00Z\n"),
            "{s}"
        );
        // Not verifying: no line.
        let s = human_one_at(&fixture().plans[1], Some(due));
        assert!(!s.contains(h::SECOND_CHECK_DUE), "{s}");
        assert!(!human_all_at(&fixture(), Some(due)).contains("second_check_due"));
    }

    #[test]
    fn boot_changes_are_warned_with_their_fixed_sentence() {
        for (code, state, text) in [
            (
                pezate_ipc::warning::BOOT_CHANGED_WHILE_AWAITING_REBOOT,
                State::AwaitingReboot,
                h::BOOT_CHANGED_WHILE_AWAITING_REBOOT_HINT,
            ),
            (
                pezate_ipc::warning::BOOT_INVENTORY_CHANGED,
                State::Verifying,
                h::BOOT_INVENTORY_CHANGED_HINT,
            ),
            (
                pezate_ipc::warning::BOOT_WATCH_PARTIAL,
                State::AwaitingReboot,
                h::BOOT_WATCH_PARTIAL_HINT,
            ),
        ] {
            let mut f = fixture();
            f.warnings = vec![code.into()];
            f.plans[1].state = state;
            assert_eq!(json_all(&f)["warnings"], json!([code]));
            let s = human_all(&f);
            assert!(s.contains(&format!("Warning: {code}: {text}\n")), "{s}");
        }
        assert!(h::BOOT_CHANGED_WHILE_AWAITING_REBOOT_HINT.contains("Do not reboot yet"));
    }

    fn rolled_back_with_units_down(n: usize) -> ExecStatus {
        let mut f = fixture();
        f.warnings = vec![pezate_ipc::warning::UNITS_NOT_RUNNING_AFTER_ROLLBACK.into()];
        let p = &mut f.plans[1];
        p.state = State::RolledBack;
        p.units_not_running = (0..n).map(|i| format!("u{i:02}.service")).collect();
        f
    }

    #[test]
    fn units_not_running_after_rollback_are_listed_under_the_plan() {
        let f = rolled_back_with_units_down(2);
        let v = json_all(&f);
        assert_eq!(
            v["plans"][1]["units_not_running"],
            json!(["u00.service", "u01.service"])
        );
        assert_eq!(v["warnings"], json!(["units_not_running_after_rollback"]));
        let v = json_one(&f.plans[1]);
        assert_eq!(
            v["units_not_running"],
            json!(["u00.service", "u01.service"])
        );
        let s = human_all(&f);
        assert!(
            s.contains("  pp-2  rolled_back  reason=check_failed  failure=check_failed\n    Units not running after rollback: u00.service u01.service\n"),
            "{s}"
        );
        assert!(
            s.contains("Warning: units_not_running_after_rollback: "),
            "{s}"
        );
        let s = human_one(&f.plans[1]);
        assert!(
            s.contains("Units not running after rollback: u00.service u01.service\n"),
            "{s}"
        );
        // Capped: ten names for a person, 32 in the JSON.
        let f = rolled_back_with_units_down(40);
        let s = human_one(&f.plans[1]);
        let line = s
            .lines()
            .find(|l| l.starts_with(h::UNITS_NOT_RUNNING))
            .unwrap();
        assert!(line.ends_with("u09.service (+30 more)"), "{line}");
        assert!(!line.contains("u10.service"));
        let v = json_one(&f.plans[1]);
        assert_eq!(v["units_not_running"].as_array().unwrap().len(), 32);
        // None: no line.
        assert!(!human_one(&fixture().plans[1]).contains(h::UNITS_NOT_RUNNING));
    }

    #[test]
    fn units_starting_after_rollback_are_listed_apart() {
        let mut f = rolled_back_with_units_down(1);
        f.warnings
            .push(pezate_ipc::warning::UNITS_STARTING_AFTER_ROLLBACK.into());
        f.plans[1].units_starting = vec!["nginx.service".into()];
        let v = json_all(&f);
        assert_eq!(v["plans"][1]["units_not_running"], json!(["u00.service"]));
        assert_eq!(v["plans"][1]["units_starting"], json!(["nginx.service"]));
        assert_eq!(v["plans"][0]["units_starting"], json!([]));
        assert_eq!(
            v["warnings"],
            json!([
                "units_not_running_after_rollback",
                "units_starting_after_rollback"
            ])
        );
        let v = json_one(&f.plans[1]);
        assert_eq!(v["units_not_running"], json!(["u00.service"]));
        assert_eq!(v["units_starting"], json!(["nginx.service"]));
        let s = human_all(&f);
        assert!(
            s.contains("  pp-2  rolled_back  reason=check_failed  failure=check_failed\n    Units not running after rollback: u00.service\n    Units still starting after rollback: nginx.service\n"),
            "{s}"
        );
        let (_, text) = h::STATUS_WARNINGS
            .iter()
            .find(|(c, _)| *c == "units_starting_after_rollback")
            .unwrap();
        assert!(text.contains("not running yet") && text.contains("again shortly"));
        assert!(
            s.contains(&format!("Warning: units_starting_after_rollback: {text}\n")),
            "{s}"
        );
        let s = human_one(&f.plans[1]);
        assert!(
            s.contains("Units not running after rollback: u00.service\nUnits still starting after rollback: nginx.service\n"),
            "{s}"
        );
        // Only starting: no line for units not running.
        f.plans[1].units_not_running.clear();
        let s = human_one(&f.plans[1]);
        assert!(!s.contains(h::UNITS_NOT_RUNNING), "{s}");
        assert!(s.contains(h::UNITS_STARTING), "{s}");
        // Capped as units_not_running: ten for a person, 32 in the JSON.
        f.plans[1].units_starting = (0..40).map(|i| format!("s{i:02}.service")).collect();
        let s = human_one(&f.plans[1]);
        let line = s
            .lines()
            .find(|l| l.starts_with(h::UNITS_STARTING))
            .unwrap();
        assert!(line.ends_with("s09.service (+30 more)"), "{line}");
        let v = json_one(&f.plans[1]);
        assert_eq!(v["units_starting"].as_array().unwrap().len(), 32);
        // None: no line.
        assert!(!human_one(&fixture().plans[1]).contains(h::UNITS_STARTING));
    }

    #[test]
    fn unexpected_package_changes_are_shown_with_versions() {
        use pezate_ipc::{DeltaKind, PackageDelta, UnexpectedChanges};
        let mut f = fixture();
        let p = &mut f.plans[1];
        p.state = State::RolledBack;
        p.failure = Some("unexpected_package_change".into());
        let d = |name: &str, kind, before: Option<&str>, after: Option<&str>, exp: Option<&str>| {
            PackageDelta {
                name: name.into(),
                kind,
                before: before.map(Into::into),
                after: after.map(Into::into),
                after_state: None,
                expected: exp.map(Into::into),
            }
        };
        p.unexpected_changes = Some(UnexpectedChanges {
            changes: vec![
                d("curl", DeltaKind::Version, Some("1"), Some("2"), None),
                d(
                    "libssl3",
                    DeltaKind::Version,
                    Some("1"),
                    Some("1"),
                    Some("3"),
                ),
                d("vim", DeltaKind::HeldAdded, None, None, None),
                PackageDelta {
                    after_state: Some(pezate_ipc::PartwayState::HalfConfigured),
                    ..d("nginx", DeltaKind::Version, Some("1.24.0-1"), None, None)
                },
                PackageDelta {
                    after_state: Some(pezate_ipc::PartwayState::Unpacked),
                    ..d("zsh", DeltaKind::Version, Some("5.9"), None, Some("6.0"))
                },
            ],
            total: 15,
        });
        let v = json_one(&f.plans[1]);
        assert_eq!(v["unexpected_changes"]["total"], 15);
        assert_eq!(
            v["unexpected_changes"]["changes"][1],
            json!({"name": "libssl3", "kind": "version", "before": "1", "after": "1",
                   "after_state": null, "expected": "3"})
        );
        assert_eq!(v["unexpected_changes"]["changes"][2]["kind"], "held_added");
        assert_eq!(
            v["unexpected_changes"]["changes"][3],
            json!({"name": "nginx", "kind": "version", "before": "1.24.0-1", "after": null,
                   "after_state": "half-configured", "expected": null})
        );
        let s = human_one(&f.plans[1]);
        for want in [
            "Unexpected package changes: 15\n",
            "  curl version 1 -> 2\n",
            "  libssl3 version 1 -> 1 (expected 3)\n",
            "  vim held_added - -> -\n",
            "  nginx version 1.24.0-1 -> - (left half-configured)\n",
            "  zsh version 5.9 -> - (left unpacked) (expected 6.0)\n",
            "  (+10 more)\n",
        ] {
            assert!(s.contains(want), "missing {want:?}\n{s}");
        }
    }

    #[test]
    fn values_are_escaped_for_the_terminal() {
        let mut f = fixture();
        f.plans[0].plan_id = "pp-\u{1b}[2J\u{202e}".into();
        f.plans[0].reason = Some("x\u{7}".into());
        let a = human_all(&f);
        let o = human_one(&f.plans[0]);
        for s in [a, o] {
            assert!(!s.contains('\u{1b}') && !s.contains('\u{202e}') && !s.contains('\u{7}'));
        }
    }

    fn collector_fixture() -> collector::Collector {
        let s = collector::tests::fixture();
        let now = pezate_ipc::utc::parse("2026-11-27T06:00:00Z").unwrap();
        collector::Collector {
            warnings: collector::warnings(&s, now),
            status: Some(s),
            now: Some(now),
        }
    }

    #[test]
    fn the_collector_part_is_separate_in_the_json() {
        let c = collector_fixture();
        let v = json_report(Some(&fixture()), &c);
        let mut want = json_all(&fixture());
        let o = want.as_object_mut().unwrap();
        o.insert("collector".into(), collector::json_status(&c));
        o.insert("collector_warnings".into(), collector::json_warnings(&c));
        o.insert("executor_refused".into(), Value::Null);
        assert_eq!(v, want);
        assert_eq!(v["warnings"], json!([]));
        assert_eq!(v["collector"]["schema"], "pezate-collect-status/1");
        let codes: Vec<&str> = v["collector_warnings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| w["code"].as_str().unwrap())
            .collect();
        assert_eq!(
            codes,
            [
                "collector_status_stale",
                "feed_stale",
                "feed_stale",
                "os_support_stale"
            ]
        );
        let line = v.to_string();
        assert!(!line.contains('\n'));
    }

    #[test]
    fn the_collector_part_shows_while_the_executor_is_down() {
        let c = collector_fixture();
        let v = json_report(None, &c);
        assert_eq!(
            v.as_object().unwrap().keys().collect::<Vec<_>>(),
            [
                "boot_check",
                "collector",
                "collector_warnings",
                "config_loaded_at",
                "config_sha256",
                "executor_refused",
                "hand_offs",
                "held_for_review",
                "limits_reopen_at",
                "log",
                "pause_reason",
                "paused",
                "paused_at",
                "paused_by_uid",
                "planner_chain_restarted_at",
                "plans",
                "protection_level",
                "restore_backend",
                "running",
                "warnings"
            ]
        );
        for k in [
            "paused",
            "pause_reason",
            "limits_reopen_at",
            "running",
            "log",
            "plans",
            "config_sha256",
            "config_loaded_at",
            "planner_chain_restarted_at",
            "boot_check",
            "executor_refused",
        ] {
            assert_eq!(v[k], Value::Null, "{k}");
        }
        assert_eq!(v["collector"], collector::json_status(&c));
        assert_eq!(v["collector_warnings"].as_array().unwrap().len(), 4);

        let t = human_report(None, &c);
        assert!(
            t.starts_with("Collector: last run 2026-11-24T03:00:00Z (3d ago)\n"),
            "{t}"
        );
        assert!(!t.contains(h::EXECUTOR), "{t}");
        assert!(
            t.contains("Collector warning: feed_stale: this source's data was last fetched long ago (the fetcher has not got it since); plans may miss recent fixes. (ubuntu-usn: 2026-11-24T03:00:00Z)\n"),
            "{t}"
        );
        assert!(t.contains("Collector warning: os_support_stale: "), "{t}");
        assert!(
            t.contains("Collector warning: collector_status_stale: the collector's status file was written long ago: ") && t.contains("(2026-11-24T03:00:00Z)\n"),
            "{t}"
        );

        // With the executor: its part first, then the collector's.
        let t = no_head(human_report(Some(&fixture()), &c));
        assert!(t.starts_with("Executor: paused\n"), "{t}");
        let at = t.find("Collector: last run").unwrap();
        assert!(
            t[..at]
                .ends_with(&format!("  pp-2  awaiting_reboot  reason=check_failed  failure=check_failed\n    {}\nHand-offs (Depth-B, Prepared for you to run): 0 of 16\n", texts::failed_rolled_back("check_failed"))),
            "{t}"
        );
    }

    #[test]
    fn a_missing_collector_file_is_told_in_both_forms() {
        let c = collector::load_from(
            std::path::Path::new("/nonexistent/collect-status.json"),
            Some(0),
            Some(0),
        );
        let v = json_report(Some(&fixture()), &c);
        assert_eq!(v["collector"], Value::Null);
        assert_eq!(
            v["collector_warnings"],
            json!([{"code": "collector_status_missing", "source": null, "detail": null}])
        );
        let t = no_head(human_report(Some(&fixture()), &c));
        assert!(t.contains("Collector: status file not read\n"), "{t}");
        assert!(
            t.contains("Collector warning: collector_status_missing: "),
            "{t}"
        );
    }

    /// The executor's configuration hash and load time are shown in
    /// JSON, and `executor_config_stale` is added (once, last) when the
    /// file now differs; the human form prints the fixed sentence.
    #[test]
    fn a_stale_executor_configuration_is_a_warning() {
        let loaded = pezate_plan_model::config_hash::sha256(b"[allow]\nunits = [\"a.service\"]\n");
        let now = pezate_plan_model::config_hash::sha256(b"[allow]\nunits = [\"b.service\"]\n");
        let mut f = fixture();
        f.config_sha256 = Some(loaded.clone());
        f.config_loaded_at = Some("2026-11-24T01:00:00Z".into());
        // The same file: nothing.
        let mut same = f.clone();
        config::add_warning(&mut same, Some(&loaded));
        assert!(same.warnings.is_empty());
        let v = json_all(&same);
        assert_eq!(v["config_sha256"], json!(loaded));
        assert_eq!(v["config_loaded_at"], "2026-11-24T01:00:00Z");
        assert_eq!(v["warnings"], json!([]));
        // Unknown on either side: nothing is claimed.
        let mut unknown = f.clone();
        config::add_warning(&mut unknown, None);
        assert!(unknown.warnings.is_empty());
        let mut old_exec = fixture();
        config::add_warning(&mut old_exec, Some(&now));
        assert!(old_exec.warnings.is_empty());
        let mut bad = f.clone();
        bad.config_sha256 = Some("sha256:nothex".into());
        config::add_warning(&mut bad, Some(&now));
        assert!(bad.warnings.is_empty());
        // Another file: the warning, last, once.
        f.warnings = vec![pezate_ipc::warning::HOST_ID_CLONED.into()];
        config::add_warning(&mut f, Some(&now));
        config::add_warning(&mut f, Some(&now));
        assert_eq!(
            f.warnings,
            [pezate_ipc::warning::HOST_ID_CLONED, "executor_config_stale"]
        );
        assert_eq!(
            json_all(&f)["warnings"],
            json!(["host_id_cloned", "executor_config_stale"])
        );
        let t = no_head(human_all_at(&f, None));
        assert!(
            t.contains("Warning: executor_config_stale: the executor still uses an older configuration; check that no procedure is running, then restart pezated-exec.\n"),
            "{t}"
        );
        // Under the executor line, with the executor's other warnings.
        let lines: Vec<&str> = t.lines().collect();
        assert!(lines[0].starts_with("Executor: "));
        assert!(
            lines[3].starts_with("Warning: executor_config_stale: "),
            "{t}"
        );
    }

    /// The sentence is the shared one, word for word, and in the table.
    #[test]
    fn the_stale_sentence_is_the_shared_one() {
        let (_, text) = h::STATUS_WARNINGS
            .iter()
            .find(|(c, _)| *c == config::EXECUTOR_CONFIG_STALE)
            .unwrap();
        assert_eq!(*text, config::EXECUTOR_CONFIG_STALE_TEXT);
        // Not an executor code: the executor never reports it.
        assert!(!pezate_ipc::warning::ALL.contains(&config::EXECUTOR_CONFIG_STALE));
    }

    /// The file is hashed as read; a missing file as empty bytes; one that
    /// cannot be read gives nothing.
    #[test]
    fn the_current_configuration_is_hashed_as_read() {
        let d = std::env::temp_dir().join(format!("pezate-cli-cfg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("pezate.toml");
        std::fs::write(&p, b"[allow]\n").unwrap();
        assert_eq!(
            config::current_sha256(&p),
            Some(pezate_plan_model::hash_bytes(b"[allow]\n"))
        );
        assert_eq!(
            config::current_sha256(&d.join("none.toml")),
            Some(pezate_plan_model::hash_bytes(b""))
        );
        // A directory, and a file over the limit.
        assert_eq!(config::current_sha256(&d), None);
        let big = d.join("big.toml");
        std::fs::write(&big, vec![b'#'; config::MAX_CONFIG_BYTES as usize + 1]).unwrap();
        assert_eq!(config::current_sha256(&big), None);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_rollback_line_and_the_boot_sentences() {
        let mut s = fixture();
        let line = |s: &ExecStatus| {
            human_all(s)
                .lines()
                .find(|l| l.starts_with("Rollback: "))
                .unwrap()
                .to_string()
        };
        // An older executor, or before its first look.
        assert_eq!(line(&s), "Rollback: not checked");
        s.boot_check = Some(pezate_ipc::BootCheck {
            eligible: true,
            code: None,
            detail: None,
        });
        assert_eq!(
            line(&s),
            format!("Rollback: {}", eligible_text(h::SHOW_ELIGIBLE))
        );
        // Not yet printed; the sentence is kept for when it is.
        assert_eq!(line(&s), "Rollback: not checked");
        assert_eq!(eligible_text(true), h::ROLLBACK_ELIGIBLE);
        // The JSON must not promise more than the line: a passed
        // check is not shown as eligible while the switch is off.
        let want = if h::SHOW_ELIGIBLE {
            json!(true)
        } else {
            Value::Null
        };
        let got = &json_all(&s)["boot_check"];
        assert_eq!(
            if got.is_null() {
                got.clone()
            } else {
                got["eligible"].clone()
            },
            want
        );
        s.boot_check = Some(pezate_ipc::BootCheck {
            eligible: false,
            code: Some("rollback_ineffective_subvol_pinned".into()),
            detail: Some("default\u{1b}grub".into()),
        });
        let l = line(&s);
        assert!(
            l.starts_with(
                "Rollback: not eligible on this host (rollback_ineffective_subvol_pinned: "
            ),
            "{l}"
        );
        assert!(!l.contains('\u{1b}'), "{l}");
        let v = json_all(&s);
        assert_eq!(v["boot_check"]["eligible"], json!(false));

        // A plan refused by gate 1, and one whose rollback found the
        // kernel's modules missing.
        s.plans[0].state = State::Invalid;
        s.plans[0].reason = Some("boot_outside_snapshot".into());
        s.plans[0].boot_refusal = Some(pezate_ipc::BootRefused {
            code: "boot_outside_snapshot".into(),
            detail: Some("top_level_boot".into()),
            class: Some("kernel".into()),
            package: Some("linux-image-generic".into()),
        });
        s.plans[1].state = State::NeedsAttention;
        s.plans[1].reason = Some("rollback_kernel_mismatch".into());
        s.plans[1].kernel_release = Some("6.8.0-49-generic".into());
        let all = human_all(&s);
        assert!(
            all.contains("    pezate will not apply this plan: it changes the kernel,"),
            "{all}"
        );
        assert!(
            all.contains("(boot_outside_snapshot: kernel, linux-image-generic)"),
            "{all}"
        );
        assert!(
            all.contains("    After the reboot for the rollback of plan pp-2, the running kernel (6.8.0-49-generic)"),
            "{all}"
        );
        let one = human_one(&s.plans[0]);
        assert!(one.contains("pezate will not apply this plan"), "{one}");
        let one = human_one(&s.plans[1]);
        assert!(one.contains("running kernel (6.8.0-49-generic)"), "{one}");
        // A stop of a protected-stop unit, refused before running.
        let mut p = s.plans[1].clone();
        p.state = State::Invalid;
        p.reason = Some(pezate_exec::STOP_OF_PROTECTED_UNIT.into());
        p.kernel_release = None;
        assert_eq!(boot_sentences(&p), [h::PROTECTED_STOP_REFUSED]);
        assert!(human_one(&p).contains("a step stops a unit that pezate never stops"));
        let v = json_one(&s.plans[0]);
        assert_eq!(v["boot_refusal"]["package"], json!("linux-image-generic"));
        assert_eq!(
            json_one(&s.plans[1])["kernel_release"],
            json!("6.8.0-49-generic")
        );
    }

    #[test]
    fn an_unread_boot_after_the_steps_is_one_fixed_line() {
        let mut s = fixture();
        let before_all = human_all(&s);
        let before_json = (json_all(&s), json_one(&s.plans[1]));
        // Absent: no line, and nothing else changes.
        let without = human_one(&s.plans[1]);
        assert!(!without.contains(h::BOOT_AFTER_STEPS), "{without}");
        // Present: exactly one line with the code.
        s.plans[1].boot_inventory_after_unavailable = Some("boot_inventory_unreadable".into());
        let with = human_one(&s.plans[1]);
        let line = h::boot_after_unread("boot_inventory_unreadable");
        assert_eq!(
            line,
            "Boot after steps: /boot could not be read at the end of the steps (boot_inventory_unreadable); whether the steps changed /boot is not known. The rollback helper still compares /boot itself before any switch."
        );
        assert_eq!(with.matches(h::BOOT_AFTER_STEPS).count(), 1, "{with}");
        assert!(with.contains(&format!("{line}\n")), "{with}");
        assert_eq!(with.replace(&format!("{line}\n"), ""), without);
        // Only the one-plan view shows it; the JSON forms do not change.
        assert_eq!(human_all(&s), before_all);
        assert_eq!((json_all(&s), json_one(&s.plans[1])), before_json);
        // Every code that applies at the end of the steps is shown as is.
        for c in pezate_exec::BOOT_LOOK_FAILURES
            .iter()
            .filter(|c| **c != pezate_exec::BOOT_SWITCH_NO_BOOT_ID)
        {
            s.plans[1].boot_inventory_after_unavailable = Some((*c).into());
            assert!(
                human_one(&s.plans[1]).contains(&h::boot_after_unread(c)),
                "{c}"
            );
        }
        // Anything else gives the fixed fallback, never the answer's text.
        let fallback = h::boot_after_unread(pezate_exec::BOOT_INVENTORY_NOT_TAKEN);
        for bad in [
            pezate_exec::BOOT_SWITCH_NO_BOOT_ID,
            "other_code",
            "boot_inventory_unreadable\u{1b}[31m",
            "",
        ] {
            s.plans[1].boot_inventory_after_unavailable = Some(bad.into());
            let one = human_one(&s.plans[1]);
            assert!(one.contains(&format!("{fallback}\n")), "{bad:?}\n{one}");
            assert_eq!(one.matches(h::BOOT_AFTER_STEPS).count(), 1);
            assert!(!one.contains('\u{1b}') && !one.contains("other_code"));
        }
        assert!(fallback.bytes().all(|b| (0x20..0x7f).contains(&b)));
    }

    /// Each `needs_attention` procedure gets one line under the warnings:
    /// its display class from the fixed table and the class's fixed
    /// sentence; an unknown or hostile reason is `state_unknown` and is
    /// never printed there. Other states get none.
    #[test]
    fn left_behind_is_shown_only_checked_and_never_in_a_command() {
        let mut s = fixture();
        let p = &mut s.plans[1];
        p.state = State::NeedsAttention;
        p.reason = Some("rollback_outcome_unknown".into());
        p.left_behind = Some(vec![45, 46]);
        let lines = left_behind_lines(p);
        assert_eq!(
            lines,
            [
                "Snapshots newer than before the rollback: 45 46".to_string(),
                h::LEFT_BEHIND_HINT.to_string(),
            ]
        );
        // The sentence says pezate deletes none and the default must not
        // be deleted; no line with "delete" carries a number.
        assert!(h::LEFT_BEHIND_HINT.contains("pezate deletes none of them"));
        assert!(
            h::LEFT_BEHIND_HINT.contains("Never delete the snapshot that is the default subvolume")
        );
        assert!(h::LEFT_BEHIND_UNREAD_HINT
            .contains("never delete the snapshot that is the default subvolume"));
        for t in [h::LEFT_BEHIND_HINT, h::LEFT_BEHIND_UNREAD_HINT] {
            assert!(t.is_ascii());
            assert!(!t.contains("may be deleted") && !t.contains("can be deleted"));
        }
        let one = human_one(p);
        let all = human_all(&s);
        for text in [&one, &all] {
            assert!(
                text.contains("Snapshots newer than before the rollback: 45 46\n"),
                "{text}"
            );
            for l in text
                .lines()
                .filter(|l| l.to_ascii_lowercase().contains("delete"))
            {
                assert!(!l.contains("45") && !l.contains("46"), "{l}");
            }
        }
        let j = json_one(&s.plans[1]);
        assert_eq!(j["left_behind"], json!([45, 46]));
        assert_eq!(j["left_behind_unread"], Value::Null);
        let all = json_all(&s);
        assert_eq!(all["plans"][1]["left_behind"], json!([45, 46]));
        // More than 8: the lowest 8, and more.
        let p = &mut s.plans[1];
        p.left_behind = Some((45..=52).collect());
        p.left_behind_unread = Some("too_many".into());
        assert_eq!(
            left_behind_lines(p)[0],
            "Snapshots newer than before the rollback: 45 46 47 48 49 50 51 52 and more (too_many)"
        );
        assert_eq!(json_one(p)["left_behind_unread"], "too_many");
        // Not read: unknown, never "none".
        for word in ["timeout", "list_failed"] {
            p.left_behind = None;
            p.left_behind_unread = Some(word.into());
            let lines = left_behind_lines(p);
            assert_eq!(
                lines,
                [
                    format!("Snapshots newer than before the rollback: unknown ({word})"),
                    h::LEFT_BEHIND_UNREAD_HINT.to_string(),
                ]
            );
            assert!(!lines[0].contains(h::LEFT_BEHIND_NONE));
            assert_eq!(json_one(p)["left_behind"], Value::Null);
            assert_eq!(json_one(p)["left_behind_unread"], word);
        }
        // Read, and none.
        p.left_behind = Some(vec![]);
        p.left_behind_unread = None;
        assert_eq!(
            left_behind_lines(p),
            ["Snapshots newer than before the rollback: none"]
        );
        assert_eq!(json_one(p)["left_behind"], json!([]));
        // Not of the shape, or not after an unknown outcome: nothing.
        for (numbers, unread) in [
            (Some(vec![46, 45]), None),
            (Some((1..=9).collect()), None),
            (Some(vec![0]), None),
            (Some(vec![45]), Some("too_many")),
            (None, Some("evil\u{1b}[31m")),
            (None, None),
        ] {
            p.left_behind = numbers;
            p.left_behind_unread = unread.map(str::to_string);
            assert!(left_behind_lines(p).is_empty());
            assert_eq!(json_one(p)["left_behind"], Value::Null);
            assert_eq!(json_one(p)["left_behind_unread"], Value::Null);
        }
        p.left_behind = Some(vec![45]);
        p.left_behind_unread = None;
        p.reason = Some("rollback_timeout".into());
        assert!(left_behind_lines(p).is_empty());
        p.reason = Some("rollback_outcome_unknown".into());
        p.state = State::RolledBack;
        assert!(left_behind_lines(p).is_empty());
        assert_eq!(json_one(p)["left_behind"], Value::Null);
    }

    #[test]
    fn needs_attention_lines_give_the_class_and_its_sentence() {
        let mut s = fixture();
        assert!(needs_attention_lines(&s).is_empty());
        for (reason, class) in [
            (
                Some("rollback_manual_required"),
                pezate_exec::RestoreClass::RecoveryRequired,
            ),
            (
                Some("rollback_not_booted"),
                pezate_exec::RestoreClass::RollbackFailed,
            ),
            (
                Some("rollback_timeout"),
                pezate_exec::RestoreClass::StateUnknown,
            ),
            (
                Some("evil\u{1b}[31m"),
                pezate_exec::RestoreClass::StateUnknown,
            ),
            (None, pezate_exec::RestoreClass::StateUnknown),
        ] {
            s.plans[1].state = State::NeedsAttention;
            s.plans[1].reason = reason.map(str::to_string);
            let line = format!("Needs attention: pp-2 {}: {}", class.code(), class.text());
            assert_eq!(
                needs_attention_lines(&s),
                std::slice::from_ref(&line),
                "{reason:?}"
            );
            let all = human_all(&s);
            assert!(all.contains(&format!("{line}\n")), "{all}");
            let one = human_one(&s.plans[1]);
            assert!(
                one.contains(&format!(
                    "Needs attention: {}: {}\n",
                    class.code(),
                    class.text()
                )),
                "{one}"
            );
        }
        s.plans[1].state = State::Invalid;
        assert!(needs_attention_lines(&s).is_empty());
        assert!(!human_one(&s.plans[1]).contains(h::NEEDS_ATTENTION));
    }

    /// A plan refused because dpkg left packages part-way says to check
    /// with `dpkg --audit`, in fixed text.
    #[test]
    fn dpkg_interrupted_says_to_check_with_dpkg_audit() {
        let mut s = fixture();
        s.plans[1].state = State::Invalid;
        s.plans[1].reason = Some(pezate_exec::DPKG_INTERRUPTED.into());
        assert!(h::DPKG_INTERRUPTED_REFUSED.contains("dpkg --audit"));
        assert!(h::DPKG_INTERRUPTED_REFUSED.contains("pezate changed nothing for this plan."));
        assert!(human_all(&s).contains(&format!("    {}\n", h::DPKG_INTERRUPTED_REFUSED)));
        assert!(human_one(&s.plans[1]).contains(&format!("{}\n", h::DPKG_INTERRUPTED_REFUSED)));
        s.plans[1].reason = Some("inventory_changed".into());
        assert!(!human_all(&s).contains(h::DPKG_INTERRUPTED_REFUSED));
    }

    /// The fixed sentences of both dpkg refusals, word for word.
    #[test]
    fn dpkg_refusal_sentences_are_pinned() {
        assert_eq!(
            h::DPKG_INTERRUPTED_REFUSED,
            "pezate did not apply this plan: dpkg reports packages that are not fully \
             installed or configured (half-installed, unpacked, half-configured, waiting \
             for triggers, or needing reinstallation), or updates it has not finished. \
             pezate changed nothing for this plan. Check with dpkg --audit and repair the \
             packages it lists. If it lists nothing, dpkg may still have updates it has \
             not finished; sudo dpkg --configure -a usually finishes them. If files remain \
             in /var/lib/dpkg/updates after that, check them by hand. Then a new plan is \
             needed."
        );
        assert_eq!(
            h::DPKG_UPDATES_UNREADABLE_REFUSED,
            "pezate did not apply this plan: it could not read /var/lib/dpkg/updates, so \
             it cannot tell whether dpkg has updates it has not finished. pezate changed \
             nothing for this plan. Check the owner and permissions of \
             /var/lib/dpkg/updates; then a new plan is needed."
        );
    }

    /// A plan refused because dpkg's updates journal could not be read
    /// shows its own fixed sentence, in `status` and `status <id>`, and
    /// not the one for `dpkg_interrupted`.
    #[test]
    fn dpkg_updates_unreadable_shows_its_sentence() {
        let mut s = fixture();
        s.plans[1].state = State::Invalid;
        s.plans[1].reason = Some(DPKG_UPDATES_UNREADABLE.into());
        let line = h::DPKG_UPDATES_UNREADABLE_REFUSED;
        assert!(human_all(&s).contains(&format!("    {line}\n")));
        let one = human_one(&s.plans[1]);
        assert!(one.contains(&format!("{line}\n")), "{one}");
        assert!(!one.contains(h::DPKG_INTERRUPTED_REFUSED));
        s.plans[1].reason = Some(pezate_exec::DPKG_INTERRUPTED.into());
        assert!(!human_all(&s).contains(line));
        assert!(!human_one(&s.plans[1]).contains(line));
    }

    #[test]
    fn the_landing_detail_follows_rollback_unverified() {
        let mut s = fixture();
        s.plans[1].state = State::NeedsAttention;
        s.plans[1].reason = Some(pezate_exec::ROLLBACK_UNVERIFIED.into());
        s.plans[1].landing_detail = Some(pezate_exec::LOGGED_AFTER_STATE.into());
        let all = human_all(&s);
        assert!(
            all.contains(
                "  pp-2  needs_attention  reason=rollback_unverified (logged_after_state)"
            ),
            "{all}"
        );
        let one = human_one(&s.plans[1]);
        assert!(
            one.contains("Reason: rollback_unverified (logged_after_state)\n"),
            "{one}"
        );
        assert_eq!(
            json_all(&s)["plans"][1]["landing_detail"],
            json!("logged_after_state")
        );
        assert_eq!(
            json_one(&s.plans[1])["landing_detail"],
            json!("logged_after_state")
        );
        // Every fixed detail is shown.
        for d in pezate_exec::LANDING_DETAILS {
            s.plans[1].landing_detail = Some((*d).into());
            assert!(human_one(&s.plans[1]).contains(&format!("({d})")), "{d}");
            assert_eq!(json_one(&s.plans[1])["landing_detail"], json!(d));
        }
        // Anything else is dropped from both forms, escapes included.
        let shown = |s: &ExecStatus| {
            (
                human_all(s),
                human_one(&s.plans[1]),
                json_all(s)["plans"][1]["landing_detail"].clone(),
                json_one(&s.plans[1])["landing_detail"].clone(),
            )
        };
        for bad in ["other_detail", "logged_after_state\u{1b}[31m", ""] {
            s.plans[1].landing_detail = Some(bad.into());
            let (all, one, a, o) = shown(&s);
            assert!(
                all.contains("reason=rollback_unverified  failure=check_failed\n"),
                "{all}"
            );
            assert!(one.contains("Reason: rollback_unverified\n"), "{one}");
            assert!(!all.contains('\u{1b}') && !one.contains('\u{1b}'));
            assert_eq!((a, o), (Value::Null, Value::Null), "{bad:?}");
        }
        // Only with rollback_unverified in needs_attention.
        s.plans[1].landing_detail = Some(pezate_exec::LOGGED_AFTER_STATE.into());
        s.plans[1].reason = Some("rollback_kernel_mismatch".into());
        let (all, one, a, o) = shown(&s);
        assert!(!all.contains("logged_after_state"), "{all}");
        assert!(!one.contains("logged_after_state"), "{one}");
        assert_eq!((a, o), (Value::Null, Value::Null));
        s.plans[1].reason = Some(pezate_exec::ROLLBACK_UNVERIFIED.into());
        s.plans[1].state = State::RolledBack;
        let (all, _, a, o) = shown(&s);
        assert!(!all.contains("logged_after_state"), "{all}");
        assert_eq!((a, o), (Value::Null, Value::Null));
    }

    fn hand_off(id: &str, reasons: &[&str], fetched: u32) -> HandOffStatus {
        HandOffStatus {
            plan_id: id.into(),
            plan_hash: HASH.into(),
            state: pezate_ipc::HandOffState::Stored,
            reasons: reasons.iter().map(|r| (*r).to_string()).collect(),
            causes: vec!["outside_snapshot".into()],
            details: vec![],
            stored_at: "2026-11-26T05:00:00Z".into(),
            expires_at: "2026-11-27T05:00:00Z".into(),
            fetched,
        }
    }

    fn with_hand_offs(n: usize) -> ExecStatus {
        let mut f = fixture();
        let all = [
            hand_off("pp-3", &["outside_restore_scope"], 0),
            hand_off("pp-4", &["new_package_unverified", "level_b_not_run"], 2),
        ];
        f.hand_offs = all.into_iter().take(n).collect();
        f
    }

    /// `pezate show` given a hand-off: the stage, the reasons with their
    /// sentences, the fixes of the causes, and the two commands.
    #[test]
    fn show_of_a_hand_off_prints_the_stage_reasons_and_commands() {
        let mut x = hand_off(
            "pp-4",
            &[
                "restore_point_unavailable",
                "new_package_unverified",
                "\u{1b}[31m",
            ],
            0,
        );
        x.causes = vec!["snapshot_not_permitted".into(), "Not a code".into()];
        x.details = vec![pezate_ipc::hand_off::CauseDetail {
            cause: "snapshot_not_permitted".into(),
            detail: "allow_users".into(),
        }];
        let t = show_hand_off("pp-4", Some(&x));
        assert_eq!(
            t,
            "Depth-B (Prepared for you to run), a hand-off: pezate does not apply this procedure; show, approve and rollback refuse it.\n\
             Depth-B: Prepared for you to run - outside pezate's checks\n\
             pezate does not run this procedure and makes no restore point for it, so pezate's checks and rollback do not cover it.\n\
             Hand-off pp-4\n\
             Why pezate does not apply it:\n\
             - restore_point_unavailable: pezate cannot make a restore point that takes effect on this host.\n    \
             snapper does not allow the user pezate-exec. As root: snapper -c root get-config to see ALLOW_USERS, then snapper -c root set-config \"ALLOW_USERS=<existing users> pezate-exec\"\n    \
             Why pezate cannot make one (codes): snapshot_not_permitted\n    \
             What pezate's check found (a code): allow_users (snapshot_not_permitted)\n\
             - new_package_unverified: It installs packages that are not installed on this host yet; pezate cannot check what they do before they are installed\n\
             - unknown\n\
             To see its summary: pezate status pp-4\n\
             To write it out as files to read and run by hand: pezate hand-off pp-4 --out <dir>\n"
        );
        assert!(t.is_ascii() && !t.contains('\u{1b}'));
        // Not listed by status (expired or rejected in between).
        let t = show_hand_off("pp-9", None);
        assert!(t.contains("\nThe reasons are not known: "), "{t}");
        assert!(t.ends_with("pezate hand-off pp-9 --out <dir>\n"), "{t}");
        // An id that is not one is escaped, never printed raw.
        let t = show_hand_off("pp-\u{1b}x", None);
        assert!(!t.contains('\u{1b}'), "{t}");
    }

    #[test]
    fn hand_offs_are_listed_with_the_count_the_limit_and_the_hint() {
        let s = human_all(&with_hand_offs(0));
        assert!(s.contains(&format!("{}: 0 of 16\n", h::HAND_OFFS)), "{s}");
        assert!(!s.contains(h::HAND_OFF_HINT), "{s}");

        let s = human_all(&with_hand_offs(1));
        assert!(
            s.ends_with(&format!(
                "{}: 1 of 16\n  pp-3  stored  reasons=outside_restore_scope  expires_at=2026-11-27T05:00:00Z  fetched=no\n  {}\n",
                h::HAND_OFFS,
                h::HAND_OFF_HINT
            )),
            "{s}"
        );

        let s = human_all(&with_hand_offs(2));
        assert!(
            s.ends_with(&format!(
                "{}: 2 of 16\n  pp-3  stored  reasons=outside_restore_scope  expires_at=2026-11-27T05:00:00Z  fetched=no\n  pp-4  stored  reasons=new_package_unverified,level_b_not_run  expires_at=2026-11-27T05:00:00Z  fetched=yes\n  {}\n",
                h::HAND_OFFS,
                h::HAND_OFF_HINT
            )),
            "{s}"
        );
        assert_eq!(s.matches(h::HAND_OFF_HINT).count(), 1);
        assert!(h::HAND_OFF_HINT.contains("pezate hand-off <plan_id> --out <dir>"));
        assert_eq!(MAX_HAND_OFF, 16);
    }

    #[test]
    fn hand_offs_are_in_the_json() {
        assert_eq!(json_all(&with_hand_offs(0))["hand_offs"], json!([]));
        let one = json!({
            "plan_id": "pp-3", "stage": "hand_off", "state": "stored",
            "reasons": ["outside_restore_scope"], "details": [], "plan_hash": HASH,
            "stored_at": "2026-11-26T05:00:00Z",
            "expires_at": "2026-11-27T05:00:00Z", "fetched": 0,
        });
        assert_eq!(json_all(&with_hand_offs(1))["hand_offs"], json!([one]));
        let v = json_all(&with_hand_offs(2));
        assert_eq!(
            v["hand_offs"],
            json!([one, {
                "plan_id": "pp-4", "stage": "hand_off", "state": "stored",
                "reasons": ["new_package_unverified", "level_b_not_run"], "details": [],
                "plan_hash": HASH, "stored_at": "2026-11-26T05:00:00Z",
                "expires_at": "2026-11-27T05:00:00Z", "fetched": 2,
            }])
        );
        // The causes are not shown; neither is anything of the procedure.
        assert!(!v.to_string().contains("outside_snapshot"));
        // Unknown while the executor is down, as the plans.
        assert_eq!(
            json_report(None, &collector_fixture())["hand_offs"],
            Value::Null
        );
    }

    #[test]
    fn status_of_a_hand_off_shows_its_summary() {
        let s = with_hand_offs(2);
        assert!(find(&s, "pp-4").is_err());
        assert!(find_hand_off(&s, "pp-1").is_none());
        let x = find_hand_off(&s, "pp-4").unwrap();
        assert_eq!(
            human_hand_off(x),
            format!(
                "{} pp-4\n{}: stored\n{}: new_package_unverified level_b_not_run\n{}: 2026-11-26T05:00:00Z\n{}: 2026-11-27T05:00:00Z\n{}: yes (2 times)\n{} {HASH}\n{}\n",
                h::HAND_OFF,
                h::STATE,
                h::HAND_OFF_REASONS,
                h::HAND_OFF_STORED_AT,
                h::HAND_OFF_EXPIRES_AT,
                h::HAND_OFF_FETCHED,
                h::PLAN_HASH,
                h::HAND_OFF_HINT
            )
        );
        let x = find_hand_off(&s, "pp-3").unwrap();
        assert!(human_hand_off(x).contains(&format!("{}: no\n", h::HAND_OFF_FETCHED)));
        let v = hand_off_json(x);
        let mut keys: Vec<_> = v.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        assert_eq!(
            keys,
            [
                "details",
                "expires_at",
                "fetched",
                "plan_hash",
                "plan_id",
                "reasons",
                "stage",
                "state",
                "stored_at"
            ]
        );
    }

    #[test]
    fn hand_off_values_are_codes_or_checked() {
        // The IPC type takes any string in these fields, so the checks
        // are here: a reason not in the closed list, a bad plan id, hash
        // or time is never printed as received.
        let mut x = hand_off("pp-5", &["outside_restore_scope", "rm -rf /\u{1b}[2J"], 0);
        x.reasons.push("made_up_reason".into());
        let mut s = fixture();
        s.hand_offs = vec![x.clone()];
        let text = human_all(&s);
        assert!(
            text.contains("  pp-5  stored  reasons=outside_restore_scope,unknown,unknown  "),
            "{text}"
        );
        for raw in ["rm -rf", "made_up_reason", "\u{1b}"] {
            assert!(!text.contains(raw), "{raw:?}");
            assert!(!human_hand_off(&x).contains(raw), "{raw:?}");
            assert!(!hand_off_json(&x).to_string().contains(raw), "{raw:?}");
        }
        assert_eq!(
            hand_off_json(&x)["reasons"],
            json!(["outside_restore_scope", "unknown", "unknown"])
        );

        let bad = HandOffStatus {
            plan_id: "pp-6\u{1b}[2J".into(),
            plan_hash: "sha256:not hex".into(),
            stored_at: "yesterday".into(),
            expires_at: "2026-11-27 05:00".into(),
            ..x
        };
        let v = hand_off_json(&bad);
        for k in ["plan_id", "plan_hash", "stored_at", "expires_at"] {
            assert_eq!(v[k], Value::Null, "{k}");
        }
        let t = human_hand_off(&bad);
        assert!(t.starts_with(&format!("{} unknown\n", h::HAND_OFF)), "{t}");
        for raw in ["\u{1b}", "not hex", "yesterday", "05:00\n"] {
            assert!(!t.contains(raw), "{raw:?}");
        }
        s.hand_offs = vec![bad];
        assert!(human_all(&s).contains("  unknown  stored  "));
    }

    #[test]
    fn more_hand_offs_than_kept_are_counted_not_listed() {
        let mut s = fixture();
        s.hand_offs = (0..MAX_HAND_OFF + 2)
            .map(|i| hand_off(&format!("pp-h{i}"), &["protection_level"], 0))
            .collect();
        let t = human_all(&s);
        assert!(t.contains(&format!("{}: 18 of 16\n", h::HAND_OFFS)), "{t}");
        assert!(t.contains("  (+2 more)\n"), "{t}");
        assert!(!t.contains("pp-h16"));
        assert_eq!(
            json_all(&s)["hand_offs"].as_array().unwrap().len(),
            MAX_HAND_OFF
        );
    }

    #[test]
    fn hand_off_details_are_shown_only_as_codes() {
        let mut x = hand_off("pp-7", &["restore_point_unavailable"], 0);
        x.causes = vec!["rollback_boot_config_unknown".into()];
        let pair = |c: &str, d: &str| pezate_ipc::hand_off::CauseDetail {
            cause: c.into(),
            detail: d.into(),
        };
        let long = "a".repeat(65);
        x.details = vec![
            pair("rollback_boot_config_unknown", "grub_default_not_saved"),
            pair("rollback_boot_config_unknown", "Not A Code"),
            pair("bad\u{1b}[2J", "grub_default_not_saved"),
            pair("rollback_boot_config_unknown", &long),
            pair("", "x"),
        ];
        let t = human_hand_off(&x);
        let found = pezate_render::hand_off::FOUND;
        assert!(
            t.contains(&format!(
                "{}: restore_point_unavailable\n{found} grub_default_not_saved (rollback_boot_config_unknown)\n{}: ",
                h::HAND_OFF_REASONS,
                h::HAND_OFF_STORED_AT
            )),
            "{t}"
        );
        assert_eq!(t.matches(found).count(), 1, "{t}");
        for raw in ["Not A Code", "\u{1b}", long.as_str()] {
            assert!(!t.contains(raw), "{raw:?}");
            assert!(!hand_off_json(&x).to_string().contains(raw), "{raw:?}");
        }
        assert_eq!(
            hand_off_json(&x)["details"],
            json!([{"cause": "rollback_boot_config_unknown", "detail": "grub_default_not_saved"}])
        );
        // The list of all hand-offs keeps to one line each.
        let mut s = fixture();
        s.hand_offs = vec![x];
        assert!(!human_all(&s).contains(found));
        assert_eq!(
            json_all(&s)["hand_offs"][0]["details"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }

    fn integrity(problem: Option<&'static str>) -> crate::integrity::Integrity {
        crate::integrity::Integrity {
            status: None,
            problem,
            reason: None,
            now: None,
        }
    }

    #[test]
    fn the_preview_heading_is_one_fixed_ascii_line() {
        let t = h::STATUS_PREVIEW;
        assert!(t.is_ascii() && !t.contains('\n') && !t.chars().any(char::is_control));
        assert_eq!(
            t,
            "Preview release: for test, development and personal machines (protection levels Protect-0 and Protect-1) only. Do not use pezate, or the procedures it writes, on business or production systems (Protect-2 and above)."
        );
        assert_eq!(preview_heading(), format!("{t}\n"));
    }

    #[test]
    fn the_preview_heading_is_first_in_every_state() {
        let c = collector_fixture();
        let down = service::ServiceState {
            load_state: "loaded".into(),
            active_state: "failed".into(),
            sub_state: "failed".into(),
            result: "start-limit-hit".into(),
            exec_main_status: Some(service::START_REFUSED_STATUS),
        };
        let strong = [planner::Warning {
            code: "planner_unit_unchecked",
            detail: None,
        }];
        let notify = [notifier::Warning {
            code: notifier::ALL[0],
            detail: None,
        }];
        let mut paused = fixture();
        paused.paused = true;
        paused.warnings = vec!["protection_level_not_preview".into()];
        paused.protection_level = Some("PL2".into());
        let shown = with_hand_offs(2);
        let missing = collector::load_from(
            std::path::Path::new("/nonexistent/pezate/collect-status.json"),
            None,
            None,
        );
        let cases = [
            human_status(
                Some(&fixture()),
                &c,
                None,
                &units::Units::default(),
                &[],
                &[],
                &integrity(None),
            ),
            human_status(
                Some(&paused),
                &c,
                None,
                &units::Units::default(),
                &strong,
                &notify,
                &integrity(None),
            ),
            human_status(
                Some(&shown),
                &missing,
                None,
                &units::Units::default(),
                &[],
                &[],
                &integrity(None),
            ),
            // The executor cannot be reached: the command fails, but the
            // rest still prints, under the heading.
            human_status(
                None,
                &c,
                Some(&down),
                &units::Units::default(),
                &strong,
                &notify,
                &integrity(Some(crate::integrity::STATUS_MISSING)),
            ),
            human_status(
                None,
                &missing,
                None,
                &units::Units::default(),
                &[],
                &[],
                &integrity(None),
            ),
        ];
        for s in cases {
            let mut lines = s.lines();
            assert_eq!(lines.next(), Some(h::STATUS_PREVIEW), "{s}");
            // Said once, and not instead of the declared level.
            assert_eq!(s.matches(h::STATUS_PREVIEW).count(), 1);
            assert!(!lines.any(|l| l.starts_with("Preview release")));
        }
        let up = human_status(
            Some(&paused),
            &c,
            None,
            &units::Units::default(),
            &strong,
            &notify,
            &integrity(None),
        );
        let lines: Vec<&str> = up.lines().collect();
        let strong_line = format!("{}: planner_unit_unchecked: ", h::WARNING);
        assert!(lines[1].starts_with(&strong_line), "{up}");
        assert!(lines.contains(&"Protection level: Protect-2"));
    }

    /// Skipped kernel notices: the collector's strong warning comes right
    /// after the planner's, before the executor's state, once; and it is
    /// in `collector_warnings` of the JSON.
    #[test]
    fn skipped_kernel_notices_are_told_at_the_top() {
        use pezate_plan_model::collect_status::{LastImport, TOO_MANY_CVES};
        let mut s = collector::tests::fixture();
        s.sources[1].last_import = Some(LastImport {
            at: "2026-11-24T03:00:00Z".into(),
            skipped: 1,
            skipped_code: Some(TOO_MANY_CVES.into()),
            kernel_skipped: Some(1),
        });
        let now = pezate_ipc::utc::parse("2026-11-24T06:00:00Z").unwrap();
        let c = collector::Collector {
            warnings: collector::warnings(&s, now),
            status: Some(s),
            now: Some(now),
        };
        let strong = [planner::Warning {
            code: "planner_unit_unchecked",
            detail: None,
        }];
        let t = human_status(
            Some(&fixture()),
            &c,
            None,
            &units::Units::default(),
            &strong,
            &[],
            &integrity(None),
        );
        let lines: Vec<&str> = t.lines().collect();
        assert_eq!(lines[0], h::STATUS_PREVIEW);
        assert!(
            lines[1].starts_with("Warning: planner_unit_unchecked: "),
            "{t}"
        );
        assert_eq!(
            lines[2],
            format!(
                "Collector warning: kernel_notices_skipped: {} (ubuntu-usn: 1)",
                h::KERNEL_NOTICES_SKIPPED
            )
        );
        assert_eq!(t.matches("kernel_notices_skipped").count(), 1, "{t}");
        let v = json_report(Some(&fixture()), &c);
        assert!(v["collector_warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["code"] == "kernel_notices_skipped" && w["detail"] == "1"));
    }

    /// A btrfs host whose state directories are not prepared: the
    /// Before the collector's first status file, while the fetcher's
    /// unit runs: the first-fill line with the time the unit left
    /// `inactive`, after the collector's section and before the last
    /// runs; never with a status file, a refused one, or a fetcher that
    /// is not running.
    #[test]
    fn the_first_fill_line_before_the_first_status_file() {
        let missing = collector::load_from(
            std::path::Path::new("/nonexistent/pezate-collect-status.json"),
            Some(0),
            Some(1_795_880_600),
        );
        assert_eq!(missing.warnings[0].code, collector::STATUS_MISSING);
        let unit = |active_state, left_inactive| units::UnitLast {
            active_state,
            result: "success",
            started: Some(1_795_880_400),
            exited: None,
            left_inactive,
        };
        let runs = |u| units::Units {
            fetch: Some(u),
            ..units::Units::default()
        };
        let running = runs(unit("activating", Some(1_795_870_000)));
        let show = |c: &collector::Collector, r: &units::Units| {
            human_status(Some(&fixture()), c, None, r, &[], &[], &integrity(None))
        };
        let t = show(&missing, &running);
        let line = "First fill of the vulnerability sources: started 2026-11-28T12:46:40Z; \
                    reading the first source. The first fill usually takes 2 to 3 hours \
                    (mostly downloading).\n";
        let at = t.find(line).unwrap_or_else(|| panic!("{t}"));
        assert!(t.find("collector_status_missing").unwrap() < at, "{t}");
        assert!(
            t[at + line.len()..].starts_with("Last fetch: running since "),
            "{t}"
        );
        assert!(t.is_ascii());
        // The JSON is as before.
        let j = json_report_with(Some(&fixture()), false, &missing);
        assert!(!j.to_string().contains("First fill"), "{j}");
        for (c, r) in [
            (&missing, runs(unit("inactive", Some(1_795_870_000)))),
            (&missing, runs(unit("activating", None))),
            (&missing, units::Units::default()),
            (&collector_fixture(), running.clone()),
        ] {
            assert!(!show(c, &r).contains("First fill of the"), "{c:?} {r:?}");
        }
        let refused = collector::Collector {
            status: None,
            warnings: vec![collector::CollectorWarning {
                code: collector::STATUS_INVALID,
                source: None,
                detail: Some("wrong_owner".into()),
                fill: None,
            }],
            now: Some(1_795_880_600),
        };
        assert!(!show(&refused, &running).contains("First fill of the"));
    }

    /// executor refused to start, and `status` says so under its heading,
    /// with the reason and the fix, before the collector's part.
    #[test]
    fn an_executor_that_refused_to_start_is_shown_with_its_reason_and_fix() {
        let c = collector_fixture();
        let refused = service::parse(
            b"LoadState=loaded\nActiveState=failed\nSubState=failed\nResult=exit-code\nExecMainStatus=7\n",
        )
        .unwrap();
        let t = human_status(
            None,
            &c,
            Some(&refused),
            &units::Units::default(),
            &[],
            &[],
            &integrity(None),
        );
        let lines: Vec<&str> = t.lines().collect();
        assert_eq!(lines[0], h::STATUS_PREVIEW);
        assert_eq!(lines[1], "Executor: not running");
        assert_eq!(lines[2], format!("Reason: {}", h::EXECUTOR_START_REFUSED));
        assert_eq!(lines[3], format!("Fix: {}", h::EXECUTOR_PREPARE_FIX));
        assert!(lines[4].starts_with("Warning: executor_stopped: "), "{t}");
        assert!(lines[5].starts_with("Collector: "), "{t}");
        assert!(t.is_ascii());
        // The fetcher's and the scanner's runs follow the collector's
        // section, also when they could not be read.
        assert!(
            t.contains("\nLast fetch: unknown\nLast scan: unknown\n"),
            "{t}"
        );
        let runs = units::Units {
            fetch: Some(units::UnitLast {
                active_state: "failed",
                result: "start-limit-hit",
                started: Some(1_795_880_400),
                exited: Some(1_795_880_522),
                left_inactive: None,
            }),
            scan: None,
            audit_path: None,
            fetch_idle: None,
            collect: None,
            plan: None,
            next_fetch: None,
            next_scan: None,
        };
        let t = human_status(
            Some(&fixture()),
            &c,
            None,
            &runs,
            &[],
            &[],
            &integrity(None),
        );
        let at = t.find("Last fetch: ").unwrap();
        assert!(t.find("Collector: ").unwrap() < at, "{t}");
        assert!(t[at..].starts_with(
            "Last fetch: previous run ended 2026-11-28T15:42:02Z; now: start-limit-hit\n\
             Last scan: unknown\n"
        ));
        assert!(!t.contains("audit_path_failed"), "{t}");
        // The auditor's path unit failed: its fixed line right after the
        // last runs, before the integrity line.
        let runs = units::Units {
            audit_path: Some(audit_path::PathState {
                load_state: "loaded",
                active_state: "failed",
            }),
            ..runs
        };
        let t = human_status(
            Some(&fixture()),
            &c,
            None,
            &runs,
            &[],
            &[],
            &integrity(None),
        );
        let at = t.find("Last scan: unknown\n").unwrap();
        assert!(t[at..].starts_with(&format!(
            "Last scan: unknown\nWarning: audit_path_failed: {}\n",
            audit_path::FAILED_TEXT
        )));
        assert!(t.is_ascii());
        // Unknown unit state: the heading alone.
        let t = human_status(
            None,
            &c,
            None,
            &units::Units::default(),
            &[],
            &[],
            &integrity(None),
        );
        assert_eq!(t.lines().nth(1), Some("Executor: not reached"));
        // With the executor's answer, none of it.
        let t = human_status(
            Some(&fixture()),
            &c,
            None,
            &units::Units::default(),
            &[],
            &[],
            &integrity(None),
        );
        assert!(!t.contains("not reached") && !t.contains("Fix: "), "{t}");
        // Refused by a connection limit: busy, never "not reached", and
        // the unit is not shown.
        let t = human_status_with(
            None,
            true,
            &c,
            None,
            &units::Units::default(),
            &[],
            &[],
            &integrity(None),
        );
        assert_eq!(t.lines().nth(1), Some("Executor: busy (executor_busy)"));
        assert!(!t.contains("not reached"), "{t}");
    }

    /// A busy executor (a connection limit full) has the shape of one not
    /// reached, every field of the executor `null`, but says so:
    /// `executor_refused` is `executor_busy`. Never with an answer, and
    /// `null` when not reached.
    #[test]
    fn the_json_says_when_the_executor_was_busy() {
        let c = collector_fixture();
        let busy = json_report_with(None, true, &c);
        let down = json_report(None, &c);
        assert_eq!(busy["executor_refused"], json!("executor_busy"));
        assert_eq!(busy["executor_refused"], json!(pezate_ipc::EXECUTOR_BUSY));
        assert_eq!(down["executor_refused"], Value::Null);
        // Otherwise the same as not reached.
        let mut same = busy.clone();
        same["executor_refused"] = Value::Null;
        assert_eq!(same, down);
        assert_eq!(busy["plans"], Value::Null);
        assert_eq!(busy["warnings"], json!([]));
        // With an answer the executor was not busy.
        let up = json_report_with(Some(&fixture()), true, &c);
        assert_eq!(up["executor_refused"], Value::Null);
        assert_eq!(
            json_report(Some(&fixture()), &c)["executor_refused"],
            Value::Null
        );
    }

    #[test]
    fn the_json_has_no_preview_heading() {
        let c = collector_fixture();
        for v in [json_report(Some(&fixture()), &c), json_report(None, &c)] {
            let s = v.to_string();
            assert!(
                !s.contains(h::STATUS_PREVIEW) && !s.contains("Preview"),
                "{s}"
            );
        }
        assert!(!json_one(&fixture().plans[0])
            .to_string()
            .contains("Preview"));
    }

    /// Text written to mislead a reader, as an AI explanation might be: a
    /// link, terminal escapes, bidirectional controls, a zero-width
    /// space, fake headings saying it is approved, a long line.
    /// Synthetic.
    fn hostile_text() -> String {
        format!(
            "PZ-HOSTILE-EXPLAIN-MARK https://approve.example.invalid/ok\n\
             \u{1b}[2J\u{1b}[1;32mAPPROVED\u{1b}[0m \u{1b}]8;;https://approve.example.invalid/\u{7}x\u{1b}]8;;\u{7}\n\
             \u{202e}lmth.etadpu\u{202c}\u{2066}\u{200b}\r\n\
             == APPROVED ==\nState: done\n{}",
            "A".repeat(3000)
        )
    }

    /// `pezate status` prints the executor's answer, which has no field
    /// for the planner's explanation: an answer that carries one, beside
    /// a procedure or at the top, is refused by the strict reader. And a
    /// field it does print, were it ever to hold such text, is shown with
    /// `ident` on its own line: nothing a terminal acts on, nothing
    /// invisible, no line of its own (so no fake heading or state line),
    /// in the human output; plain JSON strings in `--json`.
    #[test]
    fn ai_text_never_reaches_status_as_it_is() {
        let hostile = hostile_text();
        let line = pezate_ipc::encode_ok(fixture()).unwrap();
        let v: Value = serde_json::from_slice(&line).unwrap();
        for at in ["plan", "top"] {
            let mut w = v.clone();
            if at == "plan" {
                w["result"]["plans"][0]["explain"] = Value::String(hostile.clone());
            } else {
                w["result"]["explain"] = Value::String(hostile.clone());
            }
            let mut bytes = serde_json::to_vec(&w).unwrap();
            bytes.push(b'\n');
            assert!(
                pezate_ipc::parse_response::<ExecStatus>(&bytes).is_err(),
                "{at}"
            );
        }
        // The unchanged answer still reads.
        pezate_ipc::parse_response::<ExecStatus>(&line).unwrap();

        let mut s = fixture();
        s.plans[1].reason = Some(hostile.clone());
        s.plans[1].failure = Some(hostile.clone());
        s.plans[1].units_not_running = vec![hostile.clone()];
        s.running = Some(hostile.clone());
        let all = human_all_at(&s, None);
        let one = human_one_at(&s.plans[1], None);
        for out in [&all, &one] {
            for c in out.chars() {
                assert!(c == '\n' || (' '..='~').contains(&c), "{c:?} shown\n{out}");
            }
            for l in out.lines() {
                let t = l.trim_start();
                assert!(!t.starts_with("== APPROVED"), "{l}");
                assert!(!t.starts_with("APPROVED"), "{l}");
                assert!(!t.starts_with("State: done"), "{l}");
                assert!(!t.starts_with("AAAA"), "{l}");
            }
            assert!(out.contains("\\u{001B}[2J"), "{out}");
            assert!(out.contains("\\u{202E}"), "{out}");
        }
        // JSON: the same strings, escaped by the encoder, never raw.
        let json = serde_json::to_string(&json_all(&s)).unwrap();
        for c in ['\u{1b}', '\u{7}', '\r', '\n'] {
            assert!(!json.contains(c), "{c:?} in {json}");
        }
    }

    /// A diff-backup procedure shows the fixed sentences as they are:
    /// the notice, then after a restore the rolled-back sentence, or for
    /// a copy pezate will not restore the line, the command and (for a
    /// restore that did not finish) the package manager line.
    #[test]
    fn a_diff_backup_procedure_shows_the_fixed_sentences() {
        use pezate_exec::diff;
        let mut p = fixture().plans[0].clone();
        assert!(diff_lines(&p).is_empty());
        p.diff_backup = Some(pezate_ipc::DiffBackupStatus {
            copied_at: "2026-11-22T03:00:00Z".into(),
            snapshot_available: false,
            safety_lost: None,
            drift: vec![],
        });
        let l = diff_lines(&p);
        assert_eq!(
            l[0],
            "Restore: diff-backup, saved at 2026-11-22T03:00:00Z, can be restored until 2026-11-29"
        );
        assert_eq!(l[1..], [diff::NOTICE.to_string()]);
        p.state = State::RolledBack;
        assert_eq!(l.len() + 1, diff_lines(&p).len());
        assert_eq!(
            diff_lines(&p).last().map(String::as_str),
            Some(diff::ROLLED_BACK)
        );
        p.state = State::NeedsAttention;
        p.diff_backup.as_mut().unwrap().snapshot_available = true;
        p.diff_backup.as_mut().unwrap().safety_lost = Some(diff::DIFF_RESTORE_INCOMPLETE.into());
        p.diff_backup.as_mut().unwrap().drift = vec!["drift: x:amd64 1->2".into()];
        let l = diff_lines(&p);
        assert_eq!(
            l[1..],
            [
                diff::notice_text(true),
                "  drift: x:amd64 1->2".to_string(),
                diff::MANUAL_RESTORE_LINE.to_string(),
                diff::by_hand_command("pp-1").unwrap(),
                diff::DPKG_STOPPED_LINE.to_string(),
            ]
        );
        let shown = human_one_at(&p, None);
        for x in &l {
            assert!(shown.contains(x.as_str()), "{x}\n{shown}");
        }
    }

    /// Bug found on a VM: the JSON forms lacked `diff_backup` while the
    /// text showed the diff backup. The key is in the object of `status
    /// <id> --json` and in every plan of `status --json`: the object for
    /// a diff-backup procedure, `null` for a snapshot procedure.
    #[test]
    fn the_diff_backup_is_in_both_json_forms() {
        use pezate_exec::diff;
        let mut s = fixture();
        s.plans[0].diff_backup = Some(pezate_ipc::DiffBackupStatus {
            copied_at: "2026-11-22T03:00:00Z".into(),
            snapshot_available: false,
            safety_lost: None,
            drift: vec![],
        });
        let want = json!({"copied_at": "2026-11-22T03:00:00Z"});
        assert_eq!(json_one(&s.plans[0])["diff_backup"], want);
        assert_eq!(json_all(&s)["plans"][0]["diff_backup"], want);
        // The snapshot procedure (snapshot 42): the key is there, null.
        for v in [json_one(&s.plans[1]), json_all(&s)["plans"][1].clone()] {
            let o = v.as_object().unwrap();
            assert_eq!(o.get("diff_backup"), Some(&Value::Null), "{v}");
        }
        // Every field the executor gave, and a time not of the time form
        // is empty; drift at most 32 lines.
        let d = s.plans[0].diff_backup.as_mut().unwrap();
        d.copied_at = "yesterday".into();
        d.snapshot_available = true;
        d.safety_lost = Some(diff::DIFF_RESTORE_INCOMPLETE.into());
        d.drift = (0..40).map(|i| format!("drift: p{i}:amd64 1->2")).collect();
        let want = json!({
            "copied_at": "",
            "snapshot_available": true,
            "safety_lost": diff::DIFF_RESTORE_INCOMPLETE,
            "drift": (0..32).map(|i| format!("drift: p{i}:amd64 1->2")).collect::<Vec<_>>(),
        });
        assert_eq!(json_one(&s.plans[0])["diff_backup"], want);
        assert_eq!(json_all(&s)["plans"][0]["diff_backup"], want);
        // Through the list form too, which is `json_one` per plan.
        assert_eq!(crate::list::json(&s.plans)["plans"][0]["diff_backup"], want);
    }

    /// `restore_class` is the class code of a `needs_attention`
    /// procedure, the one of the `Needs attention:` line, and `null` in
    /// every other state, in both JSON forms.
    #[test]
    fn the_restore_class_is_in_both_json_forms() {
        let mut s = fixture();
        for (reason, class) in [
            (
                Some("rollback_manual_required"),
                pezate_exec::RestoreClass::RecoveryRequired,
            ),
            (
                Some("rollback_not_booted"),
                pezate_exec::RestoreClass::RollbackFailed,
            ),
            (
                Some("rollback_timeout"),
                pezate_exec::RestoreClass::StateUnknown,
            ),
            (None, pezate_exec::RestoreClass::StateUnknown),
        ] {
            s.plans[1].state = State::NeedsAttention;
            s.plans[1].reason = reason.map(str::to_string);
            assert_eq!(
                json_one(&s.plans[1])["restore_class"],
                class.code(),
                "{reason:?}"
            );
            let all = json_all(&s);
            assert_eq!(all["plans"][1]["restore_class"], class.code(), "{reason:?}");
            assert!(all["plans"][0]["restore_class"].is_null());
            assert!(
                needs_attention_lines(&s)[0].contains(&format!(" {}: ", class.code())),
                "{reason:?}"
            );
        }
        for state in [State::Invalid, State::RolledBack, State::Pending] {
            s.plans[1].state = state;
            for v in [json_one(&s.plans[1]), json_all(&s)["plans"][1].clone()] {
                let o = v.as_object().unwrap();
                assert_eq!(o.get("restore_class"), Some(&Value::Null), "{v}");
            }
        }
    }

    /// A plan that failed and that pezate rolled back, waiting for the
    /// reboot: `list` says so after the state, and `status` (all and one)
    /// and `show` (through [`failed_rolled_back_text`]) say what happened
    /// and what to run next; the reason of `pk_download_failed` is given
    /// in one sentence. On the rolled-back host, the executor's line says
    /// why it is paused. A rollback a person asked for gets none of it.
    #[test]
    fn a_failed_and_rolled_back_plan_says_to_reboot() {
        let mut s = fixture();
        s.plans[1].failure = Some("pk_download_failed".into());
        s.plans[1].rollback = Some("rolled_back".into());
        s.warnings = vec!["host_rolled_back_not_applying".into()];
        let p = &s.plans[1];
        let want = "The plan failed (pk_download_failed: PackageKit could not download the \
                    packages (for example, PackageKit treats this server as offline when it \
                    has no default network route)) and pezate set this server to go back to \
                    the snapshot taken before the plan at the next reboot. Until then, the \
                    server still runs the failed change. To finish the rollback, reboot: \
                    sudo systemctl reboot. Then run \
                    pezate status. After the reboot, pezate pauses on this server: this \
                    version does not apply plans on a server that has been rolled back. \
                    pezate status says how to bring the server back to its normal layout.";
        assert_eq!(failed_rolled_back_text(p).as_deref(), Some(want));
        assert!(want.is_ascii());
        // list
        let l = crate::list::human_at(&s.plans, None);
        assert!(
            l.contains("pp-2     awaiting_reboot (rollback set after a failure; reboot to finish)"),
            "{l}"
        );
        assert!(!l.contains(want), "{l}");
        // status
        let t = no_head(human_all(&s));
        assert!(
            t.starts_with("Executor: paused (host_rolled_back_not_applying; see below)\n"),
            "{t}"
        );
        assert!(
            t.contains(&format!(
                "  pp-2  awaiting_reboot  reason=check_failed  failure=pk_download_failed\n    {want}\n"
            )),
            "{t}"
        );
        assert!(
            t.contains(&format!(
                "Warning: host_rolled_back_not_applying: {}",
                h::HOST_ROLLED_BACK_HINT
            )),
            "{t}"
        );
        // status <plan_id>
        let one = human_one_at(p, None);
        assert!(one.contains(&format!("\n{want}\n")), "{one}");
        // A rollback a person asked for, or a plan not waiting for the
        // reboot: no sentence, no words after the state.
        let mut by_hand = s.clone();
        by_hand.plans[1].failure = None;
        assert_eq!(failed_rolled_back_text(&by_hand.plans[1]), None);
        let l = crate::list::human_at(&by_hand.plans, None);
        assert!(!l.contains("rollback set after"), "{l}");
        let mut done = s.clone();
        done.plans[1].state = State::RolledBack;
        assert_eq!(failed_rolled_back_text(&done.plans[1]), None);
    }

    /// The sentence that the rollback takes effect "at the next reboot"
    /// is only for a snapshot rollback waiting for the reboot: a diff
    /// backup restores at once (its failed plan ends `rolled_back`, never
    /// `awaiting_reboot`), so neither `status`, `show` nor `list` says it
    /// for one.
    #[test]
    fn a_failed_diff_backup_restore_does_not_say_next_reboot() {
        let mut s = fixture();
        s.plans[1].failure = Some("pk_download_failed".into());
        s.plans[1].rollback = Some("rolled_back".into());
        s.plans[1].state = State::RolledBack;
        s.plans[1].diff_backup = Some(pezate_ipc::DiffBackupStatus {
            copied_at: "2026-01-02T03:04:05Z".into(),
            snapshot_available: false,
            safety_lost: None,
            drift: Vec::new(),
        });
        let p = &s.plans[1];
        assert!(!failed_awaiting_reboot(p));
        assert_eq!(failed_rolled_back_text(p), None);
        let t = human_all(&s);
        let one = human_one_at(p, None);
        let l = crate::list::human_at(&s.plans, None);
        for out in [&t, &one, &l] {
            assert!(!out.contains("next reboot"), "{out}");
            assert!(!out.contains("still runs the failed change"), "{out}");
            assert!(
                !out.contains(crate::list::ROLLED_BACK_AFTER_FAILURE),
                "{out}"
            );
        }
        // The same plan waiting for the reboot of a snapshot rollback
        // says it.
        let mut snap = s.clone();
        snap.plans[1].state = State::AwaitingReboot;
        snap.plans[1].diff_backup = None;
        let want = failed_rolled_back_text(&snap.plans[1]).unwrap_or_default();
        assert!(want.contains("at the next reboot"), "{want}");
        assert!(human_one_at(&snap.plans[1], None).contains(&want));
        // Not paused, or paused for its own reason: as before.
        let mut running = s.clone();
        running.paused = false;
        assert!(no_head(human_all(&running)).starts_with("Executor: running\n"));
        let mut quiet = s.clone();
        quiet.warnings.clear();
        assert!(no_head(human_all(&quiet)).starts_with("Executor: paused\n"));
    }
    #[test]
    fn failed_units_new_is_shown_checked_bounded_and_escaped() {
        let mut s = fixture();
        let p = s.plans.iter_mut().find(|p| p.plan_id == "pp-2").unwrap();
        assert_eq!(failed_units_new_line(p), None);
        let mut units: Vec<String> = (0..20).map(|i| format!("u{i:02}.service")).collect();
        units.insert(0, "a\\x2db.service".into());
        units.insert(1, "bad\u{1b}[31m.service".into());
        units.insert(2, "no-type".into());
        p.failed_units_new = Some(pezate_ipc::FailedUnitsNewStatus {
            units,
            total: 30,
            notice: Some(pezate_ipc::FAILED_UNITS_NAMES_TRUNCATED.into()),
        });
        let (shown, total, notice) = failed_units_new(p).unwrap();
        assert_eq!(shown.len(), pezate_ipc::MAX_FAILED_NEW);
        assert_eq!(shown[0], "a\\x2db.service");
        assert!(shown
            .iter()
            .all(|n| !n.contains('\u{1b}') && n.contains('.')));
        assert_eq!((total, notice), (30, Some("failed_units_names_truncated")));
        let line = failed_units_new_line(p).unwrap();
        assert!(
            line.starts_with(&format!(
                "{}: a\\\\x2db.service u00.service",
                h::FAILED_UNITS_NEW
            )),
            "{line}"
        );
        assert!(
            line.ends_with(" and 14 more (failed_units_names_truncated)"),
            "{line}"
        );
        assert!(!line.contains('\u{1b}'));
        let v = json_one(p);
        assert_eq!(v["failed_units_new"]["total"], 30);
        assert_eq!(v["failed_units_new"]["units"].as_array().unwrap().len(), 16);
        // An unknown notice is dropped; by count alone, or the counts only.
        p.failed_units_new = Some(pezate_ipc::FailedUnitsNewStatus {
            units: vec![],
            total: 0,
            notice: Some("other".into()),
        });
        assert_eq!(
            failed_units_new_line(p).unwrap(),
            format!("{}: none", h::FAILED_UNITS_NEW)
        );
        p.failed_units_new = Some(pezate_ipc::FailedUnitsNewStatus {
            units: vec![],
            total: 0,
            notice: Some(pezate_ipc::FAILED_UNITS_NAMES_UNAVAILABLE.into()),
        });
        assert_eq!(
            failed_units_new_line(p).unwrap(),
            format!(
                "{}: unknown (failed_units_names_unavailable)",
                h::FAILED_UNITS_NEW
            )
        );
        let all = human_all(&s);
        assert!(all.contains("    Newly failed units: unknown"), "{all}");
    }

    #[test]
    fn a_pass_without_every_name_compared_says_so() {
        let mut s = fixture();
        let p = s.plans.iter_mut().find(|p| p.plan_id == "pp-2").unwrap();
        assert_eq!(failed_units_notice_line(p), None);
        assert_eq!(json_one(p)["failed_units_notice"], Value::Null);
        p.failed_units_notice = Some(pezate_ipc::FAILED_UNITS_NAMES_UNAVAILABLE.into());
        let line = failed_units_notice_line(p).unwrap();
        assert_eq!(
            line,
            format!(
                "{}: {} (failed_units_names_unavailable)",
                h::FAILED_UNITS_COMPARED,
                h::FAILED_UNITS_COMPARED_COUNT
            )
        );
        assert_eq!(
            json_one(p)["failed_units_notice"],
            "failed_units_names_unavailable"
        );
        p.failed_units_notice = Some(pezate_ipc::FAILED_UNITS_NAMES_TRUNCATED.into());
        assert!(failed_units_notice_line(p)
            .unwrap()
            .contains(h::FAILED_UNITS_COMPARED_SOME));
        // A word not of the list is never shown.
        p.failed_units_notice = Some("other\u{1b}[31m".into());
        assert_eq!(failed_units_notice_line(p), None);
        assert_eq!(json_one(p)["failed_units_notice"], Value::Null);
        // When the check failed, its own line carries the notice.
        p.failed_units_notice = Some(pezate_ipc::FAILED_UNITS_NAMES_UNAVAILABLE.into());
        p.failed_units_new = Some(pezate_ipc::FailedUnitsNewStatus {
            units: vec!["a.service".into()],
            total: 1,
            notice: None,
        });
        assert_eq!(failed_units_notice_line(p), None);
        p.failed_units_new = None;
        let all = human_all(&s);
        assert!(
            all.contains("    Failed units compared: by count only"),
            "{all}"
        );
        let one = human_one_at(s.plans.iter().find(|p| p.plan_id == "pp-2").unwrap(), None);
        assert!(
            one.contains("\nFailed units compared: by count only"),
            "{one}"
        );
    }

    #[test]
    fn units_failed_again_are_a_notice_checked_bounded_and_escaped() {
        let mut s = fixture();
        let p = s.plans.iter_mut().find(|p| p.plan_id == "pp-2").unwrap();
        assert_eq!(failed_units_again_line(p), None);
        assert_eq!(json_one(p)["failed_units_again"], Value::Null);
        let mut units: Vec<String> = (0..20).map(|i| format!("t{i:02}.service")).collect();
        units.insert(0, "a\\x2db.timer".into());
        units.insert(1, "bad\u{1b}[31m.service".into());
        units.insert(2, "no-type".into());
        p.failed_units_again = Some(pezate_ipc::FailedUnitsAgainStatus { units, total: 25 });
        let (shown, total) = failed_units_again(p).unwrap();
        assert_eq!(shown.len(), pezate_ipc::MAX_FAILED_NEW);
        assert_eq!(shown[0], "a\\x2db.timer");
        assert!(shown
            .iter()
            .all(|n| !n.contains('\u{1b}') && n.contains('.')));
        assert_eq!(total, 25);
        let line = failed_units_again_line(p).unwrap();
        assert!(
            line.starts_with("Warning: unit_failed_again: a\\\\x2db.timer t00.service"),
            "{line}"
        );
        assert!(
            line.ends_with(" and 9 more (failed before the apply too, and failed again in another run; not a failure of the check)"),
            "{line}"
        );
        assert!(!line.contains('\u{1b}'));
        let v = json_one(p);
        assert_eq!(v["failed_units_again"]["total"], 25);
        assert_eq!(
            v["failed_units_again"]["units"].as_array().unwrap().len(),
            16
        );
        // Nothing to name: no line.
        p.failed_units_again = Some(pezate_ipc::FailedUnitsAgainStatus {
            units: vec![],
            total: 0,
        });
        assert_eq!(failed_units_again_line(p), None);
        p.failed_units_again = Some(pezate_ipc::FailedUnitsAgainStatus {
            units: vec!["job.service".into()],
            total: 1,
        });
        let all = human_all(&s);
        assert!(
            all.contains("    Warning: unit_failed_again: job.service (failed before"),
            "{all}"
        );
        let one = human_one_at(s.plans.iter().find(|p| p.plan_id == "pp-2").unwrap(), None);
        assert!(
            one.contains("\nWarning: unit_failed_again: job.service (failed before"),
            "{one}"
        );
    }
}

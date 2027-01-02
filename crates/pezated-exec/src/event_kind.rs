// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The kinds of event the executor daemon writes to its audit log.
//!
//! Each line of the executor's audit log ([`pezate_auditlog`]) has an
//! `event` field. Its value is always one of the constants below. These
//! names are stable: tests, scenario checks and log readers may match on
//! them, and they are never renamed. New kinds may be added.
//!
//! | Kind | Written when |
//! |---|---|
//! | `restore_started` | at start, just before the saved state is restored (`plans`: how many are saved), when there is one. It proves the audit log and the state can be written before the restore may change anything: if it cannot be written, nothing is restored or rolled back and the start fails |
//! | `daemon_start` | the daemon has restored its state, before the sockets open (`version`, `plans`, `signers_hash`, `key_count`: how many approvers' keys were loaded, 0 when `signers.d` is missing or holds none, `config_sha256` of the configuration loaded, `restore_backend` configured; on the start that made the audit chain, also `new_chain: true` and its `genesis`; when the root runner's host id file was not usable at this start, `runner_host_id`: the fixed code of the warning, `runner_host_id_missing` or `runner_host_id_untrusted`, and `runner_host_id_reason`: the fixed code of what was wrong, one of `runner_host_id_missing`, `runner_host_id_link`, `runner_host_id_not_file`, `runner_host_id_denied`, `runner_host_id_parent_not_dir`, `runner_host_id_wrong_owner`, `runner_host_id_writable`, `runner_host_id_invalid`, `runner_host_id_unreadable`; both absent when the file was good or not read) |
//! | `daemon_stop` | the daemon stops on request |
//! | `state_behind_log` | at start, the log is ahead of the state file (a crash between the two writes, or a state file that could not be written): `lines` lines the state does not cover. A transition among them (a `state_changed`) was not carried out; the state file says what holds (see [`crate::dhost`]) |
//! | `host_id_cloned` | at start, once, the sha256 of `/etc/machine-id` differs from the one recorded at the first start (`recorded`, `current`: both hashes, never the machine-id): the disk was likely copied from another machine. Nothing is refused and the host id stays |
//! | `plan_accepted` | a submitted plan was checked and stored (`state`; on a host where restore points are turned off also `stage` `apply_irreversible`, Depth-A (irreversible apply), and `stage_reasons` with `restore_disabled_by_admin`) |
//! | `plan_refused` | a submitted plan was refused (`code`, `plan_hash`; with `config_stale` also `config_sha256`, the planner's, and `executor_config_sha256`; when gate 1 (boot pin, boot part) refused it, `detail`, `class` and `package` as it has them; with `stop_of_protected_unit` also `unit`, the unit whose stop was refused) |
//! | `request_refused` | another state-changing request was refused (`code`). A `resume` refused with `host_blocked` (the host holds: a plan is `awaiting_reboot` or `rolling_back`, or `needs_attention` for a reason `resume` may not clear) also lists what remains: `holds` (`plan_hash`, `state`, `reason`, `class` `B` or `C` for `needs_attention`; at most 32) and `holds_total`. A refusal of a request naming a plan the executor holds (`approve`, `approve_dangerous`, `reject`, `hand_off`, `audit_result`) also has `plan_hash`, the executor's own. A `show`, `show_second`, `approve` or `approve_dangerous` refused with `target_not_available` (the host's package manager does not offer the version a package step updates to; of the refusals of `show` and `show_second`, the only one logged) also has `not_offered` when the host could tell which steps (`step`: the index of the package step in the procedure, `name` and `version`: that step's own package name and target version as the executor stores them, never text from the package manager; the first 5 in the procedure's order) and `not_offered_total` (how many there are). Each is written at most once per uid, op, code and plan hash in a minute (`check`'s: per uid, code and timer in 10 minutes, below); the next line for them adds `suppressed`, how many were not written, a line that could not be written included, and `suppressed_untracked` for those of its code that had no counter while the table was full (their uid, op and plan not kept). Any line written, of any code, also adds `suppressed_untracked_by_code`, an object of code and count for the other codes holding such a count (at most 32 codes in one line, the others in the next), so a code that is never refused again is told by the next line written. While the table of 256 counters is full, the refusals that find no counter share one window: at most one of them is written in a minute, the others are counted that way, so a full table never writes a line for every refusal. The counts are in memory: those not yet written are lost at a stop or crash |
//! | `audit_marks` | the auditor's result was recorded for a plan: `outcome` (`reviewed`, `no_level_b_steps`, `not_reviewed`), `reason` (with `not_reviewed`), `marks` (`step`, `line`, `kind`), and `request_sha256` and `answer_sha256` when the auditor sent them. A plan still `pending` is now `awaiting_approval` (its notification follows this line) |
//! | `step_started` | a procedure moved to a new step |
//! | `snapshot_recorded` | the snapshot taken before a procedure was recorded, with the counts of the default health checks' baseline measured just before it (`baseline_units`, `baseline_operated`, `baseline_ports`, `baseline_ports_truncated`, `baseline_failed_units`, `baseline_profiles`; `baseline_failed_names`, how many names of failed units were kept, never the names, with `baseline_failed_names_truncated` when they are not all of them, both absent when no list was kept), and on a host where a snapshot is the restore point the executor's look at the boot files taken right after it (`boot_inventory`, `sha256:<hex>` over the types, sizes and times of `/boot` and the module directories; never names or content), when it could be taken; `signers_hash`, the hash of the approvers' key files read again just before it, against which the approval was verified (never the keys); and on such a host the subvolume mounted as `/` read at step 0 (`default_subvol_id`, and `default_subvol_path` from the top level, or `default_subvol_path_hash` when the path is not plain printable ASCII), when both were saved and well formed |
//! | `state_changed` | a plan changed state (`from`, `to`, and `reason` / `failure` codes); to `needs_attention`, `restore_class` (`recovery_required`, `rollback_failed` or `state_unknown`: the display class of the reason from the fixed table `pezate_exec::restore_class`, `state_unknown` for a reason it does not hold or none) and `restore_class_text` (that class's fixed sentence); `to` `verifying` carries the second check's deadline (`second_check_due`); from `verifying` after a failed second check, `check_code` is the host's code (`failure` is `second_check_failed` or `second_check_not_run`); `failure` `check_definitions_changed` (to `needs_attention`) when the health-check definitions changed since the baseline; `installed_changed` (`name`, `recorded`: the installed version the procedure recorded, `current`: the one the host reports now, `null` when not installed) once, to `invalid` with `reason` `installed_version_changed` at `show`, `show_second`, `approve` or `approve_dangerous`, when a package was upgraded, downgraded or removed by something other than pezate before running (also while `awaiting_second`); `unexpected_changes` (`changes`: `name`, `kind`, `before`, `after`, `after_state` (when the package is not installed after the apply because the package manager left it part way: `half-installed`, `unpacked`, `half-configured`, `triggers-awaited` or `triggers-pending`), `expected`, at most 32; `total`) once, when the package state after the apply differed from the transaction (`failure` `unexpected_package_change` or `installed_version_differs`), or when an apply that failed (its own code as `failure`) had changed packages: then every package that changed, with the transaction's target as `expected`; `units_not_running` (unit names, at most 32) once, to `rolled_back` after the reboot, the baseline's units not active then (never started); `units_starting` (unit names, at most 32) likewise, those still starting then (not running yet); `boot_refusal` (`code`, and `detail`, `class`, `package` as it has them) once, to `invalid` at `show` or just before step 0, when gate 1 (boot pin, boot part) refused it (the code is also the `reason`); `kernel_release` (the running kernel's release) once, to `needs_attention` with `reason` `rollback_kernel_mismatch`; `unit` (the unit whose stop was refused) to `invalid` with `reason` `stop_of_protected_unit` before running; `healthcheck_before` (`profile`: the `config_test` profile, `code`: the host's code for its run, such as `check_failed`) once, to `invalid` with `reason` `healthcheck_failed_before` at step 0, when a profile the procedure uses already failed before anything changed, or `healthcheck_not_run_before` when its run gave no verdict (it could not be run; `code` is not one of `pezate_exec::CHECK_VERDICTS`) (no snapshot or restore point was taken); `landing_detail` (one of `pezate_exec::LANDING_DETAILS`: the audit log did not confirm the rollback, for example `audit_log_mismatch` when the log changed after the start, `no_rollback_result` when it holds no event for the procedure) to `needs_attention` with `reason` `rollback_unverified` after the reboot; from `running`, `boot_inventory_after` (the same look as `boot_inventory` of `snapshot_recorded`, at the end of the steps) and `boot_inventory_changed` (whether it differs) when both looks were taken, with `boot_inventory_after_partial` `true` when it holds the fixed mark for a directory under `/boot` that could not be looked at (then `boot_inventory_changed` `false` tells only that the parts of `/boot` that could be looked at did not change; absent otherwise), or `boot_inventory_after_unavailable` (one of `pezate_exec::BOOT_LOOK_FAILURES` other than the switch-only `boot_watch_boot_id_unreadable`, also kept with the plan) when the first was taken and that one could not be (whether the steps changed `/boot` is then not known); to `awaiting_reboot`, `boot_inventory_at_switch` (the look right after the switch) when it was taken, with `boot_inventory_at_switch_partial` `true` when it holds that mark (a change under that directory would not be seen while waiting; absent otherwise); from `pending` to `superseded` (a newer procedure with one of its packages was accepted in the same save), `superseded_by_plan_hash` (the newer procedure's hash, never its id), `overlap` (how many package step names the two share; no name is written) and `was_shown` (whether a record had been issued for it). No notification follows |
//! | `second_check_due` | the second health check of a `verifying` plan starts (`due`, and `rebooted` when the machine rebooted during the wait); its end is the `state_changed` that follows |
//! | `reboot_while_verifying` | at start, a `verifying` plan's saved boot id differs from the running boot's: the machine rebooted during the wait (the check still runs) |
//! | `package_apply_result` | one package update through PackageKit ended, whatever the result, before the package state is read back: `code` (`ok` or the stop's code), `started`, `settled` (PackageKit said it finished and, unless with success, no package manager lock was held afterwards; false after `started` means it may still be working), `settle_wait` (only after a finish other than success: `free`, or `apply_settle_timeout` when a dpkg or rpm lock was still held after 10 minutes; PackageKit can say it finished a cancel while dpkg still runs), `cancel_asked`, `packages_seen`, `restart` (the strongest restart PackageKit said is needed, if any), and what changed under `/etc/systemd/system` and `/etc/systemd/user` between just before and just after (`unit_scan`: `ok` or a code; `unit_changes`: `path`, `change` (`added`, `removed`, `changed`), `what` (`enablement`, `mask`, `alias`, `dropin`, `unit`, `dir`, `other`), `before`, `after`, at most 32; `unit_changes_total`) |
//! | `package_manager_wait` | the wait for the package manager to be free before a rollback ended (every rollback waits: after a failure, at a restart that finds a plan `running`, and for a person's `rollback`; after an apply PackageKit never said had finished, the wait comes before the package state is read back): `plan_hash`, `after` (the failure's code, `interrupted` at a restart, or `manual_rollback`), `result` (`free`, or `rollback_waiting_package_manager_timeout` when it was still at work after 10 minutes: then nothing is rolled back; after a failure or at a restart the plan goes to `needs_attention` with that reason, and a person's `rollback` is refused with that code and changes nothing), `polls`, `waited_secs`, `last_error` (the last code of a check that could not tell, if any) |
//! | `rollback_result` | one rollback attempt finished (codes, numbers and hashes); once the helper's gate 3 compared `/boot`, also `boot_before` and `boot_now` (the summaries of the snapshot's `/boot` and of the one in use, `sha256:<hex>`) and `boot_entries` (`[snapshot, now]`), with `boot_changed` (what changed) for `boot_changed_since_snapshot`; `boot_detail` for that code and for `boot_compare_failed`; `tombstone_unwritten` (a reason) when the helper could not leave the tombstone of the rollback before the switch. Never a file name or content |
//! | `rollback_issued` | `show_rollback` handed out a manual rollback record (`approval_id`, `state`, `snapshot`, `not_after`; the same id again while the record is reused). Written at most once per uid, op and record (`approval_id`) in a minute, with the counts of `request_refused` (`suppressed`, `suppressed_untracked`, `suppressed_untracked_by_code`) and a table of 256 counters of its own shared with `keep_issued` |
//! | `rollback_refused` | a `show_rollback` or `rollback` request was refused (`op`, `code`, `plan_hash` for a plan the executor holds; `cancel` when a cancel was asked for). A refused `show_rollback` is thinned with the counters of `request_refused`, its window and its fields |
//! | `rollback_accepted` | a signed manual rollback passed every check, just before the plan goes to `rolling_back` (`approval_id`, `signer_fingerprint`, `from`, `snapshot`) |
//! | `keep_issued` | `show_keep` handed out a keep record (`approval_id`, `state`, `reason`: the code the plan stopped for, `person_reason`, `not_after`; the same id again while the record is reused). Thinned as `rollback_issued` |
//! | `keep_refused` | a `show_keep` or `keep` request was refused (`op`, `code`, `plan_hash` for a plan the executor holds). A refused `show_keep` is thinned with the counters of `request_refused`, its window and its fields |
//! | `keep_first_signed` | with `second_signer = "other"`, the first signature over a keep record was accepted (`approval_id`, `signer_fingerprint`); the plan stays `needs_attention` until a second one by another key |
//! | `keep_as_is` | a signed keep passed every check, just before the plan goes to `done` with reason `kept_as_is`, nothing on the machine changed (`from`, `approval_id`, `signer_fingerprint`, `second_signer_fingerprint` with two signers, `person_reason`, `reason`: the code it stopped for). A notification of kind `kept_as_is` (warning) follows with the `state_changed` |
//! | `restore_point_not_taken` | step 0 of a plan on a host configured with `snapshot.backend = "none"`: no restore point was taken, and that was saved before any change (`backend`, and the default health checks' baseline counts as with `snapshot_recorded`) |
//! | `snapshot_position` | the default and booted snapshots were read, right after a rollback switched and after a reboot (`default`, `booted`, or `code`) |
//! | `state_placement` | at start (after `daemon_start`), and again when the result changes at an approval or before a run (`op` `request` or `run`): where the state, audit log and journal directories lie against the root subvolume (`state`, `log`, `journal`: `inside_root`, `separate`, `missing` or `unknown`; for each that is `unknown`, `state_detail`, `log_detail` or `journal_detail`: the measurement's fixed code, such as `root_not_btrfs`, `fs_own_storage`, `fs_type_unknown` or `sandbox_hidden`; `blocked`, and `detail`: the placement rule's or the measurement's fixed detail of the block, or null). A start the placement rule refuses for the state or the audit log directory writes no event: it stops before the audit log is opened (exit 7) |
//! | `polkit_applied_check` | at start (after `state_placement`), and again when the result changes at an approval, before a run or at the idle recheck (`op` `request`, `run` or `recheck`): whether `/etc/pezate/polkit-applied` matches the configuration loaded (`applied`, `blocked`, `detail`) |
//! | `plan_removed` | a plan left the executor's state |
//! | `paused` | the executor was paused; `reason` `consecutive_auto_rollbacks` when it paused itself after two automatic rollbacks in a row with no plan `done` between them (written with the second rollback's `rolling_back`; that rollback still goes ahead; written again, once, when that happens while already paused). When it paused itself for a plan that stopped in the same save (not a person's `pause`), also `plan_hash` and `plan_reason`, the fixed code that plan entered `needs_attention` or `awaiting_reboot` with. Only `resume` clears it. Carries `paused_at` (when the pause in force began, from the executor's clock) and `paused_by_uid` (when a person's `pause` began it); both absent for a pause read from a state saved before a pause kept its origin (who or what began it cannot be known); a person's `pause` while already paused is logged too, with `already_paused` `true` (the time and person of the pause in force are kept) |
//! | `resumed` | the executor was resumed; `was_paused` `true` when it ended a pause; a person's `resume` while not paused is logged too, with `was_paused` `false` |
//! | `plan_rejected` | a person rejected a plan or a hand-off, after its `state_changed` (or `hand_off_state_changed`): `uid` of the requester, `plan_hash` (never the plan id), `from` (the state it left), `was_approved` (`true` when it was `approved`, both stages signed and waiting to run; `false` for `pending`, `awaiting_second` and a hand-off), `rejected_at` (the executor's clock; absent for a hand-off), and `hand_off` `true` for a hand-off; `reason_hash` (the sha256 of the person's reason, never the text) when the request gave one |
//! | `notify_queued` | a notification was made, right after the event that records the change (`id`, `kind`, `file`: the spool file name, `null` when the spool is off); see [`crate::notify`] |
//! | `notify_spool_missing` | the spool directory does not exist; the notification was not written (`id`) |
//! | `notify_spool_failed` | a notification could not be made (`code`) or written to the spool (`id`, `code`) |
//! | `notify_spool_pruned` | old notification files were deleted to keep the spool's limit (`count`), or temporary files left by unfinished writes were deleted (`tmp`) |
//! | `audit_notice_failed` | the notice for the auditor could not be written after a plan entered `pending`, or at start while a plan waited for the auditor's result (`code`, `seq`); the plan stays accepted |
//! | `restore_backend_changed` | the configured restore backend (`snapshot.backend`) differs from the one of the previous start (`from`, `to`, `config_sha256`; `invalidated`: plan hashes of the `approved` and `awaiting_second` procedures made `invalid` with `restore_backend_changed_since_approval`, at most 32, and `invalidated_count`; `dropped`: plan hashes whose records kept for signing were dropped, at most 32, and `dropped_count`). Written after `daemon_start`, with a critical journal line |
//! | `protection_level_changed` | at start, the configuration declares another `[host] protection_level` than the one recorded at the previous start, or the executor made waiting procedures `invalid` with `protection_level_lowered` (`before`, `after`: `PL0` to `PL3`, `not_declared` or `invalid`, `before` also `unknown` for a recorded value that is not one of these; `lowered`: the effective level is lower, or `before` is `unknown`; `invalidated`: how many `approved`, `awaiting_second` and `pending` procedures this start made `invalid` with `protection_level_lowered`, each under its state's name, and `invalidated_count`, their sum; with procedures made `invalid`, `before` is the level of the previous start in this log, `unknown` when it has none, and `lowered` may be false when only procedures accepted under a higher level were; `config_sha256`). Written after `daemon_start`; when any was made `invalid`, with critical journal lines that give their number; when `before` is `unknown`, with a critical journal line; when lowered from a known level with none waiting, with a warning in the journal. Not written at the first start, which only records the level ([`crate::config_watch`])
//! | `config_lowered` | at start, other protective settings were lowered since the previous start (`changes`: each `field`, one of `approval.mode`, `approval.second_signer`, `snapshot.backend`, `rollback.mode`, with its `before` and `after` words, `before` also `unknown`; `config_sha256`). Written after `daemon_start`, with a critical journal line. Not written at the first start ([`crate::config_watch`])
//! | `state_upgraded` | a state saved by an older version was read at start (`from`; `reset`: the plan hashes, at most 32, of the procedures whose approval was dropped and that went back to `pending`; `reset_count`: how many; from version 18 or below, also `set_aside_reason` `plan_words_renamed`, `set_aside`: the plan hashes, at most 32, of the procedures that carried a word of before the Level-B rename, `set_aside_count`: how many, `set_aside_invalidated_count`: how many of them were waiting and became `invalid`, `hand_offs_dropped_count`: the hand-offs dropped for the same reason) |
//! | `audit_chain_restarted` | a `submit` carried another genesis value of the planner's audit chain than the one the executor remembered (`old_genesis`, `new_genesis`, `at` from the executor's clock, `plan_hash` of the procedure it came with): the planner's log and genesis were removed or replaced and a new chain began. Written before the procedure's own `plan_accepted` or `plan_refused`; nothing is refused for it. It stops automatic approval (reason `audit_chain_restarted`); when automatic approval is asked for and was not stopped yet, a notification (`auto_approval_off`, codes `auto_stopped` and `audit_chain_restarted`) follows. The first `submit` with a genesis only records it |
//! | `units_restarted_outside` | after a procedure's steps and their checks passed (or when the run failed before that), the active services whose `ActiveEnterTimestampMonotonic` changed during the run although the procedure did not restart them (`units`: names, sorted, at most 64; `count`), or why the comparison was skipped (`skipped`: `too_many_units` or the host's code). Written once, before the `state_changed` to `verifying` (on a failed run, before the one to `rolling_back` or the run's other end state); nothing fails or rolls back for it |
//! | `unit_restarts_seen` | at the second health check, the executor's look at the restart counters (`NRestarts`) of the units the procedure touched, against the anchor it kept when the first check passed; written when the look changed them, before the `state_changed` it caused: `fail_at` (restarts by itself of one unit that fail the check: 3 on a host declared `PL0` or `PL1`, else 1), `watched` (how many units), `units` (at most 16, the failing ones first, then by name: `unit`, `count`, and `counter_reset` when the counter went down, so the count is at least that, `reinvoked` when it was started again without restarting by itself), `more`, `not_watched` (why nothing was counted: `no_anchor`, `rebooted`, `not_told` or `too_many_units`) and `outside_partial` (not every unit restarted outside the procedure was known). A unit that reached `fail_at` fails the check with `unit_restart_loop`; fewer are reported only |
//! | `audit_overdue` | a plan has waited in `pending` for the auditor's result for [`pezate_exec::AUDIT_OVERDUE_SECS`] (30 minutes) by the executor's clock since it was accepted, and none came (`plan_hash`, `waited_minutes`, `limit_minutes`): the auditor is likely not running, not installed or broken. Written once per plan, also across restarts, with a notification (kind `audit_overdue`, code `audit_overdue`); the plan is neither approved nor refused and still waits for the result |
//! | `budget_exceeded` | an approved plan is held, still approved, because a count limit of the executor is reached (`kinds`: `applies_per_day` when 5 plans entered `running` in the last 24 hours, `rollbacks_per_day` when 3 rollbacks started in them, every path together; `until`: when the window reopens for all of them, from the executor's clock, or `null`). Written when the hold begins or what holds changes, also while the executor is paused (the limits are still counted and held then); the plan's `state_changed` to `running` follows once the window reopens. Rollbacks are never held |
//! | `hand_off_stored` | a submitted plan passed every check of V1 but pezate cannot roll it back, so it was stored as a hand-off (stage 2: prepared for a person to run, never applied by pezate): `plan_hash`, `reasons` (`outside_restore_scope`, `executor_cannot_write`, `restore_point_unavailable`, `new_package_unverified`, ...), `causes` (the executor's own codes, such as `boot_outside_snapshot`, `outside_snapshot`, `file_step_needs_helper`, `btrfs_not_found`), `details` (only when there are any: `cause` and its fixed `detail`, codes of the executor's closed lists, such as `rollback_boot_config_unknown` with `swapfile_in_root`), `outside_scope_count`, `new_packages_count`. Never the paths or package names. `approve` and the other requests that approve or roll back are refused for it with `hand_off_not_approvable` (`request_refused` or `rollback_refused`) |
//! | `hand_off_fetched` | `hand_off` handed a stored hand-off out (`plan_hash`; `answer_sha256`: `sha256:<hex>` of the exact answer line handed over, from which the client builds the files; `scripts`: each `step`, `canon_sha256` and `data_sha256` of the stored texts; `uid` of the peer). Only what the executor measured, never a text of the procedure: where the client writes the files, and their hashes, never reach the executor and are never logged |
//! | `hand_off_state_changed` | a hand-off changed state (`from`, `to`: `stored`, `expired`, `rejected`) |
//! | `hand_off_removed` | an expired or rejected hand-off was removed from the executor's state, as one is before a new hand-off is stored (`plan_hash`; `state`: its last saved state). Its earlier events stay in the log |
//! | `boot_changed_while_awaiting_reboot` | once, while a plan is `awaiting_reboot`, the executor's periodic look at `/boot` and the module directories (types, sizes and times; never names or content) differed from its look right after the switch: `boot_inventory_at_switch`, `boot_inventory_now` (summaries, `sha256:<hex>`). The plan stays `awaiting_reboot` and nothing is cancelled; a notification (`awaiting_reboot`, code `boot_changed_while_awaiting_reboot`) follows |
//! | `boot_watch_unavailable` | the watch of `/boot` while a plan is `awaiting_reboot` started or stopped being able to take its look, once per change and never for each try: `unavailable` (`true` when it cannot look now), `code` (why, a fixed code such as `boot_inventory_limits`, `boot_inventory_unreadable`, `boot_inventory_unstable` or `boot_id_unreadable`; `null` when it can look again). Also once, under the switch's operation, when the look right after a rollback's switch could not be taken (`unavailable` `true`, `code` one of `pezate_exec::BOOT_LOOK_FAILURES`, also kept with the plan as `boot_inventory_at_switch_unavailable`): that plan is then never watched, and no event with `unavailable` `false` follows for it. The status warning of the same name is given while it cannot look, and while such a plan is `awaiting_reboot` in the boot of its switch |
//! | `signers_changed` | `signers.d`, read again before a signature was verified (an approval of either stage, a manual rollback, or just before a run and its snapshot), holds another set of keys than the last read (`op` `request` or `run`; `added`, `removed`: SHA-256 key fingerprints, sorted; `signers_hash` of the files now; `key_count`, how many keys are trusted now, 0 when none is left). Never the keys themselves. A read that fails refuses with `signers_unreadable` and logs nothing here |
//! | `check_marks` | a `unit_inactive` check passed with marks, or without its process list read (the procedure's own check, at the first or the second health check; a plain pass writes nothing): `plan_hash`, `check` (`unit_inactive`), `unit`, `marks` (`unit_stopped_failed`: the unit is `failed`; `unit_masked`: it is masked, which the procedure does not do; `unit_can_be_triggered`: a unit in its `TriggeredBy` is not stopped, so it may be started again; empty when there are none), `active_state`, `sub_state` and `result` (the service's `Result`) when read and plain words, and `processes_read` `not_loaded` when systemd no longer had the stopped unit loaded, so its processes could not be listed (never written as 0 processes; also kept with the procedure for `status`, as `processes_read` of its `check_marks`). `marks` also holds `unit_stopped_failed` when the executor already kept it for the unit (its stop or an earlier look found it `failed`), even when this look read it `inactive` (systemd may have released it since); a pass that read nothing else is then written with `plan_hash`, `check`, `unit` and `marks` only. Also written for a `stop` step that passed whose unit was seen to end `failed` in its own signals (systemd may release such a unit at once, and the stop job still ends `done`): `check` `unit_stop`, `unit`, `marks` (`unit_stopped_failed`), `active_state` (`failed`) and `result` (one of the ten words of `check_unit_failed_to_start`, else `other`) when seen; the step's verdict is unchanged. That mark is put whether or not the procedure has a `unit_inactive` check of the unit. Its failures are not logged here: `unit_still_active` and `unit_processes_remain` are the `failure` of the `state_changed` that follows, like any other check's verdict |
//! | `failed_units_excused` | at a health check (the first or the second), the default check `failed_units_increased` found more `failed` units than at the baseline, or `failed` units whose names were not at the baseline, but passed because the only new ones were the procedure's own stopped units that ended `failed`, or the executor's own fetch unit `pezate-fetch.service` that failed only because its sources could not be reached (see `pezate_exec`), so nothing is rolled back for it. Once per health check, after its last look: `plan_hash`, `check` (`failed_units_increased`), `decision` (the fixed word `own_stopped_units_not_counted`, or `own_fetch_unreachable_not_counted` when the fetch unit alone was not counted), `units` (the units not counted: the procedure's names, then `pezate-fetch.service`), `failed_before` (systemd's count at the baseline), `failed_now` (at the last look) and `failed_counted` (`failed_now` without them, and without the fetch unit when it was left out). When the fetch unit was left out of the counts, also `own_fetch_unit` (`pezate-fetch.service`), `own_fetch_decision` (`own_fetch_unreachable_not_counted`, or `own_fetch_failed_before_not_counted`: it was failed at the baseline, and is left out of that count and of the count now when failed now, so that it hides no other unit's failure) and `failed_before_counted` (the baseline's count without it). Each stopped unit is also marked `unit_stopped_failed` for `status`. A separate item from the health check's verdict: written, and the marks kept, even when the health check then fails on another default check (a unit not active, a port closed) |
//! | `failed_units_new` | at a health check (the first or the second), the default check `failed_units_increased` failed: more units are `failed` than at the baseline, or a unit is `failed` whose name was not at the baseline (compared byte for byte; the procedure's own stopped units not counted, and the executor's fetch unit when it is not counted, are left out, see `pezate_exec`). Once per health check, after its last look and before the rollback: `plan_hash`, `check` (`failed_units_increased`), `failed_new` (the newly failed units by name, sorted, at most 16, each a unit name with its type; empty when the check failed by count alone), `failed_new_total` (how many there are, names not of that form included), `failed_before` (systemd's count at the baseline), `failed_now` (at the last look), and `notice` when `failed_units_names_unavailable` (the baseline holds no complete list of names: only the counts were compared) or `failed_units_names_truncated` (more units were failed at the last look than listed) |
//! | `failed_units_names_notice` | at a health check (the first or the second), the default check `failed_units_increased` passed, but did not compare every name of the failed units. Once per health check, after its last look: `plan_hash`, `check` (`failed_units_increased`), `notice` (`failed_units_names_unavailable`: the baseline holds no complete list of names, so only the counts were compared and a unit that recovered can hide another that newly failed; `failed_units_names_truncated`: more units were failed at the last look than listed, and the names listed were compared), `failed_before` (systemd's count at the baseline) and `failed_now` (at the last look). Never the names. At Protect-2 and above such a look fails the check instead (`failed_units_new`). Also kept with the procedure for `status` (`failed_units_notice`) |
//! | `check_requested` | a member of `pezate-admin` asked for `check` (`pezate check`: start `pezate-fetch.service` and `pezate-scan.service` once now), after the limit of one in 10 minutes for everyone allowed it and both timers were then found `enabled` (`op`, `uid`). Written before anything is started: if it cannot be written, nothing is. A refusal before it is a `request_refused` with `code` `check_rate_limited`, or `check_timer_disabled` or `check_timer_unreadable` (with `timer`, and `error` for the second), each at most once per uid, code and timer in 10 minutes (the two timers counted apart), the next line for that uid, code and timer adding `suppressed`: how many were not written, a line that could not be written included. When the executor's table of these counters is full, the refusals that find no counter share one window (at most one of them written in 10 minutes), and those not written, a line that could not be written included, are counted for their code alone: the next line with that code, for any uid, adds `suppressed_untracked`: how many; any such line written, of any code, also adds `suppressed_untracked_by_code`, an object of code and count for the other codes holding such a count (at most 32 in one line, the others in the next) |
//! | `check_started` | after `check_requested`, the start job of both units was seen to end `done` within the short look (`units`, in order). Not written when a job was still running then (`check_running`) |
//! | `check_running` | after `check_requested`, both units were asked to start and neither job failed within the short look of a few seconds, but at least one had not ended then, so its run goes on and its result is not known yet (`units`: both, in order; `running`: those whose job had not ended). Never a success: `pezate status` shows how the runs end |
//! | `check_unit_failed_to_start` | after `check_requested`, systemd refused a start, or its start job ended other than `done` within the short look (`unit`; `code`: the stable code of its answer, such as `access_denied`, or the fixed word of how the job ended: the unit's `Result` for a failed job (`start-limit-hit`, `exit-code`, `signal`, `timeout`, `resources`, `oom-kill`, `core-dump`, `watchdog`, `protocol`, `exec-condition`, else `other`), `job_dependency`, `job_canceled`, `job_timeout`, `job_skipped`, or `unknown`; `started`: the units started before it). The scanner is not started when the fetcher failed; a fetcher already started is left to run. Nothing is reset: a unit at its start limit stays there until a person runs `systemctl reset-failed` |
//! | `check_start_unconfirmed` | after `check_requested`, a start (`StartUnit`) was sent to systemd and it is not known whether systemd took it (`unit`; `code`: `no_reply` when its answer did not come within the deadline of the start, `bus_disconnected` when the connection was lost before the answer, `bad_job_path` when the answer did not name a job; `started`: the units started before it). The unit may have started, or not: this line says neither, and `pezate status` shows whether a run followed. No later unit is started, nothing is sent again, and a unit already started is left to run |
//! | `approval_issued` | `show` handed out a stage-1 approval record, or `show_second` a stage-2 one (`op`, `uid`, `approval_id`, `stage` 1 or 2, `plan_hash`, and `not_after` for stage 1; the same id again while the record is reused). Never the record itself |
//! | `auto_policy_loaded` | with `approval.mode = "auto-low-risk"`, the automatic-approval policy (`/etc/pezate/auto-approval/policy.json` and its signature) was read and is in force, at start or when it changed (`policy_sha256`, `policy_id`, `issued_at`, `not_after`, `signer_fingerprint`) |
//! | `auto_policy_refused` | automatic approval is not in force, at start or when the reason changed (`code`: `policy_missing`, `policy_expired`, `policy_invalid`, `policy_signer_unknown`, `policy_host_mismatch`, `policy_level_mismatch`, `policy_backend_mismatch`, `policy_disabled`, `policy_level_lowered`, `policy_older_than_accepted`, `auto_stopped`, `auto_state_unreadable`); a notification (`auto_approval_off`) follows when it was in force before |
//! | `auto_approved` | a plan was approved automatically (`plan_hash`, `policy_sha256`, `policy_id`, `facts_sha256`, `count_24h`: automatic applies in the 24 hours before, `packages`: `name`, `source`, `version`, `arch`, `sha256` and `size` (of the `.deb`, from the signed stanza), `inrelease_date` (the `Date` of the signed security `InRelease` the pass rests on, seconds since the epoch, when it has one; recorded, not checked), `native_arch`: the architecture the gate used, fixed at build time, `homedir_leftovers`: entries of `gpgv`'s home directories that could not be removed so far). The `state_changed` to `approved` follows; a notification (`auto_approved`) is made |
//! | `auto_not_eligible` | a plan that started waiting for approval was not approved automatically and waits for a person (`plan_hash`, `code`: one of the fixed codes of `pezate_exec::auto`, such as `not_pl0`, `auto_marked`, `auto_data_package`, `auto_not_security_origin`; `detail`: a package or unit name or a host code, when there is one). Never again for that plan |
//! | `auto_withdrawn` | just before step 0, an automatically approved plan no longer passed (`plan_hash`, `code`); it is `pending` again and waits for a person |
//! | `auto_apply_started` | an automatically approved plan enters `running` (`plan_hash`, `policy_sha256`): the count of the daily cap, written before step 0 |
//! | `auto_post_check` | the check after the packages of an automatic plan were applied (`plan_hash`, `result`: `ok` or `auto_post_check_failed`, `detail`: `security_gate` (the gate's facts changed, or dpkg's status names another source package), `installed_versions` or `data_package` when it failed; a failure rolls the plan back) |
//! | `auto_stopped` | automatic approval stopped: an automatic plan failed after it started (rolled back, `needs_attention`, the check after the apply), or a start found one that began to apply and has no end (`code` `auto_unfinished_at_start`). `plan_hash`, `code`, `policy_sha256`. Every later plan waits for a person until a new signed policy is installed; a notification (`auto_approval_off`) follows, with the codes `auto_stopped` and, for a failed plan, its code, or for a start, the stop's reason (`auto_unfinished_at_start`; only when automatic approval is asked for and was not stopped yet) |
//! | `auto_resumed` | a stop of automatic approval was lifted by a new policy (another `policy_id`, issued after the stop): `policy_sha256`, `policy_id`, `stop_code` |
//! | `auto_state` | the first line of every audit log file after a rotation: the record of automatic approval carried forward (`stopped`, `applies`, `level`, `level_left_pl0_at`, `open`, `policy_id`, `chain_started_at`, `policy_issued_at`). A rotated file that does not begin with it is read as stopped (`auto_state_unreadable`) |
//! | `data_verdict` | the executor judged whether the packages of a plan's transaction hold data (`pezate_exec::data_judge`): `plan_hash`, `rules` (the version of the rule set, `data-rules/1`), `at` (`decide`, `before_run` or `after_apply`), `packages` (for each, `name`, `arch`, `verdict`: `holds`, `not` or `unknown`, and `code`: the rule that gave it, such as `not_ready`, `no_state`, `service_account`), `counts` (how many of each verdict). Names, verdicts and codes only: never a path, a user name or a unit name found on the host. Packages are judged only on a host not declared `PL0`, where nothing is approved automatically yet, so no line of this kind is written so far |
//! | `log_space_low` | the free space of the file system holding the audit log went below the floor the executor keeps for it, the larger of 256 MiB and 2 percent of its size (`free_bytes`, `floor_bytes`; `op`: `request` when read just before a request is handled, `run` when read with the scheduled work, while idle or between requests). Until it is back, `approve`, `approve_dangerous`, `resume` and `check` are refused with the code `log_space_low` (`request_refused`) and no approved plan starts; everything else still answers ([`crate::log_space`]). A notification of kind `log_space_low` (warning) follows, at most once an hour. The executor never deletes audit files |
//! | `log_space_recovered` | the free space of that file system is at least the floor plus one log file (64 MiB) again (`free_bytes`, `floor_bytes`): the refusals with `log_space_low` end |
//! | `log_space_unreadable` | the free space of that file system could not be read (`code`: `statvfs_failed` or `bad_statvfs`), the first time after a reading that worked or at start; the state stays as it was, and no other line is written until a reading works again |
//!
//! Plan states such as `approved` or `needs_attention` are not event kinds;
//! they appear as the `to` and `from` fields of `state_changed`.

/// At start, before the saved state is restored.
pub const RESTORE_STARTED: &str = "restore_started";
/// The daemon has restored its state; the sockets open next.
pub const DAEMON_START: &str = "daemon_start";
/// The daemon stops on request.
pub const DAEMON_STOP: &str = "daemon_stop";
/// At start, the log had lines the state file did not know of.
pub const STATE_BEHIND_LOG: &str = "state_behind_log";
/// At start: the machine-id's hash differs from the recorded one.
pub const HOST_ID_CLONED: &str = "host_id_cloned";
/// A submitted plan was accepted.
pub const PLAN_ACCEPTED: &str = "plan_accepted";
/// A submitted plan was refused.
pub const PLAN_REFUSED: &str = "plan_refused";
/// A state-changing request other than a submission was refused.
pub const REQUEST_REFUSED: &str = "request_refused";
/// The auditor's marks were recorded.
pub const AUDIT_MARKS: &str = "audit_marks";
/// A procedure started a new step.
pub const STEP_STARTED: &str = "step_started";
/// The snapshot before a procedure was recorded.
pub const SNAPSHOT_RECORDED: &str = "snapshot_recorded";
/// A plan changed state.
pub const STATE_CHANGED: &str = "state_changed";
/// The second health check of a `verifying` plan starts.
pub const SECOND_CHECK_DUE: &str = "second_check_due";
/// At start: the machine rebooted while a plan waited for its second check.
pub const REBOOT_WHILE_VERIFYING: &str = "reboot_while_verifying";
/// One package update ended (with the unit directories' difference).
pub const PACKAGE_APPLY_RESULT: &str = "package_apply_result";
/// The wait for the package manager before a rollback ended.
pub const PACKAGE_MANAGER_WAIT: &str = "package_manager_wait";
/// One rollback attempt finished.
pub const ROLLBACK_RESULT: &str = "rollback_result";
/// A manual rollback record was handed out.
pub const ROLLBACK_ISSUED: &str = "rollback_issued";
/// A manual rollback request (or the request for its record) was refused.
pub const ROLLBACK_REFUSED: &str = "rollback_refused";
/// A signed manual rollback was accepted.
pub const ROLLBACK_ACCEPTED: &str = "rollback_accepted";
/// A keep record was handed out.
pub const KEEP_ISSUED: &str = "keep_issued";
/// A keep request (or the request for its record) was refused.
pub const KEEP_REFUSED: &str = "keep_refused";
/// The first of two keep signatures was accepted.
pub const KEEP_FIRST_SIGNED: &str = "keep_first_signed";
/// A signed keep was accepted: the plan is done, kept as it is.
pub const KEEP_AS_IS: &str = "keep_as_is";
/// Step 0 on a `none` host took no restore point.
pub const RESTORE_POINT_NOT_TAKEN: &str = "restore_point_not_taken";
/// The default and booted snapshots were read.
pub const SNAPSHOT_POSITION: &str = "snapshot_position";
/// Where the state, audit log and journal directories lie, measured at
/// start.
pub const STATE_PLACEMENT: &str = "state_placement";
/// Whether the polkit rules record matches the configuration, checked at
/// start and logged again when the result changes.
pub const POLKIT_APPLIED_CHECK: &str = "polkit_applied_check";
/// A plan was removed from the state.
pub const PLAN_REMOVED: &str = "plan_removed";
/// The executor was paused.
pub const PAUSED: &str = "paused";
/// The executor was resumed.
pub const RESUMED: &str = "resumed";
/// A person rejected a plan or a hand-off.
pub const PLAN_REJECTED: &str = "plan_rejected";
/// A notification was made.
pub const NOTIFY_QUEUED: &str = "notify_queued";
/// The spool directory is missing; a notification was not written.
pub const NOTIFY_SPOOL_MISSING: &str = "notify_spool_missing";
/// A notification could not be made or written.
pub const NOTIFY_SPOOL_FAILED: &str = "notify_spool_failed";
/// Old notification files were deleted.
pub const NOTIFY_SPOOL_PRUNED: &str = "notify_spool_pruned";
/// The notice for the auditor could not be written.
pub const AUDIT_NOTICE_FAILED: &str = "audit_notice_failed";
/// A state saved by an older version was read at start.
pub const STATE_UPGRADED: &str = "state_upgraded";
/// At start, the configured restore backend differs from the previous
/// start's.
pub const RESTORE_BACKEND_CHANGED: &str = "restore_backend_changed";
/// At start, the protection level differs from the one recorded at the
/// previous start.
pub const PROTECTION_LEVEL_CHANGED: &str = "protection_level_changed";
/// At start, other protective settings were lowered since the previous
/// start.
pub const CONFIG_LOWERED: &str = "config_lowered";
/// A `submit` carried a new genesis value of the planner's audit chain.
pub const AUDIT_CHAIN_RESTARTED: &str = "audit_chain_restarted";
/// Services were restarted during a run by something other than the
/// procedure (or the comparison was skipped).
pub const UNITS_RESTARTED_OUTSIDE: &str = "units_restarted_outside";
/// The watch's look at the restart counters of the units the procedure
/// touched.
pub const UNIT_RESTARTS_SEEN: &str = "unit_restarts_seen";
/// A plan waited for the auditor's result past the limit.
pub const AUDIT_OVERDUE: &str = "audit_overdue";

/// The approvers' keys read again differ from the last read.
pub const SIGNERS_CHANGED: &str = "signers_changed";
/// A `unit_inactive` check passed with marks.
pub const CHECK_MARKS: &str = "check_marks";
/// The default `failed_units_increased` check passed because the new
/// failed units were only the procedure's own stopped units.
pub const FAILED_UNITS_EXCUSED: &str = "failed_units_excused";
/// The default `failed_units_increased` check failed (by count or by
/// name), with the units newly failed by name.
pub const FAILED_UNITS_NEW: &str = "failed_units_new";
/// The default `failed_units_increased` check passed without comparing
/// every name of the failed units.
pub const FAILED_UNITS_NAMES_NOTICE: &str = "failed_units_names_notice";
/// `check` was accepted; its starts follow.
pub const CHECK_REQUESTED: &str = "check_requested";
/// `check`: the start job of both units ended `done`.
pub const CHECK_STARTED: &str = "check_started";
/// `check`: both units asked to start; a job had not ended at the look.
pub const CHECK_RUNNING: &str = "check_running";
/// `check`: systemd refused a start.
pub const CHECK_UNIT_FAILED_TO_START: &str = "check_unit_failed_to_start";
/// `check`: a start was sent and not answered; the unit may run or not.
pub const CHECK_START_UNCONFIRMED: &str = "check_start_unconfirmed";

/// While a plan waits for the reboot of its rollback, the boot files
/// changed since the switch.
pub const BOOT_CHANGED_WHILE_AWAITING_REBOOT: &str = "boot_changed_while_awaiting_reboot";
/// The watch of the boot files while a plan waits for the reboot started
/// or stopped being able to look.
pub const BOOT_WATCH_UNAVAILABLE: &str = "boot_watch_unavailable";

/// A submitted plan was stored as a hand-off (stage 2).
pub const HAND_OFF_STORED: &str = "hand_off_stored";
/// A hand-off was handed out.
pub const HAND_OFF_FETCHED: &str = "hand_off_fetched";
/// A hand-off changed state.
pub const HAND_OFF_STATE_CHANGED: &str = "hand_off_state_changed";
/// An expired or rejected hand-off was removed from the saved state.
pub const HAND_OFF_REMOVED: &str = "hand_off_removed";
/// An approved plan is held because a count limit is reached.
pub const BUDGET_EXCEEDED: &str = pezate_exec::BUDGET_EXCEEDED;

/// `show` or `show_second` handed out an approval record.
pub const APPROVAL_ISSUED: &str = "approval_issued";

/// The automatic-approval policy is in force.
pub const AUTO_POLICY_LOADED: &str = "auto_policy_loaded";
/// Automatic approval is not in force.
pub const AUTO_POLICY_REFUSED: &str = "auto_policy_refused";
/// A plan was approved automatically.
pub const AUTO_APPROVED: &str = "auto_approved";
/// A plan was not approved automatically.
pub const AUTO_NOT_ELIGIBLE: &str = "auto_not_eligible";
/// An automatic approval was taken back before step 0.
pub const AUTO_WITHDRAWN: &str = "auto_withdrawn";
/// An automatic plan enters `running`.
pub const AUTO_APPLY_STARTED: &str = "auto_apply_started";
/// The check after an automatic plan's packages were applied.
pub const AUTO_POST_CHECK: &str = "auto_post_check";
/// Automatic approval stopped.
pub const AUTO_STOPPED: &str = "auto_stopped";
/// A stop of automatic approval was lifted by a new policy.
pub const AUTO_RESUMED: &str = "auto_resumed";
/// The record of automatic approval, carried into a new log file.
pub const AUTO_STATE: &str = "auto_state";
/// Whether the packages of a plan's transaction hold data, as the
/// executor judged it.
pub const DATA_VERDICT: &str = "data_verdict";

/// The free space of the audit log's file system went below the floor.
pub const LOG_SPACE_LOW: &str = crate::log_space::LOG_SPACE_LOW;
/// The free space of the audit log's file system is back at or above the
/// floor.
pub const LOG_SPACE_RECOVERED: &str = "log_space_recovered";
/// The free space of the audit log's file system could not be read.
pub const LOG_SPACE_UNREADABLE: &str = "log_space_unreadable";

/// Every kind, in the order of the table above.
pub const ALL: &[&str] = &[
    RESTORE_STARTED,
    DAEMON_START,
    DAEMON_STOP,
    STATE_BEHIND_LOG,
    HOST_ID_CLONED,
    PLAN_ACCEPTED,
    PLAN_REFUSED,
    REQUEST_REFUSED,
    AUDIT_MARKS,
    STEP_STARTED,
    SNAPSHOT_RECORDED,
    STATE_CHANGED,
    SECOND_CHECK_DUE,
    REBOOT_WHILE_VERIFYING,
    PACKAGE_APPLY_RESULT,
    PACKAGE_MANAGER_WAIT,
    ROLLBACK_RESULT,
    ROLLBACK_ISSUED,
    ROLLBACK_REFUSED,
    ROLLBACK_ACCEPTED,
    KEEP_ISSUED,
    KEEP_REFUSED,
    KEEP_FIRST_SIGNED,
    KEEP_AS_IS,
    RESTORE_POINT_NOT_TAKEN,
    SNAPSHOT_POSITION,
    STATE_PLACEMENT,
    POLKIT_APPLIED_CHECK,
    PLAN_REMOVED,
    PAUSED,
    RESUMED,
    PLAN_REJECTED,
    NOTIFY_QUEUED,
    NOTIFY_SPOOL_MISSING,
    NOTIFY_SPOOL_FAILED,
    NOTIFY_SPOOL_PRUNED,
    AUDIT_NOTICE_FAILED,
    RESTORE_BACKEND_CHANGED,
    PROTECTION_LEVEL_CHANGED,
    CONFIG_LOWERED,
    STATE_UPGRADED,
    AUDIT_CHAIN_RESTARTED,
    UNITS_RESTARTED_OUTSIDE,
    UNIT_RESTARTS_SEEN,
    AUDIT_OVERDUE,
    BUDGET_EXCEEDED,
    HAND_OFF_STORED,
    HAND_OFF_FETCHED,
    HAND_OFF_STATE_CHANGED,
    HAND_OFF_REMOVED,
    BOOT_CHANGED_WHILE_AWAITING_REBOOT,
    BOOT_WATCH_UNAVAILABLE,
    SIGNERS_CHANGED,
    CHECK_MARKS,
    FAILED_UNITS_EXCUSED,
    FAILED_UNITS_NEW,
    FAILED_UNITS_NAMES_NOTICE,
    CHECK_REQUESTED,
    CHECK_STARTED,
    CHECK_RUNNING,
    CHECK_UNIT_FAILED_TO_START,
    CHECK_START_UNCONFIRMED,
    APPROVAL_ISSUED,
    AUTO_POLICY_LOADED,
    AUTO_POLICY_REFUSED,
    AUTO_APPROVED,
    AUTO_NOT_ELIGIBLE,
    AUTO_WITHDRAWN,
    AUTO_APPLY_STARTED,
    AUTO_POST_CHECK,
    AUTO_STOPPED,
    AUTO_RESUMED,
    AUTO_STATE,
    DATA_VERDICT,
    LOG_SPACE_LOW,
    LOG_SPACE_RECOVERED,
    LOG_SPACE_UNREADABLE,
];

/// Whether `s` is one of [`ALL`].
pub fn is_known(s: &str) -> bool {
    ALL.contains(&s)
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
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

    /// The row of `kind` in the table of the module documentation.
    fn row(kind: &str) -> &'static str {
        let head = format!("//! | `{kind}` | ");
        include_str!("event_kind.rs")
            .lines()
            .find(|l| l.starts_with(&head))
            .unwrap_or_else(|| panic!("no row for {kind}"))
    }

    #[test]
    fn the_table_names_the_fields_of_data_verdict() {
        use pezate_exec::data_judge::{Rule, Verdict, When, DATA_RULES};
        assert_eq!(DATA_VERDICT, "data_verdict");
        let r = row(DATA_VERDICT);
        for f in [
            "`plan_hash`",
            "`rules`",
            "`at`",
            "`packages`",
            "`name`",
            "`arch`",
            "`verdict`",
            "`code`",
            "`counts`",
        ] {
            assert!(r.contains(f), "{f}");
        }
        assert!(r.contains(&format!("`{DATA_RULES}`")));
        for v in [Verdict::Holds, Verdict::Not, Verdict::Unknown] {
            assert!(r.contains(&format!("`{}`", v.as_str())), "{v:?}");
        }
        for w in [When::Decide, When::BeforeRun, When::AfterApply] {
            let w = serde_json::to_value(w).unwrap_or_default();
            let w = w.as_str().unwrap_or_default();
            assert!(!w.is_empty() && r.contains(&format!("`{w}`")), "{w}");
        }
        assert!(r.contains(&format!("`{}`", Rule::NotReady.code())));
        assert!(r.contains("never a path"));
    }

    #[test]
    fn the_table_lists_every_kind_in_order() {
        let rows: Vec<&str> = include_str!("event_kind.rs")
            .lines()
            .filter_map(|l| l.strip_prefix("//! | `"))
            .filter_map(|l| l.split('`').next())
            .collect();
        assert_eq!(rows, ALL);
    }

    #[test]
    fn the_table_names_the_audit_fields_of_pauses_snapshots_and_limits() {
        for f in ["`reason`", "`plan_hash`", "`plan_reason`", "already paused"] {
            assert!(row(PAUSED).contains(f), "paused: {f}");
        }
        for f in [
            "`default_subvol_id`",
            "`default_subvol_path`",
            "`default_subvol_path_hash`",
        ] {
            assert!(row(SNAPSHOT_RECORDED).contains(f), "snapshot_recorded: {f}");
        }
        assert!(row(BUDGET_EXCEEDED).contains("while the executor is paused"));
    }

    /// The executor's own fetch unit left out of the counts: the decision
    /// and the counts written, fixed words and numbers only.
    #[test]
    fn the_fetch_unit_left_out_is_written_with_its_counts() {
        use pezate_exec::{
            FailedUnitsExcused, OwnFetchNotCounted, OWN_FETCH_FAILED_BEFORE_NOT_COUNTED,
            OWN_FETCH_UNIT, OWN_FETCH_UNREACHABLE_NOT_COUNTED,
        };
        use serde_json::json;
        let unreachable = |before, now| {
            Some(OwnFetchNotCounted {
                decision: OWN_FETCH_UNREACHABLE_NOT_COUNTED,
                failed_before_counted: before,
                failed_now_counted: now,
            })
        };
        // The fetch unit alone.
        let f = crate::dhost::failed_units_excused_fields(&FailedUnitsExcused {
            units: vec![OWN_FETCH_UNIT.into()],
            failed_before: 1,
            failed_now: 2,
            own_fetch: unreachable(1, 1),
        });
        assert_eq!(f["decision"], OWN_FETCH_UNREACHABLE_NOT_COUNTED);
        assert_eq!(f["units"], json!([OWN_FETCH_UNIT]));
        assert_eq!(f["failed_counted"], 1);
        assert_eq!(f["own_fetch_unit"], OWN_FETCH_UNIT);
        assert_eq!(f["own_fetch_decision"], OWN_FETCH_UNREACHABLE_NOT_COUNTED);
        assert_eq!(f["failed_before_counted"], 1);
        // With a stopped unit of the procedure: that decision, and both
        // left out of the count.
        let f = crate::dhost::failed_units_excused_fields(&FailedUnitsExcused {
            units: vec!["ftp.service".into(), OWN_FETCH_UNIT.into()],
            failed_before: 1,
            failed_now: 3,
            own_fetch: unreachable(1, 2),
        });
        assert_eq!(f["decision"], crate::dhost::OWN_STOPPED_UNITS_NOT_COUNTED);
        assert_eq!(f["failed_counted"], 1);
        assert_eq!(f["own_fetch_decision"], OWN_FETCH_UNREACHABLE_NOT_COUNTED);
        // Failed at the baseline and now, with a stopped unit.
        let f = crate::dhost::failed_units_excused_fields(&FailedUnitsExcused {
            units: vec!["ftp.service".into()],
            failed_before: 2,
            failed_now: 3,
            own_fetch: Some(OwnFetchNotCounted {
                decision: OWN_FETCH_FAILED_BEFORE_NOT_COUNTED,
                failed_before_counted: 1,
                failed_now_counted: 2,
            }),
        });
        assert_eq!(f["decision"], crate::dhost::OWN_STOPPED_UNITS_NOT_COUNTED);
        assert_eq!(f["failed_counted"], 1);
        assert_eq!(f["failed_before_counted"], 1);
        assert_eq!(f["own_fetch_decision"], OWN_FETCH_FAILED_BEFORE_NOT_COUNTED);
        // Without it: none of these fields.
        let f = crate::dhost::failed_units_excused_fields(&FailedUnitsExcused {
            units: vec!["ftp.service".into()],
            failed_before: 1,
            failed_now: 2,
            own_fetch: None,
        });
        assert_eq!(f["failed_counted"], 1);
        assert!(f.get("own_fetch_unit").is_none() && f.get("failed_before_counted").is_none());
        // An unknown decision word is written as null, never as given.
        let f = crate::dhost::own_fetch_fields(&OwnFetchNotCounted {
            decision: "something_else",
            failed_before_counted: 0,
            failed_now_counted: 0,
        });
        assert_eq!(f["own_fetch_decision"], serde_json::Value::Null);
    }

    #[test]
    fn the_table_names_the_fields_of_failed_units_new() {
        let e = pezate_exec::FailedUnitsNew {
            units: vec!["a.service".into()],
            total: 1,
            failed_before: 1,
            failed_now: 1,
            notice: Some(pezate_ipc::FAILED_UNITS_NAMES_TRUNCATED.into()),
        };
        let fields = crate::dhost::failed_units_new_fields(&e);
        for k in fields.keys() {
            assert!(row(FAILED_UNITS_NEW).contains(&format!("`{k}`")), "{k}");
        }
        assert!(row(FAILED_UNITS_NEW).contains("`plan_hash`"));
        assert!(row(FAILED_UNITS_NEW)
            .contains(&format!("at most {}", pezate_exec::MAX_REPORTED_FAILED_NEW)));
        for n in pezate_ipc::FAILED_UNITS_NAMES_NOTICES {
            assert!(row(FAILED_UNITS_NEW).contains(&format!("`{n}`")), "{n}");
        }
    }

    #[test]
    fn the_table_names_the_fields_of_failed_units_names_notice() {
        for n in pezate_ipc::FAILED_UNITS_NAMES_NOTICES {
            let e = pezate_exec::FailedNamesNotice {
                notice: n,
                failed_before: 1,
                failed_now: 1,
            };
            let fields = crate::dhost::failed_units_names_notice_fields(&e);
            assert_eq!(fields["notice"], *n);
            for k in fields.keys() {
                let row = row(FAILED_UNITS_NAMES_NOTICE);
                assert!(row.contains(&format!("`{k}`")), "{k}");
            }
            assert!(
                row(FAILED_UNITS_NAMES_NOTICE).contains(&format!("`{n}`")),
                "{n}"
            );
        }
        assert!(row(FAILED_UNITS_NAMES_NOTICE).contains("`plan_hash`"));
        // A notice not of the list is never written.
        let e = pezate_exec::FailedNamesNotice {
            notice: "other",
            failed_before: 1,
            failed_now: 1,
        };
        assert_eq!(
            crate::dhost::failed_units_names_notice_fields(&e).get("notice"),
            None
        );
    }

    #[test]
    fn the_table_names_the_fields_of_failed_units_excused() {
        let e = pezate_exec::FailedUnitsExcused {
            units: vec!["a.service".into(), pezate_exec::OWN_FETCH_UNIT.into()],
            failed_before: 1,
            failed_now: 3,
            own_fetch: Some(pezate_exec::OwnFetchNotCounted {
                decision: pezate_exec::OWN_FETCH_UNREACHABLE_NOT_COUNTED,
                failed_before_counted: 1,
                failed_now_counted: 1,
            }),
        };
        let fields = crate::dhost::failed_units_excused_fields(&e);
        for k in fields.keys() {
            assert!(row(FAILED_UNITS_EXCUSED).contains(&format!("`{k}`")), "{k}");
        }
        assert!(row(FAILED_UNITS_EXCUSED).contains("`plan_hash`"));
        assert!(row(FAILED_UNITS_EXCUSED).contains(&format!(
            "`{}`",
            crate::dhost::OWN_STOPPED_UNITS_NOT_COUNTED
        )));
        assert!(row(FAILED_UNITS_EXCUSED).contains("`unit_stopped_failed`"));
        for d in [
            pezate_exec::OWN_FETCH_UNREACHABLE_NOT_COUNTED,
            pezate_exec::OWN_FETCH_FAILED_BEFORE_NOT_COUNTED,
            pezate_exec::OWN_FETCH_UNIT,
        ] {
            assert!(row(FAILED_UNITS_EXCUSED).contains(&format!("`{d}`")), "{d}");
        }
        // Told apart from the verdict (pezate_exec's test
        // `the_decision_is_told_even_when_the_health_check_fails`).
        assert!(row(FAILED_UNITS_EXCUSED).contains("even when the health check then fails"));
        // The stop mark without a check of the unit (config_tests'
        // `a_stop_seen_to_end_failed_is_marked_without_a_unit_inactive_check`).
        assert!(
            row(CHECK_MARKS).contains("whether or not the procedure has a `unit_inactive` check")
        );
        let end = pezate_exec_host::systemd_actions::StopEnd {
            active_state: "failed",
            result: Some("exit-code"),
        };
        for k in crate::dhost::stop_marks_fields("a.service", &end).keys() {
            assert!(row(CHECK_MARKS).contains(&format!("`{k}`")), "{k}");
        }
        assert!(row(CHECK_MARKS).contains(&format!("`{}`", crate::dhost::CHECK_UNIT_STOP)));
    }

    #[test]
    fn the_table_names_the_fields_of_check() {
        for f in pezate_ipc::check::CHECK_CODES
            .iter()
            .take(3)
            .map(|c| format!("`{c}`"))
            .chain(
                [
                    "`uid`",
                    "`suppressed`",
                    "`timer`",
                    "`suppressed_untracked`",
                    "`suppressed_untracked_by_code`",
                ]
                .map(String::from),
            )
        {
            assert!(row(CHECK_REQUESTED).contains(&f), "check_requested: {f}");
        }
        assert!(row(CHECK_REQUESTED)
            .contains(&format!("at most {} in one line", crate::thin::MAX_CARRIED)));
        assert!(row(REQUEST_REFUSED).contains("`suppressed_untracked_by_code`"));
        assert!(row(REQUEST_REFUSED).contains(&format!(
            "at most {} codes in one line",
            crate::thin::MAX_CARRIED
        )));
        assert!(row(CHECK_STARTED).contains("`units`"));
        for f in ["`units`", "`running`"] {
            assert!(row(CHECK_RUNNING).contains(f), "check_running: {f}");
        }
        for w in pezate_exec_host::systemd_actions::FIXED_FAILURE_WORDS
            .iter()
            .chain(&["other", "unknown", "job_dependency", "start-limit-hit"])
        {
            let w = format!("`{w}`");
            assert!(row(CHECK_UNIT_FAILED_TO_START).contains(&w), "{w}");
        }
        for f in ["`unit`", "`code`", "`started`"] {
            assert!(row(CHECK_UNIT_FAILED_TO_START).contains(f), "{f}");
        }
        for f in ["`unit`", "`code`", "`started`"] {
            assert!(row(CHECK_START_UNCONFIRMED).contains(f), "{f}");
        }
        for w in pezate_exec_host::systemd_actions::FIXED_UNCONFIRMED_WORDS {
            let w = format!("`{w}`");
            assert!(row(CHECK_START_UNCONFIRMED).contains(&w), "{w}");
        }
        assert!(row(CHECK_START_UNCONFIRMED).contains("may have started, or not"));
    }

    #[test]
    fn the_table_names_the_fields_of_unit_inactive_and_the_check_before() {
        for f in pezate_exec_host::systemd::INACTIVE_MARKS
            .iter()
            .map(|m| format!("`{m}`"))
            .chain(
                [
                    "`plan_hash`",
                    "`unit`",
                    "`marks`",
                    "`sub_state`",
                    "`result`",
                    "`processes_read`",
                    "`not_loaded`",
                ]
                .map(String::from),
            )
        {
            assert!(row(CHECK_MARKS).contains(&f), "check_marks: {f}");
        }
        for code in [
            pezate_exec::UNIT_STILL_ACTIVE,
            pezate_exec::UNIT_PROCESSES_REMAIN,
        ] {
            assert!(row(CHECK_MARKS).contains(code), "{code}");
            assert!(pezate_exec::CHECK_VERDICTS.contains(&code), "{code}");
        }
        let changed = row(STATE_CHANGED);
        for f in [
            "`healthcheck_before`",
            "`profile`",
            pezate_exec::HEALTHCHECK_FAILED_BEFORE,
            pezate_exec::HEALTHCHECK_NOT_RUN_BEFORE,
        ] {
            assert!(changed.contains(f), "state_changed: {f}");
        }
    }
}

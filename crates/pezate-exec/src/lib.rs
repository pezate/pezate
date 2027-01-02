// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The executor's logic, without I/O.
//!
//! Everything the executor does to the machine goes through the [`Host`]
//! trait (PackageKit, systemd and snapper over D-Bus, file writes, checks),
//! so the rules here can be tested with a fake host. This crate holds:
//!
//! - acceptance of a procedure (V1, refused places, host binding),
//! - approval in one or two stages, bound to signed records,
//! - the checks just before running (V2),
//! - running the steps in order and rolling back on any failure,
//! - the second health check: after the steps pass, the
//!   procedure is `verifying` until [`Config::second_check_after`] has
//!   passed, then its `check` steps run again; a pass makes it `done`, a
//!   failure takes the same rollback path as a failed step.
//! - the default health checks, which the executor adds
//!   to every procedure whatever it says (see "The default health checks").
//! - the whole-state check after the apply: the package state is read just
//!   before and just after [`Host::apply`]; anything other than the
//!   transaction's changes is [`UNEXPECTED_PACKAGE_CHANGE`], saved with
//!   the differences and rolled back. No run starts while a package
//!   manager is at work ([`PACKAGE_MANAGER_BUSY`]), nor while dpkg left
//!   packages part-way in an earlier run ([`DPKG_INTERRUPTED`]).
//! - no rollback while a package manager is at work: every path that
//!   starts a rollback (a failed step or health check, a restart that
//!   finds a procedure `running`, a person's `pezate rollback`) first
//!   waits for the package manager to be free (see "The wait before a
//!   rollback").
//! - V1 refuses `hold` and `unhold` steps ([`HOLD_NOT_SUPPORTED`]): holds
//!   are not implemented, and refusing at once spares a snapshot.
//! - V1 and V2 check each package step against the package allow list
//!   (`allow.packages` and `allow.packages_all_security`,
//!   [`package_step_allowed`]), as they check unit steps against
//!   `allow.units`; a step outside it is [`PACKAGE_NOT_ALLOWED`].
//! - V1 asks the snapshot backend, reading only, whether the executor's
//!   user may take a snapshot ([`Host::snapshot_access`]); when it may
//!   not ([`SNAPSHOT_NOT_PERMITTED`]) the procedure is a hand-off, before
//!   anyone approves.
//! - stage 2 ([`hand_off`]): V1 refuses at its fences, then measures
//!   whether pezate can roll the procedure back. One it cannot (a file
//!   outside the snapshot, a boot part, a package not installed yet, a
//!   boot configuration a rollback does not take effect on, the `btrfs`
//!   program or snapper's permission missing) is stored as a hand-off
//!   for a person to run ([`Executor::hand_off`]), never approved or
//!   applied.
//! - V1 asks the host whether the executor itself, as its own user and in
//!   its own mount namespace, could write each `file` step's target
//!   ([`Host::file_writable`]). One it could not (inside the snapshot,
//!   but read-only in the executor's sandbox, such as under `/etc`) makes
//!   the procedure a hand-off ([`pezate_ipc::hand_off::EXECUTOR_CANNOT_WRITE`],
//!   cause [`FILE_STEP_NEEDS_HELPER`]), after the fences of every step;
//!   V2 asks again just before running, before step 0, and refuses (see
//!   [`FILE_STEP_NEEDS_HELPER`]). A procedure that becomes a hand-off is
//!   refused with [`HAS_XATTR`] when a file one of its file steps
//!   replaces has an extended attribute other than its SELinux label:
//!   written by hand, the file would lose it. It is refused with
//!   [`HAS_SELINUX_LABEL`] when such a file or its folder has an SELinux
//!   label, on which the step a person runs stops.
//! - V1 looks, without running it, whether the `btrfs` program the root
//!   rollback helper needs is there ([`Host::btrfs_present`]); when it is
//!   not ([`BTRFS_NOT_FOUND`]) the procedure is a hand-off.
//! - at step 0, just before the snapshot, the subvolume mounted as `/`
//!   ([`Host::root_subvolume`]) is recorded with the snapshot
//!   (`default_subvol_id`, `default_subvol_path`), for the root helper to
//!   check the default subvolume against; when it is unclear the run
//!   stops there with [`ROOT_MOUNT_UNCLEAR`], before anything changed.
//! - gate 1 of the boot-pin and boot-part checks ([`boot`]) at V1 and at V2 (before step 0):
//!   the boot configuration must let a rollback take effect
//!   ([`Host::boot_config`]), and no package change may install a new
//!   package or touch a boot part ([`Host::package_boot_class`]). At V1
//!   every finding of the gate makes the procedure a hand-off; at `show`
//!   and V2 the gate refuses as before.
//! - after the reboot of a rollback, the target recorded in the state must
//!   be the one the last `rollback_result` in the audit log names
//!   ([`check_logged`]), the booted subvolume must be known and be the
//!   target ([`check_landing`]; the default alone is never enough), and
//!   the running kernel must have its modules in the
//!   restored root ([`Host::running_kernel`],
//!   [`ROLLBACK_KERNEL_MISMATCH`]).
//! - after a rollback confirmed at the reboot, the baseline's units that are
//!   not active are reported (never started).
//! - the manual rollback a person signs (`pezate rollback`, see "The manual
//!   rollback").
//! - the report of units restarted outside the procedure (see "Units
//!   restarted outside the procedure").
//!
//! # The default health checks
//!
//! At the snapshot step, just before the snapshot is taken, the executor
//! measures a [`Baseline`] and saves it with the procedure, so that it
//! survives a restart and the second check compares with the same one:
//!
//! - the units the procedure restarts or reloads last ([`Operated`]): they
//!   must be running afterwards whatever they were before (a one-shot
//!   service passes when it ran after the step and succeeded);
//! - the `.service` units that a package of the transaction ships
//!   ([`Host::package_units`]), that no step touches and that are
//!   `active` (Debian maintainer scripts restart their own services):
//!   they must still be active;
//! - the TCP ports in the LISTEN state outside the kernel's ephemeral
//!   range, at most [`MAX_BASELINE_PORTS`] (the lowest; beyond that the
//!   baseline says it was truncated and only the recorded ports are
//!   checked);
//! - systemd's count of failed units (`NFailedUnits`), and the names of
//!   the units that are `failed`, sorted and without repeats, at most
//!   [`MAX_BASELINE_FAILED_UNITS`] ([`Host::failed_unit_names`]). Both
//!   rules apply: more failed units than at the baseline, or a unit
//!   failed by a name that was not failed then (even when as many others
//!   recovered), fails the check. Names are compared byte for byte, as
//!   listed. A baseline without a complete list of names (saved before it
//!   had one, more failed units than kept, or a name not of
//!   [`pezate_ipc::is_typed_unit_name`]'s form) compares the counts only,
//!   and `status` says so (`failed_units_names_unavailable`); a look that
//!   lists more failed units than it reads compares the names read
//!   (`failed_units_names_truncated`). At Protect-2 and above, and at an
//!   undeclared level ([`failed_names_required`]: the stricter of the
//!   level kept in the baseline and the level at the look), a count is
//!   not enough: a baseline without a complete list stops the run before
//!   the snapshot ([`FAILED_UNITS_NOT_LISTABLE`]), and a look without one
//!   fails the check. A baseline saved before it kept names is never
//!   filled in from a later look. The baseline also keeps the current run
//!   (`InvocationID`) of each failed unit it lists
//!   ([`Baseline::failed_runs`]); a unit failed then and failed again at
//!   a health check in another run is reported by name
//!   ([`pezate_ipc::UNIT_FAILED_AGAIN`], `status` `failed_units_again`),
//!   never a failure of the check. A unit whose run had no id or could
//!   not be read, then or at the check, is not reported;
//! - the hash of each health-check profile the procedure's `config_test`
//!   checks name, and of the `[healthcheck]` settings
//!   ([`Host::healthcheck_definitions`]).
//!
//! A baseline that cannot be measured stops the run before the snapshot
//! (nothing changed). Last in the baseline, each `config_test` profile
//! the procedure uses is run once; one that fails already stops the run
//! there too, with [`HEALTHCHECK_FAILED_BEFORE`] when the check ran and
//! failed, or [`HEALTHCHECK_NOT_RUN_BEFORE`] when it gave no verdict
//! (`unit_active` and
//! `unit_inactive` are not run before: the procedure may mean to change
//! what they check). At the first health check (after the last step that
//! is not a `check`, before the trailing `check` steps) and at the second,
//! before the procedure's own checks:
//!
//! 1. the health-check definitions are measured again; if any differs, or
//!    cannot be read, neither the old nor the new definitions are used:
//!    the procedure goes to `needs_attention` with
//!    [`CHECK_DEFINITIONS_CHANGED`], the executor pauses, and nothing is
//!    rolled back (whoever changed them is at work on the machine);
//! 2. every recorded unit must still be `active` (`unit_not_active`),
//!    every recorded port still listening (`port_closed`), the failed
//!    units no more than at the baseline, and no unit newly failed by
//!    name ([`FAILED_UNITS_INCREASED`]).
//!    A unit the procedure itself stops is not counted when it ends
//!    `failed`: its name, exactly as written, is the last unit step's
//!    name with the action `stop` and also the name of one of the
//!    procedure's `unit_inactive` checks (no alias or instance matching),
//!    and it was not `failed` at the baseline. It is marked
//!    [`check_mark::UNIT_STOPPED_FAILED`] instead (`check_marks`). Any
//!    other unit that became `failed` still counts.
//!    While a unit is on its way ([`UnitState::Starting`] or
//!    [`UnitState::Stopping`]) or a port is
//!    not listening yet, they look again every [`SETTLE_POLL_SECS`] until
//!    [`DefaultChecks::settle`] has passed on the executor's clock.
//!
//! Root can leave ports and units out (`[healthcheck] ignore_ports`,
//! `ignore_units`); these and `settle` are part of the settings hash, so
//! changing them during the wait is a definitions change.
//!
//! A procedure cannot remove or weaken these: nothing in its format names
//! them; it can only add checks. A measurement that fails (a bus error,
//! `/proc/net` unreadable) gives a code that is not one of
//! [`CHECK_VERDICTS`], as for the procedure's own checks.
//!
//! # Units restarted outside the procedure
//!
//! Something other than pezate (needrestart after a library upgrade, a
//! person, a timer) may restart services while a procedure runs. Just
//! before the first step, the executor reads every active `.service`
//! unit's `ActiveEnterTimestampMonotonic`
//! ([`Host::active_service_timestamps`], at most
//! [`MAX_TIMESTAMPED_UNITS`]); after the last step and its checks have
//! passed, it reads them again. A run that ends before that (a step, a
//! save or the first health check failed, or the check definitions
//! changed) reads them again at that point, before the rollback path
//! starts, so the report is saved with the `rolling_back` (or other end)
//! state. A run cut short by a stop of the executor is not measured: the
//! first read is in memory only, and the timestamps it would be compared
//! with may come from another boot. The second health check does not
//! measure again: the report was made when the steps passed. A unit active both times whose timestamp
//! changed is listed, unless the procedure restarted it itself: a unit a
//! step acts on, or a service of an upgraded package that the baseline
//! watches. The list (sorted, at most
//! [`pezate_ipc::MAX_RESTARTED_REPORTED`] names, with the count) is saved
//! with the procedure (`units_restarted_outside`; the daemon logs the
//! event of the same name). More units than the bound, or a read that
//! fails, saves the reason instead ([`TOO_MANY_UNITS`], or the host's
//! code) and compares nothing. Nothing fails or rolls back for it; a
//! host that cannot read timestamps reports nothing.
//!
//! # The second health check
//!
//! - The deadline is the executor's clock ([`Host::now`]) when the steps
//!   passed plus [`Config::second_check_after`], saved with the procedure.
//!   It is due when the clock reaches it, or at once when the clock reads
//!   earlier than when the wait began (it was set back) or a time cannot
//!   be read: a check runs early rather than never.
//! - While a procedure is `verifying`, no other procedure starts.
//! - Pause stops new runs only. A procedure already `verifying` still gets
//!   its second check when due while paused, and a failed check still
//!   starts the automatic rollback (in [`RollbackMode::Auto`]): the run
//!   was started before the pause, and holding its check would leave a
//!   changed machine unchecked for as long as the pause lasts. The pause
//!   does not stop that rollback; a person who does not want a failed
//!   procedure rolled back by itself configures [`RollbackMode::Manual`],
//!   where the failure leaves it `needs_attention` with
//!   [`ROLLBACK_MANUAL_REQUIRED`], and closes it with a signed keep ("Keeping
//!   a procedure as it is") or a signed rollback. The check is never
//!   skipped and the procedure never becomes `done` without it.
//! - The placement and polkit rules blocks stop new runs only; a due second
//!   check still runs (it reads only, and its failure is part of the run
//!   already started).
//! - After a restart ([`Executor::restore`]) the procedure is `verifying`
//!   again with the saved deadline; a deadline passed while the executor
//!   was down makes the check run at once. A check interrupted by the
//!   stop runs again. When the boot id differs from the one saved when the
//!   wait began, the machine rebooted meanwhile: the check still runs as
//!   planned, and the saved record says so (the daemon logs it).
//! - At the second check the default checks also read the restart
//!   counters of the units the procedure touched against the anchor kept
//!   when the first check passed (see the `restart_watch` module): a unit
//!   that restarted by itself [`restart_loop_fail_at`] times or more
//!   fails it with [`UNIT_RESTART_LOOP`] ([`RESTART_LOOP_FAIL`] on a
//!   host declared `PL0` or `PL1`, else [`RESTART_LOOP_FAIL_PROTECT2`];
//!   the stricter of the level when the wait began and now). It decides
//!   over another verdict of the default checks. A wait without an
//!   anchor (saved by an older version), one across a reboot and one on
//!   a host that cannot read the counters is reported as not watched
//!   (`status` `restart_watch`), never filled in later.
//!
//! It never runs anything the procedure does not name (the default checks
//! only read the machine), and never reads the planner's explanation.
//!
//! # The wait before a rollback
//!
//! Switching to the snapshot while dpkg (or rpm) is at work would overlap
//! with it: the update that failed may still be running (a cancel
//! PackageKit did not confirm in time, its owner gone), or another
//! package manager may have started since (unattended-upgrades, a
//! person's apt). So no rollback starts without one wait, the same
//! function on every path: it asks [`Host::package_manager_busy`] every
//! [`ROLLBACK_WAIT_POLL_SECS`] until it says free, for at most
//! [`ROLLBACK_WAIT_SECS`] by the executor's clock ([`Host::now`],
//! [`Host::sleep`]; a clock that cannot be read or was set back only
//! leaves the bound on the number of polls). An error from the check
//! counts as busy. Every wait is reported once
//! ([`Host::package_manager_waited`]; the daemon's audit event
//! `package_manager_wait`, whose `after` is the failure's code, or
//! `interrupted` at a restart, or [`MANUAL_ROLLBACK`]).
//!
//! The paths that start a rollback ([`Host::rollback`]), all through the
//! wait:
//!
//! - a failed step, a failed default check, a failed first or second
//!   health check, or a state that could not be saved during a run, in
//!   [`RollbackMode::Auto`];
//! - a restart ([`Executor::restore`]) that finds a procedure `running`;
//! - a person's signed rollback ([`Executor::rollback_manual`]).
//!
//! After an apply that may have left the package manager at work
//! ([`Host::apply_unsettled`]: PackageKit never said it had finished, or
//! said so without success while a package manager lock stayed held; or
//! [`OWNER_CHANGED_DURING_APPLY`]) the wait comes earlier, before the
//! package state is read back, and the rollback that follows uses its
//! answer (one wait, not two). A finish without success is not enough by
//! itself: PackageKit can answer a cancel with it while the dpkg it
//! started still runs, so the host settles it only once the locks are
//! free.
//!
//! If the package manager is still at work at the end of the wait,
//! nothing is rolled back. After a failure or at a restart the procedure
//! goes to `needs_attention` with
//! [`ROLLBACK_WAITING_PACKAGE_MANAGER_TIMEOUT`] (the failure's code kept
//! as its `failure`), the executor pauses, and a person rolls back with
//! `pezate rollback` once the package manager has finished. A manual
//! rollback is refused with the same code and changes nothing: the
//! procedure keeps its state, the record's id is not used up and the
//! rollback does not count towards the daily limit, so the person tries
//! again later. There is no way to force it.
//!
//! Where nothing is switched there is no wait: a failure before the
//! snapshot (nothing changed), [`RollbackMode::Manual`] (nothing is
//! started), and a restart that finds a procedure `rolling_back` (never
//! started again) or `awaiting_reboot` (only checked).
//!
//! # The auditor's result
//!
//! The auditor (a separate user, on its own socket) reads each waiting
//! procedure ([`Executor::audit_fetch`]) and sends one result
//! ([`Executor::audit_result`]); nothing is shown or approved before it.
//! The result is checked against the procedure: the steps exist
//! (`bad_step_index`), a mark on a script step names a line of its
//! canonical script or 0 (the whole step), a mark on another step only 0
//! ([`BAD_MARK_LINE`]), and the outcome fits ([`BAD_OUTCOME`]: a reason
//! exactly with `not_reviewed`; `no_level_b_steps` only without script
//! steps and without marks). Any failure refuses the whole result.
//!
//! Marks only add: they never remove a machine mark. A result of
//! `not_reviewed` is a strong mark on the whole procedure: the stage-1
//! record names the outcome and reason, and such a procedure always needs
//! the second stage, even with no marked step
//! ([`pezate_approval::record::Stage1::needs_second_stage`]). The record's
//! outcome and reason are compared with the stored result at approval and
//! again before running (`approval_does_not_match`).
//!
//! A procedure that waits longer than [`AUDIT_OVERDUE_SECS`] for the
//! auditor's result, by the executor's clock since it was accepted, is
//! marked overdue once ([`Executor::note_audit_overdue`]; the time is
//! saved with it, so a restart does not mark it again). The daemon tells
//! a person (the auditor is not running, not installed or broken); the
//! procedure is neither approved nor refused for it and still waits for
//! the result. A result that comes after the mark is recorded and shown
//! as any other, but the procedure is never approved automatically: it
//! waits for a person ([`auto::AUTO_AUDIT_OVERDUE`]). The mark stays with
//! the procedure. A procedure found waiting at a start without the time it
//! was accepted (a state saved before it was recorded) counts from that
//! start.
//!
//! # The diff backup
//!
//! On a host configured with `snapshot.backend = "diff-backup"` (declared
//! `PL0`), the restore point is a copy a root helper makes
//! of the previous `.deb` files and the configuration files of the
//! packages a procedure upgrades ([`RestorePoint::DiffCopy`], see
//! [`diff`]). It restores only those, never what a script or a file step
//! wrote: the fixed sentence [`diff::NOTICE`] says so on `show` and
//! `approve`, and the stage-1 record carries its SHA-256 with what the
//! copy holds ([`record::DiffCover`]). Only the root-only configuration
//! chooses it, never the default: on a host where a snapshot method is
//! available the notice adds [`diff::SNAPSHOT_AVAILABLE_NOTICE`], and its
//! digest with it. Automatic approval never runs with it, whatever the
//! file system ([`auto::POLICY_BACKEND_MISMATCH`]).
//!
//! - V1 hands off what the copy would not hold, every reason
//!   (`diff_backup_not_pl0`, the helper's store unusable, a step other
//!   than a package upgrade, a unit action or a check
//!   (`diff_step_not_saved`), a package not installed yet that the
//!   update pulls in, listed with its version
//!   (`new_package_on_diff_backup_host`, reason `new_package_unverified`),
//!   and the words of [`diff::not_covered`]).
//! - `show` and V2 measure the copy's terms again; V2 refuses another
//!   ([`diff::DIFF_COVER_CHANGED`]).
//! - Step 0 asks the package manager for the `.deb` files, hands the
//!   helper the signed input, and keeps its result; a refusal stops the
//!   run, nothing changed.
//! - Just before the apply, every package of the copy must still be at
//!   the version copied ([`diff::DIFF_STATE_MOVED_BEFORE_APPLY`]: the run
//!   ends, nothing applied, the copy closed through the helper). Just
//!   after it, exactly the copy's packages changed, each to its new
//!   version, or the procedure is marked [`diff::RESTORE_SAFETY_LOST`]
//!   ([`diff::DIFF_APPLY_MISMATCH`]) and never restored by pezate.
//! - A rollback starts the restore unit, in [`RollbackMode::Auto`] only
//!   (after an apply in `manual` a person decides), not when the host is
//!   no longer declared `PL0` or the backend changed, and only once the
//!   package manager is free. Its landing is read in the package state; a
//!   restore that may have changed the host and did not land is marked.
//! - A marked procedure is restored by hand with
//!   [`diff::by_hand_command`] (the `status` warning
//!   `diff_manual_restore_needed`). The signed `pezate rollback` does not
//!   start the helper.
//!
//! # The manual rollback
//!
//! A person rolls an applied procedure back to the snapshot the executor
//! recorded before it with a signed record
//! ([`pezate_approval::rollback`], sshsig namespace `pezate-rollback/1`,
//! separate from the approval namespace). [`Executor::show_rollback`]
//! issues the record, or hands out again the one issued less than
//! [`SHOW_REUSE_SECS`] ago while it is the same (as `show` does);
//! [`Executor::rollback_manual`] checks the signature over it and starts
//! the rollback. Both check, in this order:
//!
//! 1. the state: only `verifying`, `done` and `needs_attention`
//!    ([`ROLLBACK_STATE_NOT_ALLOWED`] otherwise);
//! 2. the most recently applied procedure only: no other procedure
//!    started running after this one ([`NEWER_PLAN_APPLIED`]; rolling an
//!    older one back would undo the newer ones too). The order is the
//!    apply sequence number given when a procedure enters `running`; a
//!    procedure saved before it was recorded has none, and when the order
//!    cannot be known the rollback is refused;
//! 3. the snapshot: recorded and still there, as the host checks it
//!    ([`Host::check_snapshot`]; [`SNAPSHOT_MISSING`] otherwise);
//! 4. one plan at a time: no other procedure running, rolling back,
//!    awaiting a reboot or `verifying` ([`ANOTHER_PLAN_ACTIVE`]);
//! 5. at most [`MAX_MANUAL_ROLLBACKS_PER_DAY`] manual rollbacks in 24
//!    hours by the executor's clock ([`ROLLBACK_LIMIT_REACHED`]).
//!
//! `rollback_manual` then checks that the record issued is still the one
//! those facts give (state and snapshot unchanged), the signature against
//! the signers in `signers.d` now (read again; one is enough), the record's `not_after` (10
//! minutes after the issue) and that its id was never used. The id goes
//! to the same store as approval ids (ids are random and never repeat, so
//! one store refuses any reuse across kinds and is forgotten by the same
//! rule). Then the procedure goes to `rolling_back` (saved with the
//! signer's key fingerprint) and takes the same path to [`Host::rollback`]
//! as a failure does. Just before that, it waits for the package manager
//! (see "The wait before a rollback"); if it stays at work the request is
//! refused with [`ROLLBACK_WAITING_PACKAGE_MANAGER_TIMEOUT`] and nothing
//! changes. `[rollback] mode` does not apply: this is a
//! person's explicit act. Cancelling a rollback is not offered in v1
//! ([`ROLLBACK_CANCEL_NOT_SUPPORTED`]).
//!
//! # The host hold
//!
//! `paused` is only the switch a person or automation turns with `pause`
//! and `resume`. Apart from it, no procedure starts while the host holds
//! ([`Executor::holds`]): while a procedure is `awaiting_reboot` or
//! `rolling_back` (until the reboot and the landing check are over), or
//! while a procedure is `needs_attention` for a reason that `resume` may
//! not clear ([`attention_class`]). [`Executor::run_next`] then starts
//! nothing (an approved procedure waits, still approved), V2 refuses with
//! [`HOST_BLOCKED`] should it be reached, and [`Executor::resume`] is
//! refused with [`HOST_BLOCKED`] and changes nothing. A hold ends only
//! with that procedure's own signed action (a signed `pezate rollback`,
//! or for class B a signed `pezate keep`, see "Keeping a procedure as
//! it is") or, for one that awaits a reboot, the check after the reboot.
//!
//! What a person is told of a `needs_attention` procedure is its display
//! class ([`restore_class`], one fixed table): `recovery_required`
//! (nothing was switched back; the host may be partly changed),
//! `rollback_failed` (a rollback was tried and
//! the landing is known to be wrong, or the helper refused before any
//! change) or `state_unknown` (whether a switch happened, or where the
//! host is, is not known; every reason not in the table). It is shown,
//! with its fixed sentence, by `status`, the notification and the audit
//! line; it changes neither the state nor the hold.
//!
//! # Keeping a procedure as it is
//!
//! A procedure `needs_attention` for a class B reason
//! ([`PLAN_ACTION_REASONS`]: a manual rollback mode, a wait for the
//! package manager that timed out, check definitions changed, a rollback
//! that could not be recorded, a stop without a restore point, and a diff
//! restore the helper refused before it changed anything, such as
//! `diff_copy_mismatch`, `diff_state_moved`, `diff_restore_busy` or
//! `diff_previous_deb_missing`, after which a person restores by hand)
//! may be closed without a rollback by a person
//! who checked the machine, with a signed record
//! ([`pezate_approval::keep`], sshsig namespace `pezate-keep/1`, apart
//! from the approval and rollback namespaces). [`Executor::show_keep`]
//! issues the record and keeps it with the procedure, or hands out again
//! the one issued less than [`SHOW_REUSE_SECS`] ago while it is the same;
//! the executor writes every field from its state (host, procedure, hash,
//! state, the reason it stopped for) except `person_reason`, the one
//! choice the person makes ([`pezate_approval::keep::PERSON_REASONS`]).
//! [`Executor::keep_as_is`] takes only a signature, never a record: it
//! rebuilds the kept record from the state now and refuses with
//! `record_mismatch` before it looks at the signature, then checks the
//! signature against `signers.d` now, `not_after` and the single use of
//! the id (the same store as approval ids). With `second_signer =
//! "other"` a second signature by another key over the same record is
//! needed: the first is kept with the record until the second comes,
//! and while it waits [`Executor::show_keep`] refuses another
//! `person_reason` with [`KEEP_AWAITS_SECOND`] rather than drop it. As
//! for an approval, a signed keep is refused while the state lies where
//! a rollback would rewind it ([`Executor::recheck_placement`]): the used
//! ids would go back with it.
//!
//! Only class B is accepted, before the record is issued and again right
//! before the procedure is closed; class C, `rollback_unverified` and a
//! diff restore that may have changed the host (`diff_restore_incomplete`,
//! the daemon's `diff_*` codes for its unit) among them, a procedure with
//! the mark `restore_safety_lost` whatever its reason, and every other
//! state are refused with [`KEEP_STATE_NOT_ALLOWED`]
//! (a class C machine may not be where it was rolled back to; there is no
//! mark yet to tell it safe again). A host whose machine-id changed since
//! the first start ([`Executor::set_host_id_cloned`]) is refused with
//! `host_id_cloned`: a copy holds the same record and not the used ids.
//!
//! The procedure then becomes `done` with the reason [`KEPT_AS_IS`] and
//! the record's facts ([`KeptAsIs`]: who signed, `person_reason`, the
//! approval id, the reason it stopped for, when). The rule: a kept
//! procedure counts as applied, never as rolled back. It is the newest
//! applied procedure, so its own restore point is the newest one a
//! rollback may go to, and it counts as newer for [`NEWER_PLAN_APPLIED`]
//! (an older procedure can no longer be rolled back by hand); it adds
//! nothing to the rollback counts and does not end a run of automatic
//! rollbacks. Keeping changes nothing on the machine, and `paused` stays
//! as it was.
//!
//! # The count limits
//!
//! The executor counts, itself and from its own clock ([`Host::now`]),
//! never from what the planner or a client says:
//!
//! - the procedures that entered `running` in the last 24 hours
//!   ([`MAX_APPLIES_PER_DAY`], [`LimitKind::AppliesPerDay`]);
//! - the rollbacks started in the last 24 hours, every path together
//!   ([`MAX_ROLLBACKS_PER_DAY`], [`LimitKind::RollbacksPerDay`]): a
//!   rollback counts once the package manager is free, just before
//!   `rolling_back` is saved, whatever its result; one that never starts
//!   (the package manager stayed at work, `[rollback] mode = "manual"`,
//!   nothing to roll back to, or a state that could not be saved) does not;
//! - the automatic rollbacks since the last procedure `done` or `resume`
//!   ([`MAX_CONSECUTIVE_AUTO_ROLLBACKS`]).
//!
//! The window slides: a time counts while it is less than 24 hours before
//! the clock now. A time that cannot be read counts, and so does every
//! time while the clock cannot be read (not a time, or the far future the
//! host answers for a broken clock). A time later than now (noted while
//! the clock ran ahead, or could not be read) counts, and is rewritten as
//! now and saved once the clock can be read (at each [`Executor::run_next`]
//! and manual rollback check, and at a start), so it leaves the window 24
//! hours after the clock is right again. The same rewrite applies to the
//! manual rollbacks' times. Each record keeps at most [`MAX_LIMIT_RECORD`] times. They live
//! in the executor's state, outside what a rollback switches, so a
//! rollback does not reset them; neither does a restart.
//!
//! The limits stop new applies only. While one of the first two is
//! reached, [`Executor::run_next`] starts nothing: an approved procedure
//! waits, still approved, and runs once the window reopens (if its
//! approval has not expired meanwhile, which V2 refuses as before).
//! Submissions and approvals are still taken (within `max_pending`).
//! `status` gives a warning per limit reached and when the window
//! reopens. A rollback is never refused or held for a limit: automatic
//! rollbacks always go ahead, and a person's signed rollback is bound only
//! by its own [`MAX_MANUAL_ROLLBACKS_PER_DAY`].
//!
//! While the executor is paused (by a person or by itself), the limits
//! are still counted and still held, the same as when it is not: every
//! rollback that starts is noted, `status` warns of each limit reached,
//! and each [`Executor::run_next`] (which starts nothing while paused)
//! still saves which limits hold an approved procedure ([`LimitHold`]),
//! so the audit log gets `budget_exceeded` when the hold begins or
//! changes during the pause. This is the side that fails closed: a pause
//! never hides that a limit is reached, the hold read after a `resume`
//! is the one already logged, and neither a pause nor a `resume` resets a
//! count (only the time does). Nothing else depends on the hold: what
//! starts after a `resume` is decided again at that [`Executor::run_next`].
//!
//! The rollback that brings the automatic ones to
//! [`MAX_CONSECUTIVE_AUTO_ROLLBACKS`] still goes ahead, and the executor
//! pauses with [`PauseReason::ConsecutiveAutoRollbacks`]. Only a person's
//! `resume` clears it (and the run of automatic rollbacks); a restart or
//! the time does not. A manual rollback is not automatic and does not add
//! to the run.
//!
//! # Ended procedures
//!
//! A procedure that has ended (`done`, `rejected`, `expired`, `invalid`,
//! `rolled_back`) stays in the saved state for [`KEEP_ENDED_SECS`] after
//! it ended, and at most [`MAX_ENDED_KEPT`] of them stay, the oldest
//! leaving first, when a procedure is accepted and at a start. No other
//! state ever leaves. A `done` procedure a person may still roll back
//! stays, and so does the newest `rolled_back` procedure behind each of
//! its warnings in `status`. The order check of a manual rollback
//! ([`NEWER_PLAN_APPLIED`]) and the count limits answer as before; the
//! audit log keeps every procedure (`plan_removed` when one leaves).

use std::collections::{BTreeMap, BTreeSet};

use hand_off::{HandOff, Measured};
use pezate_approval::{record, Signer};
use pezate_ipc::hand_off::{self as ho, HandOffState, NewPackage};
use pezate_ipc::State;
use pezate_plan_model::{
    self as plan, CheckKind, CheckStep, PackageAction, Procedure, Step, UnitAction,
};
use serde::{Deserialize, Serialize};

pub mod auto;
mod auto_run;
pub mod boot;
pub mod data_judge;
pub mod diff;
pub mod hand_off;
pub mod marks;
pub use pezate_plan_input::origin;
mod prune;
mod renamed;
mod restart_watch;
pub use prune::{KEEP_ENDED_SECS, MAX_ENDED_KEPT};
pub use renamed::{SetAside, PLAN_WORDS_RENAMED, RENAMED_WORDS};
pub use restart_watch::{
    is_invocation_id, restart_loop_fail_at, RestartCount, RestartRead, RESTART_LOOP_FAIL,
    RESTART_LOOP_FAIL_PROTECT2, UNIT_RESTART_LOOP,
};
// The refused places for `file` steps, kept with the procedure format.
pub use pezate_plan_model::paths;

/// The marks a passed `unit_inactive` check may carry
/// ([`Host::take_check_marks`]), the codes of `status`'s `check_marks`.
pub use pezate_ipc::check_mark;
pub use pezate_ipc::PartwayState;

pub use boot::{BootFinding, BootRefusal, RunningKernel};
use marks::Marks;
pub use pezate_approval::record::RestoreBackend;
pub use pezate_rollback_core::place::{
    FS_TYPE_NOT_ALLOWED, NOT_BLOCK_DEVICE, PLACE_MOUNTINFO_UNREADABLE,
};
pub use pezate_rollback_core::subvol::{RootSubvolume, FS_TREE_ID, MAX_SUBVOL_PATH};
use pezate_rollback_core::subvol::{FIRST_SUBVOL_ID, LAST_SUBVOL_ID};

// The resolution and its facts, shared with the root helpers.
pub use pezate_plan_input::{Change, Resolution};

/// Hash of a resolution, independent of the order the host listed it in.
/// ([`pezate_plan_input::txn_hash`], with the executor's error.)
pub fn txn_hash(res: &Resolution) -> Result<String, Refused> {
    pezate_plan_input::txn_hash(res).map_err(|_| no("serialize"))
}

/// What the host knows about a path, read without following links.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileInfo {
    /// Something exists at the path.
    pub exists: bool,
    /// It has any execute bit set.
    pub executable: bool,
    /// The path is inside what the snapshot covers (same subvolume), so a
    /// rollback restores it.
    pub in_snapshot: bool,
    /// A regular file is there with an extended attribute other than its
    /// SELinux label (`security.selinux`), or one whose attribute names
    /// could not be listed. A file step that a person writes by hand (a
    /// hand-off) would lose them, so such a procedure is refused with
    /// [`HAS_XATTR`] instead of stored. `false` when nothing is there.
    pub other_xattr: bool,
}

/// Where a `file` step's target lies, once it passed the fences
/// ([`Executor`]'s V1 and V2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileTarget {
    /// Inside the snapshot, and the executor itself can write it.
    Writable,
    /// Outside the snapshot: at V1 the procedure is a hand-off
    /// (`outside_restore_scope`, cause `outside_snapshot`); V2 refuses.
    OutsideSnapshot,
    /// Inside the snapshot, but the executor itself cannot write it: at
    /// V1 the procedure is a hand-off (`executor_cannot_write`, cause
    /// [`FILE_STEP_NEEDS_HELPER`]); V2 refuses.
    NeedsHelper,
}

/// An error from the host. The code goes to the audit log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostError {
    /// Stable code.
    pub code: &'static str,
}

/// The package state of the machine, read once so that every comparison in
/// one check sees the same copy.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Packages {
    /// Hash of the installed packages, computed the same way as the planner.
    pub inventory_hash: String,
    /// Installed version by package name. Names in `ambiguous` are not here.
    pub installed: BTreeMap<String, String>,
    /// Names installed for several architectures with different versions.
    /// Any step or check about one of them refuses with `ambiguous_arch`.
    pub ambiguous: Vec<String>,
    /// Packages on hold (apt-mark hold, dnf versionlock).
    pub held: Vec<String>,
    /// Names with an entry the package manager left part way, with the
    /// state (the least finished one when several entries of the name
    /// are part way). Such an entry is not installed, so this never adds
    /// to `installed`; it is only reported ([`package_deltas`]), and no
    /// check reads it.
    pub partway: BTreeMap<String, pezate_ipc::PartwayState>,
}

impl Packages {
    /// The installed version of `name`, `None` when not installed. Refuses
    /// with `ambiguous_arch` rather than pick one architecture's version.
    pub fn version(&self, name: &str) -> Result<Option<&str>, HostError> {
        if self.ambiguous.iter().any(|n| n == name) {
            return Err(HostError {
                code: "ambiguous_arch",
            });
        }
        Ok(self.installed.get(name).map(String::as_str))
    }
}

/// What a rollback achieved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rollback {
    /// The machine is back to the snapshot.
    Done,
    /// The rollback is set to take effect at the next reboot (checked
    /// after the boot).
    NeedsReboot,
}

/// Where a directory lies against the subvolume mounted as `/`, which is
/// what the snapshot holds ([`Host::same_subvolume_as_root`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placement {
    /// The same btrfs subvolume as `/`: a rollback rewinds it.
    InsideRoot,
    /// Another subvolume, or another file system: a rollback leaves it.
    Separate,
    /// Nothing is at the path.
    Missing,
    /// It could not be told; the code says why. Treated as inside for the
    /// state and audit log directories. Among the places the approval
    /// screen lists, [`FS_OWN_STORAGE`] counts as outside,
    /// [`SANDBOX_HIDDEN`] as likely outside
    /// ([`PlacementReport::outside_sandbox_hidden`]), and
    /// [`FS_TYPE_UNKNOWN`] as not checked
    /// ([`PlacementReport::outside_unchecked`]).
    Unknown(&'static str),
}

/// The [`Placement::Unknown`] code of a directory on another device than
/// `/` whose file system keeps its data apart from every local block
/// device: on another machine (NFS, SMB/CIFS, Ceph, 9p), in a ZFS pool,
/// or in memory (tmpfs, ramfs). The snapshot cannot hold it, so the
/// approval screen lists it as outside ([`PlacementReport::outside`]).
/// For the state and audit log directories it stays unknown and blocks
/// new runs: memory is lost at a reboot, and a share may not be ours.
pub const FS_OWN_STORAGE: &str = "fs_own_storage";

/// The [`Placement::Unknown`] code of a directory on another device than
/// `/` whose file system is none of btrfs, ext2/3/4, XFS and those of
/// [`FS_OWN_STORAGE`]: overlayfs, FUSE, or an unknown type. A stacked or
/// user-space file system may keep its data in the root subvolume, so
/// the approval screen lists it as not checked
/// ([`PlacementReport::outside_unchecked`]), never as outside.
pub const FS_TYPE_UNKNOWN: &str = "fs_type_unknown";

/// The [`Placement::Unknown`] code of a directory on btrfs, ext2/3/4 or
/// XFS when `/` is not btrfs: there is no snapper rollback of `/` to
/// rewind it. Blocks new runs like every unknown placement, except on a
/// host configured with `snapshot.backend = "none"` when both the state
/// and the audit log directories have exactly this answer
/// ([`Executor::check_placement`]).
pub const ROOT_NOT_BTRFS: &str = "root_not_btrfs";

/// The [`Placement::Unknown`] code of a directory the executor's own
/// sandbox hides (`ProtectHome=` covers `/home` and `/root` with an empty
/// tmpfs): the host's directory cannot be checked, and it is probably
/// outside the rollback. Among the places the approval screen lists, it
/// is treated as outside, saying that it could not be checked
/// ([`PlacementReport::outside_sandbox_hidden`]). For the state and audit
/// log directories it stays unknown and blocks new runs.
pub const SANDBOX_HIDDEN: &str = "sandbox_hidden";

impl Placement {
    /// A stable name for the audit log.
    pub fn code(self) -> &'static str {
        match self {
            Placement::InsideRoot => "inside_root",
            Placement::Separate => "separate",
            Placement::Missing => "missing",
            Placement::Unknown(_) => "unknown",
        }
    }
}

/// Which snapshot the machine boots next and which one it booted, as the
/// snapshot backend reports them ([`Host::snapshot_position`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SnapshotPosition {
    /// The snapshot of the default subvolume, used at the next boot.
    pub default: Option<String>,
    /// The snapshot mounted as `/` now.
    pub booted: Option<String>,
}

/// The executor's state directory, its audit log directory and the
/// journal, measured once at start ([`Executor::check_placement`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlacementReport {
    /// The state directory.
    pub state: Placement,
    /// The audit log directory.
    pub log: Placement,
    /// [`JOURNAL_DIR`].
    pub journal: Placement,
    /// Every measured directory that is [`Placement::Separate`], or
    /// `Unknown(`[`FS_OWN_STORAGE`]`)` among [`SEPARATE_CANDIDATES`],
    /// sorted; `None` when the state and log directories could not be
    /// measured.
    pub outside: Option<Vec<String>>,
    /// Every measured directory among [`SEPARATE_CANDIDATES`] that is
    /// `Unknown(`[`FS_TYPE_UNKNOWN`]`)` (overlayfs, FUSE, an unknown
    /// type): not checked, and maybe outside the snapshot. Sorted; never
    /// in [`Self::outside`] or [`Self::outside_sandbox_hidden`]; empty
    /// when [`Self::outside`] is `None`.
    pub outside_unchecked: Vec<String>,
    /// Every measured directory among [`SEPARATE_CANDIDATES`] that is
    /// `Unknown(`[`SANDBOX_HIDDEN`]`)`: the executor's sandbox hides the
    /// host's directory, so it cannot be checked, and it is treated as
    /// outside the snapshot. Sorted; never in [`Self::outside`] or
    /// [`Self::outside_unchecked`]; empty when [`Self::outside`] is `None`.
    pub outside_sandbox_hidden: Vec<String>,
    /// Why no new run starts, if one of them is not separate:
    /// [`STATE_INSIDE_SNAPSHOT`] or [`STATE_LOCATION_UNKNOWN`].
    pub blocked: Option<&'static str>,
    /// A fixed detail of [`Self::blocked`]: one of [`PLACEMENT_DETAILS`]
    /// and [`PLACEMENT_UNKNOWN_DETAILS`] from [`Host::placement_rule`], or
    /// [`SAME_SUBVOLUME`], [`PLACE_MISSING`] or the [`Placement::Unknown`]
    /// code from [`Host::same_subvolume_as_root`]. `None` when not blocked.
    pub detail: Option<&'static str>,
}

/// Where journald keeps a persistent journal.
pub const JOURNAL_DIR: &str = "/var/log/journal";

/// Directories often made separate subvolumes or file systems, measured at
/// start so that the approval screen can name the ones a rollback leaves
/// alone. Those not present are skipped.
pub const SEPARATE_CANDIDATES: &[&str] = &[
    "/home",
    "/opt",
    "/root",
    "/srv",
    "/usr/local",
    "/var",
    "/var/cache",
    "/var/lib",
    "/var/log",
    JOURNAL_DIR,
    "/var/spool",
    "/var/tmp",
];

/// No new run: the state or audit log directory is in the root subvolume.
pub const STATE_INSIDE_SNAPSHOT: &str = pezate_ipc::warning::STATE_INSIDE_SNAPSHOT;
/// No new run: where the state or audit log directory lies is unknown.
pub const STATE_LOCATION_UNKNOWN: &str = pezate_ipc::warning::STATE_LOCATION_UNKNOWN;

/// The placement rule's detail ([`Host::placement_rule`]): the path is
/// under no mount point but `/` (a nested subvolume only created below
/// `/` is here too: a default-subvolume rollback shows it empty).
pub const NOT_SEPARATELY_MOUNTED: &str = "not_separately_mounted";
/// The mount that holds the path is the subvolume of `/` (the same
/// `st_dev`, or the same subvolume in mountinfo): a bind of `/` itself.
pub const SAME_SUBVOLUME: &str = "same_subvolume";
/// `/etc/fstab` has no line for the mount point.
pub const NOT_IN_FSTAB: &str = "not_in_fstab";
/// The fstab line for the mount point names another device, another
/// type or another subvolume than mountinfo shows, or there are several.
pub const FSTAB_MISMATCH: &str = "fstab_mismatch";
/// The fstab line for the mount point has `noauto`: mounted by hand now,
/// it is not mounted at the boot after a rollback.
pub const FSTAB_NOAUTO: &str = "fstab_noauto";
/// A mount listed after the one that holds the path, on the path or one
/// of its ancestors, hides it: the path does not show that mount.
pub const MOUNT_COVERED: &str = "mount_covered";
/// The fstab line of a btrfs mount has neither `subvol=` nor `subvolid=`:
/// it mounts the default subvolume, which a rollback switches.
pub const FSTAB_SUBVOL_MISSING: &str = "fstab_subvol_missing";
/// `/etc/fstab` cannot be read, or is not of the shape gate 1 accepts.
pub const PLACE_FSTAB_UNREADABLE: &str = "fstab_unreadable";
/// The device the fstab line names (`UUID=`, `LABEL=`) could not be
/// matched with the mount's, as nothing said which it is.
pub const FSTAB_DEVICE_UNCHECKED: &str = "fstab_device_unchecked";
/// The path or the root cannot be opened or stat'ed (no link followed).
pub const PLACE_STAT_FAILED: &str = "stat_failed";
/// Nothing is at the path.
pub const PLACE_MISSING: &str = "missing";

/// Every detail of the placement rule that means the place was told and
/// is refused: with [`STATE_INSIDE_SNAPSHOT`].
pub const PLACEMENT_DETAILS: &[&str] = &[
    NOT_SEPARATELY_MOUNTED,
    SAME_SUBVOLUME,
    FS_TYPE_NOT_ALLOWED,
    NOT_BLOCK_DEVICE,
    NOT_IN_FSTAB,
    FSTAB_MISMATCH,
    FSTAB_SUBVOL_MISSING,
    FSTAB_NOAUTO,
    // An fstab line with `x-systemd.automount`.
    boot::FSTAB_AUTOMOUNT,
    MOUNT_COVERED,
];
/// Every detail of the placement rule that means the place could not be
/// told: with [`STATE_LOCATION_UNKNOWN`].
pub const PLACEMENT_UNKNOWN_DETAILS: &[&str] = &[
    PLACE_FSTAB_UNREADABLE,
    FSTAB_DEVICE_UNCHECKED,
    PLACE_MOUNTINFO_UNREADABLE,
    PLACE_STAT_FAILED,
    PLACE_MISSING,
];

/// The code a placement rule detail is refused with:
/// [`STATE_LOCATION_UNKNOWN`] for [`PLACEMENT_UNKNOWN_DETAILS`] and any
/// detail not listed, else [`STATE_INSIDE_SNAPSHOT`].
pub fn placement_code(detail: &str) -> &'static str {
    if PLACEMENT_DETAILS.contains(&detail) {
        STATE_INSIDE_SNAPSHOT
    } else {
        STATE_LOCATION_UNKNOWN
    }
}

/// No new run: `/etc/pezate/polkit-applied` is missing or invalid.
pub const POLKIT_RULES_NOT_APPLIED: &str = pezate_ipc::warning::POLKIT_RULES_NOT_APPLIED;
/// No new run: the polkit rules were generated from other rule inputs or
/// another template than the configuration in force.
pub const POLKIT_RULES_OUTDATED: &str = pezate_ipc::warning::POLKIT_RULES_OUTDATED;

/// The result of the polkit rules check ([`Executor::set_rules_check`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RulesReport {
    /// Why no new approval or run, if so: [`POLKIT_RULES_NOT_APPLIED`] or
    /// [`POLKIT_RULES_OUTDATED`]. `None` when the record matches.
    pub blocked: Option<&'static str>,
    /// A stable code saying more (for example `not_found` or
    /// `bad_polkit_applied`); `None` when the record matches.
    pub detail: Option<&'static str>,
}

impl RulesReport {
    /// The record matches the configuration.
    pub const APPLIED: RulesReport = RulesReport {
        blocked: None,
        detail: None,
    };
}

/// Reads `/etc/pezate/polkit-applied` and compares it with the
/// configuration in force. Installed by the daemon; this crate does no I/O.
pub type RulesCheck = Box<dyn FnMut() -> RulesReport>;

/// V1: the planner made the procedure from a configuration other than the
/// one the executor loaded at its start (the sha256 in `submit` differs
/// from the executor's). Refused before any allow-list check, so the
/// reason is this and not, for example, `path_not_allowed`. The
/// executor's own configuration still decides what is allowed; the hash
/// only gives the clearer reason. Restart `pezated-exec` once no
/// procedure is running.
pub const CONFIG_STALE: &str = "config_stale";

/// V1: the snapshot backend refuses the executor's user (snapper answered
/// `no_permissions` to a read it permission-checks as it checks taking a
/// snapshot: `pezate-exec` is not in the root config's `ALLOW_USERS`).
/// Refused when a procedure with a snapshot step is submitted, before a
/// person is asked to approve it, since the run would stop at its first
/// step. Also the warning [`pezate_ipc::warning::SNAPSHOT_NOT_PERMITTED`]
/// in `status` while the last check said so. Root fixes it with
/// `snapper -c root set-config "ALLOW_USERS=<existing users> pezate-exec"`;
/// no restart is needed.
pub const SNAPSHOT_NOT_PERMITTED: &str = "snapshot_not_permitted";

/// The code a snapshot backend gives when it refuses the executor's user
/// ([`Host::snapshot_access`]).
pub const SNAPSHOT_NO_PERMISSIONS: &str = "no_permissions";

/// V1 and `status`: neither `/usr/bin/btrfs` nor `/usr/sbin/btrfs` is an
/// executable regular file ([`Host::btrfs_present`]), so the root rollback
/// helper could not read the default subvolume and no rollback could run.
/// Checked at the daemon's start and again when a procedure is submitted,
/// without running the program; a procedure is refused with this code
/// before anyone approves it, and `status` gives the warning
/// [`pezate_ipc::warning::BTRFS_NOT_FOUND`]. Installing `btrfs-progs`
/// clears it at the next check; no restart is needed.
pub const BTRFS_NOT_FOUND: &str = pezate_ipc::warning::BTRFS_NOT_FOUND;

/// Step 0: the mount of `/` the executor sees (`/proc/self/mountinfo`) is
/// not one btrfs subvolume with an ID and path the root rollback helper
/// accepts ([`RootSubvolume::new`]): no such line, or stacked lines for `/`
/// that differ in type, device, ID or path; or it could not be read
/// ([`Host::root_subvolume`]). The run stops before the snapshot is
/// taken, so nothing changed, and nothing is recorded.
pub const ROOT_MOUNT_UNCLEAR: &str = "root_mount_unclear";

/// The reason of a procedure whose rollback switch may or may not have
/// happened (`pezated_exec::rollback::OUTCOME_UNKNOWN`: the helper started
/// `snapper rollback`, or could not verify the default it left). While a
/// procedure is `needs_attention` with it, `status` gives the warning
/// [`pezate_ipc::warning::ROLLBACK_OUTCOME_UNKNOWN`], whose fixed sentence
/// says what to check ([`ROLLBACK_OUTCOME_UNKNOWN_ACTION`]).
pub const ROLLBACK_OUTCOME_UNKNOWN: &str = pezate_ipc::warning::ROLLBACK_OUTCOME_UNKNOWN;

/// What a person checks when a rollback's switch may have happened: the
/// same fixed text as the root helper's own journal line
/// (`pezate_rollback::UNVERIFIED_ACTION`).
pub const ROLLBACK_OUTCOME_UNKNOWN_ACTION: &str =
    "check with btrfs subvolume get-default / and snapper list before rebooting";

/// V2: the configuration could not be read again just before a run
/// (missing, unreadable or invalid), so whether it still allows the
/// procedure is not known. The procedure becomes `invalid`.
pub const CONFIG_UNREADABLE_AT_RUN: &str = "config_unreadable_at_run";

/// The allow lists of the configuration on disk now, as the executor uses
/// them (the same mapping as at start).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AllowLists {
    /// `[allow] file_paths`.
    pub file_allow: Vec<String>,
    /// `[allow] units`.
    pub unit_allow: Vec<String>,
    /// `[allow] packages`.
    pub package_allow: Vec<String>,
    /// `[allow] packages_all_security`.
    pub packages_all_security: bool,
    /// The names of `[healthcheck] profiles`.
    pub healthcheck_allow: Vec<String>,
}

/// What the read of the configuration just before a run (V2) gives: the
/// allow lists of the file on disk now, and the sha256 of the bytes read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConfigOnDisk {
    /// The allow lists, mapped as at start.
    pub allow: AllowLists,
    /// [`pezate_plan_model::config_hash::sha256`] of the bytes read
    /// (`sha256:<hex>`), compared with the one loaded at start
    /// ([`Executor::set_config_sha256`]).
    pub config_sha256: String,
    /// `host.protection_level` of the file now, read by the same strict
    /// reading as at start; V2 applies only when it is `PL0` or `PL1`.
    pub protection_level: Declaration,
}

/// V2: the configuration on disk is not the one the executor loaded at
/// start (its sha256 differs, whatever line changed). The procedure
/// becomes `invalid` before step 0, nothing taken and nothing changed:
/// a snapshot taken now would hold a configuration the running executor
/// never read, and a rollback to it would bring that configuration (a
/// restore backend, a second signer rule) into force without anyone
/// having chosen it. Restart the executor to load the file, then approve
/// again. The same code `pezate status` shows for the file on disk.
pub const EXECUTOR_CONFIG_STALE: &str = pezate_plan_model::config_hash::EXECUTOR_CONFIG_STALE;

/// Reads the configuration again just before a run (V2) and gives its
/// allow lists and the sha256 of the bytes read; any error is
/// [`CONFIG_UNREADABLE_AT_RUN`]. Installed by the daemon
/// ([`Executor::set_config_reread`]); this crate does no I/O.
pub type ConfigReread = Box<dyn FnMut() -> Result<ConfigOnDisk, &'static str>>;

/// The approvers' keys could not be read again from `signers.d` (missing
/// permission, a link, a wrong owner or mode, a bad key file, a duplicate
/// key), so whether a signature is still trusted is not known. The signed
/// request is refused; a run is refused and the procedure becomes
/// `invalid`. Nothing read before is used instead.
pub const SIGNERS_UNREADABLE: &str = "signers_unreadable";

/// Reads the approvers' keys again from `signers.d`, with every check of
/// the start, and gives them with the hash of their files (the same hash
/// as [`Executor::set_signers_hash`] takes). Installed by the daemon
/// ([`Executor::set_signers_reread`]); this crate does no I/O.
pub type SignersReread = Box<dyn FnMut() -> Result<(Vec<Signer>, String), &'static str>>;

/// The set of approvers' key fingerprints changed since the last read
/// ([`Executor::take_signers_change`]). Fingerprints only, never keys.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignersChange {
    /// Fingerprints now trusted that were not before, sorted.
    pub added: Vec<String>,
    /// Fingerprints trusted before that are not now, sorted.
    pub removed: Vec<String>,
    /// The hash of the key files now.
    pub signers_hash: String,
    /// How many keys are trusted now (0: every signature is refused with
    /// `unknown_signer`).
    pub key_count: usize,
}

/// After a rollback switched: the default the switching side reported is
/// missing or is not the backend's default. Also after a reboot when no
/// target was recorded.
pub const ROLLBACK_TARGET_UNKNOWN: &str = "rollback_target_unknown";
/// After a reboot: the default subvolume is not the recorded target.
pub const ROLLBACK_DEFAULT_MISMATCH: &str = "rollback_default_mismatch";
/// After a reboot: the booted subvolume is not the recorded target.
pub const ROLLBACK_NOT_BOOTED: &str = "rollback_not_booted";
/// After a reboot: the booted subvolume is not known, so whether the
/// snapshot started cannot be told; or the running kernel could not be
/// checked ([`boot::check_kernel`]).
pub const ROLLBACK_UNVERIFIED: &str = "rollback_unverified";
/// After a reboot: the running kernel has no modules in the restored
/// root ([`boot::ROLLBACK_KERNEL_MISMATCH`]).
pub const ROLLBACK_KERNEL_MISMATCH: &str = boot::ROLLBACK_KERNEL_MISMATCH;

/// What the executor recorded before the reboot, for [`check_landing`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Recorded<'a> {
    /// The snapshot taken at step 0 (`snapshot`), the one rolled back to.
    pub snapshot: Option<&'a str>,
    /// The subvolume ID of `/` when that snapshot was taken
    /// (`default_subvol_id`).
    pub root_before: Option<u64>,
    /// The default snapshot the switch made (`rollback_target`).
    pub target: Option<&'a str>,
    /// Its subvolume ID (`rollback_target_id`).
    pub target_id: Option<u64>,
}

/// [`Host::logged_rollback`] on a host that keeps no audit log. Also
/// the [`ROLLBACK_UNVERIFIED`] detail for it ([`LANDING_DETAILS`]).
pub const AUDIT_LOG_UNAVAILABLE: &str = "audit_log_unavailable";
/// [`ROLLBACK_UNVERIFIED`] detail: the audit log holds no
/// `rollback_result` for the procedure.
pub const NO_ROLLBACK_RESULT: &str = "no_rollback_result";
/// [`ROLLBACK_UNVERIFIED`] detail: the audit log does not verify, or does
/// not end where the state says it ends (it changed after the start, or
/// a line was added by another writer).
pub const AUDIT_LOG_MISMATCH: &str = "audit_log_mismatch";
/// [`ROLLBACK_UNVERIFIED`] detail: the audit log could not be read.
pub const AUDIT_LOG_UNREADABLE: &str = "audit_log_unreadable";
/// [`ROLLBACK_UNVERIFIED`] detail: the last `rollback_result` for the
/// procedure is not of its shape.
pub const AUDIT_LOG_EVENT_INVALID: &str = "audit_log_event_invalid";
/// [`ROLLBACK_UNVERIFIED`] detail: the last `rollback_result` for the
/// procedure is not a switch that was made.
pub const LOGGED_NOT_ROLLED_BACK: &str = "logged_not_rolled_back";
/// [`ROLLBACK_UNVERIFIED`] detail: the logged `new_default` or
/// `new_default_id` is not the state's target or its ID.
pub const LOGGED_TARGET_MISMATCH: &str = "logged_target_mismatch";
/// [`ROLLBACK_UNVERIFIED`] detail: the logged `snapshot` is not the
/// state's step-0 snapshot.
pub const LOGGED_SNAPSHOT_MISMATCH: &str = "logged_snapshot_mismatch";
/// [`ROLLBACK_UNVERIFIED`] detail, and the error of
/// [`Host::logged_rollback`] for it: the last `rollback_result` for the
/// procedure is past where the state read at this start said the log
/// ended (a line taken in at the start, which another writer could have
/// added while the executor was stopped). A genuine one is always covered:
/// it is logged, and the state written with the log's head, before
/// `awaiting_reboot` is saved.
pub const LOGGED_AFTER_STATE: &str = "logged_after_state";
/// Every detail [`check_logged_detail`] gives, kept with a procedure
/// that became `needs_attention` with [`ROLLBACK_UNVERIFIED`] for it
/// ([`Executor::landing_detail`]). The code stays
/// [`ROLLBACK_UNVERIFIED`] whichever it is.
// After a release, adding a value here needs a SAVED_VERSION raise
// (pezated-exec's state version): an older executor rejects an unknown
// detail as state_invalid.
pub const LANDING_DETAILS: &[&str] = &[
    NO_ROLLBACK_RESULT,
    AUDIT_LOG_MISMATCH,
    AUDIT_LOG_UNREADABLE,
    AUDIT_LOG_UNAVAILABLE,
    AUDIT_LOG_EVENT_INVALID,
    LOGGED_NOT_ROLLED_BACK,
    LOGGED_TARGET_MISMATCH,
    LOGGED_SNAPSHOT_MISMATCH,
    LOGGED_AFTER_STATE,
];

/// A `rollback_result` event as the executor's audit log holds it
/// ([`Host::logged_rollback`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LoggedRollback {
    /// Its `code` is `rolled_back`: the switch was made.
    pub rolled_back: bool,
    /// Its `new_default` (the default snapshot the helper recorded), in
    /// decimal as [`Host::rollback_target`] gives it.
    pub new_default: Option<String>,
    /// Its `new_default_id` (that snapshot's subvolume ID).
    pub new_default_id: Option<u64>,
    /// Its `snapshot` (the step-0 snapshot the helper rolled back to), in
    /// decimal as the executor records it.
    pub snapshot: Option<String>,
}

/// Whether the record of the rollback in the executor's state is the one
/// its audit log holds. The state file is bound to the log only by where
/// the log ended, not by what the state says, so after the
/// reboot the target and its ID in the state are compared with `logged`,
/// the last `rollback_result` the log holds for the procedure
/// ([`Host::logged_rollback`]): it must be a switch that was made, with
/// the same `new_default` and the same `new_default_id` (both absent or
/// both equal), from the state's step-0 `snapshot` (equal, and present).
/// `logged` is `None` when there is no such event or the log could not be
/// read. Anything else is [`ROLLBACK_UNVERIFIED`]. A target missing from
/// the state passes here, so that [`check_landing`] reports it as
/// [`ROLLBACK_TARGET_UNKNOWN`].
pub fn check_logged(
    rec: &Recorded<'_>,
    logged: Option<&LoggedRollback>,
) -> Result<(), &'static str> {
    check_logged_detail(rec, Ok(logged)).map_err(|_| ROLLBACK_UNVERIFIED)
}

/// [`check_logged`], with what [`Host::logged_rollback`] answered
/// (`Err` its error code), giving the detail of [`LANDING_DETAILS`] on
/// failure: an error of the host is [`AUDIT_LOG_MISMATCH`]
/// (`log_mismatch`), [`AUDIT_LOG_EVENT_INVALID`] (`log_event_invalid`),
/// [`LOGGED_AFTER_STATE`], [`AUDIT_LOG_UNAVAILABLE`], or else [`AUDIT_LOG_UNREADABLE`]; no event
/// is [`NO_ROLLBACK_RESULT`]; an event that does not agree is
/// [`LOGGED_NOT_ROLLED_BACK`], [`LOGGED_TARGET_MISMATCH`] or
/// [`LOGGED_SNAPSHOT_MISMATCH`], in that order. The code is always
/// [`ROLLBACK_UNVERIFIED`]; the detail only tells a person where to look.
pub fn check_logged_detail(
    rec: &Recorded<'_>,
    logged: Result<Option<&LoggedRollback>, &str>,
) -> Result<(), &'static str> {
    let Some(target) = rec.target else {
        return Ok(());
    };
    let l = match logged {
        Ok(Some(l)) => l,
        Ok(None) => return Err(NO_ROLLBACK_RESULT),
        Err("log_mismatch") => return Err(AUDIT_LOG_MISMATCH),
        Err("log_event_invalid") => return Err(AUDIT_LOG_EVENT_INVALID),
        Err(LOGGED_AFTER_STATE) => return Err(LOGGED_AFTER_STATE),
        Err(AUDIT_LOG_UNAVAILABLE) => return Err(AUDIT_LOG_UNAVAILABLE),
        Err(_) => return Err(AUDIT_LOG_UNREADABLE),
    };
    if !l.rolled_back {
        return Err(LOGGED_NOT_ROLLED_BACK);
    }
    if l.new_default.as_deref() != Some(target) || l.new_default_id != rec.target_id {
        return Err(LOGGED_TARGET_MISMATCH);
    }
    if rec.snapshot.is_none() || l.snapshot.as_deref() != rec.snapshot {
        return Err(LOGGED_SNAPSHOT_MISMATCH);
    }
    Ok(())
}

/// Whether the machine, after a reboot, is on the rollback's target.
///
/// What counts is the subvolume the machine booted: a pin in the boot
/// configuration can make the next boot open the old root whatever the
/// default says, so the default alone never says "rolled back". The
/// booted subvolume is measured, not asked: `root_id` is the `subvolid=`
/// of `/` in the executor's own mountinfo ([`Host::root_subvolume`]), and
/// it must be the target's ID recorded before the reboot (a subvolume ID
/// is never used again on the same filesystem). That is required always.
///
/// snapper is compared too when it answers: a default or booted snapshot
/// it names must be the target. When `/` was the top-level subvolume, the
/// restored root has an empty `.snapshots`, so snapper names neither;
/// that alone is no failure, but it never passes either.
///
/// The record itself must hang together: a target and its ID; the ID a
/// created subvolume's (never the top level) and not the root's before the
/// rollback; the step-0 snapshot known and the target not that snapshot
/// itself (`snapper rollback` boots a new copy of it). That the target was
/// made from the step-0 snapshot the daemon checked when it took the
/// helper's result (the result names the snapshot the executor gave it).
/// The record is the executor's own state. The state file is bound to
/// the audit log only by where the log ended (its last `seq` and hash),
/// not by its contents, so before this check the executor compares the
/// record with the last `rollback_result` its log holds for the procedure
/// ([`check_logged`]); nothing new is trusted.
///
/// A target missing is [`ROLLBACK_TARGET_UNKNOWN`]; anything else that
/// cannot be told (no ID recorded, `root_id` unknown, the record not
/// hanging together) is [`ROLLBACK_UNVERIFIED`].
pub fn check_landing(
    rec: &Recorded<'_>,
    root_id: Option<u64>,
    pos: &SnapshotPosition,
) -> Result<(), &'static str> {
    let target = rec.target.ok_or(ROLLBACK_TARGET_UNKNOWN)?;
    if pos.default.as_deref().is_some_and(|d| d != target) {
        return Err(ROLLBACK_DEFAULT_MISMATCH);
    }
    if pos.booted.as_deref().is_some_and(|b| b != target) {
        return Err(ROLLBACK_NOT_BOOTED);
    }
    let target_id = rec.target_id.ok_or(ROLLBACK_UNVERIFIED)?;
    let consistent = (FIRST_SUBVOL_ID..=LAST_SUBVOL_ID).contains(&target_id)
        && rec.root_before.is_some_and(|r| r != target_id)
        && rec.snapshot.is_some_and(|n| n != target);
    if !consistent {
        return Err(ROLLBACK_UNVERIFIED);
    }
    match root_id {
        Some(id) if id == target_id => Ok(()),
        Some(_) => Err(ROLLBACK_NOT_BOOTED),
        None => Err(ROLLBACK_UNVERIFIED),
    }
}

/// The machine, as the executor sees it.
pub trait Host {
    /// Now, as `YYYY-MM-DDTHH:MM:SSZ` (fixed width, so it compares as text).
    fn now(&self) -> String;
    /// A fresh random id: 32 lowercase hex digits.
    fn random_id(&mut self) -> Result<String, HostError>;
    /// The installed packages, holds and inventory hash, all from one read
    /// of the package database.
    fn packages(&self) -> Result<Packages, HostError>;
    /// Resolve upgrades `(name, to)` from the configured official
    /// repositories without changing anything.
    fn resolve(&self, upgrades: &[(String, String)]) -> Result<Resolution, HostError>;
    /// Resolve as [`Host::resolve`], in the check just before running
    /// (V2), with `pkgs`, the one read of the package state that check
    /// compares everything with. A host that applies for real builds the
    /// installed versions from `pkgs` (not from another read) and keeps
    /// what it resolved, so that [`Host::apply`] sends exactly that. The
    /// default ignores `pkgs`.
    fn resolve_checked(
        &self,
        upgrades: &[(String, String)],
        pkgs: &Packages,
    ) -> Result<Resolution, HostError> {
        let _ = pkgs;
        self.resolve(upgrades)
    }
    /// When the last [`Host::resolve`] or [`Host::resolve_checked`]
    /// failed with [`pezate_ipc::TARGET_NOT_AVAILABLE`]: which of its
    /// `upgrades` the host found no candidate for at the target version,
    /// all of them and not only the first, as indexes in `upgrades`.
    /// Numbers only, so that no text of the package manager can come
    /// back this way: the executor takes each name and version from the
    /// stored procedure ([`Executor::take_not_offered`]). Asked right
    /// after that failure; a host may answer once. The default, and a
    /// host that cannot tell, answers none.
    fn targets_not_available(&self) -> Vec<usize> {
        Vec::new()
    }
    /// Take a snapshot; returns its id.
    fn snapshot(&mut self) -> Result<String, HostError>;
    /// Check, reading only, that [`Host::snapshot`] would be allowed for
    /// the executor's user: one read the snapshot backend permission-checks
    /// as it checks taking a snapshot (snapper: `GetConfig`). Never takes
    /// a snapshot. The code `no_permissions` means the backend refuses the
    /// executor's user (snapper: not in `ALLOW_USERS`); any other error
    /// means it could not be asked. Asked at the daemon's start and at V1
    /// ([`SNAPSHOT_NOT_PERMITTED`]). The default answers `Ok`: a host
    /// without a snapshot backend of its own has nothing to ask.
    fn snapshot_access(&mut self) -> Result<(), HostError> {
        Ok(())
    }
    /// Apply exactly this resolution: the one the last
    /// [`Host::resolve_checked`] gave. Never retried by the host; after
    /// an error the executor reads the package state back and rolls back.
    fn apply(&mut self, res: &Resolution) -> Result<(), HostError>;
    /// Whether a package manager is at work now (dpkg or apt holding its
    /// lock, an automatic upgrade service such as unattended-upgrades
    /// running). Reads only; never takes a lock. An error means it could
    /// not be told, and the executor does not run then either.
    fn package_manager_busy(&mut self) -> Result<bool, HostError>;
    /// How many packages dpkg left part-way in an earlier run: their
    /// status is `half-installed`, `unpacked`, `half-configured`,
    /// `triggers-awaited` or `triggers-pending`, or their flag is
    /// `reinstreq` (`pezate_pkgdb::Db::interrupted_count`); plus the
    /// records in dpkg's updates journal (`updates/` in its admin
    /// directory) not yet merged into the status file
    /// (`pezate_pkgdb::updates_pending`). Reads only.
    /// V2 refuses with [`DPKG_INTERRUPTED`] when it is 1 or more. A host
    /// that cannot tell gives an error, and the executor does not run
    /// then either; that is the default ([`DPKG_STATE_UNCHECKED`]).
    fn dpkg_interrupted(&self) -> Result<u32, HostError> {
        Err(HostError {
            code: DPKG_STATE_UNCHECKED,
        })
    }
    /// Whether the last [`Host::apply`] may have left the package manager
    /// at work: the update was sent and PackageKit never said it finished
    /// (a cancel it did not confirm in time, its owner gone, the bus
    /// lost), or it said it finished without success while a package
    /// manager lock was still held (PackageKit can answer a cancel so
    /// while dpkg still runs; the host waits for the locks first). Asked
    /// once after each failed apply, and cleared by asking.
    /// A host that cannot tell says `false`; the executor counts
    /// [`OWNER_CHANGED_DURING_APPLY`] as unsettled whatever this says.
    fn apply_unsettled(&mut self) -> bool {
        false
    }
    /// Report the wait for the package manager before a rollback (see
    /// "The wait before a rollback"), once per wait. Nothing by default.
    fn package_manager_waited(&mut self, _wait: &PackageManagerWait) {}
    /// Hold or release a package.
    fn hold(&mut self, name: &str, hold: bool) -> Result<(), HostError>;
    /// Act on a unit.
    fn unit(&mut self, action: UnitAction, name: &str) -> Result<(), HostError>;
    /// Look at a path without following links.
    fn file_info(&self, path: &str) -> Result<FileInfo, HostError>;
    /// Whether the executor itself, with its own user and in its own mount
    /// namespace (so inside its sandbox), could write `path` now, as
    /// [`Host::write_file`] writes it: a new file needs write access to
    /// its directory; an existing one, to the file and to its directory
    /// (the write is a temporary file renamed into place). This asks the
    /// kernel about the executor's own access (`faccessat`), not a fact
    /// about the host, and changes nothing. `Ok(false)` means the kernel
    /// refuses it (read-only, or not permitted); an error means it could
    /// not be asked. There is no default: every host answers for itself
    /// (a test double that writes no real file answers `Ok(true)`), and
    /// one that wraps another passes the question on.
    fn file_writable(&self, path: &str) -> Result<bool, HostError>;
    /// Whether the file at `path` (when a regular file is there) or the
    /// folder it is in has an SELinux label (`security.selinux`), read
    /// without following links and changing nothing. Asked at V1 only for
    /// the file steps of a procedure that would be a hand-off: the step a
    /// person runs stops on such a label ([`HAS_SELINUX_LABEL`]). A label
    /// whose presence cannot be measured counts as there. There is no
    /// default: every host answers for itself, and one that wraps another
    /// passes the question on.
    fn file_selinux_labelled(&self, path: &str) -> Result<bool, HostError>;
    /// The subvolume mounted as `/` in the executor's own mount namespace
    /// (`/proc/self/mountinfo`): the lines with the mount point `/` (one,
    /// or several stacked by `ProtectSystem=strict`, which must all agree)
    /// of type btrfs, with a `subvolid=` and `subvol=` that
    /// [`RootSubvolume::new`] accepts. Reads only. Asked at step 0 just
    /// before the snapshot; any error stops the run there with
    /// [`ROOT_MOUNT_UNCLEAR`], before anything changed.
    fn root_subvolume(&self) -> Result<RootSubvolume, HostError>;
    /// Whether the `btrfs` program the root rollback helper runs is
    /// there: `/usr/bin/btrfs` or `/usr/sbin/btrfs` an executable regular
    /// file. Looked at only, never run. `false` gives
    /// [`BTRFS_NOT_FOUND`]. Asked at the daemon's start and at V1.
    fn btrfs_present(&self) -> bool;
    /// Gate 1 of the boot-pin check ([`boot`]): whether a rollback by switching the
    /// default subvolume would take effect at the next boot, as far as the
    /// executor can read it as its own user (`/proc/cmdline`, its own
    /// mountinfo, `os-release`, the efivars, `/etc/fstab`,
    /// `/etc/default/grub(.d)`, GRUB's environment block; never
    /// `grub.cfg` or the ESP, which it cannot read). Reads only. Asked at
    /// the daemon's start, at V1 and at V2. The default refuses
    /// ([`boot::ROLLBACK_BOOT_CONFIG_UNKNOWN`], [`boot::NOT_CHECKED`]):
    /// a host that does not check is never taken as one that passed, so
    /// a host that wraps another must pass the question on.
    fn boot_config(&self) -> Result<(), BootFinding> {
        Err(BootFinding {
            code: boot::ROLLBACK_BOOT_CONFIG_UNKNOWN,
            detail: boot::NOT_CHECKED,
        })
    }
    /// The boot-part check: the class of the first boot part the installed version of
    /// package `name` has, from its dpkg file list
    /// ([`boot::path_class`]) and triggers ([`boot::INITRAMFS_HOOK`]:
    /// it activates `update-initramfs`, or a file of it is under a path
    /// initramfs-tools is interested in); `None` when it has none. `arch`
    /// as for [`Host::package_units`]. An error means the list or the
    /// triggers could not be read; gate 1 then refuses
    /// ([`boot::FILES_UNKNOWN`]). The default is that error.
    fn package_boot_class(
        &self,
        _name: &str,
        _arch: Option<&str>,
    ) -> Result<Option<&'static str>, HostError> {
        Err(HostError {
            code: "boot_files_not_checked",
        })
    }
    /// After the reboot of a rollback: the running kernel's release
    /// (`/proc/sys/kernel/osrelease`) and whether its modules are in the
    /// root now ([`RunningKernel`]). An error means it could not be read;
    /// the rollback is then [`ROLLBACK_UNVERIFIED`]. The default is that
    /// error.
    fn running_kernel(&self) -> Result<RunningKernel, HostError> {
        Err(HostError {
            code: "kernel_not_checked",
        })
    }
    /// The installed kernel image packages, `(name, version)`: every
    /// package of the dpkg status whose name is an image's
    /// ([`pezate_pkgver::kernel::image_release`]; meta packages such as
    /// `linux-image-generic` are not), sorted by name. Reads only. For
    /// [`pezate_ipc::warning::RUNNING_KERNEL_OLDER`]. The default is none:
    /// a host that does not read them gives no such warning.
    fn installed_kernel_images(&self) -> Result<Vec<(String, String)>, HostError> {
        Ok(Vec::new())
    }
    /// The executor's look at the boot files ([`boot`], "The `/boot`
    /// inventory"): a summary (`sha256:<64 hex>`) of the entries of
    /// `/boot` and of the names directly in the module directories, from
    /// their types, sizes and times only (never their content). Reads
    /// only; no link is followed. An error means it could not be taken;
    /// nothing is told then. The default is that error: a host that does
    /// not look gives no notice. [`BootInventory::partial`] tells whether a
    /// directory under `/boot` could not be looked at (its fixed mark is
    /// in the summary).
    fn boot_inventory(&self) -> Result<BootInventory, HostError> {
        Err(HostError {
            code: BOOT_INVENTORY_NOT_TAKEN,
        })
    }
    /// Write a file. The implementation must not follow symbolic links in
    /// any component, must write a temporary file and rename it, must keep
    /// the old mode without setuid or setgid bits (new files: root, 0644),
    /// and must create exclusively (`O_CREAT|O_EXCL`) when `before` is
    /// `None`. When `before` is given, the current content must hash to it.
    /// It must refuse if the current file has any execute bit, checked with
    /// `fstat` on the opened file (not the path), since overwriting a
    /// program run by root makes the content root's code.
    fn write_file(
        &mut self,
        path: &str,
        before: Option<&str>,
        content: &str,
    ) -> Result<(), HostError>;
    /// Run a read-only check.
    /// When the check ran and what it looks at is not as expected, the
    /// error's code is one of [`CHECK_VERDICTS`]; any other code means the
    /// check could not be run (a bus error, a check kind not available).
    fn check(&mut self, check: &CheckStep) -> Result<(), HostError>;
    /// The marks of the last [`Host::check`], when it was a
    /// `unit_inactive` check that passed with any: codes of
    /// [`check_mark::ALL`], in that order; empty otherwise. Taken once.
    /// The executor keeps them with the procedure for `status`
    /// (`check_marks`); a mark is a notice, never a failure. A host that
    /// gives no marks keeps the default.
    fn take_check_marks(&mut self) -> Vec<&'static str> {
        Vec::new()
    }
    /// Why the last [`Host::check`], when it was a `unit_inactive` check
    /// that passed, could not list the unit's processes: a word of
    /// [`pezate_ipc::processes_read::ALL`] (`not_loaded`); `None` when
    /// they were read or for any other check. Taken once. The executor
    /// keeps it with the procedure for `status` (`check_marks`), beside
    /// the marks; a notice, never a failure. A host that cannot tell
    /// keeps the default.
    fn take_processes_read(&mut self) -> Option<&'static str> {
        None
    }
    /// The marks the executor already keeps for `unit` with the running
    /// procedure, given just before a `unit_inactive` check of it
    /// ([`Host::check`]); only [`check_mark::UNIT_STOPPED_FAILED`] is
    /// given, which stays once it was found (the stop ended `failed`,
    /// even if systemd has since released the unit). A host that writes
    /// the check's marks to the audit log writes these too. The default
    /// ignores them.
    fn kept_check_marks(&mut self, _unit: &str, _marks: &[&'static str]) {}
    /// Whether the last [`Host::unit`] stop was seen to leave its unit
    /// `failed` (systemd may release such a unit at once, so no later
    /// look can tell). Taken once. The executor then marks the unit
    /// [`check_mark::UNIT_STOPPED_FAILED`]; it never changes the step's
    /// verdict. A host that cannot tell keeps the default, `false`.
    fn take_stop_ended_failed(&mut self) -> bool {
        false
    }
    /// The default `failed_units_increased` check passed only because the
    /// procedure's own stopped units that ended `failed` were not counted
    /// ([`FailedUnitsExcused`]); told once per health check, after its
    /// last look, for the audit log. The default ignores it.
    fn failed_units_excused(&mut self, _excused: &FailedUnitsExcused) {}
    /// The default `failed_units_increased` check failed, by count or by
    /// name ([`FailedUnitsNew`]: the units newly failed by name); told
    /// once per health check, after its last look and before the
    /// rollback, for the audit log. The default ignores it.
    fn failed_units_new(&mut self, _new: &FailedUnitsNew) {}
    /// The default `failed_units_increased` check passed, but did not
    /// compare every name of the failed units ([`FailedNamesNotice`]);
    /// told once per health check, after its last look, for the audit
    /// log. The default ignores it.
    fn failed_units_names_notice(&mut self, _notice: &FailedNamesNotice) {}
    /// The `.service` units package `name` ships, as its file list names
    /// them, without templates (`name@.service`). `arch` is the
    /// architecture of the transaction's change, when known. Any error
    /// means the list could not be read (not a verdict).
    fn package_units(&self, name: &str, arch: Option<&str>) -> Result<Vec<String>, HostError>;
    /// The state of unit `name` now. A unit systemd has not loaded is
    /// [`UnitState::Inactive`]; an error means it could not be asked.
    fn unit_status(&mut self, name: &str) -> Result<UnitStatus, HostError>;
    /// The restart counter (`NRestarts`) and current run (`InvocationID`)
    /// of unit `name` now, for the watch after applying
    /// ([`UNIT_RESTART_LOOP`]). Reads only. [`RestartRead::NoCounter`] for
    /// a unit that is not a service or not loaded; an error means it could
    /// not be read, or a value was not of its documented type (never read
    /// as 0). The default, for a host that cannot read them, is
    /// [`RestartRead::NotTold`]: the watch is then reported as not
    /// watched, never as passed. A host that wraps another passes the
    /// question on.
    fn unit_restarts(&mut self, name: &str) -> Result<RestartRead, HostError> {
        let _ = name;
        Ok(RestartRead::NotTold)
    }
    /// The current run (`InvocationID`, 32 lowercase hex digits) of unit
    /// `name`, of any type, for [`pezate_ipc::UNIT_FAILED_AGAIN`]: a unit
    /// `failed` at the baseline and failed again in another run. Reads
    /// only. `None` when it is not loaded, when systemd gives no id, and
    /// by default (a host that cannot read it). An error means it could
    /// not be read. Neither `None` nor an error is ever taken as the same
    /// run or another one: that unit is then not reported. A host that
    /// wraps another passes the question on.
    fn unit_invocation(&mut self, name: &str) -> Result<Option<String>, HostError> {
        let _ = name;
        Ok(None)
    }
    /// The kernel's ephemeral port range
    /// (`/proc/sys/net/ipv4/ip_local_port_range`), both ends included;
    /// `(32768, 60999)` when it cannot be read.
    fn ephemeral_port_range(&self) -> (u16, u16);
    /// Wait `secs` seconds (the default checks' settle wait). A fake host
    /// moves its clock instead.
    fn sleep(&mut self, secs: u64);
    /// Every local TCP port a socket listens on now (IPv4 and IPv6, any
    /// address), in any order. An error means the tables could not be read.
    fn listening_ports(&mut self) -> Result<Vec<u16>, HostError>;
    /// systemd's count of failed units (`NFailedUnits`).
    fn failed_units(&mut self) -> Result<u32, HostError>;
    /// The state of the executor's own fetch unit [`OWN_FETCH_UNIT`] now
    /// ([`OwnFetchState`]), read from the same source as
    /// [`Host::failed_units`], for the default check
    /// [`FAILED_UNITS_INCREASED`]. An error means it could not be read
    /// (not a verdict).
    ///
    /// The default, for a host that cannot tell, is `Ok(None)`: the unit
    /// is then counted as any other, at the baseline and at every look.
    fn own_fetch_state(&mut self) -> Result<Option<OwnFetchState>, HostError> {
        Ok(None)
    }
    /// The names of the units whose `ActiveState` is `failed` now
    /// ([`FailedUnitList`]), at most `max` of them, as systemd lists them;
    /// `None` when this host cannot list them (the default: then only the
    /// counts are compared). Read from the same source as
    /// [`Host::failed_units`]. An error means the list could not be read
    /// (not a verdict): the check fails with its code, as for the count.
    fn failed_unit_names(&mut self, _max: usize) -> Result<Option<FailedUnitList>, HostError> {
        Ok(None)
    }
    /// The health-check definitions now, read afresh from disk: the hash
    /// of the `[healthcheck]` settings and of each profile's file in
    /// `profiles`, in that order.
    fn healthcheck_definitions(&mut self, profiles: &[String]) -> Definitions;
    /// Roll back to a snapshot taken by [`Host::snapshot`], for the plan
    /// being rolled back. Called once per failure, and only in
    /// [`RollbackMode::Auto`]; never again for the same failure, not even
    /// after a restart. An error's code becomes the procedure's
    /// reason in `needs_attention`, so it must say what a person has to
    /// look at.
    fn rollback(&mut self, snapshot: &str) -> Result<Rollback, HostError>;
    /// Check, reading only, that the snapshot recorded for `plan_id` still
    /// exists and is the one the executor took for it (snapper: the same
    /// checks as right after taking it: number, single snapshot,
    /// description, userdata, creator). Asked before a manual rollback is
    /// offered or started; the root helper checks again before it switches.
    fn check_snapshot(&mut self, plan_id: &str, snapshot: &str) -> Result<(), HostError>;
    /// Whether the directory at `path` (absolute) is in the same subvolume
    /// as `/`, measured on the machine, never taken from a setting. Used for
    /// the executor's own state and log directories, and for any other
    /// place whose survival of a rollback matters (`/boot` later).
    fn same_subvolume_as_root(&self, path: &str) -> Placement;
    /// The placement rule for the executor's state and audit log
    /// directories, on a host whose `/` is btrfs: the directory must be
    /// under a mount point other than `/`, of a separate subvolume or a
    /// local ext4, XFS or btrfs device, that `/etc/fstab` mounts (so that
    /// it is there again after a default-subvolume rollback). `Err` is a
    /// detail ([`PLACEMENT_DETAILS`], [`PLACEMENT_UNKNOWN_DETAILS`]).
    /// `Ok` when it passes, or when `/` is not btrfs (then
    /// [`Host::same_subvolume_as_root`] alone decides, as before). The
    /// default (hosts of tests) is `Ok`; the real host measures.
    fn placement_rule(&self, _path: &str) -> Result<(), &'static str> {
        Ok(())
    }
    /// The id of the running boot (changes at every boot).
    fn boot_id(&self) -> Result<String, HostError>;
    /// Which snapshot is the default now and which one is booted.
    fn snapshot_position(&mut self) -> Result<SnapshotPosition, HostError>;
    /// The snapshot the last [`Host::rollback`] that needed a reboot
    /// reported it made the default (snapper's classic rollback makes a
    /// new read-write copy of the target and boots that), as recorded by
    /// the component that switched. `None` when it reported none.
    fn rollback_target(&mut self) -> Option<String>;
    /// The btrfs subvolume ID of [`Host::rollback_target`], as the same
    /// component recorded it with it. After the reboot it must be the ID
    /// of the subvolume mounted as `/` ([`Host::root_subvolume`]). `None`
    /// when it reported none, which never confirms a rollback. The default
    /// (hosts without a rollback that needs a reboot) answers `None`.
    fn rollback_target_id(&mut self) -> Option<u64> {
        None
    }
    /// After the last [`Host::rollback`] answered
    /// [`ROLLBACK_OUTCOME_UNKNOWN`]: the snapshot numbers the switching
    /// side listed after its failed switch as newer than every snapshot
    /// before it, and why they are missing or not all there (a word of
    /// [`pezate_rollback_core::result::LEFT_BEHIND_REASONS`]), as it
    /// recorded them, checked
    /// ([`pezate_rollback_core::result::check_left_behind`]). Only
    /// reported, in the procedure and `status`: nothing reads it to decide.
    /// The default (hosts without such a component) answers none.
    fn rollback_left_behind(&mut self) -> (Option<Vec<u32>>, Option<&'static str>) {
        (None, None)
    }
    /// The last `rollback_result` event for the procedure `plan_hash` in
    /// the executor's own audit log, read back at the first start after a
    /// reboot ([`check_logged`]). `Ok(None)` when the log holds none for
    /// it. An error when the log cannot be read, does not end where the
    /// executor's state says it ends, or the event is not of its shape.
    /// The default (a host that keeps no audit log) is the error
    /// [`AUDIT_LOG_UNAVAILABLE`], so that a rollback is never confirmed
    /// on it.
    fn logged_rollback(&self, _plan_hash: &str) -> Result<Option<LoggedRollback>, HostError> {
        Err(HostError {
            code: AUDIT_LOG_UNAVAILABLE,
        })
    }
    /// The automatic-approval policy in force, checked against `signers`
    /// (the keys in `signers.d` now), with the count of automatic applies
    /// of the last 24 hours; or why automatic approval is not in force,
    /// one of the codes of [`auto`] ([`auto::AUTO_MODE_OFF`] when the
    /// configuration does not ask for it, [`auto::AUTO_STOPPED`],
    /// [`auto::AUTO_DAILY_CAP`], the `policy_*` codes, ...). The default
    /// is [`auto::AUTO_MODE_OFF`]: nothing is approved automatically.
    fn auto_policy(&mut self, _signers: &[Signer]) -> Result<auto::PolicyInForce, &'static str> {
        Err(auto::AUTO_MODE_OFF)
    }
    /// Whether the security-update gate is ready
    /// ([`Executor::auto_gate_ready`]), told just before each read of the
    /// policy ([`Host::auto_policy`]), so that a host that shows both (the
    /// daemon's `status`) shows the gate as of the same read. The default
    /// keeps nothing.
    fn auto_gate_seen(&mut self, _ready: bool) {}
    /// Store the executor's state durably (write a temporary file, fsync,
    /// rename). Called on every change and before every step, so that after
    /// a crash [`Executor::restore`] knows what was running.
    fn persist(&mut self, state: &[u8]) -> Result<(), HostError>;
    /// `diff-backup`: whether the host can take a diff backup now, reading
    /// only (the helper's store is there with its owner and mode, not in
    /// memory, with room), and whether a snapshot method is available
    /// too ([`diff::Probe`]: the administrator chose the diff backup
    /// over it, which the approved sentence then says). `Err` is a fixed
    /// word. The default refuses: a host without the helper has no diff
    /// backup.
    fn diff_probe(&mut self) -> Result<diff::Probe, &'static str> {
        Err("diff_backup_unsupported")
    }
    /// `diff-backup`: the facts of each package of `res` from dpkg's
    /// status and conffiles lists, reading only ([`diff::PackageFacts`]),
    /// for what is shown before approval. A package the host has no
    /// facts for is left out.
    fn diff_facts(&self, _res: &Resolution) -> Result<Vec<diff::PackageFacts>, HostError> {
        Err(HostError {
            code: "diff_backup_unsupported",
        })
    }
    /// `diff-backup`: ask the package manager to download into its cache
    /// the previous and the new version of each package of `res`, so that
    /// the helper finds and checks them there. Installs nothing.
    fn diff_fetch(&mut self, _res: &Resolution) -> Result<(), HostError> {
        Err(HostError {
            code: "diff_backup_unsupported",
        })
    }
    /// `diff-backup`: put the save's input in place, start the save unit
    /// of the procedure, wait for its end and read its result strictly.
    fn diff_save(&mut self, _input: &diff::SaveInput) -> Result<diff::SaveResult, HostError> {
        Err(HostError {
            code: "diff_backup_unsupported",
        })
    }
    /// `diff-backup`: start the restore unit of `plan_id`, wait for its end
    /// and read its result strictly. A start that timed out is never sent
    /// again.
    fn diff_restore(&mut self, _plan_id: &str) -> Result<diff::RestoreResult, HostError> {
        Err(HostError {
            code: "diff_backup_unsupported",
        })
    }
    /// Store the scripts of a procedure's script steps durably, beside the
    /// state, in the stored form of [`pezate_ipc::encode_scripts`]
    /// (at most [`pezate_ipc::MAX_STORED_SCRIPTS`] bytes), the same way as
    /// the state (temporary file, fsync, rename, directory fsync).
    /// Called once per accepted procedure that has script steps, after
    /// every check and before the state that holds the procedure is
    /// persisted. A host that cannot store them refuses, so a procedure
    /// with script steps is never kept without its scripts.
    fn store_scripts(&mut self, _plan_id: &str, _bytes: &[u8]) -> Result<(), HostError> {
        Err(HostError {
            code: "scripts_store_unsupported",
        })
    }
    /// Read back the scripts [`Host::store_scripts`] stored for a
    /// procedure, exactly as stored; `None` when there are none. Used for
    /// the auditor (`fetch`, and the lines of its marks).
    fn load_scripts(&self, _plan_id: &str) -> Result<Option<Vec<u8>>, HostError> {
        Err(HostError {
            code: "scripts_load_unsupported",
        })
    }
    /// Remove the scripts [`Host::store_scripts`] stored for a procedure
    /// or a hand-off that left the state ([`prune`]; an expired or
    /// rejected hand-off when a new one is stored), durably; none stored
    /// is no error. Called after a state without it is saved. An error only
    /// leaves the file behind: nothing reads it again, and a procedure
    /// accepted later with the same id stores its own. The default (a
    /// host that stores none) does nothing.
    fn remove_scripts(&mut self, _plan_id: &str) -> Result<(), HostError> {
        Ok(())
    }
    /// Every active `.service` unit now and its
    /// `ActiveEnterTimestampMonotonic` (microseconds on the monotonic
    /// clock; a restart gives a new one), in any order; `None` when more
    /// than `max` are active, without reading their timestamps. Reads
    /// only. A unit that goes away while it is read may be left out. For
    /// the report of units restarted outside the procedure; any error
    /// only skips that report. The default is
    /// [`UNIT_TIMESTAMPS_UNSUPPORTED`]: no report at all.
    fn active_service_timestamps(
        &mut self,
        _max: usize,
    ) -> Result<Option<Vec<(String, u64)>>, HostError> {
        Err(HostError {
            code: UNIT_TIMESTAMPS_UNSUPPORTED,
        })
    }
}

/// The decision of the default `failed_units_increased` check that more
/// units are `failed` than at the baseline, but only by the procedure's
/// own stopped units ([`plan_stopped_units`]) that ended `failed`, so the
/// check passes and nothing is rolled back ([`Host::failed_units_excused`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailedUnitsExcused {
    /// The procedure's stopped units that ended `failed`, not counted, in
    /// the order of [`Baseline::stopped`] (sorted); then
    /// [`OWN_FETCH_UNIT`] when it was not counted as
    /// [`OWN_FETCH_UNREACHABLE_NOT_COUNTED`].
    pub units: Vec<String>,
    /// systemd's count of failed units at the baseline.
    pub failed_before: u32,
    /// systemd's count of failed units at the last look.
    pub failed_now: u32,
    /// How [`OWN_FETCH_UNIT`] was left out of the counts, when it was.
    pub own_fetch: Option<OwnFetchNotCounted>,
}

/// The executor's own fetch unit: the one unit the default check
/// [`FAILED_UNITS_INCREASED`] may leave out, and only when it failed
/// because the sources could not be reached
/// ([`OwnFetchState::FailedUnreachable`]). Fixed: no setting, procedure
/// or plan can name another.
pub const OWN_FETCH_UNIT: &str = "pezate-fetch.service";

/// The exit status with which the fetcher ends a run whose only
/// failures are sources it could not reach (no name resolution, no
/// connection, or a time limit before a connection was made): the
/// fetcher's `EXIT_SOURCES_UNREACHABLE`. A value no C library, LSB,
/// sysexits.h or systemd exit code gives a meaning (systemd.exec(5),
/// "PROCESS EXIT CODES").
pub const OWN_FETCH_UNREACHABLE_STATUS: i32 = 193;

/// The packages whose change can break name resolution or TLS for the
/// fetcher, and the executor's own package: a procedure whose
/// transaction changes any of them never leaves [`OWN_FETCH_UNIT`] out
/// ([`Baseline::own_fetch_ok`]). Debian and Ubuntu names: on a host
/// whose package format is not `deb` it is never left out. Fixed: not a
/// setting.
pub const OWN_FETCH_GUARDED_PACKAGES: &[&str] = &[
    // The executor itself, and so the fetcher and its unit.
    "pezate",
    // Name resolution: the C library and its NSS modules, the files it
    // reads, the resolver service and its NSS module.
    "libc6",
    "libc-bin",
    "libnss-resolve",
    "systemd",
    "systemd-resolved",
    // TLS: the library the fetcher links, its configuration, and the
    // trusted certificates.
    "libssl3",
    "libssl3t64",
    "openssl",
    "ca-certificates",
    // Network configuration: the resolver configuration, the interface
    // managers, and the packet filters, any of which may change how the
    // sources are reached.
    "resolvconf",
    "netplan.io",
    "ifupdown",
    "network-manager",
    "nftables",
    "iptables",
];

/// The units a unit step may act on only if [`OWN_FETCH_UNIT`] is never
/// left out ([`Baseline::own_fetch_ok`]): the unit itself, the resolver
/// (and its D-Bus alias), the network managers and the packet filter.
/// Compared byte for byte. Fixed: not a setting.
pub const OWN_FETCH_GUARDED_UNITS: &[&str] = &[
    OWN_FETCH_UNIT,
    "systemd-resolved.service",
    "dbus-org.freedesktop.resolve1.service",
    "systemd-networkd.service",
    "NetworkManager.service",
    "networking.service",
    "nftables.service",
];

/// The state of [`OWN_FETCH_UNIT`] ([`Host::own_fetch_state`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnFetchState {
    /// Its `ActiveState` is not `failed`, or systemd has not loaded it.
    NotFailed,
    /// Its `ActiveState` is `failed`, its `Result` is `exit-code`, and
    /// its main process exited (not killed or dumped) with
    /// [`OWN_FETCH_UNREACHABLE_STATUS`].
    FailedUnreachable,
    /// Its `ActiveState` is `failed`, for any other reason, or one the
    /// host cannot tell.
    FailedOther,
}

impl OwnFetchState {
    /// `ActiveState` is `failed`.
    pub fn failed(self) -> bool {
        self != OwnFetchState::NotFailed
    }
}

/// The decision, in the audit, that [`OWN_FETCH_UNIT`] failed after the
/// baseline only because the sources could not be reached, and was not
/// counted by [`FAILED_UNITS_INCREASED`].
pub const OWN_FETCH_UNREACHABLE_NOT_COUNTED: &str = "own_fetch_unreachable_not_counted";

/// The decision, in the audit, that [`OWN_FETCH_UNIT`] was failed at the
/// baseline and was left out of its count, and of the count now when it
/// is failed now, so that it can hide no other unit's failure.
pub const OWN_FETCH_FAILED_BEFORE_NOT_COUNTED: &str = "own_fetch_failed_before_not_counted";

/// How [`OWN_FETCH_UNIT`] was left out of the counts of
/// [`FAILED_UNITS_INCREASED`] at the last look, for the audit log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnFetchNotCounted {
    /// [`OWN_FETCH_UNREACHABLE_NOT_COUNTED`] or
    /// [`OWN_FETCH_FAILED_BEFORE_NOT_COUNTED`].
    pub decision: &'static str,
    /// systemd's count of failed units at the baseline, without it.
    pub failed_before_counted: u32,
    /// systemd's count of failed units at the last look, without it
    /// (the procedure's own stopped units still in).
    pub failed_now_counted: u32,
}

/// The names of the units that are `failed`, as the host lists them
/// ([`Host::failed_unit_names`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FailedUnitList {
    /// The names, at most the bound asked for. Repeats and order do not
    /// matter: the executor sorts them and drops repeats.
    pub names: Vec<String>,
    /// More units were failed than listed.
    pub truncated: bool,
}

/// Why the default `failed_units_increased` check failed, kept with the
/// procedure for `status` ([`Host::failed_units_new`]): the units failed
/// at the last look whose names were not failed at the baseline, without
/// the procedure's own stopped units that are not counted
/// ([`FailedUnitsExcused`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FailedUnitsNew {
    /// The first of them by name, sorted, at most
    /// [`MAX_REPORTED_FAILED_NEW`], each of
    /// [`pezate_ipc::is_typed_unit_name`]'s form. Empty when the check
    /// failed by count alone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub units: Vec<String>,
    /// How many there are, the names not of that form and those beyond
    /// the bound included.
    pub total: u32,
    /// systemd's count of failed units at the baseline.
    pub failed_before: u32,
    /// systemd's count of failed units at the last look.
    pub failed_now: u32,
    /// [`pezate_ipc::FAILED_UNITS_NAMES_UNAVAILABLE`] when the names were
    /// not compared (only the counts), or
    /// [`pezate_ipc::FAILED_UNITS_NAMES_TRUNCATED`] when more units were
    /// failed at the last look than listed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice: Option<String>,
}

/// The default check `failed_units_increased` passed without comparing
/// every name of the failed units ([`Host::failed_units_names_notice`]):
/// what it compared is then the counts, and the names it could read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailedNamesNotice {
    /// [`pezate_ipc::FAILED_UNITS_NAMES_UNAVAILABLE`] (only the counts
    /// were compared) or [`pezate_ipc::FAILED_UNITS_NAMES_TRUNCATED`]
    /// (more units had failed than were listed; the names read were
    /// compared).
    pub notice: &'static str,
    /// systemd's count of failed units at the baseline.
    pub failed_before: u32,
    /// systemd's count of failed units at the last look.
    pub failed_now: u32,
}

/// What the executor does after a step fails once a snapshot was taken
/// (`[rollback] mode`).
///
/// In both modes the switch back takes effect only at the next boot; the
/// executor never reboots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RollbackMode {
    /// Roll back at once ([`Host::rollback`]). The default.
    #[default]
    Auto,
    /// Never roll back by itself: the procedure goes to `needs_attention`
    /// with the code [`ROLLBACK_MANUAL_REQUIRED`] and a person decides.
    Manual,
}

/// The reason given when [`RollbackMode::Manual`] leaves a failed procedure
/// for a person.
pub const ROLLBACK_MANUAL_REQUIRED: &str = "rollback_manual_required";

/// The reason given at start-up to a procedure found `rolling_back`: the
/// rollback was started and its end never seen, so it is not started
/// again; a person checks.
pub const ROLLBACK_INTERRUPTED: &str = "rollback_interrupted";

/// The reason given when a rollback after a failure (or at a restart) was
/// due but `rolling_back` could not be saved (the audit log or the state
/// could not be written): no rollback is started without a record. The
/// procedure goes to `needs_attention` with this reason where that can
/// still be saved, and the executor pauses; otherwise the saved state
/// stays as it was (`running`) and the next start rolls it back once,
/// after the audit log is writable again.
pub const ROLLBACK_NOT_RECORDED: &str = "rollback_not_recorded";

/// A procedure approved under another restore backend than the one
/// configured now (`snapshot.backend`), in either direction: at the first
/// start with the new backend an `approved` or `awaiting_second`
/// procedure becomes `invalid` with this code
/// ([`Executor::restore_backend_change`]), and V2 refuses with it
/// too, as the last line. The procedure must be shown and approved again.
pub const RESTORE_BACKEND_CHANGED_SINCE_APPROVAL: &str = "restore_backend_changed_since_approval";
/// V2: the stage saved when the procedure was accepted (Depth-A or
/// Depth-A (irreversible apply)) is not the one the host gives now. The
/// procedure becomes `invalid`; nothing changed.
pub const STAGE_CHANGED: &str = "stage_changed";

/// On a host configured with `snapshot.backend = "none"`, at start: an
/// `approved` or `awaiting_second` procedure approved during another boot
/// (its boot id saved at stage 1 differs from the current one, either is
/// unknown, or none was saved) becomes `invalid` with this code. A
/// restore of the whole machine from outside pezate (a VM or cloud
/// snapshot, a backup) brings back procedures that were approved and not
/// yet run when it was taken; with `none` that is the only way back, and
/// the executor must not apply the same change again unasked. A stage-1
/// record a `pending` procedure kept from another
/// boot is dropped too. Show and approve again.
pub const APPROVED_BEFORE_RESTART: &str = "approved_before_restart";

/// V2 on a host configured with `snapshot.backend = "none"`: this
/// version reads the setting and binds it into the approval records, but
/// does not yet apply without a restore point, so every procedure becomes
/// `invalid` with this code before step 0 (nothing changes). Also a
/// `status` warning ([`pezate_ipc::warning::BACKEND_NONE_NOT_READY`]).
pub const BACKEND_NONE_NOT_READY: &str = "backend_none_not_ready";

pub use pezate_plan_model::protection_level::{
    Declaration, ProtectionLevel, PROTECTION_LEVEL_NOT_PREVIEW,
};

/// At most this many plan hashes are listed in a
/// [`RestoreBackendChange`]; the counts are always complete.
pub const MAX_CHANGE_LISTED: usize = 32;

/// What the first start with another restore backend than the previous
/// start did ([`Executor::restore_backend_change`]), for the
/// daemon's `restore_backend_changed` audit event and its critical
/// journal line. Saved with the state, not yet logged, until the daemon
/// has written that event ([`Executor::restore_backend_change_logged`]):
/// a start that fails between the two logs it at the next start.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreBackendChange {
    /// The backend of the previous start (`snapper` for a state saved
    /// before the backend was recorded: the only one there was).
    pub from: RestoreBackend,
    /// The backend configured now.
    pub to: RestoreBackend,
    /// Plan hashes of the procedures made `invalid`
    /// ([`RESTORE_BACKEND_CHANGED_SINCE_APPROVAL`]), at most
    /// [`MAX_CHANGE_LISTED`].
    pub invalidated: Vec<String>,
    /// How many were made `invalid`.
    pub invalidated_count: usize,
    /// Plan hashes of the procedures whose issued records (stage 1 kept
    /// by `show`, or a manual rollback record) were dropped, at most
    /// [`MAX_CHANGE_LISTED`].
    pub dropped: Vec<String>,
    /// How many procedures had records dropped.
    pub dropped_count: usize,
}

/// A waiting procedure (`pending`, `awaiting_second` or `approved`)
/// made `invalid` because the protection level went down under it
/// ([`protection_level_lowered`]): at a start whose effective level is
/// lower than the one of the previous start, or with no previous level
/// known ([`Executor::restore_after_level`]); and, at every start and
/// again at V2 before the snapshot, when the level recorded on the
/// procedure itself when it was accepted is higher than the one in
/// force, or none was recorded. It was made, shown and approved for a
/// host that asked for more care; make and approve a new one.
pub const PROTECTION_LEVEL_LOWERED: &str = "protection_level_lowered";

/// The name of `[host] protection_level` in the recorded protective
/// settings ([`Executor::config_baseline`]).
pub const BASELINE_PROTECTION_LEVEL: &str = "host.protection_level";

/// The word of a protection level that is not one of
/// [`pezate_plan_model::protection_level::CODES`], or is not known.
pub const LEVEL_UNKNOWN: &str = "unknown";

/// Whether the protection level code `after` is lower than `before`: its
/// effective level is lower (not declared and invalid count as the level
/// of an undeclared host), or either is not a code at all, so that a
/// damaged record errs towards lowered.
pub fn protection_level_lowered(before: &str, after: &str) -> bool {
    match (
        Declaration::from_code(before),
        Declaration::from_code(after),
    ) {
        (Some(b), Some(a)) => a.effective() < b.effective(),
        _ => true,
    }
}

/// Whether a procedure that recorded the level `recorded` when it was
/// accepted is now under a lower one (`now`): also when it recorded none
/// (a state saved before the level was recorded) or something that is
/// not a level.
fn level_lowered_under(recorded: Option<&str>, now: Declaration) -> bool {
    recorded.is_none_or(|l| protection_level_lowered(l, now.code()))
}

/// What a start made `invalid` with [`PROTECTION_LEVEL_LOWERED`]
/// ([`Executor::take_level_lowered`]), for the daemon's
/// `protection_level_changed` audit event. Each procedure's own change is
/// in the audit log with the state write that made it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LevelLowered {
    /// The code of the level of the previous start, or [`LEVEL_UNKNOWN`]
    /// when none is known or it is not a level.
    pub before: &'static str,
    /// The code of the level this start runs with.
    pub after: &'static str,
    /// How many `approved` procedures were made `invalid`.
    pub approved: usize,
    /// How many `awaiting_second` procedures were made `invalid`.
    pub awaiting_second: usize,
    /// How many `pending` procedures were made `invalid`.
    pub pending: usize,
    /// How many of them, whatever their state, had recorded no level
    /// when they were accepted, or something that is not a level.
    pub no_record: usize,
    /// How many of them, whatever their state, had recorded a level
    /// higher than `after`. A procedure is counted in `no_record` or
    /// here, never both; one that recorded a level not higher than
    /// `after` (made `invalid` only for the level of the previous start)
    /// is in neither.
    pub higher_record: usize,
}

/// The refusal of [`Executor::resume`], and of V2, while the host holds
/// (see "The host hold" in the crate documentation, [`Executor::holds`]).
pub const HOST_BLOCKED: &str = "host_blocked";

/// What a `needs_attention` procedure needs before any procedure may start
/// on the host again. Given by one fixed table ([`attention_class`]), never
/// guessed from the reason's text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttentionClass {
    /// A: `resume` clears it ([`RESUMABLE_REASONS`]). It does not hold the
    /// host.
    Resumable,
    /// B: that procedure's own signed action ([`PLAN_ACTION_REASONS`]):
    /// nothing was switched, and the procedure is applied or was left as
    /// it was. Today a signed `pezate rollback`.
    PlanAction,
    /// C: the host's safety is lost ([`SAFETY_LOST_REASONS`], and every
    /// reason not in the table): a rollback switch may or may not have
    /// happened, or the machine is not known to be where it was rolled
    /// back to.
    SafetyLost,
}

impl AttentionClass {
    /// The class's letter in the table (`A`, `B`, `C`).
    pub fn letter(self) -> &'static str {
        match self {
            AttentionClass::Resumable => "A",
            AttentionClass::PlanAction => "B",
            AttentionClass::SafetyLost => "C",
        }
    }
}

/// Class A of [`attention_class`]: none of the `needs_attention` reasons
/// today (a person's pause is the `paused` switch, not a reason).
pub const RESUMABLE_REASONS: &[&str] = &[];

/// Class B of [`attention_class`].
///
/// With the diff restore helper's refusals before it changed anything
/// ([`diff::restore_outcome`], not marked): pezate never starts that
/// restore again, a person restores by hand (the README's "Restore by
/// hand") and closes the procedure with a signed `pezate keep`. Their
/// display class stays `rollback_failed` ([`RESTORE_CLASSES`]). The
/// helper's `clock_invalid`, `config_invalid`, `not_root` and
/// `result_dir_invalid` are not among them: they are also codes of the
/// snapper helper (`pezate_rollback_core::codes`), none of which is
/// class B, and stay class C.
/// A diff restore that may have changed the host
/// ([`diff::DIFF_RESTORE_INCOMPLETE`], the daemon's codes for its unit)
/// is never class B.
pub const PLAN_ACTION_REASONS: &[&str] = &[
    ROLLBACK_MANUAL_REQUIRED,
    ROLLBACK_WAITING_PACKAGE_MANAGER_TIMEOUT,
    CHECK_DEFINITIONS_CHANGED,
    ROLLBACK_NOT_RECORDED,
    APPLY_FAILED_NO_RESTORE_POINT,
    HEALTH_FAILED_NO_RESTORE_POINT,
    // The diff restore helper refused before any change.
    diff::DIFF_RESTORE_BUSY,
    "accounts_invalid",
    "host_id_missing",
    "status_unreadable",
    "not_implemented",
    diff::codes::DIFF_ADDED_REMOVED,
    diff::codes::DIFF_KERNEL_BOOT,
    diff::codes::DIFF_DATA_PACKAGE,
    diff::codes::DIFF_CORE_PACKAGE,
    diff::codes::DIFF_PREVIOUS_DEB_MISSING,
    diff::codes::DIFF_STORE_FULL,
    diff::codes::DIFF_CONFFILE_UNSUPPORTED,
    diff::codes::DIFF_STATE_MOVED,
    diff::codes::DIFF_LEDGER_REJECTED,
    diff::codes::DIFF_COPY_MISMATCH,
    diff::codes::CONFFILE_PATH_CHANGED,
    diff::codes::BY_HAND_REFUSED,
];

/// A procedure run without a restore point (`snapshot.backend = "none"`,
/// [`RestorePoint::NotTaken`]) stopped during its steps: a step failed,
/// or the executor stopped while it was `running` (found at the next
/// start). Nothing is rolled back, as there is nothing to roll back to;
/// the machine may be half changed. Class B: no procedure starts until a
/// person has checked the machine and closed this one with its signed
/// action. Never taken as "nothing changed".
pub const APPLY_FAILED_NO_RESTORE_POINT: &str = "apply_failed_no_restore_point";

/// A procedure run without a restore point ([`RestorePoint::NotTaken`])
/// failed a health check (the first, or the second): nothing is rolled
/// back. Class B, as [`APPLY_FAILED_NO_RESTORE_POINT`].
pub const HEALTH_FAILED_NO_RESTORE_POINT: &str = "health_failed_no_restore_point";

/// What a procedure holds as its point to return to, beside the snapper
/// snapshot number kept in its own field. Saved with the procedure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RestorePoint {
    /// Step 0 took no restore point, as configured
    /// (`snapshot.backend = "none"`): written to the state before any
    /// change. A failure or a stop after it is never "nothing changed":
    /// [`APPLY_FAILED_NO_RESTORE_POINT`] or
    /// [`HEALTH_FAILED_NO_RESTORE_POINT`].
    NotTaken {
        /// The backend configured when step 0 ran.
        backend: RestoreBackend,
        /// When, from the executor's clock.
        at: String,
    },
    /// Step 0 had the root helper copy the previous packages and their
    /// conffiles (`snapshot.backend = "diff-backup"`): written to the
    /// state from the helper's result before any change. The copy is
    /// named by the procedure's id.
    DiffCopy {
        /// The procedure (the helper's units' instance).
        plan_id: String,
        /// SHA-256 of the helper's record, as its save result gave it.
        ledger_sha256: String,
        /// `.deb` files copied.
        debs: u32,
        /// Conffiles recorded.
        conffiles: u32,
        /// When, from the executor's clock.
        at: String,
        /// Every package of the resolution with its version before the
        /// apply, for the landing of a restore.
        #[serde(default)]
        previous: Vec<diff::Previous>,
        /// Whether the approved notice holds the sentence that a snapshot
        /// method was available ([`diff::notice_text`]).
        #[serde(default)]
        snapshot_available: bool,
    },
}

/// Class C of [`attention_class`], as far as named. Every other reason,
/// the root helper's error codes among them, is class C too.
pub const SAFETY_LOST_REASONS: &[&str] = &[
    ROLLBACK_UNVERIFIED,
    ROLLBACK_KERNEL_MISMATCH,
    ROLLBACK_INTERRUPTED,
    ROLLBACK_TARGET_UNKNOWN,
    ROLLBACK_DEFAULT_MISMATCH,
    ROLLBACK_NOT_BOOTED,
    ROLLBACK_OUTCOME_UNKNOWN,
];

/// The class of a `needs_attention` procedure's reason: the fixed table of
/// [`RESUMABLE_REASONS`] (A), [`PLAN_ACTION_REASONS`] (B) and
/// [`SAFETY_LOST_REASONS`] (C). No reason, or one not in the table, is C:
/// an unknown reason closes the host.
pub fn attention_class(reason: Option<&str>) -> AttentionClass {
    match reason {
        Some(r) if RESUMABLE_REASONS.contains(&r) => AttentionClass::Resumable,
        Some(r) if PLAN_ACTION_REASONS.contains(&r) => AttentionClass::PlanAction,
        _ => AttentionClass::SafetyLost,
    }
}

/// What a person is told of a `needs_attention` procedure: one of three
/// display classes, given by one fixed table ([`RESTORE_CLASSES`]) from
/// its reason. Not a state: it changes neither the saved state nor the
/// host hold, which [`attention_class`] decides (every class holds the
/// host for B and C alike).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreClass {
    /// No switch back happened; the host may be partly changed (a step
    /// may have stopped half-way). A person checks and decides.
    RecoveryRequired,
    /// A rollback was tried, and the landing is known not to be the
    /// recorded one, or the helper refused before it changed anything.
    RollbackFailed,
    /// Whether a switch happened, or where the host is now, is not known.
    /// Every reason not in the table, and no reason, is this one.
    StateUnknown,
}

/// The fixed sentence of [`RestoreClass::RecoveryRequired`].
pub const RECOVERY_REQUIRED_TEXT: &str = "pezate did not switch the system back, and the system may be partly changed. Check it and decide; pezate applies nothing until then.";
/// The fixed sentence of [`RestoreClass::RollbackFailed`].
pub const ROLLBACK_FAILED_TEXT: &str = "A rollback was tried, but the system did not land where it was recorded, or the helper refused before changing anything. Check the system by hand; pezate applies nothing until then.";
/// The fixed sentence of [`RestoreClass::StateUnknown`].
pub const STATE_UNKNOWN_TEXT: &str = "pezate cannot tell whether the system was switched or where it is now. Check it by hand (see Recovery in the README for the restore method in use); pezate applies nothing until then.";

impl RestoreClass {
    /// Every class, in the order above.
    pub const ALL: [RestoreClass; 3] = [
        RestoreClass::RecoveryRequired,
        RestoreClass::RollbackFailed,
        RestoreClass::StateUnknown,
    ];

    /// The class's fixed code.
    pub fn code(self) -> &'static str {
        match self {
            RestoreClass::RecoveryRequired => "recovery_required",
            RestoreClass::RollbackFailed => "rollback_failed",
            RestoreClass::StateUnknown => "state_unknown",
        }
    }

    /// The class's fixed sentence.
    pub fn text(self) -> &'static str {
        match self {
            RestoreClass::RecoveryRequired => RECOVERY_REQUIRED_TEXT,
            RestoreClass::RollbackFailed => ROLLBACK_FAILED_TEXT,
            RestoreClass::StateUnknown => STATE_UNKNOWN_TEXT,
        }
    }

    /// The class of the fixed code `code`, if it is one.
    pub fn from_code(code: &str) -> Option<RestoreClass> {
        RestoreClass::ALL.into_iter().find(|c| c.code() == code)
    }
}

/// The fixed table of [`restore_class`]: every `needs_attention` reason
/// this version knows, each placed on purpose, once. Some come from other
/// crates and are written out here (the executor daemon's rollback codes,
/// `pezated_exec::rollback::CHECK_BY_PERSON`, and its diff restore codes,
/// `pezated_exec::diff_io`); the tests there check each is here.
pub const RESTORE_CLASSES: &[(&str, RestoreClass)] = {
    use RestoreClass::{RecoveryRequired as Rr, RollbackFailed as Rf, StateUnknown as Su};
    &[
        // Class B: nothing was switched.
        (ROLLBACK_MANUAL_REQUIRED, Rr),
        (ROLLBACK_WAITING_PACKAGE_MANAGER_TIMEOUT, Rr),
        (CHECK_DEFINITIONS_CHANGED, Rr),
        (ROLLBACK_NOT_RECORDED, Rr),
        (APPLY_FAILED_NO_RESTORE_POINT, Rr),
        (HEALTH_FAILED_NO_RESTORE_POINT, Rr),
        // The diff backup: the apply did not match the copy, or a restore
        // was due and never started. Nothing was restored.
        (diff::DIFF_APPLY_MISMATCH, Rr),
        (diff::DIFF_BACKUP_LEVEL_RAISED, Rr),
        (diff::DIFF_BACKUP_BACKEND_CHANGED, Rr),
        // The landing after the reboot is known not to be the target.
        (ROLLBACK_DEFAULT_MISMATCH, Rf),
        (ROLLBACK_NOT_BOOTED, Rf),
        (ROLLBACK_KERNEL_MISMATCH, Rf),
        // The executor's input to the helper was not usable: nothing
        // was started (`pezated_exec::rollback::BAD_INPUT`).
        ("rollback_bad_input", Rf),
        // The snapper helper refused before the switch, in a result
        // written by this run (`pezate_rollback_core::codes::RETRYABLE`).
        ("state_dir_invalid", Rf),
        ("state_missing", Rf),
        ("state_link", Rf),
        ("state_wrong_owner", Rf),
        ("state_too_open", Rf),
        ("state_unreadable", Rf),
        ("state_invalid", Rf),
        ("no_rollback_record", Rf),
        ("plan_running", Rf),
        ("config_invalid", Rf),
        ("snapper_unavailable", Rf),
        ("snapper_config_unreadable", Rf),
        ("snapper_not_btrfs", Rf),
        ("snapper_not_root_subvolume", Rf),
        ("snapshot_unreadable", Rf),
        ("snapshot_invalid", Rf),
        ("snapshot_number_mismatch", Rf),
        ("not_single_snapshot", Rf),
        ("description_mismatch", Rf),
        ("userdata_mismatch", Rf),
        ("creator_mismatch", Rf),
        ("snapshot_too_old", Rf),
        ("snapper_not_started", Rf),
        ("clock_invalid", Rf),
        ("not_latest", Rf),
        ("snapshots_unreadable", Rf),
        ("default_unknown", Rf),
        ("rollback_unavailable", Rf),
        ("state_newer_version", Rf),
        ("default_changed", Rf),
        ("default_not_recorded", Rf),
        ("btrfs_not_found", Rf),
        ("rollback_ineffective_subvol_pinned", Rf),
        ("rollback_boot_config_unknown", Rf),
        ("root_not_default", Rf),
        ("boot_changed_since_snapshot", Rf),
        ("boot_compare_failed", Rf),
        // The diff restore helper refused before it changed anything
        // ([`diff::restore_outcome`], not marked). Class B
        // ([`PLAN_ACTION_REASONS`]) but the codes the snapper helper
        // shares: `clock_invalid` and `config_invalid` (placed above),
        // `not_root` and `result_dir_invalid`.
        (diff::DIFF_RESTORE_BUSY, Rf),
        ("not_root", Rf),
        ("accounts_invalid", Rf),
        ("result_dir_invalid", Rf),
        ("host_id_missing", Rf),
        ("status_unreadable", Rf),
        ("not_implemented", Rf),
        ("diff_added_removed", Rf),
        ("diff_kernel_boot", Rf),
        ("diff_data_package", Rf),
        ("diff_core_package", Rf),
        ("diff_previous_deb_missing", Rf),
        ("diff_store_full", Rf),
        ("diff_conffile_unsupported", Rf),
        ("diff_state_moved", Rf),
        ("diff_ledger_rejected", Rf),
        ("diff_copy_mismatch", Rf),
        ("conffile_path_changed", Rf),
        ("by_hand_refused", Rf),
        // Class C: the switch may or may not have happened, or where the
        // host landed is not known.
        (ROLLBACK_UNVERIFIED, Su),
        (ROLLBACK_INTERRUPTED, Su),
        (ROLLBACK_TARGET_UNKNOWN, Su),
        (ROLLBACK_OUTCOME_UNKNOWN, Su),
        // The executor daemon's rollback codes
        // (`pezated_exec::rollback::CHECK_BY_PERSON`).
        ("rollback_timeout", Su),
        ("rollback_start_failed", Su),
        ("rollback_job_incomplete", Su),
        ("rollback_result_missing", Su),
        ("rollback_result_invalid", Su),
        ("rollback_result_stale", Su),
        ("rollback_result_mismatch", Su),
        // The daemon could not record what it did (`persist_failed`).
        ("persist_failed", Su),
        // A diff restore that may have changed the host, or whose end is
        // not known (marked), and the daemon's codes for its unit
        // (`pezated_exec::diff_io`).
        (diff::DIFF_RESTORE_INCOMPLETE, Su),
        ("bad_args", Su),
        ("input_mismatch", Su),
        ("store_misplaced", Su),
        ("ledger_invalid", Su),
        ("store_write_failed", Su),
        ("result_write_failed", Su),
        ("dpkg_failed", Su),
        ("timeout", Su),
        ("diff_timeout", Su),
        ("diff_start_failed", Su),
        ("diff_job_incomplete", Su),
        ("diff_result_missing", Su),
        ("diff_result_invalid", Su),
        ("diff_result_stale", Su),
        ("diff_input_failed", Su),
    ]
};

/// The display class of a `needs_attention` procedure with reason
/// `reason`, from [`RESTORE_CLASSES`] only. A reason not in the table,
/// no reason, or one that cannot be read is
/// [`RestoreClass::StateUnknown`]: the closing side.
pub fn restore_class(reason: Option<&str>) -> RestoreClass {
    reason
        .and_then(|r| RESTORE_CLASSES.iter().find(|(c, _)| *c == r))
        .map_or(RestoreClass::StateUnknown, |(_, k)| *k)
}

/// One procedure that keeps any procedure from starting on the host
/// ([`Executor::holds`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hold {
    /// The procedure.
    pub plan_id: String,
    /// Its plan hash.
    pub plan_hash: String,
    /// Its state: `awaiting_reboot`, `rolling_back` or `needs_attention`.
    pub state: State,
    /// Its reason, if any.
    pub reason: Option<String>,
    /// The class of the reason, for `needs_attention` (B or C).
    pub class: Option<AttentionClass>,
}

impl Hold {
    /// The state's code (`awaiting_reboot`, `rolling_back`,
    /// `needs_attention`).
    pub fn state_code(&self) -> &'static str {
        match self.state {
            State::AwaitingReboot => "awaiting_reboot",
            State::RollingBack => "rolling_back",
            State::NeedsAttention => "needs_attention",
            _ => "",
        }
    }
}

/// The codes [`Host::check`] gives when the check ran and found the
/// service not as expected (the unit is not active, nothing listens on the
/// port, a health-check profile ran and failed, or ran out of time: an
/// application that does not answer is taken as broken), and the default
/// checks' [`FAILED_UNITS_INCREASED`]. Any other code: the check could not
/// be run.
pub const CHECK_VERDICTS: &[&str] = &[
    "unit_not_active",
    UNIT_STILL_ACTIVE,
    UNIT_PROCESSES_REMAIN,
    "port_closed",
    "check_failed",
    "check_timeout",
    FAILED_UNITS_INCREASED,
    UNIT_RESTART_LOOP,
];

/// `unit_inactive` verdict: the unit still runs (or still stops once the
/// settle time ran out, or is masked and not stopped).
pub const UNIT_STILL_ACTIVE: &str = "unit_still_active";

/// `unit_inactive` verdict: the unit is stopped but processes are left in
/// it.
pub const UNIT_PROCESSES_REMAIN: &str = "unit_processes_remain";

/// No run: a `config_test` health-check profile the procedure uses
/// already failed before anything changed. Each profile is run once at
/// the baseline, before step 0's snapshot (or, with restore backend
/// `none`, before the restore point is recorded); the procedure becomes
/// `invalid` with this code, and the profile and the host's code are
/// saved with it ([`HealthcheckBefore`]) for the audit log. A check that
/// already fails would otherwise fail after the steps and roll back a
/// change that did not break it.
///
/// Only for a run that ended with a verdict ([`CHECK_VERDICTS`]); a run
/// that gave none is [`HEALTHCHECK_NOT_RUN_BEFORE`].
pub const HEALTHCHECK_FAILED_BEFORE: &str = "healthcheck_failed_before";

/// No run: a `config_test` health-check profile the procedure uses could
/// not be run before anything changed, so it gave no verdict (the host's
/// code is not one of [`CHECK_VERDICTS`]: the unit could not be started,
/// the profile could not be read, a call to systemd failed). Handled as
/// [`HEALTHCHECK_FAILED_BEFORE`]: the procedure becomes `invalid` with
/// this code, nothing is changed, and the profile and the host's code are
/// saved with it ([`HealthcheckBefore`]).
pub const HEALTHCHECK_NOT_RUN_BEFORE: &str = "healthcheck_not_run_before";

/// Default check verdict: systemd counts more failed units than at the
/// baseline, or a unit is failed whose name was not failed then
/// ([`FailedUnitsNew`]); where [`failed_names_required`], also a list of
/// names that is not complete.
pub const FAILED_UNITS_INCREASED: &str = "failed_units_increased";

/// The run stopped at its baseline, before its restore point and before
/// anything changed: the level needs a complete list of failed unit
/// names ([`failed_names_required`]), and the host gave none, or more
/// units were failed than [`MAX_BASELINE_FAILED_UNITS`], or a name was
/// not of [`pezate_ipc::is_typed_unit_name`]'s form.
pub const FAILED_UNITS_NOT_LISTABLE: &str = "failed_units_not_listable";

/// The failure, and the reason in `needs_attention`, of a procedure whose
/// health-check definitions (a profile's file or the `[healthcheck]`
/// settings) differ from the baseline's at a health check. Neither the
/// old nor the new definitions are used, and nothing is rolled back.
pub const CHECK_DEFINITIONS_CHANGED: &str = "check_definitions_changed";

/// The failure of a run whose package state just after the apply differs
/// from the state just before it in more than the transaction said: a
/// dependency not at its version, another package installed, upgraded or
/// removed, or the holds or multi-architecture names changed (for example
/// unattended-upgrades ran at the same time). The differences are saved
/// with the procedure ([`pezate_ipc::UnexpectedChanges`]) and it is rolled
/// back as for a failed step. A package the procedure names that is not
/// at its version keeps `installed_version_differs`.
pub const UNEXPECTED_PACKAGE_CHANGE: &str = "unexpected_package_change";

/// A package step's installed version is not the one the procedure
/// recorded (its `from`): the package was upgraded, downgraded or removed
/// by something other than pezate since the procedure was made. Checked at
/// `show`, `show_second` and at both approvals, with the version the host
/// reports (from the resolution, or from [`Host::packages`] when there is
/// none), and again at V2. In every case
/// the procedure becomes `invalid`; at the first four its
/// [`InstalledChanged`] is saved too, for the audit log.
pub const INSTALLED_VERSION_CHANGED: &str = "installed_version_changed";

/// No run: a package manager is at work ([`Host::package_manager_busy`]).
/// Checked just before running, before anything changes; the procedure
/// becomes `invalid`, as for every other check before running.
pub const PACKAGE_MANAGER_BUSY: &str = "package_manager_busy";

/// No run: dpkg reports at least one package left in a state dpkg(1)
/// names as not finished, or a record in its updates journal it has not
/// merged into the status file ([`Host::dpkg_interrupted`]). Checked just before running, before
/// anything changes; the procedure becomes `invalid`. A person checks
/// with `dpkg --audit` and repairs the packages it lists.
pub const DPKG_INTERRUPTED: &str = "dpkg_interrupted";

/// The code of a host that cannot tell whether dpkg was interrupted
/// ([`Host::dpkg_interrupted`]'s default): V2 refuses with it.
pub const DPKG_STATE_UNCHECKED: &str = "dpkg_state_unchecked";

/// The code of an apply stopped because PackageKit's owner changed while
/// it ran (never retried): the daemon that ran it is gone, dpkg may still be at work.
pub const OWNER_CHANGED_DURING_APPLY: &str = "owner_changed_during_apply";

/// Longest wait for the package manager to be free before rolling back an
/// apply that may still be at work (10 minutes).
pub const ROLLBACK_WAIT_SECS: u64 = 600;

/// How often the package manager is asked during that wait.
pub const ROLLBACK_WAIT_POLL_SECS: u64 = 5;

/// The reason of a procedure not rolled back because the package manager
/// was still at work after [`ROLLBACK_WAIT_SECS`]: a person rolls back
/// (`pezate rollback`) once it has finished. Also the refusal of a manual
/// rollback for the same reason (nothing changed; try again later).
pub const ROLLBACK_WAITING_PACKAGE_MANAGER_TIMEOUT: &str =
    "rollback_waiting_package_manager_timeout";

/// The wait's result when the package manager was free.
pub const PACKAGE_MANAGER_FREE: &str = "free";

/// V1: `hold` and `unhold` steps are not implemented; refused when a
/// procedure is submitted, before any snapshot.
pub const HOLD_NOT_SUPPORTED: &str = "hold_not_supported";

/// V1 and V2: a package step names a package that the package allow list
/// does not permit ([`package_step_allowed`]). The planner refuses such a
/// step with the same code. At V2 the procedure becomes `invalid`.
pub const PACKAGE_NOT_ALLOWED: &str = "package_not_allowed";

/// Whether the package allow list permits the package step `p`: its
/// package is listed in `packages` (`allow.packages`, exact name), or
/// `all_security` (`allow.packages_all_security`) is on and `p` is an
/// upgrade that names at least one CVE.
///
/// The planner allows a package under `allow.packages_all_security` when
/// the advisories it read list the package as affected, and it gives
/// every upgrade the CVEs it addresses. The executor reads no advisories,
/// so it cannot tell on its own whether a package has a security update:
/// under `allow.packages_all_security` it accepts the upgrades that name
/// their CVEs, which the person approving is shown. A `hold` or `unhold`
/// step is permitted by name only.
pub fn package_step_allowed(
    packages: &[String],
    all_security: bool,
    p: &plan::PackageStep,
) -> bool {
    packages.iter().any(|n| n == &p.name)
        || (all_security && p.action == PackageAction::Upgrade && !p.cves.is_empty())
}

/// What the executor does with a change of the transaction that has a
/// fact mark ([`marks::Reason::CustomPackage`] or
/// [`marks::Reason::PackageFilesChanged`], unmeasured included):
/// `repositories.custom_packages` of the configuration. A pin by a
/// pattern ([`marks::Reason::PinnedByPattern`]) is not one of them: it
/// says nothing about the package's own build or files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CustomPackages {
    /// The step is marked and needs the second stage. The default.
    #[default]
    Mark,
    /// The procedure is refused with [`CUSTOM_PACKAGE_REFUSED`].
    Refuse,
}

/// The host is set to refuse custom packages
/// ([`CustomPackages::Refuse`]) and the transaction upgrades a package
/// whose installed build is not in the official repositories or whose
/// installed files differ from what it shipped (or either could not be
/// measured). When a procedure arrives (V1) it is refused, and also when
/// its resolution fails there (it cannot show that no such package is
/// touched, and a hand-off is never resolved again); at `show`,
/// `show_second`, the approvals and just before running (V2), where the
/// facts are measured again, the procedure becomes `invalid`. Nothing has
/// changed.
pub const CUSTOM_PACKAGE_REFUSED: &str = "custom_package_refused";

/// V1 and V2: a unit step stops a unit on the closed list of
/// [`pezate_unit_policy::PROTECTED_STOP_UNITS`] (remote and console
/// entry, the network, the firewall, cloud agents, pezate and what it
/// stands on), even though `allow.units` lists it. Restart and reload of
/// these units are not refused for it. Checked before `allow.units`, so
/// the code says why whether the unit is allowed or not. The unit is kept
/// for the audit record ([`Executor::take_protected_stop`]).
pub use pezate_unit_policy::STOP_OF_PROTECTED_UNIT;

/// Whether a unit step is a stop of a protected-stop unit
/// ([`STOP_OF_PROTECTED_UNIT`]).
pub fn stops_protected_unit(u: &plan::UnitStep) -> bool {
    u.action == UnitAction::Stop && pezate_unit_policy::is_protected_stop_unit(&u.name)
}

/// V1: the fixed operations of Level-A (`sshd_option`, `sysctl`,
/// `module_block`) need their root helper, which does not exist yet;
/// refused when a procedure is submitted, before any snapshot.
pub const FIXED_OP_NOT_YET_EXECUTABLE: &str = "fixed_op_not_yet_executable";

/// A `file` step whose target the executor itself cannot write: it runs
/// as its own unprivileged user, without capabilities, in a sandbox
/// where most of the file system is read-only, so a target such as one
/// under `/etc` needs a root helper, which does not exist yet.
/// At V1 ([`Host::file_writable`]) it is the cause of the hand-off
/// reason [`pezate_ipc::hand_off::EXECUTOR_CANNOT_WRITE`]: the procedure
/// is stored for a person to run, never applied. At V2, just before
/// running, it refuses (the procedure becomes `invalid` before step 0,
/// so nothing changes; a procedure to apply never becomes a hand-off).
/// Also the failure of a write that the kernel refuses as read-only or
/// not permitted (`EROFS`, `EACCES`) all the same, as a safety net.
pub const FILE_STEP_NEEDS_HELPER: &str = "file_step_needs_helper";

/// A procedure that would be a hand-off has a file step whose current
/// file has an extended attribute other than its SELinux label, or whose
/// attribute names cannot be listed ([`FileInfo::other_xattr`]). A person
/// writing the file by hand would make a new file without them, so the
/// procedure is refused, not stored. The same code as the executor's own
/// write gives for such a file.
pub const HAS_XATTR: &str = "has_xattr";

/// A procedure that would be a hand-off has a file step whose current
/// file, or the folder it is in, has an SELinux label
/// ([`Host::file_selinux_labelled`]), or one whose label could not be
/// measured. The step a person runs stops on such a label (it cannot
/// keep it in this version), so the procedure is refused, not stored.
/// A procedure the executor applies itself is not refused for it: its
/// own write keeps the file's label.
pub const HAS_SELINUX_LABEL: &str = "has_selinux_label";

/// An auditor mark names a line its step does not have: past the end of a
/// script step's canonical script, or other than 0 on a step without a
/// script. The whole result is refused.
pub const BAD_MARK_LINE: &str = "bad_mark_line";
/// The auditor's outcome does not fit: `reviewed` or `no_level_b_steps`
/// with a reason, `not_reviewed` without one, or `no_level_b_steps` for a
/// procedure with script steps or with marks. The whole result is
/// refused.
pub const BAD_OUTCOME: &str = "bad_outcome";
/// More than [`pezate_ipc::MAX_AUDIT_MARKS`] auditor marks, or one twice.
pub const BAD_AUDIT_MARKS: &str = "bad_audit_marks";
/// The stored procedure no longer hashes to its stored hash.
pub const STORED_PLAN_MISMATCH: &str = "stored_plan_mismatch";
/// How long a procedure may wait in `pending` for the auditor's result,
/// by the executor's clock, before it is marked overdue (see "The
/// auditor's result").
pub const AUDIT_OVERDUE_SECS: u64 = 30 * 60;

/// How often, in seconds, [`Executor::watch_boot`] looks at the boot files
/// again while a procedure is `awaiting_reboot` (10 minutes).
pub const BOOT_WATCH_SECS: u64 = 600;
/// The code of a procedure the auditor never answered for within
/// [`AUDIT_OVERDUE_SECS`].
pub const AUDIT_OVERDUE: &str = "audit_overdue";

/// What the auditor did, as a stage-1 record names it.
pub fn audit_seen(a: &pezate_ipc::AuditResult) -> record::AuditSeen<'static> {
    record::AuditSeen {
        outcome: a.outcome.code(),
        reason: a.reason.map(pezate_ipc::NotReviewedReason::code),
    }
}

/// The number of lines of a canonical script (a last line without a
/// newline counts).
pub fn canon_line_count(canon: &str) -> usize {
    canon.lines().count()
}

/// Check an auditor's result against the procedure it is for.
///
/// `canon_lines` gives, for the index of a script step, the number of
/// lines of its canonical script ([`canon_line_count`]); `None` leaves the
/// lines of that step unchecked (the executor always knows them; a reader
/// without the scripts, such as the CLI, does not). Codes:
/// [`BAD_AUDIT_MARKS`], `bad_step_index`, [`BAD_OUTCOME`],
/// [`BAD_MARK_LINE`], in that order.
pub fn check_audit(
    proc: &Procedure,
    r: &pezate_ipc::AuditResult,
    canon_lines: &dyn Fn(usize) -> Option<usize>,
) -> Result<(), &'static str> {
    use pezate_ipc::AuditOutcome;
    let mut sorted = r.marks.clone();
    sorted.sort_unstable();
    sorted.dedup();
    if r.marks.len() > pezate_ipc::MAX_AUDIT_MARKS || sorted.len() != r.marks.len() {
        return Err(BAD_AUDIT_MARKS);
    }
    let n = proc.steps.len();
    if r.marks.iter().any(|m| m.step as usize >= n) {
        return Err("bad_step_index");
    }
    let has_scripts = proc.steps.iter().any(|s| matches!(s, Step::LevelB(_)));
    let fits = match r.outcome {
        AuditOutcome::Reviewed => r.reason.is_none(),
        AuditOutcome::NotReviewed => r.reason.is_some(),
        AuditOutcome::NoLevelBSteps => r.reason.is_none() && !has_scripts && r.marks.is_empty(),
    };
    if !fits {
        return Err(BAD_OUTCOME);
    }
    for m in &r.marks {
        let i = m.step as usize;
        let ok = match proc.steps.get(i) {
            Some(Step::LevelB(_)) => canon_lines(i).is_none_or(|count| m.line as usize <= count),
            Some(_) => m.line == 0,
            None => false,
        };
        if !ok {
            return Err(BAD_MARK_LINE);
        }
    }
    Ok(())
}

/// One wait for the package manager before a rollback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageManagerWait {
    /// The plan hash of the procedure to roll back.
    pub plan_hash: String,
    /// Why it is rolled back: the failure's code, `interrupted` at a
    /// restart, or [`MANUAL_ROLLBACK`].
    pub after: &'static str,
    /// [`PACKAGE_MANAGER_FREE`] or [`ROLLBACK_WAITING_PACKAGE_MANAGER_TIMEOUT`].
    pub result: &'static str,
    /// How many times the package manager was asked.
    pub polls: u32,
    /// Seconds waited by the executor's clock (0 when it cannot be read).
    pub waited_secs: u64,
    /// The last code of a check that could not tell, if any.
    pub last_error: Option<&'static str>,
}

/// The reason of a procedure a person rolled back by hand
/// ([`Executor::rollback_manual`]).
pub const MANUAL_ROLLBACK: &str = "manual_rollback";
/// The reason of a `done` procedure a person kept as it is
/// ([`Executor::keep_as_is`]).
pub const KEPT_AS_IS: &str = "kept_as_is";
/// A keep asked for a procedure that is not `needs_attention` for a class
/// B reason ([`PLAN_ACTION_REASONS`]): class C, an unknown reason, and
/// every other state.
pub const KEEP_STATE_NOT_ALLOWED: &str = "keep_state_not_allowed";
/// A keep asked with a `person_reason` that is not one of
/// [`pezate_approval::keep::PERSON_REASONS`].
pub const BAD_PERSON_REASON: &str = "bad_person_reason";
/// A keep record asked for with another `person_reason` while a first
/// signature over the record issued last, still true and less than
/// [`SHOW_REUSE_SECS`] old, waits for the second: another record would
/// drop that signature. The same `person_reason` is handed the same
/// record again.
pub const KEEP_AWAITS_SECOND: &str = "keep_awaits_second";
/// A manual rollback asked for in a state it may not start from (anything
/// but `verifying`, `done` and `needs_attention`).
pub const ROLLBACK_STATE_NOT_ALLOWED: &str = "rollback_state_not_allowed";
/// A manual rollback of a procedure when another one started running
/// after it (or the order cannot be known): the snapshot predates the
/// newer ones, so rolling back would undo them too. Only the most recently
/// applied procedure can be rolled back by hand in v1.
pub const NEWER_PLAN_APPLIED: &str = "newer_plan_applied";
/// A manual rollback with no recorded snapshot, or one the host no longer
/// finds as the executor took it ([`Host::check_snapshot`]).
pub const SNAPSHOT_MISSING: &str = "snapshot_missing";
/// A manual rollback while another procedure is running, rolling back,
/// awaiting a reboot or `verifying`.
pub const ANOTHER_PLAN_ACTIVE: &str = "another_plan_active";
/// More than [`MAX_MANUAL_ROLLBACKS_PER_DAY`] manual rollbacks in 24 hours.
pub const ROLLBACK_LIMIT_REACHED: &str = "rollback_limit_reached";
/// `pezate rollback --cancel`: not offered in v1.
pub const ROLLBACK_CANCEL_NOT_SUPPORTED: &str = "rollback_cancel_not_supported";
/// The fixed sentence that goes with [`ROLLBACK_CANCEL_NOT_SUPPORTED`].
pub const ROLLBACK_CANCEL_ADVICE: &str = "pezate cannot cancel a rollback in this version. To keep the current system, a root user must make the previous default subvolume the default again with snapper before the next reboot (see snapper(8)).";
/// Most manual rollbacks in any 24 hours, by the executor's clock.
pub const MAX_MANUAL_ROLLBACKS_PER_DAY: usize = 3;
/// The window of [`MAX_MANUAL_ROLLBACKS_PER_DAY`], in seconds.
const DAY_SECS: i64 = 86_400;

/// Most procedures that enter `running` in any 24 hours, by the
/// executor's clock (see "The count limits" in the crate documentation).
pub const MAX_APPLIES_PER_DAY: usize = 5;
/// Most rollbacks started in any 24 hours, by the executor's clock: every
/// path together (a failure, a restart that finds a procedure `running`,
/// a person's signed rollback). Reaching it stops new applies only.
pub const MAX_ROLLBACKS_PER_DAY: usize = 3;
/// Automatic rollbacks in a row, with no procedure `done` between them,
/// after which the executor pauses ([`PauseReason::ConsecutiveAutoRollbacks`]).
pub const MAX_CONSECUTIVE_AUTO_ROLLBACKS: u32 = 2;
/// Most times kept in each record of the count limits; the oldest go
/// first. Far above every limit, so that dropping one never lets a run
/// start that the limit would stop.
pub const MAX_LIMIT_RECORD: usize = 64;
/// The code with which the executor holds an approved procedure, still
/// approved, because a count limit is reached ([`LimitKind`] says which).
/// Also the audit event's name.
pub const BUDGET_EXCEEDED: &str = "budget_exceeded";
/// The code of [`PauseReason::ConsecutiveAutoRollbacks`].
pub const CONSECUTIVE_AUTO_ROLLBACKS: &str = "consecutive_auto_rollbacks";

/// A count limit on new applies. Saved by its code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LimitKind {
    /// [`MAX_APPLIES_PER_DAY`].
    AppliesPerDay,
    /// [`MAX_ROLLBACKS_PER_DAY`].
    RollbacksPerDay,
}

impl LimitKind {
    /// Every kind, in the order they are checked and listed.
    pub const ALL: [LimitKind; 2] = [LimitKind::AppliesPerDay, LimitKind::RollbacksPerDay];

    /// The code (`applies_per_day`, `rollbacks_per_day`).
    pub fn code(self) -> &'static str {
        match self {
            LimitKind::AppliesPerDay => "applies_per_day",
            LimitKind::RollbacksPerDay => "rollbacks_per_day",
        }
    }

    /// The limit.
    pub fn limit(self) -> usize {
        match self {
            LimitKind::AppliesPerDay => MAX_APPLIES_PER_DAY,
            LimitKind::RollbacksPerDay => MAX_ROLLBACKS_PER_DAY,
        }
    }

    /// The `status` warning given while it is reached.
    pub fn warning(self) -> &'static str {
        match self {
            LimitKind::AppliesPerDay => pezate_ipc::warning::BUDGET_EXCEEDED_APPLIES_PER_DAY,
            LimitKind::RollbacksPerDay => pezate_ipc::warning::BUDGET_EXCEEDED_ROLLBACKS_PER_DAY,
        }
    }
}

/// Why the executor paused itself. Saved by its code; only `resume`
/// clears it, never a restart or the time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PauseReason {
    /// [`MAX_CONSECUTIVE_AUTO_ROLLBACKS`] automatic rollbacks in a row
    /// ([`CONSECUTIVE_AUTO_ROLLBACKS`]).
    ConsecutiveAutoRollbacks,
}

impl PauseReason {
    /// The code.
    pub fn code(self) -> &'static str {
        match self {
            PauseReason::ConsecutiveAutoRollbacks => CONSECUTIVE_AUTO_ROLLBACKS,
        }
    }
}

/// The count limits holding approved procedures, as saved for the audit
/// log: set when [`Executor::run_next`] holds one, cleared when it no
/// longer does.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitHold {
    /// The limits reached, in the order of [`LimitKind::ALL`].
    pub kinds: Vec<LimitKind>,
    /// When the window reopens for all of them, from the executor's
    /// clock; absent when that cannot be told.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<String>,
}

/// The first time a clock is taken as not read: the host answers
/// `9999-12-31T23:59:59Z` when its clock reads before 1970
/// (`9999-01-01T00:00:00Z`, in seconds since 1970).
const CLOCK_UNREADABLE_FROM: i64 = 253_370_764_800;

/// The executor's clock `now` in seconds since 1970, or `None` when it
/// cannot be read: not a time, or at [`CLOCK_UNREADABLE_FROM`] or later.
fn clock_secs(now: &str) -> Option<i64> {
    pezate_ipc::utc::parse(now).filter(|n| *n < CLOCK_UNREADABLE_FROM)
}

/// Rewrite every time in `times` later than `now` as `now` (a time noted
/// while the clock ran ahead, or while it could not be read), so that it
/// leaves the window 24 hours after the clock is right again. Nothing is
/// rewritten while the clock cannot be read; a time that cannot be read
/// is kept. Returns whether anything changed.
fn settle_times(times: &mut [String], now: &str) -> bool {
    let Some(n) = clock_secs(now) else {
        return false;
    };
    let mut changed = false;
    for t in times.iter_mut() {
        if pezate_ipc::utc::parse(t).is_some_and(|t| t > n) {
            *t = now.to_string();
            changed = true;
        }
    }
    changed
}

/// Times (`YYYY-MM-DDTHH:MM:SSZ`) less than 24 hours before `now`. One
/// later than `now` (the clock was set back) or that cannot be read
/// counts, and every one counts when `now` cannot be read: the limits err
/// on the side of holding.
fn count_in_window(times: &[String], now: Option<i64>) -> usize {
    let Some(now) = now else {
        return times.len();
    };
    times
        .iter()
        .filter(|t| pezate_ipc::utc::parse(t).is_none_or(|t| now - t < DAY_SECS))
        .count()
}

/// Add `now` to a record of the count limits: the readable times out of
/// the window go first, then the oldest past [`MAX_LIMIT_RECORD`].
fn note_time(times: &mut Vec<String>, now: &str) {
    if let Some(n) = clock_secs(now) {
        times.retain(|t| pezate_ipc::utc::parse(t).is_none_or(|t| n - t < DAY_SECS));
    }
    times.push(now.to_string());
    if times.len() > MAX_LIMIT_RECORD {
        let extra = times.len() - MAX_LIMIT_RECORD;
        times.drain(..extra);
    }
}

/// When enough of `times` leave the window for fewer than `limit` to
/// remain, in seconds since 1970; `None` when below the limit already
/// or when that cannot be told (a time that cannot be read never
/// leaves).
fn window_reopens(times: &[String], limit: usize, now: Option<i64>) -> Option<i64> {
    let now = now?;
    let inside: Vec<Option<i64>> = times
        .iter()
        .map(|t| pezate_ipc::utc::parse(t))
        .filter(|t| t.is_none_or(|t| now - t < DAY_SECS))
        .collect();
    if inside.len() < limit {
        return None;
    }
    let mut leaves: Vec<i64> = inside
        .iter()
        .map(|t| t.map(|t| t.saturating_add(DAY_SECS)))
        .collect::<Option<Vec<_>>>()?;
    leaves.sort_unstable();
    // The window holds `limit - 1` or fewer once this many have left.
    let must_leave = inside.len() + 1 - limit;
    leaves.get(must_leave - 1).copied()
}

/// How long `show` hands out the same stage-1 record, by the executor's
/// clock, while the procedure and its resolution are unchanged.
pub const SHOW_REUSE_SECS: i64 = 600;

/// Every request about a procedure that is `superseded`: a newer
/// procedure with one of its packages replaced it while it waited for
/// approval. Nothing of it was applied; the newer one is named by
/// [`Executor::superseded_by`]. See "A newer procedure for the same
/// package" in the documentation of [`Executor::submit_from`].
pub const PLAN_SUPERSEDED: &str = pezate_ipc::PLAN_SUPERSEDED;

/// A procedure refused at `submit` because one of its packages is in a
/// procedure a person approved (`awaiting_second` or `approved`, by
/// signature or automatically) that has not run yet. The approved
/// procedure is not changed.
pub const PACKAGE_IN_APPROVED_PLAN: &str = "package_in_approved_plan";

/// A procedure refused at `submit` because one of its packages is in a
/// waiting procedure a person is reviewing: `show` issued a record for
/// it that can still be signed. The reviewed procedure is not changed;
/// [`Executor::held_for_review`] names it.
pub const PACKAGE_IN_REVIEWED_PLAN: &str = "package_in_reviewed_plan";

/// A procedure refused at `submit` because accepting it would replace
/// waiting procedures past [`MAX_SUPERSEDED_PER_DAY`]. The waiting
/// procedures stay as they are and can still be approved.
pub const TOO_MANY_SUPERSEDED: &str = "too_many_superseded";

/// Most waiting procedures replaced by newer ones in any 24 hours, by
/// the executor's clock. Fixed: not a setting. Kept low on purpose,
/// since each replacement makes a person start a review again.
pub const MAX_SUPERSEDED_PER_DAY: usize = 8;

/// Most listening ports kept in a baseline; the lowest are kept.
pub const MAX_BASELINE_PORTS: usize = 4096;

/// Most names of failed units read at the baseline and at each look
/// ([`Host::failed_unit_names`]). More at the baseline: it is marked
/// truncated ([`Baseline::failed_names_truncated`]) and only the counts
/// are compared. More at a look: the names read are still compared.
pub const MAX_BASELINE_FAILED_UNITS: usize = 256;

/// Most names of newly failed units kept for `status` and the audit log
/// ([`FailedUnitsNew::units`]); the others are counted.
pub const MAX_REPORTED_FAILED_NEW: usize = pezate_ipc::MAX_FAILED_NEW;

/// Most units a baseline considers (before keeping the active ones).
/// More: `too_many_watched_units`, and the run stops before the snapshot.
pub const MAX_WATCHED_UNITS: usize = 1024;

/// Most active service units read for the report of units restarted
/// outside the procedure ([`Host::active_service_timestamps`]). More:
/// the report says [`TOO_MANY_UNITS`] and compares nothing.
pub const MAX_TIMESTAMPED_UNITS: usize = 4096;

/// The report of units restarted outside the procedure was skipped: more
/// than [`MAX_TIMESTAMPED_UNITS`] service units were active.
pub const TOO_MANY_UNITS: &str = "too_many_units";

/// The host cannot list the active services' timestamps
/// ([`Host::active_service_timestamps`]'s default): no report is made.
pub const UNIT_TIMESTAMPS_UNSUPPORTED: &str = "unit_timestamps_unsupported";

/// The active services' timestamps read for the report of units
/// restarted outside the procedure.
enum UnitTimes {
    /// Each unit's `ActiveEnterTimestampMonotonic`, by name.
    Read(BTreeMap<String, u64>),
    /// Not read, and why (a code).
    Skipped(String),
    /// The host cannot tell: no report.
    Off,
}

/// The health-check definitions as the host reads them now
/// ([`Host::healthcheck_definitions`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Definitions {
    /// Hash of the `[healthcheck]` settings, or why they could not be read.
    pub settings: Result<String, HostError>,
    /// Each profile asked for, in order, with the hash of its file or why
    /// it could not be read.
    pub profiles: Vec<(String, Result<String, HostError>)>,
}

/// One health-check profile in a [`Baseline`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileDigest {
    /// The profile name.
    pub name: String,
    /// The hash of its file at the baseline.
    pub sha256: String,
}

/// What the default health checks compare with, measured at the snapshot
/// step and saved with the procedure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Baseline {
    /// The `.service` units of upgraded packages that no step touches and
    /// that were active, sorted: they must still be active.
    pub units: Vec<String>,
    /// The units the procedure restarts or reloads last, sorted by name:
    /// they must be running afterwards, whatever they were before.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub operated: Vec<Operated>,
    /// The listening TCP ports, sorted, at most [`MAX_BASELINE_PORTS`],
    /// without the ephemeral range and the ignored ports.
    pub ports: Vec<u16>,
    /// More ports were listening than kept.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ports_truncated: bool,
    /// systemd's count of failed units.
    pub failed_units: u32,
    /// [`OWN_FETCH_UNIT`] was `failed` ([`Baseline::failed_units`] counts
    /// it): the check [`FAILED_UNITS_INCREASED`] leaves it out of that
    /// count at every look, and out of the count now only at a look that
    /// reads it failed (one that cannot tell counts it now as any other
    /// unit), so that it hides no other unit's failure. False when the host could not tell,
    /// and in a baseline saved before it was kept: then it is counted as
    /// any other unit.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub own_fetch_failed: bool,
    /// [`OWN_FETCH_UNIT`] may be left out at a look where it failed only
    /// because the sources could not be reached
    /// ([`OwnFetchState::FailedUnreachable`]): it was read, not failed,
    /// with the same count read before and after it; the host's package
    /// format is `deb`; the transaction changes none of
    /// [`OWN_FETCH_GUARDED_PACKAGES`]; and the procedure has no step but
    /// snapshot, check, package steps of other packages and unit steps on
    /// units not in [`OWN_FETCH_GUARDED_UNITS`] ([`touches_own_fetch`]). Only on the
    /// same boot ([`Baseline::own_fetch_boot`]). False otherwise, and in a
    /// baseline saved before it was kept: never left out.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub own_fetch_ok: bool,
    /// The boot id read with [`Baseline::own_fetch_failed`] and
    /// [`Baseline::own_fetch_ok`], kept only when either is true (both
    /// are false when it cannot be read). A look on another boot, or one
    /// that cannot read the boot id, cannot tell the unit's state (it is
    /// not the one measured): the unit is counted now as any other, and
    /// left out only of the baseline's count when it was failed then. `None` in a baseline saved before it
    /// was kept: never left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub own_fetch_boot: Option<String>,
    /// The names of the units that were `failed`, sorted, without
    /// repeats, at most [`MAX_BASELINE_FAILED_UNITS`], each of
    /// [`pezate_ipc::is_typed_unit_name`]'s form. `None` when the host
    /// cannot list them, and in a baseline saved before they were kept.
    /// Without it, or with [`Baseline::failed_names_truncated`], the check
    /// [`FAILED_UNITS_INCREASED`] compares the counts only; never as an
    /// empty list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_names: Option<Vec<String>>,
    /// [`Baseline::failed_names`] is not all of them: more units were
    /// failed than kept, or a name was not of the form kept.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub failed_names_truncated: bool,
    /// `host.protection_level` when the baseline was measured
    /// ([`Declaration::code`]), for the check [`FAILED_UNITS_INCREASED`]:
    /// the stricter of it and the level at a look decides
    /// ([`failed_names_required`]), so that a change of the setting or a
    /// restart of the executor while the procedure runs never loosens it.
    /// `None` in a baseline saved before it was kept: the level at the
    /// look decides alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protection_level: Option<String>,
    /// The current run (`InvocationID`, [`is_invocation_id`]'s form) of
    /// units of [`Baseline::failed_names`], by name, for
    /// [`pezate_ipc::UNIT_FAILED_AGAIN`]. Only the units whose id was
    /// read: one with no id, or whose id could not be read, is not in it
    /// and is never reported as failed again. Empty in a baseline saved
    /// before it was kept.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub failed_runs: BTreeMap<String, String>,
    /// The units the procedure stops and checks stopped
    /// ([`plan_stopped_units`]), sorted, each with whether it was `failed`
    /// at the baseline. One not failed then that is failed later is not
    /// counted in [`FAILED_UNITS_INCREASED`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stopped: Vec<StoppedUnit>,
    /// The profiles the procedure's `config_test` checks name, sorted.
    pub profiles: Vec<ProfileDigest>,
    /// Hash of the `[healthcheck]` settings.
    pub healthcheck: String,
}

/// A unit the procedure restarts or reloads last, in a [`Baseline`]: it
/// must be running after the steps, whatever its state before.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Operated {
    /// The unit.
    pub name: String,
    /// Its `ExecMainStartTimestampMonotonic` read just before the
    /// procedure's last restart or reload of it: a one-shot service that
    /// is not active passes only when it started after that and its
    /// result is `success`.
    #[serde(default)]
    pub since: u64,
}

/// A unit the procedure stops on purpose, in a [`Baseline`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoppedUnit {
    /// The unit, as the procedure names it.
    pub name: String,
    /// It was `failed` at the baseline (already in its count).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub failed: bool,
}

/// The units `proc` stops on purpose and checks stopped: the last unit
/// step naming the unit has the action `stop`, and a `unit_inactive`
/// check names the same unit. Names are compared as exact strings: an
/// alias or another instance of a template is another unit. Sorted.
pub fn plan_stopped_units(proc: &Procedure) -> Vec<String> {
    let mut last: BTreeMap<&str, UnitAction> = BTreeMap::new();
    let mut checked: BTreeSet<&str> = BTreeSet::new();
    for s in &proc.steps {
        match s {
            Step::Unit(u) => {
                last.insert(u.name.as_str(), u.action);
            }
            Step::Check(c) if c.kind == CheckKind::UnitInactive => {
                if let Some(n) = c.name.as_deref() {
                    checked.insert(n);
                }
            }
            _ => {}
        }
    }
    last.into_iter()
        .filter(|(n, a)| *a == UnitAction::Stop && checked.contains(n))
        .map(|(n, _)| n.to_string())
        .collect()
}

/// A unit's state, as [`Host::unit_status`] reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnitState {
    /// `active`.
    Active,
    /// On its way up or busy while running (`activating`, `reloading`,
    /// `refreshing`): the default checks wait for it, up to the settle
    /// time; after a rollback it is listed as still starting.
    Starting,
    /// On its way down (`deactivating`): the default checks wait for it
    /// as for [`UnitState::Starting`]; after a rollback it is listed as
    /// not running.
    Stopping,
    /// Anything else (`inactive`, `failed`, `maintenance`, not loaded).
    Inactive,
}

/// What [`Host::unit_status`] reads about a unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnitStatus {
    /// Its state.
    pub state: UnitState,
    /// `ActiveState` is `failed` (then [`UnitState::Inactive`] too).
    pub failed: bool,
    /// A service of `Type=oneshot` without `RemainAfterExit=yes`.
    pub oneshot: bool,
    /// Its last `Result` is `success`.
    pub success: bool,
    /// `ExecMainStartTimestampMonotonic` (0: never started, or not a
    /// service).
    pub main_start: u64,
}

/// The default checks' settings (`[healthcheck]` `settle`,
/// `ignore_ports`, `ignore_units`). Only root sets them; nothing in a
/// procedure can.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultChecks {
    /// Seconds to wait for a watched unit still on its way or a recorded
    /// port not listening yet, before deciding. At most
    /// [`MAX_SETTLE_SECS`] is used.
    pub settle: u64,
    /// Ports left out of the baseline.
    pub ignore_ports: Vec<u16>,
    /// Units never watched.
    pub ignore_units: Vec<String>,
}

impl Default for DefaultChecks {
    fn default() -> Self {
        DefaultChecks {
            settle: 60,
            ignore_ports: Vec::new(),
            ignore_units: Vec::new(),
        }
    }
}

/// Longest settle wait used, whatever the setting says.
pub const MAX_SETTLE_SECS: u64 = 300;

/// Seconds between two looks while the default checks settle.
pub const SETTLE_POLL_SECS: u64 = 2;

/// The ephemeral port range used when the kernel's cannot be read.
pub const DEFAULT_EPHEMERAL_PORTS: (u16, u16) = (32768, 60999);

/// What the last look of the default checks decided about failed units,
/// told to the host after it ([`Executor::failed_units_look`]).
#[derive(Default)]
struct Told {
    /// The procedure's own stopped units were not counted, and that made
    /// the check pass.
    excused: Option<FailedUnitsExcused>,
    /// The units failed at the look that were failed at the baseline too
    /// and whose run then was kept ([`Baseline::failed_runs`]), sorted:
    /// asked about their run now after the look
    /// ([`Executor::failed_again`]).
    failed_still: Vec<String>,
    /// The check failed for units newly failed, compared by name.
    new: Option<FailedUnitsNew>,
    /// The check passed, but not every name was compared.
    notice: Option<FailedNamesNotice>,
}

/// The names of failed units to keep in a baseline, from
/// [`Host::failed_unit_names`], and whether they are not all of them:
/// sorted and without repeats, only those of
/// [`pezate_ipc::is_typed_unit_name`]'s form, at most
/// [`MAX_BASELINE_FAILED_UNITS`]. Truncated when the host said so, when
/// more were listed than kept, or when a name was left out for its form.
/// `(None, false)` for a host that cannot list them.
fn baseline_failed_names(listed: Option<FailedUnitList>) -> (Option<Vec<String>>, bool) {
    let Some(list) = listed else {
        return (None, false);
    };
    let all: BTreeSet<String> = list.names.into_iter().collect();
    let mut truncated = list.truncated || all.len() > MAX_BASELINE_FAILED_UNITS;
    let mut kept = Vec::new();
    for n in all {
        if !pezate_ipc::is_typed_unit_name(&n) {
            truncated = true;
        } else if kept.len() < MAX_BASELINE_FAILED_UNITS {
            kept.push(n);
        }
    }
    (Some(kept), truncated)
}

/// Whether the default check [`FAILED_UNITS_INCREASED`] needs a complete
/// list of failed unit names at `level`: at Protect-2 and above, and at
/// an undeclared or invalid level (which counts as Protect-2). There, a
/// baseline without one stops the run before its restore point
/// ([`FAILED_UNITS_NOT_LISTABLE`]), and a look whose list is not
/// complete fails the check; only a count is not enough, as a unit that
/// recovers hides another that newly failed. Protect-0 and Protect-1
/// compare the counts, and the names read, with a notice.
pub fn failed_names_required(level: Declaration) -> bool {
    !matches!(
        level.effective(),
        ProtectionLevel::Pl0 | ProtectionLevel::Pl1
    )
}

/// [`failed_names_required`] at the level kept in a baseline
/// ([`Baseline::protection_level`], a code of [`Declaration::code`]).
/// `false` for a baseline saved before it was kept (the level now
/// decides alone); a code not known counts as required. The stricter of
/// this and the level now decides.
fn failed_names_required_at(recorded: Option<&str>) -> bool {
    recorded.is_some_and(|c| Declaration::from_code(c).is_none_or(failed_names_required))
}

/// What comparing the failed unit names of a look with the baseline's
/// decided ([`compare_failed_names`]).
#[derive(Debug, Default, PartialEq, Eq)]
struct NamesCompared {
    /// The names failed now that were not failed at the baseline and are
    /// counted, sorted, without repeats. Names are compared byte for
    /// byte, as listed: one not of [`pezate_ipc::is_typed_unit_name`]'s
    /// form is never in the baseline, so it is new.
    new: Vec<String>,
    /// The names failed now, not at the baseline, that are not counted.
    not_counted: Vec<String>,
    /// Why the names were not all compared, one of
    /// [`pezate_ipc::FAILED_UNITS_NAMES_NOTICES`]; `None` when they were.
    notice: Option<&'static str>,
    /// The check fails by name: a name is new, or the names were not all
    /// compared where [`failed_names_required`].
    fail: bool,
}

/// Compare the failed unit names `listed` at a look with `b`'s. The
/// names are a set: the newly failed ones are those failed now, minus
/// those failed at the baseline, minus those `not_counted` says (the
/// procedure's own stopped units, the fetch unit as the count leaves it
/// out).
///
/// - A baseline without names (saved before they were kept): nothing is
///   compared and the check does not fail by name. The names are never
///   read afresh to fill it in: a later look would take the failures to
///   be judged as the baseline. [`pezate_ipc::FAILED_UNITS_NAMES_UNAVAILABLE`].
/// - A baseline list that is not complete, or a host that gives no list
///   now: nothing is compared, the same notice; `strict` fails.
/// - A list now that is not complete (more units failed than read): the
///   names read are compared, [`pezate_ipc::FAILED_UNITS_NAMES_TRUNCATED`];
///   `strict` fails even when none of them is new.
fn compare_failed_names(
    b: &Baseline,
    listed: Option<FailedUnitList>,
    strict: bool,
    not_counted: impl Fn(&str) -> bool,
) -> NamesCompared {
    let unavailable = |fail| NamesCompared {
        notice: Some(pezate_ipc::FAILED_UNITS_NAMES_UNAVAILABLE),
        fail,
        ..NamesCompared::default()
    };
    let Some(before) = &b.failed_names else {
        return unavailable(false);
    };
    if b.failed_names_truncated {
        return unavailable(strict);
    }
    let Some(list) = listed else {
        return unavailable(strict);
    };
    let before: BTreeSet<&[u8]> = before.iter().map(|n| n.as_bytes()).collect();
    let now: BTreeSet<String> = list.names.into_iter().collect();
    let mut out = NamesCompared {
        notice: list
            .truncated
            .then_some(pezate_ipc::FAILED_UNITS_NAMES_TRUNCATED),
        ..NamesCompared::default()
    };
    for n in now.into_iter().filter(|n| !before.contains(n.as_bytes())) {
        if not_counted(&n) {
            out.not_counted.push(n);
        } else {
            out.new.push(n);
        }
    }
    out.fail = !out.new.is_empty() || (strict && list.truncated);
    out
}

/// One look of the default checks.
enum Look {
    /// Everything holds.
    Pass,
    /// Something is on its way; the verdict if it stays so.
    Wait(&'static str),
    /// A verdict.
    Fail(&'static str),
}

/// How a default health check ended badly.
enum Gate {
    /// The definitions differ from the baseline's.
    Changed,
    /// A check failed or could not run.
    Failed(HostError),
}

/// The failure of a procedure whose second health check ran and failed
/// (the host's own code is kept in the audit log as `check_code`). The
/// first check's failure is the host's code itself.
pub const SECOND_CHECK_FAILED: &str = "second_check_failed";

/// The failure of a procedure whose second health check could not be run
/// (the host's code, or `persist_failed`, is kept as `check_code`). It is
/// rolled back all the same: an unchecked update is not taken as good.
pub const SECOND_CHECK_NOT_RUN: &str = "second_check_not_run";

/// Who may give the second stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecondSigner {
    /// The same key may sign both stages.
    Same,
    /// The second stage needs a different key.
    Other,
}

/// Executor settings.
#[derive(Debug, Clone)]
pub struct Config {
    /// This host's id.
    pub host_id: String,
    /// Package format.
    pub format: pezate_pkgver::Format,
    /// Approvers from `signers.d`.
    pub signers: Vec<Signer>,
    /// Second-stage rule.
    pub second_signer: SecondSigner,
    /// Most procedures waiting for approval.
    pub max_pending: usize,
    /// Directories `file` steps may write under (whole components). Empty
    /// by default: no file step is accepted until the user allows a place.
    /// The refused places stay refused even if listed here.
    pub file_allow: Vec<String>,
    /// Units `unit` steps may act on (exact names).
    pub unit_allow: Vec<String>,
    /// Packages that package steps may name (exact names,
    /// `allow.packages`). Empty by default.
    pub package_allow: Vec<String>,
    /// `allow.packages_all_security`: an upgrade step that names at least
    /// one CVE is accepted for any package ([`package_step_allowed`]).
    /// Off by default.
    pub packages_all_security: bool,
    /// Health-check profiles `config_test` checks may name (exact names,
    /// `[healthcheck] profiles`). Empty by default: no `config_test`
    /// check is accepted.
    pub healthcheck_allow: Vec<String>,
    /// Whether a failure is rolled back by the executor itself.
    pub rollback_mode: RollbackMode,
    /// Seconds from the first health check (when the steps passed) to the
    /// second (`[healthcheck] second_check_after`; the configuration
    /// refuses less than 30). Taken as given here: 0 makes the second check
    /// due at once, never skipped.
    pub second_check_after: u64,
    /// The default checks' settings.
    pub defaults: DefaultChecks,
    /// The restore backend configured (`snapshot.backend`), named in every
    /// approval record issued and compared with each one before a run.
    pub restore_backend: RestoreBackend,
    /// `host.protection_level` as the configuration loaded at start
    /// declares it. This preview applies procedures only on hosts declared
    /// `PL0` or `PL1`: otherwise (another level, none, or a value that is
    /// not a level, all treated as `PL2`) V1 and V2 refuse with
    /// [`PROTECTION_LEVEL_NOT_PREVIEW`] and `status` warns. A usage fence,
    /// not a security boundary: root can rewrite the declaration (and a
    /// rewrite after start is `executor_config_stale` at V2).
    pub protection_level: Declaration,
    /// What a locally built package or changed package files in the
    /// transaction do (`repositories.custom_packages`): a mark for the
    /// second stage (the default), or [`CUSTOM_PACKAGE_REFUSED`].
    pub custom_packages: CustomPackages,
}

/// The wait for the second health check, saved with the procedure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Verify {
    /// When the steps passed (the first check), from [`Host::now`].
    since: String,
    /// When the second check is due.
    due: String,
    /// The boot id when the wait began, if it could be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    boot: Option<String>,
    /// A start since then found another boot id: the machine rebooted
    /// while the procedure waited.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    rebooted: bool,
    /// The second check has started (saved before it runs). Cleared at a
    /// start, so that a check interrupted by a stop runs, and is logged,
    /// again.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    started: bool,
    /// The host's code when the second check failed or could not run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    check_code: Option<String>,
    /// The restart counters when the wait began ([`restart_watch`]), as
    /// advanced by each look. Absent in a wait saved before it was kept:
    /// never taken later.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    anchor: Option<restart_watch::Anchor>,
    /// What the last look at the restart counters found.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    restarts: Option<pezate_ipc::RestartWatch>,
}

/// Why a request was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refused {
    /// Stable code.
    pub code: &'static str,
}

fn no(code: &'static str) -> Refused {
    Refused { code }
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code)
    }
}

impl std::error::Error for Refused {}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    proc: Procedure,
    plan_hash: String,
    state: State,
    /// The auditor's result, received from the auditor's own socket and
    /// checked ([`check_audit`]). `None` until the auditor has answered;
    /// nothing can be shown or approved before that.
    auditor: Option<pezate_ipc::AuditResult>,
    /// The stage-1 record handed out by the last `show`.
    issued: Option<record::Stage1>,
    /// When `issued` was made, from the executor's clock. Absent in states
    /// saved before it was recorded (the next `show` issues a new record).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    issued_at: Option<String>,
    /// The boot id when `issued` was made; absent when it could not be
    /// read, and in states saved before it was recorded. On a `none` host
    /// a record of another boot is dropped at start
    /// ([`APPROVED_BEFORE_RESTART`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    issued_boot: Option<String>,
    /// The boot id when stage 1 was approved; absent when it could not be
    /// read, and in states saved before it was recorded. Not part of any
    /// signed record. On a `none` host an approval of another boot becomes
    /// `invalid` at start ([`APPROVED_BEFORE_RESTART`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    approved_boot: Option<String>,
    /// The code of the protection level declared when the procedure was
    /// accepted ([`Declaration::code`]); every approval of it is given
    /// under that level or a start has made it `invalid`. Absent in
    /// states saved before it was recorded. A waiting procedure whose
    /// level is higher than the one in force, or absent, becomes
    /// `invalid` at start and at V2 ([`PROTECTION_LEVEL_LOWERED`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    protection_level: Option<String>,
    /// The approved stage-1 record and its signature. The signature is
    /// checked again against the current signers before running.
    stage1: Option<(record::Stage1, Vec<u8>)>,
    /// The stage-2 signature.
    stage2: Option<Vec<u8>>,
    /// Order of approval, for running in that order.
    approved_seq: u64,
    /// Order of the apply: taken from the same counter as `approved_seq`
    /// when the procedure enters `running`, so a later apply always has a
    /// larger number. Absent until then, and in states saved before it was
    /// recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    applied_seq: Option<u64>,
    reason: Option<String>,
    /// The snapshot taken when running started.
    snapshot: Option<String>,
    /// The btrfs ID of the subvolume mounted as `/` when the snapshot was
    /// taken ([`Host::root_subvolume`]), for the root rollback helper.
    /// Saved with [`Entry::default_subvol_path`]: both or neither. Absent
    /// before step 0 and in states saved before it was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    default_subvol_id: Option<u64>,
    /// That subvolume's path from the top level (`/@` on a stock Ubuntu,
    /// `/` for the top level).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    default_subvol_path: Option<String>,
    /// What step 0 left to return to when no snapshot was taken
    /// ([`RestorePoint::NotTaken`]). Absent before step 0, with a
    /// snapshot, and in states saved before it was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    restore_point: Option<RestorePoint>,
    /// The mark `restore_safety_lost` ([`diff::RESTORE_SAFETY_LOST`]) with
    /// its detail ([`diff::DIFF_APPLY_MISMATCH`],
    /// [`diff::DIFF_RESTORE_INCOMPLETE`]): pezate never starts a restore
    /// of this procedure again; a person restores by hand. Never cleared
    /// by the executor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    safety_lost: Option<String>,
    /// `drift: ...` lines of the packages of a diff copy that were not as
    /// copied just before the apply, or not as approved just after it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    diff_drift: Vec<String>,
    /// The package transaction of a diff-backup procedure was asked for:
    /// a failure from then on is one after the apply.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    diff_applied: bool,
    /// The step about to run or running.
    step: Option<usize>,
    /// When the approval completed (the plan became approved), from the
    /// executor's own clock, as `YYYY-MM-DDTHH:MM:SSZ`. Set once. Absent in
    /// states saved before it was recorded.
    #[serde(default)]
    approved_at: Option<String>,
    /// The code of the failure that stopped the run (set once, before any
    /// rollback). Absent in states saved before it was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    failure: Option<String>,
    /// The default snapshot right after a rollback switched (the one the
    /// next boot must be on), as the backend reported it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rollback_target: Option<String>,
    /// The btrfs subvolume ID of `rollback_target`, as the switching side
    /// reported it ([`Host::rollback_target_id`]). Absent when it reported
    /// none, and in states saved before it was recorded; then the start
    /// after the reboot cannot confirm the rollback.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rollback_target_id: Option<u64>,
    /// The boot id when the rollback switched; a different one at start
    /// means the machine rebooted since.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rollback_boot: Option<String>,
    /// The approvers' keys hash in force when the snapshot was taken.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signers_at_snapshot: Option<String>,
    /// Another hash was in force at a start since the snapshot.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    signers_changed: bool,
    /// The wait for the second health check, set when the steps passed.
    /// Kept after it ends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    verify: Option<Verify>,
    /// What the default health checks compare with, measured at the
    /// snapshot step.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    baseline: Option<Baseline>,
    /// The package changes found after the apply that the transaction did
    /// not say, when any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unexpected: Option<pezate_ipc::UnexpectedChanges>,
    /// After a rollback confirmed at the reboot: the baseline's units that
    /// were not active then, sorted, at most [`pezate_ipc::MAX_REPORTED`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    units_not_running: Vec<String>,
    /// After a rollback confirmed at the reboot: the baseline's units that
    /// were still starting then, sorted, at most
    /// [`pezate_ipc::MAX_REPORTED`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    units_starting: Vec<String>,
    /// The rollback record handed out by the last `show_rollback`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    issued_rollback: Option<pezate_approval::rollback::Rollback>,
    /// When `issued_rollback` was made, from the executor's clock.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    issued_rollback_at: Option<String>,
    /// The manual rollback a person signed, once accepted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    manual_rollback: Option<ManualRollback>,
    /// The keep record handed out by the last `show_keep`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    issued_keep: Option<pezate_approval::keep::Keep>,
    /// When `issued_keep` was made, from the executor's clock.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    issued_keep_at: Option<String>,
    /// With `second_signer = "other"`: the first signature over
    /// `issued_keep`, until the second comes. Dropped with that record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    keep_first: Option<KeepFirst>,
    /// The keep a person signed, once accepted: the procedure is `done`
    /// with the reason [`KEPT_AS_IS`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kept_as_is: Option<KeptAsIs>,
    /// When the steps passed, or when the run failed before that: the
    /// active services restarted during the run by something other than
    /// the procedure (see "Units restarted outside the procedure"). Absent
    /// when there were none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    units_restarted_outside: Option<pezate_ipc::RestartedOutside>,
    /// The `unit_inactive` checks of the procedure's own `check` steps
    /// that passed with marks ([`Host::take_check_marks`]) or without
    /// their process list read ([`Host::take_processes_read`]): the last
    /// look at each unit, in the order the units were first marked, at
    /// most [`pezate_ipc::MAX_CHECK_MARKS`]; an entry with only
    /// `processes_read` gives its place to a unit with a mark
    /// ([`keep_check_marks`]). A later pass without marks
    /// and with the processes read removes the unit. Only codes of
    /// [`check_mark::ALL`] and words of [`pezate_ipc::processes_read::ALL`]
    /// are kept. Empty when there were none. `processes_read` is an
    /// optional field of each entry: a state saved before it reads the
    /// same, so [`STATE_VERSION`] stays. The default check
    /// [`FAILED_UNITS_INCREASED`] also keeps
    /// [`check_mark::UNIT_STOPPED_FAILED`] for the procedure's stopped
    /// units and [`check_mark::OWN_FETCH_UNREACHABLE`] for
    /// [`OWN_FETCH_UNIT`] when leaving them out made it pass; neither is
    /// removed by a later pass. A mark is a plain string of the list, so
    /// an executor that does not know one keeps the state readable and
    /// `status` leaves it out.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    check_marks: Vec<pezate_ipc::CheckMarks>,
    /// When the procedure was accepted (it entered `pending`), from the
    /// executor's clock. Absent in states saved before it was recorded:
    /// [`Executor::restore`] then sets the time of that start for a
    /// procedure still waiting for the auditor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_since: Option<String>,
    /// When the procedure was marked overdue for the auditor's result
    /// ([`Executor::note_audit_overdue`]), from the executor's clock. Set
    /// once and kept, also after the result comes: such a procedure is
    /// never approved automatically ([`auto::AUTO_AUDIT_OVERDUE`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    audit_overdue_at: Option<String>,
    /// Why the procedure became `invalid` before running (at `show`,
    /// `show_second` or an approval), when
    /// the reason is `installed_version_changed`: the package whose
    /// installed version the host reports now differs from the one the
    /// procedure recorded ([`Executor::installed_drift`]). Set once and
    /// kept (the daemon logs it with the state change).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    installed_changed: Option<InstalledChanged>,
    /// After the reboot of a rollback found
    /// [`ROLLBACK_KERNEL_MISMATCH`]: the running kernel's release (a
    /// plain release string, [`boot::release_ok`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kernel_release: Option<String>,
    /// Why the procedure became `invalid` at step 0 with
    /// [`HEALTHCHECK_FAILED_BEFORE`] or [`HEALTHCHECK_NOT_RUN_BEFORE`]:
    /// the profile and the host's code.
    /// Set once and kept (the daemon logs it with the state change).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    healthcheck_before: Option<HealthcheckBefore>,
    /// Why gate 1 ([`boot`]) made the procedure `invalid` before running
    /// (at `show`, or at V2 before step 0): its code (also the `reason`),
    /// detail, class and package. Set once and kept (the daemon logs it
    /// with the state change and gives it in `list` and `status`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    boot_refusal: Option<pezate_ipc::BootRefused>,
    /// After the reboot of a rollback found [`ROLLBACK_UNVERIFIED`]
    /// because the audit log did not confirm the switch: which way it did
    /// not ([`LANDING_DETAILS`]). Set with that change and kept (the
    /// daemon logs it with the state change).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    landing_detail: Option<String>,
    /// The executor's look at the boot files ([`Host::boot_inventory`])
    /// right after the snapshot of step 0, on a host where a snapshot is
    /// the restore point. Absent when it could not be taken, and in states
    /// saved before it was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    boot_inventory: Option<String>,
    /// The same look at the end of the steps, just before the first health
    /// check's default checks (when [`Entry::boot_inventory`] was taken).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    boot_inventory_after: Option<String>,
    /// Why [`Entry::boot_inventory_after`] could not be taken although
    /// [`Entry::boot_inventory`] was (one of [`BOOT_LOOK_FAILURES`]):
    /// whether the steps changed `/boot` is then not known, and
    /// [`Entry::boot_inventory_changed`] stays `false` without having been
    /// measured. The daemon logs it once, with the change that leaves
    /// `running`. A notice only, like that mark: the root helper compares
    /// `/boot` itself before a switch. Set at the end of the steps and
    /// kept. Absent when the look was taken, where it does not apply, and
    /// in states saved before it was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    boot_inventory_after_unavailable: Option<String>,
    /// [`Entry::boot_inventory_after`] differs from
    /// [`Entry::boot_inventory`]: the steps changed `/boot` (a notice
    /// only; the root helper decides before a switch).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    boot_inventory_changed: bool,
    /// [`Entry::boot_inventory_after`] holds a mark for a directory under
    /// `/boot` that could not be looked at ([`BootInventory::partial`]): a
    /// change under it would not be seen, so
    /// [`Entry::boot_inventory_changed`] `false` tells only that the parts
    /// of `/boot` that could be looked at did not change. Set with that
    /// look and kept. Absent when it holds no mark, and in states saved
    /// before it was recorded.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    boot_inventory_after_partial: bool,
    /// The look right after a rollback switched and waits for the reboot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    boot_inventory_at_switch: Option<String>,
    /// [`Entry::boot_inventory_at_switch`] holds a mark for a directory
    /// under `/boot` that could not be looked at
    /// ([`BootInventory::partial`]): the watch while waiting for the reboot
    /// would not see a change under it, and
    /// [`pezate_ipc::warning::BOOT_WATCH_PARTIAL`] is given meanwhile. Set
    /// with the switch and kept. Absent when it holds no mark, and in
    /// states saved before it was recorded.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    boot_inventory_at_switch_partial: bool,
    /// Why that look could not be taken, on a host where it applies (one
    /// of [`BOOT_LOOK_FAILURES`]): the wait for the reboot is then not
    /// watched, and [`pezate_ipc::warning::BOOT_WATCH_UNAVAILABLE`] is
    /// given while the procedure is `awaiting_reboot` in the boot of its
    /// switch. Set with the switch and kept. Absent when the look was
    /// taken, where it does not apply, and in states saved before it was
    /// recorded. Also set ([`BOOT_SWITCH_NO_BOOT_ID`]) when the look was
    /// taken but the boot id could not be read at the switch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    boot_inventory_at_switch_unavailable: Option<String>,
    /// While `awaiting_reboot`, a later look ([`Executor::watch_boot`])
    /// differed from [`Entry::boot_inventory_at_switch`]. Set once and
    /// kept.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    boot_changed_while_awaiting_reboot: bool,
    /// The look that found that change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    boot_inventory_watched: Option<String>,
    /// When the procedure was first saved in an ended state
    /// ([`prune::ended`]), from the executor's clock; cleared when it
    /// leaves one (a `done` procedure rolled back by hand). Absent while
    /// it has not ended, and in states saved before it was recorded
    /// (stamped at the next save). Only [`prune`] reads it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ended_at: Option<String>,
    /// Who rejected the procedure and when ([`Executor::reject_by`]).
    /// Absent while it is not `rejected`, and in states saved before it
    /// was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rejected: Option<Rejected>,
    /// The automatic approval that approved it, instead of a person's
    /// records ([`Executor::auto_decide`]). Kept after the run, for the
    /// audit log and the stop of automatic approval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    auto: Option<auto::AutoApproval>,
    /// Why it was not approved automatically, or why that approval was
    /// taken back just before step 0. Set once per decision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    auto_note: Option<auto::AutoNote>,
    /// Whether its packages hold data, as judged when it started
    /// waiting for approval ([`data_judge`]): names, answers and codes
    /// only. Absent on a `PL0` host, where nothing is judged, so such a
    /// procedure is saved as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    data_verdicts: Option<data_judge::DataVerdicts>,
    /// Its stage when it is not an ordinary Depth-A procedure: only
    /// [`pezate_ipc::Stage::ApplyIrreversible`] (restore points are turned
    /// off on this host). Set at V1 by
    /// [`Executor::irreversible_stage`], made again at each start for a
    /// procedure still waiting, and compared again at V2. Absent for an
    /// ordinary one, so such a procedure is saved as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    stage: Option<pezate_ipc::Stage>,
    /// Why it has `stage`: [`pezate_ipc::hand_off::IRREVERSIBLE_REASONS`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    stage_reasons: Vec<String>,
    /// What replaced it, once `superseded` ([`State::Superseded`]): set
    /// in the same save that accepts the newer procedure, never changed
    /// after. Absent in every other state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    superseded_by: Option<SupersededBy>,
    /// The ids of the waiting procedures this one replaced when it was
    /// accepted, in the executor's order. Empty when it replaced none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    supersedes: Vec<String>,
    /// After a rollback that ended in [`ROLLBACK_OUTCOME_UNKNOWN`]: the
    /// snapshot numbers the switching side listed as newer than before
    /// its switch ([`Host::rollback_left_behind`]), which the switch may
    /// have left. Set with that change and kept. Absent when it reported
    /// none (then [`Entry::left_behind_unread`] may say why), and in
    /// states saved before it was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    left_behind: Option<Vec<u32>>,
    /// Why [`Entry::left_behind`] is absent or not complete, a word of
    /// [`pezate_rollback_core::result::LEFT_BEHIND_REASONS`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    left_behind_unread: Option<String>,
    /// When the default check [`FAILED_UNITS_INCREASED`] failed: what
    /// failed ([`FailedUnitsNew`]), for `status`. Absent otherwise, and in
    /// states saved before it was kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    failed_units_new: Option<FailedUnitsNew>,
    /// When the default check [`FAILED_UNITS_INCREASED`] passed without
    /// comparing every name ([`FailedNamesNotice::notice`]), at the last
    /// health check that said so, for `status`. Absent otherwise, and in
    /// states saved before it was kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    failed_units_notice: Option<String>,
    /// [`pezate_ipc::UNIT_FAILED_AGAIN`]: the units failed at the baseline
    /// found failed again in another run, at the last health check that
    /// found one, for `status`. A notice only. Absent otherwise, and in
    /// states saved before it was kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    failed_units_again: Option<pezate_ipc::FailedUnitsAgainStatus>,
}

/// What replaced a `superseded` procedure, saved with it and logged with
/// its change of state by the daemon. Made by the executor only, from its
/// own list of procedures: the planner names nothing here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupersededBy {
    /// The id of the newer procedure.
    pub plan_id: String,
    /// The hash of the newer procedure.
    pub plan_hash: String,
    /// When, from the executor's clock.
    pub at: String,
    /// How many package names the two procedures share (never the names).
    pub overlap: u32,
    /// Whether `show` had issued a record for the replaced procedure (it
    /// was no longer in force: a record in force refuses the newer
    /// procedure instead). The record is dropped.
    pub was_shown: bool,
}

/// The names of the package steps of `proc`, as they are written: the
/// whole string of each step's `name`, compared byte for byte. The action
/// and the versions are not looked at.
fn package_names(proc: &Procedure) -> BTreeSet<&str> {
    proc.steps
        .iter()
        .filter_map(|s| match s {
            Step::Package(p) => Some(p.name.as_str()),
            _ => None,
        })
        .collect()
}

/// How long a record `show` issued for a waiting procedure holds back a
/// newer procedure for the same package, by the executor's clock: the
/// time a person has to finish a review that was started. Fixed, not a
/// setting. The record itself may be signed for longer (its `not_after`);
/// once the hold is over a newer procedure replaces the waiting one, and
/// the record is dropped with it.
pub const REVIEW_HOLD_SECS: i64 = 3600;

/// Whether the record `show` issued for the waiting procedure `e` still
/// holds back a newer procedure at `now`: it has one, the procedure has
/// not expired, and `now` is before the earlier of
/// [`REVIEW_HOLD_SECS`] after the record was issued and the record's
/// `not_after`. Of those two times one that cannot be read is left out;
/// when neither can be read, or the clock cannot, the record holds (the
/// side of the person reviewing; the procedure's own expiry still ends
/// it).
fn record_in_force(e: &Entry, now: &str) -> bool {
    let Some(rec) = &e.issued else {
        return false;
    };
    if now >= e.proc.expires_at.as_str() {
        return false;
    }
    let hold_end = e
        .issued_at
        .as_deref()
        .and_then(pezate_ipc::utc::parse)
        .map(|at| at.saturating_add(REVIEW_HOLD_SECS));
    let end = match (hold_end, pezate_ipc::utc::parse(&rec.not_after)) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    match (clock_secs(now), end) {
        (Some(n), Some(end)) => n < end,
        _ => true,
    }
}

/// Codes as owned strings.
fn own_codes(codes: &[&str]) -> Vec<String> {
    codes.iter().map(|c| (*c).to_string()).collect()
}

/// A person's `reject` of a procedure, saved with it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rejected {
    /// When, from the executor's clock.
    pub at: String,
    /// The uid of the requester, from the request's peer credentials;
    /// absent when the caller gave none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by_uid: Option<u32>,
    /// Whether the procedure was `approved` (both stages done, waiting to
    /// run) when it was rejected. A procedure `awaiting_second` (only
    /// stage 1 signed) is not.
    pub was_approved: bool,
}

/// The health-check profile that failed, or could not be run, before
/// running ([`HEALTHCHECK_FAILED_BEFORE`], [`HEALTHCHECK_NOT_RUN_BEFORE`]).
/// Saved with the procedure and logged
/// with its change to `invalid` by the daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthcheckBefore {
    /// The profile's name, from the procedure's `config_test` step.
    pub profile: String,
    /// The host's code for the run ([`Host::check`]): a verdict such as
    /// `check_failed`, or why it could not run.
    ///
    /// Checked by its form only (a code, `^[a-z][a-z0-9_]{0,63}$`, where
    /// it is logged), not against a closed list: there is no single list
    /// of the codes a `config_test` run can end with (the verdicts of
    /// [`CHECK_VERDICTS`], and every reason the host's systemd and bus
    /// calls can fail for). That is safe because the code is never input:
    /// it is copied from [`HostError::code`], a `&'static str` written in
    /// the executor's own code, and read back only from the executor's own
    /// state file. The form check guards the log against a damaged file.
    pub code: String,
}

/// A package step whose installed version changed before running: by
/// hand, or by something other than pezate. Saved with the procedure and
/// logged with its change to `invalid` by the daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstalledChanged {
    /// The package's name, from the procedure's step.
    pub name: String,
    /// The installed version the procedure recorded (the step's `from`).
    pub recorded: String,
    /// The installed version the host reports now; `None` when it is
    /// not installed any more.
    pub current: Option<String>,
}

/// An accepted manual rollback, saved with the procedure (and logged as
/// `rollback_accepted` by the daemon).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManualRollback {
    /// The record's id.
    pub approval_id: String,
    /// The signer's SHA-256 key fingerprint (`SHA256:<base64>`).
    pub fingerprint: String,
    /// When it was accepted, from the executor's clock.
    pub at: String,
    /// The state it was accepted in.
    pub from: State,
}

/// A procedure a person kept as it is ([`Executor::keep_as_is`]), saved
/// with it (and logged as `keep_as_is` by the daemon). It counts as an
/// applied procedure, never as a rollback (see "Keeping a procedure as it
/// is").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeptAsIs {
    /// The record's id.
    pub approval_id: String,
    /// The signer's SHA-256 key fingerprint (`SHA256:<base64>`).
    pub fingerprint: String,
    /// The second signer's, with `second_signer = "other"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub second_fingerprint: Option<String>,
    /// Why the person kept it
    /// ([`pezate_approval::keep::PERSON_REASONS`]).
    pub person_reason: String,
    /// The reason it was `needs_attention` for.
    pub reason: String,
    /// When it was accepted, from the executor's clock.
    pub at: String,
}

/// The first of two keep signatures (`second_signer = "other"`), kept
/// with the record it is over.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeepFirst {
    /// The record's id.
    approval_id: String,
    /// The signer's fingerprint.
    fingerprint: String,
    /// The signature, checked again before the procedure is closed.
    signature: Vec<u8>,
}

/// The stored state.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Saved {
    v: u32,
    plans: Vec<Entry>,
    /// The hand-offs (stage 2), never in `plans`. Required from version
    /// 2; a state of version 1 is read with none ([`upgrade_hand_offs`]).
    hand_offs: Vec<HandOff>,
    /// Approval ids already used, with the time after which they are void
    /// anyway (and can be forgotten).
    used_ids: BTreeMap<String, String>,
    seq: u64,
    paused: bool,
    /// When each manual rollback of the last 24 hours was accepted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    manual_rollbacks: Vec<String>,
    /// The planner's audit chain, once a `submit` named it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    planner_chain: Option<PlannerChain>,
    /// The restore backend of the start that wrote this state. Absent in
    /// states saved before it was recorded, which were all `snapper`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    restore_backend: Option<RestoreBackend>,
    /// Restore backend changes found at a start and not yet logged
    /// (`restore_backend_changed`), oldest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    unlogged_backend_changes: Vec<RestoreBackendChange>,
    /// When each procedure of the last 24 hours entered `running`
    /// ([`MAX_APPLIES_PER_DAY`]), oldest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    applies_started: Vec<String>,
    /// When each rollback of the last 24 hours started, every path
    /// together ([`MAX_ROLLBACKS_PER_DAY`]), oldest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    rollbacks_started: Vec<String>,
    /// When each waiting procedure of the last 24 hours was replaced by a
    /// newer one ([`MAX_SUPERSEDED_PER_DAY`]), oldest first: one time per
    /// procedure replaced.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    superseded_times: Vec<String>,
    /// Automatic rollbacks since the last procedure `done` or `resume`
    /// ([`MAX_CONSECUTIVE_AUTO_ROLLBACKS`]).
    #[serde(default, skip_serializing_if = "is_zero")]
    auto_rollback_streak: u32,
    /// Why the executor paused itself, until `resume`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pause_reason: Option<PauseReason>,
    /// The count limits holding an approved procedure, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    limit_hold: Option<LimitHold>,
    /// What the ended procedures removed from `plans` leave for the check
    /// that no newer procedure was applied ([`prune::Applied`]). Absent
    /// while none that counts was removed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pruned_applied: Option<u64>,
    /// The uid of the person whose `pause` began the pause in force, from
    /// the request's peer credentials. Absent when the executor paused
    /// itself, when not paused, and in states saved before it was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    paused_by_uid: Option<u32>,
    /// When the pause in force began, from the executor's clock. Absent
    /// when not paused, and for a pause read from a state saved before it
    /// was recorded (its origin cannot be known; never stamped later,
    /// [`Executor::pause_origin_unknown`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    paused_at: Option<String>,
    /// The protective settings of the configuration the daemon last
    /// recorded ([`Executor::config_baseline`]): setting name to its fixed
    /// word. Absent before the first record. Only compared, at a start, to
    /// say what changed; never read to decide anything.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    config_baseline: Option<BTreeMap<String, String>>,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// The planner's audit chain as the executor remembers it
/// ([`Executor::note_planner_genesis`]), saved with its state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlannerChain {
    /// The genesis value the last `submit` that carried one gave
    /// (`sha256:<hex>`).
    pub genesis: String,
    /// When another genesis value than the one remembered was last seen,
    /// from the executor's clock; absent while it never was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restarted_at: Option<String>,
    /// The genesis value remembered before that one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<String>,
    /// The hash of the procedure the new genesis value came with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_hash: Option<String>,
}

pub use pezate_rollback_core::state::EXEC_STATE_VERSION as STATE_VERSION;

/// What `show` returns: everything the CLI needs to rebuild and check the
/// record before a human signs it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Shown {
    /// The host's package format, `deb` or `rpm`.
    pub format: String,
    /// The stored procedure, canonical JSON.
    pub plan: String,
    /// Its hash.
    pub plan_hash: String,
    /// The dependency resolution, when there are upgrades.
    pub resolution: Option<Resolution>,
    /// Its hash.
    pub txn_hash: Option<String>,
    /// Machine marks and auditor marks, and the plan-wide mark when the
    /// auditor did not review the procedure.
    pub marks: Marks,
    /// The auditor's result as stored: outcome, reason, marks with their
    /// kinds and lines, and the hashes of the model's request and answer.
    pub audit: pezate_ipc::AuditResult,
    /// The stage-1 record to sign, canonical JSON.
    pub record: String,
    /// Directories the executor measured at start as outside the snapshot
    /// (another subvolume or file system), sorted. Absent when not
    /// measured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outside_snapshot: Option<Vec<String>>,
    /// Directories the executor could not check at start, which may be
    /// outside the snapshot: on overlayfs, FUSE or an unknown file system
    /// ([`FS_TYPE_UNKNOWN`]); in an answer from an older executor, also
    /// those its sandbox hides. Sorted. Never also in
    /// [`Self::outside_snapshot`] or [`Self::outside_sandbox_hidden`].
    /// Empty (and left out) when there are none and when not measured.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub outside_unchecked: Vec<String>,
    /// Directories the executor's own sandbox hides ([`SANDBOX_HIDDEN`]):
    /// they cannot be checked and are treated as outside the snapshot.
    /// Sorted. Never also in [`Self::outside_snapshot`] or
    /// [`Self::outside_unchecked`]. Empty (and left out) when there are
    /// none, when not measured, and in an answer from an older executor.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub outside_sandbox_hidden: Vec<String>,
    /// Warnings for the signer, codes from [`pezate_ipc::warning::ALL`] in
    /// that order: [`pezate_ipc::warning::HOST_ID_CLONED`] and
    /// [`pezate_ipc::warning::RUNNING_KERNEL_OLDER`] while they hold.
    /// Empty (and left out) when there are none, and in an answer from an
    /// executor that knew of none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    /// `sha256:<hex>` of the configuration the executor loaded at start
    /// ([`Executor::set_config_sha256`]), so that `pezate show` can tell
    /// the signer when the file on disk differs
    /// (`pezate_plan_model::config_hash`). Absent when not set, and in an
    /// answer from an older executor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_sha256: Option<String>,
    /// The host's protection level as the configuration loaded at start
    /// declares it: a code of
    /// [`pezate_plan_model::protection_level::CODES`] (`PL0` to `PL3`,
    /// `not_declared`, `invalid`), never the raw value. Absent in an
    /// answer from an older executor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protection_level: Option<String>,
    /// The raw bytes of the trial record (`pezate-trial/1`) that the
    /// record binds by its `trial_sha256`, exactly as stored, so that the
    /// CLI can check them against that hash and show them before signing.
    /// At most `pezate_plan_model::trial::MAX_TRIAL_BYTES`. Absent (and
    /// left out) when the record binds none, and in an answer from an
    /// older executor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trial: Option<String>,
    /// The ids of the waiting procedures this one replaced when it was
    /// accepted ([`Executor::supersedes`]), so that the CLI can say the
    /// procedure shown is not the one reviewed before. Empty (and left
    /// out) when it replaced none, and in an answer from an older
    /// executor.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supersedes: Vec<String>,
    /// How many restarts by itself of one unit the procedure touched fail
    /// the watch after applying ([`UNIT_RESTART_LOOP`]), by the same rule
    /// as the check: [`restart_loop_fail_at`] at the protection level
    /// loaded at start (a level not declared or not valid counts as the
    /// strictest), and the stricter of that and the level kept with the
    /// procedure's anchor when it has one. The approval screen states it;
    /// absent in an answer from an older executor, and the screen then
    /// states no number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restart_fail_at: Option<u32>,
}

/// What `show_second` returns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShownSecond {
    /// The host's package format, `deb` or `rpm`.
    pub format: String,
    /// The stored procedure, canonical JSON.
    pub plan: String,
    /// Its hash.
    pub plan_hash: String,
    /// The dependency resolution now, when there are upgrades. Its hash
    /// must still be the one in the stage-1 record.
    pub resolution: Option<Resolution>,
    /// The approved stage-1 record, canonical JSON.
    pub stage1: String,
    /// The stage-2 record to sign, canonical JSON.
    pub stage2: String,
    /// The raw bytes of the trial record (`pezate-trial/1`) that the
    /// approved stage-1 record binds by its `trial_sha256`, exactly as stored, so that the
    /// CLI can check them against that hash and show them before signing.
    /// At most `pezate_plan_model::trial::MAX_TRIAL_BYTES`. Absent (and
    /// left out) when the record binds none, and in an answer from an
    /// older executor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trial: Option<String>,
}

/// What `show_rollback` returns: everything the CLI needs to rebuild and
/// check the rollback record before a person signs it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShownRollback {
    /// The host's package format, `deb` or `rpm`.
    pub format: String,
    /// The stored procedure, canonical JSON.
    pub plan: String,
    /// Its hash.
    pub plan_hash: String,
    /// Its state now.
    pub state: State,
    /// The snapshot the executor recorded before applying it.
    pub snapshot: String,
    /// The rollback record to sign, canonical JSON.
    pub record: String,
}

/// What an accepted manual rollback gave.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RolledBackByHand {
    /// The procedure's state after the attempt (`awaiting_reboot` when the
    /// switch is made, `needs_attention` when it failed or cannot be
    /// told).
    pub state: State,
    /// The procedure's reason code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The signer's SHA-256 key fingerprint.
    pub signer_fingerprint: String,
}

/// What `show_keep` returns: everything the CLI needs to rebuild and check
/// the keep record before a person signs it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShownKeep {
    /// The host's package format, `deb` or `rpm`.
    pub format: String,
    /// The stored procedure, canonical JSON.
    pub plan: String,
    /// Its hash.
    pub plan_hash: String,
    /// Its state now (`needs_attention`).
    pub state: State,
    /// The reason it stopped for.
    pub reason: String,
    /// The keep record to sign, canonical JSON.
    pub record: String,
    /// With `second_signer = "other"`, once a first signature over this
    /// record was accepted: that signer's fingerprint. The next signature
    /// must be by another key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_signer: Option<String>,
}

/// What an accepted keep signature gave.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeptByHand {
    /// The procedure's state after it: `done`, or still `needs_attention`
    /// while a second signature is needed.
    pub state: State,
    /// The procedure's reason code (`kept_as_is` once done).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// A second signature by another key is still needed
    /// (`second_signer = "other"`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub second_needed: bool,
    /// The signer's SHA-256 key fingerprint.
    pub signer_fingerprint: String,
}

/// The outcome of running one procedure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// The procedure.
    pub plan_id: String,
    /// Its final state.
    pub state: State,
    /// Why, when it did not finish.
    pub reason: Option<&'static str>,
}

/// The executor.
pub struct Executor<H: Host> {
    cfg: Config,
    /// The machine.
    pub host: H,
    plans: Vec<Entry>,
    /// The hand-offs (stage 2): stored for a person to run, never
    /// approved or applied. Kept apart from `plans`, which every path that
    /// approves, runs or rolls back searches.
    hand_offs: Vec<HandOff>,
    /// Room for the saved state when a hand-off is stored:
    /// [`MAX_STATE_FOR_HAND_OFF`]; smaller only in tests.
    pub(crate) hand_off_room: usize,
    /// Room for the procedures in the saved state when one is accepted:
    /// [`MAX_STATE_FOR_PLANS`]; smaller only in tests.
    pub(crate) plans_room: usize,
    /// Approval ids already used, with the time after which they are void
    /// anyway (and can be forgotten).
    used_ids: BTreeMap<String, String>,
    seq: u64,
    paused: bool,
    /// Who began the pause in force ([`Executor::pause_by`]).
    paused_by_uid: Option<u32>,
    /// When the pause in force began, from the executor's clock.
    paused_at: Option<String>,
    /// The pause in force was read from a state saved before a pause kept
    /// its origin (paused, with no `paused_at`): who or what began it, and
    /// when, cannot be known. Never saved: such a
    /// pause is saved again without `paused_at`, so that the next start
    /// knows it too. Ends with the pause ([`Executor::resume`]).
    pause_origin_unknown: bool,
    /// The protective settings last recorded
    /// ([`Executor::config_baseline`]).
    config_baseline: Option<BTreeMap<String, String>>,
    /// What [`Executor::restore_after_level`] made `invalid` for a
    /// lowered protection level, until taken; not saved.
    level_lowered: Option<LevelLowered>,
    /// The package steps the host does not offer at their target
    /// version, for the procedure (its plan id) the last
    /// [`Executor::resolve_unchanged`] refused with
    /// [`pezate_ipc::TARGET_NOT_AVAILABLE`], until taken
    /// ([`Executor::take_not_offered`]); not saved.
    not_offered: Option<(String, pezate_ipc::NotOffered)>,
    /// The measurement at start, once made, or the last one that changed.
    placement: Option<PlacementReport>,
    /// The state and log directories measured.
    placement_dirs: Option<(String, String)>,
    /// The measurement changed since the last look.
    placement_changed: bool,
    /// The hash of the approvers' keys in force: loaded at this start, or
    /// read again since ([`Executor::set_signers_reread`]).
    signers_hash: Option<String>,
    /// The read of `signers.d` before each signature is verified, once
    /// installed.
    signers_reread: Option<SignersReread>,
    /// The fingerprints last reported ([`Executor::take_signers_change`]).
    signers_seen: BTreeSet<String>,
    /// The fingerprints of the last successful read, until reported.
    signers_read: Option<BTreeSet<String>>,
    /// The polkit rules check, once installed.
    rules_check: Option<RulesCheck>,
    /// `sha256:<hex>` of the configuration bytes loaded at start, once set
    /// ([`Executor::set_config_sha256`]).
    config_sha256: Option<String>,
    /// The read of the configuration just before a run, once installed.
    config_reread: Option<ConfigReread>,
    /// Its last result.
    rules: Option<RulesReport>,
    /// The rules result changed since the last look.
    rules_changed: bool,
    /// When each manual rollback of the last 24 hours was accepted.
    manual_rollbacks: Vec<String>,
    /// When each procedure of the last 24 hours entered `running`.
    applies_started: Vec<String>,
    /// When each rollback of the last 24 hours started.
    rollbacks_started: Vec<String>,
    /// When each waiting procedure of the last 24 hours was replaced by a
    /// newer one ([`MAX_SUPERSEDED_PER_DAY`]).
    superseded_times: Vec<String>,
    /// The waiting procedure under review that last made a `submit` be
    /// refused with [`PACKAGE_IN_REVIEWED_PLAN`]. Not saved: a refused
    /// `submit` changes nothing in the saved state, and after a restart
    /// the planner's next try sets it again. Read through
    /// [`Executor::held_for_review`], which gives it only while that
    /// record is still in force.
    held_for_review: Option<String>,
    /// Automatic rollbacks since the last procedure `done` or `resume`.
    auto_rollback_streak: u32,
    /// Why the executor paused itself, until `resume`.
    pause_reason: Option<PauseReason>,
    /// The count limits holding an approved procedure, as last saved.
    limit_hold: Option<LimitHold>,
    /// The highest apply number among the ended procedures removed from
    /// `plans` that a manual rollback's order check still counts
    /// ([`prune`]); `Some(0)` for one that may have run without a number.
    pruned_applied: Option<u64>,
    /// The ended procedures of the state saved last (or read at the
    /// start), by id, with their state: only these may leave the state
    /// ([`prune`]), so that a procedure never leaves in the save that
    /// ended it and the daemon logs its change first.
    saved_ended: BTreeMap<String, State>,
    /// The ids of the procedures removed from `plans` and of the
    /// hand-offs removed from `hand_offs` since the last save, whose
    /// stored scripts are removed once a state without them is saved
    /// ([`Host::remove_scripts`]).
    pruned_ids: Vec<String>,
    /// The machine-id changed since the first start (set by the daemon at
    /// start, kept while it runs).
    host_id_cloned: bool,
    /// The answer of the wait for the package manager made after an
    /// unsettled apply (`true`: free), for the rollback that follows it.
    /// Taken by that rollback.
    apply_wait: Option<bool>,
    /// The planner's audit chain, once a `submit` named it.
    planner_chain: Option<PlannerChain>,
    /// The code of the last failed [`Host::snapshot_access`]
    /// ([`SNAPSHOT_NOT_PERMITTED`] for a refusal); `None` after one that
    /// succeeded or before the first. Not saved: asked at each start and
    /// at V1.
    snapshot_check: Option<&'static str>,
    /// [`BTRFS_NOT_FOUND`] when the last [`Host::btrfs_present`] said no;
    /// `None` after one that said yes or before the first. Not saved:
    /// asked at each start and at V1.
    btrfs_check: Option<&'static str>,
    /// The last answer of [`Host::boot_config`]; `None` before the first.
    /// Not saved: asked at each start, at V1 and at V2.
    boot_check: Option<Result<(), BootFinding>>,
    /// Why gate 1 refused last, at V1 or V2, until taken
    /// ([`Executor::take_boot_refusal`]).
    boot_refusal: Option<BootRefusal>,
    /// The unit of the last [`STOP_OF_PROTECTED_UNIT`] refusal, at V1 or
    /// V2, until taken ([`Executor::take_protected_stop`]).
    protected_stop: Option<String>,
    /// The restore backend the saved state records: that of the previous
    /// start until [`Executor::restore`] has handled a change, then the
    /// configured one.
    stored_backend: RestoreBackend,
    /// The change found by [`Executor::restore`], until taken.
    /// The changes found by [`Executor::restore`] (and by earlier starts)
    /// not yet logged, oldest first; saved with the state.
    backend_changes: Vec<RestoreBackendChange>,
    /// When [`Executor::watch_boot`] last looked, from the executor's
    /// clock; not saved (a start looks again at once).
    boot_watched_at: Option<String>,
    /// Why [`Executor::watch_boot`]'s last try could not look (a host
    /// code, or [`BOOT_WATCH_NO_BOOT_ID`] or [`BOOT_WATCH_MALFORMED`]);
    /// `None` when it looked, or has not tried yet. Not saved.
    boot_watch_unavailable: Option<&'static str>,
    /// A change of [`Executor::boot_watch_unavailable`] between looking
    /// and not, not yet taken by [`Executor::take_boot_watch_change`].
    boot_watch_change: Option<BootWatchChange>,
    /// The security-update gate of automatic approval
    /// ([`auto::NotYet`] until one is installed).
    auto_gate: Box<dyn auto::SecurityGate>,
    /// The judge of whether a package holds data
    /// ([`data_judge::NotReady`] until one is installed).
    data_judge: Box<dyn data_judge::DataJudge>,
}

/// The code of [`BootWatchChange::code`] when the boot id could not be
/// read, so the watch cannot tell whether the machine rebooted.
pub const BOOT_WATCH_NO_BOOT_ID: &str = "boot_id_unreadable";
/// The code of [`BootWatchChange::code`] when the host's answer was not a
/// summary (`sha256:<64 hex>`).
pub const BOOT_WATCH_MALFORMED: &str = "boot_inventory_malformed";
/// The code of a look at the boot files that the host did not take: the
/// default of [`Host::boot_inventory`], and what
/// [`BOOT_LOOK_FAILURES`] keeps for a code it does not list.
pub const BOOT_INVENTORY_NOT_TAKEN: &str = "boot_inventory_not_taken";
/// Every code kept as why the look right after a rollback's switch, or
/// at the end of the steps, could not be taken
/// (`boot_inventory_at_switch_unavailable` and
/// `boot_inventory_after_unavailable` in the state):
/// the host's codes for a look that failed, [`BOOT_WATCH_MALFORMED`],
/// [`BOOT_INVENTORY_NOT_TAKEN`] for any other, and, at the switch only,
/// [`BOOT_SWITCH_NO_BOOT_ID`] when the look was taken but the boot id
/// could not be read (refused at the end of the steps, which does not
/// read the boot id). Fixed codes, never free
/// text; a state holding another is refused at load (`state_invalid`).
// After a release, adding a value here needs a SAVED_VERSION raise
// (pezated-exec's state version): an older executor rejects an unknown
// code as state_invalid.
pub const BOOT_LOOK_FAILURES: &[&str] = &[
    "boot_inventory_boot_missing",
    "boot_inventory_unreadable",
    "boot_inventory_limits",
    "boot_inventory_unstable",
    BOOT_WATCH_MALFORMED,
    BOOT_INVENTORY_NOT_TAKEN,
    BOOT_SWITCH_NO_BOOT_ID,
];

/// The code kept in `boot_inventory_at_switch_unavailable` when the boot
/// id could not be read at a rollback's switch: the watch cannot tell
/// that boot from a later one, so the plan is never watched, even when
/// the look itself was taken. A look that failed at the same switch is
/// kept instead (it is the first reason the plan is not watched).
pub const BOOT_SWITCH_NO_BOOT_ID: &str = "boot_watch_boot_id_unreadable";

/// `why`, a code of a look at the boot files that failed, as one of
/// [`BOOT_LOOK_FAILURES`]: itself when listed, else
/// [`BOOT_INVENTORY_NOT_TAKEN`]. [`BOOT_SWITCH_NO_BOOT_ID`] is the
/// executor's own code, never the host's: a host answering it is taken
/// as any other.
fn boot_look_failure(why: &str) -> &'static str {
    BOOT_LOOK_FAILURES
        .iter()
        .copied()
        .filter(|c| *c != BOOT_SWITCH_NO_BOOT_ID)
        .find(|c| *c == why)
        .unwrap_or(BOOT_INVENTORY_NOT_TAKEN)
}

/// A look at the boot files ([`Host::boot_inventory`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootInventory {
    /// The summary, `sha256:<64 hex>`.
    pub summary: String,
    /// At least one directory under `/boot` could not be looked at (its
    /// listing or its entries may not be read): its fixed mark is part of
    /// the summary, and a change under it would not be seen. Marks for
    /// the module directories do not count (the executor's unit hides
    /// them).
    pub partial: bool,
}

/// The boot watch ([`Executor::watch_boot`]) started or stopped being
/// able to look: logged once per change (`boot_watch_unavailable`), never
/// for each try.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootWatchChange {
    /// It cannot look now.
    pub unavailable: bool,
    /// Why, when it cannot: a fixed code.
    pub code: Option<&'static str>,
}

/// Directories where the executor sees its sandbox's own version, not the
/// host's: `ProtectHome=` hides `/home` and `/root`, and `PrivateTmp=`
/// gives it private `/tmp` and `/var/tmp`. A file step written there would
/// not land where the host's programs read, so the allow list never
/// covers a path at or below one of them,
/// whatever `[allow] file_paths` says: such a step is refused with
/// `path_not_allowed`. pezate cannot write a file there itself; a change
/// to such a file is left for a person to make by hand.
pub const SANDBOX_PRIVATE_DIRS: &[&str] = &["/home", "/root", "/tmp", "/var/tmp"];

/// Whether `path` is at or below one of [`SANDBOX_PRIVATE_DIRS`] (whole
/// components).
fn in_sandbox_private_dir(path: &str) -> bool {
    SANDBOX_PRIVATE_DIRS.iter().any(|d| {
        path.strip_prefix(d)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    })
}

/// The allow list's answer for a file step's target: below one of `dirs`
/// (`[allow] file_paths`), and not in a directory the executor's sandbox
/// replaces ([`SANDBOX_PRIVATE_DIRS`]). Public so that `pezate hand-off`
/// measures a hand-off's file steps with this same function, not a copy.
pub fn allowed_file_target(dirs: &[String], path: &str) -> bool {
    !in_sandbox_private_dir(path) && under_any(dirs, path)
}

/// Whether `path` is strictly below one of the directories `dirs` (whole
/// components).
fn under_any(dirs: &[String], path: &str) -> bool {
    dirs.iter().any(|d| {
        let d = d.trim_end_matches('/');
        !d.is_empty()
            && path
                .strip_prefix(d)
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

/// The socket protocol's name of a state a manual rollback may start from
/// (any other state gives an empty name, which no record accepts).
fn state_code(s: State) -> &'static str {
    match s {
        State::Verifying => "verifying",
        State::Done => "done",
        State::NeedsAttention => "needs_attention",
        _ => "",
    }
}

/// Whether a procedure in state `s` may have started running, judged by
/// the state alone (for a procedure saved without an apply number).
/// `invalid` counts: it is also the end of a run that failed before its
/// snapshot, so the state alone cannot tell. `superseded` does not: only
/// a procedure still waiting for approval becomes it.
fn may_have_run(s: State) -> bool {
    !matches!(
        s,
        State::Pending
            | State::AwaitingSecond
            | State::Approved
            | State::Rejected
            | State::Expired
            | State::Superseded
    )
}

/// `deb` or `rpm`.
pub fn format_name(f: pezate_pkgver::Format) -> &'static str {
    match f {
        pezate_pkgver::Format::Deb => "deb",
        pezate_pkgver::Format::Rpm => "rpm",
    }
}

/// Whether a record issued at `at` may be handed out again at `now`:
/// less than [`SHOW_REUSE_SECS`] later, never when the clock reads earlier
/// or either time cannot be read.
fn issued_recently(at: &str, now: &str) -> bool {
    let t = pezate_ipc::utc::parse;
    match (t(at), t(now)) {
        (Some(at), Some(now)) => now >= at && now - at < SHOW_REUSE_SECS,
        _ => false,
    }
}

fn upgrades(proc: &Procedure) -> Vec<(String, String)> {
    upgrade_steps(proc)
        .into_iter()
        .map(|(_, name, to)| (name, to))
        .collect()
}

/// Whether `proc` may change what [`OWN_FETCH_UNIT`] relies on, so that
/// its failure is never left out ([`Baseline::own_fetch_ok`]): its
/// transaction (`resolution`, else its package steps) or a package step
/// names a package of [`OWN_FETCH_GUARDED_PACKAGES`] (an architecture
/// after `:` ignored), a unit step acts on a unit of
/// [`OWN_FETCH_GUARDED_UNITS`], or any other step changes the machine (a
/// file, a script, an sshd option, a kernel parameter, a blocked module:
/// each may change how the sources are reached). Only snapshot and check
/// steps never count. The match names every kind, so that a kind added
/// later must be decided here.
fn touches_own_fetch(proc: &Procedure, resolution: Option<&Resolution>) -> bool {
    let guarded = |name: &str| {
        let bare = name.split(':').next().unwrap_or(name);
        OWN_FETCH_GUARDED_PACKAGES.contains(&bare)
    };
    if resolution.is_some_and(|r| r.changes.iter().any(|c| guarded(&c.name))) {
        return true;
    }
    proc.steps.iter().any(|s| match s {
        Step::Package(p) => guarded(&p.name),
        Step::Unit(u) => OWN_FETCH_GUARDED_UNITS.contains(&u.name.as_str()),
        Step::File(_)
        | Step::LevelB(_)
        | Step::SshdOption(_)
        | Step::Sysctl(_)
        | Step::ModuleBlock(_) => true,
        Step::Snapshot {} | Step::Check(_) => false,
    })
}

/// The upgrades of `proc` as [`upgrades`] gives them, in the same order,
/// each with the index of its step in `proc.steps`.
fn upgrade_steps(proc: &Procedure) -> Vec<(usize, String, String)> {
    proc.steps
        .iter()
        .enumerate()
        .filter_map(|(i, s)| match s {
            Step::Package(p) if p.action == PackageAction::Upgrade => {
                p.to.clone().map(|to| (i, p.name.clone(), to))
            }
            _ => None,
        })
        .collect()
}

/// The entries of [`pezate_ipc::NotOffered`] for the upgrades of `proc`
/// at the indexes `at` (the host's, [`Host::targets_not_available`]):
/// the first [`pezate_ipc::MAX_NOT_OFFERED`] in the procedure's order and
/// the count of the others. `None` when `at` names none.
///
/// Only the indexes come from the host. An index outside the upgrades is
/// dropped, one given twice counts once, and every name and version is
/// the stored procedure's own step (`name`, `to`), which the plan's
/// validation has checked. One that is still not of
/// [`pezate_ipc::is_package_token`] is not named, only counted.
fn not_offered(proc: &Procedure, at: &[usize]) -> Option<pezate_ipc::NotOffered> {
    let ups = upgrade_steps(proc);
    let at: BTreeSet<usize> = at.iter().copied().filter(|i| *i < ups.len()).collect();
    if at.is_empty() {
        return None;
    }
    let packages: Vec<pezate_ipc::NotOfferedPackage> = at
        .iter()
        .filter_map(|i| ups.get(*i))
        .filter(|(_, name, to)| {
            pezate_ipc::is_package_token(name) && pezate_ipc::is_package_token(to)
        })
        .take(pezate_ipc::MAX_NOT_OFFERED)
        .filter_map(|(step, name, to)| {
            Some(pezate_ipc::NotOfferedPackage {
                step: u32::try_from(*step).ok()?,
                name: name.clone(),
                version: to.clone(),
            })
        })
        .collect();
    let more = u32::try_from(at.len().saturating_sub(packages.len())).unwrap_or(u32::MAX);
    Some(pezate_ipc::NotOffered { packages, more })
}

/// Whether a stage-1 record names the auditor's outcome and reason as
/// stored.
fn record_names_audit(rec: &record::Stage1, a: &pezate_ipc::AuditResult) -> bool {
    let seen = audit_seen(a);
    rec.audit_outcome == seen.outcome && rec.audit_reason.as_deref() == seen.reason
}

/// The fingerprints of `signers`.
fn fingerprints(signers: &[Signer]) -> BTreeSet<String> {
    signers.iter().map(Signer::fingerprint).collect()
}

/// Check the stage-1 signature over `first` and, when given, the stage-2
/// signature over its stage-2 record, against `signers`, with the
/// second-signer rule.
fn check_signatures(
    signers: &[Signer],
    rule: SecondSigner,
    first: &record::Stage1,
    sig1: &[u8],
    sig2: Option<&[u8]>,
) -> Result<(), Refused> {
    let bytes1 = record::to_bytes(first).map_err(|e| no(e.code))?;
    let who1 = pezate_approval::verify(signers, &bytes1, sig1).map_err(|e| no(e.code()))?;
    if let Some(sig2) = sig2 {
        let second = record::stage2(first).map_err(|e| no(e.code))?;
        let bytes2 = record::to_bytes(&second).map_err(|e| no(e.code))?;
        let who2 = pezate_approval::verify(signers, &bytes2, sig2).map_err(|e| no(e.code()))?;
        if rule == SecondSigner::Other && !pezate_approval::different_signers(&who1, &who2) {
            return Err(no("second_signer_must_differ"));
        }
    }
    Ok(())
}

/// After a failed apply: every difference between `before` and `after`
/// (what did change, whatever the transaction says), with the
/// transaction's target as `expected` for the packages it names.
pub fn partial_deltas(
    before: &Packages,
    after: &Packages,
    res: &Resolution,
) -> (Vec<pezate_ipc::PackageDelta>, usize) {
    let (mut changes, total) = package_deltas(before, after, &Resolution::default());
    for d in &mut changes {
        if let Some(c) = res.changes.iter().find(|c| c.name == d.name) {
            d.expected.clone_from(&c.to);
        }
    }
    (changes, total)
}

/// The package state after an apply against the state before it and the
/// transaction: every name in `res` must be at its `to` version (absent
/// when `to` is absent, a removal), every other installed name at the same
/// version as before, and the held and multi-architecture names the same.
/// Returns the first [`pezate_ipc::MAX_REPORTED`] differences, by name, and
/// how many there are in all. A difference whose package is not installed
/// after the apply also says the state the package manager left it in
/// (`after_state`), when it left it part way: this only adds to what is
/// reported, and what counts as a difference is the same with or without
/// it.
pub fn package_deltas(
    before: &Packages,
    after: &Packages,
    res: &Resolution,
) -> (Vec<pezate_ipc::PackageDelta>, usize) {
    use pezate_ipc::{DeltaKind, PackageDelta};
    let expected: BTreeMap<&str, Option<&str>> = res
        .changes
        .iter()
        .map(|c| (c.name.as_str(), c.to.as_deref()))
        .collect();
    let names: BTreeSet<&str> = before
        .installed
        .keys()
        .chain(after.installed.keys())
        .map(String::as_str)
        .chain(expected.keys().copied())
        .collect();
    let mut out: Vec<PackageDelta> = Vec::new();
    for name in names {
        let was = before.installed.get(name).map(String::as_str);
        let now = after.installed.get(name).map(String::as_str);
        let want = expected.get(name).copied();
        let differs = match want {
            Some(to) => now != to,
            None => now != was,
        };
        if differs {
            out.push(PackageDelta {
                name: name.to_string(),
                kind: DeltaKind::Version,
                before: was.map(str::to_string),
                after: now.map(str::to_string),
                after_state: match now {
                    None => after.partway.get(name).copied(),
                    Some(_) => None,
                },
                expected: want.flatten().map(str::to_string),
            });
        }
    }
    let lists = [
        (
            &before.held,
            &after.held,
            DeltaKind::HeldAdded,
            DeltaKind::HeldRemoved,
        ),
        (
            &before.ambiguous,
            &after.ambiguous,
            DeltaKind::AmbiguousAdded,
            DeltaKind::AmbiguousRemoved,
        ),
    ];
    for (was, now, added, removed) in lists {
        let was: BTreeSet<&String> = was.iter().collect();
        let now: BTreeSet<&String> = now.iter().collect();
        for (set, other, kind) in [(&now, &was, added), (&was, &now, removed)] {
            for name in set.difference(other) {
                out.push(PackageDelta {
                    name: (*name).clone(),
                    kind,
                    before: None,
                    after: None,
                    after_state: None,
                    expected: None,
                });
            }
        }
    }
    out.sort_by(|a, b| (&a.name, a.kind).cmp(&(&b.name, b.kind)));
    let total = out.len();
    out.truncate(pezate_ipc::MAX_REPORTED);
    (out, total)
}

impl<H: Host> Executor<H> {
    /// A new executor with no procedures.
    pub fn new(cfg: Config, host: H) -> Result<Self, Refused> {
        pezate_approval::check_distinct(&cfg.signers).map_err(|e| no(e.code()))?;
        let seen = fingerprints(&cfg.signers);
        let cfg_backend = cfg.restore_backend;
        Ok(Executor {
            cfg,
            host,
            plans: Vec::new(),
            hand_offs: Vec::new(),
            hand_off_room: MAX_STATE_FOR_HAND_OFF,
            plans_room: MAX_STATE_FOR_PLANS,
            used_ids: BTreeMap::new(),
            seq: 0,
            paused: false,
            paused_by_uid: None,
            paused_at: None,
            pause_origin_unknown: false,
            config_baseline: None,
            level_lowered: None,
            not_offered: None,
            placement: None,
            placement_dirs: None,
            placement_changed: false,
            signers_hash: None,
            signers_reread: None,
            signers_seen: seen,
            signers_read: None,
            rules_check: None,
            config_sha256: None,
            config_reread: None,
            rules: None,
            rules_changed: false,
            manual_rollbacks: Vec::new(),
            applies_started: Vec::new(),
            rollbacks_started: Vec::new(),
            superseded_times: Vec::new(),
            held_for_review: None,
            auto_rollback_streak: 0,
            pause_reason: None,
            limit_hold: None,
            pruned_applied: None,
            saved_ended: BTreeMap::new(),
            pruned_ids: Vec::new(),
            host_id_cloned: false,
            snapshot_check: None,
            btrfs_check: None,
            boot_check: None,
            boot_refusal: None,
            protected_stop: None,
            apply_wait: None,
            planner_chain: None,
            stored_backend: cfg_backend,
            backend_changes: Vec::new(),
            boot_watched_at: None,
            boot_watch_unavailable: None,
            boot_watch_change: None,
            auto_gate: Box::new(auto::NotYet),
            data_judge: Box::new(data_judge::NotReady),
        })
    }

    /// Measure where the state directory, the audit log directory, the
    /// journal and [`SEPARATE_CANDIDATES`] lie against the root subvolume.
    /// Unless both directories are [`Placement::Separate`], approvals are
    /// refused and nothing new runs, with [`STATE_INSIDE_SNAPSHOT`] or
    /// [`STATE_LOCATION_UNKNOWN`]: a rollback would rewind the state and
    /// the audit log, so its own record would vanish. Reading (`status`,
    /// `list`, `show`) still works. The daemon calls this once at start;
    /// moving the directories needs a restart anyway.
    ///
    /// With `snapshot.backend = "none"` there is no pezate rollback to
    /// rewind the state, so the block for `/` not being btrfs is lifted:
    /// only when both directories are `Unknown(`[`ROOT_NOT_BTRFS`]`)`,
    /// which the host answers only for a directory on btrfs, ext2/3/4 or
    /// XFS (never for memory, a share, a stacked file system, a hidden or
    /// a missing directory: those still block). On
    /// a btrfs `/`, state in the root subvolume still blocks with `none`
    /// (a rollback by hand, outside pezate, would rewind it). The lift is
    /// decided at each measurement from the backend configured at start
    /// and the answers then; it is never saved, so going back to
    /// `snapper` blocks again at that start.
    pub fn check_placement(&mut self, state_dir: &str, log_dir: &str) -> PlacementReport {
        let report = self.measure(state_dir, log_dir);
        self.placement_dirs = Some((state_dir.to_string(), log_dir.to_string()));
        self.placement = Some(report.clone());
        report
    }

    /// Measure again, as at start, when an approval is received and just
    /// before a run starts. A block found at start, or since, stays until
    /// the executor restarts (its open files may be on what was there
    /// before), whatever the new measurement says. Returns the block, if
    /// any. A changed result is kept for [`Executor::take_placement_change`].
    pub fn recheck_placement(&mut self) -> Option<&'static str> {
        let Some((state_dir, log_dir)) = self.placement_dirs.clone() else {
            return self.blocked();
        };
        let mut new = self.measure(&state_dir, &log_dir);
        if let Some(old) = &self.placement {
            if new.blocked.is_none() {
                new.blocked = old.blocked;
                new.detail = old.detail;
            }
        }
        if self.placement.as_ref() != Some(&new) {
            self.placement = Some(new);
            self.placement_changed = true;
        }
        self.blocked()
    }

    /// The measurement, if it changed since the last call (or since start).
    pub fn take_placement_change(&mut self) -> Option<PlacementReport> {
        if std::mem::take(&mut self.placement_changed) {
            self.placement.clone()
        } else {
            None
        }
    }

    /// The sha256 (`sha256:<hex>`) of the configuration bytes the daemon
    /// loaded at start. A `submit` that carries another one is refused
    /// with [`CONFIG_STALE`] ([`Executor::submit_from`]).
    pub fn set_config_sha256(&mut self, sha256: Option<String>) {
        self.config_sha256 = sha256;
    }

    /// Install the read of the configuration just before a run (V2).
    ///
    /// The configuration is loaded once at start, and what it allows
    /// decides everything. Narrowing an allow list must still stop a
    /// procedure approved before it, without a restart, so V2 reads the
    /// file again and an item is allowed only if both the configuration
    /// from start and the current one allow it (the intersection). This is
    /// never a way to widen: what the start allowed is the most allowed.
    /// A failed read refuses the run with [`CONFIG_UNREADABLE_AT_RUN`].
    /// The same read gives the sha256 of the bytes on disk: when it
    /// differs from the one loaded at start ([`Executor::set_config_sha256`]),
    /// or that one was never set, the run is refused with
    /// [`EXECUTOR_CONFIG_STALE`], before the intersection and before step 0.
    /// Without it (tests of this crate), V2 uses the start's lists only.
    pub fn set_config_reread(&mut self, reread: ConfigReread) {
        self.config_reread = Some(reread);
    }

    /// Install the read of `signers.d` done before every signature is
    /// verified: stage 1, stage 2, a manual rollback, and the check just
    /// before a run (before its snapshot). A key removed from `signers.d`
    /// stops working at once, and a key added works at once (still under
    /// every other check), without a restart. A failed read refuses with
    /// [`SIGNERS_UNREADABLE`]; the keys read before are never used then.
    /// Without it (tests of this crate), the keys of [`Config::signers`]
    /// are used.
    pub fn set_signers_reread(&mut self, reread: SignersReread) {
        self.signers_reread = Some(reread);
    }

    /// The approvers' keys to verify a signature with now: read again when
    /// [`Executor::set_signers_reread`] installed a read. When the files
    /// changed, the keys and their hash in force are replaced
    /// ([`Executor::set_signers_hash`]) and the change is kept for
    /// [`Executor::take_signers_change`].
    fn current_signers(&mut self) -> Result<Vec<Signer>, Refused> {
        let Some(reread) = self.signers_reread.as_mut() else {
            return Ok(self.cfg.signers.clone());
        };
        let read = reread()
            .ok()
            .filter(|(signers, _)| pezate_approval::check_distinct(signers).is_ok());
        let Some((signers, hash)) = read else {
            // Fail closed: nothing from an earlier read is kept to verify
            // with.
            self.cfg.signers.clear();
            return Err(no(SIGNERS_UNREADABLE));
        };
        self.signers_read = Some(fingerprints(&signers));
        self.cfg.signers.clone_from(&signers);
        if self.signers_hash.as_deref() != Some(hash.as_str()) {
            self.set_signers_hash(&hash)?;
        }
        Ok(signers)
    }

    /// The change of the approvers' key fingerprints since the last call
    /// (or the start), if the keys read again differ; the daemon writes it
    /// to its audit log.
    pub fn take_signers_change(&mut self) -> Option<SignersChange> {
        let now = self.signers_read.take()?;
        let added: Vec<String> = now.difference(&self.signers_seen).cloned().collect();
        let removed: Vec<String> = self.signers_seen.difference(&now).cloned().collect();
        self.signers_seen = now;
        if added.is_empty() && removed.is_empty() {
            return None;
        }
        Some(SignersChange {
            added,
            removed,
            signers_hash: self.signers_hash.clone().unwrap_or_default(),
            key_count: self.signers_seen.len(),
        })
    }

    /// Install the check that the polkit rules were generated from the
    /// configuration in force, and run it once (at start). While it reports
    /// a block, approvals are refused with its code and no approved
    /// procedure starts; `status`, `list`, `show`, `submit` and `reject`
    /// still work. It is run again when an approval comes and just before
    /// a run, and, unlike the placement, a block clears as soon as the
    /// record matches: this is an operational check (a correctly working
    /// executor staying inside the rules root generated), not a security
    /// boundary, so root can fix it with `pezate-config-apply` without a
    /// restart.
    pub fn set_rules_check(&mut self, mut check: RulesCheck) -> RulesReport {
        let report = check();
        self.rules_check = Some(check);
        self.rules = Some(report);
        self.rules_changed = false;
        report
    }

    /// Run the polkit rules check again. Returns the block, if any. A
    /// changed result is kept for [`Executor::take_rules_change`].
    pub fn recheck_rules(&mut self) -> Option<&'static str> {
        let Some(check) = self.rules_check.as_mut() else {
            return self.rules_blocked();
        };
        let new = check();
        if self.rules != Some(new) {
            self.rules = Some(new);
            self.rules_changed = true;
        }
        self.rules_blocked()
    }

    /// The rules result, if it changed since the last call (or since
    /// [`Executor::set_rules_check`]).
    pub fn take_rules_change(&mut self) -> Option<RulesReport> {
        if std::mem::take(&mut self.rules_changed) {
            self.rules
        } else {
            None
        }
    }

    /// Why no new run starts because of the polkit rules, if so, as last
    /// checked.
    pub fn rules_blocked(&self) -> Option<&'static str> {
        self.rules.and_then(|r| r.blocked)
    }

    fn measure(&self, state_dir: &str, log_dir: &str) -> PlacementReport {
        let state = self.host.same_subvolume_as_root(state_dir);
        let log = self.host.same_subvolume_as_root(log_dir);
        let journal = self.host.same_subvolume_as_root(JOURNAL_DIR);
        let why = |p: Placement| match p {
            Placement::InsideRoot => Some(SAME_SUBVOLUME),
            Placement::Missing => Some(PLACE_MISSING),
            Placement::Unknown(c) => Some(c),
            Placement::Separate => None,
        };
        let lifted = match self.cfg.restore_backend {
            RestoreBackend::None | RestoreBackend::DiffBackup => true,
            RestoreBackend::Snapper => false,
        } && state == Placement::Unknown(ROOT_NOT_BTRFS)
            && log == Placement::Unknown(ROOT_NOT_BTRFS);
        let (mut blocked, mut detail) =
            if state == Placement::InsideRoot || log == Placement::InsideRoot {
                (Some(STATE_INSIDE_SNAPSHOT), Some(SAME_SUBVOLUME))
            } else if lifted {
                (None, None)
            } else if state != Placement::Separate || log != Placement::Separate {
                // The more telling reason first: `root_not_btrfs` only
                // when neither directory has another.
                let (s, l) = (why(state), why(log));
                let telling = [s, l].into_iter().flatten().find(|c| *c != ROOT_NOT_BTRFS);
                (Some(STATE_LOCATION_UNKNOWN), telling.or(s).or(l))
            } else {
                (None, None)
            };
        // Another subvolume by `st_dev` is not enough: it must be mounted
        // by fstab too, or a rollback leaves an empty directory there.
        if blocked.is_none() {
            for dir in [state_dir, log_dir] {
                if let Err(d) = self.host.placement_rule(dir) {
                    blocked = Some(placement_code(d));
                    detail = Some(d);
                    break;
                }
            }
        }
        let mut unchecked: Vec<String> = Vec::new();
        let mut hidden: Vec<String> = Vec::new();
        let outside = if matches!(state, Placement::Unknown(_) | Placement::Missing)
            || matches!(log, Placement::Unknown(_) | Placement::Missing)
        {
            None
        } else {
            let mut out: Vec<String> = Vec::new();
            for (p, at) in [(state_dir, state), (log_dir, log)] {
                if at == Placement::Separate {
                    out.push(p.to_string());
                }
            }
            for p in SEPARATE_CANDIDATES {
                let at = if *p == JOURNAL_DIR {
                    journal
                } else {
                    self.host.same_subvolume_as_root(p)
                };
                // Another device whose data cannot be in the root
                // subvolume is outside; one hidden from us by our own
                // sandbox is likely outside, saying it was not checked;
                // one whose data may be in the root is not checked.
                if at == Placement::Separate || at == Placement::Unknown(FS_OWN_STORAGE) {
                    out.push((*p).to_string());
                } else if at == Placement::Unknown(SANDBOX_HIDDEN) {
                    hidden.push((*p).to_string());
                } else if at == Placement::Unknown(FS_TYPE_UNKNOWN) {
                    unchecked.push((*p).to_string());
                }
            }
            out.sort();
            out.dedup();
            unchecked.sort();
            unchecked.dedup();
            hidden.sort();
            hidden.dedup();
            Some(out)
        };
        PlacementReport {
            state,
            log,
            journal,
            outside,
            outside_unchecked: unchecked,
            outside_sandbox_hidden: hidden,
            blocked,
            detail,
        }
    }

    /// Why no new run starts because of where the state lies, if so.
    pub fn blocked(&self) -> Option<&'static str> {
        self.placement.as_ref().and_then(|p| p.blocked)
    }

    /// The `status` warnings that follow from the measurement at start
    /// (codes of [`pezate_ipc::warning`]).
    pub fn placement_warnings(&self) -> Vec<&'static str> {
        let mut w = Vec::new();
        if let Some(p) = &self.placement {
            w.extend(p.blocked);
            if p.journal == Placement::InsideRoot {
                w.push(pezate_ipc::warning::JOURNAL_INSIDE_SNAPSHOT);
            }
        }
        w
    }

    /// Every `status` warning the executor knows of, in the order of
    /// [`pezate_ipc::warning::ALL`]: those of the placement, the polkit
    /// rules block ([`Executor::rules_blocked`]), and
    /// [`pezate_ipc::warning::SIGNER_KEYS_MAY_HAVE_REVERTED`] while a
    /// `rolled_back` procedure's signers hash at its snapshot is the
    /// current one again after another was seen at a start since (a key
    /// removed after the snapshot came back with the rollback), and
    /// [`pezate_ipc::warning::NO_APPROVER_KEYS`] while the approvers' key
    /// set in force is empty ([`Executor::signer_count`] is 0: `signers.d`
    /// missing or empty at start, or at the last read again, or that read
    /// failed), and
    /// [`pezate_ipc::warning::SECOND_CHECK_PAUSED`] while paused with a
    /// procedure `verifying` (the check is not held: it tells that the
    /// pause does not stop that procedure's second check nor the rollback
    /// a failed one starts), and
    /// [`pezate_ipc::warning::UNITS_NOT_RUNNING_AFTER_ROLLBACK`] while a
    /// `rolled_back` procedure lists units not active after the reboot,
    /// and [`pezate_ipc::warning::UNITS_STARTING_AFTER_ROLLBACK`] while
    /// one lists units still starting then, and
    /// [`pezate_ipc::warning::HOST_ID_CLONED`] after
    /// [`Executor::set_host_id_cloned`], and
    /// [`pezate_ipc::warning::RUNNING_KERNEL_OLDER`] while the running
    /// kernel is older than an installed one of its flavour (read at each
    /// call), and
    /// [`pezate_ipc::warning::PLANNER_CHAIN_RESTARTED`] once the planner's
    /// audit chain was seen to start again
    /// ([`Executor::note_planner_genesis`]), and
    /// [`pezate_ipc::warning::BACKEND_NONE_NOT_READY`] while
    /// `snapshot.backend = "none"` is configured (read and bound into the
    /// records, not yet accepted for a run: [`BACKEND_NONE_NOT_READY`]),
    /// and [`pezate_ipc::warning::HOST_ROLLED_BACK_NOT_APPLYING`] while the
    /// last [`Executor::check_boot`] found `/` not at the top level
    /// ([`boot::root_not_top_level`]; read from that answer, not measured
    /// again), and [`pezate_ipc::warning::PROTECTION_LEVEL_NOT_PREVIEW`]
    /// while the host is not declared `PL0` or `PL1`
    /// ([`Config::protection_level`]), and
    /// [`pezate_ipc::warning::BUDGET_EXCEEDED_APPLIES_PER_DAY`] and
    /// [`pezate_ipc::warning::BUDGET_EXCEEDED_ROLLBACKS_PER_DAY`] while
    /// that count limit is reached ([`Executor::limits_reached`]), and
    /// [`pezate_ipc::warning::CONSECUTIVE_AUTO_ROLLBACKS`] while paused for
    /// that reason ([`Executor::pause_reason`]), and
    /// [`pezate_ipc::warning::BOOT_INVENTORY_CHANGED`] while a procedure
    /// `running`, `verifying` or `rolling_back` found `/boot` changed by
    /// its steps, and
    /// [`pezate_ipc::warning::BOOT_CHANGED_WHILE_AWAITING_REBOOT`] while
    /// one `awaiting_reboot` found it changed since the switch
    /// ([`Executor::watch_boot`]), and
    /// [`pezate_ipc::warning::BOOT_WATCH_UNAVAILABLE`] while one is still
    /// watched and the watch's last try could not look, and
    /// [`pezate_ipc::warning::PACKAGE_IN_REVIEWED_PLAN`] while a newer
    /// procedure is held back for one under review
    /// ([`Executor::held_for_review`]), and
    /// [`pezate_ipc::warning::TOO_MANY_SUPERSEDED`] while
    /// [`MAX_SUPERSEDED_PER_DAY`] waiting procedures were replaced in the
    /// last 24 hours.
    pub fn warnings(&self) -> Vec<&'static str> {
        let mut w = self.placement_warnings();
        w.extend(self.rules_blocked());
        let reverted = self.signers_hash.as_ref().is_some_and(|now| {
            self.plans.iter().any(|e| {
                e.state == State::RolledBack
                    && e.signers_changed
                    && e.signers_at_snapshot.as_ref() == Some(now)
            })
        });
        if reverted {
            w.push(pezate_ipc::warning::SIGNER_KEYS_MAY_HAVE_REVERTED);
        }
        if self.cfg.signers.is_empty() {
            w.push(pezate_ipc::warning::NO_APPROVER_KEYS);
        }
        if self.paused && self.verifying().is_some() {
            w.push(pezate_ipc::warning::SECOND_CHECK_PAUSED);
        }
        if self
            .plans
            .iter()
            .any(|e| e.state == State::RolledBack && !e.units_not_running.is_empty())
        {
            w.push(pezate_ipc::warning::UNITS_NOT_RUNNING_AFTER_ROLLBACK);
        }
        if self
            .plans
            .iter()
            .any(|e| e.state == State::RolledBack && !e.units_starting.is_empty())
        {
            w.push(pezate_ipc::warning::UNITS_STARTING_AFTER_ROLLBACK);
        }
        w.extend(self.show_warnings_codes());
        if self.planner_chain_restarted_at().is_some() {
            w.push(pezate_ipc::warning::PLANNER_CHAIN_RESTARTED);
        }
        // Snapper's permission and the `btrfs` program matter only when a
        // snapshot is taken: not on a `none` host, where a warning to
        // install them would mislead.
        let snapper = match self.cfg.restore_backend {
            RestoreBackend::Snapper => true,
            RestoreBackend::None | RestoreBackend::DiffBackup => false,
        };
        if snapper && self.snapshot_check == Some(SNAPSHOT_NOT_PERMITTED) {
            w.push(pezate_ipc::warning::SNAPSHOT_NOT_PERMITTED);
        }
        if snapper && self.btrfs_check == Some(BTRFS_NOT_FOUND) {
            w.push(pezate_ipc::warning::BTRFS_NOT_FOUND);
        }
        if self.plans.iter().any(|e| {
            e.state == State::NeedsAttention
                && e.reason.as_deref() == Some(ROLLBACK_OUTCOME_UNKNOWN)
        }) {
            w.push(pezate_ipc::warning::ROLLBACK_OUTCOME_UNKNOWN);
        }
        match self.cfg.restore_backend {
            RestoreBackend::None => w.push(pezate_ipc::warning::BACKEND_NONE_NOT_READY),
            RestoreBackend::Snapper | RestoreBackend::DiffBackup => {}
        }
        if self.diff_copies().iter().any(diff::manual_restore_needed) {
            w.push(pezate_ipc::warning::DIFF_MANUAL_RESTORE_NEEDED);
        }
        if matches!(&self.boot_check, Some(Err(f)) if boot::root_not_top_level(f)) {
            w.push(pezate_ipc::warning::HOST_ROLLED_BACK_NOT_APPLYING);
        }
        if !self.cfg.protection_level.applies() {
            w.push(pezate_ipc::warning::PROTECTION_LEVEL_NOT_PREVIEW);
        }
        w.extend(self.limits_reached().into_iter().map(LimitKind::warning));
        if self.paused && self.pause_reason == Some(PauseReason::ConsecutiveAutoRollbacks) {
            w.push(pezate_ipc::warning::CONSECUTIVE_AUTO_ROLLBACKS);
        }
        if self.plans.iter().any(|e| {
            e.boot_inventory_changed
                && matches!(
                    e.state,
                    State::Running | State::Verifying | State::RollingBack
                )
        }) {
            w.push(pezate_ipc::warning::BOOT_INVENTORY_CHANGED);
        }
        if self
            .plans
            .iter()
            .any(|e| e.state == State::AwaitingReboot && e.boot_changed_while_awaiting_reboot)
        {
            w.push(pezate_ipc::warning::BOOT_CHANGED_WHILE_AWAITING_REBOOT);
        }
        if (self.boot_watch_unavailable.is_some() && self.boot_watch_wait().is_some())
            || self.awaiting_reboot_unwatched()
        {
            w.push(pezate_ipc::warning::BOOT_WATCH_UNAVAILABLE);
        }
        if self.boot_look_partial() {
            w.push(pezate_ipc::warning::BOOT_WATCH_PARTIAL);
        }
        if self.held_for_review().is_some() {
            w.push(pezate_ipc::warning::PACKAGE_IN_REVIEWED_PLAN);
        }
        if self.superseded_count() >= MAX_SUPERSEDED_PER_DAY {
            w.push(pezate_ipc::warning::TOO_MANY_SUPERSEDED);
        }
        pezate_ipc::warning::ALL
            .iter()
            .copied()
            .filter(|c| w.contains(c))
            .collect()
    }

    /// The warnings `show` gives the signer, in the order of
    /// [`pezate_ipc::warning::ALL`].
    fn show_warnings_codes(&self) -> Vec<&'static str> {
        let mut w = Vec::new();
        if self.host_id_cloned {
            w.push(pezate_ipc::warning::HOST_ID_CLONED);
        }
        if self.running_kernel_older() {
            w.push(pezate_ipc::warning::RUNNING_KERNEL_OLDER);
        }
        w
    }

    /// Whether the running kernel's image is older than the newest
    /// installed image of the same flavour
    /// ([`pezate_ipc::warning::RUNNING_KERNEL_OLDER`]), reading only:
    /// the release from [`Host::running_kernel`], the images from
    /// [`Host::installed_kernel_images`]. The running image is
    /// `linux-image-<release>`, or else `linux-image-unsigned-<release>`.
    /// `false` when either cannot be read, the release has no flavour, or
    /// the running image is not installed: an unknown kernel is never
    /// reported here (the planner reports it as `running_kernel_unknown`).
    ///
    /// The comparison is by flavour only, not by series (upstream and
    /// flavour). So a host that runs a GA kernel with an HWE image of the
    /// same flavour installed (`5.15.0-126-generic` beside
    /// `6.8.0-49-generic`) shows this warning for as long as it runs the
    /// GA line, even when that line is fully fixed. This can disagree
    /// with the planner's `reboot_fixes`, which looks at the running
    /// series only: the warning says a newer kernel is installed, not
    /// that a reboot would fix anything.
    fn running_kernel_older(&self) -> bool {
        use pezate_pkgver::kernel::{image_flavour, release_flavour, IMAGE_PREFIXES};
        let Ok(k) = self.host.running_kernel() else {
            return false;
        };
        let Some(flavour) = release_flavour(&k.release) else {
            return false;
        };
        let Ok(images) = self.host.installed_kernel_images() else {
            return false;
        };
        let running = IMAGE_PREFIXES.iter().find_map(|p| {
            let name = format!("{p}{}", k.release);
            images.iter().find(|(n, _)| *n == name).map(|(_, v)| v)
        });
        let Some(running) = running else {
            return false;
        };
        images.iter().any(|(name, version)| {
            image_flavour(name) == Some(flavour)
                && pezate_pkgver::compare(pezate_pkgver::Format::Deb, running, version)
                    == Ok(std::cmp::Ordering::Less)
        })
    }

    fn show_warnings(&self) -> Vec<String> {
        self.show_warnings_codes()
            .into_iter()
            .map(str::to_string)
            .collect()
    }

    /// Mark this host as a likely copy of another machine: the machine-id
    /// changed since the first start (the daemon compares it). A
    /// warning ([`pezate_ipc::warning::HOST_ID_CLONED`] in
    /// [`Executor::warnings`] and in [`Shown::warnings`]); a person's
    /// approval and signed rollback are not refused and the host id
    /// stays. While it is set a keep is refused, and nothing is approved
    /// or started automatically ([`auto::AUTO_HOST_CLONED`]). Not saved:
    /// measured at each start.
    pub fn set_host_id_cloned(&mut self, cloned: bool) {
        self.host_id_cloned = cloned;
    }

    /// Ask the host, reading only, whether it would let the executor take
    /// a snapshot ([`Host::snapshot_access`]), and keep the answer for
    /// `status`: [`SNAPSHOT_NOT_PERMITTED`] when the backend refuses the
    /// executor's user, the host's code when it could not be asked, `None`
    /// when allowed. The daemon asks at its start (never a reason not to
    /// start); V1 asks again for each procedure with a snapshot step, since
    /// the permission may have been removed since.
    pub fn check_snapshot_access(&mut self) -> Option<&'static str> {
        self.snapshot_check = match self.host.snapshot_access() {
            Ok(()) => None,
            Err(e) if e.code == SNAPSHOT_NO_PERMISSIONS => Some(SNAPSHOT_NOT_PERMITTED),
            Err(e) => Some(e.code),
        };
        self.snapshot_check
    }

    /// The answer of the last [`Executor::check_snapshot_access`]: the
    /// code of a failure, `None` when it succeeded or was not asked yet.
    pub fn snapshot_check(&self) -> Option<&'static str> {
        self.snapshot_check
    }

    /// Look, without running it, whether the `btrfs` program the root
    /// rollback helper needs is there ([`Host::btrfs_present`]), and keep
    /// the answer for `status`: [`BTRFS_NOT_FOUND`] when it is not, `None`
    /// when it is. The daemon asks at its start (never a reason not to
    /// start); V1 asks again for each procedure submitted.
    pub fn check_btrfs(&mut self) -> Option<&'static str> {
        self.btrfs_check = (!self.host.btrfs_present()).then_some(BTRFS_NOT_FOUND);
        self.btrfs_check
    }

    /// The answer of the last [`Executor::check_btrfs`]:
    /// [`BTRFS_NOT_FOUND`], or `None` when the program was there or it was
    /// not asked yet.
    pub fn btrfs_check(&self) -> Option<&'static str> {
        self.btrfs_check
    }

    /// Gate 1's look at the boot configuration ([`Host::boot_config`]),
    /// kept for `status` (the rollback line): `Ok` when a rollback by
    /// switching the default would take effect on this host as far as the
    /// executor can read. The daemon asks at its start (never a reason not
    /// to start); V1, `show` and V2 ask again. A code the host gives that is not
    /// one of gate 1's two is taken as
    /// [`boot::ROLLBACK_BOOT_CONFIG_UNKNOWN`].
    pub fn check_boot(&mut self) -> Result<(), BootFinding> {
        let got = self.host.boot_config().map_err(|f| {
            if [
                boot::ROLLBACK_INEFFECTIVE_SUBVOL_PINNED,
                boot::ROLLBACK_BOOT_CONFIG_UNKNOWN,
            ]
            .contains(&f.code)
            {
                f
            } else {
                BootFinding {
                    code: boot::ROLLBACK_BOOT_CONFIG_UNKNOWN,
                    detail: f.detail,
                }
            }
        });
        self.boot_check = Some(got);
        got
    }

    /// The answer of the last [`Executor::check_boot`]; `None` when it was
    /// not asked yet (`status`: not checked).
    pub fn boot_check(&self) -> Option<Result<(), BootFinding>> {
        self.boot_check
    }

    /// Why gate 1 refused last (at V1, at `show`, or at V2 before step 0),
    /// with the detail, class and package the refusal's code does not
    /// carry; taken once, for the audit record of that refusal. At `show`
    /// and V2 it is also saved with the procedure.
    pub fn take_boot_refusal(&mut self) -> Option<BootRefusal> {
        self.boot_refusal.take()
    }

    /// The unit whose stop was refused last ([`STOP_OF_PROTECTED_UNIT`],
    /// at V1 or V2), which the code alone does not say; taken once, for
    /// the audit record of that refusal.
    pub fn take_protected_stop(&mut self) -> Option<String> {
        self.protected_stop.take()
    }

    /// The running kernel's release saved with a procedure whose rollback
    /// ended in [`ROLLBACK_KERNEL_MISMATCH`].
    pub fn kernel_release(&self, plan_id: &str) -> Option<&str> {
        self.plans
            .iter()
            .find(|e| e.proc.plan_id == plan_id)
            .and_then(|e| e.kernel_release.as_deref())
    }

    /// The detail saved with a procedure whose rollback ended in
    /// [`ROLLBACK_UNVERIFIED`] because the audit log did not confirm it
    /// ([`LANDING_DETAILS`]).
    pub fn landing_detail(&self, plan_id: &str) -> Option<&str> {
        self.plans
            .iter()
            .find(|e| e.proc.plan_id == plan_id)
            .and_then(|e| e.landing_detail.as_deref())
    }

    /// Gate 1 ([`boot`]): the boot configuration, then each package
    /// change: at V1 (`res` is `None`) the procedure's package steps, at
    /// `show` and V2 the whole resolution. The refusal is also kept for
    /// [`Executor::take_boot_refusal`].
    ///
    /// Gate 1 has two parts, kept apart: the host's shape
    /// ([`Executor::check_boot`], a [`BootFinding`]: whether a switch of
    /// the default subvolume would take effect on this host), and the
    /// plan's shape ([`Executor::boot_plan_shape`], a [`BootRefusal`]: a
    /// new package, a boot part). On a host configured with
    /// `snapshot.backend = "none"` there is no snapper rollback, so the
    /// host's shape is not asked; the plan's shape is, at
    /// V1, `show` and V2 alike, whatever the backend (relaxing it for
    /// `none` is a separate decision).
    fn boot_gate(&mut self, proc: &Procedure, res: Option<&Resolution>) -> Result<(), Refused> {
        let got = self.boot_gate_check(proc, res);
        if let Err(r) = &got {
            self.boot_refusal = Some(r.clone());
        }
        got.map_err(|r| no(r.code))
    }

    fn boot_gate_check(
        &mut self,
        proc: &Procedure,
        res: Option<&Resolution>,
    ) -> Result<(), BootRefusal> {
        if self.boot_host_shape_applies() {
            self.check_boot()?;
        }
        self.boot_plan_shape(proc, res)
    }

    /// Whether gate 1's look at the host's shape ([`Executor::check_boot`])
    /// decides anything: only when a snapshot is the restore point.
    fn boot_host_shape_applies(&self) -> bool {
        match self.cfg.restore_backend {
            RestoreBackend::Snapper => true,
            RestoreBackend::None | RestoreBackend::DiffBackup => false,
        }
    }

    /// Gate 1's rules on the plan's shape, after the host's shape: each
    /// package change, in the order of the [`boot`] documentation.
    fn boot_plan_shape(
        &mut self,
        proc: &Procedure,
        res: Option<&Resolution>,
    ) -> Result<(), BootRefusal> {
        // (name, arch, installed): from the resolution at V2, from the
        // steps at V1 (a step always names an installed version).
        let changes: Vec<(String, Option<String>, bool)> = match res {
            Some(r) => r
                .changes
                .iter()
                .map(|c| {
                    let installed = c.from.as_deref().is_some_and(|f| !f.is_empty());
                    (c.name.clone(), Some(c.arch.clone()), installed)
                })
                .collect(),
            None => proc
                .steps
                .iter()
                .filter_map(|s| match s {
                    Step::Package(p) => Some((p.name.clone(), None, !p.from.is_empty())),
                    _ => None,
                })
                .collect(),
        };
        let refusal = |code, detail, class, package: &str| BootRefusal {
            code,
            detail,
            class,
            package: Some(package.to_string()),
        };
        for (name, _, installed) in &changes {
            if !installed {
                return Err(refusal(
                    boot::NEW_PACKAGE_ON_BOOT_ELIGIBLE_HOST,
                    None,
                    None,
                    name,
                ));
            }
        }
        for (name, _, _) in &changes {
            if let Some(class) = boot::name_class(name) {
                return Err(refusal(
                    boot::BOOT_OUTSIDE_SNAPSHOT,
                    Some(boot::TOP_LEVEL_BOOT),
                    Some(class),
                    name,
                ));
            }
        }
        for (name, arch, _) in &changes {
            match self.host.package_boot_class(name, arch.as_deref()) {
                Ok(None) => {}
                Ok(Some(class)) => {
                    let class = boot::CLASSES.iter().copied().find(|c| *c == class);
                    return Err(refusal(
                        boot::BOOT_OUTSIDE_SNAPSHOT,
                        Some(boot::TOP_LEVEL_BOOT),
                        Some(class.unwrap_or(boot::BOOT_PATH)),
                        name,
                    ));
                }
                Err(_) => {
                    return Err(refusal(
                        boot::BOOT_OUTSIDE_SNAPSHOT,
                        Some(boot::FILES_UNKNOWN),
                        None,
                        name,
                    ))
                }
            }
        }
        Ok(())
    }

    /// The hash of the approvers' keys in force: as loaded at this start,
    /// and again whenever `signers.d` read again differs. Recorded
    /// with each snapshot; a procedure whose snapshot saw another hash is
    /// marked, so that [`Executor::warnings`] can tell when a rollback
    /// brought the old keys back.
    pub fn set_signers_hash(&mut self, hash: &str) -> Result<(), Refused> {
        self.signers_hash = Some(hash.to_string());
        let mut changed = false;
        for e in &mut self.plans {
            if !e.signers_changed && e.signers_at_snapshot.as_deref().is_some_and(|h| h != hash) {
                e.signers_changed = true;
                changed = true;
            }
        }
        if changed {
            self.persist()?;
        }
        Ok(())
    }

    fn refuse_if_blocked(&mut self) -> Result<(), Refused> {
        if let Some(code) = self.recheck_placement() {
            return Err(no(code));
        }
        match self.recheck_rules() {
            Some(code) => Err(no(code)),
            None => Ok(()),
        }
    }

    fn entry(&mut self, plan_id: &str) -> Result<&mut Entry, Refused> {
        self.plans
            .iter_mut()
            .find(|e| e.proc.plan_id == plan_id)
            .ok_or(no("unknown_plan"))
    }

    /// State of one procedure.
    pub fn state(&self, plan_id: &str) -> Option<State> {
        self.plans
            .iter()
            .find(|e| e.proc.plan_id == plan_id)
            .map(|e| e.state)
    }

    /// Remember the genesis value of the planner's audit chain that a
    /// `submit` carried (`planner_audit_genesis`), with the hash of the
    /// procedure it came with, before the procedure itself is looked at.
    ///
    /// The first value is only remembered. Another value than the one
    /// remembered means the planner's log and genesis were removed or
    /// replaced and a new chain began: the executor remembers the new
    /// value, the old one and the time (the daemon logs
    /// `audit_chain_restarted`), and `status` warns from then on
    /// ([`pezate_ipc::warning::PLANNER_CHAIN_RESTARTED`]). Nothing is
    /// refused for it: the restart is made visible, not blocked. The
    /// same value changes nothing. Returns whether the chain restarted;
    /// an error only when the state could not be saved.
    pub fn note_planner_genesis(
        &mut self,
        genesis: &str,
        plan_hash: &str,
    ) -> Result<bool, Refused> {
        if !plan::is_sha256(genesis) {
            return Err(no("bad_planner_genesis"));
        }
        let chain = match &self.planner_chain {
            Some(c) if c.genesis == genesis => return Ok(false),
            Some(c) => PlannerChain {
                genesis: genesis.to_string(),
                restarted_at: Some(self.now()),
                previous: Some(c.genesis.clone()),
                plan_hash: Some(plan_hash.to_string()).filter(|h| plan::is_sha256(h)),
            },
            None => PlannerChain {
                genesis: genesis.to_string(),
                restarted_at: None,
                previous: None,
                plan_hash: None,
            },
        };
        let restarted = chain.previous.is_some();
        self.planner_chain = Some(chain);
        self.persist()?;
        Ok(restarted)
    }

    /// When the planner's audit chain was last seen to start again, from
    /// the executor's clock; `None` while it never was.
    pub fn planner_chain_restarted_at(&self) -> Option<&str> {
        self.planner_chain
            .as_ref()
            .and_then(|c| c.restarted_at.as_deref())
    }

    /// Accept a procedure from the planner (V1), without scripts.
    pub fn submit(&mut self, bytes: &[u8]) -> Result<(), Refused> {
        self.submit_with_scripts(bytes, &[])
    }

    /// Accept a procedure from the planner (V1) with the scripts of its
    /// script steps: [`Executor::submit_from`] without the planner's
    /// configuration hash.
    pub fn submit_with_scripts(
        &mut self,
        bytes: &[u8],
        scripts: &[pezate_ipc::ScriptBundle],
    ) -> Result<(), Refused> {
        self.submit_from(bytes, scripts, None).map(|_| ())
    }

    /// Accept a procedure from the planner (V1) with the scripts of its
    /// script steps and the sha256 of the configuration the planner used,
    /// as `submit` carries them. Answers the stage the executor gave it
    /// ([`pezate_ipc::Submitted`]).
    ///
    /// When `config_sha256` is given and differs from the executor's own
    /// ([`Executor::set_config_sha256`]), the procedure is refused with
    /// [`CONFIG_STALE`] right after the host check, before any allow-list
    /// check. The hash decides nothing else: the executor's configuration
    /// still decides what is allowed. Without it, as before.
    ///
    /// The scripts are checked against the procedure first, byte for byte
    /// ([`plan::verify_scripts`]: one bundle per script step, the
    /// size and hash of each text and data section), so that the sizes
    /// and hashes a person signs are those of the real bytes. Then V1
    /// goes on as for any procedure, and still refuses every script step
    /// (`level_b_unsupported`): the runner and the check of the trial
    /// run do not exist yet. So today nothing is stored for a
    /// procedure with script steps; once V1 accepts them, the scripts are
    /// stored ([`Host::store_scripts`]) after every check and before the
    /// state that holds the procedure.
    ///
    /// V1 has two parts ([`hand_off`]). The fences refuse. Then what a
    /// rollback could not undo is measured, every finding collected: none
    /// makes the procedure one to approve (`pending`), any makes it a
    /// hand-off, stored apart and never applied. A hand-off is refused
    /// with [`ho::HAND_OFF_HEADER_VALUE_REFUSED`] when a value its files
    /// would hold has characters outside [`ho::is_header_value`], and with
    /// [`ho::TOO_MANY_HAND_OFF`] when [`ho::MAX_HAND_OFF`] are stored and
    /// not expired, and with [`ho::HAND_OFF_STATE_TOO_LARGE`] when the
    /// saved state with it would exceed [`MAX_STATE_FOR_HAND_OFF`]. Before
    /// a new hand-off is stored, the expired and rejected ones are removed,
    /// and their stored scripts once the state without them is saved; a
    /// refused hand-off removes none.
    ///
    /// A procedure to approve is refused with [`PLANS_STATE_TOO_LARGE`]
    /// when the procedures in the saved state with it would exceed
    /// [`MAX_STATE_FOR_PLANS`], after the ended ones that may leave have
    /// left ([`prune`]); the saved state then stays as it was.
    ///
    /// # A newer procedure for the same package
    ///
    /// A procedure to approve that names, in a package step, a package
    /// that a procedure already held names too (the whole name, byte for
    /// byte; [`Executor::replaced_by`]) replaces the held one when it only
    /// waits: that one becomes `superseded` in the same save that accepts
    /// the new one, and every later request about it is refused with
    /// [`PLAN_SUPERSEDED`]. A person's decision is never undone by a
    /// `submit`: when the held one is approved and has not run, or is
    /// being reviewed (a record of `show` not older than
    /// [`REVIEW_HOLD_SECS`] and not past its `not_after`), the new one is
    /// refused instead ([`PACKAGE_IN_APPROVED_PLAN`],
    /// [`PACKAGE_IN_REVIEWED_PLAN`]). At most [`MAX_SUPERSEDED_PER_DAY`]
    /// are replaced in 24 hours ([`TOO_MANY_SUPERSEDED`]). The executor
    /// decides all of it from its own list. A hand-off replaces nothing
    /// and is never replaced; nor is a procedure without package steps.
    pub fn submit_from(
        &mut self,
        bytes: &[u8],
        scripts: &[pezate_ipc::ScriptBundle],
        config_sha256: Option<&str>,
    ) -> Result<pezate_ipc::Submitted, Refused> {
        // Only this submission's refusal is taken for its audit record.
        self.boot_refusal = None;
        self.protected_stop = None;
        let proc = plan::parse(bytes).map_err(|e| no(e.code))?;
        let ctx = plan::Context {
            format: self.cfg.format,
        };
        plan::validate(&proc, &ctx).map_err(|e| no(e.code))?;
        plan::verify_scripts(&proc, &pezate_ipc::scripts::texts(scripts))
            .map_err(|e| no(e.code))?;
        if proc.host_id != self.cfg.host_id {
            return Err(no("wrong_host"));
        }
        if let (Some(theirs), Some(ours)) = (config_sha256, self.config_sha256.as_deref()) {
            if theirs != ours {
                return Err(no(CONFIG_STALE));
            }
        }
        // pezate applies only on hosts declared PL0 or PL1: nothing to
        // apply is accepted elsewhere, before any other check of the steps.
        if !self.cfg.protection_level.applies() {
            return Err(no(PROTECTION_LEVEL_NOT_PREVIEW));
        }
        // V1, first part: the fences. Each refuses; a hand-off never gets
        // past one.
        let mut m = Measured::default();
        // A file step's current file with attributes a hand-off would lose.
        let mut file_xattr = false;
        for step in &proc.steps {
            match step {
                Step::File(f) => {
                    let (target, other_xattr) = self.check_file_target(&f.path)?;
                    file_xattr |= other_xattr;
                    match target {
                        FileTarget::Writable => {}
                        FileTarget::OutsideSnapshot => {
                            m.add(ho::OUTSIDE_RESTORE_SCOPE, "outside_snapshot");
                            m.outside(&f.path);
                        }
                        FileTarget::NeedsHelper => {
                            m.add(ho::EXECUTOR_CANNOT_WRITE, FILE_STEP_NEEDS_HELPER);
                        }
                    }
                }
                Step::Unit(u) if stops_protected_unit(u) => {
                    self.protected_stop = Some(u.name.clone());
                    return Err(no(STOP_OF_PROTECTED_UNIT));
                }
                Step::Unit(u) if !self.cfg.unit_allow.contains(&u.name) => {
                    return Err(no("unit_not_allowed"))
                }
                Step::Check(c) if !self.healthcheck_allowed(c) => {
                    return Err(no("healthcheck_profile_not_allowed"))
                }
                // Script steps need the runner, which does not exist yet.
                // Their scripts were checked above all the same
                // (verify_scripts), so the check is exercised today.
                Step::LevelB(_) => return Err(no("level_b_unsupported")),
                Step::SshdOption(_) | Step::Sysctl(_) | Step::ModuleBlock(_) => {
                    return Err(no(FIXED_OP_NOT_YET_EXECUTABLE))
                }
                // Holds are not implemented: refused now rather than after
                // a snapshot. (V2 still refuses a held package in the
                // transaction.)
                Step::Package(p)
                    if matches!(p.action, PackageAction::Hold | PackageAction::Unhold) =>
                {
                    return Err(no(HOLD_NOT_SUPPORTED))
                }
                Step::Package(p)
                    if !package_step_allowed(
                        &self.cfg.package_allow,
                        self.cfg.packages_all_security,
                        p,
                    ) =>
                {
                    return Err(no(PACKAGE_NOT_ALLOWED))
                }
                _ => {}
            }
        }
        let now = self.now();
        if now >= proc.expires_at {
            return Err(no("expired"));
        }
        if self.plans.iter().any(|e| e.proc.plan_id == proc.plan_id)
            || self.hand_offs.iter().any(|h| h.plan_id == proc.plan_id)
        {
            return Err(no("duplicate_plan_id"));
        }
        // Custom packages refused: a transaction that would replace one is
        // refused now, on the host's own resolution, before it can become
        // a hand-off. A resolution that fails (such as
        // `target_not_available` or `removal_in_transaction`) cannot show
        // that no custom package is touched, and a hand-off never reaches
        // `show` or V2 to be resolved again: it is refused here too, with
        // the same code, so the rule fails closed. The resolution's own
        // code is not used: under `mark` that failure refuses nothing at
        // arrival, so what stops it here is the `refuse` rule. (A refusal
        // carries a code only; there is no detail field to fill.) Under
        // `mark` nothing is resolved here.
        if self.cfg.custom_packages == CustomPackages::Refuse {
            let res = self
                .resolve(&proc)
                .map_err(|_| no(CUSTOM_PACKAGE_REFUSED))?;
            self.custom_refusal(res.as_ref()).map_err(no)?;
        }
        // V1, second part: whether a rollback could undo it. Every finding
        // is collected; none refuses. The snapshot backend is asked last.
        // Without the `btrfs` program the root helper could not roll back
        // (looked at, never run). Not on a `none` host, which takes no
        // snapshot.
        let snapper = match self.cfg.restore_backend {
            RestoreBackend::Snapper => true,
            RestoreBackend::None | RestoreBackend::DiffBackup => false,
        };
        if snapper && self.check_btrfs() == Some(BTRFS_NOT_FOUND) {
            m.add(ho::RESTORE_POINT_UNAVAILABLE, BTRFS_NOT_FOUND);
        }
        // Gate 1 (boot pin, boot part), every finding.
        self.boot_findings(&proc, &mut m);
        // The diff backup: what the copy would not cover, every finding.
        if self.cfg.restore_backend == RestoreBackend::DiffBackup {
            self.diff_findings(&proc, &mut m);
        }
        if snapper
            && proc.steps.iter().any(|s| matches!(s, Step::Snapshot {}))
            && self.check_snapshot_access() == Some(SNAPSHOT_NOT_PERMITTED)
        {
            m.add(ho::RESTORE_POINT_UNAVAILABLE, SNAPSHOT_NOT_PERMITTED);
        }
        let plan_hash = plan::hash_bytes(bytes);
        if !m.reasons.is_empty() {
            // Every file step of a hand-off is written by a person, as a
            // new file: one whose current file has attributes other than
            // its SELinux label would lose them (the executor's own write
            // refuses such a file the same way).
            if file_xattr {
                return Err(no(HAS_XATTR));
            }
            // The step a person runs stops on an SELinux label on the file
            // or its folder; measured here only, for a hand-off.
            for step in &proc.steps {
                if let Step::File(f) = step {
                    match self.host.file_selinux_labelled(&f.path) {
                        Ok(false) => {}
                        Ok(true) | Err(_) => return Err(no(HAS_SELINUX_LABEL)),
                    }
                }
            }
            return self.store_hand_off(proc, bytes, scripts, plan_hash, m, now);
        }
        // The waiting procedures this one replaces, decided before
        // anything changes; a refusal leaves every procedure as it was. A
        // hand-off returned above: it replaces nothing.
        let replaced = self.replaced_by(&proc, &now)?;
        // Too many waiting: refuse the new one, so nothing a human is
        // looking at disappears. The ones being replaced make room.
        let waiting = self
            .plans
            .iter()
            .enumerate()
            .filter(|(i, e)| e.state == State::Pending && !replaced.iter().any(|(r, _)| r == i))
            .count();
        if waiting >= self.cfg.max_pending.max(1) {
            return Err(no("too_many_pending"));
        }
        // Only here does the list grow: the ended procedures past their
        // time or their number go first, then the oldest of the others
        // that may leave while the procedures exceed their room
        // ([`prune`]). Their events are already in the audit log. Nothing
        // is left changed when the procedure is refused.
        let plan_id = proc.plan_id.clone();
        // The depth decision for a procedure that waits for approval: the
        // heavier stage of spec section 2 when restore points are off.
        let stage = self.irreversible_stage();
        let before = (
            self.plans.clone(),
            self.pruned_applied,
            self.pruned_ids.len(),
            self.superseded_times.clone(),
        );
        // After the copy above, so that a refusal below puts everything
        // back; and in the one save that accepts the new procedure, so
        // that the saved state never holds one without the other. The
        // record `show` issued, if any, is dropped (it was not in force).
        // A procedure replaced here stays in this save, for the daemon to
        // log its change, and may leave only at a later one.
        let mut supersedes = Vec::new();
        for (i, overlap) in &replaced {
            if let Some(e) = self.plans.get_mut(*i) {
                e.state = State::Superseded;
                e.superseded_by = Some(SupersededBy {
                    plan_id: plan_id.clone(),
                    plan_hash: plan_hash.clone(),
                    at: now.clone(),
                    overlap: *overlap,
                    was_shown: e.issued.is_some(),
                });
                e.issued = None;
                e.issued_at = None;
                e.issued_boot = None;
                supersedes.push(e.proc.plan_id.clone());
                note_time(&mut self.superseded_times, &now);
            }
        }
        self.prune_ended();
        self.plans.push(Entry {
            proc,
            plan_hash,
            state: State::Pending,
            auditor: None,
            issued: None,
            issued_at: None,
            issued_boot: None,
            approved_boot: None,
            protection_level: Some(self.cfg.protection_level.code().to_string()),
            stage1: None,
            stage2: None,
            approved_seq: 0,
            applied_seq: None,
            reason: None,
            snapshot: None,
            default_subvol_id: None,
            default_subvol_path: None,
            restore_point: None,
            safety_lost: None,
            diff_drift: Vec::new(),
            diff_applied: false,
            step: None,
            approved_at: None,
            failure: None,
            rollback_target: None,
            rollback_target_id: None,
            rollback_boot: None,
            signers_at_snapshot: None,
            signers_changed: false,
            verify: None,
            baseline: None,
            unexpected: None,
            units_not_running: Vec::new(),
            units_starting: Vec::new(),
            issued_rollback: None,
            issued_rollback_at: None,
            manual_rollback: None,
            issued_keep: None,
            issued_keep_at: None,
            keep_first: None,
            kept_as_is: None,
            units_restarted_outside: None,
            check_marks: Vec::new(),
            pending_since: Some(now),
            audit_overdue_at: None,
            installed_changed: None,
            kernel_release: None,
            healthcheck_before: None,
            landing_detail: None,
            boot_inventory: None,
            boot_inventory_after: None,
            boot_inventory_after_unavailable: None,
            boot_inventory_changed: false,
            boot_inventory_after_partial: false,
            boot_inventory_at_switch: None,
            boot_inventory_at_switch_partial: false,
            boot_inventory_at_switch_unavailable: None,
            boot_changed_while_awaiting_reboot: false,
            boot_inventory_watched: None,
            boot_refusal: None,
            ended_at: None,
            rejected: None,
            auto: None,
            auto_note: None,
            data_verdicts: None,
            stage: stage.map(|(s, _)| s),
            stage_reasons: stage.map_or_else(Vec::new, |(_, r)| own_codes(r)),
            superseded_by: None,
            left_behind: None,
            left_behind_unread: None,
            failed_units_new: None,
            failed_units_notice: None,
            failed_units_again: None,
            supersedes,
        });
        let fitted = self
            .prune_to_room(self.plans_room)
            .and_then(|()| self.store_scripts(&plan_id, scripts));
        if let Err(r) = fitted {
            (self.plans, self.pruned_applied) = (before.0, before.1);
            self.pruned_ids.truncate(before.2);
            self.superseded_times = before.3;
            return Err(r);
        }
        self.persist()?;
        // Empty for an ordinary one, as from an older executor (whose
        // every accepted procedure waited for approval), so an older
        // planner still reads it.
        Ok(match stage {
            Some((s, r)) => pezate_ipc::Submitted {
                stage: Some(s),
                reasons: own_codes(r),
                causes: Vec::new(),
            },
            None => pezate_ipc::Submitted::default(),
        })
    }

    /// The stage of a procedure that passed V1 and waits for approval,
    /// when it is not an ordinary Depth-A one: on a host whose
    /// administrator chose `snapshot.backend = "none"`, Depth-A
    /// (irreversible apply) with its reason. `None` on every other
    /// restore backend.
    pub fn irreversible_stage(&self) -> Option<(pezate_ipc::Stage, &'static [&'static str])> {
        match self.cfg.restore_backend {
            RestoreBackend::None => Some((
                pezate_ipc::Stage::ApplyIrreversible,
                pezate_ipc::hand_off::IRREVERSIBLE_REASONS,
            )),
            RestoreBackend::Snapper | RestoreBackend::DiffBackup => None,
        }
    }

    /// The stage and its reasons of procedure `plan_id` as saved (`None`
    /// for an ordinary Depth-A one).
    pub fn plan_stage(&self, plan_id: &str) -> Option<(pezate_ipc::Stage, &[String])> {
        let e = self.plans.iter().find(|e| e.proc.plan_id == plan_id)?;
        e.stage.map(|s| (s, e.stage_reasons.as_slice()))
    }

    /// Store the scripts of a procedure being accepted, if it has any.
    fn store_scripts(
        &mut self,
        plan_id: &str,
        scripts: &[pezate_ipc::ScriptBundle],
    ) -> Result<(), Refused> {
        if scripts.is_empty() {
            return Ok(());
        }
        let stored = pezate_ipc::encode_scripts(scripts).map_err(|_| no("scripts_too_large"))?;
        self.host
            .store_scripts(plan_id, &stored)
            .map_err(|e| no(e.code))
    }

    /// The end of V1 for a procedure with findings: check the values its
    /// files would hold and the limit, then store it as a hand-off.
    fn store_hand_off(
        &mut self,
        proc: Procedure,
        bytes: &[u8],
        scripts: &[pezate_ipc::ScriptBundle],
        plan_hash: String,
        m: Measured,
        now: String,
    ) -> Result<pezate_ipc::Submitted, Refused> {
        if !hand_off::values_ok(&proc, &m) {
            return Err(no(ho::HAND_OFF_HEADER_VALUE_REFUSED));
        }
        if !hand_off::content_ok(&proc) {
            return Err(no(ho::HAND_OFF_CONTENT_REFUSED));
        }
        let plan = std::str::from_utf8(bytes).map_err(|_| no("bad_encoding"))?;
        // Only here does the list grow: expired and rejected hand-offs go
        // first, so the list never holds more than MAX_HAND_OFF in any
        // state. Their events are already in the audit log. Their stored
        // scripts go once a state without them is saved.
        self.expire_hand_offs(&now);
        let (kept, dropped): (Vec<HandOff>, Vec<HandOff>) =
            self.hand_offs.iter().cloned().partition(|h| h.live(&now));
        if kept.len() >= ho::MAX_HAND_OFF {
            return Err(no(ho::TOO_MANY_HAND_OFF));
        }
        let reasons = m.sorted_reasons();
        let causes: Vec<String> = m.causes.iter().map(|c| (*c).to_string()).collect();
        let mut next = kept;
        next.push(HandOff {
            plan_id: proc.plan_id.clone(),
            plan_hash,
            plan: plan.to_string(),
            state: HandOffState::Stored,
            reasons: reasons.clone(),
            causes: causes.clone(),
            details: m.saved_details(),
            outside_scope: m.outside_scope,
            new_packages: m.new_packages,
            config_sha256: self.config_sha256.clone(),
            stored_at: now,
            expires_at: proc.expires_at,
            fetched: 0,
            last_fetched_at: None,
        });
        // The size is measured before anything is written: a state too
        // large for its room refuses the new hand-off, never a later save
        // (a run's or a rollback's). The end times the save notes are in
        // it.
        self.note_ended();
        let before = std::mem::replace(&mut self.hand_offs, next);
        match self.save_bytes().map(|b| fits_room(&b, self.hand_off_room)) {
            Ok(true) => {}
            Ok(false) => {
                self.hand_offs = before;
                return Err(no(ho::HAND_OFF_STATE_TOO_LARGE));
            }
            Err(r) => {
                self.hand_offs = before;
                return Err(r);
            }
        }
        if let Err(r) = self.store_scripts(&proc.plan_id, scripts) {
            self.hand_offs = before;
            return Err(r);
        }
        // Noted before the save, which removes their scripts
        // ([`Executor::note_saved`]); taken back when it fails, with the
        // hand-offs.
        let mark = self.pruned_ids.len();
        self.pruned_ids
            .extend(dropped.into_iter().map(|h| h.plan_id));
        if let Err(r) = self.persist() {
            self.hand_offs = before;
            self.pruned_ids.truncate(mark);
            return Err(r);
        }
        Ok(pezate_ipc::Submitted {
            stage: Some(ho::Stage::HandOff),
            reasons,
            causes,
        })
    }

    /// Mark the stored hand-offs past their expiry at `now` as expired
    /// (saved with the next change).
    fn expire_hand_offs(&mut self, now: &str) {
        for h in &mut self.hand_offs {
            if h.state == HandOffState::Stored && now >= h.expires_at.as_str() {
                h.state = HandOffState::Expired;
            }
        }
    }

    /// Refuse with [`ho::HAND_OFF_NOT_APPROVABLE`] when `plan_id` is a
    /// hand-off: first of all, before the host's holds and before any
    /// signature is read.
    fn refuse_hand_off(&self, plan_id: &str) -> Result<(), Refused> {
        if self.hand_offs.iter().any(|h| h.plan_id == plan_id) {
            return Err(no(ho::HAND_OFF_NOT_APPROVABLE));
        }
        Ok(())
    }

    /// Refuse every request about a `superseded` procedure with
    /// [`PLAN_SUPERSEDED`], before its state is compared with the one the
    /// request needs: the person (or the auditor) then hears that a newer
    /// procedure replaced it, and which ([`Executor::superseded_by`]),
    /// rather than only that it is not waiting. Nothing changes.
    fn refuse_superseded(&self, plan_id: &str) -> Result<(), Refused> {
        match self.state(plan_id) {
            Some(State::Superseded) => Err(no(PLAN_SUPERSEDED)),
            _ => Ok(()),
        }
    }

    /// The id of the newer procedure that replaced `plan_id`, when it is
    /// `superseded`.
    pub fn superseded_by(&self, plan_id: &str) -> Option<&str> {
        self.plans
            .iter()
            .find(|e| e.proc.plan_id == plan_id && e.state == State::Superseded)
            .and_then(|e| e.superseded_by.as_ref())
            .map(|b| b.plan_id.as_str())
    }

    /// The ids of the waiting procedures that `plan_id` replaced when it
    /// was accepted; empty when it replaced none or is unknown.
    pub fn supersedes(&self, plan_id: &str) -> &[String] {
        self.plans
            .iter()
            .find(|e| e.proc.plan_id == plan_id)
            .map_or(&[], |e| e.supersedes.as_slice())
    }

    /// The waiting procedure under review for which a newer procedure
    /// with one of its packages was last refused
    /// ([`PACKAGE_IN_REVIEWED_PLAN`]), while it still waits and the record
    /// `show` issued for it still holds ([`record_in_force`]). `None`
    /// once it is approved, rejected, expired or the hold is over: the
    /// planner's next procedure is then accepted.
    pub fn held_for_review(&self) -> Option<&str> {
        let id = self.held_for_review.as_deref()?;
        let now = self.now();
        self.plans
            .iter()
            .find(|e| e.proc.plan_id == id)
            .filter(|e| e.state == State::Pending && record_in_force(e, &now))
            .map(|_| id)
    }

    /// How many waiting procedures were replaced in the last 24 hours, by
    /// the executor's clock ([`MAX_SUPERSEDED_PER_DAY`]).
    pub fn superseded_count(&self) -> usize {
        count_in_window(&self.superseded_times, clock_secs(&self.now()))
    }

    /// What accepting `proc` as a procedure to approve does to the
    /// procedures already held that share a package name with it
    /// ([`package_names`]): the indices of the waiting ones it replaces,
    /// each with the number of names shared. The executor decides this
    /// alone, from its own list: nothing the planner sends says which
    /// procedure to replace.
    ///
    /// Refused, and nothing changed, with [`PACKAGE_IN_APPROVED_PLAN`]
    /// when one of them carries a person's approval (`awaiting_second`,
    /// `approved`, also approved automatically) and its time limit
    /// (`expires_at`) has not passed, with
    /// [`PACKAGE_IN_REVIEWED_PLAN`] when one waits with a record that
    /// still holds ([`record_in_force`]: at most [`REVIEW_HOLD_SECS`]
    /// after `show`), and with [`TOO_MANY_SUPERSEDED`] when the
    /// replacements would pass [`MAX_SUPERSEDED_PER_DAY`]. A procedure
    /// past approval (`running`, `verifying`, `rolling_back`,
    /// `awaiting_reboot`, `needs_attention`) is left as it is and refuses
    /// nothing here, as before: the newer one is checked against the
    /// machine at `show`, at `approve` and before it runs. An ended one
    /// is not looked at. A procedure without package steps replaces
    /// nothing and is never replaced.
    fn replaced_by(&mut self, proc: &Procedure, now: &str) -> Result<Vec<(usize, u32)>, Refused> {
        let names = package_names(proc);
        if names.is_empty() {
            return Ok(Vec::new());
        }
        let mut replaced = Vec::new();
        let mut approved = false;
        let mut reviewed: Option<String> = None;
        for (i, e) in self.plans.iter().enumerate() {
            let shared = package_names(&e.proc).intersection(&names).count();
            if shared == 0 {
                continue;
            }
            match e.state {
                // Past its time limit an approval no longer lets the
                // procedure run (it is marked expired when it is next
                // looked at), so it holds nothing back: left as it is
                // here, neither a refusal nor replaced.
                State::AwaitingSecond | State::Approved if now >= e.proc.expires_at.as_str() => {}
                State::AwaitingSecond | State::Approved => approved = true,
                State::Pending if record_in_force(e, now) => {
                    reviewed.get_or_insert_with(|| e.proc.plan_id.clone());
                }
                State::Pending => {
                    replaced.push((i, u32::try_from(shared).unwrap_or(u32::MAX)));
                }
                State::Running
                | State::Verifying
                | State::RollingBack
                | State::AwaitingReboot
                | State::NeedsAttention
                | State::Done
                | State::Rejected
                | State::Expired
                | State::Invalid
                | State::RolledBack
                | State::Superseded => {}
            }
        }
        if approved {
            return Err(no(PACKAGE_IN_APPROVED_PLAN));
        }
        if let Some(id) = reviewed {
            self.held_for_review = Some(id);
            return Err(no(PACKAGE_IN_REVIEWED_PLAN));
        }
        if !replaced.is_empty()
            && count_in_window(&self.superseded_times, clock_secs(now)) + replaced.len()
                > MAX_SUPERSEDED_PER_DAY
        {
            return Err(no(TOO_MANY_SUPERSEDED));
        }
        Ok(replaced)
    }

    /// The state of a hand-off; `None` when `plan_id` is none.
    pub fn hand_off_state(&self, plan_id: &str) -> Option<HandOffState> {
        self.hand_offs
            .iter()
            .find(|h| h.plan_id == plan_id)
            .map(|h| h.state)
    }

    /// Hand out a stored hand-off: the bytes received and the scripts as
    /// stored, the hash the executor measured, and its findings. Refused
    /// with [`ho::NOT_HAND_OFF`] when `plan_id` is no stored hand-off, and
    /// with `expired` past its expiry (marked expired and saved). Counts
    /// the fetch, saved before the answer.
    pub fn hand_off(&mut self, plan_id: &str) -> Result<pezate_ipc::HandOffFetched, Refused> {
        self.refuse_superseded(plan_id)?;
        let now = self.now();
        let idx = self
            .hand_offs
            .iter()
            .position(|h| h.plan_id == plan_id)
            .ok_or(no(ho::NOT_HAND_OFF))?;
        let h = &mut self.hand_offs[idx];
        match h.state {
            HandOffState::Stored if now < h.expires_at => {}
            HandOffState::Stored => {
                h.state = HandOffState::Expired;
                return self.expired();
            }
            HandOffState::Expired => return Err(no("expired")),
            HandOffState::Rejected => return Err(no(ho::NOT_HAND_OFF)),
        }
        let proc = plan::parse(h.plan.as_bytes()).map_err(|_| no("bad_state"))?;
        let scripts = self.stored_scripts(&proc)?;
        let h = &mut self.hand_offs[idx];
        h.fetched = h.fetched.saturating_add(1);
        h.last_fetched_at = Some(now);
        let out = pezate_ipc::HandOffFetched {
            plan_id: h.plan_id.clone(),
            plan_hash: h.plan_hash.clone(),
            plan: h.plan.clone(),
            scripts,
            format: format_name(self.cfg.format).to_string(),
            reasons: h.reasons.clone(),
            causes: h.causes.clone(),
            details: h.details.clone(),
            outside_scope: h.outside_scope.clone(),
            new_packages: h.new_packages.clone(),
            config_sha256: h.config_sha256.clone(),
            stored_at: h.stored_at.clone(),
            expires_at: h.expires_at.clone(),
        };
        self.persist()?;
        Ok(out)
    }

    /// Gate 1 at V1: every finding, collected into `m` (at `show` and V2
    /// the gate refuses at its first, [`Executor::boot_gate`]). The host's
    /// shape only where a snapshot is the restore point; the plan's shape
    /// whatever the backend, in the order of the [`boot`] documentation.
    ///
    /// On a host that passes the boot check (a snapshot is the restore
    /// point and [`Executor::check_boot`] finds nothing), the procedure is
    /// also resolved, as `show` and V2 will resolve it, so that a package
    /// not installed yet that the update pulls in is a finding here (a
    /// hand-off), not a refusal at `show` or V2. Only the host's own
    /// resolution says what is pulled in, never the procedure. A
    /// resolution that fails decides nothing here: `show` and V2 resolve
    /// again and refuse as before. (Under `custom_packages = "refuse"` such
    /// a resolution was already refused, before this gate.) Elsewhere
    /// nothing is resolved at V1 but for that rule.
    /// V1 on a `diff-backup` host: every reason the copy would not cover
    /// the procedure, as a hand-off (none refuses): a host not declared
    /// `PL0` ([`diff::DIFF_BACKUP_NOT_PL0`]), a host where the helper
    /// cannot copy ([`Host::diff_probe`]), a step the copy does not hold
    /// ([`diff::DIFF_STEP_NOT_SAVED`]), each package not installed yet
    /// that the host's resolution pulls in, listed with its version
    /// ([`Executor::diff_new_packages`]), and each word of
    /// [`diff::not_covered`] on the host's resolution, one by one. The
    /// root helper checks them all again; this is what a person is shown.
    fn diff_findings(&mut self, proc: &Procedure, m: &mut Measured) {
        if self.cfg.protection_level != Declaration::Declared(ProtectionLevel::Pl0) {
            m.add(ho::PROTECTION_LEVEL, diff::DIFF_BACKUP_NOT_PL0);
        }
        if let Err(w) = self.host.diff_probe() {
            m.add(ho::RESTORE_POINT_UNAVAILABLE, w);
        }
        if diff::steps_not_saved(proc) {
            m.add(ho::OUTSIDE_RESTORE_SCOPE, diff::DIFF_STEP_NOT_SAVED);
        }
        let res = match self.resolve(proc) {
            Ok(Some(r)) => r,
            Ok(None) => return,
            Err(r) => {
                m.add(ho::RESTORE_POINT_UNAVAILABLE, r.code);
                return;
            }
        };
        self.diff_new_packages(proc, &res, m);
        match self.host.diff_facts(&res) {
            Ok(facts) => {
                for w in diff::not_covered(&res, &facts) {
                    m.add(ho::OUTSIDE_RESTORE_SCOPE, w);
                }
            }
            Err(h) => m.add(ho::RESTORE_POINT_UNAVAILABLE, h.code),
        }
    }

    /// The packages not installed yet that the host's resolution `res` of
    /// `proc` pulls in on a `diff-backup` host, each a finding of
    /// [`diff::NEW_PACKAGE_ON_DIFF_BACKUP_HOST`] with its name and the
    /// version to be installed, both from the host's package data, in the
    /// resolution's order, so that what a person writes out lists them
    /// first. The copy does not hold them either: [`diff::not_covered`]
    /// gives `diff_added_removed` for them as before. As on a host that
    /// passes the boot check ([`Executor::pulled_in_findings`]), a name a
    /// package step names is left to the step's own findings (gate 1's
    /// plan shape, whatever the backend), and a name already listed is
    /// not listed again.
    fn diff_new_packages(&self, proc: &Procedure, res: &Resolution, m: &mut Measured) {
        let stepped = |name: &str| {
            proc.steps
                .iter()
                .any(|s| matches!(s, Step::Package(p) if p.name == name))
        };
        for c in &res.changes {
            let installed = c.from.as_deref().is_some_and(|f| !f.is_empty());
            let Some(to) = c.to.as_ref() else {
                continue;
            };
            if installed || stepped(&c.name) {
                continue;
            }
            if !m.new_packages.iter().any(|p| p.name == c.name) {
                m.add(
                    ho::NEW_PACKAGE_UNVERIFIED,
                    diff::NEW_PACKAGE_ON_DIFF_BACKUP_HOST,
                );
                m.new_packages.push(NewPackage {
                    name: c.name.clone(),
                    version: to.clone(),
                });
            }
        }
    }

    /// The copy's terms for the stage-1 record of `res` on a
    /// `diff-backup` host ([`diff::cover`]); `None` on any other host.
    /// `Err` with the first word that refuses (`show` and V2 refuse what
    /// V1 would have made a hand-off).
    fn diff_cover(
        &mut self,
        res: Option<&Resolution>,
    ) -> Result<Option<record::DiffCover>, &'static str> {
        if self.cfg.restore_backend != RestoreBackend::DiffBackup {
            return Ok(None);
        }
        if self.cfg.protection_level != Declaration::Declared(ProtectionLevel::Pl0) {
            return Err(diff::DIFF_BACKUP_NOT_PL0);
        }
        let probe = self.host.diff_probe()?;
        let res = res.ok_or(diff::DIFF_COVER_CHANGED)?;
        let facts = self.host.diff_facts(res).map_err(|h| h.code)?;
        match diff::cover(res, &facts, probe.snapshot_available) {
            Ok(c) => Ok(Some(c)),
            Err(words) => Err(words.first().copied().unwrap_or(diff::DIFF_COVER_CHANGED)),
        }
    }

    fn boot_findings(&mut self, proc: &Procedure, m: &mut Measured) {
        let mut eligible = false;
        if self.boot_host_shape_applies() {
            match self.check_boot() {
                Ok(()) => eligible = true,
                Err(f) => {
                    m.add_with_detail(ho::RESTORE_POINT_UNAVAILABLE, f.code, f.detail);
                    // `/` is not the top level (a host rolled back
                    // before): its own fixed code, for the line on how
                    // to fix it.
                    if f.detail == boot::NEXT_UPDATE_PINS {
                        m.add(ho::RESTORE_POINT_UNAVAILABLE, boot::NEXT_UPDATE_PINS);
                    }
                }
            }
        }
        let packages: Vec<&plan::PackageStep> = proc
            .steps
            .iter()
            .filter_map(|s| match s {
                Step::Package(p) => Some(p),
                _ => None,
            })
            .collect();
        for p in &packages {
            if p.from.is_empty() {
                m.add(
                    ho::NEW_PACKAGE_UNVERIFIED,
                    boot::NEW_PACKAGE_ON_BOOT_ELIGIBLE_HOST,
                );
                m.new_packages.push(NewPackage {
                    name: p.name.clone(),
                    version: p.to.clone().unwrap_or_default(),
                });
            }
        }
        for p in &packages {
            // The files of a package not installed yet cannot be read; it
            // is a finding of its own above.
            let class = match boot::name_class(&p.name) {
                Some(c) => Some(c),
                None if p.from.is_empty() => None,
                None => match self.host.package_boot_class(&p.name, None) {
                    Ok(None) => None,
                    Ok(Some(c)) => Some(
                        boot::CLASSES
                            .iter()
                            .copied()
                            .find(|k| *k == c)
                            .unwrap_or(boot::BOOT_PATH),
                    ),
                    Err(_) => Some(boot::FILES_UNKNOWN),
                },
            };
            if let Some(c) = class {
                m.add(ho::OUTSIDE_RESTORE_SCOPE, boot::BOOT_OUTSIDE_SNAPSHOT);
                m.outside(c);
            }
        }
        if eligible {
            self.pulled_in_findings(proc, m);
        }
    }

    /// The packages not installed yet that the host's resolution of
    /// `proc` pulls in, each a finding of
    /// [`boot::NEW_PACKAGE_ON_BOOT_ELIGIBLE_HOST`] with its name and the
    /// version to be installed, both from the host's package data. A name
    /// a package step names is left to the step's own findings above (and
    /// to `show` and V2), so that the list never makes a step's package
    /// one to install rather than upgrade. A boot part by its name
    /// ([`boot::name_class`]) is noted as for a step. Its files cannot be
    /// read before it is installed, so nothing else is asked.
    fn pulled_in_findings(&mut self, proc: &Procedure, m: &mut Measured) {
        let Ok(Some(res)) = self.resolve(proc) else {
            return;
        };
        let stepped = |name: &str| {
            proc.steps
                .iter()
                .any(|s| matches!(s, Step::Package(p) if p.name == name))
        };
        for c in &res.changes {
            if c.from.as_deref().is_some_and(|f| !f.is_empty()) || stepped(&c.name) {
                continue;
            }
            if !m.new_packages.iter().any(|p| p.name == c.name) {
                m.add(
                    ho::NEW_PACKAGE_UNVERIFIED,
                    boot::NEW_PACKAGE_ON_BOOT_ELIGIBLE_HOST,
                );
                m.new_packages.push(NewPackage {
                    name: c.name.clone(),
                    version: c.to.clone().unwrap_or_default(),
                });
            }
            if let Some(class) = boot::name_class(&c.name) {
                m.add(ho::OUTSIDE_RESTORE_SCOPE, boot::BOOT_OUTSIDE_SNAPSHOT);
                m.outside(class);
            }
        }
    }

    fn now(&self) -> String {
        self.host.now()
    }

    /// Save a plan just marked expired, like any other change, so the
    /// daemon's list and status see it now; then refuse with `expired`.
    fn expired<T>(&mut self) -> Result<T, Refused> {
        self.persist()?;
        Err(no("expired"))
    }

    /// A `config_test` check may name only a configured health-check
    /// profile (other checks need no list). The list is read again before
    /// a run: removing a profile after approval stops the procedure.
    fn healthcheck_allowed(&self, c: &CheckStep) -> bool {
        match (c.kind, &c.profile) {
            (CheckKind::ConfigTest, Some(p)) => self.cfg.healthcheck_allow.contains(p),
            (CheckKind::ConfigTest, None) => false,
            _ => true,
        }
    }

    /// The fences of a `file` step: never a refused place, only below an
    /// allowed directory, never over an executable; each refuses. Then
    /// whether a rollback reaches the target and whether the executor
    /// itself can write it ([`FileTarget`]), with whether a file there has
    /// attributes a person writing it by hand would lose
    /// ([`FileInfo::other_xattr`]).
    fn check_file_target(&self, path: &str) -> Result<(FileTarget, bool), Refused> {
        if paths::refused(path) {
            return Err(no("refused_path"));
        }
        if !allowed_file_target(&self.cfg.file_allow, path) {
            return Err(no("path_not_allowed"));
        }
        let info = self.host.file_info(path).map_err(|h| no(h.code))?;
        if info.exists && info.executable {
            return Err(no("executable_target"));
        }
        let other_xattr = info.exists && info.other_xattr;
        if !info.in_snapshot {
            return Ok((FileTarget::OutsideSnapshot, other_xattr));
        }
        match self.host.file_writable(path) {
            Ok(true) => Ok((FileTarget::Writable, other_xattr)),
            Ok(false) => Ok((FileTarget::NeedsHelper, other_xattr)),
            Err(h) => Err(no(h.code)),
        }
    }

    /// The auditor's result for a waiting procedure, bound to its hash.
    /// Taken once and only whole, after [`check_audit`] (with the lines of
    /// the stored scripts); the planner has no way to send or change it.
    pub fn audit_result(
        &mut self,
        plan_id: &str,
        plan_hash: &str,
        result: &pezate_ipc::AuditResult,
    ) -> Result<(), Refused> {
        self.refuse_superseded(plan_id)?;
        let e = self.entry(plan_id)?;
        if e.state != State::Pending {
            return Err(no("not_pending"));
        }
        if plan_hash != e.plan_hash {
            return Err(no("plan_hash_mismatch"));
        }
        if e.auditor.is_some() {
            return Err(no("audit_already_received"));
        }
        let proc = e.proc.clone();
        // The lines of the script steps that carry a mark, from the
        // scripts as stored.
        let marked_scripts = result
            .marks
            .iter()
            .any(|m| matches!(proc.steps.get(m.step as usize), Some(Step::LevelB(_))));
        let scripts = if marked_scripts {
            self.stored_scripts(&proc)?
        } else {
            Vec::new()
        };
        // Every marked script step has its bundle (stored_scripts checks
        // them against the procedure), so every line is known here.
        let lines = |i: usize| -> Option<usize> {
            Some(
                scripts
                    .iter()
                    .find(|b| b.step as usize == i)
                    .map_or(0, |b| canon_line_count(&b.canon)),
            )
        };
        check_audit(&proc, result, &lines).map_err(no)?;
        let e = self.entry(plan_id)?;
        e.auditor = Some(result.clone());
        self.persist()
    }

    /// The scripts stored for `proc`, read back and checked against it
    /// again ([`plan::verify_scripts`]); empty for a procedure
    /// without script steps.
    fn stored_scripts(&self, proc: &Procedure) -> Result<Vec<pezate_ipc::ScriptBundle>, Refused> {
        if !proc.steps.iter().any(|s| matches!(s, Step::LevelB(_))) {
            return Ok(Vec::new());
        }
        let bytes = self
            .host
            .load_scripts(&proc.plan_id)
            .map_err(|h| no(h.code))?
            .ok_or(no(pezate_ipc::scripts::SCRIPT_BUNDLE_MISSING))?;
        let bundles = pezate_ipc::parse_scripts(&bytes).map_err(|e| no(e.code()))?;
        plan::verify_scripts(proc, &pezate_ipc::scripts::texts(&bundles))
            .map_err(|e| no(e.code))?;
        Ok(bundles)
    }

    /// For the auditor: a waiting procedure as stored, its hash and the
    /// scripts of its script steps. The procedure is the stored canonical
    /// form, which must still hash to the stored hash
    /// ([`STORED_PLAN_MISMATCH`]); the scripts are read back from the
    /// host and checked against it. Changes nothing.
    pub fn audit_fetch(&mut self, plan_id: &str) -> Result<pezate_ipc::Fetched, Refused> {
        self.refuse_superseded(plan_id)?;
        let e = self.entry(plan_id)?;
        if e.state != State::Pending {
            return Err(no("not_pending"));
        }
        let (proc, plan_hash) = (e.proc.clone(), e.plan_hash.clone());
        let bytes = plan::canonical(&proc).map_err(|e| no(e.code))?;
        if plan::hash_bytes(&bytes) != plan_hash {
            return Err(no(STORED_PLAN_MISMATCH));
        }
        let scripts = self.stored_scripts(&proc)?;
        Ok(pezate_ipc::Fetched {
            plan: String::from_utf8(bytes).map_err(|_| no("serialize"))?,
            plan_hash,
            scripts,
        })
    }

    fn resolve(&self, proc: &Procedure) -> Result<Option<Resolution>, Refused> {
        self.resolve_with(proc, None)
    }

    /// [`CUSTOM_PACKAGE_REFUSED`] when the host refuses custom packages
    /// ([`CustomPackages::Refuse`]) and a change of `res` has the mark
    /// [`marks::Reason::CustomPackage`] or
    /// [`marks::Reason::PackageFilesChanged`] ([`marks::has_custom_change`]).
    /// With [`CustomPackages::Mark`] nothing is refused: the marks need
    /// the second stage.
    fn custom_refusal(&self, res: Option<&Resolution>) -> Result<(), &'static str> {
        match (self.cfg.custom_packages, res) {
            (CustomPackages::Refuse, Some(r)) if marks::has_custom_change(r) => {
                Err(CUSTOM_PACKAGE_REFUSED)
            }
            _ => Ok(()),
        }
    }

    /// [`Executor::resolve`]; in V2 with its one read of the package state
    /// ([`Host::resolve_checked`]).
    fn resolve_with(
        &self,
        proc: &Procedure,
        pkgs: Option<&Packages>,
    ) -> Result<Option<Resolution>, Refused> {
        self.resolve_naming(proc, pkgs).map_err(|(r, _)| r)
    }

    /// [`Executor::resolve_with`]; a refusal with
    /// [`pezate_ipc::TARGET_NOT_AVAILABLE`] comes with the package steps
    /// it is about ([`not_offered`]) when the host can tell. The code is
    /// the host's, whatever the host says about which.
    fn resolve_naming(
        &self,
        proc: &Procedure,
        pkgs: Option<&Packages>,
    ) -> Result<Option<Resolution>, (Refused, Option<pezate_ipc::NotOffered>)> {
        let ups = upgrades(proc);
        if ups.is_empty() {
            return Ok(None);
        }
        let res = match pkgs {
            Some(p) => self.host.resolve_checked(&ups, p),
            None => self.host.resolve(&ups),
        }
        .map_err(|e| {
            let named = (e.code == pezate_ipc::TARGET_NOT_AVAILABLE)
                .then(|| not_offered(proc, &self.host.targets_not_available()))
                .flatten();
            (no(e.code), named)
        })?;
        // A security update should not remove packages; v1 refuses it.
        if res.changes.iter().any(|c| c.to.is_none()) {
            return Err((no("removal_in_transaction"), None));
        }
        Ok(Some(res))
    }

    /// The package steps of `plan_id` the host does not offer at their
    /// target version, when the last `show`, `show_second`, `approve` or
    /// `approve_dangerous` was about `plan_id` and was refused with
    /// [`pezate_ipc::TARGET_NOT_AVAILABLE`]; taken once, for the answer
    /// and the audit log of that refusal. `None` when the host could not
    /// tell which, and after any other outcome. Whatever is held is
    /// dropped, also when it is about another procedure.
    pub fn take_not_offered(&mut self, plan_id: &str) -> Option<pezate_ipc::NotOffered> {
        self.not_offered
            .take()
            .filter(|(id, _)| id == plan_id)
            .map(|(_, n)| n)
    }

    /// The first package step whose installed version, as the host
    /// reports it now, is not the one the procedure recorded (the step's
    /// `from`); `None` when every one is the same or it cannot be told.
    ///
    /// The current version comes from the host alone, never from a
    /// request: from `res`, the resolution just made, when it has a
    /// change for the package (the change's `from`, which the host reads
    /// from its package database); otherwise (no resolution, as when the
    /// target is already installed and the host finds no candidate, or a
    /// step the resolution does not cover) from one read of the package
    /// state ([`Host::packages`]). A read that fails, or a name installed
    /// for several architectures, tells nothing: `None` for that step.
    fn installed_drift(
        &self,
        proc: &Procedure,
        res: Option<&Resolution>,
    ) -> Option<InstalledChanged> {
        let mut pkgs: Option<Option<Packages>> = None;
        for step in &proc.steps {
            let Step::Package(p) = step else {
                continue;
            };
            let recorded = Some(p.from.as_str());
            let named: Vec<&Change> = res
                .map(|r| r.changes.iter().filter(|c| c.name == p.name).collect())
                .unwrap_or_default();
            let current = if let Some(first) = named.first() {
                if named.iter().any(|c| c.from.as_deref() == recorded) {
                    continue;
                }
                first.from.clone()
            } else {
                let read = pkgs.get_or_insert_with(|| self.host.packages().ok());
                let Some(Ok(now)) = read.as_ref().map(|k| k.version(&p.name)) else {
                    continue;
                };
                if now == recorded {
                    continue;
                }
                now.map(str::to_string)
            };
            return Some(InstalledChanged {
                name: p.name.clone(),
                recorded: p.from.clone(),
                current,
            });
        }
        None
    }

    /// [`Executor::resolve`] at `show`, `show_second` and the approvals,
    /// with [`Executor::installed_drift`]: a changed installed version
    /// refuses with [`INSTALLED_VERSION_CHANGED`] and moves the procedure
    /// to `invalid`, whether the resolution succeeded or not (a target
    /// installed by hand makes the host find no candidate). Otherwise the
    /// resolution's own refusal, such as `target_not_available`, stands
    /// and the procedure stays as it is. A resolution that succeeds with a
    /// custom package while they are refused ([`Executor::custom_refusal`])
    /// moves the procedure to `invalid` with [`CUSTOM_PACKAGE_REFUSED`].
    fn resolve_unchanged(
        &mut self,
        plan_id: &str,
        proc: &Procedure,
    ) -> Result<Option<Resolution>, Refused> {
        self.not_offered = None;
        let (res, named) = match self.resolve_naming(proc, None) {
            Ok(r) => (Ok(r), None),
            Err((r, named)) => (Err(r), named),
        };
        let used = res.as_ref().ok().and_then(Option::as_ref);
        let Some(changed) = self.installed_drift(proc, used) else {
            // The facts measured now, under `custom_packages = "refuse"`:
            // never offered for signing nor approved.
            if let Err(code) = self.custom_refusal(used) {
                let e = self.entry(plan_id)?;
                e.state = State::Invalid;
                e.reason = Some(code.to_string());
                e.issued = None;
                e.issued_at = None;
                self.persist()?;
                return Err(no(code));
            }
            // The resolution's own refusal stands: say which package
            // steps it is about, for whoever answers it.
            if let Some(n) = named {
                self.not_offered = Some((plan_id.to_string(), n));
            }
            return res;
        };
        let e = self.entry(plan_id)?;
        e.state = State::Invalid;
        e.reason = Some(INSTALLED_VERSION_CHANGED.to_string());
        e.installed_changed = Some(changed);
        e.issued = None;
        e.issued_at = None;
        self.persist()?;
        Err(no(INSTALLED_VERSION_CHANGED))
    }

    /// Show a waiting procedure and issue the record to sign.
    ///
    /// While the record issued last was made less than
    /// [`SHOW_REUSE_SECS`] ago by the executor's clock and the record built
    /// now (plan hash, resolution hash, marks) is the same, that record is
    /// returned again, with the same approval id, so that a colleague's
    /// `show` does not void the record someone is signing. Otherwise (time
    /// passed, anything changed, the clock reads earlier than the issue
    /// time or cannot be read) a new record with a new id replaces it: one
    /// record per procedure, and a signature over the old one is refused.
    pub fn show(&mut self, plan_id: &str) -> Result<Shown, Refused> {
        self.refuse_hand_off(plan_id)?;
        self.refuse_superseded(plan_id)?;
        let now = self.now();
        let (proc, auditor) = {
            let e = self.entry(plan_id)?;
            if e.state != State::Pending {
                return Err(no("not_pending"));
            }
            if now >= e.proc.expires_at {
                e.state = State::Expired;
                return self.expired();
            }
            let auditor = e.auditor.clone().ok_or(no("audit_missing"))?;
            (e.proc.clone(), auditor)
        };
        let resolution = self.resolve_unchanged(plan_id, &proc)?;
        // Gate 1 as V2 will run it, so that a procedure V2 would refuse
        // is never offered for signing: it becomes `invalid` here, with
        // the same code.
        if let Err(r) = self.boot_gate(&proc, resolution.as_ref()) {
            return Err(self.boot_invalid(plan_id, r.code));
        }
        let txn = resolution.as_ref().map(txn_hash).transpose()?;
        let marks = Marks::audited(&proc, &auditor, resolution.as_ref());
        let second = marks.second_stage();
        let seen = audit_seen(&auditor);
        let backend = self.cfg.restore_backend;
        // What the copy holds, measured now (diff-backup only).
        let cover = self.diff_cover(resolution.as_ref()).map_err(no)?;
        let reuse = {
            let e = self.entry(plan_id)?;
            match (&e.issued, &e.issued_at) {
                (Some(old), Some(at)) if issued_recently(at, &now) => record::stage1_restore(
                    &proc,
                    &old.approval_id,
                    txn.as_deref(),
                    &second,
                    seen,
                    backend,
                    cover.as_ref(),
                    None,
                )
                .ok()
                .filter(|same| same == old),
                _ => None,
            }
        };
        let rec = match reuse {
            Some(rec) => rec,
            None => {
                let id = self.host.random_id().map_err(|e| no(e.code))?;
                let rec = record::stage1_restore(
                    &proc,
                    &id,
                    txn.as_deref(),
                    &second,
                    seen,
                    backend,
                    cover.as_ref(),
                    None,
                )
                .map_err(|e| no(e.code))?;
                let boot = self.host.boot_id().ok();
                let e = self.entry(plan_id)?;
                e.issued = Some(rec.clone());
                e.issued_at = Some(now);
                e.issued_boot = boot;
                rec
            }
        };
        let record_bytes = record::to_bytes(&rec).map_err(|e| no(e.code))?;
        let plan_bytes = plan::canonical(&proc).map_err(|e| no(e.code))?;
        let format = format_name(self.cfg.format).to_string();
        let supersedes = self.supersedes(plan_id).to_vec();
        let level = self.cfg.protection_level;
        let e = self.entry(plan_id)?;
        let restart_fail_at = restart_watch::shown_fail_at(
            level,
            e.verify
                .as_ref()
                .and_then(|v| v.anchor.as_ref())
                .map(|a| a.level.as_str()),
        );
        Ok(Shown {
            format,
            plan: String::from_utf8(plan_bytes).map_err(|_| no("serialize"))?,
            plan_hash: e.plan_hash.clone(),
            resolution,
            txn_hash: txn,
            marks,
            audit: auditor,
            record: String::from_utf8(record_bytes).map_err(|_| no("serialize"))?,
            outside_snapshot: self.placement.as_ref().and_then(|p| p.outside.clone()),
            outside_unchecked: self
                .placement
                .as_ref()
                .map(|p| p.outside_unchecked.clone())
                .unwrap_or_default(),
            outside_sandbox_hidden: self
                .placement
                .as_ref()
                .map(|p| p.outside_sandbox_hidden.clone())
                .unwrap_or_default(),
            warnings: self.show_warnings(),
            config_sha256: self.config_sha256.clone(),
            protection_level: Some(self.cfg.protection_level.code().to_string()),
            // No trial record is stored yet: submit refuses script steps,
            // so no record issued here binds one.
            trial: None,
            supersedes,
            restart_fail_at: Some(restart_fail_at),
        })
    }

    /// Make a waiting procedure `invalid` for gate 1's refusal `code` at
    /// `show`, saving the refusal with it; the record issued is voided.
    /// The refusal is the answer (a failed save gives its own code).
    fn boot_invalid(&mut self, plan_id: &str, code: &'static str) -> Refused {
        let saved = self.boot_refusal.as_ref().map(saved_boot_refusal);
        let Ok(e) = self.entry(plan_id) else {
            return no(code);
        };
        e.state = State::Invalid;
        e.reason = Some(code.to_string());
        e.boot_refusal = saved;
        e.issued = None;
        e.issued_at = None;
        match self.persist() {
            Ok(()) => no(code),
            Err(r) => r,
        }
    }

    /// Stage-1 approval: the signature must be over the record the last
    /// `show` issued, and the hashes must be the ones shown.
    pub fn approve(
        &mut self,
        plan_id: &str,
        plan_hash: &str,
        txn_hash: Option<&str>,
        signature: &[u8],
    ) -> Result<State, Refused> {
        self.refuse_hand_off(plan_id)?;
        self.refuse_superseded(plan_id)?;
        let now = self.now();
        let backend = self.cfg.restore_backend;
        self.entry(plan_id)?;
        // Nothing new is approved while a rollback would lose its record;
        // the procedure stays as it is.
        self.refuse_if_blocked()?;
        // The keys in `signers.d` now, not those of the start.
        let signers = self.current_signers()?;
        let e = self.entry(plan_id)?;
        if e.state != State::Pending {
            return Err(no("not_pending"));
        }
        if now >= e.proc.expires_at {
            e.state = State::Expired;
            return self.expired();
        }
        if plan_hash != e.plan_hash {
            return Err(no("plan_hash_mismatch"));
        }
        // The installed versions are still the ones the procedure
        // recorded (as at `show`).
        let proc = e.proc.clone();
        self.resolve_unchanged(plan_id, &proc)?;
        let e = self.entry(plan_id)?;
        // No auditor result, no approval: checked before the record, so
        // a record from before the result can never be the reason.
        let auditor = e.auditor.as_ref().ok_or(no("audit_missing"))?;
        let rec = e.issued.clone().ok_or(no("not_shown"))?;
        // Issued under the backend configured now (a start with another
        // backend drops every issued record; this is a second line).
        if rec.restore_backend != backend {
            return Err(no(RESTORE_BACKEND_CHANGED_SINCE_APPROVAL));
        }
        if rec.txn_hash.as_deref() != txn_hash {
            return Err(no("txn_hash_mismatch"));
        }
        // The record names what the auditor did as stored.
        if !record_names_audit(&rec, auditor) {
            return Err(no("approval_does_not_match"));
        }
        let bytes = record::to_bytes(&rec).map_err(|e| no(e.code))?;
        pezate_approval::verify(&signers, &bytes, signature).map_err(|e| no(e.code()))?;
        // Ids past their record's validity can never be used again anyway.
        self.used_ids.retain(|_, not_after| now < *not_after);
        if self.used_ids.contains_key(&rec.approval_id) {
            return Err(no("approval_reused"));
        }
        self.used_ids
            .insert(rec.approval_id.clone(), rec.not_after.clone());
        self.seq += 1;
        let seq = self.seq;
        let boot = self.host.boot_id().ok();
        let e = self.entry(plan_id)?;
        // Marked steps, or a procedure the auditor did not review, wait
        // for the second stage.
        let next = if rec.needs_second_stage() {
            State::AwaitingSecond
        } else {
            State::Approved
        };
        e.stage1 = Some((rec, signature.to_vec()));
        e.issued = None;
        e.issued_at = None;
        e.issued_boot = None;
        e.approved_boot = boot;
        e.approved_seq = seq;
        e.state = next;
        if next == State::Approved {
            e.approved_at.get_or_insert(now);
        }
        self.persist()?;
        Ok(next)
    }

    /// What the second stage needs: the procedure, the approved stage-1
    /// record and the stage-2 record to sign, so the CLI can rebuild and
    /// check every part.
    pub fn show_second(&mut self, plan_id: &str) -> Result<ShownSecond, Refused> {
        self.refuse_hand_off(plan_id)?;
        self.refuse_superseded(plan_id)?;
        let e = self.entry(plan_id)?;
        if e.state != State::AwaitingSecond {
            return Err(no("not_awaiting_second"));
        }
        let plan_hash = e.plan_hash.clone();
        let proc = e.proc.clone();
        let (first, _) = e.stage1.clone().ok_or(no("not_approved"))?;
        let second = record::stage2(&first).map_err(|e| no(e.code))?;
        let resolution = self.resolve_unchanged(plan_id, &proc)?;
        let utf8 = |b: Vec<u8>| String::from_utf8(b).map_err(|_| no("serialize"));
        Ok(ShownSecond {
            format: format_name(self.cfg.format).to_string(),
            resolution,
            plan: utf8(plan::canonical(&proc).map_err(|e| no(e.code))?)?,
            plan_hash,
            stage1: utf8(record::to_bytes(&first).map_err(|e| no(e.code))?)?,
            stage2: utf8(record::to_bytes(&second).map_err(|e| no(e.code))?)?,
            // As in `show`: no trial record is stored yet.
            trial: None,
        })
    }

    /// Stage-2 approval of every marked step.
    pub fn approve_dangerous(
        &mut self,
        plan_id: &str,
        plan_hash: &str,
        signature: &[u8],
    ) -> Result<State, Refused> {
        self.refuse_hand_off(plan_id)?;
        self.refuse_superseded(plan_id)?;
        let now = self.now();
        let rule = self.cfg.second_signer;
        self.entry(plan_id)?;
        self.refuse_if_blocked()?;
        let signers = self.current_signers()?;
        let e = self.entry(plan_id)?;
        if e.state != State::AwaitingSecond {
            return Err(no("not_awaiting_second"));
        }
        if now >= e.proc.expires_at {
            e.state = State::Expired;
            return self.expired();
        }
        if plan_hash != e.plan_hash {
            return Err(no("plan_hash_mismatch"));
        }
        let (proc, stage1) = (e.proc.clone(), e.stage1.clone());
        self.resolve_unchanged(plan_id, &proc)?;
        let (first, sig1) = stage1.ok_or(no("not_approved"))?;
        if first.restore_backend != self.cfg.restore_backend {
            return Err(no(RESTORE_BACKEND_CHANGED_SINCE_APPROVAL));
        }
        check_signatures(&signers, rule, &first, &sig1, Some(signature))?;
        let e = self.entry(plan_id)?;
        e.stage2 = Some(signature.to_vec());
        e.state = State::Approved;
        e.approved_at.get_or_insert(now);
        self.persist()?;
        Ok(State::Approved)
    }

    /// The checks a manual rollback of `plan_id` must pass before any
    /// record is issued or signature looked at, in this order: the state,
    /// no newer apply, the snapshot, one plan at a time, the daily limit.
    /// Returns the state and the recorded snapshot.
    fn rollback_allowed(&mut self, plan_id: &str, now: &str) -> Result<(State, String), Refused> {
        self.refuse_superseded(plan_id)?;
        let e = self.entry(plan_id)?;
        let state = e.state;
        if !matches!(
            state,
            State::Verifying | State::Done | State::NeedsAttention
        ) {
            return Err(no(ROLLBACK_STATE_NOT_ALLOWED));
        }
        if self.newer_plan_applied(plan_id) {
            return Err(no(NEWER_PLAN_APPLIED));
        }
        let e = self.entry(plan_id)?;
        let snapshot = e.snapshot.clone().ok_or(no(SNAPSHOT_MISSING))?;
        if !pezate_approval::rollback::is_snapshot(&snapshot) {
            return Err(no(SNAPSHOT_MISSING));
        }
        self.host
            .check_snapshot(plan_id, &snapshot)
            .map_err(|_| no(SNAPSHOT_MISSING))?;
        let busy = self.plans.iter().any(|e| {
            e.proc.plan_id != plan_id
                && matches!(
                    e.state,
                    State::Running | State::RollingBack | State::AwaitingReboot | State::Verifying
                )
        });
        if busy {
            return Err(no(ANOTHER_PLAN_ACTIVE));
        }
        let now_s = pezate_ipc::utc::parse(now).ok_or(no("clock_invalid"))?;
        self.settle_future_times();
        if self.recent_manual_rollbacks(now_s) >= MAX_MANUAL_ROLLBACKS_PER_DAY {
            return Err(no(ROLLBACK_LIMIT_REACHED));
        }
        Ok((state, snapshot))
    }

    /// Whether a procedure other than `plan_id` started running after it,
    /// or may have and the order cannot be known. A procedure with an apply
    /// number ran; one without (saved before the number was recorded) may
    /// have run unless its state shows it never started. Without a number
    /// for `plan_id` itself, any other procedure that ran or may have run
    /// counts. A number is never given to a procedure saved before numbers
    /// were recorded, so one without a number started before any with one.
    /// A newer procedure in `rolled_back` (its rollback confirmed) does not
    /// count when it has a number: the machine is at its snapshot, which
    /// still holds `plan_id`, so rolling `plan_id` back undoes only it.
    /// Any other state that ran or may have run still counts, and so does
    /// a `rolled_back` one without a number when the order cannot be known.
    /// A procedure a person kept as it is ([`KEPT_AS_IS`]) is `done` with
    /// its number: it counts as applied, like any other `done` one.
    fn newer_plan_applied(&self, plan_id: &str) -> bool {
        let Some(mine) = self.plans.iter().find(|e| e.proc.plan_id == plan_id) else {
            return true;
        };
        let mine = mine.applied_seq;
        // The ended procedures removed from the state ([`prune`]) count as
        // they did before.
        match (mine, self.pruned_applied) {
            (None, Some(_)) => return true,
            (Some(m), Some(q)) if q > m => return true,
            _ => {}
        }
        self.plans
            .iter()
            .filter(|o| o.proc.plan_id != plan_id)
            .any(|o| match (mine, o.applied_seq) {
                (_, None) if !may_have_run(o.state) => false,
                (_, Some(_)) if o.state == State::RolledBack => false,
                (None, _) => true,
                (Some(_), None) => false,
                (Some(m), Some(q)) => q > m,
            })
    }

    /// Manual rollbacks accepted less than 24 hours before `now`. One
    /// whose time is later than `now` (the clock was set back) or cannot
    /// be read counts: the limit errs on the side of refusing.
    fn recent_manual_rollbacks(&self, now: i64) -> usize {
        self.manual_rollbacks
            .iter()
            .filter(|t| pezate_ipc::utc::parse(t).is_none_or(|t| now - t < DAY_SECS))
            .count()
    }

    /// The host id and plan hash the rollback record of `plan_id` names.
    fn rollback_fields(&mut self, plan_id: &str) -> Result<(String, String), Refused> {
        let e = self.entry(plan_id)?;
        Ok((e.proc.host_id.clone(), e.plan_hash.clone()))
    }

    /// Show an applied procedure and issue the record a person signs to
    /// roll it back by hand (see the crate documentation, "The manual
    /// rollback").
    ///
    /// While the record issued last was made less than [`SHOW_REUSE_SECS`]
    /// ago by the executor's clock and the record built now (plan hash,
    /// state, snapshot) is the same, that record is returned again, with
    /// the same id and `not_after`. Otherwise a new record with a new id,
    /// valid for [`pezate_approval::rollback::VALID_SECS`], replaces it:
    /// one record per procedure.
    pub fn show_rollback(&mut self, plan_id: &str) -> Result<ShownRollback, Refused> {
        use pezate_approval::rollback as rb;
        self.refuse_hand_off(plan_id)?;
        let now = self.now();
        let (state, snapshot) = self.rollback_allowed(plan_id, &now)?;
        let state_name = state_code(state);
        let (host_id, plan_hash) = self.rollback_fields(plan_id)?;
        let reuse = {
            let e = self.entry(plan_id)?;
            match (&e.issued_rollback, &e.issued_rollback_at) {
                (Some(old), Some(at)) if issued_recently(at, &now) => rb::build(&rb::Fields {
                    approval_id: &old.approval_id,
                    host_id: &host_id,
                    plan_id,
                    plan_hash: &plan_hash,
                    snapshot: &snapshot,
                    state: state_name,
                    not_after: &old.not_after,
                })
                .ok()
                .filter(|same| same == old),
                _ => None,
            }
        };
        let rec = match reuse {
            Some(rec) => rec,
            None => {
                let now_s = pezate_ipc::utc::parse(&now).ok_or(no("clock_invalid"))?;
                let not_after = pezate_ipc::utc::format(now_s.saturating_add(rb::VALID_SECS));
                let id = self.host.random_id().map_err(|e| no(e.code))?;
                let rec = rb::build(&rb::Fields {
                    approval_id: &id,
                    host_id: &host_id,
                    plan_id,
                    plan_hash: &plan_hash,
                    snapshot: &snapshot,
                    state: state_name,
                    not_after: &not_after,
                })
                .map_err(|e| no(e.code))?;
                let e = self.entry(plan_id)?;
                e.issued_rollback = Some(rec.clone());
                e.issued_rollback_at = Some(now);
                rec
            }
        };
        let utf8 = |b: Vec<u8>| String::from_utf8(b).map_err(|_| no("serialize"));
        let record = utf8(rb::to_bytes(&rec).map_err(|e| no(e.code))?)?;
        let format = format_name(self.cfg.format).to_string();
        let e = self.entry(plan_id)?;
        Ok(ShownRollback {
            format,
            plan: utf8(plan::canonical(&e.proc).map_err(|e| no(e.code))?)?,
            plan_hash,
            state,
            snapshot,
            record,
        })
    }

    /// Roll an applied procedure back by hand: the signature must be over
    /// the record the last [`Executor::show_rollback`] issued (see the
    /// crate documentation, "The manual rollback", for every check and
    /// their order). `[rollback] mode` does not apply. `cancel` is always
    /// refused ([`ROLLBACK_CANCEL_NOT_SUPPORTED`]).
    pub fn rollback_manual(
        &mut self,
        plan_id: &str,
        cancel: bool,
        signature: &[u8],
    ) -> Result<RolledBackByHand, Refused> {
        use pezate_approval::rollback as rb;
        self.refuse_hand_off(plan_id)?;
        if cancel {
            return Err(no(ROLLBACK_CANCEL_NOT_SUPPORTED));
        }
        let now = self.now();
        let (state, snapshot) = self.rollback_allowed(plan_id, &now)?;
        let (host_id, plan_hash) = self.rollback_fields(plan_id)?;
        let signers = self.current_signers()?;
        let rec = self
            .entry(plan_id)?
            .issued_rollback
            .clone()
            .ok_or(no("not_shown"))?;
        let expected = rb::Fields {
            approval_id: &rec.approval_id,
            host_id: &host_id,
            plan_id,
            plan_hash: &plan_hash,
            snapshot: &snapshot,
            state: state_code(state),
            not_after: &rec.not_after,
        };
        // The record must still say what is true now (a state that moved
        // on since the issue voids it), before its signature is looked at.
        if rb::build(&expected).map_err(|e| no(e.code))? != rec {
            return Err(no("record_mismatch"));
        }
        let bytes = rb::to_bytes(&rec).map_err(|e| no(e.code))?;
        let who = rb::verify(&signers, &bytes, signature).map_err(|e| no(e.code()))?;
        rb::check(&rec, &expected, &now).map_err(|e| no(e.code))?;
        // Ids past their record's validity can never be used again anyway.
        self.used_ids.retain(|_, not_after| now < *not_after);
        if self.used_ids.contains_key(&rec.approval_id) {
            return Err(no("approval_reused"));
        }
        let idx = self
            .plans
            .iter()
            .position(|e| e.proc.plan_id == plan_id)
            .ok_or(no("unknown_plan"))?;
        // Every check passed: no rollback while a package manager is at
        // work. A timeout refuses and changes nothing (the id stays
        // unused, the daily limit uncounted); the person tries again.
        if !self.wait_package_manager(MANUAL_ROLLBACK, Some(plan_hash.clone())) {
            return Err(no(ROLLBACK_WAITING_PACKAGE_MANAGER_TIMEOUT));
        }
        self.used_ids
            .insert(rec.approval_id.clone(), rec.not_after.clone());
        if let Some(now_s) = pezate_ipc::utc::parse(&now) {
            self.manual_rollbacks
                .retain(|t| pezate_ipc::utc::parse(t).is_none_or(|t| now_s - t < DAY_SECS));
        }
        self.manual_rollbacks.push(now.clone());
        let Some(e) = self.plans.get_mut(idx) else {
            return Err(no("unknown_plan"));
        };
        let before = (e.state, e.reason.clone());
        e.issued_rollback = None;
        e.issued_rollback_at = None;
        e.manual_rollback = Some(ManualRollback {
            approval_id: rec.approval_id.clone(),
            fingerprint: who.fingerprint.clone(),
            at: now,
            from: state,
        });
        e.state = State::RollingBack;
        e.reason = Some(MANUAL_ROLLBACK.to_string());
        // Counted with the total of rollbacks (never refused by it).
        let counts = self.rollback_counts();
        self.note_rollback_start(true);
        // Durably rolling back before the helper starts (the helper reads
        // this state); if that fails, nothing is started.
        if let Err(r) = self.persist() {
            if let Some(e) = self.plans.get_mut(idx) {
                (e.state, e.reason) = before;
                e.manual_rollback = None;
            }
            self.set_rollback_counts(counts);
            return Err(r);
        }
        let (state, reason) = self.switch_back(&snapshot, MANUAL_ROLLBACK);
        self.set_state(idx, state, reason);
        // As after a run: the in-memory state is right if this fails, and
        // the next change tries again.
        let _ = self.persist();
        Ok(RolledBackByHand {
            state,
            reason: reason.map(str::to_string),
            signer_fingerprint: who.fingerprint,
        })
    }

    /// The checks a keep of `plan_id` must pass before a record is issued,
    /// before its signature is looked at, and again right before the
    /// procedure is closed: `needs_attention` for a class B reason only
    /// and without the mark `restore_safety_lost`
    /// ([`KEEP_STATE_NOT_ALLOWED`] otherwise: class C, an unknown reason,
    /// a marked procedure, every other state), and not on a host that
    /// looks copied
    /// (`host_id_cloned`). Returns the reason it stopped for.
    fn keep_allowed(&mut self, plan_id: &str) -> Result<String, Refused> {
        self.refuse_superseded(plan_id)?;
        let cloned = self.host_id_cloned;
        let e = self.entry(plan_id)?;
        let reason = match (e.state, e.reason.as_deref()) {
            (State::NeedsAttention, Some(r))
                if attention_class(Some(r)) == AttentionClass::PlanAction
                    && e.safety_lost.is_none() =>
            {
                r.to_string()
            }
            _ => return Err(no(KEEP_STATE_NOT_ALLOWED)),
        };
        if cloned {
            return Err(no(pezate_ipc::warning::HOST_ID_CLONED));
        }
        Ok(reason)
    }

    /// Show a stuck procedure and issue the record a person signs to keep
    /// it as it is, with `person_reason`, the one thing the person chooses
    /// (see the crate documentation, "Keeping a procedure as it is").
    ///
    /// While the record issued last was made less than [`SHOW_REUSE_SECS`]
    /// ago by the executor's clock and the record built now (plan hash,
    /// state, reason, `person_reason`) is the same, that record is
    /// returned again, with the same id and `not_after`, and the first
    /// signature kept with it. Otherwise a new record with a new id, valid
    /// for [`pezate_approval::keep::VALID_SECS`], replaces it and any first
    /// signature: one record per procedure. While a first signature over
    /// that record waits for the second and the record is otherwise the
    /// same, another `person_reason` is refused with
    /// [`KEEP_AWAITS_SECOND`] instead, so that the first signature is
    /// never dropped without notice.
    pub fn show_keep(&mut self, plan_id: &str, person_reason: &str) -> Result<ShownKeep, Refused> {
        use pezate_approval::keep as kp;
        self.refuse_hand_off(plan_id)?;
        if !kp::is_person_reason(person_reason) {
            return Err(no(BAD_PERSON_REASON));
        }
        let now = self.now();
        let reason = self.keep_allowed(plan_id)?;
        let (host_id, plan_hash) = self.rollback_fields(plan_id)?;
        let fields = |approval_id: &str, not_after: &str, person_reason: &str| {
            kp::build(&kp::Fields {
                approval_id,
                host_id: &host_id,
                plan_id,
                plan_hash: &plan_hash,
                state: kp::STATE,
                reason: &reason,
                person_reason,
                not_after,
            })
        };
        let reuse = {
            let e = self.entry(plan_id)?;
            match (&e.issued_keep, &e.issued_keep_at) {
                (Some(old), Some(at)) if issued_recently(at, &now) => {
                    // The record issued last, if it still says what is
                    // true now with its own person reason.
                    let same = fields(&old.approval_id, &old.not_after, &old.person_reason)
                        .ok()
                        .filter(|same| same == old);
                    let first_held = e
                        .keep_first
                        .as_ref()
                        .is_some_and(|f| f.approval_id == old.approval_id);
                    match same {
                        Some(same) if same.person_reason == person_reason => Some(same),
                        Some(_) if first_held => return Err(no(KEEP_AWAITS_SECOND)),
                        _ => None,
                    }
                }
                _ => None,
            }
        };
        let rec = match reuse {
            Some(rec) => rec,
            None => {
                let now_s = pezate_ipc::utc::parse(&now).ok_or(no("clock_invalid"))?;
                let not_after = pezate_ipc::utc::format(now_s.saturating_add(kp::VALID_SECS));
                let id = self.host.random_id().map_err(|e| no(e.code))?;
                let rec = fields(&id, &not_after, person_reason).map_err(|e| no(e.code))?;
                let e = self.entry(plan_id)?;
                e.issued_keep = Some(rec.clone());
                e.issued_keep_at = Some(now);
                e.keep_first = None;
                rec
            }
        };
        let utf8 = |b: Vec<u8>| String::from_utf8(b).map_err(|_| no("serialize"));
        let record = utf8(kp::to_bytes(&rec).map_err(|e| no(e.code))?)?;
        let format = format_name(self.cfg.format).to_string();
        let e = self.entry(plan_id)?;
        let first_signer = e
            .keep_first
            .as_ref()
            .filter(|f| f.approval_id == rec.approval_id)
            .map(|f| f.fingerprint.clone());
        Ok(ShownKeep {
            format,
            plan: utf8(plan::canonical(&e.proc).map_err(|e| no(e.code))?)?,
            plan_hash,
            state: e.state,
            reason,
            record,
            first_signer,
        })
    }

    /// Keep a stuck procedure as it is: the signature must be over the
    /// record the last [`Executor::show_keep`] issued, which the executor
    /// kept (see the crate documentation, "Keeping a procedure as it is",
    /// for every check and their order). With `second_signer = "other"`
    /// the first signature is kept and the procedure stays
    /// `needs_attention` ([`KeptByHand::second_needed`]) until a second
    /// one by another key comes. Nothing on the machine changes.
    pub fn keep_as_is(&mut self, plan_id: &str, signature: &[u8]) -> Result<KeptByHand, Refused> {
        use pezate_approval::keep as kp;
        self.refuse_hand_off(plan_id)?;
        let now = self.now();
        let reason = self.keep_allowed(plan_id)?;
        // As for an approval: nothing is closed while a rollback would
        // rewind the state, and the used ids with it.
        if let Some(code) = self.recheck_placement() {
            return Err(no(code));
        }
        let (host_id, plan_hash) = self.rollback_fields(plan_id)?;
        let signers = self.current_signers()?;
        let rec = self
            .entry(plan_id)?
            .issued_keep
            .clone()
            .ok_or(no("not_shown"))?;
        let expected = kp::Fields {
            approval_id: &rec.approval_id,
            host_id: &host_id,
            plan_id,
            plan_hash: &plan_hash,
            state: kp::STATE,
            reason: &reason,
            person_reason: &rec.person_reason,
            not_after: &rec.not_after,
        };
        // The record must still say what is true now (another reason, hash
        // or host since the issue voids it), before its signature is
        // looked at.
        if kp::build(&expected).map_err(|e| no(e.code))? != rec {
            return Err(no("record_mismatch"));
        }
        let bytes = kp::to_bytes(&rec).map_err(|e| no(e.code))?;
        let who = kp::verify(&signers, &bytes, signature).map_err(|e| no(e.code()))?;
        kp::check(&rec, &expected, &now).map_err(|e| no(e.code))?;
        // Ids past their record's validity can never be used again anyway.
        self.used_ids.retain(|_, not_after| now < *not_after);
        if self.used_ids.contains_key(&rec.approval_id) {
            return Err(no("approval_reused"));
        }
        let first = self
            .entry(plan_id)?
            .keep_first
            .clone()
            .filter(|f| f.approval_id == rec.approval_id);
        let (first, second) = match (self.cfg.second_signer, first) {
            (SecondSigner::Same, _) => (who, None),
            (SecondSigner::Other, None) => {
                // The first of two: kept with the record, nothing closed.
                let e = self.entry(plan_id)?;
                let before = e.keep_first.take();
                e.keep_first = Some(KeepFirst {
                    approval_id: rec.approval_id.clone(),
                    fingerprint: who.fingerprint.clone(),
                    signature: signature.to_vec(),
                });
                if let Err(r) = self.persist() {
                    if let Ok(e) = self.entry(plan_id) {
                        e.keep_first = before;
                    }
                    return Err(r);
                }
                return Ok(KeptByHand {
                    state: State::NeedsAttention,
                    reason: Some(reason),
                    second_needed: true,
                    signer_fingerprint: who.fingerprint,
                });
            }
            (SecondSigner::Other, Some(f)) => {
                // The first signature again, against the signers now: a
                // key removed since stops it.
                let one = kp::verify(&signers, &bytes, &f.signature).map_err(|e| no(e.code()))?;
                if !pezate_approval::different_signers(&one, &who) {
                    return Err(no("second_signer_must_differ"));
                }
                (one, Some(who))
            }
        };
        // Right before closing it: still the same class B procedure.
        if self.keep_allowed(plan_id)? != reason || self.rollback_fields(plan_id)?.1 != plan_hash {
            return Err(no("record_mismatch"));
        }
        self.used_ids
            .insert(rec.approval_id.clone(), rec.not_after.clone());
        let e = self.entry(plan_id)?;
        let before = (
            e.state,
            e.reason.clone(),
            e.issued_keep.take(),
            e.issued_keep_at.take(),
            e.keep_first.take(),
        );
        e.kept_as_is = Some(KeptAsIs {
            approval_id: rec.approval_id.clone(),
            fingerprint: first.fingerprint.clone(),
            second_fingerprint: second.as_ref().map(|w| w.fingerprint.clone()),
            person_reason: rec.person_reason.clone(),
            reason: reason.clone(),
            at: now,
        });
        e.state = State::Done;
        e.reason = Some(KEPT_AS_IS.to_string());
        if let Err(r) = self.persist() {
            if let Ok(e) = self.entry(plan_id) {
                (e.state, e.reason) = (before.0, before.1);
                (e.issued_keep, e.issued_keep_at, e.keep_first) = (before.2, before.3, before.4);
                e.kept_as_is = None;
            }
            self.used_ids.remove(&rec.approval_id);
            return Err(r);
        }
        Ok(KeptByHand {
            state: State::Done,
            reason: Some(KEPT_AS_IS.to_string()),
            second_needed: false,
            signer_fingerprint: second.unwrap_or(first).fingerprint,
        })
    }

    /// The keep a person signed for `plan_id`, once accepted.
    pub fn kept_as_is(&self, plan_id: &str) -> Option<&KeptAsIs> {
        self.plans
            .iter()
            .find(|e| e.proc.plan_id == plan_id)
            .and_then(|e| e.kept_as_is.as_ref())
    }

    /// Reject a procedure that has not started, with no requester known
    /// ([`Executor::reject_by`]).
    pub fn reject(&mut self, plan_id: &str) -> Result<(), Refused> {
        self.reject_by(plan_id, None)
    }

    /// Reject a procedure that has not started (`pending`,
    /// `awaiting_second` or `approved`), or a stored hand-off. A
    /// procedure keeps who rejected it (`uid`, the request's peer), when
    /// (the executor's clock) and whether it was `approved`
    /// ([`Executor::rejected`]).
    pub fn reject_by(&mut self, plan_id: &str, uid: Option<u32>) -> Result<(), Refused> {
        let now = self.now();
        // A hand-off a person does not want: `rejected`, no longer handed
        // out. Never a state of `plans`.
        if let Some(h) = self.hand_offs.iter_mut().find(|h| h.plan_id == plan_id) {
            if h.state != HandOffState::Stored {
                return Err(no("cannot_reject"));
            }
            h.state = HandOffState::Rejected;
            return self.persist();
        }
        self.refuse_superseded(plan_id)?;
        let e = self.entry(plan_id)?;
        match e.state {
            State::Pending | State::AwaitingSecond | State::Approved => {
                e.rejected = Some(Rejected {
                    at: now,
                    by_uid: uid,
                    was_approved: e.state == State::Approved,
                });
                e.state = State::Rejected;
                self.persist()
            }
            _ => Err(no("cannot_reject")),
        }
    }

    /// Stop starting new work, with no requester known
    /// ([`Executor::pause_by`]).
    pub fn pause(&mut self) -> Result<(), Refused> {
        self.pause_by(None)
    }

    /// Stop starting new work: no approved procedure starts until
    /// [`Executor::resume`]. A procedure already `verifying` still gets
    /// its second health check when due, and a failed check still rolls
    /// back ("The second health check" in the crate documentation). The
    /// first pause keeps who (`uid`, the request's peer) and when; a pause
    /// while already paused changes neither.
    pub fn pause_by(&mut self, uid: Option<u32>) -> Result<(), Refused> {
        if !self.paused {
            self.paused_by_uid = uid;
            self.paused_at = Some(self.now());
        }
        self.paused = true;
        self.persist()
    }

    /// Who began the pause in force, when a person did and the request
    /// named them.
    pub fn paused_by_uid(&self) -> Option<u32> {
        self.paused_by_uid.filter(|_| self.paused)
    }

    /// When the pause in force began, from the executor's clock.
    pub fn paused_at(&self) -> Option<&str> {
        self.paused_at.as_deref().filter(|_| self.paused)
    }

    /// Whether the pause in force was read from a state saved before a
    /// pause kept its origin: saved paused with no time. Who or
    /// what began it cannot be known; [`Executor::paused_at`] and
    /// [`Executor::paused_by_uid`] stay `None` until [`Executor::resume`].
    pub fn pause_origin_unknown(&self) -> bool {
        self.paused && self.pause_origin_unknown
    }

    /// Who rejected `plan_id`, when, and whether it was approved; `None`
    /// when it is not `rejected` or was rejected before this was kept.
    pub fn rejected(&self, plan_id: &str) -> Option<&Rejected> {
        self.plans
            .iter()
            .find(|e| e.proc.plan_id == plan_id && e.state == State::Rejected)
            .and_then(|e| e.rejected.as_ref())
    }

    /// The pause's time follows the switch: stamped when the executor
    /// paused itself (or a state that was not saved paused but held a
    /// `pause_reason` was read), cleared with the switch. A pause whose origin cannot be
    /// known ([`Executor::pause_origin_unknown`]) is never stamped: a time
    /// taken now would make it look like the executor's own.
    fn note_pause_time(&mut self) {
        if !self.paused {
            self.paused_at = None;
            self.paused_by_uid = None;
            self.pause_origin_unknown = false;
        } else if self.paused_at.is_none() && !self.pause_origin_unknown {
            self.paused_at = Some(self.now());
        }
    }

    /// Start new work again: clears the `paused` switch (a person's pause,
    /// class A). Refused with [`HOST_BLOCKED`], changing nothing, while the
    /// host holds ([`Executor::holds`], "The host hold" in the crate
    /// documentation): resuming then would start nothing, and must not
    /// look as if it had.
    pub fn resume(&mut self) -> Result<(), Refused> {
        if !self.holds().is_empty() {
            return Err(no(HOST_BLOCKED));
        }
        self.paused = false;
        self.paused_at = None;
        self.paused_by_uid = None;
        self.pause_origin_unknown = false;
        // A person looked: the pause's reason and the run of automatic
        // rollbacks end here. The daily counts stay.
        self.pause_reason = None;
        self.auto_rollback_streak = 0;
        self.persist()
    }

    /// The procedures that keep any procedure from starting, whatever
    /// `paused` says, in the stored order: those `awaiting_reboot` or
    /// `rolling_back`, and those `needs_attention` with a reason of class
    /// B or C ([`attention_class`]).
    pub fn holds(&self) -> Vec<Hold> {
        self.plans
            .iter()
            .filter_map(|e| {
                let class = match e.state {
                    State::AwaitingReboot | State::RollingBack => None,
                    State::NeedsAttention => match attention_class(e.reason.as_deref()) {
                        AttentionClass::Resumable => return None,
                        c => Some(c),
                    },
                    _ => return None,
                };
                Some(Hold {
                    plan_id: e.proc.plan_id.clone(),
                    plan_hash: e.plan_hash.clone(),
                    state: e.state,
                    reason: e.reason.clone(),
                    class,
                })
            })
            .collect()
    }

    /// Is new work stopped?
    pub fn paused(&self) -> bool {
        self.paused
    }

    /// Why the executor paused itself, until `resume`.
    pub fn pause_reason(&self) -> Option<PauseReason> {
        self.pause_reason
    }

    /// Automatic rollbacks since the last procedure `done` or `resume`.
    pub fn auto_rollback_streak(&self) -> u32 {
        self.auto_rollback_streak
    }

    /// How many of `kind` the window holds now, by the executor's clock.
    pub fn limit_count(&self, kind: LimitKind) -> usize {
        count_in_window(self.limit_times(kind), clock_secs(&self.now()))
    }

    fn limit_times(&self, kind: LimitKind) -> &[String] {
        match kind {
            LimitKind::AppliesPerDay => &self.applies_started,
            LimitKind::RollbacksPerDay => &self.rollbacks_started,
        }
    }

    /// The count limits reached now, in the order of [`LimitKind::ALL`]
    /// (see "The count limits" in the crate documentation).
    pub fn limits_reached(&self) -> Vec<LimitKind> {
        LimitKind::ALL
            .into_iter()
            .filter(|k| self.limit_count(*k) >= k.limit())
            .collect()
    }

    /// When the window reopens for every limit reached now, from the
    /// executor's clock; `None` when none is reached or that cannot be
    /// told (a clock or a recorded time that cannot be read).
    pub fn limits_reopen_at(&self) -> Option<String> {
        let now = clock_secs(&self.now());
        let reached = self.limits_reached();
        if reached.is_empty() {
            return None;
        }
        let mut at = None;
        for k in reached {
            let t = window_reopens(self.limit_times(k), k.limit(), now)?;
            at = Some(at.map_or(t, |a: i64| a.max(t)));
        }
        at.map(pezate_ipc::utc::format)
    }

    /// Seconds until the window reopens for the limits reached now (0 when
    /// it has), or `None` when none is reached or the time cannot be told.
    /// The daemon waits at most this long before calling
    /// [`Executor::run_next`] again (which also refreshes the warnings).
    pub fn limits_wait(&self) -> Option<u64> {
        let at = pezate_ipc::utc::parse(&self.limits_reopen_at()?)?;
        let now = clock_secs(&self.now())?;
        Some(u64::try_from(at - now).unwrap_or(0))
    }

    /// Rewrite the times later than the clock now, in the records of the
    /// count limits and of the manual rollbacks, as now ([`settle_times`]).
    /// Saves when anything changed; a save that fails is tried again with
    /// the next change (the times are right in memory meanwhile).
    fn settle_future_times(&mut self) {
        let now = self.now();
        let mut changed = settle_times(&mut self.applies_started, &now);
        changed |= settle_times(&mut self.rollbacks_started, &now);
        changed |= settle_times(&mut self.manual_rollbacks, &now);
        changed |= settle_times(&mut self.superseded_times, &now);
        if changed {
            let _ = self.persist();
        }
    }

    /// Whether a count limit holds the approved procedures now. Saves what
    /// holds them ([`LimitHold`], for the audit log) when that changed;
    /// a save that fails is tried again with the next change.
    fn hold_for_limits(&mut self) -> bool {
        let approved = self.plans.iter().any(|e| e.state == State::Approved);
        let kinds = if approved {
            self.limits_reached()
        } else {
            Vec::new()
        };
        let hold = (!kinds.is_empty()).then(|| LimitHold {
            kinds,
            until: self.limits_reopen_at(),
        });
        let held = hold.is_some();
        if hold != self.limit_hold {
            self.limit_hold = hold;
            let _ = self.persist();
        }
        held
    }

    /// The rollback counts, to put back when a rollback is not started.
    fn rollback_counts(&self) -> (Vec<String>, u32, bool, Option<PauseReason>) {
        (
            self.rollbacks_started.clone(),
            self.auto_rollback_streak,
            self.paused,
            self.pause_reason,
        )
    }

    fn set_rollback_counts(&mut self, c: (Vec<String>, u32, bool, Option<PauseReason>)) {
        (
            self.rollbacks_started,
            self.auto_rollback_streak,
            self.paused,
            self.pause_reason,
        ) = c;
    }

    /// A rollback is about to start (saved as `rolling_back` next, then
    /// [`Host::rollback`]): count it in the total, and, unless a person
    /// asked for it, in the run of automatic rollbacks, pausing the
    /// executor at [`MAX_CONSECUTIVE_AUTO_ROLLBACKS`]. The rollback itself
    /// always goes ahead.
    fn note_rollback_start(&mut self, manual: bool) {
        let now = self.now();
        note_time(&mut self.rollbacks_started, &now);
        if manual {
            return;
        }
        self.auto_rollback_streak = self.auto_rollback_streak.saturating_add(1);
        if self.auto_rollback_streak >= MAX_CONSECUTIVE_AUTO_ROLLBACKS {
            self.paused = true;
            self.pause_reason = Some(PauseReason::ConsecutiveAutoRollbacks);
        }
    }

    /// V2: everything that must still hold just before running. Returns the
    /// fresh resolution.
    fn check_before_run(&mut self, e: &Entry) -> Result<Option<Resolution>, (State, &'static str)> {
        let invalid = |c| (State::Invalid, c);
        // First, whatever `paused` says: nothing starts while the host
        // holds ([`Executor::holds`]). `run_next` does not get here then;
        // this is the last line.
        if !self.holds().is_empty() {
            return Err(invalid(HOST_BLOCKED));
        }
        // A procedure that would be a hand-off never reaches the path that
        // applies (the lists are apart, and the restore refuses a state
        // that breaks it); should one, it changes nothing (fails closed).
        if e.proc.steps.iter().any(|s| matches!(s, Step::LevelB(_)))
            || self.hand_offs.iter().any(|h| h.plan_id == e.proc.plan_id)
        {
            return Err(invalid(ho::HAND_OFF_NOT_APPLICABLE));
        }
        if self.now() >= e.proc.expires_at {
            return Err((State::Expired, "expired"));
        }
        // Applies only on hosts declared PL0 or PL1 (the declaration
        // loaded at start; the file now is read below too).
        if !self.cfg.protection_level.applies() {
            return Err(invalid(PROTECTION_LEVEL_NOT_PREVIEW));
        }
        // Never under a lower level than the one it was accepted and
        // approved under. Every start has checked this already; checked
        // again here from the procedure's own record, so that the answer
        // does not depend on what a start before had the time to save.
        if level_lowered_under(e.protection_level.as_deref(), self.cfg.protection_level) {
            return Err(invalid(PROTECTION_LEVEL_LOWERED));
        }
        // An automatic approval has no signed records: its policy, the
        // executor's state and the level are checked again instead; a
        // failure takes it back (`pending`, for a person), never `invalid`.
        let first = match &e.auto {
            Some(a) => {
                self.auto_before_run(a).map_err(|c| (State::Pending, c))?;
                None
            }
            None => {
                let (first, sig1) = e.stage1.as_ref().ok_or(invalid("not_approved"))?;
                // Signatures again, against the signers configured now:
                // removing a stolen key stops what it approved.
                let sig2 = if first.needs_second_stage() {
                    Some(e.stage2.as_deref().ok_or(invalid("second_stage_missing"))?)
                } else {
                    None
                };
                // The keys are read again here, just before the snapshot.
                let signers = self.current_signers().map_err(|r| invalid(r.code))?;
                check_signatures(&signers, self.cfg.second_signer, first, sig1, sig2)
                    .map_err(|r| invalid(r.code))?;
                // The records name the backend configured when they were
                // issued (stage 2 carries stage 1's, checked with its
                // signature above): another one now, in either direction,
                // refuses. Approving under `snapper` and then switching to
                // `none` must never apply without a restore point.
                if first.restore_backend != self.cfg.restore_backend {
                    return Err(invalid(RESTORE_BACKEND_CHANGED_SINCE_APPROVAL));
                }
                Some(first)
            }
        };
        // The depth decision again: the stage saved at V1 must be the one
        // this host gives now, compared as a whole value.
        if e.stage != self.irreversible_stage().map(|(s, _)| s) {
            return Err(invalid(STAGE_CHANGED));
        }
        // `none` is read and bound into the records, but not applied yet:
        // nothing runs without a restore point in this version.
        match self.cfg.restore_backend {
            RestoreBackend::None => return Err(invalid(BACKEND_NONE_NOT_READY)),
            RestoreBackend::Snapper | RestoreBackend::DiffBackup => {}
        }
        let auditor = e.auditor.as_ref().ok_or(invalid("audit_missing"))?;
        // Nothing starts while dpkg, apt or an automatic upgrade is at
        // work: the package state would change under the snapshot, the
        // checks below and the apply.
        match self.host.package_manager_busy() {
            Ok(false) => {}
            Ok(true) => return Err(invalid(PACKAGE_MANAGER_BUSY)),
            Err(h) => return Err(invalid(h.code)),
        }
        // Nor while dpkg left packages part-way in an earlier run (an apt
        // that crashed, a power loss): the apply would first have to
        // finish or repair them. A person checks with `dpkg --audit`.
        match self.host.dpkg_interrupted() {
            Ok(0) => {}
            Ok(_) => return Err(invalid(DPKG_INTERRUPTED)),
            Err(h) => return Err(invalid(h.code)),
        }
        // The machine is still the one the procedure was made for.
        // One read of the package state for every comparison below.
        let pkgs = self.host.packages().map_err(|h| invalid(h.code))?;
        if pkgs.inventory_hash != e.proc.inventory_hash {
            return Err(invalid("inventory_changed"));
        }
        // The configuration on disk now, read once: it must be the very
        // file loaded at start (a snapshot taken below would otherwise
        // hold a configuration this executor never read), and its allow
        // lists are intersected with the start's below (never to widen).
        let now = match self.config_reread.as_mut() {
            Some(reread) => {
                let disk = reread().map_err(|_| invalid(CONFIG_UNREADABLE_AT_RUN))?;
                // Fails closed: without the start's sha256 the file on
                // disk cannot be shown to be the one loaded at start.
                if self.config_sha256.as_deref() != Some(disk.config_sha256.as_str()) {
                    return Err(invalid(EXECUTOR_CONFIG_STALE));
                }
                if !disk.protection_level.applies() {
                    return Err(invalid(PROTECTION_LEVEL_NOT_PREVIEW));
                }
                if e.auto.is_some()
                    && disk.protection_level != Declaration::Declared(ProtectionLevel::Pl0)
                {
                    return Err((State::Pending, auto::NOT_PL0));
                }
                Some(disk.allow)
            }
            None => None,
        };
        for step in &e.proc.steps {
            if let Step::Package(p) = step {
                // The package allow list, from start and from the file now
                // (both must allow), as for units below.
                if !package_step_allowed(&self.cfg.package_allow, self.cfg.packages_all_security, p)
                    || !now.as_ref().is_none_or(|n| {
                        package_step_allowed(&n.package_allow, n.packages_all_security, p)
                    })
                {
                    return Err(invalid(PACKAGE_NOT_ALLOWED));
                }
                let now = pkgs.version(&p.name).map_err(|h| invalid(h.code))?;
                if now != Some(p.from.as_str()) {
                    return Err(invalid(INSTALLED_VERSION_CHANGED));
                }
            }
            // The allow lists again, from start and from the file now
            // (both must allow). Narrowing them after approval already
            // stops above with `executor_config_stale`, since the file
            // differs from the one loaded at start; this second look is
            // kept so that the lists are never widened even if that check
            // changes. The target must also still be
            // writable by the executor itself ([`FILE_STEP_NEEDS_HELPER`]):
            // what allowed it at V1 (a test drop-in, say) may be gone.
            if let Step::File(f) = step {
                // Outside the snapshot now, or no longer writable by the
                // executor: V2 refuses as before (a procedure to apply
                // never becomes a hand-off). Its file's attributes are
                // checked when it is written.
                match self
                    .check_file_target(&f.path)
                    .map_err(|r| invalid(r.code))?
                    .0
                {
                    FileTarget::Writable => {}
                    FileTarget::OutsideSnapshot => return Err(invalid("outside_snapshot")),
                    FileTarget::NeedsHelper => return Err(invalid(FILE_STEP_NEEDS_HELPER)),
                }
                if !now
                    .as_ref()
                    .is_none_or(|n| allowed_file_target(&n.file_allow, &f.path))
                {
                    return Err(invalid("path_not_allowed"));
                }
            }
            if let Step::Unit(u) = step {
                // Fails closed: refused here even if V1 let it through.
                if stops_protected_unit(u) {
                    self.protected_stop = Some(u.name.clone());
                    return Err(invalid(STOP_OF_PROTECTED_UNIT));
                }
                if !self.cfg.unit_allow.contains(&u.name)
                    || !now.as_ref().is_none_or(|n| n.unit_allow.contains(&u.name))
                {
                    return Err(invalid("unit_not_allowed"));
                }
            }
            if let Step::Check(c) = step {
                let still = match (c.kind, &c.profile, &now) {
                    (CheckKind::ConfigTest, Some(p), Some(n)) => n.healthcheck_allow.contains(p),
                    _ => true,
                };
                if !self.healthcheck_allowed(c) || !still {
                    return Err(invalid("healthcheck_profile_not_allowed"));
                }
            }
        }
        // The same packages would change as were shown and signed.
        let resolution = self
            .resolve_with(&e.proc, Some(&pkgs))
            .map_err(|r| invalid(r.code))?;
        let txn = resolution
            .as_ref()
            .map(txn_hash)
            .transpose()
            .map_err(|r| invalid(r.code))?;
        if let Some(res) = &resolution {
            if res.changes.iter().any(|c| pkgs.held.contains(&c.name)) {
                return Err(invalid("held_package_in_transaction"));
            }
        }
        // The facts measured now, before the record is compared, so that
        // a refused custom package gets its own code.
        self.custom_refusal(resolution.as_ref()).map_err(invalid)?;
        // The signed record still matches the procedure, with marks
        // recomputed here rather than taken from the record. An automatic
        // approval has its shape, transaction and gate checked again.
        match (first, &e.auto) {
            (Some(first), _) => {
                let marks = Marks::audited(&e.proc, auditor, resolution.as_ref());
                // diff-backup: what the copy would hold, measured again,
                // and the fixed sentence of now, as the person was shown.
                let cover = self.diff_cover(resolution.as_ref()).map_err(invalid)?;
                if first.diff_backup != cover {
                    return Err(invalid(diff::DIFF_COVER_CHANGED));
                }
                record::check_stage1_restore(
                    first,
                    &e.proc,
                    txn.as_deref(),
                    &marks.second_stage(),
                    audit_seen(auditor),
                    self.cfg.restore_backend,
                    cover.as_ref(),
                    None,
                )
                .map_err(|_| invalid("approval_does_not_match"))?;
            }
            (None, Some(a)) => {
                self.auto_before_run_transaction(e, a, resolution.as_ref(), &pkgs)
                    .map_err(|c| (State::Pending, c))?;
            }
            (None, None) => return Err(invalid("not_approved")),
        }
        // Gate 1 again, last, just before step 0, on the whole resolution:
        // the boot configuration may have changed since V1, and so may
        // the packages pulled in. Nothing has changed yet.
        self.boot_gate(&e.proc, resolution.as_ref())
            .map_err(|r| invalid(r.code))?;
        Ok(resolution)
    }

    /// Run the next approved procedure, if any, not paused and the host
    /// does not hold ([`Executor::holds`]); or, while a procedure is
    /// `verifying`, its second health check once due (and nothing else),
    /// paused or not: the pause stops new runs only.
    pub fn run_next(&mut self) -> Option<Outcome> {
        // Times noted while the clock ran ahead age out from now on.
        self.settle_future_times();
        if self.paused {
            // Paused, the count limits are still counted and still held
            // (see "The count limits" in the crate documentation): an
            // approved procedure the limits would hold is saved as held,
            // which writes `budget_exceeded`, whatever the pause says.
            self.hold_for_limits();
        }
        // No other procedure starts while one waits for its second check,
        // which runs when due also while paused (a run already started).
        if let Some(idx) = self.verifying() {
            if !self.second_check_due(idx) {
                return None;
            }
            return self.second_check(idx);
        }
        if self.paused {
            return None;
        }
        // Nothing starts while the host holds, whatever `paused` says
        // ("The host hold"): a resume must not start the next procedure on
        // a root the next boot discards, or on a machine whose rollback
        // landing is unknown. An approved procedure waits, still approved.
        if !self.holds().is_empty() {
            return None;
        }
        // An approved procedure waits (still approved) while the state lies
        // where a rollback would rewind it.
        if self.blocked().is_some() {
            return None;
        }
        // A count limit reached: an approved procedure waits, still
        // approved, until the window reopens. Rollbacks are never held.
        if self.hold_for_limits() {
            return None;
        }
        // Something to run: measure again first, and check that the polkit
        // rules match the configuration (an approved procedure waits,
        // still approved, until they do).
        if self.plans.iter().any(|e| e.state == State::Approved)
            && (self.recheck_placement().is_some() || self.recheck_rules().is_some())
        {
            return None;
        }
        let idx = self
            .plans
            .iter()
            .enumerate()
            .filter(|(_, e)| e.state == State::Approved)
            .min_by_key(|(_, e)| e.approved_seq)
            .map(|(i, _)| i)?;
        let entry = self.plans.get(idx)?.clone();
        self.boot_refusal = None;
        self.protected_stop = None;
        let outcome = match self.check_before_run(&entry) {
            // Only an automatic approval is taken back to `pending`.
            Err((State::Pending, reason)) => {
                self.auto_withdraw(idx, reason);
                (State::Pending, None)
            }
            Err((state, reason)) => {
                // Gate 1's refusal is saved with the procedure.
                let saved = self
                    .boot_refusal
                    .as_ref()
                    .filter(|r| r.code == reason)
                    .map(saved_boot_refusal);
                if let (Some(s), Some(e)) = (saved, self.plans.get_mut(idx)) {
                    e.boot_refusal = Some(s);
                }
                (state, Some(reason))
            }
            Ok(resolution) => {
                self.set_state(idx, State::Running, None);
                // Counted when it enters `running`, saved with it.
                let now = self.now();
                note_time(&mut self.applies_started, &now);
                self.seq += 1;
                let seq = self.seq;
                if let Some(e) = self.plans.get_mut(idx) {
                    e.applied_seq = Some(seq);
                }
                if self.persist().is_err() {
                    // Not durably marked as running: do not start.
                    (State::Invalid, Some("persist_failed"))
                } else {
                    self.apply_steps(idx, &entry.proc, resolution.as_ref())
                }
            }
        };
        self.set_state(idx, outcome.0, outcome.1);
        if let Some(e) = self.plans.get_mut(idx) {
            e.step = None;
        }
        // If this fails the in-memory state is still right; the next change
        // tries again, and a crash before then is handled by restore().
        let _ = self.persist();
        Some(Outcome {
            plan_id: entry.proc.plan_id,
            state: outcome.0,
            reason: outcome.1,
        })
    }

    /// Whether the procedure at `e` waits for the auditor's result and is
    /// not yet marked overdue.
    fn awaits_auditor(e: &Entry) -> bool {
        e.state == State::Pending && e.auditor.is_none() && e.audit_overdue_at.is_none()
    }

    /// Seconds a procedure accepted at `since` has left before it is
    /// overdue for the auditor's result at `now` (0 when overdue). A time
    /// that cannot be read counts as overdue: a person hears of it rather
    /// than never. A clock that reads earlier than `since` waits.
    fn audit_left(since: Option<&str>, now: &str) -> u64 {
        let t = pezate_ipc::utc::parse;
        match (since.and_then(t), t(now)) {
            (Some(since), Some(now)) => {
                let limit = i64::try_from(AUDIT_OVERDUE_SECS).unwrap_or(i64::MAX);
                let left = since.saturating_add(limit).saturating_sub(now);
                u64::try_from(left).unwrap_or(0)
            }
            _ => 0,
        }
    }

    /// Seconds until the next procedure waiting for the auditor's result
    /// becomes overdue (0 when one is), or `None` when none waits that is
    /// not already marked. The daemon waits at most this long before
    /// calling [`Executor::note_audit_overdue`] again.
    pub fn audit_overdue_wait(&self) -> Option<u64> {
        let now = self.now();
        self.plans
            .iter()
            .filter(|e| Self::awaits_auditor(e))
            .map(|e| Self::audit_left(e.pending_since.as_deref(), &now))
            .min()
    }

    /// Mark every procedure that has waited in `pending` for the auditor's
    /// result for [`AUDIT_OVERDUE_SECS`] or longer, once each, and save.
    /// Returns how many were marked now. The procedures stay `pending`:
    /// nothing is approved or refused for it.
    pub fn note_audit_overdue(&mut self) -> Result<usize, Refused> {
        let now = self.now();
        let mut marked = 0;
        for e in self.plans.iter_mut().filter(|e| Self::awaits_auditor(e)) {
            if Self::audit_left(e.pending_since.as_deref(), &now) == 0 {
                e.audit_overdue_at = Some(now.clone());
                marked += 1;
            }
        }
        if marked > 0 {
            self.persist()?;
        }
        Ok(marked)
    }

    /// The procedures in `pending` marked overdue for the auditor's result
    /// that still have none.
    pub fn audit_overdue_count(&self) -> usize {
        self.plans
            .iter()
            .filter(|e| {
                e.state == State::Pending && e.auditor.is_none() && e.audit_overdue_at.is_some()
            })
            .count()
    }

    /// [`Host::boot_inventory`] on a host where a snapshot is the restore
    /// point (where `/boot` may be outside it); `None` elsewhere, and when
    /// it could not be taken or is not a well-formed summary.
    fn boot_look(&self) -> Option<String> {
        self.boot_look_or_why()
            .and_then(Result::ok)
            .map(|look| look.summary)
    }

    /// [`Executor::boot_look`], with why it could not be taken: `None`
    /// where it does not apply, `Err` with a fixed code when it failed.
    fn boot_look_or_why(&self) -> Option<Result<BootInventory, &'static str>> {
        if !self.boot_host_shape_applies() {
            return None;
        }
        Some(match self.host.boot_inventory() {
            Ok(look) if pezate_plan_model::is_sha256(&look.summary) => Ok(look),
            Ok(_) => Err(BOOT_WATCH_MALFORMED),
            Err(e) => Err(e.code),
        })
    }

    /// Step 0's look at the boot files, right after the snapshot.
    fn note_boot_inventory(&mut self, idx: usize) {
        let look = self.boot_look();
        if let Some(e) = self.plans.get_mut(idx) {
            e.boot_inventory = look;
        }
    }

    /// The look at the end of the steps, compared with step 0's. Once per
    /// run; nothing when step 0's look is missing, and no change is
    /// claimed when this one cannot be taken (nothing is told that was
    /// not measured): why is kept instead, as a fixed code
    /// ([`Entry::boot_inventory_after_unavailable`]).
    fn note_boot_inventory_after(&mut self, idx: usize) {
        let taken = self.plans.get(idx).is_some_and(|e| {
            e.boot_inventory.is_some()
                && e.boot_inventory_after.is_none()
                && e.boot_inventory_after_unavailable.is_none()
        });
        if !taken {
            return;
        }
        let (look, no_look) = match self.boot_look_or_why() {
            Some(Ok(look)) => (Some(look), None),
            Some(Err(why)) => (None, Some(boot_look_failure(why))),
            // Step 0's look was taken on a host where it applies; should
            // that no longer be so, it is still not measured.
            None => (None, Some(BOOT_INVENTORY_NOT_TAKEN)),
        };
        let partial = look.as_ref().is_some_and(|l| l.partial);
        let look = look.map(|l| l.summary);
        if let Some(e) = self.plans.get_mut(idx) {
            e.boot_inventory_changed = look.is_some() && look != e.boot_inventory;
            e.boot_inventory_after = look;
            e.boot_inventory_after_partial = partial;
            e.boot_inventory_after_unavailable = no_look.map(str::to_string);
        }
    }

    /// The procedures `awaiting_reboot` that the watch looks after: their
    /// switch's look was taken, no change was found yet, and the machine
    /// has not rebooted since (the start after the reboot checks the
    /// landing instead).
    fn boot_watched(&self) -> Vec<usize> {
        let Ok(boot) = self.host.boot_id() else {
            return Vec::new();
        };
        self.boot_watch_candidates()
            .filter(|(_, e)| e.rollback_boot.as_deref() == Some(boot.as_str()))
            .map(|(i, _)| i)
            .collect()
    }

    /// The procedures [`Executor::boot_watched`] chooses from, before the
    /// boot id is compared.
    fn boot_watch_candidates(&self) -> impl Iterator<Item = (usize, &Entry)> {
        self.plans.iter().enumerate().filter(|(_, e)| {
            e.state == State::AwaitingReboot
                && e.boot_inventory_at_switch.is_some()
                && e.boot_inventory_at_switch_unavailable.is_none()
                && !e.boot_changed_while_awaiting_reboot
        })
    }

    /// Whether a procedure is `awaiting_reboot` without the look right
    /// after its switch ([`Entry::boot_inventory_at_switch_unavailable`]),
    /// and the machine has not rebooted since: when either boot id is
    /// unknown, that is taken as not rebooted (the warning stays).
    fn awaiting_reboot_unwatched(&self) -> bool {
        let boot = self.host.boot_id().ok();
        self.plans.iter().any(|e| {
            e.state == State::AwaitingReboot
                && e.boot_inventory_at_switch_unavailable.is_some()
                && (boot.is_none() || e.rollback_boot.is_none() || e.rollback_boot == boot)
        })
    }

    /// Whether a look the executor relies on holds a mark for a part of
    /// `/boot` it could not look at ([`BootInventory::partial`]), for
    /// [`pezate_ipc::warning::BOOT_WATCH_PARTIAL`]: the look at the end of
    /// the steps of a procedure `running`, `verifying` or `rolling_back`
    /// (where [`pezate_ipc::warning::BOOT_INVENTORY_CHANGED`] is told from
    /// it), and the look right after the switch of a procedure
    /// `awaiting_reboot` in the boot of its switch (when either boot id is
    /// unknown, that is taken as not rebooted), until a later look found
    /// `/boot` changed: then that change is told instead.
    fn boot_look_partial(&self) -> bool {
        let boot = self.host.boot_id().ok();
        self.plans.iter().any(|e| {
            let applying = e.boot_inventory_after_partial
                && matches!(
                    e.state,
                    State::Running | State::Verifying | State::RollingBack
                );
            let waiting = e.state == State::AwaitingReboot
                && e.boot_inventory_at_switch_partial
                && !e.boot_changed_while_awaiting_reboot
                && (boot.is_none() || e.rollback_boot.is_none() || e.rollback_boot == boot);
            applying || waiting
        })
    }

    /// Record whether the watch could look ([`Executor::watch_boot`]):
    /// `None` when it could, else why. A change between looking and not
    /// is kept for [`Executor::take_boot_watch_change`]; another reason
    /// while it still cannot look is not a change.
    fn set_boot_watch_unavailable(&mut self, why: Option<&'static str>) {
        if why.is_some() != self.boot_watch_unavailable.is_some() {
            self.boot_watch_change = Some(BootWatchChange {
                unavailable: why.is_some(),
                code: why,
            });
        }
        self.boot_watch_unavailable = why;
    }

    /// The last change of the watch between looking and not, once.
    pub fn take_boot_watch_change(&mut self) -> Option<BootWatchChange> {
        self.boot_watch_change.take()
    }

    /// Seconds until [`Executor::watch_boot`] looks again (0 when due), or
    /// `None` when no procedure is watched. Every [`BOOT_WATCH_SECS`]; a
    /// clock that reads earlier than the last look, or cannot be read,
    /// makes it due. While the boot id cannot be read, a procedure that
    /// would be watched keeps it due every [`BOOT_WATCH_SECS`], so that
    /// [`pezate_ipc::warning::BOOT_WATCH_UNAVAILABLE`] is told.
    pub fn boot_watch_wait(&self) -> Option<u64> {
        let watched = match self.host.boot_id() {
            Ok(_) => !self.boot_watched().is_empty(),
            Err(_) => self.boot_watch_candidates().next().is_some(),
        };
        if !watched {
            return None;
        }
        let t = pezate_ipc::utc::parse;
        let last = self.boot_watched_at.as_deref().and_then(t);
        match (last, t(&self.now())) {
            (Some(last), Some(now)) if now >= last => {
                let limit = i64::try_from(BOOT_WATCH_SECS).unwrap_or(i64::MAX);
                let left = last.saturating_add(limit).saturating_sub(now);
                Some(u64::try_from(left).unwrap_or(0))
            }
            _ => Some(0),
        }
    }

    /// While a procedure is `awaiting_reboot`: when due
    /// ([`Executor::boot_watch_wait`]), look at the boot files again and
    /// compare with the look right after its switch. A change is saved
    /// once with the procedure (its state stays `awaiting_reboot`; nothing
    /// is cancelled by itself) and given as
    /// [`pezate_ipc::warning::BOOT_CHANGED_WHILE_AWAITING_REBOOT`] until
    /// the reboot. A look that cannot be taken (past its bounds,
    /// unreadable, changing between two reads, or the boot id unreadable)
    /// marks nothing, and gives
    /// [`pezate_ipc::warning::BOOT_WATCH_UNAVAILABLE`] until a look is
    /// taken again. Returns how many procedures were marked now.
    ///
    /// Only `/boot` is watched in practice: the look also lists the
    /// module directories, but the executor's unit hides them
    /// (`ProtectKernelModules=yes`), so a package that changes only
    /// kernel modules is not seen here.
    pub fn watch_boot(&mut self) -> Result<usize, Refused> {
        if self.boot_watch_wait() != Some(0) {
            return Ok(0);
        }
        self.boot_watched_at = Some(self.now());
        if self.host.boot_id().is_err() {
            self.set_boot_watch_unavailable(Some(BOOT_WATCH_NO_BOOT_ID));
            return Ok(0);
        }
        // The same summary holds the same marks: a look equal to the
        // switch's is as partial as it ([`Entry::boot_inventory_at_switch_partial`]),
        // and one with a mark gone or added differs from it.
        let look = match self.boot_look_or_why() {
            Some(Ok(look)) => look.summary,
            Some(Err(why)) => {
                self.set_boot_watch_unavailable(Some(why));
                return Ok(0);
            }
            None => {
                self.set_boot_watch_unavailable(None);
                return Ok(0);
            }
        };
        self.set_boot_watch_unavailable(None);
        let mut marked = 0;
        for idx in self.boot_watched() {
            if let Some(e) = self.plans.get_mut(idx) {
                if e.boot_inventory_at_switch.as_ref() != Some(&look) {
                    e.boot_changed_while_awaiting_reboot = true;
                    e.boot_inventory_watched = Some(look.clone());
                    marked += 1;
                }
            }
        }
        if marked > 0 {
            self.persist()?;
        }
        Ok(marked)
    }

    /// The procedure waiting for its second health check, if any.
    fn verifying(&self) -> Option<usize> {
        self.plans.iter().position(|e| e.state == State::Verifying)
    }

    /// Seconds until the second health check of the `verifying` procedure
    /// is due (0 when due), or `None` when there is none (also while
    /// paused: the pause does not hold it). The daemon waits at most this
    /// long before calling [`Executor::run_next`] again.
    pub fn second_check_wait(&self) -> Option<u64> {
        let idx = self.verifying()?;
        if self.second_check_due(idx) {
            return Some(0);
        }
        let v = self.plans.get(idx)?.verify.as_ref()?;
        let left = pezate_ipc::utc::parse(&v.due)? - pezate_ipc::utc::parse(&self.now())?;
        Some(u64::try_from(left).unwrap_or(0))
    }

    /// Whether the second check of the procedure at `idx` is due: the clock
    /// reached the deadline, or reads earlier than when the wait began, or
    /// a time cannot be read, or the wait was never recorded.
    fn second_check_due(&self, idx: usize) -> bool {
        let Some(v) = self.plans.get(idx).and_then(|e| e.verify.as_ref()) else {
            return true;
        };
        let t = pezate_ipc::utc::parse;
        match (t(&self.now()), t(&v.due), t(&v.since)) {
            (Some(now), Some(due), Some(since)) => now >= due || now < since,
            _ => true,
        }
    }

    /// The wait for the second check, starting now.
    fn verify_from_now(&self) -> Verify {
        let since = self.now();
        let after = i64::try_from(self.cfg.second_check_after).unwrap_or(i64::MAX);
        // An unreadable clock: due at once rather than never.
        let due = match pezate_ipc::utc::parse(&since) {
            Some(n) => pezate_ipc::utc::format(n.saturating_add(after)),
            None => since.clone(),
        };
        Verify {
            since,
            due,
            boot: self.host.boot_id().ok(),
            rebooted: false,
            started: false,
            check_code: None,
            anchor: None,
            restarts: None,
        }
    }

    /// Run the `check` steps of the `verifying` procedure at `idx` again.
    /// A pass makes it `done`; a failure rolls back exactly as a failed
    /// step does (or leaves it for a person in manual mode).
    fn second_check(&mut self, idx: usize) -> Option<Outcome> {
        let entry = self.plans.get(idx)?.clone();
        if let Some(v) = self.plans.get_mut(idx).and_then(|e| e.verify.as_mut()) {
            v.started = true;
        }
        let mut result = match self.persist() {
            // Not durably marked as started: treated as a failed step is.
            Err(_) => Err(HostError {
                code: "persist_failed",
            }),
            Ok(()) => Ok(()),
        };
        let mut changed = false;
        if result.is_ok() {
            // The default checks first, then the procedure's own.
            result = match self.second_gate(idx) {
                Err(Gate::Changed) => {
                    changed = true;
                    Ok(())
                }
                Err(Gate::Failed(e)) => Err(e),
                Ok(()) => entry
                    .proc
                    .steps
                    .iter()
                    .filter_map(|s| match s {
                        Step::Check(c) => Some(c),
                        _ => None,
                    })
                    .try_for_each(|c| self.own_check(idx, c)),
            };
        }
        let outcome = match result {
            Ok(()) if changed => {
                if let Some(v) = self.plans.get_mut(idx).and_then(|e| e.verify.as_mut()) {
                    v.check_code = Some(CHECK_DEFINITIONS_CHANGED.to_string());
                }
                self.set_state(idx, State::Running, None);
                self.definitions_changed()
            }
            Ok(()) => {
                // A procedure `done` ends a run of automatic rollbacks.
                self.auto_rollback_streak = 0;
                (State::Done, None)
            }
            Err(err) => {
                let why = if CHECK_VERDICTS.contains(&err.code) {
                    SECOND_CHECK_FAILED
                } else {
                    SECOND_CHECK_NOT_RUN
                };
                if let Some(v) = self.plans.get_mut(idx).and_then(|e| e.verify.as_mut()) {
                    v.check_code = Some(err.code.to_string());
                }
                // The rollback path acts on the running procedure; the
                // switch is in memory only, the next save shows
                // `rolling_back` (or the end state) directly.
                self.set_state(idx, State::Running, None);
                self.roll_back(entry.snapshot.as_deref(), why)
            }
        };
        self.set_state(idx, outcome.0, outcome.1);
        let _ = self.persist();
        Some(Outcome {
            plan_id: entry.proc.plan_id,
            state: outcome.0,
            reason: outcome.1,
        })
    }

    fn set_state(&mut self, idx: usize, state: State, reason: Option<&'static str>) {
        if let Some(e) = self.plans.get_mut(idx) {
            e.state = state;
            e.reason = reason.map(str::to_string);
        }
    }

    fn save_bytes(&self) -> Result<Vec<u8>, Refused> {
        let saved = Saved {
            v: STATE_VERSION,
            plans: self.plans.clone(),
            hand_offs: self.hand_offs.clone(),
            used_ids: self.used_ids.clone(),
            seq: self.seq,
            paused: self.paused,
            manual_rollbacks: self.manual_rollbacks.clone(),
            planner_chain: self.planner_chain.clone(),
            restore_backend: Some(self.stored_backend),
            unlogged_backend_changes: self.backend_changes.clone(),
            applies_started: self.applies_started.clone(),
            rollbacks_started: self.rollbacks_started.clone(),
            superseded_times: self.superseded_times.clone(),
            auto_rollback_streak: self.auto_rollback_streak,
            pause_reason: self.pause_reason,
            limit_hold: self.limit_hold.clone(),
            pruned_applied: self.pruned_applied,
            paused_by_uid: self.paused_by_uid,
            paused_at: self.paused_at.clone(),
            config_baseline: self.config_baseline.clone(),
        };
        serde_json::to_vec(&saved).map_err(|_| no("serialize"))
    }

    fn persist(&mut self) -> Result<(), Refused> {
        self.note_ended();
        self.note_pause_time();
        let bytes = self.save_bytes()?;
        self.host
            .persist(&bytes)
            .map_err(|_| no("persist_failed"))?;
        self.note_saved();
        Ok(())
    }

    /// Start from stored state. A procedure that was running when the
    /// executor stopped is rolled back to its snapshot (never left half
    /// done); if no snapshot was taken yet, nothing had changed. One found
    /// rolling back is not rolled back again: it goes to `needs_attention`
    /// with [`ROLLBACK_INTERRUPTED`] and the executor pauses. One awaiting
    /// a reboot is checked when the machine has rebooted
    /// ([`check_landing`]): `rolled_back` when it is on the recorded
    /// target, `needs_attention` with the check's code otherwise. One
    /// `verifying` stays so with its saved deadline (see the crate
    /// documentation, "The second health check"). A rollback starts only
    /// after `rolling_back` is saved ([`ROLLBACK_NOT_RECORDED`]); when
    /// nothing can be saved the restore fails and the stored state stays
    /// as it was.
    ///
    /// The protection level of the previous start is taken to be the one
    /// of `cfg` (for a caller with no record of it): only the level each
    /// procedure recorded is compared. The daemon, which knows the level
    /// of its previous start from its chained audit log, calls
    /// [`Executor::restore_after_level`].
    pub fn restore(cfg: Config, host: H, bytes: &[u8]) -> Result<Self, Refused> {
        let previous = cfg.protection_level.code();
        Self::restore_after_level(cfg, host, bytes, Some(previous))
    }

    /// [`Executor::restore`], after a start that ran with the protection
    /// level `previous` (a code of [`Declaration::code`]; `None` when no
    /// previous level is known). When the effective level of `cfg` is
    /// lower, when `previous` is not a level, and when it is `None`,
    /// every `approved`, `awaiting_second` and `pending` procedure
    /// becomes `invalid` ([`PROTECTION_LEVEL_LOWERED`]); so does, whatever
    /// `previous` says, each one whose own recorded level is higher than
    /// the level of `cfg` or absent. What was made `invalid` is counted
    /// for [`Executor::take_level_lowered`].
    pub fn restore_after_level(
        cfg: Config,
        host: H,
        bytes: &[u8],
        previous: Option<&str>,
    ) -> Result<Self, Refused> {
        let saved: Saved = serde_json::from_slice(bytes).map_err(|_| no("bad_state"))?;
        if saved.v != STATE_VERSION {
            return Err(no("bad_state_version"));
        }
        // First, before anything reads or rewrites them: every time of the
        // count limits and of the manual rollbacks must be a time.
        check_limit_times(&saved)?;
        check_stages(&saved.plans, &saved.hand_offs)?;
        let mut x = Executor::new(cfg, host)?;
        x.plans = saved.plans;
        x.hand_offs = saved.hand_offs;
        x.used_ids = saved.used_ids;
        x.seq = saved.seq;
        x.paused = saved.paused;
        x.paused_by_uid = saved.paused_by_uid;
        x.paused_at = saved.paused_at;
        x.config_baseline = saved.config_baseline;
        x.manual_rollbacks = saved.manual_rollbacks;
        x.planner_chain = saved.planner_chain;
        x.stored_backend = saved.restore_backend.unwrap_or(RestoreBackend::Snapper);
        x.backend_changes = saved.unlogged_backend_changes;
        // Before anything below may start a rollback: it counts.
        x.applies_started = saved.applies_started;
        x.rollbacks_started = seed_rollbacks_started(saved.rollbacks_started, &x.manual_rollbacks);
        x.superseded_times = saved.superseded_times;
        x.auto_rollback_streak = saved.auto_rollback_streak;
        x.pause_reason = saved.pause_reason;
        // Saved paused without the time: saved before a pause kept its
        // origin (this version stamps every other pause), which cannot be
        // known now.
        x.pause_origin_unknown = saved.paused && x.paused_at.is_none();
        x.limit_hold = saved.limit_hold;
        x.pruned_applied = saved.pruned_applied;
        // Before anything below may end one: only the procedures ended in
        // the stored state may leave at this start.
        x.saved_ended = prune::ended_ids(&x.plans);
        // A reason without the switch (never written so) still pauses.
        if x.pause_reason.is_some() {
            x.paused = true;
        }
        // Times noted while the clock ran ahead (saved below).
        let now_text = x.now();
        settle_times(&mut x.applies_started, &now_text);
        settle_times(&mut x.rollbacks_started, &now_text);
        settle_times(&mut x.manual_rollbacks, &now_text);
        settle_times(&mut x.superseded_times, &now_text);
        let now = x.now();
        for idx in 0..x.plans.len() {
            let Some(e) = x.plans.get_mut(idx) else {
                continue;
            };
            if e.state == State::Pending && e.auditor.is_none() && e.pending_since.is_none() {
                // Saved before the time was recorded: the wait for the
                // auditor counts from this start.
                e.pending_since = Some(now.clone());
            }
            if e.state == State::AwaitingReboot {
                x.check_after_reboot(idx);
                continue;
            }
            if e.state == State::Verifying {
                x.restore_verifying(idx);
                continue;
            }
            if e.state == State::RollingBack {
                // A rollback was started and its end not seen (a crash or
                // a reboot while waiting): never start the helper again,
                // the switch may have happened. A person checks.
                e.failure.get_or_insert_with(|| "interrupted".to_string());
                e.state = State::NeedsAttention;
                e.reason = Some(ROLLBACK_INTERRUPTED.to_string());
                if matches!(e.restore_point, Some(RestorePoint::DiffCopy { .. })) {
                    e.safety_lost = Some(diff::DIFF_RESTORE_INCOMPLETE.to_string());
                }
                x.paused = true;
                continue;
            }
            if e.state != State::Running {
                continue;
            }
            let snap = e.snapshot.clone();
            let (state, reason) = x.roll_back(snap.as_deref(), "interrupted");
            x.set_state(idx, state, reason);
        }
        x.note_restore_backend();
        x.note_protection_level(previous);
        // The stage of a procedure still waiting follows the restore
        // backend of this start; one approved under another backend has
        // just become `invalid` and keeps the stage it had.
        let stage = x.irreversible_stage();
        for e in &mut x.plans {
            if matches!(
                e.state,
                State::Pending | State::AwaitingSecond | State::Approved
            ) {
                e.stage = stage.map(|(s, _)| s);
                e.stage_reasons = stage.map_or_else(Vec::new, |(_, r)| own_codes(r));
            }
        }
        x.note_boot_for_none();
        x.prune_ended();
        x.persist()?;
        Ok(x)
    }

    /// At start on a `none` host, after [`Executor::note_restore_backend`]:
    /// an `approved` or `awaiting_second` procedure whose stage 1 was
    /// approved during another boot than the current one (or when either
    /// boot id is unknown) becomes `invalid` ([`APPROVED_BEFORE_RESTART`]),
    /// and a stage-1 record a `pending` procedure kept from another boot
    /// is dropped. Nothing is done on a `snapper` host, where a rollback
    /// is pezate's own and its record survives it. Saved by the caller.
    fn note_boot_for_none(&mut self) {
        match self.cfg.restore_backend {
            RestoreBackend::None => {}
            RestoreBackend::Snapper | RestoreBackend::DiffBackup => return,
        }
        let now = self.host.boot_id().ok();
        let same = |b: &Option<String>| b.is_some() && *b == now;
        for e in &mut self.plans {
            if matches!(e.state, State::Approved | State::AwaitingSecond) && !same(&e.approved_boot)
            {
                e.state = State::Invalid;
                e.reason = Some(APPROVED_BEFORE_RESTART.to_string());
            }
            if e.issued.is_some() && !same(&e.issued_boot) {
                e.issued = None;
                e.issued_at = None;
                e.issued_boot = None;
            }
        }
    }

    /// At start, after the restore: when the configured restore backend
    /// differs from the one the state records, every `approved` or
    /// `awaiting_second` procedure whose stage-1 record names another
    /// backend becomes `invalid`
    /// ([`RESTORE_BACKEND_CHANGED_SINCE_APPROVAL`]), and every record kept
    /// for signing (the stage-1 record of a `pending` procedure, a manual
    /// rollback record) is dropped, so that no signature over a record
    /// issued under the old backend is accepted; the next `show` issues a
    /// new one. The change is kept for
    /// [`Executor::restore_backend_change`]. Running and later
    /// states are not touched. Saved by the caller.
    fn note_restore_backend(&mut self) {
        let to = self.cfg.restore_backend;
        let from = self.stored_backend;
        if from == to {
            return;
        }
        let mut change = RestoreBackendChange {
            from,
            to,
            invalidated: Vec::new(),
            invalidated_count: 0,
            dropped: Vec::new(),
            dropped_count: 0,
        };
        for e in &mut self.plans {
            let waiting = matches!(e.state, State::Approved | State::AwaitingSecond);
            let other = e
                .stage1
                .as_ref()
                .is_none_or(|(r, _)| r.restore_backend != to);
            if waiting && other {
                e.state = State::Invalid;
                e.reason = Some(RESTORE_BACKEND_CHANGED_SINCE_APPROVAL.to_string());
                change.invalidated_count += 1;
                if change.invalidated.len() < MAX_CHANGE_LISTED {
                    change.invalidated.push(e.plan_hash.clone());
                }
            }
            if e.issued.is_some() || e.issued_rollback.is_some() || e.issued_keep.is_some() {
                e.issued = None;
                e.issued_at = None;
                e.issued_rollback = None;
                e.issued_rollback_at = None;
                e.issued_keep = None;
                e.issued_keep_at = None;
                e.keep_first = None;
                change.dropped_count += 1;
                if change.dropped.len() < MAX_CHANGE_LISTED {
                    change.dropped.push(e.plan_hash.clone());
                }
            }
        }
        self.stored_backend = to;
        // Saved with the state written by the restore, before the daemon
        // logs it: a failed log write is found again at the next start.
        self.backend_changes.push(change);
    }

    /// At start, after [`Executor::note_restore_backend`]: every
    /// `approved`, `awaiting_second` and `pending` procedure becomes
    /// `invalid` ([`PROTECTION_LEVEL_LOWERED`]), and a stage-1 record kept
    /// for signing is dropped with it, when
    ///
    /// - the effective protection level loaded is lower than `previous`,
    ///   the level of the previous start ([`protection_level_lowered`]),
    ///   or `previous` is not a level;
    /// - `previous` is `None` (no start is known to have run before, or
    ///   its level cannot be told): what waits was accepted under a level
    ///   nobody can vouch for;
    /// - or, one by one, the level the procedure recorded when it was
    ///   accepted is higher than the one loaded, or it recorded none.
    ///
    /// The last rule reads only the procedure and the configuration, so
    /// it gives the same answer at every start, whatever an earlier start
    /// saved or logged before it stopped; V2 applies it again before the
    /// snapshot. The same level and a higher one change nothing. Running
    /// and later states are not touched. Saved by the caller. The counts
    /// are kept for [`Executor::take_level_lowered`].
    ///
    /// `previous` and the recorded levels are used only to close: a
    /// damaged or forged value can make more procedures `invalid`, and
    /// whatever it says no check of an approval or of a run is skipped
    /// or loosened.
    fn note_protection_level(&mut self, previous: Option<&str>) {
        let now = self.cfg.protection_level;
        let host_lowered = previous.is_none_or(|p| protection_level_lowered(p, now.code()));
        let mut found = LevelLowered {
            before: previous
                .and_then(Declaration::from_code)
                .map_or(LEVEL_UNKNOWN, Declaration::code),
            after: now.code(),
            approved: 0,
            awaiting_second: 0,
            pending: 0,
            no_record: 0,
            higher_record: 0,
        };
        for e in &mut self.plans {
            let recorded = e.protection_level.as_deref();
            let own_lowered = level_lowered_under(recorded, now);
            if !host_lowered && !own_lowered {
                continue;
            }
            match e.state {
                State::Approved => found.approved += 1,
                State::AwaitingSecond => found.awaiting_second += 1,
                State::Pending => found.pending += 1,
                _ => continue,
            }
            if recorded.and_then(Declaration::from_code).is_none() {
                found.no_record += 1;
            } else if own_lowered {
                found.higher_record += 1;
            }
            e.state = State::Invalid;
            e.reason = Some(PROTECTION_LEVEL_LOWERED.to_string());
            e.issued = None;
            e.issued_at = None;
            e.issued_boot = None;
        }
        if found.approved + found.awaiting_second + found.pending > 0 {
            self.level_lowered = Some(found);
        }
    }

    /// What this start made `invalid` for a lowered protection level
    /// ([`PROTECTION_LEVEL_LOWERED`]), once: the daemon writes the counts
    /// in `protection_level_changed`. `None` when nothing was.
    pub fn take_level_lowered(&mut self) -> Option<LevelLowered> {
        self.level_lowered.take()
    }

    /// The oldest restore backend change found at a start (this one or an
    /// earlier one whose log write failed) and not yet logged: the daemon
    /// logs it (`restore_backend_changed`), writes a critical journal
    /// line, then calls [`Executor::restore_backend_change_logged`].
    pub fn restore_backend_change(&self) -> Option<&RestoreBackendChange> {
        self.backend_changes.first()
    }

    /// The oldest change of [`Executor::restore_backend_change`] was
    /// logged: forget it and save. A failed save keeps it, so it is logged
    /// again at the next start (at least once, never lost).
    pub fn restore_backend_change_logged(&mut self) -> Result<(), Refused> {
        if self.backend_changes.is_empty() {
            return Ok(());
        }
        let done = self.backend_changes.remove(0);
        if let Err(r) = self.persist() {
            self.backend_changes.insert(0, done);
            return Err(r);
        }
        Ok(())
    }

    /// The protective settings the daemon recorded at an earlier start
    /// (setting name to fixed word), as the saved state holds them; `None`
    /// before the first record. The daemon compares them with the
    /// configuration it loaded, logs what changed, then records the new
    /// ones ([`Executor::set_config_baseline`]). The values are read from
    /// the state file and are not trusted for anything else: whatever
    /// they say, no check is skipped or loosened.
    pub fn config_baseline(&self) -> Option<&BTreeMap<String, String>> {
        self.config_baseline.as_ref()
    }

    /// Record `b` as the protective settings in force, and save. A failed
    /// save keeps the previous record, so a change logged before is logged
    /// again at the next start (at least once, never lost).
    pub fn set_config_baseline(&mut self, b: BTreeMap<String, String>) -> Result<(), Refused> {
        if self.config_baseline.as_ref() == Some(&b) {
            return Ok(());
        }
        let old = self.config_baseline.replace(b);
        if let Err(r) = self.persist() {
            self.config_baseline = old;
            return Err(r);
        }
        Ok(())
    }

    /// The protection level declared in the configuration loaded at
    /// start ([`Config::protection_level`]).
    pub fn protection_level(&self) -> Declaration {
        self.cfg.protection_level
    }

    /// How many approvers' keys are in force: as loaded at start, then as
    /// last read again before a signature was verified (0 after a read that
    /// failed, which keeps nothing). 0 means every signature is refused.
    pub fn signer_count(&self) -> usize {
        self.cfg.signers.len()
    }

    /// The restore backend configured.
    pub fn restore_backend(&self) -> RestoreBackend {
        self.cfg.restore_backend
    }

    /// The procedures that hold a diff copy ([`RestorePoint::DiffCopy`]),
    /// oldest first, for `status` and `show`: when it was copied, whether
    /// it is marked ([`diff::RESTORE_SAFETY_LOST`]) and its drift.
    pub fn diff_copies(&self) -> Vec<diff::DiffSeen> {
        self.plans
            .iter()
            .filter_map(|e| match &e.restore_point {
                Some(RestorePoint::DiffCopy { plan_id, at, .. }) => Some(diff::DiffSeen {
                    plan_id: plan_id.clone(),
                    state: e.state,
                    copied_at: at.clone(),
                    safety_lost: e.safety_lost.clone(),
                    drift: e.diff_drift.clone(),
                }),
                _ => None,
            })
            .collect()
    }

    /// A procedure found `verifying` at start stays so, with its saved
    /// deadline (passed: the check runs at the next [`Executor::run_next`]).
    /// A check that had started runs again. Another boot id than the one
    /// saved when the wait began marks the reboot.
    fn restore_verifying(&mut self, idx: usize) {
        let boot = self.host.boot_id().ok();
        let fresh = self.verify_from_now();
        let Some(e) = self.plans.get_mut(idx) else {
            return;
        };
        let v = e.verify.get_or_insert_with(|| Verify {
            // No record of the wait: due at once.
            due: fresh.since.clone(),
            ..fresh
        });
        v.started = false;
        if let (Some(then), Some(now)) = (&v.boot, &boot) {
            if then != now {
                v.rebooted = true;
            }
        }
    }

    /// A procedure awaiting reboot, at start: if the boot id changed, check
    /// that the machine came up on the rollback's target. Kept waiting when
    /// the boot is the same one or the boot id cannot be read.
    fn check_after_reboot(&mut self, idx: usize) {
        let Some(e) = self.plans.get(idx) else {
            return;
        };
        let plan_hash = e.plan_hash.clone();
        let snapshot = e.snapshot.clone();
        let root_before = e.default_subvol_id;
        let target = e.rollback_target.clone();
        let target_id = e.rollback_target_id;
        let recorded = e.rollback_boot.clone();
        let Ok(boot) = self.host.boot_id() else {
            return;
        };
        if recorded.as_deref() == Some(boot.as_str()) {
            return;
        }
        let rec = Recorded {
            snapshot: snapshot.as_deref(),
            root_before,
            target: target.as_deref(),
            target_id,
        };
        // The subvolume mounted as `/` now, measured in the executor's own
        // mountinfo and checked as at step 0; any problem leaves it unknown.
        let root_id = self
            .host
            .root_subvolume()
            .ok()
            .and_then(|r| RootSubvolume::new(r.id(), r.path()))
            .map(|r| r.id());
        // What the audit log holds of the switch, before the landing is
        // decided: the state alone is not bound to it by its contents.
        // A log that changed after the start and a log without the event
        // are both unverified, each with its own detail.
        let logged = self.host.logged_rollback(&plan_hash);
        let logged = logged.as_ref().map(Option::as_ref).map_err(|h| h.code);
        let mut landing_detail = None;
        let verdict = match self.host.snapshot_position() {
            Ok(pos) => check_logged_detail(&rec, logged)
                .map_err(|d| {
                    landing_detail = Some(d);
                    ROLLBACK_UNVERIFIED
                })
                .and_then(|()| check_landing(&rec, root_id, &pos)),
            Err(h) => Err(h.code),
        };
        // Then the running kernel: booted on the target, it must
        // still have its modules in the restored root, or the boot parts
        // changed after the rollback (an update outside pezate).
        let mut release = None;
        let verdict = verdict.and_then(|()| {
            let k = self.host.running_kernel();
            let got = boot::check_kernel(k.as_ref().map_err(|_| ()));
            if got == Err(ROLLBACK_KERNEL_MISMATCH) {
                release = k.ok().map(|k| k.release);
            }
            got
        });
        let Some(e) = self.plans.get_mut(idx) else {
            return;
        };
        e.kernel_release = release;
        e.landing_detail = landing_detail.map(str::to_string);
        match verdict {
            // The reason (the failure that caused the rollback) stays.
            Ok(()) => {
                e.state = State::RolledBack;
                let (down, starting) = self.units_after_rollback(idx);
                if let Some(e) = self.plans.get_mut(idx) {
                    e.units_not_running = down;
                    e.units_starting = starting;
                }
            }
            Err(code) => {
                e.state = State::NeedsAttention;
                e.reason = Some(code.to_string());
                self.paused = true;
            }
        }
    }

    /// After a rollback confirmed at the reboot: the watched and operated
    /// units of the procedure's baseline that are not active now, in two
    /// lists, each sorted and at most [`pezate_ipc::MAX_REPORTED`]: first
    /// those stopped, failed, stopping or whose state cannot be read, then
    /// those still starting ([`UnitState::Starting`]), so that neither is
    /// read as the other. Reads only: the executor never starts a unit
    /// after a rollback (that would change the state it rolled back to); a
    /// person decides.
    fn units_after_rollback(&mut self, idx: usize) -> (Vec<String>, Vec<String>) {
        let Some(b) = self.plans.get(idx).and_then(|e| e.baseline.clone()) else {
            return (Vec::new(), Vec::new());
        };
        let names: BTreeSet<String> = b
            .units
            .into_iter()
            .chain(b.operated.into_iter().map(|o| o.name))
            .collect();
        let mut down = Vec::new();
        let mut starting = Vec::new();
        for name in names {
            let list = match self.host.unit_status(&name).map(|s| s.state) {
                Ok(UnitState::Active) => continue,
                Ok(UnitState::Starting) => &mut starting,
                Ok(UnitState::Stopping | UnitState::Inactive) | Err(_) => &mut down,
            };
            if list.len() < pezate_ipc::MAX_REPORTED {
                list.push(name);
            }
            if down.len() >= pezate_ipc::MAX_REPORTED && starting.len() >= pezate_ipc::MAX_REPORTED
            {
                break;
            }
        }
        (down, starting)
    }

    fn apply_steps(
        &mut self,
        idx: usize,
        proc: &Procedure,
        resolution: Option<&Resolution>,
    ) -> (State, Option<&'static str>) {
        let mut snapshot: Option<String> = None;
        let mut packages_done = false;
        // The first health check's default checks run after the last step
        // that is not a check, before the trailing checks (the snapshot is
        // always step 0, so this is at least 1).
        let defaults_at = proc
            .steps
            .iter()
            .rposition(|s| !matches!(s, Step::Check(_)))
            .map_or(proc.steps.len(), |i| i + 1);
        // Just before the first step: which services run since when, to
        // tell afterwards which ones something else restarted meanwhile.
        // Taken by whichever end the run reaches first.
        let mut unit_times = Some(self.unit_times());
        for (i, step) in proc.steps.iter().enumerate() {
            if i == defaults_at {
                if let Some(out) =
                    self.first_defaults(idx, proc, snapshot.as_deref(), &mut unit_times)
                {
                    return out;
                }
            }
            if let Some(e) = self.plans.get_mut(idx) {
                e.step = Some(i);
                e.snapshot.clone_from(&snapshot);
            }
            if self.persist().is_err() {
                self.note_restarted_outside(idx, proc, unit_times.take());
                return self.roll_back(snapshot.as_deref(), "persist_failed");
            }
            let result = match step {
                // The baseline first: if it cannot be measured, nothing
                // has changed yet.
                // Then the subvolume mounted as `/`, for the root helper:
                // unclear, and the run stops here, before the snapshot.
                // `none`: no restore point. Not reached while V2 refuses
                // `none` (`BACKEND_NONE_NOT_READY`); kept for when it may
                // run. That none was taken is saved before any change; a
                // failed save stops here, nothing changed.
                Step::Snapshot {} => match self.cfg.restore_backend {
                    RestoreBackend::None => {
                        self.measure_baseline(idx, proc, resolution).and_then(|b| {
                            let at = self.now();
                            if let Some(e) = self.plans.get_mut(idx) {
                                e.signers_at_snapshot.clone_from(&self.signers_hash);
                                e.baseline = Some(b);
                                e.restore_point = Some(RestorePoint::NotTaken {
                                    backend: RestoreBackend::None,
                                    at,
                                });
                            }
                            self.persist().map_err(|_| {
                                if let Some(e) = self.plans.get_mut(idx) {
                                    e.restore_point = None;
                                }
                                HostError {
                                    code: "persist_failed",
                                }
                            })
                        })
                    }
                    // `diff-backup`: the root helper copies the previous
                    // packages and their conffiles; its result is saved
                    // as the restore point before any change.
                    RestoreBackend::DiffBackup => {
                        self.measure_baseline(idx, proc, resolution).and_then(|b| {
                            let res = resolution.ok_or(HostError {
                                code: "no_resolution",
                            })?;
                            self.diff_take(idx, proc, res, b)
                        })
                    }
                    RestoreBackend::Snapper => {
                        self.measure_baseline(idx, proc, resolution).and_then(|b| {
                            let root = self.host.root_subvolume().map_err(|_| HostError {
                                code: ROOT_MOUNT_UNCLEAR,
                            })?;
                            // Checked again whatever the host checked.
                            let root =
                                RootSubvolume::new(root.id(), root.path()).ok_or(HostError {
                                    code: ROOT_MOUNT_UNCLEAR,
                                })?;
                            self.host.snapshot().map(|id| {
                                snapshot = Some(id);
                                if let Some(e) = self.plans.get_mut(idx) {
                                    e.signers_at_snapshot.clone_from(&self.signers_hash);
                                    e.baseline = Some(b);
                                    e.default_subvol_id = Some(root.id());
                                    e.default_subvol_path = Some(root.path().to_string());
                                }
                            })
                        })
                    }
                },
                Step::Package(p) => match p.action {
                    // The approved transaction covers every upgrade; it is
                    // applied once, at the first upgrade step.
                    PackageAction::Upgrade if packages_done => Ok(()),
                    PackageAction::Upgrade => {
                        packages_done = true;
                        match resolution {
                            Some(res) => self
                                .auto_before_apply(idx)
                                .and_then(|()| self.apply_checked(idx, proc, res))
                                .and_then(|()| self.auto_after_apply(idx, res)),
                            None => Err(HostError {
                                code: "no_resolution",
                            }),
                        }
                    }
                    PackageAction::Hold => self.host.hold(&p.name, true),
                    PackageAction::Unhold => self.host.hold(&p.name, false),
                },
                Step::Unit(u) => self.unit_step(idx, u.action, &u.name),
                Step::File(f) => {
                    self.host
                        .write_file(&f.path, f.before_sha256.as_deref(), &f.content)
                }
                Step::Check(c) => self.own_check(idx, c),
                Step::LevelB(_) => Err(HostError {
                    code: "level_b_unsupported",
                }),
                Step::SshdOption(_) | Step::Sysctl(_) | Step::ModuleBlock(_) => Err(HostError {
                    code: FIXED_OP_NOT_YET_EXECUTABLE,
                }),
            };
            if let Err(err) = result {
                // Before the rollback starts, so that the save marking
                // `rolling_back` holds it.
                self.note_restarted_outside(idx, proc, unit_times.take());
                return self.roll_back(snapshot.as_deref(), err.code);
            }
            if matches!(step, Step::Snapshot {}) {
                self.note_boot_inventory(idx);
            }
        }
        if defaults_at >= proc.steps.len() {
            if let Some(out) = self.first_defaults(idx, proc, snapshot.as_deref(), &mut unit_times)
            {
                return out;
            }
        }
        // The steps and their checks passed: the services restarted
        // meanwhile by something else, reported only.
        let outside = unit_times
            .take()
            .and_then(|t| self.restarted_outside(idx, proc, t));
        // The first health check passed: wait for the second, from the
        // restart counters now.
        let mut verify = self.verify_from_now();
        match self.take_anchor(idx, outside.as_ref()) {
            Ok(a) => verify.anchor = Some(a),
            Err(err) => {
                if let Some(e) = self.plans.get_mut(idx) {
                    e.units_restarted_outside = outside;
                }
                return self.roll_back(snapshot.as_deref(), err.code);
            }
        }
        if let Some(e) = self.plans.get_mut(idx) {
            e.snapshot.clone_from(&snapshot);
            e.verify = Some(verify);
            e.units_restarted_outside = outside;
        }
        (State::Verifying, None)
    }

    /// Step 0 on a `diff-backup` host: ask the package manager for the
    /// previous and new `.deb` files, hand the root helper the signed
    /// input, and keep its result as the restore point
    /// ([`RestorePoint::DiffCopy`]) with the baseline, saved before any
    /// change. A save that refuses stops the run here, nothing changed
    /// (a plan the helper does not cover with the first of its words). A
    /// copy whose counts are not those the record names is closed again
    /// through the restore unit (which finds nothing changed) and stops
    /// the run ([`diff::DIFF_SAVE_MISMATCH`]).
    fn diff_take(
        &mut self,
        idx: usize,
        proc: &Procedure,
        res: &Resolution,
        b: Baseline,
    ) -> Result<(), HostError> {
        let he = |code: &'static str| HostError { code };
        let (first, sig) = self
            .plans
            .get(idx)
            .and_then(|e| e.stage1.clone())
            .ok_or(he("not_approved"))?;
        let cover = first
            .diff_backup
            .clone()
            .ok_or(he(diff::DIFF_COVER_CHANGED))?;
        let input = diff::SaveInput {
            plan_id: proc.plan_id.clone(),
            procedure: plan::canonical(proc).map_err(|_| he("serialize"))?,
            stage1: record::to_bytes(&first).map_err(|_| he("serialize"))?,
            stage1_sig: sig,
            resolution: serde_json::to_vec(res).map_err(|_| he("serialize"))?,
        };
        self.host.diff_fetch(res)?;
        let r = self.host.diff_save(&input)?;
        if let Err(code) = diff::save_outcome(&r, &cover) {
            if code == diff::DIFF_SAVE_MISMATCH {
                // The copy is there: closed (nothing changed yet).
                let _ = self.host.diff_restore(&proc.plan_id);
            }
            return Err(he(code));
        }
        let ledger_sha256 = r
            .ledger_sha256
            .clone()
            .ok_or(he(diff::DIFF_SAVE_MISMATCH))?;
        let at = self.now();
        if let Some(e) = self.plans.get_mut(idx) {
            e.signers_at_snapshot.clone_from(&self.signers_hash);
            e.baseline = Some(b);
            e.restore_point = Some(RestorePoint::DiffCopy {
                plan_id: proc.plan_id.clone(),
                ledger_sha256,
                debs: r.debs,
                conffiles: r.conffiles,
                at,
                previous: diff::previous(res),
                snapshot_available: cover.snapshot_available,
            });
        }
        if self.persist().is_err() {
            if let Some(e) = self.plans.get_mut(idx) {
                e.restore_point = None;
            }
            let _ = self.host.diff_restore(&proc.plan_id);
            return Err(he("persist_failed"));
        }
        Ok(())
    }

    /// Just before the apply of a diff-backup procedure: every package of
    /// the copy still at the version it was copied at. One that is not
    /// ends the run, nothing applied ([`diff::DIFF_STATE_MOVED_BEFORE_APPLY`],
    /// the drifted packages kept).
    fn diff_before_apply(&mut self, idx: usize, res: &Resolution) -> Result<(), HostError> {
        let pkgs = self.host.packages()?;
        let drift = diff::drift(res, &pkgs, false);
        if drift.is_empty() {
            if let Some(e) = self.plans.get_mut(idx) {
                e.diff_applied = true;
            }
            return self.persist().map_err(|_| HostError {
                code: "persist_failed",
            });
        }
        let to_new = diff::drifted_to_new(res, &pkgs);
        if let Some(e) = self.plans.get_mut(idx) {
            e.diff_drift = drift;
        }
        // The copy is closed through its restore unit (which finds every
        // package at its previous version, or refuses a moved state),
        // unless something installed the very update: that state the
        // helper would take as applied, so the copy is left to expire.
        if !to_new {
            if let Some(id) = self.plans.get(idx).map(|e| e.proc.plan_id.clone()) {
                let _ = self.host.diff_restore(&id);
            }
        }
        Err(HostError {
            code: diff::DIFF_STATE_MOVED_BEFORE_APPLY,
        })
    }

    /// The active services and their timestamps now
    /// ([`Host::active_service_timestamps`]).
    fn unit_times(&mut self) -> UnitTimes {
        match self.host.active_service_timestamps(MAX_TIMESTAMPED_UNITS) {
            Ok(Some(v)) if v.len() <= MAX_TIMESTAMPED_UNITS => {
                UnitTimes::Read(v.into_iter().collect())
            }
            Ok(_) => UnitTimes::Skipped(TOO_MANY_UNITS.to_string()),
            Err(h) if h.code == UNIT_TIMESTAMPS_UNSUPPORTED => UnitTimes::Off,
            Err(h) => UnitTimes::Skipped(h.code.to_string()),
        }
    }

    /// When a run ends before its steps passed (a step, a save or the
    /// first health check failed): the report of units restarted outside
    /// the procedure, saved with it as on success, before the rollback
    /// path starts. `None` (already reported) does nothing. A read that
    /// fails is saved as the reason it was skipped and delays nothing.
    fn note_restarted_outside(&mut self, idx: usize, proc: &Procedure, before: Option<UnitTimes>) {
        let Some(before) = before else {
            return;
        };
        let outside = self.restarted_outside(idx, proc, before);
        if let Some(e) = self.plans.get_mut(idx) {
            e.units_restarted_outside = outside;
        }
    }

    /// The report of units restarted outside the procedure (see the crate
    /// documentation), from `before`, read just before the first step,
    /// and a read now. `None` when there is nothing to report.
    fn restarted_outside(
        &mut self,
        idx: usize,
        proc: &Procedure,
        before: UnitTimes,
    ) -> Option<pezate_ipc::RestartedOutside> {
        let skipped = |code: String| {
            Some(pezate_ipc::RestartedOutside {
                units: Vec::new(),
                count: 0,
                skipped: Some(code),
            })
        };
        let before = match before {
            UnitTimes::Off => return None,
            UnitTimes::Skipped(c) => return skipped(c),
            UnitTimes::Read(b) => b,
        };
        let after = match self.unit_times() {
            UnitTimes::Off => return skipped(UNIT_TIMESTAMPS_UNSUPPORTED.to_string()),
            UnitTimes::Skipped(c) => return skipped(c),
            UnitTimes::Read(a) => a,
        };
        // What the procedure itself restarts: the units its steps act
        // on, and the services of its packages that the baseline watches
        // (their maintainer scripts restart them during the apply).
        let mut own: BTreeSet<&str> = proc
            .steps
            .iter()
            .filter_map(|s| match s {
                Step::Unit(u) => Some(u.name.as_str()),
                _ => None,
            })
            .collect();
        let watched: Vec<String> = self
            .plans
            .get(idx)
            .and_then(|e| e.baseline.as_ref())
            .map(|b| b.units.clone())
            .unwrap_or_default();
        own.extend(watched.iter().map(String::as_str));
        // Sorted by name (the map's order).
        let changed: Vec<&String> = after
            .iter()
            .filter(|(name, now)| {
                before
                    .get(*name)
                    .is_some_and(|then| *then != 0 && **now != 0 && then != *now)
            })
            .map(|(name, _)| name)
            .filter(|name| !own.contains(name.as_str()) && pezate_ipc::is_unit_name(name))
            .collect();
        if changed.is_empty() {
            return None;
        }
        Some(pezate_ipc::RestartedOutside {
            count: u32::try_from(changed.len()).unwrap_or(u32::MAX),
            units: changed
                .into_iter()
                .take(pezate_ipc::MAX_RESTARTED_REPORTED)
                .cloned()
                .collect(),
            skipped: None,
        })
    }

    /// The default checks of the first health check. `None` when they
    /// pass; otherwise the outcome of the run.
    ///
    /// When they do not pass, the report of units restarted outside the
    /// procedure is taken from `unit_times` and saved first.
    fn first_defaults(
        &mut self,
        idx: usize,
        proc: &Procedure,
        snapshot: Option<&str>,
        unit_times: &mut Option<UnitTimes>,
    ) -> Option<(State, Option<&'static str>)> {
        self.note_boot_inventory_after(idx);
        match self.default_gate(idx) {
            Ok(()) => None,
            Err(Gate::Changed) => {
                self.note_restarted_outside(idx, proc, unit_times.take());
                Some(self.definitions_changed())
            }
            Err(Gate::Failed(e)) => {
                self.note_restarted_outside(idx, proc, unit_times.take());
                Some(self.roll_back(snapshot, e.code))
            }
        }
    }

    /// The running procedure's health-check definitions changed since its
    /// baseline: a person decides; nothing is rolled back.
    fn definitions_changed(&mut self) -> (State, Option<&'static str>) {
        for e in &mut self.plans {
            if e.state == State::Running {
                e.failure
                    .get_or_insert_with(|| CHECK_DEFINITIONS_CHANGED.to_string());
            }
        }
        self.paused = true;
        (State::NeedsAttention, Some(CHECK_DEFINITIONS_CHANGED))
    }

    /// Measure the baseline of the default checks for `proc` (see the crate
    /// documentation, "The default health checks").
    fn measure_baseline(
        &mut self,
        idx: usize,
        proc: &Procedure,
        resolution: Option<&Resolution>,
    ) -> Result<Baseline, HostError> {
        let fail = |code| HostError { code };
        // The units the unit steps act on, by their last action: a unit
        // the procedure stops on purpose is not watched.
        let mut last: BTreeMap<&str, UnitAction> = BTreeMap::new();
        for s in &proc.steps {
            if let Step::Unit(u) = s {
                last.insert(u.name.as_str(), u.action);
            }
        }
        let stopped: BTreeSet<&str> = last
            .iter()
            .filter(|(_, a)| **a == UnitAction::Stop)
            .map(|(n, _)| *n)
            .collect();
        let ignore_units = self.cfg.defaults.ignore_units.clone();
        let ignore_ports = self.cfg.defaults.ignore_ports.clone();
        let ignored = |u: &str| ignore_units.iter().any(|i| i == u);
        // Restarted or reloaded last: must run afterwards.
        let operated: Vec<Operated> = last
            .keys()
            .filter(|n| !stopped.contains(*n) && !ignored(n))
            .map(|n| Operated {
                name: (*n).to_string(),
                since: 0,
            })
            .collect();
        let mut watched: BTreeSet<String> = BTreeSet::new();
        // The services of every package the transaction upgrades (a
        // package not installed before has none running).
        let packages: Vec<(String, Option<String>)> = match resolution {
            Some(res) => res
                .changes
                .iter()
                .filter(|c| c.from.is_some())
                .map(|c| (c.name.clone(), Some(c.arch.clone())))
                .collect(),
            None => upgrades(proc).into_iter().map(|(n, _)| (n, None)).collect(),
        };
        for (name, arch) in &packages {
            for u in self.host.package_units(name, arch.as_deref())? {
                // A unit a step touches is judged by that step's rule.
                if !last.contains_key(u.as_str()) && !ignored(&u) {
                    watched.insert(u);
                }
            }
            if watched.len() + operated.len() > MAX_WATCHED_UNITS {
                return Err(fail("too_many_watched_units"));
            }
        }
        let mut units = Vec::new();
        for u in watched {
            if self.host.unit_status(&u)?.state == UnitState::Active {
                units.push(u);
            }
        }
        // Ephemeral ports belong to connections and to services that
        // pick a new one at every start; they say nothing about health.
        let (lo, hi) = self.host.ephemeral_port_range();
        let mut ports = self.host.listening_ports()?;
        ports.retain(|p| !(lo..=hi).contains(p) && !ignore_ports.contains(p));
        ports.sort_unstable();
        ports.dedup();
        let ports_truncated = ports.len() > MAX_BASELINE_PORTS;
        ports.truncate(MAX_BASELINE_PORTS);
        let failed_units = self.host.failed_units()?;
        let (own_fetch_failed, own_fetch_ok, own_fetch_boot) =
            self.own_fetch_baseline(proc, resolution, failed_units)?;
        let (failed_names, failed_names_truncated) =
            baseline_failed_names(self.host.failed_unit_names(MAX_BASELINE_FAILED_UNITS)?);
        // Where the names are needed, a count alone is not a baseline:
        // stop here, before the restore point, with nothing changed.
        let level = self.cfg.protection_level;
        if failed_names_required(level) && (failed_names.is_none() || failed_names_truncated) {
            return Err(fail(FAILED_UNITS_NOT_LISTABLE));
        }
        let failed_runs = self.failed_runs(failed_names.as_deref().unwrap_or_default());
        let mut stopped_units = Vec::new();
        for name in plan_stopped_units(proc) {
            let failed = self.host.unit_status(&name)?.failed;
            stopped_units.push(StoppedUnit { name, failed });
        }
        let names: Vec<String> = proc
            .steps
            .iter()
            .filter_map(|s| match s {
                Step::Check(c) if c.kind == CheckKind::ConfigTest => c.profile.clone(),
                _ => None,
            })
            .collect::<BTreeSet<String>>()
            .into_iter()
            .collect();
        let defs = self.host.healthcheck_definitions(&names);
        let healthcheck = defs.settings?;
        if defs.profiles.len() != names.len() {
            return Err(fail("healthcheck_definitions_mismatch"));
        }
        let mut profiles = Vec::new();
        for (want, (name, hash)) in names.iter().zip(defs.profiles) {
            if *want != name {
                return Err(fail("healthcheck_definitions_mismatch"));
            }
            profiles.push(ProfileDigest {
                name,
                sha256: hash?,
            });
        }
        self.healthcheck_before(idx, proc, &names)?;
        Ok(Baseline {
            units,
            operated,
            ports,
            ports_truncated,
            failed_units,
            own_fetch_failed,
            own_fetch_ok,
            own_fetch_boot,
            failed_names,
            failed_names_truncated,
            protection_level: Some(level.code().to_string()),
            failed_runs,
            stopped: stopped_units,
            profiles,
            healthcheck,
        })
    }

    /// [`Baseline::own_fetch_failed`], [`Baseline::own_fetch_ok`] and
    /// [`Baseline::own_fetch_boot`], read after systemd's count of failed
    /// units `count`: the boot id, the state of [`OWN_FETCH_UNIT`], then
    /// the count again. A boot id that cannot be read, a host that cannot
    /// tell, or a count that moved meanwhile, gives none.
    fn own_fetch_baseline(
        &mut self,
        proc: &Procedure,
        resolution: Option<&Resolution>,
        count: u32,
    ) -> Result<(bool, bool, Option<String>), HostError> {
        let Ok(boot) = self.host.boot_id() else {
            return Ok((false, false, None));
        };
        let Some(st) = self.host.own_fetch_state()? else {
            return Ok((false, false, None));
        };
        if self.host.failed_units()? != count {
            return Ok((false, false, None));
        }
        // The guarded names are Debian's: on any other host, never left
        // out (the failed-at-baseline rule needs no names and stays).
        let ok = !st.failed()
            && self.cfg.format == pezate_pkgver::Format::Deb
            && !touches_own_fetch(proc, resolution);
        let boot = (st.failed() || ok).then_some(boot);
        Ok((st.failed(), ok, boot))
    }

    /// Run each `config_test` profile in `names` once, with the
    /// procedure's own first check step that names it, after its
    /// definition was hashed for the baseline and before anything
    /// changes. Only `config_test`: a unit the procedure checks may be
    /// stopped or running before it acts, as it means to change that. The
    /// first that fails stops the run with [`HEALTHCHECK_FAILED_BEFORE`]
    /// when the host's code is a verdict ([`CHECK_VERDICTS`]), else with
    /// [`HEALTHCHECK_NOT_RUN_BEFORE`] (the check gave no verdict), the
    /// profile and the host's code saved with the procedure.
    fn healthcheck_before(
        &mut self,
        idx: usize,
        proc: &Procedure,
        names: &[String],
    ) -> Result<(), HostError> {
        for name in names {
            let step = proc.steps.iter().find_map(|s| match s {
                Step::Check(c)
                    if c.kind == CheckKind::ConfigTest && c.profile.as_ref() == Some(name) =>
                {
                    Some(c)
                }
                _ => None,
            });
            let got = match step {
                Some(c) => self.host.check(c),
                // `names` comes from these steps.
                None => Err(HostError { code: "bad_check" }),
            };
            if let Err(e) = got {
                if let Some(entry) = self.plans.get_mut(idx) {
                    entry.healthcheck_before = Some(HealthcheckBefore {
                        profile: name.clone(),
                        code: e.code.to_string(),
                    });
                }
                let code = if CHECK_VERDICTS.contains(&e.code) {
                    HEALTHCHECK_FAILED_BEFORE
                } else {
                    HEALTHCHECK_NOT_RUN_BEFORE
                };
                return Err(HostError { code });
            }
        }
        Ok(())
    }

    /// Run one of the procedure's own `check` steps for the procedure at
    /// `idx`, and keep the marks of a `unit_inactive` check that passed
    /// ([`Entry::check_marks`]; saved with the next save of the state).
    fn own_check(&mut self, idx: usize, c: &CheckStep) -> Result<(), HostError> {
        // A stop that ended `failed` stays marked, whatever this look
        // reads (systemd may have released the unit since).
        let sticky: &[&'static str] = match (c.kind, c.name.as_deref()) {
            (CheckKind::UnitInactive, Some(unit))
                if self.has_mark(idx, unit, check_mark::UNIT_STOPPED_FAILED) =>
            {
                &[check_mark::UNIT_STOPPED_FAILED]
            }
            _ => &[],
        };
        // The fetch unit's failure left out of the default check stays
        // marked too: a later plain pass of the unit does not drop it.
        let own_fetch = match (c.kind, c.name.as_deref()) {
            (CheckKind::UnitInactive, Some(unit))
                if self.has_mark(idx, unit, check_mark::OWN_FETCH_UNREACHABLE) =>
            {
                Some(check_mark::OWN_FETCH_UNREACHABLE)
            }
            _ => None,
        };
        if let (CheckKind::UnitInactive, Some(unit)) = (c.kind, c.name.as_deref()) {
            self.host.kept_check_marks(unit, sticky);
        }
        let got = self.host.check(c);
        let mut got_marks = self.host.take_check_marks();
        // Only a word the executor knows is kept.
        let processes_read = self
            .host
            .take_processes_read()
            .filter(|w| pezate_ipc::processes_read::ALL.contains(w))
            .map(str::to_string);
        if got.is_ok() {
            got_marks.extend(sticky.iter().copied());
            got_marks.extend(own_fetch);
        }
        let marks: Vec<String> = check_mark::ALL
            .iter()
            .filter(|m| got_marks.contains(m))
            .map(|m| m.to_string())
            .collect();
        if got.is_ok() && c.kind == CheckKind::UnitInactive {
            if let (Some(unit), Some(e)) = (c.name.as_deref(), self.plans.get_mut(idx)) {
                let at = e.check_marks.iter().position(|m| m.unit == unit);
                let plain = marks.is_empty() && processes_read.is_none();
                match (at, plain) {
                    (Some(i), true) => {
                        e.check_marks.remove(i);
                    }
                    (Some(i), false) => {
                        e.check_marks[i].marks = marks;
                        e.check_marks[i].processes_read = processes_read;
                    }
                    (None, false) => keep_check_marks(
                        &mut e.check_marks,
                        pezate_ipc::CheckMarks {
                            unit: unit.to_string(),
                            marks,
                            processes_read,
                        },
                    ),
                    (None, true) => {}
                }
            }
        }
        got
    }

    /// Whether `mark` is kept for `unit` with the procedure at `idx`.
    fn has_mark(&self, idx: usize, unit: &str, mark: &str) -> bool {
        self.plans.get(idx).is_some_and(|e| {
            e.check_marks
                .iter()
                .any(|m| m.unit == unit && m.marks.iter().any(|x| x == mark))
        })
    }

    /// The marks kept with the procedure `plan_id` ([`Entry::check_marks`]).
    pub fn check_marks_of(&self, plan_id: &str) -> &[pezate_ipc::CheckMarks] {
        self.plans
            .iter()
            .find(|e| e.proc.plan_id == plan_id)
            .map(|e| e.check_marks.as_slice())
            .unwrap_or(&[])
    }

    /// The profile and the host's code saved with a procedure that became
    /// `invalid` with [`HEALTHCHECK_FAILED_BEFORE`] or
    /// [`HEALTHCHECK_NOT_RUN_BEFORE`].
    pub fn healthcheck_before_of(&self, plan_id: &str) -> Option<&HealthcheckBefore> {
        self.plans
            .iter()
            .find(|e| e.proc.plan_id == plan_id)
            .and_then(|e| e.healthcheck_before.as_ref())
    }

    /// The definitions check, then the default checks, against the saved
    /// baseline of the procedure at `idx`. A procedure without a baseline
    /// (saved before there was one) cannot be checked: `no_baseline`.
    fn default_gate(&mut self, idx: usize) -> Result<(), Gate> {
        let b = self
            .plans
            .get(idx)
            .and_then(|e| e.baseline.clone())
            .ok_or(Gate::Failed(HostError {
                code: "no_baseline",
            }))?;
        if self.definitions_differ(&b) {
            return Err(Gate::Changed);
        }
        let mut stopped_failed = Vec::new();
        let mut told = Told::default();
        let got = self.default_checks(&b, &mut stopped_failed, &mut told);
        for unit in &stopped_failed {
            self.mark_stopped_failed(idx, unit);
        }
        if let Some(e) = told.excused {
            // The fetch unit failed and was not counted: marked, so that
            // `status` and the notification still show it. A notice only;
            // the check's verdict is already decided.
            if e.own_fetch.map(|o| o.decision) == Some(OWN_FETCH_UNREACHABLE_NOT_COUNTED) {
                self.keep_mark(idx, OWN_FETCH_UNIT, check_mark::OWN_FETCH_UNREACHABLE);
            }
            self.host.failed_units_excused(&e);
        }
        if let Some(e) = told.new {
            self.host.failed_units_new(&e);
            if let Some(p) = self.plans.get_mut(idx) {
                p.failed_units_new = Some(e);
            }
        }
        if let Some(n) = told.notice {
            self.host.failed_units_names_notice(&n);
            if let Some(p) = self.plans.get_mut(idx) {
                p.failed_units_notice = Some(n.notice.to_string());
            }
        }
        // A notice only, whatever the verdict: never a reason to fail.
        let again = self.failed_again(&b, &told.failed_still);
        if !again.is_empty() {
            if let Some(p) = self.plans.get_mut(idx) {
                p.failed_units_again = Some(pezate_ipc::FailedUnitsAgainStatus {
                    total: u32::try_from(again.len()).unwrap_or(u32::MAX),
                    units: again.into_iter().take(MAX_REPORTED_FAILED_NEW).collect(),
                });
            }
        }
        got.map_err(Gate::Failed)
    }

    /// The current run of each of `names`, the failed units of a baseline,
    /// for [`Baseline::failed_runs`]: only those read with an id of
    /// [`is_invocation_id`]'s form. A unit with no id is left out; so is
    /// every unit from the first read that fails on (systemd is then not
    /// answering, and no later read is waited for). Reads only; never an
    /// error of the baseline.
    fn failed_runs(&mut self, names: &[String]) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for n in names {
            match self.host.unit_invocation(n) {
                Ok(Some(id)) if is_invocation_id(&id) => {
                    out.insert(n.clone(), id);
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
        out
    }

    /// Of `still`, the units failed at the last look that were failed at
    /// baseline `b` too, those failed again in another run
    /// ([`pezate_ipc::UNIT_FAILED_AGAIN`]), sorted: the run read now is
    /// another than the one kept in [`Baseline::failed_runs`], and the
    /// unit is still `failed` after that read (so the run read is one
    /// that failed). A unit whose run cannot be read now, or has no id,
    /// is left out, never taken as the same run or another; so is every
    /// unit from the first read that fails on. Reads only; never a
    /// verdict.
    fn failed_again(&mut self, b: &Baseline, still: &[String]) -> Vec<String> {
        let mut out = Vec::new();
        for n in still {
            let Some(then) = b.failed_runs.get(n) else {
                continue;
            };
            let now = match self.host.unit_invocation(n) {
                Ok(Some(id)) if is_invocation_id(&id) => id,
                Ok(_) => continue,
                Err(_) => break,
            };
            if now == *then {
                continue;
            }
            match self.host.unit_status(n) {
                Ok(s) if s.failed => out.push(n.clone()),
                Ok(_) => {}
                Err(_) => break,
            }
        }
        out
    }

    /// Add [`check_mark::UNIT_STOPPED_FAILED`] to the marks kept for
    /// `unit` with the procedure at `idx` ([`Executor::keep_mark`]).
    fn mark_stopped_failed(&mut self, idx: usize, unit: &str) {
        self.keep_mark(idx, unit, check_mark::UNIT_STOPPED_FAILED);
    }

    /// Add `mark` (a code of [`check_mark::ALL`]) to the marks kept for
    /// `unit` with the procedure at `idx`, in the order of
    /// [`check_mark::ALL`], within [`pezate_ipc::MAX_CHECK_MARKS`] units
    /// ([`keep_check_marks`]).
    fn keep_mark(&mut self, idx: usize, unit: &str, mark: &'static str) {
        let Some(e) = self.plans.get_mut(idx) else {
            return;
        };
        match e.check_marks.iter().position(|m| m.unit == unit) {
            Some(i) => {
                let m = &mut e.check_marks[i].marks;
                if !m.iter().any(|x| x == mark) {
                    m.push(mark.to_string());
                    m.sort_by_key(|x| {
                        check_mark::ALL
                            .iter()
                            .position(|k| k == x)
                            .unwrap_or(usize::MAX)
                    });
                }
            }
            None => keep_check_marks(
                &mut e.check_marks,
                pezate_ipc::CheckMarks {
                    unit: unit.to_string(),
                    marks: vec![mark.to_string()],
                    processes_read: None,
                },
            ),
        }
    }

    /// Whether the health-check definitions now differ from `b`'s. One
    /// that cannot be read now counts as changed: it is no longer the one
    /// recorded.
    fn definitions_differ(&mut self, b: &Baseline) -> bool {
        let names: Vec<String> = b.profiles.iter().map(|p| p.name.clone()).collect();
        let now = self.host.healthcheck_definitions(&names);
        if now.settings.as_ref().ok() != Some(&b.healthcheck) {
            return true;
        }
        now.profiles.len() != b.profiles.len()
            || now
                .profiles
                .iter()
                .zip(&b.profiles)
                .any(|((name, hash), p)| *name != p.name || hash.as_ref().ok() != Some(&p.sha256))
    }

    /// A unit step. Before the procedure restarts or reloads a unit, its
    /// last start is read, so that a one-shot service can be told to have
    /// run after the step.
    fn unit_step(&mut self, idx: usize, action: UnitAction, name: &str) -> Result<(), HostError> {
        if matches!(action, UnitAction::Restart | UnitAction::Reload) {
            let since = self.host.unit_status(name)?.main_start;
            let op = self
                .plans
                .get_mut(idx)
                .and_then(|e| e.baseline.as_mut())
                .and_then(|b| b.operated.iter_mut().find(|o| o.name == name));
            if let Some(o) = op {
                o.since = since;
            }
        }
        let got = self.host.unit(action, name);
        // A stop that passed and was seen to end `failed` is marked; the
        // step's verdict is the host's alone (taken in any case: once).
        let ended_failed = action == UnitAction::Stop && self.host.take_stop_ended_failed();
        if ended_failed && got.is_ok() {
            self.mark_stopped_failed(idx, name);
        }
        got
    }

    /// The default checks against `b`: looked at again every
    /// [`SETTLE_POLL_SECS`] while something is on its way, until the
    /// settle time has passed by the executor's clock; then decided.
    /// `stopped_failed` is set, at each look, to the procedure's stopped
    /// units ([`Baseline::stopped`]) not counted as newly failed, and
    /// `told` to what the last look decided about failed units
    /// ([`Told`]).
    fn default_checks(
        &mut self,
        b: &Baseline,
        stopped_failed: &mut Vec<String>,
        told: &mut Told,
    ) -> Result<(), HostError> {
        let settle = self.cfg.defaults.settle.min(MAX_SETTLE_SECS);
        let t = pezate_ipc::utc::parse;
        let start = t(&self.now());
        // Bounded however the clock behaves.
        let rounds = settle / SETTLE_POLL_SECS + 2;
        let mut round = 0;
        loop {
            let code = match self.look(b, stopped_failed, told)? {
                Look::Pass => return Ok(()),
                Look::Fail(code) => return Err(HostError { code }),
                Look::Wait(code) => code,
            };
            let waited = match (start, t(&self.now())) {
                (Some(s), Some(n)) if n >= s => u64::try_from(n - s).unwrap_or(u64::MAX),
                // An unreadable clock, or one set back: decide now.
                _ => u64::MAX,
            };
            round += 1;
            if round >= rounds || waited >= settle {
                return Err(HostError { code });
            }
            self.host.sleep(SETTLE_POLL_SECS);
        }
    }

    /// One look at everything the default checks compare.
    fn look(
        &mut self,
        b: &Baseline,
        stopped_failed: &mut Vec<String>,
        told: &mut Told,
    ) -> Result<Look, HostError> {
        let mut wait: Option<&'static str> = None;
        const DOWN: &str = "unit_not_active";
        for o in &b.operated {
            let st = self.host.unit_status(&o.name)?;
            match st.state {
                UnitState::Active => {}
                UnitState::Starting | UnitState::Stopping => {
                    wait.get_or_insert(DOWN);
                }
                UnitState::Inactive if st.oneshot && st.success && st.main_start > o.since => {}
                UnitState::Inactive => return Ok(Look::Fail(DOWN)),
            }
        }
        for u in &b.units {
            match self.host.unit_status(u)?.state {
                UnitState::Active => {}
                UnitState::Starting | UnitState::Stopping => {
                    wait.get_or_insert(DOWN);
                }
                UnitState::Inactive => return Ok(Look::Fail(DOWN)),
            }
        }
        stopped_failed.clear();
        *told = Told::default();
        if let Some(code) = self.failed_units_look(b, stopped_failed, told)? {
            return Ok(Look::Fail(code));
        }
        if !b.ports.is_empty() {
            let now: BTreeSet<u16> = self.host.listening_ports()?.into_iter().collect();
            if b.ports.iter().any(|p| !now.contains(p)) {
                wait.get_or_insert("port_closed");
            }
        }
        Ok(match wait {
            Some(code) => Look::Wait(code),
            None => Look::Pass,
        })
    }

    /// The state of [`OWN_FETCH_UNIT`] at a look whose count of failed
    /// units is `count`, when the baseline may leave it out
    /// ([`Baseline::own_fetch_failed`] or [`Baseline::own_fetch_ok`]):
    /// read, then the count again. `None` when the baseline leaves it in,
    /// when the machine is on another boot than the baseline's
    /// ([`Baseline::own_fetch_boot`]; also when either boot id is
    /// unknown), when the host cannot tell, when the state or the count
    /// again cannot be read (a read error here is never the look's
    /// error: it changes no outcome), or when the count moved meanwhile
    /// (the state may not be the one counted): then it is counted now as
    /// any other unit at this look.
    fn own_fetch_look(&mut self, b: &Baseline, count: u32) -> Option<OwnFetchState> {
        if !(b.own_fetch_failed || b.own_fetch_ok) {
            return None;
        }
        let then = b.own_fetch_boot.as_deref()?;
        if self.host.boot_id().ok().as_deref() != Some(then) {
            return None;
        }
        let st = self.host.own_fetch_state().ok().flatten()?;
        (self.host.failed_units().ok() == Some(count)).then_some(st)
    }

    /// The default check [`FAILED_UNITS_INCREASED`] at one look. Two
    /// rules, both read at every look; either fails the check:
    ///
    /// - by count: systemd's count of failed units is above the
    ///   baseline's ([`OWN_FETCH_UNIT`] left out as the crate
    ///   documentation says);
    /// - by name ([`compare_failed_names`]): a unit is failed now whose
    ///   name was not failed at the baseline, even when as many others
    ///   recovered meanwhile. At [`failed_names_required`] (Protect-2 and
    ///   above, and an undeclared level) also a list of names that is not
    ///   complete, now or at the baseline, fails the check.
    ///
    /// In both, the procedure's own stopped units ([`Baseline::stopped`])
    /// not failed at the baseline and failed now are not counted (put in
    /// `stopped_failed`), nor [`OWN_FETCH_UNIT`] when it is left out of
    /// the count as [`OwnFetchNotCounted`]; nothing else is left out.
    /// `told` gets the decision to not count them when that is what made
    /// the check pass, what failed when it fails ([`FailedUnitsNew`]),
    /// and, when it passes, why the names were not all compared.
    fn failed_units_look(
        &mut self,
        b: &Baseline,
        stopped_failed: &mut Vec<String>,
        told: &mut Told,
    ) -> Result<Option<&'static str>, HostError> {
        let count = self.host.failed_units()?;
        let fetch = self.own_fetch_look(b, count);
        // Failed at the baseline: out of the baseline's count always; out
        // of the count now only when read failed now. A look that cannot
        // tell counts it now as any other unit, so it can never take a
        // second one off and hide another unit's failure.
        let before_out = b.own_fetch_failed;
        let now_failed = fetch.is_some_and(OwnFetchState::failed);
        // Failed since the baseline only because the sources could not
        // be reached: out of the count now.
        let unreachable_out = !b.own_fetch_failed
            && b.own_fetch_ok
            && fetch == Some(OwnFetchState::FailedUnreachable);
        let base = b.failed_units.saturating_sub(u32::from(before_out));
        let counted =
            count.saturating_sub(u32::from((before_out && now_failed) || unreachable_out));
        let own_fetch = if unreachable_out {
            Some(OWN_FETCH_UNREACHABLE_NOT_COUNTED)
        } else if before_out {
            Some(OWN_FETCH_FAILED_BEFORE_NOT_COUNTED)
        } else {
            None
        }
        .map(|decision| OwnFetchNotCounted {
            decision,
            failed_before_counted: base,
            failed_now_counted: counted,
        });
        let mut own: BTreeSet<String> = BTreeSet::new();
        let mut by_count = false;
        let mut count_excused = false;
        if counted > base {
            // The procedure's own stopped units that became failed are
            // not counted; only asked about when the count went up.
            for s in b.stopped.iter().filter(|s| !s.failed) {
                if self.host.unit_status(&s.name)?.failed {
                    own.insert(s.name.clone());
                }
            }
            let n = u32::try_from(own.len()).unwrap_or(u32::MAX);
            by_count = counted.saturating_sub(n) > base;
            count_excused = !by_count;
        } else if unreachable_out && count > base {
            // Not up only because the fetch unit was not counted.
            count_excused = true;
        }
        let strict = failed_names_required_at(b.protection_level.as_deref())
            || failed_names_required(self.cfg.protection_level);
        // Read only against a complete baseline list: an incomplete one
        // is never filled in from a later look.
        let listed = match (&b.failed_names, b.failed_names_truncated) {
            (Some(_), false) => self.host.failed_unit_names(MAX_BASELINE_FAILED_UNITS)?,
            _ => None,
        };
        if let Some(l) = &listed {
            told.failed_still = l
                .names
                .iter()
                .filter(|n| b.failed_runs.contains_key(n.as_str()))
                .cloned()
                .collect::<BTreeSet<String>>()
                .into_iter()
                .collect();
        }
        let by_name = compare_failed_names(b, listed, strict, |n| {
            b.stopped.iter().any(|s| !s.failed && s.name == n)
                || (unreachable_out && n == OWN_FETCH_UNIT)
        });
        own.extend(by_name.not_counted.iter().cloned());
        stopped_failed.clear();
        stopped_failed.extend(
            b.stopped
                .iter()
                .filter(|s| own.contains(&s.name))
                .map(|s| s.name.clone()),
        );
        if by_count || by_name.fail {
            let units: Vec<String> = by_name
                .new
                .iter()
                .filter(|n| pezate_ipc::is_typed_unit_name(n))
                .take(MAX_REPORTED_FAILED_NEW)
                .cloned()
                .collect();
            told.new = Some(FailedUnitsNew {
                units,
                total: u32::try_from(by_name.new.len()).unwrap_or(u32::MAX),
                failed_before: b.failed_units,
                failed_now: count,
                notice: by_name.notice.map(str::to_string),
            });
            return Ok(Some(FAILED_UNITS_INCREASED));
        }
        told.notice = by_name.notice.map(|notice| FailedNamesNotice {
            notice,
            failed_before: b.failed_units,
            failed_now: count,
        });
        if count_excused || !by_name.not_counted.is_empty() {
            // Passed only because they were not counted.
            let mut units = stopped_failed.clone();
            if unreachable_out {
                units.push(OWN_FETCH_UNIT.to_string());
            }
            told.excused = Some(FailedUnitsExcused {
                units,
                failed_before: b.failed_units,
                failed_now: count,
                own_fetch,
            });
        }
        Ok(None)
    }

    /// Save the running procedure as `state` (`rolling_back`, before a
    /// rollback starts: the helper reads this state, and the audit log
    /// records it). If it cannot be saved, the procedure is `running` again
    /// in memory and the error is returned: then no rollback may start
    /// (the rule [`Executor::rollback_manual`] follows too).
    fn set_running_state(&mut self, state: State) -> Result<(), Refused> {
        let mut moved = Vec::new();
        for (i, e) in self.plans.iter_mut().enumerate() {
            if e.state == State::Running {
                e.state = state;
                moved.push(i);
            }
        }
        if let Err(r) = self.persist() {
            for i in moved {
                if let Some(e) = self.plans.get_mut(i) {
                    e.state = State::Running;
                }
            }
            return Err(r);
        }
        Ok(())
    }

    /// Apply the approved transaction, reading the package state just
    /// before and just after it: every package the procedure names must be
    /// at its approved version ([`Executor::check_installed`]), and nothing
    /// else may differ from what the transaction says
    /// ([`package_deltas`]). The differences found are saved with the
    /// procedure, whichever check fails.
    fn apply_checked(
        &mut self,
        idx: usize,
        proc: &Procedure,
        res: &Resolution,
    ) -> Result<(), HostError> {
        if matches!(
            self.plans.get(idx).and_then(|e| e.restore_point.as_ref()),
            Some(RestorePoint::DiffCopy { .. })
        ) {
            self.diff_before_apply(idx, res)?;
        }
        let before = self.host.packages()?;
        if let Err(failed) = self.host.apply(res) {
            // A failed apply is settled only when the host saw it end and
            // no package manager lock held after it (a finish without
            // success is not enough: PackageKit can say it while dpkg
            // still runs). Otherwise PackageKit or dpkg may still be at
            // work: no read back (and no rollback, which takes this
            // answer) until the package manager is free. A settled
            // failure is read back at once; its rollback still waits.
            let unsettled =
                self.host.apply_unsettled() || failed.code == OWNER_CHANGED_DURING_APPLY;
            if unsettled && self.cfg.rollback_mode == RollbackMode::Auto {
                let hash = self.plans.get(idx).map(|e| e.plan_hash.clone());
                self.apply_wait = Some(self.wait_package_manager(failed.code, hash));
            }
            // The apply may have stopped halfway (and is never retried):
            // what did change is read back and kept with the procedure
            // before rolling back.
            if let Ok(after) = self.host.packages() {
                let (changes, total) = partial_deltas(&before, &after, res);
                if total > 0 {
                    if let Some(e) = self.plans.get_mut(idx) {
                        e.unexpected = Some(pezate_ipc::UnexpectedChanges {
                            changes,
                            total: u32::try_from(total).unwrap_or(u32::MAX),
                        });
                    }
                }
            }
            return Err(failed);
        }
        let after = self.host.packages()?;
        let (changes, total) = package_deltas(&before, &after, res);
        if total > 0 {
            if let Some(e) = self.plans.get_mut(idx) {
                e.unexpected = Some(pezate_ipc::UnexpectedChanges {
                    changes,
                    total: u32::try_from(total).unwrap_or(u32::MAX),
                });
            }
        }
        // diff-backup: exactly the copy's packages changed, each to its
        // new version, or the copy does not cover what changed: marked,
        // never restored by pezate.
        let diff = self
            .plans
            .get(idx)
            .is_some_and(|e| matches!(e.restore_point, Some(RestorePoint::DiffCopy { .. })));
        if diff {
            let drift = diff::drift(res, &after, true);
            if total > 0 || !drift.is_empty() {
                if let Some(e) = self.plans.get_mut(idx) {
                    e.diff_drift = drift;
                }
                return Err(HostError {
                    code: diff::DIFF_APPLY_MISMATCH,
                });
            }
        }
        Self::check_installed(proc, &after)?;
        if total > 0 {
            return Err(HostError {
                code: UNEXPECTED_PACKAGE_CHANGE,
            });
        }
        Ok(())
    }

    /// Wait until no package manager is at work, asking every
    /// [`ROLLBACK_WAIT_POLL_SECS`] for at most [`ROLLBACK_WAIT_SECS`] (see
    /// "The wait before a rollback"). `true` when it is free. The wait is
    /// reported to the host either way. Every path that starts a rollback
    /// goes through this one function.
    fn wait_package_manager(&mut self, after: &'static str, plan_hash: Option<String>) -> bool {
        let t = pezate_ipc::utc::parse;
        let start = t(&self.now());
        // Bounded however the clock behaves.
        let rounds = ROLLBACK_WAIT_SECS / ROLLBACK_WAIT_POLL_SECS + 1;
        let mut polls: u32 = 0;
        let mut last_error = None;
        let waited = |now: &str| match (start, t(now)) {
            (Some(s), Some(n)) if n >= s => u64::try_from(n - s).unwrap_or(u64::MAX),
            // Unreadable or set back: only the number of polls bounds it.
            _ => 0,
        };
        let free = loop {
            polls = polls.saturating_add(1);
            match self.host.package_manager_busy() {
                Ok(false) => break true,
                Ok(true) => {}
                Err(e) => last_error = Some(e.code),
            }
            if u64::from(polls) >= rounds || waited(&self.now()) >= ROLLBACK_WAIT_SECS {
                break false;
            }
            self.host.sleep(ROLLBACK_WAIT_POLL_SECS);
        };
        let wait = PackageManagerWait {
            plan_hash: plan_hash.unwrap_or_default(),
            after,
            result: if free {
                PACKAGE_MANAGER_FREE
            } else {
                ROLLBACK_WAITING_PACKAGE_MANAGER_TIMEOUT
            },
            polls,
            waited_secs: waited(&self.now()),
            last_error,
        };
        self.host.package_manager_waited(&wait);
        free
    }

    /// A rollback whose wait for the package manager timed out: none is
    /// started. The procedure waits for a person (`pezate rollback`), with
    /// `why` kept as its failure, and the executor pauses.
    fn hold_rollback(&mut self, why: &'static str) -> (State, Option<&'static str>) {
        for e in &mut self.plans {
            if e.state == State::Running {
                e.failure.get_or_insert_with(|| why.to_string());
            }
        }
        self.paused = true;
        (
            State::NeedsAttention,
            Some(ROLLBACK_WAITING_PACKAGE_MANAGER_TIMEOUT),
        )
    }

    /// After applying, every upgraded package must be at the approved version.
    fn check_installed(proc: &Procedure, pkgs: &Packages) -> Result<(), HostError> {
        for (name, to) in upgrades(proc) {
            if pkgs.version(&name)? != Some(to.as_str()) {
                return Err(HostError {
                    code: "installed_version_differs",
                });
            }
        }
        Ok(())
    }

    /// After a failure (`why`) of the running procedure (or of one found
    /// running at a restart): roll back to `snapshot`, or in
    /// [`RollbackMode::Manual`] leave it for a person. The rollback starts
    /// only once the package manager is free (see "The wait before a
    /// rollback"); if it stays at work, a person decides.
    ///
    /// `why` is kept as the procedure's `failure` (in the audit log with
    /// every later state change), since the reason may be replaced by the
    /// rollback's own code.
    fn roll_back(
        &mut self,
        snapshot: Option<&str>,
        why: &'static str,
    ) -> (State, Option<&'static str>) {
        // The answer of a wait already made for this rollback, if any.
        let waited = self.apply_wait.take();
        let mut not_taken = false;
        for e in &mut self.plans {
            if matches!(e.state, State::Running | State::RollingBack) {
                e.failure.get_or_insert_with(|| why.to_string());
                not_taken |= matches!(e.restore_point, Some(RestorePoint::NotTaken { .. }));
            }
        }
        if not_taken {
            // Step 0 took no restore point (`none`): nothing to roll back
            // to, and the steps may have changed the machine. Told apart
            // by the saved restore point, never by a missing snapshot,
            // which would read as "failed before step 0". A
            // person checks; nothing else starts meanwhile (class B).
            self.paused = true;
            let health = CHECK_VERDICTS.contains(&why)
                || why == SECOND_CHECK_FAILED
                || why == SECOND_CHECK_NOT_RUN;
            let code = if health {
                HEALTH_FAILED_NO_RESTORE_POINT
            } else {
                APPLY_FAILED_NO_RESTORE_POINT
            };
            return (State::NeedsAttention, Some(code));
        }
        let copy = self
            .plans
            .iter()
            .find(|e| matches!(e.state, State::Running | State::RollingBack))
            .and_then(|e| match &e.restore_point {
                Some(RestorePoint::DiffCopy { plan_id, .. }) => {
                    Some((plan_id.clone(), e.diff_applied))
                }
                _ => None,
            });
        if let Some((plan_id, applied)) = copy {
            return self.diff_roll_back(&plan_id, applied, why, waited);
        }
        let Some(snap) = snapshot else {
            // Validation guarantees the first step is a snapshot; failing
            // before it means nothing changed, and nothing is started (a
            // failed save here only loses the passing `rolling_back`).
            let _ = self.set_running_state(State::RollingBack);
            return (State::Invalid, Some(why));
        };
        if self.cfg.rollback_mode == RollbackMode::Manual {
            // Nothing is started; a person decides, and may roll back with
            // a signed record ([`Executor::rollback_manual`]), which takes
            // the same path as below.
            self.paused = true;
            return (State::NeedsAttention, Some(ROLLBACK_MANUAL_REQUIRED));
        }
        let free = match waited {
            Some(free) => free,
            None => {
                let hash = self
                    .plans
                    .iter()
                    .find(|e| matches!(e.state, State::Running | State::RollingBack))
                    .map(|e| e.plan_hash.clone());
                self.wait_package_manager(why, hash)
            }
        };
        if !free {
            return self.hold_rollback(why);
        }
        // Durably rolling back before the helper starts, with the rollback
        // counted; if that cannot be saved, nothing is started (see
        // [`ROLLBACK_NOT_RECORDED`]) and nothing is counted.
        let counts = self.rollback_counts();
        self.note_rollback_start(false);
        if self.set_running_state(State::RollingBack).is_err() {
            self.set_rollback_counts(counts);
            self.paused = true;
            return (State::NeedsAttention, Some(ROLLBACK_NOT_RECORDED));
        }
        self.switch_back(snap, why)
    }

    /// [`Executor::roll_back`] of a procedure with a diff copy
    /// ([`RestorePoint::DiffCopy`]) of `plan_id`; `applied` when its
    /// package transaction was asked for.
    ///
    /// - A drift found just before the apply ends it, nothing changed
    ///   (the copy was closed by then): `invalid`.
    /// - A mismatch found just after the apply marks it
    ///   ([`diff::RESTORE_SAFETY_LOST`]): never restored by pezate.
    /// - Otherwise the restore unit is started, also in
    ///   [`RollbackMode::Manual`] when nothing was applied (which only
    ///   closes the copy); after an apply in that mode a person decides.
    ///   Not when the host is no longer declared `PL0` or the backend is
    ///   no longer `diff-backup`, and only once the package manager is
    ///   free. A restore that may have changed the host and is not known
    ///   to have landed marks the procedure.
    fn diff_roll_back(
        &mut self,
        plan_id: &str,
        applied: bool,
        why: &'static str,
        waited: Option<bool>,
    ) -> (State, Option<&'static str>) {
        if why == diff::DIFF_STATE_MOVED_BEFORE_APPLY {
            let _ = self.set_running_state(State::RollingBack);
            return (State::Invalid, Some(why));
        }
        let mark = |x: &mut Self, detail: &'static str| {
            for e in &mut x.plans {
                if matches!(e.state, State::Running | State::RollingBack) {
                    e.safety_lost = Some(detail.to_string());
                }
            }
            x.paused = true;
        };
        if why == diff::DIFF_APPLY_MISMATCH {
            mark(self, diff::DIFF_APPLY_MISMATCH);
            return (State::NeedsAttention, Some(diff::DIFF_APPLY_MISMATCH));
        }
        if self.cfg.restore_backend != RestoreBackend::DiffBackup {
            self.paused = true;
            return (
                State::NeedsAttention,
                Some(diff::DIFF_BACKUP_BACKEND_CHANGED),
            );
        }
        if self.cfg.protection_level != Declaration::Declared(ProtectionLevel::Pl0) {
            self.paused = true;
            return (State::NeedsAttention, Some(diff::DIFF_BACKUP_LEVEL_RAISED));
        }
        if applied && self.cfg.rollback_mode == RollbackMode::Manual {
            self.paused = true;
            return (State::NeedsAttention, Some(ROLLBACK_MANUAL_REQUIRED));
        }
        let free = match waited {
            Some(free) => free,
            None => {
                let hash = self
                    .plans
                    .iter()
                    .find(|e| matches!(e.state, State::Running | State::RollingBack))
                    .map(|e| e.plan_hash.clone());
                self.wait_package_manager(why, hash)
            }
        };
        if !free {
            return self.hold_rollback(why);
        }
        let counts = self.rollback_counts();
        self.note_rollback_start(false);
        if self.set_running_state(State::RollingBack).is_err() {
            self.set_rollback_counts(counts);
            self.paused = true;
            return (State::NeedsAttention, Some(ROLLBACK_NOT_RECORDED));
        }
        let answer = self.host.diff_restore(plan_id);
        let r = match answer {
            Ok(r) => r,
            Err(h) => {
                // Started or not, its end is not known.
                mark(self, diff::DIFF_RESTORE_INCOMPLETE);
                return (State::NeedsAttention, Some(h.code));
            }
        };
        match diff::restore_outcome(&r) {
            Ok(()) => {
                let prev = self
                    .plans
                    .iter()
                    .find(|e| e.state == State::RollingBack)
                    .and_then(|e| match &e.restore_point {
                        Some(RestorePoint::DiffCopy { previous, .. }) => Some(previous.clone()),
                        _ => None,
                    });
                let landed = match (prev, self.host.packages()) {
                    (Some(p), Ok(pkgs)) => diff::landed(&p, &pkgs),
                    _ => false,
                };
                if landed {
                    (State::RolledBack, Some(why))
                } else {
                    mark(self, diff::DIFF_RESTORE_INCOMPLETE);
                    (State::NeedsAttention, Some(diff::DIFF_RESTORE_INCOMPLETE))
                }
            }
            Err((code, marked)) => {
                if marked {
                    mark(self, diff::DIFF_RESTORE_INCOMPLETE);
                } else {
                    self.paused = true;
                }
                (State::NeedsAttention, Some(code))
            }
        }
    }

    /// Start the rollback of the procedure already saved as `rolling_back`
    /// to `snap` ([`Host::rollback`]) and work out its state from the
    /// answer. `why` is the reason kept when it switched.
    fn switch_back(&mut self, snap: &str, why: &'static str) -> (State, Option<&'static str>) {
        match self.host.rollback(snap) {
            Ok(Rollback::Done) => (State::RolledBack, Some(why)),
            Ok(Rollback::NeedsReboot) => {
                self.paused = true;
                // What the next boot must be on: the default the switching
                // side reported, taken only if the backend says the same
                // now. Recorded with this boot, so that the start after the
                // reboot can check it.
                let reported = self.host.rollback_target();
                let default = self.host.snapshot_position().ok().and_then(|p| p.default);
                let target = match (reported, default) {
                    (Some(r), Some(d)) if r == d => r,
                    // The switch was made, but to what cannot be told: a
                    // person checks the default subvolume.
                    _ => return (State::NeedsAttention, Some(ROLLBACK_TARGET_UNKNOWN)),
                };
                let target_id = self.host.rollback_target_id();
                let boot = self.host.boot_id().ok();
                // The look the watch while waiting compares with
                // ([`Executor::watch_boot`]).
                let (inventory, no_look) = match self.boot_look_or_why() {
                    Some(Ok(look)) => (Some(look), None),
                    Some(Err(why)) => (None, Some(boot_look_failure(why))),
                    None => (None, None),
                };
                let partial = inventory.as_ref().is_some_and(|l| l.partial);
                let inventory = inventory.map(|l| l.summary);
                // Without the boot id the watch never matches this boot:
                // not watched either. A failed look is kept over this.
                let no_look = match (inventory.is_some(), boot.is_none()) {
                    (true, true) => Some(BOOT_SWITCH_NO_BOOT_ID),
                    _ => no_look,
                };
                self.boot_watched_at = Some(self.now());
                if inventory.is_some() {
                    self.set_boot_watch_unavailable(None);
                }
                if let Some(why) = no_look {
                    // Never watched: told once now, under the switch's
                    // operation, and warned while it waits.
                    self.boot_watch_change = Some(BootWatchChange {
                        unavailable: true,
                        code: Some(why),
                    });
                }
                for e in &mut self.plans {
                    if e.state == State::RollingBack {
                        e.rollback_target = Some(target.clone());
                        e.rollback_target_id = target_id;
                        e.rollback_boot.clone_from(&boot);
                        e.boot_inventory_at_switch.clone_from(&inventory);
                        e.boot_inventory_at_switch_partial = partial;
                        e.boot_inventory_at_switch_unavailable = no_look.map(str::to_string);
                    }
                }
                (State::AwaitingReboot, Some(why))
            }
            Err(e) => {
                // The rollback's code: what a person has to look at.
                self.paused = true;
                if e.code == ROLLBACK_OUTCOME_UNKNOWN {
                    // What the failed switch may have left, for a person:
                    // reported only.
                    let (numbers, unread) = self.host.rollback_left_behind();
                    for p in &mut self.plans {
                        if p.state == State::RollingBack {
                            p.left_behind.clone_from(&numbers);
                            p.left_behind_unread = unread.map(str::to_string);
                        }
                    }
                }
                (State::NeedsAttention, Some(e.code))
            }
        }
    }
}

/// Add `new` (a unit not yet in `list`) to the `check_marks` of a
/// procedure ([`Entry::check_marks`]), bounded by
/// [`pezate_ipc::MAX_CHECK_MARKS`]. While there is room it goes at the
/// end. When the list is full, an entry with a mark takes the place of
/// the last entry that has only `processes_read` (no mark), which is
/// removed; the others keep their order and the new one goes at the
/// end. A full list with no such entry, or a new entry without a mark,
/// leaves the list as it is. So entries with only the word never crowd
/// out a mark: the marks are what the operator acts on, the word is a
/// notice.
fn keep_check_marks(list: &mut Vec<pezate_ipc::CheckMarks>, new: pezate_ipc::CheckMarks) {
    if list.len() >= pezate_ipc::MAX_CHECK_MARKS {
        if new.marks.is_empty() {
            return;
        }
        let Some(i) = list.iter().rposition(|c| c.marks.is_empty()) else {
            return;
        };
        list.remove(i);
    }
    list.push(new);
}

#[cfg(test)]
mod tests;

/// Reading an executor state saved by a daemon whose own state version was
/// 2 or below, before the auditor's result had its current shape.
///
/// Only the fields whose old shape differs are read here, never into the
/// current types:
///
/// - `auditor` held a bare list of marked steps. It is checked for that
///   shape and dropped: an old list never counts as a review. Every
///   procedure is left with no auditor result (`audit_missing` until the
///   auditor answers again).
/// - A stage-1 record had no audit outcome. One handed out by `show` is
///   dropped (the next `show` issues a new one). An approved one is dropped
///   with its stage-2 signature; a procedure still `awaiting_second` or
///   `approved` goes back to `pending` and must be approved again. One that
///   already ran keeps its state.
///
/// Returns the state in the current shape, for [`Executor::restore`], and
/// the plan hashes of the procedures sent back to `pending`.
pub fn upgrade_v2_state(bytes: &[u8]) -> Result<(Vec<u8>, Vec<String>), Refused> {
    v2::upgrade(bytes)
}

/// Reading an executor state saved by a daemon whose own state version was
/// 11 or below, before the approval records named the restore backend.
///
/// Those records were all issued under `snapper`, but a signature covers
/// the record's exact bytes, so none can be completed and kept: every
/// stage-1 record handed out by `show` is dropped (the next `show` issues
/// a new one), and every approved stage-1 record is dropped with its
/// stage-2 signature. A procedure still `awaiting_second` or `approved`
/// goes back to `pending` and must be approved again; one that already
/// ran keeps its state (its records are not read again). The auditor's
/// result and everything else are kept. The state's own restore backend
/// is left absent, which reads as `snapper`.
///
/// Returns the state in the current shape, for [`Executor::restore`], and
/// the plan hashes of the procedures sent back to `pending`.
pub fn upgrade_unbound_records(bytes: &[u8]) -> Result<(Vec<u8>, Vec<String>), Refused> {
    v2::upgrade_records(bytes)
}

mod v2 {
    use super::{no, Refused};
    use serde::Deserialize;
    use serde_json::{Map, Value};

    /// The old auditor field: the marked steps, once received.
    /// Only its shape is checked; the marks themselves are never used.
    #[derive(Deserialize)]
    #[serde(transparent)]
    struct OldAuditor(#[allow(dead_code)] Option<Vec<usize>>);

    /// The entry's plan hash, as the other audit events name a procedure
    /// (empty when the stored entry has none, which a state that loads
    /// never has).
    fn plan_hash_of(e: &Map<String, Value>) -> String {
        e.get("plan_hash")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    }

    /// States in which an approval was waiting to be used.
    const NOT_YET_RUN: [&str; 2] = ["awaiting_second", "approved"];

    /// See [`super::upgrade_unbound_records`].
    pub(super) fn upgrade_records(bytes: &[u8]) -> Result<(Vec<u8>, Vec<String>), Refused> {
        let mut saved: Value = serde_json::from_slice(bytes).map_err(|_| no("bad_state"))?;
        let plans = saved
            .get_mut("plans")
            .and_then(Value::as_array_mut)
            .ok_or(no("bad_state"))?;
        let mut reset = Vec::new();
        for p in plans.iter_mut() {
            let e = p.as_object_mut().ok_or(no("bad_state"))?;
            if drop_records(e) {
                reset.push(plan_hash_of(e));
            }
        }
        let out = serde_json::to_vec(&saved).map_err(|_| no("serialize"))?;
        Ok((out, reset))
    }

    /// The approval records of one entry, dropped. Returns whether the
    /// entry went back to `pending`.
    fn drop_records(e: &mut Map<String, Value>) -> bool {
        e.insert("issued".to_string(), Value::Null);
        e.remove("issued_at");
        if e.get("stage1").is_none_or(Value::is_null) {
            return false;
        }
        e.insert("stage1".to_string(), Value::Null);
        e.insert("stage2".to_string(), Value::Null);
        let waiting = e
            .get("state")
            .and_then(Value::as_str)
            .is_some_and(|s| NOT_YET_RUN.contains(&s));
        if !waiting {
            return false;
        }
        e.insert("state".to_string(), Value::from("pending"));
        e.insert("approved_seq".to_string(), Value::from(0u64));
        e.insert("approved_at".to_string(), Value::Null);
        true
    }

    pub(super) fn upgrade(bytes: &[u8]) -> Result<(Vec<u8>, Vec<String>), Refused> {
        let mut saved: Value = serde_json::from_slice(bytes).map_err(|_| no("bad_state"))?;
        let plans = saved
            .get_mut("plans")
            .and_then(Value::as_array_mut)
            .ok_or(no("bad_state"))?;
        let mut reset = Vec::new();
        for p in plans.iter_mut() {
            let e = p.as_object_mut().ok_or(no("bad_state"))?;
            if upgrade_entry(e)? {
                reset.push(plan_hash_of(e));
            }
        }
        let out = serde_json::to_vec(&saved).map_err(|_| no("serialize"))?;
        Ok((out, reset))
    }

    /// Returns whether the entry went back to `pending`.
    fn upgrade_entry(e: &mut Map<String, Value>) -> Result<bool, Refused> {
        let old = e.get("auditor").cloned().unwrap_or(Value::Null);
        let OldAuditor(_) = serde_json::from_value(old).map_err(|_| no("bad_state"))?;
        e.insert("auditor".to_string(), Value::Null);
        e.insert("issued".to_string(), Value::Null);
        e.remove("issued_at");
        if e.get("stage1").is_none_or(Value::is_null) {
            return Ok(false);
        }
        e.insert("stage1".to_string(), Value::Null);
        e.insert("stage2".to_string(), Value::Null);
        let waiting = e
            .get("state")
            .and_then(Value::as_str)
            .is_some_and(|s| NOT_YET_RUN.contains(&s));
        if !waiting {
            return Ok(false);
        }
        e.insert("state".to_string(), Value::from("pending"));
        e.insert("approved_seq".to_string(), Value::from(0u64));
        e.insert("approved_at".to_string(), Value::Null);
        Ok(true)
    }
}

/// Reading an executor state of an older version as version
/// [`STATE_VERSION`]: one of version 1, saved before hand-offs existed,
/// gets an empty list of them; one of version 2 is read as it is, its
/// hand-offs without the configuration's hash. Only the version (and for
/// version 1 the new, empty list) changes; [`Executor::restore`] reads
/// the rest as strictly as ever. Refused with `bad_state_version` for
/// another version.
pub fn upgrade_hand_offs(bytes: &[u8]) -> Result<Vec<u8>, Refused> {
    hand_off::upgrade_v1(bytes)
}

/// Reading an executor state saved by a daemon whose own state version
/// was 18 or below, before the Level-A and Level-B rename: every
/// procedure that carries a word of before is set aside (one still
/// waiting becomes `invalid` with [`PLAN_WORDS_RENAMED`], and is never
/// applied; an old word is never read as the new one), and every
/// hand-off that carries one is dropped. Procedures without one load as
/// before. See the module `renamed`.
pub fn upgrade_renamed_words(bytes: &[u8]) -> Result<(Vec<u8>, SetAside), Refused> {
    renamed::upgrade(bytes)
}

/// The times of the count limits and of the manual rollbacks in a saved
/// state, checked first by [`Executor::restore`]: each must be a time
/// (`YYYY-MM-DDTHH:MM:SSZ`, [`pezate_ipc::utc::parse`]). The executor only
/// ever notes its clock's answer, which is one, so a time that is not one
/// means the state was written by something else or damaged. It is never
/// counted as in the window or out of it: the whole state is refused
/// (`bad_state`), as for any other break, and a person looks. (The window
/// helpers still count such a time as in the window, the side of holding,
/// should one ever reach them.)
fn check_limit_times(saved: &Saved) -> Result<(), Refused> {
    let all = saved
        .applies_started
        .iter()
        .chain(&saved.rollbacks_started)
        .chain(&saved.manual_rollbacks)
        .chain(&saved.superseded_times);
    for t in all {
        if pezate_ipc::utc::parse(t).is_none() {
            return Err(no("bad_state"));
        }
    }
    Ok(())
}

/// The record of rollbacks started ([`MAX_ROLLBACKS_PER_DAY`]) as read at
/// a start. A state saved before that record existed has none, while its
/// manual rollbacks of the last 24 hours did start rollbacks: the record
/// is then seeded from them (oldest first, at most [`MAX_LIMIT_RECORD`]),
/// so that an upgrade never resets the rollback budget. A record already
/// holding a time is kept as it is (every manual rollback since the record
/// exists is noted in both). No field of the saved state changes shape,
/// so [`STATE_VERSION`] stays: an empty record is never written, and reads
/// the same as an absent one.
fn seed_rollbacks_started(started: Vec<String>, manual: &[String]) -> Vec<String> {
    if !started.is_empty() {
        return started;
    }
    let skip = manual.len().saturating_sub(MAX_LIMIT_RECORD);
    manual.iter().skip(skip).cloned().collect()
}

/// The rules between the two lists of a saved state, checked before it is
/// used: a procedure with script steps is never one to apply, no plan id
/// is in both lists or twice in either, and each hand-off is well formed
/// ([`HandOff::check`]). Any break refuses the whole state (`bad_state`).
fn check_stages(plans: &[Entry], hand_offs: &[HandOff]) -> Result<(), Refused> {
    if hand_offs.len() > ho::MAX_HAND_OFF {
        return Err(no("bad_state"));
    }
    let mut ids = BTreeSet::new();
    for e in plans {
        if e.proc.steps.iter().any(|s| matches!(s, Step::LevelB(_))) {
            return Err(no("bad_state"));
        }
        // A saved stage is only Depth-A (irreversible apply), with its
        // reasons from the closed list; none without the stage.
        let stage_ok = match e.stage {
            None => e.stage_reasons.is_empty(),
            Some(pezate_ipc::Stage::ApplyIrreversible) => {
                !e.stage_reasons.is_empty()
                    && e.stage_reasons
                        .iter()
                        .all(|r| ho::IRREVERSIBLE_REASONS.contains(&r.as_str()))
            }
            Some(pezate_ipc::Stage::Apply | pezate_ipc::Stage::HandOff) => false,
        };
        if !stage_ok {
            return Err(no("bad_state"));
        }
        if !ids.insert(e.proc.plan_id.as_str()) {
            return Err(no("bad_state"));
        }
    }
    for h in hand_offs {
        h.check()?;
        if !ids.insert(h.plan_id.as_str()) {
            return Err(no("bad_state"));
        }
    }
    Ok(())
}

/// Most bytes the executor's saved state may take, as the daemon's state
/// file holds it (one JSON string, escaped), for a new hand-off to be
/// stored: a quarter of the largest state file read back (64 MiB in
/// `pezate-exec-host`), so hand-offs can never make the state too large
/// to read, for the executor or the rollback helper. Only storing a
/// hand-off is measured against it; no other save is.
pub const MAX_STATE_FOR_HAND_OFF: usize = 16 * 1024 * 1024;

/// Most bytes the procedures (`plans`) may take in the executor's saved
/// state, measured as [`MAX_STATE_FOR_HAND_OFF`] is (as escaped in the
/// daemon's state file), for a new procedure to approve to be accepted.
/// The largest state file read back is 64 MiB (`pezate-exec-host`):
///
/// ```text
///   16 MiB  MAX_STATE_FOR_HAND_OFF: no hand-off is stored past it, so
///           the hand-offs never take more
/// + 32 MiB  MAX_STATE_FOR_PLANS: the procedures when one is accepted
/// + 16 MiB  the rest of the state (approval ids used, the count limits'
///           times) and what the procedures record as they run
/// = 64 MiB
/// ```
///
/// Only accepting a procedure to approve is measured against it; no other
/// save is.
pub const MAX_STATE_FOR_PLANS: usize = 32 * 1024 * 1024;

/// A new procedure to approve would make the procedures in the saved
/// state larger than [`MAX_STATE_FOR_PLANS`], even after every ended one
/// that may leave has left: it is refused, not kept, and the saved state
/// stays as it was.
pub const PLANS_STATE_TOO_LARGE: &str = "plans_state_too_large";

/// Whether the saved state `bytes` fits in `room`: its length as an
/// escaped JSON string, as the daemon embeds it, is at most `room`.
fn fits_room(bytes: &[u8], room: usize) -> bool {
    // With its two quotes.
    escaped_len(bytes).is_some_and(|n| n.saturating_add(2) <= room)
}

/// The length of `bytes` as an escaped JSON string, as the daemon embeds
/// the saved state, without the two quotes; `None` when not UTF-8.
/// Escaping goes character by character, so the escaped length of a
/// whole is the sum of its parts'.
fn escaped_len(bytes: &[u8]) -> Option<usize> {
    std::str::from_utf8(bytes)
        .ok()
        .and_then(|s| serde_json::to_string(s).ok())
        .map(|s| s.len().saturating_sub(2))
}

/// Gate 1's refusal as saved with a procedure and given in `list`.
fn saved_boot_refusal(r: &BootRefusal) -> pezate_ipc::BootRefused {
    pezate_ipc::BootRefused {
        code: r.code.to_string(),
        detail: r.detail.map(str::to_string),
        class: r.class.map(str::to_string),
        package: r.package.clone(),
    }
}

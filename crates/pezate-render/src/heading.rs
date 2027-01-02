// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The fixed headings and labels of the approval screen.
//!
//! `pezate show` and `pezate approve` print these words exactly, so tests
//! and readers can find each part of the screen by searching for them.
//! They are fixed English text and are never translated or built from
//! input. Values (plan ids, versions, step numbers) follow a label on the
//! same line; the label itself never changes.
//!
//! In screen order (machine facts, then the steps, then
//! what the planner claims but the host cannot check, then the AI's
//! explanation as a labelled reference):
//!
//! | Constant | Printed as | Present when |
//! |---|---|---|
//! | [`NOT_REVIEWED`] | the whole sentence, then ` (` [`AUDIT_REASON`] `: <code>)`; the first line of the screen | the auditor did not review the procedure |
//! | [`PROCEDURE`] | `Procedure <plan_id> for host <host_id>` | always |
//! | [`VALID_UNTIL`] | `Valid until <time>` | always |
//! | [`SUMMARY`] | `Summary: <n> packages to update.` (`1 package`), then [`summary_second_line`] (`Needs a second approval: <k> steps.` and [`SUMMARY_SECOND_HOW`]) with one line per distinct reason, `  <reason>: steps <i>, <j>, ...` ([`summary_reason_line`]; after [`SUMMARY_MAX_STEPS`] numbers, `and <n> more`), or [`SUMMARY_NO_SECOND`]; then `Cannot be rolled back: <m> steps.` ([`summary_not_rolled_back_line`]) when some step cannot be rolled back; then a blank line | always, right after [`VALID_UNTIL`]: `<n>` counts the packages after resolving dependencies (the package steps when the host did not resolve them); the steps and reasons are those under [`SECOND_STAGE`]; `<m>` is every step of a Depth-A (irreversible apply) record, else 0 |
//! | [`FACTS`] | `== What will change (facts computed by pezate) ==` | always |
//! | [`PACKAGES`] | `Packages, after resolving dependencies:` | the host resolved the packages |
//! | [`DPKG_ONLY_SUMMARY`] | `installed versions found only in the dpkg status: <n> of <m> upgrades`, then the whole line [`DPKG_ONLY_SUMMARY_NOTE`]; once, right under [`PACKAGES`] | the installed version of some upgraded package is only in the dpkg status; never a mark |
//! | [`KEEP_ANY`] | the whole line, with `<name>` as it stands; once, under [`PACKAGES`] before the changes | the executor measured the facts of some upgraded package |
//! | [`FOUND_IN`] | `installed version found in: <repos> (official)`, or a fixed value ([`FOUND_SEEN_BEFORE`], [`FOUND_DPKG_ONLY`], [`FOUND_NOT_MEASURED`]); under a change | the executor measured where the installed version came from |
//! | [`TARGET_FROM`] | `target version from: <repos>`, or [`TARGET_NOT_FOUND`]; under a change | as [`FOUND_IN`] |
//! | [`LEFT_ARCHIVE_NOTE`] | the whole line, under a change | the installed version is only in the dpkg status |
//! | [`PACKAGE_FILES`] | `package files: as shipped` or `package files: not measured (...)`, then ` (<n> missing, <n> not readable)` when any | the executor compared the installed files |
//! | [`FILES_CHANGED`] | `package files changed on disk: <n>`, then one path per line | some installed file differs |
//! | [`CONFFILES`] | `may change its configuration files: <n>`, then one path per line (at most 5), then [`CONFFILES_MORE`] when not all are listed, then [`CONFFILES_NOTE`] | the installed package declares configuration files (dpkg's `conffiles`); never a mark |
//! | [`CONFFILES_UNREAD`] | `lines of the configuration-file list that could not be read: <n>`; after the paths of [`CONFFILES`] and before [`CONFFILES_NOTE`] when there are any | some line of dpkg's `conffiles` could not be read; never a mark |
//! | [`CONFFILES_UNREADABLE`] | the whole line, where [`CONFFILES_UNREAD`] would be | dpkg's `conffiles` is there but could not be read (over the size limit, not trusted, or a read error); a missing list is not this; never a mark |
//! | [`UNITS_RESTARTED`] | `Units restarted:`, one unit per line, or [`NONE`] | always |
//! | [`DEFAULT_CHECKS`] | `Default checks (always run): ` then [`default_checks_line`] | always |
//! | [`NOT_ROLLED_BACK`] | `Cannot be rolled back:`, then every line of [`NOT_ROLLED_BACK_LINES`] | always |
//! | [`OUTSIDE_SNAPSHOT`] | `Paths outside the snapshot (measured by pezate):`, then one path per line, or [`NONE`]; last under [`NOT_ROLLED_BACK`] but for [`OUTSIDE_SANDBOX_HIDDEN`] and [`OUTSIDE_UNCHECKED`] | the executor reports what it measured at start |
//! | [`OUTSIDE_SNAPSHOT_UNKNOWN`] | the whole line, last under [`NOT_ROLLED_BACK`] | instead of [`OUTSIDE_SNAPSHOT`], when the executor reports nothing measured |
//! | [`OUTSIDE_SANDBOX_HIDDEN`] | `Cannot be checked because of the sandbox; a rollback may restore these too, so assume changes made there after the snapshot are lost:`, then one path per line; right after the [`OUTSIDE_SNAPSHOT`] list | the executor measured, and its own sandbox hid some places |
//! | [`OUTSIDE_UNCHECKED`] | `Not checked; may be outside the snapshot and not rolled back:`, then one path per line; after the [`OUTSIDE_SNAPSHOT`] list and [`OUTSIDE_SANDBOX_HIDDEN`] | the executor measured, and could not check some places |
//! | [`STEPS`] | `Steps:` | always |
//! | [`FILE_STEP_NOTICE`] | the whole sentence, the first line under the step's line, before its content and its diff | each file step (Level-A `file`), once per step; never under another step. `pezate show --json` gives it as `notice` in `file_steps`, one object `{"step": <n>, "notice": <sentence>}` per file step in step order (`[]` when there is none) |
//! | [`HAND_OFF_FILE_STEP_NOTICE`] | the whole sentence, in the step file (`step-N.sh`) of a hand-off: as a comment line (`# ` before it) right under the step's first line, before the rest of the file; and printed (`printf`) right before the step shows the new content or its difference, when the person runs it | each file step (Level-A `file`) of a hand-off, once per step; never in another step's file, `run.sh`, `undo-N.sh` or `reference.txt` |
//! | [`NEW_CONTENT`] | `new content:` | under each file step |
//! | [`CURRENT_DIFF`] | `changes against the current file:` | a file step whose current file was read |
//! | [`FIXED_UNVERIFIED`] | the whole sentence, the line under the step's line | each package upgrade step the planner listed in `fixed_unverified` in the signed procedure; `pezate show --json` adds [`FIXED_UNVERIFIED_CODE`] to `warnings` and gives the list as `fixed_unverified` |
//! | [`TO_REPLACED`] | the whole sentence, the line under the step's line | each package upgrade step the planner listed in `to_replaced` in the signed procedure; `pezate show --json` gives the list as `to_replaced` |
//! | [`SECOND_STAGE`] | `Needs second-stage approval (pezate approve --dangerous, after pezate approve):` | some step is marked, or the auditor did not review the procedure |
//! | [`MARK_NOT_REVIEWED`] | the whole line, first under [`SECOND_STAGE`] | the auditor did not review the procedure |
//! | [`MARK_PEZATE`] | `step N: <reason> [pezate]` | a step pezate itself marked |
//! | [`MARK_AUDITOR`] | `step N: <reason> [auditor only]` | a step only the auditor marked |
//! | [`AUDITOR_HEAVY`] | the whole warning sentence | the auditor marked more than half |
//! | [`NO_SECOND_STAGE`] | `No step needs second-stage approval.` | no step is marked and the auditor reviewed the procedure |
//! | [`NO_SECOND_STAGE_NOTE`] | the whole sentence, the line right under [`NO_SECOND_STAGE`] | with [`NO_SECOND_STAGE`] |
//! | [`AUDITOR_MARKS`] | `Auditor marks:`, then one mark per line: `step N: <kind>, ` and [`WHOLE_STEP`] or `line <n>` ([`LINE`]) | the auditor marked a step |
//! | [`ROLLBACK`] | the whole sentence | always |
//! | [`NEXT_BOOT_CHECKED`] | the whole sentence | always (every plan shown passed gate 1) |
//! | [`BOOT_NOT_ROLLED_BACK`] | the whole sentence | always (every plan shown passed gate 1) |
//! | [`PLANNER_CLAIMS`] | `== Claims from the planner (checked by the planner only) ==` | always; after the steps, before the AI's explanation |
//! | [`CVES_CLAIMED`] | `CVEs the plan says it fixes (...):`, one id per line, or [`NONE`] | always, under [`PLANNER_CLAIMS`] |
//! | [`NOT_PLANNED_LINE`] | `Affected packages not in this plan (computed by the planner, not checked by the host):`, then [`NOT_PLANNED_LEAD`], then one line per listed package from [`not_planned_line`], then `  and <k> more` ([`not_planned_more`]) when not all are listed, then [`NOT_PLANNED_WHERE`]; under [`PLANNER_CLAIMS`], after the [`CVES_CLAIMED`] list | the planner marked affected packages that no upgrade step covers (`affected_not_planned` in the signed procedure) |
//! | [`AI_EXPLANATION`] | `== Reference: the planner's explanation (written by AI, not checked by pezate) ==`, then [`crate::ai::AI_LINES_NOTE`] and [`crate::ai::AI_NOT_CHECKED_NOTE`] once, then each line of the explanation, escaped, wrapped to the terminal's width by [`crate::ai::ai_lines_text`], so that every line, a wrapped one included, starts with [`crate::ai::AI_LINE_PREFIX`] (`AI> `); an empty line of the explanation is `AI> ` alone; then a blank line | the plan has an explanation; always after every machine fact |
//! | [`PLAN_HASH`] | `plan_hash <hash>` | `pezate show`, after the screen |
//! | [`APPROVAL_ID`] | `plan_hash <hash> approval_id <id>`, the last line of the screen | `pezate approve`, before its question |
//! | [`STEP`] | `Step N:` | `pezate approve --dangerous`, before each marked step |
//!
//! [`NONE`] is the whole item line of a list section that is empty: a
//! section is never left out because it has nothing in it.
//!
//! Exactly one of [`SECOND_STAGE`] and [`NO_SECOND_STAGE`] is shown;
//! [`NO_SECOND_STAGE_NOTE`] always follows [`NO_SECOND_STAGE`].
//! Exactly one of [`OUTSIDE_SNAPSHOT`] and [`OUTSIDE_SNAPSHOT_UNKNOWN`] is
//! shown.
//!
//! When the approval binds a trial record of the script steps, `pezate
//! approve` prints, after the screen and before the question, the labels
//! in [`TRIAL_SCREEN`] (`pezate approve --dangerous` prints only the
//! marked step's part, under [`STEP`]):
//!
//! | Constant | Printed as | Present when |
//! |---|---|---|
//! | [`TRIAL`] | `== Trial run record (...) ==` | the record binds a trial record; stage 1 only |
//! | [`TRIAL_STEP`] | `Trial of step N:` | each script step |
//! | [`TRIAL_BASH`] | `bash: <sha256> version <text>` ([`TRIAL_BASH_VERSION`]) | each script step |
//! | [`TRIAL_COUNTS`] | `Counts: written paths <n>, changed directories <n>, opened places <n>` ([`TRIAL_COUNT_WRITTEN`], [`TRIAL_COUNT_DIRS`], [`TRIAL_COUNT_OPENED`]) | each script step |
//! | [`TRIAL_OPENED`] | `Refused places opened for this step by the second stage:`, then one path per line, or [`NONE`] | each script step |
//! | [`TRIAL_WRITTEN`] | `Written paths (...):`, then one path per line: `<path>: <kind>`, ` -> <target>` ([`TRIAL_LINK_TARGET`]) for a link, ` mode <octal> uid <n> gid <n>` ([`TRIAL_MODE`], [`TRIAL_UID`], [`TRIAL_GID`]) unless absent, `, ` and [`TRIAL_ACL`], [`TRIAL_XATTR`], [`TRIAL_VARIES`] when set, `, ` [`TRIAL_HARD_LINKS`] `, ` [`TRIAL_LINK_COUNT`] ` <n>` for a file whose link count is not 1, then `; before: ` ([`TRIAL_BEFORE`]) and the same for the state before | each script step |
//! | [`TRIAL_RW_DIRS`] | `Directories whose entries changed (rw_dirs):`, then one directory per line and under it one name per line, `added: <name>` or `removed: <name>` ([`TRIAL_ADDED`], [`TRIAL_REMOVED`]), or [`NONE`] | each script step |
//! | [`TRIAL_LONG`] | `The trial run record above was shown in full: <n> lines. ...` ([`TRIAL_LONG_READ`]), right before the question | the trial lines shown are more than the CLI's fixed number |
//!
//! The counts and the opened places come first, so that a long list of
//! written paths cannot push the places the second stage opens out of
//! sight. Every value under these labels is checked by the trial record's
//! parser (paths and names of `[A-Za-z0-9._/+-]`, hashes, numbers, fixed
//! kind words) and is printed through [`crate::ident`]. No list is
//! shortened.
//!
//! `pezate status` prints the labels in [`STATUS`], each followed by `: `
//! and a value on the same line:
//!
//! | Constant | Printed as | Present when |
//! |---|---|---|
//! | [`PAUSED_SINCE`] | `Paused since <time> by <user>` ([`paused_since_line`]): the time from the executor's clock ([`TIME_UNREADABLE`] when it is not a UTC time), the user name of the uid that paused, or the uid when it has no name, or [`PAUSED_BY_EXECUTOR`] when the executor paused itself; the first line after the preview line and the planner's and the collector's strong warnings | `status`, the executor is paused and says since when |
//! | [`APPROVED_PLAN_REJECTED`] | `Approved plan <plan_id> was rejected by <user> at <time>` ([`approved_rejected_line`]), one line per such plan, under [`PAUSED_SINCE`] | `status`, a plan that was `approved` was rejected and is still listed |
//! | [`EXECUTOR`] | `Executor: running` or `Executor: paused`, or `Executor: paused (<reason>)` when the executor paused itself (`consecutive_auto_rollbacks`) | `status` |
//! | [`PROTECTION_LEVEL`] | `Protection level: <value>`, the value from [`protection_level_value`] | `status`, and the first line of `pezate show` and `pezate approve` |
//! | [`WARNING`] | `Warning: <code>: <sentence>`, one line per code, the sentence from [`STATUS_WARNINGS`] | `status`, the executor reports warnings, or the configuration on disk differs from the executor's (`executor_config_stale`); also `pezate show` and `pezate approve`, after the screen, for the warnings in the `show` answer, and first, before the screen, for `executor_config_stale` |
//! | [`NEEDS_ATTENTION`] | `Needs attention: <plan_id> <class>: <sentence>`, one line per procedure in `needs_attention`: the class (`recovery_required`, `rollback_failed`, `state_unknown`) from the executor crate's fixed table (`pezate_exec::restore_class`) and its fixed sentence; under [`WARNING`]. In `status <plan_id>`, `Needs attention: <class>: <sentence>` after [`REASON`] | `status`, a procedure is `needs_attention` |
//! | [`LIMITS_REOPEN_AT`] | `Limits reopen at: <time>`, from the executor's clock; [`TIME_UNREADABLE`] in place of a value that is not a UTC time | `status`, a count limit is reached and the executor says when its window reopens |
//! | [`RUNNING_PLAN`] | `Running plan: <plan_id>` | `status`, a procedure runs or rolls back |
//! | [`LOG_HEAD`] | `Audit log head: file=<file> seq=<seq> hash=<hash>` | `status` |
//! | [`PLANS`] | `Plans: <count>`, then one line per procedure | `status` |
//! | [`PROCEDURE`] | `Procedure <plan_id>` | `status <plan_id>` |
//! | [`STATE`] | `State: <state>` | `status <plan_id>` |
//! | [`REASON`] | `Reason: <code>` | `status <plan_id>`, a reason is known |
//! | [`FAILURE`] | `Failure: <code>` | `status <plan_id>`, a run failed |
//! | [`PLAN_HASH`] | `plan_hash <hash>` | `status <plan_id>` |
//! | [`APPROVED_AT`] | `Approved at: <time>` | `status <plan_id>`, approved |
//! | [`SNAPSHOT`] | `Snapshot: <number>` | `status <plan_id>`, a snapshot was taken |
//! | [`ROLLBACK_RESULT`] | `Rollback result: <code>` | `status <plan_id>`, a rollback was attempted |
//! | [`UNEXPECTED_CHANGES`] | `Unexpected package changes: <total>`, then one line per package (`  <name> <kind> <before> -> <after>`, `(expected <version>)`), at most [`STATUS_LIST_MAX`] | `status <plan_id>`, the package state after the apply differed from the transaction |
//! | [`UNITS_NOT_RUNNING`] | `Units not running after rollback: <unit> <unit> ...`, at most [`STATUS_LIST_MAX`], then `(+<n> more)`, as an indented line under the plan in `status` | a rolled-back procedure's units were not active after the reboot |
//! | [`UNITS_STARTING`] | `Units still starting after rollback: <unit> <unit> ...`, at most [`STATUS_LIST_MAX`], then `(+<n> more)`, as an indented line under the plan in `status` | a rolled-back procedure's units were still starting after the reboot (not running yet) |
//! | [`PROCESSES_NOT_READ`] | `Processes not read (<word>): <unit> <unit> ...`, one line per word of `pezate_ipc::processes_read::ALL` (`not_loaded`: systemd no longer had the stopped unit loaded), at most [`STATUS_LIST_MAX`] units, then `(+<n> more)`; after the `Warning:` lines of the check marks, indented under the plan in `status` | a `unit_inactive` check of the procedure passed without its process list read (a notice only) |
//! | [`SECOND_CHECK_DUE`] | `Second check due: <time> (in <n>s)`, or `(due now)` once passed | `status <plan_id>`, `verifying` |
//! | [`AWAITING_REBOOT`] | `Awaiting reboot: yes` or `no` | `status <plan_id>` |
//! | [`REBOOT_WARNING`] | the whole sentence | a reboot is awaited |
//! | [`HAND_OFFS`] | `Hand-offs (Depth-B, Prepared for you to run): <count> of <limit>`, then one line per stored hand-off (`  <plan_id>  <state>  reasons=<code>,<code>  expires_at=<time>  fetched=yes|no`), then [`HAND_OFF_HINT`] when there is one | `status` |
//! | [`HAND_OFF_HINT`] | the whole sentence, indented under the hand-offs | `status`, at least one hand-off is stored |
//! | [`HAND_OFF`] | `Hand-off <plan_id>`, then [`STATE`], [`HAND_OFF_REASONS`], one line per detail of a cause (`crate::hand_off::FOUND` `<detail> (<cause>)`, both codes), [`HAND_OFF_STORED_AT`], [`HAND_OFF_EXPIRES_AT`], [`HAND_OFF_FETCHED`], [`PLAN_HASH`] and [`HAND_OFF_HINT`] | `status <plan_id>` for a stored hand-off |
//! | [`HAND_OFF_REASONS`] | `Reasons: <code> <code> ...` | `status <plan_id>`, a hand-off |
//! | [`HAND_OFF_STORED_AT`] | `Stored at: <time>`, from the executor's clock | `status <plan_id>`, a hand-off |
//! | [`HAND_OFF_EXPIRES_AT`] | `Expires at: <time>` | `status <plan_id>`, a hand-off |
//! | [`HAND_OFF_FETCHED`] | `Fetched: no`, or `Fetched: yes (<n> times)` | `status <plan_id>`, a hand-off |

/// First line: `Procedure <plan_id> for host <host_id>`.
pub const PROCEDURE: &str = "Procedure";
/// `Valid until <time>`.
pub const VALID_UNTIL: &str = "Valid until";
/// The machine facts section.
pub const FACTS: &str = "What will change (facts computed by pezate)";
/// The packages that change, as the host's package manager resolved them.
pub const PACKAGES: &str = "Packages, after resolving dependencies";
/// Once, right under [`PACKAGES`]: `<text>: <n> of <m> upgrades`, how
/// many upgraded packages have an installed version found only in the
/// dpkg status ([`FOUND_DPKG_ONLY`]). A fact, never a mark: shown so that
/// the count is read once instead of on every package.
pub const DPKG_ONLY_SUMMARY: &str = "installed versions found only in the dpkg status";
/// The whole line after [`DPKG_ONLY_SUMMARY`].
pub const DPKG_ONLY_SUMMARY_NOTE: &str =
    "pezate cannot tell an old official build that left the archive from a local build; a local build is replaced";
/// Once, the whole line: how to keep a package from being upgraded.
/// `<name>` stands for the package name and is printed as it is here.
pub const KEEP_ANY: &str =
    "to keep a package as it is: apt-mark hold <name> (then this plan is refused)";
/// Under a change: where the installed version was found.
pub const FOUND_IN: &str = "installed version found in";
/// After the repositories of [`FOUND_IN`] or [`TARGET_FROM`]: an official one.
pub const OFFICIAL: &str = "(official)";
/// After the repositories of [`FOUND_IN`]: none of them official.
pub const NOT_OFFICIAL: &str = "(not official)";
/// [`FOUND_IN`] value: in no list now, but in the ledger of versions seen.
pub const FOUND_SEEN_BEFORE: &str = "none now (pezate saw it in an official list before)";
/// [`FOUND_IN`] value: found nowhere but in the dpkg status.
pub const FOUND_DPKG_ONLY: &str = "none (only the dpkg status)";
/// [`FOUND_IN`] value: no verified official list for the architecture.
pub const FOUND_NOT_MEASURED: &str = "not measured (no verified official list)";
/// Under a change: where the target version comes from.
pub const TARGET_FROM: &str = "target version from";
/// [`TARGET_FROM`] value: the target is in no verified list.
pub const TARGET_NOT_FOUND: &str = "not found in a verified list";
/// Under a change found only in the dpkg status.
pub const LEFT_ARCHIVE_NOTE: &str =
    "note: an old official build that left the archive looks the same";
/// Under a change: `package files: <value>`.
pub const PACKAGE_FILES: &str = "package files";
/// [`PACKAGE_FILES`] value: every compared file is as shipped.
pub const FILES_AS_SHIPPED: &str = "as shipped";
/// [`PACKAGE_FILES`] value: the files were not compared.
pub const FILES_NOT_MEASURED: &str = "not measured (no md5sums, or over the limit)";
/// Under a change: `package files changed on disk: <n>`.
pub const FILES_CHANGED: &str = "package files changed on disk";
/// After a [`PACKAGE_FILES`] or [`FILES_CHANGED`] line: files missing.
pub const FILES_MISSING: &str = "missing";
/// After a [`PACKAGE_FILES`] or [`FILES_CHANGED`] line: files not read.
pub const FILES_NOT_READABLE: &str = "not readable";
/// Under a change: `opened without openat2: <n> files`, shown only when
/// the executor opened files by the component walk.
pub const OPENED_WITHOUT_OPENAT2: &str = "opened without openat2";
/// Under a change: `may change its configuration files: <n>`, then the
/// first paths, one per line. From dpkg's list of the installed package's
/// configuration files; the files are not read. Never a mark.
pub const CONFFILES: &str = "may change its configuration files";
/// After the paths of [`CONFFILES`], when not all of them are listed.
pub const CONFFILES_MORE: &str = "(more not listed)";
/// Under a change: `lines of the configuration-file list that could not
/// be read: <n>`. Lines of dpkg's list that are not in the form of
/// deb-conffiles(5) or name a path with whitespace, a control or an
/// invisible character: counted, never shown. Never a mark.
pub const CONFFILES_UNREAD: &str = "lines of the configuration-file list that could not be read";
/// Under a change, the whole line: dpkg's list of the installed
/// package's configuration files is there but could not be read (over
/// the size limit, not trusted, or a read error), so none are listed and
/// none are counted. A missing list is not this. Never a mark.
pub const CONFFILES_UNREADABLE: &str = "the configuration-file list could not be read";
/// The last line under [`CONFFILES`].
pub const CONFFILES_NOTE: &str =
    "note: if you edited one of these, the upgrade may ask what to do with it or replace it; pezate does not check for edits";
/// The units the procedure restarts, from every step, once each.
pub const UNITS_RESTARTED: &str = "Units restarted";
/// The health checks the executor adds to every procedure, whatever it
/// says; a procedure cannot remove them.
pub const DEFAULT_CHECKS: &str = "Default checks (always run)";
/// What [`DEFAULT_CHECKS`] are, on the same line.
pub const DEFAULT_CHECKS_LINE: &str =
    "units still active, listening ports still listening, no unit newly failed.";
/// What a rollback does not undo.
pub const NOT_ROLLED_BACK: &str = "Cannot be rolled back";
/// The fixed statements under [`NOT_ROLLED_BACK`], in screen order.
pub const NOT_ROLLED_BACK_LINES: &[&str] = &[
    "Manual changes made on the host after apply, and updates installed automatically since the snapshot (for example by unattended-upgrades), are lost when the snapshot is restored.",
    "A rollback needs a reboot, and pezate does not reboot the host by itself.",
    "While a rollback awaits a reboot, the next reboot, whatever causes it, is set to start the pre-apply snapshot; pezate checks after the boot whether it did.",
    "Data outside the snapshot (for example a database on another subvolume) is not rolled back.",
];
/// The clause [`default_checks_line`] puts before the final full stop of
/// [`DEFAULT_CHECKS_LINE`], before the number of restarts.
pub const DEFAULT_CHECKS_RESTARTS: &str = "no unit touched by the plan restarting by itself";
/// What [`DEFAULT_CHECKS`] are, on the same line: [`DEFAULT_CHECKS_LINE`]
/// with `, ` [`DEFAULT_CHECKS_RESTARTS`] before its final full stop, then
/// ` <n> or more times` for `n` of 2 or more and ` even once` for 1, `n`
/// being the number of restarts by itself of one unit that fail the
/// watch after applying as the executor's answer gives it (never a
/// number of the client's own, so that the screen states only what the
/// check uses). Without a number (an older executor, or 0), the clause is
/// left out: [`DEFAULT_CHECKS_LINE`] alone.
pub fn default_checks_line(restart_fail_at: Option<u32>) -> String {
    let base = DEFAULT_CHECKS_LINE
        .strip_suffix('.')
        .unwrap_or(DEFAULT_CHECKS_LINE);
    match restart_fail_at {
        Some(1) => format!("{base}, {DEFAULT_CHECKS_RESTARTS} even once."),
        Some(n) if n >= 2 => format!("{base}, {DEFAULT_CHECKS_RESTARTS} {n} or more times."),
        _ => DEFAULT_CHECKS_LINE.to_string(),
    }
}
/// Under [`NOT_ROLLED_BACK`]: the directories the executor measured as
/// outside the snapshot (another subvolume or file system).
pub const OUTSIDE_SNAPSHOT: &str = "Paths outside the snapshot (measured by pezate)";
/// Shown under [`NOT_ROLLED_BACK`] while the host does not report which
/// paths lie outside its snapshot.
pub const OUTSIDE_SNAPSHOT_UNKNOWN: &str = "Paths outside the snapshot: not measured yet";
/// Right after the [`OUTSIDE_SNAPSHOT`] list: the places the executor's
/// own sandbox hides from it (`ProtectHome=` covers `/home` and `/root`),
/// so it cannot check them.
///
/// What the line claims, and how sure pezate is (an assumption is written
/// on the side where the person loses data):
/// - measured: the executor's sandbox hides these places, so pezate did
///   not look at them;
/// - decided: a rollback may restore them too (when they are in the same
///   subvolume as `/`) or leave them as they are (another subvolume or
///   file system); pezate does not know which;
/// - assumed: changes made there after the snapshot are lost. The line
///   tells the person to assume so, as a rollback that restores them
///   undoes those changes.
pub const OUTSIDE_SANDBOX_HIDDEN: &str = "Cannot be checked because of the sandbox; a rollback \
     may restore these too, so assume changes made there after the snapshot are lost";
/// After the [`OUTSIDE_SNAPSHOT`] list and [`OUTSIDE_SANDBOX_HIDDEN`]: the
/// places the executor could not check because their file system
/// (overlayfs, FUSE, an unknown type) may keep its data in the root
/// subvolume (and, from an older executor, those its sandbox hides).
/// They are not known to be in the snapshot, so they are listed as maybe
/// outside it rather than left out.
pub const OUTSIDE_UNCHECKED: &str = "Not checked; may be outside the snapshot and not rolled back";
/// The item line of an empty list section.
pub const NONE: &str = "none";
/// The steps, rebuilt from the structured procedure.
pub const STEPS: &str = "Steps";
/// Under each file step, before its content and its diff: what the
/// step writes and who wrote it, and that the content can run when
/// another program reads the file as code. Worded as in
/// `docs/security-model.md` ("Files you allow can hold code").
pub const FILE_STEP_NOTICE: &str = "This step writes, as root, content that the planner wrote from the AI model's answer. If a program reads this file as code or as settings that can run code, that content can run. Read the change before you sign.";
/// In a hand-off (`pezate hand-off`), in the step file of each file
/// step: under the step's first line as a comment, and printed before
/// the new content or its difference is shown. The same warning as
/// [`FILE_STEP_NOTICE`], for a person who writes the file by hand
/// rather than signing it.
pub const HAND_OFF_FILE_STEP_NOTICE: &str = "This content was written by the planner from the AI model's answer. If a program reads this file as code or as settings that can run code, that content can run. Read it before you write it as root.";
/// Under a file step: its whole new content.
pub const NEW_CONTENT: &str = "new content";
/// Under a file step: the diff against the file there now.
pub const CURRENT_DIFF: &str = "changes against the current file";
/// The marked steps that need the second stage.
pub const SECOND_STAGE: &str =
    "Needs second-stage approval (pezate approve --dangerous, after pezate approve)";
/// The first line of the summary at the head of the screen:
/// `Summary: <n> packages to update.` ([`summary_line`]).
pub const SUMMARY: &str = "Summary";
/// The end of the summary line on the second approval: the order of the
/// two approvals, `{plan_id}` the plan.
pub const SUMMARY_SECOND_HOW: &str = "Approve the plan with pezate approve {plan_id} first, then run pezate approve --dangerous {plan_id}.";
/// The summary line when no step needs the second approval.
pub const SUMMARY_NO_SECOND: &str = "No step needs a second approval.";
/// The most step numbers a reason line of the summary lists; the others
/// are counted (`and <n> more`).
pub const SUMMARY_MAX_STEPS: usize = 10;

/// `<n> step` or `<n> steps`.
fn count_of(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

/// `Summary: <n> packages to update.` (`1 package`).
pub fn summary_line(packages: usize) -> String {
    format!(
        "{SUMMARY}: {} to update.",
        count_of(packages, "package", "packages")
    )
}

/// `Needs a second approval: <k> steps. ` then [`SUMMARY_SECOND_HOW`]
/// for `plan_id` (already escaped by the caller).
pub fn summary_second_line(steps: usize, plan_id: &str) -> String {
    format!(
        "Needs a second approval: {}. {}",
        count_of(steps, "step", "steps"),
        SUMMARY_SECOND_HOW.replace("{plan_id}", plan_id)
    )
}

/// `  <reason>: steps <i>, <j>, ...`: the first [`SUMMARY_MAX_STEPS`]
/// numbers, then ` and <n> more` for the others; `step <i>` for one.
pub fn summary_reason_line(reason: &str, steps: &[usize]) -> String {
    let shown: Vec<String> = steps
        .iter()
        .take(SUMMARY_MAX_STEPS)
        .map(ToString::to_string)
        .collect();
    let word = if steps.len() == 1 { "step" } else { "steps" };
    let l = format!("  {reason}: {word} {}", shown.join(", "));
    match steps.len().checked_sub(SUMMARY_MAX_STEPS) {
        Some(more) if more > 0 => format!("{l} and {more} more"),
        _ => l,
    }
}

/// `Cannot be rolled back: <m> steps.` ([`NOT_ROLLED_BACK`]).
pub fn summary_not_rolled_back_line(steps: usize) -> String {
    format!("{NOT_ROLLED_BACK}: {}.", count_of(steps, "step", "steps"))
}
/// Tag of a mark pezate computed.
pub const MARK_PEZATE: &str = "[pezate]";
/// Tag of a mark only the auditor made.
pub const MARK_AUDITOR: &str = "[auditor only]";
/// Warning when the auditor marked more than half of the steps.
pub const AUDITOR_HEAVY: &str = "WARNING: the auditor marked more than half of the steps. Look at each one; do not approve them as a formality.";
/// No step needs the second stage.
pub const NO_SECOND_STAGE: &str = "No step needs second-stage approval.";
/// The line right under [`NO_SECOND_STAGE`]: whose assessment it is.
pub const NO_SECOND_STAGE_NOTE: &str = "This is the auditor's assessment, with pezate's own marks; it is not a guarantee. Read every step before you approve.";
/// The first line of the screen when the auditor did not review the
/// procedure.
pub const NOT_REVIEWED: &str = "WARNING: the auditor did not review this procedure. It needs the second-stage approval as a whole.";
/// Label of the auditor's reason code, after [`NOT_REVIEWED`].
pub const AUDIT_REASON: &str = "auditor's reason";
/// Under [`SECOND_STAGE`]: the whole procedure, not reviewed.
pub const MARK_NOT_REVIEWED: &str = "whole procedure: not reviewed by the auditor";
/// Every auditor mark with its kind and line.
pub const AUDITOR_MARKS: &str = "Auditor marks";
/// An auditor mark on the whole step (line 0).
pub const WHOLE_STEP: &str = "whole step";
/// An auditor mark on one line of a script step: `line <n>`.
pub const LINE: &str = "line";
/// What happens on failure. It says that a rollback starts, not that it
/// ends well: the root helper's gate 2 (the boot pin) may refuse to switch, and
/// the result is checked after the boot.
pub const ROLLBACK: &str = "If any step fails, pezate starts a rollback to the snapshot taken first. If a check before or during the rollback fails, pezate stops and a person needs to look.";
/// [`ROLLBACK`] for a procedure with a diff backup.
pub const DIFF_ROLLBACK: &str = "If any step fails, pezate restores the previous packages and configuration files from the diff backup. If a check before or during the restore fails, pezate stops and a person needs to look.";
/// The lines under [`NOT_ROLLED_BACK`] for a procedure with a diff
/// backup, after its notice (instead of [`NOT_ROLLED_BACK_LINES`], which
/// speak of a snapshot).
pub const DIFF_NOT_ROLLED_BACK_LINES: &[&str] = &[
    "Edits to configuration files made after the diff backup was saved are kept: a restore does not overwrite them.",
    "A restore takes effect at once; it needs no reboot.",
];
/// Right after [`ROLLBACK`]: what can change the next boot, and
/// that pezate checks after it. Every plan shown passed gate 1, so it is
/// always shown.
pub const NEXT_BOOT_CHECKED: &str = "The next boot's configuration can change outside pezate (for example by update-grub); pezate checks after the boot whether the snapshot started.";
/// After [`NEXT_BOOT_CHECKED`]: on every host that passes gate 1,
/// `/boot` is outside the rollback. Only the fact, for now: gate 3 (the
/// root helper comparing the snapshot's `/boot` with the current one and
/// switching nothing when they differ, [`ROLLBACK_NOT_STARTED`]) exists,
/// but saying here that pezate stops and asks a person changes the
/// approval screen the documentation quotes, and is left to the commit
/// that changes both.
pub const BOOT_NOT_ROLLED_BACK: &str = "On this host /boot is not rolled back. If this plan changes files under /boot (for example by rebuilding the initramfs), a rollback does not undo that change.";
/// The list of the affected packages the procedure leaves out, from
/// the planner's `affected_not_planned` in the signed procedure: computed
/// by the planner from the facts and the steps, not written by AI, and
/// not checked by the host, so it is shown under [`PLANNER_CLAIMS`].
pub const NOT_PLANNED: &str = "Affected packages not in this plan";
/// The line that names the list on the screen: [`NOT_PLANNED`], who
/// computed it, and its colon.
pub const NOT_PLANNED_LINE: &str =
    "Affected packages not in this plan (computed by the planner, not checked by the host):";
/// The first line under [`NOT_PLANNED_LINE`].
pub const NOT_PLANNED_LEAD: &str = "pezate found these packages affected by vulnerabilities that have a fix. This plan does not update them, so they stay vulnerable after it runs.";
/// Before the count of a line of [`not_planned_line`].
pub const NOT_PLANNED_OPEN_CVES: &str = "open CVEs:";
/// The last line under [`NOT_PLANNED`]: where the full list is.
pub const NOT_PLANNED_WHERE: &str = "The full list is in the planner's audit log (event affected_not_planned). As root: grep affected_not_planned /var/lib/pezate/audit.jsonl";
/// The code `pezate show --json` adds to `warnings` for a procedure with
/// `affected_not_planned`.
pub const NOT_PLANNED_CODE: &str = "affected_not_planned";
/// The line under an upgrade step the planner listed in the signed
/// procedure's `fixed_unverified`: the package has a version of its own
/// and its fixed version is its source package's, so the planner did not
/// compare the step's target version with it. Computed by the planner
/// from its facts, not written by AI.
pub const FIXED_UNVERIFIED: &str = "fixed version not verified: this package has a version of its own and the fix is known only by its source package's version, so pezate did not check that this version contains the fix. Never approved automatically.";
/// The code `pezate show --json` adds to `warnings` for a procedure with
/// `fixed_unverified`.
pub const FIXED_UNVERIFIED_CODE: &str = "fixed_unverified";
/// The line under an upgrade step the planner listed in the signed
/// procedure's `to_replaced`: the planner replaced the target version
/// the AI wrote with the newest version in the host's apt lists, which
/// is at least the fixed version. Computed by the planner from its
/// facts, not written by AI.
pub const TO_REPLACED: &str = "pezate replaced the version the AI proposed with the newest version in this host's apt lists, which also fixes the CVEs listed for this step.";

/// One package line under [`NOT_PLANNED`]: `  <name>  open CVEs: <n>`.
/// `name` must already be escaped (`crate::ident`).
pub fn not_planned_line(name: &str, open_cves: u64) -> String {
    format!("  {name}  {NOT_PLANNED_OPEN_CVES} {open_cves}")
}

/// The line under [`NOT_PLANNED`] after the listed packages when `more`
/// are not listed: `  and <k> more`.
pub fn not_planned_more(more: u64) -> String {
    format!("  and {more} more")
}

/// The part for what the planner states but the host cannot check. It is
/// not a machine fact.
pub const PLANNER_CLAIMS: &str = "Claims from the planner (checked by the planner only)";
/// The CVEs the package steps say they fix, from every step, once each.
/// Only the planner matched them against advisories; the host does not.
pub const CVES_CLAIMED: &str =
    "CVEs the plan says it fixes (checked by the planner, not by the host)";
/// The planner's explanation, written by AI: a reference, not a fact.
pub const AI_EXPLANATION: &str =
    "Reference: the planner's explanation (written by AI, not checked by pezate)";
/// `plan_hash <hash>`, printed by `pezate show` after the screen.
pub const PLAN_HASH: &str = "plan_hash";
/// `approval_id <id>`, after [`PLAN_HASH`] and its hash on the last line
/// of the `pezate approve` screen: the id of the record to sign.
pub const APPROVAL_ID: &str = "approval_id";
/// `Step N:` before each step of the second stage.
pub const STEP: &str = "Step";

/// The first line of every `pezate status` for a person, before anything
/// else, also when the executor cannot be reached: which machines this
/// version is for. Shown by every build of this version (there is no
/// build switch for it); it is to be removed or changed for version 1.0.
/// The level the host declares is the separate [`PROTECTION_LEVEL`] line.
/// Never in `status --json`.
pub const STATUS_PREVIEW: &str = "Preview release: for test, development and personal machines (protection levels Protect-0 and Protect-1) only. Do not use pezate, or the procedures it writes, on business or production systems (Protect-2 and above).";

/// `Executor: running|paused`, and `paused (<reason>)` when the executor
/// paused itself.
pub const EXECUTOR: &str = "Executor";
/// `Paused since <time> by <user>`, at the top of `status` while paused.
pub const PAUSED_SINCE: &str = "Paused since";
/// The `<user>` of [`PAUSED_SINCE`] when no person's request began the
/// pause (the executor paused itself).
pub const PAUSED_BY_EXECUTOR: &str = "the executor";
/// `Approved plan <plan_id> was rejected by <user> at <time>`, at the top
/// of `status`, for each listed plan rejected after its approval.
pub const APPROVED_PLAN_REJECTED: &str = "Approved plan";
/// The words between the plan id and the user in
/// [`APPROVED_PLAN_REJECTED`].
pub const WAS_REJECTED_BY: &str = "was rejected by";
/// The `<user>` of [`APPROVED_PLAN_REJECTED`] when the executor did not
/// keep who rejected it.
pub const USER_UNKNOWN: &str = "(unknown user)";

/// `Paused since <time> by <user>`. `time` and `user` must already be
/// safe to print (checked or escaped by the caller); nothing is added
/// but fixed words.
pub fn paused_since_line(time: &str, user: &str) -> String {
    format!("{PAUSED_SINCE} {time} by {user}")
}

/// `Approved plan <plan_id> was rejected by <user> at <time>`. The values
/// must already be safe to print (checked or escaped by the caller).
pub fn approved_rejected_line(plan_id: &str, user: &str, time: &str) -> String {
    format!("{APPROVED_PLAN_REJECTED} {plan_id} {WAS_REJECTED_BY} {user} at {time}")
}

/// The sentence of the `second_check_paused` warning: the pause does not
/// hold the second health check, nor the rollback a failed one starts.
pub const SECOND_CHECK_PAUSED_HINT: &str = "the executor is paused while a procedure waits for its second health check. The pause stops new plans only: the check still runs when due, and if it fails the procedure is rolled back by itself. To decide by hand instead, set [rollback] mode = \"manual\" before a run: a failed check then waits in needs_attention for pezate keep or pezate rollback.";
/// The sentence after `too_many_superseded` in `status`: the executor
/// replaced as many waiting procedures by newer ones for the same
/// packages as it does in 24 hours, and refuses a further one.
pub const TOO_MANY_SUPERSEDED_HINT: &str = "Procedures for the same packages were replaced too often (8 in 24 hours); pezate keeps the older one. Check the planner in pezate status.";
/// The sentence after `package_in_reviewed_plan` in `status`: `{plan}`
/// (three times) is replaced by the id of the procedure under review
/// ([`package_in_reviewed_plan`]). Not in [`STATUS_WARNINGS`], whose
/// sentences are printed as they are.
pub const PACKAGE_IN_REVIEWED_PLAN_HINT: &str = "A newer procedure for the same packages is held back while {plan} is being reviewed. Approve or reject {plan}, or wait: the hold ends at most one hour after {plan} was shown.";
/// [`PACKAGE_IN_REVIEWED_PLAN_HINT`] for the procedure `plan`, which the
/// caller has checked or escaped.
pub fn package_in_reviewed_plan(plan: &str) -> String {
    PACKAGE_IN_REVIEWED_PLAN_HINT.replace("{plan}", plan)
}
/// The line `pezate show` and `pezate approve` print first for a
/// procedure that replaced a waiting one: `{plan}` is replaced by the id
/// of the replaced procedure ([`supersedes_line`]). One line per
/// procedure replaced.
pub const SUPERSEDES_LINE: &str = "This procedure replaces {plan}, which was not approved. It may differ from what you reviewed before; read all of it.";
/// [`SUPERSEDES_LINE`] for the replaced procedure `plan`, which the
/// caller has checked or escaped.
pub fn supersedes_line(plan: &str) -> String {
    SUPERSEDES_LINE.replace("{plan}", plan)
}
/// `superseded_by=<id>` in a row of `status`, `superseded_by: <id>` in
/// `status <plan_id>`: the newer procedure that replaced a `superseded`
/// one. The same word as the JSON field.
pub const SUPERSEDED_BY: &str = "superseded_by";
/// `supersedes: <ids>` in `status <plan_id>`: the waiting procedures this
/// one replaced. The same word as the JSON field.
pub const SUPERSEDES: &str = "supersedes";
/// `Snapshots newer than before the rollback: <numbers>` in `status`,
/// for a procedure whose rollback ended in `rollback_outcome_unknown`:
/// the snapper snapshots the root rollback helper listed after its failed
/// switch as newer than every snapshot before it. Then
/// [`LEFT_BEHIND_NONE`], the numbers (with [`LEFT_BEHIND_MORE`] and
/// `(too_many)` when there were more than 8), or [`LEFT_BEHIND_UNKNOWN`]
/// and `(list_failed)` or `(timeout)`. Never a command with a number in it.
pub const LEFT_BEHIND: &str = "Snapshots newer than before the rollback";
/// [`LEFT_BEHIND`] when the list was read and there was none.
pub const LEFT_BEHIND_NONE: &str = "none";
/// After the 8 numbers of [`LEFT_BEHIND`] when there were more.
pub const LEFT_BEHIND_MORE: &str = "and more";
/// [`LEFT_BEHIND`] when the list could not be read.
pub const LEFT_BEHIND_UNKNOWN: &str = "unknown";
/// The sentence after the numbers of [`LEFT_BEHIND`]: pezate deletes
/// none, the default subvolume must not be deleted, and how to check.
pub const LEFT_BEHIND_HINT: &str = "The failed rollback may have left these snapper snapshots (for example, a read-only backup and a writable copy); some may also have been taken by someone else meanwhile. pezate deletes none of them. Never delete the snapshot that is the default subvolume: before you delete any, compare it with btrfs subvolume get-default / and snapper list, and follow Recovery in the README.";
/// The sentence after [`LEFT_BEHIND_UNKNOWN`]: not knowing is not "none".
pub const LEFT_BEHIND_UNREAD_HINT: &str = "pezate could not list the snapshots after the failed rollback, so whether it left any is not known. Look with snapper list; never delete the snapshot that is the default subvolume (btrfs subvolume get-default /).";
/// `Newly failed units: <names>`, under a procedure the default check
/// `failed_units_increased` failed: the units failed after the steps
/// whose names were not failed before them (at most 16, then `and <n>
/// more`; `none` when the check failed by count alone, `unknown` when only
/// the counts were compared), and the notice in parentheses.
pub const FAILED_UNITS_NEW: &str = "Newly failed units";
/// `Failed units compared: <what> (<notice>)`, under a procedure whose
/// default check `failed_units_increased` passed without comparing every
/// name: [`FAILED_UNITS_COMPARED_COUNT`] or
/// [`FAILED_UNITS_COMPARED_SOME`], then the notice.
pub const FAILED_UNITS_COMPARED: &str = "Failed units compared";
/// [`FAILED_UNITS_COMPARED`] with `failed_units_names_unavailable`: a
/// unit that recovered can hide another that newly failed.
pub const FAILED_UNITS_COMPARED_COUNT: &str =
    "by count only, not by name; a unit that recovered can hide another that newly failed";
/// [`FAILED_UNITS_COMPARED`] with `failed_units_names_truncated`.
pub const FAILED_UNITS_COMPARED_SOME: &str =
    "by count, and by name only for the units listed; more units had failed than were listed";
/// `Limits reopen at: <time>`, under the warnings, while a count limit is
/// reached: when the window reopens, from the executor's clock.
pub const LIMITS_REOPEN_AT: &str = "Limits reopen at";
/// `Audit log space: low (log_space_low): ...` in `status`, under the
/// approval lines, while the free space of the file system holding the
/// executor's audit log is below the floor it keeps ([`audit_log_space_line`]).
pub const AUDIT_LOG_SPACE: &str = "Audit log space";
/// What [`AUDIT_LOG_SPACE`] says a person does; the full steps are in
/// pezate(1).
pub const AUDIT_LOG_SPACE_HINT: &str = "Nothing new starts. Free space on that file system, for example by moving rotated audit files out of /var/log/pezate-exec, oldest first (audit.jsonl, then audit.1.jsonl, ...), never the current or newest rotated file, and keeping them for pezate audit; see pezate(1).";

/// The whole [`AUDIT_LOG_SPACE`] line: the state, the free space and the
/// floor in MiB (rounded down), then [`AUDIT_LOG_SPACE_HINT`].
pub fn audit_log_space_line(free_bytes: u64, floor_bytes: u64) -> String {
    const MIB: u64 = 1024 * 1024;
    format!(
        "{AUDIT_LOG_SPACE}: low (log_space_low): {} MiB free, floor {} MiB. {AUDIT_LOG_SPACE_HINT}",
        free_bytes / MIB,
        floor_bytes / MIB
    )
}
/// `Needs attention: <plan_id> <class>: <sentence>` in `status`, one line
/// per procedure in `needs_attention`, under the warnings; the class and
/// its sentence are the executor crate's fixed ones
/// (`pezate_exec::RestoreClass`), never the reason's text.
pub const NEEDS_ATTENTION: &str = "Needs attention";
/// Printed in place of a time the executor sent that is not a UTC time
/// `YYYY-MM-DDTHH:MM:SSZ` (for example after [`LIMITS_REOPEN_AT`]); the
/// value received is never printed.
pub const TIME_UNREADABLE: &str = "(unreadable)";
/// `Warning: <code>: <sentence>`, under [`EXECUTOR`].
pub const WARNING: &str = "Warning";
/// The sentence printed after each warning code of `status`
/// (`pezate_ipc::warning`), fixed text. A code not listed is printed alone.
/// `executor_config_stale` is not the executor's: the `pezate`
/// command gives it when `/etc/pezate/pezate.toml` now differs from what
/// the executor loaded at its start (in `status`, and first in `show` and
/// `approve`); its sentence is also
/// `pezate_plan_model::config_hash::EXECUTOR_CONFIG_STALE_TEXT`.
/// `notify_config_fallback` is not the executor's either: the command
/// gives it from the notifier's status file.
pub const STATUS_WARNINGS: &[(&str, &str)] = &[
    (
        "state_from_newer_version",
        "pezate's state was written by a newer pezate; this one is older, probably because an update of pezate was rolled back. Update pezate again to the newer version, then restart the executor (sudo systemctl restart pezated-exec.service) or reboot; nothing is approved or applied until then.",
    ),
    (
        "state_inside_snapshot",
        "the executor's state or audit log directory is not on a subvolume or device that /etc/fstab mounts apart from /; a default-subvolume rollback would rewind or hide them, so nothing new is approved or run. A person mounts /var/lib/pezate-exec and /var/log/pezate-exec through /etc/fstab (see the getting-started guide), then restarts the executor.",
    ),
    (
        "state_location_unknown",
        "pezate could not measure whether its state and audit log directories are mounted apart from / through /etc/fstab; nothing new is approved or run. See the getting-started guide. If / on this host is not btrfs with snapper and the host is declared Protect-0, writing snapshot.backend = \"diff-backup\" in /etc/pezate/pezate.toml selects the diff backup method (experimental).",
    ),
    (
        "journal_inside_snapshot",
        "/var/log/journal is in the root subvolume; a rollback rewinds the journal copy of the audit log head. A separate subvolume for /var/log is recommended.",
    ),
    (
        "signer_keys_may_have_reverted",
        "a procedure was rolled back, so /etc/pezate is back as it was at its snapshot. A signer key removed after that snapshot may be trusted again: check signers.d.",
    ),
    (
        "no_approver_keys",
        "no approver key is in force: signers.d (/etc/pezate/signers.d by default) is missing, holds no key, or could not be read at the last check, so every approval is refused. The executor keeps running. Place an approver's public key there; it is read at the next approval, without a restart.",
    ),
    (
        "polkit_rules_not_applied",
        "/etc/pezate/polkit-applied is missing or invalid, so the polkit rules may not match the configuration; nothing new is approved or run. Run: sudo pezate-config-apply",
    ),
    (
        "polkit_rules_outdated",
        "the polkit rules were generated from other units or another template than the configuration the executor loaded; nothing new is approved or run. Run: sudo pezate-config-apply, then restart the executor if the configuration changed since it started.",
    ),
    (
        "second_check_paused",
        SECOND_CHECK_PAUSED_HINT,
    ),
    (
        "units_not_running_after_rollback",
        "a procedure was rolled back and, after the reboot, some units it watched or restarted were not running. pezate does not start them: check them and start them by hand if needed. The procedure's status lists them.",
    ),
    (
        "units_starting_after_rollback",
        "a procedure was rolled back and, after the reboot, some units it watched or restarted were still starting, so they were not running yet. Check them again shortly; the procedure's status lists them.",
    ),
    (
        "host_id_cloned",
        "this machine's machine-id changed since pezate first started, which usually means the disk was copied from another machine. Plans and approvals made for the other machine carry the same host id: check before approving, and reinstall pezate's state if this is a copy.",
    ),
    ("runner_host_id_missing", RUNNER_HOST_ID_MISSING_HINT),
    ("runner_host_id_untrusted", RUNNER_HOST_ID_UNTRUSTED_HINT),
    ("running_kernel_older", RUNNING_KERNEL_OLDER_HINT),
    (
        "planner_chain_restarted",
        "the planner's audit log started a new chain: its log and genesis file were removed or replaced since an earlier submission. Nothing was refused. Find out why, and keep the old log if it is still there; planner_chain_restarted_at and the executor's audit_chain_restarted event say when.",
    ),
    (
        "openat2_fallback",
        "openat2 is refused here (an old kernel, or systemd's RestrictSUIDSGID=yes), so the executor opens files one path component at a time with the same checks: no link is followed. Nothing is refused; this only says which way files are opened.",
    ),
    (
        "executor_config_stale",
        "the executor still uses an older configuration; check that no procedure is running, then restart pezated-exec.",
    ),
    (
        "snapshot_not_permitted",
        SNAPSHOT_NOT_PERMITTED_HINT,
    ),
    ("btrfs_not_found", BTRFS_NOT_FOUND_HINT),
    ("rollback_outcome_unknown", ROLLBACK_OUTCOME_UNKNOWN_HINT),
    ("backend_none_not_ready", BACKEND_NONE_NOT_READY_HINT),
    ("auto_restore_partial", AUTO_RESTORE_PARTIAL_HINT),
    ("diff_manual_restore_needed", DIFF_MANUAL_RESTORE_NEEDED_HINT),
    (
        "diff_backup_chosen_over_snapshot",
        DIFF_BACKUP_CHOSEN_OVER_SNAPSHOT_HINT,
    ),
    ("retain_days_rounded", RETAIN_DAYS_ROUNDED_HINT),
    ("host_rolled_back_not_applying", HOST_ROLLED_BACK_HINT),
    ("feed_first_fill_in_progress", FIRST_FILL_PLAN),
    ("protection_level_not_preview", PROTECTION_LEVEL_NOT_PREVIEW_HINT),
    (
        "budget_exceeded_applies_per_day",
        "5 plans started in the last 24 hours, the executor's fixed limit, so no new plan starts until the window reopens (see Limits reopen at). Approved plans stay approved and start then. Rollbacks still go ahead.",
    ),
    (
        "budget_exceeded_rollbacks_per_day",
        "3 rollbacks started in the last 24 hours, automatic and manual together, the executor's fixed limit, so no new plan starts until the window reopens (see Limits reopen at). Approved plans stay approved and start then. Rollbacks still go ahead. Find out why the plans failed before you approve more.",
    ),
    ("boot_inventory_changed", BOOT_INVENTORY_CHANGED_HINT),
    (
        "boot_changed_while_awaiting_reboot",
        BOOT_CHANGED_WHILE_AWAITING_REBOOT_HINT,
    ),
    ("boot_watch_unavailable", BOOT_WATCH_UNAVAILABLE_HINT),
    ("boot_watch_partial", BOOT_WATCH_PARTIAL_HINT),
    ("too_many_superseded", TOO_MANY_SUPERSEDED_HINT),
    (
        "consecutive_auto_rollbacks",
        "the executor paused itself after 2 automatic rollbacks in a row with no plan done between them. No new plan starts until you have checked the machine and the failed plans and run: pezate resume. A restart or waiting does not clear this. Rollbacks still go ahead.",
    ),
    // The planner (`pezated-plan`) and its AI backend: given by the
    // `pezate` command itself from the configuration, the planner's
    // status file and its unit, never by the executor. A value in
    // brackets may follow the sentence (a code, a host or a time).
    (
        "planner_network_rules_changed",
        "the planner's network restrictions in effect (IPAddressDeny= and IPAddressAllow= of pezated-plan.service) differ from the packaged ones, so it may reach addresses it should not. Check for a drop-in: systemctl cat pezated-plan.service",
    ),
    (
        "planner_tls_env_set",
        "the planner's environment sets a variable that OpenSSL reads (one listed in openssl-env(7), or any name starting with SSL_ or OPENSSL_), which can change which certificate authorities it trusts for the AI endpoint; the planner refuses to use the AI while one is set (its code in brackets when it did). Check the unit, its drop-ins and any EnvironmentFile=: systemctl cat pezated-plan.service",
    ),
    (
        "planner_unit_unchecked",
        "the planner's network restrictions and TLS environment could not be checked (reason in brackets), so a drop-in that widens them would not be noticed here. Check them yourself: systemctl cat pezated-plan.service",
    ),
    (
        "planner_oom_killed",
        "the planner ran out of memory and was killed on its last run, so it made no plan. Check its log: journalctl -u pezated-plan.service",
    ),
    (
        "ai_key_not_placed",
        "the AI key is not placed, so systemd skips each planner run (ConditionPathExists= in pezated-plan.service; an older unit fails with status=243/CREDENTIALS instead) and no plans are made. As root: install -o root -g root -m 0600 <file> /etc/pezate/ai.d/api-key; the next run reads it.",
    ),
    (
        "ai_key_refused",
        "the planner refused the AI key (code in brackets), so no plans are made. The key must be one line of printable ASCII without spaces, at most 4096 bytes; one newline at the end is allowed. When the code is about the file rather than the key (ai_key_not_file, ai_key_link, ai_key_writable, ai_key_read_failed, ai_credentials_dir_bad), fix the file or its directory: a regular file, not a link, that group and others cannot write.",
    ),
    (
        "ai_key_file_mode",
        "the AI key file must be a regular file /etc/pezate/ai.d/api-key owned by root:root with mode 0600 or 0400, in the directory /etc/pezate/ai.d owned by root:root with mode 0700. Fix the owner and mode.",
    ),
    (
        "ai_config_refused",
        "the [ai] settings in /etc/pezate/pezate.toml are refused by the planner's checks (code and field in brackets), so no plans are made.",
    ),
    (
        "ai_endpoint_not_set",
        "no AI endpoint is configured in [ai] endpoint, so no plans are made.",
    ),
    (
        "ai_budget_exceeded",
        "the planner reached its fixed limit of AI calls (6 in one run, 48 in 24 hours; which one in brackets), so it made no call; plans resume when the window reopens.",
    ),
    (
        "ai_budget_state_bad",
        "the planner's record of AI calls, /var/lib/pezate/ai-calls.json, cannot be used, so it makes no AI call. As root, remove the file; counting starts again.",
    ),
    (
        "ai_resolver_not_stub",
        "the planner could not resolve the AI endpoint's name, and /etc/resolv.conf does not name systemd-resolved's local stub 127.0.0.53. The planner's unit lets it reach that one name server only, so no plans are made. Use systemd-resolved with its stub listener: /etc/resolv.conf should be the link to /run/systemd/resolve/stub-resolv.conf.",
    ),
    (
        "ai_backend_recorded",
        "the planner's last run used recorded answers, not the AI. Check for a drop-in that sets PEZATE_PLAN_RECORDINGS: systemctl cat pezated-plan.service",
    ),
    (
        "ai_last_attempt_failed",
        "the planner's last AI attempt did not succeed (its code in brackets), so no plan came from it. The AI endpoint may be unreachable or refusing the key, or the connection may have been intercepted: a TLS failure, a refused address or a redirect can mean that someone else answered for the endpoint's name. Check the planner's log: journalctl -u pezated-plan.service",
    ),
    (
        "ai_sending",
        "the planner sends package names and versions, CVE IDs, the allowed services, the discovery scan summary and the host ID to the AI endpoint (its host, the last attempt and that attempt's result in brackets; a result other than accepted means the attempt failed).",
    ),
    (
        "planner_network_not_narrowed",
        "the planner can reach any public address, not only the AI endpoint; only local, private, link-local and metadata addresses are refused.",
    ),
    (
        "notify_config_fallback",
        "the notifier runs with the webhook off because of a configuration error in [notify] of /etc/pezate/pezate.toml or the webhook's files (code and field in brackets; unknown when its status file was refused), so notifications go to the journal only. See journalctl -u pezate-notify and notify_config_invalid in the notifier's audit log.",
    ),
];
/// The codes of [`STATUS_WARNINGS`] about the planner that `status`
/// prints first, before the executor's state: its network restrictions
/// or its trusted certificate authorities may have been changed, or
/// could not be checked.
pub const PLANNER_STRONG_WARNINGS: &[&str] = &[
    "planner_network_rules_changed",
    "planner_tls_env_set",
    "planner_unit_unchecked",
];
/// `Protection level: <value>`: what the configuration the executor
/// loaded declares in `[host] protection_level`. In `status` right after
/// [`EXECUTOR`], and the first line of `pezate show` and `pezate approve`.
pub const PROTECTION_LEVEL: &str = "Protection level";
/// The values of [`PROTECTION_LEVEL`], one per code the executor gives
/// (`pezate_plan_model::protection_level::CODES`): the four levels by
/// their public names (Protect-0 to Protect-3; the configuration still
/// writes `"PL0"` to `"PL3"`), and fixed words for the rest. The raw value
/// of the file is never printed.
pub const PROTECTION_LEVEL_VALUES: &[(&str, &str)] = &[
    ("PL0", "Protect-0"),
    ("PL1", "Protect-1"),
    ("PL2", "Protect-2"),
    ("PL3", "Protect-3"),
    ("not_declared", "not declared (treated as Protect-2)"),
    ("invalid", "invalid (treated as Protect-2)"),
];
/// [`PROTECTION_LEVEL`] when the executor gave no code or one not in
/// [`PROTECTION_LEVEL_VALUES`] (an older executor).
pub const PROTECTION_LEVEL_NOT_REPORTED: &str = "not reported by the executor";
/// The value of [`PROTECTION_LEVEL`] for the executor's code `code`.
pub fn protection_level_value(code: Option<&str>) -> &'static str {
    code.and_then(|c| PROTECTION_LEVEL_VALUES.iter().find(|(k, _)| *k == c))
        .map_or(PROTECTION_LEVEL_NOT_REPORTED, |(_, v)| *v)
}
/// Whether pezate applies changes on a host whose executor gave `code`:
/// only `PL0` and `PL1`. `None` when not reported.
pub fn protection_level_applies(code: Option<&str>) -> Option<bool> {
    match code? {
        "PL0" | "PL1" => Some(true),
        c if PROTECTION_LEVEL_VALUES.iter().any(|(k, _)| *k == c) => Some(false),
        _ => None,
    }
}
/// The sentence under [`PROTECTION_LEVEL`] in `pezate show` and `pezate
/// approve` when the host is not declared `PL0` or `PL1`: declared `PL2`
/// or higher, not declared, or declared with a value that is not one of
/// the names.
pub const PROTECTION_LEVEL_NOT_APPLIED: &str =
    "This host is not declared Protect-0 or Protect-1 (it is declared Protect-2 or higher, not declared, or invalid); pezate does not apply changes here";
/// The sentence after `protection_level_not_preview` in `status`: the
/// host is not declared `PL0` or `PL1`, so nothing is applied, and what a
/// person does about it.
pub const PROTECTION_LEVEL_NOT_PREVIEW_HINT: &str = "this host is not declared Protect-0 or Protect-1 in [host] protection_level (\"PL0\" or \"PL1\"), so changes are not applied on this host: every procedure is refused before it changes anything. This version applies changes only on test or low-importance hosts (Protect-0, Protect-1).";
/// The facts before [`ROLLED_BACK_FIX`] in [`HOST_ROLLED_BACK_HINT`]:
/// what gate 1 found and why it refuses. A macro, so that the two make
/// one fixed sentence at compile time.
macro_rules! rolled_back_cause {
    () => {
        "/ on this host is not the top-level subvolume (usually because the host was rolled back and now runs from a snapshot); pezate has not yet checked that a rollback takes effect in that layout."
    };
}
/// [`ROLLED_BACK_FIX`]'s text, as a macro for [`HOST_ROLLED_BACK_HINT`].
macro_rules! rolled_back_fix {
    () => {
        "After a rollback this version of pezate does not apply plans on this host: a person must bring the system back to its normal layout (/ on the top-level subvolume), or reinstall it, before pezate can apply plans again; see the documentation for a rolled-back host."
    };
}
/// The sentence after `host_rolled_back_not_applying` in `status`:
/// gate 1 found `/` not at the top level of its btrfs file system, so
/// every new plan is refused. What happened, why (pezate has not checked
/// that a rollback takes effect in that layout), then [`ROLLED_BACK_FIX`]
/// word for word: the refusal of a plan for the same reason ends with it
/// too, so the two say the same.
pub const HOST_ROLLED_BACK_HINT: &str = concat!(rolled_back_cause!(), " ", rolled_back_fix!());
/// The first line of the refusal of a plan for `next_update_pins`,
/// before the code and detail in brackets: the same facts as
/// [`HOST_ROLLED_BACK_HINT`].
pub const ROLLED_BACK_REFUSAL: &str = "pezate will not apply this plan: / on this host is not the top-level subvolume (usually because the host was rolled back and now runs from a snapshot); pezate has not yet checked that a rollback takes effect in that layout";
/// The one fixed sentence of what a rolled-back host means for a person:
/// this version applies no plan there, and a person brings the system
/// back to its normal layout, or reinstalls it, first. The sentence names
/// the goal only and gives no steps: how to get there is only in the
/// documentation's guide for a rolled-back host, which is reviewed before
/// it is published, because a wrong step can break such a host. The end of
/// [`HOST_ROLLED_BACK_HINT`] in `status`, the second line of the refusal
/// of a plan for `next_update_pins` (at `submit`, in the planner, and
/// under the plan in the CLI), and the end of the `Rollback:` line.
pub const ROLLED_BACK_FIX: &str = rolled_back_fix!();
/// The sentence after `feed_first_fill_in_progress` in the collector
/// section of `status`: the first fill of the source goes on.
pub const FIRST_FILL_SOURCE: &str = "the first fill of this source is not complete: not all notices have been read yet, so plans may miss fixes until it ends.";
/// The sentence after `feed_first_fill_in_progress` in `show` and
/// `approve`: the `pezate` command adds the code itself for a procedure
/// the planner marked `notices_incomplete` (made while the first fill of
/// a source went on). Such a procedure is not a complete answer.
pub const FIRST_FILL_PLAN: &str = "not all notices have been read yet for this procedure: it was made while the first fill of a vulnerability source went on, so it may miss fixes. See: pezate status";
/// The code of the line [`upstream_old_plan_line`]: the same code as the
/// collector's warning in `status`, for a procedure made from that feed.
pub const UPSTREAM_OLD_PLAN_CODE: &str = "osv_upstream_old";
/// The words of [`upstream_old_plan_line`] before the number of hours.
pub const UPSTREAM_OLD_PLAN_BEFORE: &str = "this procedure was made from the Ubuntu OSV source (ubuntu-osv) while its index had not changed for";
/// The words of [`upstream_old_plan_line`] after the number of hours.
pub const UPSTREAM_OLD_PLAN_AFTER: &str = "hours; the upstream may have stopped, so a package this procedure leaves alone may only lack a newer notice, not be unaffected. See: pezate status";

/// The fixed line of `pezate show` and `pezate approve`, first under
/// [`PLANNER_CLAIMS`], for a procedure the planner marked
/// `osv_upstream_old_hours` (made from the OSV feed while its index had
/// stopped moving): `Warning: osv_upstream_old: <before> <hours>
/// <after>`. Only fixed words and the planner's whole number of hours;
/// nothing from the feed.
pub fn upstream_old_plan_line(hours: u64) -> String {
    format!(
        "{WARNING}: {UPSTREAM_OLD_PLAN_CODE}: {UPSTREAM_OLD_PLAN_BEFORE} {hours} {UPSTREAM_OLD_PLAN_AFTER}"
    )
}
/// The words of [`upstream_old_nothing_line`] before the number of hours.
pub const UPSTREAM_OLD_NOTHING_BEFORE: &str = "nothing to plan: no installed package is affected by the notices pezate has, but the Ubuntu OSV source has not changed for";
/// The words of [`upstream_old_nothing_line`] after the number of hours.
pub const UPSTREAM_OLD_NOTHING_AFTER: &str =
    "hours, so newer notices may be missing. See: pezate status";

/// The planner's line on standard output when there is nothing to plan
/// and the OSV feed it read had stopped moving upstream (the facts'
/// `osv_upstream_old_hours`): `<before> <hours> <after>`, instead of
/// `nothing to plan: no installed package is affected`, which would read
/// as all clear. Only fixed words and the planner's whole number of
/// hours; nothing from the feed.
pub fn upstream_old_nothing_line(hours: u64) -> String {
    format!("{UPSTREAM_OLD_NOTHING_BEFORE} {hours} {UPSTREAM_OLD_NOTHING_AFTER}")
}
/// The fixed word of `status` when the signed policy is in force but the
/// executor's security-update gate cannot find a security update on this
/// host (another system, or a trusted root missing).
pub const AUTO_GATE_NOT_READY: &str = "auto_gate_not_ready";
/// Its sentence: it never says automatic approval is active.
pub const AUTO_GATE_NOT_READY_LINE: &str =
    "Automatic approval is configured, but no update qualifies yet: every procedure waits for a person.";

/// The sentence after `auto_restore_partial` in `status`.
pub const AUTO_RESTORE_PARTIAL_HINT: &str = "snapshot.backend = \"diff-backup\" restores only the upgraded packages and their configuration files, so approval.mode = \"auto-low-risk\" is not used: every procedure waits for a person, as with \"manual\".";
/// The sentence after `diff_manual_restore_needed` in `status`.
pub const DIFF_MANUAL_RESTORE_NEEDED_HINT: &str = "pezate will not roll back the procedure marked restore_safety_lost by itself. To restore from the diff backup by hand, run as root on a terminal: sudo /usr/libexec/pezate/pezate-diffbackup restore --by-hand <plan id>";
/// The sentence after `diff_backup_chosen_over_snapshot` in `status`:
/// the fixed risk sentence every approval on such a host shows.
pub const DIFF_BACKUP_CHOSEN_OVER_SNAPSHOT_HINT: &str = "A snapshot method is available on this host, but the administrator chose the diff backup in the configuration. The diff backup cannot restore everything, and it does not undo changes made by hand.";
/// The sentence after `retain_days_rounded` in `status`: the
/// configuration sets `snapshot.retain_days` above the root rollback
/// helper's fixed window of 7 days (`pezate_config::RETAIN_DAYS_MAX`).
pub const RETAIN_DAYS_ROUNDED_HINT: &str = "snapshot.retain_days is more than 7, so it is read as 7: pezate rolls back only to a snapshot at most 7 days old, and refuses an older one (snapshot_too_old). Write a value from 1 to 7 to clear this warning.";
/// The sentence after `backend_none_not_ready` in `status`: the
/// configuration sets `snapshot.backend = "none"`, which this version
/// does not accept for a run yet.
pub const BACKEND_NONE_NOT_READY_HINT: &str = "snapshot.backend = \"none\" (no restore point) is configured but not accepted yet by this version: procedures can be approved, and each one is refused before it changes anything.";
/// The sentence after `runner_host_id_missing` in `status`: the root
/// runner's host id file is absent, so the runner refuses every script
/// step; the package writes it again.
pub const RUNNER_HOST_ID_MISSING_HINT: &str = "the root runner's host id file /var/lib/pezate-runner/host_id is missing, so every Level-B step is refused (wrong_host). Make sure the executor is running, then as root run: dpkg-reconfigure pezate, then restart the executor: systemctl restart pezated-exec.service. The warning clears when the executor starts again.";
/// The sentence after `runner_host_id_untrusted` in `status`: the root
/// runner's host id file is there but not as the package left it, so the
/// runner refuses every script step; someone changed it.
pub const RUNNER_HOST_ID_UNTRUSTED_HINT: &str = "the root runner's host id file /var/lib/pezate-runner/host_id is there but not as the package left it (a link, not a regular file, not readable, under a path part that is not a directory, another owner than root, writable by others, or not a host id), so every Level-B step is refused (wrong_host). The package does not change a file that is already there: check who changed it, remove it, make sure the executor is running, then as root run: dpkg-reconfigure pezate, then restart the executor: systemctl restart pezated-exec.service. The warning clears when the executor starts again.";
/// The sentence after `running_kernel_older` in `status` and `show`: the
/// running kernel is older than the newest installed one of its flavour.
/// It promises nothing about the newer kernel: livepatch is not looked at,
/// and the reboot is a person's decision.
pub const RUNNING_KERNEL_OLDER_HINT: &str = "The running kernel is older than the newest installed kernel; kernel fixes take effect only after a reboot into it.";
/// The sentence after `snapshot_not_permitted` in `status`: snapper
/// refuses the executor's user, so every procedure is refused at `submit`
/// until root adds it to the config's `ALLOW_USERS`.
pub const SNAPSHOT_NOT_PERMITTED_HINT: &str = "snapper does not allow the user pezate-exec. As root: snapper -c root get-config to see ALLOW_USERS, then snapper -c root set-config \"ALLOW_USERS=<existing users> pezate-exec\"";
/// The sentence after `btrfs_not_found` in `status`: no `btrfs`
/// program, so the root rollback helper cannot read the default subvolume
/// and every procedure is refused at `submit`.
pub const BTRFS_NOT_FOUND_HINT: &str =
    "btrfs-progs is not installed, so pezate cannot roll back. Install it: apt install btrfs-progs";
/// The sentence after `boot_inventory_changed` in `status`: a notice from
/// the executor's look at `/boot`; the root helper decides.
pub const BOOT_INVENTORY_CHANGED_HINT: &str = "/boot changed during the apply of a plan that is not done yet, and /boot is not rolled back on this host: an automatic rollback of that plan will stop and ask a person (the rollback helper compares /boot again before it switches).";
/// The sentence after `boot_changed_while_awaiting_reboot` in `status`:
/// a person decides before rebooting; pezate cancels nothing by itself.
/// Only `/boot` is watched: the executor's unit hides the module
/// directories, so a change to them alone is not seen.
pub const BOOT_CHANGED_WHILE_AWAITING_REBOOT_HINT: &str = "a rollback is waiting for a reboot, but /boot changed since the switch (for example an automatic kernel update; only /boot is watched). The next boot could start the old system with a new kernel. Do not reboot yet: check /boot and the default subvolume, and decide by hand as root whether to keep or undo the switch before you reboot.";
/// The sentence after `boot_watch_unavailable` in `status`: the watch
/// while a rollback waits for its reboot could not take its look, so a
/// change to `/boot` would go unreported until it can again.
pub const BOOT_WATCH_UNAVAILABLE_HINT: &str = "a rollback is waiting for a reboot, but pezate cannot look at /boot right now (too many entries, unreadable, changing while read, or the boot id unreadable), so a change to /boot would not be reported. Before you reboot, check /boot and the default subvolume yourself.";
/// The sentence after `boot_watch_partial` in `status`: a look at
/// `/boot` the executor relies on (right after a rollback's switch, or at
/// the end of an apply's steps) holds a mark for a directory it could not
/// look at, so a change under it would not be seen, and no change told
/// means only that the parts it could look at did not change.
pub const BOOT_WATCH_PARTIAL_HINT: &str = "part of /boot could not be looked at (a directory there that pezate may not read), so a change under it would not be seen: neither while a rollback waits for its reboot nor between the start and the end of an apply's steps. Where pezate reports no change to /boot, only the parts of /boot that could be looked at did not change. Before you reboot, check that part of /boot and the default subvolume yourself.";
/// The sentence after `rollback_outcome_unknown` in `status`: a
/// procedure's rollback switch may or may not have happened. The same
/// text as `pezate_exec::ROLLBACK_OUTCOME_UNKNOWN_ACTION`.
pub const ROLLBACK_OUTCOME_UNKNOWN_HINT: &str =
    "check with btrfs subvolume get-default / and snapper list before rebooting";
/// `Running plan: <plan_id>`.
pub const RUNNING_PLAN: &str = "Running plan";
/// `Audit log head: file=<file> seq=<seq> hash=<hash>`.
pub const LOG_HEAD: &str = "Audit log head";
/// `Audit log genesis: <hash>`: where the executor's record begins (the
/// genesis of its first log file, made at its first start).
pub const LOG_GENESIS: &str = "Audit log genesis";
/// `Plans: <count>`, then one line per procedure.
pub const PLANS: &str = "Plans";
/// `State: <state>`.
pub const STATE: &str = "State";
/// `Reason: <code>`.
pub const REASON: &str = "Reason";
/// `Failure: <code>`.
pub const FAILURE: &str = "Failure";
/// `Approved at: <time>`.
pub const APPROVED_AT: &str = "Approved at";
/// `Snapshot: <number>`.
pub const SNAPSHOT: &str = "Snapshot";
/// `Rollback result: <code>`.
pub const ROLLBACK_RESULT: &str = "Rollback result";
/// `Unexpected package changes: <total>`, then one package per line.
pub const UNEXPECTED_CHANGES: &str = "Unexpected package changes";
/// `Units not running after rollback: <unit> ...`.
pub const UNITS_NOT_RUNNING: &str = "Units not running after rollback";
/// `Units still starting after rollback: <unit> ...`.
pub const UNITS_STARTING: &str = "Units still starting after rollback";
/// `Processes not read (<word>): <unit> ...`: the units whose
/// `unit_inactive` check passed without their process list read, with the
/// fixed word of why.
pub const PROCESSES_NOT_READ: &str = "Processes not read";
/// `Boot after steps: <sentence>` ([`boot_after_unread`]), when the
/// executor could not look at /boot at the end of the steps.
pub const BOOT_AFTER_STEPS: &str = "Boot after steps";
/// The sentence after [`BOOT_AFTER_STEPS`]: `{code}` is replaced by the
/// executor's fixed code for why the look was not taken.
pub const BOOT_AFTER_UNREAD: &str = "/boot could not be read at the end of the steps ({code}); whether the steps changed /boot is not known. The rollback helper still compares /boot itself before any switch.";

/// The line of `status <plan_id>` for a look at /boot that was not taken
/// at the end of the steps: [`BOOT_AFTER_STEPS`], then
/// [`BOOT_AFTER_UNREAD`] with `code`. The caller passes only a fixed code
/// it checked against the executor's closed list, never text from the
/// answer.
pub fn boot_after_unread(code: &str) -> String {
    format!(
        "{BOOT_AFTER_STEPS}: {}",
        BOOT_AFTER_UNREAD.replace("{code}", code)
    )
}
/// Most names `status` prints in one list; the rest are counted.
pub const STATUS_LIST_MAX: usize = 10;
/// `Second check due: <time> (in <n>s)` while the procedure is `verifying`
/// (`second_check_due=<time> (in <n>s)` on its line in `status`).
pub const SECOND_CHECK_DUE: &str = "Second check due";
/// `Awaiting reboot: yes|no`.
pub const AWAITING_REBOOT: &str = "Awaiting reboot";
/// Shown while a rollback waits for the next reboot.
pub const REBOOT_WARNING: &str = "WARNING: the rollback is set to take effect at the next reboot, whatever causes it (an automatic kernel update included). pezate checks after the boot whether the snapshot was started. Changes made to the system since the snapshot, by hand or by updates installed automatically (for example by unattended-upgrades), are then undone.";
/// The public name of the depth of a procedure pezate applies after a
/// person's approval (spec section 2).
pub const DEPTH_A: &str = "Depth-A (Apply after approval)";
/// The public name of the depth of a hand-off: pezate prepares it, a
/// person runs it.
pub const DEPTH_B: &str = "Depth-B (Prepared for you to run)";
/// The public name of the depth where pezate only reports.
pub const DEPTH_C: &str = "Depth-C (Report only)";
/// The public name of a Depth-A procedure on a host where restore points
/// are turned off (`snapshot.backend = "none"`; stage
/// `apply_irreversible`). Shown apart from ordinary Depth-A: first on
/// the approval screen, in a group of its own in `list` and `status`.
pub const DEPTH_A_IRREVERSIBLE: &str = "Depth-A (irreversible apply)";
/// The sentence after [`DEPTH_A_IRREVERSIBLE`]: why it cannot be rolled
/// back, and that recovering the host is up to the user. It never says that it can be undone.
pub const IRREVERSIBLE_APPLY_WHY: &str = "Restore points are turned off on this host (snapshot.backend = \"none\"), so pezate takes no restore point and cannot roll this change back. If it goes wrong, recovering the host is up to you; pezate is provided without warranty (Apache License 2.0, sections 7 and 8).";
/// The first line of `pezate show` and `pezate approve` for such a
/// procedure, with the reason's code.
pub const IRREVERSIBLE_APPLY_LINE: &str = "Depth-A (irreversible apply), restore_disabled_by_admin: Restore points are turned off on this host (snapshot.backend = \"none\"), so pezate takes no restore point and cannot roll this change back. If it goes wrong, recovering the host is up to you; pezate is provided without warranty (Apache License 2.0, sections 7 and 8). This version does not apply it yet (backend_none_not_ready).";
/// The sentence at the end of [`IRREVERSIBLE_APPLY_LINE`]: in this
/// version the executor still refuses such a procedure before its first
/// step (`backend_none_not_ready`), so the screen never reads as "it
/// will run".
pub const IRREVERSIBLE_NOT_YET: &str =
    "This version does not apply it yet (backend_none_not_ready).";
/// The sentence of the reason `restore_disabled_by_admin`.
pub const RESTORE_DISABLED_BY_ADMIN: &str =
    "Restore points are turned off on this host (snapshot.backend = \"none\").";
/// `Hand-offs (Depth-B, Prepared for you to run): <count> of <limit>`, then one line per stored hand-off:
/// procedures pezate prepared for a person to run and never applies.
pub const HAND_OFFS: &str = "Hand-offs (Depth-B, Prepared for you to run)";
/// Under the hand-offs, and last in `status <plan_id>` for one.
pub const HAND_OFF_HINT: &str =
    "pezate does not apply a hand-off; write it out to read and run by hand with: pezate hand-off <plan_id> --out <dir>";
/// First line of `status <plan_id>` for a hand-off: `Hand-off <plan_id>`.
pub const HAND_OFF: &str = "Hand-off";
/// `Reasons: <code> <code> ...`: why it is a hand-off.
pub const HAND_OFF_REASONS: &str = "Reasons";
/// `Stored at: <time>`.
pub const HAND_OFF_STORED_AT: &str = "Stored at";
/// `Expires at: <time>`.
pub const HAND_OFF_EXPIRES_AT: &str = "Expires at";
/// `Fetched: no`, or `Fetched: yes (<n> times)`.
pub const HAND_OFF_FETCHED: &str = "Fetched";

/// `pezate status`: the rollback line, `Rollback: ` then one
/// of [`ROLLBACK_ELIGIBLE`], [`ROLLBACK_NOT_ELIGIBLE`] (with the code and
/// detail of gate 1 in the brackets of [`rollback_not_eligible`]) and
/// [`ROLLBACK_NOT_CHECKED`]. Its sentences claim the check after the
/// boot, so they ship with it (`pezate_exec::check_landing` and the
/// running kernel's check).
pub const ROLLBACK_LINE: &str = "Rollback";
/// [`ROLLBACK_LINE`] on a host that passes gate 1.
pub const ROLLBACK_ELIGIBLE: &str = "eligible (default-subvolume switch; /boot is not rolled back here, so pezate does not apply kernel or boot updates; checked after the boot)";
/// [`ROLLBACK_LINE`] on a host that fails gate 1: the start, before the
/// code and detail in brackets.
pub const ROLLBACK_NOT_ELIGIBLE: &str = "not eligible on this host";
/// The sentence for a host whose boot configuration fails gate 1 (other
/// than [`ROLLED_BACK_REFUSAL`]'s case): what pezate does, why, and a
/// pointer to the documentation of the boot configurations it supports.
/// It never tells a person to roll back by hand.
pub const BOOT_CONFIG_NOT_SUPPORTED: &str = "pezate does not apply plans on this host: its boot configuration is not one where pezate's rollback is known to take effect; see the documentation for supported boot configurations.";
/// After the brackets of [`ROLLBACK_NOT_ELIGIBLE`]: [`BOOT_CONFIG_NOT_SUPPORTED`].
pub const ROLLBACK_NOT_ELIGIBLE_END: &str = BOOT_CONFIG_NOT_SUPPORTED;
/// After the brackets of [`ROLLBACK_NOT_ELIGIBLE`] instead of
/// [`ROLLBACK_NOT_ELIGIBLE_END`] for the detail `next_update_pins` (`/` is
/// not the top-level subvolume): [`ROLLED_BACK_FIX`], the sentence that
/// ends [`HOST_ROLLED_BACK_HINT`].
pub const ROLLBACK_NOT_ELIGIBLE_END_ROLLED_BACK: &str = ROLLED_BACK_FIX;
/// [`ROLLBACK_LINE`] when the executor did not say (it is stopped, or did
/// not check yet).
pub const ROLLBACK_NOT_CHECKED: &str = "not checked";
/// Whether `pezate status` prints [`ROLLBACK_ELIGIBLE`] when gate 1
/// passes. Off until the promise of what "eligible" means is narrowed to
/// match what gate 1 checks: until then a host that
/// passes prints [`ROLLBACK_NOT_CHECKED`], as one that was not checked.
pub const SHOW_ELIGIBLE: bool = false;

/// The value of [`ROLLBACK_LINE`] on a host that fails gate 1:
/// `not eligible on this host (<code>: <detail>). pezate does not ...`,
/// ending with [`ROLLBACK_NOT_ELIGIBLE_END_ROLLED_BACK`] for the detail
/// `next_update_pins` and [`ROLLBACK_NOT_ELIGIBLE_END`] otherwise.
/// `code` and `detail` are fixed codes from the executor, printed as
/// they are.
pub fn rollback_not_eligible(code: &str, detail: &str) -> String {
    let end = if detail == "next_update_pins" {
        ROLLBACK_NOT_ELIGIBLE_END_ROLLED_BACK
    } else {
        ROLLBACK_NOT_ELIGIBLE_END
    };
    format!("{ROLLBACK_NOT_ELIGIBLE} ({code}: {detail}). {end}")
}

/// The second line of a refusal for an active swap file in `/`: how to
/// fix it, naming the documentation (no procedure).
pub const SWAP_FIX: &str =
    "Move the swap file to its own subvolume (for example /swap); see \"Swap files\" in the getting-started guide.";

/// The second line of a refusal for an active swap file that is not
/// mounted apart from `/` through `/etc/fstab`: how to fix it, naming the
/// documentation (no procedure).
pub const SWAP_MOUNT_FIX: &str =
    "A person mounts the swap subvolume (for example /swap) through /etc/fstab; see \"Swap files\" in the getting-started guide.";

/// The second line of a refusal for `force_partuuid` (GRUB set to boot
/// by `PARTUUID`): how to fix it (no procedure beyond the one setting).
/// Both places are named, since the check reads both and any line,
/// commented or not; the reboot, since the running kernel's command line
/// and grub.cfg are checked too.
pub const FORCE_PARTUUID_FIX: &str =
    "Remove every GRUB_FORCE_PARTUUID line, commented ones included, from /etc/default/grub and /etc/default/grub.d (for example 40-force-partuuid.cfg), run update-grub, then reboot.";

/// The details of a swap file outside `/` that the placement rule
/// refuses (`pezate_exec::boot`).
pub const SWAP_MOUNT_DETAILS: &[&str] = &[
    "swapfile_not_separately_mounted",
    "swapfile_not_in_fstab",
    "swapfile_fstab_mismatch",
    "swapfile_fstab_noauto",
    "swapfile_fstab_automount",
    "swapfile_fs_type_not_allowed",
];

/// Why a plan was refused by gate 1, one sentence per code (the swap
/// refusals are two lines, the reason and then [`SWAP_FIX`]):
/// `pezate will not apply this plan: ...`. `detail` is gate 1's detail,
/// `class` the class of a boot part, `package` the package's name (from
/// the host's own resolution; rendered as an identifier by the caller).
/// `None` for another code.
pub fn boot_refusal(
    code: &str,
    detail: Option<&str>,
    class: Option<&str>,
    package: Option<&str>,
) -> Option<String> {
    fn what(a: Option<&str>) -> &str {
        a.unwrap_or("unknown")
    }
    match code {
        "rollback_boot_config_unknown" if detail == Some("swapfile_in_root") => Some(format!(
            "pezate will not apply this plan: an active swap file in the same subvolume as / prevents the snapshot taken before the first step ({code}: swapfile_in_root).\n{SWAP_FIX}"
        )),
        "rollback_boot_config_unknown" if detail == Some("force_partuuid") => Some(format!(
            "pezate will not apply this plan: this host's boot configuration boots by PARTUUID (GRUB_FORCE_PARTUUID), and pezate's rollback has not been checked with that boot path ({code}: force_partuuid).\n{FORCE_PARTUUID_FIX}"
        )),
        "rollback_boot_config_unknown" if detail.is_some_and(|d| SWAP_MOUNT_DETAILS.contains(&d)) => {
            Some(format!(
                "pezate will not apply this plan: an active swap file is not on a subvolume or device that /etc/fstab mounts apart from /, so after a rollback the next boot may not find it ({code}: {}).\n{SWAP_MOUNT_FIX}",
                what(detail)
            ))
        }
        "rollback_boot_config_unknown"
            if matches!(detail, Some("swaps_unreadable" | "swap_unchecked")) =>
        {
            Some(format!(
                "pezate will not apply this plan: it could not check whether an active swap file is in the same subvolume as /, which prevents the snapshot taken before the first step ({code}: {}).\n{SWAP_FIX}",
                what(detail)
            ))
        }
        "rollback_ineffective_subvol_pinned" if detail == Some("next_update_pins") => Some(format!(
            "{ROLLED_BACK_REFUSAL} ({code}: next_update_pins).\n{ROLLED_BACK_FIX}"
        )),
        "rollback_ineffective_subvol_pinned" | "rollback_boot_config_unknown" => Some(format!(
            "{BOOT_CONFIG_REFUSAL} ({code}: {}).\n{BOOT_CONFIG_NOT_SUPPORTED}",
            what(detail)
        )),
        "boot_outside_snapshot" => Some(format!(
            "{BOOT_OUTSIDE_REFUSAL} ({code}: {}, {}). {BOOT_OUTSIDE_FIX}",
            what(class.or(detail)),
            what(package)
        )),
        "new_package_on_boot_eligible_host" => Some(format!(
            "{NEW_PACKAGE_REFUSAL} ({code}: {}).",
            what(package)
        )),
        _ => None,
    }
}

/// The first line of a gate-1 refusal for the host's boot configuration
/// (other than [`ROLLED_BACK_REFUSAL`]'s case), before the code in
/// brackets; the second line is [`BOOT_CONFIG_NOT_SUPPORTED`].
pub const BOOT_CONFIG_REFUSAL: &str = "pezate will not apply this plan";
/// The start of the refusal of a plan that changes a boot part a
/// rollback does not restore, before the code in brackets.
pub const BOOT_OUTSIDE_REFUSAL: &str = "pezate will not apply this plan: it changes the kernel, the boot loader, the firmware or the initramfs, and on this host a rollback would not restore them";
/// What a person does about [`BOOT_OUTSIDE_REFUSAL`] (an update, not a
/// rollback, by hand).
pub const BOOT_OUTSIDE_FIX: &str = "Apply this update by hand at a time you choose.";
/// The start of the refusal of a plan that installs a new package on a
/// host that passes the boot check, before the code in brackets.
pub const NEW_PACKAGE_REFUSAL: &str = "pezate will not apply this plan: it installs a package that is not installed yet, and on this host pezate only upgrades installed packages";
/// What the planner prints after the executor stored a plan as a
/// hand-off because it installs a package not installed yet (its reason
/// `new_package_unverified`), before the code in brackets: the plan was
/// not applied. The packages are listed first in what `pezate hand-off`
/// writes out ([`crate::hand_off::NEW_PACKAGES_FIRST`]).
pub const NEW_PACKAGE_HANDED_OFF: &str = "pezate did not apply this plan and handed it off for you to run (Depth-B): it installs a package that is not installed yet, whose contents pezate cannot check before it is installed; write it out with pezate hand-off to see the packages";

/// The executor's causes of `new_package_unverified`, in the order
/// [`hand_off_notes`] names them: a host that passes the boot check
/// (gate 1's code for it), then a host with the diff backup.
pub const NEW_PACKAGE_CAUSES: &[&str] = &[
    "new_package_on_boot_eligible_host",
    "new_package_on_diff_backup_host",
];

/// The fixed lines the planner prints after the executor stored a plan
/// as a hand-off, by its reason codes and the executor's causes:
/// [`NEW_PACKAGE_HANDED_OFF`] for `new_package_unverified`, with the
/// causes of [`NEW_PACKAGE_CAUSES`] that are among `causes`, in that
/// list's order, in brackets (`new_package_on_boot_eligible_host` when
/// none is, as from an executor that gives no causes); nothing for the
/// other reasons. Nothing from the answer but the presence of a code of
/// a closed list.
pub fn hand_off_notes(reasons: &[&str], causes: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    if reasons.contains(&"new_package_unverified") {
        let found: Vec<&str> = NEW_PACKAGE_CAUSES
            .iter()
            .copied()
            .filter(|c| causes.contains(c))
            .collect();
        let named = if found.is_empty() {
            NEW_PACKAGE_CAUSES[0].to_string()
        } else {
            found.join(", ")
        };
        out.push(format!("{NEW_PACKAGE_HANDED_OFF} ({named})."));
    }
    out
}

/// The refusal of a plan that would be handed to a person to run when a
/// file one of its file steps writes, or the folder it is in, has an
/// SELinux label, before the code in brackets.
pub const HAS_SELINUX_LABEL_REFUSAL: &str = "pezate will not hand off this plan: a file it writes, or the folder it is in, has an SELinux label, so this version cannot hand it off";

/// The codes the executor gives at `submit` that a person must read about
/// (gate 1, a host not declared `PL0` or `PL1`, and a hand-off whose file
/// or its folder has an SELinux label), and the fixed lines
/// the planner prints for each ([`submit_refusal`]). The lines name
/// nothing from the answer: no detail, class, package or declared value.
pub const SUBMIT_REFUSALS: &[(&str, &[&str])] = &[
    (
        "rollback_ineffective_subvol_pinned",
        &[BOOT_CONFIG_REFUSAL, BOOT_CONFIG_NOT_SUPPORTED],
    ),
    (
        "rollback_boot_config_unknown",
        &[BOOT_CONFIG_REFUSAL, BOOT_CONFIG_NOT_SUPPORTED],
    ),
    (
        "boot_outside_snapshot",
        &[BOOT_OUTSIDE_REFUSAL, BOOT_OUTSIDE_FIX],
    ),
    ("new_package_on_boot_eligible_host", &[NEW_PACKAGE_REFUSAL]),
    (
        "protection_level_not_preview",
        &[BOOT_CONFIG_REFUSAL, PROTECTION_LEVEL_NOT_APPLIED],
    ),
    ("has_selinux_label", &[HAS_SELINUX_LABEL_REFUSAL]),
];
/// The start of the line for a `submit` refusal whose code is not in
/// [`SUBMIT_REFUSALS`]: `unknown refusal: <code>`.
pub const UNKNOWN_REFUSAL: &str = "unknown refusal";
/// Shown instead of a code that fails the code check.
pub const CODE_NOT_SHOWN: &str = "(code not shown)";

/// The lines for the executor's refusal of a `submit` with `code`,
/// looked up in the closed table [`SUBMIT_REFUSALS`]: its first line with
/// ` (<code>).` added, then its other lines as they are. A code not in
/// the table gives `unknown refusal: <code>`, the code shown only when
/// `code_ok` (the caller's check of its characters, `[a-z][a-z0-9_]`
/// up to 64 bytes) and [`CODE_NOT_SHOWN`] otherwise. Nothing else from
/// the answer (its detail) is ever part of the lines.
///
/// `root_not_top_level` selects, for `rollback_ineffective_subvol_pinned`
/// only, the rolled-back host's lines ([`ROLLED_BACK_REFUSAL`], then
/// [`ROLLED_BACK_FIX`]) instead of the table's: the caller sets it only
/// when the answer's detail is exactly `next_update_pins`.
pub fn submit_refusal(code: &str, code_ok: bool, root_not_top_level: bool) -> Vec<String> {
    if root_not_top_level && code == "rollback_ineffective_subvol_pinned" {
        return vec![
            format!(
                "{ROLLED_BACK_REFUSAL} (rollback_ineffective_subvol_pinned: next_update_pins)."
            ),
            ROLLED_BACK_FIX.to_string(),
        ];
    }
    match SUBMIT_REFUSALS.iter().find(|(c, _)| *c == code) {
        Some((c, lines)) => lines
            .iter()
            .enumerate()
            .map(|(i, l)| {
                if i == 0 {
                    format!("{l} ({c}).")
                } else {
                    (*l).to_string()
                }
            })
            .collect(),
        None => vec![format!(
            "{UNKNOWN_REFUSAL}: {}",
            if code_ok { code } else { CODE_NOT_SHOWN }
        )],
    }
}

/// The sentence for a rollback that ended in `rollback_kernel_mismatch`
/// after the reboot: `{plan}` and `{release}` are replaced by the
/// plan id and the running kernel's release.
pub const KERNEL_MISMATCH: &str = "After the reboot for the rollback of plan {plan}, the running kernel ({release}) has no modules in the restored system. Some drivers may not load. pezate did not report the rollback as done; a person needs to look. See the documentation.";

/// The sentence for each code of the root helper's gate 3, which ends a
/// rollback before anything is switched: `{plan}` is replaced by the plan
/// id, `{detail}` by gate 3's detail ([`rollback_not_started`]).
pub const ROLLBACK_NOT_STARTED: &[(&str, &str)] = &[
    (
        "boot_changed_since_snapshot",
        "Rollback not started for plan {plan}: /boot has changed since the snapshot ({detail}), and a rollback on this host does not restore /boot. Rolling back now could start the old system with the new boot files, so pezate changed nothing. See \"Rollback\" in the README.",
    ),
    (
        "boot_compare_failed",
        "Rollback not started for plan {plan}: pezate could not compare /boot with the snapshot ({detail}), so it changed nothing. See \"Rollback\" in the README.",
    ),
];

/// The sentence of [`ROLLBACK_NOT_STARTED`] for `code`, with `plan` (the
/// caller escapes it) and `detail` (gate 3's detail, which the executor
/// checked against its closed lists): shown only when it is a plain code
/// (`[a-z0-9_]`, at most 32 bytes), `unknown` otherwise. `None` for
/// another code.
pub fn rollback_not_started(code: &str, plan: &str, detail: Option<&str>) -> Option<String> {
    let (_, text) = ROLLBACK_NOT_STARTED.iter().find(|(c, _)| *c == code)?;
    let plain = |d: &&str| {
        !d.is_empty()
            && d.len() <= 32
            && d.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    };
    let detail = detail.filter(plain).unwrap_or("unknown");
    Some(text.replace("{plan}", plan).replace("{detail}", detail))
}

/// The sentence for a plan refused with `dpkg_interrupted` just before
/// it ran: dpkg reports packages left part-way, or records in its
/// updates journal it has not merged. It names what dpkg reports, not
/// the cause.
pub const DPKG_INTERRUPTED_REFUSED: &str = "pezate did not apply this plan: dpkg reports packages that are not fully installed or configured (half-installed, unpacked, half-configured, waiting for triggers, or needing reinstallation), or updates it has not finished. pezate changed nothing for this plan. Check with dpkg --audit and repair the packages it lists. If it lists nothing, dpkg may still have updates it has not finished; sudo dpkg --configure -a usually finishes them. If files remain in /var/lib/dpkg/updates after that, check them by hand. Then a new plan is needed.";

/// The sentence for a plan refused with `dpkg_updates_unreadable` just
/// before it ran: dpkg's updates journal directory failed the
/// executor's checks (a link, a wrong owner or mode) or could not be
/// read, so whether dpkg left updates unfinished is not
/// known.
pub const DPKG_UPDATES_UNREADABLE_REFUSED: &str = "pezate did not apply this plan: it could not read /var/lib/dpkg/updates, so it cannot tell whether dpkg has updates it has not finished. pezate changed nothing for this plan. Check the owner and permissions of /var/lib/dpkg/updates; then a new plan is needed.";

/// The sentence for a plan refused with `stop_of_protected_unit`: a unit
/// step stops a unit that pezate never stops in this version, even when
/// `allow.units` lists it (the closed list
/// `pezate_unit_policy::PROTECTED_STOP_UNITS`).
pub const PROTECTED_STOP_REFUSED: &str = "pezate will not apply this plan: a step stops a unit that pezate never stops in this version, even when allow.units lists it, because stopping it could cut off remote or console access, the network, the firewall, a cloud agent, or pezate itself. Nothing was changed. A restart or reload of the unit is still allowed; a person who must stop it does so by hand.";

/// The labels of `pezate status`, in screen order.
pub const STATUS: &[&str] = &[
    PAUSED_SINCE,
    APPROVED_PLAN_REJECTED,
    EXECUTOR,
    PROTECTION_LEVEL,
    WARNING,
    NEEDS_ATTENTION,
    LIMITS_REOPEN_AT,
    RUNNING_PLAN,
    LOG_HEAD,
    LOG_GENESIS,
    PLANS,
    PROCEDURE,
    STATE,
    REASON,
    FAILURE,
    PLAN_HASH,
    APPROVED_AT,
    SNAPSHOT,
    ROLLBACK_RESULT,
    UNEXPECTED_CHANGES,
    UNITS_NOT_RUNNING,
    UNITS_STARTING,
    BOOT_AFTER_STEPS,
    PROCESSES_NOT_READ,
    SECOND_CHECK_DUE,
    AWAITING_REBOOT,
    REBOOT_WARNING,
    HAND_OFFS,
    HAND_OFF_HINT,
    HAND_OFF,
    HAND_OFF_REASONS,
    HAND_OFF_STORED_AT,
    HAND_OFF_EXPIRES_AT,
    HAND_OFF_FETCHED,
];

/// The labels and fixed values of the facts under each change, and the
/// lines about them shown once above the changes, shown only when the
/// executor measured them, in screen order.
pub const PACKAGE_FACTS: &[&str] = &[
    DPKG_ONLY_SUMMARY,
    DPKG_ONLY_SUMMARY_NOTE,
    KEEP_ANY,
    FOUND_IN,
    OFFICIAL,
    NOT_OFFICIAL,
    FOUND_SEEN_BEFORE,
    FOUND_DPKG_ONLY,
    FOUND_NOT_MEASURED,
    TARGET_FROM,
    TARGET_NOT_FOUND,
    LEFT_ARCHIVE_NOTE,
    PACKAGE_FILES,
    FILES_AS_SHIPPED,
    FILES_NOT_MEASURED,
    FILES_CHANGED,
    FILES_MISSING,
    FILES_NOT_READABLE,
    OPENED_WITHOUT_OPENAT2,
    CONFFILES,
    CONFFILES_MORE,
    CONFFILES_UNREAD,
    CONFFILES_UNREADABLE,
    CONFFILES_NOTE,
];

/// Every heading and label of the approval screen, in screen order.
pub const ALL: &[&str] = &[
    NOT_REVIEWED,
    AUDIT_REASON,
    PROCEDURE,
    VALID_UNTIL,
    FACTS,
    PACKAGES,
    DPKG_ONLY_SUMMARY,
    DPKG_ONLY_SUMMARY_NOTE,
    KEEP_ANY,
    FOUND_IN,
    OFFICIAL,
    NOT_OFFICIAL,
    FOUND_SEEN_BEFORE,
    FOUND_DPKG_ONLY,
    FOUND_NOT_MEASURED,
    TARGET_FROM,
    TARGET_NOT_FOUND,
    LEFT_ARCHIVE_NOTE,
    PACKAGE_FILES,
    FILES_AS_SHIPPED,
    FILES_NOT_MEASURED,
    FILES_CHANGED,
    FILES_MISSING,
    FILES_NOT_READABLE,
    OPENED_WITHOUT_OPENAT2,
    CONFFILES,
    CONFFILES_MORE,
    CONFFILES_UNREAD,
    CONFFILES_UNREADABLE,
    CONFFILES_NOTE,
    UNITS_RESTARTED,
    DEFAULT_CHECKS,
    NOT_ROLLED_BACK,
    OUTSIDE_SNAPSHOT,
    OUTSIDE_SNAPSHOT_UNKNOWN,
    OUTSIDE_SANDBOX_HIDDEN,
    OUTSIDE_UNCHECKED,
    NONE,
    STEPS,
    FILE_STEP_NOTICE,
    HAND_OFF_FILE_STEP_NOTICE,
    NEW_CONTENT,
    CURRENT_DIFF,
    FIXED_UNVERIFIED,
    TO_REPLACED,
    SECOND_STAGE,
    MARK_NOT_REVIEWED,
    MARK_PEZATE,
    MARK_AUDITOR,
    AUDITOR_HEAVY,
    NO_SECOND_STAGE,
    NO_SECOND_STAGE_NOTE,
    AUDITOR_MARKS,
    WHOLE_STEP,
    LINE,
    ROLLBACK,
    NEXT_BOOT_CHECKED,
    BOOT_NOT_ROLLED_BACK,
    PLANNER_CLAIMS,
    CVES_CLAIMED,
    NOT_PLANNED,
    NOT_PLANNED_LINE,
    NOT_PLANNED_LEAD,
    NOT_PLANNED_OPEN_CVES,
    NOT_PLANNED_WHERE,
    AI_EXPLANATION,
    PLAN_HASH,
    APPROVAL_ID,
    STEP,
];

/// The headings of the machine facts and the steps: everything on the
/// screen before [`PLANNER_CLAIMS`]. What the planner computed (the
/// [`NOT_PLANNED`] list, [`upstream_old_plan_line`]) is not among them.
pub const MACHINE_FACTS: &[&str] = &[
    NOT_REVIEWED,
    AUDIT_REASON,
    PROCEDURE,
    VALID_UNTIL,
    FACTS,
    PACKAGES,
    DPKG_ONLY_SUMMARY,
    DPKG_ONLY_SUMMARY_NOTE,
    KEEP_ANY,
    FOUND_IN,
    OFFICIAL,
    NOT_OFFICIAL,
    FOUND_SEEN_BEFORE,
    FOUND_DPKG_ONLY,
    FOUND_NOT_MEASURED,
    TARGET_FROM,
    TARGET_NOT_FOUND,
    LEFT_ARCHIVE_NOTE,
    PACKAGE_FILES,
    FILES_AS_SHIPPED,
    FILES_NOT_MEASURED,
    FILES_CHANGED,
    FILES_MISSING,
    FILES_NOT_READABLE,
    OPENED_WITHOUT_OPENAT2,
    CONFFILES,
    CONFFILES_MORE,
    CONFFILES_UNREAD,
    CONFFILES_UNREADABLE,
    CONFFILES_NOTE,
    UNITS_RESTARTED,
    DEFAULT_CHECKS,
    NOT_ROLLED_BACK,
    OUTSIDE_SNAPSHOT,
    OUTSIDE_SNAPSHOT_UNKNOWN,
    OUTSIDE_SANDBOX_HIDDEN,
    OUTSIDE_UNCHECKED,
    NONE,
    STEPS,
    NEW_CONTENT,
    CURRENT_DIFF,
    FIXED_UNVERIFIED,
    TO_REPLACED,
    SECOND_STAGE,
    MARK_NOT_REVIEWED,
    MARK_PEZATE,
    MARK_AUDITOR,
    AUDITOR_HEAVY,
    NO_SECOND_STAGE,
    NO_SECOND_STAGE_NOTE,
    AUDITOR_MARKS,
    WHOLE_STEP,
    LINE,
    ROLLBACK,
    NEXT_BOOT_CHECKED,
    BOOT_NOT_ROLLED_BACK,
];

// The collector section of `pezate status`. It is read from the
// collector's status file, not from the executor, and is shown after the
// executor's part, or alone when the executor cannot be reached.
//
// | Constant | Printed as |
// |---|---|
// | [`COLLECTOR`] | `Collector: last run <time> (<age>)`, or `Collector: ` then [`COLLECTOR_NOT_READ`] |
// | (one line per source) | `  <source>  last_success=<time> (<age>)  result=<code>  records=<n>`, `last_success=never` ([`NEVER`]) when never |
// | [`OS_SUPPORT`] | `OS support: <status>  <os> <release>  end=<date>  days_left=<n>  checked=<date>`, `reason=<code>` when unknown; `OS support: ` then [`OS_SUPPORT_NOT_KNOWN`] when the file has none |
// | [`COLLECTOR_WARNING`] | `Collector warning: <code>: <sentence>`, then ` (<source>: <detail>)` |
// | [`SKIPPED_NOTICES`] | `Skipped notices: ` then [`SKIPPED_NOTICES_WHERE`], once, after the source lines, when a source's last import skipped notices (`skipped=` above 0) |
// | [`LANG_OSV_INDEX`] | `Language index (crates.io): written <time> (<age>), data from <time> (<age>), lines=<n>`, or `Language index (crates.io): not written (<code>)` then `; last written <time> (<age>), data from <time> (<age>), lines=<n>` when an older index is in place; after the source lines, only when the collector has found the crates.io input |
// | [`COLLECTOR_STRONG_WARNINGS`] | `Collector warning: <code>: <sentence> (<source>: <n>)`, printed first (after the planner's strong warnings), not in this section |

/// `Collector: last run <time> (<age>)`.
pub const COLLECTOR: &str = "Collector";
/// The value of [`COLLECTOR`] when the status file was not read.
pub const COLLECTOR_NOT_READ: &str = "status file not read";
/// The value of `last_success` when the source never gave a feed.
pub const NEVER: &str = "never";
/// `OS support: <status> ...`.
pub const OS_SUPPORT: &str = "OS support";
/// The value of [`OS_SUPPORT`] when the status file holds no fact.
pub const OS_SUPPORT_NOT_KNOWN: &str = "not known";
/// `Collector warning: <code>: <sentence>`.
pub const COLLECTOR_WARNING: &str = "Collector warning";
/// `Skipped notices: <where>`: the status file holds only the count of
/// the notices a source's last import left out; their IDs are in the
/// collector's journal and audit log.
pub const SKIPPED_NOTICES: &str = "Skipped notices";
/// The value of [`SKIPPED_NOTICES`]: where the IDs are, and the commands.
pub const SKIPPED_NOTICES_WHERE: &str = "their IDs are in the collector's journal and in its audit log (event notices_skipped). See: journalctl -u pezated-collect.service, or as root: grep notices_skipped /var/lib/pezate-collect/audit.jsonl";
/// The sentence of `kernel_notices_skipped`: the last import left out
/// notices for a Linux kernel package (the source and their number in
/// brackets). It ends with [`SKIPPED_NOTICES_WHERE`].
pub const KERNEL_NOTICES_SKIPPED: &str = "the collector's last import left out vulnerability notices for the Linux kernel (source and number in brackets), so kernel fixes may be missing from plans; their IDs are in the collector's journal and in its audit log (event notices_skipped). See: journalctl -u pezated-collect.service, or as root: grep notices_skipped /var/lib/pezate-collect/audit.jsonl";

/// `Language index (crates.io): ...`: what the collector last did with
/// the discovery scanner's index of the crates.io ecosystem.
pub const LANG_OSV_INDEX: &str = "Language index (crates.io)";
/// The sentence of `lang_osv_index_stale`.
pub const LANG_OSV_INDEX_STALE: &str = "the data of the scanner's crates.io index was last fetched more than seven days ago, or is dated more than five minutes ahead of this clock, so advisories published since may be missing and the scanner reports its files as not checked (osv_index_stale). Check: systemctl status pezate-fetch.timer";

/// The labels of the collector section of `pezate status`, in screen
/// order.
pub const COLLECTOR_STATUS: &[&str] = &[
    COLLECTOR,
    COLLECTOR_NOT_READ,
    NEVER,
    LANG_OSV_INDEX,
    OS_SUPPORT,
    OS_SUPPORT_NOT_KNOWN,
    COLLECTOR_WARNING,
    SKIPPED_NOTICES,
    SKIPPED_NOTICES_WHERE,
];

/// The codes of [`COLLECTOR_WARNINGS`] that `status` prints first,
/// right after the planner's strong warnings
/// ([`PLANNER_STRONG_WARNINGS`]) and before the executor's state, rather
/// than in the collector section.
pub const COLLECTOR_STRONG_WARNINGS: &[&str] = &["kernel_notices_skipped"];

/// The fixed sentence for each code of the collector section.
pub const COLLECTOR_WARNINGS: &[(&str, &str)] = &[
    ("kernel_notices_skipped", KERNEL_NOTICES_SKIPPED),
    (
        "collector_status_missing",
        "the collector's status file is not there: the collector has not run yet, or does not run. Check: systemctl status pezate-fetch.timer pezated-collect.service",
    ),
    (
        "collector_status_invalid",
        "the collector's status file was refused (a link, not owned by the collector, writable by others, too large, or malformed); its contents are not shown.",
    ),
    (
        "collector_status_stale",
        "the collector's status file was written long ago: the fetcher and the collector have not run since, so every feed is stale whatever the file says. Check: systemctl status pezate-fetch.timer",
    ),
    (
        "feed_stale",
        "this source's data was last fetched long ago (the fetcher has not got it since); plans may miss recent fixes.",
    ),
    (
        "feed_never",
        "this source has never given a feed.",
    ),
    ("feed_first_fill_in_progress", FIRST_FILL_SOURCE),
    (
        "collect_failing",
        "the last attempt for this source failed; the feed in use is from an earlier run.",
    ),
    ("lang_osv_index_stale", LANG_OSV_INDEX_STALE),
    (
        "fetch_resolve_failing",
        "the fetcher could not resolve this source's name. Names may not resolve because the unit's IPAddressDeny= blocks the DNS server; see \"Name resolution\" in packaging/README.",
    ),
    (
        "osv_upstream_old",
        "the Ubuntu OSV index has not changed since the time shown, longer than the fetcher's upstream-old-hours; the upstream may have stopped.",
    ),
    (
        "osv_fallback_to_usn",
        "the Ubuntu OSV input was there but was not used, for the reason shown; the feed was read from the Ubuntu notice database instead.",
    ),
    (
        "feed_data_old",
        "the newest advisory for this release in the feed is old (for information: a quiet release has few advisories).",
    ),
    (
        "feed_time_in_future",
        "a time in the status file is ahead of this machine's clock; check the clocks.",
    ),
    (
        "os_support_ending_soon",
        "security support for this OS release ends soon; plan an upgrade of the release (pezate never upgrades it).",
    ),
    (
        "os_support_ended",
        "security support for this OS release has ended; fixes may no longer be published. Upgrade the release (pezate never upgrades it).",
    ),
    (
        "os_support_unknown",
        "the end of security support for this OS release is not known.",
    ),
    (
        "os_support_stale",
        "the OS support status was worked out more than two days ago.",
    ),
];

// The integrity line of `pezate status` and the `pezate integrity`
// screen. Both are read from the discovery scanner's files, not
// from the executor. The status line holds counts only.
//
// | Constant | Printed as |
// |---|---|
// | [`INTEGRITY`] | `Integrity: <n> unmanaged programs (<n> ` then [`INTEGRITY_WRITABLE`] `)`, then `, <n> not opened`, `, scan truncated`, `, package list incomplete` when so, then `. ` and [`INTEGRITY_SEE`] |
// | [`INTEGRITY_NO_RESULT`] | `Integrity: no scan result yet` |
// | [`INTEGRITY_REFUSED`] | `Integrity: ` then the sentence, then ` (<code>)` |
// | [`INTEGRITY_FAILED`] | `Integrity: the last scan failed (<code>)` |
// | [`INTEGRITY_STALE`] | after the line: ` Last scan <age>: ` then the sentence |
// | [`INTEGRITY_SCAN`] | `Integrity scan: finished <time> (<age>), result <code>` |
// | [`PACKAGE_CHECK_HINT`] | the whole line, always second |
// | [`INTEGRITY_REGISTRY`] | `Package database: ` then [`INTEGRITY_REGISTRY_COMPLETE`] or [`INTEGRITY_REGISTRY_INCOMPLETE`] |
// | [`INTEGRITY_FOUND`] | `Found: <n> unmanaged, <n> strong, <n> not opened, <n> unreadable places, <n> special files, <n> container stores` |
// | [`INTEGRITY_OSV`] | when the OSV index was stale at the scan, after the `Found:` line: `OSV index: written <n> day(s) ` then [`INTEGRITY_OSV_BEFORE`] or [`INTEGRITY_OSV_AFTER`], then `: ` and [`INTEGRITY_OSV_STALE`] and ` (osv_index_stale)` |
// | [`INTEGRITY_OSV_MISSING`], [`INTEGRITY_OSV_REFUSED`] | when the index was not read, after the `Found:` line: `OSV index: ` then the sentence, then `: <n> program(s) ` and [`INTEGRITY_OSV_WITH_LIST`], then ` (osv_index_not_read)`, or ` (osv_index_not_read, <code>)` when refused |
// | [`INTEGRITY_OSV_CHECKED`] | when the index was read, not stale, and nothing matched: `OSV index: <n> program(s) ` then [`INTEGRITY_OSV_WITH_LIST`], ` `, the sentence, ` <date>`, then `, <n> ` and [`INTEGRITY_OSV_INCOMPLETE`] ` (deps_list_incomplete)` when some list was not read in full, then ` (` [`INTEGRITY_OSV_NOT_PROOF`] `)` |
// | [`INTEGRITY_OSV_NO_LIST`] | when the index was read, not stale, and no program has an embedded list: `OSV index: ` then the sentence and ` <date>` |
// | [`INTEGRITY_MAL`] | when a program has a crate version listed by a record of the OpenSSF Malicious Packages form, after the line of the index state (if any) and before [`INTEGRITY_OSV_MATCHES`]: `Listed as malicious: <n> of <n> program(s) ` then [`INTEGRITY_OSV_WITH_LIST`], ` `, [`INTEGRITY_MAL_IN`] and ` <date>`; then one line a crate and version of such a program, at most 10 programs and 3 crates a program: `  <path>: <crate> <version> ` [`INTEGRITY_MAL_LISTED`] ` (<id>, ...); ` [`INTEGRITY_MAL_CHECK`], at most 3 ids, an id not of the `MAL-` form being [`INTEGRITY_OSV_BAD_ID`]; then `  <path>: and <n> ` [`INTEGRITY_OSV_MORE`] when more crates, and `  and <n> ` [`INTEGRITY_OSV_MORE`] when more programs |
// | [`INTEGRITY_OSV_MATCHES`] | when a program matched, after the line of the index state (if any): `OSV matches: <n> of <n> program(s) ` then [`INTEGRITY_OSV_WITH_LIST`], ` `, [`INTEGRITY_OSV_MATCHED`] and ` <date>` (and the incomplete count as above); then one line a program, at most 10: `  <path>: <crate> <version> (<id>, ...); ...`, at most 3 crates a line and 3 ids a crate, each followed by `, and <n> ` [`INTEGRITY_OSV_MORE`] when more; an id of another form is [`INTEGRITY_OSV_BAD_ID`]; then `  and <n> ` [`INTEGRITY_OSV_MORE`] when more programs matched |
// | [`INTEGRITY_STRONG`], [`INTEGRITY_REST`] | the headings of the two lists of facts: one fact per two lines, the path, then `kind=<kind>  owner=<uid>:<gid>  mode=<octal>  registered=yes/no  u2=yes/no  strong=yes/no` and `  build_id=<hex>` when there is one |

/// `Integrity: ...` in `pezate status`.
pub const INTEGRITY: &str = "Integrity";
/// The value of [`INTEGRITY`] when there is no status file.
pub const INTEGRITY_NO_RESULT: &str = "no scan result yet";
/// The value of [`INTEGRITY`] when the status file was refused.
pub const INTEGRITY_REFUSED: &str = "the scan status file was refused (a link, not owned by the scanner, writable by others, too large, or malformed); its contents are not shown";
/// The value of [`INTEGRITY`] when the last run failed.
pub const INTEGRITY_FAILED: &str = "the last scan failed";
/// After the line when the last run is older than three days.
pub const INTEGRITY_STALE: &str =
    "older than 3 days, so this may be out of date. Check: systemctl status pezate-scan.timer";
/// The end of the line with counts.
pub const INTEGRITY_SEE: &str = "See: pezate integrity";
/// The first line of `pezate integrity`.
pub const INTEGRITY_SCAN: &str = "Integrity scan";
/// Always shown by `pezate integrity`, as its second line.
pub const PACKAGE_CHECK_HINT: &str =
    "Package checks are a hint, not proof: root can change the package database.";
/// The heading of the strong facts, listed first.
pub const INTEGRITY_STRONG: &str =
    "Not in the package database, in a place non-root users can write";
/// After the strong count in the line of `pezate status`.
pub const INTEGRITY_WRITABLE: &str = "in a place non-root users can write";
/// The heading of the other facts.
pub const INTEGRITY_REST: &str = "Other programs and links found";
/// `Package database: <state>` in `pezate integrity`.
pub const INTEGRITY_REGISTRY: &str = "Package database";
/// The value of [`INTEGRITY_REGISTRY`] when it was read in full.
pub const INTEGRITY_REGISTRY_COMPLETE: &str = "read in full";
/// `Found: <counts>` in `pezate integrity`.
pub const INTEGRITY_FOUND: &str = "Found";
/// The value of the package database line when it was not read in full.
pub const INTEGRITY_REGISTRY_INCOMPLETE: &str =
    "not read in full, so some packaged programs may be listed as unmanaged";
/// `OSV index: ...` in `pezate integrity`: the state of the index.
pub const INTEGRITY_OSV: &str = "OSV index";
/// After the age of an index older than the limit.
pub const INTEGRITY_OSV_BEFORE: &str = "before the scan, more than the limit of 7 days";
/// After the age of an index dated after the scan.
pub const INTEGRITY_OSV_AFTER: &str = "after the scan, in the future";
/// The end of the stale index line.
pub const INTEGRITY_OSV_STALE: &str = "stale, so no program was checked against it and advisories published since may be missing. Check: systemctl status pezate-fetch.timer pezated-collect.service";
/// The value of [`INTEGRITY_OSV`] when there is no index.
pub const INTEGRITY_OSV_MISSING: &str = "missing, so no program was checked against OSV";
/// The value of [`INTEGRITY_OSV`] when the index was refused.
pub const INTEGRITY_OSV_REFUSED: &str =
    "refused (a link, not owned by the collector, writable by others, too large, or malformed), so no program was checked against OSV";
/// After `<n> programs` in the OSV lines.
pub const INTEGRITY_OSV_WITH_LIST: &str = "with an embedded dependency list";
/// Before the date of the index when nothing matched.
pub const INTEGRITY_OSV_CHECKED: &str = "checked, no match in the index of";
/// After the count of programs whose list was not read in full.
pub const INTEGRITY_OSV_INCOMPLETE: &str = "not checked, as a list was not read in full";
/// Why no match is not "not affected".
pub const INTEGRITY_OSV_NOT_PROOF: &str =
    "not found is not safe: a list can be wrong and an advisory missing from the index";
/// The value of [`INTEGRITY_OSV`] when no program has an embedded list.
pub const INTEGRITY_OSV_NO_LIST: &str =
    "no program with an embedded dependency list was found, so none was checked against the index of";
/// `OSV matches: ...` in `pezate integrity`.
pub const INTEGRITY_OSV_MATCHES: &str = "OSV matches";
/// Before the date of the index in the [`INTEGRITY_OSV_MATCHES`] line.
pub const INTEGRITY_OSV_MATCHED: &str = "matched an advisory in the index of";
/// After `and <n>` when a list of matches is cut.
pub const INTEGRITY_OSV_MORE: &str = "more: pezate integrity --json";
/// Shown for an advisory id of another form than the scanner writes.
pub const INTEGRITY_OSV_BAD_ID: &str = "an id of another form";
/// `Listed as malicious: ...` in `pezate integrity`: programs with a
/// crate version that a record of the OpenSSF Malicious Packages form
/// lists. The wording names the list; it does not say the crate is
/// malicious.
pub const INTEGRITY_MAL: &str = "Listed as malicious";
/// Before the date of the index in the [`INTEGRITY_MAL`] line.
pub const INTEGRITY_MAL_IN: &str =
    "have a crate version on the OpenSSF Malicious Packages list in the index of";
/// After `<path>: <crate> <version>` on a line of [`INTEGRITY_MAL`].
pub const INTEGRITY_MAL_LISTED: &str = "is listed as malicious by OpenSSF Malicious Packages";
/// The end of a line of [`INTEGRITY_MAL`], after the ids.
pub const INTEGRITY_MAL_CHECK: &str = "check it yourself before trusting this program";

/// The heading of the trial run record shown before signing.
pub const TRIAL: &str =
    "Trial run record (what the Level-B steps changed when tried; signed with this approval)";
/// `Trial of step N:`.
pub const TRIAL_STEP: &str = "Trial of step";
/// `bash: <sha256> version <text>`: the bash that ran the trial.
pub const TRIAL_BASH: &str = "bash";
/// Between the bash hash and its version.
pub const TRIAL_BASH_VERSION: &str = "version";
/// The paths the trial wrote, each with its state after and before.
pub const TRIAL_WRITTEN: &str = "Written paths (state after the trial; then before it)";
/// The permission bits, in octal.
pub const TRIAL_MODE: &str = "mode";
/// The owner.
pub const TRIAL_UID: &str = "uid";
/// The group.
pub const TRIAL_GID: &str = "gid";
/// Before a symbolic link's target.
pub const TRIAL_LINK_TARGET: &str = "->";
/// The path has an ACL beyond its mode bits.
pub const TRIAL_ACL: &str = "has an ACL";
/// The path has extended attributes.
pub const TRIAL_XATTR: &str = "has extended attributes";
/// The file's content differs from run to run.
pub const TRIAL_VARIES: &str = "content varies between runs";
/// Before the state of a path before the trial.
pub const TRIAL_BEFORE: &str = "before";
/// The directories whose entries the trial changed.
pub const TRIAL_RW_DIRS: &str = "Directories whose entries changed (rw_dirs)";
/// A name the trial added to a directory.
pub const TRIAL_ADDED: &str = "added";
/// A name the trial removed from a directory.
pub const TRIAL_REMOVED: &str = "removed";
/// The refused places the step may write, opened by the second stage.
pub const TRIAL_OPENED: &str = "Refused places opened for this step by the second stage";
/// `Counts: written paths <n>, changed directories <n>, opened places
/// <n>`: one step's counts, first under the step.
pub const TRIAL_COUNTS: &str = "Counts";
/// The count of written paths, in [`TRIAL_COUNTS`].
pub const TRIAL_COUNT_WRITTEN: &str = "written paths";
/// The count of directories whose entries changed, in [`TRIAL_COUNTS`].
pub const TRIAL_COUNT_DIRS: &str = "changed directories";
/// The count of refused places opened, in [`TRIAL_COUNTS`].
pub const TRIAL_COUNT_OPENED: &str = "opened places";
/// A file whose link count is not 1: the same file has other names,
/// which the trial record does not list.
pub const TRIAL_HARD_LINKS: &str = "has hard links elsewhere";
/// Before the link count, after [`TRIAL_HARD_LINKS`].
pub const TRIAL_LINK_COUNT: &str = "link count";
/// `The trial run record above was shown in full: <n> lines. Read ...`:
/// printed right before the question when the trial lines shown are
/// more than the CLI's fixed number. Nothing above it is shortened.
pub const TRIAL_LONG: &str = "The trial run record above was shown in full:";
/// After the number of lines, in the line of [`TRIAL_LONG`].
pub const TRIAL_LONG_READ: &str =
    "lines. Read every one of them (scroll back if needed) before you approve.";

/// The labels of the trial run record, in screen order.
pub const TRIAL_SCREEN: &[&str] = &[
    TRIAL,
    TRIAL_STEP,
    TRIAL_BASH,
    TRIAL_BASH_VERSION,
    TRIAL_COUNTS,
    TRIAL_COUNT_WRITTEN,
    TRIAL_COUNT_DIRS,
    TRIAL_COUNT_OPENED,
    TRIAL_OPENED,
    TRIAL_WRITTEN,
    TRIAL_LINK_TARGET,
    TRIAL_MODE,
    TRIAL_UID,
    TRIAL_GID,
    TRIAL_ACL,
    TRIAL_XATTR,
    TRIAL_VARIES,
    TRIAL_HARD_LINKS,
    TRIAL_LINK_COUNT,
    TRIAL_BEFORE,
    TRIAL_RW_DIRS,
    TRIAL_ADDED,
    TRIAL_REMOVED,
    TRIAL_LONG,
    TRIAL_LONG_READ,
];

/// The labels and fixed sentences of the integrity line and screen.
pub const INTEGRITY_SCREEN: &[&str] = &[
    INTEGRITY,
    INTEGRITY_NO_RESULT,
    INTEGRITY_REFUSED,
    INTEGRITY_FAILED,
    INTEGRITY_STALE,
    INTEGRITY_SEE,
    INTEGRITY_SCAN,
    PACKAGE_CHECK_HINT,
    INTEGRITY_STRONG,
    INTEGRITY_WRITABLE,
    INTEGRITY_REST,
    INTEGRITY_REGISTRY,
    INTEGRITY_REGISTRY_COMPLETE,
    INTEGRITY_REGISTRY_INCOMPLETE,
    INTEGRITY_FOUND,
    INTEGRITY_OSV,
    INTEGRITY_OSV_BEFORE,
    INTEGRITY_OSV_AFTER,
    INTEGRITY_OSV_STALE,
    INTEGRITY_OSV_MISSING,
    INTEGRITY_OSV_REFUSED,
    INTEGRITY_OSV_WITH_LIST,
    INTEGRITY_OSV_CHECKED,
    INTEGRITY_OSV_INCOMPLETE,
    INTEGRITY_OSV_NOT_PROOF,
    INTEGRITY_OSV_NO_LIST,
    INTEGRITY_OSV_MATCHES,
    INTEGRITY_OSV_MATCHED,
    INTEGRITY_OSV_MORE,
    INTEGRITY_OSV_BAD_ID,
    INTEGRITY_MAL,
    INTEGRITY_MAL_IN,
    INTEGRITY_MAL_LISTED,
    INTEGRITY_MAL_CHECK,
];

// The screen of `pezate rollback` (a manual rollback a person signs),
// in screen order, before the y/N question:
//
// | Constant | Printed as |
// |---|---|
// | [`MANUAL_ROLLBACK`] | `== Manual rollback (pezate rollback) ==` |
// | [`PROCEDURE`] | `Procedure <plan_id> for host <host_id>` |
// | [`CURRENT_STATE`] | `Current state: <state>` |
// | [`ROLLBACK_TO`] | `Snapshot to return to: <snapshot>` |
// | [`SIGN_BEFORE`] | `Sign before: <time>` (the record's `not_after`, by the executor's clock) |
// | [`STEPS`] | `Steps:`, then one line per step of the procedure being undone |
// | [`ROLLBACK_WARNINGS_HEADING`] | the whole line, then every line of [`ROLLBACK_WARNINGS`] |
// | [`PLAN_HASH`] | `plan_hash <hash>` |

/// The title of the `pezate rollback` screen.
pub const MANUAL_ROLLBACK: &str = "Manual rollback (pezate rollback)";
/// `Current state: <state>`.
pub const CURRENT_STATE: &str = "Current state";
/// `Snapshot to return to: <snapshot>`.
pub const ROLLBACK_TO: &str = "Snapshot to return to";
/// `Sign before: <time>`.
pub const SIGN_BEFORE: &str = "Sign before";
/// Above [`ROLLBACK_WARNINGS`].
pub const ROLLBACK_WARNINGS_HEADING: &str = "WARNING: read before you roll back";
/// What a manual rollback does, always shown before the question, in
/// screen order.
pub const ROLLBACK_WARNINGS: &[&str] = &[
    "The security update is undone: the system goes back to the versions from before it, including the vulnerable ones it fixed.",
    "Data written after the snapshot is lost (for example a database inside the snapshot), as are other changes made since, by hand or by updates installed automatically (for example by unattended-upgrades).",
    "The rollback is set to take effect at the next reboot, whatever causes it; pezate does not reboot the host by itself and checks the result after the boot.",
];

/// The fixed sentence for each code a manual rollback can be refused
/// with that needs the administrator to act; `pezate rollback` prints it
/// after the refusal.
pub const ROLLBACK_REFUSALS: &[(&str, &str)] = &[
    (
        "newer_plan_applied",
        "another plan was applied after this one, and pezate rolls back only the most recently applied plan by hand. Rolling back an older plan also undoes every newer one; to do that, a root user must roll back with snapper (see snapper(8)).",
    ),
    (
        "rollback_waiting_package_manager_timeout",
        "the package manager was still busy after 10 minutes; nothing was changed. Check for a running apt, dpkg or unattended-upgrades, then retry.",
    ),
];

/// What `pezate resume` prints after a refusal with `host_blocked`: the
/// executor stayed as it was (paused or not), and no plan starts until
/// each one the refusal lists is dealt with.
pub const RESUME_BLOCKED: &str = "Nothing was resumed, and no plan will start on this host until each plan listed above is dealt with. A plan awaiting a reboot is checked after the reboot. A plan needing attention needs its own signed action (pezate rollback, or for class B pezate keep); class C means the machine's state after a rollback is not known, so check it first (pezate status <plan_id>). Then run pezate resume again.";

/// The labels of the `pezate rollback` screen, in screen order.
pub const ROLLBACK_SCREEN: &[&str] = &[
    MANUAL_ROLLBACK,
    PROCEDURE,
    CURRENT_STATE,
    ROLLBACK_TO,
    SIGN_BEFORE,
    STEPS,
    ROLLBACK_WARNINGS_HEADING,
    PLAN_HASH,
];

// The screen of `pezate keep` (closing a stuck procedure as it is with
// a signature), in screen order, before the y/N question:
//
// | Constant | Printed as |
// |---|---|
// | [`KEEP_NO_RESTORE_POINT_LEAD`] | the whole line, first, only when the record's `reason` is one of [`NO_RESTORE_POINT_REASONS`] |
// | [`KEEP_LEAD`] | the whole line |
// | [`KEEP_TITLE`] | `== Keep as it is (pezate keep) ==` |
// | [`PROCEDURE`] | `Procedure <plan_id> for host <host_id>` |
// | [`CURRENT_STATE`] | `Current state: <state>` |
// | [`STOPPED_FOR`] | `Stopped for: <reason>` |
// | [`PERSON_REASON`] | `Your reason: <person_reason>` |
// | [`SIGN_BEFORE`] | `Sign before: <time>` |
// | [`FIRST_SIGNER`] | `Already signed by: <fingerprint>`, only when a first of two signatures is in |
// | [`STEPS`] | `Steps:`, then one line per step of the procedure |
// | [`PLAN_HASH`] | `plan_hash <hash>` |

/// The first line of the `pezate keep` screen, always: what keeping
/// does. Made from nothing the planner or the executor wrote.
pub const KEEP_LEAD: &str = "KEEP AS IS. pezate will not roll this procedure back and changes nothing on the host. Sign only after you have checked the host yourself: the procedure is then closed as done, kept by a person, and the next approved procedure may start.";
/// Before [`KEEP_LEAD`] when the procedure ran without a restore point.
pub const KEEP_NO_RESTORE_POINT_LEAD: &str = "NO ROLLBACK. This procedure ran without a restore point (snapshot.backend = \"none\"): pezate cannot undo it. Check by hand that the host works, and fix it, before you sign.";
/// The reasons a procedure stops for when it ran without a restore point.
pub const NO_RESTORE_POINT_REASONS: &[&str] = &[
    "apply_failed_no_restore_point",
    "health_failed_no_restore_point",
];
/// The title of the `pezate keep` screen.
pub const KEEP_TITLE: &str = "Keep as it is (pezate keep)";
/// `Stopped for: <reason>`.
pub const STOPPED_FOR: &str = "Stopped for";
/// `Your reason: <person_reason>`.
pub const PERSON_REASON: &str = "Your reason";
/// `Already signed by: <fingerprint>`.
pub const FIRST_SIGNER: &str = "Already signed by";
/// After the first of two signatures (`second_signer = "other"`).
pub const KEEP_SECOND_NEEDED: &str = "Signed (1 of 2). The procedure stays as it was until a second person signs the same keep with another key, before the time above: pezate keep {plan} --key <path> --reason {reason}";
/// After a keep that closed the procedure.
pub const KEPT: &str =
    "Kept as it is. The procedure is done, kept by a person; nothing on the host was changed.";
/// `Kept as is by a person: <time> (<person_reason>), stopped for <reason>`
/// in `pezate status`.
pub const KEPT_BY_PERSON: &str = "Kept as is by a person";
/// `Last kept as is: <time> (<plan_id>)` in `pezate status`.
pub const LAST_KEPT: &str = "Last kept as is";
/// The labels of the `pezate keep` screen, in screen order.
pub const KEEP_SCREEN: &[&str] = &[
    KEEP_NO_RESTORE_POINT_LEAD,
    KEEP_LEAD,
    KEEP_TITLE,
    PROCEDURE,
    CURRENT_STATE,
    STOPPED_FOR,
    PERSON_REASON,
    SIGN_BEFORE,
    FIRST_SIGNER,
    STEPS,
    PLAN_HASH,
];

// The executor's systemd unit in `pezate status`, asked about only when
// the executor's socket cannot be reached, each after
// `Warning: <code>: `:
//
// | Code | Printed as |
// |---|---|
// | `executor_stopped` | [`EXECUTOR_STOPPED`] ` (<result>). ` [`EXECUTOR_STOPPED_CHECK`], when the unit is `failed` |
// | `executor_not_running` | [`EXECUTOR_NOT_RUNNING`], when the unit is `inactive` |

/// The unit is `failed`, for example after its start limit
/// (`start-limit-hit`); systemd's `Result` follows in brackets.
pub const EXECUTOR_STOPPED: &str = "the executor service has stopped";
/// After [`EXECUTOR_STOPPED`] and the result.
pub const EXECUTOR_STOPPED_CHECK: &str = "Check: systemctl status pezated-exec; then systemctl reset-failed pezated-exec and systemctl start pezated-exec.";
/// The unit is `inactive`.
pub const EXECUTOR_NOT_RUNNING: &str =
    "the executor service is not running. Check: systemctl status pezated-exec";

// When the executor cannot be reached, `pezate status` prints, right
// under the preview heading and the planner's strong warnings, these
// lines, then the `Warning: executor_...` line above when there is one:
//
// | Unit (systemd, read only) | Printed |
// |---|---|
// | `loaded`, `failed`, `Result` `exit-code` or `start-limit-hit`, `ExecMainStatus` 7 | `Executor: ` [`EXECUTOR_DOWN`], `Reason: ` [`EXECUTOR_START_REFUSED`], `Fix: ` [`EXECUTOR_PREPARE_FIX`] |
// | `loaded`, `failed` or `inactive`, any other | `Executor: ` [`EXECUTOR_DOWN`], `Reason: ` [`EXECUTOR_REASON_NOT_KNOWN`], `Fix: ` [`EXECUTOR_FIX_IF_PLACEMENT`] ` ` [`EXECUTOR_PREPARE_FIX`] |
// | anything else, or not known | `Executor: ` [`EXECUTOR_NOT_REACHED`] |
//
// When the executor answered but refused the connection because one of
// its connection limits was full (the code `executor_busy`), the line is
// `Executor: ` [`EXECUTOR_BUSY`] ` (executor_busy)` instead, and the unit
// is not asked.
//
// The `pezate` command reads no journal: the executor's own code is
// only in its journal line, which these sentences point to.

/// The value of [`EXECUTOR`] when the unit is `failed` or `inactive`.
pub const EXECUTOR_DOWN: &str = "not running";
/// The value of [`EXECUTOR`] when the socket could not be connected to
/// and the unit's state does not say that it stopped.
pub const EXECUTOR_NOT_REACHED: &str = "not reached";
/// The value of [`EXECUTOR`] when the executor refused the connection
/// because a connection limit was full; its code follows in brackets.
pub const EXECUTOR_BUSY: &str = "busy";
/// `Fix: <sentence>`, under [`REASON`].
pub const FIX: &str = "Fix";
/// The reason when the unit failed with exit status 7: the start checks
/// of the state and audit log directories (or of the state) refused it.
pub const EXECUTOR_START_REFUSED: &str = "the executor refused to start (exit status 7): its state or audit log directory is not kept apart from / as pezate needs (state_inside_snapshot or state_location_unknown, the usual cause on btrfs), or its state could not be used. Its code is in its journal: journalctl -u pezated-exec.service -b";
/// The reason when the unit stopped for another cause, or when the cause
/// cannot be told.
pub const EXECUTOR_REASON_NOT_KNOWN: &str = "not known to this command, which does not read the journal. See: journalctl -u pezated-exec.service -b";
/// Before [`EXECUTOR_PREPARE_FIX`] when the reason is not known.
pub const EXECUTOR_FIX_IF_PLACEMENT: &str =
    "if the journal shows state_inside_snapshot or state_location_unknown:";
/// The fix for a start refused by the placement checks: the preparation
/// step of the getting-started guide.
pub const EXECUTOR_PREPARE_FIX: &str = "prepare the host as in \"The executor's state and audit log\" of the getting-started guide (mount /var/lib/pezate-exec and /var/log/pezate-exec through /etc/fstab), then run: sudo systemctl reset-failed pezated-exec.service; sudo systemctl start pezated-exec.service";

/// The labels and fixed sentences of the executor-down lines.
pub const EXECUTOR_DOWN_SCREEN: &[&str] = &[
    EXECUTOR,
    EXECUTOR_DOWN,
    EXECUTOR_NOT_REACHED,
    EXECUTOR_BUSY,
    REASON,
    EXECUTOR_START_REFUSED,
    EXECUTOR_REASON_NOT_KNOWN,
    FIX,
    EXECUTOR_FIX_IF_PLACEMENT,
    EXECUTOR_PREPARE_FIX,
];

// The fetcher's and the scanner's units in `pezate status`, read only
// from systemd, one line each after the collector's section. `<time>`
// is `YYYY-MM-DDTHH:MM:SSZ`; `<result>` is `success`, a failure word
// (`exit-code`, `signal`, `timeout`, ...) or `other`:
//
// | Unit | Printed as |
// |---|---|
// | `activating` or `active` | `<label>: ` [`UNIT_RUNNING_SINCE`] ` <time>` (or [`UNIT_UNKNOWN`] for the time) |
// | `Result` `start-limit-hit` | `<label>: ` [`UNIT_PREVIOUS_RUN_ENDED`] ` <time>; ` [`UNIT_NOW`] `: start-limit-hit` (or [`UNIT_NEVER_RAN`] for the first part) |
// | no exit time, `Result` `success` | `<label>: ` [`UNIT_NEVER_RAN`] |
// | no exit time, another `Result` | `<label>: ` [`UNIT_NEVER_RAN`] `; ` [`UNIT_NOW`] `: <result>` |
// | an exit time, `Result` `success`, no source due (fetcher only) | `<label>: <time> ` [`UNIT_NOTHING_DUE`] |
// | the same, and some source skipped while still failing | `<label>: <time> ` [`UNIT_BACKING_OFF`] ` (<code>)` (the code left out when not known) |
// | an exit time, `Result` `success` | `<label>: <time> success` |
// | an exit time, another `Result` | `<label>: <time> ` [`UNIT_FAILED`] ` (<result>). ` [`FETCH_FAILED_LOG`] or [`SCAN_FAILED_LOG`] |
// | not read | `<label>: ` [`UNIT_UNKNOWN`] |
//
// The labels are [`LAST_FETCH`] and [`LAST_SCAN`].

/// `Last fetch: ...`, for `pezate-fetch.service`.
pub const LAST_FETCH: &str = "Last fetch";
/// `Last scan: ...`, for `pezate-scan.service`.
pub const LAST_SCAN: &str = "Last scan";
/// The unit is starting or running now; its start time follows.
pub const UNIT_RUNNING_SINCE: &str = "running since";
/// The unit has no exit time: its main process never ran.
pub const UNIT_NEVER_RAN: &str = "never ran";
/// Before the end time of the previous run, when the current result is
/// another event (`start-limit-hit`: systemd refused the start itself).
pub const UNIT_PREVIOUS_RUN_ENDED: &str = "previous run ended";
/// Before the current result, when it is not the result of the run
/// whose time is shown.
pub const UNIT_NOW: &str = "now";
/// The unit could not be read (no `systemctl`, it failed, took too long
/// or answered in another form), or a time is not known.
pub const UNIT_UNKNOWN: &str = "unknown";
/// After the end time of a run whose `Result` is not `success`, before
/// the result word in brackets.
pub const UNIT_FAILED: &str = "failed";
/// After the end time of the fetcher's run that succeeded with no source
/// due, so it fetched nothing, in place of `success`.
pub const UNIT_NOTHING_DUE: &str = "nothing_due";
/// After the end time of the fetcher's run that succeeded with no source
/// due while some source was still failing (waiting out its backoff), in
/// place of `success`; the failure code in brackets follows.
pub const UNIT_BACKING_OFF: &str = "backing_off";
/// The sentence after a failed run of `pezate-fetch.service`: where the
/// reason is.
pub const FETCH_FAILED_LOG: &str = "Its log tells why: journalctl -u pezate-fetch.service";
/// The sentence after a failed run of `pezate-scan.service`: where the
/// reason is.
pub const SCAN_FAILED_LOG: &str = "Its log tells why: journalctl -u pezate-scan.service";

/// The labels and fixed words of the unit lines.
pub const UNIT_LINES_SCREEN: &[&str] = &[
    LAST_FETCH,
    LAST_SCAN,
    UNIT_RUNNING_SINCE,
    UNIT_NEVER_RAN,
    UNIT_PREVIOUS_RUN_ENDED,
    UNIT_NOW,
    UNIT_UNKNOWN,
    UNIT_FAILED,
    UNIT_NOTHING_DUE,
    UNIT_BACKING_OFF,
    FETCH_FAILED_LOG,
    SCAN_FAILED_LOG,
];

#[cfg(test)]
mod tests {
    /// The kernel warning says where the IDs are in the same words as
    /// the skipped-notices line, and each strong code has a sentence.
    #[test]
    fn the_kernel_warning_reuses_where_the_ids_are() {
        use super::*;
        assert!(KERNEL_NOTICES_SKIPPED.ends_with(SKIPPED_NOTICES_WHERE));
        assert!(KERNEL_NOTICES_SKIPPED.is_ascii());
        for code in COLLECTOR_STRONG_WARNINGS {
            assert!(COLLECTOR_WARNINGS.iter().any(|(c, _)| c == code), "{code}");
        }
    }

    #[test]
    fn the_not_planned_lines_are_fixed_words_and_numbers() {
        use super::*;
        assert_eq!(not_planned_line("nginx", 3), "  nginx  open CVEs: 3");
        assert_eq!(not_planned_more(7), "  and 7 more");
        assert_eq!(NOT_PLANNED, "Affected packages not in this plan");
        assert!(NOT_PLANNED_LEAD.contains("not update them"));
        assert!(NOT_PLANNED_LEAD.contains("stay vulnerable"));
        assert!(NOT_PLANNED_WHERE.contains(NOT_PLANNED_CODE));
        for t in [NOT_PLANNED_LEAD, NOT_PLANNED_WHERE] {
            assert!(t.bytes().all(|b| (0x20..0x7f).contains(&b)), "{t}");
        }
        // Computed by the planner: not among the machine facts.
        for t in [
            NOT_PLANNED,
            NOT_PLANNED_LINE,
            NOT_PLANNED_LEAD,
            NOT_PLANNED_OPEN_CVES,
            NOT_PLANNED_WHERE,
        ] {
            assert!(!MACHINE_FACTS.contains(&t), "{t}");
            assert!(ALL.contains(&t), "{t}");
        }
        assert_eq!(
            NOT_PLANNED_LINE,
            format!("{NOT_PLANNED} (computed by the planner, not checked by the host):")
        );
    }

    #[test]
    fn the_to_replaced_line_is_the_fixed_sentence() {
        use super::*;
        assert_eq!(
            TO_REPLACED,
            "pezate replaced the version the AI proposed with the newest version in this host's apt lists, which also fixes the CVEs listed for this step."
        );
        assert!(TO_REPLACED.bytes().all(|b| (0x20..0x7f).contains(&b)));
        assert!(MACHINE_FACTS.contains(&TO_REPLACED));
    }

    #[test]
    fn the_fixed_unverified_line_says_so() {
        use super::*;
        assert!(FIXED_UNVERIFIED.starts_with("fixed version not verified"));
        assert!(FIXED_UNVERIFIED.contains("Never approved automatically"));
        assert!(MACHINE_FACTS.contains(&FIXED_UNVERIFIED));
        assert_eq!(FIXED_UNVERIFIED_CODE, "fixed_unverified");
    }

    #[test]
    fn the_upstream_old_plan_line_is_fixed_words_and_the_hours() {
        use super::*;
        let l = upstream_old_plan_line(100);
        assert_eq!(
            l,
            format!(
                "Warning: osv_upstream_old: {UPSTREAM_OLD_PLAN_BEFORE} 100 {UPSTREAM_OLD_PLAN_AFTER}"
            )
        );
        assert!(l.contains("ubuntu-osv"), "{l}");
        assert!(l.bytes().all(|b| (0x20..0x7f).contains(&b)), "{l}");
        // The code is the one of the collector's warning.
        assert!(COLLECTOR_WARNINGS
            .iter()
            .any(|(c, _)| *c == UPSTREAM_OLD_PLAN_CODE));
    }

    #[test]
    fn protection_level_values_are_closed() {
        use super::*;
        for (code, value) in PROTECTION_LEVEL_VALUES {
            assert_eq!(protection_level_value(Some(code)), *value);
            assert!(value.bytes().all(|b| (0x20..0x7f).contains(&b)));
        }
        assert_eq!(
            protection_level_value(Some("PL4")),
            PROTECTION_LEVEL_NOT_REPORTED
        );
        assert_eq!(
            protection_level_value(Some("pl1")),
            PROTECTION_LEVEL_NOT_REPORTED
        );
        assert_eq!(protection_level_value(None), PROTECTION_LEVEL_NOT_REPORTED);
        assert_eq!(protection_level_applies(Some("PL0")), Some(true));
        assert_eq!(protection_level_applies(Some("PL1")), Some(true));
        for c in ["PL2", "PL3", "not_declared", "invalid"] {
            assert_eq!(protection_level_applies(Some(c)), Some(false), "{c}");
        }
        assert_eq!(protection_level_applies(Some("x")), None);
        assert_eq!(protection_level_applies(None), None);
        assert!(PROTECTION_LEVEL_NOT_PREVIEW_HINT.contains("changes are not applied on this host"));
        assert_eq!(
            PROTECTION_LEVEL_NOT_APPLIED,
            "This host is not declared Protect-0 or Protect-1 (it is declared Protect-2 or higher, not declared, or invalid); pezate does not apply changes here"
        );
    }

    use super::*;

    #[test]
    fn rollback_screen_is_fixed_ascii() {
        for (i, h) in ROLLBACK_SCREEN.iter().enumerate() {
            assert!(!ROLLBACK_SCREEN[..i].contains(h), "duplicate {h}");
            assert!(h.bytes().all(|b| (0x20..0x7f).contains(&b)), "{h}");
            assert_eq!(h.trim(), *h);
        }
        assert_eq!(ROLLBACK_WARNINGS.len(), 3);
        for l in ROLLBACK_WARNINGS {
            assert!(l.bytes().all(|b| (0x20..0x7f).contains(&b)), "{l}");
            assert_eq!(l.trim(), *l);
        }
        // The three facts a person must read before rolling back.
        assert!(ROLLBACK_WARNINGS[0].contains("security update is undone"));
        assert!(ROLLBACK_WARNINGS[1].contains("after the snapshot is lost"));
        assert!(ROLLBACK_WARNINGS[2].contains("next reboot"));
        for (i, (code, text)) in ROLLBACK_REFUSALS.iter().enumerate() {
            assert!(!ROLLBACK_REFUSALS[..i].iter().any(|(c, _)| c == code));
            assert!(text.bytes().all(|b| (0x20..0x7f).contains(&b)), "{text}");
            assert_eq!(text.trim(), *text);
        }
        let newer = ROLLBACK_REFUSALS
            .iter()
            .find(|(c, _)| *c == "newer_plan_applied")
            .map_or("", |(_, t)| *t);
        assert!(newer.contains("also undoes every newer one"));
        assert!(newer.contains("root user"));
        assert!(newer.contains("snapper"));
        let busy = ROLLBACK_REFUSALS
            .iter()
            .find(|(c, _)| *c == "rollback_waiting_package_manager_timeout")
            .map_or("", |(_, t)| *t);
        assert!(busy.contains("nothing was changed"));
        assert!(busy.contains("then retry"));
        assert!(RESUME_BLOCKED.bytes().all(|b| (0x20..0x7f).contains(&b)));
        assert!(RESUME_BLOCKED.contains("Nothing was resumed"));
    }

    #[test]
    fn boot_watch_sentences() {
        let find = |code: &str| {
            STATUS_WARNINGS
                .iter()
                .find(|(c, _)| *c == code)
                .map(|(_, t)| *t)
        };
        assert_eq!(
            find("boot_changed_while_awaiting_reboot"),
            Some(BOOT_CHANGED_WHILE_AWAITING_REBOOT_HINT)
        );
        assert_eq!(
            find("boot_watch_unavailable"),
            Some(BOOT_WATCH_UNAVAILABLE_HINT)
        );
        assert_eq!(find("boot_watch_partial"), Some(BOOT_WATCH_PARTIAL_HINT));
        assert!(BOOT_WATCH_PARTIAL_HINT.starts_with("part of /boot could not be looked at"));
        assert!(BOOT_WATCH_PARTIAL_HINT.contains("a change under it would not be seen"));
        assert!(BOOT_WATCH_PARTIAL_HINT
            .contains("only the parts of /boot that could be looked at did not change"));
        assert!(!BOOT_WATCH_PARTIAL_HINT.contains("/boot did not change"));
        assert!(BOOT_CHANGED_WHILE_AWAITING_REBOOT_HINT.contains("only /boot is watched"));
        assert!(BOOT_CHANGED_WHILE_AWAITING_REBOOT_HINT.ends_with(
            "and decide by hand as root whether to keep or undo the switch before you reboot."
        ));
        assert!(!BOOT_CHANGED_WHILE_AWAITING_REBOOT_HINT.contains("roll back by hand"));
        for t in [
            BOOT_CHANGED_WHILE_AWAITING_REBOOT_HINT,
            BOOT_WATCH_UNAVAILABLE_HINT,
            BOOT_WATCH_PARTIAL_HINT,
        ] {
            assert!(t.bytes().all(|b| (0x20..0x7f).contains(&b)), "{t}");
        }
    }

    #[test]
    fn pause_and_reject_lines() {
        assert_eq!(
            paused_since_line("2026-11-21T04:00:00Z", "alice"),
            "Paused since 2026-11-21T04:00:00Z by alice"
        );
        assert_eq!(
            paused_since_line("2026-11-21T04:00:00Z", PAUSED_BY_EXECUTOR),
            "Paused since 2026-11-21T04:00:00Z by the executor"
        );
        assert_eq!(
            approved_rejected_line("pp-1", "1000", "2026-11-21T04:00:00Z"),
            "Approved plan pp-1 was rejected by 1000 at 2026-11-21T04:00:00Z"
        );
        let t = STATUS_WARNINGS
            .iter()
            .find(|(c, _)| *c == "second_check_paused")
            .map(|(_, t)| *t);
        assert_eq!(t, Some(SECOND_CHECK_PAUSED_HINT));
        // It no longer says the check is held.
        assert!(!SECOND_CHECK_PAUSED_HINT.contains("held"));
        assert!(SECOND_CHECK_PAUSED_HINT.contains("still runs when due"));
        assert!(SECOND_CHECK_PAUSED_HINT.contains("rolled back by itself"));
        for l in [
            SECOND_CHECK_PAUSED_HINT,
            PAUSED_SINCE,
            PAUSED_BY_EXECUTOR,
            APPROVED_PLAN_REJECTED,
            WAS_REJECTED_BY,
            USER_UNKNOWN,
        ] {
            assert!(l.bytes().all(|b| (0x20..0x7f).contains(&b)), "{l}");
        }
    }

    #[test]
    fn running_kernel_older_sentence() {
        let t = STATUS_WARNINGS
            .iter()
            .find(|(c, _)| *c == "running_kernel_older")
            .map(|(_, t)| *t);
        assert_eq!(t, Some(RUNNING_KERNEL_OLDER_HINT));
        assert_eq!(
            RUNNING_KERNEL_OLDER_HINT,
            "The running kernel is older than the newest installed kernel; kernel fixes take effect only after a reboot into it."
        );
        // It names the remedy and promises nothing: no word that the host
        // is or will be fixed, safe or protected.
        let lower = RUNNING_KERNEL_OLDER_HINT.to_ascii_lowercase();
        for word in [
            "guarantee",
            "always",
            "ensure",
            "safe",
            "secure",
            "protect",
            "fixed",
            "patched",
            "will be",
            "ready",
            "available",
            " ok",
        ] {
            assert!(!lower.contains(word), "{word}");
        }
    }

    /// Gate 1 never tells a person to roll back by hand, and every
    /// general pointer names the supported boot configurations.
    #[test]
    #[allow(clippy::unwrap_used)]
    fn gate_one_never_says_roll_back_by_hand() {
        assert_eq!(
            BOOT_CONFIG_NOT_SUPPORTED,
            "pezate does not apply plans on this host: its boot configuration is not one where pezate's rollback is known to take effect; see the documentation for supported boot configurations."
        );
        let mut texts: Vec<String> = [
            ROLLBACK_NOT_ELIGIBLE_END,
            ROLLBACK_NOT_ELIGIBLE_END_ROLLED_BACK,
            HOST_ROLLED_BACK_HINT,
            ROLLED_BACK_REFUSAL,
            ROLLED_BACK_FIX,
        ]
        .iter()
        .map(|t| t.to_string())
        .collect();
        for (code, details) in [
            ("rollback_ineffective_subvol_pinned", PINNED),
            ("rollback_boot_config_unknown", UNKNOWN),
        ] {
            for d in details {
                texts.push(rollback_not_eligible(code, d));
                texts.push(boot_refusal(code, Some(d), None, None).unwrap());
            }
        }
        for (code, _) in SUBMIT_REFUSALS {
            texts.extend(submit_refusal(code, true, false));
            texts.extend(submit_refusal(code, true, true));
            if !matches!(*code, "protection_level_not_preview" | "has_selinux_label") {
                texts.push(boot_refusal(code, Some("d"), Some("kernel"), Some("p")).unwrap());
            }
        }
        for t in &texts {
            let lower = t.to_lowercase();
            for bad in [
                "rolling back by hand",
                "roll back by hand",
                "roll it back by hand",
            ] {
                assert!(!lower.contains(bad), "{t}");
            }
            assert!(!lower.contains("rolling back by"), "{t}");
        }
        // The general sentence everywhere but the rolled-back host's.
        for d in PINNED
            .iter()
            .chain(UNKNOWN)
            .filter(|d| **d != "next_update_pins")
        {
            let r = rollback_not_eligible("rollback_boot_config_unknown", d);
            assert!(r.ends_with(BOOT_CONFIG_NOT_SUPPORTED), "{r}");
        }
        assert!(texts
            .iter()
            .filter(|t| t.contains("see the documentation for")
                && !t.contains("a rolled-back host")
                && !t.contains("Swap files"))
            .all(|t| t.contains("see the documentation for supported boot configurations.")));
    }

    /// Details gate 1 gives, as `pezate_exec::boot` lists them (spelled
    /// out here: this crate depends on nothing).
    const PINNED: &[&str] = &[
        "cmdline",
        "fstab",
        "grubenv",
        "default_grub",
        "initramfs",
        "grub_d",
        "next_update_pins",
    ];
    const UNKNOWN: &[&str] = &["bios", "not_checked", "force_partuuid", "swapfile_in_root"];

    #[test]
    #[allow(clippy::unwrap_used)]
    fn submit_refusals_are_fixed_lines() {
        // A host not declared PL0 or PL1: the sentence `show` and
        // `approve` print, never the declared value.
        assert_eq!(
            submit_refusal("protection_level_not_preview", true, false),
            vec![
                "pezate will not apply this plan (protection_level_not_preview).".to_string(),
                PROTECTION_LEVEL_NOT_APPLIED.to_string(),
            ]
        );
        assert_eq!(
            submit_refusal("protection_level_not_preview", false, true),
            submit_refusal("protection_level_not_preview", true, false)
        );
        assert_eq!(
            submit_refusal("rollback_ineffective_subvol_pinned", true, false),
            vec![
                "pezate will not apply this plan (rollback_ineffective_subvol_pinned).".to_string(),
                BOOT_CONFIG_NOT_SUPPORTED.to_string(),
            ]
        );
        assert_eq!(
            submit_refusal("rollback_boot_config_unknown", true, false),
            vec![
                "pezate will not apply this plan (rollback_boot_config_unknown).".to_string(),
                BOOT_CONFIG_NOT_SUPPORTED.to_string(),
            ]
        );
        assert_eq!(
            submit_refusal("boot_outside_snapshot", true, false),
            vec![
                format!("{BOOT_OUTSIDE_REFUSAL} (boot_outside_snapshot)."),
                BOOT_OUTSIDE_FIX.to_string(),
            ]
        );
        assert_eq!(
            submit_refusal("new_package_on_boot_eligible_host", true, false),
            vec![format!(
                "{NEW_PACKAGE_REFUSAL} (new_package_on_boot_eligible_host)."
            )]
        );
        // A plan stored as a hand-off for a new package: a note with the
        // code, said as handed off; none for other reasons.
        assert_eq!(
            hand_off_notes(
                &["outside_restore_scope", "new_package_unverified"],
                &["boot_outside_snapshot", "new_package_on_boot_eligible_host"]
            ),
            vec![format!(
                "{NEW_PACKAGE_HANDED_OFF} (new_package_on_boot_eligible_host)."
            )]
        );
        // The same line, word for word, as before the causes were given.
        assert_eq!(
            hand_off_notes(
                &["new_package_unverified"],
                &["new_package_on_boot_eligible_host"]
            ),
            vec!["pezate did not apply this plan and handed it off for you to run (Depth-B): it installs a package that is not installed yet, whose contents pezate cannot check before it is installed; write it out with pezate hand-off to see the packages (new_package_on_boot_eligible_host).".to_string()]
        );
        // A host with the diff backup: its own cause, not gate 1's.
        assert_eq!(
            hand_off_notes(
                &["outside_restore_scope", "new_package_unverified"],
                &["diff_added_removed", "new_package_on_diff_backup_host"]
            ),
            vec![format!(
                "{NEW_PACKAGE_HANDED_OFF} (new_package_on_diff_backup_host)."
            )]
        );
        // Both causes: both named, in a fixed order.
        assert_eq!(
            hand_off_notes(
                &["new_package_unverified"],
                &[
                    "new_package_on_diff_backup_host",
                    "new_package_on_boot_eligible_host"
                ]
            ),
            vec![format!(
                "{NEW_PACKAGE_HANDED_OFF} (new_package_on_boot_eligible_host, new_package_on_diff_backup_host)."
            )]
        );
        // No cause given: gate 1's code, as before.
        assert_eq!(
            hand_off_notes(&["new_package_unverified"], &[]),
            vec![format!(
                "{NEW_PACKAGE_HANDED_OFF} (new_package_on_boot_eligible_host)."
            )]
        );
        assert!(!NEW_PACKAGE_HANDED_OFF.contains("will not apply"));
        assert!(hand_off_notes(&["outside_restore_scope"], &["diff_added_removed"]).is_empty());
        // A hand-off whose file or folder has an SELinux label.
        assert_eq!(
            submit_refusal("has_selinux_label", false, true),
            vec!["pezate will not hand off this plan: a file it writes, or the folder it is in, has an SELinux label, so this version cannot hand it off (has_selinux_label).".to_string()]
        );
        // The code check decides alone; the table does not need it.
        assert_eq!(
            submit_refusal("rollback_boot_config_unknown", false, false),
            submit_refusal("rollback_boot_config_unknown", true, false)
        );
        // The rolled-back host: the same two lines as `boot_refusal` gives
        // for `next_update_pins`, and only for the pinned code.
        assert_eq!(
            submit_refusal("rollback_ineffective_subvol_pinned", true, true).join("\n"),
            boot_refusal(
                "rollback_ineffective_subvol_pinned",
                Some("next_update_pins"),
                None,
                None
            )
            .unwrap()
        );
        assert_eq!(
            submit_refusal("rollback_ineffective_subvol_pinned", true, true),
            vec![
                format!(
                    "{ROLLED_BACK_REFUSAL} (rollback_ineffective_subvol_pinned: next_update_pins)."
                ),
                ROLLED_BACK_FIX.to_string(),
            ]
        );
        for code in [
            "rollback_boot_config_unknown",
            "boot_outside_snapshot",
            "config_stale",
        ] {
            assert_eq!(
                submit_refusal(code, true, true),
                submit_refusal(code, true, false),
                "{code}"
            );
        }
        assert_eq!(
            submit_refusal("config_stale", true, false),
            vec!["unknown refusal: config_stale".to_string()]
        );
        assert_eq!(
            submit_refusal("bad\ncode\u{1b}[31m", false, false),
            vec!["unknown refusal: (code not shown)".to_string()]
        );
        for (_, lines) in SUBMIT_REFUSALS {
            for l in *lines {
                assert!(l.bytes().all(|b| (0x20..0x7f).contains(&b)), "{l}");
            }
        }
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn boot_sentences() {
        // Never a promise.
        let all = [
            NOT_ROLLED_BACK_LINES[2],
            REBOOT_WARNING,
            ROLLBACK_WARNINGS[2],
            NEXT_BOOT_CHECKED,
            BOOT_NOT_ROLLED_BACK,
            ROLLBACK_ELIGIBLE,
            ROLLBACK_NOT_ELIGIBLE,
            ROLLBACK_NOT_ELIGIBLE_END,
            ROLLBACK_NOT_ELIGIBLE_END_ROLLED_BACK,
            HOST_ROLLED_BACK_HINT,
            ROLLED_BACK_REFUSAL,
            ROLLED_BACK_FIX,
            BOOT_CONFIG_NOT_SUPPORTED,
            BOOT_CONFIG_REFUSAL,
            BOOT_OUTSIDE_REFUSAL,
            BOOT_OUTSIDE_FIX,
            NEW_PACKAGE_REFUSAL,
            NEW_PACKAGE_HANDED_OFF,
            ROLLBACK_NOT_CHECKED,
            KERNEL_MISMATCH,
            PROTECTED_STOP_REFUSED,
            BOOT_AFTER_UNREAD,
            SWAP_FIX,
            SWAP_MOUNT_FIX,
            STATUS_WARNINGS[1].1,
            STATUS_WARNINGS[2].1,
            RUNNING_KERNEL_OLDER_HINT,
        ];
        assert_eq!(STATUS_WARNINGS[1].0, "state_inside_snapshot");
        assert_eq!(STATUS_WARNINGS[2].0, "state_location_unknown");
        // For a host written by hand: the way to the diff backup, said
        // only for a `/` that is not btrfs with snapper and a host
        // declared Protect-0, after the sentence of every cause.
        assert!(STATUS_WARNINGS[2].1.ends_with(
            "See the getting-started guide. If / on this host is not btrfs with snapper and \
             the host is declared Protect-0, writing snapshot.backend = \"diff-backup\" in \
             /etc/pezate/pezate.toml selects the diff backup method (experimental)."
        ));
        for t in all {
            assert!(t.bytes().all(|b| (0x20..0x7f).contains(&b)), "{t}");
            assert_eq!(t.trim(), t);
            for word in [
                "guarantee",
                "always",
                "tamper-proof",
                "ready",
                "available",
                " OK",
            ] {
                assert!(!t.contains(word), "{word} in {t}");
            }
        }
        for t in [
            NOT_ROLLED_BACK_LINES[2],
            REBOOT_WARNING,
            NEXT_BOOT_CHECKED,
            ROLLBACK_ELIGIBLE,
        ] {
            assert!(t.contains("after the boot"), "{t}");
        }
        assert!(ROLLBACK_WARNINGS[2].contains("after the boot"));
        assert_eq!(
            format!("{ROLLBACK_LINE}: {ROLLBACK_ELIGIBLE}"),
            "Rollback: eligible (default-subvolume switch; /boot is not rolled back here, so pezate does not apply kernel or boot updates; checked after the boot)"
        );
        assert_eq!(
            rollback_not_eligible("rollback_ineffective_subvol_pinned", "next_update_pins"),
            "not eligible on this host (rollback_ineffective_subvol_pinned: next_update_pins). After a rollback this version of pezate does not apply plans on this host: a person must bring the system back to its normal layout (/ on the top-level subvolume), or reinstall it, before pezate can apply plans again; see the documentation for a rolled-back host."
        );
        // Other details keep the general end.
        assert_eq!(
            rollback_not_eligible("rollback_ineffective_subvol_pinned", "cmdline"),
            "not eligible on this host (rollback_ineffective_subvol_pinned: cmdline). pezate does not apply plans on this host: its boot configuration is not one where pezate's rollback is known to take effect; see the documentation for supported boot configurations."
        );
        // A form A host after a rollback, `/` not at the top level.
        assert_eq!(
            boot_refusal(
                "rollback_ineffective_subvol_pinned",
                Some("next_update_pins"),
                None,
                None
            )
            .unwrap(),
            "pezate will not apply this plan: / on this host is not the top-level subvolume (usually because the host was rolled back and now runs from a snapshot); pezate has not yet checked that a rollback takes effect in that layout (rollback_ineffective_subvol_pinned: next_update_pins).\nAfter a rollback this version of pezate does not apply plans on this host: a person must bring the system back to its normal layout (/ on the top-level subvolume), or reinstall it, before pezate can apply plans again; see the documentation for a rolled-back host."
        );
        assert_eq!(
            HOST_ROLLED_BACK_HINT,
            "/ on this host is not the top-level subvolume (usually because the host was rolled back and now runs from a snapshot); pezate has not yet checked that a rollback takes effect in that layout. After a rollback this version of pezate does not apply plans on this host: a person must bring the system back to its normal layout (/ on the top-level subvolume), or reinstall it, before pezate can apply plans again; see the documentation for a rolled-back host."
        );
        assert!(STATUS_WARNINGS.contains(&("host_rolled_back_not_applying", HOST_ROLLED_BACK_HINT)));
        // One fixed sentence for a person, in the warning, the refusal and
        // the `Rollback:` line alike.
        assert!(HOST_ROLLED_BACK_HINT.ends_with(&format!(" {ROLLED_BACK_FIX}")));
        assert_eq!(ROLLBACK_NOT_ELIGIBLE_END_ROLLED_BACK, ROLLED_BACK_FIX);
        for t in [HOST_ROLLED_BACK_HINT, ROLLED_BACK_FIX] {
            assert!(t.contains("this version of pezate does not apply plans on this host"));
            assert!(t.contains("bring the system back to its normal layout"));
            assert!(t.contains("or reinstall it"));
        }
        assert!(
            rollback_not_eligible("rollback_ineffective_subvol_pinned", "next_update_pins")
                .ends_with(ROLLED_BACK_FIX)
        );
        // The other pinned details keep the general sentence.
        assert!(boot_refusal(
            "rollback_ineffective_subvol_pinned",
            Some("cmdline"),
            None,
            None
        )
        .unwrap()
        .starts_with(
            "pezate will not apply this plan (rollback_ineffective_subvol_pinned: cmdline).\n"
        ));
        assert_eq!(
            boot_refusal("rollback_boot_config_unknown", Some("bios"), None, None).unwrap(),
            "pezate will not apply this plan (rollback_boot_config_unknown: bios).\npezate does not apply plans on this host: its boot configuration is not one where pezate's rollback is known to take effect; see the documentation for supported boot configurations."
        );
        assert_eq!(
            boot_refusal(
                "boot_outside_snapshot",
                Some("top_level_boot"),
                Some("kernel"),
                Some("linux-image-generic")
            )
            .unwrap(),
            "pezate will not apply this plan: it changes the kernel, the boot loader, the firmware or the initramfs, and on this host a rollback would not restore them (boot_outside_snapshot: kernel, linux-image-generic). Apply this update by hand at a time you choose."
        );
        assert!(boot_refusal(
            "boot_outside_snapshot",
            Some("files_unknown"),
            None,
            Some("libfoo1")
        )
        .unwrap()
        .contains("(boot_outside_snapshot: files_unknown, libfoo1)"));
        assert!(boot_refusal(
            "new_package_on_boot_eligible_host",
            None,
            None,
            Some("libnew1")
        )
        .unwrap()
        .contains(
            "only upgrades installed packages (new_package_on_boot_eligible_host: libnew1)."
        ));
        assert_eq!(
            boot_refusal("rollback_boot_config_unknown", Some("swapfile_in_root"), None, None)
                .unwrap(),
            "pezate will not apply this plan: an active swap file in the same subvolume as / prevents the snapshot taken before the first step (rollback_boot_config_unknown: swapfile_in_root).\nMove the swap file to its own subvolume (for example /swap); see \"Swap files\" in the getting-started guide."
        );
        assert_eq!(
            boot_refusal("rollback_boot_config_unknown", Some("force_partuuid"), None, None)
                .unwrap(),
            "pezate will not apply this plan: this host's boot configuration boots by PARTUUID (GRUB_FORCE_PARTUUID), and pezate's rollback has not been checked with that boot path (rollback_boot_config_unknown: force_partuuid).\nRemove every GRUB_FORCE_PARTUUID line, commented ones included, from /etc/default/grub and /etc/default/grub.d (for example 40-force-partuuid.cfg), run update-grub, then reboot."
        );
        assert_eq!(
            boot_refusal(
                "rollback_boot_config_unknown",
                Some("force_partuuid"),
                None,
                None
            )
            .unwrap()
            .lines()
            .nth(1),
            Some(FORCE_PARTUUID_FIX)
        );
        for d in ["swaps_unreadable", "swap_unchecked"] {
            let t = boot_refusal("rollback_boot_config_unknown", Some(d), None, None).unwrap();
            assert!(
                t.contains("could not check whether an active swap file"),
                "{t}"
            );
            assert!(
                t.contains(&format!("(rollback_boot_config_unknown: {d}).\n")),
                "{t}"
            );
            assert_eq!(t.lines().nth(1), Some(SWAP_FIX), "{t}");
        }
        for d in SWAP_MOUNT_DETAILS {
            let t = boot_refusal("rollback_boot_config_unknown", Some(d), None, None).unwrap();
            assert!(t.contains("/etc/fstab mounts apart from /"), "{t}");
            assert!(
                t.contains(&format!("(rollback_boot_config_unknown: {d}).\n")),
                "{t}"
            );
            assert_eq!(t.lines().nth(1), Some(SWAP_MOUNT_FIX), "{t}");
            assert!(SWAP_MOUNT_FIX.contains("\"Swap files\" in the getting-started guide"));
        }
        for code in ["state_inside_snapshot", "state_location_unknown"] {
            let t = STATUS_WARNINGS.iter().find(|(c, _)| *c == code).unwrap().1;
            assert!(
                t.contains("/etc/fstab") && t.contains("getting-started guide"),
                "{t}"
            );
        }
        assert_eq!(boot_refusal("expired", None, None, None), None);
        // The approval screen does not yet say that gate 3 stops for a
        // person when /boot changed (see `BOOT_NOT_ROLLED_BACK`).
        for t in [BOOT_NOT_ROLLED_BACK, ROLLBACK, NEXT_BOOT_CHECKED] {
            assert!(!t.contains("asks a person"), "{t}");
            assert!(!t.contains("will not roll it back"), "{t}");
        }
        assert!(BOOT_NOT_ROLLED_BACK.contains("a rollback does not undo that change"));
        // A rollback starts; it is not said to succeed.
        assert!(!ROLLBACK.contains("rolls back to"));
        assert!(KERNEL_MISMATCH.contains("{plan}") && KERNEL_MISMATCH.contains("{release}"));
        assert_eq!(BOOT_AFTER_UNREAD.matches("{code}").count(), 1);
        assert_eq!(
            boot_after_unread("boot_inventory_unreadable"),
            "Boot after steps: /boot could not be read at the end of the steps (boot_inventory_unreadable); whether the steps changed /boot is not known. The rollback helper still compares /boot itself before any switch."
        );
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn gate_3_sentences() {
        const BOOT_CHANGED_SINCE_SNAPSHOT: &str = "boot_changed_since_snapshot";
        const BOOT_COMPARE_FAILED: &str = "boot_compare_failed";
        let codes: Vec<&str> = ROLLBACK_NOT_STARTED.iter().map(|(c, _)| *c).collect();
        assert_eq!(codes, [BOOT_CHANGED_SINCE_SNAPSHOT, BOOT_COMPARE_FAILED]);
        for (_, t) in ROLLBACK_NOT_STARTED {
            assert!(t.bytes().all(|b| (0x20..0x7f).contains(&b)), "{t}");
            assert!(
                t.starts_with("Rollback not started for plan {plan}: "),
                "{t}"
            );
            assert!(
                t.contains("({detail})") && t.contains("changed nothing."),
                "{t}"
            );
            for word in ["guaranteed", "always", "ready", "available", "OK"] {
                assert!(!t.contains(word), "{word}: {t}");
            }
        }
        assert_eq!(
            rollback_not_started(BOOT_CHANGED_SINCE_SNAPSHOT, "pp-1", Some("kernel")).unwrap(),
            "Rollback not started for plan pp-1: /boot has changed since the snapshot (kernel), and a rollback on this host does not restore /boot. Rolling back now could start the old system with the new boot files, so pezate changed nothing. See \"Rollback\" in the README."
        );
        assert_eq!(
            rollback_not_started(BOOT_COMPARE_FAILED, "pp-1", Some("nested_mount")).unwrap(),
            "Rollback not started for plan pp-1: pezate could not compare /boot with the snapshot (nested_mount), so it changed nothing. See \"Rollback\" in the README."
        );
        // A detail that is not a plain code is not shown.
        let t = rollback_not_started(BOOT_CHANGED_SINCE_SNAPSHOT, "pp-1", None).unwrap();
        assert!(t.contains("(unknown)"), "{t}");
        let t = rollback_not_started(BOOT_CHANGED_SINCE_SNAPSHOT, "pp-1", Some("x\nevil")).unwrap();
        assert!(t.contains("(unknown)") && !t.contains("evil"), "{t}");
        assert_eq!(rollback_not_started("not_latest", "pp-1", None), None);
    }

    #[test]
    fn unchecked_places_say_why_and_which_side() {
        // A place on a file system that may keep its data in the root is
        // put on the outside side, saying it was not checked.
        assert_eq!(
            OUTSIDE_UNCHECKED,
            "Not checked; may be outside the snapshot and not rolled back"
        );
        assert!(OUTSIDE_UNCHECKED.starts_with("Not checked"));
        assert!(!OUTSIDE_UNCHECKED.contains("sandbox"));
        assert!(OUTSIDE_UNCHECKED.contains("may be outside the snapshot and not rolled back"));
        assert!(!OUTSIDE_UNCHECKED.starts_with(OUTSIDE_SNAPSHOT));
        assert!(MACHINE_FACTS.contains(&OUTSIDE_UNCHECKED));
    }

    #[test]
    fn places_the_sandbox_hides_say_so_and_count_as_outside() {
        assert_eq!(
            OUTSIDE_SANDBOX_HIDDEN,
            "Cannot be checked because of the sandbox; a rollback may restore these too, so assume changes made there after the snapshot are lost"
        );
        assert!(OUTSIDE_SANDBOX_HIDDEN.contains("sandbox"));
        assert!(OUTSIDE_SANDBOX_HIDDEN.contains("a rollback may restore these too"));
        assert!(OUTSIDE_SANDBOX_HIDDEN
            .contains("assume changes made there after the snapshot are lost"));
        assert!(!OUTSIDE_SANDBOX_HIDDEN.contains("likely"));
        assert!(!OUTSIDE_SANDBOX_HIDDEN.contains("may or may not"));
        assert!(!OUTSIDE_SANDBOX_HIDDEN.starts_with(OUTSIDE_SNAPSHOT));
        assert!(!OUTSIDE_SANDBOX_HIDDEN.starts_with(OUTSIDE_UNCHECKED));
        assert!(!OUTSIDE_UNCHECKED.starts_with(OUTSIDE_SANDBOX_HIDDEN));
        assert!(ALL.contains(&OUTSIDE_SANDBOX_HIDDEN));
        assert!(MACHINE_FACTS.contains(&OUTSIDE_SANDBOX_HIDDEN));
    }

    #[test]
    fn the_file_step_notice_is_pinned_word_for_word() {
        assert_eq!(
            FILE_STEP_NOTICE,
            "This step writes, as root, content that the planner wrote from the AI model's answer. If a program reads this file as code or as settings that can run code, that content can run. Read the change before you sign."
        );
        assert!(ALL.contains(&FILE_STEP_NOTICE));
        // Said by pezate about AI text; not a machine fact about the host.
        assert!(!MACHINE_FACTS.contains(&FILE_STEP_NOTICE));
    }

    #[test]
    fn the_hand_off_file_step_notice_is_pinned_word_for_word() {
        assert_eq!(
            HAND_OFF_FILE_STEP_NOTICE,
            "This content was written by the planner from the AI model's answer. If a program reads this file as code or as settings that can run code, that content can run. Read it before you write it as root."
        );
        assert!(ALL.contains(&HAND_OFF_FILE_STEP_NOTICE));
        assert!(!MACHINE_FACTS.contains(&HAND_OFF_FILE_STEP_NOTICE));
        assert_ne!(HAND_OFF_FILE_STEP_NOTICE, FILE_STEP_NOTICE);
        // A step file prints it in double quotes: nothing bash expands
        // or ends there (bash(1), QUOTING), and no newline.
        assert!(!HAND_OFF_FILE_STEP_NOTICE
            .chars()
            .any(|c| matches!(c, '$' | '`' | '\\' | '"' | '!' | '\n')));
    }

    #[test]
    fn all_unique_printable_ascii() {
        for (i, h) in ALL.iter().enumerate() {
            assert!(!ALL[..i].contains(h), "duplicate heading {h}");
            assert!(!h.is_empty());
            assert!(h.bytes().all(|b| (0x20..0x7f).contains(&b)), "{h}");
            assert_eq!(h.trim(), *h);
        }
        for h in MACHINE_FACTS {
            assert!(ALL.contains(h));
        }
        for h in PACKAGE_FACTS {
            assert!(MACHINE_FACTS.contains(h), "{h}");
        }
        for h in [PLANNER_CLAIMS, CVES_CLAIMED, AI_EXPLANATION] {
            assert!(!MACHINE_FACTS.contains(&h), "{h}");
        }
        for (i, (code, text)) in STATUS_WARNINGS.iter().enumerate() {
            assert!(!STATUS_WARNINGS[..i].iter().any(|(c, _)| c == code));
            assert!(text.bytes().all(|b| (0x20..0x7f).contains(&b)), "{text}");
            assert_eq!(text.trim(), *text);
        }
        // The polkit codes tell the administrator the one command to run.
        for code in ["polkit_rules_not_applied", "polkit_rules_outdated"] {
            assert!(
                STATUS_WARNINGS
                    .iter()
                    .any(|(c, t)| *c == code && t.contains("Run: sudo pezate-config-apply")),
                "{code}"
            );
        }
        for (i, h) in TRIAL_SCREEN.iter().enumerate() {
            assert!(!TRIAL_SCREEN[..i].contains(h), "duplicate {h}");
            assert!(!h.is_empty());
            assert!(h.bytes().all(|b| (0x20..0x7f).contains(&b)), "{h}");
            assert_eq!(h.trim(), *h);
            assert!(!ALL.contains(h) && !STATUS.contains(h), "{h}");
        }
        for (i, h) in INTEGRITY_SCREEN.iter().enumerate() {
            assert!(!INTEGRITY_SCREEN[..i].contains(h), "duplicate {h}");
            assert!(h.bytes().all(|b| (0x20..0x7f).contains(&b)), "{h}");
            assert_eq!(h.trim(), *h);
            assert!(!ALL.contains(h) && !STATUS.contains(h), "{h}");
        }
        assert!(PACKAGE_CHECK_HINT.contains("hint, not proof"));
        for l in NOT_ROLLED_BACK_LINES {
            assert!(!l.is_empty());
            assert!(l.bytes().all(|b| (0x20..0x7f).contains(&b)), "{l}");
            assert_eq!(l.trim(), *l);
        }
        for (i, h) in STATUS.iter().enumerate() {
            assert!(!STATUS[..i].contains(h), "duplicate status label {h}");
            assert!(h.bytes().all(|b| (0x20..0x7f).contains(&b)), "{h}");
            assert_eq!(h.trim(), *h);
            // Shared with the approval screen only where the meaning is
            // the same.
            if ALL.contains(h) {
                assert!([PROCEDURE, PLAN_HASH].contains(h), "{h}");
            }
        }
    }

    #[test]
    fn runner_host_id_warnings_tell_absent_from_there_but_unusable() {
        assert!(STATUS_WARNINGS.contains(&("runner_host_id_missing", RUNNER_HOST_ID_MISSING_HINT)));
        assert!(
            STATUS_WARNINGS.contains(&("runner_host_id_untrusted", RUNNER_HOST_ID_UNTRUSTED_HINT))
        );
        // Each kind of file that is there but not usable is named.
        for kind in [
            "is there but not as the package left it",
            "a link",
            "not a regular file",
            "not readable",
            "a path part that is not a directory",
            "another owner than root",
            "writable by others",
            "not a host id",
        ] {
            assert!(RUNNER_HOST_ID_UNTRUSTED_HINT.contains(kind), "{kind}");
        }
        for t in [RUNNER_HOST_ID_MISSING_HINT, RUNNER_HOST_ID_UNTRUSTED_HINT] {
            assert!(t.is_ascii());
            assert!(t.contains("dpkg-reconfigure pezate"));
        }
    }

    /// The sentences about a replaced procedure, word for word.
    #[test]
    fn the_superseded_sentences_are_fixed() {
        use super::*;
        assert_eq!(
            supersedes_line("pp-1"),
            "This procedure replaces pp-1, which was not approved. It may differ from what you reviewed before; read all of it."
        );
        assert_eq!(
            package_in_reviewed_plan("pp-1"),
            "A newer procedure for the same packages is held back while pp-1 is being reviewed. Approve or reject pp-1, or wait: the hold ends at most one hour after pp-1 was shown."
        );
        assert_eq!(
            STATUS_WARNINGS
                .iter()
                .find(|(c, _)| *c == "too_many_superseded")
                .map(|(_, t)| *t),
            Some("Procedures for the same packages were replaced too often (8 in 24 hours); pezate keeps the older one. Check the planner in pezate status.")
        );
        // The sentence with an id in it is not in the table of sentences
        // printed as they are.
        assert!(STATUS_WARNINGS
            .iter()
            .all(|(c, _)| *c != "package_in_reviewed_plan"));
        assert_eq!((SUPERSEDED_BY, SUPERSEDES), ("superseded_by", "supersedes"));
        for t in [
            SUPERSEDES_LINE,
            PACKAGE_IN_REVIEWED_PLAN_HINT,
            TOO_MANY_SUPERSEDED_HINT,
        ] {
            assert!(t.is_ascii());
        }
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The executor daemon, `pezated-exec`.
//!
//! It holds the executor ([`pezate_exec::Executor`]) and gives it:
//!
//! - three Unix sockets, `plan.sock` (the planner), `admin.sock` (people in
//!   `pezate-admin`) and `audit.sock` (the auditor), each checked with
//!   `SO_PEERCRED` before anything is read, with bounded messages, a
//!   bounded number of clients and timeouts;
//! - one core thread, so requests are handled and approved procedures run
//!   one at a time, in the order of approval;
//! - the audit log, written before the state file on every change, and
//!   bound to it so that a cut or replaced log stops the daemon at start;
//!   the log head is in the `status` answer and, under systemd, in the
//!   journal.
//!
//! Startup order, each failure exiting with its own status
//! ([`codes::CODES`]): socket activation variables, users and groups (in
//! `main.rs`), the lock, the state file's version (a state from a newer
//! version makes the daemon wait instead, see [`server`]), the configuration and approvers' keys, the state
//! file and the audit log checked against each other, publishing the host
//! id (`/run/pezate-exec/host_id`, see [`server`]), the machine side
//! (filesystem view and D-Bus clients), restoring the executor's state,
//! measuring where the state and audit log lie, checking the polkit rules
//! record, and last the sockets.
//!
//! # State outside the snapshot
//!
//! `snapper rollback` replaces the root subvolume. If the state directory
//! or the audit log directory is in it, the rollback rewinds them to the
//! snapshot, and the record of the rollback itself vanishes without a
//! trace. At start the daemon measures both
//! ([`pezate_exec::Executor::check_placement`], `st_dev` against `/`, see
//! [`pezate_exec_host::fs`]); unless both are separate, every approval is
//! refused (`request_refused`, code `state_inside_snapshot` or
//! `state_location_unknown`) and nothing new runs, while `status`, `list`
//! and `show` still answer and `status` carries the code in `warnings`.
//! On a host whose `/` is btrfs, another `st_dev` is not enough: each
//! directory must also pass the placement rule
//! ([`pezate_exec_host::placement`]: under a mount point other than `/`,
//! of a separate subvolume or a local ext4, XFS or btrfs device, that
//! `/etc/fstab` mounts), or a default-subvolume rollback shows it empty.
//! That rule is measured first of all, before the lock file, the state or
//! the audit log is opened ([`Options::placement_probe`]): if it fails,
//! the daemon writes nothing and exits with 7 (`state_inside_snapshot` or
//! `state_location_unknown`, with the rule's detail on the journal line),
//! so that no new genesis, host id and state are made silently in an
//! empty directory where the old ones were before a rollback. A first
//! start (no state and no log) is still made, and shown: `daemon_start`
//! carries `new_chain` and the genesis, a journal line says so, and
//! `status` shows the genesis.
//! `/var/log/journal` in the root only adds the warning
//! `journal_inside_snapshot`. The measurement is made again when an
//! approval comes and just before a run starts; a block stays until a
//! restart, and `state_placement` is logged again only when the result
//! changes. `/etc/pezate` stays in the root on purpose: the hash of the
//! approvers' key files ([`server::signers_hash`]) is recorded with each
//! snapshot and compared at each start, and `status` warns
//! `signer_keys_may_have_reverted` while a `rolled_back` procedure's
//! snapshot hash is in force again after another was seen.
//!
//! # Polkit rules applied
//!
//! `pezate-config-apply` (run by root) generates the polkit rules from the
//! configuration and records what it used in `/etc/pezate/polkit-applied`
//! ([`pezate_config::applied`]). At start the daemon reads that record
//! with the same checks as the configuration (no link followed, owned by
//! root, not writable by group or others) and compares it with the
//! configuration it loaded ([`server::polkit_check`]). Missing, unreadable
//! or invalid: `polkit_rules_not_applied`; for other rule inputs (units,
//! health-check profiles) or another template version:
//! `polkit_rules_outdated`. Either way the daemon starts and answers as
//! usual, but approvals are refused (`request_refused` with that code), no
//! approved procedure starts, and `status` carries the code in `warnings`.
//! The record is read again at each approval, just before a run, and, while
//! blocked, every [`Options::rules_recheck`] when idle; unlike the
//! placement the block clears as soon as the record matches, so root fixes
//! it with `pezate-config-apply` and no restart (a changed configuration
//! still needs one, to be loaded). `polkit_applied_check` is logged at start
//! and whenever the result changes. This keeps a correctly working
//! executor inside the rules root generated; it is not a security boundary.
//!
//! # Second health check
//!
//! After the steps pass, a procedure is `verifying` for
//! `[healthcheck] second_check_after` (300 s by default, 30 s at least) and
//! then its checks run again ([`pezate_exec`], "The second health check").
//! The idle core thread sleeps until the deadline, at most
//! [`Options::verify_poll`] at a time. `state_changed` to `verifying`
//! carries the deadline, `second_check_due` is logged when the check
//! starts, and `reboot_while_verifying` at a start on another boot during
//! the wait. `status` and `list` show the deadline (`second_check_due`).
//!
//! After a rollback switched, the default snapshot the helper recorded
//! (`new_default`) is taken as the target only if snapper's default is the
//! same, else `needs_attention` with `rollback_target_unknown`; it is
//! recorded with the boot id and the subvolume ID the helper recorded with
//! it (`new_default_id`); at the first start on another boot the executor
//! requires the target and that ID in its state to be those of the last
//! `rollback_result` for the procedure in the current audit log file,
//! or in the one before it when the current one holds none
//! ([`audit::Audit::last_rollback_result`]; the state file is bound to
//! the log only by where the log ended, so that event must be covered by
//! the state read at that start and not among the lines an earlier start
//! took in, else `logged_after_state`), the `subvolid=` of `/` in its
//! own mountinfo to be that ID, and the default and booted snapshots,
//! when snapper names them, to be that one, before `rolled_back`
//! ([`pezate_exec::check_logged`], [`pezate_exec::check_landing`]), else
//! `needs_attention`.
//!
//! # An auditor that never answers
//!
//! A plan in `pending` is shown to no one before the auditor's result
//! ([`pezate_exec`], "The auditor's result"). When none came within
//! [`pezate_exec::AUDIT_OVERDUE_SECS`] (30 minutes) of the plan's
//! acceptance by the executor's clock, the idle core thread marks it,
//! once, also across restarts (the mark is saved with the plan):
//! `audit_overdue` in the audit log (`plan_hash`, `waited_minutes`,
//! `limit_minutes`; never the plan id) and a notification through the
//! spool ([`notify`]). `status` counts such plans (`audit_overdue`). The
//! plan is neither approved nor refused for it and still waits for the
//! result. The core thread looks at the clock while such a plan waits,
//! at most [`Options::verify_poll`] apart, as for the second check.

pub mod audit;
pub mod auto_gate;
pub mod auto_ledger;
pub mod auto_policy;
pub mod busy;
pub mod check_now;
pub mod codes;
pub mod config_watch;
pub mod conn;
pub mod dbus;
pub mod dhost;
pub mod diff_io;
pub mod env;
pub mod event_kind;
pub mod exec_settings;
pub mod log_space;
pub mod notify;
mod refusal_note;
pub mod rollback;
pub mod server;
pub mod thin;
pub mod view;

pub use codes::StartError;

/// Most procedures waiting in `pending` for approval: a new submission
/// past it is refused with `too_many_pending`, and nothing waiting is
/// dropped. The daemon gives it
/// to the executor ([`pezate_exec::Config::max_pending`]); the
/// configuration does not change it.
pub const MAX_PENDING: usize = 16;
pub use server::{start, Daemon, Kind, Options, Policy, SocketSpec};

#[cfg(test)]
mod audit_overdue_tests;
#[cfg(test)]
mod audit_socket_tests;
#[cfg(test)]
mod auto_tests;
#[cfg(test)]
mod boot_gate_tests;
#[cfg(test)]
mod boot_watch_tests;
#[cfg(test)]
mod busy_tests;
#[cfg(test)]
mod chain_tests;
#[cfg(test)]
mod check_tests;
#[cfg(test)]
mod config_tests;
#[cfg(test)]
mod data_judge_tests;
#[cfg(test)]
mod diff_io_tests;
#[cfg(test)]
mod host_id_tests;
#[cfg(test)]
mod installed_changed_tests;
#[cfg(test)]
mod keep_tests;
#[cfg(test)]
mod l3_refusal_tests;
#[cfg(test)]
mod level_lowered_tests;
#[cfg(test)]
mod limits_tests;
#[cfg(test)]
mod log_space_tests;
#[cfg(test)]
mod manual_rollback_tests;
#[cfg(test)]
mod marker_tests;
#[cfg(test)]
mod not_offered_tests;
#[cfg(test)]
mod notify_tests;
#[cfg(test)]
mod placement_tests;
#[cfg(test)]
mod polkit_tests;
#[cfg(test)]
mod prune_tests;
#[cfg(test)]
mod renamed_tests;
#[cfg(test)]
mod restore_backend_tests;
#[cfg(test)]
mod rollback_tests;
#[cfg(test)]
mod scripts_tests;
#[cfg(test)]
mod settle_tests;
#[cfg(test)]
mod signers_reload_tests;
#[cfg(test)]
mod status_tests;
#[cfg(test)]
mod superseded_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod unrecorded_rollback_tests;
#[cfg(test)]
mod v2_state_tests;
#[cfg(test)]
mod verify_tests;
#[cfg(test)]
mod version_tests;

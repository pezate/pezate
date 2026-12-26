// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The notifier (`pezate-notify`).
//!
//! A oneshot run, started by a path unit when the executor's spool
//! directory or the collector's status file changes. It runs as its own
//! user `pezate-notify`, in no other pezate group: it can read the spool
//! (its group, by the directory's setgid bit), the collector's and the
//! planner's world-readable status files, and write only
//! `/var/lib/pezate-notify` and its status directory
//! `/run/pezate-notify-status`.
//! The journal is always a channel; with `[notify] webhook = true` the
//! webhook sends each payload over HTTPS ([`webhook`]), checking every
//! resolved address and verifying the certificate.
//!
//! Before a run, the daemon reads its settings ([`config`]): `[notify]`
//! of `/etc/pezate/pezate.toml` (`max_per_hour`, the webhook) and, with
//! `webhook = true`, the webhook's secret files.
//!
//! Each run, in order ([`run::run_channels`]):
//!
//! 1. opens its audit log and genesis with the collector's first-start
//!    rules and codes ([`audit`]); every event is in [`event_kind`];
//!    then logs `notify_config_invalid` if the settings could not be used
//!    as written, and `openat2_fallback` if their files were opened by
//!    [`pezate_safe_open`]'s component walk (`openat2` answered `ENOSYS`);
//! 2. reads its cursor ([`cursor`]); a missing or refused one is logged
//!    (`notify_cursor_reset`) and the run goes on as a first run;
//! 3. reads the spool directory strictly ([`spool`]) and handles the ids
//!    above the cursor in order, at most [`run::MAX_PER_RUN`]:
//!    - each file is checked again with the `pezate-notify/1` type; a
//!      refused one is logged (`notify_refused {file, code}`) and skipped;
//!    - ids missing between the cursor and the next file (lost after a
//!      reboot emptied `/run`, or pruned by the executor) are logged
//!      (`notify_gap {from, to, count}`), and one `notifications_lost`
//!      payload tells the total, as the code `lost_<n>` after
//!      `notify_gap` (the contract keeps `counts` for plans);
//!    - when every id in the spool is below the cursor (the spool started
//!      again from lower ids), `notify_cursor_ahead` and nothing is
//!      handled;
//!    - on the first run (no cursor) every file present is handled and no
//!      gap is looked for before the lowest;
//! 4. reads `collect-status.json` with the CLI's reader and tells
//!    `feed_stale`, `os_support_ending` and `osv_records_skipped` at most
//!    once a day each while it holds ([`facts`]);
//! 5. reads the planner's `plan-status.json` (owned by `pezate`, opened
//!    without following links, mode and size checked) and tells
//!    `ai_unavailable` at most once a day while it holds ([`facts`]); a
//!    refused file is logged as `plan_status_refused`;
//! 6. delivers each payload through every [`channel::Channel`], after
//!    the rate limit ([`limit`]), and logs `notify_sent` or
//!    `notify_send_failed` for each channel, then `notify_suppressed` for
//!    what the limit held back. Notifications that need a person or
//!    report a rollback are not held back by the hourly limit
//!    ([`limit::always_sent`]); how
//!    many spool payloads were held back is told later by one
//!    `notifications_held_back` payload ([`limit`]). The webhook's
//!    failed deliveries are kept in the cursor and tried again on later
//!    runs, first those kept from
//!    earlier runs whose time has come (`notify_failed` for each failed
//!    attempt, `notify_gave_up` after the last; see [`run::BACKOFF_SECS`]);
//! 7. writes the cursor atomically, mode 0600.
//!
//! After the run, also one that failed, the daemon writes its status file
//! for `pezate status` ([`status`]): whether the settings could not be
//! used (the webhook off), with only a listed code and field.
//!
//! The notifier's own payloads (`notifications_lost`,
//! `notifications_held_back`, `feed_stale`, `os_support_ending`,
//! `osv_records_skipped`, `ai_unavailable`) are
//! numbered from
//! [`pezate_plan_model::notify::LOCAL_ID_BASE`] + 1, a sequence apart from
//! the executor's, so a receiver never sees one id twice. Their `audit`
//! points at the notifier's own log (`notify_gap` or `notify_fact`), and
//! their host id is the one of the last accepted spool payload (or, until
//! there is one, the executor's published `/run/pezate-exec/host_id`, read
//! strictly with [`pezate_plan_model::host_id::read_file`]; if it is
//! refused, the payload is not sent and `notify_send_failed` records
//! `host_id_unknown` with the refusal code as `reason`).
//!
//! The notifier never writes or deletes in the spool. A delivery is at
//! least once: if the cursor cannot be written after a delivery, the
//! next run delivers again (receivers drop repeated ids).

pub mod audit;
pub mod channel;
pub mod clock;
pub mod config;
pub mod cursor;
pub mod event_kind;
pub mod facts;
pub mod https;
pub mod limit;
pub mod run;
pub mod slack;
pub mod spool;
pub mod status;
pub mod webhook;
pub mod write;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod webhook_tests;

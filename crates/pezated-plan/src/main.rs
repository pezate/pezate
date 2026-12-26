// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `pezated-plan`: ask a model for one procedure and submit it to the
//! executor.
//!
//! Every path comes from an argument `--name value` or, when absent, from
//! the environment variable `PEZATE_PLAN_<NAME>` (upper case, `-` as `_`),
//! or else the default below.
//!
//! The model backend is picked here: with `--recordings` (or
//! `PEZATE_PLAN_RECORDINGS`), recorded answers, with no network and no
//! key; otherwise the OpenAI-compatible Chat Completions endpoint of
//! `[ai] endpoint` ([`pezated_plan::ai_backend`]), with the key of the
//! systemd credential `ai-api-key` in `$CREDENTIALS_DIRECTORY` (the only
//! place a key is read from, [`pezated_plan::ai_key`]). The key is read
//! only when a model is asked. `[ai]` is checked by the analyzer's strict
//! rules (`pezate_config::ai::check`) at every start, right after the
//! protection level (see "Protection level" below) and before anything
//! else is read; a refusal stops the run with exit status 1, and its code
//! is written to the status file (`--status-dir`) as the last result, as
//! when a request cannot be built (such as `facts_too_large`). Neither
//! opens the audit log.
//!
//! When the backend cannot be made (a TLS variable such as
//! `SSL_CERT_FILE` or `OPENSSL_CONF` in the process environment, checked
//! first and before OpenSSL is used, `ai_tls_env_set`; no endpoint, no
//! model name, a key that is missing or refused, no TLS client),
//! `model_setup_failed` is
//! logged with the code, the code goes to the status file, and the exit
//! status is 1. Model calls are limited per run and per day
//! ([`pezated_plan::ai_budget`]).
//!
//! | name | default |
//! |---|---|
//! | `config` | `/etc/pezate/pezate.toml` |
//! | `dpkg-status` | `/var/lib/dpkg/status` |
//! | `dpkg-info` | `info` beside `dpkg-status` (`/var/lib/dpkg/info`): the lists of configuration files ([`pezated_plan::config_files`]) |
//! | `dpkg-info-owner` | `0`: the uid that must own those lists |
//! | `apt-lists` | `apt/lists` beside the directory of `dpkg-status` (`/var/lib/apt/lists`): the package lists apt downloaded, read for the newest version of each affected package ([`pezated_plan::apt_lists`]); never sent to a model |
//! | `apt-lists-owner` | `0`: the uid that must own that directory and the files read in it |
//! | `config-root` | `/`: where the paths in those lists are looked at (never opened for reading) |
//! | `osrelease` | none: the running kernel's release comes from `uname(2)`; a file given here replaces it, for tests (see below) |
//! | `advisories` | `/var/lib/pezate-collect/feeds/advisories.json` |
//! | `feed-dir` | none; see below |
//! | `release` | `VERSION_CODENAME` from `os-release`; with `feed-dir` only |
//! | `os-release-root` | `/`: where `etc/os-release` and `usr/lib/os-release` are looked for (see below); with `feed-dir` only |
//! | `os-release-owner` | `0`: the uid that must own the os-release file; with `feed-dir` only |
//! | `feed-owner` | the uid of `pezate-collect` in `/etc/passwd`; with `feed-dir` only |
//! | `collect-status` | `/var/lib/pezate-collect/status/collect-status.json`; with `feed-dir` only (must belong to `feed-owner`) |
//! | `scan-summary` | `/var/lib/pezate-scan/plan/scan-summary.json` (see below) |
//! | `scan-owner` | the uid of `pezate-scan` in `/etc/passwd` |
//! | `host-id` | `/run/pezate-exec/host_id` (published by the executor; see below) |
//! | `host-id-owner` | the uid of `pezate-exec` in `/etc/passwd` |
//! | `recordings` | none: the Chat Completions endpoint is used |
//! | `ai-calls` | none: always `/var/lib/pezate/ai-calls.json`, the times of the model calls ([`pezated_plan::ai_budget`]); given with the endpoint, `ai_calls_override_refused` |
//! | `ai-last-request` | none: with the endpoint always `/var/lib/pezate/ai-last-request.json`, the hashes of the request that made the plan waiting for approval, so an unchanged request is not sent again within 23 hours while the executor still shows that plan as `pending` ([`pezated_plan::last_request`]); given with the endpoint, `ai_last_request_override_refused`. With `recordings`, the file named here, and none when not given (a replay always asks) |
//! | `out-dir` | `/var/lib/pezate/plans` |
//! | `audit-log` | `/var/lib/pezate/audit.jsonl` |
//! | `audit-genesis` | `/var/lib/pezate/audit.genesis` (a file holding `sha256:...`; made on the first start, see "Audit log" below) |
//! | `socket` | `/run/pezate-exec/plan/plan.sock` |
//! | `now` | the clock; `YYYY-MM-DDTHH:MM:SSZ`, for replaying a recording only: given with the endpoint, `ai_now_override_refused` (the limits on calls keep the system's clock) |
//! | `plan-id` | `pp-<date>-<time>-<random>`; for replaying a recording |
//! | `write-request` | none; see below |
//! | `status-dir` | `/var/lib/pezate/status` (see below) |
//!
//! At start, before anything is read, the process sets its core size
//! limit to 0 and clears its dumpable flag (setrlimit(2), prctl(2)): no
//! core file, and no other process of the same uid may trace it or read
//! its memory, on top of the unit's `LimitCORE=0`.
//!
//! Exit status: 0 submitted, nothing to plan, waiting for the first fill
//! of a vulnerability source (see below), nothing changed since the
//! plan waiting for approval (`planning_unchanged`), the host is not
//! declared `PL0` or `PL1` (see below), or the executor already holds the
//! most procedures waiting for approval (`too_many_pending`: the plan is
//! not submitted, and a later run offers it again) or keeps an older one
//! for the same package (`package_in_approved_plan`,
//! `package_in_reviewed_plan`, `too_many_superseded`: the same), 1 bad
//! input or
//! setup, 2 the model's answer was refused, 3 the submission failed or
//! was withheld.
//!
//! # Protection level
//!
//! The planner plans only for a host declared `PL0` or `PL1` in
//! `[host] protection_level`, by the executor's own rule
//! (`pezate_config::Declaration::applies`, from the same shared parse of
//! the configuration). On a host declared `PL2` or higher, one with no
//! declaration, or one whose value is not one of the four names, the run
//! stops right after the configuration is read, before `[ai]` is checked
//! and before any other input, key or backend: no model is asked (with
//! recorded answers too), no call is counted, no plan is written and
//! nothing is sent to the executor. The audit log gets
//! `planning_skipped` (`reason` `protection_level_not_preview` and the
//! declaration's code, never the value read from the file), the status
//! file gets `protection_level_not_preview` (not an AI failure: the count
//! of failures is 0), this line goes to standard error, and the exit
//! status is 0:
//!
//! ```text
//! pezated-plan: this host is not declared PL0 or PL1 in [host] protection_level, so no plan is made and the AI is not asked (protection_level_not_preview)
//! ```
//!
//! `--write-request` asks no model and is not affected. A configuration
//! that cannot be read, or is refused, stops the run with exit status 1
//! as before, and no model is asked either. A refusal with a fixed code
//! (a setting against the shared rules, such as `bad_model` for a model
//! name over 128 bytes or with a character outside printable ASCII, or
//! `config_not_world_readable`) is written to the status file as the last
//! result, as an `[ai]` refusal is; a file that cannot be read at all
//! (missing, not a regular file) has no code and is not recorded. Neither
//! is anything with `--write-request`.
//!
//! # Audit log
//!
//! The audit log and its genesis file are opened as the collector opens
//! its own ([`pezate_auditlog::start`]): when neither exists (a freshly
//! installed host), a new genesis value is written to `audit-genesis`
//! (mode 0600, in a directory owned by the planner's uid and not writable
//! by group or others, never replacing a name), the empty log is created,
//! and `audit_genesis_created` is the log's first line. When only one of
//! them exists, or the log is empty, the run stops with exit status 1
//! (`log_missing` or `genesis_missing`): a deleted log never starts a new
//! chain silently. A run with nothing to plan stops before the log is
//! opened and creates neither.
//!
//! Each submission carries the genesis value (`planner_audit_genesis`)
//! beside the log head. The executor remembers it; when it changes (the
//! log and genesis were removed, and a new chain began), the executor
//! logs `audit_chain_restarted` and `pezate status` warns
//! (`planner_chain_restarted`). The procedure is not refused for it.
//!
//! # Script steps
//!
//! Script steps are not offered yet: until the executor can run them
//! ([`pezated_plan::SCRIPTS_EXECUTABLE`]), the system prompt rules
//! them out and an answer with one is refused (`level_b_disabled`),
//! whatever `[level_b] enabled` says. Once they are offered (`[level_b] enabled`,
//! the default), the model may write script steps; the planner reads them with the rule-based parser
//! ([`pezated_plan::script`]). When it turns scripts away, the model is
//! asked again with a fixed block of codes and positions, at most
//! [`pezated_plan::MAX_SCRIPT_RETRIES`] times (`plan_retry`); the plan's
//! metadata counts the retries. A plan with script steps is made and
//! logged (`script_bundle_made`, `plan_made`) but not sent: the executor
//! cannot run script steps yet, so the run ends with `submit_withheld`
//! (`level_b_not_yet_executable`) and exit status 3, without
//! connecting to the socket.
//!
//! # `--status-dir <dir>`
//!
//! After each model call (an AI attempt; not with `--write-request` and
//! not when there is nothing to plan), and after a run skipped for the
//! protection level, `plan-status.json` in this directory records how it
//! went: [`pezated_plan::status_file`]. A missing
//! directory or a failed write is logged and never changes the exit
//! status.
//!
//! # `--feed-dir <dir>`
//!
//! Read the advisories from the collector's feed directory
//! (`pezate-feed/1`, see [`pezated_plan::feeds`]) instead of one
//! `pezate-advisories/1` file. Only the records for the host's release
//! codename are used: `--release`, or else `VERSION_CODENAME` from
//! the os-release file, found as os-release(5) says
//! ([`pezate_safe_open::os_release::read_os_release`]): `/etc/os-release`,
//! or `/usr/lib/os-release` when the first is a symbolic link (as on
//! Debian and Ubuntu) or missing. No link is followed and the link's
//! target is never read; the file must be a regular file owned by root
//! and not writable by group or others, at most 64 KiB, else the run
//! stops with `os-release: <code>` (one of
//! [`pezate_safe_open::os_release::CODES`]). Giving both `--feed-dir` and `--advisories` as
//! arguments is refused. Without `--feed-dir` the advisory file is read as
//! before.
//!
//! The directory and each feed are opened without following links and
//! must belong to the collector's uid (`--feed-owner`) and not be writable
//! by group or others. Each feed read is logged as `feed_read` with its
//! SHA-256, also when there is nothing to plan.
//!
//! The collector's status file (`--collect-status`, read like `pezate
//! status` reads it) tells whether the feeds are current
//! ([`pezated_plan::feeds::stale`]): when it is missing, refused, written
//! more than the `feed_stale` threshold ago, or a feed's source has not
//! been fetched fresh within it, `feeds_stale` is logged with the
//! warnings and one warning line goes to stderr. Planning goes on: a stale
//! feed still names real fixes, and the person who approves sees the
//! warning in `pezate status`.
//!
//! When the OSV-fed feed read was made from an OSV index that had
//! stopped moving (the status file marks the source `osv_upstream_old`
//! without `osv_fallback`), the warning is `osv_upstream_old`, and the
//! index's age in hours goes into the facts sent to the model and into
//! the procedure's `osv_upstream_old_hours`, over whatever the answer
//! says, so that `pezate show` and `pezate approve` warn from the signed
//! procedure ([`pezated_plan::feeds::upstream_old_hours`]).
//!
//! While the first fill of a source goes on (the status file's
//! `osv_first_fill`, [`pezated_plan::feeds::first_fill`]), not all
//! notices have been read yet, and no output may read as complete,
//! empty or all clear: the warning is `feed_first_fill_in_progress`
//! (also on stderr, with the records fetched out of those listed), the
//! line for nothing to plan is `nothing to plan yet: not all notices
//! have been read yet (...)` instead of `no installed package is
//! affected`. With no feed at all (`no_feeds`, `no_feed_for_release`)
//! while the status file shows a fill with its progress, the planner
//! waits for it: it prints `nothing to plan yet: waiting for the first
//! fill: First fill of the vulnerability sources: <n> of <m> done
//! (<source>). The first fill usually takes 2 to 3 hours (mostly
//! downloading).` and ends with exit status 0, as with nothing to plan. No
//! time is given for the end. When the status file cannot show the
//! progress, the refusal stays (exit status 1) and says that not all
//! notices have been read yet and that no procedure is made until the
//! fill ends. Each source is told by its own rule; when the
//! status file is missing or refused, the sources of the host's
//! os-release `ID` are taken as possibly in their first fill (with
//! `--release` given, the Ubuntu notices).
//!
//! On a Debian host, when the collector's status file counts issues the
//! Debian tracker lists with no fixed version for the release (its
//! `debian_counts`, [`pezated_plan::feeds::debian_open`]), the line for
//! nothing to plan ends with `the Debian tracker lists <n> issues with no
//! fixed version for this release, so this does not mean that nothing is
//! vulnerable`. The feed has no record of them. Other hosts' lines are
//! unchanged.
//!
//! The records of a source-keyed feed (the Debian tracker) are widened to
//! the installed binaries of their source by the dpkg status file's
//! `Source` field ([`pezated_plan::widen`]); what could not be matched is
//! counted on that feed's `feed_read` line (`widening`), and when any
//! installed package could not be matched the warning
//! `source_widening_incomplete` goes to stderr and into the line for
//! nothing to plan. A kernel record whose fix no installed kernel image
//! has also goes to the installed Debian kernel meta package
//! (`linux-image-amd64` and the others of
//! [`pezate_pkgver::kernel::DEBIAN_META_IMAGES`]); when none is
//! installed, that is counted on the same line (`kernel_meta_missing`).
//!
//! When `openat2` answered `ENOSYS` (systemd's `RestrictSUIDSGID=yes`
//! filter, or a kernel before 5.6) and the feeds were opened by
//! [`pezate_safe_open`]'s component walk, with the same checks,
//! `openat2_fallback` is logged once, after the `feed_read` and
//! `feeds_stale` lines. Nothing is refused.
//!
//! # `--scan-summary <file>`
//!
//! The discovery scanner's summary (`pezate-scan-summary/1`, see
//! [`pezated_plan::scan_summary`]) is read on every run, the way the feeds
//! are: no link followed, a regular file owned by the scanner's uid
//! (`--scan-owner`), its directory owned by that uid or root, neither
//! writable by group or others, at most 64 KiB, strict JSON. The facts
//! get `scan_summary` (`present`, `missing`, `stale` when it finished
//! more than 3 days before `now`, or `refused(<code>)`) and, when
//! present, `scan` with its counts and checked package names. It is data
//! for the explanation only: it adds no step, and nothing is refused for
//! it. When the scanner's user is not in `/etc/passwd`, a summary that is
//! there is `refused(owner_unknown)`.
//!
//! # The running kernel (`--osrelease <file>`)
//!
//! The running kernel's release, from `uname(2)`
//! ([`pezated_plan::kernel::uname_release`]; the unit's `ProcSubset=pid`
//! hides `/proc/sys/kernel/osrelease`), is matched against the kernel
//! images in the package database ([`pezated_plan::kernel`]): when the
//! running image is older than the fixed version of some CVEs of its
//! series, the facts get one summary, `running_kernel`, with how many
//! CVEs are open (not their ids), how many are in KEV, the highest fixed
//! version they need, and `reboot_fixes` saying whether an image of that
//! series at that version is installed. It does not count toward the
//! limit of affected advisories. No step may act on it; a reboot is a
//! person's decision, made apart from any procedure. When the value is
//! refused or matches no installed image, the facts get
//! `running_kernel_unknown`; when no reboot fixes the running kernel and
//! no affected kernel image package is in the facts, they get
//! `running_kernel_fix_not_installed`. Either code is sent to the model
//! with the facts, a warning goes to standard error, and planning goes on
//! as before. Beside the summary, the facts may list `kernel_meta`: the
//! installed Debian kernel meta packages whose upgrade would install the
//! fixed kernel as a new image package ([`pezated_plan::KernelMetaFact`]).
//! A procedure may upgrade one (the step's `to` above the meta package's
//! installed version; it is never compared with the kernel's fixed
//! version, and a hold is `kernel_meta_upgrade_only`). The summary and its code stay as they
//! are, and such a procedure is never applied by pezate: the executor
//! stores it as a hand-off (Depth-B, `outside_restore_scope`), which is
//! never approved, automatically or by a person.
//!
//! `--osrelease <file>` (or `PEZATE_PLAN_OSRELEASE`) is for tests: the
//! release is read from that file instead (at most 65 bytes, a regular
//! file; only the last component is opened without following a link,
//! links in the directories above it are followed), and a file that
//! cannot be read is `running_kernel_unknown`.
//!
//! # `--host-id <file>`
//!
//! The host id every procedure must carry is the executor's: it makes it at
//! its first start, keeps it in its state file and publishes it at every
//! start as `/run/pezate-exec/host_id`. The file is read with
//! [`pezate_plan_model::host_id::read_file`]: a regular file (no link
//! followed), owned by the executor's uid (`--host-id-owner`), not writable
//! by group or others, at most 64 bytes, holding exactly 32 lowercase hex
//! digits and an optional newline. Otherwise the run stops with exit status
//! 1 and one of `host_id_unreadable`, `host_id_not_file`,
//! `host_id_wrong_owner`, `host_id_writable` or `host_id_invalid`.
//!
//! # `--write-request <path>`
//!
//! Gather the facts and build the request as usual, then write it to
//! `<path>` and exit 0 instead of asking a model: no recording is looked
//! up, nothing is sent, nothing goes to the output directory or the
//! socket. The file's keys are documented in
//! [`pezated_plan::request_file`]. It is written atomically with mode
//! 0640, and an existing name at `<path>` (a file, a directory, or a
//! symlink, dangling or not) is always refused with exit status 1; there
//! is no option to overwrite. One audit event, `request_written`, records
//! `plan_id`, `request_key`, `request_sha256` (as in `model_request`) and
//! `inventory_hash`; the request body is in
//! the file and is not logged (`model_request` is not written, since
//! nothing is sent). When there is nothing to plan, no file is written and
//! the exit status is 0.
//!
//! The file holds host information: the host id and the host's package
//! inventory (installed packages and versions, inside `request`). Only
//! files made on synthetic or throwaway test machines may be used as test
//! data in a public repository.
//!
//! `--recordings`, `--out-dir` and `--socket` given as arguments together
//! with `--write-request` are refused, as they would have no effect; their
//! environment variables are ignored in this mode.
//!
//! The request key depends on the header: to make a recording that a later
//! normal run finds, run both with the same inputs, `--now` (the file's
//! `created_at`) and `--plan-id` (the file's `plan_id`), and store the
//! answer as `<recordings>/<request_key>.json`.
//!
//! A recording must be a regular file owned by the planner's uid and not
//! writable by group or others; no link is followed in the directory's
//! path or at the file (see `pezate_model::Recorded`).

use std::io::Write;
use std::process::ExitCode;
use std::time::Instant;

use pezated_plan::ai_backend::ChatSource;
use pezated_plan::ai_key::CREDENTIALS_ENV;
use pezated_plan::run::{run_with, BackendChoice, RunArgs, RunIo};

/// Close core dumps and same-user inspection of this process, before the
/// key or the facts are read: `RLIMIT_CORE` set to 0 (soft and hard, as
/// the unit's `LimitCORE=0`, which a core handler on a pipe may not
/// honour) and `PR_SET_DUMPABLE` cleared (no core file, and no `ptrace`
/// or `/proc/<pid>/mem` access by another process of the same uid), per
/// setrlimit(2) and prctl(2). A failure is told on stderr and the run
/// goes on: the unit's limit still holds.
fn close_dumps(err: &mut dyn Write) {
    use rustix::process::{set_dumpable_behavior, setrlimit, DumpableBehavior, Resource, Rlimit};
    let zero = Rlimit {
        current: Some(0),
        maximum: Some(0),
    };
    if setrlimit(Resource::Core, zero).is_err() {
        let _ = writeln!(err, "pezated-plan: warning: core_limit_not_set");
    }
    if set_dumpable_behavior(DumpableBehavior::NotDumpable).is_err() {
        let _ = writeln!(err, "pezated-plan: warning: dumpable_not_cleared");
    }
}

fn main() -> ExitCode {
    let started = Instant::now();
    let mut out = std::io::stdout();
    let mut err = std::io::stderr();
    close_dumps(&mut err);
    let args = match RunArgs::parse(std::env::args_os().skip(1), std::env::vars_os()) {
        Ok(a) => a,
        Err(msg) => {
            let _ = writeln!(err, "pezated-plan: {msg}");
            return ExitCode::from(1);
        }
    };
    // The backend: recorded answers when asked for, else the endpoint.
    // Only the one environment variable systemd sets for credentials is
    // read; the key file itself is opened only when a model is asked.
    let backend = match args.get("recordings") {
        Some(dir) => BackendChoice::Recorded(dir.into()),
        // The names of the environment only, never a value: OpenSSL would
        // read SSL_CERT_FILE and the like itself, so a run with one of
        // them is refused before OpenSSL is first used (`ai_tls_env_set`).
        None => BackendChoice::Chat(ChatSource::system(
            std::env::var_os(CREDENTIALS_ENV),
            std::env::vars_os().map(|(name, _)| name),
        )),
    };
    let mut io = RunIo {
        out: &mut out,
        err: &mut err,
        started,
    };
    match run_with(&args, backend, &mut io) {
        Ok(code) => ExitCode::from(code),
        Err(msg) => {
            let _ = writeln!(err, "pezated-plan: {msg}");
            ExitCode::from(1)
        }
    }
}

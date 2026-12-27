// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! systemd unit actions over D-Bus: restart, reload, stop, enable and
//! disable a unit, start a `pezate-healthcheck@<profile>.service` (or
//! `pezate-healthcheck-net@<profile>.service`) instance for `config_test`
//! checks, start the rollback helper
//! `pezate-rollback@<plan_id>.service` ([`RollbackUnit`]), and queue a start
//! of `pezate-fetch.service` or `pezate-scan.service` for `pezate check`
//! ([`FixedUnit`]), looking for the end of its job for a few seconds only,
//! after reading the `UnitFileState` of its timer.
//!
//! Every action first resolves the name with `LoadUnit` and reads the
//! unit's `Id` and `LoadState`. polkit sees the resolved name, so an alias
//! is refused (`unit_alias`) rather than acted on under another name; a unit
//! systemd cannot find is `no_such_unit`, and any other state than `loaded`
//! is `unit_not_loaded`.
//!
//! Job actions (`RestartUnit`, `ReloadUnit` and `StopUnit` with mode `fail`;
//! `StartUnit` of the health-check and rollback units with mode `replace`)
//! call `Subscribe` and add the match rules before queuing
//! the job, then wait for `JobRemoved` naming that job path, sent by the
//! unique owner on the manager path. Only the result `done` is success.
//! A stop also matches `JobNew` and the unit's `PropertiesChanged` (on
//! exactly the path `LoadUnit` gave, from the same owner) before
//! `StopUnit`, and reads only `ActiveState` and `Result` from those that
//! come between our job's `JobNew` and its `JobRemoved` ([`StopWatch`]):
//! a unit that ends `failed` may be released at once, and the job still
//! ends `done`. This only reports ([`ActionOutcome::stop_end`]); the
//! stop's verdict is the job's.
//! The start of a health-check unit adds the same match rules before
//! `StartUnit` and reads how the run ended from the unit's
//! `PropertiesChanged` between our job's `JobNew` and its `JobRemoved`
//! ([`RunWatch`]): a one-shot unit that ended well is inactive and
//! unreferenced, so systemd unloads it at once and forgets how it ran
//! (systemd.unit(5), "Unit Garbage Collection"); a read after the job
//! would load it anew and find no run at all.
//! The start of a [`FixedUnit`] (mode `replace`) subscribes and adds the
//! same match rules first, then looks for its `JobRemoved` for
//! [`FIXED_JOB_LOOK`] only: a job systemd fails at once (a unit at its
//! start limit) is reported with a fixed word, a job still running then is
//! left to run, and how the run ends is read later, by `pezate status`.
//!
//! `EnableUnitFiles` / `DisableUnitFiles` run with `runtime = false` and
//! `force = false`. The reported changes must touch only symlinks named
//! after the unit (`unexpected_unit_file_change` otherwise, which is
//! reported and not undone). `systemctl enable` and `disable` reload the
//! manager afterwards (systemctl(1)); the D-Bus methods do not, so `Reload`
//! is called when something changed.
//!
//! The same rules as the other D-Bus clients: the fixed socket, calls to the
//! unique owner, per-call timeouts within an overall deadline, reads retried
//! once on a new connection, no D-Bus error text passed on. A mutating call
//! is sent again only when the bus says the owner is gone (the message was
//! not delivered), never after a timeout, since the job may be queued.
//!
//! Names verified against org.freedesktop.systemd1(5): `StartUnit`,
//! `StopUnit`, `ReloadUnit`, `RestartUnit` `(s name, s mode) -> o job`;
//! `LoadUnit(s) -> o`; the unit property `UnitFileState` (`s`); `EnableUnitFiles(as files, b runtime, b force) ->
//! (b carries_install_info, a(sss) changes)`; `DisableUnitFiles(as files, b
//! runtime) -> a(sss) changes`; `Reload()`; `Subscribe()`; signal
//! `JobRemoved(u id, o job, s unit, s result)`, `JobNew(u id, o job, s
//! unit)`; the unit properties `ActiveState` (`s`) and the service
//! properties `Result` (`s`), `ExecMainStartTimestampMonotonic` (`t`),
//! `ExecMainCode` (`i`) and `ExecMainStatus` (`i`), none of which is
//! annotated as not emitting a change signal; and
//! `org.freedesktop.DBus.Properties`
//! `PropertiesChanged(s interface, a{sv} changed, as invalidated)`. The D-Bus error names
//! matched below (`org.freedesktop.systemd1.NoSuchUnit`,
//! `AlreadySubscribed` and the others, and the
//! `org.freedesktop.DBus.Error.*` names) are not listed in
//! org.freedesktop.systemd1(5): they are assumed, to be observed on a test
//! VM. An unrecognised name maps to a generic failure, never to success.

use std::sync::mpsc;
use std::time::{Duration, Instant};

use dbus::arg::{prop_cast, AppendAll, ReadAll};
use dbus::blocking::stdintf::org_freedesktop_dbus::Properties;
use dbus::blocking::Connection;
use dbus::channel::{MatchingReceiver, Token};
use dbus::message::{MatchRule, MessageType};
use dbus::strings::{BusName, Interface, Member};
use dbus::{Message, Path};
use pezate_plan_model::UnitAction;

use crate::systemd::{
    processes_after, triggers_may_run, InactiveRead, Systemd, SystemdError, MANAGER, NAME, TIMEOUT,
};

const MANAGER_IFACE: &str = "org.freedesktop.systemd1.Manager";
const UNIT_IFACE: &str = "org.freedesktop.systemd1.Unit";
const SERVICE_IFACE: &str = "org.freedesktop.systemd1.Service";
const DBUS_NAME: &str = "org.freedesktop.DBus";
const DBUS_PATH: &str = "/org/freedesktop/DBus";
const PROPERTIES_IFACE: &str = "org.freedesktop.DBus.Properties";
const UNIT_PATH_PREFIX: &str = "/org/freedesktop/systemd1/unit/";
const JOB_PATH_PREFIX: &str = "/org/freedesktop/systemd1/job/";
/// The job mode for a plan's restart, reload and stop: a transaction that
/// would cancel other queued jobs is refused by systemd
/// (`TransactionIsDestructive`, `transaction_refused`) rather than run.
const MODE_STEP: &str = "fail";
/// The job mode for pezate's own units (health checks, the rollback
/// helper): they must run even when another job is queued for them.
const MODE_OWN: &str = "replace";

/// Default overall deadline for one action.
pub const DEFAULT_DEADLINE: Duration = Duration::from_secs(90);
/// Most unit file changes accepted from one enable or disable.
pub const MAX_UNIT_FILE_CHANGES: usize = 64;
/// Longest health-check profile name accepted, in bytes.
pub const MAX_PROFILE_LEN: usize = pezate_plan_model::MAX_PROFILE_LEN;
/// How long to wait for a health-check unit's start job: longer than the
/// units' `TimeoutStartSec=` plus `TimeoutStopSec=`
/// (`packaging/systemd/pezate-healthcheck*@.service`), so that systemd
/// ends a hung check first and reports `Result=timeout`.
pub const HEALTHCHECK_DEADLINE: Duration = Duration::from_secs(90);
/// How long the start of a health-check unit goes on reading the unit's
/// signals after its job ended `done`, when they have not yet said how
/// the new run ended ([`RunWatch`]). Short: the signals were only ever
/// seen before `JobRemoved`, and a start that was a no-op waits this
/// long for nothing.
pub const RUN_END_LOOK: Duration = Duration::from_secs(2);
/// The first exit status systemd itself uses for a service whose process
/// failed before the program ran (`EXIT_CHDIR`, 200, and up; see
/// systemd.exec(5), "Process Exit Codes").
const SYSTEMD_EXIT_BASE: i32 = 200;
/// The launcher's exit status for a bad profile or setup
/// (`pezate_healthcheck::EXIT_SETUP`; a packaging test keeps them equal):
/// the check did not run, so it is not a verdict on the service.
pub const LAUNCHER_EXIT_SETUP: i32 = 2;
/// How long to wait for the rollback helper's start job: longer than the
/// unit's `TimeoutStartSec=15min`, so that systemd ends the job first.
pub const ROLLBACK_DEADLINE: Duration = Duration::from_secs(16 * 60);

/// How long to wait for the diff backup's save job: longer than the
/// unit's `TimeoutStartSec=10min`, so that systemd ends the job first.
pub const DIFF_SAVE_DEADLINE: Duration = Duration::from_secs(11 * 60);
/// How long to wait for the diff backup's restore job: longer than the
/// unit's `TimeoutStartSec=30min`.
pub const DIFF_RESTORE_DEADLINE: Duration = Duration::from_secs(31 * 60);

/// Where persistent (`runtime = false`) unit symlinks are made.
const ETC_UNITS: &str = "/etc/systemd/system/";
/// Runtime unit symlinks, which `DisableUnitFiles` also removes.
const RUN_UNITS: &str = "/run/systemd/system/";

fn err(code: &'static str) -> SystemdError {
    SystemdError { code }
}

/// How a job ended, from the `result` of `JobRemoved`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobResult {
    /// The job ran successfully.
    Done,
    /// Canceled before it finished.
    Canceled,
    /// The job timeout was reached.
    Timeout,
    /// The job failed.
    Failed,
    /// A job it depended on failed.
    Dependency,
    /// It did not apply to the unit's current state.
    Skipped,
}

impl JobResult {
    /// Parse the result string. Anything else is `unknown_job_result`.
    pub fn parse(s: &str) -> Result<JobResult, SystemdError> {
        Ok(match s {
            "done" => JobResult::Done,
            "canceled" => JobResult::Canceled,
            "timeout" => JobResult::Timeout,
            "failed" => JobResult::Failed,
            "dependency" => JobResult::Dependency,
            "skipped" => JobResult::Skipped,
            _ => return Err(err("unknown_job_result")),
        })
    }

    /// The stable code: `done`, or `job_<result>` for the others.
    pub fn code(self) -> &'static str {
        match self {
            JobResult::Done => "done",
            JobResult::Canceled => "job_canceled",
            JobResult::Timeout => "job_timeout",
            JobResult::Failed => "job_failed",
            JobResult::Dependency => "job_dependency",
            JobResult::Skipped => "job_skipped",
        }
    }

    /// `Ok` only for `done`; the others are errors with their own code.
    pub fn into_result(self) -> Result<(), SystemdError> {
        match self {
            JobResult::Done => Ok(()),
            other => Err(err(other.code())),
        }
    }
}

/// Map a D-Bus error name to a stable code. The message is never read.
pub fn map_error_name(name: Option<&str>) -> &'static str {
    match name.unwrap_or("") {
        "org.freedesktop.systemd1.NoSuchUnit" => "no_such_unit",
        "org.freedesktop.systemd1.UnitMasked" => "unit_masked",
        "org.freedesktop.systemd1.JobTypeNotApplicable" => "job_not_applicable",
        "org.freedesktop.systemd1.OnlyByDependency" => "only_by_dependency",
        "org.freedesktop.systemd1.TransactionJobsConflicting"
        | "org.freedesktop.systemd1.TransactionOrderIsCyclic"
        | "org.freedesktop.systemd1.TransactionIsDestructive" => "transaction_refused",
        "org.freedesktop.systemd1.LoadFailed" | "org.freedesktop.systemd1.BadUnitSetting" => {
            "unit_load_failed"
        }
        "org.freedesktop.systemd1.UnitGenerated" => "unit_generated",
        "org.freedesktop.systemd1.UnitLinked" => "unit_linked",
        "org.freedesktop.systemd1.UnitBadPath" => "unit_bad_path",
        "org.freedesktop.systemd1.ShuttingDown" => "shutting_down",
        "org.freedesktop.DBus.Error.AccessDenied"
        | "org.freedesktop.DBus.Error.InteractiveAuthorizationRequired" => "access_denied",
        "org.freedesktop.DBus.Error.ServiceUnknown"
        | "org.freedesktop.DBus.Error.NameHasNoOwner" => "owner_gone",
        "org.freedesktop.DBus.Error.NoReply"
        | "org.freedesktop.DBus.Error.Timeout"
        | "org.freedesktop.DBus.Error.TimedOut" => "no_reply",
        _ => "systemd_call_failed",
    }
}

/// Whether a failed read is worth one retry on a new connection.
fn retry_read(code: &str) -> bool {
    matches!(code, "systemd_call_failed" | "owner_gone" | "no_reply")
}

/// A template name such as `foo@.service` (no instance).
fn is_template(name: &str) -> bool {
    matches!(name.split_once('@'), Some((_, rest)) if rest.starts_with('.'))
}

/// Check a unit name for an action: the plan model's rule, and not a bare
/// template.
pub fn check_action_unit(name: &str) -> Result<(), SystemdError> {
    pezate_plan_model::check_unit_name(name).map_err(|_| err("bad_unit_name"))?;
    if is_template(name) {
        return Err(err("unit_template"));
    }
    Ok(())
}

/// Check what `LoadUnit` gave: `not-found` is `no_such_unit`, an `Id` other
/// than the requested name is `unit_alias`, and anything but `loaded` is
/// `unit_not_loaded`.
pub fn check_loaded(requested: &str, id: &str, load_state: &str) -> Result<(), SystemdError> {
    if load_state == "not-found" {
        return Err(err("no_such_unit"));
    }
    if id != requested {
        return Err(err("unit_alias"));
    }
    if load_state != "loaded" {
        return Err(err("unit_not_loaded"));
    }
    Ok(())
}

/// The template a unit instance comes from: `a@b.service` -> `a@.service`.
fn template_of(name: &str) -> Option<String> {
    let (prefix, rest) = name.split_once('@')?;
    let dot = rest.rfind('.')?;
    Some(format!("{prefix}@{}", &rest[dot..]))
}

/// The last component of an absolute, normalised path, and its parent
/// (with a trailing `/`).
fn split_path(path: &str) -> Option<(&str, &str)> {
    if path.ends_with('/') || pezate_plan_model::check_path(path).is_err() {
        return None;
    }
    let i = path.rfind('/')?;
    Some((&path[..=i], &path[i + 1..]))
}

/// Whether `dir` is `<base><target>.wants/` (or `.requires/`, `.upholds/`)
/// for one of the given bases.
fn is_dependency_dir(dir: &str, bases: &[&str]) -> bool {
    bases.iter().any(|base| {
        dir.strip_prefix(base)
            .and_then(|d| d.strip_suffix('/'))
            .is_some_and(|d| {
                !d.is_empty()
                    && !d.contains('/')
                    && [".wants", ".requires", ".upholds"]
                        .iter()
                        .any(|s| d.len() > s.len() && d.ends_with(s))
            })
    })
}

/// Whether a symlink destination names this unit (or its template).
/// Directories a link may point into: the unit search paths for persistent,
/// runtime and package-shipped units.
const UNIT_DIRS: &[&str] = &[
    ETC_UNITS,
    RUN_UNITS,
    "/usr/lib/systemd/system/",
    "/lib/systemd/system/",
];

/// Whether a symlink destination is the unit's file (or its template's)
/// directly inside one of [`UNIT_DIRS`].
fn dest_names_unit(dest: &str, unit: &str) -> bool {
    match split_path(dest) {
        Some((dir, base)) => {
            UNIT_DIRS.contains(&dir) && (base == unit || template_of(unit).as_deref() == Some(base))
        }
        None => false,
    }
}

/// Which unit file operation the changes came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileOp {
    /// `EnableUnitFiles`.
    Enable,
    /// `DisableUnitFiles`.
    Disable,
}

/// Check the `(type, file, destination)` changes systemd reported. Enable
/// may only create (`symlink`) links named after the unit in a dependency
/// directory under `/etc/systemd/system/`, pointing at the unit's file (or
/// its template) directly in `/etc/systemd/system`, `/run/systemd/system`,
/// `/usr/lib/systemd/system` or `/lib/systemd/system`. Disable may only remove (`unlink`) such links, under
/// `/etc` or `/run`. Anything else, including more than
/// [`MAX_UNIT_FILE_CHANGES`] entries, is `unexpected_unit_file_change`.
pub fn check_unit_file_changes(
    unit: &str,
    op: FileOp,
    changes: &[(String, String, String)],
) -> Result<(), SystemdError> {
    let bad = || err("unexpected_unit_file_change");
    if changes.len() > MAX_UNIT_FILE_CHANGES {
        return Err(bad());
    }
    for (kind, file, dest) in changes {
        let (dir, base) = split_path(file).ok_or_else(bad)?;
        if base != unit {
            return Err(bad());
        }
        match (op, kind.as_str()) {
            (FileOp::Enable, "symlink") => {
                if !is_dependency_dir(dir, &[ETC_UNITS]) || !dest_names_unit(dest, unit) {
                    return Err(bad());
                }
            }
            (FileOp::Disable, "unlink") => {
                if !is_dependency_dir(dir, &[ETC_UNITS, RUN_UNITS])
                    || !(dest.is_empty() || dest_names_unit(dest, unit))
                {
                    return Err(bad());
                }
            }
            _ => return Err(bad()),
        }
    }
    Ok(())
}

/// The health-check unit for a profile: `pezate-healthcheck@<profile>.service`,
/// or `pezate-healthcheck-net@<profile>.service` when `net` (the profile
/// is configured to reach loopback). The profile is 1 to
/// [`MAX_PROFILE_LEN`] bytes of lowercase letters, digits, `_` and `-`,
/// not starting with `-` (`bad_healthcheck_profile`).
pub fn healthcheck_unit(profile: &str, net: bool) -> Result<String, SystemdError> {
    let unit = pezate_plan_model::healthcheck_unit_name(profile, net)
        .ok_or(err("bad_healthcheck_profile"))?;
    check_action_unit(&unit)?;
    Ok(unit)
}

/// The rollback helper's unit for one plan,
/// `pezate-rollback@<plan_id>.service`: the only unit
/// [`Systemd::start_rollback`] starts. It can only be made by
/// [`RollbackUnit::for_plan`], which checks the plan id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RollbackUnit(String);

impl RollbackUnit {
    /// The unit for `plan_id`, which must pass
    /// [`pezate_plan_model::is_plan_id`] (`bad_plan_id`). Such an id needs
    /// no systemd escaping (lowercase letters, digits and `-` only), so the
    /// instance name is the plan id itself.
    pub fn for_plan(plan_id: &str) -> Result<RollbackUnit, SystemdError> {
        if !pezate_plan_model::is_plan_id(plan_id) {
            return Err(err("bad_plan_id"));
        }
        let unit = format!("pezate-rollback@{plan_id}.service");
        check_action_unit(&unit)?;
        Ok(RollbackUnit(unit))
    }

    /// The unit name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The diff backup helper's units for one plan,
/// `pezate-diffbackup-save@<plan_id>.service` and
/// `pezate-diffbackup-restore@<plan_id>.service`: the only units
/// [`Systemd::start_diff`] starts. Made only by [`DiffUnit::save`] and
/// [`DiffUnit::restore`], which check the plan id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffUnit(String);

impl DiffUnit {
    /// The save unit of `plan_id` (`bad_plan_id` when it does not pass
    /// [`pezate_plan_model::is_plan_id`]; such an id needs no escaping).
    pub fn save(plan_id: &str) -> Result<DiffUnit, SystemdError> {
        DiffUnit::of(pezate_exec::diff::SAVE_UNIT_PREFIX, plan_id)
    }

    /// The restore unit of `plan_id`, checked as [`DiffUnit::save`].
    pub fn restore(plan_id: &str) -> Result<DiffUnit, SystemdError> {
        DiffUnit::of(pezate_exec::diff::RESTORE_UNIT_PREFIX, plan_id)
    }

    fn of(prefix: &str, plan_id: &str) -> Result<DiffUnit, SystemdError> {
        if !pezate_plan_model::is_plan_id(plan_id) {
            return Err(err("bad_plan_id"));
        }
        let unit = format!("{prefix}{plan_id}.service");
        check_action_unit(&unit)?;
        Ok(DiffUnit(unit))
    }

    /// The unit name.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether this is a restore unit.
    pub fn is_restore(&self) -> bool {
        self.0.starts_with(pezate_exec::diff::RESTORE_UNIT_PREFIX)
    }
}

/// The only units `pezate check` starts ([`Systemd::start_fixed`]): the
/// fetcher (whose `OnSuccess=`/`OnFailure=` start the collector, and the
/// collector the planner) and the discovery scanner. A closed set: there
/// is no way to make one from a string, so no request can name another
/// unit. Each has the timer that runs it on its own, whose
/// `UnitFileState` is read first ([`Systemd::fixed_timer_state`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FixedUnit {
    /// `pezate-fetch.service`.
    Fetch,
    /// `pezate-scan.service`.
    Scan,
}

impl FixedUnit {
    /// Every fixed unit, in the order `pezate check` starts them.
    pub const ALL: [FixedUnit; 2] = [FixedUnit::Fetch, FixedUnit::Scan];

    /// The unit name.
    pub fn as_str(self) -> &'static str {
        match self {
            FixedUnit::Fetch => "pezate-fetch.service",
            FixedUnit::Scan => "pezate-scan.service",
        }
    }

    /// The timer that starts the unit on its own.
    pub fn timer(self) -> &'static str {
        match self {
            FixedUnit::Fetch => "pezate-fetch.timer",
            FixedUnit::Scan => "pezate-scan.timer",
        }
    }
}

/// How long one read of a timer's `UnitFileState` for `pezate check` may
/// take ([`Systemd::fixed_timer_state`]), a retry on a new connection
/// included. Its own deadline: the reads of an apply, a rollback or a
/// health check keep theirs.
pub const FIXED_TIMER_READ_DEADLINE: Duration = Duration::from_secs(15);

/// How long one queued start of a [`FixedUnit`] may take, with the
/// `LoadUnit` checks before it and the short look after it
/// ([`FIXED_JOB_LOOK`]): the job is not waited for.
pub const FIXED_START_DEADLINE: Duration = Duration::from_secs(20);

/// How long making the connection `pezate check` uses may take, the first
/// time: the wait for the bus to name systemd's owner.
pub const FIXED_CONNECT_DEADLINE: Duration = TIMEOUT;

/// The longest one `pezate check` may hold its `admin.sock` request by
/// these deadlines: the connection, then for each [`FixedUnit`] one read
/// of its timer and one start. The command line waits longer than this
/// for the answer (a test of the command keeps it so), so a person is not
/// told of a timeout while the executor still works on the request.
///
/// What this does not count: the calls the bus itself answers with the
/// D-Bus library's own reply timeout (registering a new connection, adding
/// and removing the match rules), which are not cut by a deadline here.
/// They only take time when the bus itself is stalled, and the margin the
/// command keeps is there for them.
pub const FIXED_CHECK_WORST_CASE: Duration = Duration::from_secs(
    FIXED_CONNECT_DEADLINE.as_secs()
        + FixedUnit::ALL.len() as u64
            * (FIXED_TIMER_READ_DEADLINE.as_secs() + FIXED_START_DEADLINE.as_secs()),
);

/// How long [`Systemd::start_fixed`] looks for the end of the start job,
/// after `StartUnit` answered. Long enough for systemd to fail a job it
/// refuses at once (a unit at its start limit, `Result=start-limit-hit`,
/// or a failed dependency), which it does in well under a second; short
/// enough that one `admin.sock` request is not held while the fetcher
/// runs: the units are `Type=oneshot`, so their start job lasts as long
/// as the run (the first fetch takes many minutes). The look always stays
/// within the start's own deadline ([`FIXED_START_DEADLINE`]).
pub const FIXED_JOB_LOOK: Duration = Duration::from_secs(3);

/// The unit `Result` words a failed start of a [`FixedUnit`] is reported
/// with (systemd.service(5), org.freedesktop.systemd1(5)). Any other value,
/// `success` included, is [`FIXED_OTHER`].
pub const FIXED_FAILURE_WORDS: &[&str] = &[
    "start-limit-hit",
    "exit-code",
    "signal",
    "timeout",
    "resources",
    "oom-kill",
    "core-dump",
    "watchdog",
    "protocol",
    "exec-condition",
];

/// The word for a failed start whose unit `Result` is not in
/// [`FIXED_FAILURE_WORDS`], or could not be read.
pub const FIXED_OTHER: &str = "other";

/// The word for a `JobRemoved` result that is none of the six of
/// org.freedesktop.systemd1(5).
pub const FIXED_UNKNOWN: &str = "unknown";

/// The words [`FixedStart::Unconfirmed`] is reported with: `no_reply`
/// (no answer to `StartUnit` in time), `bus_disconnected` (the connection
/// was lost before its answer) and `bad_job_path` (an answer that does not
/// name a job).
pub const FIXED_UNCONFIRMED_WORDS: &[&str] = &["no_reply", "bus_disconnected", "bad_job_path"];

/// The word for a `StartUnit` whose call failed with the D-Bus error
/// `name`, when that error does not say whether systemd took the call: no
/// reply in time, or a connection lost before the reply (an error with no
/// name is taken as that). `None` for every other error: systemd or the
/// bus answered, and nothing was queued.
fn fixed_unconfirmed_word(name: Option<&str>) -> Option<&'static str> {
    match name {
        Some(
            "org.freedesktop.DBus.Error.NoReply"
            | "org.freedesktop.DBus.Error.Timeout"
            | "org.freedesktop.DBus.Error.TimedOut",
        ) => Some("no_reply"),
        Some("org.freedesktop.DBus.Error.Disconnected") | None => Some("bus_disconnected"),
        Some(_) => None,
    }
}

/// What [`Systemd::start_fixed`] saw of the start job within
/// [`FIXED_JOB_LOOK`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FixedStart {
    /// `JobRemoved` with `done`: the job really ended well.
    Done,
    /// No end seen in time (the run goes on), or the look could not be
    /// made after the job was queued (the bus failed, systemd's owner
    /// changed): nothing says it failed, nor that it worked.
    Running,
    /// The job ended with another result. The word is fixed: for `failed`,
    /// the unit's `Result` from [`FIXED_FAILURE_WORDS`] or [`FIXED_OTHER`];
    /// for the others, [`JobResult::code`] (`job_dependency`, ...); for a
    /// result systemd does not document, [`FIXED_UNKNOWN`].
    Failed(&'static str),
    /// `StartUnit` was sent and it is not known whether systemd took it:
    /// the unit may have been started, or not. The word is one of
    /// [`FIXED_UNCONFIRMED_WORDS`]. Never reported as started, and never
    /// as not started.
    Unconfirmed(&'static str),
}

/// The fixed word of a start job that did not end `done`: `job` is the
/// parsed `JobRemoved` result (`None` when not one of the six), and
/// `unit_result` the unit's `Result`, read only when the job `failed`.
/// No text from systemd is passed on, only words from fixed lists.
pub fn fixed_failure_word(job: Option<JobResult>, unit_result: Option<&str>) -> &'static str {
    match job {
        None => FIXED_UNKNOWN,
        Some(JobResult::Failed) => unit_result
            .and_then(|r| FIXED_FAILURE_WORDS.iter().find(|w| **w == r).copied())
            .unwrap_or(FIXED_OTHER),
        Some(other) => other.code(),
    }
}

/// One signal the start of a [`FixedUnit`] listens to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FixedSignal {
    /// `JobRemoved(u id, o job, s unit, s result)` from systemd's owner on
    /// the manager path: the job path, the unit and the result.
    JobRemoved(String, String, String),
    /// systemd's name changed owner.
    OwnerChanged,
}

/// Look for the end of `job` (of `unit`) until `until`. `poll(wait)`
/// gives the signals received so far, waiting at most `wait` for new ones
/// when none were queued. It is asked at least once, even when `until`
/// has already passed, so a job that ended before the look began is seen
/// (the match rules were added before `StartUnit`). Only a `JobRemoved`
/// whose job path equals `job` decides; any other job's signal is skipped.
///
/// `Ok(Some(r))`: the job ended (`r` is `None` for an undocumented
/// result); `Ok(None)`: not ended by `until`.
pub fn look_for_job_end(
    job: &str,
    unit: &str,
    until: Instant,
    mut poll: impl FnMut(Duration) -> Result<Vec<FixedSignal>, SystemdError>,
) -> Result<Option<Option<JobResult>>, SystemdError> {
    loop {
        let left = until.saturating_duration_since(Instant::now());
        for sig in poll(left.min(Duration::from_secs(1)))? {
            match sig {
                FixedSignal::OwnerChanged => return Err(err("owner_changed")),
                FixedSignal::JobRemoved(path, got_unit, result) => {
                    if path != job {
                        continue;
                    }
                    if got_unit != unit {
                        return Err(err("job_unit_mismatch"));
                    }
                    return Ok(Some(JobResult::parse(&result).ok()));
                }
            }
        }
        if left.is_zero() {
            return Ok(None);
        }
    }
}

/// The words a stop's `ActiveState`, read from the unit's
/// `PropertiesChanged`, is passed on as: `failed`, `inactive`, or
/// [`FIXED_OTHER`] for anything else.
pub const STOP_ACTIVE_WORDS: &[&str] = &["failed", "inactive"];

/// `ActiveState` through [`STOP_ACTIVE_WORDS`].
pub fn stop_active_word(s: &str) -> &'static str {
    STOP_ACTIVE_WORDS
        .iter()
        .find(|w| **w == s)
        .copied()
        .unwrap_or(FIXED_OTHER)
}

/// A service's `Result` through [`FIXED_FAILURE_WORDS`], else
/// [`FIXED_OTHER`] (`success` included).
pub fn stop_result_word(s: &str) -> &'static str {
    FIXED_FAILURE_WORDS
        .iter()
        .find(|w| **w == s)
        .copied()
        .unwrap_or(FIXED_OTHER)
}

/// Where a signal came from: its sender, object path, interface and
/// member, as the message header gives them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignalFrom<'a> {
    /// The unique name that sent it.
    pub sender: Option<&'a str>,
    /// Its object path.
    pub path: &'a str,
    /// Its interface.
    pub interface: &'a str,
    /// Its member.
    pub member: &'a str,
}

/// One signal a stop's watch reads ([`StopWatch`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StopSignal {
    /// `JobNew(u id, o job, s unit)` from systemd's owner: the job path.
    JobNew(String),
    /// `PropertiesChanged` of the stopped unit, from systemd's owner on
    /// the unit's path: only `ActiveState` (of
    /// `org.freedesktop.systemd1.Unit`) and `Result` (of
    /// `org.freedesktop.systemd1.Service`), each through its fixed list
    /// ([`stop_active_word`], [`stop_result_word`]).
    Changed {
        /// The fixed word of `ActiveState`, when this signal carried it.
        active_state: Option<&'static str>,
        /// The fixed word of `Result`, when this signal carried it.
        result: Option<&'static str>,
    },
}

/// A `PropertiesChanged(s interface, a{sv} changed, as invalidated)`
/// signal as a [`StopSignal::Changed`], when it was sent by `owner` (the
/// unique name owning systemd's name now) on exactly `unit_path` (the
/// path `LoadUnit` gave), with the interface
/// `org.freedesktop.DBus.Properties`, and carries `ActiveState` of
/// `org.freedesktop.systemd1.Unit` or `Result` of
/// `org.freedesktop.systemd1.Service` as a string (`values` are the
/// changed properties read, by name). Anything else is `None`: another
/// sender or path, another interface or property, or a value that is not
/// a string.
pub fn unit_change(
    from: &SignalFrom<'_>,
    owner: &str,
    unit_path: &str,
    changed_iface: &str,
    values: &[(&str, Option<&str>)],
) -> Option<StopSignal> {
    if from.sender != Some(owner)
        || from.path != unit_path
        || from.interface != PROPERTIES_IFACE
        || from.member != "PropertiesChanged"
    {
        return None;
    }
    let value = |name: &str| {
        values
            .iter()
            .find(|(n, _)| *n == name)
            .and_then(|(_, v)| *v)
    };
    let (active_state, result) = match changed_iface {
        UNIT_IFACE => (value("ActiveState").map(stop_active_word), None),
        SERVICE_IFACE => (None, value("Result").map(stop_result_word)),
        _ => return None,
    };
    if active_state.is_none() && result.is_none() {
        return None;
    }
    Some(StopSignal::Changed {
        active_state,
        result,
    })
}

/// How a stopped unit's own signals said it ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StopEnd {
    /// The last `ActiveState` seen, a word of [`STOP_ACTIVE_WORDS`] or
    /// [`FIXED_OTHER`].
    pub active_state: &'static str,
    /// The last `Result` seen, a word of [`FIXED_FAILURE_WORDS`] or
    /// [`FIXED_OTHER`]; `None` when not seen.
    pub result: Option<&'static str>,
}

impl StopEnd {
    /// Whether the unit was seen to end `failed`.
    pub fn failed(&self) -> bool {
        self.active_state == "failed"
    }
}

/// The watch of a stop's signals between our job's `JobNew` and its
/// `JobRemoved`.
///
/// The premise: `StopUnit`'s job ends `done` in `JobRemoved` even when
/// the unit ends `failed`, and with `CollectMode=inactive-or-failed`
/// systemd releases the unit right after it, so no later read finds it;
/// the only sign of the failure is the unit's `PropertiesChanged`, sent
/// just before the `JobRemoved`: `Result` (for example `exit-code`), then
/// `ActiveState` `failed`. The order seen was always `JobNew`,
/// `PropertiesChanged` (`Result`), `PropertiesChanged` (`failed`),
/// `JobRemoved` `done`, `UnitRemoved`. This was observed on a test VM
/// (systemd 255); it is not stated in org.freedesktop.systemd1(5), which
/// gives the signals and their arguments only. So the watch never decides
/// the step: a signal missed, late or never sent leaves the step as the
/// job's result says, only without the mark.
///
/// Only signals fed after `JobNew` of our job count (anything before is
/// another change of the unit); the caller stops feeding at our
/// `JobRemoved`, so none after it is read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StopWatch {
    started: bool,
    active_state: Option<&'static str>,
    result: Option<&'static str>,
}

impl StopWatch {
    /// Take one signal of the stop of job `job` (its path).
    pub fn see(&mut self, sig: &StopSignal, job: &str) {
        match sig {
            StopSignal::JobNew(path) => {
                if path == job {
                    self.started = true;
                }
            }
            StopSignal::Changed {
                active_state,
                result,
            } if self.started => {
                if active_state.is_some() {
                    self.active_state = *active_state;
                }
                if result.is_some() {
                    self.result = *result;
                }
            }
            StopSignal::Changed { .. } => {}
        }
    }

    /// What was seen: `None` without an `ActiveState` after our `JobNew`.
    pub fn end(&self) -> Option<StopEnd> {
        Some(StopEnd {
            active_state: self.active_state?,
            result: self.result,
        })
    }
}

/// What one `PropertiesChanged` of a health-check unit's
/// `org.freedesktop.systemd1.Service` interface carried of the four
/// properties a run is judged by; `None` for one it did not carry, or
/// carried with another type than org.freedesktop.systemd1(5) gives.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RunChange {
    /// `ExecMainStartTimestampMonotonic` (`t`).
    pub main_start: Option<u64>,
    /// `Result` (`s`), through [`service_result`].
    pub result: Option<&'static str>,
    /// `ExecMainCode` (`i`).
    pub exit_code: Option<i32>,
    /// `ExecMainStatus` (`i`).
    pub exit_status: Option<i32>,
}

/// One signal the watch of a health-check run reads ([`RunWatch`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunSignal {
    /// `JobNew(u id, o job, s unit)` from systemd's owner: the job path.
    JobNew(String),
    /// `PropertiesChanged` of the health-check unit, from systemd's owner
    /// on the unit's path, for `org.freedesktop.systemd1.Service`.
    Changed(RunChange),
}

/// A `PropertiesChanged(s interface, a{sv} changed, as invalidated)`
/// signal as a [`RunSignal::Changed`], under the same conditions as
/// [`unit_change`]: sent by `owner` on exactly `unit_path`, with the
/// interface `org.freedesktop.DBus.Properties`; here only for the changed
/// interface `org.freedesktop.systemd1.Service`, and only when it carries
/// at least one of the four properties. Anything else is `None`.
pub fn run_change(
    from: &SignalFrom<'_>,
    owner: &str,
    unit_path: &str,
    changed_iface: &str,
    change: RunChange,
) -> Option<RunSignal> {
    if from.sender != Some(owner)
        || from.path != unit_path
        || from.interface != PROPERTIES_IFACE
        || from.member != "PropertiesChanged"
        || changed_iface != SERVICE_IFACE
        || change == RunChange::default()
    {
        return None;
    }
    Some(RunSignal::Changed(change))
}

/// How a health-check run ended, as the unit's own signals said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunEnd {
    /// The last `Result` seen (see [`service_result`]).
    pub service_result: &'static str,
    /// The last `ExecMainCode` seen; never 0 (0: no process has ended).
    pub exit_code: i32,
    /// The last `ExecMainStatus` seen.
    pub exit_status: i32,
}

impl RunEnd {
    /// The outcome of the start whose job ended as `job`: a new run.
    pub fn outcome(&self, job: JobResult) -> ConfigTestOutcome {
        ConfigTestOutcome {
            job,
            service_result: self.service_result,
            exit_code: self.exit_code,
            exit_status: self.exit_status,
            ran: true,
        }
    }
}

/// The watch of a health-check unit's signals between our start job's
/// `JobNew` and its `JobRemoved`: how the new run ended, read while
/// systemd still has the unit loaded.
///
/// Why: the unit is `Type=oneshot` without `RemainAfterExit=`, so after a
/// run that ended well it is inactive, not failed, and referenced by
/// nothing, and systemd unloads it; "all execution results, such as exit
/// codes, exit signals, resource consumption and other statistics are
/// lost" then (systemd.unit(5), "Unit Garbage Collection"). A property
/// read after the job loads the unit anew and finds
/// `ExecMainStartTimestampMonotonic` 0, as if it never ran. A run that
/// failed leaves the unit `failed`, which keeps it loaded (the same
/// section, and `CollectMode=`, whose default is `inactive`), so a read
/// still finds it; [`Systemd::config_test`] keeps that read for when the
/// signals did not say how the run ended.
///
/// A signal counts only when all of this holds:
///
/// * it came after `JobNew` of our job (anything before is another change
///   of the unit) and, but for [`RUN_END_LOOK`], before our `JobRemoved`;
/// * it carries an `ExecMainStartTimestampMonotonic` later than the one
///   read before the start, or follows one that did: what a signal says
///   before the new main process started is about an earlier run, and is
///   dropped. A start that was a no-op starts no process, moves no
///   timestamp, and so is never seen as a run.
///
/// The run has ended ([`RunWatch::end`]) when `Result`, `ExecMainCode`
/// and `ExecMainStatus` were all seen for it and `ExecMainCode` is not 0.
/// That the unit sends these signals, with these properties, before
/// `JobRemoved` is not stated in org.freedesktop.systemd1(5), which gives
/// the signal and the properties only; the like was observed for a stop
/// on a test VM (systemd 255, see [`StopWatch`]). So a signal missed,
/// late or never sent can only lose a run (`healthcheck_not_run` when
/// the later read finds none either), never make one up, and a pass
/// still needs the job's own `done`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RunWatch {
    before: u64,
    started: bool,
    main_start: Option<u64>,
    result: Option<&'static str>,
    exit_code: Option<i32>,
    exit_status: Option<i32>,
}

impl RunWatch {
    /// A watch for a start sent after `before` was read as the unit's
    /// `ExecMainStartTimestampMonotonic`.
    pub fn new(before: u64) -> RunWatch {
        RunWatch {
            before,
            ..RunWatch::default()
        }
    }

    /// Take one signal of the start of job `job` (its path).
    pub fn see(&mut self, sig: &RunSignal, job: &str) {
        match sig {
            RunSignal::JobNew(path) => {
                if path == job {
                    self.started = true;
                }
            }
            RunSignal::Changed(change) => self.see_change(change),
        }
    }

    /// Take one change of the unit's service properties; nothing before
    /// our `JobNew`, and nothing of a run that is not new.
    pub fn see_change(&mut self, change: &RunChange) {
        if !self.started {
            return;
        }
        match change.main_start {
            Some(t) if t <= self.before => return,
            Some(t) if self.main_start != Some(t) => {
                // Another main process: what was seen was the one before.
                *self = RunWatch {
                    before: self.before,
                    started: true,
                    main_start: Some(t),
                    ..RunWatch::default()
                };
            }
            Some(_) => {}
            None if self.main_start.is_none() => return,
            None => {}
        }
        if change.result.is_some() {
            self.result = change.result;
        }
        if change.exit_code.is_some() {
            self.exit_code = change.exit_code;
        }
        if change.exit_status.is_some() {
            self.exit_status = change.exit_status;
        }
    }

    /// How the new run ended: `None` while no new run was seen, or its
    /// main process was not seen to end with all three values.
    pub fn end(&self) -> Option<RunEnd> {
        self.main_start?;
        let exit_code = self.exit_code.filter(|c| *c != 0)?;
        Some(RunEnd {
            service_result: self.result?,
            exit_code,
            exit_status: self.exit_status?,
        })
    }
}

/// The watch a job's wait feeds with its unit's signals.
enum UnitWatch<'a> {
    /// A stop ([`StopWatch`]).
    Stop(&'a mut StopWatch),
    /// The start of a health-check unit ([`RunWatch`]).
    Run(&'a mut RunWatch),
}

/// Check a job path returned by a job call.
fn check_job_path(job: &str) -> Result<(), SystemdError> {
    if !job.starts_with(JOB_PATH_PREFIX) || job.len() > 512 {
        return Err(err("bad_job_path"));
    }
    Ok(())
}

/// The service `Result` values passed on; anything else is `unknown`.
pub fn service_result(s: &str) -> &'static str {
    const KNOWN: &[&str] = &[
        "success",
        "protocol",
        "timeout",
        "exit-code",
        "signal",
        "core-dump",
        "watchdog",
        "start-limit-hit",
        "resources",
        "oom-kill",
        "exec-condition",
    ];
    KNOWN
        .iter()
        .find(|k| **k == s)
        .copied()
        .unwrap_or("unknown")
}

/// `si_code` for a process that exited (`CLD_EXITED`).
const CLD_EXITED: i32 = 1;

/// What an action did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionOutcome {
    /// `ActiveState` after a restart or reload; `None` for the others.
    pub active_state: Option<String>,
    /// Unit file changes made by enable or disable (0 for the others).
    pub file_changes: usize,
    /// For a stop: how the unit's own signals said it ended, when they
    /// were seen ([`StopWatch`]); `None` otherwise.
    pub stop_end: Option<StopEnd>,
}

/// What a health-check unit run gave. A failing check is an outcome, not an
/// error; errors are for when the check could not be run or read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigTestOutcome {
    /// How the start job ended.
    pub job: JobResult,
    /// The service's `Result` (see [`service_result`]).
    pub service_result: &'static str,
    /// `ExecMainCode` (`si_code`: 1 exited, 2 killed, 3 dumped).
    pub exit_code: i32,
    /// `ExecMainStatus`: the exit status, or the signal number.
    pub exit_status: i32,
    /// `ExecMainStartTimestampMonotonic` moved forward: the values above
    /// belong to this start, not to an earlier run.
    pub ran: bool,
}

impl ConfigTestOutcome {
    /// The check passed: a new run, job `done`, result `success`, exited
    /// with 0.
    pub fn passed(&self) -> bool {
        self.ran
            && self.job == JobResult::Done
            && self.service_result == "success"
            && self.exit_code == CLD_EXITED
            && self.exit_status == 0
    }

    /// What the run says about the service, as [`Host::check`] codes
    /// (`pezate_exec::CHECK_VERDICTS` for the two verdicts):
    ///
    /// - passed: `Ok`;
    /// - systemd ended it for running too long (`Result=timeout`):
    ///   `check_timeout`, a verdict;
    /// - the check ran and failed (the launcher exited non-zero other than
    ///   [`LAUNCHER_EXIT_SETUP`]), or was killed by a signal:
    ///   `check_failed`, a verdict;
    /// - no new run (`healthcheck_not_run`), a start systemd refused or
    ///   could not set up (`start-limit-hit`, `resources`, an exit status
    ///   of systemd's own, 200 and up), or a bad profile or setup the
    ///   launcher refused ([`LAUNCHER_EXIT_SETUP`]):
    ///   `healthcheck_not_started`; or
    ///   anything else (`healthcheck_unexpected_result`): the check could
    ///   not be run.
    ///
    /// [`Host::check`]: pezate_exec::Host::check
    pub fn verdict(&self) -> Result<(), &'static str> {
        if !self.ran {
            return Err("healthcheck_not_run");
        }
        if self.passed() {
            return Ok(());
        }
        let ended = matches!(self.job, JobResult::Done | JobResult::Failed);
        match self.service_result {
            "timeout" if ended => Err("check_timeout"),
            "exit-code" if ended && self.exit_code == CLD_EXITED => {
                if self.exit_status > 0
                    && self.exit_status < SYSTEMD_EXIT_BASE
                    && self.exit_status != LAUNCHER_EXIT_SETUP
                {
                    Err("check_failed")
                } else {
                    Err("healthcheck_not_started")
                }
            }
            "signal" | "core-dump" | "oom-kill" | "watchdog" if ended => Err("check_failed"),
            "start-limit-hit" | "resources" | "exec-condition" => Err("healthcheck_not_started"),
            _ => Err("healthcheck_unexpected_result"),
        }
    }
}

/// Time left before `end`, capped at the per-call timeout.
fn call_timeout(end: Instant) -> Result<Duration, SystemdError> {
    end.checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .map(|d| d.min(TIMEOUT))
        .ok_or(err("deadline_exceeded"))
}

/// Time left before `end`, uncapped (for `Reload`, which may be slow).
fn time_left(end: Instant) -> Result<Duration, SystemdError> {
    end.checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or(err("deadline_exceeded"))
}

/// Match rules added: the receiver's token and the rule text sent to the bus.
type Subs = Vec<(Token, String)>;

impl Systemd {
    /// Restart, reload, stop, enable or disable `unit`, within `deadline`
    /// (see [`DEFAULT_DEADLINE`]).
    ///
    /// Restart, reload and stop queue a job (mode `fail`) and wait for
    /// it; restart and reload then read `ActiveState`, which is reported,
    /// not judged. Enable and disable change only symlinks for `unit`, then
    /// reload the manager if anything changed.
    pub fn unit_action(
        &mut self,
        action: UnitAction,
        unit: &str,
        deadline: Duration,
    ) -> Result<ActionOutcome, SystemdError> {
        check_action_unit(unit)?;
        let end = Instant::now() + deadline;
        match action {
            UnitAction::Restart | UnitAction::Reload => {
                let method = match action {
                    UnitAction::Restart => "RestartUnit",
                    _ => "ReloadUnit",
                };
                self.run_job(method, MODE_STEP, unit, end)?.into_result()?;
                Ok(ActionOutcome {
                    active_state: Some(self.active_state(unit)?),
                    file_changes: 0,
                    stop_end: None,
                })
            }
            UnitAction::Stop => {
                let (job, stop_end) = self.run_stop(unit, end)?;
                // The step's verdict is the job's alone, as before; what
                // the unit's signals said is only reported.
                job.into_result()?;
                Ok(ActionOutcome {
                    active_state: None,
                    file_changes: 0,
                    stop_end,
                })
            }
            UnitAction::Enable => self.unit_files(FileOp::Enable, unit, end),
            UnitAction::Disable => self.unit_files(FileOp::Disable, unit, end),
        }
    }

    /// Start the health-check unit for `profile` and read how its main
    /// process ended. Only `pezate-healthcheck@<profile>.service`, or
    /// `pezate-healthcheck-net@<profile>.service` when `net`, is ever
    /// started here; what it runs is set by root, not by the plan.
    ///
    /// The run must be new: `ExecMainStartTimestampMonotonic` must move
    /// forward, otherwise `healthcheck_not_run` when the job says `done`
    /// (for example, the unit was still active and the start was a no-op),
    /// and `ran` is false otherwise. [`ConfigTestOutcome::verdict`] reads
    /// the outcome.
    ///
    /// How the run ended is taken from the unit's signals during the job
    /// when they told it whole ([`RunWatch`]): after a run that ended
    /// well systemd unloads the unit, and the reads below would then find
    /// a unit that never ran. Without that (the signals were not seen, or
    /// not whole), the properties are read after the job as before, which
    /// finds a unit still loaded: one that failed, for example.
    pub fn config_test(
        &mut self,
        profile: &str,
        net: bool,
        deadline: Duration,
    ) -> Result<ConfigTestOutcome, SystemdError> {
        let unit = healthcheck_unit(profile, net)?;
        let end = Instant::now() + deadline;
        let before: u64 = self.read_service(&unit, "ExecMainStartTimestampMonotonic", end)?;
        let (job, seen) = self.run_check(&unit, before, end)?;
        if let Some(run) = seen {
            return Ok(run.outcome(job));
        }
        let after: u64 = self.read_service(&unit, "ExecMainStartTimestampMonotonic", end)?;
        if job == JobResult::Done && after <= before {
            return Err(err("healthcheck_not_run"));
        }
        let result: String = self.read_service(&unit, "Result", end)?;
        let exit_code: i32 = self.read_service(&unit, "ExecMainCode", end)?;
        let exit_status: i32 = self.read_service(&unit, "ExecMainStatus", end)?;
        Ok(ConfigTestOutcome {
            job,
            service_result: service_result(&result),
            exit_code,
            exit_status,
            ran: after > before,
        })
    }

    /// Start the rollback helper `unit` (`StartUnit`, mode `replace`) and
    /// wait for its job, up to `deadline` (see [`ROLLBACK_DEADLINE`]).
    /// Only a [`RollbackUnit`] can be started here. The start is sent again
    /// only when the bus says systemd's owner was gone (not delivered),
    /// never after a timeout (`deadline_exceeded`, `no_reply`): the job may
    /// be queued.
    pub fn start_rollback(
        &mut self,
        unit: &RollbackUnit,
        deadline: Duration,
    ) -> Result<JobResult, SystemdError> {
        // Checked again: the name is the only input.
        check_action_unit(unit.as_str())?;
        let end = Instant::now() + deadline;
        self.run_job("StartUnit", MODE_OWN, unit.as_str(), end)
    }

    /// Start the diff backup helper `unit` (`StartUnit`, mode `replace`)
    /// and wait for its job, as [`Systemd::start_rollback`] does: the
    /// deadline is [`DIFF_SAVE_DEADLINE`] or [`DIFF_RESTORE_DEADLINE`],
    /// and a start that timed out is never sent again (the helper may be
    /// running).
    pub fn start_diff(&mut self, unit: &DiffUnit) -> Result<JobResult, SystemdError> {
        check_action_unit(unit.as_str())?;
        let deadline = if unit.is_restore() {
            DIFF_RESTORE_DEADLINE
        } else {
            DIFF_SAVE_DEADLINE
        };
        let end = Instant::now() + deadline;
        self.run_job("StartUnit", MODE_OWN, unit.as_str(), end)
    }

    /// Start a [`FixedUnit`] (`StartUnit`, mode `replace`) and look for
    /// the end of its job for [`FIXED_JOB_LOOK`] at most; the run itself
    /// is not waited for. The name is resolved and checked first
    /// (`LoadUnit`, `Id`, `LoadState`, as for every action) and `Subscribe`
    /// is called, retried once on a new connection; the match rules for
    /// `JobRemoved` are added before `StartUnit`, so a job that ends at
    /// once is not missed. Only the signal naming the job path `StartUnit`
    /// returned decides ([`look_for_job_end`]). When the job ended other
    /// than `done`, the unit's `Result` is read (read only) for the word
    /// ([`fixed_failure_word`]). Nothing is reset or retried: a unit at
    /// its start limit stays there until a person resets it.
    ///
    /// The start is sent again only when the bus says systemd's owner was
    /// gone (not delivered), never after a timeout: the job may be queued.
    /// An error that says nothing was queued is returned (one before
    /// `StartUnit` was sent, `deadline_exceeded` included, or an error
    /// systemd or the bus answered it with). A `StartUnit` that was sent
    /// and got no answer in time, or lost its connection, is
    /// [`FixedStart::Unconfirmed`]: the unit may run. Once the job is
    /// queued, a look that fails is [`FixedStart::Running`].
    ///
    /// Every call to systemd here ends by `deadline`, and so does the wait
    /// for systemd's owner on a new connection
    /// ([`Systemd::reconnect_until`]).
    pub fn start_fixed(
        &mut self,
        unit: FixedUnit,
        deadline: Duration,
    ) -> Result<FixedStart, SystemdError> {
        // Checked again: the name is a constant, but this is the only gate
        // on what is started.
        let name = unit.as_str();
        check_action_unit(name)?;
        let end = Instant::now() + deadline;
        let mut sent_once = false;
        loop {
            self.read_retry_until(end, |s| {
                s.resolve_once(name, end)?;
                s.subscribe(end)
            })?;
            let (rx, subs) = self.watch()?;
            let job = match self.queue_fixed_start(name, end) {
                Ok(Ok(job)) => job,
                Ok(Err(word)) => {
                    self.unwatch(subs);
                    return Ok(FixedStart::Unconfirmed(word));
                }
                Err(e) => {
                    self.unwatch(subs);
                    if e.code == "owner_gone" && !sent_once {
                        sent_once = true;
                        self.reconnect_until(end)?;
                        continue;
                    }
                    return Err(e);
                }
            };
            let until = (Instant::now() + FIXED_JOB_LOOK).min(end);
            let seen = look_for_job_end(&job, name, until, |wait| self.poll_fixed(&rx, wait));
            self.unwatch(subs);
            return Ok(match seen {
                Ok(None) | Err(_) => FixedStart::Running,
                Ok(Some(Some(JobResult::Done))) => FixedStart::Done,
                Ok(Some(job_result)) => {
                    // Within the start's own deadline, like the look.
                    let result_end = (Instant::now() + FIXED_JOB_LOOK).min(end);
                    let unit_result: Option<String> = match job_result {
                        Some(JobResult::Failed) => self
                            .read_retry_until(result_end, |s| {
                                let path = s.resolve_once(name, result_end)?;
                                s.get(&path, SERVICE_IFACE, "Result", result_end)
                            })
                            .ok(),
                        _ => None,
                    };
                    FixedStart::Failed(fixed_failure_word(job_result, unit_result.as_deref()))
                }
            });
        }
    }

    /// The signals queued on `rx`; when there are none, let the connection
    /// receive for up to `wait`, then take what came.
    fn poll_fixed(
        &self,
        rx: &mpsc::Receiver<Message>,
        wait: Duration,
    ) -> Result<Vec<FixedSignal>, SystemdError> {
        let mut got = self.drain_fixed(rx)?;
        if got.is_empty() {
            self.conn
                .process(wait)
                .map_err(|_| err("bus_unavailable"))?;
            got = self.drain_fixed(rx)?;
        }
        Ok(got)
    }

    fn drain_fixed(&self, rx: &mpsc::Receiver<Message>) -> Result<Vec<FixedSignal>, SystemdError> {
        let mut got = Vec::new();
        while let Ok(msg) = rx.try_recv() {
            if let Some(sig) = self.classify(&msg)? {
                got.push(sig);
            }
        }
        Ok(got)
    }

    /// The `UnitFileState` of the timer of `unit` (`enabled`, `disabled`,
    /// `masked`, ...: read only, as systemd gives it). `LoadUnit` resolves
    /// the name; an alias (`Id` other than the name) is `unit_alias`, a
    /// timer systemd cannot find `no_such_unit`. A masked timer is read
    /// (its state is `masked`), not refused. Retried once on a new
    /// connection, all of it within [`FIXED_TIMER_READ_DEADLINE`]: a read
    /// not done by then is the error `deadline_exceeded` or `no_reply`.
    pub fn fixed_timer_state(&mut self, unit: FixedUnit) -> Result<String, SystemdError> {
        let timer = unit.timer();
        check_action_unit(timer)?;
        let end = Instant::now() + FIXED_TIMER_READ_DEADLINE;
        self.read_retry_until(end, |s| {
            let (path,): (Path<'static>,) = s.call(
                MANAGER,
                MANAGER_IFACE,
                "LoadUnit",
                (timer,),
                call_timeout(end)?,
            )?;
            if !path.starts_with(UNIT_PATH_PREFIX) || path.len() > 512 {
                return Err(err("bad_unit_path"));
            }
            let id: String = s.get(&path, UNIT_IFACE, "Id", end)?;
            let load_state: String = s.get(&path, UNIT_IFACE, "LoadState", end)?;
            if load_state == "not-found" {
                return Err(err("no_such_unit"));
            }
            if id != timer {
                return Err(err("unit_alias"));
            }
            s.get(&path, UNIT_IFACE, "UnitFileState", end)
        })
    }

    /// `LoadUnit` and the `Id` / `LoadState` checks; returns the unit path.
    /// Retried once on a new connection.
    pub fn resolve_unit(&mut self, unit: &str) -> Result<Path<'static>, SystemdError> {
        check_action_unit(unit)?;
        let end = Instant::now() + TIMEOUT * 2;
        self.read_retry(end, |s| s.resolve_once(unit, end))
    }

    fn read_retry<R>(
        &mut self,
        end: Instant,
        f: impl Fn(&Systemd) -> Result<R, SystemdError>,
    ) -> Result<R, SystemdError> {
        match f(self) {
            Err(e) if retry_read(e.code) => {
                call_timeout(end)?;
                *self = Systemd::connect()?;
                f(self)
            }
            other => other,
        }
    }

    /// [`Systemd::read_retry`] for `pezate check`: the new connection is
    /// made within `end` too ([`Systemd::reconnect_until`]).
    fn read_retry_until<R>(
        &mut self,
        end: Instant,
        f: impl Fn(&Systemd) -> Result<R, SystemdError>,
    ) -> Result<R, SystemdError> {
        match f(self) {
            Err(e) if retry_read(e.code) => {
                self.reconnect_until(end)?;
                f(self)
            }
            other => other,
        }
    }

    /// A new connection, waiting for the bus to name systemd's owner only
    /// as long as is left before `end` (`deadline_exceeded` when nothing
    /// is). Registering with the bus is the D-Bus library's own call, with
    /// its own reply timeout.
    fn reconnect_until(&mut self, end: Instant) -> Result<(), SystemdError> {
        *self = Systemd::connect_within(call_timeout(end)?)?;
        Ok(())
    }

    /// Send `StartUnit` (mode `replace`) for a [`FixedUnit`] and sort its
    /// answer three ways. `Ok(Ok(job))`: the job is queued. `Err`: nothing
    /// was queued (not sent because no time was left, or an error systemd
    /// or the bus answered with). `Ok(Err(word))`: sent, and whether it
    /// was queued is not known ([`fixed_unconfirmed_word`]; an answer that
    /// is not a job path is `bad_job_path`). Error names as
    /// org.freedesktop.systemd1(5) and the D-Bus specification give them;
    /// the message is never read.
    fn queue_fixed_start(
        &self,
        name: &str,
        end: Instant,
    ) -> Result<Result<Path<'static>, &'static str>, SystemdError> {
        let p = self
            .conn
            .with_proxy(self.owner.as_str(), MANAGER, call_timeout(end)?);
        let got: Result<(Path<'static>,), dbus::Error> =
            p.method_call(MANAGER_IFACE, "StartUnit", (name, MODE_OWN));
        match got {
            Ok((job,)) => Ok(check_job_path(&job).map(|()| job).map_err(|e| e.code)),
            Err(e) => match fixed_unconfirmed_word(e.name()) {
                Some(word) => Ok(Err(word)),
                None => Err(err(map_error_name(e.name()))),
            },
        }
    }

    fn call<A: AppendAll, R: ReadAll>(
        &self,
        path: &str,
        iface: &str,
        method: &str,
        args: A,
        timeout: Duration,
    ) -> Result<R, SystemdError> {
        let p = self.conn.with_proxy(self.owner.as_str(), path, timeout);
        p.method_call(iface, method, args)
            .map_err(|e| err(map_error_name(e.name())))
    }

    fn get<R: for<'b> dbus::arg::Get<'b> + 'static>(
        &self,
        path: &Path<'static>,
        iface: &str,
        prop: &str,
        end: Instant,
    ) -> Result<R, SystemdError> {
        let p = self
            .conn
            .with_proxy(self.owner.as_str(), path.clone(), call_timeout(end)?);
        p.get(iface, prop)
            .map_err(|e| err(map_error_name(e.name())))
    }

    fn resolve_once(&self, unit: &str, end: Instant) -> Result<Path<'static>, SystemdError> {
        let (path,): (Path<'static>,) = self.call(
            MANAGER,
            MANAGER_IFACE,
            "LoadUnit",
            (unit,),
            call_timeout(end)?,
        )?;
        if !path.starts_with(UNIT_PATH_PREFIX) || path.len() > 512 {
            return Err(err("bad_unit_path"));
        }
        let id: String = self.get(&path, UNIT_IFACE, "Id", end)?;
        let load_state: String = self.get(&path, UNIT_IFACE, "LoadState", end)?;
        check_loaded(unit, &id, &load_state)?;
        Ok(path)
    }

    /// One look for a `unit_inactive` check
    /// ([`crate::systemd::Systemd::inactive_state`]), retried once on a new
    /// connection. Reads only: `LoadUnit` (as [`Systemd::resolve_unit`];
    /// it loads the unit's configuration, and does not start it or queue a
    /// job: to be confirmed on a test VM), the unit's `Id`, `LoadState`,
    /// `ActiveState`, `SubState` and `TriggeredBy`, a loaded service's
    /// `Result`, the `ActiveState` of each `TriggeredBy` unit with
    /// `GetUnit` (one systemd has not loaded is not running), and
    /// `GetUnitProcesses(s name) -> a(sus)`, of which only the count is
    /// kept. Names and signatures as org.freedesktop.systemd1(5) gives
    /// them. `GetUnitProcesses` is asked last, after the states were
    /// read, and its D-Bus error name is judged with them
    /// ([`crate::systemd::processes_after`]: a stopped unit systemd has
    /// released answers `NoSuchUnit`, an error name observed on a test VM,
    /// not listed in the man page).
    pub(crate) fn read_inactive_retry(&mut self, unit: &str) -> Result<InactiveRead, SystemdError> {
        check_action_unit(unit)?;
        let end = Instant::now() + TIMEOUT * 2;
        self.read_retry(end, |s| s.read_inactive_once(unit, end))
    }

    fn read_inactive_once(&self, unit: &str, end: Instant) -> Result<InactiveRead, SystemdError> {
        let (path,): (Path<'static>,) = self.call(
            MANAGER,
            MANAGER_IFACE,
            "LoadUnit",
            (unit,),
            call_timeout(end)?,
        )?;
        if !path.starts_with(UNIT_PATH_PREFIX) || path.len() > 512 {
            return Err(err("bad_unit_path"));
        }
        let mut r = InactiveRead {
            id: self.get(&path, UNIT_IFACE, "Id", end)?,
            load_state: self.get(&path, UNIT_IFACE, "LoadState", end)?,
            ..InactiveRead::default()
        };
        // Judged without the rest.
        if r.load_state == "not-found" || r.id != unit {
            return Ok(r);
        }
        r.active_state = self.get(&path, UNIT_IFACE, "ActiveState", end)?;
        r.sub_state = self.get(&path, UNIT_IFACE, "SubState", end)?;
        if r.load_state == "loaded" && unit.ends_with(".service") {
            r.result = Some(self.get(&path, SERVICE_IFACE, "Result", end)?);
        }
        let triggers: Vec<String> = self.get(&path, UNIT_IFACE, "TriggeredBy", end)?;
        r.triggered_by_active = triggers_may_run(&triggers, |t| self.may_run(t, end))?;
        type Process = (String, u32, String);
        let p = self
            .conn
            .with_proxy(self.owner.as_str(), MANAGER, call_timeout(end)?);
        let got: Result<(Vec<Process>,), dbus::Error> =
            p.method_call(MANAGER_IFACE, "GetUnitProcesses", (unit,));
        // The error's name only, never its message.
        let reply = match &got {
            Ok((procs,)) => Ok(procs.len()),
            Err(e) => Err(e.name()),
        };
        r.processes = processes_after(unit, &r, reply)?;
        Ok(r)
    }

    /// Whether the unit `name` (from a `TriggeredBy` list, a plain unit
    /// name: [`triggers_may_run`] checked it) is neither `inactive` nor
    /// `failed`. A unit systemd has not loaded is not running; a name that
    /// is not a plain unit name counts as running.
    fn may_run(&self, name: &str, end: Instant) -> Result<bool, SystemdError> {
        if pezate_plan_model::check_unit_name(name).is_err() {
            return Ok(true);
        }
        let got: Result<(Path<'static>,), SystemdError> = self.call(
            MANAGER,
            MANAGER_IFACE,
            "GetUnit",
            (name,),
            call_timeout(end)?,
        );
        let path = match got {
            Ok((p,)) => p,
            Err(e) if e.code == "no_such_unit" => return Ok(false),
            Err(e) => return Err(e),
        };
        if !path.starts_with(UNIT_PATH_PREFIX) || path.len() > 512 {
            return Err(err("bad_unit_path"));
        }
        let state: String = self.get(&path, UNIT_IFACE, "ActiveState", end)?;
        Ok(!matches!(state.as_str(), "inactive" | "failed"))
    }

    fn read_service<R: for<'b> dbus::arg::Get<'b> + 'static>(
        &mut self,
        unit: &str,
        prop: &str,
        end: Instant,
    ) -> Result<R, SystemdError> {
        self.read_retry(end, |s| {
            let path = s.resolve_once(unit, end)?;
            s.get(&path, SERVICE_IFACE, prop, end)
        })
    }

    /// Resolve and subscribe (reads, retried once), add the match rules,
    /// queue the job and wait for it. The job call is sent again only if
    /// the owner was gone, so the first was not delivered.
    fn run_job(
        &mut self,
        method: &str,
        mode: &str,
        unit: &str,
        end: Instant,
    ) -> Result<JobResult, SystemdError> {
        let mut sent_once = false;
        loop {
            self.read_retry(end, |s| {
                s.resolve_once(unit, end)?;
                s.subscribe(end)
            })?;
            let (rx, subs) = self.watch()?;
            let got = self.queue_and_wait(method, mode, unit, end, &rx);
            self.unwatch(subs);
            match got {
                Err(e) if e.code == "owner_gone" && !sent_once => {
                    sent_once = true;
                    *self = Systemd::connect()?;
                }
                other => return other,
            }
        }
    }

    /// [`Systemd::run_job`] for `StopUnit` (mode `fail`), also watching
    /// the unit's `PropertiesChanged` ([`StopWatch`]): the path is the one
    /// `LoadUnit` gave for `unit`, the sender systemd's unique owner, and
    /// the match rules are added before `StopUnit` is sent.
    fn run_stop(
        &mut self,
        unit: &str,
        end: Instant,
    ) -> Result<(JobResult, Option<StopEnd>), SystemdError> {
        let mut sent_once = false;
        loop {
            let path = self.read_retry(end, |s| {
                let path = s.resolve_once(unit, end)?;
                s.subscribe(end)?;
                Ok(path)
            })?;
            let (rx, subs) = self.watch_unit(Some(&path))?;
            let mut stop = StopWatch::default();
            let got = self.queue_and_wait_with(
                "StopUnit",
                MODE_STEP,
                unit,
                end,
                &rx,
                Some((&path, UnitWatch::Stop(&mut stop))),
            );
            self.unwatch(subs);
            match got {
                Err(e) if e.code == "owner_gone" && !sent_once => {
                    sent_once = true;
                    *self = Systemd::connect()?;
                }
                other => return other.map(|r| (r, stop.end())),
            }
        }
    }

    /// [`Systemd::run_job`] for `StartUnit` (mode `replace`) of a
    /// health-check unit, also watching the unit's `PropertiesChanged`
    /// ([`RunWatch`]), as [`Systemd::run_stop`] does: the path is the one
    /// `LoadUnit` gave for `unit`, the sender systemd's unique owner, and
    /// the match rules are added before `StartUnit` is sent. `before` is
    /// the unit's `ExecMainStartTimestampMonotonic` read before this.
    /// Only signals are read; nothing more is asked of systemd.
    fn run_check(
        &mut self,
        unit: &str,
        before: u64,
        end: Instant,
    ) -> Result<(JobResult, Option<RunEnd>), SystemdError> {
        let mut sent_once = false;
        loop {
            let path = self.read_retry(end, |s| {
                let path = s.resolve_once(unit, end)?;
                s.subscribe(end)?;
                Ok(path)
            })?;
            let (rx, subs) = self.watch_unit(Some(&path))?;
            let mut run = RunWatch::new(before);
            let got = self.queue_and_wait_with(
                "StartUnit",
                MODE_OWN,
                unit,
                end,
                &rx,
                Some((&path, UnitWatch::Run(&mut run))),
            );
            if matches!(got, Ok(JobResult::Done)) && run.end().is_none() {
                self.look_on(&rx, &path, &mut run, end);
            }
            self.unwatch(subs);
            match got {
                Err(e) if e.code == "owner_gone" && !sent_once => {
                    sent_once = true;
                    *self = Systemd::connect()?;
                }
                other => return other.map(|r| (r, run.end())),
            }
        }
    }

    /// After a start job that ended `done` while `run` has not seen how
    /// the new run ended: go on reading the unit's signals, for
    /// [`RUN_END_LOOK`] at most and never past `end`, until it has. Any
    /// failure of the connection just ends the look.
    fn look_on(
        &self,
        rx: &mpsc::Receiver<Message>,
        unit_path: &str,
        run: &mut RunWatch,
        end: Instant,
    ) {
        let until = (Instant::now() + RUN_END_LOOK).min(end);
        loop {
            while let Ok(msg) = rx.try_recv() {
                if let Some(RunSignal::Changed(change)) = self.classify_run(&msg, unit_path) {
                    run.see_change(&change);
                }
            }
            let left = until.saturating_duration_since(Instant::now());
            if run.end().is_some() || left.is_zero() {
                return;
            }
            if self
                .conn
                .process(left.min(Duration::from_millis(100)))
                .is_err()
            {
                return;
            }
        }
    }

    /// `Subscribe`, so that `JobRemoved` is sent. Already subscribed (on
    /// this private connection) is fine.
    fn subscribe(&self, end: Instant) -> Result<(), SystemdError> {
        let p = self
            .conn
            .with_proxy(self.owner.as_str(), MANAGER, call_timeout(end)?);
        let got: Result<(), dbus::Error> = p.method_call(MANAGER_IFACE, "Subscribe", ());
        match got {
            Ok(()) => Ok(()),
            Err(e) if e.name() == Some("org.freedesktop.systemd1.AlreadySubscribed") => Ok(()),
            Err(e) => Err(err(map_error_name(e.name()))),
        }
    }

    /// Match `JobRemoved` from the owner on the manager path, and the bus
    /// driver's `NameOwnerChanged` for systemd's name.
    fn watch(&self) -> Result<(mpsc::Receiver<Message>, Subs), SystemdError> {
        self.watch_unit(None)
    }

    /// [`Systemd::watch`], and with `unit_path` (a stop, or the start of a
    /// health-check unit) also `JobNew`
    /// from the owner on the manager path and `PropertiesChanged` from the
    /// owner on exactly `unit_path`, all on one channel, in the order they
    /// arrive.
    fn watch_unit(
        &self,
        unit_path: Option<&Path<'static>>,
    ) -> Result<(mpsc::Receiver<Message>, Subs), SystemdError> {
        let manager_rule = |member: &'static str| -> Result<MatchRule<'static>, SystemdError> {
            let owner = BusName::new(self.owner.clone()).map_err(|_| err("bad_owner"))?;
            let manager = Path::new(MANAGER).map_err(|_| err("bus_unavailable"))?;
            let iface = Interface::new(MANAGER_IFACE).map_err(|_| err("bus_unavailable"))?;
            let member = Member::new(member).map_err(|_| err("bus_unavailable"))?;
            Ok(MatchRule::new()
                .with_type(MessageType::Signal)
                .with_strict_sender(owner)
                .with_path(manager)
                .with_interface(iface)
                .with_member(member))
        };
        let job_rule = manager_rule("JobRemoved")?;
        let job_str = job_rule.match_str();

        let driver = BusName::new(DBUS_NAME).map_err(|_| err("bus_unavailable"))?;
        let driver_path = Path::new(DBUS_PATH).map_err(|_| err("bus_unavailable"))?;
        let driver_iface = Interface::new(DBUS_NAME).map_err(|_| err("bus_unavailable"))?;
        let noc_rule = MatchRule::new()
            .with_type(MessageType::Signal)
            .with_strict_sender(driver)
            .with_path(driver_path)
            .with_interface(driver_iface);
        // arg0 narrows it on the bus; MatchRule has no field for it, so the
        // name is checked again on arrival.
        let noc_str = format!(
            "{},member='NameOwnerChanged',arg0='{}'",
            noc_rule.match_str(),
            NAME
        );

        let mut rules = vec![(job_rule, job_str), (noc_rule, noc_str)];
        if let Some(path) = unit_path {
            let new_rule = manager_rule("JobNew")?;
            let new_str = new_rule.match_str();
            rules.push((new_rule, new_str));
            let owner = BusName::new(self.owner.clone()).map_err(|_| err("bad_owner"))?;
            let iface = Interface::new(PROPERTIES_IFACE).map_err(|_| err("bus_unavailable"))?;
            let member = Member::new("PropertiesChanged").map_err(|_| err("bus_unavailable"))?;
            let props_rule = MatchRule::new()
                .with_type(MessageType::Signal)
                .with_strict_sender(owner)
                .with_path(path.clone())
                .with_interface(iface)
                .with_member(member);
            let props_str = props_rule.match_str();
            rules.push((props_rule, props_str));
        }

        let (sender, rx) = mpsc::channel::<Message>();
        let mut subs: Subs = Vec::new();
        for (rule, s) in rules {
            if self.conn.add_match_no_cb(&s).is_err() {
                self.unwatch(subs);
                return Err(err("bus_unavailable"));
            }
            let tx = sender.clone();
            let token = self.conn.start_receive(
                rule,
                Box::new(move |msg: Message, _: &Connection| {
                    let _ = tx.send(msg);
                    true
                }),
            );
            subs.push((token, s));
        }
        Ok((rx, subs))
    }

    fn unwatch(&self, subs: Subs) {
        for (token, rule) in subs {
            // Best effort: the bus forgets the rule when we disconnect anyway.
            let _ = self.conn.stop_receive(token);
            let _ = self.conn.remove_match_no_cb(&rule);
        }
    }

    /// Send the job call and check the job path it answers with. Nothing
    /// is waited for here.
    fn queue_job(
        &self,
        method: &str,
        mode: &str,
        unit: &str,
        end: Instant,
    ) -> Result<Path<'static>, SystemdError> {
        let (job,): (Path<'static>,) = self.call(
            MANAGER,
            MANAGER_IFACE,
            method,
            (unit, mode),
            call_timeout(end)?,
        )?;
        check_job_path(&job)?;
        Ok(job)
    }

    /// [`Systemd::queue_job`], then wait for its `JobRemoved`.
    fn queue_and_wait(
        &self,
        method: &str,
        mode: &str,
        unit: &str,
        end: Instant,
        rx: &mpsc::Receiver<Message>,
    ) -> Result<JobResult, SystemdError> {
        self.queue_and_wait_with(method, mode, unit, end, rx, None)
    }

    /// [`Systemd::queue_and_wait`]; with `watch`, the unit's path and the
    /// watch fed with the signals of that path and with `JobNew`, in the
    /// order they arrive, until our `JobRemoved` (none after it is read
    /// here).
    fn queue_and_wait_with(
        &self,
        method: &str,
        mode: &str,
        unit: &str,
        end: Instant,
        rx: &mpsc::Receiver<Message>,
        mut watch: Option<(&Path<'static>, UnitWatch<'_>)>,
    ) -> Result<JobResult, SystemdError> {
        let job = self.queue_job(method, mode, unit, end)?;
        loop {
            // Signals that came in while the call was waiting for its reply
            // are queued on the connection and delivered by `process`.
            while let Ok(msg) = rx.try_recv() {
                if let Some((path, watch)) = watch.as_mut() {
                    let taken = match watch {
                        UnitWatch::Stop(stop) => self
                            .classify_stop(&msg, path)
                            .map(|sig| stop.see(&sig, &job))
                            .is_some(),
                        UnitWatch::Run(run) => self
                            .classify_run(&msg, path)
                            .map(|sig| run.see(&sig, &job))
                            .is_some(),
                    };
                    if taken {
                        continue;
                    }
                }
                if let Some(r) = self.handle(&msg, &job, unit)? {
                    return Ok(r);
                }
            }
            let left = end
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or(err("deadline_exceeded"))?;
            self.conn
                .process(left.min(Duration::from_secs(1)))
                .map_err(|_| err("bus_unavailable"))?;
        }
    }

    /// One incoming message: `Some` when it is our job's `JobRemoved`.
    fn handle(
        &self,
        msg: &Message,
        job: &Path<'static>,
        unit: &str,
    ) -> Result<Option<JobResult>, SystemdError> {
        match self.classify(msg)? {
            Some(FixedSignal::OwnerChanged) => Err(err("owner_changed")),
            Some(FixedSignal::JobRemoved(path, got_unit, result)) => {
                if path != **job {
                    return Ok(None);
                }
                if got_unit != unit {
                    return Err(err("job_unit_mismatch"));
                }
                JobResult::parse(&result).map(Some)
            }
            None => Ok(None),
        }
    }

    /// One incoming message as a signal we listen to: `JobRemoved` sent by
    /// systemd's unique owner on the manager path, or the bus driver's
    /// `NameOwnerChanged` for systemd's name. Anything else is `None`.
    fn classify(&self, msg: &Message) -> Result<Option<FixedSignal>, SystemdError> {
        if msg.msg_type() != MessageType::Signal {
            return Ok(None);
        }
        let sender = msg.sender();
        let member = msg.member();
        let member = member.as_deref().unwrap_or("");
        let interface = msg.interface();
        let interface = interface.as_deref().unwrap_or("");
        let msg_path = msg.path();
        let msg_path = msg_path.as_deref().unwrap_or("");

        if sender.as_deref() == Some(DBUS_NAME)
            && msg_path == DBUS_PATH
            && interface == DBUS_NAME
            && member == "NameOwnerChanged"
        {
            if let Ok((name, _old, _new)) = msg.read3::<&str, &str, &str>() {
                if name == NAME {
                    return Ok(Some(FixedSignal::OwnerChanged));
                }
            }
            return Ok(None);
        }
        if sender.as_deref() != Some(self.owner.as_str())
            || msg_path != MANAGER
            || interface != MANAGER_IFACE
            || member != "JobRemoved"
        {
            return Ok(None);
        }
        let (_id, path, got_unit, result) = msg
            .read4::<u32, Path, &str, &str>()
            .map_err(|_| err("bad_signal"))?;
        Ok(Some(FixedSignal::JobRemoved(
            path.to_string(),
            got_unit.to_string(),
            result.to_string(),
        )))
    }

    /// One incoming message as a signal of a stop's watch: `JobNew` from
    /// systemd's unique owner on the manager path, or `PropertiesChanged`
    /// from that owner on exactly `unit_path` ([`unit_change`]). Anything
    /// else, or a body that cannot be read, is `None` (then
    /// [`Systemd::handle`] looks at it).
    fn classify_stop(&self, msg: &Message, unit_path: &str) -> Option<StopSignal> {
        if msg.msg_type() != MessageType::Signal {
            return None;
        }
        let sender = msg.sender();
        let member = msg.member();
        let member = member.as_deref().unwrap_or("");
        let interface = msg.interface();
        let interface = interface.as_deref().unwrap_or("");
        let msg_path = msg.path();
        let msg_path = msg_path.as_deref().unwrap_or("");
        let from = SignalFrom {
            sender: sender.as_deref(),
            path: msg_path,
            interface,
            member,
        };
        if from.sender == Some(self.owner.as_str())
            && from.path == MANAGER
            && from.interface == MANAGER_IFACE
            && from.member == "JobNew"
        {
            let (_id, job, _unit) = msg.read3::<u32, Path, &str>().ok()?;
            return Some(StopSignal::JobNew(job.to_string()));
        }
        if from.member != "PropertiesChanged" {
            return None;
        }
        let (changed_iface, props, _invalidated) =
            msg.read3::<&str, dbus::arg::PropMap, Vec<String>>().ok()?;
        let read = |name: &str| props.get(name).and_then(|v| v.0.as_str());
        let values = [
            ("ActiveState", read("ActiveState")),
            ("Result", read("Result")),
        ];
        unit_change(&from, &self.owner, unit_path, changed_iface, &values)
    }

    /// One incoming message as a signal of a health-check run's watch:
    /// `JobNew` from systemd's unique owner on the manager path, or
    /// `PropertiesChanged` from that owner on exactly `unit_path`
    /// ([`run_change`]), each property taken only with its documented
    /// type. Anything else, or a body that cannot be read, is `None`
    /// (then [`Systemd::handle`] looks at it).
    fn classify_run(&self, msg: &Message, unit_path: &str) -> Option<RunSignal> {
        if msg.msg_type() != MessageType::Signal {
            return None;
        }
        let sender = msg.sender();
        let member = msg.member();
        let member = member.as_deref().unwrap_or("");
        let interface = msg.interface();
        let interface = interface.as_deref().unwrap_or("");
        let msg_path = msg.path();
        let msg_path = msg_path.as_deref().unwrap_or("");
        let from = SignalFrom {
            sender: sender.as_deref(),
            path: msg_path,
            interface,
            member,
        };
        if from.sender == Some(self.owner.as_str())
            && from.path == MANAGER
            && from.interface == MANAGER_IFACE
            && from.member == "JobNew"
        {
            let (_id, job, _unit) = msg.read3::<u32, Path, &str>().ok()?;
            return Some(RunSignal::JobNew(job.to_string()));
        }
        if from.member != "PropertiesChanged" {
            return None;
        }
        let (changed_iface, props, _invalidated) =
            msg.read3::<&str, dbus::arg::PropMap, Vec<String>>().ok()?;
        let change = RunChange {
            main_start: prop_cast::<u64>(&props, "ExecMainStartTimestampMonotonic").copied(),
            result: prop_cast::<String>(&props, "Result").map(|s| service_result(s)),
            exit_code: prop_cast::<i32>(&props, "ExecMainCode").copied(),
            exit_status: prop_cast::<i32>(&props, "ExecMainStatus").copied(),
        };
        run_change(&from, &self.owner, unit_path, changed_iface, change)
    }

    fn unit_files(
        &mut self,
        op: FileOp,
        unit: &str,
        end: Instant,
    ) -> Result<ActionOutcome, SystemdError> {
        let mut sent_once = false;
        let changes = loop {
            self.read_retry(end, |s| s.resolve_once(unit, end).map(|_| ()))?;
            let files = vec![unit];
            let got: Result<Vec<(String, String, String)>, SystemdError> = match op {
                FileOp::Enable => self
                    .call(
                        MANAGER,
                        MANAGER_IFACE,
                        "EnableUnitFiles",
                        (files, false, false),
                        call_timeout(end)?,
                    )
                    .and_then(|(install_info, changes): (bool, Vec<_>)| {
                        if install_info {
                            Ok(changes)
                        } else {
                            Err(err("no_install_info"))
                        }
                    }),
                FileOp::Disable => self
                    .call(
                        MANAGER,
                        MANAGER_IFACE,
                        "DisableUnitFiles",
                        (files, false),
                        call_timeout(end)?,
                    )
                    .map(|(changes,): (Vec<_>,)| changes),
            };
            match got {
                Err(e) if e.code == "owner_gone" && !sent_once => {
                    sent_once = true;
                    *self = Systemd::connect()?;
                }
                other => break other?,
            }
        };
        // Reported, not undone; the manager is not reloaded either.
        check_unit_file_changes(unit, op, &changes)?;
        if !changes.is_empty() {
            let got: Result<(), SystemdError> =
                self.call(MANAGER, MANAGER_IFACE, "Reload", (), time_left(end)?);
            got.map_err(|e| match e.code {
                "no_reply" => err("daemon_reload_no_reply"),
                _ => err("daemon_reload_failed"),
            })?;
        }
        Ok(ActionOutcome {
            active_state: None,
            file_changes: changes.len(),
            stop_end: None,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    fn ch(kind: &str, file: &str, dest: &str) -> (String, String, String) {
        (kind.into(), file.into(), dest.into())
    }

    #[test]
    fn fixed_units_are_the_two_check_units_only() {
        let names: Vec<&str> = FixedUnit::ALL.iter().map(|u| u.as_str()).collect();
        assert_eq!(names, ["pezate-fetch.service", "pezate-scan.service"]);
        let timers: Vec<&str> = FixedUnit::ALL.iter().map(|u| u.timer()).collect();
        assert_eq!(timers, ["pezate-fetch.timer", "pezate-scan.timer"]);
        for u in FixedUnit::ALL {
            check_action_unit(u.as_str()).unwrap();
            check_action_unit(u.timer()).unwrap();
            assert!(!u.as_str().contains('@'));
        }
        // The enum is closed: every variant is listed in ALL (a new one
        // would fail to compile here until it is).
        for u in FixedUnit::ALL {
            match u {
                FixedUnit::Fetch | FixedUnit::Scan => {}
            }
        }
    }

    /// The body of a method of this file, from its `pub fn` line to the
    /// closing brace at the same indent.
    fn method_body(name: &str) -> &'static str {
        let src = include_str!("systemd_actions.rs");
        let head = format!("    pub fn {name}(");
        let start = src.find(&head).unwrap();
        let len = src[start..].find("\n    }\n").unwrap();
        &src[start..start + len]
    }

    /// [`method_body`] for a private method, from its `fn` name on.
    fn private_body(name: &str) -> &'static str {
        let src = include_str!("systemd_actions.rs");
        let head = format!("\n    fn {name}");
        let start = src.find(&head).unwrap();
        let len = src[start..].find("\n    }\n").unwrap();
        &src[start..start + len]
    }

    #[test]
    fn start_fixed_listens_before_it_starts_and_looks_briefly() {
        let body = method_body("start_fixed");
        // Subscribed and the match rules added before StartUnit.
        let sub = body.find("s.subscribe(end)").unwrap();
        let watch = body.find("self.watch()").unwrap();
        let start = body.find("self.queue_fixed_start(name, end)").unwrap();
        assert!(sub < start && watch < start);
        // A short look, within the start's own deadline; the run is not
        // waited for.
        assert!(body.contains("Instant::now() + FIXED_JOB_LOOK).min(end)"));
        assert!(body.contains("look_for_job_end(&job, name, until"));
        for never in ["queue_and_wait", "run_job", "ResetFailedUnit", "StopUnit"] {
            assert!(!body.contains(never), "{never}");
        }
        // Reads only after the start: the unit's Result.
        assert!(body.contains("s.get(&path, SERVICE_IFACE, \"Result\", result_end)"));
        assert!(body.contains("check_action_unit(name)"));
        assert!(body.contains("resolve_once(name, end)"));
        assert!(FIXED_JOB_LOOK <= Duration::from_secs(5));
        assert!(FIXED_JOB_LOOK < FIXED_START_DEADLINE);
        // The wait stays with the job actions that need it.
        assert!(method_body("start_rollback").contains("run_job(\"StartUnit\", MODE_OWN"));
        // Reads only for the timer.
        let timer = method_body("fixed_timer_state");
        for never in ["StartUnit", "StopUnit", "EnableUnitFiles", "queue_job"] {
            assert!(!timer.contains(never), "{never}");
        }
        assert!(timer.contains("\"UnitFileState\""));
    }

    #[test]
    fn the_check_deadlines_are_its_own_and_add_up() {
        // Each start covers its short look and the read of the Result.
        assert!(FIXED_JOB_LOOK * 2 < FIXED_START_DEADLINE);
        // The sum is made of the constants, per unit.
        assert_eq!(FixedUnit::ALL.len(), 2);
        assert_eq!(
            FIXED_CHECK_WORST_CASE,
            FIXED_CONNECT_DEADLINE + (FIXED_TIMER_READ_DEADLINE + FIXED_START_DEADLINE) * 2
        );
        assert_eq!(FIXED_CHECK_WORST_CASE, Duration::from_secs(95));
        // The other callers keep the shared timeout.
        assert_eq!(TIMEOUT, Duration::from_secs(25));
        assert_eq!(FIXED_CONNECT_DEADLINE, TIMEOUT);
        assert!(include_str!("systemd.rs").contains(
            "pub fn connect() -> Result<Systemd, SystemdError> {\n        \
             Systemd::connect_within(TIMEOUT)\n    }"
        ));
        // The timer read and the start use the check's deadlines, and
        // their new connections are made within them.
        let timer = method_body("fixed_timer_state");
        assert!(timer.contains("Instant::now() + FIXED_TIMER_READ_DEADLINE"));
        assert!(!timer.contains("TIMEOUT * 2"));
        assert!(timer.contains("self.read_retry_until(end, "));
        let start = method_body("start_fixed");
        assert!(start.contains("let end = Instant::now() + deadline;"));
        assert!(start.contains("self.reconnect_until(end)?"));
        for body in [timer, start] {
            assert!(!body.contains("Systemd::connect()"));
            assert!(!body.contains("self.read_retry(") && !body.contains("read_service("));
        }
        let again = private_body("reconnect_until");
        assert!(again.contains("Systemd::connect_within(call_timeout(end)?)"));
        assert!(private_body("read_retry_until").contains("self.reconnect_until(end)?"));
    }

    #[test]
    fn a_start_with_no_answer_is_unconfirmed_and_a_refusal_is_not() {
        for name in [
            "org.freedesktop.DBus.Error.NoReply",
            "org.freedesktop.DBus.Error.Timeout",
            "org.freedesktop.DBus.Error.TimedOut",
        ] {
            assert_eq!(fixed_unconfirmed_word(Some(name)), Some("no_reply"));
        }
        assert_eq!(
            fixed_unconfirmed_word(Some("org.freedesktop.DBus.Error.Disconnected")),
            Some("bus_disconnected")
        );
        assert_eq!(fixed_unconfirmed_word(None), Some("bus_disconnected"));
        // systemd or the bus answered: nothing was queued.
        for name in [
            "org.freedesktop.systemd1.NoSuchUnit",
            "org.freedesktop.systemd1.UnitMasked",
            "org.freedesktop.systemd1.LoadFailed",
            "org.freedesktop.systemd1.ShuttingDown",
            "org.freedesktop.DBus.Error.AccessDenied",
            "org.freedesktop.DBus.Error.ServiceUnknown",
            "org.freedesktop.DBus.Error.NameHasNoOwner",
            "org.freedesktop.DBus.Error.InvalidArgs",
            "",
        ] {
            assert_eq!(fixed_unconfirmed_word(Some(name)), None, "{name}");
        }
        for w in ["no_reply", "bus_disconnected", "bad_job_path"] {
            assert!(FIXED_UNCONFIRMED_WORDS.contains(&w), "{w}");
        }
        assert_eq!(FIXED_UNCONFIRMED_WORDS.len(), 3);
        // Sorted before anything else is done with the answer: a start
        // that may be queued is never an error, and is not sent again.
        let body = method_body("start_fixed");
        let unconfirmed = body
            .find("return Ok(FixedStart::Unconfirmed(word));")
            .unwrap();
        let resend = body.find("e.code == \"owner_gone\" && !sent_once").unwrap();
        assert!(unconfirmed < resend);
        let send = private_body("queue_fixed_start");
        assert!(send.contains("call_timeout(end)?"));
        assert!(send.contains("check_job_path(&job)"));
        assert!(send.contains("fixed_unconfirmed_word(e.name())"));
    }

    const JOB: &str = "/org/freedesktop/systemd1/job/7";
    const FETCH: &str = "pezate-fetch.service";

    fn removed(job: &str, unit: &str, result: &str) -> FixedSignal {
        FixedSignal::JobRemoved(job.into(), unit.into(), result.into())
    }

    /// A fake source: one batch of signals per poll, then nothing.
    fn batches(
        mut b: Vec<Vec<FixedSignal>>,
    ) -> impl FnMut(Duration) -> Result<Vec<FixedSignal>, SystemdError> {
        b.reverse();
        move |_| Ok(b.pop().unwrap_or_default())
    }

    #[test]
    fn a_job_that_ended_before_the_look_is_seen() {
        // The bound has already passed: the signals queued since the match
        // rules were added are still read once.
        let past = Instant::now();
        for (result, want) in [
            ("done", Some(JobResult::Done)),
            ("failed", Some(JobResult::Failed)),
            ("dependency", Some(JobResult::Dependency)),
            ("whatever", None),
        ] {
            let got = look_for_job_end(
                JOB,
                FETCH,
                past,
                batches(vec![vec![removed(JOB, FETCH, result)]]),
            )
            .unwrap();
            assert_eq!(got, Some(want), "{result}");
        }
    }

    #[test]
    fn another_jobs_signal_never_decides() {
        let soon = Instant::now() + Duration::from_millis(20);
        let other = "/org/freedesktop/systemd1/job/8";
        let got = look_for_job_end(
            JOB,
            FETCH,
            soon,
            batches(vec![vec![
                removed(other, FETCH, "failed"),
                removed(other, "pezate-scan.service", "done"),
            ]]),
        )
        .unwrap();
        assert_eq!(got, None);
        // Ours after another's: ours decides.
        let later = Instant::now() + Duration::from_secs(2);
        let got = look_for_job_end(
            JOB,
            FETCH,
            later,
            batches(vec![
                vec![removed(other, FETCH, "done")],
                vec![removed(JOB, FETCH, "failed")],
            ]),
        )
        .unwrap();
        assert_eq!(got, Some(Some(JobResult::Failed)));
    }

    #[test]
    fn a_job_still_running_at_the_bound_is_not_ended() {
        let soon = Instant::now() + Duration::from_millis(20);
        assert_eq!(
            look_for_job_end(JOB, FETCH, soon, batches(vec![])).unwrap(),
            None
        );
    }

    #[test]
    fn a_bad_or_lost_signal_is_an_error() {
        let soon = Instant::now() + Duration::from_millis(20);
        let e = look_for_job_end(
            JOB,
            FETCH,
            soon,
            batches(vec![vec![removed(JOB, "x.service", "done")]]),
        )
        .unwrap_err();
        assert_eq!(e.code, "job_unit_mismatch");
        let e = look_for_job_end(
            JOB,
            FETCH,
            soon,
            batches(vec![vec![FixedSignal::OwnerChanged]]),
        )
        .unwrap_err();
        assert_eq!(e.code, "owner_changed");
        let e = look_for_job_end(JOB, FETCH, soon, |_| Err(err("bus_unavailable"))).unwrap_err();
        assert_eq!(e.code, "bus_unavailable");
    }

    const OWNER: &str = ":1.1";
    const UNIT_PATH: &str = "/org/freedesktop/systemd1/unit/legacy_2dftp_2eservice";

    fn props_from(sender: &'static str, path: &'static str) -> SignalFrom<'static> {
        SignalFrom {
            sender: Some(sender),
            path,
            interface: PROPERTIES_IFACE,
            member: "PropertiesChanged",
        }
    }

    fn changed(iface: &str, name: &str, value: &str) -> Option<StopSignal> {
        unit_change(
            &props_from(OWNER, UNIT_PATH),
            OWNER,
            UNIT_PATH,
            iface,
            &[(name, Some(value))],
        )
    }

    /// Feed `sigs` in order up to our `JobRemoved` (`None` in the list),
    /// as `queue_and_wait_with` does; what comes after is never read.
    fn watched(sigs: Vec<Option<StopSignal>>) -> Option<StopEnd> {
        let mut w = StopWatch::default();
        for sig in sigs {
            match sig {
                Some(sig) => w.see(&sig, JOB),
                None => break,
            }
        }
        w.end()
    }

    #[test]
    fn a_failed_stop_seen_in_the_units_signals_is_reported() {
        // The order observed on a test VM (systemd 255).
        let got = watched(vec![
            Some(StopSignal::JobNew(JOB.into())),
            changed(SERVICE_IFACE, "Result", "exit-code"),
            changed(UNIT_IFACE, "ActiveState", "failed"),
            None,
        ]);
        let end = got.unwrap();
        assert_eq!(
            end,
            StopEnd {
                active_state: "failed",
                result: Some("exit-code")
            }
        );
        assert!(end.failed());
        // A clean stop: seen, not failed.
        let got = watched(vec![
            Some(StopSignal::JobNew(JOB.into())),
            changed(UNIT_IFACE, "ActiveState", "inactive"),
            None,
        ])
        .unwrap();
        assert!(!got.failed());
        assert_eq!(got.result, None);
    }

    #[test]
    fn a_signal_from_another_sender_or_path_is_ignored() {
        for (sender, path) in [
            (":1.99", UNIT_PATH),
            (OWNER, "/org/freedesktop/systemd1/unit/other_2eservice"),
            (
                OWNER,
                "/org/freedesktop/systemd1/unit/legacy_2dftp_2eservice/x",
            ),
        ] {
            let got = unit_change(
                &props_from(sender, path),
                OWNER,
                UNIT_PATH,
                UNIT_IFACE,
                &[("ActiveState", Some("failed"))],
            );
            assert_eq!(got, None, "{sender} {path}");
        }
        // No sender, another interface or member, or another property.
        let mut from = props_from(OWNER, UNIT_PATH);
        from.sender = None;
        assert_eq!(
            unit_change(
                &from,
                OWNER,
                UNIT_PATH,
                UNIT_IFACE,
                &[("ActiveState", Some("failed"))]
            ),
            None
        );
        let mut from = props_from(OWNER, UNIT_PATH);
        from.member = "JobRemoved";
        assert_eq!(
            unit_change(
                &from,
                OWNER,
                UNIT_PATH,
                UNIT_IFACE,
                &[("ActiveState", Some("failed"))]
            ),
            None
        );
        assert_eq!(
            changed("org.freedesktop.systemd1.Socket", "ActiveState", "failed"),
            None
        );
        // ActiveState is read on the Unit interface only, Result on the
        // Service interface only.
        assert_eq!(changed(SERVICE_IFACE, "ActiveState", "failed"), None);
        assert_eq!(changed(UNIT_IFACE, "Result", "exit-code"), None);
        assert_eq!(changed(UNIT_IFACE, "SubState", "failed"), None);
        assert_eq!(
            unit_change(
                &props_from(OWNER, UNIT_PATH),
                OWNER,
                UNIT_PATH,
                UNIT_IFACE,
                &[("ActiveState", None)],
            ),
            None
        );
    }

    #[test]
    fn signals_outside_our_job_are_ignored() {
        // After our JobRemoved: never read.
        let got = watched(vec![
            Some(StopSignal::JobNew(JOB.into())),
            None,
            changed(UNIT_IFACE, "ActiveState", "failed"),
        ]);
        assert_eq!(got, None);
        // Before our JobNew, or after another job's.
        let got = watched(vec![
            changed(UNIT_IFACE, "ActiveState", "failed"),
            Some(StopSignal::JobNew("/org/freedesktop/systemd1/job/8".into())),
            changed(UNIT_IFACE, "ActiveState", "failed"),
            None,
        ]);
        assert_eq!(got, None);
    }

    #[test]
    fn no_signal_reports_nothing() {
        assert_eq!(watched(vec![]), None);
        assert_eq!(
            watched(vec![Some(StopSignal::JobNew(JOB.into())), None]),
            None
        );
        // A Result alone says nothing of the state.
        assert_eq!(
            watched(vec![
                Some(StopSignal::JobNew(JOB.into())),
                changed(SERVICE_IFACE, "Result", "exit-code"),
                None,
            ]),
            None
        );
    }

    #[test]
    fn words_outside_the_lists_are_other() {
        for w in FIXED_FAILURE_WORDS {
            assert_eq!(stop_result_word(w), *w);
        }
        for w in ["success", "Exit-Code", "", "exit-code\n", "x"] {
            assert_eq!(stop_result_word(w), FIXED_OTHER, "{w:?}");
        }
        assert_eq!(stop_active_word("failed"), "failed");
        assert_eq!(stop_active_word("inactive"), "inactive");
        for w in ["active", "deactivating", "FAILED", ""] {
            assert_eq!(stop_active_word(w), FIXED_OTHER, "{w:?}");
        }
        let got = watched(vec![
            Some(StopSignal::JobNew(JOB.into())),
            changed(SERVICE_IFACE, "Result", "no-such-result"),
            changed(UNIT_IFACE, "ActiveState", "reloading"),
            None,
        ])
        .unwrap();
        assert_eq!(
            got,
            StopEnd {
                active_state: "other",
                result: Some("other")
            }
        );
        assert!(!got.failed());
    }

    #[test]
    fn a_stop_watches_its_unit_before_it_stops_it() {
        let body = method_body("unit_action");
        assert!(body.contains("self.run_stop(unit, end)?"));
        // The verdict is still the job's.
        assert!(body.contains("job.into_result()?"));
        let src = include_str!("systemd_actions.rs");
        let start = src.find("    fn run_stop(").unwrap();
        let body = &src[start..start + src[start..].find("\n    }\n").unwrap()];
        let resolve = body.find("s.resolve_once(unit, end)?").unwrap();
        let watch = body.find("self.watch_unit(Some(&path))").unwrap();
        let stop = body.find("\"StopUnit\"").unwrap();
        assert!(resolve < watch && watch < stop);
        let src = include_str!("systemd_actions.rs");
        let start = src.find("    fn watch_unit(").unwrap();
        let body = &src[start..start + src[start..].find("\n    }\n").unwrap()];
        assert!(body.contains(".with_path(path.clone())"));
        assert_eq!(body.matches(".with_strict_sender(owner)").count(), 2);
    }

    /// One `PropertiesChanged` of the health-check unit's service
    /// interface, from systemd's owner on the unit's path.
    fn ran(
        main_start: Option<u64>,
        result: Option<&'static str>,
        exit_code: Option<i32>,
        exit_status: Option<i32>,
    ) -> Option<RunSignal> {
        run_change(
            &props_from(OWNER, UNIT_PATH),
            OWNER,
            UNIT_PATH,
            SERVICE_IFACE,
            RunChange {
                main_start,
                result,
                exit_code,
                exit_status,
            },
        )
    }

    /// Feed `sigs` to a watch whose start was sent after `before` was
    /// read, in order up to our `JobRemoved` (`None` in the list).
    fn run_watched(before: u64, sigs: Vec<Option<RunSignal>>) -> Option<RunEnd> {
        let mut w = RunWatch::new(before);
        for sig in sigs {
            match sig {
                Some(sig) => w.see(&sig, JOB),
                None => break,
            }
        }
        w.end()
    }

    fn new_job() -> Option<RunSignal> {
        Some(RunSignal::JobNew(JOB.into()))
    }

    /// The case that was read as `healthcheck_not_run`: the check ran and
    /// passed, and systemd unloaded the unit, so that both reads of
    /// `ExecMainStartTimestampMonotonic` (before, and after on a unit
    /// loaded anew) gave 0. The unit's signals during the job tell it.
    #[test]
    fn a_passing_run_is_read_from_the_units_signals() {
        for before in [0, 41] {
            let end = run_watched(
                before,
                vec![
                    new_job(),
                    // The main process started: nothing has ended yet.
                    ran(Some(42), Some("success"), Some(0), Some(0)),
                    // It exited with 0.
                    ran(Some(42), Some("success"), Some(CLD_EXITED), Some(0)),
                    None,
                ],
            )
            .unwrap();
            let out = end.outcome(JobResult::Done);
            assert!(out.ran && out.passed(), "{out:?}");
            assert_eq!(out.verdict(), Ok(()));
            // The job's own result still counts.
            assert!(!end.outcome(JobResult::Failed).passed());
            assert!(!end.outcome(JobResult::Canceled).passed());
        }
        // Properties sent only when they changed are put together, once
        // the new start was seen.
        let end = run_watched(
            0,
            vec![
                new_job(),
                ran(Some(42), Some("success"), None, None),
                ran(None, None, Some(CLD_EXITED), None),
                ran(None, None, None, Some(0)),
                None,
            ],
        )
        .unwrap();
        assert!(end.outcome(JobResult::Done).passed());
    }

    #[test]
    fn a_failing_run_is_read_from_the_units_signals_too() {
        let v = |sigs| run_watched(7, sigs).map(|e| e.outcome(JobResult::Failed).verdict());
        assert_eq!(
            v(vec![
                new_job(),
                ran(Some(9), Some("success"), Some(0), Some(0)),
                ran(Some(9), Some("exit-code"), Some(CLD_EXITED), Some(1)),
                None,
            ]),
            Some(Err("check_failed"))
        );
        assert_eq!(
            v(vec![
                new_job(),
                ran(Some(9), Some("timeout"), Some(2), Some(15)),
                None,
            ]),
            Some(Err("check_timeout"))
        );
        assert_eq!(
            v(vec![
                new_job(),
                ran(
                    Some(9),
                    Some("exit-code"),
                    Some(CLD_EXITED),
                    Some(LAUNCHER_EXIT_SETUP)
                ),
                None,
            ]),
            Some(Err("healthcheck_not_started"))
        );
        // A failed run seen with exit status 0 is no pass either.
        let end = run_watched(
            7,
            vec![
                new_job(),
                ran(Some(9), Some("exit-code"), Some(CLD_EXITED), Some(0)),
                None,
            ],
        )
        .unwrap();
        assert!(!end.outcome(JobResult::Done).passed());
    }

    /// A start that was a no-op must not count as a run: no new main
    /// process, so no later start timestamp, so nothing is seen, whatever
    /// the signals say of the earlier run.
    #[test]
    fn a_start_that_ran_nothing_new_is_never_seen_as_a_run() {
        // Only an earlier run's values (its timestamp is not later).
        for old in [5, 4, 0] {
            assert_eq!(
                run_watched(
                    5,
                    vec![
                        new_job(),
                        ran(Some(old), Some("success"), Some(CLD_EXITED), Some(0)),
                        None,
                    ],
                ),
                None,
                "{old}"
            );
        }
        // No timestamp at all: not known to be of a new run.
        assert_eq!(
            run_watched(
                5,
                vec![
                    new_job(),
                    ran(None, Some("success"), Some(CLD_EXITED), Some(0)),
                    None,
                ],
            ),
            None
        );
        // An earlier run's values do not complete a new one that follows.
        assert_eq!(
            run_watched(
                5,
                vec![
                    new_job(),
                    ran(Some(5), Some("success"), Some(CLD_EXITED), Some(0)),
                    ran(Some(6), None, None, None),
                    None,
                ],
            ),
            None
        );
        // No signal at all, or only the job's.
        assert_eq!(run_watched(0, vec![None]), None);
        assert_eq!(run_watched(0, vec![new_job(), None]), None);
    }

    #[test]
    fn a_run_is_seen_only_inside_our_job_and_only_whole() {
        let pass = || ran(Some(42), Some("success"), Some(CLD_EXITED), Some(0));
        // Before our JobNew, or after the JobNew of another job.
        assert_eq!(run_watched(0, vec![pass(), new_job(), None]), None);
        assert_eq!(
            run_watched(
                0,
                vec![
                    Some(RunSignal::JobNew("/org/freedesktop/systemd1/job/8".into())),
                    pass(),
                    None,
                ],
            ),
            None
        );
        // After our JobRemoved: never fed here.
        assert_eq!(run_watched(0, vec![new_job(), None, pass()]), None);
        // The main process has not ended (ExecMainCode 0).
        assert_eq!(
            run_watched(
                0,
                vec![
                    new_job(),
                    ran(Some(42), Some("success"), Some(0), Some(0)),
                    None
                ],
            ),
            None
        );
        // One of the three values was never seen.
        for part in [
            ran(Some(42), None, Some(CLD_EXITED), Some(0)),
            ran(Some(42), Some("success"), None, Some(0)),
            ran(Some(42), Some("success"), Some(CLD_EXITED), None),
        ] {
            assert_eq!(run_watched(0, vec![new_job(), part, None]), None);
        }
        // Another main process starts again from nothing.
        assert_eq!(
            run_watched(
                0,
                vec![
                    new_job(),
                    pass(),
                    ran(Some(43), Some("success"), Some(0), Some(0)),
                    None
                ],
            ),
            None
        );
        // The last values seen are the ones kept.
        let end = run_watched(
            0,
            vec![
                new_job(),
                pass(),
                ran(Some(42), Some("exit-code"), Some(CLD_EXITED), Some(3)),
                None,
            ],
        )
        .unwrap();
        assert_eq!(
            end.outcome(JobResult::Failed).verdict(),
            Err("check_failed")
        );
    }

    #[test]
    fn a_run_change_is_taken_only_from_systemd_on_the_units_path() {
        let change = RunChange {
            main_start: Some(42),
            result: Some("success"),
            exit_code: Some(CLD_EXITED),
            exit_status: Some(0),
        };
        let from = props_from(OWNER, UNIT_PATH);
        let got = |from: &SignalFrom<'_>, iface: &str, change: RunChange| {
            run_change(from, OWNER, UNIT_PATH, iface, change)
        };
        assert_eq!(
            got(&from, SERVICE_IFACE, change),
            Some(RunSignal::Changed(change))
        );
        // Another sender, or none; another path.
        assert_eq!(
            got(&props_from(":1.99", UNIT_PATH), SERVICE_IFACE, change),
            None
        );
        let mut anon = from;
        anon.sender = None;
        assert_eq!(got(&anon, SERVICE_IFACE, change), None);
        assert_eq!(
            got(
                &props_from(OWNER, "/org/freedesktop/systemd1/unit/other_2eservice"),
                SERVICE_IFACE,
                change
            ),
            None
        );
        // Another signal or interface of the same object.
        let mut other = from;
        other.member = "JobRemoved";
        assert_eq!(got(&other, SERVICE_IFACE, change), None);
        let mut other = from;
        other.interface = MANAGER_IFACE;
        assert_eq!(got(&other, SERVICE_IFACE, change), None);
        // The unit interface carries none of the four.
        assert_eq!(got(&from, UNIT_IFACE, change), None);
        // None of the four was carried.
        assert_eq!(got(&from, SERVICE_IFACE, RunChange::default()), None);
    }

    #[test]
    fn a_health_check_watches_its_unit_before_it_starts_it() {
        let body = method_body("config_test");
        // The timestamp is read first, and the watch knows it.
        let before = body.find("let before: u64 = self.read_service(").unwrap();
        let run = body
            .find("let (job, seen) = self.run_check(&unit, before, end)?;")
            .unwrap();
        let after = body.find("let after: u64 = self.read_service(").unwrap();
        assert!(before < run && run < after);
        // What the signals told whole is returned before any later read.
        let seen = body.find("return Ok(run.outcome(job));").unwrap();
        assert!(run < seen && seen < after);
        // Without it, a job that ended well with no new run is still
        // healthcheck_not_run.
        assert!(body.contains("if job == JobResult::Done && after <= before {"));
        assert!(body.contains("return Err(err(\"healthcheck_not_run\"));"));

        let body = private_body("run_check(");
        let resolve = body.find("s.resolve_once(unit, end)?").unwrap();
        let sub = body.find("s.subscribe(end)?").unwrap();
        let watch = body.find("self.watch_unit(Some(&path))").unwrap();
        let start = body.find("\"StartUnit\"").unwrap();
        assert!(resolve < watch && sub < watch && watch < start);
        assert!(body.contains("RunWatch::new(before)"));
        // The longer look only after a job that ended well, and the
        // rules are removed after it.
        let look = body
            .find("if matches!(got, Ok(JobResult::Done)) && run.end().is_none() {")
            .unwrap();
        let unwatch = body.find("self.unwatch(subs);").unwrap();
        assert!(start < look && look < unwatch);
        // Nothing but the start is sent: no other method, no reference
        // taken on the unit, nothing reset.
        for body in [
            body,
            private_body("look_on("),
            private_body("classify_run("),
        ] {
            for never in [
                "Ref",
                "ResetFailed",
                "RestartUnit",
                "StopUnit",
                "SetUnitProperties",
                "method_call",
                "self.call(",
            ] {
                assert!(!body.contains(never), "{never}");
            }
        }
        let look = private_body("look_on(");
        assert!(look.contains("(Instant::now() + RUN_END_LOOK).min(end)"));
        assert!(RUN_END_LOOK <= Duration::from_secs(5));
        assert!(RUN_END_LOOK < HEALTHCHECK_DEADLINE);
        // Each property only with the type the interface gives it.
        let classify = private_body("classify_run(");
        assert!(classify.contains("prop_cast::<u64>(&props, \"ExecMainStartTimestampMonotonic\")"));
        assert!(classify.contains("prop_cast::<String>(&props, \"Result\")"));
        assert!(classify.contains("prop_cast::<i32>(&props, \"ExecMainCode\")"));
        assert!(classify.contains("prop_cast::<i32>(&props, \"ExecMainStatus\")"));
        assert!(
            classify.contains("run_change(&from, &self.owner, unit_path, changed_iface, change)")
        );
    }

    #[test]
    fn failure_words_are_fixed() {
        let f = Some(JobResult::Failed);
        for w in FIXED_FAILURE_WORDS {
            assert_eq!(fixed_failure_word(f, Some(w)), *w);
        }
        assert_eq!(
            fixed_failure_word(f, Some("start-limit-hit")),
            "start-limit-hit"
        );
        for other in [
            Some("success"),
            Some("start limit hit; see x"),
            Some(""),
            None,
        ] {
            assert_eq!(fixed_failure_word(f, other), FIXED_OTHER);
        }
        // The unit's Result is only used for `failed`.
        assert_eq!(
            fixed_failure_word(Some(JobResult::Dependency), Some("start-limit-hit")),
            "job_dependency"
        );
        assert_eq!(
            fixed_failure_word(Some(JobResult::Canceled), None),
            "job_canceled"
        );
        assert_eq!(
            fixed_failure_word(Some(JobResult::Timeout), None),
            "job_timeout"
        );
        assert_eq!(
            fixed_failure_word(Some(JobResult::Skipped), None),
            "job_skipped"
        );
        assert_eq!(fixed_failure_word(None, Some("exit-code")), FIXED_UNKNOWN);
        for w in FIXED_FAILURE_WORDS
            .iter()
            .chain([&FIXED_OTHER, &FIXED_UNKNOWN])
        {
            assert!(
                w.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'),
                "{w}"
            );
        }
    }

    #[test]
    fn job_paths() {
        check_job_path("/org/freedesktop/systemd1/job/42").unwrap();
        for bad in ["/org/freedesktop/systemd1/unit/x", "/", ""] {
            assert_eq!(check_job_path(bad).unwrap_err().code, "bad_job_path");
        }
        let long = format!("{JOB_PATH_PREFIX}{}", "1".repeat(512));
        assert_eq!(check_job_path(&long).unwrap_err().code, "bad_job_path");
    }

    #[test]
    fn job_results() {
        for (s, code) in [
            ("done", "done"),
            ("canceled", "job_canceled"),
            ("timeout", "job_timeout"),
            ("failed", "job_failed"),
            ("dependency", "job_dependency"),
            ("skipped", "job_skipped"),
        ] {
            let r = JobResult::parse(s).unwrap();
            assert_eq!(r.code(), code);
            assert_eq!(r.into_result().is_ok(), s == "done");
            if s != "done" {
                assert_eq!(r.into_result().unwrap_err().code, code);
            }
        }
        for s in ["", "Done", "done ", "cancelled", "success"] {
            assert_eq!(JobResult::parse(s).unwrap_err().code, "unknown_job_result");
        }
    }

    #[test]
    fn error_names() {
        assert_eq!(
            map_error_name(Some("org.freedesktop.systemd1.NoSuchUnit")),
            "no_such_unit"
        );
        assert_eq!(
            map_error_name(Some("org.freedesktop.DBus.Error.AccessDenied")),
            "access_denied"
        );
        assert_eq!(
            map_error_name(Some(
                "org.freedesktop.DBus.Error.InteractiveAuthorizationRequired"
            )),
            "access_denied"
        );
        assert_eq!(
            map_error_name(Some("org.freedesktop.DBus.Error.ServiceUnknown")),
            "owner_gone"
        );
        assert_eq!(
            map_error_name(Some("org.freedesktop.DBus.Error.NoReply")),
            "no_reply"
        );
        assert_eq!(
            map_error_name(Some("org.freedesktop.systemd1.JobTypeNotApplicable")),
            "job_not_applicable"
        );
        assert_eq!(map_error_name(Some("x.y.Z")), "systemd_call_failed");
        assert_eq!(map_error_name(None), "systemd_call_failed");
        // A timeout is never treated like an undelivered call.
        assert!(retry_read("no_reply"));
        assert!(!retry_read("access_denied"));
        assert!(!retry_read("no_such_unit"));
    }

    #[test]
    fn unit_names() {
        check_action_unit("nginx.service").unwrap();
        check_action_unit("getty@tty1.service").unwrap();
        assert_eq!(
            check_action_unit("getty@.service").unwrap_err().code,
            "unit_template"
        );
        for bad in [
            "",
            "nginx",
            "../x.service",
            "-x.service",
            "a b.service",
            "x.mount",
            "x.service\n",
        ] {
            assert_eq!(check_action_unit(bad).unwrap_err().code, "bad_unit_name");
        }
    }

    #[test]
    fn load_checks() {
        check_loaded("nginx.service", "nginx.service", "loaded").unwrap();
        let code = |r: &str, id: &str, st: &str| check_loaded(r, id, st).unwrap_err().code;
        assert_eq!(code("x.service", "x.service", "not-found"), "no_such_unit");
        assert_eq!(code("sshd.service", "ssh.service", "loaded"), "unit_alias");
        assert_eq!(code("x.service", "x.service", "masked"), "unit_not_loaded");
        assert_eq!(code("x.service", "x.service", "error"), "unit_not_loaded");
        assert_eq!(
            code("x.service", "x.service", "bad-setting"),
            "unit_not_loaded"
        );
        assert_eq!(code("x.service", "x.service", ""), "unit_not_loaded");
    }

    #[test]
    fn enable_changes() {
        let u = "nginx.service";
        let ok = |c: &[(String, String, String)]| check_unit_file_changes(u, FileOp::Enable, c);
        ok(&[]).unwrap();
        ok(&[ch(
            "symlink",
            "/etc/systemd/system/multi-user.target.wants/nginx.service",
            "/usr/lib/systemd/system/nginx.service",
        )])
        .unwrap();
        ok(&[
            ch(
                "symlink",
                "/etc/systemd/system/multi-user.target.wants/nginx.service",
                "/lib/systemd/system/nginx.service",
            ),
            ch(
                "symlink",
                "/etc/systemd/system/sockets.target.requires/nginx.service",
                "/lib/systemd/system/nginx.service",
            ),
        ])
        .unwrap();
        // An instance may point at its template.
        check_unit_file_changes(
            "getty@tty1.service",
            FileOp::Enable,
            &[ch(
                "symlink",
                "/etc/systemd/system/getty.target.wants/getty@tty1.service",
                "/usr/lib/systemd/system/getty@.service",
            )],
        )
        .unwrap();

        let bad = |c: (String, String, String)| {
            assert_eq!(
                check_unit_file_changes(u, FileOp::Enable, &[c])
                    .unwrap_err()
                    .code,
                "unexpected_unit_file_change"
            );
        };
        let wants = "/etc/systemd/system/multi-user.target.wants/nginx.service";
        let dest = "/usr/lib/systemd/system/nginx.service";
        // Another unit (Also=, Alias=).
        bad(ch(
            "symlink",
            "/etc/systemd/system/multi-user.target.wants/other.service",
            "/usr/lib/systemd/system/other.service",
        ));
        bad(ch(
            "symlink",
            "/etc/systemd/system/nginx-alias.service",
            dest,
        ));
        // Any of the unit directories is a valid target.
        for d in [
            "/etc/systemd/system/nginx.service",
            "/run/systemd/system/nginx.service",
            "/usr/lib/systemd/system/nginx.service",
            "/lib/systemd/system/nginx.service",
        ] {
            ok(&[ch("symlink", wants, d)]).unwrap();
        }
        // The right name, but not directly in a unit directory.
        for d in OUTSIDE_UNIT_DIRS {
            bad(ch("symlink", wants, d));
        }
        // Pointing elsewhere.
        bad(ch(
            "symlink",
            wants,
            "/usr/lib/systemd/system/other.service",
        ));
        bad(ch("symlink", wants, "/tmp/nginx.service/"));
        bad(ch("symlink", wants, ""));
        // Wrong place or form.
        bad(ch(
            "symlink",
            "/run/systemd/system/multi-user.target.wants/nginx.service",
            dest,
        ));
        bad(ch("symlink", "/etc/systemd/system/nginx.service", dest));
        bad(ch(
            "symlink",
            "/etc/systemd/system/a/b.wants/nginx.service",
            dest,
        ));
        bad(ch(
            "symlink",
            "/etc/systemd/system/.wants/nginx.service",
            dest,
        ));
        bad(ch(
            "symlink",
            "/etc/systemd/system/x.wants/../nginx.service",
            dest,
        ));
        bad(ch(
            "symlink",
            "/etc/systemd/system/x.target/nginx.service",
            dest,
        ));
        bad(ch("symlink", "relative/x.wants/nginx.service", dest));
        // Other kinds of change.
        bad(ch("unlink", wants, ""));
        bad(ch("is-masked", wants, dest));
        bad(ch("destination-not-present", wants, dest));
        // Too many.
        let many = vec![ch("symlink", wants, dest); MAX_UNIT_FILE_CHANGES + 1];
        assert_eq!(
            check_unit_file_changes(u, FileOp::Enable, &many)
                .unwrap_err()
                .code,
            "unexpected_unit_file_change"
        );
    }

    #[test]
    fn disable_changes() {
        let u = "nginx.service";
        check_unit_file_changes(
            u,
            FileOp::Disable,
            &[
                ch(
                    "unlink",
                    "/etc/systemd/system/multi-user.target.wants/nginx.service",
                    "",
                ),
                ch(
                    "unlink",
                    "/run/systemd/system/multi-user.target.wants/nginx.service",
                    "",
                ),
            ],
        )
        .unwrap();
        let bad = |c: (String, String, String)| {
            assert_eq!(
                check_unit_file_changes(u, FileOp::Disable, &[c])
                    .unwrap_err()
                    .code,
                "unexpected_unit_file_change"
            );
        };
        bad(ch(
            "symlink",
            "/etc/systemd/system/multi-user.target.wants/nginx.service",
            "/usr/lib/systemd/system/nginx.service",
        ));
        bad(ch(
            "unlink",
            "/etc/systemd/system/multi-user.target.wants/other.service",
            "",
        ));
        bad(ch("unlink", "/etc/systemd/system/nginx.service", ""));
        bad(ch(
            "unlink",
            "/usr/lib/systemd/system/multi-user.target.wants/nginx.service",
            "",
        ));
        bad(ch(
            "unlink",
            "/etc/systemd/system/multi-user.target.wants/nginx.service",
            "/usr/lib/systemd/system/other.service",
        ));
        let link = "/etc/systemd/system/multi-user.target.wants/nginx.service";
        check_unit_file_changes(
            u,
            FileOp::Disable,
            &[ch("unlink", link, "/lib/systemd/system/nginx.service")],
        )
        .unwrap();
        for d in OUTSIDE_UNIT_DIRS {
            bad(ch("unlink", link, d));
        }
    }

    /// Destinations with the unit's name that are not directly in a unit
    /// directory.
    const OUTSIDE_UNIT_DIRS: &[&str] = &[
        "/tmp/nginx.service",
        "/home/u/nginx.service",
        "/etc/nginx.service",
        "/etc/systemd/nginx.service",
        "/etc/systemd/system/x.wants/nginx.service",
        "/usr/lib/systemd/system/sub/nginx.service",
        "/usr/lib/systemd/user/nginx.service",
        "/usr/local/lib/systemd/system/nginx.service",
        "/var/lib/systemd/system/nginx.service",
        "/usr/lib/systemd/system/../../../tmp/nginx.service",
        "/usr/lib/systemd/system//nginx.service",
    ];

    #[test]
    fn rollback_unit_names() {
        assert_eq!(
            RollbackUnit::for_plan("pp-1").unwrap().as_str(),
            "pezate-rollback@pp-1.service"
        );
        let long = format!("pp-{}", "a".repeat(61));
        assert_eq!(
            RollbackUnit::for_plan(&long).unwrap().as_str(),
            format!("pezate-rollback@{long}.service")
        );
        let too_long = format!("pp-{}", "a".repeat(62));
        for bad in [
            "",
            "pp-",
            "1",
            "pp-A",
            "pp-a.b",
            "pp-a/b",
            "pp-a\\x2d",
            "pp-a b",
            "pp-a@b",
            "x-pp-1",
            "../pp-1",
            too_long.as_str(),
        ] {
            assert_eq!(
                RollbackUnit::for_plan(bad).unwrap_err().code,
                "bad_plan_id",
                "{bad:?}"
            );
        }
        assert!(ROLLBACK_DEADLINE > Duration::from_secs(15 * 60));
        assert_eq!(
            DiffUnit::save("pp-1").unwrap().as_str(),
            "pezate-diffbackup-save@pp-1.service"
        );
        let r = DiffUnit::restore("pp-1").unwrap();
        assert_eq!(r.as_str(), "pezate-diffbackup-restore@pp-1.service");
        assert!(r.is_restore() && !DiffUnit::save("pp-1").unwrap().is_restore());
        for bad in ["", "PP-1", "pp-1/../x", "pp 1"] {
            assert_eq!(DiffUnit::save(bad).unwrap_err().code, "bad_plan_id");
            assert_eq!(DiffUnit::restore(bad).unwrap_err().code, "bad_plan_id");
        }
        assert!(DIFF_SAVE_DEADLINE > Duration::from_secs(10 * 60));
        assert!(DIFF_RESTORE_DEADLINE > Duration::from_secs(30 * 60));
    }

    #[test]
    fn healthcheck_names() {
        assert_eq!(
            healthcheck_unit("nginx", false).unwrap(),
            "pezate-healthcheck@nginx.service"
        );
        assert_eq!(
            healthcheck_unit("nginx", true).unwrap(),
            "pezate-healthcheck-net@nginx.service"
        );
        healthcheck_unit("web_1-tls", false).unwrap();
        healthcheck_unit(&"a".repeat(MAX_PROFILE_LEN), true).unwrap();
        for bad in [
            "",
            "-x",
            "Nginx",
            "a/b",
            "a.b",
            "a\\x2fb",
            "a b",
            "a@b",
            "\u{e9}",
            &"a".repeat(MAX_PROFILE_LEN + 1),
        ] {
            for net in [false, true] {
                assert_eq!(
                    healthcheck_unit(bad, net).unwrap_err().code,
                    "bad_healthcheck_profile"
                );
            }
        }
    }

    #[test]
    fn config_test_outcomes() {
        let pass = ConfigTestOutcome {
            job: JobResult::Done,
            service_result: "success",
            exit_code: 1,
            exit_status: 0,
            ran: true,
        };
        assert!(pass.passed());
        assert_eq!(pass.verdict(), Ok(()));
        assert!(!ConfigTestOutcome { ran: false, ..pass }.passed());
        assert!(!ConfigTestOutcome {
            job: JobResult::Failed,
            service_result: "exit-code",
            exit_status: 1,
            ..pass
        }
        .passed());
        assert!(!ConfigTestOutcome {
            exit_code: 2,
            ..pass
        }
        .passed());
        assert!(!ConfigTestOutcome {
            exit_status: 1,
            ..pass
        }
        .passed());
        let v = |job, service_result, exit_code, exit_status, ran| {
            ConfigTestOutcome {
                job,
                service_result,
                exit_code,
                exit_status,
                ran,
            }
            .verdict()
        };
        use JobResult::{Canceled, Done, Failed, Timeout};
        // An old run's result is never taken for this one.
        assert_eq!(v(Done, "success", 1, 0, false), Err("healthcheck_not_run"));
        assert_eq!(
            v(Failed, "exit-code", 1, 1, false),
            Err("healthcheck_not_run")
        );
        // Verdicts.
        assert_eq!(v(Failed, "exit-code", 1, 1, true), Err("check_failed"));
        assert_eq!(v(Failed, "exit-code", 1, 3, true), Err("check_failed"));
        // The launcher refused the profile or its setup: not run.
        assert_eq!(
            v(Failed, "exit-code", 1, LAUNCHER_EXIT_SETUP, true),
            Err("healthcheck_not_started")
        );
        assert_eq!(v(Failed, "signal", 2, 9, true), Err("check_failed"));
        assert_eq!(v(Failed, "core-dump", 3, 11, true), Err("check_failed"));
        assert_eq!(v(Failed, "oom-kill", 2, 9, true), Err("check_failed"));
        assert_eq!(v(Failed, "timeout", 2, 15, true), Err("check_timeout"));
        assert_eq!(v(Done, "timeout", 2, 15, true), Err("check_timeout"));
        assert!(pezate_exec::CHECK_VERDICTS.contains(&"check_failed"));
        assert!(pezate_exec::CHECK_VERDICTS.contains(&"check_timeout"));
        // Not run: systemd's own exit statuses, refused starts, odd ends.
        for code in [
            v(Failed, "exit-code", 1, 203, true),
            v(Failed, "exit-code", 1, 226, true),
            v(Failed, "exit-code", 1, 0, true),
            v(Failed, "start-limit-hit", 0, 0, true),
            v(Failed, "resources", 0, 0, true),
            v(Canceled, "exit-code", 1, 1, true),
            v(Timeout, "timeout", 2, 15, true),
            v(Done, "unknown", 1, 1, true),
            v(Done, "success", 1, 1, true),
        ] {
            let code = code.unwrap_err();
            assert!(!pezate_exec::CHECK_VERDICTS.contains(&code), "{code}");
        }
        assert!(HEALTHCHECK_DEADLINE > Duration::from_secs(60 + 5));
        assert_eq!(service_result("exit-code"), "exit-code");
        assert_eq!(service_result("anything else"), "unknown");
    }

    #[test]
    fn templates() {
        assert_eq!(
            template_of("getty@tty1.service").as_deref(),
            Some("getty@.service")
        );
        assert_eq!(template_of("nginx.service"), None);
        assert!(is_template("a@.service"));
        assert!(!is_template("a@b.service"));
        assert!(!is_template("a.service"));
    }

    fn connect_or_skip() -> Option<Systemd> {
        match Systemd::connect() {
            Ok(s) => Some(s),
            Err(_) if std::env::var_os("PEZATE_REQUIRE_DBUS").is_none() => {
                eprintln!("skipped: no system bus");
                None
            }
            Err(e) => panic!("{e:?}"),
        }
    }

    /// Reads only (`LoadUnit` and properties). Skipped without a system bus
    /// unless PEZATE_REQUIRE_DBUS.
    #[test]
    fn live_resolve() {
        let Some(mut s) = connect_or_skip() else {
            return;
        };
        s.resolve_unit("dbus.service").unwrap();
        assert_eq!(
            s.resolve_unit("pezate-no-such-unit.service")
                .unwrap_err()
                .code,
            "no_such_unit"
        );
        // An alias, where the distribution ships one.
        match s.resolve_unit("dbus-org.freedesktop.login1.service") {
            Err(e) => assert!(matches!(e.code, "unit_alias" | "no_such_unit"), "{e:?}"),
            Ok(_) => panic!("alias accepted"),
        }
    }

    /// Changes the machine: only on a disposable VM, with
    /// PEZATE_REQUIRE_SYSTEMD_ACTIONS set and PEZATE_TEST_UNIT naming a unit
    /// that may be restarted, reloaded, stopped, enabled and disabled. The
    /// unit is left running, and its enablement as it was.
    #[test]
    fn live_actions() {
        if std::env::var_os("PEZATE_REQUIRE_SYSTEMD_ACTIONS").is_none() {
            eprintln!("skipped: PEZATE_REQUIRE_SYSTEMD_ACTIONS not set");
            return;
        }
        let unit = std::env::var("PEZATE_TEST_UNIT").unwrap();
        let mut s = Systemd::connect().unwrap();
        let path = s.resolve_unit(&unit).unwrap();
        let d = DEFAULT_DEADLINE;
        let out = s.unit_action(UnitAction::Restart, &unit, d).unwrap();
        assert_eq!(out.active_state.as_deref(), Some("active"));
        match s.unit_action(UnitAction::Reload, &unit, d) {
            Ok(o) => assert!(o.active_state.is_some()),
            Err(e) => assert_eq!(e.code, "job_not_applicable"),
        }
        assert_eq!(
            s.unit_action(UnitAction::Stop, &unit, d)
                .unwrap()
                .active_state,
            None
        );
        assert_ne!(s.active_state(&unit).unwrap(), "active");
        s.unit_action(UnitAction::Restart, &unit, d).unwrap();

        let state: String = s
            .get(&path, UNIT_IFACE, "UnitFileState", Instant::now() + TIMEOUT)
            .unwrap();
        let order = if state == "enabled" {
            [UnitAction::Disable, UnitAction::Enable]
        } else {
            [UnitAction::Enable, UnitAction::Disable]
        };
        for a in order {
            let o = s.unit_action(a, &unit, d).unwrap();
            assert!(o.file_changes > 0, "{a:?}");
        }

        if let Ok(profile) = std::env::var("PEZATE_TEST_HEALTHCHECK") {
            let net = std::env::var_os("PEZATE_TEST_HEALTHCHECK_NET").is_some();
            let o = s.config_test(&profile, net, HEALTHCHECK_DEADLINE).unwrap();
            assert!(o.passed(), "{o:?}");
        }
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The [`Host`] the executor runs on inside the daemon: the machine (an
//! inner host) plus the audit log and the state file.
//!
//! Every [`Host::persist`] first appends the events of the change to the
//! audit log, then writes the state file with the new log head. If either
//! fails the daemon is marked fatal: it answers no more requests and exits,
//! and the next start checks the log against the state. A fatal host also
//! refuses [`Host::snapshot`], [`Host::apply`], [`Host::hold`],
//! [`Host::unit`], [`Host::write_file`] and [`Host::rollback`]
//! (`persist_failed`) without asking the machine: nothing that changes it
//! starts without a record.
//!
//! The log is written before the state, so when the state cannot be
//! written a transition may be in the log without having been carried
//! out (a `state_changed` to `rolling_back`, say, with no rollback
//! started). The next start logs `state_behind_log` (`lines`: how many
//! the state file does not cover): the transitions in those lines were
//! not carried out, and the state file says what holds. Events there that
//! report what the machine did (`package_apply_result`,
//! `rollback_result`, `snapshot_position`) are logged after the fact and
//! did happen, as far as this executor wrote them; but nothing binds those
//! lines to it (another writer could have added them while it was
//! stopped), so a `rollback_result` among them never confirms a landing
//! after the reboot ([`Audit::last_rollback_result`],
//! `logged_after_state`).
//!
//! # The notice for the auditor
//!
//! When a save adds procedures in `pending`, the counter
//! [`crate::audit::Saved::audit_notice_seq`] goes up by one for each,
//! with the state; after the state is written, the notice
//! ([`crate::Options::audit_notice`], `/run/pezate-exec/audit/notice`,
//! beside `audit.sock`) is replaced by a temporary file and a rename: mode
//! 0640 (its group, the auditor's, from the setgid directory), holding the
//! counter in decimal and a newline, nothing else. It only wakes the
//! auditor, which then asks `pending`. A notice that cannot be written is
//! logged (`audit_notice_failed`, with a code) and changes nothing else:
//! the procedure stays accepted, and the auditor's timer finds it.
//!
//! A start writes the notice once more ([`DaemonHost::start_notice`]),
//! after the sockets are open, when a procedure in the loaded state (also
//! one a state upgrade sent back to `pending`) still has no auditor
//! result: no save adds it, so no notice would wake the auditor before
//! its timer. The counter is not raised (no procedure was added): the
//! notice holds the counter as saved, written the same way and logged
//! the same way when it fails. A start with no such procedure writes
//! nothing.

use std::io::Write;
use std::sync::{Arc, Mutex};

use pezate_exec::{
    Definitions, FileInfo, Host, HostError, Packages, Placement, Resolution, Rollback,
    SnapshotPosition,
};
use pezate_plan_model::{CheckStep, UnitAction};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use pezate_exec_host::systemd_actions::FixedUnit;

use crate::audit::Audit;
use crate::event_kind;
use crate::notify::{Note, Settings, Spooled};
use crate::view::{diff_noted, Ctx, Listed, View};
use pezate_plan_model::notify::Kind;

/// What the machine side must offer beyond [`Host`].
pub trait Inner: Host {
    /// The procedure running now, set before each step so that a snapshot
    /// can be labelled with it. `None` when nothing runs.
    fn set_plan(&mut self, _plan_id: Option<&str>) {}

    /// What the last [`Host::rollback`] gave, taken once, for the audit
    /// event `rollback_result`. `None` when the host keeps no report.
    fn take_rollback_report(&mut self) -> Option<crate::rollback::Report> {
        None
    }

    /// What the last [`Host::apply`] did, taken once, for the audit event
    /// `package_apply_result`. `None` when the host keeps no report.
    fn take_apply_report(&mut self) -> Option<pezate_exec_host::pk_apply::ApplyReport> {
        None
    }

    /// How the last [`Host::unit`] stop's unit was seen to end, from its
    /// own signals; taken once. `None` when not seen, or the host keeps
    /// no report.
    fn take_stop_end(&mut self) -> Option<pezate_exec_host::systemd_actions::StopEnd> {
        None
    }

    /// The marks of the last [`Host::check`], when it was a
    /// `unit_inactive` check that passed with any; taken once, for the
    /// audit event `check_marks`. `None` when the host keeps no report.
    fn take_check_report(&mut self) -> Option<pezate_exec_host::host::CheckReport> {
        None
    }

    /// The `UnitFileState` of the timer of `unit`, for `check`
    /// ([`crate::check_now`]). A host that cannot tell answers an error,
    /// and `check` is refused.
    fn fixed_timer_state(
        &mut self,
        _unit: FixedUnit,
    ) -> Result<String, pezate_exec_host::systemd::SystemdError> {
        Err(pezate_exec_host::systemd::SystemdError {
            code: "not_supported",
        })
    }

    /// Start `unit` for `check` and look briefly at its job (the run is
    /// not waited for). A host that cannot answers an error, and nothing
    /// starts.
    fn start_fixed(
        &mut self,
        _unit: FixedUnit,
    ) -> Result<
        pezate_exec_host::systemd_actions::FixedStart,
        pezate_exec_host::systemd::SystemdError,
    > {
        Err(pezate_exec_host::systemd::SystemdError {
            code: "not_supported",
        })
    }
}

/// The audit fields of a `unit_inactive` check that passed with marks, or
/// whose process list was not read: the unit, the marks (fixed codes),
/// the state words read (plain words only; `SubState` and the service's
/// `Result`, when read) and `processes_read` (the fixed word
/// `not_loaded`) when systemd no longer had the unit loaded.
pub fn check_marks_fields(
    r: &pezate_exec_host::host::CheckReport,
) -> serde_json::Map<String, Value> {
    use serde_json::json;
    let mut m = serde_json::Map::new();
    m.insert("check".into(), json!("unit_inactive"));
    m.insert("unit".into(), json!(r.unit));
    m.insert("marks".into(), json!(r.inactive.marks));
    m.insert("active_state".into(), json!(r.inactive.active_state));
    if let Some(s) = &r.inactive.sub_state {
        m.insert("sub_state".into(), json!(s));
    }
    if let Some(s) = &r.inactive.result {
        m.insert("result".into(), json!(s));
    }
    if let Some(s) = r.inactive.processes_read {
        m.insert("processes_read".into(), json!(s));
    }
    m
}

/// `got` and `kept`, each once, in the order of
/// [`pezate_ipc::check_mark::ALL`]; words outside it are dropped.
pub fn merge_marks(got: &[&'static str], kept: &[&'static str]) -> Vec<&'static str> {
    pezate_ipc::check_mark::ALL
        .iter()
        .copied()
        .filter(|m| got.contains(m) || kept.contains(m))
        .collect()
}

/// The audit fields of a `unit_inactive` check that passed plainly for a
/// unit whose marks the executor already keeps (a stop that ended
/// `failed`): the unit and the marks, nothing read this time.
pub fn kept_marks_fields(unit: &str, marks: &[&'static str]) -> serde_json::Map<String, Value> {
    use serde_json::json;
    let mut m = serde_json::Map::new();
    m.insert("check".into(), json!("unit_inactive"));
    m.insert("unit".into(), json!(unit));
    m.insert("marks".into(), json!(marks));
    m
}

/// The audit fields of a stop step whose unit was seen, in its own
/// signals, to end `failed` (`check` `unit_stop`): the unit, the mark
/// `unit_stopped_failed`, `active_state` (`failed`) and `result` (a word
/// of [`pezate_exec_host::systemd_actions::FIXED_FAILURE_WORDS`] or
/// `other`) when seen.
pub fn stop_marks_fields(
    unit: &str,
    end: &pezate_exec_host::systemd_actions::StopEnd,
) -> serde_json::Map<String, Value> {
    use serde_json::json;
    let mut m = serde_json::Map::new();
    m.insert("check".into(), json!(CHECK_UNIT_STOP));
    m.insert("unit".into(), json!(unit));
    m.insert(
        "marks".into(),
        json!([pezate_ipc::check_mark::UNIT_STOPPED_FAILED]),
    );
    m.insert("active_state".into(), json!(end.active_state));
    if let Some(r) = end.result {
        m.insert("result".into(), json!(r));
    }
    m
}

/// The `check` of a `check_marks` event written for a stop step
/// ([`stop_marks_fields`]).
pub const CHECK_UNIT_STOP: &str = "unit_stop";

/// The audit fields of the decision [`pezate_exec::FailedUnitsExcused`]:
/// the check (`failed_units_increased`), the fixed decision
/// (`own_stopped_units_not_counted` when a stopped unit of the procedure
/// was not counted, else `own_fetch_unreachable_not_counted`), the units
/// not counted, and the counts of failed units at the baseline, now, and
/// now without them; with [`own_fetch_fields`] when the executor's own
/// fetch unit was left out of the counts.
pub fn failed_units_excused_fields(
    e: &pezate_exec::FailedUnitsExcused,
) -> serde_json::Map<String, Value> {
    use serde_json::json;
    let fetch_listed = e
        .own_fetch
        .is_some_and(|o| o.decision == pezate_exec::OWN_FETCH_UNREACHABLE_NOT_COUNTED);
    let stopped = e.units.len().saturating_sub(usize::from(fetch_listed));
    let stopped = u32::try_from(stopped).unwrap_or(u32::MAX);
    let decision = if stopped == 0 && fetch_listed {
        pezate_exec::OWN_FETCH_UNREACHABLE_NOT_COUNTED
    } else {
        OWN_STOPPED_UNITS_NOT_COUNTED
    };
    let now = e.own_fetch.map_or(e.failed_now, |o| o.failed_now_counted);
    let mut m = serde_json::Map::new();
    m.insert("check".into(), json!(pezate_exec::FAILED_UNITS_INCREASED));
    m.insert("decision".into(), json!(decision));
    m.insert("units".into(), json!(e.units));
    m.insert("failed_before".into(), json!(e.failed_before));
    m.insert("failed_now".into(), json!(e.failed_now));
    m.insert("failed_counted".into(), json!(now.saturating_sub(stopped)));
    if let Some(o) = &e.own_fetch {
        m.extend(own_fetch_fields(o));
    }
    m
}

/// The audit fields of how the executor's own fetch unit
/// ([`pezate_exec::OWN_FETCH_UNIT`]) was left out of the counts of the
/// check `failed_units_increased`: `own_fetch_unit` (that fixed name),
/// `own_fetch_decision` (one of two fixed words) and
/// `failed_before_counted` (the baseline's count without it). Fixed words
/// and counts only.
pub fn own_fetch_fields(o: &pezate_exec::OwnFetchNotCounted) -> serde_json::Map<String, Value> {
    use serde_json::json;
    let decision = [
        pezate_exec::OWN_FETCH_UNREACHABLE_NOT_COUNTED,
        pezate_exec::OWN_FETCH_FAILED_BEFORE_NOT_COUNTED,
    ]
    .into_iter()
    .find(|d| *d == o.decision);
    let mut m = serde_json::Map::new();
    m.insert("own_fetch_unit".into(), json!(pezate_exec::OWN_FETCH_UNIT));
    m.insert("own_fetch_decision".into(), json!(decision));
    m.insert(
        "failed_before_counted".into(),
        json!(o.failed_before_counted),
    );
    m
}

/// The audit fields of [`pezate_exec::FailedUnitsNew`]: the check
/// (`failed_units_increased`), the newly failed units by name
/// (`failed_new`, at most [`pezate_exec::MAX_REPORTED_FAILED_NEW`] names
/// of [`pezate_ipc::is_typed_unit_name`]'s form, checked again here) and
/// how many there are (`failed_new_total`), the counts of failed units at
/// the baseline and now, and `notice` when the names were not compared
/// or not all listed.
pub fn failed_units_new_fields(e: &pezate_exec::FailedUnitsNew) -> serde_json::Map<String, Value> {
    use serde_json::json;
    let names: Vec<&String> = e
        .units
        .iter()
        .filter(|n| pezate_ipc::is_typed_unit_name(n))
        .take(pezate_exec::MAX_REPORTED_FAILED_NEW)
        .collect();
    let mut m = serde_json::Map::new();
    m.insert("check".into(), json!(pezate_exec::FAILED_UNITS_INCREASED));
    m.insert("failed_new".into(), json!(names));
    m.insert("failed_new_total".into(), json!(e.total));
    m.insert("failed_before".into(), json!(e.failed_before));
    m.insert("failed_now".into(), json!(e.failed_now));
    if let Some(n) = e
        .notice
        .as_deref()
        .filter(|n| pezate_ipc::FAILED_UNITS_NAMES_NOTICES.contains(n))
    {
        m.insert("notice".into(), json!(n));
    }
    m
}

/// The audit fields of [`pezate_exec::FailedNamesNotice`]: the check
/// (`failed_units_increased`), the notice when it is one of
/// [`pezate_ipc::FAILED_UNITS_NAMES_NOTICES`], and the counts of failed
/// units at the baseline and now. Never a name.
pub fn failed_units_names_notice_fields(
    e: &pezate_exec::FailedNamesNotice,
) -> serde_json::Map<String, Value> {
    use serde_json::json;
    let mut m = serde_json::Map::new();
    m.insert("check".into(), json!(pezate_exec::FAILED_UNITS_INCREASED));
    if pezate_ipc::FAILED_UNITS_NAMES_NOTICES.contains(&e.notice) {
        m.insert("notice".into(), json!(e.notice));
    }
    m.insert("failed_before".into(), json!(e.failed_before));
    m.insert("failed_now".into(), json!(e.failed_now));
    m
}

/// The decision of the audit event `failed_units_excused`: the failed
/// units went up only by the procedure's own stopped units, which are not
/// counted, so the check passed and nothing is rolled back.
pub const OWN_STOPPED_UNITS_NOT_COUNTED: &str = "own_stopped_units_not_counted";

/// The audit fields of an apply's report: how it ended and what changed
/// under the unit directories (at most
/// [`pezate_exec_host::unit_links::MAX_REPORTED`] paths, and the total).
pub fn apply_fields(r: &pezate_exec_host::pk_apply::ApplyReport) -> serde_json::Map<String, Value> {
    use serde_json::json;
    let mut m = serde_json::Map::new();
    let o = &r.outcome;
    m.insert(
        "code".into(),
        json!(o.result.as_ref().map(|()| "ok").unwrap_or_else(|e| e.code)),
    );
    m.insert("started".into(), json!(o.started));
    m.insert("settled".into(), json!(o.settled));
    m.insert("cancel_asked".into(), json!(o.cancel_asked));
    m.insert("packages_seen".into(), json!(o.packages_seen));
    if let Some(rs) = o.restart {
        m.insert("restart".into(), json!(rs));
    }
    // Only after a `Finished` other than success: a success's record is
    // as it was.
    if let Some(w) = o.settle_wait {
        m.insert("settle_wait".into(), json!(w));
    }
    m.insert(
        "unit_scan".into(),
        json!(r.unit_scan.map(|()| "ok").unwrap_or_else(|c| c)),
    );
    let changes: Vec<Value> = r
        .unit_changes
        .iter()
        .map(|c| {
            let mut e = serde_json::Map::new();
            e.insert("path".into(), json!(c.path));
            e.insert("change".into(), json!(c.kind.as_str()));
            e.insert("what".into(), json!(c.what));
            if let Some(b) = &c.before {
                e.insert("before".into(), json!(b));
            }
            if let Some(a) = &c.after {
                e.insert("after".into(), json!(a));
            }
            Value::Object(e)
        })
        .collect();
    m.insert("unit_changes".into(), Value::Array(changes));
    m.insert("unit_changes_total".into(), json!(r.unit_changes_total));
    m
}

/// The head of the audit log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogHead {
    /// The current log file.
    pub file: String,
    /// `seq` of its last line; `None` while it is empty.
    pub seq: Option<u64>,
    /// Hash of its last line, or its genesis while it is empty.
    pub hash: String,
}

impl LogHead {
    /// The head recorded in a binding. Both the `status` answer and the
    /// journal line are made from this.
    pub fn of(b: &crate::audit::Binding) -> LogHead {
        LogHead {
            file: b.file.clone(),
            seq: b.last_seq,
            hash: b.head.clone(),
        }
    }

    /// The fields as in the `status` answer's `log`, in the same order:
    /// `file=<file> seq=<seq> hash=<hash>`, with `seq=null` while the log
    /// is empty (as `status` answers `"seq": null`).
    pub fn fields(&self) -> String {
        pezate_auditlog::head_fields(&self.file, self.seq, &self.hash)
    }
}

/// What `status` on `admin.sock` answers.
pub use pezate_ipc::ExecStatus as StatusReply;

impl LogHead {
    /// The head as the `status` answer carries it.
    pub fn position(&self) -> pezate_ipc::LogPosition {
        pezate_ipc::LogPosition {
            file: self.file.clone(),
            seq: self.seq,
            hash: self.hash.clone(),
            genesis: None,
        }
    }
}

impl PartialEq<pezate_ipc::LogPosition> for LogHead {
    fn eq(&self, o: &pezate_ipc::LogPosition) -> bool {
        self.file == o.file && self.seq == o.seq && self.hash == o.hash
    }
}

/// What the socket threads may answer without the executor, as of the
/// last state written.
#[derive(Debug, Clone)]
pub struct Cache {
    /// The procedures.
    pub plans: Vec<Listed>,
    /// The procedures waiting for the auditor, for `pending` on
    /// `audit.sock`.
    pub audit_pending: Vec<pezate_ipc::PendingPlan>,
    /// The status.
    pub status: StatusReply,
}

/// Lock a mutex, taking the data even if a thread panicked with it held.
pub fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn no(code: &'static str) -> HostError {
    HostError { code }
}

/// How often, at most, the automatic-approval policy is read again for
/// `status` while automatic approval is asked for (a policy installed or
/// ended since shows within this time).
pub const AUTO_REREAD_SECS: i64 = 60;

/// The executor's host inside the daemon.
pub struct DaemonHost<H> {
    /// The machine.
    pub inner: H,
    /// The log and the state file.
    pub audit: Audit,
    view: View,
    ctx: Ctx,
    cache: Arc<Mutex<Cache>>,
    /// Set when the log or the state file could not be written.
    pub fatal: Option<&'static str>,
    /// The same code, kept where the start can read it after the executor
    /// that owned this host is gone ([`DaemonHost::fatal_note`]).
    fatal_note: Arc<Mutex<Option<&'static str>>>,
    /// The `status` warnings, as the executor last gave them.
    warnings: Vec<&'static str>,
    /// The marks of the last check ([`Host::take_check_marks`]), taken
    /// from the inner host's report with the audit event `check_marks`.
    check_marks: Vec<&'static str>,
    /// The `processes_read` word of the last check
    /// ([`Host::take_processes_read`]), taken from the same report.
    processes_read: Option<&'static str>,
    /// The marks the executor already keeps for the unit of the next
    /// check ([`Host::kept_check_marks`]), taken by that check.
    kept_marks: Vec<&'static str>,
    /// The last stop was seen to end `failed` ([`Host::take_stop_ended_failed`]).
    stop_failed: bool,
    /// [`pezate_safe_open::fallback_used`] when the cache was last made.
    fallback: bool,
    /// The warning about the root runner's host id file found at start
    /// ([`pezate_ipc::warning::RUNNER_HOST_ID_MISSING`] or
    /// [`pezate_ipc::warning::RUNNER_HOST_ID_UNTRUSTED`]); none when it was
    /// usable or not read.
    runner_host_id: Option<&'static str>,
    /// [`pezate_ipc::warning::AUTO_RESTORE_PARTIAL`] is given.
    auto_restore_partial: bool,
    /// [`pezate_ipc::warning::DIFF_BACKUP_CHOSEN_OVER_SNAPSHOT`] is given.
    diff_over_snapshot: bool,
    /// [`pezate_ipc::warning::RETAIN_DAYS_ROUNDED`] is given.
    retain_days_rounded: bool,
    /// What to do with notifications; all off until set.
    notify: Settings,
    /// The last apply was sent and PackageKit never said it finished.
    unsettled: bool,
    /// Where the notice for the auditor goes; none until set.
    audit_notice: Option<std::path::PathBuf>,
    /// The sha256 of the configuration loaded at start and when, for
    /// `status`; none until set.
    config_loaded: Option<(String, String)>,
    /// The protection level code of the configuration loaded at start,
    /// for `status` (`protection_level`).
    protection_level: Option<&'static str>,
    /// The code of the last failed snapshot access check
    /// ([`pezate_exec::Executor::snapshot_check`]), for `status`.
    snapshot_check: Option<&'static str>,
    /// The last look for the `btrfs` program
    /// ([`pezate_exec::Executor::btrfs_check`]), for `status`.
    btrfs_check: Option<&'static str>,
    /// The restore method of the settings the executor runs with, for
    /// `status` (`restore_backend`); none until set.
    restore_backend: Option<&'static str>,
    /// The last look at the boot configuration
    /// ([`pezate_exec::Executor::boot_check`]), for `status`.
    boot_check: Option<Result<(), pezate_exec::BootFinding>>,
    /// When the window of the count limits reached reopens
    /// ([`pezate_exec::Executor::limits_reopen_at`]), for `status`.
    limits_reopen_at: Option<String>,
    /// The waiting procedure under review that holds back a newer one
    /// ([`pezate_exec::Executor::held_for_review`]), for `status`.
    held_for_review: Option<String>,
    /// The limit of `check` and its counters of refusals, in memory only
    /// ([`crate::check_now::Gate`]).
    pub check_gate: crate::check_now::Gate,
    /// The counters of the other `request_refused` lines, keyed by uid,
    /// op, code and the plan's hash, in memory only.
    pub refusal_notes: crate::thin::Notes<RefusalKey, &'static str>,
    /// The counters of the `rollback_issued` and `keep_issued` lines,
    /// keyed by uid, op, event and the record's id, with the window and
    /// size of [`DaemonHost::refusal_notes`], in memory only.
    pub issued_notes: crate::thin::Notes<RefusalKey, &'static str>,
    /// How to read the automatic-approval policy; not asked for until set.
    auto: crate::auto_policy::Settings,
    /// The last answer about the policy: the hash of the one in force, or
    /// why none is. `None` before the first read.
    auto_last: Option<Result<(String, String), &'static str>>,
    /// When the policy was last read, from the host's clock.
    auto_read_at: Option<String>,
    /// When a read for `status` was last tried (also when the keys could
    /// not be read and the policy was not).
    auto_tried_at: Option<String>,
    /// Whether the executor's security-update gate can find a security
    /// update ([`pezate_exec::Executor::auto_gate_ready`]), looked at at
    /// start and again with every read of the policy (the reread for
    /// `status` at least every minute, and each decision when a plan
    /// arrives: [`pezate_exec::Host::auto_gate_seen`]), so it is never
    /// older than `read_at`; false without a
    /// gate, on an OS it does not know, or with a root missing, so
    /// `status` never says automatic approval is active while nothing can
    /// qualify.
    pub auto_gate_ready: bool,
    /// The free space of the audit log's file system
    /// ([`crate::log_space`]); not read until set.
    log_space: Option<crate::log_space::Watch>,
}

/// The key of a `request_refused` counter: uid, op, code and, for a
/// request about a plan the executor holds, that plan's hash as the
/// executor stored it ([`plan_key`]), so that the refusals about two
/// plans are counted apart. A plan id the executor does not hold, and a
/// request about no plan, have `None`: the key space grows only with the
/// plans held, never with text of the request.
pub type RefusalKey = (u32, &'static str, &'static str, Option<[u8; 32]>);

/// The 32 bytes of a plan hash `sha256:<64 lowercase hex>`; `None` for
/// any other form.
pub fn plan_key(h: &str) -> Option<[u8; 32]> {
    if !pezate_plan_model::is_sha256(h) {
        return None;
    }
    let hex = h.strip_prefix("sha256:")?.as_bytes();
    let nib = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        let hi = nib(*hex.get(2 * i)?)?;
        let lo = nib(*hex.get(2 * i + 1)?)?;
        *o = (hi << 4) | lo;
    }
    Some(out)
}

/// The group of a refusal counter for its untracked count: its code.
fn refusal_code(k: &RefusalKey) -> &'static str {
    k.2
}

/// At most one `request_refused` line per uid, op, code and plan in
/// this long (other than `check`'s, which has its own window).
pub const REFUSAL_WINDOW: std::time::Duration = std::time::Duration::from_secs(60);

/// Most (uid, op, code, plan) counters of refusal lines kept at once.
/// When they are full, the refusals with no counter share one window
/// ([`crate::thin::Notes`]): at most one line of theirs per
/// [`REFUSAL_WINDOW`], the others counted for their code.
pub const MAX_REFUSAL_NOTES: usize = 256;

/// Mode of the notice for the auditor: the executor writes, the auditor's
/// group (from the setgid directory) reads.
pub const NOTICE_MODE: u32 = 0o640;

impl<H: Inner> DaemonHost<H> {
    /// A host over `inner`, writing to `audit`.
    pub fn new(inner: H, audit: Audit, cache: Arc<Mutex<Cache>>) -> DaemonHost<H> {
        let mut h = DaemonHost {
            inner,
            audit,
            view: View::default(),
            ctx: Ctx::new("start"),
            cache,
            fatal: None,
            fatal_note: Arc::new(Mutex::new(None)),
            warnings: Vec::new(),
            check_marks: Vec::new(),
            processes_read: None,
            kept_marks: Vec::new(),
            stop_failed: false,
            fallback: pezate_safe_open::fallback_used(),
            runner_host_id: None,
            auto_restore_partial: false,
            diff_over_snapshot: false,
            retain_days_rounded: false,
            notify: Settings::default(),
            unsettled: false,
            audit_notice: None,
            config_loaded: None,
            protection_level: None,
            snapshot_check: None,
            btrfs_check: None,
            restore_backend: None,
            boot_check: None,
            limits_reopen_at: None,
            held_for_review: None,
            check_gate: crate::check_now::Gate::default(),
            refusal_notes: crate::thin::Notes::new(REFUSAL_WINDOW, MAX_REFUSAL_NOTES, refusal_code),
            issued_notes: crate::thin::Notes::new(REFUSAL_WINDOW, MAX_REFUSAL_NOTES, refusal_code),
            auto: crate::auto_policy::Settings::default(),
            auto_last: None,
            auto_read_at: None,
            auto_tried_at: None,
            auto_gate_ready: false,
            log_space: None,
        };
        h.update_cache();
        h
    }

    /// How to read the automatic-approval policy (from the configuration
    /// loaded at start).
    pub fn set_auto_approval(&mut self, s: crate::auto_policy::Settings) {
        self.auto = s;
        self.update_cache();
    }

    /// The automatic-approval policy now, with its signer's fingerprint
    /// and its `issued_at`, logging `auto_resumed` when a new one lifts a
    /// stop.
    fn auto_policy_now(
        &mut self,
        signers: &[pezate_approval::Signer],
        now: &str,
    ) -> Result<(pezate_exec::auto::PolicyInForce, String, String), &'static str> {
        use crate::auto_policy as ap;
        use pezate_exec::auto;
        let loaded = ap::read(&self.auto).and_then(|f| {
            ap::evaluate(
                &f,
                signers,
                &self.audit.saved.host_id,
                now,
                &self.auto,
                ap::After {
                    left_pl0: self.audit.auto.level_left_pl0_at.as_deref(),
                    chain_started: self.audit.auto.chain_started_at.as_deref(),
                    accepted: self.audit.auto.policy_issued_at.as_deref(),
                },
            )
        });
        if let Some(stop) = self.audit.auto.stopped.clone() {
            match &loaded {
                Ok(l) if ap::lifts(l, &stop.at, stop.policy_id.as_deref()) => {
                    let mut data = self.ctx.fields();
                    data.insert("policy_sha256".into(), json!(l.sha256));
                    data.insert("policy_id".into(), json!(l.policy.policy_id));
                    if crate::view::is_code(&stop.code) {
                        data.insert("stop_code".into(), json!(stop.code));
                    }
                    self.log(event_kind::AUTO_RESUMED, Value::Object(data))?;
                }
                _ if stop.code == auto::AUTO_STATE_UNREADABLE => {
                    return Err(auto::AUTO_STATE_UNREADABLE)
                }
                _ => return Err(auto::AUTO_STOPPED),
            }
        }
        let l = loaded?;
        let count = self.audit.auto.count_24h(now);
        Ok((
            auto::PolicyInForce {
                policy_sha256: l.sha256.clone(),
                policy_id: l.policy.policy_id.clone(),
                not_after: l.policy.not_after.clone(),
                count_24h: count,
            },
            l.fingerprint,
            l.policy.issued_at,
        ))
    }

    /// Log `auto_policy_loaded` or `auto_policy_refused` when the answer
    /// changed, with the notification `auto_approval_off` when a policy
    /// in force no longer is (a stop has its own: from `auto_stopped`, or
    /// [`DaemonHost::stop_note`]). `auto_policy_loaded` carries the
    /// policy's `issued_at`: the record keeps the largest one accepted.
    fn note_auto_policy(
        &mut self,
        r: &Result<(pezate_exec::auto::PolicyInForce, String, String), &'static str>,
    ) -> Result<(), &'static str> {
        let key = r
            .as_ref()
            .map(|(p, _, _)| (p.policy_sha256.clone(), p.not_after.clone()))
            .map_err(|c| *c);
        if self.auto_last.as_ref() == Some(&key) {
            return Ok(());
        }
        let was_in_force = matches!(self.auto_last, Some(Ok(_)));
        self.auto_last = Some(key);
        let mut data = self.ctx.fields();
        match r {
            Ok((p, fp, issued_at)) => {
                data.insert("policy_sha256".into(), json!(p.policy_sha256));
                data.insert("policy_id".into(), json!(p.policy_id));
                data.insert("issued_at".into(), json!(issued_at));
                data.insert("not_after".into(), json!(p.not_after));
                data.insert("signer_fingerprint".into(), json!(fp));
                self.log(event_kind::AUTO_POLICY_LOADED, Value::Object(data))
            }
            Err(code) => {
                data.insert("code".into(), json!(code));
                let note = (was_in_force && *code != pezate_exec::auto::AUTO_STOPPED)
                    .then(|| Note::auto_approval_off(&[crate::notify::POLICY_INACTIVE, code]));
                self.log_noted(event_kind::AUTO_POLICY_REFUSED, Value::Object(data), note)
            }
        }
    }

    /// [`DaemonHost::log`] with a notification queued after the event.
    /// When the event stops automatic approval and `note` does not say
    /// so already, the notification of the stop follows
    /// ([`DaemonHost::stop_note`]).
    fn log_noted(
        &mut self,
        event: &'static str,
        data: Value,
        note: Option<Note>,
    ) -> Result<(), &'static str> {
        if let Some(f) = self.fatal {
            return Err(f);
        }
        let ts = self.inner.now();
        let was_stopped = self.audit.auto.stopped.is_some();
        let r = self.audit.append(&ts, event, data).and_then(|()| {
            let told = note
                .as_ref()
                .is_some_and(|n| n.kind == Kind::AutoApprovalOff);
            let stop = self.stop_note(was_stopped).filter(|_| !told);
            let mut spool = Vec::new();
            for n in note.iter().chain(stop.iter()) {
                if let Some(s) = self.queue(&ts, n)? {
                    spool.push(s);
                }
            }
            self.audit.commit().map(|()| spool)
        });
        match r {
            Ok(spool) => {
                self.update_cache();
                for (id, bytes) in spool {
                    self.write_spool(id, &bytes);
                }
                Ok(())
            }
            Err(code) => {
                self.set_fatal(code);
                Err(code)
            }
        }
    }

    /// The notification `auto_approval_off` for a stop of automatic
    /// approval that the event just appended made: its codes are
    /// `auto_stopped` and the stop's reason
    /// ([`pezate_exec::auto::stop_reason`]). `None` when it was stopped
    /// before (only the first stop is told), when it is not stopped, when
    /// automatic approval is not asked for, and for an unreadable record
    /// (told when the policy is read, as not in force).
    fn stop_note(&self, was_stopped: bool) -> Option<Note> {
        if was_stopped || !self.auto.asked {
            return None;
        }
        let stop = self.audit.auto.stopped.as_ref()?;
        let reason = pezate_exec::auto::stop_reason(&stop.code)?;
        Some(Note::auto_approval_off(&[
            crate::notify::AUTO_STOPPED,
            reason,
        ]))
    }

    /// The sha256 (`sha256:<hex>`) of the configuration bytes loaded at
    /// start and the time they were loaded, given in `status`
    /// (`config_sha256`, `config_loaded_at`).
    pub fn set_config_loaded(&mut self, sha256: String, at: String) {
        self.config_loaded = Some((sha256, at));
        self.update_cache();
    }

    /// The protection level declared by the configuration loaded at start,
    /// as its fixed code, for `status`.
    pub fn set_protection_level(&mut self, d: pezate_exec::Declaration) {
        self.protection_level = Some(d.code());
        self.update_cache();
    }

    /// The restore method of the settings the executor runs with
    /// ([`pezate_exec::Config::restore_backend`]), as its fixed word,
    /// for `status`. The caller passes the value it hands to the
    /// executor's core, never a second reading of the configuration.
    pub fn set_restore_backend(&mut self, b: pezate_exec::RestoreBackend) {
        self.restore_backend = Some(b.as_str());
        self.update_cache();
    }

    /// The sha256 of the configuration loaded at start, once set.
    pub fn config_sha256(&self) -> Option<&str> {
        self.config_loaded.as_ref().map(|(h, _)| h.as_str())
    }

    /// Where to write the notice for the auditor from now on.
    pub fn set_audit_notice(&mut self, path: std::path::PathBuf) {
        self.audit_notice = Some(path);
    }

    /// What to do with notifications from now on.
    pub fn set_notify(&mut self, s: Settings) {
        self.notify = s;
    }

    /// Take `bytes` (the executor's state as loaded) as what is on disk,
    /// so the next save is compared with it.
    pub fn load_view(&mut self, bytes: &[u8]) -> Result<(), &'static str> {
        self.view = View::parse(bytes).ok_or("state_invalid")?;
        self.update_cache();
        Ok(())
    }

    /// The context for the events of the next changes.
    pub fn set_ctx(&mut self, ctx: Ctx) {
        self.ctx = ctx;
    }

    /// The `status` warnings ([`pezate_exec::Executor::warnings`]), set by
    /// the core thread at start and after every request and run.
    /// Also picks up [`pezate_safe_open::fallback_used`], which a file
    /// opened since may have turned on.
    pub fn set_warnings(&mut self, w: Vec<&'static str>) {
        let fallback = pezate_safe_open::fallback_used();
        if w != self.warnings || fallback != self.fallback {
            self.warnings = w;
            self.fallback = fallback;
            self.update_cache();
        }
    }

    /// The result of the last snapshot access check
    /// ([`pezate_exec::Executor::snapshot_check`]), set by the core thread
    /// with the warnings; given in `status` as `snapshot_check`.
    pub fn set_snapshot_check(&mut self, code: Option<&'static str>) {
        if code != self.snapshot_check {
            self.snapshot_check = code;
            self.update_cache();
        }
    }

    /// The result of the last look for the `btrfs` program
    /// ([`pezate_exec::Executor::btrfs_check`]), set by the core thread
    /// with the warnings; given in `status` as `btrfs_check`.
    pub fn set_btrfs_check(&mut self, code: Option<&'static str>) {
        if code != self.btrfs_check {
            self.btrfs_check = code;
            self.update_cache();
        }
    }

    /// The result of the last look at the boot configuration (gate 1,
    /// [`pezate_exec::Executor::boot_check`]), set by the core thread with
    /// the warnings; given in `status` as `boot_check`.
    pub fn set_boot_check(&mut self, got: Option<Result<(), pezate_exec::BootFinding>>) {
        if got != self.boot_check {
            self.boot_check = got;
            self.update_cache();
        }
    }

    /// When the window of the count limits reached reopens
    /// ([`pezate_exec::Executor::limits_reopen_at`]), set by the core
    /// thread with the warnings; given in `status` as `limits_reopen_at`.
    pub fn set_limits_reopen_at(&mut self, at: Option<String>) {
        if at != self.limits_reopen_at {
            self.limits_reopen_at = at;
            self.update_cache();
        }
    }

    /// The waiting procedure under review for which a newer procedure
    /// was refused ([`pezate_exec::Executor::held_for_review`]), set by
    /// the core thread with the warnings; given in `status` as
    /// `held_for_review`.
    pub fn set_held_for_review(&mut self, id: Option<String>) {
        if id != self.held_for_review {
            self.held_for_review = id;
            self.update_cache();
        }
    }

    /// The warning about the root runner's host id file found at start,
    /// given in `status`: [`pezate_ipc::warning::RUNNER_HOST_ID_MISSING`]
    /// or [`pezate_ipc::warning::RUNNER_HOST_ID_UNTRUSTED`], or none.
    pub fn set_runner_host_id_warning(&mut self, code: Option<&'static str>) {
        if code != self.runner_host_id {
            self.runner_host_id = code;
            self.update_cache();
        }
    }

    /// Give [`pezate_ipc::warning::AUTO_RESTORE_PARTIAL`] in `status`:
    /// the configuration asked for automatic approval on a `diff-backup`
    /// host, which runs as `manual`.
    pub fn set_auto_restore_partial(&mut self, on: bool) {
        if on != self.auto_restore_partial {
            self.auto_restore_partial = on;
            self.update_cache();
        }
    }

    /// Give [`pezate_ipc::warning::DIFF_BACKUP_CHOSEN_OVER_SNAPSHOT`] in
    /// `status`: the diff backup is configured where a snapshot method is
    /// available.
    pub fn set_diff_over_snapshot(&mut self, on: bool) {
        if on != self.diff_over_snapshot {
            self.diff_over_snapshot = on;
            self.update_cache();
        }
    }

    /// Give [`pezate_ipc::warning::RETAIN_DAYS_ROUNDED`] in `status`: the
    /// configuration sets `snapshot.retain_days` above
    /// `pezate_config::RETAIN_DAYS_MAX`, read as that.
    pub fn set_retain_days_rounded(&mut self, on: bool) {
        if on != self.retain_days_rounded {
            self.retain_days_rounded = on;
            self.update_cache();
        }
    }

    /// The `status` warnings now, in the order of
    /// [`pezate_ipc::warning::ALL`].
    pub fn warnings(&self) -> Vec<String> {
        if self.runner_host_id.is_none()
            && !self.auto_restore_partial
            && !self.diff_over_snapshot
            && !self.retain_days_rounded
        {
            return with_fallback(&self.warnings, self.fallback);
        }
        let partial = self
            .auto_restore_partial
            .then_some(pezate_ipc::warning::AUTO_RESTORE_PARTIAL);
        let over = self
            .diff_over_snapshot
            .then_some(pezate_ipc::warning::DIFF_BACKUP_CHOSEN_OVER_SNAPSHOT);
        let rounded = self
            .retain_days_rounded
            .then_some(pezate_ipc::warning::RETAIN_DAYS_ROUNDED);
        let w: Vec<&'static str> = pezate_ipc::warning::ALL
            .iter()
            .copied()
            .filter(|c| {
                Some(*c) == self.runner_host_id
                    || Some(*c) == partial
                    || Some(*c) == over
                    || Some(*c) == rounded
                    || self.warnings.contains(c)
            })
            .collect();
        with_fallback(&w, self.fallback)
    }

    /// Read the free space of the audit log's file system with `w` from
    /// now on ([`crate::log_space`]).
    pub fn set_log_space(&mut self, w: crate::log_space::Watch) {
        self.log_space = Some(w);
    }

    /// Read the free space of the audit log's file system again when due
    /// ([`crate::log_space::RECHECK`]). When it went below the floor,
    /// write `log_space_low` (`free_bytes`, `floor_bytes`), with a
    /// notification of kind `log_space_low` at most once per
    /// [`crate::log_space::NOTE_EVERY`]; when it is at least the floor
    /// plus [`crate::log_space::RECOVER_GAP`] again,
    /// `log_space_recovered`; on the first failed reading after one that
    /// worked (or at start), `log_space_unreadable` (`code`). Nothing
    /// otherwise. An error only when that line could not be written (the
    /// host is then fatal).
    pub fn log_space_look(&mut self) -> Result<(), &'static str> {
        use crate::log_space::{floor, Crossing};
        let Some(w) = self.log_space.as_mut() else {
            return Ok(());
        };
        let before = w.low();
        let crossed = w.look(std::time::Instant::now());
        let after = w.low();
        let Some(c) = crossed else {
            // Still low, with another reading: `status` shows the new one.
            if after != before {
                self.update_cache();
            }
            return Ok(());
        };
        let (event, r, note) = match c {
            Crossing::Low { reading, notify } => (
                event_kind::LOG_SPACE_LOW,
                reading,
                notify.then(Note::log_space_low),
            ),
            Crossing::Recovered(r) => (event_kind::LOG_SPACE_RECOVERED, r, None),
            Crossing::Unreadable(code) => {
                let mut data = self.ctx.fields();
                data.insert("code".into(), json!(code));
                return self.log(event_kind::LOG_SPACE_UNREADABLE, Value::Object(data));
            }
        };
        let mut data = self.ctx.fields();
        data.insert("free_bytes".into(), json!(r.free));
        data.insert("floor_bytes".into(), json!(floor(r.size)));
        self.log_noted(event, Value::Object(data), note)
    }

    /// Whether the free space of the audit log's file system was below
    /// the floor at the last reading: nothing new starts.
    pub fn log_space_low(&self) -> bool {
        self.log_space.as_ref().is_some_and(|w| w.low().is_some())
    }

    /// How long the idle executor waits at most before reading the free
    /// space again ([`crate::log_space::Watch::wait_secs`]: every
    /// [`crate::log_space::IDLE_READ_SECS`] seconds while not low, every
    /// [`crate::log_space::LOW_WAIT_SECS`] while low). `None` when it is
    /// not read.
    pub fn log_space_wait(&self) -> Option<u64> {
        self.log_space
            .as_ref()
            .map(|w| w.wait_secs(std::time::Instant::now()))
    }

    /// The current view.
    pub fn view(&self) -> &View {
        &self.view
    }

    /// Mark the host fatal with `code`.
    fn set_fatal(&mut self, code: &'static str) {
        self.fatal = Some(code);
        *lock(&self.fatal_note) = Some(code);
    }

    /// The code that made the host fatal, readable after the host itself
    /// is dropped (a restore that failed consumes it): the start exits
    /// with that code's status rather than a guessed one.
    pub fn fatal_note(&self) -> Arc<Mutex<Option<&'static str>>> {
        self.fatal_note.clone()
    }

    /// Nothing that changes the machine (a snapshot, an apply, a hold, a
    /// unit action, a file write, a rollback) starts once the log or the
    /// state could not be written: it could not be recorded.
    fn refuse_if_fatal(&self) -> Result<(), HostError> {
        match self.fatal {
            Some(_) => Err(no("persist_failed")),
            None => Ok(()),
        }
    }

    /// Append one event and write the state. Marks the host fatal on
    /// failure. When the event stops automatic approval, its notification
    /// `auto_approval_off` follows, once.
    pub fn log(&mut self, event: &'static str, data: Value) -> Result<(), &'static str> {
        self.log_noted(event, data, None)
    }

    /// Seconds until the policy is due to be read again for `status`
    /// ([`AUTO_REREAD_SECS`] after the last try; 0 when due or never
    /// tried, or when a time cannot be read). `None` when automatic
    /// approval is not asked for.
    pub fn auto_reread_wait(&self) -> Option<u64> {
        if !self.auto.asked {
            return None;
        }
        let t = pezate_ipc::utc::parse;
        let (Some(read), Some(now)) = (
            self.auto_tried_at.as_deref().and_then(t),
            t(&self.inner.now()),
        ) else {
            return Some(0);
        };
        // A clock set back: due now.
        if now < read {
            return Some(0);
        }
        Some(u64::try_from((read + AUTO_REREAD_SECS - now).max(0)).unwrap_or(0))
    }

    /// The host's clock, taken before a read for `status` is tried and
    /// given to [`DaemonHost::auto_tried`] after it.
    pub fn auto_try_begins(&self) -> String {
        self.inner.now()
    }

    /// A read for `status` was tried, begun at `begun`
    /// ([`DaemonHost::auto_try_begins`]); [`DaemonHost::auto_reread_wait`]
    /// counts from the beginning, not from the end: a policy written while
    /// the read ran, after the files were read, is read again at the next
    /// reread, however late the read ended on the host's clock.
    pub fn auto_tried(&mut self, begun: String) {
        self.auto_tried_at = Some(begun);
    }

    fn auto_status(&self) -> pezate_ipc::AutoApprovalStatus {
        let now = self.inner.now();
        let (mut in_force, mut code, mut not_after) = match &self.auto_last {
            Some(Ok((_, end))) => (true, None, Some(end.clone())),
            Some(Err(c)) => (false, Some((*c).to_string()), None),
            None => (false, None, None),
        };
        let mut stop_reason = None;
        // Stopped: not in force, whatever the policy last read says (it
        // is read again at most a minute later). With `auto_stopped`, the
        // reason, from a closed list.
        if let Some(stop) = &self.audit.auto.stopped {
            in_force = false;
            stop_reason = pezate_exec::auto::stop_reason(&stop.code).map(str::to_string);
            code = Some(
                if stop_reason.is_none() {
                    pezate_exec::auto::AUTO_STATE_UNREADABLE
                } else {
                    pezate_exec::auto::AUTO_STOPPED
                }
                .to_string(),
            );
            not_after = None;
        }
        // Ended since the last read (or a time that cannot be read).
        let t = pezate_ipc::utc::parse;
        if in_force
            && !matches!((not_after.as_deref().and_then(t), t(&now)), (Some(e), Some(n)) if n < e)
        {
            in_force = false;
            code = Some(pezate_exec::auto::POLICY_EXPIRED.to_string());
            not_after = None;
        }
        pezate_ipc::AutoApprovalStatus {
            in_force,
            gate_ready: self.auto_gate_ready,
            code,
            stop_reason,
            not_after,
            read_at: self.auto_read_at.clone(),
            count_24h: self.audit.auto.count_24h(&now) as u64,
            max_24h: pezate_exec::auto::AUTO_MAX_PER_DAY as u64,
        }
    }

    fn update_cache(&mut self) {
        let b = &self.audit.saved.log;
        let mut log = LogHead::of(b).position();
        log.genesis.clone_from(&self.audit.saved.first_genesis);
        let status = StatusReply {
            version: env!("CARGO_PKG_VERSION").to_string(),
            host_id: self.audit.saved.host_id.clone(),
            paused: self.view.paused,
            pause_reason: self.view.pause_reason().map(str::to_string),
            paused_by_uid: self.view.paused_by_uid(),
            paused_at: self.view.paused_at().map(str::to_string),
            limits_reopen_at: self
                .limits_reopen_at
                .clone()
                .filter(|t| pezate_auditlog::is_timestamp(t)),
            running: self.view.running().map(|p| p.proc.plan_id.clone()),
            log,
            plans: self.view.listed(),
            warnings: self.warnings(),
            config_sha256: self.config_loaded.as_ref().map(|(h, _)| h.clone()),
            config_loaded_at: self.config_loaded.as_ref().map(|(_, t)| t.clone()),
            protection_level: self.protection_level.map(str::to_string),
            auto_approval: self.auto.asked.then(|| self.auto_status()),
            planner_chain_restarted_at: self.view.planner_chain_restarted_at(),
            audit_overdue: self.view.audit_overdue(),
            snapshot_check: self.snapshot_check.map(str::to_string),
            btrfs_check: self.btrfs_check.map(str::to_string),
            restore_backend: self.restore_backend.map(str::to_string),
            boot_check: self.boot_check.map(|got| match got {
                Ok(()) => pezate_ipc::BootCheck {
                    eligible: true,
                    code: None,
                    detail: None,
                },
                Err(f) => pezate_ipc::BootCheck {
                    eligible: false,
                    code: Some(f.code.to_string()),
                    detail: Some(f.detail.to_string()),
                },
            }),
            hand_offs: self.view.hand_offs_listed(),
            held_for_review: self
                .held_for_review
                .clone()
                .filter(|id| pezate_plan_model::is_plan_id(id)),
            audit_log_space: self.log_space.as_ref().and_then(|w| w.low()).map(|r| {
                pezate_ipc::AuditLogSpace {
                    code: crate::log_space::LOG_SPACE_LOW.to_string(),
                    free_bytes: r.free,
                    floor_bytes: crate::log_space::floor(r.size),
                }
            }),
        };
        let audit_pending = self.view.audit_pending();
        let mut c = lock(&self.cache);
        c.plans.clone_from(&status.plans);
        c.audit_pending = audit_pending;
        c.status = status;
    }

    fn save(&mut self, state: &[u8]) -> Result<(), &'static str> {
        if let Some(f) = self.fatal {
            return Err(f);
        }
        let new = View::parse(state).ok_or("state_write_failed")?;
        let (events, notes) = diff_noted(&self.view, &new, &self.ctx);
        let ts = self.inner.now();
        let mut notes = notes.into_iter().peekable();
        let mut spool = Vec::new();
        // Log first, then state.
        for (i, (name, data)) in events.into_iter().enumerate() {
            let was_stopped = self.audit.auto.stopped.is_some();
            self.audit.append(&ts, name, data)?;
            let mut told = false;
            while let Some((_, note)) = notes.next_if(|(at, _)| *at == i) {
                told |= note.kind == Kind::AutoApprovalOff;
                if let Some(s) = self.queue(&ts, &note)? {
                    spool.push(s);
                }
            }
            // A stop made by an event that has no notification of its
            // own (the planner's chain restart): told once, here.
            if let Some(note) = self.stop_note(was_stopped).filter(|_| !told) {
                if let Some(s) = self.queue(&ts, &note)? {
                    spool.push(s);
                }
            }
        }
        let notices = self.view.new_pending(&new);
        if notices > 0 && self.audit_notice.is_some() {
            self.audit.saved.audit_notice_seq =
                self.audit.saved.audit_notice_seq.saturating_add(notices);
        }
        self.audit.set_exec(state, crate::busy::Marker::of(&new))?;
        self.audit.commit()?;
        self.view = new;
        let running = self.view.running().map(|p| p.proc.plan_id.clone());
        self.inner.set_plan(running.as_deref());
        self.update_cache();
        // After the state is written, and never a reason to fail the
        // save: the change has happened.
        for (id, bytes) in spool {
            self.write_spool(id, &bytes);
        }
        if notices > 0 {
            self.write_notice();
        }
        Ok(())
    }

    /// At start, once the sockets are open: write the notice for the
    /// auditor again, with the counter as saved, when a procedure waits
    /// for its result (as `pending` on `audit.sock` gives them). Nothing
    /// otherwise. A failure is only logged, as for every notice.
    pub fn start_notice(&mut self) {
        if self.view.audit_pending().is_empty() {
            return;
        }
        self.set_ctx(Ctx::new("start"));
        self.write_notice();
    }

    /// Replace the notice for the auditor with the current counter. A
    /// failure is only logged.
    fn write_notice(&mut self) {
        let Some(path) = self.audit_notice.clone() else {
            return;
        };
        let seq = self.audit.saved.audit_notice_seq;
        if let Err(code) = write_notice(&path, seq) {
            let mut data = self.ctx.fields();
            data.insert("code".into(), Value::from(code));
            data.insert("seq".into(), Value::from(seq));
            // A failure to log marks the host fatal, as for every event.
            let _ = self.log(event_kind::AUDIT_NOTICE_FAILED, Value::Object(data));
        }
    }

    /// Make the notification for `note`, recorded by the audit line just
    /// written: the next id, the journal line and `notify_queued`. Returns
    /// the id and bytes to spool once the state is written. Errors only
    /// when the audit log cannot be written.
    fn queue(&mut self, ts: &str, note: &Note) -> Result<Option<(u64, Vec<u8>)>, &'static str> {
        if !self.notify.enabled() {
            return Ok(None);
        }
        let b = &self.audit.saved.log;
        let id = self.audit.saved.notify_seq.saturating_add(1);
        let made = b
            .last_seq
            .ok_or("notify_no_audit_line")
            .and_then(|seq| {
                let audit = pezate_plan_model::notify::AuditRef {
                    log: b.file.clone(),
                    seq,
                    hash: b.head.clone(),
                };
                note.payload(id, ts, &self.audit.saved.host_id, audit)
            })
            .and_then(|mut n| {
                n.included = note.included(self.notify.include_packages, self.notify.include_cves);
                n.encode_fitting()
                    .map(|bytes| (n, bytes))
                    .map_err(|e| e.code)
            });
        let (n, bytes) = match made {
            Ok(x) => x,
            Err(code) => {
                let mut data = self.ctx.fields();
                data.insert("code".into(), Value::from(code));
                self.audit
                    .append(ts, event_kind::NOTIFY_SPOOL_FAILED, Value::Object(data))?;
                return Ok(None);
            }
        };
        // The id is used now, written or not, so it is never given twice.
        self.audit.saved.notify_seq = id;
        if self.notify.journal {
            let _ = writeln!(std::io::stderr(), "{}", crate::notify::journal_line(&n));
        }
        let file = self
            .notify
            .spool
            .as_ref()
            .map(|_| pezate_plan_model::notify::spool_name(id));
        let mut data = self.ctx.fields();
        data.insert("id".into(), Value::from(id));
        data.insert("kind".into(), Value::from(n.kind.name()));
        data.insert("file".into(), file.map_or(Value::Null, Value::from));
        self.audit
            .append(ts, event_kind::NOTIFY_QUEUED, Value::Object(data))?;
        Ok(self.notify.spool.is_some().then_some((id, bytes)))
    }

    /// Write one notification to the spool and log what went wrong or
    /// was pruned. A failure here is only logged.
    fn write_spool(&mut self, id: u64, bytes: &[u8]) {
        let Some(dir) = self.notify.spool.clone() else {
            return;
        };
        let mut data = self.ctx.fields();
        let event = match crate::notify::spool(&dir, self.notify.spool_owner, id, bytes) {
            Spooled::Written { pruned: 0, tmp: 0 } => return,
            Spooled::Written { pruned, tmp } => {
                data.insert("count".into(), Value::from(pruned));
                data.insert("tmp".into(), Value::from(tmp));
                event_kind::NOTIFY_SPOOL_PRUNED
            }
            Spooled::Missing => {
                data.insert("id".into(), Value::from(id));
                event_kind::NOTIFY_SPOOL_MISSING
            }
            Spooled::Failed(code) => {
                data.insert("id".into(), Value::from(id));
                data.insert("code".into(), Value::from(code));
                event_kind::NOTIFY_SPOOL_FAILED
            }
        };
        // A failure to log marks the host fatal, as for every event.
        let _ = self.log(event, Value::Object(data));
    }
}

impl<H: Inner> crate::check_now::CheckHost for DaemonHost<H> {
    fn timer_state(&mut self, unit: FixedUnit) -> Result<String, &'static str> {
        self.inner.fixed_timer_state(unit).map_err(|e| e.code)
    }
    fn start(
        &mut self,
        unit: FixedUnit,
    ) -> Result<pezate_exec_host::systemd_actions::FixedStart, &'static str> {
        self.inner.start_fixed(unit).map_err(|e| e.code)
    }
    fn log(&mut self, kind: &'static str, data: Value) -> Result<(), &'static str> {
        DaemonHost::log(self, kind, data)
    }
}

impl<H: Inner> DaemonHost<H> {
    /// The hash of the plan a health check is for: the running one, or
    /// the one in its second check; `None` when not a SHA-256.
    fn checked_plan_hash(&self) -> Option<String> {
        let plan = self.view.running().or_else(|| {
            self.view.plans.iter().find(|p| {
                p.state == pezate_ipc::State::Verifying
                    && p.verify.as_ref().is_some_and(|v| v.started)
            })
        });
        plan.map(|p| p.plan_hash.clone())
            .filter(|h| pezate_plan_model::is_sha256(h))
    }
}

impl<H: Inner> Host for DaemonHost<H> {
    fn now(&self) -> String {
        self.inner.now()
    }
    fn random_id(&mut self) -> Result<String, HostError> {
        self.inner.random_id()
    }
    fn packages(&self) -> Result<Packages, HostError> {
        self.inner.packages()
    }
    fn auto_policy(
        &mut self,
        signers: &[pezate_approval::Signer],
    ) -> Result<pezate_exec::auto::PolicyInForce, &'static str> {
        if !self.auto.asked {
            return Err(pezate_exec::auto::AUTO_MODE_OFF);
        }
        let now = self.inner.now();
        let r = self.auto_policy_now(signers, &now);
        self.auto_read_at = Some(now.clone());
        self.auto_tried_at = Some(now);
        self.note_auto_policy(&r)?;
        self.update_cache();
        r.map(|(p, _, _)| p)
    }
    fn auto_gate_seen(&mut self, ready: bool) {
        // Shown with the policy read that follows (it refreshes the
        // cache); a change refreshes it at once too.
        if self.auto_gate_ready != ready {
            self.auto_gate_ready = ready;
            self.update_cache();
        }
    }
    fn resolve(&self, upgrades: &[(String, String)]) -> Result<Resolution, HostError> {
        self.inner.resolve(upgrades)
    }
    fn resolve_checked(
        &self,
        upgrades: &[(String, String)],
        pkgs: &Packages,
    ) -> Result<Resolution, HostError> {
        self.inner.resolve_checked(upgrades, pkgs)
    }
    fn targets_not_available(&self) -> Vec<usize> {
        self.inner.targets_not_available()
    }
    fn snapshot(&mut self) -> Result<String, HostError> {
        self.refuse_if_fatal()?;
        self.inner.snapshot()
    }
    fn snapshot_access(&mut self) -> Result<(), HostError> {
        self.inner.snapshot_access()
    }
    fn apply(&mut self, res: &Resolution) -> Result<(), HostError> {
        self.refuse_if_fatal()?;
        let got = self.inner.apply(res);
        let report = self.inner.take_apply_report();
        // Sent, and not settled: PackageKit never said it finished, or
        // it said so without success and a package manager lock was
        // still held at the end of the wait for it. PackageKit (or the
        // dpkg it started) may still be at work.
        self.unsettled = match &report {
            Some(r) => r.outcome.started && !r.outcome.settled,
            None => self.inner.apply_unsettled(),
        };
        if let Some(report) = report {
            // Logged at once, whatever the result, before the executor
            // reads the package state back and saves what follows.
            let mut data = self.ctx.fields();
            if let Some(p) = self.view.running() {
                if pezate_plan_model::is_sha256(&p.plan_hash) {
                    data.insert("plan_hash".into(), Value::from(p.plan_hash.clone()));
                }
            }
            data.extend(apply_fields(&report));
            if self
                .log(crate::event_kind::PACKAGE_APPLY_RESULT, Value::Object(data))
                .is_err()
            {
                // Fatal already; the state save after this fails too.
                return Err(no("persist_failed"));
            }
        }
        got
    }
    fn package_manager_busy(&mut self) -> Result<bool, HostError> {
        self.inner.package_manager_busy()
    }
    fn dpkg_interrupted(&self) -> Result<u32, HostError> {
        self.inner.dpkg_interrupted()
    }
    fn apply_unsettled(&mut self) -> bool {
        std::mem::take(&mut self.unsettled)
    }
    fn package_manager_waited(&mut self, w: &pezate_exec::PackageManagerWait) {
        let mut data = self.ctx.fields();
        // Named by the executor: a manual rollback's plan is not running.
        if pezate_plan_model::is_sha256(&w.plan_hash) {
            data.insert("plan_hash".into(), Value::from(w.plan_hash.clone()));
        }
        data.insert("after".into(), Value::from(w.after));
        data.insert("result".into(), Value::from(w.result));
        data.insert("polls".into(), Value::from(w.polls));
        data.insert("waited_secs".into(), Value::from(w.waited_secs));
        if let Some(code) = w.last_error {
            data.insert("last_error".into(), Value::from(code));
        }
        // A failure to log marks the host fatal; the state save after
        // this fails too.
        let _ = self.log(event_kind::PACKAGE_MANAGER_WAIT, Value::Object(data));
    }
    fn hold(&mut self, name: &str, hold: bool) -> Result<(), HostError> {
        self.refuse_if_fatal()?;
        self.inner.hold(name, hold)
    }
    fn unit(&mut self, action: UnitAction, name: &str) -> Result<(), HostError> {
        self.stop_failed = false;
        self.refuse_if_fatal()?;
        let got = self.inner.unit(action, name);
        let end = self.inner.take_stop_end();
        if let (UnitAction::Stop, Ok(()), Some(end)) = (action, &got, end) {
            if end.failed() {
                // Marked by the executor ([`Host::take_stop_ended_failed`])
                // and logged at once, before the state that follows.
                self.stop_failed = true;
                let mut data = self.ctx.fields();
                if let Some(h) = self.checked_plan_hash() {
                    data.insert("plan_hash".into(), Value::from(h));
                }
                data.extend(stop_marks_fields(name, &end));
                if self
                    .log(crate::event_kind::CHECK_MARKS, Value::Object(data))
                    .is_err()
                {
                    return Err(no("persist_failed"));
                }
            }
        }
        got
    }
    fn take_stop_ended_failed(&mut self) -> bool {
        std::mem::take(&mut self.stop_failed)
    }
    fn file_info(&self, path: &str) -> Result<FileInfo, HostError> {
        self.inner.file_info(path)
    }
    fn file_writable(&self, path: &str) -> Result<bool, HostError> {
        self.inner.file_writable(path)
    }
    fn file_selinux_labelled(&self, path: &str) -> Result<bool, HostError> {
        self.inner.file_selinux_labelled(path)
    }
    fn root_subvolume(&self) -> Result<pezate_exec::RootSubvolume, HostError> {
        self.inner.root_subvolume()
    }
    fn btrfs_present(&self) -> bool {
        self.inner.btrfs_present()
    }
    fn boot_config(&self) -> Result<(), pezate_exec::BootFinding> {
        self.inner.boot_config()
    }
    fn package_boot_class(
        &self,
        name: &str,
        arch: Option<&str>,
    ) -> Result<Option<&'static str>, HostError> {
        self.inner.package_boot_class(name, arch)
    }
    fn running_kernel(&self) -> Result<pezate_exec::RunningKernel, HostError> {
        self.inner.running_kernel()
    }
    fn installed_kernel_images(&self) -> Result<Vec<(String, String)>, HostError> {
        self.inner.installed_kernel_images()
    }
    fn boot_inventory(&self) -> Result<pezate_exec::BootInventory, HostError> {
        self.inner.boot_inventory()
    }
    fn write_file(
        &mut self,
        path: &str,
        before: Option<&str>,
        content: &str,
    ) -> Result<(), HostError> {
        self.refuse_if_fatal()?;
        self.inner.write_file(path, before, content)
    }
    fn check(&mut self, check: &CheckStep) -> Result<(), HostError> {
        let kept = std::mem::take(&mut self.kept_marks);
        let got = self.inner.check(check);
        self.check_marks.clear();
        self.processes_read = None;
        let fields = match self.inner.take_check_report() {
            Some(mut report) => {
                // The marks the executor keeps go in the same list.
                report.inactive.marks = merge_marks(&report.inactive.marks, &kept);
                // Also kept with the procedure, for `status`.
                self.check_marks.clone_from(&report.inactive.marks);
                self.processes_read = report.inactive.processes_read;
                Some(check_marks_fields(&report))
            }
            // A plain pass of a unit already marked: logged with the kept
            // marks alone (what this look read was a plain pass).
            None if got.is_ok()
                && check.kind == pezate_plan_model::CheckKind::UnitInactive
                && !kept.is_empty() =>
            {
                self.check_marks = merge_marks(&[], &kept);
                check
                    .name
                    .as_deref()
                    .map(|unit| kept_marks_fields(unit, &self.check_marks))
            }
            None => None,
        };
        if let Some(fields) = fields {
            // Logged at once, before the executor saves what follows.
            let mut data = self.ctx.fields();
            if let Some(h) = self.checked_plan_hash() {
                data.insert("plan_hash".into(), Value::from(h));
            }
            data.extend(fields);
            if self
                .log(crate::event_kind::CHECK_MARKS, Value::Object(data))
                .is_err()
            {
                // Fatal already; the state save after this fails too.
                return Err(no("persist_failed"));
            }
        }
        got
    }
    fn take_check_marks(&mut self) -> Vec<&'static str> {
        std::mem::take(&mut self.check_marks)
    }
    fn take_processes_read(&mut self) -> Option<&'static str> {
        self.processes_read.take()
    }
    fn kept_check_marks(&mut self, _unit: &str, marks: &[&'static str]) {
        self.kept_marks = marks.to_vec();
    }
    fn failed_units_excused(&mut self, e: &pezate_exec::FailedUnitsExcused) {
        let mut data = self.ctx.fields();
        if let Some(h) = self.checked_plan_hash() {
            data.insert("plan_hash".into(), Value::from(h));
        }
        data.extend(failed_units_excused_fields(e));
        // A failure is fatal already: the state save after this fails.
        let _ = self.log(crate::event_kind::FAILED_UNITS_EXCUSED, Value::Object(data));
    }
    fn failed_units_new(&mut self, e: &pezate_exec::FailedUnitsNew) {
        let mut data = self.ctx.fields();
        if let Some(h) = self.checked_plan_hash() {
            data.insert("plan_hash".into(), Value::from(h));
        }
        data.extend(failed_units_new_fields(e));
        // A failure is fatal already: the state save after this fails.
        let _ = self.log(crate::event_kind::FAILED_UNITS_NEW, Value::Object(data));
    }
    fn failed_units_names_notice(&mut self, e: &pezate_exec::FailedNamesNotice) {
        let mut data = self.ctx.fields();
        if let Some(h) = self.checked_plan_hash() {
            data.insert("plan_hash".into(), Value::from(h));
        }
        data.extend(failed_units_names_notice_fields(e));
        // A failure is fatal already: the state save after this fails.
        let _ = self.log(
            crate::event_kind::FAILED_UNITS_NAMES_NOTICE,
            Value::Object(data),
        );
    }
    fn package_units(&self, name: &str, arch: Option<&str>) -> Result<Vec<String>, HostError> {
        self.inner.package_units(name, arch)
    }
    fn unit_status(&mut self, name: &str) -> Result<pezate_exec::UnitStatus, HostError> {
        self.inner.unit_status(name)
    }
    fn unit_restarts(&mut self, name: &str) -> Result<pezate_exec::RestartRead, HostError> {
        self.inner.unit_restarts(name)
    }
    fn unit_invocation(&mut self, name: &str) -> Result<Option<String>, HostError> {
        self.inner.unit_invocation(name)
    }
    fn ephemeral_port_range(&self) -> (u16, u16) {
        self.inner.ephemeral_port_range()
    }
    fn sleep(&mut self, secs: u64) {
        self.inner.sleep(secs)
    }
    fn listening_ports(&mut self) -> Result<Vec<u16>, HostError> {
        self.inner.listening_ports()
    }
    fn failed_units(&mut self) -> Result<u32, HostError> {
        self.inner.failed_units()
    }
    fn own_fetch_state(&mut self) -> Result<Option<pezate_exec::OwnFetchState>, HostError> {
        self.inner.own_fetch_state()
    }
    fn failed_unit_names(
        &mut self,
        max: usize,
    ) -> Result<Option<pezate_exec::FailedUnitList>, HostError> {
        self.inner.failed_unit_names(max)
    }
    fn active_service_timestamps(
        &mut self,
        max: usize,
    ) -> Result<Option<Vec<(String, u64)>>, HostError> {
        self.inner.active_service_timestamps(max)
    }
    fn healthcheck_definitions(&mut self, profiles: &[String]) -> Definitions {
        self.inner.healthcheck_definitions(profiles)
    }
    fn diff_probe(&mut self) -> Result<pezate_exec::diff::Probe, &'static str> {
        self.inner.diff_probe()
    }
    fn diff_facts(
        &self,
        res: &Resolution,
    ) -> Result<Vec<pezate_exec::diff::PackageFacts>, HostError> {
        self.inner.diff_facts(res)
    }
    // The three below never run on a host that can no longer write: the
    // copy and its restore start only with a record.
    fn diff_fetch(&mut self, res: &Resolution) -> Result<(), HostError> {
        self.refuse_if_fatal()?;
        self.inner.diff_fetch(res)
    }
    fn diff_save(
        &mut self,
        input: &pezate_exec::diff::SaveInput,
    ) -> Result<pezate_exec::diff::SaveResult, HostError> {
        self.refuse_if_fatal()?;
        self.inner.diff_save(input)
    }
    fn diff_restore(
        &mut self,
        plan_id: &str,
    ) -> Result<pezate_exec::diff::RestoreResult, HostError> {
        self.refuse_if_fatal()?;
        self.inner.diff_restore(plan_id)
    }
    fn rollback(&mut self, snapshot: &str) -> Result<Rollback, HostError> {
        // The executor starts a rollback only after `rolling_back` is
        // saved; a host that can no longer write never starts the helper
        // without a record, whoever asks.
        self.refuse_if_fatal()?;
        let got = self.inner.rollback(snapshot);
        if let Some(report) = self.inner.take_rollback_report() {
            // Logged before the executor saves the state that follows from
            // it, as every other event. The plan is named by its hash, as
            // in every event (never the planner's plan id).
            let mut data = self.ctx.fields();
            if let Some(p) = self.view.running() {
                if pezate_plan_model::is_sha256(&p.plan_hash) {
                    data.insert("plan_hash".into(), Value::from(p.plan_hash.clone()));
                }
            }
            data.extend(report.fields());
            if self
                .log(crate::event_kind::ROLLBACK_RESULT, Value::Object(data))
                .is_err()
            {
                // Fatal already; the state save after this fails too.
                return Err(no("persist_failed"));
            }
        }
        got
    }
    fn check_snapshot(&mut self, plan_id: &str, snapshot: &str) -> Result<(), HostError> {
        self.inner.check_snapshot(plan_id, snapshot)
    }
    fn same_subvolume_as_root(&self, path: &str) -> Placement {
        self.inner.same_subvolume_as_root(path)
    }
    fn placement_rule(&self, path: &str) -> Result<(), &'static str> {
        self.inner.placement_rule(path)
    }
    fn boot_id(&self) -> Result<String, HostError> {
        self.inner.boot_id()
    }
    fn snapshot_position(&mut self) -> Result<SnapshotPosition, HostError> {
        let got = self.inner.snapshot_position();
        // What was read, before the state that follows from it.
        let mut data = self.ctx.fields();
        match &got {
            Ok(pos) => {
                for (k, v) in [("default", &pos.default), ("booted", &pos.booted)] {
                    data.extend(snapshot_number_field(k, v.as_deref()));
                }
            }
            Err(e) => {
                data.insert("code".into(), Value::from(e.code));
            }
        }
        if self
            .log(crate::event_kind::SNAPSHOT_POSITION, Value::Object(data))
            .is_err()
        {
            return Err(no("persist_failed"));
        }
        got
    }
    fn rollback_target(&mut self) -> Option<String> {
        self.inner.rollback_target()
    }
    fn rollback_target_id(&mut self) -> Option<u64> {
        self.inner.rollback_target_id()
    }
    fn rollback_left_behind(&mut self) -> (Option<Vec<u32>>, Option<&'static str>) {
        self.inner.rollback_left_behind()
    }
    /// From this daemon's own audit log, not the machine
    /// ([`Audit::last_rollback_result`]).
    fn logged_rollback(
        &self,
        plan_hash: &str,
    ) -> Result<Option<pezate_exec::LoggedRollback>, HostError> {
        self.audit
            .last_rollback_result(plan_hash)
            .map_err(|code| HostError { code })
    }
    fn persist(&mut self, state: &[u8]) -> Result<(), HostError> {
        self.save(state).map_err(|code| {
            self.set_fatal(code);
            no("persist_failed")
        })
    }
    /// Beside the state file, as the state is written. A failure leaves
    /// the state as it was (the procedure is refused), so it is not fatal.
    fn store_scripts(&mut self, plan_id: &str, bytes: &[u8]) -> Result<(), HostError> {
        if self.fatal.is_some() {
            return Err(no("persist_failed"));
        }
        self.audit
            .store_scripts(plan_id, bytes)
            .map_err(|code| HostError { code })
    }
    /// After a state without the procedure was saved. A failure leaves
    /// the file behind; the executor goes on.
    fn remove_scripts(&mut self, plan_id: &str) -> Result<(), HostError> {
        self.audit
            .remove_scripts(plan_id)
            .map_err(|code| HostError { code })
    }
    fn load_scripts(&self, plan_id: &str) -> Result<Option<Vec<u8>>, HostError> {
        self.audit
            .load_scripts(plan_id)
            .map_err(|code| HostError { code })
    }
}

/// Write `seq` and a newline as the notice at `path`: a temporary file
/// beside it (`.<name>.tmp`, made new, mode [`NOTICE_MODE`]), then a
/// rename over the notice. A temporary file left by an earlier write that
/// never finished is removed first, if it is a regular file. Errors are
/// codes.
pub fn write_notice(path: &std::path::Path, seq: u64) -> Result<(), &'static str> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let dir = path.parent().ok_or("audit_notice_bad_path")?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("audit_notice_bad_path")?;
    let tmp = dir.join(format!(".{name}.tmp"));
    match std::fs::symlink_metadata(&tmp) {
        Ok(m) if m.file_type().is_file() => {
            std::fs::remove_file(&tmp).map_err(|_| "audit_notice_stale_tmp")?;
        }
        Ok(_) => return Err("audit_notice_stale_tmp"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err("audit_notice_unreadable"),
    }
    let written = (|| -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(NOTICE_MODE)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(&tmp)?;
        f.set_permissions(std::fs::Permissions::from_mode(NOTICE_MODE))?;
        f.write_all(format!("{seq}\n").as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if written.is_err() {
        if std::fs::symlink_metadata(&tmp).is_ok_and(|m| m.file_type().is_file()) {
            let _ = std::fs::remove_file(&tmp);
        }
        return Err("audit_notice_write_failed");
    }
    Ok(())
}

/// A snapshot id as an audit field `key`: the number itself when it is
/// one, its hash otherwise, `null` when unknown.
fn snapshot_number_field(key: &str, v: Option<&str>) -> serde_json::Map<String, Value> {
    let mut m = serde_json::Map::new();
    match v {
        Some(s) if !s.is_empty() && s.len() <= 20 && s.bytes().all(|b| b.is_ascii_digit()) => {
            m.insert(key.into(), Value::from(s));
        }
        Some(s) => {
            m.insert(
                format!("{key}_hash"),
                Value::from(pezate_plan_model::hash_bytes(s.as_bytes())),
            );
        }
        None => {
            m.insert(key.into(), Value::Null);
        }
    }
    m
}

/// The executor's `warnings`, with [`pezate_ipc::warning::OPENAT2_FALLBACK`]
/// once when `fallback` (it is last in [`pezate_ipc::warning::ALL`], so the
/// order stays that of `ALL`).
pub fn with_fallback(warnings: &[&'static str], fallback: bool) -> Vec<String> {
    let code = pezate_ipc::warning::OPENAT2_FALLBACK;
    let mut out: Vec<String> = warnings
        .iter()
        .filter(|w| **w != code)
        .map(|w| (*w).to_string())
        .collect();
    if fallback {
        out.push(code.to_string());
    }
    out
}

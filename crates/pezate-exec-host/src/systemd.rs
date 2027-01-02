// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! systemd over D-Bus (`org.freedesktop.systemd1`).
//!
//! Reading the state of a unit, for `unit_active` and `unit_inactive`
//! checks, and the manager's count of failed units, for the default
//! health checks. Unit actions
//! (restart, reload, stop, enable, disable) and the health-check unit are in
//! `systemd_actions.rs`, on the same connection type.
//! Unit names are validated by the plan model before they reach here.
//!
//! The system bus is reached at its fixed address; `DBUS_SYSTEM_BUS_ADDRESS`
//! is not followed. Calls go to the unique name that owns
//! `org.freedesktop.systemd1` at connect time, so the bus only routes back
//! replies from that owner. Reading needs no signals; the actions subscribe
//! to `JobRemoved` (see `systemd_actions.rs`).

use std::time::Duration;

use dbus::blocking::stdintf::org_freedesktop_dbus::Properties;
use dbus::blocking::Connection;
use dbus::Path;

pub(crate) const NAME: &str = "org.freedesktop.systemd1";
const SYSTEM_BUS: &str = "unix:path=/run/dbus/system_bus_socket";

/// One unit as the manager's `ListUnitsFiltered` and `ListUnitsByPatterns`
/// list it (org.freedesktop.systemd1(5)): name, description, load state,
/// active state, sub state, followed, object path, job id, job type, job
/// path.
type ListedUnit = (
    String,
    String,
    String,
    String,
    String,
    String,
    Path<'static>,
    u32,
    String,
    Path<'static>,
);
pub(crate) const MANAGER: &str = "/org/freedesktop/systemd1";
pub(crate) const TIMEOUT: Duration = Duration::from_secs(25);

/// Why a systemd call failed. Stable codes; D-Bus messages are not passed on
/// (they may carry text from elsewhere).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemdError {
    /// Stable code.
    pub code: &'static str,
}

fn err(code: &'static str) -> SystemdError {
    SystemdError { code }
}

/// What [`Systemd::unit_status`] reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitStatus {
    /// `ActiveState`, one of the known values.
    pub active_state: String,
    /// For a `.service` unit, its service properties.
    pub service: Option<ServiceStatus>,
}

/// A service's properties read by [`Systemd::unit_status`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceStatus {
    /// `Type` (`simple`, `oneshot`, ...).
    pub kind: String,
    /// `RemainAfterExit`.
    pub remain_after_exit: bool,
    /// `Result` (`success`, `exit-code`, ...).
    pub result: String,
    /// `ExecMainStartTimestampMonotonic`.
    pub main_start: u64,
}

/// What [`Systemd::unit_restarts`] reads of a service: the `Service`
/// property `NRestarts` (type `u`) and the `Unit` property
/// `InvocationID` (type `ay`), as org.freedesktop.systemd1(5) declares
/// them. systemctl(1) says `reset-failed` sets the restart counter back
/// to 0; systemd.exec(5) says a unit gets a new invocation id each time
/// it goes from inactive to activating or active.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestartFacts {
    /// `NRestarts`.
    pub restarts: u32,
    /// `InvocationID` as 32 lowercase hex digits ([`invocation_hex`]);
    /// `None` when systemd gives none.
    pub invocation: Option<String>,
}

/// `InvocationID` as read: 16 bytes as 32 lowercase hex digits; `None`
/// for no bytes or 16 zero bytes (no run yet). Any other length is not of
/// the documented form: an error, never read as no run.
pub fn invocation_hex(id: &[u8]) -> Result<Option<String>, SystemdError> {
    if id.is_empty() || (id.len() == 16 && id.iter().all(|b| *b == 0)) {
        return Ok(None);
    }
    if id.len() != 16 {
        return Err(err("bad_invocation_id"));
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(32);
    for b in id {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    Ok(Some(out))
}

/// Reads of [`Systemd::unit_restarts`] when the unit's run changed
/// between the reads of one look.
const RESTART_READS: usize = 2;

/// What [`Systemd::main_exit`] reads of a service: its `ActiveState`
/// and, when that is `failed`, how its main process ended (the
/// `org.freedesktop.systemd1.Service` properties `Result`,
/// `ExecMainCode` and `ExecMainStatus`, org.freedesktop.systemd1(5)).
/// A service enters `failed` when its main process exits with a status
/// other than 0 and those in `SuccessExitStatus=`, or ends abnormally
/// (systemd.service(5)); `Result` then names why, and the exit code and
/// status are those systemd.exec(5) gives as `$EXIT_CODE` and
/// `$EXIT_STATUS` ("exited" with the status, or "killed" or "dumped"
/// with the signal).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MainExit {
    /// `ActiveState`, one of the known values.
    pub active_state: String,
    /// `Result` (`success`, `exit-code`, `signal`, ...); empty when not
    /// read (`ActiveState` is not `failed`).
    pub result: String,
    /// `ExecMainCode`: how the main process ended, as a `si_code` of
    /// waitid(2) (exited, killed, dumped); 0 when not read.
    pub code: i32,
    /// `ExecMainStatus`: its exit status when it exited, else the
    /// signal; 0 when not read.
    pub status: i32,
}

/// The failure of a `unit_inactive` check: the unit still runs (or is
/// still stopping when the settle time ran out, or is masked and not
/// stopped).
pub const UNIT_STILL_ACTIVE: &str = pezate_exec::UNIT_STILL_ACTIVE;
/// The failure of a `unit_inactive` check: the unit is stopped, but
/// processes are left in it (`KillMode=process` and the like).
pub const UNIT_PROCESSES_REMAIN: &str = pezate_exec::UNIT_PROCESSES_REMAIN;
/// Mark of a passed `unit_inactive` check: the unit is `failed` (stopping
/// it often ends with an exit status other than 0).
pub const MARK_UNIT_STOPPED_FAILED: &str = pezate_exec::check_mark::UNIT_STOPPED_FAILED;
/// Mark of a passed `unit_inactive` check: the unit is masked, which the
/// procedure does not do (a change made outside it).
pub const MARK_UNIT_MASKED: &str = pezate_exec::check_mark::UNIT_MASKED;
/// Mark of a passed `unit_inactive` check: a unit in its `TriggeredBy`
/// (a socket, path or timer) is not stopped, so it may be started again.
/// Also given, without looking at the trigger units, when `TriggeredBy`
/// lists more than [`MAX_TRIGGERED_BY`] units or a name that is not a plain
/// unit name ([`triggers_may_run`]): what cannot be looked at counts as a
/// trigger that may start it.
pub const MARK_UNIT_CAN_BE_TRIGGERED: &str = pezate_exec::check_mark::UNIT_CAN_BE_TRIGGERED;
/// Every mark a passed `unit_inactive` check may carry, in the order
/// they are given: the first three of `pezate_exec::check_mark::ALL`
/// (`own_fetch_unreachable` is not of a check: the executor keeps it
/// from the default check `failed_units_increased`).
pub const INACTIVE_MARKS: &[&str] = &[
    MARK_UNIT_STOPPED_FAILED,
    MARK_UNIT_MASKED,
    MARK_UNIT_CAN_BE_TRIGGERED,
];
/// Most `TriggeredBy` units read; with more, the unit is marked
/// [`MARK_UNIT_CAN_BE_TRIGGERED`] without reading them.
pub const MAX_TRIGGERED_BY: usize = 32;

/// Whether a unit with the `TriggeredBy` list `triggers` may be started
/// again by one of them: `true` (fail closed, the same
/// [`MARK_UNIT_CAN_BE_TRIGGERED`]) at once, without asking, when the list
/// holds more than [`MAX_TRIGGERED_BY`] entries; and for an entry that is
/// not a plain unit name ([`pezate_plan_model::check_unit_name`]), which
/// is never asked about. Otherwise each entry, in order, is asked with
/// `is_running` (neither `inactive` nor `failed`, read with `GetUnit`) until
/// one is. `TriggeredBy` is the unit property org.freedesktop.systemd1(5)
/// documents as the units that may start this one.
pub fn triggers_may_run<E>(
    triggers: &[String],
    mut is_running: impl FnMut(&str) -> Result<bool, E>,
) -> Result<bool, E> {
    if triggers.len() > MAX_TRIGGERED_BY {
        return Ok(true);
    }
    for t in triggers {
        if pezate_plan_model::check_unit_name(t).is_err() || is_running(t)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// One look at a unit for a `unit_inactive` check
/// ([`Systemd::inactive_state`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct InactiveRead {
    /// `Id`: the name systemd resolved the requested name to.
    pub id: String,
    /// `LoadState`.
    pub load_state: String,
    /// `ActiveState`.
    pub active_state: String,
    /// `SubState`, kept for the audit record only.
    pub sub_state: String,
    /// The service's `Result`, for a loaded `.service`; kept for the
    /// audit record only.
    pub result: Option<String>,
    /// Whether a unit in `TriggeredBy` may start it again
    /// ([`triggers_may_run`]: one is neither `inactive` nor `failed`, or
    /// there were more than [`MAX_TRIGGERED_BY`], or one is not a plain
    /// unit name).
    pub triggered_by_active: bool,
    /// What `GetUnitProcesses` gave ([`processes_after`]). Never the
    /// processes' command lines.
    pub processes: Processes,
}

/// The D-Bus error name `GetUnitProcesses` answered with, on a test VM
/// (Ubuntu 24.04), for a unit that had just been stopped and that nothing
/// referenced any more, and for a masked unit: systemd had released it
/// from memory. org.freedesktop.systemd1(5) lists no error names for this
/// method; only this exact name, as observed, is read as "not loaded".
pub const GET_UNIT_PROCESSES_NOT_LOADED: &str = "org.freedesktop.systemd1.NoSuchUnit";

/// The audit word for a `unit_inactive` pass whose process list was not
/// read because systemd no longer had the unit loaded
/// ([`Processes::NotLoaded`]): `processes_read` `not_loaded`. Never
/// written as "0 processes".
pub const PROCESSES_READ_NOT_LOADED: &str = "not_loaded";

/// What a `unit_inactive` look learnt of the unit's processes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Processes {
    /// `GetUnitProcesses` answered with a list of this many processes.
    Listed(usize),
    /// `GetUnitProcesses` answered [`GET_UNIT_PROCESSES_NOT_LOADED`] after
    /// the same look had read the unit stopped ([`processes_after`]): no
    /// list was read.
    NotLoaded,
}

impl Default for Processes {
    fn default() -> Processes {
        Processes::Listed(0)
    }
}

/// Judge `GetUnitProcesses`'s answer for the look `r`, whose `LoadState`
/// and `ActiveState` were read before the call: a list is
/// [`Processes::Listed`]. Its error [`GET_UNIT_PROCESSES_NOT_LOADED`] is
/// [`Processes::NotLoaded`] only when `r` names the requested unit (`Id`
/// is `requested`), with `LoadState` `loaded` or `masked` and
/// `ActiveState` `inactive` or `failed`. Any other state (`not-found`
/// above all: the same error name is given for a unit that does not
/// exist), and any other error name, is refused with the error's code
/// ([`crate::systemd_actions::map_error_name`]), as before.
///
/// The premise is that a released unit has no processes left. It is not
/// stated in org.freedesktop.systemd1(5), which says only that
/// `UnitRemoved` is sent when a unit is no longer "currently loaded into
/// memory" and that `GetUnit` fails for a unit not loaded. It was
/// observed on a test VM (systemd 255): a unit with a process left in its
/// cgroup is not released (a `KillMode=process` unit stopped with a child
/// left stayed loaded, `GetUnitProcesses` listed the child, and the check
/// refused with `unit_processes_remain`). Should a later systemd behave
/// otherwise, this is the one place to change: instead of
/// [`Processes::NotLoaded`], read the unit's `ControlGroup` property and
/// accept only an empty cgroup.
pub fn processes_after(
    requested: &str,
    r: &InactiveRead,
    reply: Result<usize, Option<&str>>,
) -> Result<Processes, SystemdError> {
    match reply {
        Ok(n) => Ok(Processes::Listed(n)),
        Err(Some(GET_UNIT_PROCESSES_NOT_LOADED))
            if r.id == requested
                && matches!(r.load_state.as_str(), "loaded" | "masked")
                && matches!(r.active_state.as_str(), "inactive" | "failed") =>
        {
            Ok(Processes::NotLoaded)
        }
        Err(name) => Err(err(crate::systemd_actions::map_error_name(name))),
    }
}

/// A passed `unit_inactive` check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inactive {
    /// Marks, from [`INACTIVE_MARKS`], in that order. Empty for a plain
    /// pass.
    pub marks: Vec<&'static str>,
    /// `ActiveState` (`inactive` or `failed`).
    pub active_state: String,
    /// `SubState`, when it is a plain word.
    pub sub_state: Option<String>,
    /// The service's `Result`, when read and a plain word.
    pub result: Option<String>,
    /// [`PROCESSES_READ_NOT_LOADED`] when the process list was not read
    /// ([`Processes::NotLoaded`]); `None` when it was read (and empty).
    pub processes_read: Option<&'static str>,
}

/// A systemd state word as it is passed on: at most 32 bytes of
/// `[a-z0-9-]`, else `None`.
fn plain_word(s: &str) -> Option<String> {
    (!s.is_empty()
        && s.len() <= 32
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
    .then(|| s.to_string())
}

/// Judge one look for a `unit_inactive` check of `requested`. `Ok(None)`:
/// the unit is `deactivating`, look again. The rules, from the states
/// org.freedesktop.systemd1(5) documents for `LoadState` and
/// `ActiveState`:
///
/// | `LoadState` | `ActiveState` | verdict |
/// |---|---|---|
/// | `not-found` | any | `no_such_unit` |
/// | `Id` is not the requested name | any | `unit_alias` |
/// | `loaded` | `inactive` | pass |
/// | `loaded` | `failed` | pass, [`MARK_UNIT_STOPPED_FAILED`] |
/// | `loaded` | `deactivating` | look again |
/// | `loaded` | any other | [`UNIT_STILL_ACTIVE`] |
/// | `masked` | `inactive`, `failed` | pass, [`MARK_UNIT_MASKED`] |
/// | `masked` | `deactivating` | look again |
/// | `masked` | any other | [`UNIT_STILL_ACTIVE`] |
///
/// A masked unit that is still stopping waits for the settle time like a
/// loaded one: masking only stops it from being started, so it ends the
/// same way, and failing it at once would fail a plan whose stop is
/// merely slow. Waiting is read-only and bounded by the settle time; a
/// unit still `deactivating` then is [`UNIT_STILL_ACTIVE`], and one that
/// stops is a pass marked [`MARK_UNIT_MASKED`].
/// | any other | any | `unit_not_loaded` |
///
/// A pass with processes left is [`UNIT_PROCESSES_REMAIN`]; a pass with
/// an active `TriggeredBy` unit is marked [`MARK_UNIT_CAN_BE_TRIGGERED`].
/// A pass whose process list was not read ([`Processes::NotLoaded`]) says
/// so in [`Inactive::processes_read`].
pub fn judge_inactive(requested: &str, r: &InactiveRead) -> Result<Option<Inactive>, SystemdError> {
    if r.load_state == "not-found" {
        return Err(err("no_such_unit"));
    }
    if r.id != requested {
        return Err(err("unit_alias"));
    }
    let mut marks = Vec::new();
    match (r.load_state.as_str(), r.active_state.as_str()) {
        ("loaded", "inactive") => {}
        ("loaded", "failed") => marks.push(MARK_UNIT_STOPPED_FAILED),
        ("loaded" | "masked", "deactivating") => return Ok(None),
        ("masked", "inactive" | "failed") => marks.push(MARK_UNIT_MASKED),
        ("loaded" | "masked", _) => return Err(err(UNIT_STILL_ACTIVE)),
        _ => return Err(err("unit_not_loaded")),
    }
    let processes_read = match r.processes {
        Processes::Listed(0) => None,
        Processes::Listed(_) => return Err(err(UNIT_PROCESSES_REMAIN)),
        Processes::NotLoaded => Some(PROCESSES_READ_NOT_LOADED),
    };
    if r.triggered_by_active {
        marks.push(MARK_UNIT_CAN_BE_TRIGGERED);
    }
    Ok(Some(Inactive {
        marks,
        active_state: r.active_state.clone(),
        sub_state: plain_word(&r.sub_state),
        result: r.result.as_deref().and_then(plain_word),
        processes_read,
    }))
}

/// What a `unit_inactive` check needs of the bus: one look, and a wait
/// between looks. [`Systemd`] in production; a fake in tests.
pub trait InactiveBus {
    /// One look at `unit` ([`InactiveRead`]).
    fn read_inactive(&mut self, unit: &str) -> Result<InactiveRead, SystemdError>;
    /// Wait `secs` seconds before the next look.
    fn sleep(&mut self, secs: u64);
}

/// A `unit_inactive` check of `unit` on `bus`: looked at again every
/// [`pezate_exec::SETTLE_POLL_SECS`] while it is `deactivating`, for at
/// most `settle` seconds (capped at [`pezate_exec::MAX_SETTLE_SECS`], the
/// default checks' settle time); still `deactivating` then is
/// [`UNIT_STILL_ACTIVE`]. Counted in looks, so it is bounded however the
/// clock behaves.
pub fn inactive_state_on(
    bus: &mut impl InactiveBus,
    unit: &str,
    settle: u64,
) -> Result<Inactive, SystemdError> {
    let poll = pezate_exec::SETTLE_POLL_SECS;
    let waits = settle.min(pezate_exec::MAX_SETTLE_SECS) / poll;
    let mut waited = 0;
    loop {
        let r = bus.read_inactive(unit)?;
        if let Some(pass) = judge_inactive(unit, &r)? {
            return Ok(pass);
        }
        if waited >= waits {
            return Err(err(UNIT_STILL_ACTIVE));
        }
        waited += 1;
        bus.sleep(poll);
    }
}

impl InactiveBus for Systemd {
    /// Retried once on a new connection, as [`Systemd::active_state`].
    fn read_inactive(&mut self, unit: &str) -> Result<InactiveRead, SystemdError> {
        self.read_inactive_retry(unit)
    }
    fn sleep(&mut self, secs: u64) {
        std::thread::sleep(Duration::from_secs(secs));
    }
}

/// A connection to the system bus.
pub struct Systemd {
    pub(crate) conn: Connection,
    /// The unique name (`:1.N`) owning systemd's name.
    pub(crate) owner: String,
}

impl std::fmt::Debug for Systemd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Systemd")
    }
}

impl Systemd {
    /// Connect to the system bus.
    pub fn connect() -> Result<Systemd, SystemdError> {
        Systemd::connect_within(TIMEOUT)
    }

    /// [`Systemd::connect`], waiting at most `reply` for the bus to name
    /// systemd's owner. Registering with the bus before that is the D-Bus
    /// library's own call and keeps the library's reply timeout.
    pub(crate) fn connect_within(reply: Duration) -> Result<Systemd, SystemdError> {
        let mut ch =
            dbus::channel::Channel::open_private(SYSTEM_BUS).map_err(|_| err("bus_unavailable"))?;
        ch.register().map_err(|_| err("bus_unavailable"))?;
        let conn = Connection::from(ch);
        let bus = conn.with_proxy("org.freedesktop.DBus", "/org/freedesktop/DBus", reply);
        let (owner,): (String,) = bus
            .method_call("org.freedesktop.DBus", "GetNameOwner", (NAME,))
            .map_err(|_| err("systemd_not_running"))?;
        // A unique name is ':' followed by a short dotted number.
        if !(owner.starts_with(':')
            && owner.len() <= 32
            && owner[1..].bytes().all(|b| b.is_ascii_digit() || b == b'.'))
        {
            return Err(err("bad_owner"));
        }
        Ok(Systemd { conn, owner })
    }

    /// The unit's `ActiveState` (`active`, `inactive`, `failed`, ...). A unit
    /// systemd has not loaded is the error `no_such_unit`, never `inactive`,
    /// so a misspelt name cannot pass a check that something is stopped.
    ///
    /// If the call fails (systemd may have re-executed and so changed its
    /// unique name), the connection is made again once and the call retried.
    pub fn active_state(&mut self, unit: &str) -> Result<String, SystemdError> {
        match self.active_state_once(unit) {
            Err(e) if e.code == "systemd_call_failed" => {
                *self = Systemd::connect()?;
                self.active_state_once(unit)
            }
            other => other,
        }
    }

    /// A `unit_inactive` check of `unit` ([`inactive_state_on`] with
    /// `settle` seconds). The name is resolved with `LoadUnit`, not
    /// `GetUnit`: systemd drops a stopped unit from memory, and `GetUnit`
    /// would then say `NoSuchUnit` for a unit that exists.
    pub fn inactive_state(&mut self, unit: &str, settle: u64) -> Result<Inactive, SystemdError> {
        inactive_state_on(self, unit, settle)
    }

    /// A unit's `ActiveState` and, for a service, what the default checks
    /// need to judge a one-shot one. `None` when systemd has not loaded
    /// it. Retried once on a new connection, as [`Systemd::active_state`].
    pub fn unit_status(&mut self, unit: &str) -> Result<Option<UnitStatus>, SystemdError> {
        match self.unit_status_once(unit) {
            Err(e) if e.code == "systemd_call_failed" => {
                *self = Systemd::connect()?;
                self.unit_status_once(unit)
            }
            other => other,
        }
    }

    fn unit_status_once(&self, unit: &str) -> Result<Option<UnitStatus>, SystemdError> {
        let active_state = match self.active_state_once(unit) {
            Ok(s) => s,
            Err(e) if e.code == "no_such_unit" => return Ok(None),
            Err(e) => return Err(e),
        };
        if !unit.ends_with(".service") {
            return Ok(Some(UnitStatus {
                active_state,
                service: None,
            }));
        }
        let manager = self.conn.with_proxy(self.owner.as_str(), MANAGER, TIMEOUT);
        let (path,): (Path<'static>,) = manager
            .method_call("org.freedesktop.systemd1.Manager", "GetUnit", (unit,))
            .map_err(|_| err("systemd_call_failed"))?;
        let p = self.conn.with_proxy(self.owner.as_str(), path, TIMEOUT);
        const SERVICE: &str = "org.freedesktop.systemd1.Service";
        let call = |_| err("systemd_call_failed");
        let kind: String = p.get(SERVICE, "Type").map_err(call)?;
        let remain_after_exit: bool = p.get(SERVICE, "RemainAfterExit").map_err(call)?;
        let result: String = p.get(SERVICE, "Result").map_err(call)?;
        let main_start: u64 = p
            .get(SERVICE, "ExecMainStartTimestampMonotonic")
            .map_err(call)?;
        Ok(Some(UnitStatus {
            active_state,
            service: Some(ServiceStatus {
                kind,
                remain_after_exit,
                result,
                main_start,
            }),
        }))
    }

    /// The restart counter and current run of service `unit`
    /// ([`RestartFacts`]), for the watch after applying. `None` when it
    /// is not a `.service` unit or systemd has not loaded it. Reads only,
    /// each call within [`TIMEOUT`]. The invocation id is read before and
    /// after the counter; when the two differ (the unit moved meanwhile)
    /// all three are read once more and the later values are kept. A
    /// value of another type than documented is `systemd_call_failed`,
    /// never 0. Retried once on a new connection, as
    /// [`Systemd::active_state`].
    pub fn unit_restarts(&mut self, unit: &str) -> Result<Option<RestartFacts>, SystemdError> {
        match self.unit_restarts_once(unit) {
            Err(e) if e.code == "systemd_call_failed" => {
                *self = Systemd::connect()?;
                self.unit_restarts_once(unit)
            }
            other => other,
        }
    }

    fn unit_restarts_once(&self, unit: &str) -> Result<Option<RestartFacts>, SystemdError> {
        if !unit.ends_with(".service") {
            return Ok(None);
        }
        let manager = self.conn.with_proxy(self.owner.as_str(), MANAGER, TIMEOUT);
        let got: Result<(Path<'static>,), dbus::Error> =
            manager.method_call("org.freedesktop.systemd1.Manager", "GetUnit", (unit,));
        let path = match got {
            Ok((p,)) => p,
            Err(e) if e.name() == Some("org.freedesktop.systemd1.NoSuchUnit") => return Ok(None),
            Err(_) => return Err(err("systemd_call_failed")),
        };
        let p = self.conn.with_proxy(self.owner.as_str(), path, TIMEOUT);
        let call = |_| err("systemd_call_failed");
        let mut last = None;
        for _ in 0..RESTART_READS {
            let before: Vec<u8> = p
                .get("org.freedesktop.systemd1.Unit", "InvocationID")
                .map_err(call)?;
            let restarts: u32 = p
                .get("org.freedesktop.systemd1.Service", "NRestarts")
                .map_err(call)?;
            let after: Vec<u8> = p
                .get("org.freedesktop.systemd1.Unit", "InvocationID")
                .map_err(call)?;
            let facts = RestartFacts {
                restarts,
                invocation: invocation_hex(&after)?,
            };
            if before == after {
                return Ok(Some(facts));
            }
            last = Some(facts);
        }
        Ok(last)
    }

    /// The current run of unit `unit`, of any type: its `Unit` property
    /// `InvocationID` (type `ay`, org.freedesktop.systemd1(5)) as
    /// [`invocation_hex`] gives it, for telling whether a unit `failed`
    /// at a baseline failed again in another run. `None` when systemd has
    /// not loaded it or gives no id (no bytes, or all zero). Reads only,
    /// within [`TIMEOUT`]; a value of another type or length than
    /// documented is an error, never `None`. Retried once on a new
    /// connection, as [`Systemd::active_state`].
    pub fn unit_invocation(&mut self, unit: &str) -> Result<Option<String>, SystemdError> {
        match self.unit_invocation_once(unit) {
            Err(e) if e.code == "systemd_call_failed" => {
                *self = Systemd::connect()?;
                self.unit_invocation_once(unit)
            }
            other => other,
        }
    }

    fn unit_invocation_once(&self, unit: &str) -> Result<Option<String>, SystemdError> {
        let manager = self.conn.with_proxy(self.owner.as_str(), MANAGER, TIMEOUT);
        let got: Result<(Path<'static>,), dbus::Error> =
            manager.method_call("org.freedesktop.systemd1.Manager", "GetUnit", (unit,));
        let path = match got {
            Ok((p,)) => p,
            Err(e) if e.name() == Some("org.freedesktop.systemd1.NoSuchUnit") => return Ok(None),
            Err(_) => return Err(err("systemd_call_failed")),
        };
        let p = self.conn.with_proxy(self.owner.as_str(), path, TIMEOUT);
        let id: Vec<u8> = p
            .get("org.freedesktop.systemd1.Unit", "InvocationID")
            .map_err(|_| err("systemd_call_failed"))?;
        invocation_hex(&id)
    }

    /// How service `unit` ended its last run ([`MainExit`]), for the
    /// default check `failed_units_increased`. `None` when systemd has
    /// not loaded it. `Result`, `ExecMainCode` and `ExecMainStatus` are
    /// read only when `ActiveState` is `failed` (while it runs they may
    /// describe the run in progress). Reads only, within [`TIMEOUT`].
    /// Retried once on a new connection, as [`Systemd::active_state`].
    pub fn main_exit(&mut self, unit: &str) -> Result<Option<MainExit>, SystemdError> {
        match self.main_exit_once(unit) {
            Err(e) if e.code == "systemd_call_failed" => {
                *self = Systemd::connect()?;
                self.main_exit_once(unit)
            }
            other => other,
        }
    }

    fn main_exit_once(&self, unit: &str) -> Result<Option<MainExit>, SystemdError> {
        let active_state = match self.active_state_once(unit) {
            Ok(s) => s,
            Err(e) if e.code == "no_such_unit" => return Ok(None),
            Err(e) => return Err(e),
        };
        if active_state != "failed" || !unit.ends_with(".service") {
            return Ok(Some(MainExit {
                active_state,
                result: String::new(),
                code: 0,
                status: 0,
            }));
        }
        let manager = self.conn.with_proxy(self.owner.as_str(), MANAGER, TIMEOUT);
        let (path,): (Path<'static>,) = manager
            .method_call("org.freedesktop.systemd1.Manager", "GetUnit", (unit,))
            .map_err(|_| err("systemd_call_failed"))?;
        let p = self.conn.with_proxy(self.owner.as_str(), path, TIMEOUT);
        const SERVICE: &str = "org.freedesktop.systemd1.Service";
        let call = |_| err("systemd_call_failed");
        let result: String = p.get(SERVICE, "Result").map_err(call)?;
        let code: i32 = p.get(SERVICE, "ExecMainCode").map_err(call)?;
        let status: i32 = p.get(SERVICE, "ExecMainStatus").map_err(call)?;
        Ok(Some(MainExit {
            active_state,
            result,
            code,
            status,
        }))
    }

    /// The manager's `NFailedUnits`: how many units are `failed` now.
    /// Retried once on a new connection, as [`Systemd::active_state`].
    pub fn n_failed_units(&mut self) -> Result<u32, SystemdError> {
        match self.n_failed_units_once() {
            Err(e) if e.code == "systemd_call_failed" => {
                *self = Systemd::connect()?;
                self.n_failed_units_once()
            }
            other => other,
        }
    }

    fn n_failed_units_once(&self) -> Result<u32, SystemdError> {
        let manager = self.conn.with_proxy(self.owner.as_str(), MANAGER, TIMEOUT);
        manager
            .get("org.freedesktop.systemd1.Manager", "NFailedUnits")
            .map_err(|_| err("systemd_call_failed"))
    }

    /// The names of the units whose `ActiveState` is `failed` now, as the
    /// manager's `ListUnitsFiltered` lists them with the state `failed`
    /// (org.freedesktop.systemd1(5)), checked here too, sorted and without
    /// repeats, at most `max`; and whether more were failed. The names are
    /// passed on as listed, never decoded: the caller checks their form.
    /// Reads only, within [`TIMEOUT`]. Retried once on a new connection,
    /// as [`Systemd::active_state`].
    pub fn failed_unit_names(&mut self, max: usize) -> Result<(Vec<String>, bool), SystemdError> {
        match self.failed_unit_names_once(max) {
            Err(e) if e.code == "systemd_call_failed" => {
                *self = Systemd::connect()?;
                self.failed_unit_names_once(max)
            }
            other => other,
        }
    }

    fn failed_unit_names_once(&self, max: usize) -> Result<(Vec<String>, bool), SystemdError> {
        let manager = self.conn.with_proxy(self.owner.as_str(), MANAGER, TIMEOUT);
        let (units,): (Vec<ListedUnit>,) = manager
            .method_call(
                "org.freedesktop.systemd1.Manager",
                "ListUnitsFiltered",
                (vec!["failed"],),
            )
            .map_err(|_| err("systemd_call_failed"))?;
        let mut names: Vec<String> = units
            .into_iter()
            .filter(|u| u.3 == "failed")
            .map(|u| u.0)
            .collect();
        names.sort();
        names.dedup();
        let truncated = names.len() > max;
        names.truncate(max);
        Ok((names, truncated))
    }

    /// Every active `.service` unit and its
    /// `ActiveEnterTimestampMonotonic`, for the report of units restarted
    /// outside a procedure. `None` when more than `max` are active (their
    /// timestamps are not read). A unit whose timestamp cannot be read
    /// (it went away meanwhile) is left out; a list that cannot be read
    /// is an error. Names that are not plain unit names are left out.
    /// All of it within [`TIMEOUT`]. Retried once on a new connection, as
    /// [`Systemd::active_state`].
    pub fn active_service_timestamps(
        &mut self,
        max: usize,
    ) -> Result<Option<Vec<(String, u64)>>, SystemdError> {
        match self.active_service_timestamps_once(max) {
            Err(e) if e.code == "systemd_call_failed" => {
                *self = Systemd::connect()?;
                self.active_service_timestamps_once(max)
            }
            other => other,
        }
    }

    fn active_service_timestamps_once(
        &self,
        max: usize,
    ) -> Result<Option<Vec<(String, u64)>>, SystemdError> {
        let end = std::time::Instant::now() + TIMEOUT;
        let manager = self.conn.with_proxy(self.owner.as_str(), MANAGER, TIMEOUT);
        let (units,): (Vec<ListedUnit>,) = manager
            .method_call(
                "org.freedesktop.systemd1.Manager",
                "ListUnitsFiltered",
                (vec!["active"],),
            )
            .map_err(|_| err("systemd_call_failed"))?;
        let services: Vec<(String, Path<'static>)> = units
            .into_iter()
            .filter(|u| u.3 == "active" && is_service_name(&u.0))
            .map(|u| (u.0, u.6))
            .collect();
        if services.len() > max {
            return Ok(None);
        }
        let mut out = Vec::with_capacity(services.len());
        for (name, path) in services {
            let left = end
                .checked_duration_since(std::time::Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or(err("systemd_timeout"))?;
            let p = self.conn.with_proxy(self.owner.as_str(), path, left);
            let at: Result<u64, dbus::Error> = p.get(
                "org.freedesktop.systemd1.Unit",
                "ActiveEnterTimestampMonotonic",
            );
            if let Ok(at) = at {
                out.push((name, at));
            }
        }
        Ok(Some(out))
    }

    fn active_state_once(&self, unit: &str) -> Result<String, SystemdError> {
        let manager = self.conn.with_proxy(self.owner.as_str(), MANAGER, TIMEOUT);
        let got: Result<(Path<'static>,), dbus::Error> =
            manager.method_call("org.freedesktop.systemd1.Manager", "GetUnit", (unit,));
        let path = match got {
            Ok((p,)) => p,
            Err(e) if e.name() == Some("org.freedesktop.systemd1.NoSuchUnit") => {
                return Err(err("no_such_unit"))
            }
            Err(_) => return Err(err("systemd_call_failed")),
        };
        let u = self.conn.with_proxy(self.owner.as_str(), path, TIMEOUT);
        let state: String = u
            .get("org.freedesktop.systemd1.Unit", "ActiveState")
            .map_err(|_| err("systemd_call_failed"))?;
        // Only the known values pass on.
        match state.as_str() {
            "active" | "reloading" | "inactive" | "failed" | "activating" | "deactivating"
            | "maintenance" | "refreshing" => Ok(state),
            _ => Err(err("unknown_state")),
        }
    }
}

/// systemd for the facts of whether a package holds data
/// ([`crate::data_facts::UnitBus`]): reads only, each call within the
/// time the judgement has left. The bus is connected on the first call;
/// when that fails, every later call of this value fails too (a
/// judgement makes its own value, so the next one connects again).
///
/// `GetUnit`, `LoadUnit` and `ListUnitsByPatterns` of the manager and the
/// `LoadState`, `NeedDaemonReload`, `User`, `DynamicUser`,
/// `StateDirectory` and `ReadWritePaths` properties are those of
/// org.freedesktop.systemd1(5); `GetConnectionUnixUser` is the bus
/// driver's method of the D-Bus specification. None of them needs a
/// privilege, and none starts, stops or changes a unit; `LoadUnit` makes
/// systemd read a unit file it has not loaded.
#[derive(Debug, Default)]
pub struct DataBus {
    systemd: Option<Systemd>,
    failed: bool,
}

impl DataBus {
    /// Not connected yet.
    pub fn new() -> DataBus {
        DataBus::default()
    }

    /// The connection, and what is left of `left` once it is made
    /// (connecting takes at most [`TIMEOUT`]).
    fn systemd(
        &mut self,
        left: Duration,
    ) -> Result<(&Systemd, Duration), crate::data_facts::BusError> {
        use crate::data_facts::BusError;
        if self.failed {
            return Err(BusError);
        }
        let mut left = left;
        if self.systemd.is_none() {
            let begun = std::time::Instant::now();
            match Systemd::connect() {
                Ok(s) => self.systemd = Some(s),
                Err(_) => {
                    self.failed = true;
                    return Err(BusError);
                }
            }
            left = left
                .checked_sub(begun.elapsed())
                .filter(|d| !d.is_zero())
                .ok_or(BusError)?;
        }
        let s = self.systemd.as_ref().ok_or(BusError)?;
        Ok((s, left))
    }

    fn property<T: for<'b> dbus::arg::Get<'b> + 'static>(
        &mut self,
        unit: &str,
        interface: &str,
        name: &str,
        left: Duration,
    ) -> Result<T, crate::data_facts::BusError> {
        use crate::data_facts::BusError;
        let (s, left) = self.systemd(left)?;
        let path = Path::new(unit.to_string()).map_err(|_| BusError)?;
        s.conn
            .with_proxy(s.owner.as_str(), path, left)
            .get(interface, name)
            .map_err(|_| BusError)
    }
}

const UNIT_IFACE: &str = "org.freedesktop.systemd1.Unit";
const SERVICE_IFACE: &str = "org.freedesktop.systemd1.Service";
const MANAGER_IFACE: &str = "org.freedesktop.systemd1.Manager";

impl crate::data_facts::UnitBus for DataBus {
    fn manager_uid(&mut self, left: Duration) -> Result<u32, crate::data_facts::BusError> {
        let (s, left) = self.systemd(left)?;
        let bus = s
            .conn
            .with_proxy("org.freedesktop.DBus", "/org/freedesktop/DBus", left);
        let (uid,): (u32,) = bus
            .method_call(
                "org.freedesktop.DBus",
                "GetConnectionUnixUser",
                (s.owner.as_str(),),
            )
            .map_err(|_| crate::data_facts::BusError)?;
        Ok(uid)
    }

    fn get_unit(
        &mut self,
        name: &str,
        left: Duration,
    ) -> Result<Option<String>, crate::data_facts::BusError> {
        let (s, left) = self.systemd(left)?;
        let manager = s.conn.with_proxy(s.owner.as_str(), MANAGER, left);
        let got: Result<(Path<'static>,), dbus::Error> =
            manager.method_call(MANAGER_IFACE, "GetUnit", (name,));
        match got {
            Ok((p,)) => Ok(Some(p.to_string())),
            // The manual says only that GetUnit fails for a unit not
            // loaded; this is the error name it gives then (the same
            // one `active_state` reads).
            Err(e) if e.name() == Some("org.freedesktop.systemd1.NoSuchUnit") => Ok(None),
            Err(_) => Err(crate::data_facts::BusError),
        }
    }

    fn load_unit(
        &mut self,
        name: &str,
        left: Duration,
    ) -> Result<String, crate::data_facts::BusError> {
        let (s, left) = self.systemd(left)?;
        let manager = s.conn.with_proxy(s.owner.as_str(), MANAGER, left);
        let (p,): (Path<'static>,) = manager
            .method_call(MANAGER_IFACE, "LoadUnit", (name,))
            .map_err(|_| crate::data_facts::BusError)?;
        Ok(p.to_string())
    }

    fn list_units(
        &mut self,
        pattern: &str,
        left: Duration,
    ) -> Result<Vec<(String, String)>, crate::data_facts::BusError> {
        let (s, left) = self.systemd(left)?;
        let manager = s.conn.with_proxy(s.owner.as_str(), MANAGER, left);
        let (units,): (Vec<ListedUnit>,) = manager
            .method_call(
                MANAGER_IFACE,
                "ListUnitsByPatterns",
                (Vec::<&str>::new(), vec![pattern]),
            )
            .map_err(|_| crate::data_facts::BusError)?;
        Ok(units.into_iter().map(|u| (u.0, u.6.to_string())).collect())
    }

    fn load_state(
        &mut self,
        unit: &str,
        left: Duration,
    ) -> Result<String, crate::data_facts::BusError> {
        self.property(unit, UNIT_IFACE, "LoadState", left)
    }

    fn need_daemon_reload(
        &mut self,
        unit: &str,
        left: Duration,
    ) -> Result<bool, crate::data_facts::BusError> {
        self.property(unit, UNIT_IFACE, "NeedDaemonReload", left)
    }

    fn user(&mut self, unit: &str, left: Duration) -> Result<String, crate::data_facts::BusError> {
        self.property(unit, SERVICE_IFACE, "User", left)
    }

    fn dynamic_user(
        &mut self,
        unit: &str,
        left: Duration,
    ) -> Result<bool, crate::data_facts::BusError> {
        self.property(unit, SERVICE_IFACE, "DynamicUser", left)
    }

    fn state_directory(
        &mut self,
        unit: &str,
        left: Duration,
    ) -> Result<Vec<String>, crate::data_facts::BusError> {
        self.property(unit, SERVICE_IFACE, "StateDirectory", left)
    }

    fn read_write_paths(
        &mut self,
        unit: &str,
        left: Duration,
    ) -> Result<Vec<String>, crate::data_facts::BusError> {
        self.property(unit, SERVICE_IFACE, "ReadWritePaths", left)
    }
}

/// A plain `.service` unit name (`[A-Za-z0-9:_.\\@-]`, at most 255
/// bytes), as systemd lists them.
fn is_service_name(s: &str) -> bool {
    s.len() > ".service".len()
        && s.len() <= 255
        && s.ends_with(".service")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b":_.\\@-".contains(&b))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    /// Values made from the documented type of `InvocationID` (`ay`, a
    /// 128-bit id).
    #[test]
    fn invocation_ids_are_16_bytes_or_none() {
        let id: Vec<u8> = (0u8..16).map(|i| i * 17).collect();
        assert_eq!(
            invocation_hex(&id).unwrap().as_deref(),
            Some("00112233445566778899aabbccddeeff")
        );
        assert_eq!(invocation_hex(&[]).unwrap(), None);
        assert_eq!(invocation_hex(&[0; 16]).unwrap(), None);
        for bad in [&[1u8][..], &[1; 15][..], &[1; 17][..], &[0; 8][..]] {
            assert_eq!(invocation_hex(bad).unwrap_err().code, "bad_invocation_id");
        }
    }

    /// Reads only. Skipped without a system bus unless PEZATE_REQUIRE_DBUS.
    #[test]
    fn reads_unit_state() {
        let mut s = match Systemd::connect() {
            Ok(s) => s,
            Err(_) if std::env::var_os("PEZATE_REQUIRE_DBUS").is_none() => {
                eprintln!("skipped: no system bus");
                return;
            }
            Err(e) => panic!("{e:?}"),
        };
        assert_eq!(s.active_state("dbus.service").unwrap(), "active");
        assert_eq!(
            s.active_state("pezate-no-such-unit.service")
                .unwrap_err()
                .code,
            "no_such_unit"
        );
        // Some count, read without error.
        let _ = s.n_failed_units().unwrap();
        // Some list within a large bound; a bound of zero lists none and
        // says it is truncated when any unit is failed.
        let (names, truncated) = s.failed_unit_names(100_000).unwrap();
        assert!(!truncated);
        assert_eq!(
            s.failed_unit_names(0).unwrap(),
            (Vec::new(), !names.is_empty())
        );
        // A running unit has a run id in the documented form; an unknown
        // unit has none.
        let run = s.unit_invocation("dbus.service").unwrap().unwrap();
        assert!(run.len() == 32 && run.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(
            s.unit_invocation("pezate-no-such-unit.service").unwrap(),
            None
        );
        let st = s.unit_status("dbus.service").unwrap().unwrap();
        assert_eq!(st.active_state, "active");
        assert!(st.service.is_some());
        assert_eq!(s.unit_status("pezate-no-such-unit.service").unwrap(), None);
        // dbus.service runs, so it is listed, with a time.
        let all = s.active_service_timestamps(100_000).unwrap().unwrap();
        assert!(
            all.iter().any(|(n, at)| n == "dbus.service" && *at > 0),
            "{all:?}"
        );
        assert!(all.iter().all(|(n, _)| is_service_name(n)));
        // More than the bound: not read.
        assert_eq!(s.active_service_timestamps(0).unwrap(), None);
        // unit_inactive: a running unit is still active; one that does
        // not exist is never stopped.
        assert_eq!(
            s.inactive_state("dbus.service", 0).unwrap_err().code,
            UNIT_STILL_ACTIVE
        );
        assert_eq!(
            s.inactive_state("pezate-no-such-unit.service", 0)
                .unwrap_err()
                .code,
            "no_such_unit"
        );
    }

    /// A bus that answers scripted looks, last one repeated, and counts
    /// the waits.
    struct FakeBus {
        looks: Vec<Result<InactiveRead, SystemdError>>,
        asked: Vec<String>,
        slept: Vec<u64>,
    }

    impl FakeBus {
        fn new(looks: Vec<Result<InactiveRead, SystemdError>>) -> FakeBus {
            FakeBus {
                looks,
                asked: Vec::new(),
                slept: Vec::new(),
            }
        }
    }

    impl InactiveBus for FakeBus {
        fn read_inactive(&mut self, unit: &str) -> Result<InactiveRead, SystemdError> {
            self.asked.push(unit.to_string());
            let i = (self.asked.len() - 1).min(self.looks.len() - 1);
            self.looks[i].clone()
        }
        fn sleep(&mut self, secs: u64) {
            self.slept.push(secs);
        }
    }

    const UNIT: &str = "legacy-ftp.service";

    fn look(load: &str, active: &str) -> InactiveRead {
        InactiveRead {
            id: UNIT.to_string(),
            load_state: load.to_string(),
            active_state: active.to_string(),
            sub_state: "dead".to_string(),
            result: Some("success".to_string()),
            triggered_by_active: false,
            processes: Processes::Listed(0),
        }
    }

    fn run(looks: Vec<InactiveRead>) -> (Result<Inactive, SystemdError>, FakeBus) {
        let mut bus = FakeBus::new(looks.into_iter().map(Ok).collect());
        let got = inactive_state_on(&mut bus, UNIT, 60);
        (got, bus)
    }

    fn marks(r: InactiveRead) -> Vec<&'static str> {
        run(vec![r]).0.unwrap().marks
    }

    fn code(r: InactiveRead) -> &'static str {
        run(vec![r]).0.unwrap_err().code
    }

    #[test]
    fn inactive_table() {
        // loaded + inactive: a plain pass, with what the audit keeps.
        let (got, bus) = run(vec![look("loaded", "inactive")]);
        assert_eq!(
            got.unwrap(),
            Inactive {
                marks: vec![],
                active_state: "inactive".into(),
                sub_state: Some("dead".into()),
                result: Some("success".into()),
                processes_read: None,
            }
        );
        assert_eq!(bus.asked, vec![UNIT.to_string()]);
        assert!(bus.slept.is_empty());
        // loaded + failed: a pass, marked.
        let mut f = look("loaded", "failed");
        f.sub_state = "failed".into();
        f.result = Some("exit-code".into());
        let p = run(vec![f]).0.unwrap();
        assert_eq!(p.marks, vec![MARK_UNIT_STOPPED_FAILED]);
        assert_eq!(p.result.as_deref(), Some("exit-code"));
        // masked + inactive or failed: a pass, marked.
        for active in ["inactive", "failed"] {
            assert_eq!(
                marks(look("masked", active)),
                vec![MARK_UNIT_MASKED],
                "{active}"
            );
        }
        // Running, starting or reloading: still active, at once.
        for active in [
            "active",
            "reloading",
            "activating",
            "maintenance",
            "refreshing",
            "",
            "Inactive",
        ] {
            let (got, bus) = run(vec![look("loaded", active)]);
            assert_eq!(got.unwrap_err().code, UNIT_STILL_ACTIVE, "{active}");
            assert!(bus.slept.is_empty(), "{active}");
        }
        // Masked but running, starting or reloading: still active, at
        // once (masked and stopping waits: see the settle test).
        for active in ["active", "reloading", "activating"] {
            let (got, bus) = run(vec![look("masked", active)]);
            assert_eq!(got.unwrap_err().code, UNIT_STILL_ACTIVE, "{active}");
            assert!(bus.slept.is_empty(), "{active}");
        }
        // Not found: never counted as stopped (a misspelt name).
        for active in ["inactive", "failed", "active"] {
            let mut r = look("not-found", active);
            r.id = "other.service".into();
            assert_eq!(code(r), "no_such_unit", "{active}");
        }
        // Another load state.
        for load in ["error", "bad-setting", "stub", "merged", ""] {
            assert_eq!(code(look(load, "inactive")), "unit_not_loaded", "{load}");
        }
        // An alias: judged before the state, whatever it is.
        for active in ["inactive", "active"] {
            let mut r = look("loaded", active);
            r.id = "vsftpd.service".into();
            assert_eq!(code(r), "unit_alias", "{active}");
        }
        // Stopped with processes left.
        for (load, active) in [
            ("loaded", "inactive"),
            ("loaded", "failed"),
            ("masked", "inactive"),
        ] {
            let mut r = look(load, active);
            r.processes = Processes::Listed(1);
            assert_eq!(code(r), UNIT_PROCESSES_REMAIN, "{load} {active}");
        }
        // A trigger that may start it again: a mark, after the others.
        let mut r = look("loaded", "failed");
        r.triggered_by_active = true;
        assert_eq!(
            marks(r),
            vec![MARK_UNIT_STOPPED_FAILED, MARK_UNIT_CAN_BE_TRIGGERED]
        );
        let mut r = look("loaded", "inactive");
        r.triggered_by_active = true;
        assert_eq!(marks(r), vec![MARK_UNIT_CAN_BE_TRIGGERED]);
        // Still running wins over the trigger mark.
        let mut r = look("loaded", "active");
        r.triggered_by_active = true;
        assert_eq!(code(r), UNIT_STILL_ACTIVE);
        // Every mark given is a known one, in the executor's order.
        for m in [
            MARK_UNIT_STOPPED_FAILED,
            MARK_UNIT_MASKED,
            MARK_UNIT_CAN_BE_TRIGGERED,
        ] {
            assert!(INACTIVE_MARKS.contains(&m));
        }
        assert_eq!(INACTIVE_MARKS, &pezate_exec::check_mark::ALL[..3]);
    }

    /// A look as `read_inactive_once` makes it: the states read, then
    /// `GetUnitProcesses` answering `reply` (its error name).
    fn look_then(
        load: &str,
        active: &str,
        reply: Result<usize, Option<&str>>,
    ) -> Result<InactiveRead, SystemdError> {
        let mut r = look(load, active);
        r.processes = processes_after(UNIT, &r, reply)?;
        Ok(r)
    }

    const NO_SUCH_UNIT: Option<&str> = Some("org.freedesktop.systemd1.NoSuchUnit");

    #[test]
    fn a_stopped_unit_systemd_released_passes_without_its_process_list() {
        // Stopped, then released: NoSuchUnit after inactive passes, and
        // says the list was not read.
        let r = look_then("loaded", "inactive", Err(NO_SUCH_UNIT)).unwrap();
        assert_eq!(r.processes, Processes::NotLoaded);
        let (got, _) = run(vec![r]);
        let pass = got.unwrap();
        assert!(pass.marks.is_empty());
        assert_eq!(pass.processes_read, Some(PROCESSES_READ_NOT_LOADED));
        assert_eq!(PROCESSES_READ_NOT_LOADED, "not_loaded");
        // Failed, then released: the same, with its mark.
        let r = look_then("loaded", "failed", Err(NO_SUCH_UNIT)).unwrap();
        let pass = run(vec![r]).0.unwrap();
        assert_eq!(pass.marks, vec![MARK_UNIT_STOPPED_FAILED]);
        assert_eq!(pass.processes_read, Some(PROCESSES_READ_NOT_LOADED));
        // A list read says nothing of it.
        let r = look_then("loaded", "inactive", Ok(0)).unwrap();
        assert_eq!(run(vec![r]).0.unwrap().processes_read, None);
        let r = look_then("loaded", "inactive", Ok(2)).unwrap();
        assert_eq!(code(r), UNIT_PROCESSES_REMAIN);
    }

    #[test]
    fn a_masked_unit_without_its_process_list_is_marked_masked() {
        for active in ["inactive", "failed"] {
            let r = look_then("masked", active, Err(NO_SUCH_UNIT)).unwrap();
            let pass = run(vec![r]).0.unwrap();
            assert_eq!(pass.marks, vec![MARK_UNIT_MASKED], "{active}");
            assert_eq!(pass.processes_read, Some(PROCESSES_READ_NOT_LOADED));
        }
    }

    #[test]
    fn no_such_unit_for_the_processes_is_refused_in_any_other_state() {
        // Running, starting, stopping or reloading: refused as before.
        for active in ["active", "activating", "deactivating", "reloading", ""] {
            for load in ["loaded", "masked"] {
                let e = look_then(load, active, Err(NO_SUCH_UNIT)).unwrap_err();
                assert_eq!(e.code, "no_such_unit", "{load} {active}");
            }
        }
        // A unit that does not exist gives the same error name: refused.
        for active in ["inactive", "failed"] {
            let e = look_then("not-found", active, Err(NO_SUCH_UNIT)).unwrap_err();
            assert_eq!(e.code, "no_such_unit", "{active}");
        }
        // Another load state, or another unit's Id.
        for load in ["error", "bad-setting", "stub", ""] {
            let e = look_then(load, "inactive", Err(NO_SUCH_UNIT)).unwrap_err();
            assert_eq!(e.code, "no_such_unit", "{load}");
        }
        let mut r = look("loaded", "inactive");
        r.id = "vsftpd.service".into();
        let e = processes_after(UNIT, &r, Err(NO_SUCH_UNIT)).unwrap_err();
        assert_eq!(e.code, "no_such_unit");
    }

    #[test]
    fn another_error_name_for_the_processes_is_refused() {
        for name in [
            Some("org.freedesktop.systemd1.NoSuchUnitX"),
            Some("org.freedesktop.systemd1.nosuchunit"),
            Some("org.freedesktop.systemd1.LoadFailed"),
            Some("org.freedesktop.DBus.Error.UnknownObject"),
            Some("org.freedesktop.DBus.Error.AccessDenied"),
            Some(""),
            None,
        ] {
            let got = look_then("loaded", "inactive", Err(name));
            assert!(got.is_err(), "{name:?}");
            assert_ne!(got.unwrap_err().code, "", "{name:?}");
        }
    }

    #[test]
    fn no_such_unit_before_the_states_were_read_is_refused() {
        // Nothing read yet (the look's states are empty): refused.
        let r = InactiveRead::default();
        let e = processes_after(UNIT, &r, Err(NO_SUCH_UNIT)).unwrap_err();
        assert_eq!(e.code, "no_such_unit");
        // Only the Id and LoadState read.
        let r = InactiveRead {
            id: UNIT.into(),
            load_state: "loaded".into(),
            ..InactiveRead::default()
        };
        let e = processes_after(UNIT, &r, Err(NO_SUCH_UNIT)).unwrap_err();
        assert_eq!(e.code, "no_such_unit");
        // A look that failed with it stops the check (LoadUnit or a
        // property answered NoSuchUnit).
        let mut bus = FakeBus::new(vec![Err(SystemdError {
            code: "no_such_unit",
        })]);
        let e = inactive_state_on(&mut bus, UNIT, 60).unwrap_err();
        assert_eq!(e.code, "no_such_unit");
    }

    #[test]
    fn deactivating_is_looked_at_again_until_the_settle_time() {
        // Stopped at the third look.
        let (got, bus) = run(vec![
            look("loaded", "deactivating"),
            look("loaded", "deactivating"),
            look("loaded", "inactive"),
        ]);
        assert!(got.unwrap().marks.is_empty());
        assert_eq!(bus.asked.len(), 3);
        assert_eq!(bus.slept, vec![pezate_exec::SETTLE_POLL_SECS; 2]);
        // Never stops: still active once the settle time ran out (60 s,
        // a look every SETTLE_POLL_SECS).
        let (got, bus) = run(vec![look("loaded", "deactivating")]);
        assert_eq!(got.unwrap_err().code, UNIT_STILL_ACTIVE);
        let waits = (60 / pezate_exec::SETTLE_POLL_SECS) as usize;
        assert_eq!(bus.slept.len(), waits);
        assert_eq!(bus.asked.len(), waits + 1);
        // Masked and stopping waits for the settle time as a loaded unit
        // does: a pass, still marked masked, once it stopped...
        let (got, bus) = run(vec![
            look("masked", "deactivating"),
            look("masked", "inactive"),
        ]);
        assert_eq!(got.unwrap().marks, vec![MARK_UNIT_MASKED]);
        assert_eq!(bus.slept, vec![pezate_exec::SETTLE_POLL_SECS]);
        // ...and still active once the settle time ran out.
        let (got, bus) = run(vec![look("masked", "deactivating")]);
        assert_eq!(got.unwrap_err().code, UNIT_STILL_ACTIVE);
        assert_eq!(bus.slept.len(), waits);
        assert_eq!(bus.asked.len(), waits + 1);
        // A settle time of 0: one look, no wait.
        let mut bus = FakeBus::new(vec![Ok(look("loaded", "deactivating"))]);
        let e = inactive_state_on(&mut bus, UNIT, 0).unwrap_err();
        assert_eq!(
            (e.code, bus.asked.len(), bus.slept.len()),
            (UNIT_STILL_ACTIVE, 1, 0)
        );
        // Capped at MAX_SETTLE_SECS whatever is asked.
        let mut bus = FakeBus::new(vec![Ok(look("loaded", "deactivating"))]);
        inactive_state_on(&mut bus, UNIT, u64::MAX).unwrap_err();
        let most = (pezate_exec::MAX_SETTLE_SECS / pezate_exec::SETTLE_POLL_SECS) as usize;
        assert_eq!(bus.slept.len(), most);
        // A look that fails stops the check with its code.
        let mut bus = FakeBus::new(vec![
            Ok(look("loaded", "deactivating")),
            Err(SystemdError {
                code: "systemd_call_failed",
            }),
        ]);
        let e = inactive_state_on(&mut bus, UNIT, 60).unwrap_err();
        assert_eq!((e.code, bus.asked.len()), ("systemd_call_failed", 2));
    }

    #[test]
    fn triggers_that_cannot_be_looked_at_count_as_running() {
        let names = |n: usize| -> Vec<String> { (0..n).map(|i| format!("t{i}.socket")).collect() };
        // Asks each in order, until one runs.
        let mut asked = Vec::new();
        let got = triggers_may_run(&names(3), |t| -> Result<bool, SystemdError> {
            asked.push(t.to_string());
            Ok(t == "t1.socket")
        });
        assert!(got.unwrap());
        assert_eq!(asked, vec!["t0.socket", "t1.socket"]);
        // None runs (an empty list too): not triggered.
        for n in [0, 1, MAX_TRIGGERED_BY] {
            let mut count = 0;
            let got = triggers_may_run(&names(n), |_| -> Result<bool, SystemdError> {
                count += 1;
                Ok(false)
            });
            assert_eq!((got.unwrap(), count), (false, n), "{n}");
        }
        // More than MAX_TRIGGERED_BY: triggered, none asked.
        for n in [MAX_TRIGGERED_BY + 1, 1000] {
            let got = triggers_may_run(&names(n), |_| -> Result<bool, SystemdError> {
                panic!("asked with {n} triggers")
            });
            assert!(got.unwrap(), "{n}");
        }
        // A name that is not a plain unit name: triggered, never asked.
        for bad in ["", "../x.socket", "a b.socket", "x.socket\n", "x"] {
            let list = vec!["ok.timer".to_string(), bad.to_string()];
            let mut asked = Vec::new();
            let got = triggers_may_run(&list, |t| -> Result<bool, SystemdError> {
                asked.push(t.to_string());
                Ok(false)
            });
            assert!(got.unwrap(), "{bad:?}");
            assert_eq!(asked, vec!["ok.timer"], "{bad:?}");
        }
        // A failed look stops with its error.
        let got = triggers_may_run(&names(2), |_| {
            Err(SystemdError {
                code: "systemd_call_failed",
            })
        });
        assert_eq!(got.unwrap_err().code, "systemd_call_failed");
        // What it found is the same mark on a pass.
        let mut r = look("loaded", "inactive");
        r.triggered_by_active = triggers_may_run(&names(MAX_TRIGGERED_BY + 1), |_| {
            Ok::<bool, SystemdError>(false)
        })
        .unwrap();
        assert_eq!(marks(r), vec![MARK_UNIT_CAN_BE_TRIGGERED]);
    }

    #[test]
    fn odd_state_words_are_not_passed_on() {
        let mut r = look("loaded", "inactive");
        r.sub_state = "dead\nx".into();
        r.result = Some("A".repeat(40));
        let p = run(vec![r]).0.unwrap();
        assert_eq!((p.sub_state, p.result), (None, None));
    }

    #[test]
    fn service_names() {
        assert!(is_service_name("nginx.service"));
        assert!(is_service_name("getty@tty1.service"));
        assert!(is_service_name("systemd-fsck@dev-disk-by\\x2duuid.service"));
        assert!(!is_service_name(".service"));
        assert!(!is_service_name("dbus.socket"));
        assert!(!is_service_name("a b.service"));
        assert!(!is_service_name("x\n.service"));
        assert!(!is_service_name(&format!("{}.service", "a".repeat(250))));
    }
}

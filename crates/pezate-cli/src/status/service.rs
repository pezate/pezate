// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The executor's systemd unit, asked about only when `status` cannot
//! connect to the executor's socket.
//!
//! When `pezated-exec` stops for good, for example after systemd's start
//! limit (`StartLimitBurst`), the socket is gone and `status` alone could
//! only say it cannot connect. This module asks systemd, read only, for
//! the unit's `LoadState`, `ActiveState`, `SubState` and `Result`, and
//! `ExecMainStatus`, so `status` can say that the service has stopped,
//! why when its exit status tells it ([`down_lines`]), and what to do.
//!
//! The question is one run of `systemctl show` with a fixed argument list
//! ([`ARGS`]), by absolute path ([`SYSTEMCTL`], the first that exists),
//! with an empty environment except `PATH` and `LANG=C`, no standard input, standard
//! error discarded, a [`TIMEOUT`] and at most [`MAX_OUTPUT`] bytes read.
//! Nothing is ever started, restarted or reset. The output is parsed
//! strictly ([`parse`]): exactly the four properties, once each, values
//! of lowercase letters, digits and `-`, and `ExecMainStatus` at most
//! once, digits only; anything else is unknown, and an unknown answer
//! leaves the output as it was before.
//!
//! The `pezate` command does not link a D-Bus library (only the
//! executor's host part does), so `systemctl` is used rather than a new
//! dependency.
//!
//! Before that warning, [`down_lines`] gives `Executor: not running`
//! with a `Reason:` and a `Fix:` line when the unit is `loaded` and
//! `failed` or `inactive`, and `Executor: not reached` otherwise.
//!
//! | `LoadState`, `ActiveState` | Printed | JSON `executor_service` |
//! |---|---|---|
//! | `loaded`, `failed` | `Warning: executor_stopped: ` [`h::EXECUTOR_STOPPED`] ` (<result>). ` [`h::EXECUTOR_STOPPED_CHECK`] | the five values |
//! | `loaded`, `inactive` | `Warning: executor_not_running: ` [`h::EXECUTOR_NOT_RUNNING`] | the five values |
//! | `loaded`, any other | nothing | the five values |
//! | not `loaded` (for example `not-found`: not installed), any | nothing | the five values |
//! | not known, or no `systemctl` | nothing | `null` |

use std::fmt::Write as _;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use pezate_render::heading as h;
use serde_json::{json, Value};

/// The executor's unit.
pub const UNIT: &str = "pezated-exec.service";
/// Where `systemctl` is looked for, in order; never in `PATH`.
pub const SYSTEMCTL: &[&str] = &["/usr/bin/systemctl", "/bin/systemctl"];
/// The whole argument list, fixed.
pub const ARGS: &[&str] = &[
    "show",
    "--no-pager",
    "-p",
    "LoadState",
    "-p",
    "ActiveState",
    "-p",
    "SubState",
    "-p",
    "Result",
    "-p",
    "ExecMainStatus",
    UNIT,
];
/// `PATH` in `systemctl`'s environment.
pub const PATH_VALUE: &str = "/usr/bin:/bin";
/// `LANG` in `systemctl`'s environment, so nothing it prints is
/// translated; the only other variable is `PATH`.
pub const LANG_VALUE: &str = "C";
/// How long `systemctl` may take.
pub const TIMEOUT: Duration = Duration::from_secs(5);
/// The most bytes of its output read; more is unknown.
pub const MAX_OUTPUT: usize = 4096;
/// The longest value accepted for one property.
const MAX_VALUE: usize = 64;

/// The executor's exit status when a start check of its state or of
/// where its state and audit log lie refused the start (pezated-exec's
/// `state_inside_snapshot`, `state_location_unknown`, `state_missing`,
/// `state_invalid`, `state_unreadable`, `runner_host_id_mismatch`). Its
/// unit does not restart it after this status (`RestartPreventExitStatus=`).
pub const START_REFUSED_STATUS: u32 = 7;

/// The code printed for a failed unit.
pub const STOPPED: &str = "executor_stopped";
/// The code printed for an inactive unit.
pub const NOT_RUNNING: &str = "executor_not_running";

/// What systemd says about the unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceState {
    /// `LoadState`, for example `loaded` or `not-found`.
    pub load_state: String,
    /// `ActiveState`, for example `failed`.
    pub active_state: String,
    /// `SubState`, for example `failed` or `dead`.
    pub sub_state: String,
    /// `Result`, for example `start-limit-hit`.
    pub result: String,
    /// `ExecMainStatus`: the main process's exit status (or signal),
    /// `None` when systemd did not give it.
    pub exec_main_status: Option<u32>,
}

/// Asks systemd about [`UNIT`], read only. `None` when `systemctl` is
/// missing, fails, takes too long or answers anything unexpected.
pub fn query() -> Option<ServiceState> {
    query_with(|p| p.is_file(), |p, a| run_systemctl(p, a, MAX_OUTPUT).ok())
}

/// [`query`] with the file check and the run given, for tests: `exists`
/// says whether a path in [`SYSTEMCTL`] is there; `run` runs it with
/// [`ARGS`] and returns its standard output if it succeeded.
pub fn query_with(
    exists: impl Fn(&Path) -> bool,
    run: impl FnOnce(&Path, &[&str]) -> Option<Vec<u8>>,
) -> Option<ServiceState> {
    let path = SYSTEMCTL.iter().map(Path::new).find(|p| exists(p))?;
    let out = run(path, ARGS)?;
    parse(&out)
}

/// The real run: fixed argv, empty environment but [`PATH_VALUE`] and
/// [`LANG_VALUE`], no input (so no terminal), standard error discarded,
/// [`TIMEOUT`], at most `max` bytes kept. The output, or why there is
/// none, as one of the fixed words of [`unchecked`].
pub(super) fn run_systemctl(
    path: &Path,
    args: &[&str],
    max: usize,
) -> Result<Vec<u8>, &'static str> {
    let mut child = Command::new(path)
        .args(args)
        .env_clear()
        .env("PATH", PATH_VALUE)
        .env("LANG", LANG_VALUE)
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| unchecked::NOT_STARTED)?;
    let deadline = Instant::now() + TIMEOUT;
    let stdout = child.stdout.take();
    let (tx, rx) = mpsc::channel();
    // Read in a thread so a silent systemctl cannot hold past the deadline.
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let ok = stdout.is_some_and(|s| s.take(max as u64 + 1).read_to_end(&mut buf).is_ok());
        let _ = tx.send(ok.then_some(buf));
    });
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            _ => break None,
        }
    };
    let Some(status) = status else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(unchecked::TIMEOUT);
    };
    let left = deadline.saturating_duration_since(Instant::now());
    let out = match rx.recv_timeout(left) {
        Ok(Some(out)) => out,
        Ok(None) => return Err(unchecked::FAILED),
        Err(_) => return Err(unchecked::TIMEOUT),
    };
    if out.len() > max {
        return Err(unchecked::TOO_LARGE);
    }
    if !status.success() {
        return Err(unchecked::FAILED);
    }
    Ok(out)
}

/// Why the planner's unit could not be checked: the fixed words that
/// `planner_unit_unchecked` gives in brackets.
pub mod unchecked {
    /// No `systemctl` at the fixed paths.
    pub const NO_SYSTEMCTL: &str = "no_systemctl";
    /// `systemctl` could not be started.
    pub const NOT_STARTED: &str = "systemctl_not_started";
    /// `systemctl` took longer than the time allowed.
    pub const TIMEOUT: &str = "systemctl_timeout";
    /// `systemctl` failed or its output could not be read.
    pub const FAILED: &str = "systemctl_failed";
    /// The answer was larger than the most read.
    pub const TOO_LARGE: &str = "output_too_large";
    /// The answer was not in the expected form.
    pub const UNEXPECTED: &str = "unexpected_output";
    /// The unit is not installed (`LoadState` other than `loaded`).
    pub const NOT_LOADED: &str = "unit_not_loaded";
    /// `IPAddressDeny` or `IPAddressAllow` held a word not understood.
    pub const RULES_UNREADABLE: &str = "network_rules_unreadable";
    /// Every word, for tests and the manual.
    pub const ALL: &[&str] = &[
        NO_SYSTEMCTL,
        NOT_STARTED,
        TIMEOUT,
        FAILED,
        TOO_LARGE,
        UNEXPECTED,
        NOT_LOADED,
        RULES_UNREADABLE,
    ];
}

/// The four properties from `systemctl show`'s output, with
/// `ExecMainStatus` when it is there, or `None` unless it is exactly
/// `LoadState=`, `ActiveState=`, `SubState=` and `Result=` lines, and at
/// most one `ExecMainStatus=` line of 1 to 10 digits,
/// in any order, once each, each value 1 to 64 bytes of `a-z`, `0-9` and
/// `-`, each line ending in a newline.
pub fn parse(out: &[u8]) -> Option<ServiceState> {
    if out.len() > MAX_OUTPUT {
        return None;
    }
    let text = std::str::from_utf8(out).ok()?;
    let body = text.strip_suffix('\n')?;
    let (mut load, mut active, mut sub, mut result) = (None, None, None, None);
    let mut status: Option<u32> = None;
    for line in body.split('\n') {
        let (key, value) = line.split_once('=')?;
        if key == "ExecMainStatus" {
            if status.is_some() || value.is_empty() || value.len() > 10 {
                return None;
            }
            if !value.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            status = Some(value.parse().ok()?);
            continue;
        }
        if value.is_empty()
            || value.len() > MAX_VALUE
            || !value
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return None;
        }
        let slot = match key {
            "LoadState" => &mut load,
            "ActiveState" => &mut active,
            "SubState" => &mut sub,
            "Result" => &mut result,
            _ => return None,
        };
        if slot.replace(value.to_string()).is_some() {
            return None;
        }
    }
    Some(ServiceState {
        load_state: load?,
        active_state: active?,
        sub_state: sub?,
        result: result?,
        exec_main_status: status,
    })
}

/// The code for a state: [`STOPPED`], [`NOT_RUNNING`], or `None` (nothing
/// to add). A unit that is not `loaded` (for example `not-found`) adds
/// nothing whatever its other properties say.
pub fn code(s: &ServiceState) -> Option<&'static str> {
    if s.load_state != "loaded" {
        return None;
    }
    match s.active_state.as_str() {
        "failed" => Some(STOPPED),
        "inactive" => Some(NOT_RUNNING),
        _ => None,
    }
}

/// The warning line for a person, or an empty string.
pub fn human(s: Option<&ServiceState>) -> String {
    let mut o = String::new();
    let Some(s) = s else { return o };
    match code(s) {
        Some(STOPPED) => {
            let _ = writeln!(
                o,
                "{}: {STOPPED}: {} ({}). {}",
                h::WARNING,
                h::EXECUTOR_STOPPED,
                pezate_render::ident(&s.result),
                h::EXECUTOR_STOPPED_CHECK
            );
        }
        Some(NOT_RUNNING) => {
            let _ = writeln!(
                o,
                "{}: {NOT_RUNNING}: {}",
                h::WARNING,
                h::EXECUTOR_NOT_RUNNING
            );
        }
        _ => {}
    }
    o
}

/// The value of `executor_service` in `status --json`.
pub fn json(s: Option<&ServiceState>) -> Value {
    s.map_or(Value::Null, |s| {
        json!({
            "load_state": s.load_state,
            "active_state": s.active_state,
            "sub_state": s.sub_state,
            "result": s.result,
            "exec_main_status": s.exec_main_status,
        })
    })
}

/// Whether the unit failed because the executor refused to start with
/// [`START_REFUSED_STATUS`] (the last run's status, also once the start
/// limit is hit).
pub fn start_refused(s: &ServiceState) -> bool {
    code(s) == Some(STOPPED)
        && matches!(s.result.as_str(), "exit-code" | "start-limit-hit")
        && s.exec_main_status == Some(START_REFUSED_STATUS)
}

/// The executor's line when it refused the connection because a limit
/// was full ([`pezate_ipc::EXECUTOR_BUSY`]), in place of [`down_lines`]:
/// `Executor: busy (executor_busy)`. Its unit is not asked: the executor
/// is running. Fixed text only.
pub fn busy_lines() -> String {
    format!(
        "{}: {} ({})\n",
        h::EXECUTOR,
        h::EXECUTOR_BUSY,
        pezate_ipc::EXECUTOR_BUSY
    )
}

/// The executor's lines when it could not be reached, before
/// [`human`]: `Executor: not running` with the reason and the fix when
/// the unit stopped, or `Executor: not reached` (see the table in
/// `pezate_render::heading`). Fixed text only.
pub fn down_lines(s: Option<&ServiceState>) -> String {
    let mut o = String::new();
    let Some(s) = s.filter(|s| code(s).is_some()) else {
        let _ = writeln!(o, "{}: {}", h::EXECUTOR, h::EXECUTOR_NOT_REACHED);
        return o;
    };
    let _ = writeln!(o, "{}: {}", h::EXECUTOR, h::EXECUTOR_DOWN);
    if start_refused(s) {
        let _ = writeln!(o, "{}: {}", h::REASON, h::EXECUTOR_START_REFUSED);
        let _ = writeln!(o, "{}: {}", h::FIX, h::EXECUTOR_PREPARE_FIX);
    } else {
        let _ = writeln!(o, "{}: {}", h::REASON, h::EXECUTOR_REASON_NOT_KNOWN);
        let _ = writeln!(
            o,
            "{}: {} {}",
            h::FIX,
            h::EXECUTOR_FIX_IF_PLACEMENT,
            h::EXECUTOR_PREPARE_FIX
        );
    }
    o
}

/// The planner's unit ([`PLANNER_UNIT`]), asked about on every `status`
/// without a plan id, for the planner's warnings.
pub const PLANNER_UNIT: &str = pezate_plan_model::planner_unit::PLANNER_UNIT;
/// The whole argument list of the planner question, fixed.
pub const PLANNER_ARGS: &[&str] = &[
    "show",
    "--no-pager",
    "-p",
    "LoadState",
    "-p",
    "Result",
    "-p",
    "ExecMainStatus",
    "-p",
    "IPAddressDeny",
    "-p",
    "IPAddressAllow",
    "-p",
    "Environment",
    "-p",
    "ConditionResult",
    "-p",
    "ConditionTimestampMonotonic",
    PLANNER_UNIT,
];
/// The most bytes of the planner answer read; more is unknown.
pub const PLANNER_MAX_OUTPUT: usize = 16 * 1024;
/// Most prefixes accepted in one `IPAddressDeny=` or `IPAddressAllow=`.
const MAX_PREFIXES: usize = 256;
/// The exit status systemd gives a unit whose credentials could not be
/// set up (`243/CREDENTIALS`): for the planner, the key file
/// `LoadCredential=` names is not there.
/// A unit from an older package, without `ConditionPathExists=`, fails
/// that way when the key is missing; the packaged unit is skipped instead
/// ([`PlannerUnit::condition_skipped`]).
pub const EXIT_CREDENTIALS: u32 = 243;
/// The `Result` of a service whose process was killed for running out of
/// memory (systemd.service(5), org.freedesktop.systemd1(5)); one of
/// [`super::units::RESULT_WORDS`].
pub const RESULT_OOM_KILL: &str = "oom-kill";

/// One IP prefix, host bits cleared. An IPv4 address is held in the low
/// 32 bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Prefix {
    /// IPv6 rather than IPv4.
    pub v6: bool,
    /// The address, host bits cleared.
    pub addr: u128,
    /// The prefix length.
    pub len: u8,
}

impl Prefix {
    fn new(v6: bool, addr: u128, len: u8) -> Prefix {
        let width: u8 = if v6 { 128 } else { 32 };
        let keep = if len == 0 {
            0
        } else {
            (u128::MAX << (width - len)) & (u128::MAX >> (128 - u32::from(width)))
        };
        Prefix {
            v6,
            addr: addr & keep,
            len,
        }
    }

    /// `address[/length]`, IPv4 or IPv6; no length is the full width.
    pub fn parse(s: &str) -> Option<Prefix> {
        let (a, l) = match s.split_once('/') {
            Some((a, l)) => (a, Some(l)),
            None => (s, None),
        };
        let (v6, addr, width) = if let Ok(v4) = a.parse::<std::net::Ipv4Addr>() {
            (false, u128::from(u32::from(v4)), 32u8)
        } else {
            let v6: std::net::Ipv6Addr = a.parse().ok()?;
            (true, u128::from(v6), 128u8)
        };
        let len = match l {
            None => width,
            Some(l) if !l.is_empty() && l.len() <= 3 && l.bytes().all(|b| b.is_ascii_digit()) => {
                l.parse::<u8>().ok().filter(|n| *n <= width)?
            }
            Some(_) => return None,
        };
        Some(Prefix::new(v6, addr, len))
    }

    /// Whether `self` covers `other` (same family, shorter or equal
    /// length, same leading bits).
    fn covers(&self, other: &Prefix) -> bool {
        self.v6 == other.v6
            && self.len <= other.len
            && Prefix::new(other.v6, other.addr, self.len).addr == self.addr
    }
}

/// The prefixes of one word of a unit's `IPAddressDeny=` or
/// `IPAddressAllow=`: a prefix, or one of the symbolic names as
/// systemd.resource-control(5) documents them (`any`, `localhost`,
/// `link-local`, `multicast`). `None` for anything else.
pub fn unit_word_prefixes(word: &str) -> Option<Vec<Prefix>> {
    let words: &[&str] = match word {
        "any" => &["0.0.0.0/0", "::/0"],
        "localhost" => &["127.0.0.0/8", "::1/128"],
        "link-local" => &["169.254.0.0/16", "fe80::/64"],
        "multicast" => &["224.0.0.0/4", "ff00::/8"],
        w => return Prefix::parse(w).map(|p| vec![p]),
    };
    words.iter().map(|w| Prefix::parse(w)).collect()
}

/// The set covered by `prefixes`, in one form: sorted, without
/// duplicates and without a prefix that another one covers. Two lists
/// cover the same addresses in the same way when their forms are equal,
/// whether systemd merges covered prefixes when it prints them or not.
pub fn reduce(prefixes: &[Prefix]) -> Vec<Prefix> {
    let mut v: Vec<Prefix> = prefixes.to_vec();
    v.sort();
    v.dedup();
    let all = v.clone();
    v.retain(|p| !all.iter().any(|q| q != p && q.covers(p)));
    v
}

/// The packaged restrictions
/// ([`pezate_plan_model::planner_unit`]), as prefixes: deny, allow.
pub fn packaged_rules() -> (Vec<Prefix>, Vec<Prefix>) {
    let expand = |words: &[&str]| -> Vec<Prefix> {
        words
            .iter()
            .filter_map(|w| unit_word_prefixes(w))
            .flatten()
            .collect()
    };
    use pezate_plan_model::planner_unit as au;
    (
        reduce(&expand(au::IP_ADDRESS_DENY)),
        reduce(&expand(au::IP_ADDRESS_ALLOW)),
    )
}

/// What systemd says about the planner's unit. The environment itself is
/// never kept: only whether it names a TLS variable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannerUnit {
    /// `LoadState`, for example `loaded` or `not-found`.
    pub load_state: String,
    /// `Result` of the last run, for example `exit-code`.
    pub result: String,
    /// `ExecMainStatus` of the last run.
    pub exec_main_status: u32,
    /// `ConditionResult`: whether the unit's conditions held the last
    /// time they were checked (org.freedesktop.systemd1(5)).
    pub condition_result: bool,
    /// `ConditionTimestampMonotonic`: when the conditions were last
    /// checked, in microseconds; 0 if they never were. A unit never
    /// started also says `ConditionResult=no`, so this tells the two
    /// apart.
    pub condition_checked_usec: u64,
    /// `IPAddressDeny` in effect, [`reduce`]d; `None` when a word could not
    /// be read.
    pub ip_deny: Option<Vec<Prefix>>,
    /// `IPAddressAllow` in effect, [`reduce`]d; `None` likewise.
    pub ip_allow: Option<Vec<Prefix>>,
    /// `Environment` sets a variable that
    /// [`pezate_plan_model::planner_unit::is_tls_env_name`] names.
    pub tls_env: bool,
}

impl PlannerUnit {
    /// The unit is installed.
    pub fn loaded(&self) -> bool {
        self.load_state == "loaded"
    }

    /// The last start failed as when its credential (the AI key file) is
    /// missing: `Result=exit-code` with [`EXIT_CREDENTIALS`].
    pub fn credentials_failed(&self) -> bool {
        self.loaded() && self.result == "exit-code" && self.exec_main_status == EXIT_CREDENTIALS
    }

    /// The last start was skipped because a condition did not hold: the
    /// conditions were checked (`ConditionTimestampMonotonic` not 0) and
    /// `ConditionResult=no`. For the packaged unit the one condition is
    /// `ConditionPathExists=` on the key file. A skip does not mark the
    /// unit failed (systemd.unit(5)), and `Result` and `ExecMainStatus`
    /// keep the values of an earlier run (often `success` and 0), so they
    /// are not looked at. systemd may unload a skipped unit that nothing
    /// references, and then the skip is not seen here.
    pub fn condition_skipped(&self) -> bool {
        self.loaded() && !self.condition_result && self.condition_checked_usec != 0
    }

    /// The last run was killed for running out of memory: the unit is
    /// loaded and its `Result` is exactly [`RESULT_OOM_KILL`]. Read from
    /// systemd only; the planner itself cannot record that it was
    /// killed.
    pub fn oom_killed(&self) -> bool {
        self.loaded() && self.result == RESULT_OOM_KILL
    }

    /// The last start was stopped by the missing key file, either way:
    /// [`credentials_failed`](Self::credentials_failed) (an older unit) or
    /// [`condition_skipped`](Self::condition_skipped) (the packaged one).
    pub fn key_missing(&self) -> bool {
        self.credentials_failed() || self.condition_skipped()
    }

    /// Whether the restrictions in effect are the packaged ones
    /// ([`packaged_rules`]); `None` when not loaded or not read.
    pub fn network_rules_match(&self) -> Option<bool> {
        if !self.loaded() {
            return None;
        }
        let (now_deny, now_allow) = (self.ip_deny.as_ref()?, self.ip_allow.as_ref()?);
        let (deny, allow) = packaged_rules();
        Some(now_deny == &deny && now_allow == &allow)
    }
}

/// Asks systemd about [`PLANNER_UNIT`], read only, as [`query`] does.
/// The unit's values, or why they could not be had ([`unchecked`]).
pub fn query_planner() -> Result<PlannerUnit, &'static str> {
    query_planner_with(
        |p| p.is_file(),
        |p, a| run_systemctl(p, a, PLANNER_MAX_OUTPUT),
    )
}

/// [`query_planner`] with the file check and the run given, for tests.
pub fn query_planner_with(
    exists: impl Fn(&Path) -> bool,
    run: impl FnOnce(&Path, &[&str]) -> Result<Vec<u8>, &'static str>,
) -> Result<PlannerUnit, &'static str> {
    let path = SYSTEMCTL
        .iter()
        .map(Path::new)
        .find(|p| exists(p))
        .ok_or(unchecked::NO_SYSTEMCTL)?;
    let out = run(path, PLANNER_ARGS)?;
    if out.len() > PLANNER_MAX_OUTPUT {
        return Err(unchecked::TOO_LARGE);
    }
    parse_planner(&out).ok_or(unchecked::UNEXPECTED)
}

/// Whether `Environment`'s value sets a variable that
/// [`pezate_plan_model::planner_unit::is_tls_env_name`] names: a word
/// (after any opening quote) `NAME=...`. A value that merely holds such
/// text after a space counts too, which only errs towards the warning.
/// This sees only `Environment=`, not `EnvironmentFile=` or a wrapper: it
/// is an early hint, and the planner checks its own environment itself
/// (`ai_tls_env_set`).
fn names_tls_variable(value: &[u8]) -> bool {
    value
        .split(|b| b.is_ascii_whitespace())
        .map(|w| {
            let start = w
                .iter()
                .position(|b| !matches!(b, b'"' | b'\''))
                .unwrap_or(w.len());
            &w[start..]
        })
        .any(|w| {
            w.iter()
                .position(|b| *b == b'=')
                .is_some_and(|eq| pezate_plan_model::planner_unit::is_tls_env_name(&w[..eq]))
        })
}

fn prefixes(value: &str) -> Option<Vec<Prefix>> {
    let words: Vec<&str> = value.split(' ').filter(|w| !w.is_empty()).collect();
    if words.len() > MAX_PREFIXES {
        return None;
    }
    let all = words
        .iter()
        .map(|w| Prefix::parse(w))
        .collect::<Option<Vec<_>>>()?;
    Some(reduce(&all))
}

/// The planner's properties from `systemctl show`'s output, or `None`
/// unless it is exactly the eight lines of [`PLANNER_ARGS`], in any order,
/// once each, each ending in a newline: `LoadState` and `Result` 1 to 64
/// bytes of `a-z`, `0-9` and `-`; `ExecMainStatus` a number;
/// `ConditionResult` `yes` or `no`; `ConditionTimestampMonotonic` a
/// number;
/// `IPAddressDeny` and `IPAddressAllow` prefixes separated by spaces
/// (possibly none; a word that is not a prefix leaves that list unknown);
/// `Environment` anything, of which only [`PlannerUnit::tls_env`] is
/// kept.
pub fn parse_planner(out: &[u8]) -> Option<PlannerUnit> {
    if out.len() > PLANNER_MAX_OUTPUT {
        return None;
    }
    let body = out.strip_suffix(b"\n")?;
    let word = |v: &[u8]| -> Option<String> {
        let ok = !v.is_empty()
            && v.len() <= MAX_VALUE
            && v.iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-');
        ok.then(|| String::from_utf8_lossy(v).into_owned())
    };
    let (mut load, mut result, mut status) = (None, None, None);
    let (mut deny, mut allow, mut env) = (None, None, None);
    let (mut cond, mut cond_usec) = (None, None);
    for line in body.split(|b| *b == b'\n') {
        let eq = line.iter().position(|b| *b == b'=')?;
        let (key, value) = (&line[..eq], &line[eq + 1..]);
        match key {
            b"LoadState" => {
                if load.replace(word(value)?).is_some() {
                    return None;
                }
            }
            b"Result" => {
                if result.replace(word(value)?).is_some() {
                    return None;
                }
            }
            b"ExecMainStatus" => {
                let ok =
                    !value.is_empty() && value.len() <= 10 && value.iter().all(u8::is_ascii_digit);
                let n: u32 = std::str::from_utf8(value)
                    .ok()
                    .filter(|_| ok)?
                    .parse()
                    .ok()?;
                if status.replace(n).is_some() {
                    return None;
                }
            }
            b"IPAddressDeny" | b"IPAddressAllow" => {
                let text = std::str::from_utf8(value).ok().filter(|t| {
                    t.bytes().all(|b| {
                        b == b' ' || b.is_ascii_hexdigit() || matches!(b, b':' | b'.' | b'/')
                    })
                });
                let parsed = text.and_then(prefixes);
                let slot = if key == b"IPAddressDeny" {
                    &mut deny
                } else {
                    &mut allow
                };
                if slot.replace(parsed).is_some() {
                    return None;
                }
            }
            b"Environment" => {
                if env.replace(names_tls_variable(value)).is_some() {
                    return None;
                }
            }
            b"ConditionResult" => {
                let b = match value {
                    b"yes" => true,
                    b"no" => false,
                    _ => return None,
                };
                if cond.replace(b).is_some() {
                    return None;
                }
            }
            b"ConditionTimestampMonotonic" => {
                let ok =
                    !value.is_empty() && value.len() <= 20 && value.iter().all(u8::is_ascii_digit);
                let n: u64 = std::str::from_utf8(value)
                    .ok()
                    .filter(|_| ok)?
                    .parse()
                    .ok()?;
                if cond_usec.replace(n).is_some() {
                    return None;
                }
            }
            _ => return None,
        }
    }
    Some(PlannerUnit {
        load_state: load?,
        result: result?,
        exec_main_status: status?,
        condition_result: cond?,
        condition_checked_usec: cond_usec?,
        ip_deny: deny?,
        ip_allow: allow?,
        tls_env: env?,
    })
}

/// Why the planner's network restrictions and environment are not
/// known from `u`, as a word of [`unchecked`]; `None` when both were read
/// from a loaded unit.
pub fn planner_unchecked(u: &Result<PlannerUnit, &'static str>) -> Option<&'static str> {
    match u {
        Err(why) => Some(*why),
        Ok(u) if !u.loaded() => Some(unchecked::NOT_LOADED),
        Ok(u) if u.ip_deny.is_none() || u.ip_allow.is_none() => Some(unchecked::RULES_UNREADABLE),
        Ok(_) => None,
    }
}

/// The value of `planner_service` in `status --json`: the values read
/// (each `null` when systemd did not answer), whether the network
/// restrictions are the packaged ones (`null` when not told), whether
/// `Environment=` sets a TLS variable, and `unchecked`, the word of
/// [`planner_unchecked`] or `null`. Never the environment itself.
pub fn planner_json(u: &Result<PlannerUnit, &'static str>) -> Value {
    let why = planner_unchecked(u);
    match u {
        Ok(u) => json!({
            "load_state": u.load_state,
            "result": u.result,
            "exec_main_status": u.exec_main_status,
            "condition_skipped": u.condition_skipped(),
            "network_rules_packaged": u.network_rules_match(),
            "tls_env_set": u.tls_env,
            "unchecked": why,
        }),
        Err(_) => json!({
            "load_state": null,
            "result": null,
            "exec_main_status": null,
            "condition_skipped": null,
            "network_rules_packaged": null,
            "tls_env_set": null,
            "unchecked": why,
        }),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    const FAILED: &[u8] =
        b"LoadState=loaded\nActiveState=failed\nSubState=failed\nResult=start-limit-hit\n";
    const INACTIVE: &[u8] =
        b"LoadState=loaded\nActiveState=inactive\nSubState=dead\nResult=success\n";
    const NOT_FOUND: &[u8] =
        b"LoadState=not-found\nActiveState=inactive\nSubState=dead\nResult=success\n";

    /// Runs `query_with` with a fake `systemctl` answering `out`, and
    /// returns the result and every run asked for.
    fn ask(
        present: &[&str],
        out: Option<&[u8]>,
    ) -> (Option<ServiceState>, Vec<(String, Vec<String>)>) {
        let runs = RefCell::new(Vec::new());
        let r = query_with(
            |p| present.iter().any(|q| Path::new(q) == p),
            |p, a| {
                runs.borrow_mut().push((
                    p.display().to_string(),
                    a.iter().map(|s| s.to_string()).collect(),
                ));
                out.map(<[u8]>::to_vec)
            },
        );
        (r, runs.into_inner())
    }

    fn fixed_argv() -> Vec<String> {
        [
            "show",
            "--no-pager",
            "-p",
            "LoadState",
            "-p",
            "ActiveState",
            "-p",
            "SubState",
            "-p",
            "Result",
            "-p",
            "ExecMainStatus",
            "pezated-exec.service",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect()
    }

    #[test]
    fn failed_by_the_start_limit_says_the_service_stopped_and_what_to_run() {
        let (s, runs) = ask(&["/usr/bin/systemctl", "/bin/systemctl"], Some(FAILED));
        // Exactly one run: the fixed, read-only show; nothing else.
        assert_eq!(runs, vec![("/usr/bin/systemctl".to_string(), fixed_argv())]);
        let s = s.unwrap();
        assert_eq!(code(&s), Some("executor_stopped"));
        assert_eq!(
            human(Some(&s)),
            "Warning: executor_stopped: the executor service has stopped (start-limit-hit). \
             Check: systemctl status pezated-exec; then systemctl reset-failed pezated-exec \
             and systemctl start pezated-exec.\n"
        );
        assert_eq!(
            json(Some(&s)),
            json!({
                "load_state": "loaded",
                "active_state": "failed",
                "sub_state": "failed",
                "result": "start-limit-hit",
                "exec_main_status": null
            })
        );
    }

    #[test]
    fn inactive_says_it_is_not_running() {
        let (s, runs) = ask(&["/bin/systemctl"], Some(INACTIVE));
        assert_eq!(runs, vec![("/bin/systemctl".to_string(), fixed_argv())]);
        let s = s.unwrap();
        assert_eq!(code(&s), Some("executor_not_running"));
        assert_eq!(
            human(Some(&s)),
            "Warning: executor_not_running: the executor service is not running. \
             Check: systemctl status pezated-exec\n"
        );
        assert_eq!(json(Some(&s))["active_state"], "inactive");
    }

    #[test]
    fn other_states_add_nothing_but_are_in_the_json() {
        let (s, _) = ask(
            &["/usr/bin/systemctl"],
            Some(b"SubState=auto-restart\nResult=exit-code\nLoadState=loaded\nActiveState=activating\n"),
        );
        let s = s.unwrap();
        assert_eq!(code(&s), None);
        assert_eq!(human(Some(&s)), "");
        assert_eq!(json(Some(&s))["sub_state"], "auto-restart");
    }

    #[test]
    fn a_unit_not_found_adds_no_warning_but_is_in_the_json() {
        let (s, runs) = ask(&["/usr/bin/systemctl"], Some(NOT_FOUND));
        assert_eq!(runs, vec![("/usr/bin/systemctl".to_string(), fixed_argv())]);
        let s = s.unwrap();
        assert_eq!(code(&s), None);
        assert_eq!(human(Some(&s)), "");
        assert_eq!(json(Some(&s))["load_state"], "not-found");
        // Not loaded also hides a failed state.
        let (s, _) = ask(
            &["/usr/bin/systemctl"],
            Some(
                b"LoadState=masked\nActiveState=failed\nSubState=failed\nResult=start-limit-hit\n",
            ),
        );
        assert_eq!(human(s.as_ref()), "");
    }

    #[test]
    fn no_systemctl_runs_nothing_and_is_unknown() {
        let (s, runs) = ask(&[], Some(FAILED));
        assert!(s.is_none());
        assert!(runs.is_empty());
        assert_eq!(human(None), "");
        assert_eq!(json(None), Value::Null);
    }

    #[test]
    fn a_failed_run_is_unknown() {
        let (s, runs) = ask(&["/usr/bin/systemctl"], None);
        assert!(s.is_none());
        assert_eq!(runs.len(), 1);
    }

    #[test]
    fn parsing_is_strict() {
        assert!(parse(FAILED).is_some());
        for bad in [
            &b""[..],
            b"ActiveState=failed\nSubState=failed\nResult=start-limit-hit\n",
            b"LoadState=loaded\nLoadState=loaded\nActiveState=failed\nSubState=failed\nResult=x\n",
            b"LoadState=\nActiveState=failed\nSubState=failed\nResult=x\n",
            b"LoadState=loaded\nActiveState=failed\nSubState=failed\nResult=start-limit-hit",
            b"LoadState=loaded\nActiveState=failed\nSubState=failed\n",
            b"LoadState=loaded\nActiveState=failed\nActiveState=failed\nSubState=failed\nResult=x\n",
            b"LoadState=loaded\nActiveState=failed\nSubState=failed\nResult=x\nUnitFileState=enabled\n",
            b"LoadState=loaded\nActiveState=Failed\nSubState=failed\nResult=x\n",
            b"LoadState=loaded\nActiveState=failed\nSubState=failed\nResult=\n",
            b"LoadState=loaded\nActiveState=failed\nSubState=failed\nResult=a b\n",
            b"LoadState=loaded\nActiveState=failed\nSubState=failed\nResult=\x1b[31m\n",
            b"LoadState=loaded\nActiveState=failed\r\nSubState=failed\nResult=x\n",
            b"LoadState=loaded\nActiveState=failed\n\nSubState=failed\nResult=x\n",
            b"LoadState=loaded\nActiveState=failed\nSubState=failed\nResult=x=y\n",
            b"LoadState=loaded\nActiveState=failed\nSubState=failed\nResult=\xff\n",
        ] {
            assert!(parse(bad).is_none(), "{bad:?}");
        }
        let long = format!(
            "LoadState=loaded\nActiveState=failed\nSubState=failed\nResult={}\n",
            "a".repeat(65)
        );
        assert!(parse(long.as_bytes()).is_none());
        let mut huge = FAILED.to_vec();
        huge.resize(MAX_OUTPUT + 1, b'\n');
        assert!(parse(&huge).is_none());
    }

    #[test]
    fn the_run_is_fixed_and_read_only() {
        assert_eq!(ARGS, fixed_argv().as_slice());
        assert!(SYSTEMCTL.iter().all(|p| p.starts_with('/')));
        for word in ["start", "restart", "reset-failed", "stop", "kill", "enable"] {
            assert!(!ARGS.contains(&word), "{word}");
        }
        assert_eq!(TIMEOUT, Duration::from_secs(5));
    }

    #[test]
    fn the_real_run_keeps_only_path_and_respects_the_cap() {
        // /usr/bin/env prints its environment: only PATH and LANG are
        // passed.
        if Path::new("/usr/bin/env").is_file() {
            let out = run_systemctl(Path::new("/usr/bin/env"), &[], MAX_OUTPUT).unwrap();
            let out = String::from_utf8(out).unwrap();
            let mut vars: Vec<&str> = out.lines().collect();
            vars.sort_unstable();
            assert_eq!(
                vars,
                [
                    format!("LANG={LANG_VALUE}").as_str(),
                    format!("PATH={PATH_VALUE}").as_str()
                ]
            );
        }
        // More than the cap is refused.
        if Path::new("/usr/bin/head").is_file() {
            let n = (MAX_OUTPUT + 1).to_string();
            assert_eq!(
                run_systemctl(
                    Path::new("/usr/bin/head"),
                    &["-c", &n, "/dev/zero"],
                    MAX_OUTPUT
                ),
                Err(unchecked::TOO_LARGE)
            );
        }
        // A failing program says so.
        if Path::new("/usr/bin/false").is_file() {
            assert_eq!(
                run_systemctl(Path::new("/usr/bin/false"), &[], MAX_OUTPUT),
                Err(unchecked::FAILED)
            );
        }
        // A missing program is unknown.
        assert_eq!(
            run_systemctl(Path::new("/nonexistent/systemctl"), &[], MAX_OUTPUT),
            Err(unchecked::NOT_STARTED)
        );
    }

    const PLANNER_OK: &[u8] = b"LoadState=loaded\nResult=success\nExecMainStatus=0\n\
IPAddressDeny=127.0.0.0/8 ::1/128\nIPAddressAllow=127.0.0.53/32\nEnvironment=\n\
ConditionResult=yes\nConditionTimestampMonotonic=81234567\n";

    #[test]
    fn the_planner_question_is_fixed_and_read_only() {
        let runs = RefCell::new(Vec::new());
        let u = query_planner_with(
            |p| p == Path::new("/bin/systemctl"),
            |p, a| {
                runs.borrow_mut().push((
                    p.display().to_string(),
                    a.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
                ));
                Ok(PLANNER_OK.to_vec())
            },
        )
        .unwrap();
        let runs = runs.into_inner();
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].0, "/bin/systemctl");
        assert_eq!(
            runs[0].1,
            [
                "show",
                "--no-pager",
                "-p",
                "LoadState",
                "-p",
                "Result",
                "-p",
                "ExecMainStatus",
                "-p",
                "IPAddressDeny",
                "-p",
                "IPAddressAllow",
                "-p",
                "Environment",
                "-p",
                "ConditionResult",
                "-p",
                "ConditionTimestampMonotonic",
                "pezated-plan.service"
            ]
        );
        for word in [
            "start",
            "restart",
            "reset-failed",
            "stop",
            "kill",
            "enable",
            "cat",
        ] {
            assert!(!PLANNER_ARGS.contains(&word), "{word}");
        }
        assert!(u.loaded());
        assert_eq!(u.exec_main_status, 0);
        assert!(!u.tls_env);
        assert!(!u.credentials_failed());
        assert!(!u.condition_skipped());
        assert!(!u.key_missing());
        // No systemctl: nothing is run.
        assert_eq!(
            query_planner_with(|_| false, |_, _| unreachable!()),
            Err(unchecked::NO_SYSTEMCTL)
        );
        // A failed run is unknown, with why.
        for why in [unchecked::FAILED, unchecked::TIMEOUT, unchecked::TOO_LARGE] {
            assert_eq!(query_planner_with(|_| true, |_, _| Err(why)), Err(why));
        }
        // More than the most read, or another form, is unknown too.
        let mut huge = PLANNER_OK.to_vec();
        huge.resize(PLANNER_MAX_OUTPUT + 1, b'\n');
        assert_eq!(
            query_planner_with(|_| true, |_, _| Ok(huge)),
            Err(unchecked::TOO_LARGE)
        );
        assert_eq!(
            query_planner_with(|_| true, |_, _| Ok(b"LoadState=loaded\n".to_vec())),
            Err(unchecked::UNEXPECTED)
        );
    }

    #[test]
    fn a_missing_credential_is_exit_status_243() {
        let u = parse_planner(
            b"Result=exit-code\nExecMainStatus=243\nLoadState=loaded\nIPAddressDeny=\n\
IPAddressAllow=\nEnvironment=\nConditionResult=yes\nConditionTimestampMonotonic=90000000\n",
        )
        .unwrap();
        assert!(u.credentials_failed());
        assert!(!u.condition_skipped());
        assert!(u.key_missing());
        assert_eq!(u.ip_deny, Some(vec![]));
        let other = PlannerUnit {
            exec_main_status: 1,
            ..u.clone()
        };
        assert!(!other.credentials_failed());
        let not_loaded = PlannerUnit {
            load_state: "not-found".into(),
            ..u.clone()
        };
        assert!(!not_loaded.credentials_failed());
        assert_eq!(not_loaded.network_rules_match(), None);
        assert_eq!(
            planner_json(&Ok(u.clone())),
            json!({
                "load_state": "loaded",
                "result": "exit-code",
                "exec_main_status": 243,
                "condition_skipped": false,
                "network_rules_packaged": false,
                "tls_env_set": false,
                "unchecked": null
            })
        );
        assert_eq!(
            planner_json(&Err(unchecked::NO_SYSTEMCTL)),
            json!({
                "load_state": null,
                "result": null,
                "exec_main_status": null,
                "condition_skipped": null,
                "network_rules_packaged": null,
                "tls_env_set": null,
                "unchecked": "no_systemctl"
            })
        );
        assert_eq!(
            planner_json(&Ok(not_loaded))["unchecked"],
            "unit_not_loaded"
        );
        for w in unchecked::ALL {
            assert!(
                w.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
                "{w}"
            );
            assert_eq!(pezate_render::ident(w), *w);
        }
    }

    /// The packaged unit without the key file: `ConditionPathExists=`
    /// skips the start. The unit is not failed and `Result` keeps an
    /// earlier value (here `success`, as some systemd versions show even
    /// on the first skip), so only the condition fields tell.
    #[test]
    fn a_condition_skip_is_a_missing_key() {
        let skipped = b"LoadState=loaded\nResult=success\nExecMainStatus=0\n\
IPAddressDeny=\nIPAddressAllow=\nEnvironment=\nConditionResult=no\n\
ConditionTimestampMonotonic=123456789\n";
        let u = parse_planner(skipped).unwrap();
        assert!(u.condition_skipped());
        assert!(!u.credentials_failed());
        assert!(u.key_missing());
        assert_eq!(planner_json(&Ok(u.clone()))["condition_skipped"], true);
        // A unit never started also says ConditionResult=no, with a
        // timestamp of 0: not a skip.
        let never = std::str::from_utf8(skipped)
            .unwrap()
            .replace("=123456789", "=0");
        let n = parse_planner(never.as_bytes()).unwrap();
        assert!(!n.condition_skipped());
        assert!(!n.key_missing());
        // A unit not loaded tells nothing.
        let gone = PlannerUnit {
            load_state: "not-found".into(),
            ..u
        };
        assert!(!gone.key_missing());
        // A normal run: the condition held.
        let ok = parse_planner(PLANNER_OK).unwrap();
        assert!(ok.condition_result);
        assert!(!ok.key_missing());
    }

    #[test]
    fn planner_parsing_is_strict() {
        assert!(parse_planner(PLANNER_OK).is_some());
        let ok = std::str::from_utf8(PLANNER_OK).unwrap();
        let bad = [
            ok.trim_end_matches('\n').to_string(),
            ok.replace("LoadState=loaded\n", ""),
            ok.replace("Environment=\n", ""),
            format!("{ok}LoadState=loaded\n"),
            format!("{ok}Environment=\n"),
            format!("{ok}IPAddressDeny=\n"),
            format!("{ok}UnitFileState=static\n"),
            ok.replace("ExecMainStatus=0", "ExecMainStatus=-1"),
            ok.replace("ExecMainStatus=0", "ExecMainStatus="),
            ok.replace("ExecMainStatus=0", "ExecMainStatus=99999999999"),
            ok.replace("Result=success", "Result=Success"),
            ok.replace("Result=success", "Result=\u{1b}"),
            ok.replace("LoadState=loaded", "LoadState"),
            ok.replace("\n", "\r\n"),
            ok.replace("ConditionResult=yes\n", ""),
            ok.replace("ConditionResult=yes", "ConditionResult=true"),
            ok.replace("ConditionResult=yes", "ConditionResult="),
            ok.replace("ConditionTimestampMonotonic=81234567\n", ""),
            ok.replace("=81234567", "="),
            ok.replace("=81234567", "=-1"),
            ok.replace("=81234567", "=99999999999999999999999"),
            format!("{ok}ConditionResult=no\n"),
        ];
        for b in &bad {
            assert!(parse_planner(b.as_bytes()).is_none(), "{b:?}");
        }
        let mut huge = PLANNER_OK.to_vec();
        huge.resize(PLANNER_MAX_OUTPUT + 1, b'\n');
        assert!(parse_planner(&huge).is_none());
        // A word that is not a prefix leaves that list unknown only.
        for v in [
            "localhost",
            "1.2.3.4/33",
            "1.2.3/8",
            "fe80::/129",
            "1.2.3.4/",
            "x",
        ] {
            let t = ok.replace(
                "IPAddressAllow=127.0.0.53/32",
                &format!("IPAddressAllow={v}"),
            );
            let u = parse_planner(t.as_bytes()).unwrap();
            assert_eq!(u.ip_allow, None, "{v}");
            assert!(u.ip_deny.is_some());
            assert_eq!(u.network_rules_match(), None);
        }
        // The environment may hold anything; only the TLS mark is kept.
        let t = ok.replace(
            "Environment=",
            "Environment=A=\"x y\" \u{e9}=1 SSL_CERT_FILE=/x",
        );
        assert!(parse_planner(t.as_bytes()).unwrap().tls_env);
    }

    #[test]
    fn prefixes_are_compared_by_what_they_cover() {
        let p = |s: &str| Prefix::parse(s).unwrap();
        assert_eq!(p("10.1.2.3/8"), p("10.0.0.0/8"));
        assert_eq!(p("127.0.0.53"), p("127.0.0.53/32"));
        assert_eq!(p("fe80::1/10"), p("fe80::/10"));
        assert_eq!(
            p("::/0"),
            Prefix {
                v6: true,
                addr: 0,
                len: 0
            }
        );
        assert_ne!(p("0.0.0.0/0"), p("::/0"));
        assert!(p("fe80::/10").covers(&p("fe80::/64")));
        assert!(!p("fe80::/64").covers(&p("fe80::/10")));
        assert!(!p("10.0.0.0/8").covers(&p("::a00:0/104")));
        assert_eq!(
            reduce(&[
                p("169.254.169.254/32"),
                p("169.254.0.0/16"),
                p("169.254.0.0/16")
            ]),
            [p("169.254.0.0/16")]
        );
        for bad in [
            "",
            "1.2.3.4/a",
            "1.2.3.4/+8",
            "1.2.3.4/0008",
            "[::1]/128",
            "::1%lo",
        ] {
            assert!(Prefix::parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn the_packaged_words_expand_as_documented() {
        let p = |s: &str| Prefix::parse(s).unwrap();
        assert_eq!(
            unit_word_prefixes("localhost").unwrap(),
            [p("127.0.0.0/8"), p("::1/128")]
        );
        assert_eq!(
            unit_word_prefixes("link-local").unwrap(),
            [p("169.254.0.0/16"), p("fe80::/64")]
        );
        assert_eq!(
            unit_word_prefixes("multicast").unwrap(),
            [p("224.0.0.0/4"), p("ff00::/8")]
        );
        assert_eq!(
            unit_word_prefixes("any").unwrap(),
            [p("0.0.0.0/0"), p("::/0")]
        );
        assert!(unit_word_prefixes("everything").is_none());
        // Every packaged word is understood.
        use pezate_plan_model::planner_unit as au;
        for w in au::IP_ADDRESS_DENY.iter().chain(au::IP_ADDRESS_ALLOW) {
            assert!(unit_word_prefixes(w).is_some(), "{w}");
        }
        let (deny, allow) = packaged_rules();
        assert_eq!(allow, [p("127.0.0.53/32")]);
        // fe80::/64 and the metadata address are inside other ranges.
        assert!(!deny.contains(&p("fe80::/64")));
        assert!(!deny.contains(&p("169.254.169.254/32")));
        assert!(deny.contains(&p("fe80::/10")));
        assert!(deny.contains(&p("10.0.0.0/8")));
    }

    #[test]
    fn a_start_refused_with_status_7_names_the_placement_and_the_fix() {
        for result in ["exit-code", "start-limit-hit"] {
            let out = format!(
                "LoadState=loaded\nActiveState=failed\nSubState=failed\nResult={result}\nExecMainStatus=7\n"
            );
            let (s, _) = ask(&["/usr/bin/systemctl"], Some(out.as_bytes()));
            let s = s.unwrap();
            assert_eq!(s.exec_main_status, Some(7));
            assert!(start_refused(&s));
            assert_eq!(
                down_lines(Some(&s)),
                "Executor: not running\n\
                 Reason: the executor refused to start (exit status 7): its state or audit log \
                 directory is not kept apart from / as pezate needs (state_inside_snapshot or \
                 state_location_unknown, the usual cause on btrfs), or its state could not be \
                 used. Its code is in its journal: journalctl -u pezated-exec.service -b\n\
                 Fix: prepare the host as in \"The executor's state and audit log\" of the \
                 getting-started guide (mount /var/lib/pezate-exec and /var/log/pezate-exec \
                 through /etc/fstab), then run: sudo systemctl reset-failed \
                 pezated-exec.service; sudo systemctl start pezated-exec.service\n"
            );
            assert_eq!(json(Some(&s))["exec_main_status"], 7);
            // The warning line is as before.
            assert!(human(Some(&s)).starts_with(&format!(
                "Warning: executor_stopped: the executor service has stopped ({result}). "
            )));
        }
    }

    #[test]
    fn another_stop_gives_the_fallback_reason_and_the_fix() {
        let other = b"LoadState=loaded\nActiveState=failed\nSubState=failed\nResult=exit-code\nExecMainStatus=11\n";
        // Status 7 by a signal is not the start refusal.
        let signal = b"LoadState=loaded\nActiveState=failed\nSubState=failed\nResult=signal\nExecMainStatus=7\n";
        let fallback = "Executor: not running\n\
             Reason: not known to this command, which does not read the journal. See: \
             journalctl -u pezated-exec.service -b\n\
             Fix: if the journal shows state_inside_snapshot or state_location_unknown: \
             prepare the host as in \"The executor's state and audit log\" of the \
             getting-started guide (mount /var/lib/pezate-exec and /var/log/pezate-exec \
             through /etc/fstab), then run: sudo systemctl reset-failed \
             pezated-exec.service; sudo systemctl start pezated-exec.service\n";
        for out in [&other[..], &signal[..], FAILED, INACTIVE] {
            let s = parse(out).unwrap();
            assert!(!start_refused(&s), "{out:?}");
            assert_eq!(down_lines(Some(&s)), fallback, "{out:?}");
        }
        // Inactive with status 7 (after reset-failed): not a failure now.
        let s = parse(b"LoadState=loaded\nActiveState=inactive\nSubState=dead\nResult=success\nExecMainStatus=7\n").unwrap();
        assert!(!start_refused(&s));
        assert_eq!(down_lines(Some(&s)), fallback);
    }

    #[test]
    fn the_busy_line() {
        assert_eq!(busy_lines(), "Executor: busy (executor_busy)\n");
    }

    #[test]
    fn a_state_that_says_nothing_is_not_reached() {
        let activating =
            parse(b"LoadState=loaded\nActiveState=activating\nSubState=auto-restart\nResult=exit-code\nExecMainStatus=7\n")
                .unwrap();
        let missing = parse(NOT_FOUND).unwrap();
        for s in [None, Some(&activating), Some(&missing)] {
            assert_eq!(down_lines(s), "Executor: not reached\n");
        }
    }

    #[test]
    fn the_exit_status_is_parsed_strictly() {
        assert_eq!(parse(FAILED).unwrap().exec_main_status, None);
        for bad in [
            &b"LoadState=loaded\nActiveState=failed\nSubState=failed\nResult=x\nExecMainStatus=\n"[..],
            b"LoadState=loaded\nActiveState=failed\nSubState=failed\nResult=x\nExecMainStatus=-1\n",
            b"LoadState=loaded\nActiveState=failed\nSubState=failed\nResult=x\nExecMainStatus=7a\n",
            b"LoadState=loaded\nActiveState=failed\nSubState=failed\nResult=x\nExecMainStatus=99999999999\n",
            b"LoadState=loaded\nActiveState=failed\nSubState=failed\nResult=x\nExecMainStatus=7\nExecMainStatus=7\n",
        ] {
            assert!(parse(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn sentences_are_fixed_ascii() {
        for t in h::EXECUTOR_DOWN_SCREEN {
            assert!(t.bytes().all(|b| (0x20..0x7f).contains(&b)), "{t}");
            assert_eq!(t.trim(), *t);
        }
        for t in [
            h::EXECUTOR_STOPPED,
            h::EXECUTOR_STOPPED_CHECK,
            h::EXECUTOR_NOT_RUNNING,
        ] {
            assert!(t.bytes().all(|b| (0x20..0x7f).contains(&b)), "{t}");
            assert_eq!(t.trim(), t);
        }
    }
}

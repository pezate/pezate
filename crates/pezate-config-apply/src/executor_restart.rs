// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The hand-written apply's last step: the executor's restart.
//!
//! The executor reads its configuration only when it starts. After the
//! files are written, [`offer`] asks the running executor, read only,
//! for its `status` ([`Status`]: the hash of the configuration it loaded
//! and whether a procedure is running) and then:
//!
//! - no answer: prints [`UNREACHABLE_LINE`] and asks nothing;
//! - the same configuration, or no hash in the answer: prints nothing;
//! - another configuration (the condition of `executor_config_stale` in
//!   `pezate status`): asks [`QUESTION`], but only when standard input
//!   and standard output are both terminals, no procedure is running or
//!   rolling back, and the run is not the package upgrade's
//!   (`--only-if-unchanged`). Otherwise, and after any answer but yes,
//!   it prints [`crate::EXECUTOR_RESTART_LINE`] and restarts nothing.
//!
//! Whether a procedure is running is taken from the executor's answer
//! only, never from its state files. A stop while a procedure runs is
//! not harmless: at its next start the executor rolls that procedure
//! back, and one found rolling back waits for a person. So after a yes
//! the executor is asked once more, just before the restart; a
//! procedure running by then, or no answer, restarts nothing.
//!
//! The restart is `/usr/bin/systemctl restart pezated-exec.service`.
//! The unit is of the simple type, so systemctl reports it started, and
//! active, as soon as its process exists; neither tells that the
//! executor runs on the new configuration. So the executor itself is
//! asked again, the same read-only `status`, at once and after each
//! pause of a second for at most `setup_restart::WAIT_SECONDS` seconds
//! ([`confirm`]): the restart worked only when it answers with the hash
//! of the file just written. An answer with another hash, or none in
//! that time, did not; then `/usr/bin/systemctl is-active
//! pezated-exec.service` is asked once for the state to show, whose one
//! word is kept only when it is one of [`STATES`]. Every argument is a
//! constant. systemctl runs with no shell, an environment of a fixed
//! `PATH` only and no input ([`real::run`]), after the program and every
//! directory above it are checked as a program root may run
//! (`from_setup::real::program_ok`). One fixed line goes to the system
//! log before the restart ([`RECORD_BEFORE`]) and one with the result
//! after it ([`record_line`]).
//!
//! `--from-setup` never comes here: it restarts the executor as a marked
//! line of its own ([`crate::setup_restart`]). Nor does `--dry-run`, or a
//! run that failed: only [`crate::write_prepared`] calls [`offer`], after
//! its last file is in place.
//!
//! Written from the manual pages systemctl(1) (`restart`, `is-active`,
//! its output and its exit status) and systemd.service(5) (`Type=`)
//! only.

use std::io::Write;

use crate::setup_restart::{EXEC_UNIT, SYSTEMCTL, WAIT_SECONDS};
use crate::System;

/// What the executor's `status` answer says, as far as this tool reads
/// it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// `sha256:<hex>` of the configuration the executor loaded at its
    /// start. `None` when the answer has none of that form (an older
    /// executor, or one waiting on a state from a newer version).
    pub config_sha256: Option<String>,
    /// Whether a procedure is running or rolling back (`running` in the
    /// answer is there and not null).
    pub running: bool,
}

/// The [`Status`] of the executor's answer to [`crate::STATUS_REQUEST`]:
/// one JSON object of version 1 with `ok` true and an object `result`.
/// Anything else is `None`, as no answer. Only `result.config_sha256`
/// (bounded, of the sha256 form) and whether `result.running` is there
/// are taken from it; neither is printed.
pub fn status_of_answer(answer: &[u8]) -> Option<Status> {
    if answer.len() > crate::MAX_STATUS_ANSWER {
        return None;
    }
    let v: serde_json::Value = serde_json::from_slice(answer).ok()?;
    if v.get("v")?.as_u64()? != 1 || !v.get("ok")?.as_bool()? {
        return None;
    }
    let result = v.get("result")?.as_object()?;
    Some(Status {
        config_sha256: result
            .get("config_sha256")
            .and_then(|h| h.as_str())
            .filter(|h| pezate_plan_model::is_sha256(h))
            .map(str::to_string),
        // Any value but null counts as a procedure at work: the plan's
        // id is not read.
        running: result.get("running").is_some_and(|r| !r.is_null()),
    })
}

/// How one run of systemctl ended.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Ran {
    /// The exit status; `None` when the program was not run or was
    /// ended by a signal.
    pub exit: Option<i32>,
    /// The start of its standard output, at most [`OUTPUT_MAX`] bytes.
    pub stdout: String,
}

/// The most of systemctl's standard output that is read.
pub const OUTPUT_MAX: usize = 64;

/// The question. Enter alone or `y` restarts; `n`, `N`, `no` and the end
/// of input do not (`from_setup::yes_no`, the setup's own rule); any
/// other answer asks again, at most `from_setup::ASK_AGAIN_MAX` times.
pub const QUESTION: &str = "The executor still uses the previous settings. Restart it now so \
     they take effect? [Y/n]";

/// Printed, instead of any question, when the executor gave no answer.
pub const UNREACHABLE_LINE: &str = "pezate could not ask the executor which settings it uses. \
     If they changed, run sudo systemctl restart pezated-exec when no procedure is running \
     (pezate status shows it).";

/// Printed after a yes, before the restart and the wait for the
/// executor's answer.
pub const RESTARTING_LINE: &str = "Restarting the executor.";

/// Printed last after a restart that worked.
pub const RESTARTED_LINE: &str = "The executor restarted and uses the new settings.";

/// The states `is-active` prints for one unit (systemctl(1)); any other
/// output is shown as [`UNKNOWN_STATE`].
pub const STATES: &[&str] = &[
    "active",
    "reloading",
    "inactive",
    "failed",
    "activating",
    "deactivating",
    "maintenance",
];

/// Shown for an output of `is-active` that is not one of [`STATES`].
pub const UNKNOWN_STATE: &str = "unknown";

/// The line sent to the system log just before the restart, so that a
/// restart is on record even when this process does not see its end.
pub const RECORD_BEFORE: &str = "config-apply is restarting pezated-exec after a settings change";

/// The fixed start of the line sent to the system log after a restart
/// was tried; [`record_line`] adds the result.
pub const RECORD: &str = "config-apply restarted pezated-exec after a settings change";

/// Printed, once, when the system log did not take a record.
pub const NOT_RECORDED_LINE: &str =
    "pezate-config-apply: warning: the restart was not recorded in the system log (/dev/log)";

/// systemctl's arguments to restart the executor.
pub const RESTART_ARGS: [&str; 2] = ["restart", EXEC_UNIT];

/// systemctl's arguments to ask for the executor's state after a
/// restart that did not work: one word on standard output.
pub const IS_ACTIVE_ARGS: [&str; 2] = ["is-active", EXEC_UNIT];

/// Printed last after a restart that failed; `state` is one of
/// [`STATES`] or [`UNKNOWN_STATE`].
pub fn failed_line(state: &str) -> String {
    format!(
        "The executor did not restart (systemctl reported {state}). Check it with systemctl \
         status pezated-exec, then run sudo systemctl restart pezated-exec."
    )
}

/// The word of [`STATES`] that `stdout` is (one line, spaces around it
/// dropped), else [`UNKNOWN_STATE`]. Nothing systemctl printed is shown
/// but through this list.
pub fn state_word(stdout: &str) -> &'static str {
    let word = stdout.trim();
    STATES
        .iter()
        .find(|s| **s == word)
        .copied()
        .unwrap_or(UNKNOWN_STATE)
}

/// `exit status N`, or `no exit status` when systemctl was not run or
/// was ended by a signal.
pub fn exit_text(exit: Option<i32>) -> String {
    match exit {
        Some(n) => format!("exit status {n}"),
        None => "no exit status".to_string(),
    }
}

/// The line for the system log after the restart: [`RECORD`], then
/// ` result=ok`, or ` result=failed state=` and the word of
/// [`state_word`].
pub fn record_line(restarted: bool, state: &str) -> String {
    if restarted {
        format!("{RECORD} result=ok")
    } else {
        format!("{RECORD} result=failed state={state}")
    }
}

/// Ask [`QUESTION`] on `out` and read the answer from `sys`. `true` only
/// for a yes. Typed-ahead input is dropped before each time, so that
/// only what is typed after the question can answer it.
fn ask(sys: &dyn System, out: &mut dyn Write) -> bool {
    for _ in 0..crate::from_setup::ASK_AGAIN_MAX {
        sys.discard_input();
        if write!(out, "{QUESTION} ").is_err() || out.flush().is_err() {
            return false;
        }
        let Some(answer) = sys.read_answer() else {
            // The end of input left the cursor after the question.
            let _ = writeln!(out);
            return false;
        };
        if let Some(yes) = crate::from_setup::yes_no(&answer) {
            return yes;
        }
    }
    false
}

/// Whether the restarted executor runs on the configuration `current`:
/// it is asked for its `status`, at once and after each pause of a
/// second ([`System::wait_second`]), until it answers with a hash, for
/// at most `WAIT_SECONDS` seconds by [`System::now`] and at most
/// `WAIT_SECONDS` pauses (a clock that cannot be read or is set back
/// does not lengthen the wait). `true` only when that hash is `current`.
/// No answer, or answers with no hash, to the end of that time is
/// `false`.
pub fn confirm(sys: &dyn System, current: &str) -> bool {
    let start = sys.now();
    let mut pauses = 0;
    loop {
        if let Some(hash) = sys.executor_status().and_then(|s| s.config_sha256) {
            return hash == current;
        }
        let elapsed = match (start, sys.now()) {
            (Some(a), Some(b)) => b.saturating_sub(a),
            _ => 0,
        };
        if pauses == WAIT_SECONDS || elapsed >= u64::from(WAIT_SECONDS) {
            return false;
        }
        sys.wait_second();
        pauses += 1;
    }
}

/// The step after a successful write: see the module documentation.
/// `current` is the hash of the configuration now on disk; `upgrade` is
/// true for the package upgrade's run (`--only-if-unchanged`), which
/// never asks. It changes neither the exit status nor any file.
pub fn offer(sys: &dyn System, out: &mut dyn Write, current: &str, upgrade: bool) {
    let Some(status) = sys.executor_status() else {
        let _ = writeln!(out, "{UNREACHABLE_LINE}");
        return;
    };
    let Some(line) = crate::executor_line(status.config_sha256.as_deref(), current) else {
        return;
    };
    if status.running || upgrade || !sys.terminals() || !ask(sys, out) {
        let _ = writeln!(out, "{line}");
        return;
    }
    // Once more, just before the restart: a procedure may have started
    // while the question waited, and a stop would end it part-way.
    match sys.executor_status() {
        Some(now) if !now.running => {
            // Restarted by someone else meanwhile: nothing is left to do.
            if crate::executor_line(now.config_sha256.as_deref(), current).is_none() {
                return;
            }
        }
        _ => {
            let _ = writeln!(out, "{line}");
            return;
        }
    }
    let _ = writeln!(out, "{RESTARTING_LINE}");
    let _ = out.flush();
    let mut recorded = sys.log(RECORD_BEFORE);
    let restart = sys.systemctl(&RESTART_ARGS);
    let restarted = restart.exit == Some(0) && confirm(sys, current);
    // Only after a restart that did not work: the state to show.
    let state = if restarted {
        "active"
    } else {
        state_word(&sys.systemctl(&IS_ACTIVE_ARGS).stdout)
    };
    recorded &= sys.log(&record_line(restarted, state));
    if !recorded {
        let _ = writeln!(out, "{NOT_RECORDED_LINE}");
    }
    if restarted {
        let _ = writeln!(out, "{RESTARTED_LINE}");
        return;
    }
    // A restart that failed is shown with its exit status; one that
    // returned 0 needs none: the executor's answer was what failed.
    if restart.exit != Some(0) {
        let _ = writeln!(
            out,
            "{SYSTEMCTL} {}: {}",
            RESTART_ARGS.join(" "),
            exit_text(restart.exit)
        );
    }
    let _ = writeln!(out, "{}", failed_line(state));
}

/// The real terminal and systemctl.
pub mod real {
    use std::io::Read;

    use super::{Ran, OUTPUT_MAX};

    /// Whether standard input and standard output are both terminals
    /// (isatty(3)).
    pub fn terminals() -> bool {
        rustix::termios::isatty(std::io::stdin()) && rustix::termios::isatty(std::io::stdout())
    }

    /// Drop what was typed on standard input and not read yet
    /// (`tcflush(TCIFLUSH)`).
    pub fn discard_input() {
        let _ = rustix::termios::tcflush(std::io::stdin(), rustix::termios::QueueSelector::IFlush);
    }

    /// Standard input read with read(2), a byte at a time and with no
    /// buffer of this process, so that what [`discard_input`] drops
    /// cannot wait in one.
    struct Fd0;

    impl Read for Fd0 {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            rustix::io::read(std::io::stdin(), buf).map_err(Into::into)
        }
    }

    /// One answer from standard input (`from_setup::real::read_answer`:
    /// a line cut by the end of input is no answer). `None` at the end
    /// of input and for a read error.
    pub fn read_answer() -> Option<String> {
        crate::from_setup::real::read_answer(&mut Fd0)
            .ok()
            .flatten()
    }

    /// Run [`crate::setup_restart::SYSTEMCTL`] with `args`: looked at
    /// first as every program this tool runs as root
    /// (`from_setup::real::program_ok`: the file and every directory
    /// above it), then run with no shell, the environment cleared but
    /// for a fixed `PATH`, the working directory `/`, no input and its
    /// standard error dropped. At most [`OUTPUT_MAX`] bytes of its
    /// standard output are kept. A program that fails the look is not
    /// run ([`Ran::default`]).
    pub fn run(args: &[&str]) -> Ran {
        use std::process::{Command, Stdio};
        let program = crate::setup_restart::SYSTEMCTL;
        if !crate::from_setup::real::program_ok(program) {
            return Ran::default();
        }
        let Ok(mut child) = Command::new(program)
            .args(args)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        else {
            return Ran::default();
        };
        let mut bytes = Vec::new();
        if let Some(stdout) = child.stdout.take() {
            let _ = stdout.take(OUTPUT_MAX as u64).read_to_end(&mut bytes);
            // The pipe is closed here, before the wait.
        }
        let exit = child.wait().ok().and_then(|s| s.code());
        Ran {
            exit,
            stdout: String::from_utf8_lossy(&bytes).into_owned(),
        }
    }
}

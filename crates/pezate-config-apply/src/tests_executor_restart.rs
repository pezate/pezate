// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Tests of the hand-written apply's last step, the executor's restart
//! ([`crate::executor_restart`]): systemctl is never run and nothing is
//! read from a terminal; a fake executor answers as the test says,
//! records each argv and "loads" the configuration on disk when its
//! restart succeeds.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;

use super::*;
use crate::executor_restart::*;

/// The executor, the terminal and systemctl of one run.
struct Exec {
    /// The executor gives no answer.
    unreachable: bool,
    /// The hash of the configuration the executor loaded.
    loaded: RefCell<Option<String>>,
    /// The hash of the configuration on disk, loaded at a restart.
    disk: String,
    /// `running` of each answer, in order; then no procedure runs.
    running: RefCell<VecDeque<bool>>,
    /// The executor stops answering after this many answers.
    answers_left: Cell<usize>,
    /// How often the executor was asked.
    status_calls: Cell<usize>,
    /// Standard input and output are both terminals.
    terminals: bool,
    /// The lines typed, in order; then the end of input.
    typed: RefCell<VecDeque<&'static str>>,
    /// How often an answer was read.
    reads: Cell<usize>,
    /// How often typed-ahead input was dropped.
    discards: Cell<usize>,
    /// What `systemctl restart` answers.
    restart: Ran,
    /// What `systemctl is-active` answers.
    active: Ran,
    /// A restart that returns 0 makes the executor load the file; when
    /// false it keeps the configuration it had.
    restart_loads: bool,
    /// After a restart that returned 0, the executor gives no answer to
    /// this many requests (`usize::MAX`: never answers again).
    silent_after_restart: Cell<usize>,
    /// Whether a restart returned 0.
    restarted: Cell<bool>,
    /// How many seconds were waited (the fake does not wait; its clock
    /// moves on by a second each time).
    waits: Cell<u64>,
    /// The clock cannot be read.
    no_clock: bool,
    /// Each argv the fake systemctl was given.
    calls: RefCell<Vec<Vec<String>>>,
    /// The system log refuses the line.
    log_fails: bool,
    /// The lines sent to the system log.
    logged: RefCell<Vec<String>>,
    /// The run fails at its first rename.
    crash: bool,
}

fn hash(config: &str) -> String {
    pezate_plan_model::config_hash::sha256(config.as_bytes())
}

fn ran(exit: i32, stdout: &str) -> Ran {
    Ran {
        exit: Some(exit),
        stdout: stdout.to_string(),
    }
}

impl Exec {
    /// An executor that loaded an older configuration than [`CONFIG`],
    /// runs no procedure and restarts well; both ends are terminals.
    fn stale(typed: &[&'static str]) -> Exec {
        Exec {
            unreachable: false,
            loaded: RefCell::new(Some(hash("[allow]\n"))),
            disk: hash(CONFIG),
            running: RefCell::new(VecDeque::new()),
            answers_left: Cell::new(usize::MAX),
            status_calls: Cell::new(0),
            terminals: true,
            typed: RefCell::new(typed.iter().copied().collect()),
            reads: Cell::new(0),
            discards: Cell::new(0),
            restart: ran(0, ""),
            active: ran(0, "active\n"),
            restart_loads: true,
            silent_after_restart: Cell::new(0),
            restarted: Cell::new(false),
            waits: Cell::new(0),
            no_clock: false,
            calls: RefCell::new(Vec::new()),
            log_fails: false,
            logged: RefCell::new(Vec::new()),
            crash: false,
        }
    }

    /// The last step alone, for the configuration [`CONFIG`].
    fn offer(&self, may_ask: bool) -> String {
        let mut out = Vec::new();
        offer(self, &mut out, &self.disk, !may_ask);
        String::from_utf8(out).unwrap()
    }

    /// Whether `pezate status` would show `executor_config_stale` now.
    fn is_stale(&self) -> bool {
        pezate_plan_model::config_hash::stale(self.loaded.borrow().as_deref(), Some(&self.disk))
    }

    fn calls(&self) -> Vec<Vec<String>> {
        self.calls.borrow().clone()
    }

    fn asked(text: &str) -> usize {
        text.matches(QUESTION).count()
    }
}

impl System for Exec {
    fn euid(&self) -> u32 {
        0
    }
    fn now(&self) -> Option<u64> {
        (!self.no_clock).then(|| 1_790_000_000 + self.waits.get())
    }
    fn before_rename(&self, _name: &str) -> Result<(), Error> {
        if self.crash {
            Err(Error::new("crash"))
        } else {
            Ok(())
        }
    }
    fn executor_status(&self) -> Option<Status> {
        self.status_calls.set(self.status_calls.get() + 1);
        if self.unreachable || self.answers_left.get() == 0 {
            return None;
        }
        if self.restarted.get() && self.silent_after_restart.get() > 0 {
            let left = self.silent_after_restart.get();
            if left != usize::MAX {
                self.silent_after_restart.set(left - 1);
            }
            return None;
        }
        self.answers_left.set(self.answers_left.get() - 1);
        Some(Status {
            config_sha256: self.loaded.borrow().clone(),
            running: self.running.borrow_mut().pop_front().unwrap_or(false),
        })
    }
    fn terminals(&self) -> bool {
        self.terminals
    }
    fn discard_input(&self) {
        self.discards.set(self.discards.get() + 1);
    }
    fn read_answer(&self) -> Option<String> {
        assert!(self.terminals, "read with no terminal");
        self.reads.set(self.reads.get() + 1);
        self.typed.borrow_mut().pop_front().map(str::to_string)
    }
    fn systemctl(&self, args: &[&str]) -> Ran {
        self.calls
            .borrow_mut()
            .push(args.iter().map(|a| a.to_string()).collect());
        match args.first().copied() {
            Some("restart") => {
                if self.restart.exit == Some(0) {
                    self.restarted.set(true);
                    if self.restart_loads {
                        // A started executor loads the file as it is.
                        *self.loaded.borrow_mut() = Some(self.disk.clone());
                    }
                }
                self.restart.clone()
            }
            Some("is-active") => self.active.clone(),
            _ => panic!("{args:?}"),
        }
    }
    fn wait_second(&self) {
        self.waits.set(self.waits.get() + 1);
    }
    fn log(&self, line: &str) -> bool {
        if self.log_fails {
            return false;
        }
        self.logged.borrow_mut().push(line.to_string());
        true
    }
}

const RESTART_ARGV: [&str; 2] = ["restart", "pezated-exec.service"];
const IS_ACTIVE_ARGV: [&str; 2] = ["is-active", "pezated-exec.service"];

/// Only the restart: a restart that worked asks systemctl nothing more.
fn restart_only() -> Vec<Vec<String>> {
    vec![strings(&RESTART_ARGV)]
}

/// The restart, then is-active once for the state to show.
fn both() -> Vec<Vec<String>> {
    vec![strings(&RESTART_ARGV), strings(&IS_ACTIVE_ARGV)]
}

/// The system log of a restart: the line before it, then its result.
fn before_and(result: &str) -> Vec<String> {
    vec![RECORD_BEFORE.to_string(), format!("{RECORD} {result}")]
}

/// The lines of `text` as a terminal shows them: the fake reads no
/// Enter, so nothing ends a question's line; each question is taken off
/// the start of the line that follows it.
fn shown_lines(text: &str) -> Vec<&str> {
    assert!(text.ends_with('\n'), "{text:?}");
    let ask = format!("{QUESTION} ");
    text.lines()
        .map(|mut l| {
            while let Some(rest) = l.strip_prefix(ask.as_str()) {
                l = rest;
            }
            l
        })
        .collect()
}

fn last_line(text: &str) -> &str {
    shown_lines(text).last().copied().unwrap()
}

/// The texts are the ones decided, word for word, plain ASCII, and every
/// argument of systemctl is a constant.
#[test]
fn the_texts_and_the_argv_are_fixed() {
    assert_eq!(
        QUESTION,
        "The executor still uses the previous settings. Restart it now so they take effect? [Y/n]"
    );
    assert_eq!(
        UNREACHABLE_LINE,
        "pezate could not ask the executor which settings it uses. If they changed, run sudo \
         systemctl restart pezated-exec when no procedure is running (pezate status shows it)."
    );
    assert_eq!(
        RESTARTED_LINE,
        "The executor restarted and uses the new settings."
    );
    assert_eq!(
        failed_line("failed"),
        "The executor did not restart (systemctl reported failed). Check it with systemctl \
         status pezated-exec, then run sudo systemctl restart pezated-exec."
    );
    assert_eq!(
        RECORD,
        "config-apply restarted pezated-exec after a settings change"
    );
    assert_eq!(RESTARTING_LINE, "Restarting the executor.");
    assert_eq!(
        RECORD_BEFORE,
        "config-apply is restarting pezated-exec after a settings change"
    );
    for text in [
        QUESTION,
        UNREACHABLE_LINE,
        RESTARTED_LINE,
        RECORD,
        RECORD_BEFORE,
        NOT_RECORDED_LINE,
        RESTARTING_LINE,
    ] {
        assert!(text.bytes().all(|b| (0x20..0x7f).contains(&b)), "{text}");
        assert_eq!(text.trim(), text);
    }
    assert_eq!(crate::setup_restart::SYSTEMCTL, "/usr/bin/systemctl");
    assert_eq!(RESTART_ARGS, RESTART_ARGV);
    assert_eq!(IS_ACTIVE_ARGS, IS_ACTIVE_ARGV);
    // The parsing is the setup's own: Enter alone or y.
    assert_eq!(crate::from_setup::yes_no(""), Some(true));
    assert_eq!(crate::from_setup::yes_no("y"), Some(true));
    assert_eq!(crate::from_setup::yes_no("n"), Some(false));
}

/// Only a word of the list is shown as the state; anything else
/// systemctl printed is "unknown".
#[test]
fn the_state_is_a_word_of_the_list_or_unknown() {
    for s in STATES {
        assert_eq!(state_word(s), *s);
        assert_eq!(state_word(&format!("{s}\n")), *s);
        assert!(s.bytes().all(|b| b.is_ascii_lowercase()), "{s}");
    }
    assert!(STATES.contains(&"active") && STATES.contains(&"failed"));
    assert!(!STATES.contains(&UNKNOWN_STATE));
    for other in [
        "",
        "\n",
        "Active",
        "active failed",
        "active\nfailed\n",
        "failed). Run: rm -rf /",
        "\u{1b}[31mfailed",
        "unknown",
    ] {
        assert_eq!(state_word(other), "unknown", "{other:?}");
    }
    assert_eq!(exit_text(Some(3)), "exit status 3");
    assert_eq!(exit_text(None), "no exit status");
}

/// A whole apply on a terminal: y restarts the executor through the
/// fake systemctl, with exactly the two fixed argv, and `pezate status`
/// would no longer show the executor as stale.
#[test]
fn y_after_a_write_restarts_the_executor() {
    for (tag, answer) in [("er-y", "y"), ("er-enter", "")] {
        let e = Env::new(tag);
        let sys = Exec::stale(&[answer]);
        assert!(sys.is_stale());
        let mut out = Vec::new();
        run(apply(), &e.paths, &sys, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        // The question follows the summary, on a line of its own that
        // the answer's Enter ends on a terminal.
        assert!(
            text.contains(&format!("{RELOAD_HINT}\n{QUESTION} ")),
            "{text}"
        );
        assert_eq!(Exec::asked(&text), 1);
        assert_eq!(sys.calls(), restart_only(), "{answer:?}");
        assert_eq!(last_line(&text), RESTARTED_LINE);
        assert!(!text.contains(EXECUTOR_RESTART_LINE), "{text}");
        assert!(!sys.is_stale(), "status would still be stale");
        // One line in the system log before the restart, one after.
        assert_eq!(*sys.logged.borrow(), before_and("result=ok"));
        // Asked before the question, once more just before the restart,
        // and after it for the configuration it now runs on; typed-ahead
        // input was dropped before the question.
        assert_eq!(sys.status_calls.get(), 3);
        assert_eq!((sys.discards.get(), sys.reads.get()), (1, 1));
        assert_eq!(sys.waits.get(), 0, "it answered at once");
        assert!(
            text.contains(&format!("{QUESTION} {RESTARTING_LINE}\n")),
            "{text}"
        );
        // The files are written as without the question.
        assert!(e.p("rules.d/50-pezate.rules").exists());
        assert!(e.p("etc/pezate/polkit-applied").exists());
    }
}

/// n, N, no and the end of input restart nothing: the line that says
/// how to restart by hand is last, as before.
#[test]
fn no_and_the_end_of_input_restart_nothing() {
    for typed in [&["n"][..], &["N"], &["no"], &[]] {
        let sys = Exec::stale(typed);
        let text = sys.offer(true);
        assert_eq!(Exec::asked(&text), 1, "{typed:?}");
        assert!(sys.calls().is_empty(), "{typed:?}");
        assert_eq!(last_line(&text), EXECUTOR_RESTART_LINE, "{typed:?}");
        assert!(sys.logged.borrow().is_empty());
        assert!(sys.is_stale());
        assert_eq!(sys.status_calls.get(), 1);
    }
    // At the end of input nothing ended the question's line.
    let text = Exec::stale(&[]).offer(true);
    assert_eq!(text, format!("{QUESTION} \n{EXECUTOR_RESTART_LINE}\n"));
}

/// Any other answer asks again, as the setup's questions do, at most
/// three times; then nothing is restarted.
#[test]
fn another_answer_asks_again_and_is_never_a_yes() {
    let sys = Exec::stale(&["Y", "yes", "restart", "y"]);
    let text = sys.offer(true);
    assert_eq!(Exec::asked(&text), crate::from_setup::ASK_AGAIN_MAX);
    assert_eq!(sys.reads.get(), 3);
    assert_eq!(sys.discards.get(), 3, "before each question");
    assert!(sys.calls().is_empty());
    assert_eq!(last_line(&text), EXECUTOR_RESTART_LINE);
    // An answer that is one, after one that is not.
    let sys = Exec::stale(&["Y", "y"]);
    let text = sys.offer(true);
    assert_eq!(Exec::asked(&text), 2);
    assert_eq!(sys.calls(), restart_only());
    assert_eq!(last_line(&text), RESTARTED_LINE);
    let sys = Exec::stale(&["ja", "n", "y"]);
    let text = sys.offer(true);
    assert_eq!(Exec::asked(&text), 2);
    assert!(sys.calls().is_empty());
}

/// Without a terminal on both ends (a package script, a pipe) nothing
/// is asked or read and nothing is restarted: only the line as before.
#[test]
fn the_question_is_asked_only_on_terminals() {
    let e = Env::new("er-no-tty");
    let mut sys = Exec::stale(&["y"]);
    sys.terminals = false;
    let mut out = Vec::new();
    run(apply(), &e.paths, &sys, &mut out).unwrap();
    let text = String::from_utf8(out).unwrap();
    assert_eq!(Exec::asked(&text), 0, "{text}");
    assert!(
        text.ends_with(&format!("{RELOAD_HINT}\n{EXECUTOR_RESTART_LINE}\n")),
        "{text}"
    );
    assert!(sys.calls().is_empty());
    assert_eq!((sys.discards.get(), sys.reads.get()), (0, 0));
    assert_eq!(sys.typed.borrow().len(), 1, "the y was not read");
    assert_eq!(sys.status_calls.get(), 1);
    assert!(sys.is_stale());
}

/// After the restart the executor itself is asked which configuration
/// it runs on: the hash of the file just written is the only success.
#[test]
fn the_restart_is_confirmed_by_the_executors_own_hash() {
    assert_eq!(crate::setup_restart::WAIT_SECONDS, 10);
    // The hash matches, at once or after a few seconds: success.
    for silent in [0, 1, 4, 10] {
        let sys = Exec::stale(&["y"]);
        sys.silent_after_restart.set(silent);
        let text = sys.offer(true);
        assert_eq!(last_line(&text), RESTARTED_LINE, "{silent}");
        assert_eq!(sys.calls(), restart_only(), "{silent}");
        assert_eq!(sys.waits.get(), silent as u64);
        assert_eq!(sys.status_calls.get(), 3 + silent);
        assert!(!sys.is_stale());
        assert_eq!(*sys.logged.borrow(), before_and("result=ok"));
    }

    // systemctl says restarted and active, but the executor still
    // answers with the old hash: failure, without waiting.
    let mut sys = Exec::stale(&["y"]);
    sys.restart_loads = false;
    let text = sys.offer(true);
    assert_eq!(last_line(&text), failed_line("active"));
    assert!(!text.contains(RESTARTED_LINE), "{text}");
    assert!(!text.contains(EXECUTOR_RESTART_LINE), "{text}");
    assert!(!text.contains("exit status"), "the restart returned 0");
    assert_eq!(sys.calls(), both());
    assert_eq!((sys.status_calls.get(), sys.waits.get()), (3, 0));
    assert!(sys.is_stale());
    assert_eq!(
        *sys.logged.borrow(),
        before_and("result=failed state=active")
    );

    // No answer within the limit: asked at once and after each of ten
    // pauses, then failure with the state is-active gives.
    for (active, word) in [
        (ran(0, "active\n"), "active"),
        (ran(3, "failed\n"), "failed"),
        (ran(3, "activating\n"), "activating"),
        (ran(0, "\u{1b}[2Jfailed; run this"), "unknown"),
        (Ran::default(), "unknown"),
    ] {
        let mut sys = Exec::stale(&["y"]);
        sys.silent_after_restart.set(usize::MAX);
        sys.active = active;
        let text = sys.offer(true);
        assert_eq!(last_line(&text), failed_line(word));
        assert!(!text.contains(RESTARTED_LINE), "{text}");
        assert!(!text.contains("run this"));
        assert!(text
            .bytes()
            .all(|b| b == b'\n' || (0x20..0x7f).contains(&b)));
        assert_eq!(sys.calls(), both());
        assert_eq!((sys.status_calls.get(), sys.waits.get()), (2 + 11, 10));
        assert_eq!(
            *sys.logged.borrow(),
            before_and(&format!("result=failed state={word}"))
        );
    }
    // One second too late is too late.
    let sys = Exec::stale(&["y"]);
    sys.silent_after_restart.set(11);
    assert_eq!(last_line(&sys.offer(true)), failed_line("active"));

    // A clock that cannot be read does not lengthen the wait: ten
    // pauses all the same.
    let mut sys = Exec::stale(&["y"]);
    sys.no_clock = true;
    sys.silent_after_restart.set(usize::MAX);
    assert_eq!(last_line(&sys.offer(true)), failed_line("active"));
    assert_eq!(sys.waits.get(), 10);

    // No executor at all: no.
    assert!(!confirm(&Bare, &hash(CONFIG)));
}

/// A system with no executor.
struct Bare;

impl System for Bare {
    fn euid(&self) -> u32 {
        0
    }
    fn now(&self) -> Option<u64> {
        None
    }
}

/// An executor that gives no answer is said on every run that wrote,
/// the package upgrade's (`--only-if-unchanged`) too, with or without a
/// terminal, so that a stopped executor is noticed; nothing is asked.
#[test]
fn an_unreachable_executor_is_said_on_the_upgrade_path_too() {
    let e = Env::new("er-upgrade-l1");
    let fresh = Exec {
        loaded: RefCell::new(Some(hash(CONFIG))),
        ..Exec::stale(&[])
    };
    run(apply(), &e.paths, &fresh, &mut Vec::new()).unwrap();
    let upgrade = Options {
        only_if_unchanged: true,
        ..Options::default()
    };
    for opts in [apply(), upgrade] {
        for terminals in [false, true] {
            let sys = Exec {
                unreachable: true,
                terminals,
                ..Exec::stale(&["y"])
            };
            let mut out = Vec::new();
            run(opts, &e.paths, &sys, &mut out).unwrap();
            let text = String::from_utf8(out).unwrap();
            assert!(
                text.ends_with(&format!("{RELOAD_HINT}\n{UNREACHABLE_LINE}\n")),
                "{opts:?} {terminals}: {text}"
            );
            assert_eq!(Exec::asked(&text), 0);
            assert!(!text.contains(EXECUTOR_RESTART_LINE), "{text}");
            assert!(sys.calls().is_empty());
            assert_eq!(sys.reads.get(), 0);
            assert_eq!(sys.status_calls.get(), 1);
        }
    }
}

/// The package upgrade's run (`--only-if-unchanged`) never asks, even
/// on a terminal.
#[test]
fn the_upgrade_path_never_asks() {
    let e = Env::new("er-upgrade");
    let fresh = Exec {
        loaded: RefCell::new(Some(hash(CONFIG))),
        ..Exec::stale(&[])
    };
    run(apply(), &e.paths, &fresh, &mut Vec::new()).unwrap();
    let sys = Exec::stale(&["y"]);
    let upgrade = Options {
        only_if_unchanged: true,
        ..Options::default()
    };
    let mut out = Vec::new();
    run(upgrade, &e.paths, &sys, &mut out).unwrap();
    let text = String::from_utf8(out).unwrap();
    assert_eq!(Exec::asked(&text), 0, "{text}");
    assert_eq!(last_line(&text), EXECUTOR_RESTART_LINE);
    assert!(sys.calls().is_empty());
    assert_eq!(sys.reads.get(), 0);
}

/// A procedure running or rolling back, as the executor's answer says:
/// no question, the line as before.
#[test]
fn a_running_procedure_means_no_question() {
    let sys = Exec::stale(&["y"]);
    sys.running.borrow_mut().push_back(true);
    let text = sys.offer(true);
    assert_eq!(text, format!("{EXECUTOR_RESTART_LINE}\n"));
    assert!(sys.calls().is_empty());
    assert_eq!(sys.reads.get(), 0);
    assert_eq!(sys.status_calls.get(), 1);
}

/// The executor is asked again after the yes: a procedure that started
/// while the question waited, or an executor that no longer answers,
/// restarts nothing.
#[test]
fn a_procedure_that_starts_after_the_question_stops_the_restart() {
    let sys = Exec::stale(&["y"]);
    sys.running.borrow_mut().extend([false, true]);
    let text = sys.offer(true);
    assert_eq!(Exec::asked(&text), 1);
    assert_eq!(sys.status_calls.get(), 2);
    assert!(sys.calls().is_empty(), "restarted under a procedure");
    assert_eq!(last_line(&text), EXECUTOR_RESTART_LINE);
    assert!(sys.logged.borrow().is_empty());

    let sys = Exec::stale(&["y"]);
    sys.answers_left.set(1);
    let text = sys.offer(true);
    assert_eq!(sys.status_calls.get(), 2);
    assert!(sys.calls().is_empty());
    assert_eq!(last_line(&text), EXECUTOR_RESTART_LINE);

    // Restarted by someone else meanwhile: nothing is left to do or say.
    struct Other(Exec);
    impl System for Other {
        fn euid(&self) -> u32 {
            0
        }
        fn now(&self) -> Option<u64> {
            None
        }
        fn executor_status(&self) -> Option<Status> {
            let s = self.0.executor_status();
            *self.0.loaded.borrow_mut() = Some(self.0.disk.clone());
            s
        }
        fn terminals(&self) -> bool {
            true
        }
        fn read_answer(&self) -> Option<String> {
            self.0.read_answer()
        }
        fn systemctl(&self, args: &[&str]) -> Ran {
            self.0.systemctl(args)
        }
    }
    let sys = Other(Exec::stale(&["y"]));
    let mut out = Vec::new();
    offer(&sys, &mut out, &sys.0.disk, false);
    assert_eq!(String::from_utf8(out).unwrap(), format!("{QUESTION} "));
    assert!(sys.0.calls().is_empty());
}

/// An executor that cannot be asked: the one fixed line, no question,
/// nothing restarted.
#[test]
fn an_unreachable_executor_gives_its_line_and_no_question() {
    let e = Env::new("er-unreachable");
    let mut sys = Exec::stale(&["y"]);
    sys.unreachable = true;
    let mut out = Vec::new();
    run(apply(), &e.paths, &sys, &mut out).unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.ends_with(&format!("{RELOAD_HINT}\n{UNREACHABLE_LINE}\n")),
        "{text}"
    );
    assert_eq!(Exec::asked(&text), 0);
    assert!(!text.contains(EXECUTOR_RESTART_LINE));
    assert!(sys.calls().is_empty());
    assert_eq!(sys.reads.get(), 0);
    assert_eq!(sys.status_calls.get(), 1);
    // The default of a system with no executor is the same.
    let mut out = Vec::new();
    offer(&Bare, &mut out, &hash(CONFIG), false);
    assert_eq!(
        String::from_utf8(out).unwrap(),
        format!("{UNREACHABLE_LINE}\n")
    );
}

/// An executor on the configuration just written, or one whose answer
/// has no hash: nothing is asked, printed or restarted.
#[test]
fn an_executor_that_is_not_stale_is_left_alone() {
    for loaded in [Some(hash(CONFIG)), None, Some("sha256:x".to_string())] {
        let sys = Exec {
            loaded: RefCell::new(loaded.clone()),
            ..Exec::stale(&["y"])
        };
        assert_eq!(sys.offer(true), "", "{loaded:?}");
        assert!(sys.calls().is_empty());
        assert_eq!(sys.reads.get(), 0);
    }
}

/// A restart that systemctl says failed: its exit status, then the one
/// line with the state; nothing after it, and not the line on
/// restarting when no procedure runs. The executor is not asked again.
#[test]
fn a_failed_restart_says_so_last() {
    let mut sys = Exec::stale(&["y"]);
    sys.restart = ran(1, "");
    sys.active = ran(3, "failed\n");
    let text = sys.offer(true);
    assert_eq!(sys.calls(), both(), "is-active once, for the state");
    assert_eq!((sys.status_calls.get(), sys.waits.get()), (2, 0));
    let lines = shown_lines(&text);
    assert_eq!(
        lines[lines.len() - 2],
        "/usr/bin/systemctl restart pezated-exec.service: exit status 1"
    );
    assert_eq!(last_line(&text), failed_line("failed"));
    assert!(!text.contains(EXECUTOR_RESTART_LINE));
    assert!(!text.contains(RESTARTED_LINE));
    assert_eq!(
        *sys.logged.borrow(),
        before_and("result=failed state=failed")
    );
    assert!(sys.is_stale());

    // A systemctl that was not run has no exit status; output that is
    // no state of the list is never shown.
    let mut sys = Exec::stale(&["y"]);
    sys.restart = Ran::default();
    sys.active = Ran {
        exit: None,
        stdout: "\u{1b}[2Jfailed; run this".to_string(),
    };
    let text = sys.offer(true);
    let lines = shown_lines(&text);
    assert_eq!(
        lines[lines.len() - 2],
        "/usr/bin/systemctl restart pezated-exec.service: no exit status"
    );
    assert_eq!(last_line(&text), failed_line("unknown"));
    assert!(!text.contains("run this"));
    assert!(text
        .bytes()
        .all(|b| b == b'\n' || (0x20..0x7f).contains(&b)));
    assert_eq!(
        *sys.logged.borrow(),
        before_and("result=failed state=unknown")
    );
}

/// A system log that refuses the records is said once, before the last
/// line; the restart stands.
#[test]
fn a_record_that_is_not_sent_is_said() {
    let mut sys = Exec::stale(&["y"]);
    sys.log_fails = true;
    let text = sys.offer(true);
    assert_eq!(
        text,
        format!("{QUESTION} {RESTARTING_LINE}\n{NOT_RECORDED_LINE}\n{RESTARTED_LINE}\n")
    );
    assert_eq!(sys.calls(), restart_only());
}

/// A dry run and a run that failed never ask the executor, the terminal
/// or systemctl anything.
#[test]
fn a_dry_run_and_a_failed_run_offer_nothing() {
    let e = Env::new("er-dry");
    let sys = Exec::stale(&["y"]);
    let dry = Options {
        dry_run: true,
        ..Options::default()
    };
    let mut out = Vec::new();
    run(dry, &e.paths, &sys, &mut out).unwrap();
    let mut crashing = Exec::stale(&["y"]);
    crashing.crash = true;
    let mut failed = Vec::new();
    assert_eq!(
        code(run(apply(), &e.paths, &crashing, &mut failed)),
        "crash"
    );
    put(&e.p("etc/pezate/pezate.toml"), "[allow\n");
    let invalid = Exec::stale(&["y"]);
    assert_eq!(
        code(run(apply(), &e.paths, &invalid, &mut failed)),
        "config_invalid"
    );
    out.extend(failed);
    let text = String::from_utf8(out).unwrap();
    for line in [QUESTION, UNREACHABLE_LINE, EXECUTOR_RESTART_LINE] {
        assert!(!text.contains(line), "{line}");
    }
    for s in [&sys, &crashing, &invalid] {
        assert_eq!(s.status_calls.get(), 0);
        assert_eq!(s.reads.get(), 0);
        assert!(s.calls().is_empty());
        assert!(s.logged.borrow().is_empty());
    }
}

/// The new lines are in the six tables, keeping the answer hint, the
/// commands and the state.
#[test]
fn the_lines_are_translated() {
    use pezate_i18n::Lang;
    let failed = failed_line("failed");
    for lang in [Lang::Zh, Lang::Fr, Lang::De, Lang::Es, Lang::Ja, Lang::Ko] {
        for line in [QUESTION, UNREACHABLE_LINE, RESTARTED_LINE, failed.as_str()] {
            let t = crate::setup_texts::shown(lang, line);
            assert_ne!(t, line, "{lang:?}");
        }
        assert!(crate::setup_texts::shown(lang, QUESTION).ends_with("[Y/n]"));
        let t = crate::setup_texts::shown(lang, &failed);
        assert!(t.contains("failed"), "{lang:?}: {t}");
        assert!(t.contains("systemctl status pezated-exec"), "{lang:?}: {t}");
        assert!(
            t.contains("sudo systemctl restart pezated-exec"),
            "{lang:?}: {t}"
        );
    }
}

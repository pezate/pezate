// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Tests of the executor's restart at the end of `--from-setup`
//! ([`crate::setup_restart`]) and of the final screen, with the fake
//! system of `tests_from_setup.rs`: systemctl is never run; a fake
//! records each argv and answers as the test says.

use super::*;
use crate::setup_restart::*;

fn argv(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| s.to_string()).collect()
}

fn systemctl_calls(sys: &Sys) -> Vec<Vec<String>> {
    sys.systemctl_calls.borrow().clone()
}

/// A run with a person whom the setup adds to `pezate-admin`.
fn run_group(sys_of: impl FnOnce(&Env) -> Sys) -> (Env, Sys, Outcome) {
    let env = approver_env(Some(CURRENT));
    let sys = sys_of(&env);
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    (env, sys, o)
}

fn group_sys(env: &Env) -> Sys {
    approver_sys(env, &["y"; 32], frame(PUB1, "alice"))
}

/// The lines of the output from the first line of the final screen
/// (each starts with "pezate setup is complete."); nothing on automatic
/// approval is among the lines before it.
fn final_lines(out: &str) -> Vec<String> {
    assert!(!out.contains("Automatic approval"), "{out}");
    assert!(!out.contains("--auto-policy"), "{out}");
    let lines: Vec<&str> = out.lines().collect();
    let at = lines
        .iter()
        .position(|l| l.starts_with("pezate setup is complete."))
        .unwrap_or_else(|| panic!("{out}"));
    lines[at..].iter().map(|l| l.to_string()).collect()
}

/// The setup does not take the hand-written apply's last step
/// (`executor_restart::offer`): it asks no question about the restart
/// but its own marked line and prints none of that step's lines (the
/// fake system's executor gives no answer, so that step would end with
/// its line for an executor that cannot be asked).
#[test]
fn the_setup_does_not_offer_the_restart_of_the_hand_written_apply() {
    use crate::executor_restart as offer;
    let (_env, sys, o) = run_group(group_sys);
    assert!(o.result.is_ok(), "{:?}\n{}", o.result, o.out);
    let all = format!("{}\n{}", o.out, sys.shown());
    for text in [
        offer::QUESTION,
        offer::UNREACHABLE_LINE,
        offer::RESTARTED_LINE,
        crate::EXECUTOR_RESTART_LINE,
        "The executor did not restart",
    ] {
        assert!(!all.contains(text), "{text}\n{all}");
    }
    assert!(all.contains(RESTART_LINE), "{all}");
    assert!(o.out.contains(RESTARTED_LINE), "{}", o.out);
    assert!(sys
        .audit
        .borrow()
        .iter()
        .all(|l| !l.contains(offer::RECORD)));
    // A restart that fails ends as the setup says, not as the offer.
    let (_env, sys, o) = run_group(|e| {
        let mut s = group_sys(e);
        s.restart_fails = true;
        s
    });
    let all = format!("{}\n{}", o.out, sys.shown());
    assert!(all.contains(RESTART_FAILED_LINE), "{all}");
    assert!(!all.contains("The executor did not restart"), "{all}");
    assert!(!all.contains(crate::EXECUTOR_RESTART_LINE), "{all}");
}

/// Every argument is a constant: the program, its two argv, nothing of
/// the bundle, the configuration or the person.
#[test]
fn the_argv_is_constants_only() {
    assert_eq!(SYSTEMCTL, "/usr/bin/systemctl");
    assert_eq!(restart_args(), ["restart", "pezated-exec.service"]);
    assert_eq!(
        is_active_args(),
        ["is-active", "--quiet", "pezated-exec.service"]
    );
    assert_eq!(WAIT_SECONDS, 10);
    // program_ok looks at every directory above it.
    assert_eq!(
        crate::from_setup::real::dirs_above(SYSTEMCTL).unwrap(),
        ["/", "/usr", "/usr/bin"]
    );
    let (_env, sys, o) = run_group(group_sys);
    assert!(o.result.is_ok(), "{:?}\n{}", o.result, o.out);
    let calls = systemctl_calls(&sys);
    assert_eq!(
        calls,
        [
            argv(&restart_args()),
            argv(&is_active_args()),
            argv(&start_fetch_args())
        ],
        "restart once, then is-active until it is active, then the first download"
    );
    for call in &calls {
        for a in call {
            assert!(
                [
                    "restart",
                    "is-active",
                    "--quiet",
                    EXEC_UNIT,
                    "start",
                    "--no-block",
                    FETCH_UNIT
                ]
                .contains(&a.as_str()),
                "{a}"
            );
        }
    }
}

/// The start of the first download: one fixed unit, the one the hourly
/// timer starts, queued without waiting; nothing else is given to it.
#[test]
fn the_first_download_argv_is_constants_only() {
    assert_eq!(FETCH_UNIT, "pezate-fetch.service");
    assert_eq!(
        start_fetch_args(),
        ["start", "--no-block", "pezate-fetch.service"]
    );
    let timer = include_str!("../../../packaging/systemd/pezate-fetch.timer");
    assert!(timer.lines().any(|l| l == format!("Unit={FETCH_UNIT}")));
    assert!(timer.lines().any(|l| l == "OnCalendar=hourly"));
    assert_eq!(
        FETCH_NOT_STARTED_LINE,
        "pezate could not start the first download now. The timer pezate-fetch.timer starts \
         it within an hour."
    );
    assert!(FETCH_NOT_STARTED_LINE.is_ascii());
}

/// The start requests among the fake systemctl's calls.
fn start_calls(sys: &Sys) -> Vec<Vec<String>> {
    systemctl_calls(sys)
        .into_iter()
        .filter(|c| c[0] == "start")
        .collect()
}

/// A setup that succeeded asks once for the first download, as its last
/// systemctl call, after every file is written, and says nothing more
/// than the final screen: with the group added, without it, with no
/// person, and for an unchanged file.
#[test]
fn a_successful_setup_starts_the_first_download_once() {
    let (env, sys, o) = run_group(group_sys);
    assert!(o.result.is_ok(), "{:?}\n{}", o.result, o.out);
    assert_eq!(start_calls(&sys), [argv(&start_fetch_args())]);
    assert_eq!(
        systemctl_calls(&sys).last().unwrap(),
        &argv(&start_fetch_args())
    );
    assert!(env.p("etc/pezate/polkit-applied").exists());
    assert!(!o.out.contains(FETCH_NOT_STARTED_LINE));
    assert_eq!(final_lines(&o.out), FINAL_SCREEN_GROUP);
    for (current, proposed) in [(None, PROPOSED), (Some(CURRENT), CURRENT)] {
        let env = Env::new(current);
        let sys = Sys::all_yes();
        let base = current.map_or(BASE_NONE.to_string(), base_of);
        let key = (proposed == PROPOSED).then_some(KEY);
        let o = run_with(&env, &sys, &bundle_json(&base, proposed, key, "en"));
        assert!(o.result.is_ok(), "{:?}\n{}", o.result, o.out);
        assert_eq!(start_calls(&sys), [argv(&start_fetch_args())]);
        assert!(!o.out.contains(FETCH_NOT_STARTED_LINE));
    }
}

/// A start that fails changes nothing but one line before the final
/// screen: the same result, exit status, record, warnings and files as
/// the run whose start succeeded, and it is not asked again.
#[test]
fn a_first_download_that_does_not_start_changes_nothing() {
    let (ok_env, ok_sys, ok) = run_group(group_sys);
    let (env, sys, o) = run_group(|env| {
        let mut sys = group_sys(env);
        sys.start_fails = true;
        sys
    });
    let want = ok.result.unwrap_or_else(|e| panic!("{e}\n{}", ok.out));
    let got = o.result.unwrap_or_else(|e| panic!("{e}\n{}", o.out));
    assert_eq!(got.exit_code(), 0);
    assert_eq!(got.record, want.record);
    assert_eq!(got.warnings, want.warnings);
    assert_eq!(got.key_written, want.key_written);
    assert_eq!(got.written.len(), want.written.len());
    assert_eq!(start_calls(&sys), [argv(&start_fetch_args())]);
    assert_eq!(*sys.audit.borrow(), *ok_sys.audit.borrow());
    assert_eq!(env.snapshot().len(), ok_env.snapshot().len());
    // The record holds nothing of the start.
    assert!(!sys.audit.borrow()[0].contains("fetch"));
    // The one line comes just before the final screen; the rest of the
    // output is that of the other run but for the directory's name.
    assert_eq!(o.out.matches(FETCH_NOT_STARTED_LINE).count(), 1);
    assert_eq!(o.out.lines().count(), ok.out.lines().count() + 1);
    let lines: Vec<&str> = o.out.lines().collect();
    let at = lines
        .iter()
        .position(|l| *l == FETCH_NOT_STARTED_LINE)
        .unwrap();
    assert_eq!(&lines[at + 1..], FINAL_SCREEN_GROUP);
}

/// No start on any end but success: a refusal (declined at each
/// question, no terminal), a write that fails before or after the
/// restart, and a restart that fails or is not active in time.
#[test]
fn no_first_download_unless_the_setup_succeeded() {
    // Declined at a marked line, at the restart's line, at the whole
    // change; the end of input.
    let marks = marks_of(Some(CURRENT), PROPOSED);
    for at in 0..=marks + 3 {
        for last in ["n", ""] {
            let env = approver_env(Some(CURRENT));
            let mut answers = vec!["y"; at];
            if !last.is_empty() {
                answers.push(last);
            }
            let sys = approver_sys(&env, &answers, frame(PUB1, "alice"));
            let o = run_with(
                &env,
                &sys,
                &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
            );
            assert!(o.result.is_err(), "{at} {last:?}: {}", o.out);
            assert!(start_calls(&sys).is_empty(), "{at} {last:?}");
            assert!(!o.out.contains(FETCH_NOT_STARTED_LINE));
        }
    }
    // No terminal.
    let env = approver_env(Some(CURRENT));
    let mut sys = group_sys(&env);
    sys.no_tty = true;
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    assert_eq!(code(&o), "no_terminal");
    assert!(start_calls(&sys).is_empty());
    // A write that fails: the first file, and the marker after the
    // restart.
    for file in ["pezate.toml", "polkit-applied"] {
        let env = approver_env(Some(CURRENT));
        let mut sys = group_sys(&env);
        sys.fail_before_rename = Some(file);
        let o = run_with(
            &env,
            &sys,
            &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
        );
        assert!(o.result.is_err(), "{file}: {}", o.out);
        assert!(start_calls(&sys).is_empty(), "{file}");
        assert!(!o.out.contains(FETCH_NOT_STARTED_LINE), "{file}");
    }
    // The restart fails, or the executor is not active in time.
    for never_active in [false, true] {
        let (_env, sys, o) = run_group(|env| {
            let mut sys = group_sys(env);
            if never_active {
                sys.inactive_for = usize::MAX;
            } else {
                sys.restart_fails = true;
            }
            sys
        });
        assert_eq!(code(&o), RESTART_FAILED);
        assert!(start_calls(&sys).is_empty());
        assert!(!o.out.contains(FETCH_NOT_STARTED_LINE));
    }
}

/// Success: `[RESTART]` is a marked line asked with its own `y`, last;
/// the executor is restarted and active, the record says so, and the
/// final screen asks only to log in again.
#[test]
fn the_executor_is_restarted_after_its_own_y() {
    let (env, sys, o) = run_group(group_sys);
    let r = o.result.unwrap_or_else(|e| panic!("{e}\n{}", o.out));
    assert_eq!(r.exit_code(), 0);
    let shown = sys.shown();
    let marks = marks_of(Some(CURRENT), PROPOSED);
    let total = marks + 3;
    assert!(
        shown.contains(&format!(
            "\n[{total}/{total}] {RESTART_LINE}\n    {RESTART_NOTE}\n\n{MARK_PROMPT}"
        )),
        "{shown}"
    );
    assert!(shown.ends_with(WHOLE_PROMPT), "{shown}");
    assert_eq!(sys.asked(), total + 1);
    assert_eq!(*sys.pauses.borrow(), 0);
    assert!(
        o.out.contains(&format!("\n{RESTARTED_LINE}\n")),
        "{}",
        o.out
    );
    assert!(env.p("etc/pezate/polkit-applied").exists());
    let record = r.record.unwrap();
    assert!(
        record.contains(" allow_users_added=no executor_restarted=yes protection_level="),
        "{record}"
    );
    assert_eq!(*sys.audit.borrow(), [record]);
    // The hand-written apply's hint to restart is not printed.
    assert!(!o.out.contains(EXECUTOR_RESTART_LINE), "{}", o.out);
    assert!(!o.out.contains("restart pezated-exec"), "{}", o.out);
}

/// The choice that closes the window between the marker and the restart:
/// the executor is restarted after `pezate.toml`, the key, the approval
/// key, the group and the snapper step, and before the polkit rules and
/// the marker. The executor that ran before the setup finds no marker
/// (the setup refuses to start when there is one), so it refuses every
/// approval until it is gone; the one that finds the marker started on
/// the files written.
#[test]
fn the_restart_comes_before_the_marker() {
    let (env, sys, o) = run_group(group_sys);
    assert!(o.result.is_ok(), "{:?}\n{}", o.result, o.out);
    let at_restart = sys.renames_at_restart.borrow().clone().unwrap();
    for written in ["api-key", "alice.pub", "pezate.toml"] {
        assert!(at_restart.iter().any(|n| n == written), "{at_restart:?}");
    }
    for later in ["50-pezate.rules", "polkit-applied"] {
        assert!(!at_restart.iter().any(|n| n == later), "{at_restart:?}");
        assert!(
            sys.rename_calls.borrow().iter().any(|n| n == later),
            "written after the restart"
        );
    }
    assert_eq!(*sys.group_calls.borrow(), ["add alice"]);
    // The output says so in the same order.
    let restarted = o.out.find(RESTARTED_LINE).unwrap();
    let added = o.out.find("added alice to the group pezate-admin").unwrap();
    let marker = o
        .out
        .find(&format!(
            "wrote {}",
            env.p("etc/pezate/polkit-applied").display()
        ))
        .unwrap();
    assert!(added < restarted && restarted < marker, "{}", o.out);
}

/// Checks the failed restart's result: everything is written and stays,
/// the output ends with the fixed line, the code is
/// `executor_restart_failed` (exit status 32), no final screen, and the
/// record says `executor_restarted=failed`.
fn assert_failed_but_kept(env: &Env, sys: &Sys, o: &Outcome) {
    assert_eq!(code(o), RESTART_FAILED, "{}", o.out);
    assert_eq!(exit_code(RESTART_FAILED), 32);
    assert!(
        o.out.ends_with(&format!("{RESTART_FAILED_LINE}\n")),
        "{}",
        o.out
    );
    assert_eq!(o.out.matches(RESTART_FAILED_LINE).count(), 1);
    assert!(!o.out.contains(RESTARTED_LINE));
    for l in FINAL_SCREEN.iter().chain(FINAL_SCREEN_GROUP) {
        assert!(!o.out.contains(l), "{l}");
    }
    // Nothing undone.
    assert!(env.p("etc/pezate/polkit-applied").exists());
    assert!(env.p("rules.d/50-pezate.rules").exists());
    assert!(env.p("etc/pezate/signers.d/alice.pub").exists());
    assert!(env.key_path().exists());
    assert_eq!(
        std::fs::read_to_string(env.p("etc/pezate/pezate.toml")).unwrap(),
        render_config(&cfg(PROPOSED)).unwrap()
    );
    assert!(std::fs::read_to_string(env.p("group"))
        .unwrap()
        .contains("pezate-admin:x:990:alice\n"));
    assert_eq!(*sys.group_calls.borrow(), ["add alice"], "no gpasswd");
    assert!(!o.out.contains(RESTORED_LINE));
    let audit = sys.audit.borrow();
    assert_eq!(audit.len(), 1);
    assert!(
        audit[0].starts_with(&format!("{AUDIT_EVENT} ")),
        "{audit:?}"
    );
    assert!(
        audit[0].contains(" executor_restarted=failed "),
        "{audit:?}"
    );
    // No hint line on standard error: the line is on the screen.
    assert_eq!(hint(RESTART_FAILED), None);
}

/// `systemctl restart` exits non-zero: `is-active` is not asked.
#[test]
fn a_restart_that_fails_undoes_nothing() {
    let (env, sys, o) = run_group(|env| {
        let mut sys = group_sys(env);
        sys.restart_fails = true;
        sys
    });
    assert_failed_but_kept(&env, &sys, &o);
    assert_eq!(systemctl_calls(&sys), [argv(&restart_args())]);
    assert_eq!(*sys.pauses.borrow(), 0);
}

/// Not active within 10 seconds: `is-active` asked at once and after each
/// of 10 pauses of a second, then the same end as a failed restart.
#[test]
fn an_executor_not_active_in_ten_seconds_undoes_nothing() {
    let (env, sys, o) = run_group(|env| {
        let mut sys = group_sys(env);
        sys.inactive_for = usize::MAX;
        sys
    });
    assert_failed_but_kept(&env, &sys, &o);
    let calls = systemctl_calls(&sys);
    assert_eq!(calls.len(), 12);
    assert_eq!(calls[0], argv(&restart_args()));
    assert!(calls[1..].iter().all(|c| *c == argv(&is_active_args())));
    assert_eq!(*sys.pauses.borrow(), 10);
}

/// Active after a few seconds: the run succeeds.
#[test]
fn an_executor_active_after_a_few_seconds_is_fine() {
    for late in [1, 3, 10] {
        let (_env, sys, o) = run_group(|env| {
            let mut sys = group_sys(env);
            sys.inactive_for = late;
            sys
        });
        assert!(o.result.is_ok(), "{late}: {:?}\n{}", o.result, o.out);
        assert_eq!(*sys.pauses.borrow(), late);
        assert_eq!(systemctl_calls(&sys).len(), late + 3);
    }
}

/// A warning is not lost when the restart fails: it is printed before
/// the last line.
#[test]
fn the_warnings_come_before_the_last_line_when_the_restart_fails() {
    let (_env, _sys, o) = run_group(|env| {
        let mut sys = group_sys(env);
        sys.restart_fails = true;
        sys.audit_fails = true;
        sys
    });
    assert_eq!(code(&o), RESTART_FAILED);
    let lines: Vec<&str> = o.out.lines().collect();
    let n = lines.len();
    assert_eq!(lines[n - 1], RESTART_FAILED_LINE);
    assert!(
        lines[n - 2].starts_with("pezate-config-apply: warning: setup_record_not_sent: "),
        "{}",
        o.out
    );
}

/// The final screen: with the person added to `pezate-admin` by this run,
/// "log in again" and the line on the first download; otherwise that
/// the setup is complete and the same line. No line asks to restart
/// anything, and none is on automatic approval.
#[test]
fn the_final_screen_with_and_without_the_group_added() {
    assert_eq!(
        FINAL_SCREEN_GROUP,
        [
            "pezate setup is complete. Log in again for the group pezate-admin to take effect.",
            "pezate now downloads vulnerability information for the first time. This usually takes 2 to 3 hours (about 2.5 hours in our tests); most of this time is spent downloading data, and pezate asks the AI only when there is something to plan from. To see the progress, run pezate status.",
        ]
    );
    assert_eq!(
        FINAL_SCREEN,
        ["pezate setup is complete.", FINAL_SCREEN_GROUP[1]]
    );
    // One flow: nothing on automatic approval, and no other command to
    // run than pezate status.
    for l in FINAL_SCREEN.iter().chain(FINAL_SCREEN_GROUP) {
        assert!(!l.contains("auto"), "{l}");
        assert!(!l.contains("pezate check"), "{l}");
        assert!(!l.contains("sudo"), "{l}");
    }
    assert!(FINAL_SCREEN_GROUP[0].contains(crate::approver::ADMIN_GROUP));
    assert!(FINAL_SCREEN
        .iter()
        .chain(FINAL_SCREEN_GROUP)
        .all(|l| l.is_ascii()));

    // Added by this run.
    let (_env, _sys, o) = run_group(group_sys);
    assert!(o.result.is_ok(), "{:?}", o.result);
    assert_eq!(final_lines(&o.out), FINAL_SCREEN_GROUP);

    // A member already.
    let env = approver_env(Some(CURRENT));
    put(
        &env.p("group"),
        "root:x:0:\npezate-admin:x:990:alice\nalice:x:1000:\n",
    );
    let sys = group_sys(&env);
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    assert!(o.result.is_ok(), "{:?}", o.result);
    assert!(sys.group_calls.borrow().is_empty());
    assert!(o
        .out
        .contains("Group: alice is already in pezate-admin; not changed.\n"));
    assert_eq!(final_lines(&o.out), FINAL_SCREEN);

    // No person (no fd 3), and an unchanged file: the same screen.
    for (current, proposed, lang) in [(None, PROPOSED, "en"), (Some(CURRENT), CURRENT, "en")] {
        let env = Env::new(current);
        let sys = Sys::all_yes();
        let base = current.map_or(BASE_NONE.to_string(), base_of);
        let key = (proposed == PROPOSED).then_some(KEY);
        let o = run_with(&env, &sys, &bundle_json(&base, proposed, key, lang));
        assert!(o.result.is_ok(), "{:?}\n{}", o.result, o.out);
        assert_eq!(final_lines(&o.out), FINAL_SCREEN);
        assert_eq!(
            systemctl_calls(&sys).len(),
            3,
            "restarted all the same, then the first download"
        );
    }
}

/// The empty change asks for the restart too, and names it in its
/// question.
#[test]
fn an_empty_change_restarts_after_its_own_y() {
    let env = Env::new(Some(CURRENT));
    let sys = Sys::all_yes();
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), CURRENT, None, "en"),
    );
    assert!(o.result.is_ok(), "{:?}\n{}", o.result, o.out);
    let shown = sys.shown();
    assert!(
        shown.contains(&format!("\n[1/1] {RESTART_LINE}\n")),
        "{shown}"
    );
    assert!(shown.ends_with(UNCHANGED_PROMPT), "{shown}");
    assert!(UNCHANGED_PROMPT.contains("restart the executor"));
    assert_eq!(sys.asked(), 2);
}

/// Any answer but `y` at `[RESTART]`, or at the whole change, restarts
/// nothing and writes nothing.
#[test]
fn no_restart_without_its_y() {
    let marks = marks_of(Some(CURRENT), PROPOSED);
    for at in [marks + 2, marks + 3] {
        let env = approver_env(Some(CURRENT));
        let before = env.snapshot();
        let mut answers = vec!["y"; at];
        answers.push("n");
        let sys = approver_sys(&env, &answers, frame(PUB1, "alice"));
        let o = run_with(
            &env,
            &sys,
            &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
        );
        assert_eq!(code(&o), "declined");
        assert_eq!(env.snapshot(), before);
        assert!(systemctl_calls(&sys).is_empty());
    }
}

/// With no terminal the setup is refused before anything is asked:
/// systemctl never runs.
#[test]
fn no_terminal_never_restarts() {
    let env = approver_env(Some(CURRENT));
    let before = env.snapshot();
    let mut sys = group_sys(&env);
    sys.no_tty = true;
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    assert_eq!(code(&o), "no_terminal");
    assert_eq!(env.snapshot(), before);
    assert!(systemctl_calls(&sys).is_empty());
    assert!(sys.group_calls.borrow().is_empty());
}

/// A later step that fails after the restart puts the files back as
/// before; the executor stays restarted (it then has no marker, so it
/// refuses approvals).
#[test]
fn a_failure_after_the_restart_puts_the_files_back() {
    let env = approver_env(Some(CURRENT));
    let before = env.snapshot();
    let mut sys = group_sys(&env);
    sys.fail_before_rename = Some("polkit-applied");
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    assert_eq!(code(&o), "crash");
    assert_eq!(systemctl_calls(&sys).len(), 2);
    assert!(!env.p("etc/pezate/polkit-applied").exists());
    let after: Vec<_> = env
        .snapshot()
        .into_iter()
        .filter(|(p, _)| !p.ends_with("pezate.toml.before-setup"))
        .collect();
    let before: Vec<_> = before
        .into_iter()
        .filter(|(p, _)| !p.ends_with("pezate.toml.before-setup"))
        .collect();
    assert_eq!(after, before);
}

/// The code has a status of its own, apart from `--auto-policy`'s and
/// the launcher's.
#[test]
fn the_restart_code_has_a_status_of_its_own() {
    assert_eq!(exit_code(RESTART_FAILED), 32);
    assert!(!crate::auto_policy::AUTO_CODES.iter().any(|(_, n)| *n == 32));
    assert!(!pezate_setup_root::CODES.iter().any(|(_, n)| *n == 32));
    assert!(!CODES.iter().any(|(_, n)| *n == 32));
    assert_eq!(
        SETUP_CODES.iter().filter(|(_, n)| *n == 32).count(),
        1,
        "only this code"
    );
}

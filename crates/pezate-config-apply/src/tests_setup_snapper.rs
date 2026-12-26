// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Tests of the snapper step of `--from-setup`
//! ([`crate::setup_snapper`]), with the fake system of
//! `tests_from_setup.rs`: snapper is never run; a fake edits the
//! configuration files below the test's own directory and records each
//! argv.

use super::*;
use crate::setup_snapper::*;

/// What the fake `create-config` writes. The form of the real template
/// is not known here; the fake writes `KEY="value"` lines.
const FAKE_TEMPLATE: &str = "SUBVOLUME=\"/\"\nFSTYPE=\"btrfs\"\nALLOW_USERS=\"\"\n\
ALLOW_GROUPS=\"\"\nSYNC_ACL=\"no\"\nTIMELINE_CREATE=\"yes\"\n";

/// The fake snapper: `-c <name> create-config /` writes
/// [`FAKE_TEMPLATE`] as `<dir>/<name>`; `-c <name> set-config KEY=VALUE`
/// sets that one line to `KEY="VALUE"`.
pub(super) fn fake_snapper(dir: &Path, args: &[&str]) {
    let [c, name, sub, last] = args else {
        panic!("{args:?}");
    };
    assert_eq!(*c, "-c");
    let file = dir.join(name);
    match *sub {
        "create-config" => {
            assert_eq!(*last, "/");
            assert!(!file.exists());
            mkdir(dir, 0o755);
            put(&file, FAKE_TEMPLATE);
        }
        "set-config" => {
            let (key, value) = last.split_once('=').unwrap();
            let text = std::fs::read_to_string(&file).unwrap();
            let mut out = String::new();
            let mut set = false;
            for l in text.lines() {
                if l.starts_with(&format!("{key}=")) {
                    out.push_str(&format!("{key}=\"{value}\"\n"));
                    set = true;
                } else {
                    out.push_str(l);
                    out.push('\n');
                }
            }
            if !set {
                out.push_str(&format!("{key}=\"{value}\"\n"));
            }
            put(&file, &out);
        }
        _ => panic!("{args:?}"),
    }
}

const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\n\
pezate-exec:x:995:995::/nonexistent:/usr/sbin/nologin\n";

/// A config file for `/` with this `ALLOW_USERS` line.
fn conf(allow_line: &str) -> String {
    format!("SUBVOLUME=\"/\"\nFSTYPE=\"btrfs\"\n{allow_line}\nTIMELINE_CREATE=\"yes\"\n")
}

/// An environment with no pezate.toml, the executor's user in passwd and
/// these snapper configurations (none: an empty directory).
fn snapper_env(configs: &[(&str, &str)]) -> Env {
    let env = Env::new(None);
    put(&env.p("passwd"), PASSWD);
    mkdir(&env.p("snapper/configs"), 0o755);
    for (name, text) in configs {
        put(&env.p(&format!("snapper/configs/{name}")), text);
    }
    env
}

/// A system that reads `/` as btrfs and finds snapper, answering `y`.
fn snapper_sys(env: &Env) -> Sys {
    let mut sys = Sys::all_yes();
    sys.snapshot_available = true;
    sys.snapper_installed = true;
    sys.snapper_dir = Some(env.p("snapper/configs"));
    sys
}

/// A proposal declaring `level` (none declared before).
fn proposal(level: &str, extra: &str) -> String {
    format!("[host]\nprotection_level = \"{level}\"\n{extra}")
}

fn run_snapper(env: &Env, sys: &Sys, proposed: &str) -> Outcome {
    run_with(env, sys, &bundle_json(BASE_NONE, proposed, None, "en"))
}

fn calls(sys: &Sys) -> Vec<Vec<String>> {
    sys.snapper_calls.borrow().clone()
}

fn argv(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| s.to_string()).collect()
}

fn config_text(env: &Env, name: &str) -> String {
    std::fs::read_to_string(env.p(&format!("snapper/configs/{name}"))).unwrap()
}

/// Every argument is a constant or a value root read: the names listed
/// in the directory, and `ALLOW_USERS=` with names read from the file
/// and the executor's user.
fn assert_argv_from_root(sys: &Sys, listed: &[&str], users_read: &[&str]) {
    let constants = [
        "-c",
        "create-config",
        "/",
        "set-config",
        "TIMELINE_CREATE=no",
    ];
    for call in calls(sys) {
        assert_eq!(call.len(), 4, "{call:?}");
        for a in &call {
            let ok = constants.contains(&a.as_str())
                || a == CREATE_NAME
                || listed.contains(&a.as_str())
                || a.strip_prefix("ALLOW_USERS=").is_some_and(|v| {
                    v.is_empty()
                        || v.split(' ')
                            .all(|u| u == EXEC_USER || users_read.contains(&u))
                });
            assert!(ok, "{a} in {call:?}");
        }
    }
}

/// No configuration: `root` is created for `/` with its timeline off,
/// then the executor's user added; both asked with their own `y` after
/// the level, with the arguments of the design and nothing else.
#[test]
fn the_configuration_is_created() {
    let env = snapper_env(&[]);
    let sys = snapper_sys(&env);
    let o = run_snapper(&env, &sys, &proposal("PL1", ""));
    let r = o.result.unwrap_or_else(|e| panic!("{e}\n{}", o.out));
    assert_eq!(
        calls(&sys),
        [
            argv(&["-c", "root", "create-config", "/"]),
            argv(&["-c", "root", "set-config", "TIMELINE_CREATE=no"]),
            argv(&["-c", "root", "set-config", "ALLOW_USERS=pezate-exec"]),
        ]
    );
    assert_argv_from_root(&sys, &[], &[]);
    let shown = sys.shown();
    assert!(
        shown.contains(&format!(
            "\n[2/4] {CREATE_LINE}\n    {CREATE_NOTE}\n\n{MARK_PROMPT}"
        )),
        "{shown}"
    );
    assert!(
        shown.contains(&format!(
            "\n[3/4] + snapper ALLOW_USERS pezate-exec (config root) [SNAPPER]\n    {}\n\n{MARK_PROMPT}",
            allow_note(NEW_CONFIG_USERS)
        )),
        "{shown}"
    );
    // Then the executor's restart and the whole change.
    assert_eq!(sys.asked(), 5);
    let text = config_text(&env, "root");
    assert!(text.contains("TIMELINE_CREATE=\"no\"\n"), "{text}");
    assert!(text.contains("ALLOW_USERS=\"pezate-exec\"\n"), "{text}");
    assert!(text.contains("SYNC_ACL=\"no\"\n"), "never touched: {text}");
    assert!(o.out.contains(&format!("{CREATED_LINE}\n")), "{}", o.out);
    assert!(
        o.out.contains("added pezate-exec to ALLOW_USERS of root\n"),
        "{}",
        o.out
    );
    let record = r.record.unwrap();
    assert!(
        record.contains(
            " snapper_config_created=yes allow_users_added=yes executor_restarted=yes \
             protection_level=PL1 "
        ),
        "{record}"
    );
}

/// A configuration for `/` exists: it is used as it is (no creation, no
/// timeline change), the executor's user is added after the names listed
/// now, which stay.
#[test]
fn an_existing_configuration_keeps_its_users_and_its_timeline() {
    for (line, before, after) in [
        (
            "ALLOW_USERS=\"alice bob\"",
            "alice bob",
            "alice bob pezate-exec",
        ),
        ("ALLOW_USERS=\"\"", "(none)", "pezate-exec"),
        ("", "(none)", "pezate-exec"),
    ] {
        let env = snapper_env(&[("root", &conf(line))]);
        let sys = snapper_sys(&env);
        let o = run_snapper(&env, &sys, &proposal("PL0", ""));
        let r = o.result.unwrap_or_else(|e| panic!("{e}\n{}", o.out));
        assert_eq!(
            calls(&sys),
            [argv(&[
                "-c",
                "root",
                "set-config",
                &format!("ALLOW_USERS={after}")
            ])],
            "{line}"
        );
        assert_argv_from_root(&sys, &["root"], &["alice", "bob"]);
        let shown = sys.shown();
        assert!(
            shown.contains(&format!("\n{}\n", exists_line("root"))),
            "{shown}"
        );
        assert!(
            shown.contains(&format!("Users already listed stay: {before}.\n")),
            "{shown}"
        );
        assert!(!shown.contains(CREATE_LINE));
        assert_eq!(sys.asked(), 4);
        let text = config_text(&env, "root");
        assert!(
            text.contains(&format!("ALLOW_USERS=\"{after}\"\n")),
            "{text}"
        );
        assert!(text.contains("TIMELINE_CREATE=\"yes\"\n"), "{text}");
        assert!(r
            .record
            .unwrap()
            .contains(" snapper_config_created=no allow_users_added=yes "));
    }
}

/// The executor's user is listed already: nothing runs and nothing more
/// is asked.
#[test]
fn an_executor_already_allowed_is_not_asked() {
    for line in [
        "ALLOW_USERS=\"pezate-exec\"",
        "ALLOW_USERS=\"alice pezate-exec\"",
    ] {
        let env = snapper_env(&[("root", &conf(line))]);
        let sys = snapper_sys(&env);
        let o = run_snapper(&env, &sys, &proposal("PL1", ""));
        let r = o.result.unwrap();
        assert!(calls(&sys).is_empty());
        let shown = sys.shown();
        assert!(
            shown.contains(&format!("\n{}\n", already_line("root"))),
            "{shown}"
        );
        assert!(!shown.contains("[SNAPPER]"), "{shown}");
        assert_eq!(sys.asked(), 3);
        assert_eq!(config_text(&env, "root"), conf(line));
        assert!(r
            .record
            .unwrap()
            .contains(" snapper_config_created=no allow_users_added=no "));
    }
}

/// An `ALLOW_USERS` of any other form is left alone: no snapper step, the
/// line to do it by hand, and the rest of the setup goes on.
#[test]
fn an_oddly_shaped_allow_users_is_not_touched() {
    for line in [
        "ALLOW_USERS=\"a\\ b\"",
        "ALLOW_USERS=\"$(id)\"",
        "ALLOW_USERS=\"`id`\"",
        "ALLOW_USERS='alice'",
        "ALLOW_USERS=alice",
        "ALLOW_USERS=\"alice  bob\"",
        "ALLOW_USERS=\" alice\"",
        "ALLOW_USERS=\"alice\tbob\"",
        "ALLOW_USERS=\"alice\" ",
        " ALLOW_USERS=\"alice\"",
        "ALLOW_USERS=\"Alice\"",
        "ALLOW_USERS=\"alice\"\nALLOW_USERS=\"bob\"",
        "ALLOW_USERS+=\"bob\"",
    ] {
        assert_eq!(parse_allow(&conf(line)), AllowForm::Other, "{line}");
        let env = snapper_env(&[("root", &conf(line))]);
        let sys = snapper_sys(&env);
        let o = run_snapper(&env, &sys, &proposal("PL1", ""));
        assert!(o.result.is_ok(), "{line}: {:?}", o.result);
        assert!(calls(&sys).is_empty(), "{line}");
        let shown = sys.shown();
        assert!(
            shown.contains(&format!("\n{}\n", other_form_line("root"))),
            "{shown}"
        );
        assert!(!shown.contains("[SNAPPER]"), "{shown}");
        assert_eq!(config_text(&env, "root"), conf(line));
        assert!(env.p("etc/pezate/polkit-applied").exists());
    }
    assert_eq!(
        parse_allow("# ALLOW_USERS=\"x y\"\nALLOW_USERS=\"a b\"\n"),
        AllowForm::List(vec!["a".to_string(), "b".to_string()])
    );
}

/// A configuration that is not for `/` is not used, and nothing runs.
#[test]
fn a_configuration_not_for_root_is_not_used() {
    for sub in [
        "SUBVOLUME=\"/home\"",
        "SUBVOLUME=/",
        "SUBVOLUME=\"/\"\nSUBVOLUME=\"/home\"",
        "",
    ] {
        let text = format!("{sub}\nALLOW_USERS=\"\"\n");
        let env = snapper_env(&[("root", &text)]);
        let sys = snapper_sys(&env);
        let o = run_snapper(&env, &sys, &proposal("PL1", ""));
        assert!(o.result.is_ok(), "{sub}: {:?}", o.result);
        assert!(calls(&sys).is_empty(), "{sub}");
        let shown = sys.shown();
        assert!(
            shown.contains(&format!(
                "\n{NOT_SET_UP_START}the configuration \"root\" is not for /{BY_HAND_END}\n"
            )),
            "{shown}"
        );
        assert_eq!(config_text(&env, "root"), text);
    }
}

/// The bundle's `snapshot.config` is only compared with the names root
/// listed: a name that is not there gives no snapper step (it is not
/// created, and never passed to snapper); a listed one is used.
#[test]
fn a_bundle_name_not_listed_gives_no_snapper_step() {
    for (listed, wanted) in [
        (vec!["root"], "other"),
        (vec![], "other"),
        (vec!["home"], "data"),
    ] {
        let configs: Vec<(&str, String)> = listed.iter().map(|n| (*n, conf(""))).collect();
        let configs: Vec<(&str, &str)> = configs.iter().map(|(n, t)| (*n, t.as_str())).collect();
        let env = snapper_env(&configs);
        let sys = snapper_sys(&env);
        let extra = format!("[snapshot]\nconfig = \"{wanted}\"\n");
        let o = run_snapper(&env, &sys, &proposal("PL1", &extra));
        assert!(o.result.is_ok(), "{wanted}: {:?}", o.result);
        assert!(calls(&sys).is_empty(), "{wanted}");
        let shown = sys.shown();
        assert!(
            shown.contains(&format!(
                "\n{NOT_SET_UP_START}the configuration named in snapshot.config does not exist{BY_HAND_END}\n"
            )),
            "{shown}"
        );
        assert!(!env.p(&format!("snapper/configs/{wanted}")).exists());
    }
    // A listed name is used: the argument is the name root read.
    let env = snapper_env(&[("root", &conf("")), ("data", &conf(""))]);
    let sys = snapper_sys(&env);
    let o = run_snapper(
        &env,
        &sys,
        &proposal("PL1", "[snapshot]\nconfig = \"data\"\n"),
    );
    o.result.unwrap();
    assert_eq!(
        calls(&sys),
        [argv(&[
            "-c",
            "data",
            "set-config",
            "ALLOW_USERS=pezate-exec"
        ])]
    );
    assert_argv_from_root(&sys, &["root", "data"], &[]);
    assert_eq!(config_text(&env, "root"), conf(""));
}

/// The arguments are the design's, built from constants and what root
/// read.
#[test]
fn the_arguments_are_constants_and_values_root_read() {
    assert_eq!(create_args(), ["-c", "root", "create-config", "/"]);
    assert_eq!(
        timeline_args(),
        ["-c", "root", "set-config", "TIMELINE_CREATE=no"]
    );
    let users = vec!["alice".to_string(), "pezate-exec".to_string()];
    let v = allow_value(&users);
    assert_eq!(v, "ALLOW_USERS=alice pezate-exec");
    assert_eq!(
        allow_args("root", &v),
        ["-c", "root", "set-config", "ALLOW_USERS=alice pezate-exec"]
    );
    assert_eq!(allow_value(&[]), "ALLOW_USERS=");
    assert_eq!(SNAPPER_PROGRAM, "/usr/bin/snapper");
    assert_eq!(EXEC_USER, pezate_plan_model::host_id::EXEC_USER);
    for ok in ["root", "home", "a-b_C9"] {
        assert!(config_name_ok(ok), "{ok}");
    }
    for bad in ["", "a b", "../x", ".x", "a/b", &"a".repeat(65)] {
        assert!(!config_name_ok(bad), "{bad}");
    }
}

/// `TIMELINE_CREATE=no` is set only on a configuration this run created.
#[test]
fn the_timeline_is_set_only_on_creation() {
    let env = snapper_env(&[("root", &conf("ALLOW_USERS=\"alice\""))]);
    let sys = snapper_sys(&env);
    run_snapper(&env, &sys, &proposal("PL1", ""))
        .result
        .unwrap();
    assert!(calls(&sys)
        .iter()
        .all(|c| !c.iter().any(|a| a.starts_with("TIMELINE_CREATE"))));
    let env = snapper_env(&[]);
    let sys = snapper_sys(&env);
    run_snapper(&env, &sys, &proposal("PL0", ""))
        .result
        .unwrap();
    let timeline: Vec<_> = calls(&sys)
        .into_iter()
        .filter(|c| c.iter().any(|a| a.starts_with("TIMELINE_CREATE")))
        .collect();
    assert_eq!(timeline, [argv(&timeline_args())]);
}

/// A later step fails (the polkit rules): `ALLOW_USERS` is set back to
/// the names before, the configuration this run created is kept and
/// named, and every file is put back.
#[test]
fn a_later_failure_restores_allow_users_and_keeps_the_created_config() {
    // Created by this run.
    let env = snapper_env(&[]);
    let mut sys = snapper_sys(&env);
    sys.fail_before_rename = Some("50-pezate.rules");
    let o = run_snapper(&env, &sys, &proposal("PL1", ""));
    let e = o.result.unwrap_err();
    assert_eq!(e.code, "crash");
    assert_eq!(
        calls(&sys).last().unwrap(),
        &argv(&["-c", "root", "set-config", "ALLOW_USERS="])
    );
    let text = config_text(&env, "root");
    assert!(text.contains("ALLOW_USERS=\"\"\n"), "{text}");
    assert!(text.contains("TIMELINE_CREATE=\"no\"\n"), "{text}");
    assert!(o.out.contains(&format!("{RESTORED_LINE}\n")), "{}", o.out);
    assert!(
        o.out.contains(&format!("{}\n", kept_line("root"))),
        "{}",
        o.out
    );
    assert!(!env.p("etc/pezate/pezate.toml").exists());
    assert!(sys.audit.borrow()[0].starts_with("setup_failed step=rules code=crash restored=yes "));
    // Existing: set back to the names before; nothing is said kept.
    let env = snapper_env(&[("root", &conf("ALLOW_USERS=\"alice bob\""))]);
    let mut sys = snapper_sys(&env);
    sys.fail_before_rename = Some("50-pezate.rules");
    let o = run_snapper(&env, &sys, &proposal("PL1", ""));
    assert_eq!(o.result.unwrap_err().code, "crash");
    assert_eq!(
        calls(&sys),
        [
            argv(&[
                "-c",
                "root",
                "set-config",
                "ALLOW_USERS=alice bob pezate-exec"
            ]),
            argv(&["-c", "root", "set-config", "ALLOW_USERS=alice bob"]),
        ]
    );
    assert_eq!(config_text(&env, "root"), conf("ALLOW_USERS=\"alice bob\""));
    assert!(!o.out.contains("kept:"), "{}", o.out);
    // Setting it back fails: the file is named, with the command.
    let env = snapper_env(&[("root", &conf("ALLOW_USERS=\"alice\""))]);
    let mut sys = snapper_sys(&env);
    sys.fail_before_rename = Some("50-pezate.rules");
    sys.snapper_fail = vec![("ALLOW_USERS=", 1)];
    let o = run_snapper(&env, &sys, &proposal("PL1", ""));
    assert_eq!(o.result.unwrap_err().code, "crash");
    assert!(
        o.out.contains(&format!("{RESTORE_FAILED_LINE}\n")),
        "{}",
        o.out
    );
    assert!(
        o.out.contains(&format!(
            "  {}/root (ALLOW_USERS)\n",
            env.p("snapper/configs").display()
        )),
        "{}",
        o.out
    );
    assert!(
        o.out.contains(
            "to put ALLOW_USERS back by hand, run: sudo snapper -c root set-config \"ALLOW_USERS=alice\"\n"
        ),
        "{}",
        o.out
    );
}

/// snapper itself fails: `snapper_failed` (7), the files are put back,
/// and a configuration that exists after the creation is kept.
#[test]
fn a_snapper_failure_is_snapper_failed() {
    let cases: [(&str, usize, bool); 3] = [
        ("/", 0, false),
        ("TIMELINE_CREATE", 0, true),
        ("ALLOW_USERS=", 0, true),
    ];
    for (prefix, nth, kept) in cases {
        let env = snapper_env(&[]);
        let mut sys = snapper_sys(&env);
        sys.snapper_fail = vec![(prefix, nth)];
        let o = run_snapper(&env, &sys, &proposal("PL1", ""));
        let e = o.result.unwrap_err();
        assert_eq!((e.code, e.exit_code()), ("snapper_failed", 7), "{prefix}");
        assert!(!env.p("etc/pezate/pezate.toml").exists(), "{prefix}");
        assert!(!env.p("etc/pezate/polkit-applied").exists(), "{prefix}");
        assert_eq!(
            o.out.contains(&kept_line("root")),
            kept,
            "{prefix}: {}",
            o.out
        );
        assert_eq!(
            o.out.contains(TIMELINE_BY_HAND),
            prefix == "TIMELINE_CREATE",
            "{}",
            o.out
        );
    }
    // ALLOW_USERS changed after the screen: refused, nothing run.
    let env = snapper_env(&[("root", &conf("ALLOW_USERS=\"alice\""))]);
    let sys = snapper_sys(&env);
    let path = env.p("snapper/configs/root");
    let changed = conf("ALLOW_USERS=\"mallory\"");
    let last = Rc::new(RefCell::new(0usize));
    let l2 = last.clone();
    sys.term.borrow_mut().on_read = Some(Box::new(move |i| {
        *l2.borrow_mut() = i;
        if i == 3 {
            put(&path, &changed);
        }
    }));
    let o = run_snapper(&env, &sys, &proposal("PL1", ""));
    assert_eq!(o.result.unwrap_err().code, "snapper_failed");
    assert_eq!(*last.borrow(), 3);
    assert!(calls(&sys).is_empty());
}

/// Nothing runs without the terminal: the run stops before any question
/// with `no_terminal`, and snapper is never called.
#[test]
fn a_caller_with_no_terminal_is_still_refused() {
    let env = snapper_env(&[]);
    let mut sys = snapper_sys(&env);
    sys.no_tty = true;
    let o = run_snapper(&env, &sys, &proposal("PL1", ""));
    let e = o.result.unwrap_err();
    assert_eq!((e.code, e.exit_code()), ("no_terminal", 15));
    assert!(calls(&sys).is_empty());
    assert!(!env.p("snapper/configs/root").exists());
    assert!(!env.p("etc/pezate/pezate.toml").exists());
}

/// No `/etc/snapper/configs`: snapper create-config would fail there yet
/// still add the name to SNAPPER_CONFIGS in /etc/default/snapper. No
/// snapper step, the line says why, and the directory is not created.
#[test]
fn a_missing_configs_directory_gives_no_snapper_step() {
    let env = snapper_env(&[]);
    std::fs::remove_dir(env.p("snapper/configs")).unwrap();
    let sys = snapper_sys(&env);
    let o = run_snapper(&env, &sys, &proposal("PL1", ""));
    assert!(o.result.is_ok(), "{:?}\n{}", o.result, o.out);
    assert!(calls(&sys).is_empty());
    let shown = sys.shown();
    assert!(
        shown.contains(&format!(
            "\n{NOT_SET_UP_START}the directory {} does not exist{BY_HAND_END}\n",
            env.p("snapper/configs").display()
        )),
        "{shown}"
    );
    assert!(!shown.contains("[SNAPPER]"), "{shown}");
    assert!(!env.p("snapper/configs").exists());
}

/// Where pezate does not apply changes, or root does not read `/` as
/// btrfs with snapper, or the executor's user is not a system user, there
/// is no snapper step, and the line says why.
#[test]
fn no_snapper_step_says_why() {
    let why = |r: &str| format!("\n{NOT_SET_UP_START}{r}\n");
    let user = format!("the user pezate-exec is not a system user on this server{BY_HAND_END}");
    let not_system = "pezate-exec:x:1500:1500::/:/bin/sh\n";
    for (level, extra, (btrfs, snapper), passwd, reason) in [
        (
            "PL2",
            "",
            (true, true),
            PASSWD,
            why("pezate does not apply changes on Protect-2."),
        ),
        (
            "PL3",
            "",
            (true, true),
            PASSWD,
            why("pezate does not apply changes on Protect-3."),
        ),
        ("PL0", "", (false, true), PASSWD, why("/ is not btrfs.")),
        (
            "PL0",
            "",
            (true, false),
            PASSWD,
            why("snapper is not installed."),
        ),
        ("PL1", "", (true, true), not_system, why(&user)),
    ] {
        let env = snapper_env(&[]);
        put(&env.p("passwd"), passwd);
        let mut sys = snapper_sys(&env);
        sys.snapshot_available = btrfs;
        sys.snapper_installed = snapper;
        let answers: &[&str] = if btrfs {
            &["y"; 8]
        } else {
            &["n", "y", "y", "y"]
        };
        sys.term.borrow_mut().answers = answers.iter().map(|a| Some(a.to_string())).collect();
        let o = run_snapper(&env, &sys, &proposal(level, extra));
        assert!(o.result.is_ok(), "{level}: {:?}\n{}", o.result, o.out);
        assert!(calls(&sys).is_empty(), "{level}");
        let shown = sys.shown();
        assert!(shown.contains(&reason), "{reason}\n{shown}");
        assert!(!shown.contains("[SNAPPER]"));
    }
    // The method is not snapper (the setup's own diff backup offer is
    // only made where / is not btrfs; the plan reads the configuration).
    let mut c = cfg("[host]\nprotection_level = \"PL0\"\n");
    c.snapshot.backend = pezate_config::SnapshotBackend::DiffBackup;
    let env = snapper_env(&[]);
    let p = setup_snapper::plan(&c, true, true, &env.paths, &env.spaths);
    assert!(p.plan.is_none());
    assert_eq!(
        p.info,
        [format!(
            "{NOT_SET_UP_START}snapshot.backend is not snapper."
        )]
    );
    assert!(exec_user_ok(PASSWD));
    assert!(!exec_user_ok(&format!("{PASSWD}{PASSWD}")));
    assert!(!exec_user_ok("pezate-exec:x:99:99::/:/bin/sh\n"));
    assert!(!exec_user_ok("pezate-exec:x::0::/:/bin/sh\n"));
    assert!(!exec_user_ok(""));
}

/// The look at a program root runs checks every directory above it: `/`,
/// `/usr` and `/usr/bin` must be root's and not writable by group or
/// others, as well as the program itself.
#[test]
fn the_program_check_looks_at_every_directory_above() {
    use crate::from_setup::real::{dir_mode_ok, dirs_above, program_ok_with};
    let meta = |uid, mode| crate::fsio::DirMeta { uid, gid: 0, mode };
    let above = dirs_above("/usr/bin/snapper").unwrap();
    assert_eq!(above, ["/", "/usr", "/usr/bin"]);
    assert_eq!(dirs_above("/x").unwrap(), ["/"]);
    for bad in ["usr/bin/x", "/", "/usr/bin/", "/usr//bin/x", "/usr/../x"] {
        assert!(dirs_above(bad).is_none(), "{bad}");
    }
    let bad_dirs = [(1000, 0o755), (0, 0o775), (0, 0o757), (0, 0o1777)];
    assert!(dir_mode_ok(meta(0, 0o755)));
    for (uid, mode) in bad_dirs {
        assert!(!dir_mode_ok(meta(uid, mode)), "{uid} {mode:o}");
    }
    // `bad` is the directory given `m`; the others are root's 0755.
    let run = |bad: &str, m: (u32, u32), file: (u32, u32)| {
        let seen = RefCell::new(Vec::new());
        let ok = program_ok_with(
            "/usr/bin/snapper",
            &|d| {
                seen.borrow_mut().push(d.to_string());
                Some(if d == bad {
                    meta(m.0, m.1)
                } else {
                    meta(0, 0o755)
                })
            },
            &|d, n| ((d, n) == ("/usr/bin", "snapper")).then_some(file),
        );
        (ok, seen.into_inner())
    };
    let program = (0, 0o100_755);
    assert_eq!(run("", (0, 0), program), (true, above.clone()));
    for dir in &above {
        for m in bad_dirs {
            assert!(!run(dir, m, program).0, "{dir} {m:?}");
        }
    }
    // A directory that cannot be looked at, or a program that is not
    // root's or is writable by others, fails too.
    assert!(!program_ok_with("/usr/bin/snapper", &|_| None, &|_, _| {
        Some(program)
    }));
    assert!(!run("", (0, 0), (1000, 0o100_755)).0);
    assert!(!run("", (0, 0), (0, 0o100_775)).0);
}

/// Each kind of bad directory above a program is refused, at every level
/// from the program's own directory up to `/`, for every program the
/// setup runs as root: a group-writable one, an other-writable one, one
/// not owned by root, and a symbolic link (which the directory look
/// reports as nothing, [`crate::from_setup::real::dir_look`]).
#[test]
fn every_program_is_refused_for_each_bad_directory_above() {
    use crate::from_setup::real::{dirs_above, program_ok_with};
    use crate::fsio::DirMeta;
    let meta = |uid, mode| DirMeta { uid, gid: 0, mode };
    let programs = [
        SNAPPER_PROGRAM,
        crate::setup_restart::SYSTEMCTL,
        crate::approver::USERMOD,
        crate::approver::GPASSWD,
        crate::auto_policy::SSH_KEYGEN,
    ];
    // `None` stands for a symbolic link: the look refuses it.
    let bad: [(&str, Option<DirMeta>); 4] = [
        ("group-writable", Some(meta(0, 0o775))),
        ("other-writable", Some(meta(0, 0o757))),
        ("not root's", Some(meta(1000, 0o755))),
        ("a symbolic link", None),
    ];
    for program in programs {
        let (parent, name) = program.rsplit_once('/').unwrap();
        let above = dirs_above(program).unwrap();
        assert_eq!(above.first().map(String::as_str), Some("/"), "{program}");
        assert_eq!(above.last().map(String::as_str), Some(parent), "{program}");
        let check = |at: &str, look: Option<DirMeta>| {
            program_ok_with(
                program,
                &|d| if d == at { look } else { Some(meta(0, 0o755)) },
                &|d, n| ((d, n) == (parent, name)).then_some((0, 0o100_755)),
            )
        };
        assert!(check("", None), "{program}");
        for dir in &above {
            for (what, look) in bad {
                assert!(!check(dir, look), "{program}: {dir} {what}");
            }
        }
    }
}

/// The directory look follows no link: a directory reached through a
/// symbolic link, as the last component or one on the way, is not looked
/// at, while the same directory by its own path is.
#[test]
fn the_directory_look_refuses_a_symbolic_link() {
    use crate::from_setup::real::{dir_look, program_ok};
    let env = Env::new(None);
    let real = env.p("real");
    mkdir(&real, 0o755);
    let sub = real.join("bin");
    mkdir(&sub, 0o755);
    let link = env.p("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let s = |p: &Path| p.to_str().unwrap().to_string();
    let mine = dir_look(&s(&real)).expect("a plain directory is looked at");
    assert_eq!(mine.mode, 0o755);
    assert!(dir_look(&s(&sub)).is_some());
    assert!(dir_look(&s(&link)).is_none());
    assert!(dir_look(&s(&link.join("bin"))).is_none());
    // A file is not a directory either.
    let file = env.p("file");
    std::fs::write(&file, "").unwrap();
    assert!(dir_look(&s(&file)).is_none());
    // A program below the link is refused whoever runs the test.
    let prog = sub.join("snapper");
    std::fs::write(&prog, "").unwrap();
    chmod(&prog, 0o755);
    assert!(!program_ok(&s(&link.join("bin/snapper"))));
}

/// The real system runs every program through the one checked helper:
/// `pezate-config-apply`'s main names no other way to start one.
#[test]
fn every_program_root_runs_is_checked_first() {
    let main = include_str!("main.rs");
    assert!(!main.contains("run_fixed"));
    assert!(!main.contains("Command::new"));
    assert_eq!(main.matches("run_checked(").count(), 4);
    for program in [
        "approver::USERMOD",
        "approver::GPASSWD",
        "SNAPPER_PROGRAM",
        "setup_restart::SYSTEMCTL",
    ] {
        assert!(main.contains(program), "{program}");
    }
    // ssh-keygen runs as the person, not through `run_checked`: it is
    // looked at before the passphrase check and again before it signs.
    assert_eq!(
        main.matches("program_ok(auto_policy::SSH_KEYGEN)").count(),
        2
    );
}

/// The man page says what `ALLOW_USERS` lets the executor's user do, and
/// that `SYNC_ACL` is not touched.
#[test]
fn the_man_page_names_what_allow_users_allows() {
    let page = include_str!("../../../man/pezate-config-apply.8");
    let flat = page.replace("\\-", "-").replace('\n', " ");
    for part in [
        "create, delete, undochange and rollback snapshots",
        "SYNC_ACL",
        "snapper_failed",
        "TIMELINE_CREATE=no",
    ] {
        assert!(flat.contains(part), "{part}");
    }
}

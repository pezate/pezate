// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Unit steps on the production host: what is refused before systemd is
//! reached, and how an action's end becomes a code. The D-Bus calls
//! themselves need a VM.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use pezate_exec_host::systemd::SystemdError;
use pezate_exec_host::systemd_actions::{map_error_name, JobResult};
use pezate_plan_model::UnitAction;

use super::{check_unit_step, unit_step, UnitActions};

/// Records every call and answers with a fixed result.
struct Fake {
    calls: Vec<(UnitAction, String)>,
    answer: Result<(), SystemdError>,
}

impl Fake {
    fn ok() -> Fake {
        Fake {
            calls: Vec::new(),
            answer: Ok(()),
        }
    }
    fn failing(code: &'static str) -> Fake {
        Fake {
            calls: Vec::new(),
            answer: Err(SystemdError { code }),
        }
    }
}

impl UnitActions for Fake {
    fn act(&mut self, action: UnitAction, unit: &str) -> Result<(), SystemdError> {
        self.calls.push((action, unit.to_string()));
        self.answer
    }
}

const VERBS: [UnitAction; 3] = [UnitAction::Restart, UnitAction::Reload, UnitAction::Stop];

fn code(r: Result<(), pezate_exec::HostError>) -> &'static str {
    r.expect_err("refused").code
}

#[test]
fn an_allowed_unit_reaches_systemd_once() {
    for unit in ["nginx.service", "app@tty1.service", "cron.timer"] {
        for action in VERBS {
            let mut f = Fake::ok();
            unit_step(&mut f, action, unit).unwrap();
            assert_eq!(f.calls, vec![(action, unit.to_string())]);
        }
    }
}

#[test]
fn enable_and_disable_are_refused_before_any_call() {
    for action in [UnitAction::Enable, UnitAction::Disable] {
        for unit in ["nginx.service", "systemd-journald.service", "nginx"] {
            let mut f = Fake::ok();
            assert_eq!(
                code(unit_step(&mut f, action, unit)),
                "unit_action_not_in_level_a"
            );
            assert!(f.calls.is_empty());
        }
    }
}

#[test]
fn refused_units_are_refused_before_any_call() {
    let refused = [
        // The fixed list, by base name and any type.
        "systemd-journald.service",
        "systemd-journald.socket",
        "auditd.service",
        "polkit.service",
        "dbus.service",
        "dbus.socket",
        "dbus-broker.service",
        "messagebus.service",
        "systemd-logind.service",
        "snapperd.service",
        // The prefixes: systemd-*, pezate's own units, D-Bus aliases.
        "systemd-networkd.service",
        "systemd-udevd.service",
        "pezated-exec.service",
        "pezated-audit.service",
        "pezate-rollback@pp-abcd.service",
        "pezate-healthcheck@nginx.service",
        "pezate-healthcheck-net@web.service",
        "dbus-org.freedesktop.login1.service",
        // Never-start units, refused for every verb here.
        "debug-shell.service",
        "emergency.service",
        "rescue.service",
        "emergency.target",
        "rescue.target",
        "reboot.target",
        "poweroff.target",
        "multi-user.target",
    ];
    for unit in refused {
        for action in VERBS {
            let mut f = Fake::ok();
            assert_eq!(
                code(unit_step(&mut f, action, unit)),
                "unit_refused",
                "{unit} {action:?}"
            );
            assert!(f.calls.is_empty(), "{unit} reached systemd");
        }
    }
}

/// Every entry of the shared lists is refused here (the lists are read
/// through pezate-config; the never-start list is mirrored).
#[test]
fn the_shared_lists_are_all_refused() {
    for base in pezate_config::REFUSED_UNITS {
        for unit in [format!("{base}.service"), format!("{base}@x.socket")] {
            assert_eq!(
                code(check_unit_step(UnitAction::Stop, &unit)),
                "unit_refused",
                "{unit}"
            );
        }
    }
    for prefix in pezate_config::REFUSED_UNIT_PREFIXES {
        let unit = format!("{prefix}anything.service");
        assert_eq!(
            code(check_unit_step(UnitAction::Reload, &unit)),
            "unit_refused"
        );
    }
    for unit in pezate_unit_policy::NEVER_START_UNITS {
        assert_eq!(
            code(check_unit_step(UnitAction::Restart, unit)),
            "unit_refused"
        );
    }
}

#[test]
fn bad_names_are_refused_before_any_call() {
    for (unit, want) in [
        ("nginx", "bad_unit_name"),
        ("", "bad_unit_name"),
        ("../x.service", "bad_unit_name"),
        ("-x.service", "bad_unit_name"),
        ("a b.service", "bad_unit_name"),
        ("x.mount", "bad_unit_name"),
        ("getty@.service", "unit_template"),
    ] {
        for action in VERBS {
            let mut f = Fake::ok();
            assert_eq!(code(unit_step(&mut f, action, unit)), want, "{unit:?}");
            assert!(f.calls.is_empty());
        }
    }
}

#[test]
fn job_results_map_to_their_codes() {
    for (job, want) in [
        (JobResult::Canceled, "job_canceled"),
        (JobResult::Timeout, "job_timeout"),
        (JobResult::Failed, "job_failed"),
        (JobResult::Dependency, "job_dependency"),
        (JobResult::Skipped, "job_skipped"),
    ] {
        let e = job.into_result().unwrap_err();
        let mut f = Fake::failing(e.code);
        assert_eq!(
            code(unit_step(&mut f, UnitAction::Restart, "nginx.service")),
            want
        );
        assert_eq!(f.calls.len(), 1);
    }
    assert!(JobResult::Done.into_result().is_ok());
}

#[test]
fn bus_errors_map_to_fixed_codes() {
    for (name, want) in [
        ("org.freedesktop.systemd1.NoSuchUnit", "no_such_unit"),
        ("org.freedesktop.systemd1.UnitMasked", "unit_masked"),
        ("org.freedesktop.DBus.Error.AccessDenied", "access_denied"),
        (
            "org.freedesktop.DBus.Error.InteractiveAuthorizationRequired",
            "access_denied",
        ),
        ("org.freedesktop.DBus.Error.NoReply", "no_reply"),
        ("org.example.Anything", "systemd_call_failed"),
    ] {
        let mut f = Fake::failing(map_error_name(Some(name)));
        assert_eq!(
            code(unit_step(&mut f, UnitAction::Stop, "nginx.service")),
            want
        );
    }
    // The client's own codes pass through unchanged.
    for c in [
        "unit_alias",
        "unit_not_loaded",
        "deadline_exceeded",
        "owner_changed",
        "job_unit_mismatch",
    ] {
        let mut f = Fake::failing(c);
        assert_eq!(
            code(unit_step(&mut f, UnitAction::Reload, "nginx.service")),
            c
        );
    }
}

#[test]
fn uppercase_near_misses_of_the_list_are_refused() {
    for unit in [
        "DBUS.service",
        "Dbus.socket",
        "Systemd-Journald.service",
        "SNAPPERD.service",
        "Pezated-Exec.service",
        "Debug-Shell.service",
        "Reboot.target",
    ] {
        for action in VERBS {
            let mut f = Fake::ok();
            assert_eq!(
                code(unit_step(&mut f, action, unit)),
                "unit_refused",
                "{unit}"
            );
            assert!(f.calls.is_empty());
        }
    }
    // An uppercase type suffix is not a unit name at all.
    assert_eq!(
        code(check_unit_step(UnitAction::Stop, "reboot.TARGET")),
        "bad_unit_name"
    );
    // Other uppercase names are passed on as written (systemd's names are
    // case-sensitive).
    let mut f = Fake::ok();
    unit_step(&mut f, UnitAction::Restart, "MyApp.service").unwrap();
    assert_eq!(
        f.calls,
        vec![(UnitAction::Restart, "MyApp.service".to_string())]
    );
}

#[test]
fn the_template_decides_not_the_instance() {
    // An instance named after a refused unit is another unit.
    let mut f = Fake::ok();
    unit_step(&mut f, UnitAction::Stop, "app@dbus.service").unwrap();
    assert_eq!(f.calls.len(), 1);
    // An instance of a refused template is refused.
    for unit in ["dbus@app.service", "systemd-fsck@x.service"] {
        let mut f = Fake::ok();
        assert_eq!(
            code(unit_step(&mut f, UnitAction::Stop, unit)),
            "unit_refused"
        );
        assert!(f.calls.is_empty());
    }
}

mod connection {
    use std::cell::{Cell, RefCell};

    use pezate_exec_host::systemd::SystemdError;
    use pezate_plan_model::UnitAction;

    use super::super::{unit_step, UnitConn, Units};

    thread_local! {
        static CONNECTS: Cell<u32> = const { Cell::new(0) };
        static ANSWERS: RefCell<Vec<Result<(), SystemdError>>> = const { RefCell::new(Vec::new()) };
    }

    /// A connection that answers from [`ANSWERS`], in order.
    struct Conn;

    impl UnitConn for Conn {
        fn unit_action(&mut self, _: UnitAction, _: &str) -> Result<(), SystemdError> {
            ANSWERS.with(|a| a.borrow_mut().remove(0))
        }
    }

    fn connect() -> Result<Conn, SystemdError> {
        CONNECTS.with(|c| c.set(c.get() + 1));
        Ok(Conn)
    }

    fn refuse_connect() -> Result<Conn, SystemdError> {
        CONNECTS.with(|c| c.set(c.get() + 1));
        Err(SystemdError {
            code: "bus_unavailable",
        })
    }

    fn answers(a: Vec<Result<(), SystemdError>>) {
        ANSWERS.with(|x| *x.borrow_mut() = a);
        CONNECTS.with(|c| c.set(0));
    }

    fn connects() -> u32 {
        CONNECTS.with(Cell::get)
    }

    const FAILED: SystemdError = SystemdError {
        code: "deadline_exceeded",
    };

    #[test]
    fn kept_after_success_dropped_after_an_error() {
        answers(vec![Ok(()), Ok(()), Err(FAILED), Ok(())]);
        let mut u = Units::new(connect);
        assert!(!u.connected());
        let r = UnitAction::Restart;
        unit_step(&mut u, r, "nginx.service").unwrap();
        unit_step(&mut u, r, "nginx.service").unwrap();
        assert!(u.connected());
        assert_eq!(connects(), 1);
        let e = unit_step(&mut u, r, "nginx.service").unwrap_err();
        assert_eq!(e.code, "deadline_exceeded");
        assert!(!u.connected(), "the connection is dropped after an error");
        unit_step(&mut u, r, "nginx.service").unwrap();
        assert_eq!(connects(), 2, "the next step connects afresh");
    }

    #[test]
    fn a_refused_step_does_not_connect() {
        answers(Vec::new());
        let mut u = Units::new(connect);
        let e = unit_step(&mut u, UnitAction::Stop, "dbus.service").unwrap_err();
        assert_eq!(e.code, "unit_refused");
        assert_eq!(connects(), 0);
        assert!(!u.connected());
    }

    #[test]
    fn a_failed_connect_is_its_code_and_tried_again() {
        answers(Vec::new());
        let mut u = Units::new(refuse_connect);
        for n in 1..=2 {
            let e = unit_step(&mut u, UnitAction::Reload, "nginx.service").unwrap_err();
            assert_eq!(e.code, "bus_unavailable");
            assert_eq!(connects(), n);
        }
    }
}

#[test]
fn a_stop_of_a_protected_unit_never_reaches_systemd() {
    for entry in pezate_unit_policy::PROTECTED_STOP_UNITS {
        let unit = entry.replace(pezate_unit_policy::PROTECTED_TEMPLATE_MARK, "@x.");
        let mut f = Fake::ok();
        let c = code(unit_step(&mut f, UnitAction::Stop, &unit));
        // The refused units of the shared list are refused for any verb
        // first.
        assert!(
            c == pezate_exec::STOP_OF_PROTECTED_UNIT || c == "unit_refused",
            "{unit}: {c}"
        );
        assert!(f.calls.is_empty(), "{unit}");
    }
    for unit in [
        "ssh.service",
        "SSHD.socket",
        "getty@tty1.service",
        "ufw.service",
    ] {
        assert_eq!(
            code(check_unit_step(UnitAction::Stop, unit)),
            pezate_exec::STOP_OF_PROTECTED_UNIT,
            "{unit}"
        );
        for action in [UnitAction::Restart, UnitAction::Reload] {
            let mut f = Fake::ok();
            unit_step(&mut f, action, unit).unwrap();
            assert_eq!(f.calls, vec![(action, unit.to_string())]);
        }
    }
}

#[test]
fn unit_refused_follows_the_shared_policy() {
    // check_unit_step has no copy of the unit lists: a valid name is
    // refused exactly when pezate-unit-policy refuses its lowercase form.
    for unit in [
        "nginx.service",
        "dbus.service",
        "DBUS.service",
        "dbus.socket",
        "app@dbus.service",
        "dbus-org.freedesktop.login1.service",
        "systemd-resolved.service",
        "Systemd-Resolved.service",
        "pezated-exec.service",
        "pezate-healthcheck@web.service",
        "snapperd.service",
        "rescue.service",
        "Rescue.service",
        "rescue.target",
        "multi-user.target",
        "debug-shell.service",
        "emergency.service",
        "getty@tty1.service",
        "cron.timer",
        "cups.path",
        "x.service",
    ] {
        let lower = unit.to_ascii_lowercase();
        let shared = pezate_unit_policy::is_refused_unit(&lower)
            || pezate_unit_policy::is_never_start_unit(&lower);
        for action in [UnitAction::Restart, UnitAction::Reload] {
            let refused = matches!(
                check_unit_step(action, unit),
                Err(e) if e.code == "unit_refused"
            );
            assert_eq!(refused, shared, "{unit}");
        }
    }
}

/// dpkg's updates journal: a missing directory holds none; every entry
/// counts; a directory of another owner, one others may write, or a
/// link is refused with the fixed code, never counted as empty.
#[test]
fn the_updates_journal_counts_every_record_and_refuses_what_it_cannot_trust() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let d = std::env::temp_dir().join(format!("pezate-updates-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
    let me = std::fs::metadata(&d).unwrap().uid();
    let status = d.join("status");
    let count = |owner| super::dpkg_updates_pending(&status, owner).map_err(|e| e.code);
    assert_eq!(count(me), Ok(0));
    let up = d.join("updates");
    std::fs::create_dir(&up).unwrap();
    std::fs::set_permissions(&up, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(count(me), Ok(0));
    std::fs::write(up.join("0000"), b"").unwrap();
    std::fs::write(up.join("tmp.i"), b"").unwrap();
    assert_eq!(count(me), Ok(2));
    // Another owner.
    assert_eq!(
        count(me.wrapping_add(1)),
        Err(super::DPKG_UPDATES_UNREADABLE)
    );
    // Writable by others.
    std::fs::set_permissions(&up, std::fs::Permissions::from_mode(0o757)).unwrap();
    assert_eq!(count(me), Err(super::DPKG_UPDATES_UNREADABLE));
    std::fs::set_permissions(&up, std::fs::Permissions::from_mode(0o755)).unwrap();
    // A link in its place.
    std::fs::rename(&up, d.join("real")).unwrap();
    std::os::unix::fs::symlink(d.join("real"), &up).unwrap();
    assert_eq!(count(me), Err(super::DPKG_UPDATES_UNREADABLE));
    let _ = std::fs::remove_dir_all(&d);
}

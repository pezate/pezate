// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The executor reads its configuration once, at start.
//!
//! - V1: a `submit` that carries the sha256 of another configuration is
//!   refused with `config_stale`, before any allow-list check, so the
//!   reason says why; without the hash, as before.
//! - V2: the configuration is read again just before a run, and an item
//!   is allowed only if both the start's and the current one allow it.
//!   It never widens what is allowed; a failed read refuses the run.

use std::cell::RefCell;
use std::rc::Rc;

use super::*;

const OURS: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const THEIRS: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";

fn write_nginx() -> Step {
    Step::File(FileStep {
        path: "/etc/nginx/nginx.conf".into(),
        before_sha256: None,
        content: "x".into(),
    })
}

fn config_test(profile: &str) -> Step {
    Step::Check(CheckStep {
        kind: plan::CheckKind::ConfigTest,
        name: None,
        port: None,
        url: None,
        expect: None,
        profile: Some(profile.into()),
    })
}

#[test]
fn v1_refuses_a_plan_made_from_another_configuration() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.set_config_sha256(Some(OURS.into()));
    // A plan the executor's own configuration would refuse anyway
    // (path_not_allowed): the hash comes first and says why.
    x.cfg.file_allow = vec![];
    let bytes = procedure("pp-1", vec![write_nginx()]);
    assert_eq!(
        x.submit_from(&bytes, &[], Some(THEIRS)),
        Err(no("config_stale"))
    );
    assert_eq!(
        x.submit_from(&bytes, &[], Some(THEIRS)),
        Err(no(CONFIG_STALE))
    );
    // Nothing was stored.
    assert_eq!(x.state("pp-1"), None);
    // The same hash: the executor's own allow lists decide, as before.
    assert_eq!(
        x.submit_from(&bytes, &[], Some(OURS)),
        Err(no("path_not_allowed"))
    );
    // No hash (an older planner): as before.
    assert_eq!(
        x.submit_from(&bytes, &[], None),
        Err(no("path_not_allowed"))
    );
    assert_eq!(x.submit(&bytes), Err(no("path_not_allowed")));
    // A unit and a profile check: the same order.
    let unit = procedure(
        "pp-2",
        vec![Step::Unit(UnitStep {
            action: UnitAction::Restart,
            name: "postgresql.service".into(),
        })],
    );
    assert_eq!(
        x.submit_from(&unit, &[], Some(THEIRS)),
        Err(no(CONFIG_STALE))
    );
    assert_eq!(
        x.submit_from(&unit, &[], Some(OURS)),
        Err(no("unit_not_allowed"))
    );
    let check = procedure("pp-3", vec![config_test("apache")]);
    assert_eq!(
        x.submit_from(&check, &[], Some(THEIRS)),
        Err(no(CONFIG_STALE))
    );
    // An allowed plan with the same hash is accepted; the hash decides
    // nothing else.
    let ok = procedure("pp-4", vec![restart_nginx()]);
    assert!(x.submit_from(&ok, &[], Some(OURS)).is_ok());
    assert_eq!(x.state("pp-4"), Some(State::Pending));
    // An executor whose hash is not set does not compare.
    let mut y = exec(SecondSigner::Same, &[&k]);
    assert!(y.submit_from(&ok, &[], Some(THEIRS)).is_ok());
    // The shape checks and the host come first: a stale hash on a plan
    // for another host is still `wrong_host`.
    let mut other = plan::parse(&procedure("pp-5", vec![])).unwrap();
    other.host_id = "f".repeat(32);
    let other = plan::canonical(&other).unwrap();
    assert_eq!(
        x.submit_from(&other, &[], Some(THEIRS)),
        Err(no("wrong_host"))
    );
}

/// What the re-read gives, changeable by the test, and how often it ran.
#[derive(Clone)]
struct Disk {
    now: Rc<RefCell<Result<AllowLists, &'static str>>>,
    sha256: Rc<RefCell<String>>,
    reads: Rc<RefCell<usize>>,
}

impl Disk {
    fn new(lists: AllowLists) -> Disk {
        Disk {
            now: Rc::new(RefCell::new(Ok(lists))),
            sha256: Rc::new(RefCell::new(OURS.into())),
            reads: Rc::new(RefCell::new(0)),
        }
    }
    fn set(&self, r: Result<AllowLists, &'static str>) {
        *self.now.borrow_mut() = r;
    }
    fn install(&self, x: &mut Executor<Fake>) {
        let d = self.clone();
        x.set_config_reread(Box::new(move || {
            *d.reads.borrow_mut() += 1;
            d.now.borrow().clone().map(|allow| ConfigOnDisk {
                allow,
                config_sha256: d.sha256.borrow().clone(),
                protection_level: Declaration::Declared(ProtectionLevel::Pl1),
            })
        }));
    }
}

/// The lists `exec` starts with.
fn start_lists(x: &Executor<Fake>) -> AllowLists {
    AllowLists {
        file_allow: x.cfg.file_allow.clone(),
        unit_allow: x.cfg.unit_allow.clone(),
        package_allow: x.cfg.package_allow.clone(),
        packages_all_security: x.cfg.packages_all_security,
        healthcheck_allow: x.cfg.healthcheck_allow.clone(),
    }
}

/// Submit, approve and run once, with the re-read giving `now`.
fn run_with(steps: Vec<Step>, now: impl Fn(&mut AllowLists)) -> (Executor<Fake>, Outcome, Disk) {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.set_config_sha256(Some(OURS.into()));
    let mut lists = start_lists(&x);
    let disk = Disk::new(lists.clone());
    disk.install(&mut x);
    submit(&mut x, &procedure("pp-1", steps)).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    now(&mut lists);
    disk.set(Ok(lists));
    let out = x.run_next().unwrap();
    (x, out, disk)
}

#[test]
fn v2_narrowing_on_disk_stops_the_run_without_a_restart() {
    // Unchanged: runs, and the file was read once just before.
    let (x, out, disk) = run_with(vec![restart_nginx()], |_| {});
    assert_eq!(out.state, State::Verifying, "{:?}", out.reason);
    assert_eq!(*disk.reads.borrow(), 1);
    assert_eq!(x.host.log[0], "snapshot");
    // A unit removed on disk.
    let (x, out, _) = run_with(vec![restart_nginx()], |l| {
        l.unit_allow.retain(|u| u != "nginx.service")
    });
    assert_eq!(
        (out.state, out.reason),
        (State::Invalid, Some("unit_not_allowed"))
    );
    assert!(x.host.log.is_empty(), "nothing ran");
    // A package removed on disk (the procedure upgrades openssl).
    let (x, out, _) = run_with(vec![restart_nginx()], |l| {
        l.package_allow.retain(|p| p != "openssl")
    });
    assert_eq!(
        (out.state, out.reason),
        (State::Invalid, Some(PACKAGE_NOT_ALLOWED))
    );
    assert!(x.host.log.is_empty(), "nothing ran");
    // A file path removed on disk (/etc/nginx and /etc both allowed it).
    let (x, out, _) = run_with(vec![write_nginx()], |l| {
        l.file_allow = vec!["/srv".into()];
    });
    assert_eq!(
        (out.state, out.reason),
        (State::Invalid, Some("path_not_allowed"))
    );
    assert!(x.host.log.is_empty(), "nothing ran");
    // Whole components on disk too: /etc/nginxx does not allow /etc/nginx.
    let (_, out, _) = run_with(vec![write_nginx()], |l| {
        l.file_allow = vec!["/etc/nginxx".into(), "/etc/ngin".into()];
    });
    assert_eq!(out.reason, Some("path_not_allowed"));
    // A health-check profile removed on disk.
    let (x, out, _) = run_with(vec![config_test("nginx")], |l| l.healthcheck_allow.clear());
    assert_eq!(
        (out.state, out.reason),
        (State::Invalid, Some("healthcheck_profile_not_allowed"))
    );
    assert!(x.host.log.is_empty(), "nothing ran");
    // Another profile and other checks are not affected by the profile
    // list.
    let (_, out, _) = run_with(vec![unit_active()], |l| l.healthcheck_allow.clear());
    assert_eq!(out.state, State::Verifying, "{:?}", out.reason);
}

#[test]
fn v2_never_widens_what_the_start_allowed() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.set_config_sha256(Some(OURS.into()));
    let lists = start_lists(&x);
    let disk = Disk::new(lists.clone());
    disk.install(&mut x);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    // The start's configuration is narrowed (as tests can do) while the
    // file on disk allows more: the narrower start wins.
    x.cfg.unit_allow.clear();
    let mut wide = lists;
    wide.unit_allow.push("postgresql.service".into());
    disk.set(Ok(wide));
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::Invalid, Some("unit_not_allowed"))
    );
    // A unit only the file allows is still refused at V1: the file is
    // never read to widen.
    let mut y = exec(SecondSigner::Same, &[&k]);
    let mut wide = start_lists(&y);
    wide.unit_allow.push("postgresql.service".into());
    Disk::new(wide).install(&mut y);
    let pg = Step::Unit(UnitStep {
        action: UnitAction::Restart,
        name: "postgresql.service".into(),
    });
    assert_eq!(
        submit(&mut y, &procedure("pp-2", vec![pg])),
        Err(no("unit_not_allowed"))
    );
    // Nor at V2 for a file path only the file allows.
    let mut z = exec(SecondSigner::Same, &[&k]);
    z.cfg.file_allow = vec!["/etc/nginx".into()];
    let mut wide = start_lists(&z);
    wide.file_allow.push("/opt".into());
    let disk = Disk::new(wide);
    disk.install(&mut z);
    let opt = Step::File(FileStep {
        path: "/opt/x".into(),
        before_sha256: None,
        content: "x".into(),
    });
    assert_eq!(
        submit(&mut z, &procedure("pp-3", vec![opt])),
        Err(no("path_not_allowed"))
    );
}

#[test]
fn v2_refuses_when_the_configuration_cannot_be_read_again() {
    for code in ["not_found", "config_not_world_readable", "bad_toml"] {
        let k = Key::new(1);
        let mut x = exec(SecondSigner::Same, &[&k]);
        let disk = Disk::new(start_lists(&x));
        disk.install(&mut x);
        submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
        approve1(&mut x, "pp-1", &k).unwrap();
        disk.set(Err(code));
        let out = x.run_next().unwrap();
        assert_eq!(
            (out.state, out.reason),
            (State::Invalid, Some("config_unreadable_at_run")),
            "{code}"
        );
        assert_eq!(out.reason, Some(CONFIG_UNREADABLE_AT_RUN));
        assert!(x.host.log.is_empty(), "{code}: nothing ran");
        assert_eq!(*disk.reads.borrow(), 1);
    }
    // Without a re-read installed (no daemon), V2 uses the start's lists.
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    let out = x.run_next().unwrap();
    assert_eq!(out.state, State::Verifying, "{:?}", out.reason);
}

/// The file on disk must be the one loaded at start, compared
/// by its sha256 just before step 0, whatever line changed.
#[test]
fn v2_refuses_a_configuration_changed_on_disk_since_start() {
    let run = |disk_sha: &str, narrow: bool| {
        let k = Key::new(1);
        let mut x = exec(SecondSigner::Same, &[&k]);
        x.set_config_sha256(Some(OURS.into()));
        let mut lists = start_lists(&x);
        let disk = Disk::new(lists.clone());
        disk.install(&mut x);
        submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
        approve1(&mut x, "pp-1", &k).unwrap();
        *disk.sha256.borrow_mut() = disk_sha.to_string();
        if narrow {
            lists.unit_allow.clear();
            disk.set(Ok(lists));
        }
        let out = x.run_next().unwrap();
        (x, out, disk)
    };
    // The same bytes: runs (the snapshot is the first thing done).
    let (x, out, disk) = run(OURS, false);
    assert_eq!(out.state, State::Verifying, "{:?}", out.reason);
    assert_eq!(x.host.log[0], "snapshot");
    assert_eq!(*disk.reads.borrow(), 1);
    // Another file with the same allow lists (an unrelated line, or
    // `[snapshot] backend` written while running): refused before the
    // snapshot, nothing changed.
    let (x, out, disk) = run(THEIRS, false);
    assert_eq!(
        (out.state, out.reason),
        (State::Invalid, Some(EXECUTOR_CONFIG_STALE))
    );
    assert_eq!(out.reason, Some("executor_config_stale"));
    assert!(x.host.log.is_empty(), "no snapshot, nothing ran");
    assert_eq!(x.state("pp-1"), Some(State::Invalid));
    assert_eq!(*disk.reads.borrow(), 1, "one read");
    // The hash is compared before the allow lists: a narrowed file that
    // is also another file says it is stale.
    let (x, out, _) = run(THEIRS, true);
    assert_eq!(out.reason, Some(EXECUTOR_CONFIG_STALE));
    assert!(x.host.log.is_empty());
    // A file that cannot be read stays config_unreadable_at_run.
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.set_config_sha256(Some(OURS.into()));
    let disk = Disk::new(start_lists(&x));
    disk.install(&mut x);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    disk.set(Err("bad_toml"));
    let out = x.run_next().unwrap();
    assert_eq!(out.reason, Some(CONFIG_UNREADABLE_AT_RUN));
    assert!(x.host.log.is_empty());
}

/// The start's sha256 is required before step 0: an executor that never
/// had it set (no hash from start) refuses as stale and applies nothing,
/// as a different hash does; the same hash still runs.
#[test]
fn v2_without_the_start_hash_refuses_as_stale() {
    let run = |loaded: Option<&str>| {
        let k = Key::new(1);
        let mut x = exec(SecondSigner::Same, &[&k]);
        x.set_config_sha256(loaded.map(str::to_string));
        let disk = Disk::new(start_lists(&x));
        disk.install(&mut x);
        submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
        approve1(&mut x, "pp-1", &k).unwrap();
        let out = x.run_next().unwrap();
        (x, out, disk)
    };
    // No hash from start: refused before the snapshot, nothing changed.
    let (x, out, disk) = run(None);
    assert_eq!(
        (out.state, out.reason),
        (State::Invalid, Some(EXECUTOR_CONFIG_STALE))
    );
    assert!(x.host.log.is_empty(), "no snapshot, nothing ran");
    assert_eq!(x.state("pp-1"), Some(State::Invalid));
    assert_eq!(*disk.reads.borrow(), 1, "one read");
    // The same hash as on disk: runs.
    let (x, out, _) = run(Some(OURS));
    assert_eq!(out.state, State::Verifying, "{:?}", out.reason);
    assert_eq!(x.host.log[0], "snapshot");
    // Another hash: refused as before.
    let (x, out, _) = run(Some(THEIRS));
    assert_eq!(
        (out.state, out.reason),
        (State::Invalid, Some(EXECUTOR_CONFIG_STALE))
    );
    assert!(x.host.log.is_empty());
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! A package upgraded (or downgraded, or removed) by something other than
//! pezate before the procedure runs: `show`, `show_second` and both
//! approvals compare the installed version the procedure recorded with the
//! one the host reports, refuse with `installed_version_changed` and move
//! the procedure to `invalid`, saving both versions for the audit log. A
//! target that is missing while the installed version is unchanged still
//! refuses with the host's own code and changes nothing. After approval,
//! V2 refuses as before.

use super::*;

const RECORDED: &str = "3.0.13-0ubuntu3.1";
const TARGET: &str = "3.0.13-0ubuntu3.2";
const LOCAL: &str = "3.0.13-0ubuntu3.1+local1";

/// The fake host, except that while `no_target` is set resolving finds no
/// candidate (`target_not_available`, as PackageKit does when the target
/// is already installed or gone from the repositories).
struct Missing {
    fake: Fake,
    no_target: bool,
    /// When set, reading the package state fails with this code.
    packages_error: Option<&'static str>,
    /// What the host says of which upgrades have no candidate
    /// ([`Host::targets_not_available`]).
    not_offered: Vec<usize>,
}

type X = Executor<Missing>;

/// An executor over [`Missing`], with the settings of [`exec`].
fn executor(k: &Key) -> X {
    let cfg = exec(SecondSigner::Same, &[k]).cfg;
    Executor::new(
        cfg,
        Missing {
            fake: Fake::new(),
            no_target: false,
            packages_error: None,
            not_offered: Vec::new(),
        },
    )
    .unwrap()
}

/// Submit pp-1 (with `extra` steps, `marks` marked) and give the
/// auditor's answer.
fn submitted(k: &Key, extra: Vec<Step>, marks: &[usize]) -> X {
    let mut x = executor(k);
    let bytes = procedure("pp-1", extra);
    x.submit(&bytes).unwrap();
    x.audit_result("pp-1", &plan::hash_bytes(&bytes), &reviewed(marks))
        .unwrap();
    x
}

/// pp-1 with a marked step, through stage 1: `awaiting_second`.
fn awaiting_second(k: &Key) -> X {
    let mut x = submitted(k, vec![restart_nginx()], &[2]);
    let shown = x.show("pp-1").unwrap();
    let sig = k.sign(shown.record.as_bytes());
    let st = x
        .approve("pp-1", &shown.plan_hash, shown.txn_hash.as_deref(), &sig)
        .unwrap();
    assert_eq!(st, State::AwaitingSecond);
    x
}

/// The installed openssl, as if changed by hand.
fn set_installed(x: &mut X, version: Option<&str>) {
    x.host.fake.installed.retain(|(n, _)| n != "openssl");
    if let Some(v) = version {
        x.host.fake.installed.push(("openssl".into(), v.into()));
    }
}

/// pp-1 as saved last.
fn saved(x: &X) -> serde_json::Value {
    let v: serde_json::Value = serde_json::from_slice(&x.host.fake.saved).unwrap();
    v["plans"][0].clone()
}

/// The procedure is `invalid` for `installed_version_changed`, with both
/// versions saved, and nothing on the host changed.
fn assert_invalidated(x: &X, current: Option<&str>) {
    assert_eq!(x.state("pp-1"), Some(State::Invalid));
    let p = saved(x);
    assert_eq!(p["state"], "invalid");
    assert_eq!(p["reason"], INSTALLED_VERSION_CHANGED);
    assert_eq!(
        p["installed_changed"],
        serde_json::json!({"name": "openssl", "recorded": RECORDED, "current": current})
    );
    assert!(x.host.fake.log.is_empty(), "{:?}", x.host.fake.log);
}

#[test]
fn upgraded_to_the_target_before_show() {
    let k = Key::new(1);
    let mut x = submitted(&k, vec![], &[]);
    // By hand: the host then finds no candidate (the target is
    // installed), so only the package state tells what happened.
    x.host.no_target = true;
    set_installed(&mut x, Some(TARGET));
    assert_eq!(
        x.show("pp-1").map(|_| ()),
        Err(no(INSTALLED_VERSION_CHANGED))
    );
    assert_invalidated(&x, Some(TARGET));
    // Nothing more can be shown, approved or run.
    assert_eq!(x.show("pp-1").map(|_| ()), Err(no("not_pending")));
    assert!(x.run_next().is_none());
}

#[test]
fn changed_with_the_target_still_available_before_show() {
    let k = Key::new(1);
    // Another version: the resolution's own `from` tells.
    let mut x = submitted(&k, vec![], &[]);
    set_installed(&mut x, Some(LOCAL));
    assert_eq!(
        x.show("pp-1").map(|_| ()),
        Err(no(INSTALLED_VERSION_CHANGED))
    );
    assert_invalidated(&x, Some(LOCAL));
    // Removed: there is no current version.
    let mut x = submitted(&k, vec![], &[]);
    set_installed(&mut x, None);
    assert_eq!(
        x.show("pp-1").map(|_| ()),
        Err(no(INSTALLED_VERSION_CHANGED))
    );
    assert_invalidated(&x, None);
}

#[test]
fn upgraded_between_show_and_approve() {
    let k = Key::new(1);
    let mut x = submitted(&k, vec![], &[]);
    let shown = x.show("pp-1").unwrap();
    let sig = k.sign(shown.record.as_bytes());
    x.host.no_target = true;
    set_installed(&mut x, Some(TARGET));
    assert_eq!(
        x.approve("pp-1", &shown.plan_hash, shown.txn_hash.as_deref(), &sig),
        Err(no(INSTALLED_VERSION_CHANGED))
    );
    assert_invalidated(&x, Some(TARGET));
    assert!(saved(&x)["stage1"].is_null(), "no approval is kept");
}

#[test]
fn upgraded_between_stage_1_and_stage_2() {
    let k = Key::new(1);
    // At show_second, upgraded to the target by hand.
    let mut x = awaiting_second(&k);
    x.host.no_target = true;
    set_installed(&mut x, Some(TARGET));
    assert_eq!(
        x.show_second("pp-1").map(|_| ()),
        Err(no(INSTALLED_VERSION_CHANGED))
    );
    assert_invalidated(&x, Some(TARGET));
    // At approve_dangerous, with a good stage-2 signature over the record
    // shown before the change.
    let mut x = awaiting_second(&k);
    let second = x.show_second("pp-1").unwrap();
    let sig = k.sign(second.stage2.as_bytes());
    x.host.no_target = true;
    set_installed(&mut x, Some(TARGET));
    assert_eq!(
        x.approve_dangerous("pp-1", &second.plan_hash, &sig),
        Err(no(INSTALLED_VERSION_CHANGED))
    );
    assert_invalidated(&x, Some(TARGET));
    assert!(
        saved(&x)["stage2"].is_null(),
        "no stage-2 signature is kept"
    );
    assert!(x.run_next().is_none());
}

#[test]
fn a_missing_target_with_the_version_unchanged_keeps_its_code() {
    let k = Key::new(1);
    let mut x = submitted(&k, vec![], &[]);
    let before = x.host.fake.saved.clone();
    x.host.no_target = true;
    assert_eq!(x.show("pp-1").map(|_| ()), Err(no("target_not_available")));
    assert_eq!(x.state("pp-1"), Some(State::Pending));
    // Nothing saved: no state change, nothing for the audit log.
    assert_eq!(x.host.fake.saved, before);
    // The same at stage 2 and at its approval.
    let mut x = awaiting_second(&k);
    let second = x.show_second("pp-1").unwrap();
    let sig = k.sign(second.stage2.as_bytes());
    let before = x.host.fake.saved.clone();
    x.host.no_target = true;
    assert_eq!(
        x.show_second("pp-1").map(|_| ()),
        Err(no("target_not_available"))
    );
    assert_eq!(
        x.approve_dangerous("pp-1", &second.plan_hash, &sig),
        Err(no("target_not_available"))
    );
    assert_eq!(x.state("pp-1"), Some(State::AwaitingSecond));
    assert_eq!(x.host.fake.saved, before);
    assert!(saved(&x).get("installed_changed").is_none());
    // With the target back, the plan goes on.
    x.host.no_target = false;
    assert_eq!(
        x.approve_dangerous("pp-1", &second.plan_hash, &sig),
        Ok(State::Approved)
    );
}

/// An upgrade step of `name` from [`RECORDED`] to [`TARGET`].
fn upgrade_of(name: &str) -> Step {
    Step::Package(PackageStep {
        action: PackageAction::Upgrade,
        name: name.into(),
        from: RECORDED.into(),
        to: Some(TARGET.into()),
        cves: vec![],
    })
}

/// pp-1 with openssl (step 1) and `names` (steps 2 and on), all
/// installed and allowed, audited.
fn submitted_with(k: &Key, names: &[&str]) -> X {
    let mut x = executor(k);
    for n in names {
        x.cfg.package_allow.push((*n).to_string());
        x.host
            .fake
            .installed
            .push(((*n).to_string(), RECORDED.into()));
    }
    let bytes = procedure("pp-1", names.iter().map(|n| upgrade_of(n)).collect());
    x.submit(&bytes).unwrap();
    x.audit_result("pp-1", &plan::hash_bytes(&bytes), &reviewed(&[]))
        .unwrap();
    x
}

fn entry(step: u32, name: &str) -> pezate_ipc::NotOfferedPackage {
    pezate_ipc::NotOfferedPackage {
        step,
        name: name.into(),
        version: TARGET.into(),
    }
}

/// A refusal with `target_not_available` names the package steps the
/// host has no candidate for: every one, in the procedure's order, with
/// the step's own name and target.
#[test]
fn a_missing_target_names_its_package_steps() {
    let k = Key::new(1);
    // Two of three: the host gives them out of order and one twice.
    let mut x = submitted_with(&k, &["libfoo", "libbar"]);
    x.host.no_target = true;
    x.host.not_offered = vec![2, 0, 2];
    assert_eq!(x.show("pp-1").map(|_| ()), Err(no("target_not_available")));
    assert_eq!(
        x.take_not_offered("pp-1"),
        Some(pezate_ipc::NotOffered {
            packages: vec![entry(1, "openssl"), entry(3, "libbar")],
            more: 0,
        })
    );
    // Taken once.
    assert_eq!(x.take_not_offered("pp-1"), None);
    assert_eq!(x.state("pp-1"), Some(State::Pending));
    // Asked for another procedure: nothing, and what was held is dropped.
    assert_eq!(x.show("pp-1").map(|_| ()), Err(no("target_not_available")));
    assert_eq!(x.take_not_offered("pp-2"), None);
    assert_eq!(x.take_not_offered("pp-1"), None);
    // An index outside the upgrades names nothing; with none left, no
    // list at all. The code is the same.
    x.host.not_offered = vec![3, usize::MAX];
    assert_eq!(x.show("pp-1").map(|_| ()), Err(no("target_not_available")));
    assert_eq!(x.take_not_offered("pp-1"), None);
    // A host that cannot tell which: the code alone, as before.
    x.host.not_offered = vec![];
    assert_eq!(x.show("pp-1").map(|_| ()), Err(no("target_not_available")));
    assert_eq!(x.take_not_offered("pp-1"), None);
    // A show that succeeds holds nothing, also right after a refusal
    // nobody took.
    x.host.not_offered = vec![0];
    assert_eq!(x.show("pp-1").map(|_| ()), Err(no("target_not_available")));
    x.host.no_target = false;
    x.show("pp-1").unwrap();
    assert_eq!(x.take_not_offered("pp-1"), None);
}

/// Seven of seven: the first five and the count of the others.
#[test]
fn many_missing_targets_are_named_up_to_the_limit() {
    let k = Key::new(1);
    let names = ["pkg-a", "pkg-b", "pkg-c", "pkg-d", "pkg-e", "pkg-f"];
    let mut x = submitted_with(&k, &names);
    x.host.no_target = true;
    x.host.not_offered = (0..7).collect();
    assert_eq!(x.show("pp-1").map(|_| ()), Err(no("target_not_available")));
    let n = x.take_not_offered("pp-1").unwrap();
    assert_eq!(
        n.packages,
        vec![
            entry(1, "openssl"),
            entry(2, "pkg-a"),
            entry(3, "pkg-b"),
            entry(4, "pkg-c"),
            entry(5, "pkg-d"),
        ]
    );
    assert_eq!(n.packages.len(), pezate_ipc::MAX_NOT_OFFERED);
    assert_eq!(n.more, 2);
}

/// The same at the second stage and at the approvals, and a changed
/// installed version (another refusal) names nothing.
#[test]
fn a_missing_target_is_named_at_every_resolving_request() {
    let k = Key::new(1);
    let named = Some(pezate_ipc::NotOffered {
        packages: vec![entry(1, "openssl")],
        more: 0,
    });
    let mut x = awaiting_second(&k);
    let second = x.show_second("pp-1").unwrap();
    let sig = k.sign(second.stage2.as_bytes());
    x.host.no_target = true;
    x.host.not_offered = vec![0];
    assert_eq!(
        x.show_second("pp-1").map(|_| ()),
        Err(no("target_not_available"))
    );
    assert_eq!(x.take_not_offered("pp-1"), named);
    assert_eq!(
        x.approve_dangerous("pp-1", &second.plan_hash, &sig),
        Err(no("target_not_available"))
    );
    assert_eq!(x.take_not_offered("pp-1"), named);
    // First-stage approval.
    let mut x = submitted(&k, vec![], &[]);
    let shown = x.show("pp-1").unwrap();
    let sig = k.sign(shown.record.as_bytes());
    x.host.no_target = true;
    x.host.not_offered = vec![0];
    assert_eq!(
        x.approve("pp-1", &shown.plan_hash, shown.txn_hash.as_deref(), &sig),
        Err(no("target_not_available"))
    );
    assert_eq!(x.take_not_offered("pp-1"), named);
    // The installed version changed: that refusal, and no names.
    set_installed(&mut x, Some(TARGET));
    assert_eq!(
        x.show("pp-1").map(|_| ()),
        Err(no(INSTALLED_VERSION_CHANGED))
    );
    assert_eq!(x.take_not_offered("pp-1"), None);
}

#[test]
fn nothing_read_is_no_difference() {
    let k = Key::new(1);
    // The resolution and the package state both fail: the host's code,
    // and nothing changes, even with the version changed underneath.
    for changed in [false, true] {
        let mut x = submitted(&k, vec![], &[]);
        let before = x.host.fake.saved.clone();
        x.host.no_target = true;
        x.host.packages_error = Some("package_db_unreadable");
        if changed {
            set_installed(&mut x, Some(TARGET));
        }
        assert_eq!(x.show("pp-1").map(|_| ()), Err(no("target_not_available")));
        assert_eq!(x.state("pp-1"), Some(State::Pending));
        assert_eq!(x.host.fake.saved, before);
    }
    // Installed for several architectures: no one version to compare,
    // so not invalid either.
    let mut x = submitted(&k, vec![], &[]);
    let before = x.host.fake.saved.clone();
    x.host.no_target = true;
    set_installed(&mut x, Some(TARGET));
    x.host.fake.ambiguous = vec!["openssl".into()];
    assert_eq!(x.show("pp-1").map(|_| ()), Err(no("target_not_available")));
    assert_eq!(x.state("pp-1"), Some(State::Pending));
    assert_eq!(x.host.fake.saved, before);
}

#[test]
fn an_unsigned_or_forged_approval_still_meets_the_executors_own_reading() {
    let k = Key::new(1);
    let other = Key::new(2);
    // Signed by a key not configured, or not signed at all.
    for forge in [true, false] {
        let sig = |shown: &Shown| {
            if forge {
                other.sign(shown.record.as_bytes())
            } else {
                Vec::new()
            }
        };
        // The version changed: the executor read it itself, so the plan
        // becomes invalid whatever the signature.
        let mut x = submitted(&k, vec![], &[]);
        let shown = x.show("pp-1").unwrap();
        set_installed(&mut x, Some(LOCAL));
        assert_eq!(
            x.approve(
                "pp-1",
                &shown.plan_hash,
                shown.txn_hash.as_deref(),
                &sig(&shown)
            ),
            Err(no(INSTALLED_VERSION_CHANGED))
        );
        assert_invalidated(&x, Some(LOCAL));
        // The same version: the signature is refused and nothing changes.
        let mut x = submitted(&k, vec![], &[]);
        let shown = x.show("pp-1").unwrap();
        let before = x.host.fake.saved.clone();
        let r = x.approve(
            "pp-1",
            &shown.plan_hash,
            shown.txn_hash.as_deref(),
            &sig(&shown),
        );
        assert!(r.is_err(), "{r:?}");
        assert_ne!(r, Err(no(INSTALLED_VERSION_CHANGED)));
        assert_eq!(x.state("pp-1"), Some(State::Pending));
        assert_eq!(x.host.fake.saved, before);
    }
}

#[test]
fn after_approval_v2_refuses_as_before() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    assert_eq!(approve1(&mut x, "pp-1", &k).unwrap(), State::Approved);
    x.host.installed[0].1 = TARGET.into();
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::Invalid, Some(INSTALLED_VERSION_CHANGED))
    );
    // V2 keeps only its reason, as before.
    assert!(saved_plan(&x, "pp-1").get("installed_changed").is_none());
    assert!(x.host.log.is_empty(), "{:?}", x.host.log);
}

#[test]
fn an_unchanged_version_shows_and_approves_as_before() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    assert_eq!(approve1(&mut x, "pp-1", &k).unwrap(), State::Approved);
    assert!(saved_plan(&x, "pp-1").get("installed_changed").is_none());
    assert_eq!(run_done(&mut x).state, State::Done);
}

impl Host for Missing {
    fn now(&self) -> String {
        self.fake.now()
    }
    fn random_id(&mut self) -> Result<String, HostError> {
        self.fake.random_id()
    }
    fn packages(&self) -> Result<Packages, HostError> {
        if let Some(code) = self.packages_error {
            return Err(HostError { code });
        }
        self.fake.packages()
    }
    fn resolve(&self, upgrades: &[(String, String)]) -> Result<Resolution, HostError> {
        if self.no_target {
            return Err(HostError {
                code: "target_not_available",
            });
        }
        self.fake.resolve(upgrades)
    }
    fn resolve_checked(
        &self,
        upgrades: &[(String, String)],
        pkgs: &Packages,
    ) -> Result<Resolution, HostError> {
        if self.no_target {
            return self.resolve(upgrades);
        }
        self.fake.resolve_checked(upgrades, pkgs)
    }
    fn targets_not_available(&self) -> Vec<usize> {
        self.not_offered.clone()
    }
    fn snapshot(&mut self) -> Result<String, HostError> {
        self.fake.snapshot()
    }
    fn snapshot_access(&mut self) -> Result<(), HostError> {
        self.fake.snapshot_access()
    }
    fn apply(&mut self, res: &Resolution) -> Result<(), HostError> {
        self.fake.apply(res)
    }
    fn package_manager_busy(&mut self) -> Result<bool, HostError> {
        self.fake.package_manager_busy()
    }
    fn dpkg_interrupted(&self) -> Result<u32, HostError> {
        self.fake.dpkg_interrupted()
    }
    fn apply_unsettled(&mut self) -> bool {
        self.fake.apply_unsettled()
    }
    fn package_manager_waited(&mut self, wait: &PackageManagerWait) {
        self.fake.package_manager_waited(wait)
    }
    fn hold(&mut self, name: &str, hold: bool) -> Result<(), HostError> {
        self.fake.hold(name, hold)
    }
    fn unit(&mut self, action: UnitAction, name: &str) -> Result<(), HostError> {
        self.fake.unit(action, name)
    }
    fn file_info(&self, path: &str) -> Result<FileInfo, HostError> {
        self.fake.file_info(path)
    }
    fn file_writable(&self, path: &str) -> Result<bool, HostError> {
        self.fake.file_writable(path)
    }
    fn file_selinux_labelled(&self, path: &str) -> Result<bool, HostError> {
        self.fake.file_selinux_labelled(path)
    }
    fn root_subvolume(&self) -> Result<RootSubvolume, HostError> {
        self.fake.root_subvolume()
    }
    fn btrfs_present(&self) -> bool {
        self.fake.btrfs_present()
    }
    fn boot_config(&self) -> Result<(), BootFinding> {
        self.fake.boot_config()
    }
    fn package_boot_class(
        &self,
        name: &str,
        arch: Option<&str>,
    ) -> Result<Option<&'static str>, HostError> {
        self.fake.package_boot_class(name, arch)
    }
    fn running_kernel(&self) -> Result<RunningKernel, HostError> {
        self.fake.running_kernel()
    }
    fn write_file(
        &mut self,
        path: &str,
        before: Option<&str>,
        content: &str,
    ) -> Result<(), HostError> {
        self.fake.write_file(path, before, content)
    }
    fn check(&mut self, check: &CheckStep) -> Result<(), HostError> {
        self.fake.check(check)
    }
    fn package_units(&self, name: &str, arch: Option<&str>) -> Result<Vec<String>, HostError> {
        self.fake.package_units(name, arch)
    }
    fn unit_status(&mut self, name: &str) -> Result<UnitStatus, HostError> {
        self.fake.unit_status(name)
    }
    fn ephemeral_port_range(&self) -> (u16, u16) {
        self.fake.ephemeral_port_range()
    }
    fn sleep(&mut self, secs: u64) {
        self.fake.sleep(secs)
    }
    fn listening_ports(&mut self) -> Result<Vec<u16>, HostError> {
        self.fake.listening_ports()
    }
    fn failed_units(&mut self) -> Result<u32, HostError> {
        self.fake.failed_units()
    }
    fn failed_unit_names(&mut self, max: usize) -> Result<Option<FailedUnitList>, HostError> {
        self.fake.failed_unit_names(max)
    }
    fn healthcheck_definitions(&mut self, profiles: &[String]) -> Definitions {
        self.fake.healthcheck_definitions(profiles)
    }
    fn rollback(&mut self, snapshot: &str) -> Result<Rollback, HostError> {
        self.fake.rollback(snapshot)
    }
    fn check_snapshot(&mut self, plan_id: &str, snapshot: &str) -> Result<(), HostError> {
        self.fake.check_snapshot(plan_id, snapshot)
    }
    fn same_subvolume_as_root(&self, path: &str) -> Placement {
        self.fake.same_subvolume_as_root(path)
    }
    fn boot_id(&self) -> Result<String, HostError> {
        self.fake.boot_id()
    }
    fn snapshot_position(&mut self) -> Result<SnapshotPosition, HostError> {
        self.fake.snapshot_position()
    }
    fn rollback_target(&mut self) -> Option<String> {
        self.fake.rollback_target()
    }
    fn rollback_target_id(&mut self) -> Option<u64> {
        self.fake.rollback_target_id()
    }
    fn persist(&mut self, state: &[u8]) -> Result<(), HostError> {
        self.fake.persist(state)
    }
    fn store_scripts(&mut self, plan_id: &str, bytes: &[u8]) -> Result<(), HostError> {
        self.fake.store_scripts(plan_id, bytes)
    }
    fn load_scripts(&self, plan_id: &str) -> Result<Option<Vec<u8>>, HostError> {
        self.fake.load_scripts(plan_id)
    }
    fn active_service_timestamps(
        &mut self,
        max: usize,
    ) -> Result<Option<Vec<(String, u64)>>, HostError> {
        self.fake.active_service_timestamps(max)
    }
}

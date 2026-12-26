// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Stage 2 (hand-offs): V1 refuses at its fences first, then collects
//! every reason a rollback could not undo the procedure; a hand-off is
//! stored apart from the procedures to apply, refused by every path that
//! approves or rolls back, handed out as stored, and never run.

use super::*;

fn conf(path: &str) -> Step {
    Step::File(FileStep {
        path: path.into(),
        before_sha256: None,
        content: "x".into(),
    })
}

fn kernel() -> Step {
    Step::Package(PackageStep {
        action: PackageAction::Upgrade,
        name: "linux-image-6.8.0-49-generic".into(),
        from: "1".into(),
        to: Some("2".into()),
        cves: vec![],
    })
}

/// An executor with one hand-off, `pp-1`: a file outside the snapshot.
fn with_hand_off(k: &Key) -> Executor<Fake> {
    let mut x = exec(SecondSigner::Same, &[k]);
    x.host.outside = vec!["/srv/".into()];
    handed_off(&mut x, &procedure("pp-1", vec![conf("/srv/app.conf")]));
    x
}

#[test]
fn every_reason_is_collected_not_only_the_first() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.outside = vec!["/srv/".into()];
    x.host.btrfs_missing = true;
    x.host
        .installed
        .push(("linux-image-6.8.0-49-generic".into(), "1".into()));
    let bytes = procedure(
        "pp-1",
        vec![conf("/srv/a.conf"), kernel(), conf("/srv/b.conf")],
    );
    let got = x.submit_from(&bytes, &[], None).unwrap();
    assert_eq!(got.stage, Some(ho::Stage::HandOff));
    assert_eq!(
        got.reasons,
        [ho::OUTSIDE_RESTORE_SCOPE, ho::RESTORE_POINT_UNAVAILABLE]
    );
    let h = &x.hand_offs[0];
    assert_eq!(
        h.causes,
        [
            "outside_snapshot",
            BTRFS_NOT_FOUND,
            boot::BOOT_OUTSIDE_SNAPSHOT
        ]
    );
    assert_eq!(
        h.outside_scope,
        ["/srv/a.conf", "/srv/b.conf", boot::KERNEL]
    );
    // A package step always names an installed version (the form
    // refuses an empty `from`), so V1 finds no new package itself.
    assert!(h.new_packages.is_empty());
    // The hash is the executor's own, of the bytes received.
    assert_eq!(h.plan_hash, plan::hash_bytes(&bytes));
    assert_eq!(h.plan.as_bytes(), bytes.as_slice());
    assert_eq!(h.state, HandOffState::Stored);
    assert_eq!(x.state("pp-1"), None);
    // Nothing ran on the machine.
    assert!(x.host.log.is_empty(), "{:?}", x.host.log);
}

#[test]
fn a_procedure_that_can_be_rolled_back_still_waits_for_approval() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    let got = x
        .submit_from(&procedure("pp-1", vec![restart_nginx()]), &[], None)
        .unwrap();
    // Answered as an older executor did, so an older planner reads it.
    assert_eq!(got, pezate_ipc::Submitted::default());
    assert_eq!(x.state("pp-1"), Some(State::Pending));
    assert!(x.hand_offs.is_empty());
}

#[test]
fn the_fences_refuse_before_anything_is_measured() {
    const UNWRITABLE: &str = "/etc/nginx/app.conf";
    let k = Key::new(1);
    let stop_ssh = Step::Unit(UnitStep {
        action: UnitAction::Stop,
        name: "ssh.service".into(),
    });
    let cases: Vec<(Vec<Step>, &str)> = vec![
        // Outside the snapshot and not allowed: refused, not handed off.
        (vec![conf("/opt/app.conf")], "path_not_allowed"),
        (vec![conf("/etc/shadow")], "refused_path"),
        // A protected unit's stop together with a boot part.
        (vec![kernel(), stop_ssh], STOP_OF_PROTECTED_UNIT),
        (
            vec![
                kernel(),
                Step::Unit(UnitStep {
                    action: UnitAction::Restart,
                    name: "other.service".into(),
                }),
            ],
            "unit_not_allowed",
        ),
        (
            vec![
                conf("/srv/a.conf"),
                Step::Sysctl(plan::SysctlStep {
                    key: "kernel.kptr_restrict".into(),
                    value: "2".into(),
                    cves: vec!["CVE-2024-0001".into()],
                }),
            ],
            FIXED_OP_NOT_YET_EXECUTABLE,
        ),
        (
            vec![
                kernel(),
                Step::Package(PackageStep {
                    action: PackageAction::Hold,
                    name: "openssl".into(),
                    from: "3.0.13-0ubuntu3.1".into(),
                    to: None,
                    cves: vec![],
                }),
            ],
            HOLD_NOT_SUPPORTED,
        ),
        // A target inside the snapshot that the executor itself cannot
        // write is a hand-off now; a fence after it still refuses (the
        // loop goes on past it).
        (
            vec![conf(UNWRITABLE), kernel(), stop_ssh_again()],
            STOP_OF_PROTECTED_UNIT,
        ),
    ];
    for (steps, code) in cases {
        let mut x = exec(SecondSigner::Same, &[&k]);
        x.host.outside = vec!["/srv/".into(), "/opt/".into()];
        x.host.unwritable = vec![UNWRITABLE.into()];
        x.host.btrfs_missing = true;
        x.host
            .installed
            .push(("linux-image-6.8.0-49-generic".into(), "1".into()));
        let got = x.submit(&procedure("pp-1", steps));
        assert_eq!(got.map_err(|r| r.code), Err(code));
        assert!(x.hand_offs.is_empty(), "{code}");
        assert!(x.host.saved.is_empty(), "{code}: nothing saved");
    }
}

fn stop_ssh_again() -> Step {
    Step::Unit(UnitStep {
        action: UnitAction::Stop,
        name: "ssh.service".into(),
    })
}

#[test]
fn a_target_the_executor_cannot_write_is_handed_off_beside_other_reasons() {
    const UNWRITABLE: &str = "/etc/nginx/app.conf";
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.outside = vec!["/srv/".into()];
    x.host.unwritable = vec![UNWRITABLE.into()];
    x.host.btrfs_missing = true;
    x.host
        .installed
        .push(("linux-image-6.8.0-49-generic".into(), "1".into()));
    let bytes = procedure(
        "pp-1",
        vec![conf("/srv/a.conf"), kernel(), conf(UNWRITABLE)],
    );
    let got = x.submit_from(&bytes, &[], None).unwrap();
    assert_eq!(got.stage, Some(ho::Stage::HandOff));
    assert_eq!(
        got.reasons,
        [
            ho::OUTSIDE_RESTORE_SCOPE,
            ho::EXECUTOR_CANNOT_WRITE,
            ho::RESTORE_POINT_UNAVAILABLE
        ]
    );
    let h = &x.hand_offs[0];
    assert_eq!(
        h.causes,
        [
            "outside_snapshot",
            FILE_STEP_NEEDS_HELPER,
            BTRFS_NOT_FOUND,
            boot::BOOT_OUTSIDE_SNAPSHOT
        ]
    );
    // Only the places outside the restore scope are listed there.
    assert_eq!(h.outside_scope, ["/srv/a.conf", boot::KERNEL]);
    assert_eq!(x.state("pp-1"), None);
    assert!(x.host.log.is_empty(), "{:?}", x.host.log);
}

#[test]
fn script_steps_are_still_refused_at_v1() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    let b = pezate_ipc::ScriptBundle {
        step: 2,
        canon: "#!/bin/bash\n".into(),
        human: "h\n".into(),
        data: vec![],
    };
    let step = Step::LevelB(plan::ScriptStep {
        canon_version: "level-b-canon/1".into(),
        canon_sha256: plan::hash_bytes(b.canon.as_bytes()),
        canon_bytes: b.canon.len() as u64,
        human_sha256: plan::hash_bytes(b.human.as_bytes()),
        human_bytes: b.human.len() as u64,
        data: vec![],
    });
    let bytes = procedure("pp-1", vec![step]);
    let got = x.submit_with_scripts(&bytes, std::slice::from_ref(&b));
    // Either refused by the form or by V1: never stored.
    assert!(got.is_err());
    assert!(x.hand_offs.is_empty());
    assert_eq!(x.state("pp-1"), None);
}

#[test]
fn approvals_and_rollbacks_are_refused_before_signatures_and_holds() {
    let k = Key::new(1);
    let mut x = with_hand_off(&k);
    let (_answer, calls) = rules_check(&mut x, NOT_APPLIED);
    let before = calls.get();
    let bad = b"not a signature".to_vec();
    let h = x.hand_offs[0].plan_hash.clone();
    let code = |r: Refused| r.code;
    assert_eq!(
        x.approve("pp-1", &h, None, &bad).map_err(code),
        Err(ho::HAND_OFF_NOT_APPROVABLE)
    );
    assert_eq!(
        x.approve_dangerous("pp-1", &h, &bad).map_err(code),
        Err(ho::HAND_OFF_NOT_APPROVABLE)
    );
    assert_eq!(
        x.show("pp-1").map(|_| ()).map_err(code),
        Err(ho::HAND_OFF_NOT_APPROVABLE)
    );
    assert_eq!(
        x.show_second("pp-1").map(|_| ()).map_err(code),
        Err(ho::HAND_OFF_NOT_APPROVABLE)
    );
    assert_eq!(
        x.show_rollback("pp-1").map(|_| ()).map_err(code),
        Err(ho::HAND_OFF_NOT_APPROVABLE)
    );
    assert_eq!(
        x.rollback_manual("pp-1", false, &bad)
            .map(|_| ())
            .map_err(code),
        Err(ho::HAND_OFF_NOT_APPROVABLE)
    );
    assert_eq!(
        x.rollback_manual("pp-1", true, &bad)
            .map(|_| ())
            .map_err(code),
        Err(ho::HAND_OFF_NOT_APPROVABLE)
    );
    // The polkit rules check (a hold) was never asked: refused first.
    assert_eq!(calls.get(), before);
    assert_eq!(x.hand_offs[0].state, HandOffState::Stored);
}

#[test]
fn the_run_never_finds_a_hand_off() {
    let k = Key::new(1);
    let mut x = with_hand_off(&k);
    assert!(x.run_next().is_none());
    assert!(x.host.log.is_empty(), "{:?}", x.host.log);
}

#[test]
fn a_hand_off_in_the_run_path_is_invalid_and_changes_nothing() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    // A fault that lets the same id into both lists.
    x.hand_offs.push(HandOff {
        plan_id: "pp-1".into(),
        plan_hash: x.plans[0].plan_hash.clone(),
        plan: String::from_utf8(procedure("pp-1", vec![])).unwrap(),
        state: HandOffState::Stored,
        reasons: vec![ho::OUTSIDE_RESTORE_SCOPE.into()],
        causes: vec!["outside_snapshot".into()],
        details: vec![],
        outside_scope: vec![],
        new_packages: vec![],
        config_sha256: None,
        stored_at: x.host.now.clone(),
        expires_at: "2026-11-22T03:00:00Z".into(),
        fetched: 0,
        last_fetched_at: None,
    });
    let out = x.run_next().unwrap();
    assert_eq!(out.state, State::Invalid);
    assert_eq!(out.reason, Some(ho::HAND_OFF_NOT_APPLICABLE));
    assert!(
        !x.host.log.iter().any(|l| l == "snapshot"),
        "{:?}",
        x.host.log
    );
}

#[test]
fn hand_off_gives_the_stored_bytes_and_counts() {
    let k = Key::new(1);
    let mut x = with_hand_off(&k);
    let stored = x.hand_offs[0].clone();
    let got = x.hand_off("pp-1").unwrap();
    assert_eq!(got.plan, stored.plan);
    assert_eq!(got.plan_hash, plan::hash_bytes(stored.plan.as_bytes()));
    assert_eq!(got.format, "deb");
    assert_eq!(got.reasons, [ho::OUTSIDE_RESTORE_SCOPE]);
    assert_eq!(got.causes, ["outside_snapshot"]);
    assert_eq!(got.outside_scope, ["/srv/app.conf"]);
    assert!(got.scripts.is_empty());
    assert_eq!(x.hand_offs[0].fetched, 1);
    // Saved with the count.
    let saved: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    assert_eq!(saved["hand_offs"][0]["fetched"], 1);
    x.hand_off("pp-1").unwrap();
    assert_eq!(x.hand_offs[0].fetched, 2);
    // Not for a procedure to apply, nor an unknown id.
    submit(&mut x, &procedure("pp-2", vec![])).unwrap();
    assert_eq!(x.hand_off("pp-2").unwrap_err(), no(ho::NOT_HAND_OFF));
    assert_eq!(x.hand_off("pp-9").unwrap_err(), no(ho::NOT_HAND_OFF));
}

#[test]
fn an_expired_or_rejected_hand_off_is_not_handed_out() {
    let k = Key::new(1);
    let mut x = with_hand_off(&k);
    x.host.now = "2026-11-22T03:00:00Z".into();
    assert_eq!(x.hand_off("pp-1").unwrap_err(), no("expired"));
    assert_eq!(x.hand_off_state("pp-1"), Some(HandOffState::Expired));
    let saved: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    assert_eq!(saved["hand_offs"][0]["state"], "expired");
    assert_eq!(x.reject("pp-1").unwrap_err(), no("cannot_reject"));

    let mut x = with_hand_off(&k);
    x.reject("pp-1").unwrap();
    assert_eq!(x.hand_off_state("pp-1"), Some(HandOffState::Rejected));
    assert_eq!(x.hand_off("pp-1").unwrap_err(), no(ho::NOT_HAND_OFF));
    assert_eq!(x.state("pp-1"), None, "never a state of the plans");
}

#[test]
fn too_many_hand_offs_refuse_the_new_one() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.outside = vec!["/srv/".into()];
    for i in 0..ho::MAX_HAND_OFF {
        handed_off(&mut x, &procedure(&format!("pp-{i}"), vec![conf("/srv/a")]));
    }
    assert_eq!(
        x.submit(&procedure("pp-x", vec![conf("/srv/a")])),
        Err(no(ho::TOO_MANY_HAND_OFF))
    );
    // A rejected one leaves room; procedures to apply are not counted.
    x.reject("pp-0").unwrap();
    handed_off(&mut x, &procedure("pp-x", vec![conf("/srv/a")]));
    submit(&mut x, &procedure("pp-y", vec![])).unwrap();
    // The same id is never taken twice, in either list.
    assert_eq!(
        x.submit(&procedure("pp-x", vec![])),
        Err(no("duplicate_plan_id"))
    );
    assert_eq!(
        x.submit(&procedure("pp-y", vec![conf("/srv/a")])),
        Err(no("duplicate_plan_id"))
    );
}

#[test]
fn a_value_that_could_leave_its_line_is_refused() {
    let k = Key::new(1);
    for path in ["/srv/a b.conf", "/srv/a'b", "/srv/$(id)"] {
        let mut x = exec(SecondSigner::Same, &[&k]);
        x.host.outside = vec!["/srv/".into()];
        let bytes = procedure("pp-1", vec![conf(path)]);
        // Some of these the procedure format already refuses.
        let got = x.submit(&bytes);
        assert!(got.is_err(), "{path:?}");
        assert!(x.hand_offs.is_empty(), "{path:?}");
        if plan::validate(
            &plan::parse(&bytes).unwrap(),
            &plan::Context {
                format: pezate_pkgver::Format::Deb,
            },
        )
        .is_ok()
        {
            assert_eq!(got, Err(no(ho::HAND_OFF_HEADER_VALUE_REFUSED)), "{path:?}");
        }
    }
}

#[test]
fn a_hand_off_survives_a_restart_and_stays_apart() {
    let k = Key::new(1);
    let x = with_hand_off(&k);
    let y = Executor::restore(x.cfg.clone(), Fake::new(), &x.host.saved).unwrap();
    assert_eq!(y.hand_offs, x.hand_offs);
    assert_eq!(y.state("pp-1"), None);
    assert_eq!(y.hand_off_state("pp-1"), Some(HandOffState::Stored));
}

fn restored(v: &serde_json::Value, cfg: &Config) -> Result<(), Refused> {
    Executor::restore(cfg.clone(), Fake::new(), &serde_json::to_vec(v).unwrap()).map(|_| ())
}

#[test]
fn a_state_that_breaks_the_stages_is_refused() {
    let k = Key::new(1);
    let mut x = with_hand_off(&k);
    submit(&mut x, &procedure("pp-2", vec![])).unwrap();
    let good: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    restored(&good, &x.cfg).unwrap();

    // The same id in both lists.
    let mut v = good.clone();
    v["plans"][0]["proc"]["plan_id"] = "pp-1".into();
    assert_eq!(restored(&v, &x.cfg), Err(no("bad_state")));
    // A hand-off without a reason, or with one outside the list.
    for reasons in [serde_json::json!([]), serde_json::json!(["apply"])] {
        let mut v = good.clone();
        v["hand_offs"][0]["reasons"] = reasons;
        assert_eq!(restored(&v, &x.cfg), Err(no("bad_state")));
    }
    // Bytes that are not the hash saved.
    let mut v = good.clone();
    v["hand_offs"][0]["plan_hash"] = plan::hash_bytes(b"other").into();
    assert_eq!(restored(&v, &x.cfg), Err(no("bad_state")));
    // A state field on a hand-off is unknown, so is a stage on a plan.
    let mut v = good.clone();
    v["hand_offs"][0]["state"] = "pending".into();
    assert_eq!(restored(&v, &x.cfg), Err(no("bad_state")));
    for (stage, reasons) in [
        (
            serde_json::json!("hand_off"),
            serde_json::json!(["restore_disabled_by_admin"]),
        ),
        (
            serde_json::json!("apply"),
            serde_json::json!(["restore_disabled_by_admin"]),
        ),
        (
            serde_json::json!("apply_irreversible"),
            serde_json::json!([]),
        ),
        (
            serde_json::json!("apply_irreversible"),
            serde_json::json!(["outside_restore_scope"]),
        ),
        (
            serde_json::json!("apply-irreversible"),
            serde_json::json!(["restore_disabled_by_admin"]),
        ),
        (
            serde_json::Value::Null,
            serde_json::json!(["restore_disabled_by_admin"]),
        ),
    ] {
        let mut v = good.clone();
        v["plans"][0]["stage"] = stage.clone();
        v["plans"][0]["stage_reasons"] = reasons.clone();
        assert_eq!(
            restored(&v, &x.cfg),
            Err(no("bad_state")),
            "{stage} {reasons}"
        );
    }
    // No list at all: not this version's state.
    let mut v = good.clone();
    v.as_object_mut().unwrap().remove("hand_offs");
    assert_eq!(restored(&v, &x.cfg), Err(no("bad_state")));
    // An older version is not read here (the daemon upgrades it).
    let mut v = good.clone();
    v["v"] = 1.into();
    assert_eq!(restored(&v, &x.cfg), Err(no("bad_state_version")));
}

#[test]
fn a_script_step_among_the_procedures_to_apply_is_refused() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    let mut v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    let b = pezate_ipc::ScriptBundle {
        step: 2,
        canon: "#!/bin/bash\n".into(),
        human: "h\n".into(),
        data: vec![],
    };
    let step = Step::LevelB(plan::ScriptStep {
        canon_version: "level-b-canon/1".into(),
        canon_sha256: plan::hash_bytes(b.canon.as_bytes()),
        canon_bytes: b.canon.len() as u64,
        human_sha256: plan::hash_bytes(b.human.as_bytes()),
        human_bytes: b.human.len() as u64,
        data: vec![],
    });
    let bytes = procedure("pp-1", vec![step]);
    v["plans"][0]["proc"] = serde_json::to_value(plan::parse(&bytes).unwrap()).unwrap();
    assert_eq!(restored(&v, &x.cfg), Err(no("bad_state")));
}

#[test]
fn a_version_1_state_reads_with_no_hand_off() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    let mut v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    v.as_object_mut().unwrap().remove("hand_offs");
    v["v"] = 1.into();
    let old = serde_json::to_vec(&v).unwrap();
    let up = upgrade_hand_offs(&old).unwrap();
    let y = Executor::restore(x.cfg.clone(), Fake::new(), &up).unwrap();
    assert!(y.hand_offs.is_empty());
    assert_eq!(y.state("pp-1"), Some(State::Pending));
    let up: serde_json::Value = serde_json::from_slice(&up).unwrap();
    assert_eq!(up["v"], STATE_VERSION);
    assert_eq!(up["plans"], v["plans"], "the procedures are untouched");
    // The current version unchanged; only version 1 is upgraded, and only
    // without the list.
    assert_eq!(upgrade_hand_offs(&x.host.saved).unwrap(), x.host.saved);
    let mut z = v.clone();
    z["v"] = 0.into();
    assert_eq!(
        upgrade_hand_offs(&serde_json::to_vec(&z).unwrap()).unwrap_err(),
        no("bad_state_version")
    );
    let mut w = v.clone();
    w["hand_offs"] = serde_json::json!([]);
    assert_eq!(
        upgrade_hand_offs(&serde_json::to_vec(&w).unwrap()).unwrap_err(),
        no("bad_state")
    );
}

#[test]
fn a_none_host_hands_off_on_the_plan_shape_only() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.cfg.restore_backend = RestoreBackend::None;
    x.host.btrfs_missing = true;
    x.host.access_error = Some(SNAPSHOT_NO_PERMISSIONS);
    x.host
        .installed
        .push(("linux-image-6.8.0-49-generic".into(), "1".into()));
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    assert_eq!(x.state("pp-1"), Some(State::Pending));
    assert_eq!(
        handed_off(&mut x, &procedure("pp-2", vec![kernel()])),
        [boot::BOOT_OUTSIDE_SNAPSHOT]
    );
}

#[test]
fn a_host_rolled_back_before_says_so_in_the_causes() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.boot_finding = Some(BootFinding {
        code: boot::ROLLBACK_INEFFECTIVE_SUBVOL_PINNED,
        detail: boot::NEXT_UPDATE_PINS,
    });
    assert_eq!(
        handed_off(&mut x, &procedure("pp-1", vec![])),
        [
            boot::ROLLBACK_INEFFECTIVE_SUBVOL_PINNED,
            boot::NEXT_UPDATE_PINS
        ]
    );
}

fn detail(cause: &str, detail: &str) -> pezate_ipc::CauseDetail {
    pezate_ipc::CauseDetail {
        cause: cause.into(),
        detail: detail.into(),
    }
}

#[test]
fn a_boot_finding_keeps_its_fixed_detail_beside_its_cause() {
    let k = Key::new(1);
    for f in [
        BootFinding {
            code: boot::ROLLBACK_BOOT_CONFIG_UNKNOWN,
            detail: boot::SWAPFILE_IN_ROOT,
        },
        BootFinding {
            code: boot::ROLLBACK_BOOT_CONFIG_UNKNOWN,
            detail: "force_partuuid",
        },
        BootFinding {
            code: boot::ROLLBACK_BOOT_CONFIG_UNKNOWN,
            detail: "grub_d_unknown",
        },
        BootFinding {
            code: boot::ROLLBACK_INEFFECTIVE_SUBVOL_PINNED,
            detail: "cmdline",
        },
    ] {
        let mut x = exec(SecondSigner::Same, &[&k]);
        x.host.boot_finding = Some(f);
        assert_eq!(handed_off(&mut x, &procedure("pp-1", vec![])), [f.code]);
        let want = vec![detail(f.code, f.detail)];
        assert_eq!(x.hand_offs[0].details, want);
        // Handed out with it, and saved: it survives a restart.
        assert_eq!(x.hand_off("pp-1").unwrap().details, want);
        let y = Executor::restore(x.cfg.clone(), Fake::new(), &x.host.saved).unwrap();
        assert_eq!(y.hand_offs[0].details, want);
    }
}

#[test]
fn a_detail_outside_the_closed_list_is_never_stored() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    // A detail no check of gate 1 gives (a fault of the host): the
    // finding is kept, its detail is not.
    x.host.boot_finding = Some(BootFinding {
        code: boot::ROLLBACK_BOOT_CONFIG_UNKNOWN,
        detail: "/swapfile",
    });
    assert_eq!(
        handed_off(&mut x, &procedure("pp-1", vec![])),
        [boot::ROLLBACK_BOOT_CONFIG_UNKNOWN]
    );
    assert!(x.hand_offs[0].details.is_empty());
    // A hand-off without details is saved as before: no field at all.
    let v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    assert!(v["hand_offs"][0].get("details").is_none());
}

#[test]
fn restore_refuses_a_detail_outside_the_closed_list() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.boot_finding = Some(BootFinding {
        code: boot::ROLLBACK_BOOT_CONFIG_UNKNOWN,
        detail: boot::SWAPFILE_IN_ROOT,
    });
    handed_off(&mut x, &procedure("pp-1", vec![]));
    let good: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    restored(&good, &x.cfg).unwrap();
    for bad in [
        // Outside text, not a code.
        serde_json::json!([{"cause": "rollback_boot_config_unknown", "detail": "/swapfile"}]),
        // A code, but not of that cause's list.
        serde_json::json!([{"cause": "rollback_boot_config_unknown", "detail": "cmdline"}]),
        // A cause with no detail list.
        serde_json::json!([{"cause": "outside_snapshot", "detail": "swapfile_in_root"}]),
        // A detail of a cause the hand-off does not have.
        serde_json::json!([{"cause": "rollback_ineffective_subvol_pinned", "detail": "cmdline"}]),
        // The same pair twice.
        serde_json::json!([
            {"cause": "rollback_boot_config_unknown", "detail": "swapfile_in_root"},
            {"cause": "rollback_boot_config_unknown", "detail": "swapfile_in_root"}
        ]),
        // A field unknown.
        serde_json::json!([{"cause": "rollback_boot_config_unknown", "detail": "swapfile_in_root", "path": "/swapfile"}]),
    ] {
        let mut v = good.clone();
        v["hand_offs"][0]["details"] = bad.clone();
        assert_eq!(restored(&v, &x.cfg), Err(no("bad_state")), "{bad}");
    }
}

#[test]
fn every_detail_of_gate_1_may_be_kept_and_nothing_else() {
    for d in boot::PINNED_DETAILS {
        assert!(boot::hand_off_detail_ok(
            boot::ROLLBACK_INEFFECTIVE_SUBVOL_PINNED,
            d
        ));
    }
    for d in boot::UNKNOWN_DETAILS.iter().chain(boot::SWAP_DETAILS) {
        assert!(boot::hand_off_detail_ok(
            boot::ROLLBACK_BOOT_CONFIG_UNKNOWN,
            d
        ));
        assert!(pezate_ipc::hand_off::is_header_value(d));
    }
    assert!(!boot::hand_off_detail_ok(
        boot::ROLLBACK_INEFFECTIVE_SUBVOL_PINNED,
        "bios"
    ));
    assert!(!boot::hand_off_detail_ok(
        boot::BOOT_OUTSIDE_SNAPSHOT,
        boot::FILES_UNKNOWN
    ));
    assert!(!boot::hand_off_detail_ok(BTRFS_NOT_FOUND, "x"));
}

#[test]
fn expired_and_rejected_hand_offs_are_removed_before_a_new_one() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.outside = vec!["/srv/".into()];
    for id in ["pp-1", "pp-2", "pp-3"] {
        handed_off(&mut x, &procedure(id, vec![conf("/srv/a")]));
    }
    x.reject("pp-1").unwrap();
    let now = x.host.now.clone();
    x.host.now = "2026-11-22T03:00:00Z".into();
    assert_eq!(x.hand_off("pp-2").unwrap_err(), no("expired"));
    x.host.now = now;
    // Until a new one comes, both stay, with their states.
    let saved: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    assert_eq!(saved["hand_offs"].as_array().unwrap().len(), 3);
    handed_off(&mut x, &procedure("pp-4", vec![conf("/srv/a")]));
    let saved: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    let ids: Vec<&str> = saved["hand_offs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h["plan_id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["pp-3", "pp-4"]);
    assert_eq!(x.hand_off_state("pp-1"), None);
    assert_eq!(x.hand_off_state("pp-2"), None);
}

#[test]
fn the_list_never_holds_more_than_its_cap_in_any_state() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.outside = vec!["/srv/".into()];
    for round in 0..3 {
        for i in 0..ho::MAX_HAND_OFF {
            let id = format!("pp-{round}-{i}");
            handed_off(&mut x, &procedure(&id, vec![conf("/srv/a")]));
            x.reject(&id).unwrap();
        }
        let saved: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
        assert!(saved["hand_offs"].as_array().unwrap().len() <= ho::MAX_HAND_OFF);
    }
    // A saved state with more than the cap is not one the executor wrote.
    let mut v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    let one = v["hand_offs"][0].clone();
    let many: Vec<serde_json::Value> = (0..=ho::MAX_HAND_OFF)
        .map(|i| {
            let mut h = one.clone();
            let id = format!("pp-many-{i}");
            let bytes = procedure(&id, vec![conf("/srv/a")]);
            h["plan_id"] = id.into();
            h["plan_hash"] = pezate_plan_model::hash_bytes(&bytes).into();
            h["plan"] = String::from_utf8(bytes).unwrap().into();
            h
        })
        .collect();
    v["hand_offs"] = many.clone().into();
    assert_eq!(restored(&v, &x.cfg), Err(no("bad_state")));
    v["hand_offs"] = many[..ho::MAX_HAND_OFF].to_vec().into();
    restored(&v, &x.cfg).unwrap();
}

#[test]
fn a_hand_off_that_would_make_the_state_too_large_is_refused_first() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.outside = vec!["/srv/".into()];
    handed_off(&mut x, &procedure("pp-1", vec![conf("/srv/a")]));
    let before = x.host.saved.clone();
    let escaped = serde_json::to_string(std::str::from_utf8(&before).unwrap())
        .unwrap()
        .len();
    // Room for what is saved, not for one more.
    x.hand_off_room = escaped + 16;
    assert_eq!(
        x.submit(&procedure("pp-2", vec![conf("/srv/a")])),
        Err(no(ho::HAND_OFF_STATE_TOO_LARGE))
    );
    assert_eq!(x.host.saved, before, "the saved state stays as it was");
    assert_eq!(x.hand_off_state("pp-2"), None);
    assert_eq!(x.hand_off_state("pp-1"), Some(HandOffState::Stored));
    // No other save is measured: a procedure to apply is still accepted,
    // and the state grows past the room.
    submit(&mut x, &procedure("pp-3", vec![])).unwrap();
    assert!(x.host.saved.len() > before.len());
    // The real room is a quarter of the largest state file read back
    // (64 MiB in pezate-exec-host, checked in pezated-exec).
    assert_eq!(crate::MAX_STATE_FOR_HAND_OFF, 16 * 1024 * 1024);
}

/// A hand-off made a minute ago by the executor's clock, valid for a day,
/// so that a test can move the clock past an older one and still submit.
fn fresh_hand_off(x: &Executor<Fake>, id: &str) -> Vec<u8> {
    let now = pezate_ipc::utc::parse(&x.host.now).unwrap();
    let mut p = plan::parse(&procedure(id, vec![conf("/srv/a")])).unwrap();
    p.created_at = pezate_ipc::utc::format(now - 60);
    p.expires_at = pezate_ipc::utc::format(now + DAY_SECS);
    plan::canonical(&p).unwrap()
}

/// As if `ids` had stored scripts (V1 refuses script steps today).
fn with_scripts(x: &mut Executor<Fake>, ids: &[&str]) {
    for id in ids {
        x.host.stored_scripts.push(((*id).into(), b"[]".to_vec()));
    }
}

fn scripts_left(x: &Executor<Fake>) -> Vec<String> {
    x.host
        .stored_scripts
        .iter()
        .map(|(id, _)| id.clone())
        .collect()
}

/// An expired hand-off leaves when a new one is stored, and its stored
/// scripts once the state without it is saved: not before, so a save
/// that fails removes nothing and keeps it.
#[test]
fn an_expired_hand_off_loses_its_scripts_after_the_save() {
    let k = Key::new(1);
    let mut x = with_hand_off(&k);
    with_scripts(&mut x, &["pp-1", "pp-other"]);
    x.host.now = "2026-11-22T03:00:00Z".into();
    let bytes = fresh_hand_off(&x, "pp-2");
    // The save fails: nothing removed, the expired one still there.
    x.host.crash_after_persists = Some(0);
    assert_eq!(x.submit(&bytes), Err(no("persist_failed")));
    assert!(x.host.removed_scripts.is_empty());
    assert!(x.hand_off_state("pp-1").is_some());
    x.host.crash_after_persists = None;
    x.persist().unwrap();
    assert!(
        x.host.removed_scripts.is_empty(),
        "taken back with the save"
    );
    // Saved: removed once.
    handed_off(&mut x, &bytes);
    assert_eq!(x.hand_off_state("pp-1"), None);
    assert_eq!(x.host.removed_scripts, ["pp-1"]);
    assert_eq!(scripts_left(&x), ["pp-other"]);
    let saved: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    assert_eq!(saved["hand_offs"].as_array().unwrap().len(), 1);
    x.persist().unwrap();
    assert_eq!(x.host.removed_scripts, ["pp-1"]);
}

/// At the cap, a rejected hand-off leaves to make room for the new one
/// and loses its scripts; a hand-off refused at the cap removes nothing.
#[test]
fn a_hand_off_leaving_at_the_cap_loses_its_scripts() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.outside = vec!["/srv/".into()];
    for i in 0..ho::MAX_HAND_OFF {
        handed_off(&mut x, &procedure(&format!("pp-{i}"), vec![conf("/srv/a")]));
    }
    with_scripts(&mut x, &["pp-0", "pp-1"]);
    assert_eq!(
        x.submit(&procedure("pp-x", vec![conf("/srv/a")])),
        Err(no(ho::TOO_MANY_HAND_OFF))
    );
    x.persist().unwrap();
    assert!(x.host.removed_scripts.is_empty());
    x.reject("pp-0").unwrap();
    assert!(x.host.removed_scripts.is_empty(), "rejected, not removed");
    handed_off(&mut x, &procedure("pp-x", vec![conf("/srv/a")]));
    assert_eq!(x.host.removed_scripts, ["pp-0"]);
    assert_eq!(scripts_left(&x), ["pp-1"]);
}

/// A rejected hand-off whose leaving makes room in the size budget for
/// the new one loses its scripts; a hand-off refused by the size removes
/// nothing, not even at a later save.
#[test]
fn a_hand_off_leaving_for_the_size_loses_its_scripts() {
    let k = Key::new(1);
    let mut x = with_hand_off(&k);
    let escaped = serde_json::to_string(std::str::from_utf8(&x.host.saved).unwrap())
        .unwrap()
        .len();
    x.reject("pp-1").unwrap();
    with_scripts(&mut x, &["pp-1"]);
    // Too small even without the rejected one: refused, nothing removed.
    x.hand_off_room = 0;
    assert_eq!(
        x.submit(&procedure("pp-2", vec![conf("/srv/a")])),
        Err(no(ho::HAND_OFF_STATE_TOO_LARGE))
    );
    x.persist().unwrap();
    assert!(x.host.removed_scripts.is_empty());
    assert!(x.hand_off_state("pp-1").is_some());
    // Room for one hand-off, not for two: the rejected one makes room.
    x.hand_off_room = escaped + 16;
    handed_off(&mut x, &procedure("pp-2", vec![conf("/srv/a")]));
    assert_eq!(x.hand_off_state("pp-1"), None);
    assert_eq!(x.host.removed_scripts, ["pp-1"]);
    assert!(scripts_left(&x).is_empty());
}

/// The stored scripts of a hand-off that leaves stay while a kept
/// procedure has the same id. Never so today (an id is in one list at
/// most), so the id is set by hand; the check holds all the same.
#[test]
fn a_leaving_hand_off_keeps_the_scripts_of_an_id_still_held() {
    let k = Key::new(1);
    let mut x = with_hand_off(&k);
    submit(&mut x, &procedure("pp-k", vec![])).unwrap();
    x.reject("pp-1").unwrap();
    x.hand_offs[0].plan_id = "pp-k".into();
    with_scripts(&mut x, &["pp-k"]);
    handed_off(&mut x, &procedure("pp-2", vec![conf("/srv/a")]));
    assert_eq!(x.hand_off_state("pp-k"), None);
    assert_eq!(x.state("pp-k"), Some(State::Pending));
    assert!(x.host.removed_scripts.is_empty());
    assert_eq!(scripts_left(&x), ["pp-k"]);
}

/// A failure to remove a leaving hand-off's scripts never fails the
/// save, and is not tried again.
#[test]
fn a_failure_to_remove_a_hand_offs_scripts_is_ignored() {
    let k = Key::new(1);
    let mut x = with_hand_off(&k);
    x.reject("pp-1").unwrap();
    with_scripts(&mut x, &["pp-1"]);
    x.host.remove_scripts_fails = true;
    handed_off(&mut x, &procedure("pp-2", vec![conf("/srv/a")]));
    assert_eq!(x.hand_off_state("pp-1"), None);
    let saved: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    assert_eq!(saved["hand_offs"][0]["plan_id"], "pp-2");
    x.host.remove_scripts_fails = false;
    x.persist().unwrap();
    assert!(x.host.removed_scripts.is_empty());
    assert_eq!(scripts_left(&x), ["pp-1"]);
}

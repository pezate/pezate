// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Until the root helper exists: a `file` step whose target the
//! executor itself cannot write ([`Host::file_writable`]) makes the
//! procedure a hand-off at V1 (reason `executor_cannot_write`, cause
//! [`FILE_STEP_NEEDS_HELPER`]), after every fence; it refuses at V2,
//! before step 0, so nothing changes. A write the kernel refuses all the
//! same fails with the same code. A hand-off whose file steps would drop
//! a file's extended attributes is refused ([`HAS_XATTR`]), one whose
//! file or its folder has an SELinux label ([`HAS_SELINUX_LABEL`]), and
//! one whose new content holds a character a person could not see.

use super::*;

const TARGET: &str = "/srv/app/app.conf";

fn write_conf() -> Step {
    Step::File(FileStep {
        path: TARGET.into(),
        before_sha256: None,
        content: "x".into(),
    })
}

fn replace(path: &str, content: &str) -> Step {
    Step::File(FileStep {
        path: path.into(),
        before_sha256: Some(plan::hash_bytes(b"old\n")),
        content: content.into(),
    })
}

#[test]
fn the_code_is_stable() {
    assert_eq!(FILE_STEP_NEEDS_HELPER, "file_step_needs_helper");
    assert_eq!(HAS_XATTR, "has_xattr");
    assert_eq!(HAS_SELINUX_LABEL, "has_selinux_label");
    assert_eq!(ho::EXECUTOR_CANNOT_WRITE, "executor_cannot_write");
}

#[test]
fn v1_hands_off_a_target_the_executor_cannot_write() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.set_config_sha256(Some(plan::config_hash::sha256(b"")));
    x.host.unwritable = vec![TARGET.into()];
    let bytes = procedure("pp-1", vec![write_conf()]);
    let causes = handed_off(&mut x, &bytes);
    assert_eq!(causes, [FILE_STEP_NEEDS_HELPER]);
    let h = &x.hand_offs[0];
    assert_eq!(h.reasons, [ho::EXECUTOR_CANNOT_WRITE]);
    // Inside the restore scope: not listed as outside.
    assert!(h.outside_scope.is_empty());
    // Stored with the configuration it was measured under.
    assert_eq!(
        h.config_sha256.as_deref(),
        Some(plan::config_hash::sha256(b"").as_str())
    );
    // Nothing ran: no snapshot, no write.
    assert!(x.host.log.is_empty(), "{:?}", x.host.log);
    // Handed out with the same hash.
    let f = x.hand_off("pp-1").unwrap();
    assert_eq!(f.reasons, [ho::EXECUTOR_CANNOT_WRITE]);
    assert_eq!(f.causes, [FILE_STEP_NEEDS_HELPER]);
    assert_eq!(f.config_sha256, h_config(&x));
}

fn h_config(x: &Executor<Fake>) -> Option<String> {
    x.hand_offs[0].config_sha256.clone()
}

#[test]
fn v1_lists_it_beside_a_file_outside_the_snapshot() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.unwritable = vec![TARGET.into()];
    x.host.outside = vec!["/srv/out/".into()];
    let out = Step::File(FileStep {
        path: "/srv/out/a.conf".into(),
        before_sha256: None,
        content: "x".into(),
    });
    let causes = handed_off(&mut x, &procedure("pp-1", vec![write_conf(), out]));
    assert_eq!(causes, [FILE_STEP_NEEDS_HELPER, "outside_snapshot"]);
    assert_eq!(
        x.hand_offs[0].reasons,
        [ho::OUTSIDE_RESTORE_SCOPE, ho::EXECUTOR_CANNOT_WRITE]
    );
    assert_eq!(x.hand_offs[0].outside_scope, ["/srv/out/a.conf"]);
}

#[test]
fn the_fences_still_come_first_and_every_step_is_fenced() {
    let k = Key::new(1);
    let refused = |path: &str| {
        Step::File(FileStep {
            path: path.into(),
            before_sha256: None,
            content: "x".into(),
        })
    };
    let stop_ssh = Step::Unit(UnitStep {
        action: UnitAction::Stop,
        name: "ssh.service".into(),
    });
    let other = Step::Unit(UnitStep {
        action: UnitAction::Restart,
        name: "other.service".into(),
    });
    let hold = Step::Package(PackageStep {
        action: PackageAction::Hold,
        name: "openssl".into(),
        from: "3.0.13-0ubuntu3.1".into(),
        to: None,
        cves: vec![],
    });
    let cases: Vec<(Vec<Step>, &str)> = vec![
        (vec![refused("/etc/sudoers.d/x")], "refused_path"),
        (vec![refused("/opt/app.conf")], "path_not_allowed"),
        // The sandbox's own places, even when listed as allowed.
        (vec![refused("/tmp/app.conf")], "path_not_allowed"),
        (vec![refused("/var/tmp/app.conf")], "path_not_allowed"),
        (vec![refused("/srv/app/run")], "executable_target"),
        // Steps after the one the executor cannot write are fenced too.
        (vec![write_conf(), stop_ssh], STOP_OF_PROTECTED_UNIT),
        (vec![write_conf(), other], "unit_not_allowed"),
        (vec![write_conf(), hold], HOLD_NOT_SUPPORTED),
    ];
    for (steps, code) in cases {
        let mut x = exec(SecondSigner::Same, &[&k]);
        x.cfg
            .file_allow
            .extend(["/var/tmp".to_string(), "/tmp".to_string()]);
        x.host.unwritable = vec![
            TARGET.into(),
            "/etc/sudoers.d/x".into(),
            "/opt/app.conf".into(),
            "/var/tmp/app.conf".into(),
            "/tmp/app.conf".into(),
            "/srv/app/run".into(),
        ];
        x.host.executables = vec!["/srv/app/run".into()];
        let got = x.submit(&procedure("pp-1", steps));
        assert_eq!(got, Err(no(code)), "{code}");
        assert!(x.hand_offs.is_empty(), "{code}");
        assert!(x.host.saved.is_empty(), "{code}: nothing saved");
    }
}

#[test]
fn a_hand_off_whose_file_has_other_xattrs_is_refused() {
    let k = Key::new(1);
    const OTHER: &str = "/srv/app/other.conf";
    // Cannot be written, outside the snapshot, or writable but in a
    // procedure that is a hand-off for another reason: each is written by
    // a person, and would lose the attributes.
    for (unwritable, outside, steps) in [
        (vec![TARGET], vec![], vec![replace(TARGET, "new\n")]),
        (vec![], vec!["/srv/app/"], vec![replace(TARGET, "new\n")]),
        (
            vec![OTHER],
            vec![],
            vec![replace(TARGET, "new\n"), replace(OTHER, "n\n")],
        ),
    ] {
        let mut x = exec(SecondSigner::Same, &[&k]);
        x.host.unwritable = unwritable.into_iter().map(String::from).collect();
        x.host.outside = outside.into_iter().map(String::from).collect();
        x.host.xattr = vec![TARGET.into()];
        assert_eq!(x.submit(&procedure("pp-1", steps)), Err(no(HAS_XATTR)));
        assert!(x.hand_offs.is_empty());
        assert!(x.host.saved.is_empty(), "nothing saved");
    }
    // Without the attributes (the SELinux label alone is not reported):
    // a hand-off.
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.unwritable = vec![TARGET.into()];
    handed_off(&mut x, &procedure("pp-1", vec![replace(TARGET, "new\n")]));
    // A procedure the executor applies itself is not refused here: its
    // own write refuses such a file.
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.xattr = vec![TARGET.into()];
    submit(&mut x, &procedure("pp-1", vec![replace(TARGET, "new\n")])).unwrap();
    assert_eq!(x.state("pp-1"), Some(State::Pending));
}

/// The fake's [`Host::file_selinux_labelled`] stands for the measure of
/// the file and of its folder (`pezate-exec-host`'s `Fs::selinux_labelled`
/// measures both); a label on either is set here per path.
#[test]
fn a_hand_off_whose_file_or_folder_has_an_selinux_label_is_refused() {
    let k = Key::new(1);
    const OTHER: &str = "/srv/app/other.conf";
    // A label on the file being replaced, on the folder of a new file, a
    // label that cannot be measured, and a label on the file of another
    // step of the same hand-off: each refuses, nothing stored.
    for (labelled, error, steps) in [
        (vec![TARGET], None, vec![replace(TARGET, "new\n")]),
        (vec![TARGET], None, vec![write_conf()]),
        (vec![], Some("not_found"), vec![replace(TARGET, "new\n")]),
        (
            vec![OTHER],
            None,
            vec![replace(TARGET, "new\n"), replace(OTHER, "n\n")],
        ),
    ] {
        let mut x = exec(SecondSigner::Same, &[&k]);
        x.host.unwritable = vec![TARGET.into()];
        x.host.labelled = labelled.into_iter().map(String::from).collect();
        x.host.label_error = error;
        assert_eq!(
            x.submit(&procedure("pp-1", steps)),
            Err(no(HAS_SELINUX_LABEL))
        );
        assert!(x.hand_offs.is_empty());
        assert!(x.host.saved.is_empty(), "nothing saved");
        assert!(x.host.log.is_empty(), "{:?}", x.host.log);
    }
    // Other attributes are found first, with their own code.
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.unwritable = vec![TARGET.into()];
    x.host.labelled = vec![TARGET.into()];
    x.host.xattr = vec![TARGET.into()];
    assert_eq!(
        x.submit(&procedure("pp-1", vec![replace(TARGET, "new\n")])),
        Err(no(HAS_XATTR))
    );
    // No label: a hand-off as before, every file step measured.
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.unwritable = vec![TARGET.into()];
    let causes = handed_off(
        &mut x,
        &procedure(
            "pp-1",
            vec![replace(TARGET, "new\n"), replace(OTHER, "n\n")],
        ),
    );
    assert_eq!(causes, [FILE_STEP_NEEDS_HELPER]);
    assert_eq!(*x.host.label_asked.borrow(), [TARGET, OTHER]);
    // A procedure the executor applies itself keeps the label with its
    // own write: not measured, not refused, as before.
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.labelled = vec![TARGET.into()];
    x.host.label_error = Some("not_found");
    submit(&mut x, &procedure("pp-1", vec![replace(TARGET, "new\n")])).unwrap();
    assert_eq!(x.state("pp-1"), Some(State::Pending));
    assert!(x.host.label_asked.borrow().is_empty());
}

#[test]
fn a_hand_off_with_content_a_person_could_not_see_is_refused() {
    let k = Key::new(1);
    for bad in [
        "a\r\nb\r\n",
        "a\u{1b}[2Jb\n",
        "a\u{0}b",
        "a\u{7f}b",
        "a\u{85}b",
        "a\u{202e}b\n",
        "a\u{200b}b\n",
        "a\u{ad}b\n",
        "a\u{2028}b",
        "a\u{fe0f}b",
        "a\u{e0041}b",
        "a\u{feff}b",
    ] {
        let mut x = exec(SecondSigner::Same, &[&k]);
        x.host.unwritable = vec![TARGET.into()];
        assert_eq!(
            x.submit(&procedure("pp-1", vec![replace(TARGET, bad)])),
            Err(no(ho::HAND_OFF_CONTENT_REFUSED)),
            "{bad:?}"
        );
        assert!(x.hand_offs.is_empty());
    }
    for good in ["", "no final newline", "\tk = v\n", "# \u{65e5}\u{672c}\n"] {
        let mut x = exec(SecondSigner::Same, &[&k]);
        x.host.unwritable = vec![TARGET.into()];
        handed_off(&mut x, &procedure("pp-1", vec![replace(TARGET, good)]));
    }
    // A procedure the executor applies itself is not held to it.
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-1", vec![replace(TARGET, "a\r\n")])).unwrap();
}

#[test]
fn a_hand_off_that_cannot_be_written_reads_back_from_the_saved_state() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.set_config_sha256(Some(plan::config_hash::sha256(b"x")));
    x.host.unwritable = vec![TARGET.into()];
    handed_off(&mut x, &procedure("pp-1", vec![write_conf()]));
    let y = Executor::restore(x.cfg.clone(), Fake::new(), &x.host.saved).unwrap();
    assert_eq!(y.hand_offs, x.hand_offs);
    let v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    assert_eq!(v["v"], 4);
    assert_eq!(v["hand_offs"][0]["reasons"][0], ho::EXECUTOR_CANNOT_WRITE);
    // A hash of another form refuses the state.
    let mut w = v.clone();
    w["hand_offs"][0]["config_sha256"] = "nope".into();
    assert_eq!(
        Executor::restore(x.cfg.clone(), Fake::new(), &serde_json::to_vec(&w).unwrap())
            .map(|_| ())
            .unwrap_err(),
        no("bad_state")
    );
    // An unknown reason still refuses the whole state.
    let mut w = v.clone();
    w["hand_offs"][0]["reasons"][0] = "something_else".into();
    assert_eq!(
        Executor::restore(x.cfg.clone(), Fake::new(), &serde_json::to_vec(&w).unwrap())
            .map(|_| ())
            .unwrap_err(),
        no("bad_state")
    );
}

#[test]
fn a_version_2_state_reads_with_its_hand_offs_and_no_config_hash() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.outside = vec!["/srv/".into()];
    handed_off(&mut x, &procedure("pp-1", vec![write_conf()]));
    let mut v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    v["v"] = 2.into();
    assert!(v["hand_offs"][0].get("config_sha256").is_none());
    let old = serde_json::to_vec(&v).unwrap();
    // Not read as it is: the version is checked.
    assert_eq!(
        Executor::restore(x.cfg.clone(), Fake::new(), &old)
            .map(|_| ())
            .unwrap_err(),
        no("bad_state_version")
    );
    let up = upgrade_hand_offs(&old).unwrap();
    let y = Executor::restore(x.cfg.clone(), Fake::new(), &up).unwrap();
    assert_eq!(y.hand_offs, x.hand_offs);
    assert_eq!(y.hand_offs[0].config_sha256, None);
    let up: serde_json::Value = serde_json::from_slice(&up).unwrap();
    assert_eq!(up["v"], STATE_VERSION);
    // Version 2 without its list is not a version 2 state.
    let mut w = v.clone();
    w.as_object_mut().unwrap().remove("hand_offs");
    assert_eq!(
        upgrade_hand_offs(&serde_json::to_vec(&w).unwrap()).unwrap_err(),
        no("bad_state")
    );
    // A newer version than this one is refused.
    let mut z = v.clone();
    z["v"] = (STATE_VERSION + 1).into();
    assert_eq!(
        upgrade_hand_offs(&serde_json::to_vec(&z).unwrap()).unwrap_err(),
        no("bad_state_version")
    );
}

#[test]
fn v1_refuses_when_writability_cannot_be_asked() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.writable_error = Some("io");
    assert_eq!(
        x.submit(&procedure("pp-1", vec![write_conf()])),
        Err(no("io"))
    );
    assert_eq!(x.state("pp-1"), None);
}

#[test]
fn v1_accepts_a_writable_target() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.unwritable = vec!["/srv/app/other.conf".into()];
    submit(&mut x, &procedure("pp-1", vec![write_conf()])).unwrap();
    assert_eq!(x.state("pp-1"), Some(State::Pending));
}

#[test]
fn v2_refuses_a_target_that_became_unwritable_before_step_0() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-1", vec![write_conf()])).unwrap();
    assert_eq!(approve1(&mut x, "pp-1", &k).unwrap(), State::Approved);
    // What made it writable at V1 (a test drop-in, say) is gone.
    x.host.unwritable = vec![TARGET.into()];
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::Invalid, Some(FILE_STEP_NEEDS_HELPER))
    );
    // No snapshot, no apply, no write.
    assert!(x.host.log.is_empty(), "{:?}", x.host.log);
}

#[test]
fn v2_runs_a_target_still_writable() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-1", vec![write_conf()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    let out = run_done(&mut x);
    assert_eq!(out.state, State::Done, "{:?}", out.reason);
    assert!(x.host.log.contains(&format!("write {TARGET}")));
}

#[test]
fn a_write_the_kernel_refuses_fails_with_the_code_and_rolls_back() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-1", vec![write_conf()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    // The host's write maps EROFS and EACCES to this code
    // (pezate-exec-host's fs tests).
    x.host.write_error = Some(FILE_STEP_NEEDS_HELPER);
    x.run_next().unwrap();
    let saved: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    assert_eq!(saved["plans"][0]["failure"], FILE_STEP_NEEDS_HELPER);
    assert!(x.host.log.contains(&"rollback snap-1".to_string()));
}

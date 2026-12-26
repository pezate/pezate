// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! A `diff-backup` host: what V1 hands off, the copy's terms in the
//! record, the copy at step 0, the checks just before and just after the
//! apply, and the restore with its landing and its mark.

use super::*;

fn exec_diff(k: &Key) -> Executor<Fake> {
    let mut x = exec(SecondSigner::Same, &[k]);
    x.cfg.restore_backend = RestoreBackend::DiffBackup;
    x.stored_backend = RestoreBackend::DiffBackup;
    x.cfg.protection_level = Declaration::Declared(ProtectionLevel::Pl0);
    x
}

fn entry<'a>(x: &'a Executor<Fake>, id: &str) -> &'a Entry {
    x.plans.iter().find(|e| e.proc.plan_id == id).unwrap()
}

/// Approved and shown: the record names the backend and the copy's
/// terms with the fixed sentence's digest.
#[test]
fn the_record_names_the_copy_and_its_sentence() {
    let k = Key::new(1);
    let mut x = exec_diff(&k);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    let shown = x.show("pp-1").unwrap();
    let rec = record::parse_stage1(shown.record.as_bytes()).unwrap();
    assert_eq!(rec.restore_backend, RestoreBackend::DiffBackup);
    let c = rec.diff_backup.unwrap();
    assert_eq!(c.scope, record::DIFF_SCOPE_PARTIAL);
    assert_eq!(c.notice_sha256, diff::notice_sha256());
    assert_eq!((c.packages, c.conffiles), (1, 1));
    assert_eq!(approve1(&mut x, "pp-1", &k), Ok(State::Approved));
}

/// What the copy would not hold is a hand-off at V1, never a procedure
/// to apply: a host not declared PL0, a helper that cannot copy, a step
/// outside the copy, a package whose rules exclude it.
#[test]
fn what_the_copy_would_not_hold_is_handed_off() {
    let k = Key::new(1);
    type Setup = fn(&mut Executor<Fake>);
    let cases: [(Setup, Vec<Step>, &str); 4] = [
        (
            |x| x.cfg.protection_level = Declaration::Declared(ProtectionLevel::Pl1),
            vec![],
            diff::DIFF_BACKUP_NOT_PL0,
        ),
        (
            |x| x.host.diff.probe = Some("diff_store_unavailable"),
            vec![],
            "diff_store_unavailable",
        ),
        (
            |_| {},
            vec![Step::File(FileStep {
                path: "/etc/nginx/x.conf".into(),
                before_sha256: None,
                content: "x".into(),
            })],
            diff::DIFF_STEP_NOT_SAVED,
        ),
        (
            |x| {
                x.host.diff.facts = Some(vec![diff::PackageFacts {
                    name: "openssl".into(),
                    arch: "amd64".into(),
                    source: "openssl".into(),
                    essential: true,
                    ..diff::PackageFacts::default()
                }]);
            },
            vec![],
            "diff_core_package",
        ),
    ];
    for (i, (setup, extra, word)) in cases.into_iter().enumerate() {
        let mut x = exec_diff(&k);
        setup(&mut x);
        let causes = handed_off(&mut x, &procedure(&format!("pp-{i}"), extra));
        assert!(causes.iter().any(|c| c == word), "{word}: {causes:?}");
        assert!(x.host.diff.calls.is_empty());
    }
}

/// Step 0 copies before any change, the record's counts are checked, the
/// apply runs and a failed check restores through the helper, landing
/// at the previous version.
#[test]
fn a_failed_check_restores_the_copy_and_lands() {
    let k = Key::new(1);
    let mut x = exec_diff(&k);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    x.host.fail_on = Some("unit");
    let out = x.run_next().unwrap();
    assert_eq!(out.state, State::RolledBack, "{:?}", out.reason);
    assert_eq!(x.host.diff.calls, ["fetch", "save pp-1", "restore pp-1"]);
    assert_eq!(
        x.host.version("openssl").as_deref(),
        Some("3.0.13-0ubuntu3.1")
    );
    let e = entry(&x, "pp-1");
    assert!(matches!(
        e.restore_point,
        Some(RestorePoint::DiffCopy { .. })
    ));
    assert!(e.diff_applied);
    assert_eq!(e.safety_lost, None);
    // The helper was handed the very bytes that were signed.
    let input = x.host.diff.input.clone().unwrap();
    let (first, sig) = e.stage1.clone().unwrap();
    assert_eq!(input.stage1, record::to_bytes(&first).unwrap());
    assert_eq!(input.stage1_sig, sig);
    assert!(!x.host.log.iter().any(|l| l == "snapshot"));
}

/// A run that ends well keeps the copy as its restore point.
#[test]
fn a_good_run_keeps_the_copy() {
    let k = Key::new(1);
    let mut x = exec_diff(&k);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    let out = run_done(&mut x);
    assert_eq!(out.state, State::Done, "{:?}", out.reason);
    assert_eq!(x.host.diff.calls, ["fetch", "save pp-1"]);
    let seen = x.diff_copies();
    assert_eq!(seen.len(), 1);
    assert!(!diff::manual_restore_needed(&seen[0]));
    assert_eq!(
        diff::kept_until(&seen[0].copied_at).as_deref(),
        Some("2026-11-28")
    );
}

/// A save that refuses stops the run with its word, nothing applied.
#[test]
fn a_refused_save_changes_nothing() {
    let k = Key::new(1);
    let mut x = exec_diff(&k);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    x.host.diff.save = Some(("not_covered", vec!["diff_essential".into()]));
    let out = x.run_next().unwrap();
    assert_ne!(out.state, State::Done);
    assert!(!x.host.log.iter().any(|l| l.starts_with("apply")));
    assert_eq!(x.host.diff.calls, ["fetch", "save pp-1"]);
}

/// Another program moved a package between the copy and the apply: the
/// run ends, nothing applied, the drift kept, the copy closed through the
/// restore unit; never marked.
#[test]
fn a_package_moved_before_the_apply_ends_the_run() {
    let k = Key::new(1);
    let mut x = exec_diff(&k);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    x.host.diff.on_save = Some(|f| {
        f.installed = vec![("openssl".into(), "3.0.13-0ubuntu3.0".into())];
    });
    let out = x.run_next().unwrap();
    assert_eq!(out.state, State::Invalid, "{:?}", out.reason);
    assert_eq!(out.reason, Some(diff::DIFF_STATE_MOVED_BEFORE_APPLY));
    assert!(!x.host.log.iter().any(|l| l.starts_with("apply")));
    assert_eq!(x.host.diff.calls, ["fetch", "save pp-1", "restore pp-1"]);
    let e = entry(&x, "pp-1");
    assert_eq!(
        e.diff_drift,
        ["drift: openssl:amd64 3.0.13-0ubuntu3.1->3.0.13-0ubuntu3.0"]
    );
    assert!(!e.diff_applied);
    assert_eq!(e.safety_lost, None);
}

/// The very update installed by another program before the apply: the
/// copy is not closed through the helper (it would take it back).
#[test]
fn the_update_installed_by_another_program_is_left_alone() {
    let k = Key::new(1);
    let mut x = exec_diff(&k);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    x.host.diff.on_save = Some(|f| {
        f.installed = vec![("openssl".into(), "3.0.13-0ubuntu3.2".into())];
    });
    let out = x.run_next().unwrap();
    assert_eq!(out.reason, Some(diff::DIFF_STATE_MOVED_BEFORE_APPLY));
    assert_eq!(x.host.diff.calls, ["fetch", "save pp-1"]);
}

/// The transaction did not land as the copy covers: marked, paused,
/// never restored by pezate; status shows the hand restore.
#[test]
fn an_apply_the_copy_does_not_cover_is_marked() {
    let k = Key::new(1);
    let mut x = exec_diff(&k);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    x.host.fail_on = Some("wrong_version");
    let out = x.run_next().unwrap();
    assert_eq!(out.state, State::NeedsAttention, "{:?}", out.reason);
    assert_eq!(out.reason, Some(diff::DIFF_APPLY_MISMATCH));
    assert_eq!(x.host.diff.calls, ["fetch", "save pp-1"]);
    assert!(x.paused);
    let seen = x.diff_copies();
    assert_eq!(
        seen[0].safety_lost.as_deref(),
        Some(diff::DIFF_APPLY_MISMATCH)
    );
    assert!(diff::manual_restore_needed(&seen[0]));
    assert_eq!(
        diff::by_hand_command("pp-1").as_deref(),
        Some("sudo /usr/libexec/pezate/pezate-diffbackup restore --by-hand pp-1")
    );
}

/// After an apply, a manual rollback mode leaves the restore to a
/// person; so do a level or a backend changed before the second check.
#[test]
fn the_helper_is_not_started_when_a_person_decides() {
    let k = Key::new(1);
    let mut x = exec_diff(&k);
    x.cfg.rollback_mode = RollbackMode::Manual;
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    x.host.fail_on = Some("unit");
    let out = x.run_next().unwrap();
    assert_eq!(out.state, State::NeedsAttention);
    assert_eq!(out.reason, Some(ROLLBACK_MANUAL_REQUIRED));
    assert_eq!(x.host.diff.calls, ["fetch", "save pp-1"]);
    type Setup = fn(&mut Executor<Fake>);
    let cases: [(Setup, &str); 2] = [
        (
            |x| x.cfg.protection_level = Declaration::Declared(ProtectionLevel::Pl1),
            diff::DIFF_BACKUP_LEVEL_RAISED,
        ),
        (
            |x| x.cfg.restore_backend = RestoreBackend::Snapper,
            diff::DIFF_BACKUP_BACKEND_CHANGED,
        ),
    ];
    let check = Step::Check(CheckStep {
        kind: plan::CheckKind::UnitActive,
        name: Some("nginx.service".into()),
        port: None,
        url: None,
        expect: None,
        profile: None,
    });
    for (setup, code) in cases {
        let mut x = exec_diff(&k);
        submit(
            &mut x,
            &procedure("pp-1", vec![restart_nginx(), check.clone()]),
        )
        .unwrap();
        approve1(&mut x, "pp-1", &k).unwrap();
        let first = x.run_next().unwrap();
        assert_eq!(first.state, State::Verifying, "{:?}", first.reason);
        setup(&mut x);
        x.host.fail_on = Some("check");
        advance(&mut x, SECOND_CHECK);
        let out = x.run_next().unwrap();
        assert_eq!(out.state, State::NeedsAttention, "{code}");
        assert_eq!(out.reason, Some(code));
        assert_eq!(x.host.diff.calls, ["fetch", "save pp-1"], "{code}");
    }
}

/// A restore the helper reports as maybe changed marks the procedure.
#[test]
fn a_restore_that_did_not_finish_is_marked() {
    let k = Key::new(1);
    let mut x = exec_diff(&k);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    x.host.fail_on = Some("unit");
    x.host.diff.restore = Some(("restored", false));
    let out = x.run_next().unwrap();
    assert_eq!(out.state, State::NeedsAttention);
    assert_eq!(out.reason, Some(diff::DIFF_RESTORE_INCOMPLETE));
    assert_eq!(
        entry(&x, "pp-1").safety_lost.as_deref(),
        Some(diff::DIFF_RESTORE_INCOMPLETE)
    );
    // Restored but not landed (a version not the previous one): marked.
    let mut x = exec_diff(&k);
    submit(&mut x, &procedure("pp-2", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-2", &k).unwrap();
    x.host.fail_on = Some("unit");
    x.host.diff.after_restore = Some(vec![("openssl".into(), "3.0.13-0ubuntu3.0".into())]);
    let out = x.run_next().unwrap();
    assert_eq!(out.reason, Some(diff::DIFF_RESTORE_INCOMPLETE));
}

/// A record changed in its copy terms since it was signed is refused at
/// V2: the measured cover must be the signed one.
#[test]
fn a_cover_changed_since_approval_is_refused() {
    let k = Key::new(1);
    let mut x = exec_diff(&k);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    x.host.diff.facts = Some(vec![diff::PackageFacts {
        name: "openssl".into(),
        arch: "amd64".into(),
        source: "openssl".into(),
        priority: Some("optional".into()),
        conffiles: 2,
        ..diff::PackageFacts::default()
    }]);
    let out = x.run_next().unwrap();
    assert_eq!(out.state, State::Invalid);
    assert_eq!(out.reason, Some(diff::DIFF_COVER_CHANGED));
    assert!(x.host.diff.calls.is_empty());
}

/// A snapshot method available on the host does not refuse a diff backup
/// the configuration chose: the record names it, and the digest is that
/// of the notice with the risk sentence.
#[test]
fn a_diff_backup_chosen_over_a_snapshot_is_shown_with_its_sentence() {
    let k = Key::new(1);
    let mut x = exec_diff(&k);
    x.host.diff.snapshot_available = true;
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    assert_eq!(x.hand_offs.len(), 0, "not handed off");
    let shown = x.show("pp-1").unwrap();
    let rec = record::parse_stage1(shown.record.as_bytes()).unwrap();
    let c = rec.diff_backup.unwrap();
    assert!(c.snapshot_available);
    assert_eq!(c.notice_sha256, diff::notice_sha256_for(true));
    assert_ne!(c.notice_sha256, diff::notice_sha256());
    approve1(&mut x, "pp-1", &k).unwrap();
    assert_eq!(run_done(&mut x).state, State::Done);
}

/// Approved without the sentence, a snapshot method found at V2 is
/// another text: refused, nothing copied.
#[test]
fn the_sentence_measured_again_at_v2() {
    let k = Key::new(1);
    let mut x = exec_diff(&k);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    x.host.diff.snapshot_available = true;
    let out = x.run_next().unwrap();
    assert_eq!(out.state, State::Invalid);
    assert_eq!(out.reason, Some(diff::DIFF_COVER_CHANGED));
    assert!(x.host.diff.calls.is_empty());
}

/// The method is bound into the record: switched after approval, in
/// either direction, the plan is refused at V2 and nothing changes.
#[test]
fn a_method_switched_after_approval_is_refused() {
    let k = Key::new(1);
    let mut x = exec_diff(&k);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    x.cfg.restore_backend = RestoreBackend::Snapper;
    let out = x.run_next().unwrap();
    assert_eq!(out.state, State::Invalid);
    assert_eq!(out.reason, Some(RESTORE_BACKEND_CHANGED_SINCE_APPROVAL));
    assert!(!x.host.log.iter().any(|l| l == "snapshot"));
    // Approved under snapper, then switched to diff-backup.
    let mut y = exec(SecondSigner::Same, &[&k]);
    y.cfg.protection_level = Declaration::Declared(ProtectionLevel::Pl0);
    submit(&mut y, &procedure("pp-2", vec![restart_nginx()])).unwrap();
    approve1(&mut y, "pp-2", &k).unwrap();
    y.cfg.restore_backend = RestoreBackend::DiffBackup;
    let out = y.run_next().unwrap();
    assert_eq!(out.state, State::Invalid);
    assert_eq!(out.reason, Some(RESTORE_BACKEND_CHANGED_SINCE_APPROVAL));
    assert!(y.host.diff.calls.is_empty());
}

fn with_dependency(x: &mut Executor<Fake>) {
    x.host
        .installed
        .push(("libssl3".into(), "3.0.13-0ubuntu3.1".into()));
    x.host.extra = Some(Change {
        name: "libssl3".into(),
        arch: "amd64".into(),
        from: Some("3.0.13-0ubuntu3.1".into()),
        to: Some("3.0.13-0ubuntu3.2".into()),
        origin: None,
        files: None,
    });
}

/// A dependency pulled in still at its new version after the restore:
/// not landed, marked, never "rolled back".
#[test]
fn a_dependency_left_at_its_new_version_is_not_landed() {
    let k = Key::new(1);
    let mut x = exec_diff(&k);
    with_dependency(&mut x);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    x.host.fail_on = Some("unit");
    x.host.diff.after_restore = Some(vec![
        ("openssl".into(), "3.0.13-0ubuntu3.1".into()),
        ("libssl3".into(), "3.0.13-0ubuntu3.2".into()),
    ]);
    let out = x.run_next().unwrap();
    assert_eq!(out.state, State::NeedsAttention);
    assert_eq!(out.reason, Some(diff::DIFF_RESTORE_INCOMPLETE));
    // Both back: landed.
    let mut y = exec_diff(&k);
    with_dependency(&mut y);
    submit(&mut y, &procedure("pp-2", vec![restart_nginx()])).unwrap();
    approve1(&mut y, "pp-2", &k).unwrap();
    y.host.fail_on = Some("unit");
    let out = y.run_next().unwrap();
    assert_eq!(out.state, State::RolledBack, "{:?}", out.reason);
}

/// A dependency moved before the apply is a drift too.
#[test]
fn a_dependency_moved_before_the_apply_is_a_drift() {
    let k = Key::new(1);
    let mut x = exec_diff(&k);
    with_dependency(&mut x);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    x.host.diff.on_save = Some(|f| {
        f.installed.retain(|(n, _)| n != "libssl3");
        f.installed
            .push(("libssl3".into(), "3.0.13-0ubuntu3.0".into()));
    });
    let out = x.run_next().unwrap();
    assert_eq!(out.reason, Some(diff::DIFF_STATE_MOVED_BEFORE_APPLY));
    assert_eq!(
        entry(&x, "pp-1").diff_drift,
        ["drift: libssl3:amd64 3.0.13-0ubuntu3.1->3.0.13-0ubuntu3.0"]
    );
}

/// On a host whose `/` is not btrfs, the state's placement does not
/// block a diff-backup host (as for `none`), but still blocks `snapper`.
#[test]
fn a_diff_backup_host_lifts_the_root_not_btrfs_block() {
    let k = Key::new(1);
    let mut x = exec_diff(&k);
    x.host.root_not_btrfs = true;
    let r = x.check_placement(STATE_DIR, LOG_DIR);
    assert_eq!(r.blocked, None);
    assert_eq!(r.state, Placement::Unknown(ROOT_NOT_BTRFS));
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    assert_eq!(approve1(&mut x, "pp-1", &k), Ok(State::Approved));
    let mut s = exec(SecondSigner::Same, &[&k]);
    s.host.root_not_btrfs = true;
    assert_eq!(
        s.check_placement(STATE_DIR, LOG_DIR).blocked,
        Some(STATE_LOCATION_UNKNOWN)
    );
}

/// An update that pulls in a package not installed yet, on a
/// `diff-backup` host: a hand-off that names the package and the version
/// the host would install, as on a host that passes the boot check, and
/// still the copy's own word for it (`diff_added_removed`). The list is
/// what `pezate hand-off` writes out first.
#[test]
fn a_new_package_pulled_in_is_listed_in_the_hand_off() {
    let k = Key::new(1);
    let mut x = exec_diff(&k);
    x.host.extra = Some(Change {
        name: "libnew1".into(),
        arch: "amd64".into(),
        from: None,
        to: Some("1.0-1".into()),
        origin: None,
        files: None,
    });
    let p = procedure("pp-1", vec![]);
    let causes = handed_off(&mut x, &p);
    assert_eq!(
        causes,
        [
            diff::NEW_PACKAGE_ON_DIFF_BACKUP_HOST,
            diff::codes::DIFF_ADDED_REMOVED
        ]
    );
    let h = &x.hand_offs[0];
    assert_eq!(
        h.reasons,
        [ho::OUTSIDE_RESTORE_SCOPE, ho::NEW_PACKAGE_UNVERIFIED]
    );
    let want = vec![NewPackage {
        name: "libnew1".into(),
        version: "1.0-1".into(),
    }];
    assert_eq!(h.new_packages, want);
    assert!(h.outside_scope.is_empty());
    assert!(!causes
        .iter()
        .any(|c| c == boot::NEW_PACKAGE_ON_BOOT_ELIGIBLE_HOST));
    assert_eq!(x.show("pp-1").unwrap_err(), no(ho::HAND_OFF_NOT_APPROVABLE));
    // What is handed out: the list with it.
    let f = x.hand_off("pp-1").unwrap();
    assert_eq!(f.plan.as_bytes(), p.as_slice());
    assert_eq!(f.new_packages, want);
    assert!(x.host.diff.calls.is_empty());
}

/// On a `diff-backup` host, an update that changes installed packages
/// only, a dependency included, lists no new package and waits for
/// approval as before.
#[test]
fn an_upgrade_of_installed_packages_only_lists_no_new_package() {
    let k = Key::new(1);
    let mut x = exec_diff(&k);
    with_dependency(&mut x);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    assert!(x.hand_offs.is_empty());
    assert_eq!(x.state("pp-1"), Some(State::Pending));
}

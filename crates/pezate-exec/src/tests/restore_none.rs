// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The `none` host before it may run. Everything here stays behind
//! `backend_none_not_ready` at V2:
//!
//! - the placement: only the `root_not_btrfs` block is lifted, and only
//!   when both directories are on a local file system; decided at each
//!   measurement, never saved;
//! - the boot id kept with each approval: at a start of a `none` host,
//!   an approval of another boot is `invalid`
//!   (`approved_before_restart`) and a record kept by `show` in another
//!   boot is dropped;
//! - gate 1 in two parts: the host's shape and V1's `btrfs_not_found`
//!   and snapper permission are not asked on a `none` host; the plan's
//!   shape is.

use super::*;

fn exec_with(backend: RestoreBackend, k: &Key) -> Executor<Fake> {
    let mut x = exec(SecondSigner::Same, &[k]);
    x.cfg.restore_backend = backend;
    x.stored_backend = backend;
    x
}

fn reason(x: &Executor<Fake>, id: &str) -> Option<String> {
    x.plans
        .iter()
        .find(|e| e.proc.plan_id == id)
        .and_then(|e| e.reason.clone())
}

/// Start again from the saved state, with the backend and the boot id
/// given (an empty boot id cannot be read).
fn restart(x: &Executor<Fake>, backend: RestoreBackend, boot: &str) -> Executor<Fake> {
    let mut cfg = x.cfg.clone();
    cfg.restore_backend = backend;
    let mut host = fresh_host(x);
    host.boot = boot.into();
    Executor::restore(cfg, host, &x.host.saved).unwrap()
}

fn own(l: &[&str]) -> Vec<String> {
    l.iter().map(|s| (*s).to_string()).collect()
}

// ---------------------------------------------------------- placement

/// An ext4 `/` (every local directory `root_not_btrfs`)
/// blocks a `snapper` host and not a `none` host, which then approves
/// (and still does not run: `backend_none_not_ready`).
#[test]
fn none_lifts_only_the_root_not_btrfs_block() {
    let k = Key::new(1);
    for (backend, blocked) in [
        (RestoreBackend::Snapper, Some(STATE_LOCATION_UNKNOWN)),
        (RestoreBackend::None, None),
    ] {
        let mut x = exec_with(backend, &k);
        x.host.root_not_btrfs = true;
        let r = x.check_placement(STATE_DIR, LOG_DIR);
        assert_eq!(r.blocked, blocked, "{backend:?}");
        // The fact is still measured and reported.
        assert_eq!(r.state, Placement::Unknown(ROOT_NOT_BTRFS));
        assert_eq!(r.log, Placement::Unknown(ROOT_NOT_BTRFS));
        submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
        let got = approve1(&mut x, "pp-1", &k);
        match blocked {
            Some(code) => {
                assert_eq!(r.detail, Some(ROOT_NOT_BTRFS));
                assert_eq!(got, Err(no(code)));
                assert!(x.placement_warnings().contains(&code));
            }
            None => {
                assert_eq!(r.detail, None);
                assert_eq!(got, Ok(State::Approved));
                assert!(x.placement_warnings().is_empty());
                let out = x.run_next().unwrap();
                assert_eq!(
                    (out.state, out.reason),
                    (State::Invalid, Some(BACKEND_NONE_NOT_READY))
                );
            }
        }
        assert!(x.host.log.is_empty(), "{:?}", x.host.log);
    }
}

/// On a `none` host with `/` not btrfs, the state or the audit log
/// in memory or on a share, on a stacked or unknown file system, hidden
/// by the sandbox or missing still blocks, with that detail.
#[test]
fn none_still_refuses_state_that_is_not_on_a_local_file_system() {
    let k = Key::new(1);
    for dir in [STATE_DIR, LOG_DIR] {
        for (set, detail) in [
            ("own", FS_OWN_STORAGE),
            ("other", FS_TYPE_UNKNOWN),
            ("hidden", SANDBOX_HIDDEN),
            ("missing", PLACE_MISSING),
        ] {
            let mut x = exec_with(RestoreBackend::None, &k);
            x.host.root_not_btrfs = true;
            let l = own(&[dir]);
            match set {
                "own" => x.host.own_storage = l,
                "other" => x.host.other_fs = l,
                "hidden" => x.host.hidden = l,
                _ => x.host.missing = l,
            }
            let r = x.check_placement(STATE_DIR, LOG_DIR);
            assert_eq!(r.blocked, Some(STATE_LOCATION_UNKNOWN), "{dir} {set}");
            assert_eq!(r.detail, Some(detail), "{dir} {set}");
            submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
            assert_eq!(
                approve1(&mut x, "pp-1", &k),
                Err(no(STATE_LOCATION_UNKNOWN)),
                "{dir} {set}"
            );
        }
    }
}

/// On a btrfs `/`, `none` lifts nothing: state in the root
/// subvolume blocks (a rollback by hand would rewind it); state in its
/// own subvolume does not block, as with `snapper`.
#[test]
fn none_on_btrfs_keeps_the_same_subvolume_block() {
    let k = Key::new(1);
    let mut x = exec_with(RestoreBackend::None, &k);
    x.host.inside = own(&[STATE_DIR]);
    let r = x.check_placement(STATE_DIR, LOG_DIR);
    assert_eq!(r.blocked, Some(STATE_INSIDE_SNAPSHOT));
    let mut y = exec_with(RestoreBackend::None, &k);
    assert_eq!(y.check_placement(STATE_DIR, LOG_DIR).blocked, None);
}

/// The lift is decided at each measurement from the backend of
/// that start, never saved: back to `snapper`, the same host blocks
/// again, and nothing in the saved state says it was lifted.
#[test]
fn the_lift_is_never_saved() {
    let k = Key::new(1);
    let mut x = exec_with(RestoreBackend::None, &k);
    x.host.root_not_btrfs = true;
    assert_eq!(x.check_placement(STATE_DIR, LOG_DIR).blocked, None);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    let text = String::from_utf8(x.host.saved.clone()).unwrap();
    assert!(!text.contains("root_not_btrfs"), "{text}");
    assert!(!text.contains("placement"), "{text}");
    let mut y = restart(&x, RestoreBackend::Snapper, "boot-1");
    y.host.root_not_btrfs = true;
    let r = y.check_placement(STATE_DIR, LOG_DIR);
    assert_eq!(
        (r.blocked, r.detail),
        (Some(STATE_LOCATION_UNKNOWN), Some(ROOT_NOT_BTRFS))
    );
    // And the recheck at an approval keeps deciding the same way.
    let mut z = restart(&x, RestoreBackend::None, "boot-1");
    z.host.root_not_btrfs = true;
    assert_eq!(z.check_placement(STATE_DIR, LOG_DIR).blocked, None);
    assert_eq!(z.recheck_placement(), None);
}

// ---------------------------------------------------------- boot id

/// An approval keeps the boot id it was made in (not signed).
/// Starting a `none` host in the same boot keeps everything; in another
/// boot, `approved` and `awaiting_second` become `invalid`
/// (`approved_before_restart`) and the record `show` kept for a
/// `pending` procedure is dropped (a signature over it is refused).
#[test]
fn a_none_host_drops_approvals_of_another_boot() {
    let k = Key::new(1);
    let mut x = exec_with(RestoreBackend::None, &k);
    with_packages(&mut x, &["zlib1g", "libssl3", "postgresql-16"]);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    submit(
        &mut x,
        &procedure_for("pp-2", "zlib1g", vec![restart_nginx(), restart_ssh()]),
    )
    .unwrap();
    assert_eq!(approve1(&mut x, "pp-2", &k).unwrap(), State::AwaitingSecond);
    submit(
        &mut x,
        &procedure_for("pp-3", "libssl3", vec![restart_nginx()]),
    )
    .unwrap();
    let old = x.show("pp-3").unwrap();
    let old_sig = k.sign(old.record.as_bytes());
    // `show` keeps its record in memory; a later change saves it.
    submit(
        &mut x,
        &procedure_for("pp-4", "postgresql-16", vec![restart_nginx()]),
    )
    .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    assert_eq!(v["plans"][0]["approved_boot"], "boot-1");
    assert_eq!(v["plans"][2]["issued_boot"], "boot-1");

    // The same boot (the executor restarted): nothing changes.
    let mut same = restart(&x, RestoreBackend::None, "boot-1");
    assert_eq!(same.state("pp-1"), Some(State::Approved));
    assert_eq!(same.state("pp-2"), Some(State::AwaitingSecond));
    assert_eq!(
        same.approve("pp-3", &old.plan_hash, old.txn_hash.as_deref(), &old_sig),
        Ok(State::Approved)
    );

    // Another boot, or one that cannot be read.
    for boot in ["boot-2", ""] {
        let mut y = restart(&x, RestoreBackend::None, boot);
        for id in ["pp-1", "pp-2"] {
            assert_eq!(y.state(id), Some(State::Invalid), "{boot} {id}");
            assert_eq!(
                reason(&y, id).as_deref(),
                Some(APPROVED_BEFORE_RESTART),
                "{boot} {id}"
            );
        }
        assert_eq!(y.state("pp-3"), Some(State::Pending));
        assert_eq!(
            y.approve("pp-3", &old.plan_hash, old.txn_hash.as_deref(), &old_sig),
            Err(no("not_shown")),
            "{boot}"
        );
        assert!(y.run_next().is_none());
    }
    assert_eq!(APPROVED_BEFORE_RESTART, "approved_before_restart");
}

/// An approval made while the boot id could not be read is never
/// kept over a restart of a `none` host, even in the same boot.
#[test]
fn an_approval_with_an_unknown_boot_id_is_not_kept() {
    let k = Key::new(1);
    let mut x = exec_with(RestoreBackend::None, &k);
    x.host.boot = String::new();
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    let y = restart(&x, RestoreBackend::None, "boot-1");
    assert_eq!(y.state("pp-1"), Some(State::Invalid));
    assert_eq!(reason(&y, "pp-1").as_deref(), Some(APPROVED_BEFORE_RESTART));
}

/// Keeping the boot id applies to `none` hosts only: a `snapper` host keeps its
/// approvals over a reboot, as before.
#[test]
fn a_snapper_host_keeps_approvals_over_a_reboot() {
    let k = Key::new(1);
    let mut x = exec_with(RestoreBackend::Snapper, &k);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    for boot in ["boot-2", ""] {
        let y = restart(&x, RestoreBackend::Snapper, boot);
        assert_eq!(y.state("pp-1"), Some(State::Approved), "{boot}");
    }
}

// ---------------------------------------------------------- gate 1

/// On a `none` host the host's shape is not asked: a boot
/// configuration gate 1 refuses, no `btrfs` program and no snapper
/// permission do not refuse at V1 nor make `show` invalid, and the
/// status warnings for the last two are not given. On a `snapper` host
/// each makes the procedure a hand-off (stage 2).
#[test]
fn none_does_not_ask_the_host_shape() {
    let k = Key::new(1);
    let finding = BootFinding {
        code: boot::ROLLBACK_BOOT_CONFIG_UNKNOWN,
        detail: "bios",
    };
    type Break = fn(&mut Fake, BootFinding);
    let cases: [(&str, Break); 3] = [
        (boot::ROLLBACK_BOOT_CONFIG_UNKNOWN, |h, f| {
            h.boot_finding = Some(f)
        }),
        (BTRFS_NOT_FOUND, |h, _| h.btrfs_missing = true),
        (SNAPSHOT_NOT_PERMITTED, |h, _| {
            h.access_error = Some(SNAPSHOT_NO_PERMISSIONS)
        }),
    ];
    for (code, broken) in cases {
        let mut s = exec_with(RestoreBackend::Snapper, &k);
        broken(&mut s.host, finding);
        assert_eq!(
            handed_off(&mut s, &procedure("pp-1", vec![restart_nginx()])),
            [code],
            "snapper {code}"
        );

        let mut x = exec_with(RestoreBackend::None, &k);
        broken(&mut x.host, finding);
        submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
        x.show("pp-1").unwrap();
        assert_eq!(x.state("pp-1"), Some(State::Pending), "none {code}");
        assert_eq!(x.host.boot_asked.get(), 0, "none {code}");
        x.check_btrfs();
        x.check_snapshot_access();
        let w = x.warnings();
        assert!(!w.contains(&pezate_ipc::warning::BTRFS_NOT_FOUND), "{code}");
        assert!(
            !w.contains(&pezate_ipc::warning::SNAPSHOT_NOT_PERMITTED),
            "{code}"
        );
        assert_eq!(approve1(&mut x, "pp-1", &k), Ok(State::Approved));
        let out = x.run_next().unwrap();
        assert_eq!(out.reason, Some(BACKEND_NONE_NOT_READY), "{code}");
        assert!(x.host.log.is_empty(), "{code}: {:?}", x.host.log);
    }
}

/// The plan's shape is asked whatever the backend: a new package
/// and a boot part make a hand-off at V1 on a `none` host too.
#[test]
fn none_keeps_the_plan_shape_rules() {
    let k = Key::new(1);
    for backend in [RestoreBackend::Snapper, RestoreBackend::None] {
        let mut x = exec_with(backend, &k);
        x.host
            .installed
            .push(("linux-image-6.8.0-49-generic".into(), "1".into()));
        let kernel = Step::Package(PackageStep {
            action: PackageAction::Upgrade,
            name: "linux-image-6.8.0-49-generic".into(),
            from: "1".into(),
            to: Some("2".into()),
            cves: vec![],
        });
        assert_eq!(
            handed_off(&mut x, &procedure("pp-1", vec![kernel])),
            [boot::BOOT_OUTSIDE_SNAPSHOT],
            "{backend:?}"
        );
        assert_eq!(x.hand_offs[0].outside_scope, [boot::KERNEL], "{backend:?}");
        x.host.boot_class = vec![("openssl".into(), boot::INITRAMFS_HOOK)];
        assert_eq!(
            handed_off(&mut x, &procedure("pp-2", vec![])),
            [boot::BOOT_OUTSIDE_SNAPSHOT],
            "{backend:?}"
        );
    }
    // Also with the host's shape refused on a `none` host: the plan's
    // shape still decides.
    let mut x = exec_with(RestoreBackend::None, &k);
    x.host.boot_finding = Some(BootFinding {
        code: boot::ROLLBACK_INEFFECTIVE_SUBVOL_PINNED,
        detail: "cmdline",
    });
    x.host.boot_class = vec![("openssl".into(), boot::INITRAMFS_HOOK)];
    assert_eq!(
        handed_off(&mut x, &procedure("pp-1", vec![])),
        [boot::BOOT_OUTSIDE_SNAPSHOT]
    );
    // The host's finding is still kept apart (status reads it), unchanged.
    assert_eq!(
        x.check_boot(),
        Err(BootFinding {
            code: boot::ROLLBACK_INEFFECTIVE_SUBVOL_PINNED,
            detail: "cmdline",
        })
    );
}

/// A package not installed yet that the update pulls in, on a `none`
/// host (no boot check, so not a host eligible for the boot-protected
/// rollback): nothing resolved at V1, accepted, and refused at `show` by
/// the plan's shape, as before.
#[test]
fn a_new_package_pulled_in_on_a_none_host_is_refused_at_show_as_before() {
    let k = Key::new(1);
    let mut x = exec_with(RestoreBackend::None, &k);
    x.host.extra = Some(Change {
        name: "libnew1".into(),
        arch: "amd64".into(),
        from: None,
        to: Some("1.0-1".into()),
        origin: None,
        files: None,
    });
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    assert!(x.hand_offs.is_empty());
    assert_eq!(
        x.show("pp-1").unwrap_err(),
        no(boot::NEW_PACKAGE_ON_BOOT_ELIGIBLE_HOST)
    );
    assert_eq!(x.state("pp-1"), Some(State::Invalid));
}

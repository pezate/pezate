// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The tombstone `rolled_back/<plan_id>`: written before the switch on a
//! directory a rollback leaves in place, and never a reason to stop.

use super::*;

const APPROVAL: &str = "0123456789abcdef0123456789abcdef";

fn tomb_dir(e: &Env) -> PathBuf {
    e.o.runner_dir.join("rolled_back")
}

fn tomb(e: &Env) -> PathBuf {
    tomb_dir(e).join(PLAN)
}

/// A state whose plan was approved with [`APPROVAL`].
fn applied_with_approval(e: &Env, approval: &str) {
    let mut p = plan_json("done", Some("42"));
    p["stage1"] = serde_json::json!([
        {
            "schema": "pezate-approval/2",
            "stage": 1,
            "approval_id": approval,
            "host_id": "0123456789abcdef0123456789abcdef",
            "plan_id": PLAN,
            "plan_hash": GENESIS,
            "inventory_hash": GENESIS,
            "not_after": "2026-11-23T00:00:00Z",
            "audit_outcome": "reviewed",
        },
        [1, 2, 3],
    ]);
    write_state(e, &state_bytes(vec![p]));
}

/// Run a rollback that passes every check, watching the tombstone.
fn go_watching(e: &Env) -> (Outcome, FakeRunner) {
    let mut r = FakeRunner {
        watch: Some(tomb(e)),
        ..ok_runner()
    };
    let (out, _) = go(e, &Fake::good(), &mut r);
    (out, r)
}

#[test]
fn written_with_the_approval_id_before_the_switch() {
    let e = env("tomb-ok");
    applied_with_approval(&e, APPROVAL);
    let (out, r) = go_watching(&e);
    assert_eq!(out.code, "rolled_back");
    assert_eq!(out.tombstone_unwritten, None);
    // There when `snapper rollback` started.
    assert_eq!(r.calls.len(), 1);
    assert_eq!(r.watched, Some(true));
    assert_eq!(
        std::fs::read_to_string(tomb(&e)).unwrap(),
        format!("{APPROVAL}\n")
    );
    let m = std::fs::symlink_metadata(tomb(&e)).unwrap();
    assert!(m.is_file());
    assert_eq!(m.mode() & 0o7777, 0o640);
    let (uid, gid) = me();
    assert_eq!((m.uid(), m.gid()), (uid, gid));
    // Nothing else left in the directory.
    assert_eq!(std::fs::read_dir(tomb_dir(&e)).unwrap().count(), 1);
    let rec = read_result(&e);
    assert_eq!(rec.code, "rolled_back");
    assert_eq!(rec.tombstone_unwritten, None);
    assert!(!out.journal_line().contains("tombstone"));
}

#[test]
fn empty_without_an_approval_id() {
    let e = env("tomb-noid");
    // The fixture's state has `"stage1": null`.
    applied(&e);
    let (out, r) = go_watching(&e);
    assert_eq!(out.code, "rolled_back");
    assert_eq!(out.tombstone_unwritten, None);
    assert_eq!(r.watched, Some(true));
    assert_eq!(std::fs::read(tomb(&e)).unwrap(), b"");
    // An approval id that does not look like one, or names another plan,
    // is not written either.
    for bad in ["0123".to_string(), APPROVAL.to_uppercase()] {
        let e = env("tomb-badid");
        applied_with_approval(&e, &bad);
        let (out, _) = go_watching(&e);
        assert_eq!(out.code, "rolled_back");
        assert_eq!(std::fs::read(tomb(&e)).unwrap(), b"", "{bad}");
    }
    let v = serde_json::json!([{ "plan_id": "pp-other", "approval_id": APPROVAL }, []]);
    assert_eq!(state::approval_id(&v, PLAN), None);
    assert_eq!(
        state::approval_id(&v, "pp-other").as_deref(),
        Some(APPROVAL)
    );
    for odd in [
        serde_json::json!(null),
        serde_json::json!({}),
        serde_json::json!([]),
        serde_json::json!(["x"]),
        serde_json::json!([{ "plan_id": PLAN, "approval_id": 7 }]),
    ] {
        assert_eq!(state::approval_id(&odd, PLAN), None, "{odd}");
    }
}

#[test]
fn an_odd_stage1_never_stops_the_rollback() {
    let e = env("tomb-odd");
    let mut p = plan_json("done", Some("42"));
    p["stage1"] = serde_json::json!({ "anything": [1, "x"] });
    write_state(&e, &state_bytes(vec![p]));
    let (out, r) = go_watching(&e);
    assert_eq!(out.code, "rolled_back");
    assert_eq!(r.watched, Some(true));
    assert_eq!(std::fs::read(tomb(&e)).unwrap(), b"");
}

#[test]
fn an_existing_tombstone_counts_as_written() {
    let e = env("tomb-again");
    applied_with_approval(&e, APPROVAL);
    std::fs::write(tomb(&e), b"from an earlier attempt\n").unwrap();
    let (out, r) = go_watching(&e);
    assert_eq!(out.code, "rolled_back");
    assert_eq!(out.tombstone_unwritten, None);
    assert_eq!(read_result(&e).tombstone_unwritten, None);
    assert_eq!(r.calls.len(), 1);
    // Left as it was.
    assert_eq!(
        std::fs::read(tomb(&e)).unwrap(),
        b"from an earlier attempt\n"
    );
}

#[test]
fn a_check_failing_before_the_switch_leaves_no_tombstone() {
    let e = env("tomb-early");
    applied(&e);
    let fake = Fake {
        snap: Ok(other_snap(42, me().0, "pezate:pp-x", 0)),
        ..Fake::good()
    };
    let mut r = ok_runner();
    let (out, _) = go(&e, &fake, &mut r);
    assert_ne!(out.code, "rolled_back");
    assert!(r.calls.is_empty());
    assert!(std::fs::symlink_metadata(tomb(&e)).is_err());
    assert_eq!(out.tombstone_unwritten, None);
}

/// Run with the place spoiled by `spoil`, and require the rollback to go
/// on, with `reason` recorded and no tombstone.
fn unwritten(tag: &str, reason: &str, spoil: impl FnOnce(&mut Env)) {
    let mut e = env(tag);
    applied_with_approval(&e, APPROVAL);
    spoil(&mut e);
    let (out, r) = go_watching(&e);
    assert_eq!(out.code, "rolled_back", "{tag}");
    assert_eq!(r.calls.len(), 1, "{tag}");
    assert_eq!(out.tombstone_unwritten, Some(reason), "{tag}");
    assert!(
        out.journal_line()
            .contains(&format!(" tombstone_unwritten={reason}")),
        "{tag}"
    );
    let rec = read_result(&e);
    assert_eq!(rec.code, "rolled_back");
    assert_eq!(rec.tombstone_unwritten.as_deref(), Some(reason), "{tag}");
    assert!(tombstone::TOMBSTONE_REASONS.contains(&reason));
    // The executor reads the record as it was written.
    let bytes = std::fs::read(e.o.result_dir.join(format!("{PLAN}.result"))).unwrap();
    assert_eq!(
        pezate_rollback_core::result::parse_result(&bytes, PLAN)
            .unwrap()
            .tombstone_unwritten
            .as_deref(),
        Some(reason)
    );
    // No tombstone where the helper would have written it.
    assert_ne!(r.watched, Some(true), "{tag}");
}

#[test]
fn the_rollback_goes_on_without_a_directory() {
    unwritten("tomb-nodir", "dir_missing", |e| {
        std::fs::remove_dir(tomb_dir(e)).unwrap();
    });
    unwritten("tomb-norunner", "dir_missing", |e| {
        std::fs::remove_dir_all(&e.o.runner_dir).unwrap();
    });
}

#[test]
fn the_helper_never_makes_the_directory() {
    let e = env("tomb-nomake");
    applied(&e);
    std::fs::remove_dir(tomb_dir(&e)).unwrap();
    let (out, _) = go_watching(&e);
    assert_eq!(out.code, "rolled_back");
    assert!(std::fs::symlink_metadata(tomb_dir(&e)).is_err());
}

#[test]
fn the_rollback_goes_on_when_the_directory_is_on_root() {
    // Under no mount point but `/`.
    unwritten("tomb-onroot", "not_separately_mounted", |e| {
        std::fs::write(
            &e.o.mountinfo,
            "29 1 0:26 /@ / rw shared:1 - btrfs /dev/vda2 rw,subvolid=256,subvol=/@\n",
        )
        .unwrap();
    });
    // A bind of a directory of `/`: the subvolume of `/` again.
    unwritten("tomb-bind", "same_subvolume", |e| {
        let text = format!(
            "29 1 0:26 /@ / rw shared:1 - btrfs /dev/vda2 rw,subvolid=256,subvol=/@\n\
             40 29 0:26 /@/srv/runner {} rw shared:2 - btrfs /dev/vda2 rw,subvolid=256,subvol=/@\n",
            e.o.runner_dir.display()
        );
        std::fs::write(&e.o.mountinfo, text).unwrap();
    });
    // The same device as `/`.
    unwritten("tomb-samedev", "same_subvolume", |e| {
        e.o.root = e.root.clone();
    });
    // Hidden by a mount made later on an ancestor.
    unwritten("tomb-covered", "mount_covered", |e| {
        let mut text = separate_mountinfo(&e.o.runner_dir);
        text.push_str(&format!(
            "50 29 0:26 /@other {} rw shared:3 - btrfs /dev/vda2 rw,subvolid=301,subvol=/@other\n",
            e.root.join("var").display()
        ));
        std::fs::write(&e.o.mountinfo, text).unwrap();
    });
    // No mount table, or one that does not parse.
    unwritten("tomb-nomi", "mountinfo_unreadable", |e| {
        std::fs::remove_file(&e.o.mountinfo).unwrap();
    });
    unwritten("tomb-badmi", "mountinfo_unreadable", |e| {
        std::fs::write(&e.o.mountinfo, "not a mount table\n").unwrap();
    });
    unwritten("tomb-noroot", "root_unreadable", |e| {
        e.o.root = e.root.join("no-such-root");
    });
}

#[test]
fn the_rollback_goes_on_when_the_directory_is_a_link() {
    unwritten("tomb-link", "dir_link", |e| {
        let elsewhere = e.root.join("srv-elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o750)).unwrap();
        std::fs::remove_dir(tomb_dir(e)).unwrap();
        std::os::unix::fs::symlink(&elsewhere, tomb_dir(e)).unwrap();
    });
    unwritten("tomb-runnerlink", "dir_link", |e| {
        let elsewhere = e.root.join("srv-runner");
        std::fs::rename(&e.o.runner_dir, &elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &e.o.runner_dir).unwrap();
    });
    unwritten("tomb-file", "dir_not_directory", |e| {
        std::fs::remove_dir(tomb_dir(e)).unwrap();
        std::fs::write(tomb_dir(e), b"").unwrap();
    });
}

#[test]
fn the_rollback_goes_on_when_the_directory_is_too_open() {
    for (tag, dir_of, mode) in [
        ("tomb-g", false, 0o770),
        ("tomb-o", false, 0o752),
        ("tomb-rg", true, 0o770),
    ] {
        unwritten(tag, "dir_too_open", |e| {
            let d = if dir_of {
                e.o.runner_dir.clone()
            } else {
                tomb_dir(e)
            };
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(mode)).unwrap();
        });
    }
}

#[test]
fn the_rollback_goes_on_when_the_write_fails() {
    // A directory the helper may not write into: only as a user who is
    // not root, as these tests normally run.
    if me().0 == 0 {
        return;
    }
    unwritten("tomb-ro", "write_failed", |e| {
        std::fs::set_permissions(tomb_dir(e), std::fs::Permissions::from_mode(0o550)).unwrap();
    });
}

#[test]
fn the_reason_is_kept_when_the_switch_cannot_start() {
    let e = env("tomb-spawn");
    applied(&e);
    std::fs::remove_dir(tomb_dir(&e)).unwrap();
    let mut r = FakeRunner {
        spawn_fails: true,
        ..ok_runner()
    };
    let (out, _) = go(&e, &Fake::good(), &mut r);
    assert_eq!(out.code, "snapper_not_started");
    assert_eq!(out.tombstone_unwritten, Some("dir_missing"));
    let rec = read_result(&e);
    assert_eq!(rec.code, "snapper_not_started");
    assert_eq!(rec.tombstone_unwritten.as_deref(), Some("dir_missing"));
}

/// The checks the whole run cannot reach as a user who is not root.
#[test]
fn write_checks_the_owner_and_the_plan_id() {
    let e = env("tomb-unit");
    let (uid, gid) = me();
    let place = |owner| tombstone::Place {
        runner_dir: e.o.runner_dir.clone(),
        mountinfo: e.o.mountinfo.clone(),
        root: e.o.root.clone(),
        owner,
        group: gid,
    };
    assert_eq!(
        tombstone::write(&place(uid.wrapping_add(1)), PLAN, None),
        Err("dir_wrong_owner")
    );
    for bad in ["", "../x", "pp-1/x", "PP-1", "pp-1\n"] {
        assert_eq!(
            tombstone::write(&place(uid), bad, None),
            Err("bad_plan_id"),
            "{bad:?}"
        );
    }
    assert!(std::fs::read_dir(tomb_dir(&e)).unwrap().next().is_none());
    assert_eq!(
        tombstone::write(&place(uid), PLAN, Some(APPROVAL)),
        Ok(tombstone::Written::New)
    );
    assert_eq!(
        tombstone::write(&place(uid), PLAN, Some(APPROVAL)),
        Ok(tombstone::Written::Existing)
    );
}

#[test]
fn the_rollback_goes_on_when_the_directory_does_not_survive_a_reboot() {
    let root = "29 1 0:26 /@ / rw shared:1 - btrfs /dev/vda2 rw,subvolid=256,subvol=/@\n";
    for (tag, rest) in [
        ("tomb-tmpfs", "45 29 0:50 / {} rw shared:2 - tmpfs tmpfs rw,mode=750\n"),
        (
            "tomb-overlay",
            "45 29 0:51 / {} rw shared:2 - overlay overlay rw,lowerdir=/srv/l,upperdir=/srv/u,workdir=/srv/w\n",
        ),
        // A permitted type, but not from a block device.
        (
            "tomb-noblock",
            "45 29 0:52 / {} rw shared:2 - ext4 srv-data rw\n",
        ),
    ] {
        unwritten(tag, "not_persistent_fs", |e| {
            let line = rest.replace("{}", &e.o.runner_dir.display().to_string());
            std::fs::write(&e.o.mountinfo, format!("{root}{line}")).unwrap();
        });
    }
    // ext4 and XFS from a block device are fine.
    for (tag, line) in [
        (
            "tomb-ext4",
            "45 29 252:1 / {} rw shared:2 - ext4 /dev/vdb1 rw\n",
        ),
        (
            "tomb-xfs",
            "45 29 252:2 / {} rw shared:2 - xfs /dev/vdc1 rw\n",
        ),
    ] {
        let e = env(tag);
        applied(&e);
        let line = line.replace("{}", &e.o.runner_dir.display().to_string());
        std::fs::write(&e.o.mountinfo, format!("{root}{line}")).unwrap();
        let (out, r) = go_watching(&e);
        assert_eq!(out.code, "rolled_back", "{tag}");
        assert_eq!(out.tombstone_unwritten, None, "{tag}");
        assert_eq!(r.watched, Some(true), "{tag}");
    }
}

#[test]
fn only_an_approval_id_of_the_right_shape_is_written() {
    let e = env("tomb-idshape");
    let (uid, gid) = me();
    let place = tombstone::Place {
        runner_dir: e.o.runner_dir.clone(),
        mountinfo: e.o.mountinfo.clone(),
        root: e.o.root.clone(),
        owner: uid,
        group: gid,
    };
    let upper = APPROVAL.to_uppercase();
    let long = format!("{APPROVAL}0");
    let odd = format!("{}\nx", &APPROVAL[..30]);
    for (i, bad) in ["", "0123", upper.as_str(), long.as_str(), odd.as_str()]
        .iter()
        .enumerate()
    {
        let plan = format!("pp-20261122-100{i}");
        assert_eq!(
            tombstone::write(&place, &plan, Some(bad)),
            Ok(tombstone::Written::New)
        );
        assert_eq!(
            std::fs::read(tomb_dir(&e).join(&plan)).unwrap(),
            b"",
            "{bad:?}"
        );
    }
    assert!(tombstone::is_approval_id(APPROVAL));
}

/// The reader the runner uses: the same directory checks as the writer.
#[test]
fn the_reader_sees_the_tombstone_with_the_writers_checks() {
    let e = env("tomb-read");
    let place = tombstone::Place {
        runner_dir: e.o.runner_dir.clone(),
        mountinfo: e.o.mountinfo.clone(),
        root: e.o.root.clone(),
        owner: e.o.result_owner,
        group: 0,
    };
    assert_eq!(tombstone::present(&place, PLAN), Ok(false));
    assert_eq!(tombstone::present(&place, "not a plan"), Err("bad_plan_id"));
    applied_with_approval(&e, APPROVAL);
    let (out, _) = go_watching(&e);
    assert_eq!(out.code, "rolled_back");
    assert_eq!(tombstone::present(&place, PLAN), Ok(true));
    // Anything at the name counts, even a link.
    std::fs::remove_file(tomb(&e)).unwrap();
    std::os::unix::fs::symlink("/nowhere", tomb(&e)).unwrap();
    assert_eq!(tombstone::present(&place, PLAN), Ok(true));
    // A directory that cannot be trusted says nothing either way.
    std::fs::set_permissions(tomb_dir(&e), std::fs::Permissions::from_mode(0o770)).unwrap();
    assert_eq!(tombstone::present(&place, PLAN), Err("dir_too_open"));
}

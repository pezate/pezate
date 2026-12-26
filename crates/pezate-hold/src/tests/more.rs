// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Checks 10 to 14, the table of steps, the calls and the stores.

use super::*;

#[test]
fn a_rolled_back_plan_is_refused() {
    refused("approval_rolled_back", |e| {
        let t = e.o.runner_dir.join("rolled_back").join(PLAN);
        std::fs::write(t, b"").unwrap();
    });
    let e = refused("tombstone_unreadable", |e| {
        std::fs::remove_dir(e.o.runner_dir.join("rolled_back")).unwrap();
    });
    assert_eq!(e.result().detail.as_deref(), Some("dir_missing"));
}

#[test]
fn the_copy_of_the_approval_used() {
    // A copy without `done` (the image after a rollback whose tombstone
    // was not written): refused.
    refused("approval_used", |e| {
        std::fs::write(e.used_copy(), b"").unwrap();
    });
    // The directory must be root:root 0700, a real directory, on its own
    // file system.
    let e = refused("used_store_invalid", |e| {
        mode(&e.o.runner_dir.join("hold-used"), 0o750);
    });
    assert_eq!(e.result().detail.as_deref(), Some("owner_or_mode"));
    let e = refused("used_store_invalid", |e| {
        std::fs::remove_dir(e.o.runner_dir.join("hold-used")).unwrap();
    });
    assert_eq!(e.result().detail.as_deref(), Some("missing"));
    let e = refused("used_store_invalid", |e| {
        let d = e.o.runner_dir.join("hold-used");
        std::fs::remove_dir(&d).unwrap();
        mkdir(&e.root.join("elsewhere"), 0o700);
        std::os::unix::fs::symlink(e.root.join("elsewhere"), &d).unwrap();
    });
    assert_eq!(e.result().detail.as_deref(), Some("not_directory"));
    // On a tmpfs: gone at the next boot.
    let e = refused("used_store_invalid", |e| {
        let extra = format!(
            "50 40 0:40 / {} rw shared:3 - tmpfs tmpfs rw\n",
            e.o.runner_dir.join("hold-used").display()
        );
        let mut t = std::fs::read_to_string(&e.o.mountinfo).unwrap();
        t.push_str(&extra);
        std::fs::write(&e.o.mountinfo, t).unwrap();
    });
    assert_eq!(e.result().detail.as_deref(), Some("not_persistent_fs"));
    // A bind of the subvolume of `/`: switched back with it.
    let e = refused("used_store_invalid", |e| {
        let extra = format!(
            "50 40 0:26 /@/x {} rw shared:3 - btrfs /dev/vda2 rw,subvolid=256,subvol=/@\n",
            e.o.runner_dir.join("hold-used").display()
        );
        let mut t = std::fs::read_to_string(&e.o.mountinfo).unwrap();
        t.push_str(&extra);
        std::fs::write(&e.o.mountinfo, t).unwrap();
    });
    assert_eq!(e.result().detail.as_deref(), Some("same_subvolume"));
    // The copy is never replaced.
    let e = env();
    std::fs::write(e.used_copy(), b"").unwrap();
    let store = UsedStore::open(&UsedPlace {
        runner_dir: e.o.runner_dir.clone(),
        mountinfo: e.o.mountinfo.clone(),
        root: e.o.persist_root.clone(),
        owner: me().0,
        group: me().1,
    })
    .unwrap();
    assert!(store.present(PLAN).unwrap());
    assert_eq!(
        store
            .record(PLAN, APPROVAL, "sha256:x", &utc(NOW))
            .unwrap_err(),
        Fail::new("approval_used")
    );
    assert_eq!(std::fs::read(e.used_copy()).unwrap(), b"");
    assert!(!store.present("pp-other").unwrap());
}

#[test]
fn a_done_plan_with_its_copy_is_already_done() {
    let e = env();
    std::fs::write(e.used_copy(), b"").unwrap();
    let mut l = Ledger::default();
    l.finish(PLAN, &utc(NOW - 60));
    let p = e.o.store_dir.join("held.json");
    std::fs::write(&p, l.to_bytes().unwrap()).unwrap();
    mode(&p, 0o600);
    let (out, r) = e.go();
    assert_eq!(out.code, "already_done");
    assert!(r.calls.is_empty());
    // `done` alone (no copy) is already done too.
    std::fs::remove_file(e.used_copy()).unwrap();
    assert_eq!(e.go().0.code, "already_done");
}

#[test]
fn the_snapshot() {
    let e = refused("snapshot_missing", |e| {
        let p = e.root.join("etc/pezate/pezate.toml");
        std::fs::write(&p, "[snapshot]\nbackend = \"none\"\n").unwrap();
        mode(&p, 0o644);
    });
    assert_eq!(e.result().detail.as_deref(), Some("backend_none"));
    refused("snapshot_missing", |e| {
        e.publish_with(|_| {}, |s| s.restore_backend = RestoreBackend::None);
    });
    refused("snapshot_missing", |e| e.connect_fails = true);
    refused("snapshot_missing", |e| e.snaps.truncate(1));
    // The executor's newest snapshot is for another plan.
    refused("snapshot_not_ours", |e| {
        let uid = me().0;
        e.snaps.push(snap(9, uid, "pp-other", NOW as i64 - 30));
    });
    // Older than the approval allows.
    refused("snapshot_not_ours", |e| {
        let uid = me().0;
        e.snaps = vec![snap(8, uid, PLAN, NOW as i64 - 30 * 86_400)];
    });
}

#[test]
fn the_record() {
    refused("ledger_invalid", |e| {
        let p = e.o.store_dir.join("held.json");
        std::fs::write(&p, b"{\"version\":1}").unwrap();
        mode(&p, 0o600);
    });
    refused("ledger_invalid", |e| {
        e.ours(&["openssl"]);
        mode(&e.o.store_dir.join("held.json"), 0o644);
    });
    refused("ledger_invalid", |e| {
        let p = e.o.store_dir.join("held.json");
        std::os::unix::fs::symlink(e.root.join("host_id"), p).unwrap();
    });
}

#[test]
fn the_status_file() {
    refused("status_unreadable", |e| {
        std::fs::remove_file(&e.o.dpkg_status).unwrap();
    });
    let e = refused("status_unreadable", |e| e.o.max_status = 16);
    assert_eq!(e.result().detail.as_deref(), Some("too_large"));
    refused("status_unreadable", |e| {
        std::fs::write(&e.o.dpkg_status, b"Package: x\n").unwrap();
    });
    let e = refused("package_unknown", |e| {
        e.steps = vec![Step::Snapshot {}, hold("nginx"), hold("absent")];
        e.publish();
    });
    let rec = e.result();
    assert_eq!(rec.steps[0].outcome, "pending");
    assert_eq!(rec.steps[1].outcome, "package_unknown");
    let e = refused("package_unknown", |e| {
        e.set_pkg("openssl", vec!["amd64", "i386"], false);
    });
    assert_eq!(e.result().detail.as_deref(), Some("multiarch"));
    assert_eq!(codes::group("package_unknown"), Group::PersonRefusal);
}

#[test]
fn a_hold_pezate_did_not_make_is_never_released() {
    // The unhold comes second: nothing is changed for the first either.
    let e = refused("hold_not_ours", |e| {
        e.set_pkg("nginx", vec!["amd64"], true);
        e.steps = vec![Step::Snapshot {}, hold("openssl"), unhold("nginx")];
        e.publish();
    });
    let rec = e.result();
    assert_eq!(rec.steps[1].outcome, "hold_not_ours");
    assert_eq!(rec.steps[0].outcome, "pending");
    assert!(e.held_now().contains("nginx"));
    assert_eq!(codes::group("hold_not_ours"), Group::PersonRefusal);
}

/// `--` comes right before the name, for hold and for unhold, so the
/// name is never read as an option by apt-mark.
#[test]
fn end_of_options_comes_right_before_the_name() {
    let mut e = env();
    e.set_pkg("tar", vec!["amd64"], true);
    e.ours(&["tar"]);
    e.steps = vec![Step::Snapshot {}, hold("openssl"), unhold("tar")];
    e.publish();
    let (out, r) = e.go();
    assert_eq!(out.code, "done", "{out:?}");
    assert_eq!(r.calls.len(), 2);
    for ((_, args, _), name) in r.calls.iter().zip(["openssl", "tar"]) {
        let at = args.iter().position(|a| a == name).unwrap();
        assert!(at > 0, "{args:?}");
        assert_eq!(args[at - 1], "--", "{args:?}");
        assert_eq!(at, args.len() - 1, "{args:?}");
        assert_eq!(args.iter().filter(|a| *a == "--").count(), 1, "{args:?}");
    }
}

#[test]
fn every_row_of_the_table() {
    let mut e = env();
    // openssl: not held -> held. nginx: held by someone else. curl: held
    // by pezate. tar: held by pezate -> released. gzip: pezate's but a
    // person released it. sed: neither.
    e.set_pkg("nginx", vec!["amd64"], true);
    e.set_pkg("curl", vec!["amd64"], true);
    e.set_pkg("tar", vec!["amd64"], true);
    e.set_pkg("gzip", vec!["amd64"], false);
    e.set_pkg("sed", vec!["amd64"], false);
    e.ours(&["curl", "tar", "gzip"]);
    e.steps = vec![
        Step::Snapshot {},
        hold("openssl"),
        hold("nginx"),
        hold("curl"),
        unhold("tar"),
        unhold("gzip"),
        unhold("sed"),
    ];
    e.publish();
    let (out, r) = e.go();
    assert_eq!(out.code, "done", "{out:?}");
    let called: Vec<&Vec<String>> = r.calls.iter().map(|c| &c.1).collect();
    assert_eq!(
        called,
        [&vec!["hold", "--", "openssl"], &vec!["unhold", "--", "tar"]]
    );
    let outcomes: Vec<String> = e.result().steps.into_iter().map(|s| s.outcome).collect();
    assert_eq!(
        outcomes,
        [
            "held",
            "already_held_not_ours",
            "already_held_by_pezate",
            "released",
            "already_released",
            "already_released"
        ]
    );
    let l = e.ledger();
    let names: Vec<&str> = l.held.iter().map(|h| h.name.as_str()).collect();
    // A hold that was there before is never recorded; the released and
    // the forgotten names are gone; curl keeps its earlier plan.
    assert_eq!(names, ["curl", "openssl"]);
    assert_eq!(l.held("curl").unwrap().plan_id, "pp-earlier");
    assert_eq!(
        e.held_now(),
        BTreeSet::from(["curl", "nginx", "openssl"].map(String::from))
    );
}

#[test]
fn the_change_must_be_exactly_the_one_name() {
    // apt-mark also held another package (a name read as a pattern).
    let mut e = env();
    e.behave = vec![Behave::AlsoHold("nginx")];
    let (out, _) = e.go();
    assert_eq!((out.code, out.detail), ("hold_unverified", Some("diff")));
    assert_eq!(codes::group(out.code), Group::MayHaveChanged);
    assert!(out.journal_line().contains("action="));
    // Nothing recorded as pezate's: a person looks.
    assert!(e.ledger_bytes().is_none());
    assert_eq!(e.result().steps[0].outcome, "failed");
    // Exit 0 but nothing changed.
    let mut e = env();
    e.behave = vec![Behave::Nothing];
    let (out, _) = e.go();
    assert_eq!(
        (out.code, out.detail),
        ("hold_unverified", Some("unchanged"))
    );
    // A failed call that changed the status anyway.
    let mut e = env();
    e.behave = vec![Behave::ApplyThenExit(100)];
    let (out, _) = e.go();
    assert_eq!(
        (out.code, out.detail),
        ("hold_unverified", Some("changed_on_failure"))
    );
}

#[test]
fn a_failed_call() {
    // At the first name: nothing changed.
    let mut e = env();
    e.behave = vec![Behave::Exit(100)];
    let (out, r) = e.go();
    assert_eq!(out.code, "apt_mark_failed");
    assert_eq!(codes::group(out.code), Group::BeforeChange);
    assert_eq!(r.calls.len(), 1);
    // The copy is left: the approval was used.
    assert!(e.used_copy().exists());
    let copy = std::fs::read(e.used_copy()).unwrap();
    // A rerun of the same plan is for a person (make a new plan), not a
    // sign that the executor's checks were passed by; and so is the run
    // after that, whose earlier result is this refusal.
    for _ in 0..2 {
        let ledger = e.ledger_bytes();
        let (out, r) = e.go();
        assert_eq!(out.code, "approval_spent_after_failure", "{out:?}");
        assert_eq!(codes::group(out.code), Group::PersonRefusal);
        assert_eq!(out.exit_code(), 33);
        assert!(r.calls.is_empty());
        assert_eq!(e.result().code, "approval_spent_after_failure");
        assert_eq!(e.ledger_bytes(), ledger);
        assert_eq!(std::fs::read(e.used_copy()).unwrap(), copy, "copy kept");
    }
    // Another before-change result over the copy (a `busy` that may have
    // overwritten the result of a run that stopped part way) stays
    // `approval_used`.
    let p = e.o.result_dir.join(format!("{PLAN}.result"));
    let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
    v["code"] = "busy".into();
    std::fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();
    let (out, r) = e.go();
    assert_eq!(out.code, "approval_used");
    assert!(r.calls.is_empty());
    assert!(e.used_copy().exists());
    let mut e = env();
    e.behave = vec![Behave::SpawnFail];
    assert_eq!(e.go().0.detail, Some("not_started"));
    // At the second: the first is in the record, the rest pending.
    let mut e = env();
    e.steps = vec![
        Step::Snapshot {},
        hold("openssl"),
        hold("nginx"),
        hold("curl"),
    ];
    e.publish();
    e.behave = vec![Behave::Apply, Behave::Exit(100)];
    let (out, r) = e.go();
    assert_eq!(out.code, "apt_mark_failed_partial");
    assert_eq!(codes::group(out.code), Group::MayHaveChanged);
    assert_eq!(r.calls.len(), 2);
    let outcomes: Vec<String> = e.result().steps.into_iter().map(|s| s.outcome).collect();
    assert_eq!(outcomes, ["held", "failed", "pending"]);
    let l = e.ledger();
    assert!(l.held("openssl").is_some());
    assert!(!l.is_done(PLAN));
}

#[test]
fn a_call_over_its_time() {
    let mut e = env();
    e.behave = vec![Behave::Timeout];
    let (out, _) = e.go();
    assert_eq!(out.code, "apt_mark_timeout");
    assert_eq!(codes::group(out.code), Group::MayHaveChanged);
    assert_eq!(e.result().steps[0].outcome, "failed");
}

#[test]
fn the_program_must_be_roots_and_closed() {
    let e = refused("apt_mark_failed", |e| {
        mode(Path::new(&e.o.apt_mark), 0o777);
    });
    assert_eq!(e.result().detail.as_deref(), Some("program_unfit"));
    refused("apt_mark_failed", |e| {
        std::fs::remove_file(&e.o.apt_mark).unwrap();
    });
    // No call needed: the program is not looked at.
    let mut e = env();
    e.set_pkg("openssl", vec!["amd64"], true);
    std::fs::remove_file(&e.o.apt_mark).unwrap();
    e.steps = vec![Step::Snapshot {}, hold("openssl")];
    e.publish();
    let (out, r) = e.go();
    assert_eq!(out.code, "done");
    assert!(r.calls.is_empty());
}

#[test]
fn the_ledger_round_trip() {
    let e = env();
    let mut store = HoldStore::open(StorePlace {
        dir: &e.o.store_dir,
        owner: me().0,
        group: me().1,
        dpkg_dir: &e.o.dpkg_dir,
        root: &e.o.root,
    })
    .unwrap();
    store.lock().unwrap();
    assert_eq!(store.read_ledger().unwrap(), Ledger::default());
    let mut l = Ledger::default();
    l.add(Held {
        name: "openssl".into(),
        plan_id: PLAN.into(),
        approval_id: APPROVAL.into(),
        at: utc(NOW),
    });
    l.finish(PLAN, &utc(NOW));
    store.write_ledger(&l).unwrap();
    assert_eq!(store.read_ledger().unwrap(), l);
    // No temporary file is left; the file is 0600.
    let names: Vec<String> = std::fs::read_dir(&e.o.store_dir)
        .unwrap()
        .map(|d| d.unwrap().file_name().into_string().unwrap())
        .collect();
    assert!(!names.iter().any(|n| n.ends_with(".tmp")), "{names:?}");
    let meta = std::fs::metadata(e.o.store_dir.join("held.json")).unwrap();
    assert_eq!(meta.mode() & 0o7777, 0o600);
    // The bytes are canonical: parse and write give them back.
    let b = std::fs::read(e.o.store_dir.join("held.json")).unwrap();
    assert_eq!(Ledger::parse(&b).unwrap().to_bytes().unwrap(), b);
    // A temporary file left by a crash does not stop the next write.
    std::fs::write(e.o.store_dir.join(".held.json.tmp"), b"half").unwrap();
    l.remove("openssl");
    store.write_ledger(&l).unwrap();
    assert_eq!(store.read_ledger().unwrap(), l);
}

/// The largest record the limits allow: every count at its limit and
/// every field at its longest.
fn largest_ledger() -> Ledger {
    let id = |p: &str, i: usize| {
        let s = format!("{p}{i:0>w$}", w = 64 - p.len());
        assert!(pezate_plan_model::is_plan_id(&s), "{s}");
        s
    };
    let mut l = Ledger::default();
    for i in 0..ledger::MAX_HELD {
        let name = format!("a{i:0>w$}", w = pezate_pkgver::MAX_NAME_LEN - 1);
        l.add(Held {
            name,
            plan_id: id("pp-h", i),
            approval_id: "f".repeat(32),
            at: "2026-11-29T23:59:59Z".into(),
        });
    }
    for i in 0..ledger::MAX_DONE {
        l.finish(&id("pp-d", i), "2026-11-29T23:59:59Z");
    }
    l
}

#[test]
fn the_largest_ledger_fits_and_round_trips() {
    let l = largest_ledger();
    assert_eq!(l.held.len(), ledger::MAX_HELD);
    assert_eq!(l.done.len(), ledger::MAX_DONE);
    let b = l.to_bytes().unwrap();
    // The size worked out from the field limits is the real one.
    assert_eq!(b.len(), ledger::WORST_CASE);
    assert_eq!(ledger::WORST_CASE, 102_688);
    assert!(b.len() <= ledger::MAX_LEDGER);
    assert_eq!(Ledger::parse(&b).unwrap(), l);
    // Through the store too.
    let e = env();
    let mut store = HoldStore::open(StorePlace {
        dir: &e.o.store_dir,
        owner: me().0,
        group: me().1,
        dpkg_dir: &e.o.dpkg_dir,
        root: &e.o.root,
    })
    .unwrap();
    store.lock().unwrap();
    store.write_ledger(&l).unwrap();
    assert_eq!(store.read_ledger().unwrap(), l);
    // One more name is beyond the record's limits.
    let mut over = l.clone();
    over.add(Held {
        name: "openssl".into(),
        plan_id: PLAN.into(),
        approval_id: APPROVAL.into(),
        at: utc(NOW),
    });
    assert!(over.to_bytes().is_none());
}

#[test]
fn a_record_that_would_be_too_full_is_refused_before_any_call() {
    let names: Vec<String> = (0..ledger::MAX_HELD).map(|i| format!("pkg{i}")).collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    // Full, and the plan holds one more: refused before the copy.
    let e = refused("ledger_full", |e| e.ours(&refs));
    assert_eq!(e.result().detail.as_deref(), Some("held"));
    assert_eq!(codes::group("ledger_full"), Group::PersonRefusal);
    assert!(!e.used_copy().exists());
    // The same plan with one name of the record released first fits.
    let mut e = env();
    e.ours(&refs);
    e.steps = vec![Step::Snapshot {}, unhold("pkg0"), hold("openssl")];
    e.publish();
    let (out, r) = e.go();
    assert_eq!(out.code, "done", "{out:?}");
    assert_eq!(r.calls.len(), 1);
    let l = e.ledger();
    assert_eq!(l.held.len(), ledger::MAX_HELD);
    assert!(l.held("pkg0").is_none() && l.held("openssl").is_some());
}

#[test]
fn the_ledger_shape() {
    let held = |name: &str, plan: &str| Held {
        name: name.into(),
        plan_id: plan.into(),
        approval_id: APPROVAL.into(),
        at: utc(NOW),
    };
    let mut l = Ledger::default();
    l.add(held("openssl", PLAN));
    l.add(held("openssl", "pp-later"));
    assert_eq!(l.held.len(), 1);
    assert_eq!(l.held("openssl").unwrap().plan_id, "pp-later");
    // The oldest plans are dropped beyond the limit.
    let mut l = Ledger::default();
    for i in 0..(ledger::MAX_DONE + 3) {
        l.finish(&format!("pp-{i}"), &utc(NOW));
    }
    assert_eq!(l.done.len(), ledger::MAX_DONE);
    assert_eq!(l.done[0].plan_id, "pp-3");
    l.finish("pp-10", &utc(NOW));
    assert_eq!(l.done.len(), ledger::MAX_DONE);
    // Refused shapes.
    for bad in [
        r#"{"version":2,"held":[],"done":[]}"#,
        r#"{"version":1,"held":[],"done":[],"x":1}"#,
        r#"{"version":1,"held":[{"name":"OpenSSL","plan_id":"pp-a","approval_id":"0123456789abcdef0123456789abcdef","at":"2026-11-29T00:00:00Z"}],"done":[]}"#,
        r#"{"version":1,"held":[{"name":"openssl","plan_id":"x","approval_id":"0123456789abcdef0123456789abcdef","at":"2026-11-29T00:00:00Z"}],"done":[]}"#,
        r#"{"version":1,"held":[{"name":"openssl","plan_id":"pp-a","approval_id":"short","at":"2026-11-29T00:00:00Z"}],"done":[]}"#,
        r#"{"version":1,"held":[{"name":"openssl","plan_id":"pp-a","approval_id":"0123456789abcdef0123456789abcdef","at":"yesterday"}],"done":[]}"#,
        r#"{"version":1,"held":[],"done":[{"plan_id":"pp-a","at":"2026-11-29T00:00:00Z"},{"plan_id":"pp-a","at":"2026-11-29T00:00:00Z"}]}"#,
    ] {
        assert!(Ledger::parse(bad.as_bytes()).is_none(), "{bad}");
    }
    let twice = r#"{"version":1,"held":[{"name":"openssl","plan_id":"pp-a","approval_id":"0123456789abcdef0123456789abcdef","at":"2026-11-29T00:00:00Z"},{"name":"openssl","plan_id":"pp-b","approval_id":"0123456789abcdef0123456789abcdef","at":"2026-11-29T00:00:00Z"}],"done":[]}"#;
    assert!(Ledger::parse(twice.as_bytes()).is_none());
    assert!(Ledger::parse(&vec![b' '; ledger::MAX_LEDGER + 1]).is_none());
}

#[test]
fn the_result_record_is_parsed_strictly() {
    let e = env();
    e.go();
    let b = std::fs::read(e.o.result_dir.join(format!("{PLAN}.result"))).unwrap();
    assert!(ResultRecord::parse(&b, PLAN).is_some());
    assert!(ResultRecord::parse(&b, "pp-other").is_none());
    let mut v: serde_json::Value = serde_json::from_slice(&b).unwrap();
    v["code"] = "rm -rf".into();
    assert!(ResultRecord::parse(&serde_json::to_vec(&v).unwrap(), PLAN).is_none());
    let mut v: serde_json::Value = serde_json::from_slice(&b).unwrap();
    v["steps"][0]["outcome"] = "whatever".into();
    assert!(ResultRecord::parse(&serde_json::to_vec(&v).unwrap(), PLAN).is_none());
    let mut v: serde_json::Value = serde_json::from_slice(&b).unwrap();
    v["extra"] = 1.into();
    assert!(ResultRecord::parse(&serde_json::to_vec(&v).unwrap(), PLAN).is_none());
}

#[test]
fn the_codes() {
    // Every code has its own number; only the two successes exit 0.
    let mut seen = BTreeSet::new();
    for (code, n, g) in codes::CODES {
        assert!(*n == 0 || seen.insert(*n), "{code} reuses {n}");
        assert_eq!(*n == 0, *g == Group::Success, "{code}");
        assert_eq!(codes::exit_code(code), *n);
    }
    assert_eq!(codes::exit_code("nope"), 1);
    assert_eq!(codes::group("nope"), Group::MayHaveChanged);
    // The whole table is fixed: every code, its number and its group, in
    // order. A change here is a change of the interface.
    use Group::*;
    let want: &[(&str, u8, Group)] = &[
        ("done", 0, Success),
        ("already_done", 0, Success),
        ("not_root", 10, BeforeChange),
        ("clock_invalid", 11, BeforeChange),
        ("accounts_invalid", 12, BeforeChange),
        ("result_dir_invalid", 13, BeforeChange),
        ("busy", 14, BeforeChange),
        ("config_invalid", 15, BeforeChange),
        ("host_id_missing", 16, BeforeChange),
        ("input_unreadable", 17, BeforeChange),
        ("status_unreadable", 19, BeforeChange),
        ("snapshot_missing", 20, BeforeChange),
        ("apt_mark_failed", 21, BeforeChange),
        ("dpkg_busy", 22, BeforeChange),
        ("hold_not_ours", 30, PersonRefusal),
        ("package_unknown", 31, PersonRefusal),
        ("approval_expired", 32, PersonRefusal),
        ("approval_spent_after_failure", 33, PersonRefusal),
        ("ledger_full", 34, PersonRefusal),
        ("bad_plan_id", 40, CheckBypassed),
        ("signature_invalid", 41, CheckBypassed),
        ("record_invalid", 42, CheckBypassed),
        ("plan_not_canonical", 43, CheckBypassed),
        ("plan_invalid", 44, CheckBypassed),
        ("plan_hash_mismatch", 45, CheckBypassed),
        ("wrong_plan", 46, CheckBypassed),
        ("wrong_host", 47, CheckBypassed),
        ("approval_rolled_back", 48, CheckBypassed),
        ("approval_used", 49, CheckBypassed),
        ("no_hold_steps", 50, CheckBypassed),
        ("too_many_hold_steps", 51, CheckBypassed),
        ("hold_steps_not_leading", 52, CheckBypassed),
        ("hold_step_conflict", 53, CheckBypassed),
        ("snapshot_not_ours", 54, CheckBypassed),
        ("hold_store_misplaced", 60, StoreUnhealthy),
        ("ledger_invalid", 61, StoreUnhealthy),
        ("used_store_invalid", 62, StoreUnhealthy),
        ("tombstone_unreadable", 63, StoreUnhealthy),
        ("result_invalid", 64, StoreUnhealthy),
        ("signers_unreadable", 65, StoreUnhealthy),
        ("hold_started", 70, MayHaveChanged),
        ("apt_mark_failed_partial", 71, MayHaveChanged),
        ("apt_mark_timeout", 72, MayHaveChanged),
        ("hold_unverified", 73, MayHaveChanged),
        ("outcome_unknown", 74, MayHaveChanged),
        ("ledger_write_failed", 75, MayHaveChanged),
        ("result_write_failed", 76, MayHaveChanged),
    ];
    assert_eq!(codes::CODES, want);
    for (code, n, g) in want {
        assert_eq!(codes::exit_code(code), *n, "{code}");
        assert_eq!(codes::group(code), *g, "{code}");
    }
    // A retired number is never given again.
    assert!(!codes::CODES.iter().any(|(_, n, _)| *n == 18));
    // Every outcome the result can carry is a code-shaped word.
    for o in result::OUTCOMES {
        assert!(o.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
    }
}

#[test]
fn the_real_runner_stops_a_call_over_its_time() {
    let limits = |t, g| Limits {
        timeout: std::time::Duration::from_millis(t),
        grace: std::time::Duration::from_millis(g),
        max_output: 16,
    };
    let sh = |script: &str| vec!["-c".to_string(), script.to_string()];
    // SIGTERM ends it.
    let start = std::time::Instant::now();
    let e = apt_mark::CommandRunner
        .run("/bin/sh", &sh("sleep 30"), CHILD_ENV, limits(200, 5000))
        .unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::TimedOut);
    assert!(start.elapsed() < std::time::Duration::from_secs(5));
    // A program that ignores SIGTERM gets SIGKILL after the grace.
    let start = std::time::Instant::now();
    let e = apt_mark::CommandRunner
        .run(
            "/bin/sh",
            &sh("trap '' TERM; while :; do sleep 1; done"),
            CHILD_ENV,
            limits(200, 300),
        )
        .unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::TimedOut);
    assert!(start.elapsed() < std::time::Duration::from_secs(10));
    // In time: the status, the environment is exactly the one given, and
    // a long output does not block it.
    let out = apt_mark::CommandRunner
        .run(
            "/bin/sh",
            &sh("test \"$LANG\" = C && test \"$PATH\" = /usr/sbin:/usr/bin && test -z \"$HOME\" && test \"$(pwd)\" = / || exit 3; head -c 300000 /dev/zero; exit 7"),
            CHILD_ENV,
            limits(10_000, 1000),
        )
        .unwrap();
    assert_eq!(out.status, Some(7));
}

/// The names that reach `apt-mark hold|unhold <name>` and the record:
/// a leading `-` (which apt-mark would read as an option), a path
/// separator, an empty name and non-ASCII are refused, and apt-mark is
/// never called. Names are checked as Debian Policy 5.6.7 describes
/// package names (`pezate_pkgver::check_name`).
const BAD_HOLD_NAMES: [&str; 12] = [
    "-oDebug::NoLocking=1",
    "--help",
    "-x",
    "a/b",
    "/openssl",
    "../openssl",
    "a\\b",
    "",
    "openss\u{e9}l",
    "\u{ff4f}penssl",
    "open ssl",
    "openssl\n",
];

#[test]
fn a_bad_hold_name_in_the_plan_is_refused() {
    for bad in BAD_HOLD_NAMES {
        for step in [hold(bad), unhold(bad)] {
            let e = refused("plan_invalid", |e| {
                e.steps = vec![Step::Snapshot {}, step];
                e.publish();
            });
            assert_eq!(
                e.result().detail.as_deref(),
                Some("bad_package_name"),
                "{bad:?}"
            );
        }
    }
}

#[test]
fn a_bad_name_in_the_record_is_refused() {
    let entry = |name: &str| Held {
        name: name.to_string(),
        plan_id: "pp-earlier".into(),
        approval_id: "f".repeat(32),
        at: utc(NOW - 86_400),
    };
    let mut good = Ledger::default();
    good.add(entry("openssl"));
    let good = good.to_bytes().unwrap();
    assert!(Ledger::parse(&good).is_some());
    for bad in BAD_HOLD_NAMES {
        let mut l = Ledger::default();
        l.add(entry(bad));
        assert!(!l.valid(), "{bad:?}");
        assert_eq!(l.to_bytes(), None, "{bad:?}");
        // The same bytes with the name swapped in, as found on disk.
        let name = serde_json::to_string(bad).unwrap();
        let raw = String::from_utf8(good.clone())
            .unwrap()
            .replace("\"openssl\"", &name);
        assert!(Ledger::parse(raw.as_bytes()).is_none(), "{bad:?}");
        refused("ledger_invalid", |e| {
            let p = e.o.store_dir.join("held.json");
            std::fs::write(&p, raw.as_bytes()).unwrap();
            mode(&p, 0o600);
        });
    }
}

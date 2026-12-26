// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The places a stopped run, a hidden boot change or a stray child could
//! slip through: the kept copies and the removal of old copies, the last
//! net of the boot check, dpkg's `updates/`, the `gpgv` base and user,
//! and the process group of a child. Every value is synthetic; nothing
//! here runs dpkg, apt or gpgv (the child tests run `/bin/sh`).

use std::time::{Duration, Instant};

use super::*;
use crate::boot_list::{dracut_present, esp_entries, listing_sha256};
use crate::child::group_alive;
use crate::dpkg_run::{run_bounded, SystemDpkg};
use crate::gpgv_home::{self, GpgvBase, BASE_MODE};
use crate::kept;
use crate::store::Store;

fn store_of(e: &Env) -> Store {
    let (uid, gid) = me();
    Store::open(&e.o.store_dir, uid, gid).unwrap()
}

fn status_now(e: &Env) -> crate::dpkg_status::Status {
    crate::dpkg_status::read(&e.o.dpkg_status, me().0).unwrap()
}

/// A copy of plan A's record as another plan's, changed by `f`.
fn put_record(e: &Env, id: &str, f: impl FnOnce(&mut Ledger)) {
    let mut l = e.ledger(PLAN);
    l.plan_id = id.to_string();
    f(&mut l);
    mkdir(&e.plan_dir(id), 0o700);
    write(
        &e.plan_dir(id).join("ledger.json"),
        &l.to_bytes().unwrap(),
        0o600,
    );
}

#[test]
fn a_promotion_that_stopped_part_way_is_done_again() {
    let mut e = env();
    assert_eq!(e.go().code, "saved");
    // A run stopped after it made kept/0 (or its temporary name) and
    // before it wrote the index.
    let kept_dir = e.o.store_dir.join("kept");
    mkdir(&kept_dir, 0o700);
    for d in ["0", ".new-1"] {
        mkdir(&kept_dir.join(d), 0o700);
        write(&kept_dir.join(d).join("pkg.deb"), b"half", 0o600);
    }
    e.plan_b();
    std::fs::remove_file(e.root.join("archives/openssl_1.0-2_amd64.deb")).unwrap();
    e.put_cache("1.0-3");
    *e.lists.packages.borrow_mut() = stanza("openssl", "1.0-3", "");
    let out = e.go();
    assert_eq!(out.code, "saved", "{out:?}");
    let k = e.kept();
    assert_eq!(k.entries.len(), 1);
    let dir = kept_dir.join(k.entries[0].dir.to_string());
    assert_eq!(
        std::fs::read(dir.join("pkg.deb")).unwrap(),
        deb_bytes("openssl", "1.0-2")
    );
    let mut names: Vec<String> = std::fs::read_dir(&kept_dir)
        .unwrap()
        .map(|d| d.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(
        names,
        vec![k.entries[0].dir.to_string(), "index.json".into()]
    );
    // Promoting again changes nothing (the entry is already kept).
    let st = store_of(&e);
    let before = e.kept();
    assert!(kept::promote(&st, &status_now(&e), MAX_KEPT_BYTES, NOW)
        .unwrap()
        .is_empty());
    assert_eq!(e.kept(), before);
}

#[test]
fn the_kept_limit_drops_the_oldest_after_the_index() {
    let e = env();
    assert_eq!(e.go().code, "saved");
    e.status(&[pkg("openssl", "1.0-2", "")]);
    let st = store_of(&e);
    let dropped = kept::promote(&st, &status_now(&e), 1, NOW).unwrap();
    assert_eq!(dropped, vec!["openssl:amd64".to_string()]);
    assert!(e.kept().entries.is_empty());
    let left: Vec<_> = std::fs::read_dir(e.o.store_dir.join("kept"))
        .unwrap()
        .map(|d| d.unwrap().file_name())
        .collect();
    assert_eq!(left, vec![std::ffi::OsString::from("index.json")]);
    // A package no longer installed loses its kept copy too.
    let e = env();
    assert_eq!(e.go().code, "saved");
    e.status(&[pkg("openssl", "1.0-2", "")]);
    let st = store_of(&e);
    kept::promote(&st, &status_now(&e), MAX_KEPT_BYTES, NOW).unwrap();
    assert_eq!(e.kept().entries.len(), 1);
    e.status(&[pkg("curl", "8.0-1", "")]);
    kept::promote(&st, &status_now(&e), MAX_KEPT_BYTES, NOW).unwrap();
    assert!(e.kept().entries.is_empty());
}

#[test]
fn old_copies_are_removed_by_the_rules() {
    let e = env();
    assert_eq!(e.go().code, "saved");
    let (c, d, f) = ("pp-20261129-0003", "pp-20261129-0004", "pp-20261129-0005");
    // A copy left while being written.
    put_record(&e, c, |l| l.state = LedgerState::Saving);
    // A restore of it started and did not end: kept for the restore by
    // hand, whatever its age or place.
    put_record(&e, d, |l| {
        l.diff_restore_begun = Some("2026-11-29T00:00:00Z".into());
        l.created_secs = 0;
    });
    // Closed and not latest.
    put_record(&e, f, |l| {
        l.state = LedgerState::Closed;
        l.closed_at = Some("2026-11-29T00:00:00Z".into());
    });
    // A directory without a record.
    mkdir(&e.plan_dir("pp-20261129-0006"), 0o700);
    let st = store_of(&e);
    kept::remove_old(&st, None, NOW, RETAIN_SECS).unwrap();
    for (id, there) in [
        (PLAN, true),
        (c, false),
        (d, true),
        (f, false),
        ("pp-20261129-0006", false),
    ] {
        assert_eq!(e.plan_dir(id).exists(), there, "{id}");
    }
    // Only plan ids are looked at.
    assert!(e.o.store_dir.join("latest").exists());
    assert!(e.o.store_dir.join("lock").exists());
    // `latest` past its 7 days goes, unless kept for the new save.
    let late = NOW + RETAIN_SECS;
    kept::remove_old(&st, Some(PLAN), late, RETAIN_SECS).unwrap();
    assert!(e.plan_dir(PLAN).exists());
    kept::remove_old(&st, None, late - 1, RETAIN_SECS).unwrap();
    assert!(e.plan_dir(PLAN).exists());
    kept::remove_old(&st, None, late, RETAIN_SECS).unwrap();
    assert!(!e.plan_dir(PLAN).exists());
    assert!(e.plan_dir(d).exists());
}

/// A record that cannot be read is never removed: it may be one in the
/// middle of a restore. A save goes on and says so in its journal line.
/// A record by the earlier name of the restore mark is still read.
#[test]
fn an_unreadable_record_is_never_removed() {
    let e = env();
    let bad = "pp-20261129-0007";
    let old = "pp-20261129-0008";
    mkdir(&e.plan_dir(bad), 0o700);
    write(
        &e.plan_dir(bad).join("ledger.json"),
        b"{\"v\": 1, \"x\"",
        0o600,
    );
    let out = e.go();
    assert_eq!(out.code, "saved");
    assert!(out
        .journal_line()
        .ends_with(&format!(" notes={}", kept::LEDGER_UNREADABLE_KEPT)));
    assert!(e.plan_dir(bad).exists());
    put_record(&e, old, |l| {
        l.diff_restore_begun = Some("2026-11-29T00:00:00Z".into());
        l.created_secs = 0;
    });
    let path = e.plan_dir(old).join("ledger.json");
    let text = String::from_utf8(std::fs::read(&path).unwrap()).unwrap();
    assert!(text.contains("\"diff_restore_begun\""));
    write(
        &path,
        text.replace("\"diff_restore_begun\"", "\"restore_started\"")
            .as_bytes(),
        0o600,
    );
    let st = store_of(&e);
    assert_eq!(
        kept::remove_old(&st, None, NOW, RETAIN_SECS).unwrap(),
        [bad.to_string()]
    );
    assert!(e.plan_dir(bad).exists());
    assert!(e.plan_dir(old).exists());
    assert!(kept::read_ledger(&st, old)
        .unwrap()
        .is_some_and(|l| l.diff_restore_begun.is_some()));
}

#[test]
fn a_host_with_dracut_is_never_saved() {
    let e = env();
    mkdir(&e.root.join("usr/sbin"), 0o755);
    std::fs::write(e.root.join("usr/sbin/dracut"), b"").unwrap();
    e.publish();
    let out = e.go_raw(&["pezate-diffbackup", "save", PLAN]);
    assert_eq!(
        (out.code, out.detail.as_deref()),
        ("diff_kernel_boot", Some("dracut")),
        "{out:?}"
    );
    assert!(!e.plan_dir(PLAN).exists());
    // A dracut package is enough too.
    let status =
        crate::dpkg_status::parse(status_text(&[pkg("dracut-core", "1-1", "")]).as_bytes())
            .unwrap();
    let bare = e.root.join("bare");
    mkdir(&bare, 0o755);
    assert!(dracut_present(&bare, &status));
    let none = crate::dpkg_status::parse(b"").unwrap();
    assert!(!dracut_present(&bare, &none));
    // A stock Ubuntu 24.04: `dracut-install` installed, its program and
    // snapd's file below `/usr/lib/dracut`, an empty `/etc/dracut.conf.d`:
    // no dracut, the same as the executor's gate.
    let stock =
        crate::dpkg_status::parse(status_text(&[pkg("dracut-install", "1-1", "")]).as_bytes())
            .unwrap();
    mkdir(&bare.join("usr/lib/dracut/dracut.conf.d"), 0o755);
    std::fs::write(bare.join("usr/lib/dracut/dracut-install"), b"").unwrap();
    std::fs::write(bare.join("usr/lib/dracut/dracut.conf.d/50-snapd.conf"), b"").unwrap();
    mkdir(&bare.join("etc/dracut.conf.d"), 0o755);
    assert!(!dracut_present(&bare, &stock));
    assert!(!dracut_present(&bare, &none));
    std::fs::write(bare.join("etc/dracut.conf.d/x.conf"), b"").unwrap();
    assert!(dracut_present(&bare, &none));
    for t in ["usr/local/bin/dracut", "etc/dracut.conf"] {
        let h = e.root.join(format!("h-{}", t.replace('/', "-")));
        mkdir(&h, 0o755);
        if let Some((d, _)) = t.rsplit_once('/') {
            mkdir(&h.join(d), 0o755);
        }
        std::fs::write(h.join(t), b"").unwrap();
        assert!(dracut_present(&h, &none), "{t}");
    }
}

#[test]
fn an_esp_with_boot_entries_is_never_saved() {
    let mid = "0123456789abcdef0123456789ABCDEF";
    let cases: [(&str, Option<&str>, bool); 14] = [
        ("boot/efi/EFI/ubuntu", None, false),
        // Unified kernel images (type #2 entries), any case.
        ("boot/efi/EFI/Linux", None, true),
        ("efi/efi/linux", None, true),
        // `/boot` itself: an extended boot loader partition, or the ESP.
        ("boot/loader/entries", None, true),
        ("boot/EFI/Linux", None, true),
        ("boot/LOADER/Entries", None, true),
        ("boot/grub", None, false),
        (
            "boot/efi/loader",
            Some("boot/efi/loader/loader.conf"),
            false,
        ),
        ("boot/efi/loader/entries", None, true),
        ("efi/loader/entries", None, true),
        ("boot/efi/0123456789abcdef0123456789ABCDEF", None, true),
        ("efi/0123456789abcdef0123456789abcdef", None, true),
        // Not a machine id: 31 digits, and a non-hex letter.
        ("boot/efi/0123456789abcdef0123456789abcde", None, false),
        ("boot/efi/0123456789abcdef0123456789abcdeg", None, false),
    ];
    for (dir, file, refused) in cases {
        let e = env();
        mkdir(&e.root.join("boot"), 0o755);
        mkdir(&e.root.join(dir), 0o755);
        if let Some(f) = file {
            write(&e.root.join(f), b"timeout 3\n", 0o644);
        }
        assert_eq!(esp_entries(&e.root), Ok(refused), "{dir}");
        let out = e.go();
        if refused {
            assert_eq!(
                (out.code, out.detail.as_deref()),
                ("diff_kernel_boot", Some("esp_entries")),
                "{dir}"
            );
        } else {
            assert_eq!(out.code, "saved", "{dir}");
        }
    }
    // A machine id as a plain file is not an entry directory.
    let e = env();
    mkdir(&e.root.join("efi"), 0o755);
    write(&e.root.join("efi").join(mid), b"", 0o644);
    assert_eq!(esp_entries(&e.root), Ok(false));
    // No ESP at all.
    let bare = env();
    assert_eq!(esp_entries(&bare.root), Ok(false));
    // An ESP directory that is a link is not followed: refused.
    let l = env();
    mkdir(&l.root.join("elsewhere/loader/entries"), 0o755);
    std::os::unix::fs::symlink("elsewhere", l.root.join("efi")).unwrap();
    assert_eq!(esp_entries(&l.root).err(), Some("esp_unreadable"));
    let out = l.go();
    assert_eq!(
        (out.code, out.detail.as_deref()),
        ("diff_kernel_boot", Some("esp_unreadable"))
    );
}

#[test]
fn a_reboot_does_not_change_the_boot_listing() {
    let e = env();
    let root = &e.root;
    mkdir(&root.join("boot/grub"), 0o755);
    write(&root.join("boot/vmlinuz-1"), b"k1", 0o600);
    write(&root.join("boot/initrd.img-1"), b"i1", 0o600);
    write(&root.join("boot/grub/grub.cfg"), b"menu", 0o644);
    write(
        &root.join("boot/grub/grubenv"),
        b"# GRUB Environment Block\n",
        0o644,
    );
    let a = listing_sha256(root).unwrap();
    // What a boot does: the environment block replaced (a new file
    // renamed over it, which moves the directory's times) and written
    // again in place, and a directory touched.
    std::thread::sleep(Duration::from_millis(20));
    write(
        &root.join("boot/grub/grubenv.new"),
        b"recordfail=1\n",
        0o644,
    );
    std::fs::rename(
        root.join("boot/grub/grubenv.new"),
        root.join("boot/grub/grubenv"),
    )
    .unwrap();
    assert_eq!(listing_sha256(root).unwrap(), a);
    write(&root.join("boot/grub/grubenv"), b"", 0o600);
    write(&root.join("boot/x"), b"", 0o600);
    std::fs::remove_file(root.join("boot/x")).unwrap();
    assert_eq!(listing_sha256(root).unwrap(), a);
    std::fs::remove_file(root.join("boot/grub/grubenv")).unwrap();
    assert_eq!(listing_sha256(root).unwrap(), a);
    // A kernel or an initrd changed: the listing changes.
    std::thread::sleep(Duration::from_millis(20));
    write(&root.join("boot/vmlinuz-1"), b"K1", 0o600);
    let b = listing_sha256(root).unwrap();
    assert_ne!(b, a);
    std::thread::sleep(Duration::from_millis(20));
    write(&root.join("boot/initrd.img-1"), b"I1", 0o600);
    assert_ne!(listing_sha256(root).unwrap(), b);
    // A directory named grubenv is listed as any other.
    let c = listing_sha256(root).unwrap();
    mkdir(&root.join("boot/grubenv"), 0o755);
    let d = listing_sha256(root).unwrap();
    assert_ne!(d, c);
    write(&root.join("boot/grubenv/vmlinuz-9"), b"k9", 0o600);
    let f = listing_sha256(root).unwrap();
    assert_ne!(f, d);
    // Only grub/grubenv and grub2/grubenv are left out: a file of that
    // name elsewhere is listed.
    write(&root.join("boot/x-grubenv-dir-grubenv"), b"", 0o600);
    let g = listing_sha256(root).unwrap();
    assert_ne!(g, f);
    mkdir(&root.join("boot/deep"), 0o755);
    let h = listing_sha256(root).unwrap();
    write(&root.join("boot/deep/grubenv"), b"x", 0o600);
    assert_ne!(listing_sha256(root).unwrap(), h);
    let i = listing_sha256(root).unwrap();
    mkdir(&root.join("boot/grub2"), 0o755);
    let j = listing_sha256(root).unwrap();
    assert_ne!(j, i);
    write(&root.join("boot/grub2/grubenv"), b"recordfail=1\n", 0o644);
    assert_eq!(listing_sha256(root).unwrap(), j);
    std::os::unix::fs::symlink("../grub2/grubenv", root.join("boot/grub/grubenv")).unwrap();
    assert_eq!(listing_sha256(root).unwrap(), j);
}

#[test]
fn the_boot_listing_follows_every_change() {
    let e = env();
    let root = &e.root;
    let missing = listing_sha256(root).unwrap();
    mkdir(&root.join("boot/grub"), 0o755);
    write(&root.join("boot/vmlinuz-1"), b"k1", 0o600);
    write(&root.join("boot/vmlinuz-2"), b"k2", 0o600);
    write(&root.join("boot/grub/grub.cfg"), b"menu", 0o644);
    std::os::unix::fs::symlink("vmlinuz-1", root.join("boot/vmlinuz")).unwrap();
    let a = listing_sha256(root).unwrap();
    assert_ne!(a, missing);
    assert_eq!(listing_sha256(root).unwrap(), a);
    // A link pointed elsewhere.
    std::fs::remove_file(root.join("boot/vmlinuz")).unwrap();
    std::os::unix::fs::symlink("vmlinuz-2", root.join("boot/vmlinuz")).unwrap();
    let b = listing_sha256(root).unwrap();
    assert_ne!(b, a);
    // A file written again with the same size.
    std::thread::sleep(Duration::from_millis(20));
    write(&root.join("boot/grub/grub.cfg"), b"MENU", 0o644);
    let c = listing_sha256(root).unwrap();
    assert_ne!(c, b);
    // A mode.
    mode(&root.join("boot/vmlinuz-2"), 0o644);
    assert_ne!(listing_sha256(root).unwrap(), c);
    // The save records it.
    let saved = env();
    mkdir(&saved.root.join("boot"), 0o755);
    write(&saved.root.join("boot/initrd.img"), b"i", 0o600);
    assert_eq!(saved.go().code, "saved");
    assert_eq!(
        saved.ledger(PLAN).boot_sha256,
        listing_sha256(&saved.root).unwrap()
    );
    // /boot as a link is refused.
    let l = env();
    mkdir(&l.root.join("elsewhere"), 0o755);
    std::os::unix::fs::symlink("elsewhere", l.root.join("boot")).unwrap();
    assert_eq!(listing_sha256(&l.root).err(), Some("boot_not_directory"));
    let out = l.go();
    assert_eq!(
        (out.code, out.detail.as_deref()),
        ("diff_kernel_boot", Some("boot_not_directory"))
    );
}

#[test]
fn a_save_waits_for_dpkgs_updates() {
    let e = env();
    mkdir(&e.root.join("dpkg/updates"), 0o755);
    write(&e.root.join("dpkg/updates/0001"), b"Package: x\n", 0o644);
    let out = e.go();
    assert_eq!(
        (out.code, out.detail.as_deref()),
        ("status_unreadable", Some("dpkg_updates_pending")),
        "{out:?}"
    );
    assert!(out.wrote_result);
    std::fs::remove_file(e.root.join("dpkg/updates/0001")).unwrap();
    assert_eq!(e.go().code, "saved");
}

#[test]
fn gpgv_runs_as_its_own_user_below_the_plans_base() {
    let e = env();
    let (uid, gid) = me();
    let passwd = e.root.join("passwd-gpgv");
    let group = e.root.join("group-gpgv");
    let put = |text: &str| write(&passwd, text.as_bytes(), 0o644);
    let groups = |text: &str| write(&group, text.as_bytes(), 0o644);
    let account = || gpgv_home::account(&passwd, &group);
    groups("pezate-gpgv:x:992:\npezate-exec:x:993:\n");
    put("root:x:0:0::/:/bin/sh\n");
    assert_eq!(account().err(), Some("gpgv_user_missing"));
    put("pezate-gpgv:x:0:0::/:/usr/sbin/nologin\n");
    assert_eq!(account().err(), Some("gpgv_user_invalid"));
    put("pezate-gpgv:x:991:991::/:/usr/sbin/nologin\npezate-exec:x:991:991::/:/usr/sbin/nologin\n");
    assert_eq!(account().err(), Some("gpgv_user_invalid"));
    // The primary gid must be the group's gid of the same name.
    put("pezate-gpgv:x:991:994::/nonexistent:/usr/sbin/nologin\n");
    assert_eq!(account().err(), Some("gpgv_group_mismatch"));
    groups("pezate-exec:x:993:\n");
    put("pezate-gpgv:x:991:992::/nonexistent:/usr/sbin/nologin\n");
    assert_eq!(account().err(), Some("gpgv_group_mismatch"));
    // Never the executor's gid (in either file) nor the overflow group.
    groups("pezate-gpgv:x:993:\npezate-exec:x:993:\n");
    put("pezate-gpgv:x:991:993::/nonexistent:/usr/sbin/nologin\n");
    assert_eq!(account().err(), Some("gpgv_group_invalid"));
    groups("pezate-gpgv:x:995:\n");
    put("pezate-gpgv:x:991:995::/nonexistent:/usr/sbin/nologin\npezate-exec:x:990:995::/:/usr/sbin/nologin\n");
    assert_eq!(account().err(), Some("gpgv_group_invalid"));
    groups("pezate-gpgv:x:65534:\n");
    put("pezate-gpgv:x:991:65534::/nonexistent:/usr/sbin/nologin\n");
    assert_eq!(account().err(), Some("gpgv_group_invalid"));
    groups("pezate-gpgv:x:992:\npezate-exec:x:993:\n");
    put("pezate-gpgv:x:991:992::/nonexistent:/usr/sbin/nologin\n");
    let user = account().unwrap();
    assert_eq!((user.uid, user.gid), (991, 992));

    let run = e.root.join("run");
    let mk = |m: u32| mkdir(&run, m);
    // Missing, then a mode other than the fixed one (the old 0711 too).
    assert_eq!(
        GpgvBase::make(&run, uid, gid, PLAN).err(),
        Some("gpgv_base_missing")
    );
    for m in [0o700, 0o711, 0o750] {
        mk(m);
        assert_eq!(
            GpgvBase::make(&run, uid, gid, PLAN).err(),
            Some("gpgv_base_unsafe"),
            "{m:o}"
        );
    }
    mk(BASE_MODE);
    assert_eq!(BASE_MODE, 0o710);
    assert_eq!(
        GpgvBase::make(&run, uid.wrapping_add(1), gid, PLAN).err(),
        Some("gpgv_base_unsafe")
    );
    // Another group than the gpgv user's.
    assert_eq!(
        GpgvBase::make(&run, uid, gid.wrapping_add(1), PLAN).err(),
        Some("gpgv_base_unsafe")
    );
    assert!(!run.join(PLAN).exists());
    for bad in ["../x", "pp-1/x", "pp-2026\\x", ""] {
        assert_eq!(
            GpgvBase::make(&run, uid, gid, bad).err(),
            Some("gpgv_base_plan_id"),
            "{bad}"
        );
    }
    // Left by a run that stopped: removed first.
    mkdir(&run.join(PLAN).join("gpgv/call-1"), 0o700);
    write(&run.join(PLAN).join("gpgv/call-1/x"), b"x", 0o600);
    let base = GpgvBase::make(&run, uid, gid, PLAN).unwrap();
    assert_eq!(base.path, run.join(PLAN).join("gpgv"));
    for p in [run.join(PLAN), base.path.clone()] {
        let m = std::fs::symlink_metadata(&p).unwrap();
        assert!(m.is_dir());
        assert_eq!((m.mode() & 0o7777, m.uid(), m.gid()), (BASE_MODE, uid, gid));
    }
    assert_eq!(std::fs::read_dir(&base.path).unwrap().count(), 0);
    drop(base);
    assert!(!run.join(PLAN).exists());
    assert!(run.exists());
    // A link where the plan's directory goes is removed, not followed.
    mkdir(&e.root.join("target"), 0o755);
    write(&e.root.join("target/keep"), b"k", 0o644);
    std::os::unix::fs::symlink(e.root.join("target"), run.join(PLAN)).unwrap();
    let base = GpgvBase::make(&run, uid, gid, PLAN).unwrap();
    drop(base);
    assert!(e.root.join("target/keep").exists());
    // What another user left in a home (directories its owner may not
    // write: 0500 stands for "not ours"), nested, with files and a link:
    // the end of the call removes it all, giving each directory back.
    let leave = |base: &GpgvBase| {
        let home = base.path.join("call-2");
        let deep = home.join("a/b");
        mkdir(&deep, 0o700);
        write(&home.join("a/f"), b"x", 0o600);
        write(&deep.join("g"), b"y", 0o400);
        std::os::unix::fs::symlink(e.root.join("target"), deep.join("l")).unwrap();
        for d in [deep.clone(), home.join("a"), home.clone()] {
            mode(&d, 0o500);
        }
    };
    let base = GpgvBase::make(&run, uid, gid, PLAN).unwrap();
    leave(&base);
    assert_eq!(base.finish(), Ok(()));
    assert!(!run.join(PLAN).exists());
    assert!(e.root.join("target/keep").exists());
    // The same tree left by a run that stopped: removed before the next.
    let base = GpgvBase::make(&run, uid, gid, PLAN).unwrap();
    leave(&base);
    std::mem::forget(base);
    let base = GpgvBase::make(&run, uid, gid, PLAN).unwrap();
    assert_eq!(std::fs::read_dir(&base.path).unwrap().count(), 0);
    assert_eq!(base.finish(), Ok(()));
    // Beyond the depth bound: refused with its word, not ignored.
    let base = GpgvBase::make(&run, uid, gid, PLAN).unwrap();
    let mut p = base.path.clone();
    for _ in 0..gpgv_home::MAX_CLEANUP_DEPTH + 2 {
        p = p.join("d");
    }
    mkdir(&p, 0o700);
    assert_eq!(base.finish(), Err(gpgv_home::CLEANUP_FAILED));
    std::fs::remove_dir_all(run.join(PLAN)).unwrap();
}

#[test]
fn a_child_and_its_group_are_stopped_at_the_limit() {
    let e = env();
    let pid_file = e.root.join("pgid");
    let script = |ignore_term: bool| {
        let trap = if ignore_term { "trap '' TERM; " } else { "" };
        let mut c = std::process::Command::new("/bin/sh");
        c.arg("-c")
            .arg(format!(
                "{trap}echo $$ > {}; sleep 30 & sleep 30",
                pid_file.display()
            ))
            .stdin(std::process::Stdio::null());
        c
    };
    for ignore_term in [false, true] {
        let started = Instant::now();
        let r = run_bounded(
            script(ignore_term),
            Duration::from_millis(500),
            Duration::from_millis(300),
            Duration::from_secs(5),
        );
        assert_eq!(r, Err(InstallError::Timeout));
        assert!(started.elapsed() < Duration::from_secs(10));
        let pgid: i32 = std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let g = rustix::process::Pid::from_raw(pgid).unwrap();
        assert!(!group_alive(g), "the group of {pgid} is still there");
    }
    let ok = std::process::Command::new("/bin/true");
    assert_eq!(
        run_bounded(ok, Duration::from_secs(5), Duration::ZERO, Duration::ZERO),
        Ok(())
    );
    // A normal exit that leaves a member of the group behind: the member
    // is stopped and the run fails.
    for exit in ["exit 0", "exit 1"] {
        let mut c = std::process::Command::new("/bin/sh");
        c.arg("-c")
            .arg(format!(
                "echo $$ > {}; sleep 30 </dev/null >/dev/null 2>&1 & {exit}",
                pid_file.display()
            ))
            .stdin(std::process::Stdio::null());
        let started = Instant::now();
        assert_eq!(
            run_bounded(
                c,
                Duration::from_secs(5),
                Duration::ZERO,
                Duration::from_secs(5)
            ),
            Err(InstallError::GroupLeft),
            "{exit}"
        );
        assert!(started.elapsed() < Duration::from_secs(10));
        let pgid: i32 = std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let g = rustix::process::Pid::from_raw(pgid).unwrap();
        assert!(!group_alive(g), "the group of {pgid} is still there");
    }
    let bad = std::process::Command::new("/bin/false");
    assert_eq!(
        run_bounded(bad, Duration::from_secs(5), Duration::ZERO, Duration::ZERO),
        Err(InstallError::Failed)
    );
}

#[test]
fn dpkg_needs_a_real_lock() {
    // Refused before anything is started.
    assert_eq!(
        SystemDpkg.install(&Held::fake(), &[PathBuf::from("/nonexistent.deb")]),
        Err(InstallError::Spawn)
    );
    assert!(!Held::fake().is_real());
}

#[test]
fn status_flags_close_on_odd_values() {
    let s = crate::dpkg_status::parse(
        b"Package: a\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1\n\
          Essential: maybe\nProtected: no\n\n",
    )
    .unwrap();
    let p = &s[&("a".to_string(), "amd64".to_string())];
    assert!(p.facts.essential && !p.facts.protected);
    assert_eq!(crate::dpkg_status::source_name(Some(""), "a"), "a");
    assert_eq!(crate::dpkg_status::source_name(Some("b (1)"), "a"), "b");
}

#[test]
fn a_conffile_path_in_another_form_is_not_copied() {
    let e = env();
    write(
        &e.o.dpkg_info.join("openssl.conffiles"),
        b"/etc/ssl//openssl.cnf\n",
        0o644,
    );
    let out = e.go();
    assert_eq!(out.words, vec!["diff_conffile_unsupported"], "{out:?}");
}

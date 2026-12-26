// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

struct Tree(PathBuf);

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Tree {
    /// A small `/boot` and module directory, as on a top-level btrfs host
    /// (a kernel, an initrd, GRUB's directory, the ESP's mount point).
    fn new(tag: &str) -> Tree {
        let root =
            std::env::temp_dir().join(format!("pezate-bootinv-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for d in [
            "boot/grub/x86_64-efi",
            "boot/efi",
            "usr/lib/modules/6.8.0-48-generic",
        ] {
            fs::create_dir_all(root.join(d)).unwrap();
        }
        let t = Tree(root);
        t.write("boot/vmlinuz-6.8.0-48-generic", b"kernel");
        t.write("boot/initrd.img-6.8.0-48-generic", b"initrd");
        t.write("boot/grub/grub.cfg", b"menuentry");
        t.write("boot/grub/grubenv", b"# GRUB Environment Block\n");
        t.write("boot/grub/x86_64-efi/normal.mod", b"mod");
        std::os::unix::fs::symlink("vmlinuz-6.8.0-48-generic", t.0.join("boot/vmlinuz")).unwrap();
        t
    }

    fn write(&self, rel: &str, bytes: &[u8]) {
        fs::write(self.0.join(rel), bytes).unwrap();
    }

    fn look(&self) -> Result<String, &'static str> {
        self.look_full().map(|l| l.summary)
    }

    fn look_full(&self) -> Result<BootInventory, &'static str> {
        inventory(&self.0, LIMITS).map_err(|e| e.code)
    }

    /// Set a file's modification time, so that a rewrite of the same size
    /// is seen whatever the file system's time granularity.
    fn touch(&self, rel: &str, secs: u64) {
        let f = fs::OpenOptions::new()
            .write(true)
            .open(self.0.join(rel))
            .unwrap();
        f.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(secs))
            .unwrap();
    }
}

#[test]
fn an_unchanged_boot_gives_the_same_summary() {
    let t = Tree::new("same");
    let a = t.look().unwrap();
    assert!(pezate_plan_model::is_sha256(&a), "{a}");
    assert_eq!(t.look().unwrap(), a);
}

#[test]
fn a_changed_an_added_and_a_removed_file_each_change_it() {
    let t = Tree::new("changes");
    let a = t.look().unwrap();
    // Changed: the same size, another time.
    t.write("boot/initrd.img-6.8.0-48-generic", b"INITRD");
    t.touch("boot/initrd.img-6.8.0-48-generic", 1_000_000);
    let b = t.look().unwrap();
    assert_ne!(a, b);
    // Added, as a kernel installed outside pezate would.
    t.write("boot/vmlinuz-6.8.0-50-generic", b"kernel");
    let c = t.look().unwrap();
    assert_ne!(b, c);
    // Removed.
    fs::remove_file(t.0.join("boot/vmlinuz-6.8.0-50-generic")).unwrap();
    let d = t.look().unwrap();
    assert_ne!(c, d);
    // Deeper in GRUB's directory too.
    t.write("boot/grub/x86_64-efi/extra.mod", b"mod");
    assert_ne!(t.look().unwrap(), d);
}

#[test]
fn a_new_module_directory_changes_it() {
    let t = Tree::new("modules");
    let a = t.look().unwrap();
    fs::create_dir(t.0.join("usr/lib/modules/0.0.0-test")).unwrap();
    assert_ne!(t.look().unwrap(), a);
}

#[test]
fn the_esp_grubenv_and_hidden_module_directories_are_left_out() {
    let t = Tree::new("left-out");
    let a = t.look().unwrap();
    // Inside the ESP's mount point: never entered.
    t.write("boot/efi/anything", b"x");
    assert_eq!(t.look().unwrap(), a);
    // GRUB's environment block, rewritten by GRUB and the boot scripts.
    t.write(
        "boot/grub/grubenv",
        b"# GRUB Environment Block\nrecordfail=1\n",
    );
    t.touch("boot/grub/grubenv", 2_000_000);
    assert_eq!(t.look().unwrap(), a);
    // The same block where GRUB is installed as grub2 (Fedora, openSUSE).
    fs::create_dir(t.0.join("boot/grub2")).unwrap();
    t.write("boot/grub2/grubenv", b"# GRUB Environment Block\n");
    let g = t.look().unwrap();
    assert_ne!(g, a, "the new directory is listed");
    t.write(
        "boot/grub2/grubenv",
        b"# GRUB Environment Block\nsaved_entry=x\n",
    );
    t.touch("boot/grub2/grubenv", 2_000_000);
    assert_eq!(t.look().unwrap(), g);
    fs::remove_dir_all(t.0.join("boot/grub2")).unwrap();
    assert_eq!(t.look().unwrap(), a);
    // `lib` a link (a merged /usr): a fixed mark, never followed.
    std::os::unix::fs::symlink("usr/lib", t.0.join("lib")).unwrap();
    let b = t.look().unwrap();
    assert_eq!(t.look().unwrap(), b);
}

#[test]
fn only_the_exact_grubenv_paths_are_left_out() {
    let t = Tree::new("grubenv-exact");
    let a = t.look().unwrap();
    // Another file of the same name elsewhere is looked at.
    t.write("boot/grubenv", b"x");
    let b = t.look().unwrap();
    assert_ne!(a, b);
    fs::create_dir(t.0.join("boot/grub2x")).unwrap();
    let c = t.look().unwrap();
    t.write("boot/grub2x/grubenv", b"x");
    assert_ne!(t.look().unwrap(), c);
    fs::create_dir_all(t.0.join("boot/grub/grub2")).unwrap();
    let d = t.look().unwrap();
    t.write("boot/grub/grub2/grubenv", b"x");
    assert_ne!(t.look().unwrap(), d);
    assert_eq!(
        GRUBENV,
        [&b"boot/grub/grubenv"[..], &b"boot/grub2/grubenv"[..]]
    );
}

#[test]
fn links_are_recorded_not_followed() {
    let t = Tree::new("links");
    let a = t.look().unwrap();
    // A link pointing elsewhere: its target's change is not followed, the
    // link itself is listed.
    std::os::unix::fs::symlink("/etc/hostname", t.0.join("boot/outside")).unwrap();
    let b = t.look().unwrap();
    assert_ne!(a, b);
    assert_eq!(t.look().unwrap(), b);
    // `/boot` itself a link: not looked at.
    let u = Tree::new("links-boot");
    fs::rename(u.0.join("boot"), u.0.join("real-boot")).unwrap();
    std::os::unix::fs::symlink("real-boot", u.0.join("boot")).unwrap();
    assert_eq!(u.look(), Err(BOOT_MISSING));
}

#[test]
fn no_boot_or_past_the_bounds_tells_nothing() {
    let t = Tree::new("bounds");
    fs::remove_dir_all(t.0.join("boot")).unwrap();
    assert_eq!(t.look(), Err(BOOT_MISSING));
    let t = Tree::new("bounds-2");
    let few = Limits {
        entries: 3,
        depth: 16,
    };
    assert_eq!(
        inventory(&t.0, few).map(|l| l.summary).map_err(|e| e.code),
        Err(LIMITS_REACHED)
    );
    let shallow = Limits {
        entries: 100,
        depth: 1,
    };
    assert_eq!(
        inventory(&t.0, shallow)
            .map(|l| l.summary)
            .map_err(|e| e.code),
        Err(LIMITS_REACHED)
    );
}

#[test]
fn a_directory_that_may_not_be_read_is_marked() {
    use std::os::unix::fs::PermissionsExt;
    let t = Tree::new("closed");
    let dir = t.0.join("boot/grub/x86_64-efi");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o000)).unwrap();
    // As root, the mode does not keep it closed; nothing to check then.
    let closed = fs::read_dir(&dir).is_err();
    let a = t.look_full();
    let b = t.look_full();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    if closed {
        // Marked and told beside the summary; the look goes on.
        let a = a.unwrap();
        assert!(a.partial);
        assert_eq!(b.unwrap(), a);
        // Readable again: another summary, and no mark.
        let c = t.look_full().unwrap();
        assert_ne!(c.summary, a.summary);
        assert!(!c.partial);
    }
}

#[test]
fn a_whole_look_without_a_mark_is_not_partial() {
    let t = Tree::new("whole");
    let a = t.look_full().unwrap();
    assert!(!a.partial);
    assert!(pezate_plan_model::is_sha256(&a.summary));
}

#[test]
fn a_hidden_module_directory_does_not_make_it_partial() {
    use std::os::unix::fs::PermissionsExt;
    let t = Tree::new("modules-hidden");
    let dir = t.0.join("usr/lib/modules");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o000)).unwrap();
    let closed = fs::read_dir(&dir).is_err();
    let a = t.look_full();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    if closed {
        // The executor's unit hides these always: a mark there is not a
        // part of /boot left unseen.
        assert!(!a.unwrap().partial);
    }
}

#[test]
fn an_entry_whose_stat_is_refused_is_marked_and_other_errors_fail() {
    // A listed entry whose stat is refused cannot be made without
    // privileges (the listing reopens the directory, which needs the same
    // search permission), so the decision is checked on its own.
    assert!(matches!(stat_failed(Errno::NOENT), Ok(Looked::Gone)));
    assert!(matches!(stat_failed(Errno::ACCESS), Ok(Looked::Denied)));
    assert!(matches!(stat_failed(Errno::PERM), Ok(Looked::Denied)));
    for e in [Errno::IO, Errno::NOTDIR, Errno::LOOP, Errno::NAMETOOLONG] {
        assert_eq!(stat_failed(e).err().map(|h| h.code), Some(UNREADABLE));
    }
}

/// A stat of `lost+found` as `mke2fs` leaves it on the device `dev`:
/// root's, mode 0700. Taken from a real directory, then set.
fn lost_found_stat(t: &Tree, dev: u64) -> rfs::Stat {
    let mut st = rfs::stat(t.0.join("boot/grub")).unwrap();
    st.st_mode = (st.st_mode & !0o7777) | 0o700;
    st.st_uid = 0;
    st.st_gid = 0;
    st.st_dev = dev;
    st
}

#[test]
fn only_roots_closed_lost_found_on_boots_device_is_skipped() {
    let t = Tree::new("lf-rule");
    let dev = 7;
    let st = lost_found_stat(&t, dev);
    assert!(skip_lost_found(b"lost+found", &st, dev));
    // Each condition false in turn.
    assert!(!skip_lost_found(b"lost+found2", &st, dev));
    assert!(!skip_lost_found(b"Lost+found", &st, dev));
    let mut s = st;
    s.st_mode = (s.st_mode & !0o170000) | 0o100000; // a regular file
    assert!(!skip_lost_found(b"lost+found", &s, dev));
    assert!(!skip_lost_found(b"lost+found", &st, dev + 1));
    let mut s = st;
    s.st_dev = dev + 1;
    assert!(!skip_lost_found(b"lost+found", &s, dev));
    let mut s = st;
    s.st_uid = 1000;
    assert!(!skip_lost_found(b"lost+found", &s, dev));
    for bits in [0o040, 0o010, 0o004, 0o001, 0o750, 0o705] {
        let mut s = st;
        s.st_mode = (s.st_mode & !0o777) | bits;
        assert!(!skip_lost_found(b"lost+found", &s, dev), "{bits:o}");
    }
}

#[test]
fn a_skipped_lost_found_entry_records_its_times_mode_and_owner() {
    let t = Tree::new("lf-fields");
    let st = lost_found_stat(&t, 7);
    let a = lost_found_fields(&st);
    assert!(a.iter().any(|f| f == b"lostfound"));
    assert!(!a.iter().any(|f| f == b"unreadable"));
    assert_eq!(lost_found_fields(&st), a);
    let changed = [
        |s: &mut rfs::Stat| s.st_mtime += 1,
        |s: &mut rfs::Stat| s.st_mtime_nsec = (s.st_mtime_nsec + 1) % 1_000_000_000,
        |s: &mut rfs::Stat| s.st_ctime += 1,
        |s: &mut rfs::Stat| s.st_ctime_nsec = (s.st_ctime_nsec + 1) % 1_000_000_000,
        |s: &mut rfs::Stat| s.st_mode ^= 0o100,
        |s: &mut rfs::Stat| s.st_uid += 1,
        |s: &mut rfs::Stat| s.st_gid += 1,
    ];
    for (i, change) in changed.iter().enumerate() {
        let mut s = st;
        change(&mut s);
        assert_ne!(lost_found_fields(&s), a, "change {i}");
    }
}

#[test]
fn a_lost_found_not_roots_is_walked_as_any_directory() {
    use std::os::unix::fs::PermissionsExt;
    let t = Tree::new("lf-walk");
    let lf = t.0.join("boot/lost+found");
    fs::create_dir(&lf).unwrap();
    fs::set_permissions(&lf, fs::Permissions::from_mode(0o700)).unwrap();
    t.write("boot/lost+found/#12", b"x");
    let a = t.look_full().unwrap();
    assert!(!a.partial);
    // Owned by the test's user, not uid 0 (unless run as root): entered,
    // so a change inside is seen through the file's own entry.
    let st = rfs::stat(&lf).unwrap();
    if st.st_uid != 0 {
        t.write("boot/lost+found/#12", b"y");
        t.touch("boot/lost+found/#12", 1);
        assert_ne!(t.look().unwrap(), a.summary);
        // Closed to its owner too: marked and partial, as today.
        fs::set_permissions(&lf, fs::Permissions::from_mode(0o000)).unwrap();
        let closed = fs::read_dir(&lf).is_err();
        let b = t.look_full();
        fs::set_permissions(&lf, fs::Permissions::from_mode(0o700)).unwrap();
        if closed {
            assert!(b.unwrap().partial);
        }
    }
}

#[test]
fn every_code_is_one_the_executor_keeps() {
    for code in [BOOT_MISSING, UNREADABLE, LIMITS_REACHED, UNSTABLE] {
        assert!(pezate_exec::BOOT_LOOK_FAILURES.contains(&code), "{code}");
    }
}

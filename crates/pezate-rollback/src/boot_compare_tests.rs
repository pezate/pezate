// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Gate 3 on test trees in a temporary directory: a fake `/` with `boot`
//! and the snapshot's `.snapshots/<N>/snapshot/boot`. The btrfs checks
//! (subvolume root, read-only, inode numbers) are off: a test tree is not
//! btrfs.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use super::*;

const N: u32 = 42;

struct Root(PathBuf);

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl Root {
    fn put(&self, rel: &str, bytes: impl AsRef<[u8]>) {
        let p = self.0.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, bytes).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    }

    fn link(&self, target: &str, rel: &str) {
        let p = self.0.join(rel);
        let _ = std::fs::remove_file(&p);
        std::os::unix::fs::symlink(target, p).unwrap();
    }

    fn rm(&self, rel: &str) {
        let p = self.0.join(rel);
        if std::fs::symlink_metadata(&p).unwrap().is_dir() {
            std::fs::remove_dir_all(p).unwrap();
        } else {
            std::fs::remove_file(p).unwrap();
        }
    }

    /// The snapshot `N` taken now: a copy of `boot`, with an empty `efi`.
    fn snapshot(&self) {
        let to = self.0.join(format!(".snapshots/{N}/snapshot/boot"));
        let _ = std::fs::remove_dir_all(&to);
        crate::boot::tests::copy_tree(&self.0.join("boot"), &to);
        std::fs::remove_dir_all(to.join("efi")).unwrap();
        std::fs::create_dir(to.join("efi")).unwrap();
    }

    fn compare_with(&self, limits: Limits) -> Result<Compared, &'static str> {
        let o = Options {
            root: &self.0,
            subvolume_checks: false,
            limits,
            root_fsid: None,
        };
        compare(&o, N)
    }

    fn compare(&self) -> Result<Compared, &'static str> {
        self.compare_with(LIMITS)
    }

    /// What changed; `Ok(vec![])` when the same.
    fn changed(&self) -> Result<Vec<&'static str>, &'static str> {
        self.compare().map(|c| c.changed)
    }
}

fn grubenv(lines: &str) -> Vec<u8> {
    let mut v = format!("{GRUBENV_HEADER}{lines}").into_bytes();
    v.resize(GRUBENV_SIZE, b'#');
    v
}

/// A `/boot` like Ubuntu's, and the snapshot taken of it.
fn root(tag: &str) -> Root {
    let p = std::env::temp_dir().join(format!("pezate-g3-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    let r = Root(p);
    r.put("boot/vmlinuz-6.8.0-31-generic", "kernel 31");
    r.put("boot/initrd.img-6.8.0-31-generic", "initrd 31");
    r.put("boot/System.map-6.8.0-31-generic", "map");
    r.put("boot/config-6.8.0-31-generic", "config");
    r.link("vmlinuz-6.8.0-31-generic", "boot/vmlinuz");
    r.link("initrd.img-6.8.0-31-generic", "boot/initrd.img");
    r.put("boot/grub/grub.cfg", "menuentry 'Ubuntu' {}\n");
    r.put("boot/grub/x86_64-efi/normal.mod", "mod");
    r.put("boot/grub/grubenv", grubenv("recordfail=1\n"));
    r.put("boot/efi/EFI/ubuntu/grub.cfg", "esp");
    r.snapshot();
    r
}

#[test]
fn the_same_boot_passes() {
    let r = root("same");
    let c = r.compare().unwrap();
    assert!(c.changed.is_empty());
    assert_eq!(c.before, c.now);
    assert!(pezate_plan_model::is_sha256(&c.before.hash));
    // The root, 4 files, 2 links, grub/ with grub.cfg, x86_64-efi/ and
    // its module, efi; grubenv holds only recordfail, so it counts as none.
    assert_eq!(c.before.entries, 12);
    // Run again: the same summary.
    assert_eq!(r.compare().unwrap(), c);
}

#[test]
fn one_changed_byte_is_found() {
    for (file, kind) in [
        ("boot/vmlinuz-6.8.0-31-generic", "kernel"),
        ("boot/initrd.img-6.8.0-31-generic", "initrd"),
        ("boot/System.map-6.8.0-31-generic", "kernel"),
        ("boot/grub/grub.cfg", "grub_cfg"),
        ("boot/grub/x86_64-efi/normal.mod", "grub_files"),
    ] {
        let r = root(&format!("byte-{kind}"));
        let mut b = std::fs::read(r.0.join(file)).unwrap();
        b[0] ^= 1;
        r.put(file, b);
        let c = r.compare().unwrap();
        assert_eq!(c.changed, [kind], "{file}");
        assert_ne!(c.before.hash, c.now.hash, "{file}");
        assert_eq!(c.before.entries, c.now.entries, "{file}");
    }
}

#[test]
fn a_changed_mode_or_owner_is_found() {
    let r = root("mode");
    std::fs::set_permissions(
        r.0.join("boot/initrd.img-6.8.0-31-generic"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    assert_eq!(r.changed(), Ok(vec!["initrd"]));
    // `/boot` itself.
    let r = root("mode-root");
    std::fs::set_permissions(r.0.join("boot"), std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(r.changed(), Ok(vec!["boot_other"]));
}

#[test]
fn an_added_and_a_removed_file_are_found() {
    let r = root("added");
    r.put("boot/vmlinuz-6.8.0-99-generic", "kernel 99");
    r.put("boot/initrd.img-6.8.0-99-generic", "initrd 99");
    let c = r.compare().unwrap();
    assert_eq!(c.changed, ["kernel", "initrd"]);
    assert_eq!(c.now.entries, c.before.entries + 2);

    let r = root("removed");
    r.rm("boot/config-6.8.0-31-generic");
    let c = r.compare().unwrap();
    assert_eq!(c.changed, ["kernel"]);
    assert_eq!(c.now.entries + 1, c.before.entries);

    // Anything else, and a new directory.
    let r = root("other");
    r.put("boot/notes/readme", "x");
    assert_eq!(r.changed(), Ok(vec!["boot_other"]));
    // A file emptied: same name, another size.
    let r = root("emptied");
    r.put("boot/grub/grub.cfg", "");
    assert_eq!(r.changed(), Ok(vec!["grub_cfg"]));
}

#[test]
fn links_are_compared_and_never_followed() {
    // The link now points at another kernel.
    let r = root("link-target");
    r.put("boot/vmlinuz-6.8.0-99-generic", "kernel 99");
    r.snapshot();
    r.link("vmlinuz-6.8.0-99-generic", "boot/vmlinuz");
    assert_eq!(r.changed(), Ok(vec!["kernel"]));
    // A link of another name to an initrd counts as an initrd.
    let r = root("link-name");
    r.link("initrd.img-6.8.0-31-generic", "boot/fallback");
    assert_eq!(r.changed(), Ok(vec!["initrd"]));
    // A link put in place of a directory of the snapshot.
    let r = root("link-dir");
    r.rm("boot/grub/x86_64-efi");
    r.link("/boot/grub", "boot/grub/x86_64-efi");
    assert_eq!(r.changed(), Ok(vec!["grub_files"]));
    // A link to a file instead of the file.
    let r = root("link-file");
    r.rm("boot/config-6.8.0-31-generic");
    r.link(
        "System.map-6.8.0-31-generic",
        "boot/config-6.8.0-31-generic",
    );
    assert_eq!(r.changed(), Ok(vec!["kernel"]));
}

#[test]
fn a_link_that_may_leave_boot_is_compare_failed() {
    // What it points at is never compared, so it is never the same.
    let r = root("link-out");
    r.put("outside", "one");
    r.link("../outside", "boot/elsewhere");
    r.snapshot();
    assert_eq!(r.compare(), Err("link_outside"));
    // Only in the snapshot, or deeper down.
    let r = root("link-out-snap");
    r.link(
        "/etc/passwd",
        &format!(".snapshots/{N}/snapshot/boot/grub/x"),
    );
    assert_eq!(r.compare(), Err("link_outside"));
    // A dangling link inside is compared as a link.
    let r = root("link-in");
    r.link("../vmlinuz-6.8.0-31-generic", "boot/grub/kernel");
    r.link("/boot/grub/missing", "boot/grub/gone");
    assert_eq!(r.changed(), Ok(vec!["grub_files"]));
}

#[test]
fn link_targets_are_read_by_their_components() {
    for (path, target) in [
        ("vmlinuz", "vmlinuz-6.8.0-31-generic"),
        ("vmlinuz", "./vmlinuz-6.8.0-31-generic"),
        ("vmlinuz", "/boot/vmlinuz-6.8.0-31-generic"),
        ("vmlinuz", "//boot//./vmlinuz"),
        ("vmlinuz", "/boot"),
        ("vmlinuz", "."),
        ("grub/x", "../vmlinuz"),
        ("grub/fonts/x", "../../vmlinuz"),
        ("grub/fonts/x", "../x86_64-efi/normal.mod"),
    ] {
        assert!(
            link_inside(path.as_bytes(), target.as_bytes()),
            "{path} {target}"
        );
    }
    for (path, target) in [
        ("vmlinuz", "../vmlinuz"),
        ("vmlinuz", ".."),
        ("vmlinuz", "/vmlinuz"),
        ("vmlinuz", "/"),
        ("vmlinuz", "/etc/passwd"),
        ("vmlinuz", "/bootx/vmlinuz"),
        ("vmlinuz", "/boot/../etc"),
        ("vmlinuz", "/boot/grub/../vmlinuz"),
        ("grub/x", "../../etc"),
        // `..` after a component: that component could be a link.
        ("grub/fonts/x", "y/../../vmlinuz"),
        ("vmlinuz", "grub/.."),
    ] {
        assert!(
            !link_inside(path.as_bytes(), target.as_bytes()),
            "{path} {target}"
        );
    }
}

#[test]
fn a_read_only_mount_says_nothing_of_the_subvolume() {
    let rw = StatVfsMountFlags::empty();
    let ro = StatVfsMountFlags::RDONLY;
    assert!(read_only_subvolume(rw, Err(Errno::ROFS)));
    // A read-only mount answers EROFS for a writable subvolume too.
    assert!(!read_only_subvolume(ro, Err(Errno::ROFS)));
    assert!(!read_only_subvolume(ro, Ok(())));
    for access in [Ok(()), Err(Errno::ACCESS), Err(Errno::PERM)] {
        assert!(!read_only_subvolume(rw, access), "{access:?}");
    }
}

#[test]
fn a_grubenv_whose_reading_could_differ_is_compared_by_bytes() {
    // The same key twice: sorted, the two orders would read alike, but
    // which value GRUB uses may differ.
    let r = root("env-twice");
    r.put(
        "boot/grub/grubenv",
        grubenv("saved_entry=a\nsaved_entry=b\n"),
    );
    r.snapshot();
    r.put(
        "boot/grub/grubenv",
        grubenv("saved_entry=b\nsaved_entry=a\n"),
    );
    assert_eq!(r.changed(), Ok(vec!["grubenv"]));
    // recordfail twice too.
    r.put("boot/grub/grubenv", grubenv("recordfail=1\nrecordfail=1\n"));
    r.snapshot();
    r.put("boot/grub/grubenv", grubenv("recordfail=0\nrecordfail=1\n"));
    assert_eq!(r.changed(), Ok(vec!["grubenv"]));
    // A backslash: the next line may be part of the value, so a
    // `recordfail=` there is not left out.
    let r = root("env-escape");
    r.put(
        "boot/grub/grubenv",
        grubenv("saved_entry=x\\\nrecordfail=1\n"),
    );
    r.snapshot();
    r.put(
        "boot/grub/grubenv",
        grubenv("saved_entry=x\\\nrecordfail=0\n"),
    );
    assert_eq!(r.changed(), Ok(vec!["grubenv"]));
    // A control character.
    let r = root("env-control");
    r.put(
        "boot/grub/grubenv",
        grubenv("saved_entry=x\r\nrecordfail=1\n"),
    );
    r.snapshot();
    r.put(
        "boot/grub/grubenv",
        grubenv("saved_entry=x\r\nrecordfail=0\n"),
    );
    assert_eq!(r.changed(), Ok(vec!["grubenv"]));
    // The same bytes still pass.
    r.snapshot();
    assert_eq!(r.changed(), Ok(vec![]));
    for lines in ["a=1\na=2\n", "a=x\\\n", "a=\t\n", "a\u{7f}=1\n"] {
        assert_eq!(grubenv_keys(&grubenv(lines)), None, "{lines:?}");
    }
    assert!(grubenv_keys(&grubenv("b=1\na=2\n")).is_some());
}

#[test]
fn grubenv_is_compared_without_recordfail() {
    let r = root("env");
    // recordfail set or cleared: the same.
    r.put("boot/grub/grubenv", grubenv("recordfail=0\n"));
    assert_eq!(r.changed(), Ok(vec![]));
    r.put("boot/grub/grubenv", grubenv(""));
    assert_eq!(r.changed(), Ok(vec![]));
    // No block, and a block with only recordfail: the same.
    r.rm("boot/grub/grubenv");
    assert_eq!(r.changed(), Ok(vec![]));
    // Any other key: changed.
    for lines in [
        "saved_entry=gnulinux-advanced\n",
        "next_entry=1\nrecordfail=1\n",
        "initrdfail=1\n",
    ] {
        r.put("boot/grub/grubenv", grubenv(lines));
        assert_eq!(r.changed(), Ok(vec!["grubenv"]), "{lines}");
    }
    // Keys in another order in the block: the same.
    r.put(
        "boot/grub/grubenv",
        grubenv("saved_entry=0\nnext_entry=1\n"),
    );
    r.snapshot();
    r.put(
        "boot/grub/grubenv",
        grubenv("next_entry=1\nsaved_entry=0\n"),
    );
    assert_eq!(r.changed(), Ok(vec![]));
    // A block that cannot be parsed is compared by its bytes.
    r.put("boot/grub/grubenv", "not a block");
    assert_eq!(r.changed(), Ok(vec!["grubenv"]));
    r.snapshot();
    assert_eq!(r.changed(), Ok(vec![]));
}

#[test]
fn the_esp_is_only_a_directory() {
    let r = root("efi");
    // The ESP's content and mode differ from the snapshot's empty
    // directory: not compared.
    std::fs::set_permissions(r.0.join("boot/efi"), std::fs::Permissions::from_mode(0o700)).unwrap();
    r.put("boot/efi/EFI/ubuntu/shimx64.efi", "shim");
    assert_eq!(r.changed(), Ok(vec![]));
    // Missing, or not a directory: changed.
    r.rm("boot/efi");
    assert_eq!(r.changed(), Ok(vec!["boot_other"]));
    r.put("boot/efi", "file");
    assert_eq!(r.changed(), Ok(vec!["boot_other"]));
    // `efi` deeper down is an ordinary directory.
    let r = root("efi-deep");
    r.put("boot/grub/efi/x", "1");
    r.snapshot();
    r.put("boot/grub/efi/x", "2");
    assert_eq!(r.changed(), Ok(vec!["grub_files"]));
}

#[test]
fn too_many_files_or_too_deep_is_limits() {
    let r = root("limits");
    let lim = |entries, depth, bytes| Limits {
        entries,
        depth,
        bytes,
        ..LIMITS
    };
    assert!(r.compare_with(lim(12, 16, 1 << 20)).is_ok());
    assert_eq!(r.compare_with(lim(11, 16, 1 << 20)), Err("limits"));
    // `grub/x86_64-efi/normal.mod` has 3 components.
    assert!(r.compare_with(lim(100, 3, 1 << 20)).is_ok());
    assert_eq!(r.compare_with(lim(100, 2, 1 << 20)), Err("limits"));
    // The bytes of both trees together.
    let total: u64 = 2 * (9 + 9 + 3 + 6 + 22 + 3 + GRUBENV_SIZE as u64);
    assert!(r.compare_with(lim(100, 16, total)).is_ok());
    assert_eq!(r.compare_with(lim(100, 16, total - 1)), Err("limits"));
    // One directory with too many names is refused before they are
    // looked at.
    for i in 0..30 {
        r.put(&format!("boot/many/{i}"), "");
    }
    assert_eq!(r.compare_with(lim(20, 16, 1 << 20)), Err("limits"));
    // The time bound.
    let quick = Limits {
        time: Duration::ZERO,
        ..LIMITS
    };
    assert_eq!(r.compare_with(quick), Err("timeout"));
    assert_eq!(
        LIMITS,
        Limits {
            entries: 20_000,
            depth: 16,
            bytes: 4 << 30,
            time: Duration::from_secs(120),
        }
    );
}

/// Running as root, permissions do not stop a read: these checks need an
/// ordinary user.
fn as_root() -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self").unwrap().uid() == 0
}

#[test]
fn an_unreadable_file_is_compare_failed() {
    if as_root() {
        return;
    }
    let r = root("unreadable");
    let f = r.0.join("boot/initrd.img-6.8.0-31-generic");
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o000)).unwrap();
    assert_eq!(r.compare(), Err("unreadable"));
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
    // A directory that cannot be listed, in the snapshot.
    let d = r.0.join(format!(".snapshots/{N}/snapshot/boot/grub"));
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o000)).unwrap();
    assert_eq!(r.compare(), Err("unreadable"));
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn other_file_types_are_compare_failed() {
    let r = root("fifo");
    let dir = rfs::open(&r.0, OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty()).unwrap();
    rfs::mknodat(
        &dir,
        "boot/pipe",
        FileType::Fifo,
        Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
    // Found without opening it (a FIFO would block a plain open).
    assert_eq!(r.compare(), Err("unknown_type"));
    // In the snapshot too.
    let r = root("fifo-snap");
    let dir = rfs::open(&r.0, OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty()).unwrap();
    let at = format!(".snapshots/{N}/snapshot/boot/grub/pipe");
    rfs::mknodat(
        &dir,
        at.as_str(),
        FileType::Fifo,
        Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
    assert_eq!(r.compare(), Err("unknown_type"));
}

#[test]
fn the_snapshot_must_be_there() {
    let r = root("missing");
    r.rm(&format!(".snapshots/{N}/snapshot/boot"));
    assert_eq!(r.compare(), Err("snapshot_boot_missing"));
    // `boot` in the snapshot not a directory.
    r.put(&format!(".snapshots/{N}/snapshot/boot"), "x");
    assert_eq!(r.compare(), Err("snapshot_boot_missing"));
    // Another snapshot number.
    let r = root("other-n");
    let o = Options {
        root: &r.0,
        subvolume_checks: false,
        limits: LIMITS,
        root_fsid: None,
    };
    assert_eq!(compare(&o, N + 1), Err("snapshot_boot_missing"));
    // A link on the way is never followed.
    let r = root("snap-link");
    std::fs::rename(r.0.join(".snapshots"), r.0.join("elsewhere")).unwrap();
    r.link("elsewhere", ".snapshots");
    assert_eq!(r.compare(), Err("snapshot_boot_missing"));
    let r = root("snap-boot-link");
    r.rm(&format!(".snapshots/{N}/snapshot/boot"));
    r.link("../../../../boot", &format!(".snapshots/{N}/snapshot/boot"));
    assert_eq!(r.compare(), Err("snapshot_boot_missing"));
    // The current `/boot` a link.
    let r = root("boot-link");
    std::fs::rename(r.0.join("boot"), r.0.join("boot2")).unwrap();
    r.link("boot2", "boot");
    assert_eq!(r.compare(), Err("unreadable"));
}

#[test]
fn the_encoding_has_one_reading() {
    let file = |data: &[u8]| Entry {
        kind: Kind::File,
        attrs: Some((0o644, 0, 0)),
        size: Some(1),
        data: data.to_vec(),
    };
    // A path and data that would run together without lengths.
    assert_ne!(encode(b"ab", &file(b"c")), encode(b"a", &file(b"bc")));
    let mut one = BTreeMap::new();
    one.insert(b"a\n".to_vec(), file(b"b"));
    let mut two = BTreeMap::new();
    two.insert(b"a".to_vec(), file(b"\nb"));
    assert_ne!(summary(&one).hash, summary(&two).hash);
    // A link and a file with the same text.
    let link = Entry {
        kind: Kind::Link,
        ..file(b"c")
    };
    assert_ne!(encode(b"x", &link), encode(b"x", &file(b"c")));
    assert_eq!(
        encode(b"x", &file(b"h")),
        b"1:x1:f3:6441:01:01:11:h".to_vec()
    );
}

#[test]
fn kinds_follow_the_names() {
    let f = Entry {
        kind: Kind::File,
        attrs: None,
        size: None,
        data: Vec::new(),
    };
    for (path, kind) in [
        ("vmlinuz-6.8.0-31-generic", "kernel"),
        ("abi-6.8.0-31-generic", "kernel"),
        ("retpoline-6.8.0-31-generic", "kernel"),
        ("memtest86+.bin", "kernel"),
        ("initrd.img-6.8.0-31-generic", "initrd"),
        ("grub/grub.cfg", "grub_cfg"),
        ("grub/grubenv", "grubenv"),
        ("grub", "grub_files"),
        ("grub/fonts/unicode.pf2", "grub_files"),
        ("sub/vmlinuz", "boot_other"),
        ("", "boot_other"),
        ("efi", "boot_other"),
    ] {
        assert_eq!(kind_of(path.as_bytes(), &f), kind, "{path}");
    }
    let link = |t: &str| Entry {
        kind: Kind::Link,
        data: t.as_bytes().to_vec(),
        ..f.clone()
    };
    assert_eq!(kind_of(b"x", &link("/boot/vmlinuz-6.8")), "kernel");
    assert_eq!(kind_of(b"x", &link("initrd.img-6.8")), "initrd");
    assert_eq!(kind_of(b"x", &link("other")), "boot_other");
    // The order of precedence is the detail's.
    assert_eq!(
        BOOT_CHANGE_KINDS,
        [
            "kernel",
            "grub_cfg",
            "grubenv",
            "grub_files",
            "initrd",
            "boot_other"
        ]
    );
}

/// The mount facts of a test: a mount table and the fsid of each source.
struct FakeMounts {
    table: Result<Vec<u8>, &'static str>,
    fsids: Vec<(&'static str, &'static str)>,
    /// How many times the table was read.
    reads: usize,
}

impl MountFacts for FakeMounts {
    fn mountinfo(&mut self) -> Result<Vec<u8>, &'static str> {
        self.reads += 1;
        self.table.clone()
    }
    fn fsid(&mut self, source: &str) -> Option<String> {
        self.fsids
            .iter()
            .find(|(s, _)| *s == source)
            .map(|(_, f)| f.to_string())
    }
}

const FSID: &str = "0b5a6c1e-0000-4000-8000-000000000001";
/// `/` the top level, mounted read-only again on itself, and
/// `.snapshots` mounted writable on itself, as `ProtectSystem=strict`
/// with `ReadWritePaths=/.snapshots` leaves them (mount IDs 24, 30, 31).
const ROOT_LINES: &str =
    "24 1 0:26 / / rw,relatime shared:1 - btrfs /dev/vda2 rw,subvolid=5,subvol=/\n\
30 24 0:26 / / ro,relatime - btrfs /dev/vda2 rw,subvolid=5,subvol=/\n";
const SNAPSHOTS_LINE: &str =
    "31 30 0:26 /.snapshots /.snapshots rw,relatime - btrfs /dev/vda2 rw,subvolid=258,subvol=/.snapshots\n";

fn fake(table: &str) -> FakeMounts {
    FakeMounts {
        table: Ok(table.as_bytes().to_vec()),
        fsids: vec![("/dev/vda2", FSID), ("/dev/vdb1", "other")],
        reads: 0,
    }
}

/// The descriptors of a strict unit: `/` on mount 30, `.snapshots` and
/// the snapshot on 31, all btrfs, `.snapshots` a subvolume root.
fn placed() -> Placed {
    Placed {
        root_mnt: 30,
        root_fs_type: BTRFS_SUPER_MAGIC,
        snapshots: SnapshotsDir {
            mnt_id: 31,
            ino: SUBVOL_ROOT_INO,
            fs_type: BTRFS_SUPER_MAGIC,
        },
        snapshot_mnt: 31,
    }
}

fn strict_table() -> String {
    format!("{ROOT_LINES}{SNAPSHOTS_LINE}")
}

#[test]
fn a_snapshots_bind_of_the_root_btrfs_passes() {
    let mut f = fake(&strict_table());
    assert_eq!(check_place(&placed(), &mut f, true, Some(FSID)), Ok(()));
    assert_eq!(f.reads, 1);
    // `/` a `@` subvolume: `.snapshots` is `@/.snapshots`.
    let table = "24 1 0:26 /@ / rw - btrfs /dev/vda2 rw,subvolid=256,subvol=/@\n\
31 24 0:26 /@/.snapshots /.snapshots rw - btrfs /dev/vda2 rw,subvolid=258,subvol=/@/.snapshots\n";
    let p = Placed {
        root_mnt: 24,
        ..placed()
    };
    assert_eq!(check_place(&p, &mut fake(table), true, Some(FSID)), Ok(()));
}

#[test]
fn snapshots_on_the_mount_of_root_is_checked_as_before() {
    // No mount of its own: the snapshot must be on the mount of `/`, and
    // the mount table is not read.
    let p = Placed {
        root_mnt: 24,
        snapshots: SnapshotsDir {
            mnt_id: 24,
            ..placed().snapshots
        },
        snapshot_mnt: 24,
        ..placed()
    };
    let mut f = FakeMounts {
        table: Err("unreadable"),
        ..fake("")
    };
    assert_eq!(check_place(&p, &mut f, true, Some(FSID)), Ok(()));
    assert_eq!(f.reads, 0);
    // The same with the test trees' checks off.
    assert_eq!(check_place(&p, &mut f, false, Some(FSID)), Ok(()));
    // Another mount below `.snapshots`.
    let below = Placed {
        snapshot_mnt: 40,
        ..p
    };
    assert_eq!(
        check_place(&below, &mut f, true, Some(FSID)),
        Err("snapshot_boot_missing")
    );
    assert_eq!(f.reads, 0);
}

#[test]
fn the_snapshot_must_be_on_the_mount_of_snapshots() {
    // (b): the snapshot's mount ID is that of the `.snapshots` bind. Not
    // the one of `/` either: that would be a mount of its own inside.
    for other in [30, 32, 0] {
        let p = Placed {
            snapshot_mnt: other,
            ..placed()
        };
        let mut f = fake(&strict_table());
        assert_eq!(
            check_place(&p, &mut f, true, Some(FSID)),
            Err("snapshot_boot_missing"),
            "{other}"
        );
        // Refused before the mount table is read.
        assert_eq!(f.reads, 0);
    }
    // A mount on a snapshot below the bind (its own line in the table).
    let table = format!(
        "{}40 31 0:26 /.snapshots/42/snapshot /.snapshots/42/snapshot ro - btrfs /dev/vda2 ro,subvolid=300,subvol=/.snapshots/42/snapshot\n",
        strict_table()
    );
    let p = Placed {
        snapshot_mnt: 40,
        ..placed()
    };
    assert_eq!(
        check_place(&p, &mut fake(&table), true, Some(FSID)),
        Err("snapshot_boot_missing")
    );
}

#[test]
fn a_snapshots_mount_of_another_file_system_is_refused() {
    // (a): each line is the bind with one thing changed.
    let lines = [
        // Another device: another file system.
        "31 30 0:40 /.snapshots /.snapshots rw - btrfs /dev/vda2 rw,subvolid=258,subvol=/.snapshots\n",
        // Another source on the same device number.
        "31 30 0:26 /.snapshots /.snapshots rw - btrfs /dev/vdb1 rw,subvolid=258,subvol=/.snapshots\n",
        // Not btrfs.
        "31 30 0:26 /.snapshots /.snapshots rw - ext4 /dev/vda2 rw\n",
        "31 30 0:50 / /.snapshots rw - tmpfs tmpfs rw\n",
        // Another subvolume of the same btrfs.
        "31 30 0:26 /elsewhere /.snapshots rw - btrfs /dev/vda2 rw,subvolid=259,subvol=/elsewhere\n",
        "31 30 0:26 / /.snapshots rw - btrfs /dev/vda2 rw,subvolid=5,subvol=/\n",
        "31 30 0:26 /.snapshots/42/snapshot /.snapshots rw - btrfs /dev/vda2 rw,subvolid=300,subvol=/.snapshots/42/snapshot\n",
        "31 30 0:26 /x/.snapshots /.snapshots rw - btrfs /dev/vda2 rw,subvolid=260,subvol=/x/.snapshots\n",
        // Mounted somewhere else: the descriptor's mount is not at
        // `/.snapshots`.
        "31 30 0:26 /.snapshots /srv rw - btrfs /dev/vda2 rw,subvolid=258,subvol=/.snapshots\n",
    ];
    for line in lines {
        let table = format!("{ROOT_LINES}{line}");
        assert_eq!(
            check_place(&placed(), &mut fake(&table), true, Some(FSID)),
            Err("snapshot_not_n"),
            "{line}"
        );
    }
    // The bind is hidden by a later mount at `/.snapshots`.
    let table = format!(
        "{}41 31 0:50 / /.snapshots rw - tmpfs tmpfs rw\n",
        strict_table()
    );
    assert_eq!(
        check_place(&placed(), &mut fake(&table), true, Some(FSID)),
        Err("snapshot_not_n")
    );
    // The descriptor is on a mount the table does not show there.
    let p = Placed {
        snapshots: SnapshotsDir {
            mnt_id: 77,
            ..placed().snapshots
        },
        snapshot_mnt: 77,
        ..placed()
    };
    assert_eq!(
        check_place(&p, &mut fake(&strict_table()), true, Some(FSID)),
        Err("snapshot_not_n")
    );
    // No line for `/.snapshots` at all.
    assert_eq!(
        check_place(&placed(), &mut fake(ROOT_LINES), true, Some(FSID)),
        Err("snapshot_not_n")
    );
}

#[test]
fn the_btrfs_fsid_must_be_the_one_gate_2_accepted() {
    // Passing: the fsid found now for the bind's source is the one gate
    // 2 found for `/`.
    assert_eq!(
        check_place(&placed(), &mut fake(&strict_table()), true, Some(FSID)),
        Ok(())
    );
    // The source is in no `sys/fs/btrfs/<fsid>/devices`.
    let mut f = fake(&strict_table());
    f.fsids.clear();
    assert_eq!(
        check_place(&placed(), &mut f, true, Some(FSID)),
        Err("snapshot_not_n")
    );
    // The table is consistent in itself (same source, device and
    // subvolume), but the source's file system is not the one gate 2
    // accepted: refused. Without the fsid check this would pass.
    let mut f = fake(&strict_table());
    assert_eq!(
        check_place(&placed(), &mut f, true, Some("other-fsid")),
        Err("snapshot_not_n")
    );
    assert_eq!(f.reads, 1);
    // The source now belongs to another file system than gate 2's.
    let mut f = fake(&strict_table());
    f.fsids = vec![("/dev/vda2", "replaced")];
    assert_eq!(
        check_place(&placed(), &mut f, true, Some(FSID)),
        Err("snapshot_not_n")
    );
    // No fsid from gate 2: a mount of its own is refused.
    assert_eq!(
        check_place(&placed(), &mut fake(&strict_table()), true, None),
        Err("snapshot_not_n")
    );
    assert_eq!(
        check_place(&placed(), &mut fake(&strict_table()), false, None),
        Err("snapshot_not_n")
    );
    // `/.snapshots` on the mount of `/` needs no fsid at all.
    let p = Placed {
        snapshots: SnapshotsDir {
            mnt_id: 30,
            ..placed().snapshots
        },
        snapshot_mnt: 30,
        ..placed()
    };
    assert_eq!(check_place(&p, &mut fake(""), true, None), Ok(()));
    // `/` and the bind on another source (refused by the source already).
    let table = "24 1 0:26 / / rw - btrfs /dev/vdb1 rw,subvolid=5,subvol=/\n\
31 24 0:26 /.snapshots /.snapshots rw - btrfs /dev/vda2 rw,subvolid=258,subvol=/.snapshots\n";
    let p = Placed {
        root_mnt: 24,
        ..placed()
    };
    assert_eq!(
        check_place(&p, &mut fake(table), true, Some(FSID)),
        Err("snapshot_not_n")
    );
}

#[test]
fn snapshots_must_be_mounted_on_the_mount_of_the_root_descriptor() {
    // Passing: `/` descriptor on 30, the `.snapshots` line's parent.
    assert_eq!(
        check_place(&placed(), &mut fake(&strict_table()), true, Some(FSID)),
        Ok(())
    );
    // The descriptor is on the lower `/` (24, hidden by the read-only
    // bind 30 that `.snapshots` is mounted on), or on a mount the table
    // does not have: refused.
    for other in [24, 99] {
        let p = Placed {
            root_mnt: other,
            ..placed()
        };
        let mut f = fake(&strict_table());
        assert_eq!(
            check_place(&p, &mut f, true, Some(FSID)),
            Err("snapshot_not_n"),
            "{other}"
        );
        assert_eq!(f.reads, 1);
    }
    // The `.snapshots` line is mounted on another mount than the `/`
    // descriptor's.
    let table = format!(
        "{ROOT_LINES}31 24 0:26 /.snapshots /.snapshots rw - btrfs /dev/vda2 rw,subvolid=258,subvol=/.snapshots\n"
    );
    assert_eq!(
        check_place(&placed(), &mut fake(&table), true, Some(FSID)),
        Err("snapshot_not_n")
    );
}

#[test]
fn snapshots_must_be_a_subvolume_root_on_btrfs() {
    // (a), from the descriptors, in production only.
    let cases = [
        Placed {
            snapshots: SnapshotsDir {
                ino: 257,
                ..placed().snapshots
            },
            ..placed()
        },
        Placed {
            snapshots: SnapshotsDir {
                fs_type: 0xef53,
                ..placed().snapshots
            },
            ..placed()
        },
        Placed {
            root_fs_type: 0xef53,
            ..placed()
        },
    ];
    for p in cases {
        let mut f = fake(&strict_table());
        assert_eq!(
            check_place(&p, &mut f, true, Some(FSID)),
            Err("snapshot_not_n"),
            "{p:?}"
        );
        assert_eq!(f.reads, 0);
        // Test trees are no btrfs: the descriptors' checks are off, the
        // mount table's are not.
        assert_eq!(
            check_place(&p, &mut fake(&strict_table()), false, Some(FSID)),
            Ok(())
        );
    }
}

#[test]
fn an_unreadable_mount_table_is_unreadable() {
    let mut f = FakeMounts {
        table: Err("unreadable"),
        ..fake("")
    };
    assert_eq!(
        check_place(&placed(), &mut f, true, Some(FSID)),
        Err("unreadable")
    );
    for table in [
        "",
        "garbage\n",
        "31 30 0:26 /.snapshots /.snapshots rw - btrfs\n",
    ] {
        assert_eq!(
            check_place(&placed(), &mut fake(table), true, Some(FSID)),
            Err("unreadable"),
            "{table:?}"
        );
    }
}

#[test]
fn the_read_only_check_tells_snapshots_apart_under_a_writable_bind() {
    // (c): the `.snapshots` bind is writable (no `ST_RDONLY`), so the
    // answer of `access(W_OK)` decides: `EROFS` for a read-only
    // subvolume, success for a writable one (such as the copy a failed
    // rollback may leave), which is refused.
    let rw_bind = StatVfsMountFlags::empty();
    assert!(read_only_subvolume(rw_bind, Err(Errno::ROFS)));
    assert!(!read_only_subvolume(rw_bind, Ok(())));
    assert!(!read_only_subvolume(rw_bind, Err(Errno::ACCESS)));
    // The same flags with `noatime` or `nosuid` set, as a bind may carry.
    let flags = StatVfsMountFlags::NOATIME | StatVfsMountFlags::NOSUID;
    assert!(read_only_subvolume(flags, Err(Errno::ROFS)));
    assert!(!read_only_subvolume(flags, Ok(())));
    // Were the bind read-only after all, nothing could be told: refused.
    assert!(!read_only_subvolume(
        flags | StatVfsMountFlags::RDONLY,
        Err(Errno::ROFS)
    ));
}

#[test]
fn a_writable_directory_is_not_a_read_only_snapshot() {
    // On a real descriptor: a writable directory on a writable mount (the
    // temporary directory) is never taken for a read-only snapshot, nor
    // one whose mode refuses writing (`EACCES`, not `EROFS`).
    let r = root("rw-snap");
    let snap = r.0.join(format!(".snapshots/{N}/snapshot"));
    let open = |p: &Path| {
        rfs::open(
            p,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap()
    };
    if rfs::statvfs(&snap)
        .unwrap()
        .f_flag
        .contains(StatVfsMountFlags::RDONLY)
    {
        return;
    }
    assert_eq!(read_only_snapshot(&open(&snap)), Ok(false));
    // Gives the mode back even when an assertion below panics, so that
    // the temporary tree can still be removed.
    let _restore = RestoreMode(&snap, 0o755);
    std::fs::set_permissions(&snap, std::fs::Permissions::from_mode(0o555)).unwrap();
    assert_eq!(read_only_snapshot(&open(&snap)), Ok(false));
}

/// Sets a path's mode when dropped.
struct RestoreMode<'a>(&'a Path, u32);

impl Drop for RestoreMode<'_> {
    fn drop(&mut self) {
        let _ = std::fs::set_permissions(self.0, std::fs::Permissions::from_mode(self.1));
    }
}

#[test]
fn the_snapshot_is_opened_below_snapshots() {
    // On a test tree `.snapshots` is on the mount of `/`: the mount table
    // is never read, and the snapshot's `boot` is found below it.
    let r = root("below");
    let root_fd = bootfiles::open_root(&r.0).unwrap();
    let root_st = stat_fd(&root_fd).unwrap();
    let mut f = FakeMounts {
        table: Err("unreadable"),
        ..fake("")
    };
    assert!(open_snapshot_boot(&root_fd, &root_st, N, false, None, &mut f).is_ok());
    assert_eq!(f.reads, 0);
    // `.snapshots` a file, or missing.
    let r = root("snapshots-file");
    r.rm(".snapshots");
    let root_fd = bootfiles::open_root(&r.0).unwrap();
    let root_st = stat_fd(&root_fd).unwrap();
    assert_eq!(
        open_snapshot_boot(&root_fd, &root_st, N, false, None, &mut f).err(),
        Some("snapshot_boot_missing")
    );
    r.put(".snapshots", "x");
    assert_eq!(
        open_snapshot_boot(&root_fd, &root_st, N, false, None, &mut f).err(),
        Some("snapshot_boot_missing")
    );
}

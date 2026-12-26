// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Synthetic md5sums and installed files in a temporary directory. Every
//! name is made up.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use std::os::unix::fs::PermissionsExt;

/// Most files of one package in production (the executor's limit).
const MAX_FILES: usize = 20_000;
/// Most changed paths kept in production (the executor's limit).
const MAX_FIRST: usize = 5;

fn me() -> u32 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self").unwrap().uid()
}

struct Fx {
    dir: PathBuf,
    info: PathBuf,
    root: PathBuf,
}

impl Drop for Fx {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn write(p: &Path, content: &[u8]) {
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::write(p, content).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o644)).unwrap();
}

impl Fx {
    fn new(tag: &str) -> Fx {
        let dir =
            std::env::temp_dir().join(format!("pezate-pkgverify-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for d in ["info", "root"] {
            std::fs::create_dir_all(dir.join(d)).unwrap();
        }
        Fx {
            info: dir.join("info"),
            root: dir.join("root"),
            dir,
        }
    }

    fn verify(&self) -> Verify<'_> {
        Verify {
            dpkg_info: &self.info,
            root: &self.root,
            owner: me(),
            max_files: MAX_FILES,
            max_first: MAX_FIRST,
            use_openat2: true,
        }
    }

    fn info(&self, name: &str, content: &str) {
        write(&self.info.join(name), content.as_bytes());
    }

    fn file(&self, rel: &str, content: &[u8]) {
        write(&self.root.join(rel), content);
    }
}

fn md5hex(b: &[u8]) -> String {
    apt::hex(&pezate_pkgdb::md5::md5(b))
}

fn check(v: &Verify<'_>, budget: u64) -> PackageFiles {
    let mut b = budget;
    check_package(v, "libfoo1", "amd64", &mut b)
}

const GIB: u64 = 1024 * 1024 * 1024;

#[test]
fn installed_files_against_md5sums() {
    let fx = Fx::new("md5");
    fx.file("usr/lib/libfoo.so.1", b"shipped");
    fx.file("usr/share/doc/libfoo1/README", b"doc");
    fx.file("etc/foo.conf", b"edited by the admin");
    fx.info(
        "libfoo1:amd64.md5sums",
        &format!(
            "{}  usr/lib/libfoo.so.1\n{}  usr/share/doc/libfoo1/README\n{}  etc/foo.conf\n{}  usr/bin/gone\n",
            md5hex(b"shipped"),
            md5hex(b"doc"),
            md5hex(b"original"),
            md5hex(b"x"),
        ),
    );
    fx.info("libfoo1:amd64.conffiles", "/etc/foo.conf\n");
    let f = check(&fx.verify(), GIB);
    assert_eq!(f.verdict, Verdict::Unchanged, "{f:?}");
    assert_eq!((f.changed, f.missing, f.unreadable), (0, 1, 0));
    // Edit a shipped file.
    fx.file("usr/lib/libfoo.so.1", b"patched by hand");
    let f = check(&fx.verify(), GIB);
    assert_eq!(f.verdict, Verdict::Changed);
    assert_eq!(f.changed, 1);
    assert_eq!(f.first, vec!["/usr/lib/libfoo.so.1".to_string()]);
    // A link at the last component is not followed: counted only.
    fx.file("usr/lib/libfoo.so.1", b"shipped");
    std::fs::remove_file(fx.root.join("usr/share/doc/libfoo1/README")).unwrap();
    std::os::unix::fs::symlink(
        fx.root.join("usr/lib/libfoo.so.1"),
        fx.root.join("usr/share/doc/libfoo1/README"),
    )
    .unwrap();
    let f = check(&fx.verify(), GIB);
    assert_eq!(f.verdict, Verdict::Unchanged);
    assert_eq!(f.unreadable, 1);
}

#[test]
fn first_is_capped_and_budget_is_spent() {
    let fx = Fx::new("first");
    let mut sums = String::new();
    for i in 0..(MAX_FIRST + 2) {
        fx.file(&format!("usr/lib/f{i}"), b"new");
        sums.push_str(&format!("{}  usr/lib/f{i}\n", md5hex(b"old")));
    }
    fx.info("libfoo1.md5sums", &sums);
    let mut budget = GIB;
    let f = check_package(&fx.verify(), "libfoo1", "amd64", &mut budget);
    assert_eq!(f.verdict, Verdict::Changed);
    assert_eq!(f.changed as usize, MAX_FIRST + 2);
    assert_eq!(f.first.len(), MAX_FIRST);
    assert_eq!(budget, GIB - 3 * (MAX_FIRST as u64 + 2));
}

/// Whether this kernel opens files under `root` with `openat2` (not in a
/// sandbox that refuses it, nor on a kernel without it).
fn have_openat2(root: &Path) -> bool {
    use rustix::fs::{Mode, OFlags, ResolveFlags};
    !matches!(
        rustix::fs::openat2(
            rustix::fs::CWD,
            root,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::empty(),
        ),
        Err(rustix::io::Errno::NOSYS | rustix::io::Errno::PERM)
    )
}

/// What opening `rel` under the fixture's root gives, by `openat2` and by
/// the component walk; both must agree, and each must say which path it
/// took.
fn open_both(fx: &Fx, rel: &str) -> Result<Vec<u8>, ReadErr> {
    let root = &fx.root;
    let read = |use2| {
        open_installed(root, Path::new(rel), use2).map(|(mut f, walked)| {
            let mut b = Vec::new();
            f.read_to_end(&mut b).unwrap();
            (b, walked)
        })
    };
    let a = read(true);
    let b = read(false);
    assert_eq!(
        a.as_ref().map(|x| &x.0),
        b.as_ref().map(|x| &x.0),
        "openat2 and the walk differ for {rel}"
    );
    if let Ok((_, walked)) = &b {
        assert!(*walked, "the forced walk was not used for {rel}");
    }
    if let Ok((_, walked)) = &a {
        assert_eq!(*walked, !have_openat2(root), "{rel}");
    }
    a.map(|x| x.0)
}

#[test]
fn installed_files_open_without_links() {
    let fx = Fx::new("nolinks");
    let root = fx.root.clone();
    fx.file("usr/lib/libfoo.so.1", b"shipped");
    fx.file("usr/share/real/README", b"doc");
    // A normal path.
    assert_eq!(
        open_both(&fx, "usr/lib/libfoo.so.1"),
        Ok(b"shipped".to_vec())
    );
    assert_eq!(open_both(&fx, "usr/lib/none"), Err(ReadErr::Missing));
    // A merged /lib reaches usr/lib.
    std::os::unix::fs::symlink("usr/lib", root.join("lib")).unwrap();
    assert_eq!(open_both(&fx, "lib/libfoo.so.1"), Ok(b"shipped".to_vec()));
    // A top-level link to anywhere else is not followed.
    std::os::unix::fs::symlink("usr/share/real", root.join("bin")).unwrap();
    assert_eq!(open_both(&fx, "bin/README"), Err(ReadErr::Untrusted));
    std::os::unix::fs::symlink(root.join("usr/lib"), root.join("lib64")).unwrap();
    assert_eq!(open_both(&fx, "lib64/libfoo.so.1"), Err(ReadErr::Untrusted));
    // A name not in the list is not followed even to usr/<same>.
    fx.file("usr/opt/x", b"x");
    std::os::unix::fs::symlink("usr/opt", root.join("opt")).unwrap();
    assert_eq!(open_both(&fx, "opt/x"), Err(ReadErr::Untrusted));
    // A link in the middle of the path.
    std::os::unix::fs::symlink("real", root.join("usr/share/doc")).unwrap();
    assert_eq!(
        open_both(&fx, "usr/share/doc/README"),
        Err(ReadErr::Untrusted)
    );
    // A link at the last component.
    std::os::unix::fs::symlink("libfoo.so.1", root.join("usr/lib/libfoo.so")).unwrap();
    assert_eq!(open_both(&fx, "usr/lib/libfoo.so"), Err(ReadErr::Untrusted));
    // A file in place of a directory is missing, as ENOTDIR was.
    assert_eq!(
        open_both(&fx, "usr/lib/libfoo.so.1/x"),
        Err(ReadErr::Missing)
    );
    // A climbing path is refused before any open.
    assert_eq!(open_both(&fx, "usr/../x"), Err(ReadErr::Unreadable));
}

#[test]
fn md5sums_through_merged_usr_and_links() {
    let fx = Fx::new("md5links");
    let root = fx.root.clone();
    fx.file("usr/lib/libfoo.so.1", b"shipped");
    fx.file("usr/share/real/README", b"doc");
    fx.file("usr/bin/foo", b"tool");
    std::os::unix::fs::symlink("usr/lib", root.join("lib")).unwrap();
    std::os::unix::fs::symlink("real", root.join("usr/share/doc")).unwrap();
    std::os::unix::fs::symlink("foo", root.join("usr/bin/foo-link")).unwrap();
    fx.info(
        "libfoo1:amd64.md5sums",
        &format!(
            "{}  usr/lib/libfoo.so.1\n{}  lib/libfoo.so.1\n{}  usr/share/doc/README\n{}  usr/bin/foo-link\n",
            md5hex(b"shipped"),
            md5hex(b"shipped"),
            md5hex(b"doc"),
            md5hex(b"tool"),
        ),
    );
    let f = check(&fx.verify(), GIB);
    // The middle link and the final link are counted only.
    assert_eq!(f.verdict, Verdict::Unchanged, "{f:?}");
    assert_eq!((f.changed, f.missing, f.unreadable), (0, 0, 2));
    // Opened by openat2: none walked (where the kernel has it).
    let two = have_openat2(&root);
    assert_eq!(f.walked, if two { 0 } else { 2 }, "{f:?}");
    // Forced to the walk: the same verdict, and both opened files counted.
    let w = check(
        &Verify {
            use_openat2: false,
            ..fx.verify()
        },
        GIB,
    );
    assert_eq!(
        (w.verdict, w.changed, w.missing, w.unreadable, w.walked),
        (Verdict::Unchanged, 0, 0, 2, 2),
        "{w:?}"
    );
    // A change seen through the merged /lib is a change.
    fx.file("usr/lib/libfoo.so.1", b"patched");
    let f = check(&fx.verify(), GIB);
    assert_eq!(f.verdict, Verdict::Changed);
    assert_eq!(f.changed, 2);
}

#[test]
fn md5sums_limits_and_absence() {
    let fx = Fx::new("md5lim");
    // Neither md5sums nor a file list: not measured.
    assert_eq!(check(&fx.verify(), GIB).verdict, Verdict::Unknown);
    // A file list but no md5sums: nothing to compare.
    fx.info("libfoo1.list", "/usr\n");
    assert_eq!(check(&fx.verify(), GIB).verdict, Verdict::Unchanged);
    fx.file("usr/lib/a", b"aaaa");
    fx.file("usr/lib/b", b"bbbb");
    fx.info(
        "libfoo1.md5sums",
        &format!(
            "{}  usr/lib/a\n{}  usr/lib/b\n",
            md5hex(b"aaaa"),
            md5hex(b"bbbb")
        ),
    );
    assert_eq!(check(&fx.verify(), GIB).verdict, Verdict::Unchanged);
    let few = Verify {
        max_files: 1,
        ..fx.verify()
    };
    assert_eq!(check(&few, GIB).verdict, Verdict::Unknown);
    let mut budget = 6;
    let small = check_package(&fx.verify(), "libfoo1", "amd64", &mut budget);
    assert_eq!(small.verdict, Verdict::Unknown);
    assert_eq!(budget, 0);
    // A path climbing out is not followed: not measured.
    fx.info(
        "libfoo1.md5sums",
        &format!("{}  usr/../../outside\n", md5hex(b"aaaa")),
    );
    assert_eq!(check(&fx.verify(), GIB).verdict, Verdict::Unknown);
}

#[test]
fn md5sums_not_owned_or_writable_is_not_used() {
    let fx = Fx::new("md5trust");
    fx.file("usr/lib/a", b"aaaa");
    fx.info(
        "libfoo1.md5sums",
        &format!("{}  usr/lib/a\n", md5hex(b"aaaa")),
    );
    assert_eq!(check(&fx.verify(), GIB).verdict, Verdict::Unchanged);
    std::fs::set_permissions(
        fx.info.join("libfoo1.md5sums"),
        std::fs::Permissions::from_mode(0o666),
    )
    .unwrap();
    assert_eq!(check(&fx.verify(), GIB).verdict, Verdict::Unknown);
    let other = Verify {
        owner: me().wrapping_add(1),
        ..fx.verify()
    };
    assert_eq!(check(&other, GIB).verdict, Verdict::Unknown);
}

#[test]
fn conffiles_are_counted_and_capped_but_never_opened() {
    let fx = Fx::new("conf");
    fx.file("usr/lib/libfoo.so.1", b"shipped");
    fx.info(
        "libfoo1:amd64.md5sums",
        &format!("{}  usr/lib/libfoo.so.1\n", md5hex(b"shipped")),
    );
    // Listed out of order, with a flag, a relative line and more than are
    // kept. None of the configuration files exists: they are not opened.
    // The flag leads the path (deb-conffiles(5)); an unknown flag drops
    // the line.
    let mut list = String::from(
        "/etc/zz.conf\nremove-on-upgrade /etc/old\nnot-absolute\nodd-flag /etc/aa.conf\n",
    );
    for i in 0..MAX_FIRST {
        list.push_str(&format!("/etc/foo/c{i}\n"));
    }
    fx.info("libfoo1:amd64.conffiles", &list);
    let f = check(&fx.verify(), GIB);
    assert_eq!(f.verdict, Verdict::Unchanged, "{f:?}");
    assert_eq!((f.changed, f.missing, f.unreadable), (0, 0, 0));
    assert_eq!(f.conffiles as usize, MAX_FIRST + 2);
    // Sorted, and the flag left out: `/etc/foo/...` before `/etc/old`.
    let want: Vec<String> = (0..MAX_FIRST).map(|i| format!("/etc/foo/c{i}")).collect();
    assert_eq!(f.conffiles_first, want);
    // The relative line and the unknown flag: counted, not listed.
    assert_eq!(f.conffiles_unread, 2);
    // Reported whatever the comparison finds: here, not measured.
    std::fs::remove_file(fx.info.join("libfoo1:amd64.md5sums")).unwrap();
    let f = check(&fx.verify(), GIB);
    assert_eq!(f.verdict, Verdict::Unknown);
    assert_eq!(f.conffiles as usize, MAX_FIRST + 2);
    assert_eq!(f.conffiles_first.len(), MAX_FIRST);
    // No list: none.
    std::fs::remove_file(fx.info.join("libfoo1:amd64.conffiles")).unwrap();
    fx.info("libfoo1:amd64.list", "/usr/lib/libfoo.so.1\n");
    let f = check(&fx.verify(), GIB);
    assert_eq!(
        (f.conffiles, f.conffiles_first.len(), f.conffiles_unread),
        (0, 0, 0)
    );
    // A missing list is "none", not "could not be read".
    assert!(!f.conffiles_unreadable);
}

#[test]
fn a_conffiles_list_that_cannot_be_read_is_said_so() {
    let fx = Fx::new("confbad");
    fx.file("usr/lib/libfoo.so.1", b"shipped");
    fx.info(
        "libfoo1:amd64.md5sums",
        &format!("{}  usr/lib/libfoo.so.1\n", md5hex(b"shipped")),
    );
    let list = fx.info.join("libfoo1:amd64.conffiles");
    let unreadable = |f: &PackageFiles| {
        assert_eq!(f.verdict, Verdict::Unchanged, "{f:?}");
        assert_eq!(
            (f.conffiles, f.conffiles_first.len(), f.conffiles_unread),
            (0, 0, 0),
            "{f:?}"
        );
        assert!(f.conffiles_unreadable, "{f:?}");
    };
    // Over the size limit, with a path that would otherwise be read.
    let mut big = String::from("/etc/foo.conf\n");
    big.push_str(&"\n".repeat(apt::MAX_SMALL));
    fx.info("libfoo1:amd64.conffiles", &big);
    unreadable(&check(&fx.verify(), GIB));
    // Not trusted: writable by others.
    fx.info("libfoo1:amd64.conffiles", "/etc/foo.conf\n");
    std::fs::set_permissions(&list, std::fs::Permissions::from_mode(0o666)).unwrap();
    unreadable(&check(&fx.verify(), GIB));
    // Not a regular file.
    std::fs::remove_file(&list).unwrap();
    std::fs::create_dir(&list).unwrap();
    unreadable(&check(&fx.verify(), GIB));
    std::fs::remove_dir(&list).unwrap();
    // Reached through a link.
    fx.info("real.conffiles", "/etc/foo.conf\n");
    std::os::unix::fs::symlink(fx.info.join("real.conffiles"), &list).unwrap();
    unreadable(&check(&fx.verify(), GIB));
    std::fs::remove_file(&list).unwrap();
    // Readable again: listed, and not said to be unreadable.
    fx.info("libfoo1:amd64.conffiles", "/etc/foo.conf\n");
    let f = check(&fx.verify(), GIB);
    assert_eq!(f.conffiles_first, vec!["/etc/foo.conf".to_string()]);
    assert!(!f.conffiles_unreadable);
    // Missing: none, and not unreadable.
    std::fs::remove_file(&list).unwrap();
    let f = check(&fx.verify(), GIB);
    assert_eq!((f.conffiles, f.conffiles_unread), (0, 0));
    assert!(!f.conffiles_unreadable);
}

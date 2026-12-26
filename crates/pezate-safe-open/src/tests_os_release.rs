// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used, clippy::panic)]

use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::os_release::*;

const ETC: &[u8] = b"ID=ubuntu\nVERSION_CODENAME=noble\n";
const USR: &[u8] = b"ID=debian\nVERSION_CODENAME=bookworm\n";

/// A fresh root with `etc/` and `usr/lib/`, removed when dropped.
struct Root(PathBuf);

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl Root {
    fn new(tag: &str) -> Root {
        static N: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "pezate-safe-open-osr-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("etc")).unwrap();
        std::fs::create_dir_all(root.join("usr/lib")).unwrap();
        let r = Root(root);
        // Fixed modes, whatever the umask: the directories are checked too.
        r.chmod("etc", 0o755);
        r.chmod("usr/lib", 0o755);
        r
    }

    fn put(&self, rel: &str, bytes: &[u8], mode: u32) {
        let p = self.0.join(rel);
        std::fs::write(&p, bytes).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn chmod(&self, rel: &str, mode: u32) {
        let p = self.0.join(rel);
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn link(&self, target: &str, rel: &str) {
        symlink(target, self.0.join(rel)).unwrap();
    }

    fn read(&self) -> Result<OsReleaseFile, &'static str> {
        read_os_release(&self.0, uid(&self.0), MAX_OS_RELEASE_BYTES)
    }
}

/// The tests' own uid stands for root: the owner is given by the caller.
fn uid(p: &Path) -> u32 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(p).unwrap().uid()
}

fn got(path: &'static str, bytes: &[u8]) -> Result<OsReleaseFile, &'static str> {
    Ok(OsReleaseFile {
        path,
        bytes: bytes.to_vec(),
    })
}

/// The four cases of os-release(5), each by openat2 and by the walk.
fn each_route(f: impl Fn()) {
    f();
    crate::force_nosys(true);
    f();
    crate::force_nosys(false);
}

#[test]
fn etc_regular_file_is_used() {
    each_route(|| {
        let r = Root::new("etc");
        r.put("etc/os-release", ETC, 0o644);
        r.put("usr/lib/os-release", USR, 0o644);
        assert_eq!(r.read(), got(ETC_OS_RELEASE, ETC));
    });
}

#[test]
fn etc_link_goes_to_usr_lib_without_reading_the_target() {
    each_route(|| {
        let r = Root::new("link");
        r.put("usr/lib/os-release", USR, 0o644);
        // The Debian and Ubuntu layout.
        r.link("../usr/lib/os-release", "etc/os-release");
        assert_eq!(r.read(), got(USR_LIB_OS_RELEASE, USR));
        // A link elsewhere: its target is never read.
        r.put("other", ETC, 0o644);
        std::fs::remove_file(r.0.join("etc/os-release")).unwrap();
        r.link("../other", "etc/os-release");
        assert_eq!(r.read(), got(USR_LIB_OS_RELEASE, USR));
        // A dangling link likewise.
        std::fs::remove_file(r.0.join("etc/os-release")).unwrap();
        r.link("nowhere", "etc/os-release");
        assert_eq!(r.read(), got(USR_LIB_OS_RELEASE, USR));
    });
}

#[test]
fn etc_missing_goes_to_usr_lib() {
    each_route(|| {
        let r = Root::new("missing");
        r.put("usr/lib/os-release", USR, 0o644);
        assert_eq!(r.read(), got(USR_LIB_OS_RELEASE, USR));
        // Without an etc directory at all, too.
        std::fs::remove_dir(r.0.join("etc")).unwrap();
        assert_eq!(r.read(), got(USR_LIB_OS_RELEASE, USR));
    });
}

#[test]
fn both_links_or_both_missing_are_refused() {
    each_route(|| {
        let r = Root::new("none");
        assert_eq!(r.read(), Err(MISSING));
        r.link("x", "etc/os-release");
        assert_eq!(r.read(), Err(MISSING));
        r.put("real", USR, 0o644);
        r.link("../../real", "usr/lib/os-release");
        assert_eq!(r.read(), Err(LINK));
        std::fs::remove_file(r.0.join("etc/os-release")).unwrap();
        assert_eq!(r.read(), Err(LINK));
    });
}

#[test]
fn each_file_must_be_regular_owned_and_not_writable() {
    each_route(|| {
        for at in [ETC_OS_RELEASE, USR_LIB_OS_RELEASE] {
            let r = Root::new("checks");
            r.put(at, ETC, 0o664);
            assert_eq!(r.read(), Err(WRITABLE), "{at}");
            r.put(at, ETC, 0o646);
            assert_eq!(r.read(), Err(WRITABLE), "{at}");
            r.put(at, ETC, 0o644);
            let owner = uid(&r.0);
            assert_eq!(
                read_os_release(&r.0, owner.wrapping_add(1), MAX_OS_RELEASE_BYTES),
                Err(WRONG_OWNER),
                "{at}"
            );
            assert_eq!(read_os_release(&r.0, owner, 4), Err(TOO_LARGE), "{at}");
            std::fs::remove_file(r.0.join(at)).unwrap();
            std::fs::create_dir(r.0.join(at)).unwrap();
            assert_eq!(r.read(), Err(NOT_FILE), "{at}");
        }
        // A refused etc/os-release is not looked past.
        let r = Root::new("no-past");
        r.put("etc/os-release", ETC, 0o666);
        r.put("usr/lib/os-release", USR, 0o644);
        assert_eq!(r.read(), Err(WRITABLE));
    });
}

#[test]
fn each_directory_must_be_owned_and_not_writable() {
    each_route(|| {
        for (dir, at) in [("etc", ETC_OS_RELEASE), ("usr/lib", USR_LIB_OS_RELEASE)] {
            let r = Root::new("dir-checks");
            r.put(at, ETC, 0o644);
            // A good directory is accepted.
            assert!(r.read().is_ok(), "{dir}");
            r.chmod(dir, 0o775);
            assert_eq!(r.read(), Err(WRITABLE), "{dir}");
            r.chmod(dir, 0o757);
            assert_eq!(r.read(), Err(WRITABLE), "{dir}");
            r.chmod(dir, 0o1777);
            assert_eq!(r.read(), Err(WRITABLE), "{dir}");
            r.chmod(dir, 0o755);
            assert!(r.read().is_ok(), "{dir}");
            // The owner is given by the caller, as for the file.
            let owner = uid(&r.0);
            assert_eq!(
                read_os_release(&r.0, owner.wrapping_add(1), MAX_OS_RELEASE_BYTES),
                Err(WRONG_OWNER),
                "{dir}"
            );
        }
        // A writable etc is refused even when etc/os-release is the usual
        // link, and is not looked past.
        let r = Root::new("dir-no-past");
        r.put("usr/lib/os-release", USR, 0o644);
        r.link("../usr/lib/os-release", "etc/os-release");
        r.chmod("etc", 0o777);
        assert_eq!(r.read(), Err(WRITABLE));
        r.chmod("etc", 0o755);
        assert_eq!(r.read(), got(USR_LIB_OS_RELEASE, USR));
    });
}

#[test]
fn a_link_on_the_way_is_refused() {
    each_route(|| {
        let r = Root::new("dir-link");
        std::fs::create_dir_all(r.0.join("real-etc")).unwrap();
        r.put("real-etc/os-release", ETC, 0o644);
        std::fs::remove_dir(r.0.join("etc")).unwrap();
        r.link("real-etc", "etc");
        r.put("usr/lib/os-release", USR, 0o644);
        assert_eq!(r.read(), Err(LINK));
    });
}

#[test]
fn codes_are_stable_and_listed() {
    for c in CODES {
        assert!(c.starts_with("os_release_"), "{c}");
        assert!(c.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
        assert!(c.len() <= 32);
    }
}

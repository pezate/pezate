// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The executor's look at a `diff-backup` host, without root: whether
//! the root helper could copy here ([`probe`]) and the facts of the
//! packages a resolution changes ([`facts`]). Neither is trusted by the
//! helper, which measures everything again; they decide what a person is
//! shown and what V1 hands off.
//!
//! dpkg's status file is read as deb822 (deb822(5)), with the fields of
//! deb-control(5) and dpkg-query(1): `Source`, `Essential`, `Protected`
//! and `Priority`. The number of configuration files comes from the
//! resolution's own measure of dpkg's `conffiles` list
//! (deb-conffiles(5)); a package whose list was not read has no facts.

use std::path::Path;

use pezate_apt_index::deb822::{self, Limits};
use pezate_exec::diff::{PackageFacts, Probe};
use pezate_exec::Resolution;
use rustix::fs::{self as rfs, FileType, Mode, OFlags};

use crate::fs::{fs_magic, BTRFS_SUPER_MAGIC, RAMFS_MAGIC, TMPFS_MAGIC};

/// The root helper's store.
pub const STORE_DIR: &str = "/var/lib/pezate-diffbackup";
/// The store's exact mode.
pub const STORE_MODE: u32 = 0o700;
/// The least free space in the store for a copy to be offered (1 GiB).
/// The helper checks the space a plan needs itself.
pub const MIN_FREE: u64 = 1024 * 1024 * 1024;

/// The store is missing, not a directory, a link, not root's or not
/// exactly 0700.
pub const STORE_INVALID: &str = "diff_store_invalid";
/// The store is in memory: a copy would not survive a reboot.
pub const STORE_IN_MEMORY: &str = "diff_store_in_memory";
/// Less than [`MIN_FREE`] free in the store.
pub const STORE_NO_ROOM: &str = "diff_store_no_room";

const LIMITS: Limits = Limits {
    max_stanzas: 200_000,
    max_fields: 64,
    max_line: 256 * 1024,
};

/// Whether a snapshot method is available on this host: `/`, opened at
/// `root`, is btrfs (`statfs` magic). Only that is looked at, not whether
/// snapper is installed or configured: the sentence it gives says the
/// method could be used. `false` when it cannot be told.
pub fn snapshot_available(root: &Path) -> bool {
    rfs::open(
        root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()
    .and_then(|fd| fs_magic(&fd).ok())
        == Some(BTRFS_SUPER_MAGIC)
}

/// Whether the root helper could copy on this host: the store `store`
/// is a directory owned by `owner`, mode exactly [`STORE_MODE`], not a
/// link, on a file system that is not in memory, with at least
/// [`MIN_FREE`] free. Also whether a snapshot method is available (`/`,
/// opened at `root`, is btrfs): never a refusal, since only the
/// configuration chooses the method, but the approved sentence says so.
/// Reads only.
pub fn probe(root: &Path, store: &Path, owner: u32) -> Result<Probe, &'static str> {
    let rfd = rfs::open(
        root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| STORE_INVALID)?;
    let snapshot_available = fs_magic(&rfd).map_err(|_| STORE_INVALID)? == BTRFS_SUPER_MAGIC;
    let fd = match rfs::open(
        store,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(_) => return Err(STORE_INVALID),
    };
    let st = rfs::fstat(&fd).map_err(|_| STORE_INVALID)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory
        || st.st_uid != owner
        || st.st_mode & 0o7777 != STORE_MODE
    {
        return Err(STORE_INVALID);
    }
    let magic = fs_magic(&fd).map_err(|_| STORE_INVALID)?;
    if magic == TMPFS_MAGIC || magic == RAMFS_MAGIC {
        return Err(STORE_IN_MEMORY);
    }
    let v = rfs::fstatvfs(&fd).map_err(|_| STORE_INVALID)?;
    if v.f_bavail.saturating_mul(v.f_frsize) < MIN_FREE {
        return Err(STORE_NO_ROOM);
    }
    Ok(Probe { snapshot_available })
}

/// The facts of each package `res` changes that dpkg's status file
/// `status` lists as installed at that architecture: source, the two
/// flags (any value but `no` counts as `yes`, the closing side), the
/// priority and the number of conffiles the resolution measured. A
/// package not in the file, or whose conffiles list was not read, is
/// left out (V1 then hands it off). A file that does not parse is an
/// error, as it is for the helper.
pub fn facts(status: &[u8], res: &Resolution) -> Result<Vec<PackageFacts>, &'static str> {
    let text = std::str::from_utf8(status).map_err(|_| "not_utf8")?;
    let mut out = Vec::new();
    deb822::for_each_stanza(
        text,
        LIMITS,
        |s| {
            let one = |n: &str| s.single(n);
            let (Some(name), Some(arch)) = (one("Package")?, one("Architecture")?) else {
                return Ok(());
            };
            let Some(c) = res
                .changes
                .iter()
                .find(|c| c.name == name && c.arch == arch)
            else {
                return Ok(());
            };
            let Some(files) = &c.files else {
                return Ok(());
            };
            if files.conffiles_unreadable || files.conffiles_unread > 0 {
                return Ok(());
            }
            if out
                .iter()
                .any(|f: &PackageFacts| f.name == name && f.arch == arch)
            {
                return Err("duplicate_package");
            }
            let source = one("Source")?
                .and_then(|v| v.split(' ').next())
                .filter(|v| !v.is_empty())
                .unwrap_or(name);
            out.push(PackageFacts {
                name: name.to_string(),
                arch: arch.to_string(),
                source: source.to_string(),
                essential: !matches!(one("Essential")?, None | Some("no")),
                protected: !matches!(one("Protected")?, None | Some("no")),
                priority: one("Priority")?.map(str::to_string),
                conffiles: files.conffiles,
            });
            Ok(())
        },
        |w| w,
    )?;
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use pezate_exec::origin::{FilesCheck, FilesKind};
    use pezate_exec::Change;

    fn check(conffiles: u32, unreadable: bool) -> Option<FilesCheck> {
        Some(FilesCheck {
            kind: FilesKind::Unchanged,
            changed: 0,
            missing: 0,
            unreadable: 0,
            walked: 0,
            first: Vec::new(),
            conffiles,
            conffiles_first: Vec::new(),
            conffiles_unread: 0,
            conffiles_unreadable: unreadable,
        })
    }

    fn change(name: &str, files: Option<FilesCheck>) -> Change {
        Change {
            name: name.into(),
            arch: "amd64".into(),
            from: Some("1".into()),
            to: Some("2".into()),
            origin: None,
            files,
        }
    }

    #[test]
    fn the_facts_are_read_from_the_status_file() {
        let status = b"Package: openssl\nStatus: install ok installed\nArchitecture: amd64\n\
Version: 1\nPriority: optional\nSource: openssl (3.0)\n\n\
Package: libc6\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1\n\
Essential: yes\nProtected: maybe\nPriority: required\n\n\
Package: unread\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1\n\n\
Package: other\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1\n";
        let files = |n: u32| check(n, false);
        let res = Resolution {
            changes: vec![
                change("openssl", files(2)),
                change("libc6", files(0)),
                change("unread", check(0, true)),
                change("absent", files(0)),
            ],
            pins_by_pattern: false,
        };
        let got = facts(status, &res).unwrap();
        assert_eq!(got.len(), 2);
        let o = &got[0];
        assert_eq!(
            (o.name.as_str(), o.source.as_str(), o.conffiles),
            ("openssl", "openssl", 2)
        );
        assert!(!o.essential && !o.protected);
        assert_eq!(o.priority.as_deref(), Some("optional"));
        let l = &got[1];
        assert!(l.essential && l.protected);
        assert_eq!(l.source, "libc6");
        assert!(facts(b"\xff", &res).is_err());
    }

    #[test]
    fn the_store_must_be_the_helpers_own() {
        let dir = std::env::temp_dir().join(format!("pezate-diff-probe-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let uid = rustix::process::getuid().as_raw();
        let store = dir.join("store");
        let root = Path::new("/");
        assert_eq!(probe(root, &store, uid), Err(STORE_INVALID));
        std::fs::create_dir(&store).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o750)).unwrap();
        assert_eq!(probe(root, &store, uid), Err(STORE_INVALID));
        std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(probe(root, &store, uid + 1), Err(STORE_INVALID));
        let link = dir.join("link");
        std::os::unix::fs::symlink(&store, &link).unwrap();
        assert_eq!(probe(root, &link, uid), Err(STORE_INVALID));
        // The rest depends on where the test runs: never a wrong word.
        let r = probe(root, &store, uid);
        assert!(
            matches!(r, Ok(_) | Err(STORE_IN_MEMORY | STORE_NO_ROOM)),
            "{r:?}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A btrfs root is a fact, never a refusal: the probe of a btrfs
    /// directory as the root says a snapshot method is available, and
    /// of any other says not. Only runs where such a directory is found.
    #[test]
    fn a_btrfs_root_is_reported_not_refused() {
        let dir = std::env::temp_dir().join(format!("pezate-diff-btrfs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let store = dir.join("store");
        std::fs::create_dir(&store).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o700)).unwrap();
        let uid = rustix::process::getuid().as_raw();
        let magic = |p: &Path| {
            rfs::open(p, OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty())
                .ok()
                .and_then(|fd| fs_magic(&fd).ok())
        };
        if let Ok(p) = probe(&dir, &store, uid) {
            assert_eq!(p.snapshot_available, magic(&dir) == Some(BTRFS_SUPER_MAGIC));
        }
        // The file system alone, also when the store is not usable.
        assert_eq!(
            snapshot_available(&dir),
            magic(&dir) == Some(BTRFS_SUPER_MAGIC)
        );
        assert!(!snapshot_available(&dir.join("missing")));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

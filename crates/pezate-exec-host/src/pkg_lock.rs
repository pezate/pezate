// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Whether a package manager is at work, told without taking any lock.
//!
//! dpkg, apt and rpm hold POSIX record locks (`fcntl` `F_SETLK`) on their
//! lock files while they change the package database. Asking with
//! `F_GETLK` would need the raw `fcntl` call, and taking a lock ourselves
//! (even a shared one, even for a moment) could make a real apt run fail
//! to get its lock. So the executor reads `/proc/locks`, which the kernel
//! keeps for every process and anyone may read, and looks for a lock on
//! the inode of one of the lock files. Nothing is opened for writing and
//! no lock is taken.
//!
//! Only the inode number is compared, not the device: on btrfs the device
//! `stat` reports for a file is the subvolume's anonymous device, which
//! `/proc/locks` does not print. A lock on another file system's file with
//! the same inode number counts as busy too: the safe side (no run).
//!
//! The automatic upgrade services are asked over D-Bus by the host
//! ([`PACKAGE_UNITS`]): any state other than inactive (running, starting,
//! stopping) is busy. `unattended-upgrades.service` is not one of them: on
//! Debian it is the shutdown helper, active the whole time the machine is
//! up; the upgrades themselves run in `apt-daily-upgrade.service`.

use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use pezate_exec::HostError;

/// The kernel's table of file locks.
pub const PROC_LOCKS: &str = "/proc/locks";

/// The lock files of dpkg (the front end's and its own) and rpm. Those not
/// present are skipped.
pub const PACKAGE_LOCKS: &[&str] = &[
    "/var/lib/dpkg/lock-frontend",
    "/var/lib/dpkg/lock",
    "/var/lib/rpm/.rpm.lock",
];

/// The services that update packages by themselves (apt's daily runs,
/// which start unattended-upgrades; dnf-automatic; PackageKit's offline
/// update). A unit not loaded is inactive.
pub const PACKAGE_UNITS: &[&str] = &[
    "apt-daily.service",
    "apt-daily-upgrade.service",
    "dnf-automatic.service",
    "dnf-automatic-download.service",
    "dnf-automatic-install.service",
    "dnf-automatic-notifyonly.service",
    "dnf5-automatic.service",
    "packagekit-offline-update.service",
];

/// Most bytes of `/proc/locks` read; a longer table cannot be told.
pub const MAX_PROC_LOCKS: u64 = 4 << 20;

fn no(code: &'static str) -> HostError {
    HostError { code }
}

/// The inode numbers of the lock files present, read without following a
/// link at the last component.
pub fn lock_inodes(paths: &[PathBuf]) -> Result<Vec<u64>, HostError> {
    let mut out = Vec::new();
    for p in paths {
        match std::fs::symlink_metadata(p) {
            Ok(m) => out.push(m.ino()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(no("package_lock_unreadable")),
        }
    }
    Ok(out)
}

/// Whether a line of `/proc/locks` text holds a lock on one of `inodes`.
/// Each line names the locked file as `<major>:<minor>:<inode>` (hex,
/// hex, decimal); waiting locks (`->`) count too.
pub fn inode_locked(text: &str, inodes: &[u64]) -> bool {
    text.lines().any(|line| {
        line.split_whitespace().any(|tok| {
            let mut parts = tok.split(':');
            match (parts.next(), parts.next(), parts.next(), parts.next()) {
                (Some(maj), Some(min), Some(ino), None) => {
                    let hex = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit());
                    hex(maj) && hex(min) && ino.parse::<u64>().is_ok_and(|n| inodes.contains(&n))
                }
                _ => false,
            }
        })
    })
}

/// Whether one of the lock files `locks` is locked now, by the kernel's
/// table at `proc_locks`.
pub fn locked(proc_locks: &Path, locks: &[PathBuf]) -> Result<bool, HostError> {
    let inodes = lock_inodes(locks)?;
    if inodes.is_empty() {
        return Ok(false);
    }
    let mut text = String::new();
    std::fs::File::open(proc_locks)
        .and_then(|f| f.take(MAX_PROC_LOCKS + 1).read_to_string(&mut text))
        .map_err(|_| no("proc_locks_unreadable"))?;
    if text.len() as u64 > MAX_PROC_LOCKS {
        return Err(no("proc_locks_too_large"));
    }
    Ok(inode_locked(&text, &inodes))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    /// A temporary directory, removed with its contents on drop, also when
    /// the test panics.
    struct TmpDir(std::path::PathBuf);

    impl Drop for TmpDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    impl std::ops::Deref for TmpDir {
        type Target = std::path::Path;
        fn deref(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl AsRef<std::path::Path> for TmpDir {
        fn as_ref(&self) -> &std::path::Path {
            &self.0
        }
    }

    fn tmp(tag: &str) -> TmpDir {
        let d = std::env::temp_dir().join(format!("pezate-lock-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        TmpDir(d)
    }

    #[test]
    fn the_table_is_read_by_inode() {
        let text = "1: POSIX  ADVISORY  WRITE 1234 08:01:131090 0 EOF\n\
                    1: -> POSIX  ADVISORY  WRITE 1240 08:01:777 0 EOF\n\
                    2: FLOCK  ADVISORY  WRITE 99 00:1a:42 0 EOF\n";
        assert!(inode_locked(text, &[131090]));
        assert!(inode_locked(text, &[777]));
        assert!(inode_locked(text, &[5, 42]));
        assert!(!inode_locked(text, &[1234]), "a pid is not an inode");
        assert!(!inode_locked(text, &[1, 2]));
        assert!(!inode_locked("", &[42]));
        assert!(!inode_locked("1: POSIX x:y:42 0 EOF\n", &[42]));
    }

    #[test]
    fn missing_lock_files_are_skipped_and_nothing_is_locked() {
        let d = tmp("missing");
        let none = vec![d.join("lock-frontend")];
        assert_eq!(lock_inodes(&none).unwrap(), Vec::<u64>::new());
        // The table is not even read.
        assert_eq!(locked(&d.join("no-table"), &none), Ok(false));
    }

    #[test]
    fn a_lock_on_the_file_is_busy() {
        let d = tmp("held");
        let lock = d.join("lock-frontend");
        std::fs::write(&lock, b"").unwrap();
        let ino = lock_inodes(std::slice::from_ref(&lock)).unwrap()[0];
        let table = d.join("locks");
        std::fs::write(
            &table,
            format!("1: POSIX  ADVISORY  WRITE 1 fd:00:{ino} 0 EOF\n"),
        )
        .unwrap();
        assert_eq!(locked(&table, std::slice::from_ref(&lock)), Ok(true));
        std::fs::write(&table, "1: POSIX  ADVISORY  WRITE 1 fd:00:1 0 EOF\n").unwrap();
        assert_eq!(locked(&table, std::slice::from_ref(&lock)), Ok(false));
        assert_eq!(
            locked(&d.join("no-table"), std::slice::from_ref(&lock)),
            Err(no("proc_locks_unreadable"))
        );
    }

    #[test]
    fn a_real_lock_shows_in_the_kernel_table() {
        if std::fs::File::open(PROC_LOCKS).is_err() {
            return;
        }
        let d = tmp("real");
        let path = d.join("lock-frontend");
        let f = std::fs::File::create(&path).unwrap();
        let paths = vec![path];
        assert_eq!(locked(Path::new(PROC_LOCKS), &paths), Ok(false));
        rustix::fs::fcntl_lock(&f, rustix::fs::FlockOperation::NonBlockingLockExclusive).unwrap();
        assert_eq!(locked(Path::new(PROC_LOCKS), &paths), Ok(true));
        drop(f);
        assert_eq!(locked(Path::new(PROC_LOCKS), &paths), Ok(false));
    }
}

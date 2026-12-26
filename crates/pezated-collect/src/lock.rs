// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! One run at a time.
//!
//! Each run first takes an exclusive `flock` on [`LOCK_FILE`] in its
//! state directory, the directory of its audit log (by default
//! `/var/lib/pezate-collect`), without waiting, before the audit log is
//! opened and before any file is written or removed. Two runs at once (a
//! run of the unit and a run started by hand) would append to the same
//! audit log, and one could remove the `.<name>.tmp` file the other is
//! writing in the feed or status directory ([`crate::write`]).
//!
//! A run that finds the lock held prints [`BUSY_LINE`] and ends with
//! [`EXIT_BUSY`]: it reads no source and changes no file, the status
//! file included. The status is not 0 because the unit starts the
//! planner on success (`OnSuccess=`), and a run that did nothing has
//! nothing new for it; the run holding the lock starts the planner when
//! it ends, if it is the unit's run. The lock is released when the
//! process ends, however it ends; the file itself stays.
//!
//! A held lock is not recorded anywhere but in that line: counting busy
//! runs would mean writing state while another run owns it. Monitoring
//! can match the fixed line in the journal of `pezated-collect.service`.
//!
//! The file is opened as in `flock(2)` and `open(2)`: `O_NOFOLLOW` (a
//! link in its place is refused), `O_CLOEXEC`, created with mode 0600,
//! then checked to be a regular file owned by the run's user, then locked
//! with `LOCK_EX | LOCK_NB`; `EWOULDBLOCK` means another holder.

use std::fs::{self, File};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use rustix::fs::{FlockOperation, OFlags};

/// The lock file's name in the state directory.
pub const LOCK_FILE: &str = "collect.lock";

/// The lock file's mode when it is created.
pub const LOCK_MODE: u32 = 0o600;

/// The line printed (to stderr, so to the journal) by a run that finds
/// the lock held. It is fixed, so monitoring can match it.
pub const BUSY_LINE: &str = "pezated-collect: another run holds collect.lock; nothing done";

/// The exit status of a run that found the lock held. Not 0 and not
/// [`crate::collect::EXIT_FIRST_FILL`], the statuses on which the unit
/// starts the planner.
pub const EXIT_BUSY: u8 = 3;

/// The result of [`take`].
#[derive(Debug)]
pub enum Lock {
    /// The lock is this run's until the file is closed.
    Held(File),
    /// Another run holds it.
    Busy,
}

/// The state directory of a run whose audit log is `audit_log`: the
/// log's directory, or `.` for a bare file name.
pub fn state_dir(audit_log: &Path) -> PathBuf {
    match audit_log.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

/// Check that `dir` is a directory (not a link) owned by `uid` and not
/// writable by group or others, so that the lock file in it is the
/// run's own. Error codes: `dir_missing`, `dir_not_dir`,
/// `dir_wrong_owner`, `dir_writable`.
pub fn check_dir(dir: &Path, uid: u32) -> Result<(), &'static str> {
    let m = fs::symlink_metadata(dir).map_err(|_| "dir_missing")?;
    if !m.file_type().is_dir() {
        Err("dir_not_dir")
    } else if m.uid() != uid {
        Err("dir_wrong_owner")
    } else if m.mode() & 0o022 != 0 {
        Err("dir_writable")
    } else {
        Ok(())
    }
}

/// Take the lock in `state_dir`: open (or create, mode [`LOCK_MODE`])
/// its [`LOCK_FILE`] without following a link, check that it is a
/// regular file owned by `uid`, and `flock(LOCK_EX | LOCK_NB)` it. Error
/// codes: `lock_open_failed`, `lock_not_ours`, `lock_failed`.
pub fn take(state_dir: &Path, uid: u32) -> Result<Lock, &'static str> {
    let f = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(LOCK_MODE)
        .custom_flags((OFlags::NOFOLLOW | OFlags::CLOEXEC).bits() as i32)
        .open(state_dir.join(LOCK_FILE))
        .map_err(|_| "lock_open_failed")?;
    let m = f.metadata().map_err(|_| "lock_open_failed")?;
    if !m.file_type().is_file() || m.uid() != uid {
        return Err("lock_not_ours");
    }
    match rustix::fs::flock(&f, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(Lock::Held(f)),
        Err(rustix::io::Errno::WOULDBLOCK) => Ok(Lock::Busy),
        Err(_) => Err("lock_failed"),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// A second take while the first is held is `Busy`; once the first is
    /// closed, the lock can be taken again. The file is 0600; a link in
    /// its place, and another user's file, are refused.
    #[test]
    fn one_holder_at_a_time() {
        let d = std::env::temp_dir().join(format!("pezated-collect-lock-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        fs::set_permissions(&d, fs::Permissions::from_mode(0o700)).unwrap();
        let uid = fs::metadata("/proc/self").unwrap().uid();
        assert_eq!(check_dir(&d, uid), Ok(()));
        let first = take(&d, uid).unwrap();
        assert!(matches!(first, Lock::Held(_)));
        assert_eq!(
            fs::metadata(d.join(LOCK_FILE)).unwrap().mode() & 0o7777,
            LOCK_MODE
        );
        assert!(matches!(take(&d, uid).unwrap(), Lock::Busy));
        drop(first);
        assert!(matches!(take(&d, uid).unwrap(), Lock::Held(_)));
        assert_eq!(take(&d, uid.wrapping_add(1)).unwrap_err(), "lock_not_ours");
        fs::remove_file(d.join(LOCK_FILE)).unwrap();
        std::os::unix::fs::symlink("/dev/null", d.join(LOCK_FILE)).unwrap();
        assert_eq!(take(&d, uid).unwrap_err(), "lock_open_failed");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn the_state_directory_is_the_audit_logs() {
        assert_eq!(
            state_dir(Path::new("/var/lib/pezate-collect/audit.jsonl")),
            Path::new("/var/lib/pezate-collect")
        );
        assert_eq!(state_dir(Path::new("audit.jsonl")), Path::new("."));
    }

    #[test]
    fn the_state_directory_is_checked() {
        let d =
            std::env::temp_dir().join(format!("pezated-collect-lockdir-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let uid = fs::metadata("/proc/self").unwrap().uid();
        fs::set_permissions(&d, fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(check_dir(&d, uid), Err("dir_writable"));
        fs::set_permissions(&d, fs::Permissions::from_mode(0o751)).unwrap();
        assert_eq!(check_dir(&d, uid.wrapping_add(1)), Err("dir_wrong_owner"));
        assert_eq!(check_dir(&d.join("missing"), uid), Err("dir_missing"));
        fs::write(d.join("f"), b"").unwrap();
        assert_eq!(check_dir(&d.join("f"), uid), Err("dir_not_dir"));
        std::os::unix::fs::symlink(&d, d.join("l")).unwrap();
        assert_eq!(check_dir(&d.join("l"), uid), Err("dir_not_dir"));
        let _ = fs::remove_dir_all(&d);
    }
}

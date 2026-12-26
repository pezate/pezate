// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! One run at a time.
//!
//! Each run first takes an exclusive `flock` on [`LOCK_FILE`] in its
//! state directory and then on [`LOCK_FILE`] in its input directory
//! ([`take_all`]), without waiting. Two runs at once (a timer run and a
//! run started by hand, or a restart while an old process still runs)
//! would double the request rate against a source and write the same
//! manifest and state file. The input directory is locked too, so that a
//! run started by hand with another `--state-dir` (so another state file
//! and another interval) still cannot write the same input directory
//! beside the timer's run. A run that cannot take every lock prints
//! [`BUSY_LINE`] and ends with status 0 before the audit log is opened:
//! it sends no request and changes no file. The locks are released when
//! the process ends, however it ends; the files themselves stay.
//!
//! A held lock is not recorded anywhere but in that line: counting busy
//! runs would mean writing state while another run owns it. A lock held
//! for long shows, besides the line on every timer run, as `feed_stale`
//! once the feed grows old. Monitoring can match the fixed line in the
//! journal of `pezate-fetch.service`.

use std::fs::File;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use rustix::fs::{FlockOperation, OFlags};

/// The lock file's name in the state directory and in the input
/// directory.
pub const LOCK_FILE: &str = "fetch.lock";

/// The line printed (to stderr, so to the journal) by a run that finds
/// a lock held, whichever of the two. It is fixed, so monitoring can
/// match it.
pub const BUSY_LINE: &str = "pezate-fetch: another run holds fetch.lock; nothing done";

/// The result of [`take`].
#[derive(Debug)]
pub enum Lock {
    /// The lock is this run's until the file is closed.
    Held(File),
    /// Another run holds it.
    Busy,
}

/// Take the lock in `state_dir`: open (or create, mode 0600) its
/// [`LOCK_FILE`] without following a link, check that it is a regular
/// file owned by `uid`, and `flock(LOCK_EX | LOCK_NB)` it. Error codes:
/// `lock_open_failed`, `lock_not_ours`, `lock_failed`.
pub fn take(state_dir: &Path, uid: u32) -> Result<Lock, &'static str> {
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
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

/// The result of [`take_all`].
#[derive(Debug)]
pub enum Locks {
    /// Every lock is this run's until the files are closed.
    Held(Vec<File>),
    /// Another run holds one of them; none is kept.
    Busy,
}

/// [`take`] in each of `dirs`, in that order (the state directory, then
/// the input directory). A directory that is the same as one before it
/// (the same device and inode, as when both settings name one directory)
/// is locked once, since a second open of the same file would find this
/// run's own lock. The first `Busy` lets go of the locks already taken
/// and is `Busy`; the first error does the same and is that error, or
/// `lock_open_failed` when a directory cannot be looked at.
pub fn take_all(dirs: &[&Path], uid: u32) -> Result<Locks, &'static str> {
    let mut seen: Vec<(u64, u64)> = Vec::new();
    let mut held = Vec::new();
    for dir in dirs {
        let m = std::fs::metadata(dir).map_err(|_| "lock_open_failed")?;
        let id = (m.dev(), m.ino());
        if seen.contains(&id) {
            continue;
        }
        seen.push(id);
        match take(dir, uid)? {
            Lock::Held(f) => held.push(f),
            Lock::Busy => return Ok(Locks::Busy),
        }
    }
    Ok(Locks::Held(held))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use super::*;

    /// A second take while the first is held is `Busy`; once the first is
    /// closed, the lock can be taken again. A link in its place is
    /// refused.
    #[test]
    fn one_holder_at_a_time() {
        let d = std::env::temp_dir().join(format!("pezate-fetch-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let uid = std::fs::metadata("/proc/self").unwrap().uid();
        let first = take(&d, uid).unwrap();
        assert!(matches!(first, Lock::Held(_)));
        assert!(matches!(take(&d, uid).unwrap(), Lock::Busy));
        drop(first);
        assert!(matches!(take(&d, uid).unwrap(), Lock::Held(_)));
        assert_eq!(take(&d, uid.wrapping_add(1)).unwrap_err(), "lock_not_ours");
        std::fs::remove_file(d.join(LOCK_FILE)).unwrap();
        std::os::unix::fs::symlink("/dev/null", d.join(LOCK_FILE)).unwrap();
        assert_eq!(take(&d, uid).unwrap_err(), "lock_open_failed");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Both directories are locked: a holder of either one makes the
    /// whole take `Busy`, and a `Busy` keeps no lock. One directory named
    /// twice is locked once.
    #[test]
    fn the_input_directory_is_locked_too() {
        let base = std::env::temp_dir().join(format!("pezate-fetch-locks-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (state, other_state, input) =
            (base.join("fetch"), base.join("fetch2"), base.join("input"));
        for d in [&state, &other_state, &input] {
            std::fs::create_dir_all(d).unwrap();
        }
        let uid = std::fs::metadata("/proc/self").unwrap().uid();
        let first = take_all(&[&state, &input], uid).unwrap();
        let Locks::Held(files) = &first else {
            panic!("{first:?}");
        };
        assert_eq!(files.len(), 2);
        // Another state directory, the same input directory: busy.
        assert!(matches!(
            take_all(&[&other_state, &input], uid).unwrap(),
            Locks::Busy
        ));
        // That busy take let go of the other state directory's lock.
        assert!(matches!(take(&other_state, uid).unwrap(), Lock::Held(_)));
        drop(first);
        // The input directory alone held by another: busy, and the state
        // directory's lock taken first is let go again.
        let input_only = take(&input, uid).unwrap();
        assert!(matches!(
            take_all(&[&state, &input], uid).unwrap(),
            Locks::Busy
        ));
        assert!(matches!(take(&state, uid).unwrap(), Lock::Held(_)));
        drop(input_only);
        // One directory as both: one lock, not busy against itself.
        let Locks::Held(files) = take_all(&[&state, &state], uid).unwrap() else {
            panic!("one directory named twice was busy");
        };
        assert_eq!(files.len(), 1);
        drop(files);
        // A directory that is not there: an error, no lock kept.
        assert_eq!(
            take_all(&[&state, &base.join("missing")], uid).unwrap_err(),
            "lock_open_failed"
        );
        assert!(matches!(take(&state, uid).unwrap(), Lock::Held(_)));
        let _ = std::fs::remove_dir_all(&base);
    }
}

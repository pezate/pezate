// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Check 15: dpkg's locks, with the fake look and with the real one
//! against temporary files. The expected results come from fcntl(2) and
//! the design; nothing here runs apt, apt-mark or dpkg.

use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use rustix::fs::{self as rfs, FlockOperation};

use super::*;
use crate::dpkg_lock::{FcntlLocks, Why};

/// The fixed sentence and the code's place in the table.
fn is_dpkg_busy(out: &Outcome, detail: &str) {
    assert_eq!((out.code, out.detail), ("dpkg_busy", Some(detail)));
    assert_eq!(out.exit_code(), 22);
    assert_eq!(codes::group(out.code), Group::BeforeChange);
    assert!(out
        .journal_line()
        .contains("action=\"apt or dpkg is running; run this plan again when it has finished\""));
}

#[test]
fn a_held_frontend_lock_is_dpkg_busy_and_spends_nothing() {
    let e = refused("dpkg_busy", |e| {
        e.dpkg.get_mut().state.insert("lock-frontend", Probe::Held);
    });
    let (out, _) = e.go();
    is_dpkg_busy(&out, "lock-frontend");
    let r = e.result();
    assert_eq!(r.detail.as_deref(), Some("lock-frontend"));
    assert!(r.steps.iter().all(|s| s.outcome == PENDING));
    assert!(!e.used_copy().exists(), "no copy left");
    // Once dpkg has finished, the same plan runs.
    e.dpkg.borrow_mut().state.clear();
    let (out, r) = e.go();
    assert_eq!(out.code, "done", "{out:?}");
    assert_eq!(r.calls.len(), 1);
    assert!(e.used_copy().exists());
}

#[test]
fn a_held_database_lock_is_dpkg_busy_too() {
    let e = refused("dpkg_busy", |e| {
        e.dpkg.get_mut().state.insert("lock", Probe::Held);
    });
    let (out, _) = e.go();
    is_dpkg_busy(&out, "lock");
    assert!(!e.used_copy().exists());
}

#[test]
fn free_locks_go_on() {
    let e = env();
    let (out, r) = e.go();
    assert_eq!(out.code, "done", "{out:?}");
    assert_eq!(r.calls.len(), 1);
    let seen = &e.dpkg.borrow().seen;
    let want: Vec<(PathBuf, u32)> = ["lock-frontend", "lock"]
        .iter()
        .map(|n| (e.o.dpkg_dir.join(n), e.o.dpkg_owner))
        .collect();
    assert_eq!(*seen, want);
}

#[test]
fn missing_lock_files_are_free() {
    let mut e = env();
    let st = &mut e.dpkg.get_mut().state;
    st.insert("lock-frontend", Probe::Missing);
    st.insert("lock", Probe::Missing);
    let (out, r) = e.go();
    assert_eq!(out.code, "done", "{out:?}");
    assert_eq!(r.calls.len(), 1);
}

#[test]
fn a_lock_that_cannot_be_looked_at_is_refused() {
    for name in ["lock-frontend", "lock"] {
        for &why in crate::dpkg_lock::WHYS {
            let e = refused("status_unreadable", |e| {
                e.dpkg.get_mut().state.insert(name, Probe::Unreadable(why));
            });
            let (out, _) = e.go();
            let want = crate::dpkg_lock::detail(name, why);
            assert_eq!(out.detail, Some(want));
            assert!(want.starts_with(&format!("{name}:")), "{want}");
            // The result file with that detail reads back.
            assert_eq!(e.result().detail.as_deref(), Some(want));
            assert_eq!(codes::group(out.code), Group::BeforeChange);
            assert!(!e.used_copy().exists());
        }
    }
}

#[test]
fn the_details_are_a_closed_list() {
    let mut seen = BTreeSet::new();
    for name in crate::dpkg_lock::LOCKS {
        for &why in crate::dpkg_lock::WHYS {
            assert!(seen.insert(crate::dpkg_lock::detail(name, why)));
        }
    }
    assert_eq!(
        seen.into_iter().collect::<Vec<_>>(),
        [
            "lock-frontend:link",
            "lock-frontend:lock",
            "lock-frontend:open",
            "lock-frontend:owner",
            "lock-frontend:path",
            "lock-frontend:type",
            "lock:link",
            "lock:lock",
            "lock:open",
            "lock:owner",
            "lock:path",
            "lock:type",
        ]
    );
}

#[test]
fn no_call_no_look() {
    // The only step has nothing to do: apt-mark is not run, so dpkg's
    // locks do not matter.
    let mut e = env();
    e.set_pkg("openssl", vec!["amd64"], true);
    e.ours(&["openssl"]);
    e.dpkg.get_mut().state.insert("lock-frontend", Probe::Held);
    let (out, r) = e.go();
    assert_eq!(out.code, "done", "{out:?}");
    assert!(r.calls.is_empty());
    assert!(e.dpkg.borrow().seen.is_empty());
}

/// A scratch directory for the real look, removed on drop.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn scratch() -> Scratch {
    let d = std::env::temp_dir().join(format!(
        "pezate-hold-locks-{}-{}",
        std::process::id(),
        N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&d);
    mkdir(&d, 0o700);
    Scratch(d)
}

const HOLDER_ENV: &str = "PEZATE_HOLD_TEST_LOCK_HOLDER";
/// Longest the parent waits for each step of the child.
const PARENT_WAIT: Duration = Duration::from_secs(10);
/// Longest the child holds the lock, whatever the parent does.
const CHILD_LIFE: Duration = Duration::from_secs(30);

/// A marker file next to the lock: the child writes `<lock>.locked` once
/// it holds the lock, and ends once `<lock>.done` is there.
fn marker(lock: &Path, ext: &str) -> PathBuf {
    let mut p = lock.as_os_str().to_owned();
    p.push(ext);
    PathBuf::from(p)
}

/// Not a test: the child of [`the_real_look_sees_another_process_lock`].
/// It holds an fcntl(2) record lock on the file named by [`HOLDER_ENV`]
/// until the `.done` marker appears or [`CHILD_LIFE`] has passed, so it
/// always ends on its own. No pipe is used: nothing can block on one.
#[test]
#[ignore = "run only as a child process"]
fn lock_holder_child() {
    let Some(p) = std::env::var_os(HOLDER_ENV) else {
        return;
    };
    let path = PathBuf::from(p);
    let deadline = Instant::now() + CHILD_LIFE;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    // fcntl(fd, F_SETLK, F_WRLCK): a write record lock, as apt and dpkg
    // hold.
    rfs::fcntl_lock(&f, FlockOperation::NonBlockingLockExclusive).unwrap();
    std::fs::write(marker(&path, ".locked"), b"").unwrap();
    while Instant::now() < deadline && !marker(&path, ".done").exists() {
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Kill and reap the child, then fail.
fn give_up(child: &mut Child, why: &str) -> ! {
    let _ = child.kill();
    let _ = child.wait();
    panic!("{why}");
}

/// Wait at most [`PARENT_WAIT`] for `ready` while the child runs; on a
/// time-out or an early end, kill and reap it and fail.
fn wait_ready(child: &mut Child, ready: &Path) {
    let deadline = Instant::now() + PARENT_WAIT;
    while !ready.exists() {
        match child.try_wait() {
            Ok(None) => {}
            Ok(Some(st)) => give_up(child, &format!("the child ended early: {st}")),
            Err(e) => give_up(child, &format!("try_wait: {e}")),
        }
        if Instant::now() >= deadline {
            give_up(child, "timed out waiting for the child's lock");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Wait at most [`PARENT_WAIT`] for the child to end; on a time-out, kill
/// and reap it and fail.
fn wait_end(child: &mut Child) -> std::process::ExitStatus {
    let deadline = Instant::now() + PARENT_WAIT;
    loop {
        match child.try_wait() {
            Ok(Some(st)) => return st,
            Ok(None) => {}
            Err(e) => give_up(child, &format!("try_wait: {e}")),
        }
        if Instant::now() >= deadline {
            give_up(child, "timed out waiting for the child to end");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn the_real_look_sees_another_process_lock() {
    let d = scratch();
    let (uid, _) = me();
    let path = d.0.join("lock-frontend");
    std::fs::write(&path, b"").unwrap();
    assert_eq!(FcntlLocks.probe(&path, uid), Probe::Free);
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "tests::dpkg::lock_holder_child",
            "--exact",
            "--ignored",
            "--test-threads=1",
        ])
        .env(HOLDER_ENV, &path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_ready(&mut child, &marker(&path, ".locked"));
    let held = FcntlLocks.probe(&path, uid);
    // Looking took nothing: still held, and still the child's.
    let again = FcntlLocks.probe(&path, uid);
    std::fs::write(marker(&path, ".done"), b"").unwrap();
    let st = wait_end(&mut child);
    assert_eq!(held, Probe::Held);
    assert_eq!(again, Probe::Held);
    assert!(st.success(), "{st}");
    assert_eq!(FcntlLocks.probe(&path, uid), Probe::Free);
}

#[test]
fn the_real_look_is_not_flock() {
    // A flock(2) lock is another kind of lock on Linux: fcntl(2) record
    // locks do not see it, so a look that sees one would be the wrong
    // call. dpkg's locks are record locks.
    let d = scratch();
    let (uid, _) = me();
    let path = d.0.join("lock");
    std::fs::write(&path, b"").unwrap();
    let f = std::fs::File::open(&path).unwrap();
    rfs::flock(&f, FlockOperation::NonBlockingLockExclusive).unwrap();
    assert_eq!(FcntlLocks.probe(&path, uid), Probe::Free);
}

#[test]
fn the_real_look_needs_no_write_access() {
    // Opened for reading only: a lock file the helper may not write is
    // looked at all the same (fcntl(2): a read lock needs a descriptor
    // open for reading).
    let d = scratch();
    let (uid, _) = me();
    let path = d.0.join("lock");
    std::fs::write(&path, b"").unwrap();
    mode(&path, 0o400);
    assert_eq!(FcntlLocks.probe(&path, uid), Probe::Free);
}

#[test]
fn a_link_anywhere_on_the_path_stops_the_look() {
    let d = scratch();
    let (uid, _) = me();
    let real = d.0.join("real");
    mkdir(&real, 0o700);
    std::fs::write(real.join("lock"), b"").unwrap();
    let via = d.0.join("via");
    std::os::unix::fs::symlink(&real, &via).unwrap();
    assert_eq!(FcntlLocks.probe(&real.join("lock"), uid), Probe::Free);
    assert_eq!(
        FcntlLocks.probe(&via.join("lock"), uid),
        Probe::Unreadable(Why::Link)
    );
}

#[test]
fn the_real_look_missing_and_odd_files() {
    let d = scratch();
    let (uid, _) = me();
    assert_eq!(
        FcntlLocks.probe(&d.0.join("lock-frontend"), uid),
        Probe::Missing
    );
    let dir = d.0.join("lock");
    mkdir(&dir, 0o700);
    assert_eq!(FcntlLocks.probe(&dir, uid), Probe::Unreadable(Why::Type));
    let file = d.0.join("file");
    std::fs::write(&file, b"").unwrap();
    let link = d.0.join("link");
    std::os::unix::fs::symlink(&file, &link).unwrap();
    assert_eq!(FcntlLocks.probe(&link, uid), Probe::Unreadable(Why::Link));
    assert_eq!(
        FcntlLocks.probe(&file, uid.wrapping_add(1)),
        Probe::Unreadable(Why::Owner)
    );
    assert_eq!(
        FcntlLocks.probe(Path::new("relative"), uid),
        Probe::Unreadable(Why::Path)
    );
    // Looking changes nothing in the file.
    assert_eq!(std::fs::read(&file).unwrap(), b"");
}

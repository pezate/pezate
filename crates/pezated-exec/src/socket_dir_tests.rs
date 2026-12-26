// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The socket directories' setgid bit and the group and mode of the bound
//! socket: `socket_dir_invalid` without the bit, `socket_group_mismatch`
//! and `socket_mode_mismatch` after binding, and a socket in a setgid
//! directory getting the directory's group.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use super::{bind, check_socket_dir, Kind, Policy, SocketSpec};

static COUNTER: AtomicU32 = AtomicU32::new(0);

/// A fresh directory with `mode`, short enough for `sun_path`.
struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn dir(mode: u32) -> Dir {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let uid = crate::env::my_uid().unwrap();
    let base = PathBuf::from(format!("/tmp/claude-{uid}"));
    std::fs::create_dir_all(&base).unwrap();
    let p = base.join(format!("pzk-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir(&p).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
    Dir(p)
}

fn spec(dir_group: u32) -> SocketSpec {
    SocketSpec {
        dir_group,
        mode: 0o660,
        policy: Policy::default(),
    }
}

fn gid_of(p: &Path) -> u32 {
    std::fs::symlink_metadata(p).unwrap().gid()
}

/// Nothing is left in `d` after a refused bind.
fn empty(d: &Path) -> bool {
    std::fs::read_dir(d).unwrap().next().is_none()
}

#[test]
fn socket_directory_without_setgid_is_refused() {
    for k in [Kind::Plan, Kind::Admin, Kind::Audit] {
        let e = crate::tests::env("sgid");
        let d = e.run.join(k.dir());
        for mode in [0o700, 0o710, 0o750] {
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(mode)).unwrap();
            let err = check_socket_dir(&e.opts, k).expect_err("must refuse");
            assert_eq!(err.code, "socket_dir_invalid", "{k:?} {mode:o}");
        }
        for mode in [0o2700, 0o2710, 0o2750] {
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(check_socket_dir(&e.opts, k).unwrap(), d, "{k:?} {mode:o}");
        }
        // Setgid does not excuse group write or access for others.
        for mode in [0o2770, 0o2755] {
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(mode)).unwrap();
            let err = check_socket_dir(&e.opts, k).expect_err("must refuse");
            assert_eq!(err.code, "socket_dir_invalid", "{k:?} {mode:o}");
        }
    }
}

#[test]
fn socket_with_another_group_is_refused() {
    // No setgid: the socket gets our primary group, not the expected one.
    let d = dir(0o750);
    let expected = gid_of(&d.0).wrapping_add(1);
    for k in [Kind::Plan, Kind::Admin, Kind::Audit] {
        let err = bind(&d.0, k, &spec(expected)).expect_err("must refuse");
        assert_eq!(err.code, "socket_group_mismatch", "{k:?}");
        assert!(empty(&d.0), "{k:?}: the socket was removed");
    }
}

#[test]
fn socket_with_another_mode_is_refused() {
    let d = dir(0o2750);
    let g = gid_of(&d.0);
    for mode in [0o600, 0o666, 0o640] {
        let mut s = spec(g);
        s.mode = mode;
        let err = bind(&d.0, Kind::Plan, &s).expect_err("must refuse");
        assert_eq!(err.code, "socket_mode_mismatch", "{mode:o}");
        assert!(empty(&d.0), "{mode:o}: the socket was removed");
    }
}

#[test]
fn socket_in_setgid_directory_gets_its_group() {
    let d = dir(0o2750);
    let g = gid_of(&d.0);
    for k in [Kind::Plan, Kind::Admin, Kind::Audit] {
        let l = bind(&d.0, k, &spec(g)).unwrap();
        let m = std::fs::symlink_metadata(d.0.join(k.file())).unwrap();
        assert_eq!(m.gid(), g, "{k:?}");
        assert_eq!(m.mode() & 0o7777, 0o660, "{k:?}");
        assert!(!d.0.join(format!(".{}.tmp", k.file())).exists(), "{k:?}");
        drop(l);
    }
}

/// A supplementary group of ours that is not our primary group, if any.
fn other_group() -> Option<u32> {
    let primary = crate::env::my_gid().ok()?;
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find_map(|l| l.strip_prefix("Groups:"))?;
    line.split_whitespace()
        .filter_map(|w| w.parse::<u32>().ok())
        .find(|g| *g != primary)
}

/// The bug this guards against: without setgid the socket got the
/// executor's primary group, so members of the directory's group could
/// not connect. With a group other than our primary one, the socket must
/// still get the directory's group.
#[test]
fn socket_gets_a_group_other_than_the_primary_one() {
    let Some(other) = other_group() else {
        eprintln!("skipped: no supplementary group");
        return;
    };
    let d = dir(0o750);
    std::os::unix::fs::chown(&d.0, None, Some(other)).unwrap();
    // chown may clear the setgid bit, so set the mode afterwards.
    std::fs::set_permissions(&d.0, std::fs::Permissions::from_mode(0o2750)).unwrap();
    assert_eq!(gid_of(&d.0), other);
    let l = bind(&d.0, Kind::Plan, &spec(other)).unwrap();
    let m = std::fs::symlink_metadata(d.0.join(Kind::Plan.file())).unwrap();
    assert_eq!(m.gid(), other);
    assert_eq!(m.mode() & 0o7777, 0o660);
    drop(l);
    // The same directory without the bit: our primary group, refused.
    let _ = std::fs::remove_file(d.0.join(Kind::Plan.file()));
    std::fs::set_permissions(&d.0, std::fs::Permissions::from_mode(0o750)).unwrap();
    let err = bind(&d.0, Kind::Plan, &spec(other)).expect_err("must refuse");
    assert_eq!(err.code, "socket_group_mismatch");
    assert!(empty(&d.0));
}

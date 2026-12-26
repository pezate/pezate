// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Atomic replacement of feed files.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::os::unix::fs::PermissionsExt;

use common::Dir;
use pezated_collect::write::{write_atomic, FEED_MODE};

fn names(d: &std::path::Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(d)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

#[test]
fn replaces_and_leaves_no_temporary() {
    let d = Dir::new("write-replace");
    let f = d.feeds();
    write_atomic(&f, "ubuntu-usn.json", b"one").unwrap();
    write_atomic(&f, "ubuntu-usn.json", b"two").unwrap();
    assert_eq!(std::fs::read(f.join("ubuntu-usn.json")).unwrap(), b"two");
    assert_eq!(names(&f), ["ubuntu-usn.json"]);
    let mode = std::fs::metadata(f.join("ubuntu-usn.json"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o7777, FEED_MODE);
}

#[test]
fn removes_a_stale_temporary_and_does_not_follow_it() {
    let d = Dir::new("write-stale");
    let f = d.feeds();
    let target = d.0.join("elsewhere");
    std::fs::write(&target, b"keep").unwrap();
    // A symlink planted at the temporary name is removed, not written through.
    std::os::unix::fs::symlink(&target, f.join(".ubuntu-usn.json.tmp")).unwrap();
    write_atomic(&f, "ubuntu-usn.json", b"new").unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"keep");
    assert_eq!(names(&f), ["ubuntu-usn.json"]);
}

#[test]
fn failure_keeps_the_old_feed() {
    let d = Dir::new("write-fail");
    let f = d.feeds();
    write_atomic(&f, "ubuntu-usn.json", b"old").unwrap();
    // A directory at the destination makes the rename fail.
    std::fs::create_dir(f.join("other.json")).unwrap();
    assert_eq!(write_atomic(&f, "other.json", b"x"), Err("rename_failed"));
    assert_eq!(names(&f), ["other.json", "ubuntu-usn.json"]);
    assert_eq!(std::fs::read(f.join("ubuntu-usn.json")).unwrap(), b"old");
}

#[test]
fn refuses_bad_names_and_dirs() {
    let d = Dir::new("write-refuse");
    let f = d.feeds();
    for bad in ["", ".hidden", "../x", "a/b", "a b"] {
        assert_eq!(write_atomic(&f, bad, b"x"), Err("bad_name"), "{bad}");
    }
    let link = d.0.join("link");
    std::os::unix::fs::symlink(&f, &link).unwrap();
    assert_eq!(write_atomic(&link, "a.json", b"x"), Err("feed_dir_not_dir"));
    assert_eq!(
        write_atomic(&d.0.join("missing"), "a.json", b"x"),
        Err("feed_dir_not_dir")
    );
    assert!(names(&f).is_empty());
}

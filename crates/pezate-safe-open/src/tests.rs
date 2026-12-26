// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used, clippy::panic)]

use super::*;
use std::path::PathBuf;

const NO_LINKS: ResolveFlags = ResolveFlags::NO_SYMLINKS.union(ResolveFlags::NO_MAGICLINKS);
const BELOW: ResolveFlags = NO_LINKS.union(ResolveFlags::BENEATH);
const READ: OFlags = OFlags::RDONLY
    .union(OFlags::NOCTTY)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);

/// A fresh tree:
///
/// ```text
/// a/            directory
/// a/f           regular file "x"
/// a/fifo        FIFO
/// a/link-f      link to f
/// a/link-dir    link to . (a directory)
/// a/sub/g       regular file
/// link-a        link to a
/// file          regular file
/// ```
struct Tree {
    root: PathBuf,
    fd: OwnedFd,
}

impl Tree {
    fn new(tag: &str) -> Tree {
        let root =
            std::env::temp_dir().join(format!("pezate-safe-open-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("a/sub")).unwrap();
        std::fs::write(root.join("a/f"), b"x").unwrap();
        std::fs::write(root.join("a/sub/g"), b"g").unwrap();
        std::fs::write(root.join("file"), b"file").unwrap();
        rfs::mknodat(
            rfs::CWD,
            root.join("a/fifo"),
            FileType::Fifo,
            Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        std::os::unix::fs::symlink("f", root.join("a/link-f")).unwrap();
        std::os::unix::fs::symlink(".", root.join("a/link-dir")).unwrap();
        std::os::unix::fs::symlink("a", root.join("link-a")).unwrap();
        let fd = rfs::open(
            &root,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        Tree { root, fd }
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// What an open gave: the type of what was opened, or the error.
fn verdict(r: Result<OwnedFd, Errno>) -> Result<FileType, Errno> {
    r.map(|fd| FileType::from_raw_mode(rfs::fstat(&fd).unwrap().st_mode))
}

fn by_walk(t: &Tree, path: &str, flags: OFlags, resolve: ResolveFlags) -> Result<FileType, Errno> {
    verdict(walk(&t.fd, path, flags, Mode::empty(), resolve))
}

/// Whether this process can call `openat2` at all (not on an old kernel,
/// not under a seccomp filter that refuses it).
fn have_openat2(t: &Tree) -> bool {
    !matches!(
        rfs::openat2(
            &t.fd,
            ".",
            OFlags::PATH,
            Mode::empty(),
            ResolveFlags::empty()
        ),
        Err(Errno::NOSYS)
    )
}

/// The cases both ways must agree on, as (path, flags, resolve).
fn cases() -> Vec<(&'static str, OFlags, ResolveFlags)> {
    let path_dir = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let read_dir = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let mut v = Vec::new();
    for resolve in [BELOW, NO_LINKS] {
        for flags in [READ, READ | OFlags::NOFOLLOW, path_dir, read_dir] {
            for path in [
                // Normal.
                "file",
                "a/f",
                "a/sub/g",
                "a",
                "a/sub",
                ".",
                // Missing.
                "none",
                "a/none",
                "none/x",
                // A link in the middle.
                "link-a/f",
                "a/link-dir/f",
                // A link at the end.
                "link-a",
                "a/link-f",
                "a/link-dir",
                // A non-directory in the middle.
                "file/x",
                "a/f/x",
                "a/fifo/x",
                // A FIFO at the end (opened without blocking; the callers
                // refuse it by type).
                "a/fifo",
                // Empty.
                "",
            ] {
                v.push((path, flags, resolve));
            }
        }
        // O_PATH | O_NOFOLLOW at a link gives the link itself both ways.
        let p = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        v.push(("a/link-f", p, resolve));
        v.push(("link-a", p, resolve));
        // O_PATH without O_NOFOLLOW at a link: refused both ways.
        v.push(("a/link-f", OFlags::PATH | OFlags::CLOEXEC, resolve));
    }
    // Climbing out and absolute paths under RESOLVE_BENEATH.
    for path in ["..", "../x", "/etc", "/"] {
        v.push((path, READ, BELOW));
        v.push((path, OFlags::PATH | OFlags::DIRECTORY, BELOW));
    }
    v
}

/// The key property: for the same tree, `openat2` and the walk give the
/// same verdict (same type opened, or same error).
#[test]
fn openat2_and_the_walk_agree() {
    let t = Tree::new("agree");
    if !have_openat2(&t) {
        eprintln!("openat2 is not available here; the comparison is skipped");
        return;
    }
    for (path, flags, resolve) in cases() {
        let a = verdict(rfs::openat2(&t.fd, path, flags, Mode::empty(), resolve));
        let b = by_walk(&t, path, flags, resolve);
        assert_eq!(a, b, "{path:?} {flags:?} {resolve:?}");
    }
}

#[test]
fn the_walk_opens_and_refuses() {
    let t = Tree::new("walk");
    let f = READ | OFlags::NOFOLLOW;
    // A normal file, read through the descriptor.
    let fd = walk(&t.fd, "a/sub/g", f, Mode::empty(), BELOW).unwrap();
    let mut s = String::new();
    std::io::Read::read_to_string(&mut std::fs::File::from(fd), &mut s).unwrap();
    assert_eq!(s, "g");
    // A link in the middle and at the end.
    assert_eq!(by_walk(&t, "link-a/f", f, BELOW), Err(Errno::LOOP));
    assert_eq!(by_walk(&t, "a/link-f", f, BELOW), Err(Errno::LOOP));
    assert_eq!(by_walk(&t, "a/link-f", READ, BELOW), Err(Errno::LOOP));
    let dir = OFlags::RDONLY | OFlags::DIRECTORY;
    assert_eq!(by_walk(&t, "a/link-dir", dir, BELOW), Err(Errno::LOOP));
    // `..`, even where it would stay below the start.
    assert_eq!(by_walk(&t, "..", f, BELOW), Err(Errno::XDEV));
    assert_eq!(by_walk(&t, "a/../file", f, BELOW), Err(Errno::XDEV));
    assert_eq!(by_walk(&t, "a/..", dir, NO_LINKS), Err(Errno::XDEV));
    // Empty, empty components and `.` components.
    assert_eq!(by_walk(&t, "", f, BELOW), Err(Errno::NOENT));
    assert_eq!(by_walk(&t, "a//f", f, BELOW), Err(Errno::INVAL));
    assert_eq!(by_walk(&t, "a/f/", f, BELOW), Err(Errno::INVAL));
    assert_eq!(by_walk(&t, "a/./f", f, BELOW), Err(Errno::INVAL));
    assert_eq!(by_walk(&t, "./a", f, BELOW), Err(Errno::INVAL));
    // The whole path `.` is the start itself.
    assert_eq!(by_walk(&t, ".", dir, BELOW), Ok(FileType::Directory));
    // Absolute, with or without RESOLVE_BENEATH.
    assert_eq!(by_walk(&t, "/etc", dir, BELOW), Err(Errno::XDEV));
    assert_eq!(by_walk(&t, "/etc", dir, NO_LINKS), Err(Errno::XDEV));
    // A non-directory in the middle.
    assert_eq!(by_walk(&t, "file/x", f, BELOW), Err(Errno::NOTDIR));
    assert_eq!(by_walk(&t, "a/fifo/x", f, BELOW), Err(Errno::NOTDIR));
    // A FIFO at the end opens without blocking, as a FIFO.
    assert_eq!(by_walk(&t, "a/fifo", f, BELOW), Ok(FileType::Fifo));
    // A file is created through the walk, without following a link.
    let c = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;
    let m = Mode::from_raw_mode(0o600);
    walk(&t.fd, "a/sub/new", c, m, BELOW).unwrap();
    assert!(t.root.join("a/sub/new").is_file());
    assert_eq!(
        verdict(walk(&t.fd, "a/link-f", c, m, BELOW)),
        Err(Errno::EXIST)
    );
}

#[test]
fn flags_the_walk_cannot_honour_are_refused() {
    let t = Tree::new("flags");
    for resolve in [
        ResolveFlags::empty(),
        ResolveFlags::BENEATH,
        ResolveFlags::NO_MAGICLINKS,
        BELOW | ResolveFlags::NO_XDEV,
        BELOW | ResolveFlags::IN_ROOT,
        BELOW | ResolveFlags::CACHED,
    ] {
        assert!(!walk_supports(resolve), "{resolve:?}");
        assert_eq!(by_walk(&t, "a/f", READ, resolve), Err(Errno::NOSYS));
        // Through openat2 answering ENOSYS: the ENOSYS stays.
        force_nosys(true);
        let r = verdict(openat2(&t.fd, "a/f", READ, Mode::empty(), resolve));
        force_nosys(false);
        assert_eq!(r, Err(Errno::NOSYS), "{resolve:?}");
    }
    assert!(walk_supports(NO_LINKS));
    assert!(walk_supports(BELOW));
    assert!(walk_supports(ResolveFlags::NO_SYMLINKS));
}

#[test]
fn enosys_takes_the_walk_and_is_reported() {
    let t = Tree::new("enosys");
    force_nosys(true);
    let (fd, route) = openat2_route(&t.fd, "a/f", READ, Mode::empty(), BELOW).unwrap();
    let refused = verdict(openat2(&t.fd, "link-a/f", READ, Mode::empty(), BELOW));
    force_nosys(false);
    assert_eq!(route, Route::Walk);
    assert_eq!(verdict(Ok(fd)), Ok(FileType::RegularFile));
    assert_eq!(refused, Err(Errno::LOOP));
    assert!(fallback_used());
    // Without the switch, openat2 itself (where it exists).
    if have_openat2(&t) {
        let (_, route) = openat2_route(&t.fd, "a/f", READ, Mode::empty(), BELOW).unwrap();
        assert_eq!(route, Route::Openat2);
    }
}

#[test]
fn other_errors_of_openat2_are_unchanged() {
    let t = Tree::new("errors");
    if !have_openat2(&t) {
        return;
    }
    // A link refused by openat2 is not retried by the walk.
    let r = openat2_route(&t.fd, "link-a/f", READ, Mode::empty(), BELOW);
    assert_eq!(r.map(|(_, route)| route), Err(Errno::LOOP));
}

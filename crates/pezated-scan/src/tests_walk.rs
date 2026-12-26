// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Synthetic trees in a temporary directory used as the root. Every name
//! is made up; no host path is walked.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::tests_registry::{me, Root};
use super::*;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;

const ELF: &[u8] = b"\x7fELF\x02\x01\x01\x00rest";
const SCRIPT: &[u8] = b"#!/bin/sh\nexit 0\n";

fn limits() -> Limits {
    Limits {
        trusted_uid: me(),
        ..Limits::default()
    }
}

fn places(list: &[&str]) -> Vec<PlacePattern> {
    list.iter()
        .map(|p| PlacePattern::parse(p).unwrap())
        .collect()
}

fn run(root: &Root, list: &[&str], reg: &Registry, l: &Limits) -> ScanReport {
    scan(&root.dir, &places(list), reg, l)
}

fn fact<'a>(r: &'a ScanReport, path: &[u8]) -> Option<&'a Fact> {
    r.facts.iter().find(|f| f.path == path)
}

fn is_root() -> bool {
    me() == 0
}

fn mknod(root: &Root, rel: &str, ft: rustix::fs::FileType) {
    rustix::fs::mknodat(
        rustix::fs::CWD,
        root.path(rel),
        ft,
        rustix::fs::Mode::from_raw_mode(0o644),
        0,
    )
    .unwrap();
}

#[test]
fn kinds_specials_and_links() {
    let root = Root::new("walk-kinds");
    root.write("opt/tools/prog", ELF, 0o755);
    root.write("opt/tools/script", SCRIPT, 0o755);
    root.write("opt/tools/data", b"plain text", 0o755);
    root.write("opt/tools/tiny", b"#", 0o755);
    root.write("opt/tools/lib.so", ELF, 0o644);
    mknod(&root, "opt/tools/pipe", rustix::fs::FileType::Fifo);
    mknod(&root, "opt/tools/sock", rustix::fs::FileType::Socket);
    root.write("elsewhere/inner/hidden", ELF, 0o755);
    root.link("prog", "opt/tools/to-prog");
    root.link("../../elsewhere/inner", "opt/tools/to-dir");
    root.link("loop-b", "opt/tools/loop-a");
    root.link("loop-a", "opt/tools/loop-b");

    let r = run(&root, &["/opt"], &Registry::empty(), &limits());
    let k = |p: &str| fact(&r, format!("/opt/tools/{p}").as_bytes()).map(|f| f.kind);
    assert_eq!(k("prog"), Some(Kind::Elf));
    assert_eq!(k("script"), Some(Kind::Shebang));
    assert_eq!(k("data"), Some(Kind::Other));
    assert_eq!(k("tiny"), Some(Kind::Other));
    assert_eq!(k("lib.so"), None);
    assert_eq!(k("pipe"), None);
    assert_eq!(k("sock"), None);
    for l in ["to-prog", "to-dir", "loop-a", "loop-b"] {
        assert_eq!(k(l), Some(Kind::Symlink), "{l}");
    }
    // The directory link was not followed.
    assert!(r.facts.iter().all(|f| !f.path.ends_with(b"hidden")));
    let c = &r.counts;
    assert_eq!((c.elf, c.shebang, c.other), (1, 1, 2));
    assert_eq!(c.candidates, 4);
    assert_eq!(c.unmanaged, 2);
    assert_eq!(c.symlinks, 4);
    assert_eq!((c.fifos, c.sockets, c.special()), (1, 1, 2));
    assert_eq!(c.not_executable, 1);
    assert!(!r.truncated());
    let f = fact(&r, b"/opt/tools/prog").unwrap();
    assert_eq!(f.size, ELF.len() as u64);
    assert_eq!(f.mode & 0o7777, 0o755);
    assert_eq!(f.uid, me());
    assert!(f.sha256.is_none());
    assert_eq!(r.places.len(), 1);
    assert_eq!(r.places[0].state, PlaceState::Walked);
}

#[test]
fn odd_names_are_kept_as_bytes() {
    let root = Root::new("walk-names");
    let dir = root.mkdir("opt");
    let names: Vec<Vec<u8>> = vec![
        [b"new".as_slice(), b"\n", b"line"].concat(),
        [b"ctl".as_slice(), &[0x01, 0x1b], b"x"].concat(),
        // U+202E RIGHT-TO-LEFT OVERRIDE, as UTF-8 bytes.
        [b"rtl".as_slice(), &[0xe2, 0x80, 0xae], b"txt.sh"].concat(),
        // Not UTF-8 at all.
        vec![b'b', 0xff, 0xfe],
    ];
    for n in &names {
        let p = dir.join(OsStr::from_bytes(n));
        std::fs::write(&p, ELF).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let r = run(&root, &["/opt"], &Registry::empty(), &limits());
    for n in &names {
        let want = [b"/opt/".as_slice(), n].concat();
        let f = fact(&r, &want).unwrap_or_else(|| panic!("{want:?}"));
        assert_eq!(f.kind, Kind::Elf);
    }
    assert_eq!(r.counts.unmanaged, names.len() as u64);
}

#[test]
fn depth_cap_skips_only_the_deep_subtree() {
    let root = Root::new("walk-deep");
    let mut rel = String::from("deep");
    for i in 1..=10 {
        rel.push_str(&format!("/d{i}"));
        root.write(&format!("{rel}/prog"), ELF, 0o755);
    }
    root.write("deep/zz/prog", ELF, 0o755);
    let r = run(&root, &["/deep"], &Registry::empty(), &limits());
    let found = |depth: usize| {
        let mut p = String::from("/deep");
        for i in 1..=depth {
            p.push_str(&format!("/d{i}"));
        }
        p.push_str("/prog");
        fact(&r, p.as_bytes()).is_some()
    };
    for d in 1..=8 {
        assert!(found(d), "depth {d}");
    }
    assert!(!found(9));
    assert!(!found(10));
    assert!(fact(&r, b"/deep/zz/prog").is_some());
    assert!(r.places[0].depth_truncated);
    assert!(r.truncated());
    assert_eq!(r.counts.places_truncated, 1);
}

#[test]
fn file_caps_stop_the_place_and_the_run() {
    let root = Root::new("walk-many");
    for p in ["one", "two", "three"] {
        for i in 0..10 {
            root.write(&format!("{p}/f{i}"), SCRIPT, 0o755);
        }
    }
    let l = Limits {
        max_files_per_place: 5,
        ..limits()
    };
    let r = run(&root, &["/one"], &Registry::empty(), &l);
    assert_eq!(r.places[0].files, 5);
    assert!(r.places[0].files_truncated);
    assert_eq!(r.facts.len(), 5);
    assert!(r.truncated());
    assert!(!r.run_truncated);

    let l = Limits {
        max_files_per_run: 15,
        ..limits()
    };
    let r = run(&root, &["/one", "/two", "/three"], &Registry::empty(), &l);
    assert_eq!(r.places[0].files, 10);
    assert!(!r.places[0].truncated());
    assert_eq!(r.places[1].files, 5);
    assert!(r.places[1].run_truncated);
    assert_eq!(r.places[2].state, PlaceState::RunCapReached);
    assert!(r.run_truncated);
    assert_eq!(r.counts.files, 15);
    assert_eq!(r.facts.len(), 15);
}

#[test]
fn unreadable_directories_are_counted_with_their_path() {
    if is_root() {
        eprintln!("skipped: root can read a mode 000 directory");
        return;
    }
    let root = Root::new("walk-locked");
    root.write("opt/locked/prog", ELF, 0o755);
    root.write("opt/open/prog", ELF, 0o755);
    root.write("secret/prog", ELF, 0o755);
    root.chmod("opt/locked", 0o000);
    root.chmod("secret", 0o000);
    let r = run(&root, &["/opt", "/secret"], &Registry::empty(), &limits());
    assert!(fact(&r, b"/opt/open/prog").is_some());
    assert!(fact(&r, b"/opt/locked/prog").is_none());
    assert_eq!(r.counts.unreadable, 2);
    assert!(r.unreadable.contains(&b"/opt/locked".to_vec()));
    assert!(r.unreadable.contains(&b"/secret".to_vec()));
    assert_eq!(r.places[1].state, PlaceState::Unreadable);
    assert_eq!(r.places[1].path, b"/secret");
    assert_eq!(r.places[0].state, PlaceState::Walked);
}

#[test]
fn stars_missing_places_and_links() {
    let root = Root::new("walk-star");
    root.write("home/alice/bin/tool", ELF, 0o755);
    root.write("home/bob/bin/tool", SCRIPT, 0o755);
    root.write("home/.hidden/bin/tool", ELF, 0o755);
    root.mkdir("home/carol");
    root.mkdir("elsewhere/dave/bin");
    root.link("../elsewhere/dave", "home/dave");
    root.write("home/notadir", b"x", 0o644);
    root.write("home/erin/bin", b"x", 0o755);
    let r = run(
        &root,
        &["/home/*/bin", "/nowhere/bin"],
        &Registry::empty(),
        &limits(),
    );
    assert!(fact(&r, b"/home/alice/bin/tool").is_some());
    assert!(fact(&r, b"/home/bob/bin/tool").is_some());
    assert!(fact(&r, b"/home/.hidden/bin/tool").is_some());
    let state = |p: &[u8]| r.places.iter().find(|x| x.path == p).map(|x| x.state);
    assert_eq!(state(b"/home/carol/bin"), Some(PlaceState::Missing));
    assert_eq!(state(b"/home/dave"), Some(PlaceState::Link));
    assert_eq!(state(b"/home/erin/bin"), Some(PlaceState::NotDirectory));
    assert_eq!(state(b"/nowhere"), Some(PlaceState::Missing));
    assert_eq!(state(b"/home/alice/bin"), Some(PlaceState::Walked));
    assert!(r.places.iter().all(|p| p.pattern != b"/home/notadir"));
    assert_eq!(r.counts.places_walked, 3);

    let l = Limits {
        max_matches: 2,
        ..limits()
    };
    let r = run(&root, &["/home/*/bin"], &Registry::empty(), &l);
    assert!(r
        .places
        .iter()
        .any(|p| p.state == PlaceState::TooManyMatches && p.path == b"/home"));
    assert!(r.truncated());
}

#[test]
fn merged_usr_places_fold_into_usr() {
    let root = Root::new("walk-merged");
    root.write("usr/bin/oldtool", ELF, 0o755);
    root.write("usr/bin/newtool", ELF, 0o755);
    root.link("usr/bin", "bin");
    root.list("oldtool.list", b"/bin/oldtool\n");
    let reg = root.registry();
    let r = run(&root, &["/bin", "/usr/bin"], &reg, &limits());
    assert_eq!(r.places.len(), 1);
    assert_eq!(r.places[0].pattern, b"/usr/bin");
    assert!(fact(&r, b"/usr/bin/oldtool").unwrap().registered);
    assert!(!fact(&r, b"/usr/bin/newtool").unwrap().registered);
    assert_eq!(r.counts.unmanaged, 1);
}

#[test]
fn nested_places_are_walked_once() {
    let root = Root::new("walk-nested");
    root.write("opt/vendor/bin/tool", ELF, 0o755);
    let r = run(
        &root,
        &["/opt", "/opt/*/bin"],
        &Registry::empty(),
        &limits(),
    );
    assert_eq!(r.facts.len(), 1);
    assert_eq!(r.places[1].state, PlaceState::AlreadySeen);
    assert_eq!(r.counts.already_seen, 1);
}

#[test]
fn u2_writable_parents_files_and_sticky_directories() {
    let root = Root::new("walk-u2");
    for d in ["safe", "group", "world", "sticky", "group/inner"] {
        root.write(&format!("srv/{d}/prog"), ELF, 0o755);
    }
    root.write("srv/safe/open-file", ELF, 0o757);
    root.write("srv/safe/group-file", ELF, 0o775);
    root.chmod("srv/group", 0o775);
    root.chmod("srv/world", 0o777);
    root.chmod("srv/sticky", 0o1777);
    let r = run(&root, &["/srv"], &Registry::empty(), &limits());
    let u2 = |p: &str| fact(&r, format!("/srv/{p}").as_bytes()).unwrap().u2;
    assert!(!u2("safe/prog"));
    assert!(u2("safe/open-file"));
    assert!(u2("safe/group-file"));
    assert!(u2("group/prog"));
    assert!(u2("group/inner/prog"));
    assert!(u2("world/prog"));
    assert!(u2("sticky/prog"));
    assert_eq!(r.counts.u2, 6);
    assert_eq!(r.counts.u2_unmanaged, 6);

    // A writable directory above the place counts too.
    let r = run(&root, &["/srv/group/inner"], &Registry::empty(), &limits());
    assert!(fact(&r, b"/srv/group/inner/prog").unwrap().u2);
    let r = run(&root, &["/srv/safe"], &Registry::empty(), &limits());
    assert!(!fact(&r, b"/srv/safe/prog").unwrap().u2);

    // Owned by someone other than the trusted owner.
    let l = Limits {
        trusted_uid: me().wrapping_add(1),
        ..limits()
    };
    let r = run(&root, &["/srv/safe"], &Registry::empty(), &l);
    assert!(fact(&r, b"/srv/safe/prog").unwrap().u2);
}

#[test]
fn registered_and_diverted_files_are_not_unmanaged() {
    let root = Root::new("walk-registry");
    root.write("usr/local/bin/packaged", ELF, 0o755);
    root.write("usr/local/bin/moved.distrib", ELF, 0o755);
    root.write("usr/local/bin/stray", ELF, 0o755);
    root.write("usr/local/bin/stray.sh", SCRIPT, 0o755);
    root.list(
        "toolbox.list",
        b"/usr/local/bin/packaged\n/usr/local/bin/moved\n",
    );
    root.write(
        "var/lib/dpkg/diversions",
        b"/usr/local/bin/moved\n/usr/local/bin/moved.distrib\ntoolbox-extra\n",
        0o644,
    );
    let reg = root.registry();
    assert!(reg.complete, "{:?}", reg.problems);
    let r = run(&root, &["/usr/local/bin"], &reg, &limits());
    assert!(fact(&r, b"/usr/local/bin/packaged").unwrap().registered);
    assert!(
        fact(&r, b"/usr/local/bin/moved.distrib")
            .unwrap()
            .registered
    );
    assert!(!fact(&r, b"/usr/local/bin/stray").unwrap().registered);
    assert_eq!(r.counts.unmanaged, 2);
}

#[test]
fn container_stores_are_counted_not_walked() {
    let root = Root::new("walk-containers");
    root.write("var/lib/docker/overlay/prog", ELF, 0o755);
    root.write("var/lib/other/prog", ELF, 0o755);
    root.mkdir("var/lib/containers");
    if !is_root() {
        root.chmod("var/lib/containers", 0o000);
    }
    let r = run(
        &root,
        &["/var/lib", "/var/lib/docker"],
        &Registry::empty(),
        &limits(),
    );
    assert_eq!(r.counts.containers_present, 2);
    if !is_root() {
        assert_eq!(r.counts.containers_unreadable, 1);
    }
    assert!(fact(&r, b"/var/lib/other/prog").is_some());
    assert!(r
        .facts
        .iter()
        .all(|f| !f.path.starts_with(b"/var/lib/docker")));
    assert_eq!(r.places[1].state, PlaceState::Container);
    // The store below a walked place is skipped, not reported unreadable.
    assert!(r
        .unreadable
        .iter()
        .all(|p| !p.starts_with(b"/var/lib/containers")));
}

#[test]
fn a_missing_root_is_reported() {
    let root = Root::new("walk-noroot");
    let gone = root.path("gone");
    let r = scan(&gone, &places(&["/opt"]), &Registry::empty(), &limits());
    assert!(r.root_unreadable);
    assert!(r.facts.is_empty());
}

#[test]
fn place_patterns() {
    for ok in [
        "/usr/bin",
        "/home/*/bin",
        "/*/bin",
        "/opt/*/*/bin",
        "/srv/*",
    ] {
        assert!(PlacePattern::parse(ok).is_ok(), "{ok}");
    }
    for bad in [
        "",
        "/",
        "bin",
        "/usr/bin/",
        "/home/*x/bin",
        "/home/x*/bin",
        "/home/**/bin",
        "/home/../bin",
        "/home/./bin",
        "/home//bin",
        "/home/?/bin",
        "/home/[a]/bin",
        "/a\0b",
    ] {
        assert_eq!(PlacePattern::parse(bad), Err("bad_scan_path"), "{bad:?}");
    }
    assert_eq!(
        PlacePattern::parse("/home/*/bin").unwrap().to_bytes(),
        b"/home/*/bin"
    );
}

#[test]
fn config_places_add_the_extras() {
    let scan = pezate_config::Scan {
        paths: vec!["/usr/bin".into(), "/root/bin".into()],
    };
    let got: Vec<Vec<u8>> = places_from_config(&scan)
        .iter()
        .map(PlacePattern::to_bytes)
        .collect();
    assert_eq!(
        got,
        vec![
            b"/usr/bin".to_vec(),
            b"/root/bin".to_vec(),
            b"/home/*/.local/bin".to_vec()
        ]
    );
    let none = pezate_config::Scan { paths: vec![] };
    assert!(places_from_config(&none).is_empty());
}

#[test]
fn star_takes_dot_directories_but_never_dot_or_dotdot() {
    let root = Root::new("walk-dots");
    root.write("home/.hidden/bin/tool", ELF, 0o755);
    root.write("home/alice/bin/tool", ELF, 0o755);
    // Reached only if `*` took `..` (the root) or `.` (/home itself).
    root.write("bin/rootprog", ELF, 0o755);
    root.write("home/bin/homeprog", ELF, 0o755);
    let r = run(&root, &["/home/*/bin"], &Registry::empty(), &limits());
    assert!(fact(&r, b"/home/.hidden/bin/tool").is_some());
    assert!(fact(&r, b"/home/alice/bin/tool").is_some());
    assert!(fact(&r, b"/bin/rootprog").is_none());
    assert!(fact(&r, b"/home/bin/homeprog").is_none());
    for p in &r.places {
        let comps: Vec<&[u8]> = p.path.split(|b| *b == b'/').collect();
        assert!(
            comps.iter().all(|c| *c != b"." && *c != b".."),
            "{:?}",
            p.path
        );
    }
    let walked: Vec<&[u8]> = r
        .places
        .iter()
        .filter(|p| p.state == PlaceState::Walked)
        .map(|p| p.path.as_slice())
        .collect();
    assert_eq!(walked.len(), 2, "{walked:?}");
    // `/home/bin/bin` does not exist: the only other place report.
    assert_eq!(r.places.len(), 3);
}

#[test]
fn unopened_candidates_are_counted_and_flagged_strong() {
    if is_root() {
        eprintln!("skipped: root can open a mode 0111 file");
        return;
    }
    let root = Root::new("walk-unopened");
    root.write("srv/safe/xonly", ELF, 0o111);
    root.write("srv/open/xonly", ELF, 0o111);
    root.write("srv/open/xonly-packaged", ELF, 0o111);
    root.write("srv/open/prog", ELF, 0o755);
    root.write("srv/open/prog-packaged", ELF, 0o755);
    root.write("srv/open/data", b"plain", 0o755);
    root.chmod("srv/open", 0o777);
    root.list(
        "toolbox.list",
        b"/srv/open/xonly-packaged\n/srv/open/prog-packaged\n",
    );
    let reg = root.registry();
    let r = run(&root, &["/srv"], &reg, &limits());
    let f = |p: &str| fact(&r, format!("/srv/{p}").as_bytes()).unwrap().clone();

    let safe = f("safe/xonly");
    assert_eq!(safe.kind, Kind::Unopened);
    assert!(!safe.u2);
    assert!(!safe.strong);
    let open = f("open/xonly");
    assert_eq!(open.kind, Kind::Unopened);
    assert!(open.u2);
    assert!(open.strong);
    assert!(f("open/xonly-packaged").u2);
    assert!(!f("open/xonly-packaged").strong);
    assert!(f("open/prog").strong);
    assert!(!f("open/prog-packaged").strong);
    assert!(f("open/data").u2);
    assert!(!f("open/data").strong);

    let c = &r.counts;
    assert_eq!(c.unopened, 3);
    assert_eq!(c.unopened_unregistered, 2);
    assert_eq!(c.candidates, 6);
    assert_eq!(c.unmanaged, 1);
    assert_eq!(c.strong, 2);
    assert_eq!(c.u2, 5);
}

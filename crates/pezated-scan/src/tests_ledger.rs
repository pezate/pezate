// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The pip ledger and the comparison with the previous run, on synthetic
//! trees in a temporary directory. Every name is made up.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::tests_registry::{me, Root};
use super::*;
use crate::elf::ElfFacts;
use crate::elfread::ElfRead;
use crate::ledger::{apply, codes as lc, parse_record_line, resolve};
use crate::previous::{self, codes as pc, Previous, Since};

const ELF: &[u8] = b"\x7fELF\x02\x01\x01\x00rest";
const SCRIPT: &[u8] = b"#!/bin/sh\nexit 0\n";
const SITE: &str = "usr/local/lib/python3.11/dist-packages";

fn limits() -> Limits {
    Limits {
        trusted_uid: me(),
        ..Limits::default()
    }
}

fn walk(root: &Root) -> ScanReport {
    let places = vec![PlacePattern::parse("/usr/local/bin").unwrap()];
    scan(&root.dir, &places, &Registry::empty(), &limits())
}

fn fact<'a>(r: &'a ScanReport, path: &[u8]) -> &'a Fact {
    r.facts.iter().find(|f| f.path == path).unwrap()
}

fn record(root: &Root, dist: &str, body: &str) {
    root.write(
        &format!("{SITE}/{dist}.dist-info/RECORD"),
        body.as_bytes(),
        0o644,
    );
}

#[test]
fn record_lines() {
    assert_eq!(
        parse_record_line(b"../../../bin/tool,sha256=abc,17").unwrap(),
        (b"../../../bin/tool".to_vec(), Some(17))
    );
    assert_eq!(
        parse_record_line(b"\"we,ird \"\"name\"\"\",sha256=x,3").unwrap(),
        (b"we,ird \"name\"".to_vec(), Some(3))
    );
    assert_eq!(
        parse_record_line(b"pkg/RECORD,,").unwrap(),
        (b"pkg/RECORD".to_vec(), None)
    );
    for bad in [
        b"no-comma".as_slice(),
        b",sha256=x,1",
        b"a,h,1x",
        b"a,h,-1",
        b"a,h,1,extra",
        b"a",
        b"\"open,h,1",
        b"\"q\"x,h,1",
        b"a,h,99999999999999999999",
    ] {
        assert_eq!(
            parse_record_line(bad),
            Err(lc::PIP_LINE_MALFORMED),
            "{}",
            String::from_utf8_lossy(bad)
        );
    }
    let site = b"/usr/local/lib/python3.11/dist-packages";
    assert_eq!(
        resolve(site, b"../../../bin/tool").unwrap(),
        b"/usr/local/bin/tool"
    );
    assert_eq!(
        resolve(site, b"./pkg//mod.py").unwrap(),
        b"/usr/local/lib/python3.11/dist-packages/pkg/mod.py"
    );
    assert_eq!(resolve(site, b"/opt/x/../y").unwrap(), b"/opt/y");
    assert_eq!(
        resolve(site, b"../../../../../../../../etc"),
        Err(lc::PIP_PATH_BAD)
    );
    assert_eq!(resolve(site, b"a\0b"), Err(lc::PIP_PATH_BAD));
}

#[test]
fn pip_knows_scripts_with_their_size_and_never_u2_ones() {
    let root = Root::new("ledger-pip");
    root.write("usr/local/bin/piptool", SCRIPT, 0o755);
    root.write("usr/local/bin/resized", SCRIPT, 0o755);
    root.write("usr/local/bin/stray", ELF, 0o755);
    root.write("usr/local/bin/shared/dropped", SCRIPT, 0o755);
    root.chmod("usr/local/bin/shared", 0o777);
    root.write("usr/local/bin/twice", ELF, 0o755);
    record(
        &root,
        "demo_tool-1.0",
        &format!(
            "demo_tool/__init__.py,sha256=x,10\n\
             ../../../bin/piptool,sha256=x,{n}\n\
             ../../../bin/resized,sha256=x,{m}\n\
             ../../../bin/shared/dropped,sha256=x,{n}\r\n\
             ../../../bin/twice,sha256=x,{e}\n\
             demo_tool-1.0.dist-info/RECORD,,\n\
             bad line\n\
             /opt/elsewhere/tool,sha256=x,{n}\n\
             ../../../../bin/sh,sha256=x,{n}\n",
            n = SCRIPT.len(),
            m = SCRIPT.len() + 1,
            e = ELF.len(),
        ),
    );
    record(
        &root,
        "other-2.0",
        &format!("../../../bin/twice,sha256=y,{}\n", ELF.len() + 5),
    );
    let pip = PipLedger::read(&root.dir, me(), &PipLimits::default());
    assert_eq!(pip.sites, 1);
    assert_eq!(pip.records_read, 2);
    assert_eq!(pip.problems.get(lc::PIP_LINE_MALFORMED), Some(&1));
    // Paths outside /usr/local/ are not kept.
    assert_eq!(pip.problems.get(lc::PIP_PATH_OUTSIDE), Some(&2));
    assert_eq!(pip.size_of(b"/opt/elsewhere/tool"), None);
    assert_eq!(pip.size_of(b"/usr/bin/sh"), None);
    assert_eq!(
        pip.size_of(b"/usr/local/bin/piptool"),
        Some(Some(SCRIPT.len() as u64))
    );
    // Two RECORDs with different sizes: no size.
    assert_eq!(pip.size_of(b"/usr/local/bin/twice"), Some(None));

    let mut r = walk(&root);
    assert_eq!(r.counts.unmanaged, 5);
    let strong = r.counts.strong;
    let applied = apply(&mut r, &pip);
    assert_eq!(applied.pip, 1);
    assert_eq!(applied.pip_size_mismatch, 2);
    assert_eq!(applied.pip_u2, 1);
    assert_eq!(r.counts.unmanaged, 4);
    assert_eq!(r.counts.other_ledger, 1);
    assert_eq!(r.counts.strong, strong);
    assert_eq!(
        fact(&r, b"/usr/local/bin/piptool").ledger,
        Some(Ledger::Pip)
    );
    for p in [
        b"/usr/local/bin/resized".as_slice(),
        b"/usr/local/bin/stray",
        b"/usr/local/bin/twice",
    ] {
        assert_eq!(fact(&r, p).ledger, None);
    }
    let dropped = fact(&r, b"/usr/local/bin/shared/dropped");
    assert_eq!(dropped.ledger, None);
    assert!(dropped.strong);
}

#[test]
fn untrusted_pip_places_are_not_read() {
    let root = Root::new("ledger-untrusted");
    root.write("usr/local/bin/piptool", SCRIPT, 0o755);
    let line = format!("../../../bin/piptool,sha256=x,{}\n", SCRIPT.len());
    record(&root, "a-1", &line);
    record(&root, "b-1", &line);
    record(&root, "c-1", &line);
    // A RECORD others can write, a .dist-info others can write, and a
    // RECORD that is a link: none is read.
    root.chmod(&format!("{SITE}/a-1.dist-info/RECORD"), 0o666);
    root.chmod(&format!("{SITE}/b-1.dist-info"), 0o777);
    std::fs::remove_file(root.path(&format!("{SITE}/c-1.dist-info/RECORD"))).unwrap();
    root.link(
        "../a-1.dist-info/RECORD",
        &format!("{SITE}/c-1.dist-info/RECORD"),
    );
    let pip = PipLedger::read(&root.dir, me(), &PipLimits::default());
    assert_eq!(pip.records_read, 0);
    assert!(pip.is_empty());
    assert_eq!(pip.problems.get(lc::PIP_RECORD_UNTRUSTED), Some(&2));
    assert_eq!(pip.problems.get(lc::PIP_DIR_UNTRUSTED), Some(&1));

    // A site directory others can write: nothing below it is read.
    root.chmod(&format!("{SITE}/a-1.dist-info/RECORD"), 0o644);
    root.chmod(SITE, 0o777);
    let pip = PipLedger::read(&root.dir, me(), &PipLimits::default());
    assert_eq!(pip.sites, 0);
    assert!(pip.is_empty());

    // Another owner (as root only: a test user cannot give files away).
    if me() == 0 {
        root.chmod(SITE, 0o755);
        std::os::unix::fs::chown(
            root.path(&format!("{SITE}/a-1.dist-info/RECORD")),
            Some(65534),
            None,
        )
        .unwrap();
        let pip = PipLedger::read(&root.dir, me(), &PipLimits::default());
        assert_eq!(pip.records_read, 0);
    }

    // No /usr/local/lib at all: empty, no problem.
    let bare = Root::new("ledger-bare");
    let pip = PipLedger::read(&bare.dir, me(), &PipLimits::default());
    assert!(pip.is_empty());
    assert!(pip.problems.is_empty());
}

#[test]
fn pip_caps() {
    let root = Root::new("ledger-caps");
    for i in 0..3 {
        record(&root, &format!("d{i}-1"), &format!("x{i},h,1\ny{i},h,2\n"));
    }
    let l = PipLimits {
        max_dists_per_site: 2,
        max_entries: 3,
        ..PipLimits::default()
    };
    let pip = PipLedger::read(&root.dir, me(), &l);
    assert_eq!(pip.records_read, 2);
    assert_eq!(pip.problems.get(lc::PIP_TOO_MANY_DISTS), Some(&1));
    assert_eq!(pip.problems.get(lc::PIP_TOO_MANY_ENTRIES), Some(&1));
    assert_eq!(pip.len(), 3);
    let l = PipLimits {
        max_record_bytes: 4,
        ..PipLimits::default()
    };
    let pip = PipLedger::read(&root.dir, me(), &l);
    assert_eq!(pip.problems.get(lc::PIP_RECORD_TOO_LARGE), Some(&3));
}

fn elf_result(build_id: &str) -> Option<ElfRead> {
    Some(ElfRead::Parsed(ElfFacts {
        class: crate::elf::Class::Elf64,
        endian: crate::elf::Endian::Little,
        machine: 62,
        machine_name: None,
        file_type: crate::elf::FileType::Dyn,
        interp: None,
        build_id: Some(build_id.to_string()),
        needed: Vec::new(),
        embedded: Vec::new(),
        truncated: false,
        problems: Vec::new(),
    }))
}

fn elf_of(r: &ScanReport, build_id: &str) -> Vec<Option<ElfRead>> {
    r.facts
        .iter()
        .map(|f| {
            (f.kind == Kind::Elf)
                .then(|| elf_result(build_id))
                .flatten()
        })
        .collect()
}

const ID1: &str = "00112233445566778899aabbccddeeff";
const ID2: &str = "ffeeddccbbaa99887766554433221100";

#[test]
fn the_index_round_trips_and_the_comparison_only_adds() {
    let root = Root::new("prev");
    root.write("usr/local/bin/keep", ELF, 0o755);
    root.write("usr/local/bin/edit", ELF, 0o755);
    root.write("usr/local/bin/script", SCRIPT, 0o755);
    root.write("usr/local/bin/odd name\x1b", SCRIPT, 0o755);
    root.mkdir("state");
    let state = root.path("state");
    let r1 = walk(&root);
    let elf1 = elf_of(&r1, ID1);

    // No index yet.
    let prev = previous::read(&state, me());
    assert!(matches!(prev, Previous::Missing));
    let (since, d) = previous::compare(&prev, &r1.facts, &elf1, |_| true, false);
    assert!(since.iter().all(Option::is_none));
    assert_eq!(d.gone, None);

    let idx = previous::index_bytes("2026-11-24T01:00:00Z", false, &r1.facts, &elf1);
    write::write_atomic(&state, previous::INDEX_FILE, &idx, previous::INDEX_MODE).unwrap();
    let prev = previous::read(&state, me());
    let Previous::Read(i) = &prev else {
        panic!("{prev:?}");
    };
    assert_eq!(i.finished_at, "2026-11-24T01:00:00Z");
    assert!(!i.truncated);

    // The same tree: all same.
    let (since, d) = previous::compare(&prev, &r1.facts, &elf1, |_| true, false);
    assert!(since.iter().all(|s| *s == Some(Since::Same)), "{since:?}");
    assert_eq!(d.same, 4);
    assert_eq!(d.gone, Some(0));

    // An edit (with the modification time set back), a new file, a
    // removed one, and a build-id that stays the same.
    let edit = root.path("usr/local/bin/edit");
    let before = std::fs::metadata(&edit).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::write(&edit, b"\x7fELF\x02\x01\x01\x00RESt").unwrap();
    let mtime = std::fs::FileTimes::new().set_modified(before.modified().unwrap());
    std::fs::File::options()
        .write(true)
        .open(&edit)
        .unwrap()
        .set_times(mtime)
        .unwrap();
    std::fs::remove_file(root.path("usr/local/bin/script")).unwrap();
    root.write("usr/local/bin/arrived", SCRIPT, 0o755);
    let r2 = walk(&root);
    let elf2 = elf_of(&r2, ID1);
    let unmanaged = |f: &Fact| f.path != b"/usr/local/bin/keep";
    let (since, d) = previous::compare(&prev, &r2.facts, &elf2, unmanaged, false);
    let of = |p: &[u8]| since[r2.facts.iter().position(|f| f.path == p).unwrap()];
    assert_eq!(of(b"/usr/local/bin/keep"), Some(Since::Same));
    assert_eq!(of(b"/usr/local/bin/edit"), Some(Since::Changed));
    assert_eq!(of(b"/usr/local/bin/arrived"), Some(Since::New));
    assert_eq!(d.new, 1);
    assert_eq!(d.new_unmanaged, 1);
    assert_eq!(d.changed, 1);
    assert_eq!(d.changed_unmanaged, 1);
    assert_eq!(d.gone, Some(1));
    // This run truncated: gone is unknown.
    let (_, d) = previous::compare(&prev, &r2.facts, &elf2, unmanaged, true);
    assert_eq!(d.gone, None);

    // Only the build-id differs: changed.
    let elf3 = elf_of(&r1, ID2);
    let (since, _) = previous::compare(&prev, &r1.facts, &elf3, |_| true, false);
    assert!(since.contains(&Some(Since::Changed)));

    // A truncated previous run: a path it did not see is "not seen".
    let idx = previous::index_bytes("2026-11-24T01:00:00Z", true, &r1.facts, &elf1);
    write::write_atomic(&state, previous::INDEX_FILE, &idx, previous::INDEX_MODE).unwrap();
    let prev = previous::read(&state, me());
    let (since, d) = previous::compare(&prev, &r2.facts, &elf2, unmanaged, false);
    let i = r2
        .facts
        .iter()
        .position(|f| f.path == b"/usr/local/bin/arrived")
        .unwrap();
    assert_eq!(since[i], Some(Since::NotSeen));
    assert_eq!(d.not_seen, 1);
    assert_eq!(d.new_unmanaged, 1);
}

#[test]
fn a_bad_index_is_refused_whole() {
    let root = Root::new("prev-bad");
    root.mkdir("state");
    let state = root.path("state");
    let p = root.path("state/scan-index");
    let head = "pezate-scan-index/1 2026-11-24T01:00:00Z 0";
    let line = "elf 0 0 33261 8 1 2 3 4 5 - /usr/local/bin/a";
    let line2 = "elf 0 0 33261 8 1 2 3 4 6 - /usr/local/bin/b";
    let cases: &[(String, &str)] = &[
        (format!("{head} 1\n{line}\n"), ""),
        (format!("{head} 2\n{line}\n"), pc::INDEX_MALFORMED),
        (format!("{head} 1\n{line}\n{line2}\n"), pc::INDEX_MALFORMED),
        (format!("{head} 2\n{line2}\n{line}\n"), pc::INDEX_MALFORMED),
        (format!("{head} 2\n{line}\n{line}\n"), pc::INDEX_MALFORMED),
        (
            format!("{head} 1\n{}\n", line.replace("elf", "exe")),
            pc::INDEX_MALFORMED,
        ),
        (
            format!("{head} 1\n{}\n", line.replace(" 8 ", " 08 ")),
            pc::INDEX_MALFORMED,
        ),
        (
            format!("{head} 1\n{}\n", line.replace(" - ", " XYZ ")),
            pc::INDEX_MALFORMED,
        ),
        (
            format!("{head} 1\n{}\n", line.replace("/usr", "usr")),
            pc::INDEX_MALFORMED,
        ),
        (format!("{head} 1\n{line}\u{e9}\n"), pc::INDEX_MALFORMED),
        (format!("{head} 999999999\n{line}\n"), pc::INDEX_TOO_LARGE),
        (
            format!("pezate-scan-index/2 2026-11-24T01:00:00Z 0 1\n{line}\n"),
            pc::INDEX_MALFORMED,
        ),
        (
            format!("{} 1\n{line}\n", head.replace(" 0", " 2")),
            pc::INDEX_MALFORMED,
        ),
    ];
    for (body, want) in cases {
        std::fs::write(&p, body).unwrap();
        root.chmod("state/scan-index", 0o600);
        match previous::read(&state, me()) {
            Previous::Read(_) => assert_eq!(*want, "", "{body}"),
            Previous::Refused(code) => assert_eq!(code, *want, "{body}"),
            Previous::Missing => panic!("missing"),
        }
    }
    std::fs::write(&p, &cases[0].0).unwrap();
    root.chmod("state/scan-index", 0o620);
    assert!(matches!(
        previous::read(&state, me()),
        Previous::Refused(pc::INDEX_UNTRUSTED)
    ));
    std::fs::remove_file(&p).unwrap();
    root.write("state/real", cases[0].0.as_bytes(), 0o600);
    root.link("real", "state/scan-index");
    assert!(matches!(
        previous::read(&state, me()),
        Previous::Refused(pc::INDEX_NOT_FILE)
    ));
    std::fs::remove_file(&p).unwrap();
    std::fs::create_dir(&p).unwrap();
    assert!(matches!(
        previous::read(&state, me()),
        Previous::Refused(pc::INDEX_NOT_FILE)
    ));
}

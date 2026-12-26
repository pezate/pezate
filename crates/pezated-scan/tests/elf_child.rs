// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The ELF parser child ([`pezated_scan::elfchild`]) as the
//! `pezated-scan` binary runs it: the same facts as the parser in this
//! process, a per-file code when the child crashes, hangs or writes
//! garbage, and one more try in a new child when it dies. The images
//! are synthetic, built here.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::Write;
use std::path::PathBuf;

use pezated_scan::elf;
use pezated_scan::elfchild::{Config, ElfChild};
use pezated_scan::elfread::{codes, read_open, ElfRead};

mod support;

use support::deps_elf;

const BIN: &str = env!("CARGO_BIN_EXE_pezated-scan");

fn config() -> Config {
    Config {
        exe: PathBuf::from(BIN),
        ..Config::default()
    }
}

/// A 64-bit little-endian ELF with one `PT_NOTE` holding a GNU build-id,
/// and `pad` zero bytes after it.
fn elf_image(pad: usize) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(b"\x7fELF\x02\x01\x01\x00");
    b.extend_from_slice(&[0; 8]);
    b.extend_from_slice(&3u16.to_le_bytes());
    b.extend_from_slice(&62u16.to_le_bytes());
    b.extend_from_slice(&1u32.to_le_bytes());
    b.extend_from_slice(&0u64.to_le_bytes());
    b.extend_from_slice(&64u64.to_le_bytes());
    b.extend_from_slice(&0u64.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&64u16.to_le_bytes());
    b.extend_from_slice(&56u16.to_le_bytes());
    b.extend_from_slice(&1u16.to_le_bytes());
    b.extend_from_slice(&64u16.to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes());
    b.extend_from_slice(&4u32.to_le_bytes());
    b.extend_from_slice(&4u32.to_le_bytes());
    b.extend_from_slice(&120u64.to_le_bytes());
    b.extend_from_slice(&0u64.to_le_bytes());
    b.extend_from_slice(&0u64.to_le_bytes());
    b.extend_from_slice(&36u64.to_le_bytes());
    b.extend_from_slice(&36u64.to_le_bytes());
    b.extend_from_slice(&4u64.to_le_bytes());
    b.extend_from_slice(&4u32.to_le_bytes());
    b.extend_from_slice(&20u32.to_le_bytes());
    b.extend_from_slice(&3u32.to_le_bytes());
    b.extend_from_slice(b"GNU\0");
    b.extend((1..=20u8).map(|i| i * 7));
    b.resize(b.len() + pad, 0);
    b
}

/// A temporary file with `content`, removed on drop.
struct Tmp(PathBuf);

impl Tmp {
    fn new(tag: &str, content: &[u8]) -> Tmp {
        let p = std::env::temp_dir().join(format!(
            "pezated-scan-elfchild-{}-{tag}",
            std::process::id()
        ));
        let mut f = std::fs::File::create(&p).unwrap();
        f.write_all(content).unwrap();
        Tmp(p)
    }

    fn read(&self, child: &mut ElfChild) -> ElfRead {
        let f = std::fs::File::open(&self.0).unwrap();
        let size = f.metadata().unwrap().len();
        let mut budget = u64::MAX;
        read_open(&f, size, &mut budget, child)
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[test]
fn a_normal_elf_parses_as_in_process() {
    let mut child = ElfChild::new(config());
    // Small enough that the head is the whole file, so parse() of all of
    // it is what the rounds give.
    for (tag, bytes) in [
        ("small", elf_image(0)),
        ("padded", elf_image(1000)),
        ("not-elf", b"#!/bin/sh\n".to_vec()),
        ("empty", Vec::new()),
    ] {
        let t = Tmp::new(tag, &bytes);
        let want = match elf::parse(&bytes) {
            Ok(f) => ElfRead::Parsed(f),
            Err(c) => ElfRead::Refused(c),
        };
        assert_eq!(t.read(&mut child), want, "{tag}");
    }
    let t = Tmp::new("one", &elf_image(0));
    let ElfRead::Parsed(f) = t.read(&mut child) else {
        panic!("not parsed");
    };
    assert_eq!(f.machine_name, Some("x86_64"));
    assert_eq!(f.build_id.as_deref().map(str::len), Some(40));
}

#[test]
fn a_large_file_takes_more_rounds_and_the_child_is_reused() {
    // Past the head, so the child asks for a second round.
    let mut bytes = elf_image(0);
    let note = bytes[120..156].to_vec();
    bytes.truncate(64 + 56);
    let off = elf::HEAD_LEN + 4096;
    bytes.resize(usize::try_from(off).unwrap(), 0);
    bytes.extend_from_slice(&note);
    bytes[64 + 8..64 + 16].copy_from_slice(&off.to_le_bytes());
    let t = Tmp::new("large", &bytes);
    let in_process = {
        let mut ranges = elf::ranges_needed(&[], bytes.len() as u64);
        for _ in 0..4 {
            let pieces: Vec<(u64, &[u8])> = ranges
                .iter()
                .map(|&(o, l)| (o, &bytes[o as usize..(o + l) as usize]))
                .collect();
            ranges = elf::ranges_needed_in(&pieces, bytes.len() as u64);
        }
        let pieces: Vec<(u64, &[u8])> = ranges
            .iter()
            .map(|&(o, l)| (o, &bytes[o as usize..(o + l) as usize]))
            .collect();
        elf::parse_pieces(&pieces).unwrap()
    };
    assert!(in_process.build_id.is_some());
    let mut child = ElfChild::new(Config {
        recycle_after: 2,
        ..config()
    });
    for _ in 0..5 {
        assert_eq!(t.read(&mut child), ElfRead::Parsed(in_process.clone()));
    }
}

#[cfg(debug_assertions)]
fn with_mode(mode: &str) -> Config {
    Config {
        test_mode: Some(mode.to_string()),
        timeout: std::time::Duration::from_millis(500),
        ..config()
    }
}

#[cfg(debug_assertions)]
#[test]
fn a_crash_a_hang_and_garbage_are_per_file_codes() {
    let t = Tmp::new("modes", &elf_image(0));
    for (mode, code) in [
        ("crash", codes::ELF_CHILD_FAILED),
        ("hang", codes::ELF_CHILD_TIMEOUT),
        ("garbage", codes::ELF_CHILD_BAD_OUTPUT),
        // It writes its limits and exits without reading.
        ("limits", codes::ELF_CHILD_BAD_OUTPUT),
    ] {
        let mut child = ElfChild::new(with_mode(mode));
        let start = std::time::Instant::now();
        assert_eq!(t.read(&mut child), ElfRead::Unread(code), "{mode}");
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "{mode}"
        );
        // The next file starts a new child; after the failure the run
        // goes on, and without the test mode it parses again.
        assert_eq!(t.read(&mut child), ElfRead::Unread(code), "{mode} again");
        child.set_config(config());
        assert!(matches!(t.read(&mut child), ElfRead::Parsed(_)), "{mode}");
    }
}

/// A child that has spent its CPU time on earlier files dies on the
/// next one (simulated: the `one_file` child serves one file and dies on
/// the next request). That file is tried once more in a new child and
/// parses; the bytes are charged once.
#[cfg(debug_assertions)]
#[test]
fn a_file_whose_child_died_is_retried_in_a_new_child() {
    let t = Tmp::new("retry", &elf_image(0));
    let f = std::fs::File::open(&t.0).unwrap();
    let size = f.metadata().unwrap().len();
    let mut child = ElfChild::new(with_mode("one_file"));
    let mut budget = u64::MAX;
    assert!(matches!(
        read_open(&f, size, &mut budget, &mut child),
        ElfRead::Parsed(_)
    ));
    let spent = u64::MAX - budget;
    assert!(spent > 0);
    for i in 2..=4u64 {
        assert!(
            matches!(
                read_open(&f, size, &mut budget, &mut child),
                ElfRead::Parsed(_)
            ),
            "file {i}"
        );
        assert_eq!(u64::MAX - budget, spent * i, "file {i}");
    }
}

#[test]
fn a_missing_program_is_child_failed() {
    let t = Tmp::new("missing", &elf_image(0));
    let mut child = ElfChild::new(Config {
        exe: PathBuf::from("/nonexistent/pezated-scan"),
        ..config()
    });
    assert_eq!(t.read(&mut child), ElfRead::Unread(codes::ELF_CHILD_FAILED));
}

#[test]
fn the_child_refuses_other_arguments_and_bad_input() {
    let out = std::process::Command::new(BIN)
        .args(["--elf-child", "--other"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let mut c = std::process::Command::new(BIN)
        .arg("--elf-child")
        .env_clear()
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin.take().unwrap().write_all(b"short").unwrap();
    let out = c.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(4));
    assert!(out.stdout.is_empty());
}

#[cfg(debug_assertions)]
#[test]
fn the_limits_are_set() {
    let out = std::process::Command::new(BIN)
        .args(["--elf-child", "--test-mode", "limits"])
        .env_clear()
        .env("SOME_VAR", "x")
        .current_dir("/")
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let l = &v["limits"];
    let as_mib = 256 * 1024 * 1024u64;
    assert_eq!(l["as"], serde_json::json!([as_mib, as_mib]));
    assert_eq!(l["cpu"], serde_json::json!([2, 3]));
    assert_eq!(l["nofile"], serde_json::json!([3, 3]));
    assert_eq!(l["fsize"], serde_json::json!([0, 0]));
    assert_eq!(l["nproc"], serde_json::json!([0, 0]));
    assert_eq!(l["core"], serde_json::json!([0, 0]));
    assert_eq!(l["no_new_privs"], true);
    assert_eq!(l["dumpable"], 0);
    assert_eq!(l["fds"], serde_json::json!([0, 1, 2]));
    // As the test started it: the parent itself sets an empty
    // environment and `/`.
    assert_eq!(l["env"], 1);
    assert_eq!(l["cwd"], "/");
}

/// The dependency list is parsed in the child (the zlib data too) and
/// crosses the pipe checked: the same list as the parser in this process,
/// for sections past the head.
#[test]
fn embedded_lists_cross_the_child() {
    let mut child = ElfChild::new(config());
    let mut img = deps_elf::rust_image();
    img.gap = usize::try_from(elf::HEAD_LEN).unwrap() + 1000;
    let bytes = img.build();
    let t = Tmp::new("deps", &bytes);
    let ElfRead::Parsed(f) = t.read(&mut child) else {
        panic!("not parsed");
    };
    let want = elf::parse(&bytes).unwrap();
    assert_eq!(f.embedded, want.embedded);
    assert_eq!(f.embedded.len(), 1);
    assert_eq!(f.embedded[0].modules[1].name, "made-up-crate");
    // A bomb in the section is stopped in the child, with a code.
    let copies = pezated_scan::deps::MAX_INFLATED / 258 + 1;
    let img = deps_elf::Image::new(vec![deps_elf::Section::new(
        b".dep-v0",
        deps_elf::zlib_repeat(b'x', copies),
    )]);
    let t = Tmp::new("bomb", &img.build());
    let ElfRead::Parsed(f) = t.read(&mut child) else {
        panic!("not parsed");
    };
    assert_eq!(
        f.embedded[0].problems,
        [pezated_scan::deps::codes::RUST_TOO_LARGE]
    );
}

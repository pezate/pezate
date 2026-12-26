// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The `pezated-scan` binary and [`pezated_scan::run::run`] over a
//! synthetic root in a temporary directory: a made-up dpkg registry,
//! made-up places and programs. No host path is walked.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use pezated_scan::output::{self, escape, unescape};
use pezated_scan::run::{self, Settings};
use serde_json::Value;

mod support;

use support::deps_elf;

const BIN: &str = env!("CARGO_BIN_EXE_pezated-scan");

/// The build-id in [`elf_with_build_id`].
const BUILD_ID: &str = "11223344556677889900aabbccddeeff01020304";

fn me() -> u32 {
    std::fs::metadata("/proc/self").unwrap().uid()
}

/// A 64-bit little-endian ELF with one `PT_NOTE` holding a GNU build-id.
fn elf_with_build_id() -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(b"\x7fELF\x02\x01\x01\x00");
    b.extend_from_slice(&[0; 8]);
    b.extend_from_slice(&3u16.to_le_bytes()); // e_type: ET_DYN
    b.extend_from_slice(&62u16.to_le_bytes()); // e_machine: x86_64
    b.extend_from_slice(&1u32.to_le_bytes()); // e_version
    b.extend_from_slice(&0u64.to_le_bytes()); // e_entry
    b.extend_from_slice(&64u64.to_le_bytes()); // e_phoff
    b.extend_from_slice(&0u64.to_le_bytes()); // e_shoff
    b.extend_from_slice(&0u32.to_le_bytes()); // e_flags
    b.extend_from_slice(&64u16.to_le_bytes()); // e_ehsize
    b.extend_from_slice(&56u16.to_le_bytes()); // e_phentsize
    b.extend_from_slice(&1u16.to_le_bytes()); // e_phnum
    b.extend_from_slice(&64u16.to_le_bytes()); // e_shentsize
    b.extend_from_slice(&0u16.to_le_bytes()); // e_shnum
    b.extend_from_slice(&0u16.to_le_bytes()); // e_shstrndx
    assert_eq!(b.len(), 64);
    b.extend_from_slice(&4u32.to_le_bytes()); // p_type: PT_NOTE
    b.extend_from_slice(&4u32.to_le_bytes()); // p_flags
    b.extend_from_slice(&120u64.to_le_bytes()); // p_offset
    b.extend_from_slice(&0u64.to_le_bytes()); // p_vaddr
    b.extend_from_slice(&0u64.to_le_bytes()); // p_paddr
    b.extend_from_slice(&36u64.to_le_bytes()); // p_filesz
    b.extend_from_slice(&36u64.to_le_bytes()); // p_memsz
    b.extend_from_slice(&4u64.to_le_bytes()); // p_align
    assert_eq!(b.len(), 120);
    b.extend_from_slice(&4u32.to_le_bytes()); // namesz
    b.extend_from_slice(&20u32.to_le_bytes()); // descsz
    b.extend_from_slice(&3u32.to_le_bytes()); // NT_GNU_BUILD_ID
    b.extend_from_slice(b"GNU\0");
    for i in 0..20 {
        b.push(u8::from_str_radix(&BUILD_ID[2 * i..2 * i + 2], 16).unwrap());
    }
    b
}

/// A temporary directory with `root/`, `etc/` and `state/`, removed on
/// drop.
struct Tree {
    dir: PathBuf,
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Tree {
    fn new(tag: &str) -> Tree {
        let dir =
            std::env::temp_dir().join(format!("pezated-scan-bin-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let t = Tree { dir };
        for d in ["root", "etc", "state"] {
            t.mkdir(d);
        }
        std::fs::set_permissions(&t.dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        t
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.dir.join(rel)
    }

    fn mkdir(&self, rel: &str) {
        let p = self.path(rel);
        std::fs::create_dir_all(&p).unwrap();
        let mut cur = p;
        while cur != self.dir {
            std::fs::set_permissions(&cur, std::fs::Permissions::from_mode(0o755)).unwrap();
            if !cur.pop() {
                break;
            }
        }
    }

    fn write(&self, rel: &Path, content: &[u8], mode: u32) {
        let p = self.dir.join(rel);
        std::fs::write(&p, content).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn file(&self, rel: &str, content: &[u8], mode: u32) {
        if let Some(parent) = Path::new(rel).parent() {
            self.mkdir(parent.to_str().unwrap());
        }
        self.write(Path::new(rel), content, mode);
    }

    /// The synthetic machine: a registered program, an unmanaged ELF and
    /// script, a FIFO, a program in a directory others can write, and a
    /// name with an escape character.
    fn machine(&self) {
        let elf = elf_with_build_id();
        self.file(
            "etc/pezate.toml",
            b"[scan]\npaths = [\"/opt/tools\", \"/opt/shared\"]\n",
            0o644,
        );
        self.file(
            "root/var/lib/dpkg/info/demo-tools.list",
            b"/opt\n/opt/tools\n/opt/tools/registered\n",
            0o644,
        );
        self.file("root/opt/tools/registered", &elf, 0o755);
        self.file("root/opt/tools/unmanaged", &elf, 0o755);
        self.file("root/opt/tools/script", b"#!/bin/sh\nexit 0\n", 0o755);
        self.file("root/opt/tools/notes.txt", b"plain", 0o644);
        let mut odd = b"root/opt/tools/odd\x1b[31m".to_vec();
        odd.extend_from_slice(b"\xff");
        self.write(Path::new(std::ffi::OsStr::from_bytes(&odd)), &elf, 0o755);
        rustix::fs::mknodat(
            rustix::fs::CWD,
            self.path("root/opt/tools/pipe"),
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o644),
            0,
        )
        .unwrap();
        self.file("root/opt/shared/drop", &elf, 0o755);
        std::fs::set_permissions(
            self.path("root/opt/shared"),
            std::fs::Permissions::from_mode(0o777),
        )
        .unwrap();
    }

    fn run(&self) -> std::process::Output {
        self.run_with(&[])
    }

    /// A run with the OSV index in `index/` of the tree (owned by this
    /// user), never the host's, and `extra` arguments after the others.
    fn run_with(&self, extra: &[&str]) -> std::process::Output {
        Command::new(BIN)
            .arg("--osv-index-dir")
            .arg(self.path("index"))
            .arg("--osv-index-owner")
            .arg(me().to_string())
            .arg("--root")
            .arg(self.path("root"))
            .arg("--config-dir")
            .arg(self.path("etc"))
            .arg("--state-dir")
            .arg(self.path("state"))
            .arg("--trusted-uid")
            .arg(me().to_string())
            .args(extra)
            .env_remove("JOURNAL_STREAM")
            .output()
            .unwrap()
    }

    fn json(&self, rel: &str) -> Value {
        let bytes = std::fs::read(self.path(rel)).unwrap();
        assert_eq!(bytes.last(), Some(&b'\n'), "{rel}");
        assert_eq!(bytes.iter().filter(|b| **b == b'\n').count(), 1, "{rel}");
        serde_json::from_slice(&bytes).unwrap()
    }

    fn mode(&self, rel: &str) -> u32 {
        std::fs::symlink_metadata(self.path(rel)).unwrap().mode() & 0o7777
    }

    fn events(&self) -> Vec<String> {
        let log = std::fs::read(self.path("state/audit.jsonl")).unwrap();
        let genesis = std::fs::read_to_string(self.path("state/audit.genesis")).unwrap();
        pezate_auditlog::verify(&log, Some(genesis.trim())).unwrap();
        log.split(|b| *b == b'\n')
            .filter(|l| !l.is_empty())
            .map(|l| {
                let v: Value = serde_json::from_slice(l).unwrap();
                v["event"].as_str().unwrap().to_string()
            })
            .collect()
    }
}

const FACTS: &str = "state/admin/scan-facts.json";
const SUMMARY: &str = "state/plan/scan-summary.json";
const STATUS: &str = "state/status/scan-status.json";

fn strings(v: &Value, out: &mut Vec<(String, String)>, key: &str) {
    match v {
        Value::String(s) => out.push((key.to_string(), s.clone())),
        Value::Array(a) => a.iter().for_each(|x| strings(x, out, key)),
        Value::Object(m) => m.iter().for_each(|(k, x)| {
            out.push((k.clone(), k.clone()));
            strings(x, out, k);
        }),
        _ => {}
    }
}

fn fact<'a>(facts: &'a Value, path: &[u8]) -> &'a Value {
    let want = escape(path);
    facts["facts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["path"] == want.as_str())
        .unwrap_or_else(|| panic!("no fact {want}"))
}

#[test]
fn a_run_writes_the_three_files() {
    let t = Tree::new("ok");
    t.machine();
    let out = t.run();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Modes, and no temporary file left.
    assert_eq!(t.mode(FACTS), 0o640);
    assert_eq!(t.mode(SUMMARY), 0o640);
    assert_eq!(t.mode(STATUS), 0o644);
    for d in ["state/admin", "state/plan", "state/status"] {
        let names: Vec<_> = std::fs::read_dir(t.path(d))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), 1, "{d}: {names:?}");
    }

    let facts = t.json(FACTS);
    assert_eq!(facts["format"], output::FACTS_FORMAT);
    assert_eq!(facts["path_encoding"], output::PATH_ENCODING);
    assert_eq!(facts["result"], "ok");
    assert_eq!(facts["registry"]["complete"], true);
    let reg = fact(&facts, b"/opt/tools/registered");
    assert_eq!(reg["registered"], true);
    assert_eq!(reg["strong"], false);
    let un = fact(&facts, b"/opt/tools/unmanaged");
    assert_eq!(un["kind"], "elf");
    assert_eq!(un["registered"], false);
    assert_eq!(un["u2"], false);
    assert_eq!(un["mode"], 0o100_755);
    assert_eq!(un["sha256"], Value::Null);
    assert_eq!(un["elf"]["result"], "parsed");
    assert_eq!(un["elf"]["build_id"], BUILD_ID);
    assert_eq!(un["elf"]["machine_name"], "x86_64");
    let script = fact(&facts, b"/opt/tools/script");
    assert_eq!(script["kind"], "shebang");
    assert_eq!(script["elf"], Value::Null);
    let drop = fact(&facts, b"/opt/shared/drop");
    assert_eq!(drop["u2"], true);
    assert_eq!(drop["strong"], true);
    // The odd name is kept as bytes, written in ASCII.
    let odd = fact(&facts, b"/opt/tools/odd\x1b[31m\xff");
    assert_eq!(odd["path"], "/opt/tools/odd\\x1b[31m\\xff");
    assert_eq!(
        unescape(odd["path"].as_str().unwrap()).unwrap(),
        b"/opt/tools/odd\x1b[31m\xff"
    );
    // The FIFO is counted, not recorded.
    assert_eq!(facts["counts"]["fifos"], 1);
    let text = std::fs::read(t.path(FACTS)).unwrap();
    assert!(text.iter().all(|b| (0x20..0x7f).contains(b) || *b == b'\n'));

    let summary = t.json(SUMMARY);
    let keys: Vec<&str> = summary
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    let mut want = vec![
        "format",
        "finished_at",
        "unmanaged_total",
        "root_path_writable",
        "strong",
        "unopened",
        "unreadable_places",
        "truncated",
        "containers_present",
        "special_files",
        "registry_complete",
        "packages_changed",
    ];
    want.sort_unstable();
    let mut got = keys.clone();
    got.sort_unstable();
    assert_eq!(got, want);
    assert_eq!(summary["format"], output::SUMMARY_FORMAT);
    // unmanaged, odd, drop (ELF) and script.
    assert_eq!(summary["unmanaged_total"], 4);
    assert_eq!(summary["strong"], 1);
    assert_eq!(summary["root_path_writable"], 1);
    assert_eq!(summary["special_files"], 1);
    assert_eq!(summary["truncated"], false);
    assert_eq!(summary["registry_complete"], true);
    assert_eq!(summary["packages_changed"], Value::Array(Vec::new()));
    // No path, name or build-id: no string but the format name has a '/'.
    let mut all = Vec::new();
    strings(&summary, &mut all, "");
    for (key, s) in &all {
        if key == "format" && s == output::SUMMARY_FORMAT {
            continue;
        }
        assert!(!s.contains('/'), "{key}: {s}");
        assert!(!s.contains(BUILD_ID), "{key}: {s}");
        assert!(!s.contains("tools"), "{key}: {s}");
    }

    let status = t.json(STATUS);
    assert_eq!(status["format"], output::STATUS_FORMAT);
    assert_eq!(status["result"], "ok");
    assert_eq!(status["code"], Value::Null);
    assert_eq!(status["walk_fallback"], false);
    assert_eq!(status["counts"]["unmanaged_total"], 4);
    assert_eq!(status["counts"]["strong"], 1);
    for k in ["started_at", "finished_at"] {
        assert!(pezate_auditlog::is_timestamp(status[k].as_str().unwrap()));
    }
    let mut all = Vec::new();
    strings(&status, &mut all, "");
    for (key, s) in &all {
        if key == "format" && s == output::STATUS_FORMAT {
            continue;
        }
        assert!(!s.contains('/'), "{key}: {s}");
    }

    assert_eq!(
        t.events(),
        ["audit_genesis_created", "scan_started", "scan_finished"]
    );
    // A second run continues the same chain.
    assert_eq!(t.run().status.code(), Some(0));
    assert_eq!(
        t.events(),
        [
            "audit_genesis_created",
            "scan_started",
            "scan_finished",
            "scan_started",
            "scan_finished"
        ]
    );
}

/// The old key `snapshot.allow_without_snapshot` is
/// refused as `replaced_key`, with its code first and then the hint.
#[test]
fn a_replaced_key_shows_the_hint() {
    let t = Tree::new("replaced");
    t.machine();
    t.file(
        "etc/pezate.toml",
        b"[snapshot]\nallow_without_snapshot = false\n",
        0o644,
    );
    let out = t.run();
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    let hint = pezate_config::REPLACED_KEYS[0].1;
    assert_eq!(
        err.lines().last().unwrap(),
        format!("pezated-scan: config_invalid: replaced_key: {hint}"),
        "{err}"
    );
    assert_eq!(t.json(STATUS)["code"], "config_invalid");
}

#[test]
fn a_failed_run_writes_only_the_status() {
    let t = Tree::new("failed");
    t.machine();
    assert_eq!(t.run().status.code(), Some(0));
    let facts_before = std::fs::read(t.path(FACTS)).unwrap();
    t.file(
        "etc/pezate.toml",
        b"[scan]\npaths = [\"relative\"]\n",
        0o644,
    );
    let out = t.run();
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("config_invalid"), "{err}");
    let status = t.json(STATUS);
    assert_eq!(status["result"], "failed");
    assert_eq!(status["code"], "config_invalid");
    assert_eq!(status["counts"], Value::Null);
    assert_eq!(std::fs::read(t.path(FACTS)).unwrap(), facts_before);
    let ev = t.events();
    assert_eq!(&ev[ev.len() - 2..], ["scan_started", "scan_failed"]);
}

#[test]
fn a_config_writable_by_others_is_refused() {
    let t = Tree::new("cfgmode");
    t.machine();
    std::fs::set_permissions(
        t.path("etc/pezate.toml"),
        std::fs::Permissions::from_mode(0o666),
    )
    .unwrap();
    let out = t.run();
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(t.json(STATUS)["code"], "config_unreadable");
}

#[test]
fn bad_arguments_and_a_missing_state_dir() {
    let out = Command::new(BIN)
        .arg("--frobnicate")
        .arg("x")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let t = Tree::new("nostate");
    t.machine();
    std::fs::remove_dir(t.path("state")).unwrap();
    std::fs::create_dir(t.path("state")).unwrap();
    std::fs::set_permissions(t.path("state"), std::fs::Permissions::from_mode(0o755)).unwrap();
    // A link where a result directory should be is refused.
    std::os::unix::fs::symlink(t.path("etc"), t.path("state/admin")).unwrap();
    let out = t.run();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("state_dir_unusable"));
    assert!(!t.path("etc/scan-facts.json").exists());
}

/// [`run::run`] in the process, with a cap reached: truncated, the files
/// still written, and the events in order with counts only.
#[test]
fn a_truncated_run_and_its_events() {
    let t = Tree::new("trunc");
    t.machine();
    let mut s = Settings::new(t.path("state"));
    s.root = t.path("root");
    s.config_dir = t.path("etc").to_str().unwrap().to_string();
    s.trusted_uid = me();
    s.limits.max_files_per_run = 3;
    // The parser child is the binary, not this test program.
    s.elf_child.exe = PathBuf::from(BIN);
    let mut events: Vec<(&'static str, Value)> = Vec::new();
    let done = run::run(&s, &|| 1_795_000_000, &mut |e, d| {
        events.push((e, d));
        Ok(())
    })
    .unwrap();
    assert_eq!(done.result, output::result::TRUNCATED);
    assert!(done.counts.truncated);
    assert_eq!(t.json(SUMMARY)["truncated"], true);
    assert_eq!(t.json(STATUS)["result"], "truncated");
    assert_eq!(t.json(FACTS)["result"], "truncated");
    let names: Vec<&str> = events.iter().map(|(e, _)| *e).collect();
    assert_eq!(names, [run::SCAN_STARTED, run::SCAN_FINISHED]);
    let finished = &events[1].1;
    assert_eq!(finished["result"], "truncated");
    assert_eq!(finished["truncated"], true);
    let mut all = Vec::new();
    strings(finished, &mut all, "");
    assert!(all.iter().all(|(_, s)| !s.contains('/')), "{all:?}");

    // Without the cap the ELF candidates are parsed in the child.
    s.limits = pezated_scan::Limits::default();
    let done = run::run(&s, &|| 1_795_000_000, &mut |_, _| Ok(())).unwrap();
    assert_eq!(done.result, output::result::OK);
    let facts = t.json(FACTS);
    let un = fact(&facts, b"/opt/tools/unmanaged");
    assert_eq!(un["elf"]["result"], "parsed");
    assert_eq!(un["elf"]["build_id"], BUILD_ID);

    // The ELF budget also truncates.
    s.limits = pezated_scan::Limits::default();
    s.elf_budget = 10;
    let done = run::run(&s, &|| 1_795_000_000, &mut |_, _| Ok(())).unwrap();
    assert_eq!(done.result, output::result::TRUNCATED);
    let facts = t.json(FACTS);
    assert_eq!(facts["elf"]["budget_reached"], true);
    assert_eq!(
        fact(&facts, b"/opt/tools/unmanaged")["elf"]["result"],
        "elf_budget"
    );
}

#[test]
fn escape_round_trips_every_byte() {
    let all: Vec<u8> = (0..=255u8).collect();
    let s = escape(&all);
    assert!(s.bytes().all(|b| (0x20..0x7f).contains(&b)));
    assert_eq!(unescape(&s).unwrap(), all);
    assert_eq!(escape(b"a\\b c"), "a\\\\b c");
    for bad in [
        "\\", "\\x4", "\\xZZ", "\\x41", "\\x5c", "\\X1b", "\\n", "\u{e9}", "\t",
    ] {
        assert_eq!(unescape(bad), None, "{bad:?}");
    }
    assert_eq!(output::format_time(0), "1970-01-01T00:00:00Z");
    assert_eq!(output::format_time(1_795_000_000), "2026-11-18T11:06:40Z");
}

/// The pip ledger and the comparison with the previous run, end to end:
/// the first run has no index, the second finds everything the same, a
/// third sees a new program and a changed one.
#[test]
fn runs_compare_with_the_one_before_and_read_pip() {
    let t = Tree::new("previous");
    t.machine();
    let script = b"#!/bin/sh\nexit 0\n";
    t.file(
        "etc/pezate.toml",
        b"[scan]\npaths = [\"/opt/tools\", \"/opt/shared\", \"/usr/local/bin\"]\n",
        0o644,
    );
    t.file("root/usr/local/bin/piptool", script, 0o755);
    // A RECORD may vouch only for paths below /usr/local/: the line for
    // /opt/tools/script is dropped, so the script stays unmanaged.
    t.file(
        "root/usr/local/lib/python3.11/dist-packages/demo_tool-1.0.dist-info/RECORD",
        format!(
            "../../../bin/piptool,sha256=x,{n}\n/opt/tools/script,sha256=x,{n}\n",
            n = script.len()
        )
        .as_bytes(),
        0o644,
    );
    assert_eq!(t.run().status.code(), Some(0));
    let facts = t.json(FACTS);
    assert_eq!(facts["previous"]["state"], "missing");
    assert_eq!(facts["previous"]["new"], Value::Null);
    assert_eq!(facts["ledgers"]["pip"]["known"], 1);
    assert_eq!(fact(&facts, b"/usr/local/bin/piptool")["ledger"], "pip");
    assert_eq!(fact(&facts, b"/opt/tools/script")["ledger"], Value::Null);
    assert_eq!(facts["ledgers"]["pip"]["problems"]["pip_path_outside"], 1);
    assert_eq!(fact(&facts, b"/opt/tools/registered")["ledger"], "dpkg");
    assert_eq!(fact(&facts, b"/opt/tools/unmanaged")["ledger"], Value::Null);
    assert_eq!(
        fact(&facts, b"/usr/local/bin/piptool")["since_previous"],
        Value::Null
    );
    // piptool is pip's, so it is not unmanaged: unmanaged, odd, drop and
    // script are.
    assert_eq!(t.json(SUMMARY)["unmanaged_total"], 4);
    assert_eq!(facts["counts"]["other_ledger"], 1);
    assert_eq!(t.mode("state/scan-index"), 0o600);

    assert_eq!(t.run().status.code(), Some(0));
    let facts = t.json(FACTS);
    assert_eq!(facts["previous"]["state"], "read");
    assert_eq!(facts["previous"]["gone"], 0);
    for f in facts["facts"].as_array().unwrap() {
        assert_eq!(f["since_previous"], "same", "{f}");
    }

    std::thread::sleep(std::time::Duration::from_millis(20));
    t.file("root/opt/tools/arrived", &elf_with_build_id(), 0o755);
    std::fs::write(t.path("root/opt/tools/unmanaged"), b"\x7fELF changed").unwrap();
    assert_eq!(t.run().status.code(), Some(0));
    let facts = t.json(FACTS);
    assert_eq!(fact(&facts, b"/opt/tools/arrived")["since_previous"], "new");
    assert_eq!(
        fact(&facts, b"/opt/tools/unmanaged")["since_previous"],
        "changed"
    );
    assert_eq!(fact(&facts, b"/opt/tools/script")["since_previous"], "same");
    assert_eq!(facts["previous"]["new_unmanaged"], 1);
    assert_eq!(facts["previous"]["changed_unmanaged"], 1);

    // The summary keeps its fields: nothing of the comparison or the
    // ledger is added for the planner.
    let summary = t.json(SUMMARY);
    assert!(summary.get("previous").is_none());
    assert!(summary.get("new").is_none());

    // A refused index: the run goes on and compares with nothing.
    std::fs::set_permissions(
        t.path("state/scan-index"),
        std::fs::Permissions::from_mode(0o666),
    )
    .unwrap();
    assert_eq!(t.run().status.code(), Some(0));
    let facts = t.json(FACTS);
    assert_eq!(facts["previous"]["state"], "refused");
    assert_eq!(facts["previous"]["reason"], "index_untrusted");
    // And the new index replaced it.
    assert_eq!(t.mode("state/scan-index"), 0o600);
}

/// The records of the OSV index of
/// [`dependency_lists_are_matched_against_the_index`].
const OSV_RECORDS: &str = "r\tcrates.io\tmade-up-crate\tRUSTSEC-2026-0001\ti:0,f:1.2.4\n\
v\tcrates.io\tmade-up-crate\tGHSA-aaaa-bbbb-cccc\t1.2.3\n\
r\tcrates.io\ttool\tRUSTSEC-2026-0009\ti:0\n";

/// The OSV index with [`OSV_RECORDS`], written at `secs`.
fn osv_index_at(secs: i64) -> String {
    format!(
        "pezate-lang-osv-index/1\t{}\t3\n{OSV_RECORDS}",
        output::format_time(secs)
    )
}

/// The clock of the binary, now.
fn now() -> i64 {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    i64::try_from(d.as_secs()).unwrap()
}

/// The OSV index, written an hour ago: fresh for a run of the binary.
fn osv_index() -> String {
    osv_index_at(now() - 3600)
}

/// Embedded Rust lists end to end: an unmanaged program and
/// pezate's own program are matched, a program of another package is
/// not; the matches are in the facts only; a missing or untrusted index
/// says that nothing was checked.
#[test]
fn dependency_lists_are_matched_against_the_index() {
    let t = Tree::new("osv");
    let image = deps_elf::rust_image().build();
    t.file(
        "etc/pezate.toml",
        b"[scan]\npaths = [\"/opt/tools\", \"/usr/bin\"]\n",
        0o644,
    );
    t.file("root/opt/tools/rusttool", &image, 0o755);
    t.file("root/opt/tools/packaged", &image, 0o755);
    t.file("root/usr/bin/pezated-demo", &image, 0o755);
    t.file(
        "root/var/lib/dpkg/info/demo-tools.list",
        b"/opt\n/opt/tools\n/opt/tools/packaged\n",
        0o644,
    );
    t.file(
        "root/var/lib/dpkg/info/pezate.list",
        b"/usr\n/usr/bin\n/usr/bin/pezated-demo\n",
        0o644,
    );
    // Not the file's MD5: the md5sums check says the package changed.
    t.file(
        "root/var/lib/dpkg/info/pezate.md5sums",
        b"00000000000000000000000000000000  usr/bin/pezated-demo\n",
        0o644,
    );
    t.file("index/lang-osv.idx", osv_index().as_bytes(), 0o644);

    assert_eq!(t.run().status.code(), Some(0));
    let facts = t.json(FACTS);
    let osv = &facts["osv"];
    assert_eq!(osv["index"], "read");
    let generated = osv["generated_at"].as_str().unwrap();
    assert_eq!(generated.len(), 20);
    assert_eq!(osv["records"], 3);
    assert_eq!(osv["stale"], false);
    assert_eq!(osv["reason"], Value::Null);
    assert!(osv["age_secs"].as_i64().unwrap() >= 3600);
    assert_eq!(osv["files_stale"], 0);
    assert_eq!(osv["files_checked"], 2);
    assert_eq!(osv["files_matched"], 2);
    assert_eq!(osv["matches"], 4);
    assert_eq!(osv["own"]["package"], "pezate");
    assert_eq!(osv["own"]["verdict"], "changed");
    assert_eq!(osv["own"]["files"], 1);

    let tool = fact(&facts, b"/opt/tools/rusttool");
    assert_eq!(tool["osv"]["checked"], true);
    assert_eq!(tool["osv"]["own_package"], false);
    let ids: Vec<&str> = tool["osv"]["matches"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].as_str().unwrap())
        .collect();
    // The local package "tool" is not looked up, though the index names
    // it.
    assert_eq!(ids, ["GHSA-aaaa-bbbb-cccc", "RUSTSEC-2026-0001"]);
    let first = &tool["osv"]["matches"][1];
    assert_eq!(first["ecosystem"], "crates.io");
    assert_eq!(first["name"], "made-up-crate");
    assert_eq!(first["version"], "1.2.3");
    let lists = tool["elf"]["embedded"].as_array().unwrap();
    assert_eq!(lists.len(), 1);
    assert_eq!(lists[0]["ecosystem"], "crates.io");
    assert_eq!(lists[0]["modules"], 2);

    let own = fact(&facts, b"/usr/bin/pezated-demo");
    assert_eq!(own["osv"]["own_package"], true);
    assert_eq!(own["osv"]["matches"].as_array().unwrap().len(), 2);
    // Another package's program: its distribution tracks it.
    assert_eq!(fact(&facts, b"/opt/tools/packaged")["osv"], Value::Null);
    // No module name or OSV ID in the summary or the status.
    for f in [SUMMARY, STATUS] {
        let text = std::fs::read_to_string(t.path(f)).unwrap();
        for word in ["GHSA", "RUSTSEC", "made-up-crate"] {
            assert!(!text.contains(word), "{f}: {word}");
        }
    }
    let log = std::fs::read_to_string(t.path("state/audit.jsonl")).unwrap();
    let last: Value = serde_json::from_str(log.lines().last().unwrap()).unwrap();
    assert_eq!(last["event"], "scan_finished");
    assert_eq!(last["data"]["osv_index"], "read");
    assert_eq!(last["data"]["osv_index_stale"], false);
    assert_eq!(last["data"]["osv_files_matched"], 2);

    // An index others can write is refused: nothing is checked.
    std::fs::set_permissions(
        t.path("index/lang-osv.idx"),
        std::fs::Permissions::from_mode(0o666),
    )
    .unwrap();
    assert_eq!(t.run().status.code(), Some(0));
    let facts = t.json(FACTS);
    assert_eq!(facts["osv"]["index"], "refused");
    assert_eq!(facts["osv"]["reason"], "osv_index_untrusted");
    assert_eq!(facts["osv"]["files_checked"], 0);
    let tool = fact(&facts, b"/opt/tools/rusttool");
    assert_eq!(tool["osv"]["checked"], false);
    assert_eq!(tool["osv"]["matches"], serde_json::json!([]));

    // Another owner is refused the same way.
    std::fs::set_permissions(
        t.path("index/lang-osv.idx"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    let other = (me() + 1).to_string();
    assert_eq!(
        t.run_with(&["--osv-index-owner", &other]).status.code(),
        Some(0)
    );
    assert_eq!(t.json(FACTS)["osv"]["reason"], "osv_index_untrusted");

    // A link to the index is not followed.
    std::fs::rename(t.path("index/lang-osv.idx"), t.path("index/real.idx")).unwrap();
    std::os::unix::fs::symlink("real.idx", t.path("index/lang-osv.idx")).unwrap();
    assert_eq!(t.run().status.code(), Some(0));
    assert_eq!(t.json(FACTS)["osv"]["reason"], "osv_index_not_file");

    // No index at all.
    std::fs::remove_dir_all(t.path("index")).unwrap();
    assert_eq!(t.run().status.code(), Some(0));
    let facts = t.json(FACTS);
    assert_eq!(facts["osv"]["index"], "missing");
    assert_eq!(
        fact(&facts, b"/opt/tools/rusttool")["osv"]["checked"],
        false
    );
    assert_eq!(
        fact(&facts, b"/opt/tools/rusttool")["osv"]["reason"],
        "osv_index_not_read"
    );
}

/// A list that was not read in full does not say "not affected": the
/// file is not checked, with a reason, and the matches of what was read
/// are still listed.
#[test]
fn an_incomplete_list_is_not_checked() {
    let t = Tree::new("osv-incomplete");
    t.file(
        "etc/pezate.toml",
        b"[scan]\npaths = [\"/opt/tools\"]\n",
        0o644,
    );
    let section = |data: Vec<u8>| {
        deps_elf::Image::new(vec![deps_elf::Section::new(b".dep-v0", data)]).build()
    };
    t.file(
        "root/opt/tools/whole",
        &deps_elf::rust_image().build(),
        0o755,
    );
    // Not zlib data at all.
    t.file(
        "root/opt/tools/badzlib",
        &section(b"not zlib data".to_vec()),
        0o755,
    );
    // One package is left out; the one read is matched.
    let partial = "{\"packages\":[\
{\"name\":\"made-up-crate\",\"version\":\"1.2.3\",\"source\":\"crates.io\"},\
{\"name\":\"bad name\",\"version\":\"1.0.0\",\"source\":\"crates.io\"}]}";
    t.file(
        "root/opt/tools/partial",
        &section(deps_elf::zlib_stored(partial.as_bytes())),
        0o755,
    );
    t.file("index/lang-osv.idx", osv_index().as_bytes(), 0o644);

    assert_eq!(t.run().status.code(), Some(0));
    let facts = t.json(FACTS);
    assert_eq!(facts["osv"]["index"], "read");
    assert_eq!(facts["osv"]["files_checked"], 1);
    assert_eq!(facts["osv"]["files_incomplete"], 2);

    let whole = &fact(&facts, b"/opt/tools/whole")["osv"];
    assert_eq!(whole["checked"], true);
    assert_eq!(whole["reason"], Value::Null);

    let bad = fact(&facts, b"/opt/tools/badzlib");
    assert_eq!(bad["elf"]["embedded"][0]["problems"][0], "rust_bad_zlib");
    assert_eq!(bad["osv"]["checked"], false);
    assert_eq!(bad["osv"]["reason"], "deps_list_incomplete");
    assert_eq!(bad["osv"]["matches"], serde_json::json!([]));

    let part = fact(&facts, b"/opt/tools/partial");
    assert_eq!(
        part["elf"]["embedded"][0]["problems"][0],
        "rust_bad_package"
    );
    assert_eq!(part["osv"]["checked"], false);
    assert_eq!(part["osv"]["reason"], "deps_list_incomplete");
    assert_eq!(part["osv"]["matches"].as_array().unwrap().len(), 2);

    // Without the index, that reason comes first.
    std::fs::remove_dir_all(t.path("index")).unwrap();
    assert_eq!(t.run().status.code(), Some(0));
    let facts = t.json(FACTS);
    assert_eq!(facts["osv"]["files_incomplete"], 0);
    assert_eq!(
        fact(&facts, b"/opt/tools/badzlib")["osv"]["reason"],
        "osv_index_not_read"
    );
}

/// [`run::run`] with the OSV index of
/// [`dependency_lists_are_matched_against_the_index`] at a fixed scan
/// time, written `age` seconds before it.
fn run_with_index_age(t: &Tree, age: i64) -> (run::Done, Value) {
    const SCAN: i64 = 1_795_000_000;
    t.file(
        "index/lang-osv.idx",
        osv_index_at(SCAN - age).as_bytes(),
        0o644,
    );
    let mut s = Settings::new(t.path("state"));
    s.root = t.path("root");
    s.config_dir = t.path("etc").to_str().unwrap().to_string();
    s.trusted_uid = me();
    s.elf_child.exe = PathBuf::from(BIN);
    s.osv_index_dir = t.path("index");
    s.osv_index_owner = Some(me());
    let mut finished = Value::Null;
    let done = run::run(&s, &|| SCAN, &mut |e, d| {
        if e == run::SCAN_FINISHED {
            finished = d;
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(finished["osv_index_stale"], done.osv_index_stale);
    (done, t.json(FACTS))
}

/// An index older than seven days, or dated beyond the skew in the
/// future, is stale: its matches are listed, but no file is checked.
#[test]
fn a_stale_index_checks_nothing() {
    use pezated_scan::osvindex::{MAX_INDEX_AGE_SECS, MAX_INDEX_FUTURE_SECS};
    let t = Tree::new("osv-stale");
    t.file(
        "etc/pezate.toml",
        b"[scan]\npaths = [\"/opt/tools\"]\n",
        0o644,
    );
    t.file(
        "root/opt/tools/rusttool",
        &deps_elf::rust_image().build(),
        0o755,
    );

    // 6 days and 23 hours: checked as before.
    let fresh = 6 * 86_400 + 23 * 3600;
    let (done, facts) = run_with_index_age(&t, fresh);
    assert!(!done.osv_index_stale);
    assert_eq!(facts["osv"]["index"], "read");
    assert_eq!(facts["osv"]["reason"], Value::Null);
    assert_eq!(facts["osv"]["stale"], false);
    assert_eq!(facts["osv"]["age_secs"], fresh);
    assert_eq!(facts["osv"]["files_checked"], 1);
    assert_eq!(facts["osv"]["files_stale"], 0);
    let tool = &fact(&facts, b"/opt/tools/rusttool")["osv"];
    assert_eq!(tool["checked"], true);
    assert_eq!(tool["reason"], Value::Null);

    // Seven days and one second: stale, the matches still listed.
    let (done, facts) = run_with_index_age(&t, MAX_INDEX_AGE_SECS + 1);
    assert!(done.osv_index_stale);
    assert_eq!(done.osv_index, "read");
    assert_eq!(facts["osv"]["index"], "read");
    assert_eq!(facts["osv"]["reason"], "osv_index_stale");
    assert_eq!(facts["osv"]["stale"], true);
    assert_eq!(facts["osv"]["age_secs"], MAX_INDEX_AGE_SECS + 1);
    assert_eq!(facts["osv"]["files_checked"], 0);
    assert_eq!(facts["osv"]["files_stale"], 1);
    let tool = &fact(&facts, b"/opt/tools/rusttool")["osv"];
    assert_eq!(tool["checked"], false);
    assert_eq!(tool["reason"], "osv_index_stale");
    assert!(!tool["matches"].as_array().unwrap().is_empty());

    // In the future within the skew: fresh; beyond it: stale.
    let (done, _) = run_with_index_age(&t, -MAX_INDEX_FUTURE_SECS);
    assert!(!done.osv_index_stale);
    let (done, facts) = run_with_index_age(&t, -MAX_INDEX_FUTURE_SECS - 1);
    assert!(done.osv_index_stale);
    assert_eq!(facts["osv"]["reason"], "osv_index_stale");
    assert_eq!(facts["osv"]["age_secs"], -MAX_INDEX_FUTURE_SECS - 1);
    assert_eq!(
        fact(&facts, b"/opt/tools/rusttool")["osv"]["reason"],
        "osv_index_stale"
    );
}

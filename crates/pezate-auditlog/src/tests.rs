// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{json, Value};

use super::*;

const G: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const G2: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
const TS: &str = "2026-11-22T10:00:00Z";

/// The uid of this test process, read from a file it creates.
fn uid() -> u32 {
    use std::os::unix::fs::MetadataExt;
    let d = tmpdir();
    let p = d.join("probe");
    fs::write(&p, b"").unwrap();
    let u = fs::metadata(&p).unwrap().uid();
    fs::remove_dir_all(&d).unwrap();
    u
}

/// A temporary directory, removed with its contents on drop, also when
/// the test panics.
struct TmpDir(std::path::PathBuf);

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl std::ops::Deref for TmpDir {
    type Target = std::path::Path;
    fn deref(&self) -> &std::path::Path {
        &self.0
    }
}

impl AsRef<std::path::Path> for TmpDir {
    fn as_ref(&self) -> &std::path::Path {
        &self.0
    }
}

fn tmpdir() -> TmpDir {
    static N: AtomicUsize = AtomicUsize::new(0);
    let d = std::env::temp_dir().join(format!(
        "pezate-auditlog-test-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    TmpDir(d)
}

/// A valid three-line log, as bytes.
fn three_lines() -> Vec<u8> {
    let d = tmpdir();
    let p = d.join("audit.jsonl");
    let mut log = Log::open(&p, G, uid()).unwrap();
    log.append(TS, "plan_received", json!({"plan": "p1"}))
        .unwrap();
    log.append(TS, "step_done", json!({"step": 0, "ok": true}))
        .unwrap();
    log.append(TS, "plan_done", json!({"plan": "p1", "steps": [1, 2]}))
        .unwrap();
    drop(log);
    let b = fs::read(&p).unwrap();
    fs::remove_dir_all(&d).unwrap();
    b
}

fn split(b: &[u8]) -> Vec<Vec<u8>> {
    b.split(|&c| c == b'\n')
        .filter(|l| !l.is_empty())
        .map(<[u8]>::to_vec)
        .collect()
}

fn join(lines: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for l in lines {
        out.extend_from_slice(l);
        out.push(b'\n');
    }
    out
}

/// Parse a line, change it with `f`, write it back canonically.
fn edit(line: &[u8], f: impl FnOnce(&mut serde_json::Map<String, Value>)) -> Vec<u8> {
    let mut v: Value = serde_json::from_slice(line).unwrap();
    f(v.as_object_mut().unwrap());
    serde_json::to_vec(&v).unwrap()
}

/// Recompute a line's hash after editing it, as a forger would.
fn rehash(line: &[u8]) -> Vec<u8> {
    let mut v: Value = serde_json::from_slice(line).unwrap();
    let m = v.as_object_mut().unwrap();
    m.remove("hash");
    let h = pezate_plan_model::hash_bytes(&serde_json::to_vec(&v).unwrap());
    v.as_object_mut()
        .unwrap()
        .insert("hash".into(), Value::String(h));
    serde_json::to_vec(&v).unwrap()
}

fn err(b: &[u8], g: Option<&str>) -> (&'static str, Option<usize>) {
    let e = verify(b, g).unwrap_err();
    (e.code, e.line)
}

#[test]
fn valid_log_verifies() {
    let b = three_lines();
    let s = verify(&b, Some(G)).unwrap();
    assert_eq!(s.lines, 3);
    assert_eq!(s.last_seq, Some(2));
    assert_eq!(s.first_prev.as_deref(), Some(G));
    let lines = split(&b);
    let last: Value = serde_json::from_slice(&lines[2]).unwrap();
    assert_eq!(s.last_hash.as_deref(), last["hash"].as_str());
    // Without a genesis value the same log verifies too.
    assert_eq!(verify(&b, None).unwrap(), s);
}

#[test]
fn line_shape_is_canonical_and_chained() {
    let lines = split(&three_lines());
    let l0 = std::str::from_utf8(&lines[0]).unwrap();
    assert!(l0.starts_with(r#"{"data":{"plan":"p1"},"event":"plan_received","hash":"sha256:"#));
    assert!(l0.ends_with(&format!(r#","prev":"{G}","seq":0,"ts":"{TS}"}}"#)));
    let v0: Value = serde_json::from_slice(&lines[0]).unwrap();
    let v1: Value = serde_json::from_slice(&lines[1]).unwrap();
    assert_eq!(v1["prev"], v0["hash"]);
    // The hash covers the line without the hash key.
    let mut body = v0.clone();
    body.as_object_mut().unwrap().remove("hash");
    let h = pezate_plan_model::hash_bytes(&pezate_plan_model::canonical_of(&body).unwrap());
    assert_eq!(v0["hash"].as_str(), Some(h.as_str()));
}

#[test]
fn empty_log_verifies() {
    let s = verify(b"", Some(G)).unwrap();
    assert_eq!(s.lines, 0);
    assert_eq!(s.last_seq, None);
    assert_eq!(s.last_hash, None);
    assert_eq!(s.first_prev, None);
    assert_eq!(rotate_genesis(&s).unwrap_err().code, "empty_log");
}

#[test]
fn append_reopen_continue() {
    let d = tmpdir();
    let p = d.join("audit.jsonl");
    let mut log = Log::open(&p, G, uid()).unwrap();
    assert_eq!(log.next_seq(), 0);
    assert_eq!(log.head(), G);
    assert!(log.is_empty());
    let h0 = log.append(TS, "a", json!({})).unwrap();
    let h1 = log.append(TS, "b", json!({"n": 1})).unwrap();
    assert_eq!(log.head(), h1);
    drop(log);

    let mut log = Log::open(&p, G, uid()).unwrap();
    assert_eq!(log.next_seq(), 2);
    assert_eq!(log.head(), h1);
    assert_eq!(log.len(), fs::metadata(&p).unwrap().len());
    let h2 = log.append(TS, "c", json!({"n": 2})).unwrap();
    drop(log);

    let b = fs::read(&p).unwrap();
    let s = verify(&b, Some(G)).unwrap();
    assert_eq!(s.lines, 3);
    assert_eq!(s.last_hash.as_deref(), Some(h2.as_str()));
    let v1: Value = serde_json::from_slice(&split(&b)[1]).unwrap();
    assert_eq!(v1["prev"].as_str(), Some(h0.as_str()));
    fs::remove_dir_all(&d).unwrap();
}

#[test]
fn data_stored_raw() {
    let d = tmpdir();
    let p = d.join("audit.jsonl");
    let mut log = Log::open(&p, G, uid()).unwrap();
    let data = json!({"msg": "line\nbreak \u{1b}[31m \"quoted\" \u{2028} e\u{301}"});
    log.append(TS, "raw", data.clone()).unwrap();
    drop(log);
    let b = fs::read(&p).unwrap();
    assert_eq!(b.iter().filter(|&&c| c == b'\n').count(), 1);
    let v: Value = serde_json::from_slice(&split(&b)[0]).unwrap();
    assert_eq!(v["data"], data);
    verify(&b, Some(G)).unwrap();
    fs::remove_dir_all(&d).unwrap();
}

#[test]
fn detects_edited_data() {
    let mut lines = split(&three_lines());
    lines[1] = edit(&lines[1], |m| {
        m.insert("data".into(), json!({"step": 0, "ok": false}));
    });
    assert_eq!(err(&join(&lines), Some(G)), ("bad_hash", Some(1)));
}

#[test]
fn detects_edited_data_with_forged_hash() {
    let mut lines = split(&three_lines());
    lines[1] = rehash(&edit(&lines[1], |m| {
        m.insert("data".into(), json!({"step": 0, "ok": false}));
    }));
    assert_eq!(err(&join(&lines), Some(G)), ("bad_prev", Some(2)));
}

#[test]
fn detects_deleted_middle_line() {
    let mut lines = split(&three_lines());
    lines.remove(1);
    assert_eq!(err(&join(&lines), Some(G)), ("bad_seq", Some(1)));
}

#[test]
fn detects_deleted_first_line() {
    let mut lines = split(&three_lines());
    lines.remove(0);
    assert_eq!(err(&join(&lines), Some(G)), ("bad_seq", Some(0)));
}

#[test]
fn detects_reordered_lines() {
    let mut lines = split(&three_lines());
    lines.swap(1, 2);
    assert_eq!(err(&join(&lines), Some(G)), ("bad_seq", Some(1)));
}

#[test]
fn detects_changed_seq() {
    let mut lines = split(&three_lines());
    lines[2] = edit(&lines[2], |m| {
        m.insert("seq".into(), json!(7));
    });
    assert_eq!(err(&join(&lines), Some(G)), ("bad_seq", Some(2)));
}

#[test]
fn detects_changed_prev() {
    let mut lines = split(&three_lines());
    lines[1] = edit(&lines[1], |m| {
        m.insert("prev".into(), json!(G2));
    });
    assert_eq!(err(&join(&lines), Some(G)), ("bad_prev", Some(1)));
}

#[test]
fn detects_non_canonical_space() {
    let mut lines = split(&three_lines());
    let mut l = b"{ ".to_vec();
    l.extend_from_slice(&lines[1][1..]);
    lines[1] = l;
    // Same content: it still parses to the same value.
    let a: Value = serde_json::from_slice(&lines[1]).unwrap();
    let b: Value = serde_json::from_slice(&split(&three_lines())[1]).unwrap();
    assert_eq!(a, b);
    assert_eq!(err(&join(&lines), Some(G)), ("not_canonical", Some(1)));
}

#[test]
fn detects_non_canonical_key_order() {
    let mut lines = split(&three_lines());
    let v: Value = serde_json::from_slice(&lines[1]).unwrap();
    let reordered = format!(
        r#"{{"seq":{},"ts":{},"prev":{},"event":{},"data":{},"hash":{}}}"#,
        v["seq"], v["ts"], v["prev"], v["event"], v["data"], v["hash"]
    );
    let again: Value = serde_json::from_str(&reordered).unwrap();
    assert_eq!(again, v);
    lines[1] = reordered.into_bytes();
    assert_eq!(err(&join(&lines), Some(G)), ("not_canonical", Some(1)));
}

#[test]
fn detects_non_canonical_escape() {
    let mut lines = split(&three_lines());
    let s = String::from_utf8(lines[0].clone()).unwrap();
    lines[0] = s.replacen("\"p1\"", "\"\\u00701\"", 1).into_bytes();
    assert_eq!(err(&join(&lines), Some(G)), ("not_canonical", Some(0)));
}

#[test]
fn detects_truncated_last_line() {
    let b = three_lines();
    // Missing only the final newline.
    assert_eq!(
        err(&b[..b.len() - 1], Some(G)),
        ("truncated_last_line", Some(2))
    );
    // Cut in the middle of the last line.
    assert_eq!(
        err(&b[..b.len() - 10], Some(G)),
        ("truncated_last_line", Some(2))
    );
}

#[test]
fn detects_wrong_genesis() {
    let b = three_lines();
    assert_eq!(err(&b, Some(G2)), ("genesis_mismatch", Some(0)));
    assert_eq!(err(&b, Some("sha256:abc")), ("bad_genesis", None));
}

#[test]
fn detects_empty_line_and_long_line() {
    let lines = split(&three_lines());
    let mut b = join(&lines[..1]);
    b.push(b'\n');
    b.extend_from_slice(&join(&lines[1..]));
    assert_eq!(err(&b, Some(G)), ("empty_line", Some(1)));

    let mut b = join(&lines[..1]);
    b.extend(std::iter::repeat_n(b' ', MAX_LINE + 1));
    b.push(b'\n');
    assert_eq!(err(&b, Some(G)), ("line_too_long", Some(1)));
}

#[test]
fn detects_bad_json_unknown_and_duplicate_keys() {
    let lines = split(&three_lines());
    let mut extra = lines.clone();
    extra[0] = edit(&extra[0], |m| {
        m.insert("x".into(), json!(1));
    });
    assert_eq!(err(&join(&extra), Some(G)), ("bad_json", Some(0)));

    let mut dup = lines.clone();
    let s = String::from_utf8(dup[0].clone()).unwrap();
    dup[0] = s
        .replacen("{\"data\":", "{\"data\":{},\"data\":", 1)
        .into_bytes();
    assert_eq!(err(&join(&dup), Some(G)), ("bad_json", Some(0)));

    let mut junk = lines;
    junk[1] = b"not json".to_vec();
    assert_eq!(err(&join(&junk), Some(G)), ("bad_json", Some(1)));
    assert_eq!(err(b"\xff\xfe\n", None), ("bad_json", Some(0)));
}

#[test]
fn verify_checks_fields_even_with_valid_hash() {
    let lines = split(&three_lines());
    let cases: [(&str, Value, &str); 5] = [
        ("ts", json!("2026-02-30T00:00:00Z"), "bad_ts"),
        ("event", json!("Bad-Event"), "bad_event"),
        ("data", json!([1, 2]), "data_not_object"),
        ("data", json!({"f": 1.5}), "data_float"),
        ("data", json!({"s": "x".repeat(MAX_DATA)}), "data_too_large"),
    ];
    for (key, value, code) in cases {
        let mut l = lines[..1].to_vec();
        l[0] = rehash(&edit(&l[0], |m| {
            m.insert(key.into(), value);
        }));
        assert_eq!(err(&join(&l), Some(G)), (code, Some(0)), "{key}");
    }
    let mut l = lines[..1].to_vec();
    l[0] = rehash(&edit(&l[0], |m| {
        m.insert("prev".into(), json!("sha256:XYZ"));
    }));
    assert_eq!(err(&join(&l), None), ("bad_prev", Some(0)));
}

#[test]
fn symlink_refused() {
    let d = tmpdir();
    let target = d.join("target.jsonl");
    fs::write(&target, b"").unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
    let link = d.join("audit.jsonl");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    assert_eq!(Log::open(&link, G, uid()).unwrap_err().code, "symlink");

    let dangling = d.join("dangling.jsonl");
    std::os::unix::fs::symlink(d.join("missing"), &dangling).unwrap();
    assert_eq!(Log::open(&dangling, G, uid()).unwrap_err().code, "symlink");
    assert!(!d.join("missing").exists());

    assert_eq!(
        Log::open(&d, G, uid()).unwrap_err().code,
        "not_regular_file"
    );
    fs::remove_dir_all(&d).unwrap();
}

#[test]
fn file_mode_0600_and_loose_mode_refused() {
    let d = tmpdir();
    let p = d.join("audit.jsonl");
    let mut log = Log::open(&p, G, uid()).unwrap();
    log.append(TS, "a", json!({})).unwrap();
    drop(log);
    assert_eq!(
        fs::metadata(&p).unwrap().permissions().mode() & 0o7777,
        0o600
    );

    fs::set_permissions(&p, fs::Permissions::from_mode(0o622)).unwrap();
    assert_eq!(Log::open(&p, G, uid()).unwrap_err().code, "bad_mode");
    fs::remove_dir_all(&d).unwrap();
}

#[test]
fn oversized_and_bad_data_refused() {
    let d = tmpdir();
    let p = d.join("audit.jsonl");
    let mut log = Log::open(&p, G, uid()).unwrap();
    // `{"s":"..."}` is 8 bytes plus the string.
    let fits = json!({"s": "x".repeat(MAX_DATA - 8)});
    log.append(TS, "big", fits).unwrap();
    let over = json!({"s": "x".repeat(MAX_DATA - 7)});
    assert_eq!(
        log.append(TS, "big", over).unwrap_err().code,
        "data_too_large"
    );

    assert_eq!(
        log.append(TS, "a", json!([])).unwrap_err().code,
        "data_not_object"
    );
    assert_eq!(
        log.append(TS, "a", json!(null)).unwrap_err().code,
        "data_not_object"
    );
    assert_eq!(
        log.append(TS, "a", json!({"f": 0.5})).unwrap_err().code,
        "data_float"
    );

    let mut deep = json!({});
    for _ in 0..MAX_DATA_DEPTH {
        deep = json!({ "a": deep });
    }
    assert_eq!(log.append(TS, "a", deep).unwrap_err().code, "data_too_deep");
    let mut ok = json!({});
    for _ in 1..MAX_DATA_DEPTH {
        ok = json!([ok]);
    }
    log.append(TS, "a", json!({ "a": ok })).unwrap_err();
    let mut ok = json!({});
    for _ in 2..MAX_DATA_DEPTH {
        ok = json!([ok]);
    }
    log.append(TS, "a", json!({ "a": ok })).unwrap();

    for ts in [
        "2026-11-22 10:00:00Z",
        "2026-11-22T10:00:00",
        "2026-13-01T00:00:00Z",
        "2026-11-22T24:00:00Z",
        "2026-11-22T10:00:60Z",
        "2025-02-29T00:00:00Z",
        "2026-11-22T10:00:00.5Z",
    ] {
        assert_eq!(
            log.append(ts, "a", json!({})).unwrap_err().code,
            "bad_ts",
            "{ts}"
        );
    }
    log.append("2024-02-29T23:59:59Z", "a", json!({})).unwrap();
    for ev in [
        "",
        "A",
        "1a",
        "_a",
        "a-b",
        "a b",
        "\u{e9}",
        &"a".repeat(MAX_EVENT + 1),
    ] {
        assert_eq!(
            log.append(TS, ev, json!({})).unwrap_err().code,
            "bad_event",
            "{ev}"
        );
    }
    log.append(TS, &"a".repeat(MAX_EVENT), json!({})).unwrap();
    drop(log);
    // Refused appends left nothing behind.
    let s = verify(&fs::read(&p).unwrap(), Some(G)).unwrap();
    assert_eq!(s.lines, 4);
    fs::remove_dir_all(&d).unwrap();
}

#[test]
fn open_refuses_tampered_and_truncated() {
    let d = tmpdir();
    let p = d.join("audit.jsonl");
    let mut lines = split(&three_lines());
    lines[1] = edit(&lines[1], |m| {
        m.insert("event".into(), json!("other"));
    });
    fs::write(&p, join(&lines)).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    let e = Log::open(&p, G, uid()).unwrap_err();
    assert_eq!((e.code, e.line), ("bad_hash", Some(1)));

    let b = three_lines();
    fs::write(&p, &b[..b.len() - 1]).unwrap();
    let e = Log::open(&p, G, uid()).unwrap_err();
    assert_eq!((e.code, e.line), ("truncated_last_line", Some(2)));

    fs::write(&p, &b).unwrap();
    assert_eq!(
        Log::open(&p, G2, uid()).unwrap_err().code,
        "genesis_mismatch"
    );
    assert_eq!(
        Log::open(&p, "nope", uid()).unwrap_err().code,
        "bad_genesis"
    );
    let log = Log::open(&p, G, uid()).unwrap();
    assert_eq!(log.next_seq(), 3);
    fs::remove_dir_all(&d).unwrap();
}

#[test]
fn append_refuses_after_external_write() {
    let d = tmpdir();
    let p = d.join("audit.jsonl");
    let mut log = Log::open(&p, G, uid()).unwrap();
    log.append(TS, "a", json!({})).unwrap();
    let mut other = fs::OpenOptions::new().append(true).open(&p).unwrap();
    std::io::Write::write_all(&mut other, b"x").unwrap();
    assert_eq!(
        log.append(TS, "b", json!({})).unwrap_err().code,
        "file_changed"
    );
    assert_eq!(log.append(TS, "b", json!({})).unwrap_err().code, "poisoned");
    fs::remove_dir_all(&d).unwrap();
}

#[test]
fn rotation_chains_two_files() {
    let d = tmpdir();
    let p1 = d.join("audit.1.jsonl");
    let p2 = d.join("audit.2.jsonl");
    let mut log = Log::open(&p1, G, uid()).unwrap();
    log.append(TS, "a", json!({"i": 0})).unwrap();
    let last = log.append(TS, "b", json!({"i": 1})).unwrap();
    drop(log);

    let s1 = verify(&fs::read(&p1).unwrap(), Some(G)).unwrap();
    let g2 = rotate_genesis(&s1).unwrap();
    assert_eq!(g2, last);

    let mut log = Log::open(&p2, &g2, uid()).unwrap();
    assert_eq!(log.next_seq(), 0);
    log.append(TS, "c", json!({"i": 2})).unwrap();
    drop(log);

    let b2 = fs::read(&p2).unwrap();
    let s2 = verify(&b2, Some(&g2)).unwrap();
    assert_eq!(s2.first_prev.as_deref(), s1.last_hash.as_deref());
    assert_eq!(s2.last_seq, Some(0));
    // The second file does not continue some other chain.
    assert_eq!(err(&b2, Some(G)), ("genesis_mismatch", Some(0)));
    fs::remove_dir_all(&d).unwrap();
}

#[test]
fn display_shows_only_code_and_line() {
    assert_eq!(Error::at("bad_hash", 3).to_string(), "bad_hash (line 3)");
    assert_eq!(Error::new("symlink").to_string(), "symlink");
}

#[test]
fn owner_checked() {
    let d = tmpdir();
    let p = d.join("audit.jsonl");
    let other = uid().wrapping_add(1);
    // A new file belongs to this process, not to `other`.
    assert_eq!(Log::open(&p, G, other).unwrap_err().code, "bad_owner");
    // The same file, now existing, is refused for `other` and accepted for us.
    assert_eq!(Log::open(&p, G, other).unwrap_err().code, "bad_owner");
    let mut log = Log::open(&p, G, uid()).unwrap();
    log.append(TS, "a", json!({})).unwrap();
    drop(log);
    assert_eq!(Log::open(&p, G, other).unwrap_err().code, "bad_owner");
    fs::remove_dir_all(&d).unwrap();
}

#[test]
fn oversized_file_refused_on_open() {
    let d = tmpdir();
    let p = d.join("audit.jsonl");
    let f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&p)
        .unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    // Sparse: no 64 MiB actually written.
    f.set_len(MAX_FILE + 1).unwrap();
    drop(f);
    assert_eq!(Log::open(&p, G, uid()).unwrap_err().code, "file_too_large");
    fs::remove_dir_all(&d).unwrap();
}

#[test]
fn append_refuses_past_size_limit() {
    let d = tmpdir();
    let p = d.join("audit.jsonl");
    let mut log = Log::open(&p, G, uid()).unwrap();
    log.append(TS, "a", json!({})).unwrap();
    let one = log.len();
    log.max_file = one * 2;
    // Same length as the first line, so it fits exactly.
    log.append(TS, "b", json!({})).unwrap();
    assert_eq!(log.len(), one * 2);
    assert_eq!(
        log.append(TS, "c", json!({})).unwrap_err().code,
        "rotate_needed"
    );
    // Not poisoned and nothing written: rotating continues the chain.
    assert_eq!(fs::metadata(&p).unwrap().len(), one * 2);
    let head = log.head().to_string();
    let mut next = log.rotate(&d.join("audit.2.jsonl")).unwrap();
    assert_eq!(next.head(), head);
    next.append(TS, "c", json!({})).unwrap();
    fs::remove_dir_all(&d).unwrap();
}

#[test]
fn rotate_chains_and_detects_wrong_genesis() {
    let d = tmpdir();
    let p1 = d.join("audit.1.jsonl");
    let p2 = d.join("audit.2.jsonl");
    let mut log = Log::open(&p1, G, uid()).unwrap();
    log.append(TS, "a", json!({"i": 0})).unwrap();
    let last = log.append(TS, "b", json!({"i": 1})).unwrap();
    let mut new = log.rotate(&p2).unwrap();
    assert_eq!(new.head(), last);
    assert_eq!(new.next_seq(), 0);
    new.append(TS, "c", json!({"i": 2})).unwrap();
    drop(new);

    // The old file is left in place and the two verify as one chain.
    let s1 = verify(&fs::read(&p1).unwrap(), Some(G)).unwrap();
    assert_eq!(s1.lines, 2);
    let b2 = fs::read(&p2).unwrap();
    let s2 = verify(&b2, Some(&rotate_genesis(&s1).unwrap())).unwrap();
    assert_eq!(s2.first_prev.as_deref(), Some(last.as_str()));
    assert_eq!(
        fs::metadata(&p2).unwrap().permissions().mode() & 0o7777,
        0o600
    );

    // Resuming an interrupted rotation continues the new file.
    let log = Log::open(&p1, G, uid()).unwrap();
    let new = log.rotate(&p2).unwrap();
    assert_eq!(new.next_seq(), 1);
    drop(new);

    // A next file that does not start at the old head is detected.
    let p3 = d.join("audit.3.jsonl");
    let mut stray = Log::open(&p3, G2, uid()).unwrap();
    stray.append(TS, "x", json!({})).unwrap();
    drop(stray);
    assert_eq!(
        err(&fs::read(&p3).unwrap(), Some(&last)),
        ("genesis_mismatch", Some(0))
    );
    let log = Log::open(&p1, G, uid()).unwrap();
    assert_eq!(log.rotate(&p3).unwrap_err().code, "genesis_mismatch");
    fs::remove_dir_all(&d).unwrap();
}

#[test]
fn rotate_refuses_empty_same_and_poisoned() {
    let d = tmpdir();
    let p = d.join("audit.jsonl");
    let log = Log::open(&p, G, uid()).unwrap();
    assert_eq!(
        log.rotate(&d.join("n.jsonl")).unwrap_err().code,
        "empty_log"
    );
    assert!(!d.join("n.jsonl").exists());

    let mut log = Log::open(&p, G, uid()).unwrap();
    log.append(TS, "a", json!({})).unwrap();
    assert_eq!(log.rotate(&p).unwrap_err().code, "same_file");
    let hard = d.join("hard.jsonl");
    fs::hard_link(&p, &hard).unwrap();
    let log = Log::open(&p, G, uid()).unwrap();
    assert_eq!(log.rotate(&hard).unwrap_err().code, "same_file");

    let mut log = Log::open(&p, G, uid()).unwrap();
    let mut other = fs::OpenOptions::new().append(true).open(&p).unwrap();
    std::io::Write::write_all(&mut other, b"x").unwrap();
    log.append(TS, "b", json!({})).unwrap_err();
    assert_eq!(log.rotate(&d.join("m.jsonl")).unwrap_err().code, "poisoned");
    fs::remove_dir_all(&d).unwrap();
}

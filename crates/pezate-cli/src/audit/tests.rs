// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;

use pezate_auditlog::Log;

const GENESIS: &str = "sha256:abababababababababababababababababababababababababababababababab";
const OTHER: &str = "sha256:cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
const HOST: &str = "0123456789abcdef0123456789abcdef";

fn me() -> u32 {
    std::fs::metadata("/proc/self").unwrap().uid()
}

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A log directory as the package makes it: 2750, setgid.
fn dir(tag: &str) -> Dir {
    let d = std::env::temp_dir().join(format!("pezate-cli-audit-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o2750)).unwrap();
    Dir(d)
}

fn owners(d: &Dir) -> Result<Owners, &'static str> {
    Ok(Owners {
        uid: me(),
        gid: std::fs::metadata(&d.0).unwrap().gid(),
    })
}

fn ts(n: u64) -> String {
    format!("2026-11-24T09:00:{:02}Z", n % 60)
}

/// Write `n` lines to a new `name` with `genesis`; give back the log.
fn write_log(d: &Dir, name: &str, genesis: &str, n: u64) -> Log {
    let p = d.0.join(name);
    let mut log = Log::open(&p, genesis, me()).unwrap();
    for i in 0..n {
        log.append(&ts(i), "state_changed", json!({"i": i}))
            .unwrap();
    }
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640)).unwrap();
    log
}

/// `audit.jsonl` with 3 lines, rotated to `audit.1.jsonl` with 2.
fn two_files(d: &Dir) -> (String, String) {
    let log = write_log(d, "audit.jsonl", GENESIS, 3);
    let first_head = log.head().to_string();
    let mut log = log.rotate(&d.0.join("audit.1.jsonl")).unwrap();
    for i in 0..2 {
        log.append(&ts(i), "plan_accepted", json!({"i": i}))
            .unwrap();
    }
    std::fs::set_permissions(
        d.0.join("audit.1.jsonl"),
        std::fs::Permissions::from_mode(0o640),
    )
    .unwrap();
    (first_head, log.head().to_string())
}

fn head(file: &str, seq: Option<u64>, hash: &str, genesis: Option<&str>) -> ExecutorFacts {
    ExecutorFacts {
        host_id: Some(HOST.into()),
        dropped: 0,
        state: StateView::Head {
            file: file.into(),
            seq,
            hash: hash.into(),
            genesis: genesis.map(str::to_string),
        },
        peer_uid: Some(me()),
    }
}

fn run(d: &Dir, facts: ExecutorFacts, anchor: Option<&Anchor>) -> Report {
    report(&d.0, owners(d), facts, anchor, Some(1_795_510_800))
}

fn line_of(d: &Dir, name: &str, seq: usize) -> String {
    let text = std::fs::read_to_string(d.0.join(name)).unwrap();
    text.lines().nth(seq).unwrap().to_string()
}

fn hash_of(d: &Dir, name: &str, seq: usize) -> String {
    let v: Value = serde_json::from_str(&line_of(d, name, seq)).unwrap();
    v["hash"].as_str().unwrap().to_string()
}

/// No word of the output may read as more than consistency.
fn assert_wording(r: &Report) {
    let text = format!("{}\n{}", human(r), json(r)).to_lowercase();
    for w in [
        "tamper",
        "untampered",
        "guarantee",
        "verified as unmodified",
        "proof",
        "intact",
        "authentic",
        "unmodified",
        "secure",
    ] {
        assert!(!text.contains(w), "{w}: {text}");
    }
}

#[test]
fn good_chain_is_ok() {
    let d = dir("good");
    let (_, last) = two_files(&d);
    let r = run(
        &d,
        head("audit.1.jsonl", Some(1), &last, Some(GENESIS)),
        None,
    );
    assert_eq!(r.chain.problems, vec![]);
    assert_eq!(r.consistency(), Consistency::Ok);
    assert_eq!(r.exit_code(), 0);
    assert_eq!(r.chain.state_match, "match");
    assert_eq!(r.chain.anchored(), "none");
    let v = json(&r);
    assert_eq!(v["schema"], SCHEMA);
    assert_eq!(v["notice"], NOTICE);
    assert_eq!(v["host"]["host_id"], HOST);
    assert_eq!(v["verification"]["consistency"], "ok");
    assert_eq!(v["verification"]["anchored"], "none");
    let c = &v["verification"]["chains"][0];
    assert_eq!(c["log"], "executor");
    assert_eq!(c["trust"], "authoritative");
    assert_eq!(c["code"], Value::Null);
    assert_eq!(c["files"][0]["file"], "audit.jsonl");
    assert_eq!(c["files"][0]["lines"], 3);
    assert_eq!(c["files"][0]["genesis"], GENESIS);
    assert_eq!(c["files"][1]["file"], "audit.1.jsonl");
    assert_eq!(c["last_seq"], 1);
    assert_eq!(
        v["next_anchor"],
        json!({"file": "audit.1.jsonl", "seq": 1, "hash": last})
    );
    assert_eq!(v["plans"], Value::Null);
    assert_eq!(v["limits"], json!(LIMITS));
    assert_eq!(v["generated_at"], "2026-11-24T09:00:00Z");
    let h = human(&r);
    let mut lines = h.lines();
    assert_eq!(lines.next(), Some(NOTICE));
    assert_eq!(
        lines.next(),
        Some("Chain is internally consistent. Not anchored outside this host.")
    );
    assert!(h.contains(&format!("Next anchor: audit.1.jsonl:1:{last}\n")));
    assert!(h.contains("pass it with --prev-head next time"));
    assert_wording(&r);
}

#[test]
fn lines_written_after_the_status_answer_are_accepted() {
    let d = dir("ahead");
    two_files(&d);
    let h0 = hash_of(&d, "audit.1.jsonl", 0);
    let r = run(&d, head("audit.1.jsonl", Some(0), &h0, Some(GENESIS)), None);
    assert_eq!(r.consistency(), Consistency::Ok);
    // Even from the file before (a rotation since the answer).
    let h2 = hash_of(&d, "audit.jsonl", 2);
    let r = run(&d, head("audit.jsonl", Some(2), &h2, Some(GENESIS)), None);
    assert_eq!(r.consistency(), Consistency::Ok);
    assert_eq!(r.chain.next_anchor().unwrap().0, "audit.1.jsonl");
}

#[test]
fn a_changed_line_breaks_the_chain() {
    let d = dir("edited");
    write_log(&d, "audit.jsonl", GENESIS, 3);
    let p = d.0.join("audit.jsonl");
    let text = std::fs::read_to_string(&p).unwrap();
    let edited = text.replacen("{\"i\":1}", "{\"i\":7}", 1);
    assert_ne!(text, edited);
    std::fs::write(&p, edited).unwrap();
    let last = hash_of(&d, "audit.jsonl", 2);
    let r = run(&d, head("audit.jsonl", Some(2), &last, Some(GENESIS)), None);
    assert_eq!(r.consistency(), Consistency::Broken);
    assert_eq!(r.exit_code(), 2);
    let p = r.chain.main_problem().unwrap();
    assert_eq!(
        (p.code, p.file.as_deref(), p.line),
        ("bad_hash", Some("audit.jsonl"), Some(1))
    );
    let h = human(&r);
    assert_eq!(
        h.lines().nth(1),
        Some("Audit log chain broken: executor audit.jsonl line 1 (bad_hash). This output cannot be used as audit evidence.")
    );
    assert!(!h.contains("Next anchor"));
    assert!(!h.contains("internally consistent"));
    let v = json(&r);
    assert_eq!(v["verification"]["consistency"], "broken");
    assert_eq!(v["next_anchor"], Value::Null);
    assert_eq!(
        v["verification"]["chains"][0]["break"],
        json!({"file": "audit.jsonl", "line": 1})
    );
    assert_wording(&r);
}

#[test]
fn a_removed_line_or_another_genesis_breaks_the_chain() {
    let d = dir("removed");
    write_log(&d, "audit.jsonl", GENESIS, 3);
    let p = d.0.join("audit.jsonl");
    let text = std::fs::read_to_string(&p).unwrap();
    let kept: Vec<&str> = text
        .lines()
        .enumerate()
        .filter(|(i, _)| *i != 1)
        .map(|(_, l)| l)
        .collect();
    std::fs::write(&p, format!("{}\n", kept.join("\n"))).unwrap();
    let r = run(
        &d,
        head("audit.jsonl", Some(1), GENESIS, Some(GENESIS)),
        None,
    );
    assert_eq!(r.chain.main_problem().unwrap().code, "bad_seq");
    // The executor reports another genesis than the first line's.
    let d = dir("genesis");
    write_log(&d, "audit.jsonl", GENESIS, 2);
    let last = hash_of(&d, "audit.jsonl", 1);
    let r = run(&d, head("audit.jsonl", Some(1), &last, Some(OTHER)), None);
    assert_eq!(r.chain.main_problem().unwrap().code, "genesis_mismatch");
    assert_eq!(r.exit_code(), 2);
}

#[test]
fn a_log_shorter_than_the_executor_head_is_broken() {
    let d = dir("cut");
    write_log(&d, "audit.jsonl", GENESIS, 3);
    // The executor holds seq 5; the file ends at 2.
    let r = run(&d, head("audit.jsonl", Some(5), OTHER, Some(GENESIS)), None);
    assert_eq!(r.chain.state_match, "mismatch");
    let p = r.chain.main_problem().unwrap();
    assert_eq!((p.code, p.line), ("executor_head_mismatch", Some(5)));
    assert_eq!(r.exit_code(), 2);
    // The executor's current file is not there at all.
    let r = run(
        &d,
        head("audit.1.jsonl", Some(0), OTHER, Some(GENESIS)),
        None,
    );
    assert_eq!(
        r.chain.main_problem().unwrap().code,
        "executor_head_mismatch"
    );
    // Same seq, another hash.
    let r = run(&d, head("audit.jsonl", Some(2), OTHER, Some(GENESIS)), None);
    assert_eq!(
        r.chain.main_problem().unwrap().code,
        "executor_head_mismatch"
    );
}

#[test]
fn a_truncated_last_line_is_broken() {
    let d = dir("partial");
    write_log(&d, "audit.jsonl", GENESIS, 2);
    let p = d.0.join("audit.jsonl");
    let mut b = std::fs::read(&p).unwrap();
    b.truncate(b.len() - 5);
    std::fs::write(&p, b).unwrap();
    let r = run(&d, ExecutorFacts::unavailable(), None);
    let p = r.chain.main_problem().unwrap();
    assert_eq!((p.code, p.line), ("truncated_last_line", Some(1)));
    // Broken wins over the incomplete parts (no executor answer).
    assert_eq!(r.exit_code(), 2);
}

#[test]
fn a_missing_head_is_incomplete() {
    let d = dir("nohead");
    let (_, last) = two_files(&d);
    // The executor does not answer.
    let r = run(&d, ExecutorFacts::unavailable(), None);
    assert_eq!(r.consistency(), Consistency::Incomplete);
    assert_eq!(r.exit_code(), 3);
    assert_eq!(r.chain.state_match, "unavailable");
    assert_eq!(
        r.chain.main_problem().unwrap().code,
        "executor_head_unavailable"
    );
    // What was read still holds, and gives the next anchor.
    assert_eq!(r.chain.next_anchor().unwrap().2, last);
    let h = human(&r);
    assert!(
        h.contains("Chain check is incomplete; what was read is internally consistent. Not anchored outside this host.\n"),
        "{h}"
    );
    assert!(h.contains("The executor did not answer"));
    assert_eq!(json(&r)["host"]["host_id"], Value::Null);
    assert_wording(&r);
    // An executor that does not report the first genesis (as today).
    let r = run(&d, head("audit.1.jsonl", Some(1), &last, None), None);
    assert_eq!(r.chain.state_match, "match");
    assert_eq!(
        r.chain.main_problem().unwrap().code,
        "executor_genesis_unavailable"
    );
    assert_eq!(r.exit_code(), 3);
}

#[test]
fn a_log_cut_at_the_front_is_incomplete() {
    let d = dir("front");
    let (_, last) = two_files(&d);
    std::fs::remove_file(d.0.join("audit.jsonl")).unwrap();
    let r = run(
        &d,
        head("audit.1.jsonl", Some(1), &last, Some(GENESIS)),
        None,
    );
    let p = r.chain.main_problem().unwrap();
    assert_eq!(
        (p.code, p.file.as_deref()),
        ("front_missing", Some("audit.1.jsonl"))
    );
    assert_eq!(r.exit_code(), 3);
    assert!(human(&r).contains("nothing before audit.1.jsonl could be checked"));
    // An anchor in the removed file is not found: broken wins.
    let a = Anchor {
        file: "audit.jsonl".into(),
        seq: 0,
        hash: GENESIS.into(),
    };
    let r = run(
        &d,
        head("audit.1.jsonl", Some(1), &last, Some(GENESIS)),
        Some(&a),
    );
    assert_eq!(r.chain.main_problem().unwrap().code, "anchor_file_missing");
    assert_eq!(r.exit_code(), 2);
}

#[test]
fn no_log_and_a_rotation_gap() {
    let d = dir("empty");
    let r = run(&d, ExecutorFacts::unavailable(), None);
    assert!(r.chain.problems.iter().any(|p| p.code == "log_missing"));
    assert_eq!(r.exit_code(), 3);
    let r = run(&d, head("audit.jsonl", Some(0), OTHER, Some(GENESIS)), None);
    assert_eq!(
        r.chain.main_problem().unwrap().code,
        "executor_head_mismatch"
    );
    let d = dir("gap");
    let log = write_log(&d, "audit.jsonl", GENESIS, 1);
    let h = log.head().to_string();
    write_log(&d, "audit.2.jsonl", &h, 1);
    let r = run(&d, ExecutorFacts::unavailable(), None);
    let p = r.chain.main_problem().unwrap();
    assert_eq!(
        (p.code, p.file.as_deref()),
        ("rotation_gap", Some("audit.2.jsonl"))
    );
    assert_eq!(r.exit_code(), 2);
}

#[test]
fn prev_head_matches() {
    let d = dir("anchor");
    let (_, last) = two_files(&d);
    let h1 = hash_of(&d, "audit.jsonl", 1);
    let a = Anchor::parse(&format!("audit.jsonl:1:{h1}")).unwrap();
    let r = run(
        &d,
        head("audit.1.jsonl", Some(1), &last, Some(GENESIS)),
        Some(&a),
    );
    assert_eq!(r.consistency(), Consistency::Ok);
    assert_eq!(r.chain.anchored(), "prev_head");
    let v = json(&r);
    assert_eq!(v["verification"]["anchored"], "prev_head");
    assert_eq!(
        v["verification"]["chains"][0]["anchor"],
        json!({"kind": "prev_head", "file": "audit.jsonl", "seq": 1, "hash": h1, "result": "match"})
    );
    assert_eq!(
        human(&r).lines().nth(1),
        Some("Chain is internally consistent. Matches the anchor at audit.jsonl line 1; entries after that line are not anchored.")
    );
    assert_wording(&r);
    // With an incomplete check the anchor still counts.
    let r = run(&d, ExecutorFacts::unavailable(), Some(&a));
    assert_eq!(r.chain.anchored(), "prev_head");
    assert_eq!(r.exit_code(), 3);
}

#[test]
fn prev_head_mismatches() {
    let d = dir("anchorbad");
    let (_, last) = two_files(&d);
    let a = Anchor::parse(&format!("audit.jsonl:1:{OTHER}")).unwrap();
    let r = run(
        &d,
        head("audit.1.jsonl", Some(1), &last, Some(GENESIS)),
        Some(&a),
    );
    assert_eq!(r.consistency(), Consistency::Broken);
    assert_eq!(r.exit_code(), 2);
    assert_eq!(r.chain.anchored(), "none");
    let p = r.chain.main_problem().unwrap();
    assert_eq!(
        (p.code, p.file.as_deref(), p.line),
        ("anchor_mismatch", Some("audit.jsonl"), Some(1))
    );
    let v = json(&r);
    assert_eq!(
        v["verification"]["chains"][0]["anchor"]["result"],
        "mismatch"
    );
    assert_eq!(v["next_anchor"], Value::Null);
    assert!(human(&r)
        .contains("Audit log chain broken: executor audit.jsonl line 1 (anchor_mismatch)."));
    // A line past the end, and a file that is not there.
    for (s, code) in [
        (format!("audit.jsonl:3:{last}"), "anchor_not_found"),
        (format!("audit.7.jsonl:0:{last}"), "anchor_file_missing"),
    ] {
        let a = Anchor::parse(&s).unwrap();
        let r = run(
            &d,
            head("audit.1.jsonl", Some(1), &last, Some(GENESIS)),
            Some(&a),
        );
        assert_eq!(r.chain.main_problem().unwrap().code, code, "{s}");
        assert_eq!(r.exit_code(), 2);
    }
}

#[test]
fn anchor_and_arguments_parse() {
    let h = GENESIS;
    assert_eq!(
        Anchor::parse(&format!("audit.12.jsonl:840:{h}")),
        Some(Anchor {
            file: "audit.12.jsonl".into(),
            seq: 840,
            hash: h.into()
        })
    );
    for bad in [
        format!("audit.jsonl:1:{}", &h[..70]),
        format!("audit.jsonl::{h}"),
        format!("audit.jsonl:01:{h}"),
        format!("audit.jsonl:-1:{h}"),
        format!("../audit.jsonl:1:{h}"),
        format!("audit.01.jsonl:1:{h}"),
        format!("audit.1234567.jsonl:1:{h}"),
        format!("facts.jsonl:1:{h}"),
        "audit.jsonl:1".to_string(),
    ] {
        assert_eq!(Anchor::parse(&bad), None, "{bad}");
    }
    let p = |v: &[&str]| parse_args(v.iter().map(|s| s.to_string()));
    let a = p(&["--json", "--prev-head", &format!("audit.jsonl:0:{h}")]).unwrap();
    assert!(a.json);
    assert_eq!(a.prev_head.unwrap().seq, 0);
    assert_eq!(p(&[]).unwrap(), Args::default());
    assert!(p(&["--json", "--json"]).is_err());
    assert!(p(&["--prev-head"]).is_err());
    assert!(p(&["--prev-head", "x"]).is_err());
    assert!(p(&["--since", "x"]).is_err());
    assert!(p(&["pp-1"]).is_err());
    assert_eq!(log_generation("audit.999999.jsonl"), Some(999_999));
    assert_eq!(log_generation("audit.0.jsonl"), None);
    assert_eq!(log_name(3), "audit.3.jsonl");
    // The shared rule of pezate-auditlog.
    assert_eq!(log_generation("audit.jsonl"), Some(0));
    assert_eq!(log_generation("audit.1000000.jsonl"), None);
    assert_eq!(log_generation("audit.+1.jsonl"), None);
    assert_eq!(log_name(0), "audit.jsonl");
    assert_eq!(log_name(999_999), "audit.999999.jsonl");
    assert_eq!(log_name(1_000_000), "");
    assert!(Anchor::parse(&format!("audit.1000000.jsonl:0:{GENESIS}")).is_none());
}

/// After rotations, the executor reports the genesis of the
/// first file in `status` (`log.genesis`), not the current file's, and
/// the chain is consistent; the current file's genesis, which is what an
/// executor would give if it reported its binding, is `genesis_mismatch`.
#[test]
fn status_genesis_of_the_first_file_holds_after_rotations() {
    let d = dir("rotated-status");
    let (first_head, _) = two_files(&d);
    let log = Log::open(&d.0.join("audit.1.jsonl"), &first_head, me()).unwrap();
    let second_head = log.head().to_string();
    let mut log = log.rotate(&d.0.join("audit.2.jsonl")).unwrap();
    log.append(&ts(0), "plan_accepted", json!({"i": 0}))
        .unwrap();
    std::fs::set_permissions(
        d.0.join("audit.2.jsonl"),
        std::fs::Permissions::from_mode(0o640),
    )
    .unwrap();
    let answer = |genesis: Option<&str>| {
        let s = pezate_ipc::ExecStatus {
            held_for_review: None,
            auto_approval: None,
            audit_log_space: None,
            restore_backend: None,
            version: "0".into(),
            host_id: HOST.into(),
            paused: false,
            running: None,
            log: pezate_ipc::LogPosition {
                file: "audit.2.jsonl".into(),
                seq: Some(0),
                hash: log.head().to_string(),
                genesis: genesis.map(str::to_string),
            },
            plans: vec![],
            warnings: vec![],
            config_sha256: None,
            config_loaded_at: None,
            protection_level: None,
            planner_chain_restarted_at: None,
            audit_overdue: None,
            snapshot_check: None,
            btrfs_check: None,
            boot_check: None,
            pause_reason: None,
            paused_by_uid: None,
            paused_at: None,
            limits_reopen_at: None,
            hand_offs: Vec::new(),
        };
        ExecutorFacts::from_status(&serde_json::to_value(&s).unwrap()).with_peer(Some(me()))
    };
    let r = run(&d, answer(Some(GENESIS)), None);
    assert_eq!(r.chain.problems, vec![]);
    assert_eq!(r.consistency(), Consistency::Ok);
    assert_eq!(r.chain.state_match, "match");
    // The current file's genesis is not the chain's start.
    let r = run(&d, answer(Some(&second_head)), None);
    assert_eq!(r.chain.main_problem().unwrap().code, "genesis_mismatch");
    assert_eq!(r.exit_code(), 2);
    // An older executor: no genesis, incomplete.
    let r = run(&d, answer(None), None);
    assert_eq!(
        r.chain.main_problem().unwrap().code,
        "executor_genesis_unavailable"
    );
    assert_eq!(r.exit_code(), 3);
}

#[test]
fn status_answer_is_read_tolerantly() {
    let v = json!({"host_id": HOST, "log": {"file": "audit.jsonl", "seq": 3, "hash": GENESIS}, "paused": false});
    let f = ExecutorFacts::from_status(&v);
    assert_eq!(f.host_id.as_deref(), Some(HOST));
    assert_eq!(
        f.state,
        StateView::Head {
            file: "audit.jsonl".into(),
            seq: Some(3),
            hash: GENESIS.into(),
            genesis: None
        }
    );
    let v = json!({"host_id": "x", "log": {"file": "audit.jsonl", "seq": null, "hash": GENESIS, "genesis": GENESIS}});
    let f = ExecutorFacts::from_status(&v);
    assert_eq!((f.host_id, f.dropped), (None, 1));
    assert!(matches!(
        f.state,
        StateView::Head {
            seq: None,
            genesis: Some(_),
            ..
        }
    ));
    for log in [
        json!({"file": "../x", "seq": 1, "hash": GENESIS}),
        json!({"file": "audit.jsonl", "seq": "1", "hash": GENESIS}),
        json!({"file": "audit.jsonl", "seq": 1, "hash": "sha256:00"}),
        json!({"file": "audit.jsonl", "seq": 1, "hash": GENESIS, "genesis": 5}),
        json!(null),
    ] {
        let f = ExecutorFacts::from_status(&json!({"log": log}));
        assert_eq!(f.state, StateView::Invalid, "{log}");
    }
    let d = dir("invalid");
    write_log(&d, "audit.jsonl", GENESIS, 1);
    let f = ExecutorFacts::from_status(&json!({})).with_peer(Some(me()));
    let r = run(&d, f, None);
    assert_eq!(
        r.chain.main_problem().unwrap().code,
        "executor_head_invalid"
    );
    assert_eq!(r.exit_code(), 3);
}

#[test]
fn an_oversized_file_is_not_read() {
    let d = dir("big");
    write_log(&d, "audit.jsonl", GENESIS, 1);
    let f = std::fs::OpenOptions::new()
        .write(true)
        .open(d.0.join("audit.jsonl"))
        .unwrap();
    // Sparse: nothing is written, and nothing is read (fstat refuses it).
    f.set_len(pezate_auditlog::MAX_FILE + 1).unwrap();
    let r = run(&d, ExecutorFacts::unavailable(), None);
    let p = r
        .chain
        .problems
        .iter()
        .find(|p| p.code == "too_large")
        .unwrap();
    assert_eq!(p.file.as_deref(), Some("audit.jsonl"));
    assert_eq!(r.consistency(), Consistency::Incomplete);
    assert_eq!(r.exit_code(), 3);
    assert!(!r.chain.complete);
    assert_eq!(r.chain.next_anchor(), None);
    assert!(human(&r).contains("Executor log file audit.jsonl was not read (too_large)."));
    assert!(human(&r).contains("Chain check is incomplete; no log file could be checked."));
}

/// Run `f` on another thread; fail when it has not answered within ten
/// seconds (an open that blocks shows as a failure, not a hang).
fn within<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(std::time::Duration::from_secs(10))
        .unwrap_or_else(|_| panic!("the check did not return within 10 s"))
}

fn code_of(d: &Dir) -> &'static str {
    let dir = d.0.clone();
    let o = owners(d);
    within(move || {
        let r = check_executor(&dir, o, &StateView::Unavailable, None, None);
        let p = r
            .problems
            .iter()
            .find(|p| p.code != "executor_head_unavailable")
            .unwrap();
        assert_eq!(p.weight, Consistency::Incomplete);
        p.code
    })
}

#[test]
fn a_link_in_place_of_the_log_is_refused() {
    let d = dir("link");
    let real = dir("linktarget");
    write_log(&real, "audit.jsonl", GENESIS, 2);
    std::os::unix::fs::symlink(real.0.join("audit.jsonl"), d.0.join("audit.jsonl")).unwrap();
    assert_eq!(code_of(&d), "link");
    // The directory itself given through a link.
    let l = std::env::temp_dir().join(format!("pezate-cli-audit-dirlink-{}", std::process::id()));
    let _ = std::fs::remove_file(&l);
    std::os::unix::fs::symlink(&real.0, &l).unwrap();
    let r = check_executor(&l, owners(&real), &StateView::Unavailable, None, None);
    let _ = std::fs::remove_file(&l);
    assert!(r.problems.iter().any(|p| p.code == "link"), "{r:?}");
}

#[test]
fn a_fifo_in_place_of_the_log_is_refused_without_blocking() {
    let d = dir("fifo");
    rustix::fs::mknodat(
        rustix::fs::CWD,
        d.0.join("audit.jsonl"),
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o640),
        0,
    )
    .unwrap();
    assert_eq!(code_of(&d), "not_regular_file");
}

#[test]
fn owner_mode_and_group_of_the_directory_and_files() {
    let d = dir("perm");
    write_log(&d, "audit.jsonl", GENESIS, 1);
    // A file the group may write.
    std::fs::set_permissions(
        d.0.join("audit.jsonl"),
        std::fs::Permissions::from_mode(0o660),
    )
    .unwrap();
    assert_eq!(code_of(&d), "writable_by_others");
    std::fs::set_permissions(
        d.0.join("audit.jsonl"),
        std::fs::Permissions::from_mode(0o640),
    )
    .unwrap();
    // Another owner expected.
    let o = owners(&d).map(|o| Owners {
        uid: o.uid + 1,
        ..o
    });
    let r = check_executor(&d.0, o, &StateView::Unavailable, None, None);
    assert!(r.problems.iter().any(|p| p.code == "wrong_owner"));
    // Another group expected, or no setgid bit.
    let o = owners(&d).map(|o| Owners {
        gid: o.gid + 1,
        ..o
    });
    let r = check_executor(&d.0, o, &StateView::Unavailable, None, None);
    assert!(r.problems.iter().any(|p| p.code == "wrong_group"));
    std::fs::set_permissions(&d.0, std::fs::Permissions::from_mode(0o750)).unwrap();
    assert_eq!(code_of(&d), "wrong_group");
    std::fs::set_permissions(&d.0, std::fs::Permissions::from_mode(0o2770)).unwrap();
    assert_eq!(code_of(&d), "writable_by_others");
    // Unknown users: nothing is read.
    let r = check_executor(
        &d.0,
        Err("exec_user_unknown"),
        &StateView::Unavailable,
        None,
        None,
    );
    assert!(r.problems.iter().any(|p| p.code == "exec_user_unknown"));
    let gone = d.0.join("none");
    let r = check_executor(&gone, owners(&d), &StateView::Unavailable, None, None);
    assert!(r.problems.iter().any(|p| p.code == "log_dir_missing"));
}

#[test]
fn other_names_are_counted_not_read() {
    let d = dir("other");
    let (_, last) = two_files(&d);
    std::fs::write(d.0.join("facts.jsonl"), b"not a log\n").unwrap();
    std::fs::write(d.0.join("audit.01.jsonl"), b"x").unwrap();
    let r = run(
        &d,
        head("audit.1.jsonl", Some(1), &last, Some(GENESIS)),
        None,
    );
    assert_eq!(r.consistency(), Consistency::Ok);
    assert_eq!(r.chain.unexpected, 2);
    assert_eq!(
        json(&r)["warnings"],
        json!([{"code": "unexpected_file", "count": 2}])
    );
    assert!(human(&r).contains("2 entries in the log directory are not log files"));
}

#[test]
fn owners_are_read_from_passwd_and_group() {
    let d = dir("users");
    let pw = d.0.join("passwd");
    let gr = d.0.join("group");
    std::fs::write(
        &pw,
        "root:x:0:0::/root:/bin/sh\npezate-exec:x:991:991::/:/usr/sbin/nologin\n",
    )
    .unwrap();
    std::fs::write(&gr, "root:x:0:\npezate-admin:x:995:admin1\n").unwrap();
    assert_eq!(owners_from(&pw, &gr), Ok(Owners { uid: 991, gid: 995 }));
    std::fs::write(&gr, "root:x:0:\n").unwrap();
    assert_eq!(owners_from(&pw, &gr), Err("admin_group_unknown"));
    assert_eq!(owners_from(&gr, &gr), Err("exec_user_unknown"));
}

#[test]
fn a_line_being_written_is_read_once_more() {
    let d = dir("writing");
    write_log(&d, "audit.jsonl", GENESIS, 3);
    let full = std::fs::read(d.0.join("audit.jsonl")).unwrap();
    let cut = full[..full.len() - 5].to_vec();
    let wait = std::time::Duration::ZERO;
    // Cut first, whole on the second read: verified.
    let mut reads = vec![full.clone(), cut.clone()];
    let got = read_verified(|| Ok(reads.pop().unwrap()), Some(GENESIS), |_| true, wait);
    assert!(
        matches!(got, FileRead::Read(_, ref s) if s.lines == 3),
        "{got:?}"
    );
    // Still cut on the second read: broken as before.
    let mut n = 0;
    let got = read_verified(
        || {
            n += 1;
            Ok(cut.clone())
        },
        Some(GENESIS),
        |_| true,
        wait,
    );
    assert!(matches!(got, FileRead::Broken(ref e) if e.code == "truncated_last_line"));
    assert_eq!(n, 2);
    // At or before the head: read once only.
    let mut n = 0;
    let got = read_verified(
        || {
            n += 1;
            Ok(cut.clone())
        },
        Some(GENESIS),
        |_| false,
        wait,
    );
    assert!(matches!(got, FileRead::Broken(_)));
    assert_eq!(n, 1);
    // Which lines count as after the head.
    let h = |file: &str, seq: Option<u64>| StateView::Head {
        file: file.into(),
        seq,
        hash: GENESIS.into(),
        genesis: None,
    };
    assert!(past_head(&h("audit.jsonl", Some(1)), 0, 2));
    assert!(!past_head(&h("audit.jsonl", Some(2)), 0, 2));
    assert!(past_head(&h("audit.jsonl", Some(9)), 1, 0));
    assert!(!past_head(&h("audit.2.jsonl", None), 1, 5));
    assert!(past_head(&h("audit.1.jsonl", None), 1, 0));
    assert!(!past_head(&StateView::Unavailable, 0, 5));
    // Through the whole check: a cut line before the head is broken.
    std::fs::write(d.0.join("audit.jsonl"), &cut).unwrap();
    let r = run(&d, head("audit.jsonl", Some(2), OTHER, Some(GENESIS)), None);
    assert_eq!(r.chain.main_problem().unwrap().code, "truncated_last_line");
    assert_eq!(r.chain.state_match, "not_checked");
    assert!(human(&r)
        .contains("was not compared with the log: the check stopped before reaching its file"));
}

#[test]
fn an_incomplete_check_says_why_the_next_anchor_is_limited_or_absent() {
    let d = dir("whyanchor");
    two_files(&d);
    let h = human(&run(&d, ExecutorFacts::unavailable(), None));
    let a = h
        .find("the next anchor below is the last line that was read")
        .unwrap();
    assert!(a < h.find("Next anchor: ").unwrap(), "{h}");
    let f = std::fs::OpenOptions::new()
        .write(true)
        .open(d.0.join("audit.1.jsonl"))
        .unwrap();
    f.set_len(pezate_auditlog::MAX_FILE + 1).unwrap();
    let h = human(&run(&d, ExecutorFacts::unavailable(), None));
    assert!(h.contains("no next anchor is given, because not every log file could be read"));
    assert!(!h.contains("Next anchor: "));
}

#[test]
fn the_status_answer_is_used_only_from_the_log_directory_owner() {
    let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
    assert_eq!(peer_uid(&a), Some(me()));
    let d = dir("peer");
    let (_, last) = two_files(&d);
    let good = head("audit.1.jsonl", Some(1), &last, Some(GENESIS));
    assert_eq!(run(&d, good.clone(), None).exit_code(), 0);
    // Another uid, or none known: the answer is not used.
    for peer in [Some(me() + 1), Some(0), None] {
        let r = run(&d, good.clone().with_peer(peer), None);
        assert_eq!(r.chain.main_problem().unwrap().code, PEER_MISMATCH);
        assert!(!r.chain.peer_verified);
        assert_eq!(r.chain.state_match, "unavailable");
        assert_eq!(r.exit_code(), 3);
        let h = human(&r);
        assert!(h.contains("not served by the executor's user"));
        // Neither the answer's values nor the peer uid are shown.
        assert!(!h.contains(HOST));
        assert!(!h.contains(&format!("{}", me() + 1)));
        assert_eq!(json(&r)["host"]["host_id"], Value::Null);
    }
    // A broken chain stays broken whoever answered.
    let a = Anchor::parse(&format!("audit.jsonl:1:{OTHER}")).unwrap();
    let r = run(&d, good.with_peer(Some(me() + 1)), Some(&a));
    assert_eq!(r.exit_code(), 2);
}

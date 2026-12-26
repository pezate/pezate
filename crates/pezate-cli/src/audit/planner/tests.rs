// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;

use pezate_auditlog::Log;

const GENESIS: &str = "sha256:abababababababababababababababababababababababababababababababab";
const PLAN: &str = "pp-20261128-0001";
const OTHER_PLAN: &str = "pp-20261128-0002";
const PLAN_HASH: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";

/// Every character class that must never be shown raw, with a name.
const HOSTILE: &[(&str, char)] = &[
    ("NUL", '\u{0}'),
    ("ESC", '\u{1b}'),
    ("CR", '\r'),
    ("TAB", '\t'),
    ("BEL", '\u{7}'),
    ("DEL", '\u{7f}'),
    ("C1 CSI", '\u{9b}'),
    ("C1 NEL", '\u{85}'),
    ("LRE", '\u{202a}'),
    ("RLO", '\u{202e}'),
    ("LRI", '\u{2066}'),
    ("PDI", '\u{2069}'),
    ("ZWSP", '\u{200b}'),
    ("ZWNJ", '\u{200c}'),
    ("ZWJ", '\u{200d}'),
    ("WJ", '\u{2060}'),
    ("BOM", '\u{feff}'),
    ("SHY", '\u{ad}'),
    ("ALM", '\u{61c}'),
    ("LRM", '\u{200e}'),
    ("ARABIC NUMBER SIGN", '\u{600}'),
    ("LINE SEPARATOR", '\u{2028}'),
    ("INTERLINEAR", '\u{fff9}'),
    ("TAG", '\u{e0041}'),
];

fn me() -> u32 {
    std::fs::metadata("/proc/self").unwrap().uid()
}

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The planner's state directory as the package makes it: 0751.
fn dir(tag: &str) -> Dir {
    let d = std::env::temp_dir().join(format!(
        "pezate-cli-audit-planner-{tag}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o751)).unwrap();
    Dir(d)
}

fn hostile_text() -> String {
    let mut s = String::from("Upgrade openssl.\nSecond line\n\nAfter an empty line ");
    for (_, c) in HOSTILE {
        s.push('<');
        s.push(*c);
        s.push('>');
    }
    s.push_str("\nplan pp-x submitted (fake pezate line)");
    s
}

/// A planner log: a line of another plan, a request, a response with
/// `text`, a left-out package, the plan, and a line without a plan.
fn write_planner_log(d: &Dir, text: &str) -> PathBuf {
    let p = d.0.join(LOG_FILE);
    let mut log = Log::open(&p, GENESIS, me()).unwrap();
    let ts = "2026-11-28T09:00:00Z";
    log.append(
        ts,
        "model_request",
        json!({"plan_id": OTHER_PLAN, "user": "other"}),
    )
    .unwrap();
    log.append(
        ts,
        "feed_read",
        json!({"source": "ubuntu-osv", "records": 3}),
    )
    .unwrap();
    log.append(
        ts,
        "model_request",
        json!({"plan_id": PLAN, "attempt": 1, "system": "sys\u{1b}[2J", "user": "advisory: a\u{202e}b"}),
    )
    .unwrap();
    log.append(
        ts,
        "model_response",
        json!({"plan_id": PLAN, "attempt": 1, "text": text, "input_tokens": 10, "output_tokens": 20}),
    )
    .unwrap();
    log.append(
        ts,
        "affected_not_planned",
        json!({"plan_id": PLAN, "total": 1, "part": 1, "parts": 1,
               "packages": [{"package": "lib\u{200b}foo", "installed": "1.0", "fixed": "1.1", "open_cves": ["CVE-2026-0001"]}]}),
    )
    .unwrap();
    log.append(
        ts,
        "plan_made",
        json!({"plan_id": PLAN, "plan_hash": PLAN_HASH, "retries": 0}),
    )
    .unwrap();
    drop(log);
    p
}

fn found(out: &Outcome) -> (&str, &[Record], usize) {
    match out {
        Outcome::Found {
            plan_id,
            shown,
            total,
        } => (plan_id, shown, *total),
        other => panic!("not found: {other:?}"),
    }
}

#[test]
fn selector_takes_a_plan_id_or_a_plan_hash_only() {
    assert_eq!(Selector::parse(PLAN), Some(Selector::PlanId(PLAN.into())));
    assert_eq!(
        Selector::parse(PLAN_HASH),
        Some(Selector::PlanHash(PLAN_HASH.into()))
    );
    for bad in ["", "pp-", "PP-1", "pp-a\u{1b}", "sha256:12", "x"] {
        assert_eq!(Selector::parse(bad), None, "{bad:?}");
    }
}

#[test]
fn the_records_of_the_plan_are_shown_by_id_and_by_hash() {
    let d = dir("found");
    write_planner_log(&d, "plain answer");
    let out = read(&d.0, Ok(me()), &Selector::PlanId(PLAN.into()));
    let (id, shown, total) = found(&out);
    assert_eq!(id, PLAN);
    assert_eq!(total, 4);
    let kinds: Vec<&str> = shown.iter().map(|r| r.str_of("event")).collect();
    assert_eq!(
        kinds,
        [
            "model_request",
            "model_response",
            "affected_not_planned",
            "plan_made"
        ]
    );
    assert_eq!(out.exit_code(), 0);
    let by_hash = read(&d.0, Ok(me()), &Selector::PlanHash(PLAN_HASH.into()));
    assert_eq!(by_hash, out);
    let h = human(&out);
    let mut lines = h.lines();
    assert_eq!(
        lines.next(),
        Some(format!("Planner audit log records for plan {PLAN}").as_str())
    );
    assert_eq!(lines.next(), Some(TRUST_NOTE));
    assert_eq!(lines.next(), Some(VALUE_NOTE));
    assert_eq!(lines.next(), Some("Records: 4"));
    assert!(h.contains(
        "\nRecord 2 of 4: model_response\nTime: 2026-11-28T09:00:00Z\nSeq: 3\nHash: sha256:"
    ));
    assert!(h.contains("\ntext:\n| plain answer\n"));
    assert!(h.contains("\ninput_tokens: 10\n"));
    assert!(h.contains("\npackages[0].open_cves[0]:\n| CVE-2026-0001\n"));
    // Other plans' records and records without a plan are not shown.
    assert!(!h.contains("other"));
    assert!(!h.contains("feed_read"));
    assert!(!h.contains("more records"));
}

#[test]
fn every_control_class_is_shown_escaped_and_never_raw() {
    let d = dir("hostile");
    let text = hostile_text();
    write_planner_log(&d, &text);
    let out = read(&d.0, Ok(me()), &Selector::PlanId(PLAN.into()));
    let h = human(&out);
    for (name, c) in HOSTILE {
        let escaped = format!("<\\u{{{:04X}}}>", u32::from(*c));
        assert!(h.contains(&escaped), "{name}: {escaped} missing");
        assert!(!h.contains(*c), "{name}: raw character in the screen");
    }
    // Only printable ASCII and newlines in the whole screen.
    assert!(h.bytes().all(|b| (0x20..0x7f).contains(&b) || b == b'\n'));
    // The request's advisory text and the left-out package, too.
    assert!(h.contains("| sys\\u{001B}[2J\n"));
    assert!(h.contains("| advisory: a\\u{202E}b\n"));
    assert!(h.contains("| lib\\u{200B}foo\n"));
    // A backslash in the log cannot forge an escape.
    let d2 = dir("backslash");
    write_planner_log(&d2, "a\\u{202E}b");
    let h2 = human(&read(&d2.0, Ok(me()), &Selector::PlanId(PLAN.into())));
    assert!(h2.contains("| a\\\\u{202E}b\n"));
}

#[test]
fn every_line_of_a_value_has_the_prefix() {
    let d = dir("prefix");
    let text = hostile_text();
    write_planner_log(&d, &text);
    let h = human(&read(&d.0, Ok(me()), &Selector::PlanId(PLAN.into())));
    // The lines of the response's text, in order, right after `text:`.
    let lines: Vec<&str> = h.lines().collect();
    let at = lines.iter().position(|l| *l == "text:").unwrap();
    let n = text.split('\n').count();
    let value = &lines[at + 1..at + 1 + n];
    for l in value {
        assert!(l.starts_with("| ") || *l == "|", "{l}");
    }
    assert_eq!(value[2], "|");
    assert_eq!(value[n - 1], "| plan pp-x submitted (fake pezate line)");
    // No line of the screen that is not pezate's own starts otherwise:
    // every line is a fixed one, a field name, a scalar or a value line.
    for l in &lines {
        let own = l.is_empty()
            || l.starts_with('|')
            || l.starts_with("Planner audit log records for plan ")
            || *l == TRUST_NOTE
            || *l == VALUE_NOTE
            || l.starts_with("Records: ")
            || l.starts_with("Record ")
            || l.starts_with("Time: ")
            || l.starts_with("Seq: ")
            || l.starts_with("Hash: ")
            || *l == "Fields:"
            || l.ends_with(':')
            || l.split_once(": ").is_some_and(|(_, v)| {
                v.parse::<i64>().is_ok() || ["true", "false", "null", "{}", "[]"].contains(&v)
            });
        assert!(own, "{l}");
    }
}

#[test]
fn json_has_the_records_as_they_are_and_no_raw_control() {
    let d = dir("json");
    let text = hostile_text();
    let p = write_planner_log(&d, &text);
    let out = read(&d.0, Ok(me()), &Selector::PlanId(PLAN.into()));
    let j = json(&out);
    // Printable ASCII only: no control, DEL, C1, bidi, zero-width or
    // format character.
    assert!(j.bytes().all(|b| (0x20..0x7f).contains(&b)), "{j}");
    for (name, c) in HOSTILE {
        assert!(!j.contains(*c), "{name}");
    }
    assert!(j.contains("\\u202e"));
    assert!(j.contains("\\u007f"));
    assert!(j.contains("\\udb40\\udc41"));
    // Read back, the records are the lines of the log as stored.
    let v: Value = serde_json::from_str(&j).unwrap();
    assert_eq!(v["schema"], SCHEMA);
    assert_eq!(v["log"], "planner");
    assert_eq!(v["trust"], "not_authoritative");
    assert_eq!(v["result"], "shown");
    assert_eq!(v["plan_id"], PLAN);
    assert_eq!(v["total"], 4);
    assert_eq!(v["omitted"], 0);
    let stored: Vec<Value> = std::fs::read_to_string(&p)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(v["records"][1], stored[3]);
    assert_eq!(v["records"][1]["data"]["text"], text.as_str());
}

#[test]
fn an_unknown_plan_gives_the_fixed_message() {
    let d = dir("unknown");
    write_planner_log(&d, "x");
    for sel in [
        Selector::PlanId("pp-20990101-9999".into()),
        Selector::PlanHash(
            "sha256:2222222222222222222222222222222222222222222222222222222222222222".into(),
        ),
    ] {
        let out = read(&d.0, Ok(me()), &sel);
        assert_eq!(out, Outcome::UnknownPlan);
        assert_eq!(out.exit_code(), 3);
        assert_eq!(human(&out), format!("{UNKNOWN_PLAN}\n"));
        let v: Value = serde_json::from_str(&json(&out)).unwrap();
        assert_eq!(v["result"], "unknown_plan");
        assert_eq!(v["records"], json!([]));
    }
}

#[test]
fn the_number_of_records_is_capped_with_a_fixed_line() {
    let d = dir("cap-records");
    let p = d.0.join(LOG_FILE);
    let mut log = Log::open(&p, GENESIS, me()).unwrap();
    let n = MAX_RECORDS + 5;
    for i in 0..n {
        log.append(
            "2026-11-28T09:00:00Z",
            "model_transport_retry",
            json!({"plan_id": PLAN, "try": i}),
        )
        .unwrap();
    }
    drop(log);
    let out = read(&d.0, Ok(me()), &Selector::PlanId(PLAN.into()));
    let (_, shown, total) = found(&out);
    assert_eq!((shown.len(), total), (MAX_RECORDS, n));
    let h = human(&out);
    assert!(h.ends_with(&format!("\n{}\n", more_line(5))), "{h}");
    assert_eq!(
        more_line(5),
        "... and 5 more records of this plan are not shown (at most 256 records and 4194304 bytes of log lines are shown)."
    );
    let v: Value = serde_json::from_str(&json(&out)).unwrap();
    assert_eq!(v["omitted"], 5);
    assert_eq!(v["records"].as_array().unwrap().len(), MAX_RECORDS);
}

#[test]
fn the_bytes_shown_are_capped_with_a_fixed_line() {
    // Records of 60000 bytes of text: the byte limit is reached before
    // the record limit.
    let d = dir("cap-bytes");
    let p = d.0.join(LOG_FILE);
    let mut log = Log::open(&p, GENESIS, me()).unwrap();
    let big = "y".repeat(60_000);
    let per = MAX_SHOWN_BYTES / 60_000;
    let n = per + 3;
    assert!(n < MAX_RECORDS);
    for _ in 0..n {
        log.append(
            "2026-11-28T09:00:00Z",
            "model_response",
            json!({"plan_id": PLAN, "text": big}),
        )
        .unwrap();
    }
    drop(log);
    let out = read(&d.0, Ok(me()), &Selector::PlanId(PLAN.into()));
    let (_, shown, total) = found(&out);
    assert_eq!(total, n);
    assert!(shown.len() < n && shown.len() + 4 >= n, "{}", shown.len());
    let used: usize = shown.iter().map(|r| r.bytes).sum();
    assert!(used <= MAX_SHOWN_BYTES);
    let h = human(&out);
    assert!(h.ends_with(&format!("\n{}\n", more_line(n - shown.len()))));
}

#[test]
fn a_broken_chain_shows_nothing() {
    let d = dir("broken");
    let p = write_planner_log(&d, "secret answer");
    let text = std::fs::read_to_string(&p).unwrap();
    std::fs::write(&p, text.replacen("secret answer", "forged answer", 1)).unwrap();
    let out = read(&d.0, Ok(me()), &Selector::PlanId(PLAN.into()));
    assert_eq!(out, Outcome::Broken("bad_hash", Some(3)));
    assert_eq!(out.exit_code(), 2);
    let h = human(&out);
    assert_eq!(
        h,
        "Planner audit log chain broken: line 3 (bad_hash). No record is shown.\n"
    );
    assert!(!json(&out).contains("forged"));
}

#[test]
fn a_log_that_cannot_be_read_gives_the_fixed_error() {
    let sel = Selector::PlanId(PLAN.into());
    // The planner's user is not known.
    let out = read(Path::new("/nonexistent"), Err(PLANNER_USER_UNKNOWN), &sel);
    assert_eq!(out.exit_code(), 3);
    assert_eq!(
        human(&out),
        "The planner's user is not in /etc/passwd, so its log was not read.\n"
    );
    // No directory.
    let d = dir("missing");
    let gone = d.0.join("nothing-here");
    assert_eq!(
        human(&read(&gone, Ok(me()), &sel)),
        "The planner log directory was not found.\n"
    );
    // No file.
    assert_eq!(
        read(&d.0, Ok(me()), &sel),
        Outcome::Unreadable("log_missing", true)
    );
    assert_eq!(
        human(&read(&d.0, Ok(me()), &sel)),
        "No planner log file was found.\n"
    );
    // Another owner than the planner's user.
    write_planner_log(&d, "x");
    let other = me().wrapping_add(1);
    assert_eq!(
        human(&read(&d.0, Ok(other), &sel)),
        "The planner log directory /var/lib/pezate was not read (wrong_owner).\n"
    );
    // A file writable by others.
    let p = d.0.join(LOG_FILE);
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o602)).unwrap();
    assert_eq!(
        human(&read(&d.0, Ok(me()), &sel)),
        "Planner log file /var/lib/pezate/audit.jsonl was not read (writable_by_others).\n"
    );
    // A link in place of the file.
    std::fs::remove_file(&p).unwrap();
    std::os::unix::fs::symlink("/etc/hostname", &p).unwrap();
    assert_eq!(
        read(&d.0, Ok(me()), &sel),
        Outcome::Unreadable("link", true)
    );
    // A directory writable by others.
    std::fs::set_permissions(&d.0, std::fs::Permissions::from_mode(0o757)).unwrap();
    assert_eq!(
        read(&d.0, Ok(me()), &sel),
        Outcome::Unreadable("writable_by_others", false)
    );
    let v: Value = serde_json::from_str(&json(&read(&d.0, Ok(me()), &sel))).unwrap();
    assert_eq!(v["result"], "unreadable");
    assert_eq!(v["code"], "writable_by_others");
}

#[test]
fn the_arguments_of_the_planner_form() {
    use crate::audit::parse_args;
    let args = |v: &[&str]| parse_args(v.iter().map(|s| s.to_string()));
    let a = args(&["--planner", PLAN, "--json"]).unwrap();
    assert_eq!(a.planner, Some(Selector::PlanId(PLAN.into())));
    assert!(a.json);
    assert_eq!(
        args(&["--planner", PLAN_HASH]).unwrap().planner,
        Some(Selector::PlanHash(PLAN_HASH.into()))
    );
    assert_eq!(
        args(&["--planner", "x\u{1b}"]).err(),
        Some("--planner must be a plan_id (pp-...) or sha256:<hex>")
    );
    assert_eq!(args(&["--planner"]).err(), Some("--planner needs a value"));
    assert_eq!(
        args(&["--planner", PLAN, "--planner", PLAN]).err(),
        Some("an option is given twice")
    );
    assert_eq!(
        args(&["--planner", PLAN, "--socket", "/x"]).err(),
        Some("--planner takes only --json")
    );
    let anchor = format!("audit.jsonl:1:{GENESIS}");
    assert_eq!(
        args(&["--prev-head", &anchor, "--planner", PLAN]).err(),
        Some("--planner takes only --json")
    );
}

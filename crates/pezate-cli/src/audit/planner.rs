// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `pezate audit --planner <plan_id|plan_hash>`: show what the planner's
//! audit log holds about one plan, including what the AI answered.
//!
//! ```text
//! pezate audit --planner <plan_id|plan_hash> [--json]
//! ```
//!
//! The log is `/var/lib/pezate/audit.jsonl` (mode 0600, owned by the
//! planner's user). It is opened as [`super::read`] opens the executor's
//! files: the directory without following a link in any component and
//! checked on its descriptor (a directory owned by the planner's user, not
//! writable by group or others), the file below that descriptor with
//! `O_NOFOLLOW | O_NONBLOCK | O_NOCTTY`, checked with `fstat` (a regular
//! file, the owner, not writable by group or others, at most
//! [`pezate_auditlog::MAX_FILE`] bytes) and read from that descriptor.
//! Then [`pezate_auditlog::verify`] checks its chain. Nothing is shown
//! from a file whose chain does not hold.
//!
//! The records shown are those whose `data.plan_id` is the plan's id. A
//! plan hash is first turned into the id of the `plan_made` record that
//! carries it.
//!
//! Every value of the log may come from the AI or from an advisory, so
//! none is printed raw:
//!
//! - in the screen, each field name and each string value is escaped with
//!   [`pezate_render::ident`] (printable ASCII as it is, a backslash
//!   doubled, everything else, C0 and C1 controls, DEL, bidi controls,
//!   zero-width and other format characters included, as `\u{...}`), and
//!   each line of a string value starts with
//!   [`pezate_render::hand_off::REFERENCE_PREFIX`], as in `reference.txt`;
//! - in the JSON, the lines are given as they are, with every character
//!   outside printable ASCII (and DEL) written as `\uXXXX` ([`ascii_json`]).
//!
//! At most [`MAX_RECORDS`] records and [`MAX_SHOWN_BYTES`] bytes of log
//! lines are shown; a fixed line says how many more there are.
//!
//! Exit status: 0 when records were shown, 3 when the log could not be
//! read or no record names the plan, 2 when its chain does not hold, 1
//! for a wrong argument.

use std::fmt::Write as _;
use std::path::Path;

use serde_json::{json, Value};

use pezate_render::hand_off::REFERENCE_PREFIX;
use pezate_render::ident;

use super::read;

/// The planner's state directory, which holds its log.
pub const LOG_DIR: &str = "/var/lib/pezate";

/// The planner's log file in [`LOG_DIR`].
pub const LOG_FILE: &str = pezate_auditlog::FIRST_LOG_NAME;

/// The format of the JSON output. Adding keys keeps `/1`.
pub const SCHEMA: &str = "pezate-audit-planner/1";

/// How many records are shown, at most.
pub const MAX_RECORDS: usize = 256;

/// How many bytes of log lines are shown, at most (the lines as stored).
pub const MAX_SHOWN_BYTES: usize = 4 * 1024 * 1024;

/// The fixed lines under the heading of the screen.
pub const TRUST_NOTE: &str = "The planner's log is not authoritative: whoever controls the planner's user can write it. Its chain was checked on its own, not against the planner's genesis.";

/// What the prefix of a value line means.
pub const VALUE_NOTE: &str = "Each line that starts with | is a value from the planner's log (the AI's answers, the requests sent to it, advisory data), escaped; it is not pezate's.";

/// When no record names the plan.
pub const UNKNOWN_PLAN: &str = "No record in the planner's audit log names this plan.";

/// Which plan to show: `--planner`'s value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Selector {
    /// A plan id, `pp-...`.
    PlanId(String),
    /// A plan hash, `sha256:<hex>`.
    PlanHash(String),
}

impl Selector {
    /// A plan id ([`pezate_plan_model::is_plan_id`]) or a plan hash
    /// ([`pezate_plan_model::is_sha256`]); anything else is `None`.
    pub fn parse(s: &str) -> Option<Selector> {
        if pezate_plan_model::is_plan_id(s) {
            Some(Selector::PlanId(s.to_string()))
        } else if pezate_plan_model::is_sha256(s) {
            Some(Selector::PlanHash(s.to_string()))
        } else {
            None
        }
    }
}

/// One line of the log, as stored.
#[derive(Debug, Clone, PartialEq)]
pub struct Record {
    /// The whole line.
    pub line: Value,
    /// Its size in the file, without the `\n`.
    pub bytes: usize,
}

impl Record {
    fn str_of(&self, key: &str) -> &str {
        self.line.get(key).and_then(Value::as_str).unwrap_or("")
    }

    fn seq(&self) -> u64 {
        self.line.get("seq").and_then(Value::as_u64).unwrap_or(0)
    }

    fn data_str(&self, key: &str) -> Option<&str> {
        self.line.get("data")?.get(key)?.as_str()
    }
}

/// What a run found.
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    /// The log was not read: the code, and whether it was the file (not
    /// the directory or the user lookup).
    Unreadable(&'static str, bool),
    /// The log's chain does not hold: the code and the 0-based line.
    Broken(&'static str, Option<u64>),
    /// No record names the plan.
    UnknownPlan,
    /// The plan's records.
    Found {
        /// The plan's id.
        plan_id: String,
        /// The records shown, in log order.
        shown: Vec<Record>,
        /// How many records name the plan in all.
        total: usize,
    },
}

impl Outcome {
    /// The exit status: 0, 2 or 3.
    pub fn exit_code(&self) -> u8 {
        match self {
            Outcome::Found { .. } => 0,
            Outcome::Broken(..) => 2,
            Outcome::Unreadable(..) | Outcome::UnknownPlan => 3,
        }
    }
}

/// Read the log in `dir`, owned by `uid` (`Err(code)` when the planner's
/// user is not known), and pick the plan's records.
pub fn read(dir: &Path, uid: Result<u32, &'static str>, sel: &Selector) -> Outcome {
    let uid = match uid {
        Ok(u) => u,
        Err(c) => return Outcome::Unreadable(c, false),
    };
    let dirfd = match read::open_owned_dir(dir, uid) {
        Ok((fd, _)) => fd,
        Err(c) => return Outcome::Unreadable(c, false),
    };
    // The planner may be writing its last line now: read it once more.
    match super::read_verified(
        || read::read_file(&dirfd, LOG_FILE, uid, pezate_auditlog::MAX_FILE),
        None,
        |_| true,
        super::REREAD_WAIT,
    ) {
        // A name that is not there below the directory just opened.
        super::FileRead::Unreadable("replaced") => Outcome::Unreadable("log_missing", true),
        super::FileRead::Unreadable(c) => Outcome::Unreadable(c, true),
        super::FileRead::Broken(e) => Outcome::Broken(e.code, e.line.map(|l| l as u64)),
        super::FileRead::Read(bytes, _) => select(&bytes, sel),
    }
}

/// Pick the plan's records from a log whose chain holds.
pub fn select(bytes: &[u8], sel: &Selector) -> Outcome {
    let mut records = Vec::new();
    for raw in bytes.split(|b| *b == b'\n') {
        if raw.is_empty() {
            continue;
        }
        match serde_json::from_slice::<Value>(raw) {
            Ok(line) => records.push(Record {
                line,
                bytes: raw.len(),
            }),
            // Not after verify; never shown.
            Err(_) => return Outcome::Broken("bad_json", Some(records.len() as u64)),
        }
    }
    let plan_id = match sel {
        Selector::PlanId(id) => id.clone(),
        Selector::PlanHash(h) => match records.iter().find(|r| {
            r.str_of("event") == "plan_made" && r.data_str("plan_hash") == Some(h.as_str())
        }) {
            Some(r) => match r.data_str("plan_id") {
                Some(id) if pezate_plan_model::is_plan_id(id) => id.to_string(),
                _ => return Outcome::UnknownPlan,
            },
            None => return Outcome::UnknownPlan,
        },
    };
    let mine: Vec<Record> = records
        .into_iter()
        .filter(|r| r.data_str("plan_id") == Some(plan_id.as_str()))
        .collect();
    if mine.is_empty() {
        return Outcome::UnknownPlan;
    }
    let total = mine.len();
    let mut shown = Vec::new();
    let mut used = 0usize;
    for r in mine {
        if shown.len() >= MAX_RECORDS || used + r.bytes > MAX_SHOWN_BYTES {
            break;
        }
        used += r.bytes;
        shown.push(r);
    }
    Outcome::Found {
        plan_id,
        shown,
        total,
    }
}

/// The code when the planner's user is not in `/etc/passwd`.
pub const PLANNER_USER_UNKNOWN: &str = "planner_user_unknown";

/// The fixed sentence when the log was not read, in the words of the
/// executor's check (`Executor log file ... was not read (code).`).
fn unreadable_sentence(code: &str, file: bool) -> String {
    match (code, file) {
        ("planner_user_unknown", _) => {
            "The planner's user is not in /etc/passwd, so its log was not read.".into()
        }
        ("log_dir_missing", _) => "The planner log directory was not found.".into(),
        ("log_missing", _) => "No planner log file was found.".into(),
        (c, true) => format!("Planner log file {LOG_DIR}/{LOG_FILE} was not read ({c})."),
        (c, false) => format!("The planner log directory {LOG_DIR} was not read ({c})."),
    }
}

/// The line when not every record is shown.
pub fn more_line(n: usize) -> String {
    format!(
        "... and {n} more records of this plan are not shown (at most {MAX_RECORDS} records and {MAX_SHOWN_BYTES} bytes of log lines are shown)."
    )
}

/// A string value: each line escaped, after the prefix (an empty line is
/// the prefix without its space), as in `reference.txt`.
fn push_value(o: &mut String, s: &str) {
    for line in s.split('\n') {
        let line = ident(line);
        if line.is_empty() {
            o.push_str(REFERENCE_PREFIX.trim_end());
        } else {
            o.push_str(REFERENCE_PREFIX);
            o.push_str(&line);
        }
        o.push('\n');
    }
}

/// The fields of `v` under `path`: a scalar on its line, a string on the
/// prefixed lines below its name, objects and arrays by their members.
fn push_fields(o: &mut String, path: &str, v: &Value) {
    match v {
        Value::Object(m) if !m.is_empty() => {
            for (k, c) in m {
                let k = ident(k);
                let p = if path.is_empty() {
                    k
                } else {
                    format!("{path}.{k}")
                };
                push_fields(o, &p, c);
            }
        }
        Value::Array(a) if !a.is_empty() => {
            for (i, c) in a.iter().enumerate() {
                push_fields(o, &format!("{path}[{i}]"), c);
            }
        }
        Value::Object(_) => {
            let _ = writeln!(o, "{path}: {{}}");
        }
        Value::Array(_) => {
            let _ = writeln!(o, "{path}: []");
        }
        Value::String(s) => {
            let _ = writeln!(o, "{path}:");
            push_value(o, s);
        }
        // Numbers (integers only, as verify checks), booleans and null
        // are printable ASCII.
        other => {
            let _ = writeln!(o, "{path}: {other}");
        }
    }
}

/// The screen: fixed English lines, escaped values.
pub fn human(out: &Outcome) -> String {
    let mut o = String::new();
    match out {
        Outcome::Unreadable(c, file) => {
            let _ = writeln!(o, "{}", unreadable_sentence(c, *file));
        }
        Outcome::Broken(c, line) => {
            let at = line.map(|l| format!(" line {l}")).unwrap_or_default();
            let _ = writeln!(
                o,
                "Planner audit log chain broken:{at} ({}). No record is shown.",
                ident(c)
            );
        }
        Outcome::UnknownPlan => {
            let _ = writeln!(o, "{UNKNOWN_PLAN}");
        }
        Outcome::Found {
            plan_id,
            shown,
            total,
        } => {
            let _ = writeln!(o, "Planner audit log records for plan {}", ident(plan_id));
            let _ = writeln!(o, "{TRUST_NOTE}");
            let _ = writeln!(o, "{VALUE_NOTE}");
            let _ = writeln!(o, "Records: {total}");
            for (i, r) in shown.iter().enumerate() {
                o.push('\n');
                let _ = writeln!(
                    o,
                    "Record {} of {total}: {}",
                    i + 1,
                    ident(r.str_of("event"))
                );
                let _ = writeln!(o, "Time: {}", ident(r.str_of("ts")));
                let _ = writeln!(o, "Seq: {}", r.seq());
                let _ = writeln!(o, "Hash: {}", ident(r.str_of("hash")));
                let _ = writeln!(o, "Fields:");
                if let Some(d) = r.line.get("data") {
                    push_fields(&mut o, "", d);
                }
            }
            if *total > shown.len() {
                o.push('\n');
                let _ = writeln!(o, "{}", more_line(total - shown.len()));
            }
        }
    }
    o
}

/// The JSON output, `pezate-audit-planner/1`, as a value.
pub fn json_value(out: &Outcome) -> Value {
    let (result, code, line) = match out {
        Outcome::Unreadable(c, _) => ("unreadable", Some(*c), None),
        Outcome::Broken(c, l) => ("broken", Some(*c), *l),
        Outcome::UnknownPlan => ("unknown_plan", None, None),
        Outcome::Found { .. } => ("shown", None, None),
    };
    let (plan_id, records, total, omitted) = match out {
        Outcome::Found {
            plan_id,
            shown,
            total,
        } => (
            json!(plan_id),
            shown.iter().map(|r| r.line.clone()).collect::<Vec<_>>(),
            *total,
            total - shown.len(),
        ),
        _ => (Value::Null, Vec::new(), 0, 0),
    };
    json!({
        "schema": SCHEMA,
        "generator": {"name": "pezate", "version": env!("CARGO_PKG_VERSION")},
        "log": "planner",
        "trust": "not_authoritative",
        "result": result,
        "code": code,
        "line": line,
        "plan_id": plan_id,
        "total": total,
        "omitted": omitted,
        "records": records,
        "limits": {"max_records": MAX_RECORDS, "max_bytes": MAX_SHOWN_BYTES},
    })
}

/// The JSON output as text: every character outside printable ASCII, and
/// DEL, as `\uXXXX` (a pair of them above U+FFFF), so no control, bidi,
/// zero-width or format character reaches the terminal raw. Such
/// characters only occur inside JSON strings, where the escape means the
/// same character.
pub fn ascii_json(v: &Value) -> String {
    let text = v.to_string();
    let mut o = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_ascii() && c != '\u{7f}' {
            o.push(c);
        } else {
            let mut buf = [0u16; 2];
            for u in c.encode_utf16(&mut buf) {
                let _ = write!(o, "\\u{:04x}", u);
            }
        }
    }
    o
}

/// The JSON output, as printed.
pub fn json(out: &Outcome) -> String {
    ascii_json(&json_value(out))
}

#[cfg(test)]
mod tests;

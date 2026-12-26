// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `pezated-audit`: audit every procedure waiting for approval once, and
//! report each result to the executor (see the library documentation).
//!
//! Every setting comes from an argument `--name value` or, when absent,
//! from the environment variable `PEZATE_AUDIT_<NAME>` (upper case, `-`
//! as `_`), or else the default below.
//!
//! | name | default |
//! |---|---|
//! | `ai` | `none`: no model; every procedure with a script step is `not_reviewed` (`ai_disabled`). `recorded`: answers from `recordings` |
//! | `recordings` | none; required with `--ai recorded`, refused with `--ai none` |
//! | `recordings-owner` | `0`: the uid the recordings directory and every recording must belong to |
//! | `socket` | `/run/pezate-exec/audit/audit.sock` |
//! | `audit-log` | `/var/lib/pezate-audit/audit.jsonl` |
//! | `audit-genesis` | `/var/lib/pezate-audit/audit.genesis` (made on the first start) |
//!
//! The audit log and its genesis file are opened as the planner opens its
//! own ([`pezate_auditlog::start`]): on the first start both are made and
//! `audit_genesis_created` is the first line; when only one of them
//! exists, the run stops with exit status 1.
//!
//! With `--ai recorded`, one line on stderr says that recorded answers are
//! in use, and the audit log records it once per run
//! (`recorded_answers_in_use`). A recording is opened as
//! `pezate_model::Recorded` opens it: no link is followed, and the
//! directory and the file must belong to `recordings-owner` and not be
//! writable by group or others.
//!
//! Exit status:
//!
//! | status | when |
//! |---|---|
//! | 0 | every pending procedure got a result the executor accepted, or none was pending |
//! | 1 | bad setup: arguments or the audit log |
//! | 3 | the executor could not be reached, a request failed or was refused, or a procedure got no result (`plan_hash_mismatch`, `plan_unreadable`); the next run asks `pending` again |

use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use pezate_model::{Model, Recorded};
use pezated_audit::client::Socket;
use pezated_audit::{event, run, EXIT_SETUP};
use serde_json::json;

struct Args(Vec<(String, String)>);

impl Args {
    fn parse() -> Result<Self, String> {
        let mut out = Vec::new();
        let mut it = std::env::args().skip(1);
        while let Some(k) = it.next() {
            let name = k
                .strip_prefix("--")
                .ok_or_else(|| "arguments are --name value".to_string())?;
            if !KNOWN.contains(&name) {
                return Err(format!("unknown argument --{name}"));
            }
            let v = it.next().ok_or_else(|| format!("--{name} needs a value"))?;
            out.push((name.to_string(), v));
        }
        Ok(Args(out))
    }

    fn get(&self, name: &str) -> Option<String> {
        if let Some((_, v)) = self.0.iter().rev().find(|(k, _)| k == name) {
            return Some(v.clone());
        }
        let env = format!(
            "PEZATE_AUDIT_{}",
            name.to_ascii_uppercase().replace('-', "_")
        );
        std::env::var(env).ok()
    }

    fn path(&self, name: &str, default: &str) -> PathBuf {
        PathBuf::from(self.get(name).unwrap_or_else(|| default.to_string()))
    }
}

const KNOWN: &[&str] = &[
    "ai",
    "recordings",
    "recordings-owner",
    "socket",
    "audit-log",
    "audit-genesis",
];

fn clock() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn run_main() -> Result<u8, String> {
    let args = Args::parse()?;
    let recorded = match args.get("ai").as_deref() {
        None | Some("none") => false,
        Some("recorded") => true,
        Some(_) => return Err("--ai must be none or recorded".to_string()),
    };
    let recordings = args.get("recordings").map(PathBuf::from);
    let owner = match args.get("recordings-owner") {
        None => 0,
        Some(u) => Some(u.as_str())
            .filter(|u| !u.is_empty() && u.len() <= 10 && u.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|u| u.parse::<u32>().ok())
            .ok_or("--recordings-owner must be a uid")?,
    };
    let mut model = match (recorded, &recordings) {
        (true, Some(dir)) if !dir.as_os_str().is_empty() => Some(Recorded::new(dir).owner(owner)),
        (true, _) => return Err("--ai recorded needs --recordings <dir>".to_string()),
        (false, Some(_)) => return Err("--recordings is used only with --ai recorded".to_string()),
        (false, None) => None,
    };
    let socket = args.path("socket", pezate_ipc::AUDIT_SOCKET);

    let uid = std::fs::metadata("/proc/self")
        .map_err(|_| "cannot read /proc/self")?
        .uid();
    let opened = pezate_auditlog::start::open(
        &args.path("audit-genesis", "/var/lib/pezate-audit/audit.genesis"),
        &args.path("audit-log", "/var/lib/pezate-audit/audit.jsonl"),
        uid,
    )
    .map_err(|e| format!("audit log: {e}"))?;
    let mut audit_log = opened.log;
    let mut log = |event: &'static str, data: serde_json::Value| -> Result<(), String> {
        audit_log
            .append(&pezate_ipc::utc::format(clock()), event, data)
            .map(|_| ())
            .map_err(|e| format!("audit log: {e}"))
    };
    if let Some(g) = &opened.created {
        log(
            event::AUDIT_GENESIS_CREATED,
            pezate_auditlog::start::genesis_created_data(g),
        )?;
    }
    log(
        event::AUDIT_STARTED,
        json!({
            "ai": if recorded { "recorded" } else { "none" },
            "socket": socket.display().to_string(),
        }),
    )?;
    if let Some(dir) = &recordings {
        eprintln!(
            "pezated-audit: recorded answers are in use (--ai recorded, {}): answers are replayed from files, not asked of a model",
            dir.display()
        );
        log(
            event::RECORDED_ANSWERS_IN_USE,
            json!({"recordings": dir.display().to_string(), "owner": owner}),
        )?;
    }
    let mut exec = Socket { path: socket };
    let m: Option<&mut dyn Model> = match model.as_mut() {
        Some(r) => Some(r),
        None => None,
    };
    run(&mut exec, m, &mut log)
}

fn main() -> ExitCode {
    match run_main() {
        Ok(code) => ExitCode::from(code),
        Err(msg) => {
            eprintln!("pezated-audit: {msg}");
            ExitCode::from(EXIT_SETUP)
        }
    }
}

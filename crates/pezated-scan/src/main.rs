// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `pezated-scan`: one run of the discovery scanner (see
//! [`pezated_scan::run`]).
//!
//! Every setting comes from an argument `--name value`, or else the
//! default below. The settings other than `state-dir` exist for tests.
//!
//! | name | default |
//! |---|---|
//! | `state-dir` | `/var/lib/pezate-scan` (holds `admin/`, `plan/`, `status/` and the audit log) |
//! | `config-dir` | `/etc/pezate` (`pezate.toml` is read from it) |
//! | `root` | `/` (the tree walked) |
//! | `admindir` | `/var/lib/dpkg` (as seen from the root) |
//! | `trusted-uid` | `0`; the owner of the configuration and the registry, and the owner whose files are not "writable by others" |
//! | `audit-log` | `<state-dir>/audit.jsonl` |
//! | `audit-genesis` | `<state-dir>/audit.genesis` (made on the first start) |
//! | `osv-index-dir` | `/var/lib/pezate-collect/scan-index` (the collector's OSV index, [`pezated_scan::osvindex`]) |
//! | `osv-index-owner` | the uid of the user `pezate-collect` in `/etc/passwd`; without one the index is refused |
//!
//! Exit status:
//!
//! | status | when |
//! |---|---|
//! | 0 | the run wrote its files, `result` `ok` |
//! | 2 | the run wrote its files, but a cap left something out (`result` `truncated`) |
//! | 1 | bad arguments, the audit log could not be opened, or the run failed (the status file says `failed` with a code when it could be written) |
//!
//! With `--elf-child` as the first argument the binary is the ELF parser
//! child of a run instead ([`pezated_scan::elfchild`]); the run starts it
//! itself.
//!
//! Before anything else the scanner makes itself non-dumpable
//! (`PR_SET_DUMPABLE` 0), as the ELF parser child does.
//!
//! When stderr is the journal (`JOURNAL_STREAM` set), every audit append
//! is followed by an `audit_head` line there.

use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use pezated_scan::elfchild;
use pezated_scan::output::{self, result};
use pezated_scan::run::{self, Settings};

const NAMES: &[&str] = &[
    "state-dir",
    "config-dir",
    "root",
    "admindir",
    "trusted-uid",
    "audit-log",
    "audit-genesis",
    "osv-index-dir",
    "osv-index-owner",
];

/// The collector's user, the owner of the OSV index.
const COLLECTOR_USER: &str = "pezate-collect";

fn parse_uid(n: &str) -> Option<u32> {
    Some(n)
        .filter(|n| !n.is_empty() && n.len() <= 10 && n.bytes().all(|c| c.is_ascii_digit()))
        .and_then(|n| n.parse().ok())
}

/// The uid of `user` in the text of a `passwd` file.
fn uid_of(passwd: &str, user: &str) -> Option<u32> {
    passwd.lines().find_map(|l| {
        let mut f = l.split(':');
        (f.next()? == user).then_some(())?;
        f.next()?;
        parse_uid(f.next()?)
    })
}

struct Args(Vec<(String, String)>);

impl Args {
    fn parse() -> Result<Self, String> {
        let mut out = Vec::new();
        let mut it = std::env::args().skip(1);
        while let Some(k) = it.next() {
            let name = k
                .strip_prefix("--")
                .filter(|n| NAMES.contains(n))
                .ok_or_else(|| "arguments are --name value, with a known name".to_string())?;
            let v = it.next().ok_or_else(|| format!("--{name} needs a value"))?;
            out.push((name.to_string(), v));
        }
        Ok(Args(out))
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .rev()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    fn path(&self, name: &str, default: PathBuf) -> PathBuf {
        self.get(name).map_or(default, PathBuf::from)
    }
}

fn clock() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}

fn run() -> Result<u8, String> {
    // Not dumpable: no core dump, and other processes of the same user
    // (the ELF parser child among them) cannot attach to this one or read
    // its memory.
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
        .map_err(|_| "cannot make the process non-dumpable")?;
    let args = Args::parse()?;
    let uid = std::fs::metadata("/proc/self")
        .map_err(|_| "cannot read /proc/self")?
        .uid();
    let state_dir = args.path("state-dir", PathBuf::from("/var/lib/pezate-scan"));
    let mut s = Settings::new(state_dir.clone());
    s.root = args.path("root", s.root);
    s.admindir = args.path("admindir", s.admindir);
    if let Some(d) = args.get("config-dir") {
        if !d.starts_with('/') {
            return Err("--config-dir must be absolute".into());
        }
        s.config_dir = d.to_string();
    }
    if let Some(n) = args.get("trusted-uid") {
        s.trusted_uid = parse_uid(n).ok_or("--trusted-uid must be a uid")?;
    }
    if let Some(d) = args.get("osv-index-dir") {
        if !d.starts_with('/') {
            return Err("--osv-index-dir must be absolute".into());
        }
        s.osv_index_dir = PathBuf::from(d);
    }
    s.osv_index_owner = match args.get("osv-index-owner") {
        Some(n) => Some(parse_uid(n).ok_or("--osv-index-owner must be a uid")?),
        None => pezate_pkgverify::read_trusted(std::path::Path::new("/etc/passwd"), 0, 4 << 20)
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .and_then(|t| uid_of(&t, COLLECTOR_USER)),
    };
    let log_path = args.path("audit-log", state_dir.join("audit.jsonl"));
    let genesis_path = args.path("audit-genesis", state_dir.join("audit.genesis"));
    let log_name = log_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("-")
        .to_string();
    let opened = pezate_auditlog::start::open(&genesis_path, &log_path, uid)
        .map_err(|e| format!("audit log: {e}"))?;
    let mut log = opened.log;
    // Under systemd stderr goes to the journal.
    let journal = std::env::var_os("JOURNAL_STREAM").is_some();
    let mut append = |event: &'static str, data: serde_json::Value| -> Result<(), String> {
        log.append(&output::format_time(clock()), event, data)
            .map_err(|e| format!("audit log: {e}"))?;
        if journal {
            let _ = writeln!(
                std::io::stderr(),
                "{}",
                pezate_auditlog::journal_line(
                    "pezated-scan",
                    &log_name,
                    log.next_seq().checked_sub(1),
                    log.head(),
                    event,
                )
            );
        }
        Ok(())
    };
    if let Some(g) = &opened.created {
        append(
            pezate_auditlog::start::GENESIS_CREATED,
            pezate_auditlog::start::genesis_created_data(g),
        )?;
    }
    match run::run(&s, &clock, &mut append) {
        Ok(done) => {
            let c = done.counts;
            println!(
                "{}: {} unmanaged, {} strong, {} not opened, {} unreadable places",
                done.result, c.unmanaged_total, c.strong, c.unopened, c.unreadable_places
            );
            Ok(if done.result == result::TRUNCATED {
                2
            } else {
                0
            })
        }
        Err(f) => Err(f.message()),
    }
}

fn main() -> ExitCode {
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    if let Some((first, rest)) = args.split_first() {
        if first == elfchild::CHILD_ARG {
            return elfchild::child_main(rest);
        }
    }
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(msg) => {
            eprintln!("pezated-scan: {msg}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn passwd_lookup() {
        let t = "root:x:0:0::/root:/bin/sh\npezate-collect:x:991:991::/:/usr/sbin/nologin\nbad:x:-1:1::/:/x\n";
        assert_eq!(super::uid_of(t, "pezate-collect"), Some(991));
        assert_eq!(super::uid_of(t, "root"), Some(0));
        assert_eq!(super::uid_of(t, "pezate-collec"), None);
        assert_eq!(super::uid_of(t, "bad"), None);
    }
}

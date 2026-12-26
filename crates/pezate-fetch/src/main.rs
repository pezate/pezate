// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `pezate-fetch`: download the collector's sources into its input
//! directory, without parsing them.
//!
//! Every setting comes from an argument `--name value` or, when absent,
//! from the environment variable `PEZATE_FETCH_<NAME>` (upper case, `-`
//! as `_`), or else the default below. The settings marked "argument
//! only" are never read from the environment: they choose or turn off
//! sources, so only the unit's `ExecStart=` (root's unit files) gives
//! them. No setting adds a source or changes a URL, and no proxy
//! variable is read.
//!
//! The sources are chosen by the `ID` of os-release, compared exactly
//! (`ID_LIKE` is never read; [`pezate_fetch::sources::for_host`]):
//! `debian` fetches the Debian Security Tracker (`debian-tracker`) and
//! `crates-io-osv`, never the Ubuntu sources; `ubuntu`, any other `ID`,
//! and an os-release that cannot be used (a line on stderr says so)
//! fetch `ubuntu-osv` and `crates-io-osv`, and `ubuntu-usn` with
//! `usn-db` on, as before Debian was read.
//!
//! | name | default |
//! |---|---|
//! | `input-dir` | `/var/lib/pezate-collect/input` (the collector's) |
//! | `state-dir` | `/var/lib/pezate-collect/fetch` (holds `fetch-state.json`) |
//! | `audit-log` | `/var/lib/pezate-collect/fetch/audit.jsonl` |
//! | `audit-genesis` | `/var/lib/pezate-collect/fetch/audit.genesis` (made on the first start) |
//! | `machine-id` | `/etc/machine-id` (read only for the delay; never sent) |
//! | `jitter-max-secs` | `600`; the delay before the first request is from 0 to this (0 to 3600) |
//! | `timeout-secs` | `600`; the time limit of one fetch (10 to 3600) |
//! | `usn-db` | `off`; `off` does not fetch the Ubuntu notice database (`ubuntu-usn`, usn.ubuntu.com), so the host runs on `ubuntu-osv` alone; `on` also fetches it, so that the collector can fall back to it; set the collector's `usn-db` to the same value. Anything but `on` or `off` is a setup error (see [`pezate_fetch::sources::enabled`]) |
//! | `debian-tracker` | argument only; `on`; `off` (on a Debian host) does not fetch the Debian Security Tracker: each run logs `fetch_source_off` and marks the source `off` in the state file, so that `pezate status` says it is turned off and the host has no new vulnerability data from it. Anything but `on` or `off` is a setup error. Ignored on any other host |
//! | `debian-tracker-interval-minutes` | `360`; the least time between two attempts of the Debian Security Tracker. A value below `60` is raised to `60` with a notice (stderr and `fetch_interval_raised`); above `10080` is a setup error |
//! | `os-release-root` | argument only; `/`: `etc/os-release` below it, or `usr/lib/os-release` when that is a link or missing, read as the collector reads it (no link followed) |
//! | `os-release-owner` | argument only; `0`: the uid that must own the os-release file |
//! | `upstream-old-hours` | `72`; an OSV index whose newest time, or the Ubuntu notice database whose `Last-Modified` time, is older than this is reported as `upstream_old` (24 to 168) |
//!
//! Exit status:
//!
//! | status | when |
//! |---|---|
//! | 0 | every due source was fetched or was current (or none was due), and no OSV source has more to fetch |
//! | 1 | bad setup (including an audit log or genesis missing while the other exists), the state file could not be written, or a failure on this host: a fetched file, a manifest or a record could not be written, or an OSV source's directory is missing (`fetch_dir_missing`) or refused |
//! | 2 | a source could not be fetched, other than only by being unreachable (see 193) (its old file is kept; an OSV source keeps the records written so far and deletes none), such as a 429 or 5xx, which also ends an OSV first fill until the next timer run, or more OSV records over the cap of one record than allowed (`fetch_too_many_oversized`), or an OSV source's records over the read budget of 512 MiB together (`fetch_read_budget`), or an OSV index older than the last one accepted (`fetch_index_rollback`) |
//! | 3 | no failure, and an OSV source's manifest is not complete yet with records left to fetch: the first fill goes on. The unit restarts the run soon (`RestartForceExitStatus=3`) and counts it a success (`SuccessExitStatus=3`). A record over the cap of one record (`oversized`) is never left to fetch: a manifest whose only missing records are oversized is complete, and the status is 0 |
//! | 193 | ([`pezate_fetch::fetch::EXIT_SOURCES_UNREACHABLE`]) no failure on this host, and every source that failed could not be reached ([`pezate_fetch::fetch::is_unreachable`]): its name did not resolve (`fetch_resolve_failed`), no connection was made (`fetch_connect_failed`), or the time limit ran out before a connection was made (`fetch_timeout`), such as a host with no name resolution, no route or a firewall in the way. A time limit that ran out after the connection was made is also `fetch_timeout` in the log, but it is a 2, as is anything else, even with these (`fetch_address_refused`, a TLS failure, a 429 or 5xx). An OSV source with more to fetch does not turn it into a 3. Like 2, the unit ends failed (it is not in `SuccessExitStatus=` or `RestartForceExitStatus=`), and the collector runs next (`OnFailure=`). The value has no meaning in the C library, LSB (0 to 7), sysexits.h (64 to 78) or systemd (200 and up) exit codes, nor in the shell's 126, 127 and 128 plus a signal number |
//!
//! Only one run goes on at a time ([`pezate_fetch::lock`]): a run that
//! finds `fetch.lock` in the state directory or in the input directory
//! held by another prints a fixed line ([`pezate_fetch::lock::BUSY_LINE`])
//! and ends with 0, having opened nothing else and sent nothing. That
//! line is the only trace of such a run (no audit record, no state), so
//! monitoring that wants to see a lock held for long matches it in the
//! journal; the feed also goes `feed_stale` in time. A lock file that
//! cannot be opened or is not this user's is a 1, and so is an input or
//! state directory refused before its lock is taken.
//!
//! The order is 1 > 2 > 193 > 3 > 0: a 1, a 2 or a 193 is never turned
//! into a 3, and a 1 or a 2 never into a 193. `upstream_old` is printed on
//! stderr and does not change the status. When stderr is the journal
//! (`JOURNAL_STREAM` set), every audit append is followed by an
//! `audit_head` line there.

use std::fs;
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pezate_fetch::fetch::{self, Outcome, Settings};
use pezate_fetch::https::Client;
use pezate_fetch::sources::{DebianTracker, HostOs};
use pezate_fetch::{event_kind, jitter, lock, sources, time};
use pezated_collect::audit;
use pezated_collect::collect::UsnDb;
use pezated_collect::os_support;

struct Args(Vec<(String, String)>);

impl Args {
    fn parse() -> Result<Self, String> {
        let mut out = Vec::new();
        let mut it = std::env::args().skip(1);
        while let Some(k) = it.next() {
            let name = k
                .strip_prefix("--")
                .ok_or_else(|| "arguments are --name value".to_string())?;
            let v = it.next().ok_or_else(|| format!("--{name} needs a value"))?;
            out.push((name.to_string(), v));
        }
        Ok(Args(out))
    }

    /// The last argument `--name`, never the environment.
    fn arg_only(&self, name: &str) -> Option<String> {
        self.0
            .iter()
            .rev()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
    }

    fn get(&self, name: &str) -> Option<String> {
        if let Some(v) = self.arg_only(name) {
            return Some(v);
        }
        let env = format!(
            "PEZATE_FETCH_{}",
            name.to_ascii_uppercase().replace('-', "_")
        );
        std::env::var(env).ok()
    }

    fn path(&self, name: &str, default: &str) -> PathBuf {
        PathBuf::from(self.get(name).unwrap_or_else(|| default.to_string()))
    }

    fn number(&self, name: &str, default: u64, min: u64, max: u64) -> Result<u64, String> {
        match self.get(name) {
            None => Ok(default),
            Some(v) => Some(v.as_str())
                .filter(|v| !v.is_empty() && v.len() <= 5 && v.bytes().all(|c| c.is_ascii_digit()))
                .and_then(|v| v.parse::<u64>().ok())
                .filter(|n| (min..=max).contains(n))
                .ok_or_else(|| format!("--{name} must be a whole number from {min} to {max}")),
        }
    }
}

fn clock() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn run() -> Result<u8, String> {
    let args = Args::parse()?;
    let uid = fs::metadata("/proc/self")
        .map_err(|_| "cannot read /proc/self")?
        .uid();
    let usn_db = match args.get(UsnDb::SETTING) {
        None => UsnDb::default(),
        Some(v) => {
            UsnDb::parse(&v).ok_or_else(|| format!("--{} must be on or off", UsnDb::SETTING))?
        }
    };
    let debian = match args.arg_only(DebianTracker::SETTING) {
        None => DebianTracker::default(),
        Some(v) => DebianTracker::parse(&v)
            .ok_or_else(|| format!("--{} must be on or off", DebianTracker::SETTING))?,
    };
    let interval_minutes = match args.get("debian-tracker-interval-minutes") {
        None => None,
        Some(_) => Some(args.number(
            "debian-tracker-interval-minutes",
            0,
            0,
            sources::DEBIAN_TRACKER_MAX_INTERVAL_MINUTES,
        )?),
    };
    let (interval, raised) = sources::debian_interval(interval_minutes);
    let os_root = PathBuf::from(
        args.arg_only("os-release-root")
            .unwrap_or_else(|| os_support::OS_RELEASE_ROOT.to_string()),
    );
    let os_owner = match args.arg_only("os-release-owner") {
        None => os_support::OS_RELEASE_OWNER,
        Some(v) => v
            .parse::<u32>()
            .map_err(|_| "--os-release-owner must be a uid".to_string())?,
    };
    let os = match os_support::read_os_release(os_support::OsReleaseAt {
        root: &os_root,
        owner: os_owner,
    }) {
        Ok(o) => HostOs::of_id(o.id.as_deref()),
        Err(code) => {
            eprintln!("pezate-fetch: os-release: {code}; the default sources are fetched");
            HostOs::Other
        }
    };
    let selection = sources::for_host(os, usn_db, debian, interval);
    let settings = Settings {
        input_dir: args.path("input-dir", "/var/lib/pezate-collect/input"),
        state_dir: args.path("state-dir", "/var/lib/pezate-collect/fetch"),
        machine_id: args.path("machine-id", "/etc/machine-id"),
        jitter_max_secs: args.number(
            "jitter-max-secs",
            jitter::DEFAULT_MAX_SECS,
            0,
            jitter::MAX_MAX_SECS,
        )?,
        timeout: Duration::from_secs(args.number(
            "timeout-secs",
            fetch::DEFAULT_TIMEOUT_SECS,
            10,
            3600,
        )?),
        uid,
        upstream_old_secs: 3600
            * args.number(
                "upstream-old-hours",
                fetch::DEFAULT_UPSTREAM_OLD_HOURS,
                fetch::UPSTREAM_OLD_HOURS.0,
                fetch::UPSTREAM_OLD_HOURS.1,
            )?,
        sources_off: selection.off.clone(),
    };
    // One run at a time, before anything is opened or sent: the lock of
    // the state directory, then that of the input directory, so that two
    // runs with different state directories still do not write the same
    // input. A lock file is opened only in a directory that passes the
    // same check as the run's.
    fetch::check_dir(&settings.state_dir, uid)
        .map_err(|c| format!("state directory {}: {c}", settings.state_dir.display()))?;
    fetch::check_dir(&settings.input_dir, uid)
        .map_err(|c| format!("input directory {}: {c}", settings.input_dir.display()))?;
    let _locks = match lock::take_all(&[&settings.state_dir, &settings.input_dir], uid)
        .map_err(|e| format!("lock: {e}"))?
    {
        lock::Locks::Held(f) => f,
        lock::Locks::Busy => {
            eprintln!("{}", lock::BUSY_LINE);
            return Ok(0);
        }
    };
    let log_path = args.path("audit-log", "/var/lib/pezate-collect/fetch/audit.jsonl");
    let log_name = log_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("-")
        .to_string();
    let opened = audit::open(
        &args.path(
            "audit-genesis",
            "/var/lib/pezate-collect/fetch/audit.genesis",
        ),
        &log_path,
        uid,
    )
    .map_err(|e| format!("audit log: {e}"))?;
    let mut log = opened.log;
    // Under systemd stderr goes to the journal.
    let journal = std::env::var_os("JOURNAL_STREAM").is_some();
    let mut append = |event: &'static str, data: serde_json::Value| -> Result<(), String> {
        log.append(&time::format_time(clock()), event, data)
            .map_err(|e| format!("audit log: {e}"))?;
        if journal {
            let _ = writeln!(
                std::io::stderr(),
                "{}",
                pezate_auditlog::journal_line(
                    "pezate-fetch",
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
        audit::record_created(g, &mut append)?;
    }
    if raised && os == HostOs::Debian && debian == DebianTracker::On {
        let asked = interval_minutes.unwrap_or(0).saturating_mul(60);
        eprintln!("pezate-fetch: debian-tracker-interval-minutes is below 60; 60 is used");
        append(
            event_kind::FETCH_INTERVAL_RAISED,
            serde_json::json!({"source": sources::DEBIAN_TRACKER.name(),
                   "setting": "debian-tracker-interval-minutes",
                   "asked_secs": asked, "used_secs": interval}),
        )?;
    }
    let client = Client::new().map_err(|_| "cannot set up the TLS client")?;
    let outcomes = fetch::run(
        &settings,
        &client,
        &selection.sources,
        &clock,
        &mut |d| std::thread::sleep(d),
        &mut append,
    )?;
    for o in &outcomes {
        match o {
            Outcome::Written {
                source,
                bytes,
                sha256,
            } => println!("{source}: {bytes} bytes written ({sha256})"),
            Outcome::Updated {
                source,
                files,
                deleted,
                remaining,
                complete,
                sha256,
            } => println!(
                "{source}: {files} records written, {deleted} deleted, {remaining} left, \
                 manifest {} ({sha256})",
                if *complete {
                    "complete"
                } else {
                    "not complete"
                }
            ),
            Outcome::NotModified { source } => println!("{source}: not modified"),
            Outcome::OlderCopy { source } => {
                println!("{source}: older than the file held; the file held is kept")
            }
            Outcome::Skipped { source } => println!("{source}: not due"),
            Outcome::UpstreamOld { source, age_hours } => eprintln!(
                "pezate-fetch: {source}: upstream_old (the newest entry is {age_hours} hours old)"
            ),
            Outcome::Failed { source, code, .. } => eprintln!("pezate-fetch: {source}: {code}"),
        }
    }
    let status = fetch::exit_status(&outcomes);
    Ok(status)
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(msg) => {
            eprintln!("pezate-fetch: {msg}");
            ExitCode::from(1)
        }
    }
}

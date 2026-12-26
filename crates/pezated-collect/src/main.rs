// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `pezated-collect`: read the source files in an input directory, check
//! them, and write normalised feeds for the planner.
//!
//! Every path comes from an argument `--name value` or, when absent, from
//! the environment variable `PEZATE_COLLECT_<NAME>` (upper case, `-` as
//! `_`), or else the default below. No network is used.
//!
//! | name | default |
//! |---|---|
//! | `input-dir` | none; required (holds `ubuntu-usn.json`, and `ubuntu-osv.manifest.json` with `ubuntu-osv/`; on a Debian host `debian-tracker.json.gz`; see [`pezated_collect::collect::run_at`]) |
//! | `feed-dir` | `/var/lib/pezate-collect/feeds` |
//! | `status-dir` | `/var/lib/pezate-collect/status` (holds `collect-status.json`, see [`pezated_collect::status`]) |
//! | `fetch-state-dir` | `/var/lib/pezate-collect/fetch` (the fetcher's `fetch-state.json`, read for how fresh each source is and to choose the input, see [`pezated_collect::freshness`]) |
//! | `scan-index-dir` | `/var/lib/pezate-collect/scan-index` (the scanner's OSV index `lang-osv.idx`, written from the fetcher's crates.io source; see [`pezated_collect::collect::run_lang_osv`]) |
//! | `audit-log` | `/var/lib/pezate-collect/audit.jsonl` |
//! | `audit-genesis` | `/var/lib/pezate-collect/audit.genesis` (a file holding `sha256:...`; made on the first start, see [`pezated_collect::audit`]) |
//! | `os-release-root` | `/`: `ID` and `VERSION_CODENAME` from `etc/os-release` below it, or `usr/lib/os-release` when that is a link or missing; no link is followed (see [`pezated_collect::os_support`]). Read once, first: the feed keeps `VERSION_CODENAME`'s release only; `ID` exactly `debian` with `VERSION_ID` and `VERSION_CODENAME` of Debian 12 or 13 reads the Debian tracker instead (see [`pezated_collect::collect::HostRelease`]) |
//! | `os-release-owner` | `0`: the uid that must own the os-release file |
//! | `distro-info-dir` | `/usr/share/distro-info` (`ubuntu.csv`, `debian.csv` from distro-info-data) |
//! | `usn-db` | `off`; `off` never reads `ubuntu-usn.json`, even when it is there, and reads the feed `ubuntu-usn` from the OSV input only; `on` reads it when the OSV input cannot be used (set the fetcher's `usn-db` to the same value); anything but `on` or `off` is a setup error (see [`pezated_collect::collect::UsnDb`]) |
//! | `warn-days` | `90`; warn this many days (1 to 730) before the end of OS support; outside that range is a setup error |
//! | `now` | the clock; `YYYY-MM-DDTHH:MM:SSZ`, the time written in the audit log |
//!
//! Exit status:
//!
//! | status | when |
//! |---|---|
//! | 0 | every feed written |
//! | 1 | bad setup (including an audit log or genesis missing while the other exists), or a failure on this host: the os-release file cannot be used (missing, a link, not root's, writable by others, too large, malformed; `release_refused` with the reader's code), or a feed, the OS support fact, the status file or the audit log could not be written (disk, permissions; `feed_failed`) |
//! | 2 | the data was refused: the host's `VERSION_CODENAME` is not a release the feed is made for, or is not set (`release_refused` with `release_unknown`); a source file was refused, among others for having no record for the host's release (`osv_release_empty`), or the feed made from it was refused when encoded, over a feed limit (`too_large`, `too_many_feed_records`) or failing its own checks (`feed_invalid`); `source_refused` with the code. The old feed is kept and the status file is still written |
//! | 3 | ([`pezated_collect::lock::EXIT_BUSY`]) another run holds the lock; nothing was read or written (see below) |
//! | 4 | ([`pezated_collect::collect::EXIT_FIRST_FILL`]) nothing is wrong: the first fill of the OSV input goes on (its manifest is not complete yet and its feed has never been written, `fetch_manifest_incomplete`; the status file says how far it has got), and that is the only source not written. Any other refusal gives 2 |
//!
//! A 1 wins over a 2 and a 4, and a 2 over a 4. Monitoring tells them apart by the status and the
//! code in the journal: a 1 is fixed by fixing the setup or the host, a
//! 2 means the host goes on with the old feed until a source is accepted.
//! The unit is started by the fetcher or by an administrator and is not
//! restarted, so a 2 is not retried before the next fetch.
//!
//! Only one run goes on at a time ([`pezated_collect::lock`]): first,
//! before the audit log is opened, a run takes an exclusive lock on
//! `collect.lock` in its state directory, the directory of `audit-log`
//! (which must be owned by the collector's user and not writable by
//! group or others; otherwise exit 1). A run that finds it held prints
//! a fixed line ([`pezated_collect::lock::BUSY_LINE`]) and exits 3: it
//! writes no feed, no status file and no audit line, and removes
//! nothing. The unit's `OnSuccess=` (on 0 and 4) does not start the
//! planner after such a run.
//!
//! When stderr is the journal (`JOURNAL_STREAM` set), every audit append
//! is followed by an `audit_head` line there.
//!
//! When the OSV source's index has stopped moving (`upstream_old`), one
//! line goes to stderr (the journal). It never changes the exit status.
//!
//! When the Debian tracker's feed is written, one more line on stdout
//! gives the counts of the issues with no fixed version for the host's
//! release; when the feed has no record at all, a line on stderr says
//! that this does not mean nothing is vulnerable.
//!
//! When notices were skipped as `too_many_cves` (one notice listing more
//! CVEs than a feed record may hold; the rest of its source is used),
//! one line per feed goes to stderr (the journal) with their count and
//! the first ids, as in the audit event `notices_skipped`, and, when
//! some are for a Linux kernel package, how many and that kernel fixes
//! may be missing from plans. It never changes the exit status either.
//!
//! When OSV records were over the fetcher's cap of one record and not
//! fetched (`record_too_large`, the manifest's `oversized`), one more
//! line per feed goes to stderr (the journal) with their count and the
//! first ids, on every run while they stay so, saying which ones are used
//! from an older copy and that kernel fixes may be missing. It never
//! changes the exit status.
//!
//! When the fetcher's crates.io source (`crates-io-osv.manifest.json`
//! with `crates-io-osv/`) is there, complete and vouched for, every run
//! also rewrites the scanner's index `lang-osv.idx` in `scan-index-dir`,
//! dated by the fetcher's last success of that source (see
//! [`pezated_collect::collect::run_lang_osv`]). When it is not there,
//! nothing is said; when it cannot be used or the index cannot be
//! written, one line goes to stderr (the journal) and the old index
//! stays. Neither ever changes the exit status or the feeds. What was
//! done is also kept in `collect-status.json` (`lang_osv_index`), for
//! `pezate status`.
//!
//! Every run also writes `os-support.json` in the feed directory (see
//! [`pezated_collect::os_support`]). When support is ending soon or has
//! ended, one warning line goes to stderr (the journal). It never changes
//! the exit status.
//!
//! Last, every run that got that far (a source refused or not) writes
//! `collect-status.json` in the status directory, for `pezate status`.

use std::fs;
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::process::ExitCode;

use pezate_plan_model::collect_status;
use pezated_collect::audit;
use pezated_collect::collect::{self, Outcome};
use pezated_collect::{fetch_files, lock, os_support};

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

    fn get(&self, name: &str) -> Option<String> {
        if let Some((_, v)) = self.0.iter().rev().find(|(k, _)| k == name) {
            return Some(v.clone());
        }
        let env = format!(
            "PEZATE_COLLECT_{}",
            name.to_ascii_uppercase().replace('-', "_")
        );
        std::env::var(env).ok()
    }

    fn path(&self, name: &str, default: &str) -> PathBuf {
        PathBuf::from(self.get(name).unwrap_or_else(|| default.to_string()))
    }
}

fn run() -> Result<u8, String> {
    let args = Args::parse()?;
    let input_dir = args
        .get("input-dir")
        .map(PathBuf::from)
        .ok_or("--input-dir is required (this version reads files only)")?;
    let feed_dir = args.path("feed-dir", "/var/lib/pezate-collect/feeds");
    let status_dir = args.path("status-dir", pezated_collect::status::STATUS_DIR);
    let ts = match args.get("now") {
        Some(s) if pezate_auditlog::is_timestamp(&s) => s,
        Some(_) => return Err("--now must be YYYY-MM-DDTHH:MM:SSZ".to_string()),
        None => pezated_collect::time::format_time(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| "clock before 1970")?
                .as_secs()
                .try_into()
                .map_err(|_| "clock out of range")?,
        ),
    };
    let usn_db = match args.get(collect::UsnDb::SETTING) {
        None => collect::UsnDb::default(),
        Some(v) => collect::UsnDb::parse(&v)
            .ok_or_else(|| format!("--{} must be on or off", collect::UsnDb::SETTING))?,
    };
    let warn_days = match args.get("warn-days") {
        None => os_support::WARN_DAYS,
        Some(v) => Some(v.as_str())
            .filter(|v| !v.is_empty() && v.len() <= 4 && v.bytes().all(|c| c.is_ascii_digit()))
            .and_then(|v| v.parse::<i64>().ok())
            .filter(|n| (os_support::MIN_WARN_DAYS..=os_support::MAX_WARN_DAYS).contains(n))
            .ok_or_else(|| {
                format!(
                    "--warn-days must be a whole number from {} to {}",
                    os_support::MIN_WARN_DAYS,
                    os_support::MAX_WARN_DAYS
                )
            })?,
    };
    let uid = fs::metadata("/proc/self")
        .map_err(|_| "cannot read /proc/self")?
        .uid();
    let log_path = args.path("audit-log", "/var/lib/pezate-collect/audit.jsonl");
    // One run at a time, before the audit log is opened and before any
    // file is written or removed: the lock in the state directory (the
    // audit log's). A lock file is opened only in a directory owned by
    // this user and not writable by others.
    let state_dir = lock::state_dir(&log_path);
    lock::check_dir(&state_dir, uid)
        .map_err(|c| format!("state directory {}: {c}", state_dir.display()))?;
    let _lock = match lock::take(&state_dir, uid).map_err(|e| format!("lock: {e}"))? {
        lock::Lock::Held(f) => f,
        lock::Lock::Busy => {
            eprintln!("{}", lock::BUSY_LINE);
            return Ok(lock::EXIT_BUSY);
        }
    };
    let log_name = log_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("-")
        .to_string();
    let opened = audit::open(
        &args.path("audit-genesis", "/var/lib/pezate-collect/audit.genesis"),
        &log_path,
        uid,
    )
    .map_err(|e| format!("audit log: {e}"))?;
    let mut log = opened.log;
    // Under systemd stderr goes to the journal.
    let journal = std::env::var_os("JOURNAL_STREAM").is_some();
    let mut audit = |event: &'static str, data: serde_json::Value| -> Result<(), String> {
        log.append(&ts, event, data)
            .map_err(|e| format!("audit log: {e}"))?;
        if journal {
            let _ = writeln!(
                std::io::stderr(),
                "{}",
                audit::journal_line(&log_name, &log, event)
            );
        }
        Ok(())
    };
    if let Some(g) = &opened.created {
        audit::record_created(g, &mut audit)?;
    }
    // The host's release first, read once: only it is kept in the feed,
    // and the OS support fact below names the same.
    let os_root = args.path("os-release-root", os_support::OS_RELEASE_ROOT);
    let os_owner = match args.get("os-release-owner") {
        Some(u) => u
            .parse::<u32>()
            .map_err(|_| "--os-release-owner must be a uid".to_string())?,
        None => os_support::OS_RELEASE_OWNER,
    };
    let os = os_support::read_os_release(os_support::OsReleaseAt {
        root: &os_root,
        owner: os_owner,
    });
    let release = collect::HostRelease::of(&os);
    let fetch_state_dir = args.path("fetch-state-dir", fetch_files::FETCH_STATE_DIR);
    let ran = collect::run_at(
        &collect::RunAt {
            input: &input_dir,
            feed: &feed_dir,
            fetch_state: &fetch_state_dir,
            uid,
            now: &ts,
            usn_db,
            release: &release,
        },
        &mut audit,
    )?;
    if let Some(u) = &ran.upstream_old {
        let _ = writeln!(
            std::io::stderr(),
            "pezated-collect: ubuntu-osv: upstream_old (the newest index entry, {}, is {} hours old; limit {} hours)",
            u.index_modified, u.age_hours, u.limit_hours
        );
    }
    let mut osv_note = ran.osv_note();
    let outcomes = ran.outcomes;
    let today = ts.get(..10).ok_or("bad time")?;
    let fact = collect::run_os_support_read(
        os,
        &args.path("distro-info-dir", os_support::DISTRO_INFO_DIR),
        &feed_dir,
        today,
        warn_days,
        &mut audit,
    )?;
    // The scanner's index from the crates.io records, after the feed: it
    // never changes the feed or the exit status.
    let index_dir = args.path("scan-index-dir", "/var/lib/pezate-collect/scan-index");
    osv_note.lang_index = collect::run_lang_osv(
        &collect::LangOsvAt {
            input: &input_dir,
            fetch_state: &fetch_state_dir,
            index_dir: &index_dir,
            uid,
            now: &ts,
        },
        &mut audit,
    )?;
    match &osv_note.lang_index {
        None => {}
        Some(collect::LangOsvIndex::Written { lines, sha256, .. }) => {
            println!("lang-osv index: {lines} records written ({sha256})");
        }
        Some(collect::LangOsvIndex::Refused { code }) => {
            eprintln!("pezated-collect: lang-osv index: not written: {code}");
        }
    }
    // Once per run, after the files opened through pezate-safe-open (the
    // OSV records and the os-release file).
    collect::run_openat2_fallback(pezate_safe_open::fallback_used(), &mut audit)?;
    if let Some(line) = os_support::warning_line(&fact, journal) {
        let _ = writeln!(std::io::stderr(), "{line}");
    }
    let mut status = 0;
    for o in &outcomes {
        match o {
            Outcome::Written {
                source,
                feed_sha256,
                records,
                skipped,
                too_large,
                ..
            } => {
                println!("{source}: {records} records written ({feed_sha256})");
                // To the journal: the ids are checked advisory ids.
                if let Some(text) = skipped.journal_text() {
                    eprintln!("pezated-collect: {source}: {text}");
                }
                if let Some(text) = too_large.journal_text() {
                    eprintln!("pezated-collect: {source}: {text}");
                }
            }
            Outcome::Refused {
                source,
                input,
                code,
            } => {
                if input == source {
                    eprintln!("{source}: refused: {code}");
                } else {
                    eprintln!("{source}: refused: {code} (input {input})");
                }
                if status == 0 {
                    status = 2;
                }
            }
            Outcome::Failed { source, code } => {
                eprintln!("pezated-collect: feed {source}: {code}");
                status = 1;
            }
        }
    }
    if let Some(c) = &osv_note.debian {
        println!(
            "{}: {} {} (not_fixed={} no_dsa={} postponed={} ignored={} undetermined={}; not_affected={} temp={})",
            collect_status::DEBIAN_FEED,
            c.open(),
            collect_status::DEBIAN_NOT_FIXED,
            c.not_fixed,
            c.no_dsa,
            c.postponed,
            c.ignored,
            c.undetermined,
            c.not_affected,
            c.temp
        );
        if c.skipped_keys > 0 {
            println!(
                "{}: {} keys not known were skipped",
                collect_status::DEBIAN_FEED,
                c.skipped_keys
            );
        }
        if c.unreadable_fixed > 0 {
            println!(
                "{}: {} fixed versions not readable were read as not fixed",
                collect_status::DEBIAN_FEED,
                c.unreadable_fixed
            );
        }
        let none = outcomes.iter().any(|o| {
            matches!(o, Outcome::Written { source, records: 0, .. }
                     if *source == collect_status::DEBIAN_FEED)
        });
        if none {
            eprintln!(
                "pezated-collect: {}: {}",
                collect_status::DEBIAN_FEED,
                collect_status::DEBIAN_NO_FIXED_VERSION
            );
        }
    }
    let dirs = collect::StatusDirs {
        status: &status_dir,
        input: &input_dir,
        fetch_state: &fetch_state_dir,
    };
    let written = collect::run_status_osv(
        &dirs,
        uid,
        &ts,
        &outcomes,
        &osv_note,
        Some(&fact),
        &mut audit,
    )?;
    Ok(collect::exit_status(status, &outcomes, written.as_ref()))
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(msg) => {
            eprintln!("pezated-collect: {msg}");
            ExitCode::from(1)
        }
    }
}

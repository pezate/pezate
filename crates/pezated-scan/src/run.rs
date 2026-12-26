// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! One run of the scanner, as the `pezated-scan` binary does it.
//!
//! 1. log `scan_started`;
//! 2. read `[scan]` of `pezate.toml` (no link, owned by the trusted
//!    owner, not writable by group or others; a missing file is the
//!    defaults) and turn it into places ([`places_from_config`]);
//! 3. read dpkg's registry ([`Registry::read`]) and walk the places
//!    ([`scan`]);
//! 4. read the pip ledger and take what it knows out of the unmanaged
//!    count ([`crate::ledger`]);
//! 5. read and parse every ELF candidate ([`read_elf`]), within a byte
//!    budget for the run, the parser in a child process
//!    ([`crate::elfchild`]);
//! 6. compare with the previous run's index ([`crate::previous`]), and
//!    match the dependency lists embedded in unmanaged ELF files and in
//!    pezate's own package files against the collector's OSV index
//!    ([`crate::osvindex`], read before the ELF parser child starts);
//! 7. write the facts, the summary and, last, the status file
//!    ([`crate::output`]), each atomically ([`write_atomic`]), then this
//!    run's index (a failure there is logged, not fatal: the next run
//!    then compares with an older index or none);
//! 8. log `scan_finished` with the counts, or `scan_failed` with a code.
//!
//! A run whose walk or reads were cut by a cap is `truncated`: its files
//! are written as for `ok`. A failure writes only the status file (when
//! its directory is usable), with `result` `failed` and the code; the
//! facts and summary of the last good run are left as they were.
//!
//! The audit events carry codes and counts only, never a path or a name.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use rustix::fs::{self as rfs, Mode, OFlags};
use serde_json::{json, Map, Value};

use crate::elfchild::{self, ElfChild};
use crate::elfread::{self, read_elf, ElfRead};
use crate::osvindex::{self, FactOsv, IndexState, OsvRun, OwnCheck};
use crate::output::{self, result, RunResult, SummaryCounts};
use crate::previous::{self, Diff};
use crate::write::write_atomic;
use crate::{
    ledger, places_from_config, scan, Fact, Kind, Limits, MergedUsr, PipLedger, PipLimits,
    Registry, RegistryLimits,
};

/// The audit event at the start of a run.
pub const SCAN_STARTED: &str = "scan_started";
/// The audit event at the end of a run that wrote its files.
pub const SCAN_FINISHED: &str = "scan_finished";
/// The audit event of a run that failed.
pub const SCAN_FAILED: &str = "scan_failed";

/// The failure codes of a run.
pub mod codes {
    /// `pezate.toml` could not be read (the reason is in the audit log).
    pub const CONFIG_UNREADABLE: &str = "config_unreadable";
    /// `pezate.toml` does not validate (the code is in the audit log).
    pub const CONFIG_INVALID: &str = "config_invalid";
    /// The root directory could not be opened.
    pub const ROOT_UNREADABLE: &str = "root_unreadable";
    /// The state directory or one of its directories is missing, a link
    /// or not a directory, and could not be made.
    pub const STATE_DIR_UNUSABLE: &str = "state_dir_unusable";
    /// The facts file could not be written.
    pub const WRITE_FACTS_FAILED: &str = "write_facts_failed";
    /// The summary file could not be written.
    pub const WRITE_SUMMARY_FAILED: &str = "write_summary_failed";
    /// The status file could not be written.
    pub const WRITE_STATUS_FAILED: &str = "write_status_failed";
    /// An audit line could not be appended.
    pub const AUDIT_FAILED: &str = "audit_failed";

    /// Every code above.
    pub const ALL: &[&str] = &[
        CONFIG_UNREADABLE,
        CONFIG_INVALID,
        ROOT_UNREADABLE,
        STATE_DIR_UNUSABLE,
        WRITE_FACTS_FAILED,
        WRITE_SUMMARY_FAILED,
        WRITE_STATUS_FAILED,
        AUDIT_FAILED,
    ];
}

/// pezate's own package name.
pub const OWN_PACKAGE: &str = "pezate";
/// The bytes the md5sums check of pezate's own package may read.
pub const OWN_BUDGET: u64 = 1024 * 1024 * 1024;
/// The largest dpkg file list of pezate's own package read.
const OWN_LIST_MAX: usize = 4 * 1024 * 1024;

/// The settings of a run.
#[derive(Debug, Clone)]
pub struct Settings {
    /// The root walked (`/`).
    pub root: PathBuf,
    /// The directory that stands for `/etc/pezate` (it is that in
    /// production), absolute.
    pub config_dir: String,
    /// The state directory (`/var/lib/pezate-scan`), holding
    /// [`output::FACTS_DIR`], [`output::SUMMARY_DIR`] and
    /// [`output::STATUS_DIR`].
    pub state_dir: PathBuf,
    /// dpkg's admin directory as seen from the root (`/var/lib/dpkg`).
    pub admindir: PathBuf,
    /// The owner of the configuration and the registry, and the owner
    /// whose files are not "writable by others" (root, 0).
    pub trusted_uid: u32,
    /// The walk's limits ([`Limits::trusted_uid`] is set from
    /// [`Settings::trusted_uid`]).
    pub limits: Limits,
    /// The registry's limits.
    pub registry_limits: RegistryLimits,
    /// The pip ledger's limits.
    pub pip_limits: PipLimits,
    /// Bytes read from ELF candidates in one run, at most.
    pub elf_budget: u64,
    /// The ELF parser child ([`crate::elfchild`]).
    pub elf_child: elfchild::Config,
    /// The directory of the collector's OSV index
    /// ([`osvindex::DEFAULT_DIR`]), absolute. It is not below the root.
    pub osv_index_dir: PathBuf,
    /// The collector's uid, the owner of the index; `None` when it is not
    /// known (the index is then refused).
    pub osv_index_owner: Option<u32>,
    /// pezate's own package: its ELF files are matched too.
    pub own_package: String,
    /// Bytes the md5sums check of [`Settings::own_package`] may read.
    pub own_budget: u64,
}

impl Settings {
    /// The production settings below `state_dir`.
    pub fn new(state_dir: PathBuf) -> Settings {
        Settings {
            root: PathBuf::from("/"),
            config_dir: "/etc/pezate".to_string(),
            state_dir,
            admindir: PathBuf::from("/var/lib/dpkg"),
            trusted_uid: 0,
            limits: Limits::default(),
            registry_limits: RegistryLimits::default(),
            pip_limits: PipLimits::default(),
            elf_budget: elfread::DEFAULT_BUDGET,
            elf_child: elfchild::Config::default(),
            osv_index_dir: PathBuf::from(osvindex::DEFAULT_DIR),
            osv_index_owner: None,
            own_package: OWN_PACKAGE.to_string(),
            own_budget: OWN_BUDGET,
        }
    }
}

/// A run that wrote its files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Done {
    /// [`result::OK`] or [`result::TRUNCATED`].
    pub result: &'static str,
    /// The counts written to the summary and the status file.
    pub counts: SummaryCounts,
    /// `missing`, `refused` or `read`: the previous run's index.
    pub previous: &'static str,
    /// The comparison with the previous run (all zero without one).
    pub diff: Diff,
    /// Facts known to a pip `RECORD` (not counted as unmanaged).
    pub pip_known: u64,
    /// This run's index was written.
    pub index_written: bool,
    /// `missing`, `refused` or `read`: the collector's OSV index.
    pub osv_index: &'static str,
    /// The index read is stale ([`osvindex::Index::stale_at`]): no file
    /// is checked against it.
    pub osv_index_stale: bool,
    /// Files with at least one OSV match.
    pub osv_files_matched: u64,
}

/// A run that failed, with a code of [`codes`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failed {
    /// The code.
    pub code: &'static str,
    /// The reason under the code (a reader's or validator's code), if
    /// any.
    pub reason: Option<&'static str>,
    /// A fixed English sentence that says how to fix it
    /// ([`pezate_config::Error::hint`]), when there is one.
    pub hint: Option<&'static str>,
}

impl Failed {
    /// The error output: the code, then the reason, then the hint, each
    /// after `": "` (`config_invalid: replaced_key: <hint>`). The codes
    /// come first, so log matching on them keeps working; the hint is
    /// added only when there is one.
    pub fn message(&self) -> String {
        let mut s = self.code.to_string();
        for part in [self.reason, self.hint].into_iter().flatten() {
            s.push_str(": ");
            s.push_str(part);
        }
        s
    }
}

fn failed(code: &'static str) -> Failed {
    Failed {
        code,
        reason: None,
        hint: None,
    }
}

/// The audit sink: an event name and its data object.
pub type Audit<'a> = dyn FnMut(&'static str, Value) -> Result<(), String> + 'a;

/// One run (see the module documentation). `clock` gives seconds since
/// 1970.
pub fn run(s: &Settings, clock: &dyn Fn() -> i64, audit: &mut Audit<'_>) -> Result<Done, Failed> {
    let started = output::format_time(clock());
    audit(SCAN_STARTED, json!({})).map_err(|_| failed(codes::AUDIT_FAILED))?;
    let dirs = state_dirs(&s.state_dir);
    match scan_and_write(s, &started, clock, dirs.as_ref()) {
        Ok(done) => {
            let mut data = Map::new();
            data.insert("result".into(), Value::from(done.result));
            data.extend(done.counts.to_map());
            data.insert("previous".into(), Value::from(done.previous));
            let read = done.previous == "read";
            let n = |v: u64| if read { Value::from(v) } else { Value::Null };
            data.insert("new".into(), n(done.diff.new));
            data.insert("new_unmanaged".into(), n(done.diff.new_unmanaged));
            data.insert("changed".into(), n(done.diff.changed));
            data.insert("changed_unmanaged".into(), n(done.diff.changed_unmanaged));
            data.insert("pip_known".into(), Value::from(done.pip_known));
            data.insert("index_written".into(), Value::from(done.index_written));
            data.insert("osv_index".into(), Value::from(done.osv_index));
            data.insert("osv_index_stale".into(), Value::from(done.osv_index_stale));
            data.insert(
                "osv_files_matched".into(),
                Value::from(done.osv_files_matched),
            );
            audit(SCAN_FINISHED, Value::Object(data)).map_err(|_| failed(codes::AUDIT_FAILED))?;
            Ok(done)
        }
        Err(f) => {
            if let Ok(d) = &dirs {
                let bytes = output::status_json(
                    &started,
                    &output::format_time(clock()),
                    result::FAILED,
                    Some(f.code),
                    None,
                    None,
                );
                let _ = write_atomic(&d.status, output::STATUS_FILE, &bytes, output::STATUS_MODE);
            }
            let _ = audit(SCAN_FAILED, json!({"code": f.code, "reason": f.reason}));
            Err(f)
        }
    }
}

/// The three result directories.
struct Dirs {
    facts: PathBuf,
    summary: PathBuf,
    status: PathBuf,
}

/// The result directories below `state`, made when missing (the
/// packaging makes them, with their groups; one made here gets the
/// scanner's own group). A link or anything but a directory is refused.
fn state_dirs(state: &Path) -> Result<Dirs, Failed> {
    let is_dir = |p: &Path| {
        std::fs::symlink_metadata(p)
            .map(|m| m.file_type().is_dir())
            .unwrap_or(false)
    };
    if !is_dir(state) {
        return Err(failed(codes::STATE_DIR_UNUSABLE));
    }
    let one = |name: &str, mode: u32| -> Result<PathBuf, Failed> {
        let p = state.join(name);
        match std::fs::symlink_metadata(&p) {
            Ok(m) if m.file_type().is_dir() => Ok(p),
            Ok(_) => Err(failed(codes::STATE_DIR_UNUSABLE)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
                std::fs::DirBuilder::new()
                    .mode(0o700)
                    .create(&p)
                    .and_then(|()| {
                        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode))
                    })
                    .map_err(|_| failed(codes::STATE_DIR_UNUSABLE))?;
                Ok(p)
            }
            Err(_) => Err(failed(codes::STATE_DIR_UNUSABLE)),
        }
    };
    Ok(Dirs {
        facts: one(output::FACTS_DIR, 0o750)?,
        summary: one(output::SUMMARY_DIR, 0o750)?,
        status: one(output::STATUS_DIR, 0o755)?,
    })
}

/// The configuration below `config_dir`, or the defaults when the file
/// is missing.
fn config(s: &Settings) -> Result<pezate_config::Config, Failed> {
    use pezate_config::secret_file::{read_in, Rule};
    let bytes = match read_in(
        &s.config_dir,
        "/etc/pezate/pezate.toml",
        s.trusted_uid,
        Rule::Plain,
        pezate_config::MAX_BYTES as u64,
    ) {
        Ok(b) => b,
        Err("not_found") => Vec::new(),
        Err(reason) => {
            return Err(Failed {
                code: codes::CONFIG_UNREADABLE,
                reason: Some(reason),
                hint: None,
            })
        }
    };
    pezate_config::parse(&bytes).map_err(|e| Failed {
        code: codes::CONFIG_INVALID,
        reason: Some(e.code),
        hint: e.hint(),
    })
}

fn scan_and_write(
    s: &Settings,
    started: &str,
    clock: &dyn Fn() -> i64,
    dirs: Result<&Dirs, &Failed>,
) -> Result<Done, Failed> {
    let dirs = dirs.map_err(Clone::clone)?;
    let cfg = config(s)?;
    let places = places_from_config(&cfg.scan);
    let rootfd = rfs::open(
        &s.root,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| failed(codes::ROOT_UNREADABLE))?;
    let registry = Registry::read(&s.root, &s.admindir, s.trusted_uid, &s.registry_limits);
    let limits = Limits {
        trusted_uid: s.trusted_uid,
        ..s.limits
    };
    let mut report = scan(&s.root, &places, &registry, &limits);
    if report.root_unreadable {
        return Err(failed(codes::ROOT_UNREADABLE));
    }
    let pip = PipLedger::read(&s.root, s.trusted_uid, &s.pip_limits);
    let pip_applied = ledger::apply(&mut report, &pip);
    let mut budget = s.elf_budget;
    let mut budget_reached = false;
    // The previous index is read before the ELF parser child exists: the
    // child runs as the same user with the same writable state directory,
    // so a compromised child must not be able to shape what this run
    // compares with.
    let prev = previous::read(&s.state_dir, rustix::process::geteuid().as_raw());
    let osv_index = osvindex::read(&s.osv_index_dir, s.osv_index_owner);
    let mut child = ElfChild::new(s.elf_child.clone());
    let elf: Vec<Option<ElfRead>> = report
        .facts
        .iter()
        .map(|f| {
            (f.kind == Kind::Elf).then(|| {
                let r = read_elf(&rootfd, f, &mut budget, &mut child);
                if r == ElfRead::Unread(elfread::codes::ELF_BUDGET) {
                    budget_reached = true;
                }
                r
            })
        })
        .collect();
    drop(child);
    // The ELF reads open files the same way as the walk.
    report.walk_fallback |= pezate_safe_open::fallback_used();
    let walk_truncated = report.truncated() || budget_reached;
    let (since, diff) = previous::compare(
        &prev,
        &report.facts,
        &elf,
        |f| matches!(f.kind, Kind::Elf | Kind::Shebang) && f.ledger.is_none(),
        walk_truncated,
    );
    let osv = match_osv(s, &rootfd, &report.facts, &elf, osv_index, clock());
    let finished = output::format_time(clock());
    let run = RunResult {
        started_at: started.to_string(),
        finished_at: finished.clone(),
        registry: &registry,
        report: &report,
        elf: &elf,
        elf_budget_reached: budget_reached,
        pip: &pip,
        pip_applied,
        previous: &prev,
        since: &since,
        diff,
    };
    let (facts, left_out) = output::facts_json_with(&run, Some(&osv));
    let truncated = run.truncated() || left_out;
    let counts = SummaryCounts::of(&report, &registry, truncated);
    let code = if truncated {
        result::TRUNCATED
    } else {
        result::OK
    };
    write_atomic(&dirs.facts, output::FACTS_FILE, &facts, output::FACTS_MODE)
        .map_err(|_| failed(codes::WRITE_FACTS_FAILED))?;
    write_atomic(
        &dirs.summary,
        output::SUMMARY_FILE,
        &output::summary_json(&finished, counts),
        output::SUMMARY_MODE,
    )
    .map_err(|_| failed(codes::WRITE_SUMMARY_FAILED))?;
    write_atomic(
        &dirs.status,
        output::STATUS_FILE,
        &output::status_json(
            started,
            &finished,
            code,
            None,
            Some(counts),
            Some(report.walk_fallback),
        ),
        output::STATUS_MODE,
    )
    .map_err(|_| failed(codes::WRITE_STATUS_FAILED))?;
    let index = previous::index_bytes(&finished, truncated, &report.facts, &elf);
    let index_written = write_atomic(
        &s.state_dir,
        previous::INDEX_FILE,
        &index,
        previous::INDEX_MODE,
    )
    .is_ok();
    Ok(Done {
        result: code,
        counts,
        previous: prev.state(),
        diff,
        pip_known: pip_applied.pip,
        index_written,
        osv_index: osv.index.state(),
        osv_index_stale: osv.index_stale,
        osv_files_matched: osv.files_matched(),
    })
}

/// dpkg's architecture name of this build, for the multi-arch name of a
/// package's info files (the plain name is tried as well).
fn dpkg_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" => "i386",
        "arm" => "armhf",
        "powerpc64" => "ppc64el",
        other => other,
    }
}

/// The paths of `package`'s dpkg file list (normalized for merged
/// `/usr`), read as the registry reads it: no link, owned by the trusted
/// owner, not writable by group or others. Empty when it cannot be read.
fn own_paths(s: &Settings, merged: &MergedUsr) -> HashSet<Vec<u8>> {
    let info = s
        .root
        .join(s.admindir.strip_prefix("/").unwrap_or(&s.admindir))
        .join("info");
    let names = [
        format!("{}:{}.list", s.own_package, dpkg_arch()),
        format!("{}.list", s.own_package),
    ];
    for n in names {
        if let Ok(b) = pezate_pkgverify::read_trusted(&info.join(n), s.trusted_uid, OWN_LIST_MAX) {
            return b
                .split(|c| *c == b'\n')
                .filter(|l| l.starts_with(b"/"))
                .map(|l| merged.normalize(l))
                .collect();
        }
    }
    HashSet::new()
}

/// Match the embedded dependency lists of unmanaged ELF files and of
/// pezate's own package files against the index. Other packaged files
/// are not matched: their distribution tracks them (and patches without
/// changing the upstream version). `now` is the scan time, against
/// which the index's age is taken ([`osvindex::Index::stale_at`]).
fn match_osv<Fd: std::os::fd::AsFd>(
    s: &Settings,
    rootfd: Fd,
    facts: &[Fact],
    elf: &[Option<ElfRead>],
    index: IndexState,
    now: i64,
) -> OsvRun {
    let index_age = index.index().map(|x| x.age_at(now));
    let index_stale = index.index().is_some_and(|x| x.stale_at(now));
    let lists = |i: usize| match elf.get(i) {
        Some(Some(ElfRead::Parsed(f))) if !f.embedded.is_empty() => Some(&f.embedded),
        _ => None,
    };
    let has_lists = (0..facts.len()).any(|i| lists(i).is_some());
    let own = if has_lists {
        own_paths(s, &MergedUsr::detect(rootfd))
    } else {
        HashSet::new()
    };
    let mut own_files = 0u64;
    let out: Vec<Option<FactOsv>> = facts
        .iter()
        .enumerate()
        .map(|(i, f)| {
            let l = lists(i)?;
            let own_package = f.registered && own.contains(&f.path);
            if f.ledger.is_some() && !own_package {
                return None;
            }
            if own_package {
                own_files += 1;
            }
            Some(FactOsv {
                own_package,
                matches: index.index().map(|x| x.match_file(l)),
                complete: l.iter().all(|e| e.problems.is_empty()),
                index_stale,
            })
        })
        .collect();
    let own = (own_files > 0).then(|| {
        let info = s
            .root
            .join(s.admindir.strip_prefix("/").unwrap_or(&s.admindir))
            .join("info");
        let v = pezate_pkgverify::Verify {
            dpkg_info: &info,
            root: &s.root,
            owner: s.trusted_uid,
            max_files: 100_000,
            max_first: 0,
            use_openat2: true,
        };
        let mut budget = s.own_budget;
        let r = pezate_pkgverify::check_package(&v, &s.own_package, dpkg_arch(), &mut budget);
        OwnCheck {
            package: s.own_package.clone(),
            verdict: match r.verdict {
                pezate_pkgverify::Verdict::Unchanged => "unchanged",
                pezate_pkgverify::Verdict::Changed => "changed",
                pezate_pkgverify::Verdict::Unknown => "unknown",
            },
            files: own_files,
        }
    });
    OsvRun {
        index,
        facts: out,
        own,
        index_age,
        index_stale,
    }
}

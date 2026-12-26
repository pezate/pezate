// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The three result files of a run, and how paths are written in them.
//!
//! | File | Format | Mode | Holds |
//! |---|---|---|---|
//! | `admin/scan-facts.json` | [`FACTS_FORMAT`] | 0640 | every fact, place and count |
//! | `plan/scan-summary.json` | [`SUMMARY_FORMAT`] | 0640 | counts and flags only |
//! | `status/scan-status.json` | [`STATUS_FORMAT`] | 0644 | times, the result code and the counts |
//!
//! The paths are below the state directory. Each directory gets its group
//! from the packaging (setgid): the facts are for administrators, the
//! summary for the planner, the status for everyone. Each file is one
//! JSON object on one line, followed by a newline.
//!
//! # Paths as text
//!
//! Paths are bytes and are never decoded. In the facts file every path
//! (and every other byte string: an ELF interpreter, a `DT_NEEDED` name)
//! is written as an ASCII string ([`PATH_ENCODING`]): the bytes from
//! space to `~` stand for themselves, except the backslash, which is
//! written `\\`; every other byte is written `\xNN` with two lowercase
//! hex digits. [`escape`] and [`unescape`] are exact inverses.
//!
//! # What the summary and the status hold
//!
//! No path, file name, build-id or package name: only the numbers and
//! flags of [`SummaryCounts`], the times and the result code.
//! `packages_changed` is an empty list until the package integrity check
//! is added.
//!
//! # Embedded dependency lists and OSV
//!
//! The facts file says, for each ELF file, which dependency lists it
//! embeds (ecosystem, the number of packages and the problem codes; not
//! the packages themselves), and, for an unmanaged
//! file or one of pezate's own, the OSV matches ([`crate::osvindex`]):
//! `"osv": {"checked": ..., "reason": ..., "matches": [...],
//! "malicious": [...]}`. `matches` are the advisories; `malicious` the
//! records of the OpenSSF Malicious Packages form (a crate version listed
//! as malicious, [`crate::osvindex::is_malicious_id`]), with the same
//! members (`id`, `ecosystem`, `name`, `version`; no summary or details),
//! each list capped with its own `*_truncated`. They are reported, never
//! acted on.
//! `checked` false means the file is not known to be clear, with the
//! `reason`: `osv_index_not_read` (the index is missing or refused, so
//! nothing was looked up), `osv_index_stale` (the index is older than
//! seven days, or dated in the future, at the scan: the matches are
//! listed, but advisories published since may be missing) or
//! `deps_list_incomplete` (a list could not be read in full: the matches
//! of what was read are listed, but no match does not mean "not
//! affected"), the first that applies. The top-level `osv` object holds
//! the index state, its `reason` (the refusal code, or `osv_index_stale`
//! when the index read is stale), `age_secs` (seconds from
//! `generated_at` to the scan, negative when in the future; `null` when
//! the index was not read), `stale` and the counts (`files_matched` and
//! `matches` of advisories, `files_malicious` and `malicious` of the
//! malicious packages records). The summary and
//! the status file do not change: no module name reaches them.

use std::fmt::Write as _;

use serde_json::{json, Map, Value};

use crate::deps::Embedded;
use crate::elf::{Class, Endian, FileType};
use crate::elfread::ElfRead;
use crate::ledger::{Applied, PipLedger};
use crate::osvindex::{FactOsv, IndexState, OsvRun};
use crate::previous::{Diff, Previous, Since};
use crate::{Fact, Registry, ScanReport};

/// `format` of the facts file.
pub const FACTS_FORMAT: &str = "pezate-scan-facts/1";
/// `format` of the summary file.
pub const SUMMARY_FORMAT: &str = "pezate-scan-summary/1";
/// `format` of the status file.
pub const STATUS_FORMAT: &str = "pezate-scan-status/1";
/// `path_encoding` of the facts file (see the module documentation).
pub const PATH_ENCODING: &str = "ascii-backslash-x";

/// Name of the facts file, in [`FACTS_DIR`].
pub const FACTS_FILE: &str = "scan-facts.json";
/// Name of the summary file, in [`SUMMARY_DIR`].
pub const SUMMARY_FILE: &str = "scan-summary.json";
/// Name of the status file, in [`STATUS_DIR`].
pub const STATUS_FILE: &str = "scan-status.json";
/// The facts' directory below the state directory.
pub const FACTS_DIR: &str = "admin";
/// The summary's directory below the state directory.
pub const SUMMARY_DIR: &str = "plan";
/// The status' directory below the state directory.
pub const STATUS_DIR: &str = "status";

/// Mode of the facts file.
pub const FACTS_MODE: u32 = 0o640;
/// Mode of the summary file.
pub const SUMMARY_MODE: u32 = 0o640;
/// Mode of the status file.
pub const STATUS_MODE: u32 = 0o644;

/// Largest facts file. Facts past it are left out and the run is
/// truncated.
pub const MAX_FACTS_BYTES: usize = 64 * 1024 * 1024;
/// Room kept in [`MAX_FACTS_BYTES`] for everything but the facts.
const FACTS_HEAD_ROOM: usize = 4 * 1024 * 1024;
/// Largest summary file.
pub const MAX_SUMMARY_BYTES: usize = 64 * 1024;
/// Largest status file.
pub const MAX_STATUS_BYTES: usize = 64 * 1024;

/// The result codes of a run.
pub mod result {
    /// Everything was walked within the caps.
    pub const OK: &str = "ok";
    /// A cap left something out; the files are still written.
    pub const TRUNCATED: &str = "truncated";
    /// The run failed; only the status file is written, with a code.
    pub const FAILED: &str = "failed";
}

/// `bytes` as an ASCII string (see the module documentation).
pub fn escape(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        match b {
            b'\\' => out.push_str("\\\\"),
            0x20..=0x7e => out.push(char::from(b)),
            _ => {
                let _ = write!(out, "\\x{b:02x}");
            }
        }
    }
    out
}

/// The bytes of a string written by [`escape`], or `None` when it is not
/// one: a byte outside space to `~`, a backslash not followed by `\` or
/// `x` and two lowercase hex digits, or `\xNN` of a byte from space to
/// `~` (those have their own form, the backslash `\\`).
pub fn unescape(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if !(0x20..=0x7e).contains(&c) {
            return None;
        }
        if c != b'\\' {
            out.push(c);
            i += 1;
            continue;
        }
        match b.get(i + 1) {
            Some(b'\\') => {
                out.push(b'\\');
                i += 2;
            }
            Some(b'x') => {
                let hex = |c: u8| match c {
                    b'0'..=b'9' => Some(c - b'0'),
                    b'a'..=b'f' => Some(c - b'a' + 10),
                    _ => None,
                };
                let hi = hex(*b.get(i + 2)?)?;
                let lo = hex(*b.get(i + 3)?)?;
                let v = hi * 16 + lo;
                if (0x20..=0x7e).contains(&v) {
                    return None;
                }
                out.push(v);
                i += 4;
            }
            _ => return None,
        }
    }
    Some(out)
}

/// `YYYY-MM-DDTHH:MM:SSZ` for seconds since 1970 (Howard Hinnant's
/// civil-from-days).
pub fn format_time(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// The counts shared by the summary and the status file.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SummaryCounts {
    /// ELF and `#!` candidates in no registry: neither in dpkg's nor
    /// listed, with their size, by a trusted pip `RECORD`
    /// ([`crate::ledger`]).
    pub unmanaged_total: u64,
    /// Candidates marked U2: the file or a directory above it can be
    /// written by someone other than root.
    pub root_path_writable: u64,
    /// Candidates with the strong flag (not in the registry and U2).
    pub strong: u64,
    /// Candidates not in the registry that could not be opened.
    pub unopened: u64,
    /// Places, and directories in them, that could not be opened or
    /// listed.
    pub unreadable_places: u64,
    /// A cap left something out.
    pub truncated: bool,
    /// Container stores present (never walked).
    pub containers_present: u64,
    /// FIFOs, sockets and devices found (never opened).
    pub special_files: u64,
    /// The registry was read in full.
    pub registry_complete: bool,
}

impl SummaryCounts {
    /// The counts of a run.
    pub fn of(report: &ScanReport, registry: &Registry, truncated: bool) -> SummaryCounts {
        let c = &report.counts;
        SummaryCounts {
            unmanaged_total: c.unmanaged,
            root_path_writable: c.u2,
            strong: c.strong,
            unopened: c.unopened_unregistered,
            unreadable_places: c.unreadable,
            truncated,
            containers_present: c.containers_present,
            special_files: c.special(),
            registry_complete: registry.complete,
        }
    }

    /// The counts as JSON object members, in the order of the fields.
    pub fn to_map(self) -> Map<String, Value> {
        let v = json!({
            "unmanaged_total": self.unmanaged_total,
            "root_path_writable": self.root_path_writable,
            "strong": self.strong,
            "unopened": self.unopened,
            "unreadable_places": self.unreadable_places,
            "truncated": self.truncated,
            "containers_present": self.containers_present,
            "special_files": self.special_files,
            "registry_complete": self.registry_complete,
        });
        match v {
            Value::Object(m) => m,
            _ => Map::new(),
        }
    }
}

/// Everything one run produced, for the files.
#[derive(Debug, Clone)]
pub struct RunResult<'a> {
    /// When the run started (`YYYY-MM-DDTHH:MM:SSZ`).
    pub started_at: String,
    /// When the walk and the reads ended.
    pub finished_at: String,
    /// The registry as read.
    pub registry: &'a Registry,
    /// The walk.
    pub report: &'a ScanReport,
    /// For each fact of [`ScanReport::facts`], in the same order: what
    /// became of it as an ELF file (`None` for other kinds).
    pub elf: &'a [Option<ElfRead>],
    /// The ELF byte budget ran out.
    pub elf_budget_reached: bool,
    /// The pip ledger as read.
    pub pip: &'a PipLedger,
    /// What the pip ledger changed.
    pub pip_applied: Applied,
    /// The previous run's index, as found.
    pub previous: &'a Previous,
    /// For each fact, in the same order: how it compares with the
    /// previous run (`None` without one).
    pub since: &'a [Option<Since>],
    /// The counts of the comparison.
    pub diff: Diff,
}

impl RunResult<'_> {
    /// Whether a cap left anything out (the walk or the ELF budget). The
    /// facts file's own cap is added by [`facts_json`].
    pub fn truncated(&self) -> bool {
        self.report.truncated() || self.elf_budget_reached
    }
}

fn class_code(c: Class) -> &'static str {
    match c {
        Class::Elf32 => "elf32",
        Class::Elf64 => "elf64",
    }
}

fn endian_code(e: Endian) -> &'static str {
    match e {
        Endian::Little => "little",
        Endian::Big => "big",
    }
}

fn file_type_code(t: FileType) -> &'static str {
    match t {
        FileType::Rel => "rel",
        FileType::Exec => "exec",
        FileType::Dyn => "dyn",
        FileType::Core => "core",
        FileType::Other(_) => "other",
    }
}

fn elf_json(e: &ElfRead) -> Value {
    match e {
        ElfRead::Parsed(f) => json!({
            "result": e.code(),
            "class": class_code(f.class),
            "endian": endian_code(f.endian),
            "machine": f.machine,
            "machine_name": f.machine_name,
            "file_type": file_type_code(f.file_type),
            "interp": f.interp.as_deref().map(escape),
            "build_id": f.build_id,
            "needed": f.needed.iter().map(|n| escape(n)).collect::<Vec<_>>(),
            "embedded": f.embedded.iter().map(embedded_json).collect::<Vec<_>>(),
            "truncated": f.truncated,
            "problems": f.problems,
        }),
        _ => json!({
            "result": e.code(),
            "class": null,
            "endian": null,
            "machine": null,
            "machine_name": null,
            "file_type": null,
            "interp": null,
            "build_id": null,
            "needed": [],
            "embedded": [],
            "truncated": false,
            "problems": [],
        }),
    }
}

fn embedded_json(e: &Embedded) -> Value {
    json!({
        "ecosystem": e.ecosystem.code(),
        "modules": e.modules.len(),
        "problems": e.problems,
    })
}

fn match_json(x: &crate::osvindex::Match) -> Value {
    json!({
        "id": x.id,
        "ecosystem": x.ecosystem.code(),
        "name": x.name,
        "version": x.version,
    })
}

fn fact_osv_json(o: &FactOsv) -> Value {
    let (matches, truncated, malicious, malicious_truncated, looked_up) = match &o.matches {
        Some(m) => (
            m.matches.iter().map(match_json).collect::<Vec<_>>(),
            m.truncated,
            m.malicious.iter().map(match_json).collect::<Vec<_>>(),
            m.malicious_truncated,
            Some(m.looked_up),
        ),
        None => (Vec::new(), false, Vec::new(), false, None),
    };
    json!({
        "checked": o.checked(),
        "reason": o.not_checked(),
        "own_package": o.own_package,
        "looked_up": looked_up,
        "matches": matches,
        "matches_truncated": truncated,
        "malicious": malicious,
        "malicious_truncated": malicious_truncated,
    })
}

fn osv_json(o: Option<&OsvRun>) -> Value {
    let Some(o) = o else {
        return Value::Null;
    };
    let (reason, generated_at, records) = match &o.index {
        IndexState::Read(i) => (
            o.index_stale.then_some(crate::osvindex::NOT_CHECKED_STALE),
            Some(i.generated_at.as_str()),
            Some(i.records),
        ),
        IndexState::Refused(code) => (Some(*code), None, None),
        IndexState::Missing => (None, None, None),
    };
    json!({
        "index": o.index.state(),
        "reason": reason,
        "generated_at": generated_at,
        "records": records,
        "age_secs": o.index_age,
        "stale": o.index_stale,
        "files_checked": o.files_checked(),
        "files_stale": o.files_stale(),
        "files_incomplete": o.files_incomplete(),
        "files_matched": o.files_matched(),
        "matches": o.matches(),
        "files_malicious": o.files_malicious(),
        "malicious": o.malicious(),
        "own": o.own.as_ref().map(|c| json!({
            "package": c.package,
            "verdict": c.verdict,
            "files": c.files,
        })),
    })
}

fn fact_json(
    f: &Fact,
    elf: Option<&ElfRead>,
    since: Option<Since>,
    osv: Option<&FactOsv>,
) -> Value {
    json!({
        "path": escape(&f.path),
        "kind": f.kind.code(),
        "uid": f.uid,
        "gid": f.gid,
        "mode": f.mode,
        "size": f.size,
        "mtime": f.mtime,
        "ctime": f.ctime,
        "registered": f.registered,
        "ledger": f.ledger.map(crate::Ledger::code),
        "since_previous": since.map(Since::code),
        "u2": f.u2,
        "strong": f.strong,
        "sha256": null,
        "elf": elf.map_or(Value::Null, elf_json),
        "osv": osv.map_or(Value::Null, fact_osv_json),
    })
}

fn counts_json(r: &ScanReport) -> Value {
    let c = &r.counts;
    json!({
        "files": c.files,
        "dirs": c.dirs,
        "candidates": c.candidates,
        "elf": c.elf,
        "shebang": c.shebang,
        "other": c.other,
        "unopened": c.unopened,
        "unopened_unregistered": c.unopened_unregistered,
        "unmanaged": c.unmanaged,
        "other_ledger": c.other_ledger,
        "u2": c.u2,
        "u2_unmanaged": c.u2_unmanaged,
        "strong": c.strong,
        "symlinks": c.symlinks,
        "fifos": c.fifos,
        "sockets": c.sockets,
        "char_devices": c.char_devices,
        "block_devices": c.block_devices,
        "not_executable": c.not_executable,
        "unreadable": c.unreadable,
        "other_fs": c.other_fs,
        "already_seen": c.already_seen,
        "changed_during_scan": c.changed_during_scan,
        "stat_failed": c.stat_failed,
        "places_walked": c.places_walked,
        "places_failed": c.places_failed,
        "places_truncated": c.places_truncated,
        "containers_present": c.containers_present,
        "containers_unreadable": c.containers_unreadable,
    })
}

fn previous_json(p: &Previous, d: Diff) -> Value {
    let (finished_at, truncated, reason) = match p {
        Previous::Read(i) => (Some(i.finished_at.as_str()), Some(i.truncated), None),
        Previous::Refused(code) => (None, None, Some(*code)),
        Previous::Missing => (None, None, None),
    };
    let read = matches!(p, Previous::Read(_));
    let n = |v: u64| if read { Value::from(v) } else { Value::Null };
    json!({
        "state": p.state(),
        "reason": reason,
        "finished_at": finished_at,
        "truncated": truncated,
        "new": n(d.new),
        "not_seen": n(d.not_seen),
        "changed": n(d.changed),
        "same": n(d.same),
        "new_unmanaged": n(d.new_unmanaged),
        "changed_unmanaged": n(d.changed_unmanaged),
        "gone": d.gone,
    })
}

fn line(v: &Value) -> Vec<u8> {
    let mut out = serde_json::to_vec(v).unwrap_or_default();
    out.push(b'\n');
    out
}

/// The facts file, and whether its own cap left facts out.
pub fn facts_json(r: &RunResult<'_>) -> (Vec<u8>, bool) {
    facts_json_with(r, None)
}

/// [`facts_json`] with the OSV matching of the run (`osv` is `null` in
/// the file without it).
pub fn facts_json_with(r: &RunResult<'_>, osv: Option<&OsvRun>) -> (Vec<u8>, bool) {
    let mut facts = Vec::new();
    let mut size = 0usize;
    let mut left_out = false;
    let budget = MAX_FACTS_BYTES - FACTS_HEAD_ROOM;
    for (i, f) in r.report.facts.iter().enumerate() {
        let v = fact_json(
            f,
            r.elf.get(i).and_then(Option::as_ref),
            r.since.get(i).copied().flatten(),
            osv.and_then(|o| o.facts.get(i)).and_then(Option::as_ref),
        );
        let n = serde_json::to_vec(&v).map_or(usize::MAX, |b| b.len().saturating_add(1));
        if size.saturating_add(n) > budget {
            left_out = true;
            break;
        }
        size += n;
        facts.push(v);
    }
    let mut elf_counts: Map<String, Value> = Map::new();
    for e in r.elf.iter().flatten() {
        let n = elf_counts
            .entry(e.code().to_string())
            .or_insert(Value::from(0u64));
        *n = Value::from(n.as_u64().unwrap_or(0).saturating_add(1));
    }
    let places: Vec<Value> = r
        .report
        .places
        .iter()
        .map(|p| {
            json!({
                "pattern": escape(&p.pattern),
                "path": escape(&p.path),
                "state": p.state.code(),
                "files": p.files,
                "depth_truncated": p.depth_truncated,
                "files_truncated": p.files_truncated,
                "run_truncated": p.run_truncated,
                "other_fs": p.other_fs,
            })
        })
        .collect();
    let truncated = r.truncated() || left_out;
    let v = json!({
        "format": FACTS_FORMAT,
        "path_encoding": PATH_ENCODING,
        "started_at": r.started_at,
        "finished_at": r.finished_at,
        "result": if truncated { result::TRUNCATED } else { result::OK },
        "truncated": truncated,
        "facts_truncated": left_out,
        "walk_fallback": r.report.walk_fallback,
        "registry": {
            "complete": r.registry.complete,
            "lists_read": r.registry.lists_read,
            "entries": r.registry.entries,
            "paths": r.registry.len(),
            "diversions": r.registry.diversions,
            "problems": r.registry.problems,
        },
        "ledgers": {
            "pip": r.pip.to_json(&r.pip_applied),
        },
        "previous": previous_json(r.previous, r.diff),
        "counts": counts_json(r.report),
        "elf": {
            "results": elf_counts,
            "budget_reached": r.elf_budget_reached,
        },
        "osv": osv_json(osv),
        "places": places,
        "unreadable": r.report.unreadable.iter().map(|p| escape(p)).collect::<Vec<_>>(),
        "facts": facts,
    });
    (line(&v), left_out)
}

/// The summary file.
pub fn summary_json(finished_at: &str, counts: SummaryCounts) -> Vec<u8> {
    let mut m = Map::new();
    m.insert("format".into(), Value::from(SUMMARY_FORMAT));
    m.insert("finished_at".into(), Value::from(finished_at));
    m.extend(counts.to_map());
    m.insert("packages_changed".into(), Value::Array(Vec::new()));
    line(&Value::Object(m))
}

/// The status file. `result` is one of [`result`]; `code` is the failure
/// code (for [`result::FAILED`] only); `counts` and `walk_fallback` are
/// `None` for a failed run.
pub fn status_json(
    started_at: &str,
    finished_at: &str,
    result: &str,
    code: Option<&str>,
    counts: Option<SummaryCounts>,
    walk_fallback: Option<bool>,
) -> Vec<u8> {
    let v = json!({
        "format": STATUS_FORMAT,
        "started_at": started_at,
        "finished_at": finished_at,
        "result": result,
        "code": code,
        "counts": counts.map_or(Value::Null, |c| Value::Object(c.to_map())),
        "walk_fallback": walk_fallback,
    });
    line(&v)
}

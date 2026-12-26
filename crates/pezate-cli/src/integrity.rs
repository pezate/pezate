// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The discovery scanner's results: one line of `pezate status` and the
//! `pezate integrity` screen.
//!
//! The scanner (`pezated-scan`, user [`SCANNER_USER`]) writes, below
//! `/var/lib/pezate-scan`:
//!
//! - `status/scan-status.json` (`pezate-scan-status/1`), mode 0644: the
//!   times, the result code and the counts, no path or name. `pezate
//!   status` reads it ([`load`]) and prints one line ([`status_line`]);
//! - `admin/scan-facts.json` (`pezate-scan-facts/1`), mode 0640, group
//!   `pezate-admin`: every fact, paths included. `pezate integrity` reads
//!   it ([`load_facts`]), so only an administrator (a member of
//!   `pezate-admin`, as for the executor's admin socket) or root can run
//!   it.
//!
//! # Reading
//!
//! Both files are read as the collector's status file is: refused when a
//! symbolic link (`link`), not a regular file (`not_regular_file`), not
//! owned by the uid of [`SCANNER_USER`] in `/etc/passwd` (`wrong_owner`;
//! `no_scanner_user` when there is no such user), writable by group or
//! others (`writable_by_others`), larger than the cap (`too_large`),
//! replaced between the check and the open (`replaced`), not readable by
//! this user (`permission`), unreadable otherwise (`unreadable`), or not
//! a valid file (`bad_json`, `bad_format`, `bad_field`). The file is
//! looked at with `symlink_metadata` before it is opened, so a link, a
//! FIFO or a device is normally never opened. The open itself goes
//! through `pezate-safe-open` with `O_NOFOLLOW | O_NONBLOCK`, and the
//! checks are made again on the descriptor (`fstat`) before it is read:
//! a link or FIFO put in place between the look and the open is refused
//! and cannot make the command hang.
//!
//! # In `pezate status`
//!
//! The human form ends with one line, [`status_line`]: fixed English and
//! counts only, no path or name. `status --json` (without a plan id) has
//! the key `integrity`, an object ([`status_json`]):
//!
//! | Key | Type | Meaning |
//! |---|---|---|
//! | `status` | object or null | the `pezate-scan-status/1` file as read, or `null` when it is missing or refused |
//! | `problem` | string or null | [`STATUS_MISSING`] or [`STATUS_INVALID`] |
//! | `reason` | string or null | the refusal code, with [`STATUS_INVALID`] |
//! | `stale` | bool | the last scan ended more than three days ago |
//!
//! The paths can be changed with [`STATUS_PATH_ENV`] and
//! [`FACTS_PATH_ENV`], for tests; every check still applies, the owner
//! included.
//!
//! # The OSV index
//!
//! The facts file's top-level `osv` object says what became of the
//! scanner's OSV index (`index`: `read`, `missing` or `refused`, with the
//! refusal code in `reason`), when it was written (`generated_at`),
//! whether it was stale at the scan (`reason` `osv_index_stale`, with
//! `age_secs`) and the counts; each fact with an embedded dependency list
//! has its own `osv` object with its matches ([`FactOsv`]). After `Found:`
//! the screen has a fixed English block ([`osv_block`]), the first that
//! applies:
//!
//! - the index was not read: one line, no program was checked, with the
//!   code;
//! - it was stale: one line naming its age in whole days ([`OsvStale`]);
//! - it was read and no program has an embedded list: one line saying so
//!   (without it the screen would look like that of a scanner that does
//!   no OSV matching, and a person could not tell that nothing was
//!   checked);
//! - it was read and nothing matched: one line with the number of
//!   programs checked and "no match in the index of <date>", never
//!   "safe";
//!
//! then, when a program has a crate version that a record of the OpenSSF
//! Malicious Packages form lists (`MAL-<year>-<n>`, kept apart by the
//! scanner), one line for the count ([`h::INTEGRITY_MAL`]) and a fixed
//! line a crate of such a program ([`malicious_block`]): the listing is
//! named as the source's, never asserted as a fact, and nothing is done
//! about it;
//!
//! then, when a program matched an advisory (in a fresh or a stale
//! index), one line for the count and one line a program, at most
//! [`OSV_PROGRAMS_SHOWN`].
//! A file without the object (or with `null`) adds no line: it was
//! written without OSV matching, so there is nothing to tell. `--json`
//! prints the file as read.
//!
//! Every path, crate name, version and id in the block comes from files
//! the scanner read: paths go through [`render_path`], names and versions
//! through [`ident`], codes and dates are shape-checked, and an id not of
//! the form the scanner writes (`[A-Za-z0-9._:-]`, at most 64 bytes) is
//! replaced by a fixed text (on a line of a crate listed as malicious,
//! an id not of the `MAL-` form is).
//!
//! # Paths
//!
//! In the facts file every path is an ASCII string: bytes from space to
//! `~` stand for themselves except the backslash (`\\`), every other byte
//! is `\xNN` ([`unescape`]). On the screen the bytes are shown through
//! [`pezate_render::ident`] (control characters, bidi controls and every
//! character outside printable ASCII are escaped), and a byte that is not
//! UTF-8 as `\xNN` ([`render_path`]).

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use pezate_ipc::utc;
use pezate_plan_model::collect_status;
use pezate_render::heading as h;
use pezate_render::ident;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Where the scanner writes its status file.
pub const STATUS_PATH: &str = "/var/lib/pezate-scan/status/scan-status.json";
/// Where the scanner writes its facts file.
pub const FACTS_PATH: &str = "/var/lib/pezate-scan/admin/scan-facts.json";
/// Environment variable that replaces [`STATUS_PATH`] (for tests).
pub const STATUS_PATH_ENV: &str = "PEZATE_CLI_SCAN_STATUS";
/// Environment variable that replaces [`FACTS_PATH`] (for tests).
pub const FACTS_PATH_ENV: &str = "PEZATE_CLI_SCAN_FACTS";
/// The scanner's user, who alone may own its files.
pub const SCANNER_USER: &str = "pezate-scan";
/// `format` of the status file.
pub const STATUS_FORMAT: &str = "pezate-scan-status/1";
/// `format` of the facts file.
pub const FACTS_FORMAT: &str = "pezate-scan-facts/1";
/// `path_encoding` of the facts file.
pub const PATH_ENCODING: &str = "ascii-backslash-x";
/// Largest status file read.
pub const MAX_STATUS_BYTES: u64 = 64 * 1024;
/// Largest facts file read.
pub const MAX_FACTS_BYTES: u64 = 64 * 1024 * 1024;
/// A last run older than this, in seconds, is stale (three days).
pub const STALE_SECS: i64 = 3 * 86_400;
/// Where the scanner's uid is looked up.
const PASSWD: &str = "/etc/passwd";

/// `scan_status_missing`: no status file.
pub const STATUS_MISSING: &str = "scan_status_missing";
/// `scan_status_invalid`: refused; the reason is a code.
pub const STATUS_INVALID: &str = "scan_status_invalid";

/// The counts of the status file (the same as the summary's).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Counts {
    /// ELF and `#!` candidates not in the package database.
    pub unmanaged_total: u64,
    /// Candidates in a place non-root users can write.
    pub root_path_writable: u64,
    /// Unmanaged candidates in such a place.
    pub strong: u64,
    /// Candidates not in the package database that could not be opened.
    pub unopened: u64,
    /// Places and directories that could not be opened or listed.
    pub unreadable_places: u64,
    /// A cap left something out.
    pub truncated: bool,
    /// Container stores present (never walked).
    pub containers_present: u64,
    /// FIFOs, sockets and devices found.
    pub special_files: u64,
    /// The package database was read in full.
    pub registry_complete: bool,
}

/// The status file, checked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanStatus {
    /// [`STATUS_FORMAT`].
    pub format: String,
    /// When the run started.
    pub started_at: String,
    /// When it ended.
    pub finished_at: String,
    /// `ok`, `truncated` or `failed`.
    pub result: String,
    /// The failure code, for `failed` only.
    pub code: Option<String>,
    /// The counts; `None` for `failed`.
    pub counts: Option<Counts>,
    /// Some file was opened without openat2; `None` for `failed`.
    pub walk_fallback: Option<bool>,
}

/// A stable code: `[a-z0-9_]`, 1 to 64 bytes.
fn is_code(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

impl ScanStatus {
    /// Parse and check a status file.
    pub fn parse(bytes: &[u8]) -> Result<ScanStatus, &'static str> {
        let s: ScanStatus = serde_json::from_slice(bytes).map_err(|_| "bad_json")?;
        if s.format != STATUS_FORMAT {
            return Err("bad_format");
        }
        let times_ok = utc::parse(&s.started_at).is_some() && utc::parse(&s.finished_at).is_some();
        let shape_ok = match s.result.as_str() {
            "ok" | "truncated" => s.code.is_none() && s.counts.is_some(),
            "failed" => s.code.as_deref().is_some_and(is_code) && s.counts.is_none(),
            _ => false,
        };
        if !times_ok || !shape_ok {
            return Err("bad_field");
        }
        Ok(s)
    }
}

/// The integrity part of `pezate status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Integrity {
    /// The status file, checked; `None` when missing or refused.
    pub status: Option<ScanStatus>,
    /// [`STATUS_MISSING`] or [`STATUS_INVALID`], or `None`.
    pub problem: Option<&'static str>,
    /// For [`STATUS_INVALID`]: the reason code.
    pub reason: Option<&'static str>,
    /// Seconds since 1970 when it was read, if this machine's clock
    /// reads after 1970.
    pub now: Option<i64>,
}

impl Integrity {
    /// Whether the last run ended more than [`STALE_SECS`] ago.
    pub fn stale(&self) -> bool {
        let t = self
            .status
            .as_ref()
            .and_then(|s| utc::parse(&s.finished_at));
        matches!((t, self.now), (Some(t), Some(n)) if n - t > STALE_SECS)
    }
}

/// Read `path` with the checks of the module documentation: owned by
/// `owner`, at most `max` bytes. `Ok(None)` when there is no file.
pub fn read_checked(path: &Path, owner: u32, max: u64) -> Result<Option<Vec<u8>>, &'static str> {
    use std::os::unix::fs::MetadataExt;
    let before = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io_code(&e)),
    };
    check_meta(&before, owner, max)?;
    read_opened(path, owner, max, Some((before.dev(), before.ino())))
}

fn io_code(e: &std::io::Error) -> &'static str {
    if e.kind() == std::io::ErrorKind::PermissionDenied {
        "permission"
    } else {
        "unreadable"
    }
}

fn check_meta(m: &std::fs::Metadata, owner: u32, max: u64) -> Result<(), &'static str> {
    use std::os::unix::fs::MetadataExt;
    if m.file_type().is_symlink() {
        return Err("link");
    }
    if !m.file_type().is_file() {
        return Err("not_regular_file");
    }
    if m.uid() != owner {
        return Err("wrong_owner");
    }
    if m.mode() & 0o022 != 0 {
        return Err("writable_by_others");
    }
    if m.len() > max {
        return Err("too_large");
    }
    Ok(())
}

/// The resolve flags of the open of the file's last component.
const NO_LINKS: rustix::fs::ResolveFlags = rustix::fs::ResolveFlags::NO_SYMLINKS
    .union(rustix::fs::ResolveFlags::NO_MAGICLINKS)
    .union(rustix::fs::ResolveFlags::BENEATH);

/// Open `path` and read it through that one descriptor: the last
/// component is opened by [`pezate_safe_open::openat2`] below its
/// directory with `O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC`, so a
/// link is refused (`link`) and a FIFO or device put in its place after
/// the `symlink_metadata` look cannot block or take the terminal. The
/// descriptor is then checked with `fstat` (a regular file, the owner,
/// the mode, the size) before a byte is read. `expect` is the device and
/// inode seen before the open (`replaced` when they differ).
fn read_opened(
    path: &Path,
    owner: u32,
    max: u64,
    expect: Option<(u64, u64)>,
) -> Result<Option<Vec<u8>>, &'static str> {
    use rustix::fs::{Mode, OFlags};
    use rustix::io::Errno;
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    let name = path.file_name().ok_or("unreadable")?;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let errno = |e: Errno| match e {
        Errno::NOENT => None,
        Errno::LOOP => Some("link"),
        Errno::ACCESS | Errno::PERM => Some("permission"),
        _ => Some("unreadable"),
    };
    let opened = rustix::fs::open(
        parent,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .and_then(|dir| {
        pezate_safe_open::openat2(
            &dir,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
            Mode::empty(),
            NO_LINKS,
        )
    });
    let fd = match opened {
        Ok(fd) => fd,
        // Gone after the look: it was there, so it was replaced.
        Err(Errno::NOENT) if expect.is_some() => return Err("replaced"),
        Err(e) => return errno(e).map_or(Ok(None), Err),
    };
    let file = std::fs::File::from(fd);
    let now = file.metadata().map_err(|e| io_code(&e))?;
    if let Some((dev, ino)) = expect {
        if now.dev() != dev || now.ino() != ino {
            return Err("replaced");
        }
    }
    check_meta(&now, owner, max)?;
    let mut buf = Vec::new();
    file.take(max + 1)
        .read_to_end(&mut buf)
        .map_err(|e| io_code(&e))?;
    if buf.len() as u64 > max {
        return Err("too_large");
    }
    Ok(Some(buf))
}

fn scanner_uid() -> Option<u32> {
    collect_status::passwd_uid(Path::new(PASSWD), SCANNER_USER)
}

fn now_secs() -> Option<i64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
}

fn path_from(env: &str, default: &str) -> PathBuf {
    std::env::var_os(env)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(default))
}

/// Read `path` owned by `owner` (`None` when the scanner's user is not
/// known: then only a missing file is told as such).
fn read_owned(path: &Path, owner: Option<u32>, max: u64) -> Result<Option<Vec<u8>>, &'static str> {
    match owner {
        Some(uid) => read_checked(path, uid, max),
        None => match std::fs::symlink_metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            _ => Err("no_scanner_user"),
        },
    }
}

/// The integrity part of this host: the file at [`STATUS_PATH`] (or
/// [`STATUS_PATH_ENV`]), owned by [`SCANNER_USER`], read now.
pub fn load() -> Integrity {
    load_from(
        &path_from(STATUS_PATH_ENV, STATUS_PATH),
        scanner_uid(),
        now_secs(),
    )
}

/// [`load`] for the file at `path` owned by `owner`, at `now`.
pub fn load_from(path: &Path, owner: Option<u32>, now: Option<i64>) -> Integrity {
    let got = read_owned(path, owner, MAX_STATUS_BYTES)
        .and_then(|b| b.map(|b| ScanStatus::parse(&b)).transpose());
    match got {
        Ok(Some(s)) => Integrity {
            status: Some(s),
            problem: None,
            reason: None,
            now,
        },
        Ok(None) => Integrity {
            status: None,
            problem: Some(STATUS_MISSING),
            reason: None,
            now,
        },
        Err(code) => Integrity {
            status: None,
            problem: Some(STATUS_INVALID),
            reason: Some(code),
            now,
        },
    }
}

fn plural(n: u64, one: &str, many: &str) -> String {
    if n == 1 {
        format!("{n} {one}")
    } else {
        format!("{n} {many}")
    }
}

/// The one line of `pezate status`, with its newline. Fixed English and
/// counts only.
pub fn status_line(i: &Integrity) -> String {
    let mut o = format!("{}: ", h::INTEGRITY);
    match (&i.status, i.problem) {
        (None, Some(STATUS_INVALID)) => {
            let _ = write!(o, "{} ({})", h::INTEGRITY_REFUSED, i.reason.unwrap_or("-"));
        }
        (None, _) => o.push_str(h::INTEGRITY_NO_RESULT),
        (Some(s), _) => match &s.counts {
            None => {
                let _ = write!(
                    o,
                    "{} ({})",
                    h::INTEGRITY_FAILED,
                    ident(s.code.as_deref().unwrap_or("-"))
                );
            }
            Some(c) => {
                let _ = write!(
                    o,
                    "{} ({} {})",
                    plural(c.unmanaged_total, "unmanaged program", "unmanaged programs"),
                    c.strong,
                    h::INTEGRITY_WRITABLE
                );
                if c.unopened > 0 {
                    let _ = write!(o, ", {} not opened", c.unopened);
                }
                if c.truncated {
                    o.push_str(", scan truncated");
                }
                if !c.registry_complete {
                    o.push_str(", package list incomplete");
                }
                let _ = write!(o, ". {}", h::INTEGRITY_SEE);
            }
        },
    }
    if i.stale() {
        let age = i
            .status
            .as_ref()
            .and_then(|s| utc::parse(&s.finished_at))
            .zip(i.now)
            .map(|(t, n)| crate::status::collector::age_text(t, n))
            .unwrap_or_default();
        let _ = write!(o, " Last scan {age}: {}", h::INTEGRITY_STALE);
    }
    o.push('\n');
    o
}

/// The `integrity` value of `status --json`: `status` (the file as read,
/// or `null`), `problem` and `reason` (each a code or `null`) and `stale`.
pub fn status_json(i: &Integrity) -> Value {
    json!({
        "status": i.status.as_ref().and_then(|s| serde_json::to_value(s).ok()),
        "problem": i.problem,
        "reason": i.reason,
        "stale": i.stale(),
    })
}

/// The bytes of an escaped path, or `None` when it is not one (see the
/// module documentation).
pub fn unescape(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    let hex = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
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
                let v = hex(*b.get(i + 2)?)? * 16 + hex(*b.get(i + 3)?)?;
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

/// A path for the screen: each UTF-8 run through [`ident`], each other
/// byte as `\xNN`.
pub fn render_path(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.utf8_chunks() {
        out.push_str(&ident(chunk.valid()));
        for b in chunk.invalid() {
            let _ = write!(out, "\\x{b:02X}");
        }
    }
    out
}

/// One fact, as shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fact {
    /// The path, as bytes.
    pub path: Vec<u8>,
    /// `elf`, `shebang`, `other`, `unopened` or `symlink`.
    pub kind: String,
    /// Owner.
    pub uid: u32,
    /// Group.
    pub gid: u32,
    /// `st_mode`.
    pub mode: u32,
    /// In the package database.
    pub registered: bool,
    /// In a place non-root users can write.
    pub u2: bool,
    /// Not in the package database and U2.
    pub strong: bool,
    /// The GNU build-id, lowercase hex, if one was read.
    pub build_id: Option<String>,
    /// The OSV matching of the file, when it has an embedded list.
    pub osv: Option<FactOsv>,
}

/// One OSV match of a file, as the facts file says.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct OsvMatch {
    /// The crate name.
    pub name: String,
    /// The version as embedded.
    pub version: String,
    /// The OSV id.
    pub id: String,
}

/// The OSV matching of one file, as the facts file says.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct FactOsv {
    /// Why the file is not checked, or `None`.
    #[serde(default)]
    pub reason: Option<String>,
    /// The matches, sorted by the scanner.
    #[serde(default)]
    pub matches: Vec<OsvMatch>,
    /// The scanner found more matches than it wrote.
    #[serde(default)]
    pub matches_truncated: bool,
    /// The matches of records of the OpenSSF Malicious Packages form (a
    /// crate version listed as malicious), sorted by the scanner; empty
    /// in a file written before they were kept apart.
    #[serde(default)]
    pub malicious: Vec<OsvMatch>,
    /// The scanner found more such matches than it wrote.
    #[serde(default)]
    pub malicious_truncated: bool,
}

/// The facts file's top-level `osv` object.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OsvIndex {
    /// `read`, `missing` or `refused` (as written; checked when shown).
    pub index: String,
    /// The refusal code, `osv_index_stale`, or `None`.
    pub reason: Option<String>,
    /// When the index was written.
    pub generated_at: Option<String>,
    /// Files checked against a fresh index with complete lists.
    pub files_checked: u64,
    /// Files matched against a stale index.
    pub files_stale: u64,
    /// Files whose lists were not read in full.
    pub files_incomplete: u64,
    /// Files with at least one match.
    pub files_matched: u64,
    /// Files with at least one match of the malicious packages form.
    pub files_malicious: u64,
}

/// The facts file, checked.
#[derive(Debug, Clone, PartialEq)]
pub struct Facts {
    /// The file as read, for `--json`.
    pub raw: Value,
    /// When the run ended.
    pub finished_at: String,
    /// `ok` or `truncated`.
    pub result: String,
    /// The package database was read in full.
    pub registry_complete: bool,
    /// The facts, in the file's order (by path).
    pub facts: Vec<Fact>,
    /// `[unmanaged, strong, not opened, unreadable places, special files,
    /// container stores]`.
    pub found: [u64; 6],
    /// The OSV index was stale at the scan.
    pub osv_stale: Option<OsvStale>,
    /// The top-level `osv` object; `None` when the file has none.
    pub osv: Option<OsvIndex>,
}

/// The scanner's code for a stale OSV index
/// (`pezated_scan::osvindex::NOT_CHECKED_STALE`).
pub const OSV_INDEX_STALE: &str = "osv_index_stale";
/// The scanner's code for an index not read
/// (`pezated_scan::osvindex::NOT_CHECKED_INDEX`).
pub const OSV_NOT_READ: &str = "osv_index_not_read";

/// A stale OSV index, as the facts file says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OsvStale {
    /// Seconds from the index's `generated_at` to the scan; negative
    /// when it is dated after the scan. `None` when the file does not
    /// say.
    pub age_secs: Option<i64>,
}

impl OsvStale {
    /// The age in whole days, rounded down, and whether the index is
    /// dated after the scan.
    pub fn days(&self) -> Option<(u64, bool)> {
        self.age_secs.map(|a| (a.unsigned_abs() / 86_400, a < 0))
    }
}

#[derive(Deserialize)]
struct RawOsv {
    #[serde(default)]
    index: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    age_secs: Option<i64>,
    #[serde(default)]
    generated_at: Option<String>,
    #[serde(default)]
    files_checked: Option<u64>,
    #[serde(default)]
    files_stale: Option<u64>,
    #[serde(default)]
    files_incomplete: Option<u64>,
    #[serde(default)]
    files_matched: Option<u64>,
    #[serde(default)]
    files_malicious: Option<u64>,
}

#[derive(Deserialize)]
struct RawElf {
    build_id: Option<String>,
}

#[derive(Deserialize)]
struct RawFact {
    path: String,
    kind: String,
    uid: u32,
    gid: u32,
    mode: u32,
    registered: bool,
    u2: bool,
    strong: bool,
    elf: Option<RawElf>,
    #[serde(default)]
    osv: Option<FactOsv>,
}

#[derive(Deserialize)]
struct RawRegistry {
    complete: bool,
}

#[derive(Deserialize)]
struct RawCounts {
    unmanaged: u64,
    strong: u64,
    unopened_unregistered: u64,
    unreadable: u64,
    fifos: u64,
    sockets: u64,
    char_devices: u64,
    block_devices: u64,
    containers_present: u64,
}

#[derive(Deserialize)]
struct RawFacts {
    format: String,
    path_encoding: String,
    finished_at: String,
    result: String,
    registry: RawRegistry,
    counts: RawCounts,
    facts: Vec<RawFact>,
    #[serde(default)]
    osv: Option<RawOsv>,
}

const KINDS: &[&str] = &["elf", "shebang", "other", "unopened", "symlink"];

fn is_build_id(s: &str) -> bool {
    (16..=128).contains(&s.len())
        && s.len() % 2 == 0
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// Parse and check a facts file.
pub fn parse_facts(bytes: &[u8]) -> Result<Facts, &'static str> {
    let raw: Value = serde_json::from_slice(bytes).map_err(|_| "bad_json")?;
    let r: RawFacts = serde_json::from_value(raw.clone()).map_err(|_| "bad_field")?;
    if r.format != FACTS_FORMAT || r.path_encoding != PATH_ENCODING {
        return Err("bad_format");
    }
    if utc::parse(&r.finished_at).is_none() || !matches!(r.result.as_str(), "ok" | "truncated") {
        return Err("bad_field");
    }
    let mut facts = Vec::with_capacity(r.facts.len());
    for f in r.facts {
        let path = unescape(&f.path).ok_or("bad_field")?;
        let build_id = f.elf.and_then(|e| e.build_id);
        if !path.starts_with(b"/")
            || !KINDS.contains(&f.kind.as_str())
            || build_id.as_deref().is_some_and(|b| !is_build_id(b))
        {
            return Err("bad_field");
        }
        facts.push(Fact {
            path,
            kind: f.kind,
            uid: f.uid,
            gid: f.gid,
            mode: f.mode,
            registered: f.registered,
            u2: f.u2,
            strong: f.strong,
            build_id,
            osv: f.osv,
        });
    }
    let c = &r.counts;
    let special = c
        .fifos
        .saturating_add(c.sockets)
        .saturating_add(c.char_devices)
        .saturating_add(c.block_devices);
    let osv_stale = r
        .osv
        .as_ref()
        .filter(|o| o.reason.as_deref() == Some(OSV_INDEX_STALE))
        .map(|o| OsvStale {
            age_secs: o.age_secs,
        });
    let osv = r.osv.map(|o| OsvIndex {
        index: o.index.unwrap_or_default(),
        reason: o.reason,
        generated_at: o.generated_at,
        files_checked: o.files_checked.unwrap_or(0),
        files_stale: o.files_stale.unwrap_or(0),
        files_incomplete: o.files_incomplete.unwrap_or(0),
        files_matched: o.files_matched.unwrap_or(0),
        files_malicious: o.files_malicious.unwrap_or(0),
    });
    Ok(Facts {
        raw,
        osv_stale,
        osv,
        finished_at: r.finished_at,
        result: r.result,
        registry_complete: r.registry.complete,
        facts,
        found: [
            c.unmanaged,
            c.strong,
            c.unopened_unregistered,
            c.unreadable,
            special,
            c.containers_present,
        ],
    })
}

/// Read the facts file at `path`, owned by `owner`. The error is the line
/// to print.
pub fn load_facts_from(path: &Path, owner: Option<u32>) -> Result<Facts, String> {
    match read_owned(path, owner, MAX_FACTS_BYTES) {
        Ok(Some(b)) => parse_facts(&b).map_err(|c| format!("the scan facts were refused ({c})")),
        Ok(None) => Err(h::INTEGRITY_NO_RESULT.to_string()),
        Err("permission") => Err(
            "cannot read the scan facts: permission denied (members of the \
             group pezate-admin, and root, can read them)"
                .to_string(),
        ),
        Err(c) => Err(format!("the scan facts were refused ({c})")),
    }
}

/// The facts file of this host: [`FACTS_PATH`] (or [`FACTS_PATH_ENV`]),
/// owned by [`SCANNER_USER`].
pub fn load_facts() -> Result<Facts, String> {
    load_facts_from(&path_from(FACTS_PATH_ENV, FACTS_PATH), scanner_uid())
}

fn yes(b: bool) -> &'static str {
    if b {
        "yes"
    } else {
        "no"
    }
}

fn fact_lines(o: &mut String, f: &Fact) {
    let _ = writeln!(o, "  {}", render_path(&f.path));
    let _ = write!(
        o,
        "      kind={}  owner={}:{}  mode={:04o}  registered={}  u2={}  strong={}",
        ident(&f.kind),
        f.uid,
        f.gid,
        f.mode & 0o7777,
        yes(f.registered),
        yes(f.u2),
        yes(f.strong)
    );
    if let Some(b) = &f.build_id {
        let _ = write!(o, "  build_id={}", ident(b));
    }
    o.push('\n');
}

/// The line of a stale OSV index: its age in whole days, then why that
/// matters.
fn osv_stale_line(o: &mut String, st: &OsvStale) {
    let _ = write!(o, "{}: ", h::INTEGRITY_OSV);
    if let Some((days, future)) = st.days() {
        let side = if future {
            h::INTEGRITY_OSV_AFTER
        } else {
            h::INTEGRITY_OSV_BEFORE
        };
        let _ = write!(o, "written {} {side}: ", plural(days, "day", "days"));
    }
    let _ = writeln!(o, "{} ({OSV_INDEX_STALE})", h::INTEGRITY_OSV_STALE);
}

/// Programs listed in the [`h::INTEGRITY_OSV_MATCHES`] block; the rest
/// are counted.
pub const OSV_PROGRAMS_SHOWN: usize = 10;
/// Crates listed on the line of one program.
pub const OSV_CRATES_SHOWN: usize = 3;
/// Ids listed for one crate.
pub const OSV_IDS_SHOWN: usize = 3;

/// The longest OSV id the scanner writes.
const MAX_OSV_ID: usize = 64;

/// An OSV id of the form the scanner writes: `[A-Za-z0-9._:-]`, 1 to
/// [`MAX_OSV_ID`] bytes.
fn is_osv_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_OSV_ID
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// The longest ID of the OpenSSF Malicious Packages form.
const MAX_MAL_ID: usize = 16;

/// An ID of the OpenSSF Malicious Packages form, as the scanner tells
/// them apart (`pezated_scan::osvindex::is_malicious_id`): `MAL-`, 4
/// digits, `-`, then 1 to 7 digits without a leading zero.
fn is_mal_id(s: &str) -> bool {
    if s.len() > MAX_MAL_ID {
        return false;
    }
    let Some((y, n)) = s.strip_prefix("MAL-").and_then(|r| r.split_once('-')) else {
        return false;
    };
    let digits = |p: &str| p.bytes().all(|c| c.is_ascii_digit());
    y.len() == 4 && digits(y) && (1..=7).contains(&n.len()) && digits(n) && !n.starts_with('0')
}

/// The date of the index for the screen: the time when it is one, else
/// `-`.
fn osv_date(i: &OsvIndex) -> &str {
    match i.generated_at.as_deref() {
        Some(t) if utc::parse(t).is_some() => t,
        _ => "-",
    }
}

/// `, <n> not checked, as a list was not read in full
/// (deps_list_incomplete)` when there are such files.
fn osv_incomplete(o: &mut String, n: u64) {
    if n > 0 {
        let _ = write!(
            o,
            ", {n} {} (deps_list_incomplete)",
            h::INTEGRITY_OSV_INCOMPLETE
        );
    }
}

/// `, and <n> more: pezate integrity --json` when `n` is not zero.
fn osv_more(o: &mut String, sep: &str, n: usize) {
    if n > 0 {
        let _ = write!(o, "{sep}and {n} {}", h::INTEGRITY_OSV_MORE);
    }
}

/// The matches grouped by crate and version, in the file's order.
fn by_crate(matches: &[OsvMatch]) -> Vec<(&str, &str, Vec<&str>)> {
    let mut crates: Vec<(&str, &str, Vec<&str>)> = Vec::new();
    for x in matches {
        match crates.last_mut() {
            Some((n, v, ids)) if *n == x.name && *v == x.version => ids.push(&x.id),
            _ => crates.push((&x.name, &x.version, vec![&x.id])),
        }
    }
    crates
}

/// The ids of one crate, at most [`OSV_IDS_SHOWN`], each of the form
/// `ok` accepts or [`h::INTEGRITY_OSV_BAD_ID`], separated by `, `.
fn osv_ids(o: &mut String, ids: &[&str], ok: fn(&str) -> bool) {
    for (j, id) in ids.iter().take(OSV_IDS_SHOWN).enumerate() {
        if j > 0 {
            o.push_str(", ");
        }
        o.push_str(if ok(id) { id } else { h::INTEGRITY_OSV_BAD_ID });
    }
    osv_more(o, ", ", ids.len().saturating_sub(OSV_IDS_SHOWN));
}

/// The lines of one program with a crate listed as malicious: one line
/// a crate and version, at most [`OSV_CRATES_SHOWN`], in a fixed form
/// that says where the listing comes from and does not say the crate is
/// malicious; then a line for the rest.
fn malicious_lines(o: &mut String, path: &[u8], m: &FactOsv) {
    let p = render_path(path);
    let crates = by_crate(&m.malicious);
    for (name, version, ids) in crates.iter().take(OSV_CRATES_SHOWN) {
        let _ = write!(
            o,
            "  {p}: {} {} {} (",
            ident(name),
            ident(version),
            h::INTEGRITY_MAL_LISTED
        );
        osv_ids(o, ids, is_mal_id);
        let _ = writeln!(o, "); {}", h::INTEGRITY_MAL_CHECK);
    }
    let left = crates.len().saturating_sub(OSV_CRATES_SHOWN);
    if left > 0 {
        let _ = write!(o, "  {p}: ");
        osv_more(o, "", left);
        o.push('\n');
    } else if m.malicious_truncated {
        let _ = writeln!(o, "  {p}: {}", h::INTEGRITY_OSV_MORE);
    }
}

/// The [`h::INTEGRITY_MAL`] part of the OSV block: the count, then the
/// lines of each program, at most [`OSV_PROGRAMS_SHOWN`] programs.
/// `incomplete` is the number of lists not read in full to put on the
/// count line ([`osv_incomplete`]); the caller passes zero when another
/// line of the block carries it.
fn malicious_block(o: &mut String, f: &Facts, programs: u64, date: &str, incomplete: u64) {
    let flagged: Vec<(&[u8], &FactOsv)> = f
        .facts
        .iter()
        .filter_map(|x| x.osv.as_ref().map(|m| (x.path.as_slice(), m)))
        .filter(|(_, m)| !m.malicious.is_empty())
        .collect();
    let n = (flagged.len() as u64).max(f.osv.as_ref().map_or(0, |i| i.files_malicious));
    if n == 0 {
        return;
    }
    let _ = write!(
        o,
        "{}: {n} of {} {} {} {date}",
        h::INTEGRITY_MAL,
        plural(programs, "program", "programs"),
        h::INTEGRITY_OSV_WITH_LIST,
        h::INTEGRITY_MAL_IN
    );
    osv_incomplete(o, incomplete);
    o.push('\n');
    for (path, m) in flagged.iter().take(OSV_PROGRAMS_SHOWN) {
        malicious_lines(o, path, m);
    }
    let shown = flagged.len().min(OSV_PROGRAMS_SHOWN) as u64;
    let left = usize::try_from(n.saturating_sub(shown)).unwrap_or(usize::MAX);
    if left > 0 {
        o.push_str("  ");
        osv_more(o, "", left);
        o.push('\n');
    }
}

/// The line of one matched program: its path, then each crate with its
/// version and ids, capped.
fn osv_match_line(o: &mut String, path: &[u8], m: &FactOsv) {
    let _ = write!(o, "  {}:", render_path(path));
    let crates = by_crate(&m.matches);
    for (i, (name, version, ids)) in crates.iter().take(OSV_CRATES_SHOWN).enumerate() {
        let sep = if i == 0 { " " } else { "; " };
        let _ = write!(o, "{sep}{} {} (", ident(name), ident(version));
        osv_ids(o, ids, is_osv_id);
        o.push(')');
    }
    let left = crates.len().saturating_sub(OSV_CRATES_SHOWN);
    if left > 0 {
        osv_more(o, "; ", left);
    } else if m.matches_truncated {
        let _ = write!(o, "; {}", h::INTEGRITY_OSV_MORE);
    }
    o.push('\n');
}

/// The OSV block of the screen (see the module documentation). Nothing
/// when the facts file has no `osv` object.
pub fn osv_block(o: &mut String, f: &Facts) {
    let Some(i) = &f.osv else {
        return;
    };
    let date = osv_date(i);
    let listed: Vec<(&[u8], &FactOsv)> = f
        .facts
        .iter()
        .filter_map(|x| x.osv.as_ref().map(|m| (x.path.as_slice(), m)))
        .collect();
    let matched: Vec<(&[u8], &FactOsv)> = listed
        .iter()
        .copied()
        .filter(|(_, m)| !m.matches.is_empty())
        .collect();
    // The facts can have been cut by the scanner's size cap: the
    // top-level counts are of every file.
    let programs = (listed.len() as u64).max(
        i.files_checked
            .saturating_add(i.files_stale)
            .saturating_add(i.files_incomplete),
    );
    let n_matched = (matched.len() as u64).max(i.files_matched);
    let n_malicious = (listed
        .iter()
        .filter(|(_, m)| !m.malicious.is_empty())
        .count() as u64)
        .max(i.files_malicious);
    let progs = |n: u64| plural(n, "program", "programs");
    match i.index.as_str() {
        "read" => {
            if let Some(st) = &f.osv_stale {
                osv_stale_line(o, st);
            } else if programs == 0 {
                let _ = writeln!(
                    o,
                    "{}: {} {date}",
                    h::INTEGRITY_OSV,
                    h::INTEGRITY_OSV_NO_LIST
                );
            } else if n_matched == 0 && n_malicious == 0 {
                let _ = write!(
                    o,
                    "{}: {} {} {} {date}",
                    h::INTEGRITY_OSV,
                    progs(i.files_checked),
                    h::INTEGRITY_OSV_WITH_LIST,
                    h::INTEGRITY_OSV_CHECKED
                );
                osv_incomplete(o, i.files_incomplete);
                let _ = writeln!(o, " ({})", h::INTEGRITY_OSV_NOT_PROOF);
            }
        }
        state => {
            // Not read: nothing was looked up, so no match is listed.
            let _ = write!(
                o,
                "{}: {}: {} {} ({OSV_NOT_READ}",
                h::INTEGRITY_OSV,
                if state == "missing" {
                    h::INTEGRITY_OSV_MISSING
                } else {
                    h::INTEGRITY_OSV_REFUSED
                },
                progs(programs),
                h::INTEGRITY_OSV_WITH_LIST
            );
            if state != "missing" {
                let code = i.reason.as_deref().filter(|c| is_code(c)).unwrap_or("-");
                let _ = write!(o, ", {code}");
            }
            o.push_str(")\n");
            return;
        }
    }
    // Crates listed as malicious come before the advisories. In a fresh
    // index the number of lists not read in full rides on exactly one
    // line, in the same words: the "no match" line, else the "OSV
    // matches" heading, else (listings only) the "Listed as malicious"
    // heading.
    let mal_incomplete = if f.osv_stale.is_none() && n_matched == 0 {
        i.files_incomplete
    } else {
        0
    };
    malicious_block(o, f, programs, date, mal_incomplete);
    if n_matched == 0 {
        return;
    }
    let _ = write!(
        o,
        "{}: {n_matched} of {} {} {} {date}",
        h::INTEGRITY_OSV_MATCHES,
        progs(programs),
        h::INTEGRITY_OSV_WITH_LIST,
        h::INTEGRITY_OSV_MATCHED
    );
    if f.osv_stale.is_none() {
        osv_incomplete(o, i.files_incomplete);
    }
    o.push('\n');
    for (path, m) in matched.iter().take(OSV_PROGRAMS_SHOWN) {
        osv_match_line(o, path, m);
    }
    let shown = matched.len().min(OSV_PROGRAMS_SHOWN) as u64;
    let left = usize::try_from(n_matched.saturating_sub(shown)).unwrap_or(usize::MAX);
    if left > 0 {
        o.push_str("  ");
        osv_more(o, "", left);
        o.push('\n');
    }
}

/// The `pezate integrity` screen, read at `now`: the strong facts first,
/// then the rest, each in path order.
pub fn screen(f: &Facts, now: Option<i64>) -> String {
    let mut o = String::new();
    let age = utc::parse(&f.finished_at)
        .zip(now)
        .map(|(t, n)| format!(" ({})", crate::status::collector::age_text(t, n)))
        .unwrap_or_default();
    let _ = writeln!(
        o,
        "{}: finished {}{age}, result {}",
        h::INTEGRITY_SCAN,
        ident(&f.finished_at),
        ident(&f.result)
    );
    let _ = writeln!(o, "{}", h::PACKAGE_CHECK_HINT);
    let _ = writeln!(
        o,
        "{}: {}",
        h::INTEGRITY_REGISTRY,
        if f.registry_complete {
            h::INTEGRITY_REGISTRY_COMPLETE
        } else {
            h::INTEGRITY_REGISTRY_INCOMPLETE
        }
    );
    let [un, strong, unopened, unreadable, special, containers] = f.found;
    let _ = writeln!(
        o,
        "{}: {un} unmanaged, {strong} strong, {unopened} not opened, {unreadable} unreadable places, {special} special files, {containers} container stores",
        h::INTEGRITY_FOUND
    );
    osv_block(&mut o, f);
    for (heading, want) in [(h::INTEGRITY_STRONG, true), (h::INTEGRITY_REST, false)] {
        let _ = writeln!(o, "{heading}:");
        let mut any = false;
        for fact in f.facts.iter().filter(|x| x.strong == want) {
            fact_lines(&mut o, fact);
            any = true;
        }
        if !any {
            let _ = writeln!(o, "  {}", h::NONE);
        }
    }
    o
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    fn me() -> u32 {
        std::fs::metadata("/proc/self").unwrap().uid()
    }

    struct Dir(PathBuf);

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn dir(tag: &str) -> Dir {
        let d =
            std::env::temp_dir().join(format!("pezate-cli-integrity-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Dir(d)
    }

    fn write(d: &Dir, name: &str, bytes: &[u8], mode: u32) -> PathBuf {
        let p = d.0.join(name);
        std::fs::write(&p, bytes).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        p
    }

    /// 2026-11-24T06:00:00Z.
    fn now() -> i64 {
        utc::parse("2026-11-24T06:00:00Z").unwrap()
    }

    const OK: &str = r#"{"format":"pezate-scan-status/1","started_at":"2026-11-24T03:00:00Z","finished_at":"2026-11-24T03:02:00Z","result":"ok","code":null,"counts":{"unmanaged_total":3,"root_path_writable":2,"strong":1,"unopened":0,"unreadable_places":0,"truncated":false,"containers_present":0,"special_files":1,"registry_complete":true},"walk_fallback":false}"#;

    #[test]
    fn status_present() {
        let d = dir("present");
        let p = write(&d, "s.json", OK.as_bytes(), 0o644);
        let i = load_from(&p, Some(me()), Some(now()));
        assert_eq!(i.problem, None);
        assert!(!i.stale());
        assert_eq!(
            status_line(&i),
            "Integrity: 3 unmanaged programs (1 in a place non-root users can write). See: pezate integrity\n"
        );
        let v = status_json(&i);
        assert_eq!(v["status"]["counts"]["strong"], 1);
        assert_eq!(v["problem"], Value::Null);
        assert_eq!(v["stale"], false);
        // No path or name can be in the line: only counts and fixed text.
        assert!(!status_line(&i).contains("/var"));
    }

    #[test]
    fn status_missing() {
        let d = dir("missing");
        let i = load_from(&d.0.join("none.json"), Some(me()), Some(now()));
        assert_eq!(i.problem, Some(STATUS_MISSING));
        assert_eq!(status_line(&i), "Integrity: no scan result yet\n");
        assert_eq!(status_json(&i)["status"], Value::Null);
        assert_eq!(status_json(&i)["problem"], STATUS_MISSING);
        // Without the scanner's user a missing file is still missing.
        let i = load_from(&d.0.join("none.json"), None, Some(now()));
        assert_eq!(i.problem, Some(STATUS_MISSING));
    }

    #[test]
    fn status_stale() {
        let d = dir("stale");
        let p = write(&d, "s.json", OK.as_bytes(), 0o644);
        let later = now() + 4 * 86_400;
        let i = load_from(&p, Some(me()), Some(later));
        assert!(i.stale());
        let line = status_line(&i);
        assert!(
            line.starts_with("Integrity: 3 unmanaged programs"),
            "{line}"
        );
        assert!(
            line.ends_with(&format!(" Last scan 4d ago: {}\n", h::INTEGRITY_STALE)),
            "{line}"
        );
        assert_eq!(status_json(&i)["stale"], true);
        // Two days is not stale.
        let i = load_from(&p, Some(me()), Some(now() + 2 * 86_400));
        assert!(!i.stale());
    }

    /// Run `f` on another thread; fail when it has not answered within
    /// ten seconds (an open that blocks shows as a failure, not a hang).
    fn within<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(std::time::Duration::from_secs(10))
            .unwrap_or_else(|_| panic!("the read did not return within 10 s"))
    }

    fn fifo(d: &Dir, name: &str) -> PathBuf {
        let p = d.0.join(name);
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &p,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o644),
            0,
        )
        .unwrap();
        p
    }

    #[test]
    fn fifo_is_refused_without_blocking() {
        let d = dir("fifo");
        let p = fifo(&d, "s.json");
        let uid = me();
        // The look before the open refuses it.
        let q = p.clone();
        let got = within(move || read_checked(&q, uid, MAX_STATUS_BYTES));
        assert_eq!(got, Err("not_regular_file"));
        // A FIFO put in place after the look: the open does not block
        // (no writer) and the descriptor is refused before any read.
        let q = p.clone();
        let got = within(move || read_opened(&q, uid, MAX_STATUS_BYTES, None));
        assert_eq!(got, Err("not_regular_file"));
        // Swapped for a FIFO after a regular file was seen: replaced.
        let q = p.clone();
        let got = within(move || read_opened(&q, uid, MAX_STATUS_BYTES, Some((0, 0))));
        assert_eq!(got, Err("replaced"));
        let i = load_from(&p, Some(uid), None);
        assert_eq!(i.reason, Some("not_regular_file"));
    }

    #[test]
    fn link_is_refused_by_the_open() {
        let d = dir("openlink");
        let p = write(&d, "s.json", OK.as_bytes(), 0o644);
        let l = d.0.join("l.json");
        std::os::unix::fs::symlink(&p, &l).unwrap();
        assert_eq!(read_checked(&l, me(), MAX_STATUS_BYTES), Err("link"));
        // A link put in place after the look: O_NOFOLLOW refuses it.
        assert_eq!(read_opened(&l, me(), MAX_STATUS_BYTES, None), Err("link"));
        // A link to a FIFO: refused, and nothing blocks.
        let f = fifo(&d, "f");
        let lf = d.0.join("lf.json");
        std::os::unix::fs::symlink(&f, &lf).unwrap();
        let uid = me();
        let got = within(move || read_opened(&lf, uid, MAX_STATUS_BYTES, None));
        assert_eq!(got, Err("link"));
    }

    #[test]
    fn regular_file_is_read_through_the_descriptor() {
        let d = dir("regular");
        let p = write(&d, "s.json", OK.as_bytes(), 0o644);
        assert_eq!(
            read_checked(&p, me(), MAX_STATUS_BYTES),
            Ok(Some(OK.as_bytes().to_vec()))
        );
        assert_eq!(
            read_opened(&p, me(), MAX_STATUS_BYTES, None),
            Ok(Some(OK.as_bytes().to_vec()))
        );
        // The fstat checks apply on the descriptor too.
        assert_eq!(
            read_opened(&p, me() + 1, MAX_STATUS_BYTES, None),
            Err("wrong_owner")
        );
        assert_eq!(read_opened(&p, me(), 10, None), Err("too_large"));
        assert_eq!(read_opened(&d.0.join("none"), me(), 10, None), Ok(None));
    }

    #[test]
    fn status_bad_owner_mode_link_and_content() {
        let d = dir("bad");
        let p = write(&d, "s.json", OK.as_bytes(), 0o644);
        let i = load_from(&p, Some(me() + 1), Some(now()));
        assert_eq!(
            (i.problem, i.reason),
            (Some(STATUS_INVALID), Some("wrong_owner"))
        );
        assert_eq!(
            status_line(&i),
            format!("Integrity: {} (wrong_owner)\n", h::INTEGRITY_REFUSED)
        );
        let i = load_from(&p, None, Some(now()));
        assert_eq!(i.reason, Some("no_scanner_user"));
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert_eq!(
            load_from(&p, Some(me()), None).reason,
            Some("writable_by_others")
        );
        let l = d.0.join("l.json");
        std::os::unix::fs::symlink(&p, &l).unwrap();
        assert_eq!(load_from(&l, Some(me()), None).reason, Some("link"));
        let big = write(&d, "big.json", &vec![b' '; 70 * 1024], 0o644);
        assert_eq!(load_from(&big, Some(me()), None).reason, Some("too_large"));
        for (bad, code) in [
            ("{", "bad_json"),
            (&OK.replace("scan-status/1", "scan-status/2"), "bad_format"),
            (&OK.replace("\"ok\"", "\"fine\""), "bad_field"),
            (
                &OK.replace(
                    ",\"walk_fallback\":false",
                    ",\"walk_fallback\":false,\"x\":1",
                ),
                "bad_json",
            ),
        ] {
            let p = write(&d, "b.json", bad.as_bytes(), 0o644);
            assert_eq!(load_from(&p, Some(me()), None).reason, Some(code), "{bad}");
        }
    }

    #[test]
    fn status_failed_and_flags() {
        let d = dir("failed");
        let failed = r#"{"format":"pezate-scan-status/1","started_at":"2026-11-24T03:00:00Z","finished_at":"2026-11-24T03:00:01Z","result":"failed","code":"config_invalid","counts":null,"walk_fallback":null}"#;
        let p = write(&d, "f.json", failed.as_bytes(), 0o644);
        let i = load_from(&p, Some(me()), Some(now()));
        assert_eq!(
            status_line(&i),
            "Integrity: the last scan failed (config_invalid)\n"
        );
        let flagged = OK
            .replace("\"unopened\":0", "\"unopened\":2")
            .replace("\"truncated\":false", "\"truncated\":true")
            .replace("\"registry_complete\":true", "\"registry_complete\":false")
            .replace("\"unmanaged_total\":3", "\"unmanaged_total\":1");
        let p = write(&d, "t.json", flagged.as_bytes(), 0o644);
        let i = load_from(&p, Some(me()), Some(now()));
        assert_eq!(
            status_line(&i),
            "Integrity: 1 unmanaged program (1 in a place non-root users can write), 2 not opened, scan truncated, package list incomplete. See: pezate integrity\n"
        );
    }

    fn facts_file(paths: &[(&str, bool)]) -> String {
        let facts: Vec<Value> = paths
            .iter()
            .map(|(p, strong)| {
                json!({
                    "path": p, "kind": "elf", "uid": 1000, "gid": 1000, "mode": 0o100_755,
                    "size": 10, "mtime": 0, "registered": false, "u2": strong, "strong": strong,
                    "sha256": null,
                    "elf": {"result": "parsed", "build_id": "00112233445566778899aabbccddeeff"},
                })
            })
            .collect();
        json!({
            "format": FACTS_FORMAT,
            "path_encoding": "ascii-backslash-x",
            "started_at": "2026-11-24T03:00:00Z",
            "finished_at": "2026-11-24T03:02:00Z",
            "result": "ok",
            "truncated": false,
            "registry": {"complete": true, "lists_read": 1},
            "counts": {"unmanaged": 3, "strong": 1, "unopened_unregistered": 0, "unreadable": 0,
                "fifos": 1, "sockets": 0, "char_devices": 0, "block_devices": 0,
                "containers_present": 0, "files": 9},
            "places": [],
            "facts": facts,
        })
        .to_string()
    }

    #[test]
    fn integrity_orders_strong_first_and_renders_paths() {
        let d = dir("screen");
        let text = facts_file(&[
            ("/opt/a", false),
            ("/opt/b\\x1b[31m\\xe2\\x80\\xaeevil\\xff", false),
            ("/srv/z", true),
        ]);
        let p = write(&d, "f.json", text.as_bytes(), 0o640);
        let f = load_facts_from(&p, Some(me())).unwrap();
        let out = screen(&f, Some(now()));
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(
            lines[0],
            "Integrity scan: finished 2026-11-24T03:02:00Z (2h ago), result ok"
        );
        assert_eq!(lines[1], h::PACKAGE_CHECK_HINT);
        assert_eq!(lines[2], "Package database: read in full");
        assert_eq!(
            lines[3],
            "Found: 3 unmanaged, 1 strong, 0 not opened, 0 unreadable places, 1 special files, 0 container stores"
        );
        assert_eq!(lines[4], format!("{}:", h::INTEGRITY_STRONG));
        assert_eq!(lines[5], "  /srv/z");
        assert_eq!(
            lines[6],
            "      kind=elf  owner=1000:1000  mode=0755  registered=no  u2=yes  strong=yes  build_id=00112233445566778899aabbccddeeff"
        );
        assert_eq!(lines[7], format!("{}:", h::INTEGRITY_REST));
        assert_eq!(lines[8], "  /opt/a");
        // The escape character and the bidi override are shown, not sent.
        assert_eq!(lines[10], "  /opt/b\\u{001B}[31m\\u{202E}evil\\xFF");
        assert!(!out.contains('\u{1b}') && !out.contains('\u{202e}'));
        assert!(out.bytes().all(|b| (0x20..0x7f).contains(&b) || b == b'\n'));
    }

    /// [`facts_file`] with the scanner's top-level `osv` object.
    fn facts_with_osv(osv: &Value) -> String {
        let mut v: Value = serde_json::from_str(&facts_file(&[("/opt/a", false)])).unwrap();
        v["osv"] = osv.clone();
        v.to_string()
    }

    #[test]
    fn a_stale_osv_index_is_one_line_with_its_age_in_days() {
        let d = dir("osvstale");
        let stale = |age: Value| {
            json!({"index": "read", "reason": "osv_index_stale",
                "generated_at": "2026-11-15T00:00:00Z", "records": 3,
                "age_secs": age, "stale": true, "files_checked": 0,
                "files_stale": 1, "files_incomplete": 0, "files_matched": 1,
                "matches": 1, "own": null})
        };
        let line = |text: &str| -> Option<String> {
            let p = write(&d, "f.json", text.as_bytes(), 0o640);
            let f = load_facts_from(&p, Some(me())).unwrap();
            let out = screen(&f, Some(now()));
            assert!(out.bytes().all(|b| (0x20..0x7f).contains(&b) || b == b'\n'));
            let lines: Vec<&str> = out.lines().collect();
            assert!(lines[3].starts_with("Found: "));
            lines[4]
                .starts_with("OSV index: ")
                .then(|| lines[4].to_string())
        };
        // Seven days and one second: 7 whole days.
        assert_eq!(
            line(&facts_with_osv(&stale(json!(7 * 86_400 + 1)))).unwrap(),
            format!(
                "OSV index: written 7 days before the scan, more than the limit of 7 days: {} (osv_index_stale)",
                h::INTEGRITY_OSV_STALE
            )
        );
        assert_eq!(
            line(&facts_with_osv(&stale(json!(9 * 86_400 + 86_399)))).unwrap(),
            format!(
                "OSV index: written 9 days before the scan, more than the limit of 7 days: {} (osv_index_stale)",
                h::INTEGRITY_OSV_STALE
            )
        );
        // Dated in the future.
        assert_eq!(
            line(&facts_with_osv(&stale(json!(-86_400 - 1)))).unwrap(),
            format!(
                "OSV index: written 1 day after the scan, in the future: {} (osv_index_stale)",
                h::INTEGRITY_OSV_STALE
            )
        );
        assert_eq!(
            line(&facts_with_osv(&stale(json!(-301)))).unwrap(),
            format!(
                "OSV index: written 0 days after the scan, in the future: {} (osv_index_stale)",
                h::INTEGRITY_OSV_STALE
            )
        );
        // Without the age: the line without it.
        assert_eq!(
            line(&facts_with_osv(&stale(Value::Null))).unwrap(),
            format!("OSV index: {} (osv_index_stale)", h::INTEGRITY_OSV_STALE)
        );
        // A fresh or refused index has its own line, not the stale one.
        let fresh = json!({"index": "read", "reason": null, "age_secs": 3600, "stale": false});
        let refused =
            json!({"index": "refused", "reason": "osv_index_untrusted", "age_secs": null});
        for text in [facts_with_osv(&fresh), facts_with_osv(&refused)] {
            let l = line(&text).unwrap();
            assert!(!l.contains(OSV_INDEX_STALE), "{l}");
        }
        // No object, or null: no line.
        for text in [
            facts_with_osv(&Value::Null),
            facts_file(&[("/opt/a", false)]),
        ] {
            assert_eq!(line(&text), None, "{text}");
        }
        // --json prints the file as read: the code is in it.
        let text = facts_with_osv(&stale(json!(8 * 86_400)));
        let p = write(&d, "j.json", text.as_bytes(), 0o640);
        let f = load_facts_from(&p, Some(me())).unwrap();
        assert_eq!(f.raw["osv"]["reason"], "osv_index_stale");
        assert_eq!(f.raw["osv"]["age_secs"], 8 * 86_400);
    }

    /// A facts file whose facts are `(path, osv)`, with the top-level
    /// `osv` object `top`.
    fn osv_facts(facts: &[(&str, Value)], top: &Value) -> Facts {
        let paths: Vec<(&str, bool)> = facts.iter().map(|(p, _)| (*p, false)).collect();
        let mut v: Value = serde_json::from_str(&facts_file(&paths)).unwrap();
        for (i, (_, o)) in facts.iter().enumerate() {
            v["facts"][i]["osv"] = o.clone();
        }
        v["osv"] = top.clone();
        parse_facts(v.to_string().as_bytes()).unwrap()
    }

    /// The top-level object of an index read at 2026-11-23, with counts.
    fn osv_top(index: &str, reason: Value, checked: u64, matched: u64) -> Value {
        json!({"index": index, "reason": reason,
            "generated_at": if index == "read" { json!("2026-11-23T00:00:00Z") } else { Value::Null },
            "records": 3, "age_secs": 21_600, "stale": false,
            "files_checked": checked, "files_stale": 0, "files_incomplete": 0,
            "files_matched": matched, "matches": matched, "own": null})
    }

    /// A fact's `osv` object with `(crate, version, id)` matches.
    fn fact_osv(reason: Value, m: &[(&str, &str, &str)]) -> Value {
        let matches: Vec<Value> = m
            .iter()
            .map(|(n, v, id)| json!({"id": id, "ecosystem": "crates.io", "name": n, "version": v}))
            .collect();
        json!({"checked": reason.is_null(), "reason": reason, "own_package": false,
            "looked_up": 5, "matches": matches, "matches_truncated": false})
    }

    /// A fact's `osv` object with advisory matches `m` and malicious
    /// packages matches `bad`, each `(crate, version, id)`.
    fn fact_osv_mal(m: &[(&str, &str, &str)], bad: &[(&str, &str, &str)]) -> Value {
        let mut o = fact_osv(Value::Null, m);
        o["malicious"] = bad
            .iter()
            .map(|(n, v, id)| json!({"id": id, "ecosystem": "crates.io", "name": n, "version": v}))
            .collect();
        o["malicious_truncated"] = json!(false);
        o
    }

    fn osv_top_mal(checked: u64, matched: u64, malicious: u64) -> Value {
        let mut t = osv_topo(checked, matched);
        t["files_malicious"] = json!(malicious);
        t["malicious"] = json!(malicious);
        t
    }

    #[test]
    fn malicious_listings_come_first_in_their_own_words() {
        let f = osv_facts(
            &[
                (
                    "/opt/a",
                    fact_osv_mal(
                        &[("smallvec", "1.6.0", "RUSTSEC-2021-0003")],
                        &[("made-up-crate", "0.0.1", "MAL-2026-1")],
                    ),
                ),
                (
                    "/opt/b",
                    fact_osv_mal(&[], &[("made-up-crate-c", "2.0.0", "MAL-2026-8429")]),
                ),
                ("/opt/c", fact_osv(Value::Null, &[])),
            ],
            &osv_top_mal(3, 1, 2),
        );
        assert_eq!(
            osv_lines(&f),
            [
                "Listed as malicious: 2 of 3 programs with an embedded dependency list have a crate version on the OpenSSF Malicious Packages list in the index of 2026-11-23T00:00:00Z",
                "  /opt/a: made-up-crate 0.0.1 is listed as malicious by OpenSSF Malicious Packages (MAL-2026-1); check it yourself before trusting this program",
                "  /opt/b: made-up-crate-c 2.0.0 is listed as malicious by OpenSSF Malicious Packages (MAL-2026-8429); check it yourself before trusting this program",
                "OSV matches: 1 of 3 programs with an embedded dependency list matched an advisory in the index of 2026-11-23T00:00:00Z",
                "  /opt/a: smallvec 1.6.0 (RUSTSEC-2021-0003)",
            ]
        );
        assert!(!screen(&f, Some(now())).contains("no match in the index"));
        // Only listings, no advisory: no "no match" line, no OSV matches.
        let f = osv_facts(
            &[(
                "/opt/b",
                fact_osv_mal(&[], &[("made-up-crate-c", "2.0.0", "MAL-2026-8429")]),
            )],
            &osv_top_mal(1, 0, 1),
        );
        let lines = osv_lines(&f);
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[0].starts_with("Listed as malicious: 1 of 1 program with"));
        // In a stale index, after the stale line.
        let mut top = osv_top_mal(0, 0, 1);
        top["reason"] = json!(OSV_INDEX_STALE);
        top["stale"] = json!(true);
        top["files_stale"] = json!(1);
        top["age_secs"] = json!(8 * 86_400);
        let f = osv_facts(
            &[(
                "/opt/b",
                fact_osv_mal(&[], &[("made-up-crate-c", "2.0.0", "MAL-2026-8429")]),
            )],
            &top,
        );
        let lines = osv_lines(&f);
        assert!(lines[0].starts_with("OSV index: written 8 days before the scan"));
        assert!(lines[1].starts_with("Listed as malicious: 1 of 1 program with"));
        assert_eq!(lines.len(), 3);
    }

    #[test]
    fn lists_not_read_in_full_are_counted_on_one_line_with_listings() {
        let mal = || fact_osv_mal(&[], &[("made-up-crate-c", "2.0.0", "MAL-2026-8429")]);
        let incomplete = " in the index of 2026-11-23T00:00:00Z, 1 not checked, as a list was not read in full (deps_list_incomplete)";
        // Listings only, fresh: the count rides on the listing heading.
        let mut top = osv_top_mal(1, 0, 1);
        top["files_incomplete"] = json!(1);
        let f = osv_facts(
            &[
                ("/opt/b", mal()),
                ("/opt/c", fact_osv(json!("deps_list_incomplete"), &[])),
            ],
            &top,
        );
        let lines = osv_lines(&f);
        assert_eq!(
            lines,
            [
                format!("Listed as malicious: 1 of 2 programs with an embedded dependency list have a crate version on the OpenSSF Malicious Packages list{incomplete}"),
                "  /opt/b: made-up-crate-c 2.0.0 is listed as malicious by OpenSSF Malicious Packages (MAL-2026-8429); check it yourself before trusting this program".to_string(),
            ]
        );
        // Listings and advisories: on the "OSV matches" heading only.
        let mut top = osv_top_mal(2, 1, 1);
        top["files_incomplete"] = json!(1);
        let f = osv_facts(
            &[
                (
                    "/opt/a",
                    fact_osv(Value::Null, &[("smallvec", "1.6.0", "RUSTSEC-2021-0003")]),
                ),
                ("/opt/b", mal()),
                ("/opt/c", fact_osv(json!("deps_list_incomplete"), &[])),
            ],
            &top,
        );
        let lines = osv_lines(&f);
        let with: Vec<&String> = lines.iter().filter(|l| l.contains("not checked")).collect();
        assert_eq!(with.len(), 1, "{lines:?}");
        assert!(with[0].starts_with("OSV matches: 1 of 3 programs"));
        assert!(with[0].ends_with(incomplete));
        assert!(!lines[0].contains("not checked"));
    }

    #[test]
    fn malicious_lines_are_capped_and_escaped() {
        let f = osv_facts(
            &[(
                "/opt/b\\x1b[31m\\xe2\\x80\\xaeevil\\xff",
                fact_osv_mal(
                    &[],
                    &[
                        ("sm\u{1b}[2Jall\u{202e}vec", "1.0.0\u{2066}\n", "MAL-2026-1"),
                        ("x", "1.0.0", "MAL-2026-01"),
                        ("y", "1.0.0", "\u{1b}]0;title\u{7}"),
                        ("z", "1.0.0", "MAL-2026-3"),
                    ],
                ),
            )],
            &osv_top_mal(1, 0, 1),
        );
        let lines = osv_lines(&f);
        let p = "  /opt/b\\u{001B}[31m\\u{202E}evil\\xFF";
        let tail = "; check it yourself before trusting this program";
        let listed = "is listed as malicious by OpenSSF Malicious Packages";
        let bad = h::INTEGRITY_OSV_BAD_ID;
        assert_eq!(
            lines[1..],
            [
                format!("{p}: sm\\u{{001B}}[2Jall\\u{{202E}}vec 1.0.0\\u{{2066}}\\u{{000A}} {listed} (MAL-2026-1){tail}"),
                format!("{p}: x 1.0.0 {listed} ({bad}){tail}"),
                format!("{p}: y 1.0.0 {listed} ({bad}){tail}"),
                format!("{p}: and 1 more: pezate integrity --json"),
            ]
        );
        let out = screen(&f, Some(now()));
        for c in ['\u{1b}', '\u{202e}', '\u{2066}', '\u{7}'] {
            assert!(!out.contains(c), "{c:?}");
        }
        // More ids than shown for one crate, and more programs than shown.
        let ids: Vec<String> = (1..=5).map(|k| format!("MAL-2026-{k}")).collect();
        let m: Vec<(&str, &str, &str)> = ids.iter().map(|i| ("a", "1.0.0", i.as_str())).collect();
        let n = OSV_PROGRAMS_SHOWN + 2;
        let paths: Vec<String> = (0..n).map(|i| format!("/opt/p{i:02}")).collect();
        let facts: Vec<(&str, Value)> = paths
            .iter()
            .map(|p| (p.as_str(), fact_osv_mal(&[], &m)))
            .collect();
        let lines = osv_lines(&osv_facts(&facts, &osv_top_mal(n as u64, 0, n as u64)));
        assert_eq!(lines.len(), 1 + OSV_PROGRAMS_SHOWN + 1);
        assert_eq!(
            lines[1],
            format!("  /opt/p00: a 1.0.0 {listed} (MAL-2026-1, MAL-2026-2, MAL-2026-3, and 2 more: pezate integrity --json){tail}")
        );
        assert_eq!(
            lines.last().unwrap(),
            "  and 2 more: pezate integrity --json"
        );
        // The scanner's own cap.
        let mut o = fact_osv_mal(&[], &[("a", "1.0.0", "MAL-2026-1")]);
        o["malicious_truncated"] = json!(true);
        let lines = osv_lines(&osv_facts(&[("/opt/a", o)], &osv_top_mal(1, 0, 1)));
        assert_eq!(lines[2], "  /opt/a: more: pezate integrity --json");
    }

    #[test]
    fn facts_without_malicious_members_read_as_before() {
        let f = osv_facts(
            &[(
                "/opt/a",
                fact_osv(Value::Null, &[("smallvec", "1.6.0", "RUSTSEC-2021-0003")]),
            )],
            &osv_topo(1, 1),
        );
        assert!(f.facts[0].osv.as_ref().unwrap().malicious.is_empty());
        assert_eq!(f.osv.as_ref().unwrap().files_malicious, 0);
        let lines = osv_lines(&f);
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("OSV matches: 1 of 1 program"));
    }

    /// The lines of the OSV block: after `Found:`, before the facts.
    fn osv_lines(f: &Facts) -> Vec<String> {
        let out = screen(f, Some(now()));
        assert!(
            out.bytes().all(|b| (0x20..0x7f).contains(&b) || b == b'\n'),
            "{out}"
        );
        let lines: Vec<&str> = out.lines().collect();
        assert!(lines[3].starts_with("Found: "));
        lines[4..]
            .iter()
            .take_while(|l| **l != format!("{}:", h::INTEGRITY_STRONG))
            .map(|l| l.to_string())
            .collect()
    }

    #[test]
    fn osv_matches_are_listed_one_line_a_program() {
        let f = osv_facts(
            &[
                (
                    "/opt/a",
                    fact_osv(Value::Null, &[("smallvec", "1.6.0", "RUSTSEC-2021-0003")]),
                ),
                (
                    "/opt/b",
                    fact_osv(
                        Value::Null,
                        &[
                            ("time", "0.1.43", "GHSA-wcg3-cvx6-7396"),
                            ("time", "0.1.43", "RUSTSEC-2020-0071"),
                        ],
                    ),
                ),
                ("/opt/c", fact_osv(Value::Null, &[])),
            ],
            &osv_topo(3, 2),
        );
        assert_eq!(
            osv_lines(&f),
            [
                "OSV matches: 2 of 3 programs with an embedded dependency list matched an advisory in the index of 2026-11-23T00:00:00Z",
                "  /opt/a: smallvec 1.6.0 (RUSTSEC-2021-0003)",
                "  /opt/b: time 0.1.43 (GHSA-wcg3-cvx6-7396, RUSTSEC-2020-0071)",
            ]
        );
    }

    fn osv_topo(checked: u64, matched: u64) -> Value {
        osv_top("read", Value::Null, checked, matched)
    }

    #[test]
    fn osv_checked_without_a_match_is_not_called_safe() {
        let f = osv_facts(
            &[
                ("/opt/a", fact_osv(Value::Null, &[])),
                ("/opt/b", fact_osv(Value::Null, &[])),
            ],
            &osv_topo(2, 0),
        );
        let lines = osv_lines(&f);
        assert_eq!(
            lines,
            [format!(
                "OSV index: 2 programs with an embedded dependency list checked, no match in the index of 2026-11-23T00:00:00Z ({})",
                h::INTEGRITY_OSV_NOT_PROOF
            )]
        );
        assert!(lines[0].contains("not found is not safe"));
        assert!(!lines[0].contains("no advisory applies"));
        // A list not read in full is counted, with its code.
        let mut top = osv_topo(1, 0);
        top["files_incomplete"] = json!(1);
        let f = osv_facts(
            &[
                ("/opt/a", fact_osv(Value::Null, &[])),
                ("/opt/b", fact_osv(json!("deps_list_incomplete"), &[])),
            ],
            &top,
        );
        assert_eq!(
            osv_lines(&f),
            [format!(
                "OSV index: 1 program with an embedded dependency list checked, no match in the index of 2026-11-23T00:00:00Z, 1 not checked, as a list was not read in full (deps_list_incomplete) ({})",
                h::INTEGRITY_OSV_NOT_PROOF
            )]
        );
    }

    #[test]
    fn osv_index_not_read_says_nothing_was_checked() {
        let not_read = || fact_osv(json!("osv_index_not_read"), &[]);
        let f = osv_facts(
            &[("/opt/a", not_read()), ("/opt/b", not_read())],
            &osv_top("missing", Value::Null, 0, 0),
        );
        assert_eq!(
            osv_lines(&f),
            ["OSV index: missing, so no program was checked against OSV: 2 programs with an embedded dependency list (osv_index_not_read)"]
        );
        let f = osv_facts(
            &[("/opt/a", not_read())],
            &osv_top("refused", json!("osv_index_untrusted"), 0, 0),
        );
        assert_eq!(
            osv_lines(&f),
            [format!(
                "OSV index: {}: 1 program with an embedded dependency list (osv_index_not_read, osv_index_untrusted)",
                h::INTEGRITY_OSV_REFUSED
            )]
        );
        // A refusal code of another shape is not shown.
        let f = osv_facts(
            &[("/opt/a", not_read())],
            &osv_top("refused", json!("\u{1b}[2J evil"), 0, 0),
        );
        assert!(osv_lines(&f)[0].ends_with("(osv_index_not_read, -)"));
        // Matches in a file whose index was not read are not listed: the
        // scanner never writes them, and nothing was looked up.
        let f = osv_facts(
            &[(
                "/opt/a",
                fact_osv(json!("osv_index_not_read"), &[("a", "1.0.0", "X-1")]),
            )],
            &osv_top("missing", Value::Null, 0, 0),
        );
        assert_eq!(osv_lines(&f).len(), 1);
    }

    #[test]
    fn osv_stale_keeps_its_line_and_lists_the_matches() {
        let mut top = osv_topo(0, 1);
        top["reason"] = json!(OSV_INDEX_STALE);
        top["age_secs"] = json!(8 * 86_400);
        top["stale"] = json!(true);
        top["files_stale"] = json!(2);
        let f = osv_facts(
            &[
                (
                    "/opt/a",
                    fact_osv(
                        json!(OSV_INDEX_STALE),
                        &[("smallvec", "1.6.0", "RUSTSEC-2021-0003")],
                    ),
                ),
                ("/opt/b", fact_osv(json!(OSV_INDEX_STALE), &[])),
            ],
            &top,
        );
        assert_eq!(
            osv_lines(&f),
            [
                format!(
                    "OSV index: written 8 days before the scan, more than the limit of 7 days: {} (osv_index_stale)",
                    h::INTEGRITY_OSV_STALE
                ),
                "OSV matches: 1 of 2 programs with an embedded dependency list matched an advisory in the index of 2026-11-23T00:00:00Z".to_string(),
                "  /opt/a: smallvec 1.6.0 (RUSTSEC-2021-0003)".to_string(),
            ]
        );
        // Stale with no match: the stale line alone (it says no program
        // was checked, so there is no "no match" line).
        top["files_matched"] = json!(0);
        let f = osv_facts(&[("/opt/b", fact_osv(json!(OSV_INDEX_STALE), &[]))], &top);
        assert_eq!(osv_lines(&f).len(), 1);
    }

    #[test]
    fn osv_without_a_list_says_so() {
        let f = osv_facts(&[("/opt/a", Value::Null)], &osv_topo(0, 0));
        assert_eq!(
            osv_lines(&f),
            [format!(
                "OSV index: {} 2026-11-23T00:00:00Z",
                h::INTEGRITY_OSV_NO_LIST
            )]
        );
        // A file written without OSV matching: no line at all.
        let mut v: Value = serde_json::from_str(&facts_file(&[("/opt/a", false)])).unwrap();
        v["osv"] = Value::Null;
        let f = parse_facts(v.to_string().as_bytes()).unwrap();
        assert!(osv_lines(&f).is_empty());
    }

    #[test]
    fn osv_strings_from_the_file_are_escaped() {
        let f = osv_facts(
            &[(
                "/opt/b\\x1b[31m\\xe2\\x80\\xaeevil\\xe2\\x80\\x8b\\xff",
                fact_osv(
                    Value::Null,
                    &[
                        (
                            "sm\u{1b}[2Jall\u{202e}vec\u{200b}",
                            "1.0.0\u{2066}\n",
                            "RUSTSEC-2021-0003",
                        ),
                        ("x", "1.0.0", "RUSTSEC 2021 /etc/passwd"),
                        ("y", "1.0.0", "\u{1b}]0;title\u{7}"),
                    ],
                ),
            )],
            &osv_topo(1, 1),
        );
        let lines = osv_lines(&f);
        assert_eq!(
            lines[1],
            format!(
                "  /opt/b\\u{{001B}}[31m\\u{{202E}}evil\\u{{200B}}\\xFF: sm\\u{{001B}}[2Jall\\u{{202E}}vec\\u{{200B}} 1.0.0\\u{{2066}}\\u{{000A}} (RUSTSEC-2021-0003); x 1.0.0 ({bad}); y 1.0.0 ({bad})",
                bad = h::INTEGRITY_OSV_BAD_ID
            )
        );
        let out = screen(&f, Some(now()));
        for c in ['\u{1b}', '\u{202e}', '\u{200b}', '\u{2066}', '\u{7}'] {
            assert!(!out.contains(c), "{c:?}");
        }
        // A date of another shape is not shown either.
        let mut top = osv_topo(1, 0);
        top["generated_at"] = json!("2026\u{1b}[2J");
        let f = osv_facts(&[("/opt/a", fact_osv(Value::Null, &[]))], &top);
        assert!(osv_lines(&f)[0].contains("in the index of - ("));
    }

    #[test]
    fn osv_lists_are_capped() {
        // More programs than shown.
        let n = OSV_PROGRAMS_SHOWN + 3;
        let paths: Vec<String> = (0..n).map(|i| format!("/opt/p{i:02}")).collect();
        let facts: Vec<(&str, Value)> = paths
            .iter()
            .map(|p| {
                (
                    p.as_str(),
                    fact_osv(Value::Null, &[("a", "1.0.0", "RUSTSEC-2021-0001")]),
                )
            })
            .collect();
        let lines = osv_lines(&osv_facts(&facts, &osv_topo(n as u64, n as u64)));
        assert_eq!(lines.len(), 1 + OSV_PROGRAMS_SHOWN + 1);
        assert_eq!(lines[1], "  /opt/p00: a 1.0.0 (RUSTSEC-2021-0001)");
        assert_eq!(
            lines.last().unwrap(),
            "  and 3 more: pezate integrity --json"
        );
        // The facts were cut by the scanner: the count is the top-level one.
        let lines = osv_lines(&osv_facts(&facts[..2], &osv_topo(n as u64, n as u64)));
        assert!(lines[0].starts_with(&format!("OSV matches: {n} of {n} programs")));
        assert_eq!(
            lines.last().unwrap(),
            &format!("  and {} more: pezate integrity --json", n - 2)
        );
        // More crates and ids than shown on one line.
        let m: Vec<(&str, &str, &str)> = vec![
            ("a", "1.0.0", "A-1"),
            ("a", "1.0.0", "A-2"),
            ("a", "1.0.0", "A-3"),
            ("a", "1.0.0", "A-4"),
            ("a", "1.0.0", "A-5"),
            ("b", "1.0.0", "B-1"),
            ("c", "1.0.0", "C-1"),
            ("d", "1.0.0", "D-1"),
            ("e", "1.0.0", "E-1"),
        ];
        let lines = osv_lines(&osv_facts(
            &[("/opt/a", fact_osv(Value::Null, &m))],
            &osv_topo(1, 1),
        ));
        assert_eq!(
            lines[1],
            "  /opt/a: a 1.0.0 (A-1, A-2, A-3, and 2 more: pezate integrity --json); b 1.0.0 (B-1); c 1.0.0 (C-1); and 2 more: pezate integrity --json"
        );
        // The scanner's own cap.
        let mut o = fact_osv(Value::Null, &[("a", "1.0.0", "A-1")]);
        o["matches_truncated"] = json!(true);
        let lines = osv_lines(&osv_facts(&[("/opt/a", o)], &osv_topo(1, 1)));
        assert_eq!(
            lines[1],
            "  /opt/a: a 1.0.0 (A-1); more: pezate integrity --json"
        );
    }

    #[test]
    fn osv_block_of_the_scanners_own_file() {
        use pezated_scan::osvindex as osv;
        use pezated_scan::output as out;
        assert_eq!(OSV_NOT_READ, osv::NOT_CHECKED_INDEX);
        assert_eq!(MAX_OSV_ID, osv::MAX_ID);
        let fact = |p: &[u8]| pezated_scan::Fact {
            path: p.to_vec(),
            dev: 1,
            ino: 2,
            uid: 0,
            gid: 0,
            mode: 0o100_755,
            size: 4,
            mtime: 0,
            ctime: 0,
            ctime_nsec: 0,
            kind: pezated_scan::Kind::Elf,
            registered: false,
            ledger: None,
            u2: false,
            strong: false,
            sha256: None,
        };
        let report = pezated_scan::ScanReport {
            facts: vec![fact(b"/opt/a"), fact(b"/opt/b")],
            ..pezated_scan::ScanReport::default()
        };
        let registry = pezated_scan::Registry::empty();
        let pip = pezated_scan::PipLedger::default();
        let run = out::RunResult {
            started_at: "2026-11-24T03:00:00Z".into(),
            finished_at: "2026-11-24T03:02:00Z".into(),
            registry: &registry,
            report: &report,
            elf: &[None, None],
            elf_budget_reached: false,
            pip: &pip,
            pip_applied: pezated_scan::ledger::Applied::default(),
            previous: &pezated_scan::previous::Previous::Missing,
            since: &[None, None],
            diff: pezated_scan::previous::Diff::default(),
        };
        let index = osv::parse(b"pezate-lang-osv-index/1\t2026-11-23T00:00:00Z\t0\n").unwrap();
        let hit = osv::FileMatches {
            matches: vec![osv::Match {
                ecosystem: pezated_scan::deps::Ecosystem::CratesIo,
                name: "smallvec".into(),
                version: "1.6.0".into(),
                id: "RUSTSEC-2021-0003".into(),
            }],
            truncated: false,
            malicious: vec![osv::Match {
                ecosystem: pezated_scan::deps::Ecosystem::CratesIo,
                name: "made-up-crate".into(),
                version: "0.0.1".into(),
                id: "MAL-2026-1".into(),
            }],
            malicious_truncated: false,
            looked_up: 4,
        };
        let fact_osv = |m: Option<osv::FileMatches>| osv::FactOsv {
            own_package: false,
            matches: m,
            complete: true,
            index_stale: false,
        };
        let block = |o: &osv::OsvRun| {
            let (bytes, _) = out::facts_json_with(&run, Some(o));
            osv_lines(&parse_facts(&bytes).unwrap())
        };
        // Read, one match.
        let o = osv::OsvRun {
            index: osv::IndexState::Read(index.clone()),
            facts: vec![
                Some(fact_osv(Some(hit.clone()))),
                Some(fact_osv(Some(osv::FileMatches::default()))),
            ],
            own: None,
            index_age: Some(10_800),
            index_stale: false,
        };
        assert_eq!(
            block(&o),
            [
                "Listed as malicious: 1 of 2 programs with an embedded dependency list have a crate version on the OpenSSF Malicious Packages list in the index of 2026-11-23T00:00:00Z",
                "  /opt/a: made-up-crate 0.0.1 is listed as malicious by OpenSSF Malicious Packages (MAL-2026-1); check it yourself before trusting this program",
                "OSV matches: 1 of 2 programs with an embedded dependency list matched an advisory in the index of 2026-11-23T00:00:00Z",
                "  /opt/a: smallvec 1.6.0 (RUSTSEC-2021-0003)",
            ]
        );
        // The ID rule is the scanner's.
        assert_eq!(MAX_MAL_ID, osv::MAX_MALICIOUS_ID);
        for id in [
            "MAL-2026-5001",
            "MAL-2026-8429",
            "MAL-2026-9999999",
            "MAL-2026-01",
            "MAL-2026-12345678",
            "MAL-2026-",
            "MAL-26-1",
            "mal-2026-1",
            "MAL-2026-1/x",
            "RUSTSEC-2021-0003",
        ] {
            assert_eq!(is_mal_id(id), osv::is_malicious_id(id), "{id}");
        }
        // Read, no match.
        let o = osv::OsvRun {
            facts: vec![Some(fact_osv(Some(osv::FileMatches::default()))), None],
            ..o
        };
        assert!(block(&o)[0].starts_with(
            "OSV index: 1 program with an embedded dependency list checked, no match in the index of 2026-11-23T00:00:00Z"
        ));
        // Read, no list.
        let o = osv::OsvRun {
            facts: vec![None, None],
            ..o
        };
        assert_eq!(
            block(&o),
            [format!(
                "OSV index: {} 2026-11-23T00:00:00Z",
                h::INTEGRITY_OSV_NO_LIST
            )]
        );
        // Refused.
        let o = osv::OsvRun {
            index: osv::IndexState::Refused(osv::codes::OSV_INDEX_UNTRUSTED),
            facts: vec![Some(fact_osv(None)), None],
            own: None,
            index_age: None,
            index_stale: false,
        };
        assert!(block(&o)[0].ends_with(
            "1 program with an embedded dependency list (osv_index_not_read, osv_index_untrusted)"
        ));
        // Missing.
        let o = osv::OsvRun {
            index: osv::IndexState::Missing,
            ..o
        };
        assert_eq!(
            block(&o),
            ["OSV index: missing, so no program was checked against OSV: 1 program with an embedded dependency list (osv_index_not_read)"]
        );
        // Every refusal code passes the shape check.
        for c in osv::codes::ALL {
            assert!(is_code(c), "{c}");
        }
    }

    #[test]
    fn integrity_json_is_the_raw_facts() {
        let d = dir("json");
        let text = facts_file(&[("/opt/a", false)]);
        let p = write(&d, "f.json", text.as_bytes(), 0o640);
        let f = load_facts_from(&p, Some(me())).unwrap();
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(f.raw, v);
        assert_eq!(f.raw["counts"]["files"], 9);
    }

    #[test]
    fn integrity_refusals() {
        let d = dir("frefuse");
        assert_eq!(
            load_facts_from(&d.0.join("none"), Some(me())).unwrap_err(),
            "no scan result yet"
        );
        let text = facts_file(&[("/opt/a", false)]);
        let p = write(&d, "f.json", text.as_bytes(), 0o640);
        assert_eq!(
            load_facts_from(&p, Some(me() + 1)).unwrap_err(),
            "the scan facts were refused (wrong_owner)"
        );
        for bad in [
            facts_file(&[("relative", false)]),
            facts_file(&[("/opt/\u{1b}", false)]),
            facts_file(&[("/opt/\\x41", false)]),
            text.replace("ascii-backslash-x", "utf-8"),
            text.replace("00112233445566778899aabbccddeeff", "../x"),
        ] {
            let p = write(&d, "b.json", bad.as_bytes(), 0o640);
            assert!(load_facts_from(&p, Some(me())).is_err(), "{bad}");
        }
        // Not readable by this user (unless it is root).
        let p = write(&d, "p.json", text.as_bytes(), 0o000);
        if std::fs::metadata("/proc/self").unwrap().uid() != 0 {
            let e = load_facts_from(&p, Some(me())).unwrap_err();
            assert!(e.contains("permission denied"), "{e}");
            assert!(e.contains("pezate-admin"), "{e}");
        }
    }

    #[test]
    fn the_scanners_own_files_are_read() {
        use pezated_scan::output as out;
        let fact = pezated_scan::Fact {
            path: b"/opt/x\x1b\xff\\".to_vec(),
            dev: 1,
            ino: 2,
            uid: 0,
            gid: 0,
            mode: 0o100_755,
            size: 4,
            mtime: 0,
            ctime: 0,
            ctime_nsec: 0,
            kind: pezated_scan::Kind::Shebang,
            registered: false,
            ledger: None,
            u2: true,
            strong: true,
            sha256: None,
        };
        let report = pezated_scan::ScanReport {
            facts: vec![fact],
            ..pezated_scan::ScanReport::default()
        };
        let registry = pezated_scan::Registry::empty();
        let pip = pezated_scan::PipLedger::default();
        let run = out::RunResult {
            started_at: "2026-11-24T03:00:00Z".into(),
            finished_at: "2026-11-24T03:02:00Z".into(),
            registry: &registry,
            report: &report,
            elf: &[None],
            elf_budget_reached: false,
            pip: &pip,
            pip_applied: pezated_scan::ledger::Applied::default(),
            previous: &pezated_scan::previous::Previous::Missing,
            since: &[None],
            diff: pezated_scan::previous::Diff::default(),
        };
        let (bytes, _) = out::facts_json(&run);
        let f = parse_facts(&bytes).unwrap();
        assert_eq!(f.facts[0].path, b"/opt/x\x1b\xff\\");
        assert!(f.facts[0].strong);
        assert_eq!(f.osv_stale, None);
        // The scanner's stale index, as its facts file says it.
        use pezated_scan::osvindex as osv;
        assert_eq!(OSV_INDEX_STALE, osv::NOT_CHECKED_STALE);
        assert!(osv::NOT_CHECKED_CODES.contains(&OSV_INDEX_STALE));
        // The limit the screen names.
        assert_eq!(osv::MAX_INDEX_AGE_SECS, 7 * 86_400);
        assert!(h::INTEGRITY_OSV_BEFORE.contains("7 days"));
        let index = osv::parse(b"pezate-lang-osv-index/1\t2026-11-14T00:00:00Z\t0\n").unwrap();
        for (age, stale) in [(8 * 86_400 + 5, true), (86_400, false)] {
            let o = osv::OsvRun {
                index: osv::IndexState::Read(index.clone()),
                facts: vec![None],
                own: None,
                index_age: Some(age),
                index_stale: stale,
            };
            let (bytes, _) = out::facts_json_with(&run, Some(&o));
            let f = parse_facts(&bytes).unwrap();
            let want = stale.then_some(OsvStale {
                age_secs: Some(age),
            });
            assert_eq!(f.osv_stale, want);
            assert_eq!(
                f.raw["osv"]["reason"],
                if stale {
                    json!(OSV_INDEX_STALE)
                } else {
                    Value::Null
                }
            );
        }
        let all: Vec<u8> = (0..=255u8).collect();
        assert_eq!(unescape(&out::escape(&all)), Some(all));
        assert_eq!(PATH_ENCODING, out::PATH_ENCODING);
        let counts = out::SummaryCounts::of(&report, &registry, false);
        let ok = out::status_json(
            "2026-11-24T03:00:00Z",
            "2026-11-24T03:02:00Z",
            "ok",
            None,
            Some(counts),
            Some(false),
        );
        assert!(ScanStatus::parse(&ok).is_ok());
        let failed = out::status_json(
            "2026-11-24T03:00:00Z",
            "2026-11-24T03:02:00Z",
            "failed",
            Some("config_invalid"),
            None,
            None,
        );
        assert_eq!(
            ScanStatus::parse(&failed).unwrap().code.as_deref(),
            Some("config_invalid")
        );
        assert_eq!(STATUS_FORMAT, out::STATUS_FORMAT);
        assert_eq!(FACTS_FORMAT, out::FACTS_FORMAT);
        assert_eq!(MAX_FACTS_BYTES, out::MAX_FACTS_BYTES as u64);
        assert_eq!(MAX_STATUS_BYTES, out::MAX_STATUS_BYTES as u64);
        for c in pezated_scan::run::codes::ALL {
            assert!(is_code(c), "{c}");
        }
    }

    #[test]
    fn paths_unescape_and_render() {
        assert_eq!(unescape("/a\\\\b\\x00").unwrap(), b"/a\\b\x00");
        assert_eq!(unescape("/a\\x5c"), None);
        assert_eq!(unescape("/a\\"), None);
        assert_eq!(render_path(b"/a\\b"), "/a\\\\b");
        assert_eq!(render_path(b"/\xff\x1b"), "/\\xFF\\u{001B}");
        assert_eq!(render_path("/caf\u{e9}".as_bytes()), "/caf\\u{00E9}");
    }
}

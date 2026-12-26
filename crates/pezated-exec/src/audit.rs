// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The daemon's state file and its binding to the audit log.
//!
//! The state file holds the executor's own state and, beside it, where the
//! audit log ended when the state was written: the current log file, its
//! genesis value, the last `seq` and the last hash. Every write goes to the
//! log first and to the state file second, so after a crash the log can be
//! longer than the state says, never shorter.
//!
//! At start:
//!
//! - a log shorter than the stored `seq` is `log_truncated`;
//! - a log whose line at the stored `seq` has another hash, or whose
//!   genesis differs, is `log_mismatch`;
//! - a log longer than stored is accepted (a crash between the two
//!   writes); the caller records how many lines were ahead;
//! - a rotation recorded as started is finished (see
//!   [`pezate_auditlog::Log::rotate`] for the order of steps).
//!
//! A state file missing while a log exists is `state_missing`: deleting the
//! state must not give a fresh executor silently.
//!
//! Every commit also keeps the marker file beside the state file
//! ([`crate::busy::MARKER_NAME`], the order is described there).

use std::io::{ErrorKind, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use pezate_auditlog::Log;
use pezate_exec_host::state::StateFile;
use serde_json::Value;

pub use pezate_rollback_core::state::{
    newer_version, Binding, Newer, Rotating, Saved, SAVED_VERSION, STATE_NAME,
};

use crate::busy::{Marker, MARKER_NAME};
use crate::codes::StartError;
use crate::dhost::LogHead;

/// Mode of the marker file: root's prerm reads it, nothing in it is
/// secret.
pub const MARKER_MODE: u32 = 0o644;

/// The fixed journal line when the marker could not be written after the
/// state file (once until a write succeeds again).
pub const MARKER_WRITE_FAILED: &str = "busy_marker_write_failed";

/// The steps of a commit, for tests that make one of them fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// The marker before the state file (only when going busy).
    MarkerBefore,
    /// The state file.
    State,
    /// The marker after the state file.
    MarkerAfter,
}

/// The first log file's name in the log directory
/// ([`pezate_auditlog::FIRST_LOG_NAME`]).
pub const FIRST_LOG: &str = pezate_auditlog::FIRST_LOG_NAME;
/// Mode of a log file: the owner writes, the group (`pezate-admin`, from
/// the setgid directory) reads.
pub const LOG_MODE: u32 = 0o640;

/// `audit.jsonl`, or `audit.<n>.jsonl` for the n-th rotation, under the
/// rule of [`pezate_auditlog::parse_rotation_name`].
pub fn is_log_name(s: &str) -> bool {
    pezate_auditlog::parse_rotation_name(s).is_some()
}

/// The file after `current`; `None` when `current` is not a log file
/// name or is the last one ([`pezate_auditlog::MAX_ROTATION`]): the
/// rotations are exhausted.
pub fn next_log_name(current: &str) -> Option<String> {
    let n = pezate_auditlog::parse_rotation_name(current)?
        .number()
        .checked_add(1)?;
    pezate_auditlog::rotation_name(n)
}

fn check_binding(b: &Binding) -> bool {
    is_log_name(&b.file)
        && pezate_plan_model::is_sha256(&b.genesis)
        && pezate_plan_model::is_sha256(&b.head)
        && (b.last_seq.is_some() || b.head == b.genesis)
        && b.rotating.as_ref().is_none_or(|r| {
            is_log_name(&r.file)
                && r.file != b.file
                && pezate_plan_model::is_sha256(&r.genesis)
                && r.genesis == b.head
        })
}

/// The checks the daemon makes on a state file it parsed: a known
/// version, a host id of the right form, the log binding, the machine-id
/// hash's form, and the form of the fields version 9 added to each
/// procedure ([`exec_fields_ok`]).
pub(crate) fn check_saved(s: &Saved) -> bool {
    (1..=SAVED_VERSION).contains(&s.v)
        && s.host_id.len() == 32
        && s.host_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && check_binding(&s.log)
        && s.machine_id_sha256.as_deref().is_none_or(is_hex64)
        && s.first_genesis.as_deref().is_none_or(|g| {
            // While the first file is still the current one, it is that
            // file's genesis.
            pezate_plan_model::is_sha256(g) && (s.log.file != FIRST_LOG || s.log.genesis == g)
        })
        && s.exec.as_deref().is_none_or(exec_fields_ok)
}

/// Version 9's fields of each procedure in the executor's state are of
/// their form: `boot_refusal` with codes and a
/// package token, `kernel_release` a plain release, the looks at the boot
/// files summaries (`sha256:<hex>`), why the look at a rollback's switch
/// or at the end of the steps could not be taken one of
/// [`pezate_exec::BOOT_LOOK_FAILURES`] (at the end of the steps, never
/// the switch-only [`pezate_exec::BOOT_SWITCH_NO_BOOT_ID`]). A state the view
/// cannot parse is left to the executor, which reads it strictly.
fn exec_fields_ok(exec: &str) -> bool {
    let Some(v) = crate::view::View::parse(exec.as_bytes()) else {
        return true;
    };
    v.plans.iter().all(|p| {
        p.boot_refusal
            .as_ref()
            .is_none_or(|r| crate::view::clean_boot_refusal(r).as_ref() == Some(r))
            && p.kernel_release
                .as_deref()
                .is_none_or(pezate_exec::boot::release_ok)
            && p.landing_detail
                .as_deref()
                .is_none_or(|d| pezate_exec::LANDING_DETAILS.contains(&d))
            && p.boot_inventory_at_switch_unavailable
                .as_deref()
                .is_none_or(|c| pezate_exec::BOOT_LOOK_FAILURES.contains(&c))
            && p.boot_inventory_after_unavailable
                .as_deref()
                .is_none_or(crate::view::apply_end_look_code_ok)
            && [
                &p.boot_inventory,
                &p.boot_inventory_after,
                &p.boot_inventory_at_switch,
                &p.boot_inventory_watched,
            ]
            .into_iter()
            .all(|i| i.as_deref().is_none_or(pezate_plan_model::is_sha256))
    })
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Most bytes read from the machine-id file; the real one is 33.
const MACHINE_ID_MAX: u64 = 256;

/// The sha256 (64 lowercase hex) of the machine-id at `path`
/// (`/etc/machine-id`), trimmed of surrounding whitespace. `None` when the
/// file cannot be read or its trimmed content is not 32 lowercase hex
/// digits (a missing, empty or `uninitialized` machine-id): then nothing
/// is recorded or compared. Only the hash is kept or logged, never the
/// machine-id itself.
pub fn machine_id_sha256(path: &Path) -> Option<String> {
    use std::io::Read;
    let mut buf = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(MACHINE_ID_MAX)
        .read_to_end(&mut buf)
        .ok()?;
    let id = std::str::from_utf8(&buf).ok()?.trim();
    let ok = id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !ok {
        return None;
    }
    let h = pezate_plan_model::hash_bytes(id.as_bytes());
    h.strip_prefix("sha256:")
        .filter(|x| is_hex64(x))
        .map(str::to_string)
}

/// Publish `id` at `path` (`/run/pezate-exec/host_id`) for the planner
/// and the notifier ([`pezate_plan_model::host_id`]): exactly the id and a
/// newline, mode 0644, owned by the executor (the caller). Written to a
/// temporary file in the same directory, given its mode, synced, then
/// renamed over the old file, so a reader sees the old file or the new one,
/// never a part. A leftover temporary file from an earlier start is
/// removed first. Any failure is `host_id_write_failed`: without the file
/// no plan can carry the right host id.
pub fn publish_host_id(path: &Path, id: &str) -> Result<(), StartError> {
    use std::os::unix::fs::OpenOptionsExt;
    let fail = |d| StartError::with("host_id_write_failed", d);
    if !pezate_plan_model::host_id::is_host_id(id) {
        return Err(fail("bad_host_id"));
    }
    let dir = path.parent().ok_or(fail("no_parent"))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or(fail("bad_name"))?;
    let tmp = dir.join(format!(".{name}.tmp"));
    match std::fs::symlink_metadata(&tmp) {
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Ok(m) if m.file_type().is_file() || m.file_type().is_symlink() => {
            std::fs::remove_file(&tmp).map_err(|_| fail("stale_tmp"))?;
        }
        _ => return Err(fail("stale_tmp")),
    }
    let mode = pezate_plan_model::host_id::HOST_ID_MODE;
    let written = (|| -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)?;
        // The umask may have taken bits away.
        f.set_permissions(std::fs::Permissions::from_mode(mode))?;
        f.write_all(pezate_plan_model::host_id::encode(id).as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)?;
        // The rename itself survives a crash only once the directory is
        // synced; /run is a tmpfs, but the path is injectable.
        std::fs::File::open(dir)?.sync_all()
    })();
    if written.is_err() {
        if std::fs::symlink_metadata(&tmp).is_ok_and(|m| m.file_type().is_file()) {
            let _ = std::fs::remove_file(&tmp);
        }
        return Err(fail("write"));
    }
    Ok(())
}

/// Random bytes from the kernel.
pub fn random(n: usize) -> Result<Vec<u8>, StartError> {
    pezate_auditlog::random(n).map_err(|_| StartError::new("bad_environment"))
}

/// The hash of the line with `seq` in a verified log file.
fn line_hash(bytes: &[u8], seq: u64) -> Option<String> {
    let idx = usize::try_from(seq).ok()?;
    let line = bytes.split(|b| *b == b'\n').nth(idx)?;
    let v: Value = serde_json::from_slice(line).ok()?;
    if v.get("seq")?.as_u64()? != seq {
        return None;
    }
    v.get("hash")?.as_str().map(str::to_string)
}

fn set_log_mode(path: &Path) -> Result<(), StartError> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(LOG_MODE))
        .map_err(|_| StartError::new("log_invalid"))
}

/// The `hash` of the last line of the regular file `f` of `len` bytes,
/// read from its end only (a line is at most
/// [`pezate_auditlog::MAX_LINE`] bytes). `None` when it is empty or its
/// last line is not of the log's shape.
fn last_hash(f: &std::fs::File, len: u64) -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};
    let tail = u64::try_from(pezate_auditlog::MAX_LINE)
        .ok()?
        .checked_add(2)?;
    let from = len.saturating_sub(tail);
    let mut f = f;
    f.seek(SeekFrom::Start(from)).ok()?;
    let mut buf = Vec::new();
    f.take(tail).read_to_end(&mut buf).ok()?;
    let body = buf.strip_suffix(b"\n")?;
    let line = match body.iter().rposition(|b| *b == b'\n') {
        Some(i) => &body[i + 1..],
        // The whole tail is one line: only when it is the whole file.
        None if from == 0 => body,
        None => return None,
    };
    let v: Value = serde_json::from_slice(line).ok()?;
    v.get("hash")?.as_str().map(str::to_string)
}

/// Whether the log file before `file` (`audit.<n-1>.jsonl`, or
/// [`FIRST_LOG`] before `audit.1.jsonl`) is in `dir`; `true` for
/// [`FIRST_LOG`] itself, which has none. Only a regular file counts,
/// opened without following a link (a directory, a link or anything
/// else is not there). Its last line's hash must be `genesis`, the
/// genesis `file` was bound to (the head it was rotated from), or
/// `log_mismatch`.
fn previous_present(dir: &Path, file: &str, genesis: &str) -> Result<bool, StartError> {
    use std::os::unix::fs::OpenOptionsExt;
    let n = pezate_auditlog::parse_rotation_name(file)
        .ok_or(StartError::new("log_invalid"))?
        .number();
    let Some(before) = n.checked_sub(1) else {
        return Ok(true);
    };
    let name = pezate_auditlog::rotation_name(before).ok_or(StartError::new("log_invalid"))?;
    let flags = rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK;
    let f = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags.bits() as i32)
        .open(dir.join(name))
    {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
        // A link (`ELOOP`).
        Err(e) if e.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) => {
            return Ok(false)
        }
        Err(_) => return Err(StartError::new("log_invalid")),
    };
    let meta = f.metadata().map_err(|_| StartError::new("log_invalid"))?;
    if !meta.file_type().is_file() {
        return Ok(false);
    }
    if last_hash(&f, meta.len()).as_deref() != Some(genesis) {
        return Err(StartError::with("log_mismatch", "previous_head"));
    }
    Ok(true)
}

/// Whether `dir` holds any `audit*.jsonl` (a log file, or what is left
/// of one), of whatever type.
fn any_log_file(dir: &Path) -> Result<bool, StartError> {
    let entries = std::fs::read_dir(dir).map_err(|_| StartError::new("log_invalid"))?;
    for e in entries {
        let e = e.map_err(|_| StartError::new("log_invalid"))?;
        let name = e.file_name();
        let name = name.as_encoded_bytes();
        if name.starts_with(pezate_auditlog::LOG_BASE_NAME.as_bytes())
            && name.ends_with(pezate_auditlog::LOG_SUFFIX.as_bytes())
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The log file before `file`: `audit.<n-1>.jsonl`, or [`FIRST_LOG`]
/// before `audit.1.jsonl`; `None` for [`FIRST_LOG`] itself and for a
/// name that is not a log file.
fn previous_log_name(file: &str) -> Option<String> {
    let n = pezate_auditlog::parse_rotation_name(file)?.number();
    pezate_auditlog::rotation_name(n.checked_sub(1)?)
}

/// Open the log file named by `b` and check it against `b`. Returns the
/// log and how many lines it has beyond what `b` records.
fn open_bound(dir: &Path, b: &Binding, owner: u32) -> Result<(Log, u64), StartError> {
    let path = dir.join(&b.file);
    match std::fs::symlink_metadata(&path) {
        Ok(_) => {}
        // Opening would create an empty file; a log with lines is gone.
        Err(e) if e.kind() == ErrorKind::NotFound && b.last_seq.is_some() => {
            return Err(StartError::with("log_truncated", "log_missing"));
        }
        // An empty file after a rotation: made again only while the
        // file before it is still there; a gap in the files is refused.
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if !previous_present(dir, &b.file, &b.genesis)? {
                return Err(StartError::with("log_truncated", "log_missing"));
            }
        }
        Err(_) => return Err(StartError::new("log_invalid")),
    }
    let log = Log::open(&path, &b.genesis, owner).map_err(|e| match e.code {
        "genesis_mismatch" => StartError::with("log_mismatch", e.code),
        c => StartError::with("log_invalid", c),
    })?;
    set_log_mode(&path)?;
    let lines = log.next_seq();
    let ahead = match b.last_seq {
        None => lines,
        Some(s) => {
            if lines <= s {
                return Err(StartError::new("log_truncated"));
            }
            let bytes = std::fs::read(&path).map_err(|_| StartError::new("log_invalid"))?;
            if line_hash(&bytes, s).as_deref() != Some(b.head.as_str()) {
                return Err(StartError::new("log_mismatch"));
            }
            lines - s - 1
        }
    };
    Ok((log, ahead))
}

/// The data of the `state_behind_log` event a start logs when the log
/// had `ahead` lines past the state: their count (`lines`), and the `seq`
/// of the first and the last of them (`first_seq`, `last_seq`). `last_seq`
/// is the `seq` of the last line taken in ([`Audit::ahead_last_seq`]: the
/// binding right after [`Audit::open`], or the line before the carried
/// record after a rotation finished at the start), so `first_seq` is
/// `last_seq + 1 - ahead`.
pub fn state_behind_log_data(ahead: u64, last_seq: Option<u64>) -> Value {
    let mut data = serde_json::json!({ "op": "start", "lines": ahead });
    if let Some(last) = last_seq.filter(|_| ahead > 0) {
        if let Some(first) = (last + 1).checked_sub(ahead) {
            data["first_seq"] = first.into();
            data["last_seq"] = last.into();
        }
    }
    data
}

/// The `seq` ranges (inclusive) a `state_behind_log` line `v` at `seq`
/// says were taken in, for [`Audit::last_rollback_result`]:
///
/// - the lines just before it, as many as `lines` (every version wrote
///   this; a missing or malformed `lines` counts as all lines before it);
/// - and, when the line carries them (logs from this version on), the
///   range `first_seq` to `last_seq` (malformed, or not below the event
///   itself: all lines before it).
///
/// Both are returned and the caller refuses their union, so a forged or
/// malformed event of any shape can only widen what is refused, never
/// narrow what a genuine one names.
pub fn state_behind_log_ranges(v: &Value, seq: u64) -> Vec<(u64, u64)> {
    let all_before = (0, seq.saturating_sub(1));
    let mut out = Vec::new();
    if seq == 0 {
        // Nothing is before the first line.
        return out;
    }
    let n = v
        .pointer("/data/lines")
        .and_then(Value::as_u64)
        .unwrap_or(u64::MAX);
    if n > 0 {
        out.push((seq.saturating_sub(n), seq - 1));
    }
    let first = v.pointer("/data/first_seq");
    let last = v.pointer("/data/last_seq");
    if first.is_some() || last.is_some() {
        match (first.and_then(Value::as_u64), last.and_then(Value::as_u64)) {
            (Some(f), Some(l)) if f <= l && l < seq => out.push((f, l)),
            _ => out.push(all_before),
        }
    }
    out
}

/// The journal line written after each append: the same fields, in the
/// same order, as the `status` answer's `log` ([`LogHead::fields`]), then
/// the event name.
pub fn journal_line(b: &Binding, event: &str) -> String {
    let h = LogHead::of(b);
    pezate_auditlog::journal_line("pezated-exec", &h.file, h.seq, &h.hash, event)
}

/// The open audit log and the state file it is bound to.
#[derive(Debug)]
pub struct Audit {
    log: Option<Log>,
    dir: PathBuf,
    state: StateFile,
    /// The marker file beside the state file.
    marker: StateFile,
    /// What the marker must say for [`Audit::saved`]; `None` when its
    /// executor's state could not be read (the marker is then removed,
    /// which a reader takes as unknown).
    want: Option<Marker>,
    /// What the marker file is known to hold from this daemon's last
    /// successful write of it; `None` when unknown (at start, or after a
    /// failed write).
    on_disk: Option<Marker>,
    /// The last write of the marker after the state file failed (the
    /// journal line is written once until one succeeds).
    marker_failing: bool,
    /// The step a test makes fail.
    #[cfg(test)]
    pub fail_at: Option<Step>,
    /// What the state file holds (or will hold at the next commit).
    pub saved: Saved,
    journal: bool,
    /// Set when the state read at open had an older version: that
    /// version, and the plan hashes of the procedures sent back to
    /// `pending` by the upgrade.
    pub upgraded: Option<(u32, Vec<String>)>,
    /// What the upgrade from version 18 or below set aside: procedures
    /// and hand-offs that carry a word of before the Level-B rename
    /// (`pezate_exec::upgrade_renamed_words`). Empty otherwise.
    pub renamed: pezate_exec::SetAside,
    /// This start made the state, the first log file and its genesis (no
    /// state and no log were there).
    pub created: bool,
    /// The record of automatic approval, rebuilt from the current log
    /// file at open and fed every event appended since.
    pub auto: crate::auto_ledger::AutoLedger,
    /// Where the state read at this start said the log ended (its file
    /// and the `seq` of its last line), before the lines past it were
    /// taken in. Those lines are exactly what another writer can add while
    /// the daemon is stopped; a `rollback_result` among them never
    /// confirms a rollback ([`Audit::last_rollback_result`]).
    start: (String, Option<u64>),
    /// The `seq` of the last of the lines past the state that this start
    /// took in (the count [`Audit::open`] returns ends there), for
    /// [`state_behind_log_data`]: the end of the log right after the open,
    /// except after a rotation finished at this start, whose new file's
    /// lines come before the record it carries forward.
    pub ahead_last_seq: Option<u64>,
}

impl Audit {
    /// Read the state, open the log and check one against the other.
    /// Returns the audit and how many log lines were ahead of the state.
    pub fn open(
        state: StateFile,
        log_dir: &Path,
        log_owner: u32,
        journal: bool,
    ) -> Result<(Audit, u64), StartError> {
        Audit::open_adopting(state, log_dir, log_owner, journal, None)
    }

    /// [`Audit::open`] with the root runner's host id `runner` (read from
    /// its file and already checked), when given: at the first start it
    /// becomes the host id (else a new one is made); at a later start
    /// another id in the state fails the start with
    /// [`crate::server::RUNNER_HOST_ID_MISMATCH`], checked as soon as the
    /// state is parsed, before any upgrade, rotation finish or write.
    pub fn open_adopting(
        state: StateFile,
        log_dir: &Path,
        log_owner: u32,
        journal: bool,
        runner: Option<&str>,
    ) -> Result<(Audit, u64), StartError> {
        let loaded = state
            .load()
            .map_err(|_| StartError::new("state_unreadable"))?;
        let Some(bytes) = loaded else {
            return Audit::first(state, log_dir, log_owner, journal, runner).map(|a| (a, 0));
        };
        let saved: Saved =
            serde_json::from_slice(&bytes).map_err(|_| StartError::new("state_invalid"))?;
        if !check_saved(&saved) {
            return Err(StartError::new("state_invalid"));
        }
        // The root runner's file holds another host id: refused before
        // anything below may write the state or the log.
        if runner.is_some_and(|id| id != saved.host_id) {
            return Err(StartError {
                hint: Some(crate::server::RUNNER_HOST_ID_MISMATCH_HINT),
                ..StartError::new(crate::server::RUNNER_HOST_ID_MISMATCH)
            });
        }
        // An older version is written back as this one, with the fields
        // it lacked at their defaults.
        let mut saved = saved;
        let mut upgraded = None;
        let mut renamed = pezate_exec::SetAside::default();
        if saved.v < SAVED_VERSION {
            let mut reset = Vec::new();
            if saved.v < 3 {
                // The executor's state before the auditor's result had its
                // current shape: no old mark list counts as a review, and
                // no old approval is trusted.
                if let Some(exec) = &saved.exec {
                    let (bytes, r) = pezate_exec::upgrade_v2_state(exec.as_bytes())
                        .map_err(|r| StartError::with("state_invalid", r.code))?;
                    let text =
                        String::from_utf8(bytes).map_err(|_| StartError::new("state_invalid"))?;
                    saved.exec = Some(text);
                    reset = r;
                }
            }
            if saved.v < 12 {
                // The approval records before they named the restore
                // backend: none can be kept, as a signature covers the
                // record's bytes.
                if let Some(exec) = &saved.exec {
                    let (bytes, r) = pezate_exec::upgrade_unbound_records(exec.as_bytes())
                        .map_err(|r| StartError::with("state_invalid", r.code))?;
                    let text =
                        String::from_utf8(bytes).map_err(|_| StartError::new("state_invalid"))?;
                    saved.exec = Some(text);
                    for id in r {
                        if !reset.contains(&id) {
                            reset.push(id);
                        }
                    }
                }
            }
            if saved.v < 20 {
                // Before hand-offs (the executor's state of version 1,
                // read with none), before their configuration's hash
                // (version 2, read as it is) or before the `superseded`
                // state (version 3, read as it is: nothing waiting is
                // replaced by the upgrade). Last, after the upgrades
                // above, which read the version-1 shape.
                if let Some(exec) = &saved.exec {
                    let bytes = pezate_exec::upgrade_hand_offs(exec.as_bytes())
                        .map_err(|r| StartError::with("state_invalid", r.code))?;
                    let text =
                        String::from_utf8(bytes).map_err(|_| StartError::new("state_invalid"))?;
                    saved.exec = Some(text);
                }
            }
            if saved.v < 19 {
                // Before the Level-A and Level-B rename: a procedure that
                // carries an old word is set aside, never read as the new
                // word. Last, on the current shape.
                if let Some(exec) = &saved.exec {
                    let (bytes, r) = pezate_exec::upgrade_renamed_words(exec.as_bytes())
                        .map_err(|r| StartError::with("state_invalid", r.code))?;
                    let text =
                        String::from_utf8(bytes).map_err(|_| StartError::new("state_invalid"))?;
                    saved.exec = Some(text);
                    renamed = r;
                }
            }
            upgraded = Some((saved.v, reset));
        }
        saved.v = SAVED_VERSION;
        let (log, ahead) = open_bound(log_dir, &saved.log, log_owner)?;
        let marker = marker_file(&state)?;
        // Read once here; each save after gives it with the state.
        let want = Marker::of_exec(saved.exec.as_deref());
        let rotating = saved.log.rotating.clone();
        // The state's binding, not the end of the file.
        let start = (saved.log.file.clone(), saved.log.last_seq);
        let mut a = Audit {
            log: Some(log),
            dir: log_dir.to_path_buf(),
            state,
            marker,
            want,
            on_disk: None,
            marker_failing: false,
            #[cfg(test)]
            fail_at: None,
            saved,
            journal,
            upgraded,
            renamed,
            created: false,
            auto: crate::auto_ledger::AutoLedger::default(),
            start,
            ahead_last_seq: None,
        };
        // Before a rotation left half done is finished: the record is
        // carried from the file the state names.
        a.auto = a.rebuild_auto();
        if let Some(r) = rotating {
            // Crashed between recording the rotation and recording the new
            // file: the head must still be the recorded genesis.
            let log = a.log.take().ok_or(StartError::new("log_rotation_failed"))?;
            if ahead != 0 || log.head() != r.genesis {
                return Err(StartError::with("log_mismatch", "rotation_head"));
            }
            let ts = now_utc();
            let held = a.finish_rotation(log, r, &ts).map_err(|c| {
                StartError::new(if c == "log_mismatch" || c == "log_truncated" {
                    c
                } else {
                    "log_rotation_failed"
                })
            })?;
            // The state recorded the rotation before the new file was
            // made, so it covers none of the lines the new file held when
            // the rotation was finished (`held`, from `seq` 0): they are
            // treated like any other line written after the state, taken
            // in and named by `state_behind_log`. The state read at this
            // start (the file rotated from and its last `seq`) stays the
            // start. With the new file empty, as before: nothing in it was
            // there at the start.
            if held == 0 {
                a.start = (a.saved.log.file.clone(), a.saved.log.last_seq);
                a.ahead_last_seq = a.saved.log.last_seq;
            } else {
                a.ahead_last_seq = Some(held - 1);
            }
            return Ok((a, held));
        }
        a.after_append();
        a.ahead_last_seq = a.saved.log.last_seq;
        Ok((a, ahead))
    }

    /// The first start: no state and no log. A new genesis value and host
    /// id are made (the host id is `adopt` when given), the empty log is
    /// created, and the state is written.
    /// Any `audit*.jsonl` left in the log directory (the first file, or a
    /// rotated one while the first is gone) is `state_missing`: a new
    /// chain would hide the state's loss.
    fn first(
        state: StateFile,
        log_dir: &Path,
        log_owner: u32,
        journal: bool,
        adopt: Option<&str>,
    ) -> Result<Audit, StartError> {
        let path = log_dir.join(FIRST_LOG);
        match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            _ => return Err(StartError::new("state_missing")),
        }
        if any_log_file(log_dir)? {
            return Err(StartError::new("state_missing"));
        }
        let genesis =
            pezate_auditlog::new_genesis().map_err(|_| StartError::new("bad_environment"))?;
        let host_id = match adopt {
            Some(id) if pezate_plan_model::host_id::is_host_id(id) => id.to_string(),
            _ => pezate_auditlog::hex(&random(16)?),
        };
        let log = Log::open(&path, &genesis, log_owner)
            .map_err(|e| StartError::with("log_invalid", e.code))?;
        set_log_mode(&path)?;
        let marker = marker_file(&state)?;
        let mut a = Audit {
            log: Some(log),
            dir: log_dir.to_path_buf(),
            state,
            marker,
            // No executor's state yet: nothing can be in progress.
            want: Some(Marker::Idle),
            on_disk: None,
            marker_failing: false,
            #[cfg(test)]
            fail_at: None,
            saved: Saved {
                v: SAVED_VERSION,
                host_id,
                log: Binding {
                    file: FIRST_LOG.into(),
                    genesis: genesis.clone(),
                    last_seq: None,
                    head: genesis.clone(),
                    rotating: None,
                },
                exec: None,
                notify_seq: 0,
                machine_id_sha256: None,
                audit_notice_seq: 0,
                first_genesis: Some(genesis.clone()),
            },
            journal,
            upgraded: None,
            renamed: pezate_exec::SetAside::default(),
            created: true,
            auto: crate::auto_ledger::AutoLedger::default(),
            start: (FIRST_LOG.into(), None),
            ahead_last_seq: None,
        };
        a.commit()
            .map_err(|_| StartError::new("state_write_failed"))?;
        Ok(a)
    }

    fn after_append(&mut self) {
        if let Some(log) = &self.log {
            self.saved.log.last_seq = log.next_seq().checked_sub(1);
            self.saved.log.head = log.head().to_string();
        }
    }

    /// Append one event. The state is not written; call [`Audit::commit`]
    /// after the events of one change.
    pub fn append(&mut self, ts: &str, event: &str, data: Value) -> Result<(), &'static str> {
        let log = self.log.as_mut().ok_or("log_write_failed")?;
        match log.append(ts, event, data.clone()) {
            Ok(_) => {}
            Err(e) if e.code == "rotate_needed" => {
                self.rotate(ts)?;
                let log = self.log.as_mut().ok_or("log_write_failed")?;
                log.append(ts, event, data.clone())
                    .map_err(|_| "log_write_failed")?;
            }
            Err(_) => return Err("log_write_failed"),
        }
        self.after_append();
        // Written by this daemon now: trusted.
        self.auto.feed(ts, event, &data, true);
        if self.journal {
            // Under systemd stderr goes to the journal; the "<6>" prefix
            // sets the priority (info). A copy of the head outside the log
            // shows a later rewrite of the whole log.
            let _ = writeln!(
                std::io::stderr(),
                "{}",
                journal_line(&self.saved.log, event)
            );
        }
        Ok(())
    }

    /// Rotate to the next file, in the order the auditlog crate documents.
    fn rotate(&mut self, ts: &str) -> Result<(), &'static str> {
        let next = next_log_name(&self.saved.log.file).ok_or(
            if pezate_auditlog::parse_rotation_name(&self.saved.log.file).is_some() {
                "log_rotation_exhausted"
            } else {
                "log_rotation_failed"
            },
        )?;
        let genesis = self.saved.log.head.clone();
        let r = Rotating {
            file: next,
            genesis,
        };
        // 1. Record that the rotation starts.
        self.saved.log.rotating = Some(r.clone());
        self.commit()?;
        let log = self.log.take().ok_or("log_rotation_failed")?;
        self.finish_rotation(log, r, ts).map(|_| ())
    }

    /// Steps 2 and 3 of a rotation: open the next file with the current
    /// head as its genesis, and record it as the current file.
    ///
    /// The new file's first line is `auto_state`: the record of automatic
    /// approval carried forward (a file without it is read as stopped).
    /// Returns how many lines the new file held when it was opened, before
    /// that record was appended (0 for a file made here).
    fn finish_rotation(&mut self, log: Log, r: Rotating, ts: &str) -> Result<u64, &'static str> {
        // The file rotated from must still be there: a new file after a
        // gap would hide the loss.
        if std::fs::symlink_metadata(self.dir.join(&self.saved.log.file)).is_err() {
            return Err("log_truncated");
        }
        let path = self.dir.join(&r.file);
        let new = log.rotate(&path).map_err(|e| match e.code {
            "genesis_mismatch" => "log_mismatch",
            _ => "log_rotation_failed",
        })?;
        set_log_mode(&path).map_err(|_| "log_rotation_failed")?;
        let held = new.next_seq();
        self.saved.log = Binding {
            file: r.file,
            genesis: r.genesis,
            last_seq: new.next_seq().checked_sub(1),
            head: new.head().to_string(),
            rotating: None,
        };
        self.log = Some(new);
        let carry = self.auto.carry();
        let log = self.log.as_mut().ok_or("log_rotation_failed")?;
        log.append(ts, crate::event_kind::AUTO_STATE, carry)
            .map_err(|_| "log_write_failed")?;
        self.after_append();
        self.commit()?;
        Ok(held)
    }

    /// The record of automatic approval, rebuilt from the current log
    /// file (read and verified as [`Audit::last_rollback_result`] reads
    /// it). A line past the state read at this start, or taken in past an
    /// earlier start's state (`state_behind_log`), may stop or count but
    /// never lift a stop. Unreadable when the file cannot be read or does
    /// not verify.
    fn rebuild_auto(&self) -> crate::auto_ledger::AutoLedger {
        use crate::auto_ledger::AutoLedger;
        let b = &self.saved.log;
        let now = now_utc();
        let Ok(bytes) = read_log_file(&self.dir.join(&b.file)) else {
            return AutoLedger::unreadable(&now);
        };
        let mut taken_in: Vec<(u64, u64)> = Vec::new();
        for line in bytes.split(|c| *c == b'\n').filter(|l| !l.is_empty()) {
            let Ok(v) = serde_json::from_slice::<Value>(line) else {
                return AutoLedger::unreadable(&now);
            };
            if v.get("event").and_then(Value::as_str) == Some(crate::event_kind::STATE_BEHIND_LOG) {
                if let Some(seq) = v.get("seq").and_then(Value::as_u64) {
                    taken_in.extend(state_behind_log_ranges(&v, seq));
                }
            }
        }
        let (file, start_seq) = &self.start;
        let same = *file == b.file;
        let trusted = |seq: u64| {
            same && start_seq.is_some_and(|s| seq <= s)
                && !taken_in.iter().any(|(lo, hi)| (*lo..=*hi).contains(&seq))
        };
        AutoLedger::rebuild(&bytes, &b.genesis, b.file == FIRST_LOG, trusted, &now)
    }

    /// The last `rollback_result` event for the procedure `plan_hash`
    /// (its `plan_hash` field) in the current log file or, when that file
    /// holds none, in the one file before it (`audit.<n-1>.jsonl`, or
    /// [`FIRST_LOG`] before `audit.1.jsonl`), for
    /// [`pezate_exec::Host::logged_rollback`]; `Ok(None)` when neither
    /// holds one. Each file is read as [`Log::open`] reads it (no link
    /// followed, a regular file, at most [`pezate_auditlog::MAX_FILE`]
    /// bytes) and verified with [`pezate_auditlog::verify`]. The current
    /// file is verified from its genesis and must end exactly where this
    /// audit's binding says, the `seq` and the hash of its last line, or
    /// `log_mismatch`. Nothing is trusted beyond what the start already
    /// checked the state against.
    ///
    /// The file before is read only when the current file holds no
    /// `rollback_result` for the procedure, so that a rotation between
    /// the rollback and the reboot does not lose the line the landing
    /// check needs. Its last line's hash must be the current file's
    /// genesis (which the state binds), and the first file is verified
    /// from the first genesis when the state has it; otherwise
    /// `log_mismatch`. A file before that one is not read: an event two
    /// rotations back is not found, which never confirms a rollback (a
    /// person checks). When the file before is not there, nothing is
    /// found in it.
    ///
    /// The event must also be covered by the state read at this start:
    /// in the file it named, at or below the `seq` it recorded, or in the
    /// file before the one it named (closed by the rotation the state
    /// recorded). A line past that binding was taken in at the start
    /// (`state_behind_log`) without anything binding it to this daemon:
    /// root or the log's owner can append a correctly chained one while
    /// the daemon is stopped. The executor logs a `rollback_result` and
    /// writes the state with the log's head at once
    /// ([`crate::dhost::DaemonHost::log`]), before it saves
    /// `awaiting_reboot`, so a genuine one is always covered by the state
    /// the landing check starts from. Lines taken in by an earlier start
    /// stay refused after it bound them to the state (a start on the same
    /// boot, before the reboot): the `state_behind_log` event that start
    /// logged names the lines it took in ([`state_behind_log_data`]), and
    /// a `rollback_result` among them is refused the same way
    /// ([`state_behind_log_ranges`]). Such an event in the current file
    /// that names more lines than come before it in that file, or a range
    /// that is not below it, may name lines of the file before: every
    /// line of that file is then refused the same way.
    ///
    /// Errors: `log_unreadable` (a file cannot be opened or read, or is
    /// not a regular file or too large), `log_mismatch`,
    /// [`pezate_exec::LOGGED_AFTER_STATE`] (the event is past the state
    /// read at this start), and `log_event_invalid` (the event's `code`,
    /// `new_default`, `new_default_id` or `snapshot` is not of its
    /// shape).
    pub fn last_rollback_result(
        &self,
        plan_hash: &str,
    ) -> Result<Option<pezate_exec::LoggedRollback>, &'static str> {
        let b = &self.saved.log;
        let bytes = read_log_file(&self.dir.join(&b.file))?;
        let summary =
            pezate_auditlog::verify(&bytes, Some(&b.genesis)).map_err(|_| "log_mismatch")?;
        let head = summary.last_hash.as_deref().unwrap_or(b.genesis.as_str());
        if summary.last_seq != b.last_seq || head != b.head {
            return Err("log_mismatch");
        }
        let (file, start_seq) = &self.start;
        let mut reaches_before = false;
        let found = last_result_in(
            &bytes,
            plan_hash,
            |seq| *file == b.file && start_seq.is_some_and(|s| seq <= s),
            &mut reaches_before,
        )?;
        if found.is_some() {
            return Ok(found);
        }
        let Some(before) = previous_log_name(&b.file) else {
            return Ok(None);
        };
        let path = self.dir.join(&before);
        match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            _ => {}
        }
        let older = read_log_file(&path)?;
        let genesis = if before == FIRST_LOG {
            self.saved.first_genesis.as_deref()
        } else {
            None
        };
        let s = pezate_auditlog::verify(&older, genesis).map_err(|_| "log_mismatch")?;
        if s.last_hash.as_deref() != Some(b.genesis.as_str()) {
            return Err("log_mismatch");
        }
        // Every line of the file before is below the rotation the state
        // recorded; when the state read at this start named that file,
        // only those at or below its `seq`.
        let covered = |seq: u64| {
            !reaches_before
                && (*file == b.file || (*file == before && start_seq.is_some_and(|s| seq <= s)))
        };
        let mut ignored = false;
        last_result_in(&older, plan_hash, covered, &mut ignored)
    }

    /// Set the executor's state to write at the next commit, and what the
    /// marker says for it ([`Marker::of`] of the same state, which the
    /// caller has parsed already).
    pub fn set_exec(&mut self, bytes: &[u8], marker: Marker) -> Result<(), &'static str> {
        let s = std::str::from_utf8(bytes).map_err(|_| "state_write_failed")?;
        self.saved.exec = Some(s.to_string());
        self.want = Some(marker);
        Ok(())
    }

    /// What the marker must say for the state of the next commit.
    pub fn marker(&self) -> Option<Marker> {
        self.want
    }

    /// Whether the last write of the marker after the state file failed.
    pub fn marker_failing(&self) -> bool {
        self.marker_failing
    }

    /// Write the state file, with the log's current head, and keep the
    /// marker in step ([`crate::busy::MARKER_NAME`]):
    ///
    /// 1. going busy, the marker first, unless this daemon wrote the same
    ///    bytes last. A failure fails the commit (`state_write_failed`,
    ///    as a failed state write): the state is not written, so it is
    ///    never busy beside a marker that says otherwise. The marker of
    ///    an unreadable state is removed instead (missing reads as
    ///    unknown), with the same rule;
    /// 2. the state file;
    /// 3. the marker again, always (one file of at most 32 bytes, synced,
    ///    renamed, the directory synced), so that its mtime is at or
    ///    after the state file's. A failure here keeps the commit: the
    ///    state is written and the change has happened. The marker is
    ///    then older than the state file, which a reader takes as
    ///    unknown (never as idle); the journal gets one fixed line
    ///    ([`MARKER_WRITE_FAILED`]) and the next commit tries again.
    pub fn commit(&mut self) -> Result<(), &'static str> {
        let bytes = serde_json::to_vec(&self.saved).map_err(|_| "state_write_failed")?;
        match self.want {
            Some(m) if m.is_busy() && self.on_disk != Some(m) => {
                self.on_disk = None;
                self.fail(Step::MarkerBefore)
                    .and_then(|()| self.marker.save_mode(m.bytes(), MARKER_MODE))
                    .map_err(|_| "state_write_failed")?;
                self.on_disk = Some(m);
            }
            Some(_) => {}
            None => {
                self.on_disk = None;
                self.fail(Step::MarkerBefore)
                    .and_then(|()| self.marker.remove())
                    .map_err(|_| "state_write_failed")?;
            }
        }
        self.fail(Step::State)
            .and_then(|()| self.state.save(&bytes))
            .map_err(|_| "state_write_failed")?;
        self.refresh_marker();
        Ok(())
    }

    /// Write the marker for the current state, whether or not it changed
    /// (step 3 of [`Audit::commit`]; also once at start, after the
    /// restore, since the package removes the file when it is
    /// configured). Never fails: see [`Audit::commit`].
    pub fn refresh_marker(&mut self) {
        let Some(m) = self.want else {
            return;
        };
        match self
            .fail(Step::MarkerAfter)
            .and_then(|()| self.marker.save_mode(m.bytes(), MARKER_MODE))
        {
            Ok(()) => {
                self.on_disk = Some(m);
                self.marker_failing = false;
            }
            Err(_) => {
                self.on_disk = None;
                if !self.marker_failing {
                    self.marker_failing = true;
                    let prefix = if self.journal { "<4>" } else { "" };
                    let _ = writeln!(
                        std::io::stderr(),
                        "{prefix}pezated-exec {MARKER_WRITE_FAILED}: the marker file could not be written; it reads as unknown until a later write succeeds"
                    );
                }
            }
        }
    }

    #[cfg(test)]
    fn fail(&self, step: Step) -> std::io::Result<()> {
        if self.fail_at == Some(step) {
            return Err(ErrorKind::Other.into());
        }
        Ok(())
    }

    #[cfg(not(test))]
    #[inline]
    fn fail(&self, _: Step) -> std::io::Result<()> {
        Ok(())
    }

    /// The scripts of `plan_id`'s script steps, beside the state file.
    fn scripts_file(&self, plan_id: &str) -> Result<StateFile, &'static str> {
        if !pezate_plan_model::is_plan_id(plan_id) {
            return Err("bad_plan_id");
        }
        self.state
            .sibling(&scripts_name(plan_id))
            .map_err(|_| "bad_plan_id")
    }

    /// Refused with [`SCRIPTS_OLD_NAME`] when a file of the name used
    /// before the Level-B rename ([`old_scripts_name`]) is there for
    /// `plan_id`: it is never opened or read, and nothing is stored or
    /// read beside it.
    fn no_old_scripts(&self, plan_id: &str) -> Result<(), &'static str> {
        if !pezate_plan_model::is_plan_id(plan_id) {
            return Err("bad_plan_id");
        }
        let old = self
            .state
            .sibling(&old_scripts_name(plan_id))
            .map_err(|_| "bad_plan_id")?;
        match old.exists() {
            Ok(false) => Ok(()),
            Ok(true) => Err(SCRIPTS_OLD_NAME),
            Err(_) => Err("scripts_unreadable"),
        }
    }

    /// Store the scripts of `plan_id` (the stored form of
    /// [`pezate_ipc::encode_scripts`]) in the state directory, the same
    /// way as the state file: a temporary file of mode 0600, fsync,
    /// rename, then fsync of the directory. At most
    /// [`pezate_ipc::MAX_STORED_SCRIPTS`] bytes.
    pub fn store_scripts(&self, plan_id: &str, bytes: &[u8]) -> Result<(), &'static str> {
        if bytes.len() > pezate_ipc::MAX_STORED_SCRIPTS {
            return Err("scripts_too_large");
        }
        self.no_old_scripts(plan_id)?;
        self.scripts_file(plan_id)?
            .save(bytes)
            .map_err(|_| "scripts_write_failed")
    }

    /// Remove the scripts stored for `plan_id`, if any, durably.
    pub fn remove_scripts(&self, plan_id: &str) -> Result<(), &'static str> {
        self.scripts_file(plan_id)?
            .remove()
            .map_err(|_| "scripts_remove_failed")
    }

    /// Read back the scripts stored for `plan_id`; `None` when there are
    /// none. Over [`pezate_ipc::MAX_STORED_SCRIPTS`] bytes is refused.
    pub fn load_scripts(&self, plan_id: &str) -> Result<Option<Vec<u8>>, &'static str> {
        self.no_old_scripts(plan_id)?;
        let loaded = self
            .scripts_file(plan_id)?
            .load()
            .map_err(|_| "scripts_unreadable")?;
        match loaded {
            Some(b) if b.len() > pezate_ipc::MAX_STORED_SCRIPTS => Err("scripts_too_large"),
            other => Ok(other),
        }
    }
}

/// Read the log file at `path` whole, as [`Log::open`] does: without
/// following a link, a regular file only, at most
/// [`pezate_auditlog::MAX_FILE`] bytes (checked before and while
/// reading). Any failure is `log_unreadable`.
/// The clock now, as a log line's time.
fn now_utc() -> String {
    pezate_ipc::utc::format(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX)),
    )
}

fn read_log_file(path: &Path) -> Result<Vec<u8>, &'static str> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let flags = rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags.bits() as i32)
        .open(path)
        .map_err(|_| "log_unreadable")?;
    let meta = f.metadata().map_err(|_| "log_unreadable")?;
    if !meta.file_type().is_file() || meta.len() > pezate_auditlog::MAX_FILE {
        return Err("log_unreadable");
    }
    let mut bytes = Vec::new();
    f.take(pezate_auditlog::MAX_FILE + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "log_unreadable")?;
    if bytes.len() as u64 > pezate_auditlog::MAX_FILE {
        return Err("log_unreadable");
    }
    Ok(bytes)
}

/// The last `rollback_result` for `plan_hash` in the verified file
/// `bytes`, read from the end, for [`Audit::last_rollback_result`]:
/// refused with [`pezate_exec::LOGGED_AFTER_STATE`] when `covered` says
/// its `seq` is not covered by the state read at the start, or when a
/// `state_behind_log` line after it in the file names it. Sets
/// `reaches_before` when a `state_behind_log` line seen may name lines
/// of the file before this one ([`reaches_before_file`]).
fn last_result_in(
    bytes: &[u8],
    plan_hash: &str,
    covered: impl Fn(u64) -> bool,
    reaches_before: &mut bool,
) -> Result<Option<pezate_exec::LoggedRollback>, &'static str> {
    // The lines an earlier start took in, seen so far from the end
    // (inclusive ranges of `seq`).
    let mut taken_in: Vec<(u64, u64)> = Vec::new();
    for line in bytes.rsplit(|c| *c == b'\n').filter(|l| !l.is_empty()) {
        let v: Value = serde_json::from_slice(line).map_err(|_| "log_mismatch")?;
        // Verified by the caller, so every line has its `seq`.
        let seq = v.get("seq").and_then(Value::as_u64).ok_or("log_mismatch")?;
        let event = v.get("event").and_then(Value::as_str);
        if event == Some(crate::event_kind::STATE_BEHIND_LOG) {
            taken_in.extend(state_behind_log_ranges(&v, seq));
            *reaches_before |= reaches_before_file(&v, seq);
            continue;
        }
        if event != Some(crate::event_kind::ROLLBACK_RESULT) {
            continue;
        }
        let data = v.get("data").ok_or("log_event_invalid")?;
        if data.get("plan_hash").and_then(Value::as_str) != Some(plan_hash) {
            continue;
        }
        if !covered(seq) || taken_in.iter().any(|(lo, hi)| (*lo..=*hi).contains(&seq)) {
            return Err(pezate_exec::LOGGED_AFTER_STATE);
        }
        return logged_rollback(data).map(Some);
    }
    Ok(None)
}

/// Whether the `state_behind_log` line `v` at `seq` may name lines of
/// the file before its own: its `lines` is missing, malformed or more
/// than the `seq` lines before it in its file, or it carries a
/// `first_seq` and `last_seq` that are not a range below it (a start
/// whose event was the first write after a rotation names the lines it
/// took in from the file before).
fn reaches_before_file(v: &Value, seq: u64) -> bool {
    let lines = v.pointer("/data/lines").and_then(Value::as_u64);
    if lines.is_none_or(|n| n > seq) {
        return true;
    }
    let first = v.pointer("/data/first_seq");
    let last = v.pointer("/data/last_seq");
    if first.is_none() && last.is_none() {
        return false;
    }
    !matches!(
        (first.and_then(Value::as_u64), last.and_then(Value::as_u64)),
        (Some(f), Some(l)) if f <= l && l < seq
    )
}

/// The fields of a `rollback_result` event's `data` the landing check
/// compares ([`pezate_exec::check_logged`]): `code` a string,
/// `new_default`, `new_default_id` and `snapshot` absent or whole numbers
/// (`new_default` and `snapshot` of 32 bits, as the helper and the result
/// check write them), or `log_event_invalid`.
fn logged_rollback(data: &Value) -> Result<pezate_exec::LoggedRollback, &'static str> {
    let code = data
        .get("code")
        .and_then(Value::as_str)
        .ok_or("log_event_invalid")?;
    let number = |key: &str| -> Result<Option<u64>, &'static str> {
        match data.get(key) {
            None => Ok(None),
            Some(v) => v.as_u64().map(Some).ok_or("log_event_invalid"),
        }
    };
    let number32 = |key: &str| -> Result<Option<String>, &'static str> {
        match number(key)? {
            Some(n) => Ok(Some(
                u32::try_from(n)
                    .map_err(|_| "log_event_invalid")?
                    .to_string(),
            )),
            None => Ok(None),
        }
    };
    Ok(pezate_exec::LoggedRollback {
        rolled_back: code == "rolled_back",
        new_default: number32("new_default")?,
        new_default_id: number("new_default_id")?,
        snapshot: number32("snapshot")?,
    })
}

/// The marker file beside `state`.
fn marker_file(state: &StateFile) -> Result<StateFile, StartError> {
    state
        .sibling(MARKER_NAME)
        .map_err(|_| StartError::new("state_unreadable"))
}

/// The file name of the stored scripts of a procedure in the state
/// directory: `<plan_id>.level_b.json`. A plan id is `pp-` and `[a-z0-9-]`, so
/// the name is a plain file name that never starts with a dot and never
/// meets [`STATE_NAME`].
pub fn scripts_name(plan_id: &str) -> String {
    format!("{plan_id}.level_b.json")
}

/// The scripts file's name before the Level-B rename, which is never
/// read: when one is there, the scripts of that plan are refused
/// ([`SCRIPTS_OLD_NAME`]).
pub fn old_scripts_name(plan_id: &str) -> String {
    format!("{plan_id}.l3.json")
}

/// A scripts file of the name used before the Level-B rename is there.
pub const SCRIPTS_OLD_NAME: &str = "scripts_old_name";

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    /// The last rotation number in use: no next file, a distinct code,
    /// and nothing recorded as started.
    #[test]
    fn rotation_exhausted() {
        let uid = crate::env::my_uid().unwrap();
        let root = std::env::temp_dir().join(format!("pezated-exhausted-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for (d, mode) in [("state", 0o700), ("log", 0o750)] {
            std::fs::create_dir_all(root.join(d)).unwrap();
            std::fs::set_permissions(root.join(d), std::fs::Permissions::from_mode(mode)).unwrap();
        }
        let state = StateFile::new(root.join("state"), STATE_NAME, uid).unwrap();
        let (mut a, _) = Audit::open(state, &root.join("log"), uid, false).unwrap();
        let last = pezate_auditlog::rotation_name(pezate_auditlog::MAX_ROTATION).unwrap();
        a.saved.log.file.clone_from(&last);
        assert_eq!(
            a.rotate("2026-01-01T00:00:00Z"),
            Err("log_rotation_exhausted")
        );
        assert_eq!(a.saved.log.file, last);
        assert!(a.saved.log.rotating.is_none());
        assert_eq!(crate::codes::exit_code("log_rotation_exhausted"), 10);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A temporary directory, removed with its contents on drop, also when
    /// the test panics.
    struct TmpDir(std::path::PathBuf);

    impl Drop for TmpDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    impl std::ops::Deref for TmpDir {
        type Target = std::path::Path;
        fn deref(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl AsRef<std::path::Path> for TmpDir {
        fn as_ref(&self) -> &std::path::Path {
            &self.0
        }
    }

    /// An open audit in a fresh directory named after `tag`.
    fn fresh(tag: &str) -> (TmpDir, Audit) {
        let uid = crate::env::my_uid().unwrap();
        let root = std::env::temp_dir().join(format!("pezated-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for (d, mode) in [("state", 0o700), ("log", 0o750)] {
            std::fs::create_dir_all(root.join(d)).unwrap();
            std::fs::set_permissions(root.join(d), std::fs::Permissions::from_mode(mode)).unwrap();
        }
        let state = StateFile::new(root.join("state"), STATE_NAME, uid).unwrap();
        let (a, _) = Audit::open(state, &root.join("log"), uid, false).unwrap();
        (TmpDir(root), a)
    }

    /// The daemon stopped and started again: what was appended is
    /// written to the state (as [`crate::dhost::DaemonHost::log`] does),
    /// and the audit opened again from it.
    fn restart(root: &Path, a: Audit) -> Audit {
        let mut a = a;
        a.commit().unwrap();
        drop(a);
        let uid = crate::env::my_uid().unwrap();
        let state = StateFile::new(root.join("state"), STATE_NAME, uid).unwrap();
        let (a, ahead) = Audit::open(state, &root.join("log"), uid, false).unwrap();
        assert_eq!(ahead, 0);
        a
    }

    const TS: &str = "2026-11-25T04:00:00Z";

    fn hash_of(n: u8) -> String {
        format!("sha256:{}", format!("{n:02x}").repeat(32))
    }

    fn result(a: &mut Audit, plan: u8, code: &str, new_default: u32, id: u64) {
        let data = serde_json::json!({
            "op": "run",
            "plan_hash": hash_of(plan),
            "code": code,
            "snapshot": 42,
            "new_default": new_default,
            "new_default_id": id,
        });
        a.append(TS, crate::event_kind::ROLLBACK_RESULT, data)
            .unwrap();
    }

    fn logged(new_default: &str, id: u64) -> pezate_exec::LoggedRollback {
        pezate_exec::LoggedRollback {
            rolled_back: true,
            new_default: Some(new_default.into()),
            new_default_id: Some(id),
            snapshot: Some("42".into()),
        }
    }

    /// The record of automatic approval comes from the log alone: it is
    /// rebuilt at open, carried into a rotated file, and a resume another
    /// writer added past the state does not lift a stop.
    #[test]
    fn the_auto_record_is_rebuilt_and_carried() {
        use crate::event_kind as k;
        let (root, mut a) = fresh("auto-carry");
        a.append(
            TS,
            k::AUTO_APPLY_STARTED,
            serde_json::json!({"plan_hash": hash_of(1)}),
        )
        .unwrap();
        a.append(
            TS,
            k::AUTO_STOPPED,
            serde_json::json!({"plan_hash": hash_of(1), "code": "health_failed"}),
        )
        .unwrap();
        let mut a = restart(&root, a);
        let stop = |a: &Audit| a.auto.stopped.as_ref().map(|s| s.code.clone());
        assert_eq!(stop(&a).as_deref(), Some("health_failed"));
        assert_eq!(a.auto.count_24h(TS), 1);
        // A rotation carries it on the new file's first line.
        a.rotate(TS).unwrap();
        let a = restart(&root, a);
        assert_ne!(a.saved.log.file, FIRST_LOG);
        assert_eq!(stop(&a).as_deref(), Some("health_failed"));
        assert_eq!(a.auto.count_24h(TS), 1);
        let path = root.join("log").join(&a.saved.log.file);
        let first: Value = serde_json::from_slice(
            std::fs::read(&path)
                .unwrap()
                .split(|c| *c == b'\n')
                .next()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(first["event"], k::AUTO_STATE);
        // A resume appended while the daemon is stopped is not trusted.
        let (genesis, uid) = (a.saved.log.genesis.clone(), crate::env::my_uid().unwrap());
        drop(a);
        let mut log = Log::open(&path, &genesis, uid).unwrap();
        log.append(TS, k::AUTO_RESUMED, serde_json::json!({}))
            .unwrap();
        drop(log);
        let state = StateFile::new(root.join("state"), STATE_NAME, uid).unwrap();
        let (a, ahead) = Audit::open(state, &root.join("log"), uid, false).unwrap();
        assert_eq!(ahead, 1);
        assert_eq!(stop(&a).as_deref(), Some("health_failed"));
    }

    #[test]
    fn the_last_rollback_result_of_the_plan_counts() {
        let (root, mut a) = fresh("logged-last");
        // Nothing logged yet, and an empty log.
        assert_eq!(a.last_rollback_result(&hash_of(1)), Ok(None));
        result(&mut a, 1, "rolled_back", 43, 301);
        a.append(
            TS,
            crate::event_kind::SNAPSHOT_POSITION,
            serde_json::json!({"op": "run"}),
        )
        .unwrap();
        let mut a = restart(&root, a);
        assert_eq!(
            a.last_rollback_result(&hash_of(1)),
            Ok(Some(logged("43", 301)))
        );
        // A second one for the plan: the last one counts, whatever came
        // between, another plan's included.
        result(&mut a, 1, "rolled_back", 44, 302);
        result(&mut a, 2, "rolled_back", 45, 303);
        let mut a = restart(&root, a);
        assert_eq!(
            a.last_rollback_result(&hash_of(1)),
            Ok(Some(logged("44", 302)))
        );
        assert_eq!(
            a.last_rollback_result(&hash_of(2)),
            Ok(Some(logged("45", 303)))
        );
        assert_eq!(a.last_rollback_result(&hash_of(3)), Ok(None));
        // A failed attempt last: not a switch that was made.
        result(&mut a, 1, "rollback_timeout", 44, 302);
        let mut a = restart(&root, a);
        let got = a.last_rollback_result(&hash_of(1)).unwrap().unwrap();
        assert!(!got.rolled_back);
        // Without the two numbers (a helper that wrote none).
        let data = serde_json::json!({"op": "run", "plan_hash": hash_of(4), "code": "rolled_back"});
        a.append(TS, crate::event_kind::ROLLBACK_RESULT, data)
            .unwrap();
        let a = restart(&root, a);
        assert_eq!(
            a.last_rollback_result(&hash_of(4)),
            Ok(Some(pezate_exec::LoggedRollback {
                rolled_back: true,
                new_default: None,
                new_default_id: None,
                snapshot: None,
            }))
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_logged_rollback_of_another_shape_is_refused() {
        let (root, mut a) = fresh("logged-shape");
        let base = || {
            serde_json::json!({
                "op": "run", "plan_hash": hash_of(1), "code": "rolled_back",
                "new_default": 43, "new_default_id": 301,
            })
        };
        for (key, bad) in [
            ("new_default", serde_json::json!("43")),
            ("new_default", serde_json::json!(-1)),
            ("new_default", serde_json::json!(u64::from(u32::MAX) + 1)),
            ("new_default_id", serde_json::json!("301")),
            ("new_default_id", serde_json::json!(-1)),
            ("snapshot", serde_json::json!("42")),
            ("snapshot", serde_json::json!(u64::from(u32::MAX) + 1)),
            ("code", serde_json::json!(1)),
        ] {
            let mut data = base();
            data[key] = bad.clone();
            a.append(TS, crate::event_kind::ROLLBACK_RESULT, data)
                .unwrap();
            a = restart(&root, a);
            assert_eq!(
                a.last_rollback_result(&hash_of(1)),
                Err("log_event_invalid"),
                "{key} {bad}"
            );
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_log_that_is_not_the_bound_one_is_refused() {
        let (root, mut a) = fresh("logged-bound");
        result(&mut a, 1, "rolled_back", 43, 301);
        let a = restart(&root, a);
        let path = root.join("log").join(FIRST_LOG);
        let good = std::fs::read(&path).unwrap();
        // Another line after the head the binding records (a writer other
        // than this audit).
        let summary = pezate_auditlog::verify(&good, Some(&a.saved.log.genesis)).unwrap();
        let mut more = good.clone();
        let line = serde_json::json!({
            "seq": summary.last_seq.unwrap() + 1,
            "ts": TS,
            "prev": summary.last_hash.clone().unwrap(),
            "event": crate::event_kind::ROLLBACK_RESULT,
            "data": {"plan_hash": hash_of(1), "code": "rolled_back", "new_default": 44, "new_default_id": 302},
            "hash": "sha256:00",
        });
        more.extend_from_slice(serde_json::to_string(&line).unwrap().as_bytes());
        more.push(b'\n');
        std::fs::write(&path, &more).unwrap();
        assert_eq!(a.last_rollback_result(&hash_of(1)), Err("log_mismatch"));
        // The log cut short, or rewritten: the head is not the bound one.
        std::fs::write(&path, b"").unwrap();
        assert_eq!(a.last_rollback_result(&hash_of(1)), Err("log_mismatch"));
        let flipped = String::from_utf8(good.clone())
            .unwrap()
            .replace("301", "302");
        std::fs::write(&path, flipped).unwrap();
        assert_eq!(a.last_rollback_result(&hash_of(1)), Err("log_mismatch"));
        // Gone, a link, or not a regular file: unreadable.
        std::fs::remove_file(&path).unwrap();
        assert_eq!(a.last_rollback_result(&hash_of(1)), Err("log_unreadable"));
        let elsewhere = root.join("copy.jsonl");
        std::fs::write(&elsewhere, &good).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
        assert_eq!(a.last_rollback_result(&hash_of(1)), Err("log_unreadable"));
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert_eq!(a.last_rollback_result(&hash_of(1)), Err("log_unreadable"));
        std::fs::remove_dir(&path).unwrap();
        // Put back as it was: read again.
        std::fs::write(&path, &good).unwrap();
        assert_eq!(
            a.last_rollback_result(&hash_of(1)),
            Ok(Some(logged("43", 301)))
        );
        let _ = std::fs::remove_dir_all(&root);
    }
    /// A forged line appended with a correctly computed hash (made with
    /// pezate_auditlog's own writer, so the chain verifies) is still
    /// refused: the log no longer ends where this audit's binding in
    /// memory says, its `seq` and hash.
    #[test]
    fn a_forged_line_with_a_good_hash_is_refused() {
        let (root, mut a) = fresh("logged-forged");
        result(&mut a, 1, "rolled_back", 43, 301);
        let a = restart(&root, a);
        let path = root.join("log").join(FIRST_LOG);
        let good = std::fs::read(&path).unwrap();
        let uid = crate::env::my_uid().unwrap();
        // Another writer, on the same file, with the right chain.
        let mut forger = pezate_auditlog::Log::open(&path, &a.saved.log.genesis, uid).unwrap();
        forger
            .append(
                TS,
                crate::event_kind::ROLLBACK_RESULT,
                serde_json::json!({
                    "plan_hash": hash_of(1), "code": "rolled_back", "snapshot": 42,
                    "new_default": 44, "new_default_id": 302,
                }),
            )
            .unwrap();
        drop(forger);
        let forged = std::fs::read(&path).unwrap();
        assert!(forged.len() > good.len());
        // The chain itself verifies: only the binding tells.
        let summary = pezate_auditlog::verify(&forged, Some(&a.saved.log.genesis)).unwrap();
        assert_eq!(summary.last_seq, a.saved.log.last_seq.map(|n| n + 1));
        assert_ne!(
            summary.last_hash.as_deref(),
            Some(a.saved.log.head.as_str())
        );
        assert_eq!(a.last_rollback_result(&hash_of(1)), Err("log_mismatch"));
        // The same line count with another last line (the bound last line
        // replaced by a forged one of the same seq, chained correctly):
        // the hash differs from the binding's.
        let body = good.strip_suffix(b"\n").unwrap();
        let cut = body.iter().rposition(|c| *c == b'\n').map_or(0, |i| i + 1);
        std::fs::write(&path, &good[..cut]).unwrap();
        let mut forger = pezate_auditlog::Log::open(&path, &a.saved.log.genesis, uid).unwrap();
        forger
            .append(
                TS,
                crate::event_kind::ROLLBACK_RESULT,
                serde_json::json!({
                    "op": "run", "plan_hash": hash_of(1), "code": "rolled_back",
                    "snapshot": 42, "new_default": 44, "new_default_id": 302,
                }),
            )
            .unwrap();
        drop(forger);
        let same_len = std::fs::read(&path).unwrap();
        let summary = pezate_auditlog::verify(&same_len, Some(&a.saved.log.genesis)).unwrap();
        assert_eq!(summary.last_seq, a.saved.log.last_seq);
        assert_eq!(a.last_rollback_result(&hash_of(1)), Err("log_mismatch"));
        // Put back: read again.
        std::fs::write(&path, &good).unwrap();
        assert_eq!(
            a.last_rollback_result(&hash_of(1)),
            Ok(Some(logged("43", 301)))
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A `rollback_result` past the state read at the start is never
    /// taken: one appended, chained correctly, while the daemon was
    /// stopped (taken in at the start), or one this run logged itself.
    #[test]
    fn a_result_past_the_state_at_the_start_is_refused() {
        let (root, mut a) = fresh("logged-after");
        result(&mut a, 1, "rolled_back", 43, 301);
        let a = restart(&root, a);
        assert_eq!(
            a.last_rollback_result(&hash_of(1)),
            Ok(Some(logged("43", 301)))
        );
        let bound = a.saved.log.clone();
        drop(a);
        // Stopped: another writer appends with the right chain.
        let path = root.join("log").join(FIRST_LOG);
        let uid = crate::env::my_uid().unwrap();
        let mut forger = pezate_auditlog::Log::open(&path, &bound.genesis, uid).unwrap();
        forger
            .append(
                TS,
                crate::event_kind::ROLLBACK_RESULT,
                serde_json::json!({
                    "op": "run", "plan_hash": hash_of(1), "code": "rolled_back",
                    "snapshot": 42, "new_default": 44, "new_default_id": 302,
                }),
            )
            .unwrap();
        drop(forger);
        // The start takes the line in (one line ahead), and the binding
        // moves past it; the event is still refused.
        let state = StateFile::new(root.join("state"), STATE_NAME, uid).unwrap();
        let (mut a, ahead) = Audit::open(state, &root.join("log"), uid, false).unwrap();
        assert_eq!(ahead, 1);
        assert_eq!(a.saved.log.last_seq, bound.last_seq.map(|n| n + 1));
        assert_eq!(
            a.last_rollback_result(&hash_of(1)),
            Err(pezate_exec::LOGGED_AFTER_STATE)
        );
        // The server logs how many lines it took in, as its first event.
        a.append(
            TS,
            crate::event_kind::STATE_BEHIND_LOG,
            serde_json::json!({"op": "start", "lines": ahead}),
        )
        .unwrap();
        // One logged in this run is past the start too.
        result(&mut a, 2, "rolled_back", 45, 303);
        assert_eq!(
            a.last_rollback_result(&hash_of(2)),
            Err(pezate_exec::LOGGED_AFTER_STATE)
        );
        // At the next start (the same boot, before the reboot) the state
        // covers both: this run's reads, the line taken in stays refused.
        let a = restart(&root, a);
        assert_eq!(
            a.last_rollback_result(&hash_of(2)),
            Ok(Some(logged("45", 303)))
        );
        assert_eq!(
            a.last_rollback_result(&hash_of(1)),
            Err(pezate_exec::LOGGED_AFTER_STATE)
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The state as `a` would write it, recording that a rotation to the
    /// next file starts (step 1), with the audit closed.
    fn record_rotation(root: &Path, a: Audit) -> String {
        let mut saved = a.saved.clone();
        drop(a);
        let next = next_log_name(&saved.log.file).unwrap();
        saved.log.rotating = Some(Rotating {
            file: next.clone(),
            genesis: saved.log.head.clone(),
        });
        let uid = crate::env::my_uid().unwrap();
        let state = StateFile::new(root.join("state"), STATE_NAME, uid).unwrap();
        state.save(&serde_json::to_vec(&saved).unwrap()).unwrap();
        next
    }

    /// A start that finishes a rotation, with lines in the new file from
    /// before the start: none is covered by the state. They are returned
    /// as ahead and named by the `state_behind_log` data, a
    /// `rollback_result` among them is refused, and the file rotated from
    /// stays covered. The automatic-approval record read at the next start
    /// is stopped as unreadable.
    #[test]
    fn lines_in_the_new_file_of_a_rotation_finished_at_the_start_are_ahead() {
        let (root, mut a) = fresh("rotating-held");
        result(&mut a, 2, "rolled_back", 45, 303);
        let a = restart(&root, a);
        let head = a.saved.log.head.clone();
        let next = record_rotation(&root, a);
        let uid = crate::env::my_uid().unwrap();
        let mut other = Log::open(&root.join("log").join(&next), &head, uid).unwrap();
        other
            .append(
                TS,
                crate::event_kind::ROLLBACK_RESULT,
                serde_json::json!({
                    "op": "run", "plan_hash": hash_of(1), "code": "rolled_back",
                    "snapshot": 42, "new_default": 44, "new_default_id": 302,
                }),
            )
            .unwrap();
        drop(other);
        let state = StateFile::new(root.join("state"), STATE_NAME, uid).unwrap();
        let (mut a, ahead) = Audit::open(state, &root.join("log"), uid, false).unwrap();
        assert_eq!(ahead, 1);
        assert_eq!(a.saved.log.file, next);
        assert!(a.saved.log.rotating.is_none());
        // The line held, then the record carried forward.
        assert_eq!(a.saved.log.last_seq, Some(1));
        assert_eq!(a.ahead_last_seq, Some(0));
        assert_eq!(
            a.last_rollback_result(&hash_of(1)),
            Err(pezate_exec::LOGGED_AFTER_STATE)
        );
        assert_eq!(
            a.last_rollback_result(&hash_of(2)),
            Ok(Some(logged("45", 303)))
        );
        let data = state_behind_log_data(ahead, a.ahead_last_seq);
        assert_eq!(
            data,
            serde_json::json!({"op": "start", "lines": 1, "first_seq": 0, "last_seq": 0})
        );
        a.append(TS, crate::event_kind::STATE_BEHIND_LOG, data)
            .unwrap();
        // At the next start the state covers the line, and it stays
        // refused.
        let a = restart(&root, a);
        assert_eq!(
            a.last_rollback_result(&hash_of(1)),
            Err(pezate_exec::LOGGED_AFTER_STATE)
        );
        assert_eq!(
            a.auto.stopped.as_ref().map(|s| s.code.as_str()),
            Some(pezate_exec::auto::AUTO_STATE_UNREADABLE)
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A start that finishes a rotation with the new file not there yet:
    /// nothing is ahead, and a result in the file rotated from counts.
    #[test]
    fn a_rotation_finished_at_the_start_with_an_empty_new_file_has_nothing_ahead() {
        let (root, mut a) = fresh("rotating-empty");
        result(&mut a, 1, "rolled_back", 43, 301);
        let a = restart(&root, a);
        let next = record_rotation(&root, a);
        let uid = crate::env::my_uid().unwrap();
        let state = StateFile::new(root.join("state"), STATE_NAME, uid).unwrap();
        let (a, ahead) = Audit::open(state, &root.join("log"), uid, false).unwrap();
        assert_eq!(ahead, 0);
        assert_eq!(a.saved.log.file, next);
        assert_eq!(a.saved.log.last_seq, Some(0));
        assert_eq!(a.ahead_last_seq, a.saved.log.last_seq);
        assert_eq!(
            a.last_rollback_result(&hash_of(1)),
            Ok(Some(logged("43", 301)))
        );
        let a = restart(&root, a);
        assert!(a.auto.stopped.is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The ranges a `state_behind_log` line names: its `first_seq` and
    /// `last_seq` when present, with the "lines before it" rule, and the
    /// whole log before it for a malformed event.
    #[test]
    fn state_behind_log_names_its_lines() {
        use serde_json::json;
        let line = |data: Value| json!({ "seq": 10, "data": data });
        // Written by this version: both rules name the same lines.
        let data = state_behind_log_data(2, Some(8));
        assert_eq!(data["first_seq"], 7);
        assert_eq!(data["last_seq"], 8);
        assert_eq!(
            state_behind_log_ranges(&line(data), 9),
            vec![(7, 8), (7, 8)]
        );
        // None taken in: nothing named.
        assert_eq!(
            state_behind_log_data(0, Some(8)),
            json!({"op": "start", "lines": 0})
        );
        // An older log: the lines before it.
        assert_eq!(
            state_behind_log_ranges(&line(json!({"op": "start", "lines": 3})), 10),
            vec![(7, 9)]
        );
        // Not adjacent (another line between): the named ones count too.
        assert_eq!(
            state_behind_log_ranges(
                &line(json!({"lines": 2, "first_seq": 4, "last_seq": 5})),
                10
            ),
            vec![(8, 9), (4, 5)]
        );
        // Malformed: everything before it.
        for data in [
            json!({}),
            json!({"lines": "x"}),
            json!({"lines": 1, "first_seq": 5}),
            json!({"lines": 1, "first_seq": 6, "last_seq": 5}),
            json!({"lines": 1, "first_seq": 5, "last_seq": 10}),
            json!({"lines": 1, "first_seq": -1, "last_seq": 5}),
        ] {
            let r = state_behind_log_ranges(&line(data.clone()), 10);
            assert!(r.contains(&(0, 9)), "{data}");
        }
        // The first line has nothing before it.
        assert_eq!(
            state_behind_log_ranges(&line(json!({"lines": 5})), 0),
            Vec::<(u64, u64)>::new()
        );
    }

    /// A forged `state_behind_log` (of any shape, anywhere after the
    /// genuine one) never takes a forged result out of the refused range:
    /// the ranges of all such events are refused together.
    #[test]
    fn a_forged_state_behind_log_cannot_narrow_the_refused_range() {
        let (root, mut a) = fresh("logged-forged-sbl");
        result(&mut a, 1, "rolled_back", 43, 301);
        let a = restart(&root, a);
        let bound = a.saved.log.clone();
        drop(a);
        let path = root.join("log").join(FIRST_LOG);
        let uid = crate::env::my_uid().unwrap();
        let forge = |event: &str, data: Value| {
            let mut forger = pezate_auditlog::Log::open(&path, &bound.genesis, uid).unwrap();
            forger.append(TS, event, data).unwrap();
        };
        // Stopped: a forged result, chained correctly.
        forge(
            crate::event_kind::ROLLBACK_RESULT,
            serde_json::json!({
                "op": "run", "plan_hash": hash_of(1), "code": "rolled_back",
                "snapshot": 42, "new_default": 44, "new_default_id": 302,
            }),
        );
        let forged_seq = bound.last_seq.map_or(0, |s| s + 1);
        // The start takes it in and names it.
        let state = StateFile::new(root.join("state"), STATE_NAME, uid).unwrap();
        let (mut a, ahead) = Audit::open(state, &root.join("log"), uid, false).unwrap();
        assert_eq!(ahead, 1);
        let data = state_behind_log_data(ahead, a.saved.log.last_seq);
        assert_eq!(data["first_seq"], forged_seq);
        a.append(TS, crate::event_kind::STATE_BEHIND_LOG, data)
            .unwrap();
        let a = restart(&root, a);
        assert_eq!(
            a.last_rollback_result(&hash_of(1)),
            Err(pezate_exec::LOGGED_AFTER_STATE)
        );
        drop(a);
        // Stopped again: forged events naming nothing, or other lines.
        for data in [
            serde_json::json!({"op": "start", "lines": 0}),
            serde_json::json!({"op": "start", "lines": 0, "first_seq": 0, "last_seq": 0}),
            serde_json::json!({
                "op": "start", "lines": 0,
                "first_seq": forged_seq + 1, "last_seq": forged_seq + 1,
            }),
        ] {
            forge(crate::event_kind::STATE_BEHIND_LOG, data);
        }
        // Taken in and named by the next start, then bound to the state.
        let state = StateFile::new(root.join("state"), STATE_NAME, uid).unwrap();
        let (mut a, ahead) = Audit::open(state, &root.join("log"), uid, false).unwrap();
        assert_eq!(ahead, 3);
        let data = state_behind_log_data(ahead, a.saved.log.last_seq);
        a.append(TS, crate::event_kind::STATE_BEHIND_LOG, data)
            .unwrap();
        let a = restart(&root, a);
        // The forged result is still refused.
        assert_eq!(
            a.last_rollback_result(&hash_of(1)),
            Err(pezate_exec::LOGGED_AFTER_STATE)
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A `rollback_result` in the file before the current one (a rotation
    /// between the rollback and the restart) is found; the current file's
    /// own one wins; two rotations back, nothing is found.
    #[test]
    fn a_result_in_the_previous_file_is_found() {
        let (root, mut a) = fresh("logged-rotated");
        result(&mut a, 1, "rolled_back", 43, 301);
        a.rotate(TS).unwrap();
        let mut a = restart(&root, a);
        assert_eq!(a.saved.log.file, "audit.1.jsonl");
        assert_eq!(
            a.last_rollback_result(&hash_of(1)),
            Ok(Some(logged("43", 301)))
        );
        assert_eq!(a.last_rollback_result(&hash_of(2)), Ok(None));
        // One in the current file is the last one.
        result(&mut a, 1, "rolled_back", 44, 302);
        let mut a = restart(&root, a);
        assert_eq!(
            a.last_rollback_result(&hash_of(1)),
            Ok(Some(logged("44", 302)))
        );
        // Another plan's, two rotations back: not read.
        result(&mut a, 2, "rolled_back", 45, 303);
        a.rotate(TS).unwrap();
        a.rotate(TS).unwrap();
        let a = restart(&root, a);
        assert_eq!(a.saved.log.file, "audit.3.jsonl");
        assert_eq!(a.last_rollback_result(&hash_of(2)), Ok(None));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A rotation after this start: a line of the file before is covered
    /// only at or below the `seq` the state read at the start recorded.
    #[test]
    fn a_result_after_the_start_in_the_previous_file_is_refused() {
        let (root, mut a) = fresh("logged-rotated-after");
        result(&mut a, 1, "rolled_back", 43, 301);
        let mut a = restart(&root, a);
        // Written after the start (not bound by the state read then),
        // then the log rotates, all in this run.
        result(&mut a, 2, "rolled_back", 44, 302);
        a.rotate(TS).unwrap();
        assert_eq!(a.start.0, FIRST_LOG);
        assert_eq!(
            a.last_rollback_result(&hash_of(1)),
            Ok(Some(logged("43", 301)))
        );
        assert_eq!(
            a.last_rollback_result(&hash_of(2)),
            Err(pezate_exec::LOGGED_AFTER_STATE)
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The file before must chain to the current file's genesis, and verify
    /// itself; when it is gone, nothing is found in it.
    #[test]
    fn a_broken_chain_across_the_two_files_is_refused() {
        let (root, mut a) = fresh("logged-rotated-chain");
        result(&mut a, 1, "rolled_back", 43, 301);
        a.rotate(TS).unwrap();
        let a = restart(&root, a);
        let path = root.join("log").join(FIRST_LOG);
        let good = std::fs::read(&path).unwrap();
        // A value changed inside the file before.
        let flipped = String::from_utf8(good.clone())
            .unwrap()
            .replace("301", "302");
        std::fs::write(&path, flipped).unwrap();
        assert_eq!(a.last_rollback_result(&hash_of(1)), Err("log_mismatch"));
        // Its last line cut off: it no longer ends at the current file's
        // genesis.
        let body = good.strip_suffix(b"\n").unwrap();
        let cut = &good[..body.iter().rposition(|c| *c == b'\n').map_or(0, |i| i + 1)];
        std::fs::write(&path, cut).unwrap();
        assert_eq!(a.last_rollback_result(&hash_of(1)), Err("log_mismatch"));
        // Another chain of its own, valid in itself, that the current file
        // does not continue.
        let other = root.join("other.jsonl");
        let genesis = pezate_auditlog::new_genesis().unwrap();
        let uid = crate::env::my_uid().unwrap();
        let mut log = Log::open(&other, &genesis, uid).unwrap();
        let data = serde_json::json!({
            "op": "run", "plan_hash": hash_of(1), "code": "rolled_back",
            "new_default": 43, "new_default_id": 301,
        });
        log.append(TS, crate::event_kind::ROLLBACK_RESULT, data)
            .unwrap();
        drop(log);
        std::fs::copy(&other, &path).unwrap();
        assert_eq!(a.last_rollback_result(&hash_of(1)), Err("log_mismatch"));
        // A link to the good file: not followed.
        std::fs::write(&other, &good).unwrap();
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&other, &path).unwrap();
        assert_eq!(a.last_rollback_result(&hash_of(1)), Err("log_unreadable"));
        // Gone: nothing found, as before this file was read.
        std::fs::remove_file(&path).unwrap();
        assert_eq!(a.last_rollback_result(&hash_of(1)), Ok(None));
        // Put back as it was: found again.
        std::fs::write(&path, &good).unwrap();
        assert_eq!(
            a.last_rollback_result(&hash_of(1)),
            Ok(Some(logged("43", 301)))
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A `state_behind_log` line in the current file that may name lines
    /// of the file before refuses every line of that file.
    #[test]
    fn lines_taken_in_from_the_previous_file_are_refused() {
        for (data, refused) in [
            // Only the line before it in its own file.
            (serde_json::json!({"op": "start", "lines": 1}), false),
            (
                serde_json::json!({"op": "start", "lines": 1, "first_seq": 0, "last_seq": 0}),
                false,
            ),
            // More lines than its file holds before it.
            (serde_json::json!({"op": "start", "lines": 3}), true),
            // A range that is not below it.
            (
                serde_json::json!({"op": "start", "lines": 1, "first_seq": 7, "last_seq": 9}),
                true,
            ),
            // No count at all.
            (serde_json::json!({"op": "start"}), true),
        ] {
            let (root, mut a) = fresh("logged-rotated-taken");
            result(&mut a, 1, "rolled_back", 43, 301);
            a.rotate(TS).unwrap();
            a.append(TS, crate::event_kind::STATE_BEHIND_LOG, data.clone())
                .unwrap();
            let a = restart(&root, a);
            let want = if refused {
                Err(pezate_exec::LOGGED_AFTER_STATE)
            } else {
                Ok(Some(logged("43", 301)))
            };
            assert_eq!(a.last_rollback_result(&hash_of(1)), want, "{data}");
            let _ = std::fs::remove_dir_all(&root);
        }
    }

    /// A `state_behind_log` line in the file before names lines of that
    /// file as it does in the current one.
    #[test]
    fn lines_taken_in_inside_the_previous_file_are_refused() {
        let (root, mut a) = fresh("logged-rotated-inside");
        result(&mut a, 1, "rolled_back", 43, 301);
        a.append(
            TS,
            crate::event_kind::STATE_BEHIND_LOG,
            serde_json::json!({"op": "start", "lines": 1}),
        )
        .unwrap();
        a.rotate(TS).unwrap();
        let a = restart(&root, a);
        assert_eq!(
            a.last_rollback_result(&hash_of(1)),
            Err(pezate_exec::LOGGED_AFTER_STATE)
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}

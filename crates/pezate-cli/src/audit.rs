// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `pezate audit`: check the executor's audit log chain and say what the
//! check found.
//!
//! ```text
//! pezate audit [--json] [--prev-head <file>:<seq>:<hash>] [--socket <path>]
//! pezate audit --planner <plan_id|plan_hash> [--json]
//! ```
//!
//! With `--planner`, nothing below is done: the planner's records for one
//! plan are shown instead, as [`planner`] describes.
//!
//! The result has two separate axes:
//!
//! - `consistency`: whether the chain read has no contradiction in it
//!   (`ok`), could not be checked in full (`incomplete`), or does not hold
//!   (`broken`);
//! - `anchored`: whether it was compared with a value kept off this host
//!   (`prev_head`: the `--prev-head` given matched) or not (`none`).
//!
//! The chain is an unkeyed SHA-256 chain: whoever can write the log can
//! compute another consistent one. So the output only states consistency
//! and, up to the anchored line, that the log matches the value the anchor
//! was taken from. It never states more; the fixed `limits` say what it
//! cannot show.
//!
//! What is checked, in order:
//!
//! 1. The log directory and every file, opened as [`read`] describes.
//! 2. Each file with [`pezate_auditlog::verify`]: the first file against
//!    the genesis the executor reports, each later one against the last
//!    hash of the one before ([`pezate_auditlog::rotate_genesis`]).
//!    Rotation numbers must have no gap.
//! 3. The head the executor reports in `status` (file, seq, hash) must be
//!    a line of the chain read. Lines after it are accepted: they may have
//!    been written after the `status` answer.
//! 4. With `--prev-head`, the line at that file and seq must carry that
//!    hash.
//!
//! Exit status: 0 for `ok`, 3 for `incomplete`, 2 for `broken` (a broken
//! chain or an anchor that does not match; it always wins over 3), 1 for
//! a wrong argument. The JSON `consistency` is the reference; the exit
//! status is its copy.
//!
//! Per-plan records (`plans`) are not listed yet: the field is `null`.

use std::fmt::Write as _;
use std::path::Path;

use serde::Deserialize;
use serde_json::{json, Value};

pub mod planner;
mod read;

pub use read::Owners;

/// The format of the JSON output. Adding keys keeps `/1`.
pub const SCHEMA: &str = "pezate-audit/1";

/// The fixed first line of both outputs.
pub const NOTICE: &str = "This report identifies approvers by key fingerprint and local user ID. Handle it under your organization's rules for personal information before sharing.";

/// Where the executor writes its log.
pub const LOG_DIR: &str = "/var/log/pezate-exec";

/// The group that may read the log.
pub const ADMIN_GROUP: &str = "pezate-admin";

/// How many directory entries are looked at, at most.
pub const MAX_DIR_ENTRIES: usize = 4096;

/// How many log files one log may have.
pub const MAX_LOG_FILES: usize = 1024;

/// How many bytes one run reads in all, at most (provisional: to be set
/// from measured half-year logs).
pub const MAX_TOTAL_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// What the check cannot show, always given, in this order.
pub const LIMITS: &[&str] = &[
    "chain_is_unkeyed_hash",
    "root_can_rewrite_entries_after_the_last_outside_anchor",
    "verifier_runs_on_audited_host",
    "distinct_keys_do_not_prove_distinct_people",
    "timestamps_are_host_clock",
];

/// The code when the executor's socket is served by another user.
pub const PEER_MISMATCH: &str = "executor_peer_mismatch";

/// The uid of the process at the other end of `stream` (`SO_PEERCRED`,
/// as the kernel recorded it at connect time); `None` when it cannot be
/// told. The pid is not used.
pub fn peer_uid(stream: &std::os::unix::net::UnixStream) -> Option<u32> {
    rustix::net::sockopt::get_socket_peercred(stream)
        .ok()
        .map(|c| c.uid.as_raw())
}

/// The usage text of this command.
pub const USAGE: &str =
    "usage: pezate audit [--json] [--prev-head <file>:<seq>:<hash>] [--socket <path>]
       pezate audit --planner <plan_id|plan_hash> [--json]";

/// The rotation number of a log file name: `audit.jsonl` is 0,
/// `audit.<n>.jsonl` is n (1 to 999999, no leading zero), under the rule
/// of [`pezate_auditlog::parse_rotation_name`], the one the executor
/// writes by. Any other name is not a log file.
pub fn log_generation(name: &str) -> Option<u32> {
    pezate_auditlog::parse_rotation_name(name).map(pezate_auditlog::RotationIndex::number)
}

/// The file name of rotation number `g` ([`pezate_auditlog::rotation_name`]).
/// Only called with a number read from a log file name, so always in
/// range; a number above [`pezate_auditlog::MAX_ROTATION`] gives an empty
/// name, which no file has.
pub fn log_name(g: u32) -> String {
    pezate_auditlog::rotation_name(g).unwrap_or_default()
}

/// How far the chain holds. Ordered from best to worst.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Consistency {
    /// Everything read holds, and the executor's head is in it.
    Ok,
    /// What was read holds, but not everything could be read or compared.
    Incomplete,
    /// A chain does not hold, or the anchor does not match.
    Broken,
}

impl Consistency {
    /// The JSON value.
    pub fn as_str(self) -> &'static str {
        match self {
            Consistency::Ok => "ok",
            Consistency::Incomplete => "incomplete",
            Consistency::Broken => "broken",
        }
    }

    /// The exit status: 0, 3 or 2.
    pub fn exit_code(self) -> u8 {
        match self {
            Consistency::Ok => 0,
            Consistency::Incomplete => 3,
            Consistency::Broken => 2,
        }
    }
}

/// A line of the executor's log kept off the host: `--prev-head`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Anchor {
    /// The log file.
    pub file: String,
    /// The line's `seq` in that file.
    pub seq: u64,
    /// The line's `hash`.
    pub hash: String,
}

impl Anchor {
    /// Parse `<file>:<seq>:<hash>` (the hash itself is `sha256:<hex>`).
    pub fn parse(s: &str) -> Option<Anchor> {
        let (file, rest) = s.split_once(':')?;
        let (seq, hash) = rest.split_once(':')?;
        log_generation(file)?;
        if seq.is_empty() || seq.len() > 20 || !seq.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if seq.len() > 1 && seq.starts_with('0') {
            return None;
        }
        let seq = seq.parse().ok()?;
        if !pezate_plan_model::is_sha256(hash) {
            return None;
        }
        Some(Anchor {
            file: file.to_string(),
            seq,
            hash: hash.to_string(),
        })
    }
}

/// The arguments of `pezate audit`.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Args {
    /// `--json`.
    pub json: bool,
    /// `--prev-head`.
    pub prev_head: Option<Anchor>,
    /// `--socket`.
    pub socket: Option<std::path::PathBuf>,
    /// `--planner`: show the planner's records for this plan.
    pub planner: Option<planner::Selector>,
}

/// Parse the arguments after `audit`. Each option at most once; nothing
/// echoes the input.
pub fn parse_args(mut it: impl Iterator<Item = String>) -> Result<Args, &'static str> {
    let mut a = Args::default();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--json" if !a.json => a.json = true,
            "--prev-head" if a.prev_head.is_none() => {
                let v = it.next().ok_or("--prev-head needs a value")?;
                a.prev_head =
                    Some(Anchor::parse(&v).ok_or("--prev-head must be <file>:<seq>:sha256:<hex>")?);
            }
            "--socket" if a.socket.is_none() => {
                let v = it.next().ok_or("--socket needs a value")?;
                a.socket = Some(std::path::PathBuf::from(v));
            }
            "--planner" if a.planner.is_none() => {
                let v = it.next().ok_or("--planner needs a value")?;
                a.planner = Some(
                    planner::Selector::parse(&v)
                        .ok_or("--planner must be a plan_id (pp-...) or sha256:<hex>")?,
                );
            }
            "--json" | "--prev-head" | "--socket" | "--planner" => {
                return Err("an option is given twice")
            }
            s if s.starts_with('-') => return Err("unknown option"),
            _ => return Err("audit takes no operand"),
        }
    }
    if a.planner.is_some() && (a.prev_head.is_some() || a.socket.is_some()) {
        return Err("--planner takes only --json");
    }
    Ok(a)
}

/// What the executor's `status` answer says about its log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateView {
    /// No answer (the executor is not running, or the socket refused).
    Unavailable,
    /// An answer whose `log` is not of the expected form.
    Invalid,
    /// The head of the log as the executor holds it.
    Head {
        /// The current file.
        file: String,
        /// `seq` of its last line; `None` while it is empty.
        seq: Option<u64>,
        /// Hash of its last line, or its genesis while it is empty.
        hash: String,
        /// The genesis of the first log file (`audit.jsonl`); `None` from
        /// an executor that does not report it.
        genesis: Option<String>,
    },
}

/// What is taken from the `status` answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutorFacts {
    /// This host's id, when of the right form.
    pub host_id: Option<String>,
    /// Values of the answer that were not of the right form and were left
    /// out.
    pub dropped: u64,
    /// The log head.
    pub state: StateView,
    /// The uid that served the `status` answer. The answer is used only
    /// when it is the owner of the log directory and not 0.
    pub peer_uid: Option<u32>,
}

impl ExecutorFacts {
    /// No `status` answer.
    pub fn unavailable() -> ExecutorFacts {
        ExecutorFacts {
            host_id: None,
            dropped: 0,
            state: StateView::Unavailable,
            peer_uid: None,
        }
    }

    /// The uid of the process that served the answer, as `SO_PEERCRED`
    /// gave it at connect time.
    pub fn with_peer(self, peer_uid: Option<u32>) -> ExecutorFacts {
        ExecutorFacts { peer_uid, ..self }
    }

    /// From a `status` answer, read as plain JSON so that a field the
    /// executor adds (`log.genesis`) is taken when present and a missing
    /// one is tolerated.
    pub fn from_status(v: &Value) -> ExecutorFacts {
        let mut dropped = 0;
        let host_id = match v.get("host_id").and_then(Value::as_str) {
            Some(h) if pezate_plan_model::host_id::is_host_id(h) => Some(h.to_string()),
            Some(_) => {
                dropped += 1;
                None
            }
            None => None,
        };
        let state = state_of(v.get("log")).unwrap_or(StateView::Invalid);
        ExecutorFacts {
            host_id,
            dropped,
            state,
            peer_uid: None,
        }
    }
}

fn state_of(log: Option<&Value>) -> Option<StateView> {
    let log = log?.as_object()?;
    let file = log.get("file")?.as_str()?;
    log_generation(file)?;
    let seq = match log.get("seq")? {
        Value::Null => None,
        s => Some(s.as_u64()?),
    };
    let hash = log.get("hash")?.as_str()?;
    if !pezate_plan_model::is_sha256(hash) {
        return None;
    }
    let genesis = match log.get("genesis") {
        None | Some(Value::Null) => None,
        Some(g) => {
            let g = g.as_str()?;
            if !pezate_plan_model::is_sha256(g) {
                return None;
            }
            Some(g.to_string())
        }
    };
    Some(StateView::Head {
        file: file.to_string(),
        seq,
        hash: hash.to_string(),
        genesis,
    })
}

/// Something the check found, with how much it weighs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    /// Stable code.
    pub code: &'static str,
    /// `Incomplete` or `Broken`.
    pub weight: Consistency,
    /// The log file it is about, if any.
    pub file: Option<String>,
    /// The line (`seq`) it is about, if any.
    pub line: Option<u64>,
}

/// What [`pezate_auditlog::verify`] found in one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileSummary {
    /// The file name.
    pub file: String,
    /// Its number of lines.
    pub lines: usize,
    /// Its first line's `prev`; `None` while it is empty.
    pub genesis: Option<String>,
    /// Its last line's `hash`; `None` while it is empty.
    pub last_hash: Option<String>,
}

/// The result of comparing `--prev-head` with the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorCheck {
    /// The anchor given.
    pub anchor: Anchor,
    /// `match`, `mismatch`, `not_found` or `not_checked`.
    pub result: &'static str,
}

/// The check of the executor's chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainReport {
    /// Everything found, in the order found.
    pub problems: Vec<Problem>,
    /// The files read, in chain order.
    pub files: Vec<FileSummary>,
    /// The last line of the chain read: file, seq, hash.
    pub last: Option<(String, u64, String)>,
    /// `match` (the executor's head is a line of the chain read),
    /// `mismatch` (it is not), `unavailable` (no usable `status` answer),
    /// or `not_checked` (there was an answer, but the check stopped, at a
    /// break or a file it could not read, before the head's file).
    pub state_match: &'static str,
    /// The `--prev-head` comparison.
    pub anchor: Option<AnchorCheck>,
    /// Entries of the directory that are not log files (not read).
    pub unexpected: u64,
    /// Whether every log file was read and verified.
    pub complete: bool,
    /// Whether the `status` answer came from the log directory's owner
    /// (not 0), so that its values were used.
    pub peer_verified: bool,
}

impl ChainReport {
    fn new(state: &StateView, anchor: Option<&Anchor>) -> ChainReport {
        ChainReport {
            problems: Vec::new(),
            files: Vec::new(),
            last: None,
            state_match: match state {
                StateView::Head { .. } => "not_checked",
                _ => "unavailable",
            },
            anchor: anchor.map(|a| AnchorCheck {
                anchor: a.clone(),
                result: "not_checked",
            }),
            unexpected: 0,
            complete: false,
            peer_verified: false,
        }
    }

    fn push(
        &mut self,
        code: &'static str,
        weight: Consistency,
        file: Option<&str>,
        line: Option<u64>,
    ) {
        self.problems.push(Problem {
            code,
            weight,
            file: file.map(str::to_string),
            line,
        });
    }

    /// The worst of the problems; `Ok` without one.
    pub fn consistency(&self) -> Consistency {
        self.problems
            .iter()
            .map(|p| p.weight)
            .max()
            .unwrap_or(Consistency::Ok)
    }

    /// The first problem of the worst weight.
    pub fn main_problem(&self) -> Option<&Problem> {
        let worst = self.consistency();
        self.problems.iter().find(|p| p.weight == worst)
    }

    /// `prev_head` when the anchor matched and nothing is broken.
    pub fn anchored(&self) -> &'static str {
        match &self.anchor {
            Some(a) if a.result == "match" && self.consistency() != Consistency::Broken => {
                "prev_head"
            }
            _ => "none",
        }
    }

    /// The value for the next `--prev-head`: the last line, when every
    /// file was read and nothing is broken.
    pub fn next_anchor(&self) -> Option<&(String, u64, String)> {
        if self.complete && self.consistency() != Consistency::Broken {
            self.last.as_ref()
        } else {
            None
        }
    }
}

/// The `hash` of line `seq` of a file that [`pezate_auditlog::verify`]
/// accepted.
fn hash_at(bytes: &[u8], seq: u64) -> Option<String> {
    #[derive(Deserialize)]
    struct HashOnly {
        hash: String,
    }
    let idx = usize::try_from(seq).ok()?;
    let line = bytes.split(|b| *b == b'\n').nth(idx)?;
    if line.is_empty() {
        return None;
    }
    serde_json::from_slice::<HashOnly>(line)
        .ok()
        .map(|h| h.hash)
}

/// How long to wait before reading the last file once more when its last
/// line is not finished (a line being written).
pub const REREAD_WAIT: std::time::Duration = std::time::Duration::from_millis(200);

/// What reading and verifying one file gave.
#[derive(Debug)]
pub(crate) enum FileRead {
    /// Not read: the code.
    Unreadable(&'static str),
    /// Read, and the chain does not hold.
    Broken(pezate_auditlog::Error),
    /// Read and verified.
    Read(Vec<u8>, pezate_auditlog::Summary),
}

/// Read a file with `read` and verify it. A last line not finished
/// (`truncated_last_line`) at a line for which `may_be_writing` is true
/// may be one the executor is writing now: the file is read once more
/// after `wait`, and whatever that gives is the result.
pub(crate) fn read_verified(
    mut read: impl FnMut() -> Result<Vec<u8>, &'static str>,
    genesis: Option<&str>,
    may_be_writing: impl Fn(u64) -> bool,
    wait: std::time::Duration,
) -> FileRead {
    let once = |read: &mut dyn FnMut() -> Result<Vec<u8>, &'static str>| match read() {
        Err(c) => FileRead::Unreadable(c),
        Ok(b) => match pezate_auditlog::verify(&b, genesis) {
            Ok(s) => FileRead::Read(b, s),
            Err(e) => FileRead::Broken(e),
        },
    };
    match once(&mut read) {
        FileRead::Broken(e)
            if e.code == "truncated_last_line"
                && e.line.is_some_and(|l| may_be_writing(l as u64)) =>
        {
            std::thread::sleep(wait);
            once(&mut read)
        }
        other => other,
    }
}

/// Whether line `line` of rotation number `g` comes after the head the
/// executor reported (so it may have been written since).
fn past_head(state: &StateView, g: u32, line: u64) -> bool {
    let StateView::Head { file, seq, .. } = state else {
        return false;
    };
    let Some(hg) = log_generation(file) else {
        return false;
    };
    match hg.cmp(&g) {
        std::cmp::Ordering::Less => true,
        std::cmp::Ordering::Greater => false,
        std::cmp::Ordering::Equal => seq.is_none_or(|s| line > s),
    }
}

/// Check the executor's log in `dir`. `owners` is `Err(code)` when the
/// executor's user or the admin group is not known.
pub fn check_executor(
    dir: &Path,
    owners: Result<Owners, &'static str>,
    state: &StateView,
    peer_uid: Option<u32>,
    anchor: Option<&Anchor>,
) -> ChainReport {
    use Consistency::{Broken, Incomplete};
    // The answer's values are used only once the peer is known to be the
    // owner of the directory opened below.
    let mut r = ChainReport::new(&StateView::Unavailable, anchor);
    let no_answer = matches!(state, StateView::Unavailable);
    let o = match owners {
        Ok(o) => o,
        Err(c) => {
            if no_answer {
                r.push("executor_head_unavailable", Incomplete, None, None);
            }
            r.push(c, Incomplete, None, None);
            return r;
        }
    };
    let (dirfd, dir_uid) = match read::open_dir(dir, &o) {
        Ok(d) => d,
        Err(c) => {
            if no_answer {
                r.push("executor_head_unavailable", Incomplete, None, None);
            }
            r.push(c, Incomplete, None, None);
            return r;
        }
    };
    let unusable = StateView::Unavailable;
    let state = if no_answer {
        r.push("executor_head_unavailable", Incomplete, None, None);
        state
    } else if peer_uid.is_some_and(|p| p == dir_uid && p != 0) {
        r.peer_verified = true;
        state
    } else {
        // Not the log's owner: its answer is not used, and the uid is
        // not shown.
        r.push(PEER_MISMATCH, Incomplete, None, None);
        &unusable
    };
    match state {
        StateView::Invalid => r.push("executor_head_invalid", Incomplete, None, None),
        StateView::Head { genesis: None, .. } => {
            r.push("executor_genesis_unavailable", Incomplete, None, None);
        }
        _ => {}
    }
    r.state_match = match state {
        StateView::Head { .. } => "not_checked",
        _ => "unavailable",
    };
    let listing = match read::list(&dirfd, MAX_DIR_ENTRIES, MAX_LOG_FILES) {
        Ok(l) => l,
        Err(c) => {
            r.push(c, Incomplete, None, None);
            return r;
        }
    };
    r.unexpected = listing.unexpected;
    let gens = listing.gens;
    let Some(&first) = gens.first() else {
        match state {
            // The executor has written lines that are not there.
            StateView::Head {
                file, seq: Some(s), ..
            } => {
                r.state_match = "mismatch";
                r.push("executor_head_mismatch", Broken, Some(file), Some(*s));
            }
            _ => r.push("log_missing", Incomplete, None, None),
        }
        return r;
    };
    for w in gens.windows(2) {
        if w[1] != w[0] + 1 {
            r.push("rotation_gap", Broken, Some(&log_name(w[1])), None);
            return r;
        }
    }
    let state_genesis = match state {
        StateView::Head { genesis, .. } => genesis.clone(),
        _ => None,
    };
    // Without the first file, the oldest one left cannot be tied to the
    // genesis: it is checked on its own.
    let mut genesis = if first != 0 {
        r.push("front_missing", Incomplete, Some(&log_name(first)), None);
        None
    } else {
        state_genesis
    };
    let mut total = 0u64;
    let mut state_seen = false;
    for (i, &g) in gens.iter().enumerate() {
        let name = log_name(g);
        let room = MAX_TOTAL_BYTES - total;
        let max = room.min(pezate_auditlog::MAX_FILE);
        let may_be_writing = |line: u64| i + 1 == gens.len() && past_head(state, g, line);
        let (bytes, s) = match read_verified(
            || read::read_file(&dirfd, &name, o.uid, max),
            genesis.as_deref(),
            may_be_writing,
            REREAD_WAIT,
        ) {
            FileRead::Read(b, s) => (b, s),
            FileRead::Unreadable(c) => {
                let c = if c == "too_large" && room < pezate_auditlog::MAX_FILE {
                    "total_too_large"
                } else {
                    c
                };
                r.push(c, Incomplete, Some(&name), None);
                return r;
            }
            FileRead::Broken(e) => {
                r.push(e.code, Broken, Some(&name), e.line.map(|l| l as u64));
                return r;
            }
        };
        total += bytes.len() as u64;
        let file_genesis = s.first_prev.clone().or_else(|| genesis.clone());
        if let StateView::Head {
            file, seq, hash, ..
        } = state
        {
            if *file == name {
                state_seen = true;
                let ok = match seq {
                    Some(q) => *q < s.lines as u64 && hash_at(&bytes, *q).as_deref() == Some(hash),
                    // An empty file: its genesis, when known.
                    None => file_genesis.as_deref().is_none_or(|fg| fg == hash),
                };
                if !ok {
                    r.state_match = "mismatch";
                    r.push("executor_head_mismatch", Broken, Some(file), *seq);
                }
            }
        }
        if let Some(a) = r.anchor.as_mut() {
            if a.anchor.file == name {
                a.result = if a.anchor.seq >= s.lines as u64 {
                    "not_found"
                } else if hash_at(&bytes, a.anchor.seq).as_deref() == Some(a.anchor.hash.as_str()) {
                    "match"
                } else {
                    "mismatch"
                };
            }
        }
        if let (Some(seq), Some(h)) = (s.last_seq, &s.last_hash) {
            r.last = Some((name.clone(), seq, h.clone()));
        }
        r.files.push(FileSummary {
            file: name.clone(),
            lines: s.lines,
            genesis: s.first_prev.clone(),
            last_hash: s.last_hash.clone(),
        });
        if i + 1 < gens.len() {
            match pezate_auditlog::rotate_genesis(&s) {
                Ok(next) => genesis = Some(next),
                Err(e) => {
                    r.push(e.code, Broken, Some(&name), None);
                    return r;
                }
            }
        }
    }
    r.complete = true;
    if let StateView::Head { file, seq, .. } = state {
        if !state_seen {
            r.state_match = "mismatch";
            r.push("executor_head_mismatch", Broken, Some(file), *seq);
        } else if r.state_match == "not_checked" {
            r.state_match = "match";
        }
    }
    // Every file was read and none had the anchor's name: the file is
    // gone (removed, or never there).
    if let Some(a) = r.anchor.as_mut() {
        if a.result == "not_checked" {
            a.result = "file_missing";
        }
    }
    if let Some(a) = r.anchor.clone() {
        // All three are `broken` (exit status 2): the value kept off the
        // host is not in the log as it is now.
        let code = match a.result {
            "mismatch" => Some("anchor_mismatch"),
            "not_found" => Some("anchor_not_found"),
            "file_missing" => Some("anchor_file_missing"),
            _ => None,
        };
        if let Some(c) = code {
            r.push(c, Broken, Some(&a.anchor.file), Some(a.anchor.seq));
        }
    }
    r
}

/// The whole result of one run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// When it was made, `YYYY-MM-DDTHH:MM:SSZ`; `None` without a clock.
    pub generated_at: Option<String>,
    /// From the `status` answer.
    pub executor: ExecutorFacts,
    /// The executor's chain.
    pub chain: ChainReport,
}

impl Report {
    /// The overall consistency (only the executor's chain for now).
    pub fn consistency(&self) -> Consistency {
        self.chain.consistency()
    }

    /// The exit status.
    pub fn exit_code(&self) -> u8 {
        self.consistency().exit_code()
    }
}

/// Make the report: `now` is seconds since 1970.
pub fn report(
    dir: &Path,
    owners: Result<Owners, &'static str>,
    executor: ExecutorFacts,
    anchor: Option<&Anchor>,
    now: Option<i64>,
) -> Report {
    let chain = check_executor(dir, owners, &executor.state, executor.peer_uid, anchor);
    // Nothing from an answer that was not used is shown.
    let executor = if chain.peer_verified {
        executor
    } else {
        ExecutorFacts {
            host_id: None,
            dropped: 0,
            ..executor
        }
    };
    Report {
        generated_at: now.map(pezate_ipc::utc::format),
        executor,
        chain,
    }
}

/// The executor's uid from `passwd` and the `pezate-admin` gid from
/// `group`.
pub fn owners_from(passwd: &Path, group: &Path) -> Result<Owners, &'static str> {
    use pezate_plan_model::collect_status::passwd_uid;
    let uid =
        passwd_uid(passwd, pezate_plan_model::host_id::EXEC_USER).ok_or("exec_user_unknown")?;
    // A group line has the same shape as a passwd line up to the third
    // field (`name:password:id:...`), so the same lookup reads the gid.
    let gid = passwd_uid(group, ADMIN_GROUP).ok_or("admin_group_unknown")?;
    Ok(Owners { uid, gid })
}

fn anchor_json(r: &ChainReport) -> Value {
    match &r.anchor {
        None => Value::Null,
        Some(a) => json!({
            "kind": "prev_head",
            "file": a.anchor.file,
            "seq": a.anchor.seq,
            "hash": a.anchor.hash,
            "result": a.result,
        }),
    }
}

fn break_json(r: &ChainReport) -> Value {
    match r.main_problem() {
        Some(p) if p.weight == Consistency::Broken => json!({"file": p.file, "line": p.line}),
        _ => Value::Null,
    }
}

/// The JSON output, `pezate-audit/1`.
pub fn json(rep: &Report) -> Value {
    let r = &rep.chain;
    let files: Vec<Value> = r
        .files
        .iter()
        .map(|f| {
            json!({
                "file": f.file,
                "lines": f.lines,
                "genesis": f.genesis,
                "last_hash": f.last_hash,
            })
        })
        .collect();
    let (last_file, last_seq, last_hash) = match &r.last {
        Some((f, s, h)) => (json!(f), json!(s), json!(h)),
        None => (Value::Null, Value::Null, Value::Null),
    };
    let codes: Vec<&str> = r.problems.iter().map(|p| p.code).collect();
    let executor = json!({
        "log": "executor",
        "trust": "authoritative",
        "consistency": r.consistency().as_str(),
        "code": r.main_problem().map(|p| p.code),
        "codes": codes,
        "break": break_json(r),
        "files": files,
        "last_file": last_file,
        "last_seq": last_seq,
        "last_hash": last_hash,
        "state_match": r.state_match,
        "anchor": anchor_json(r),
    });
    let next_anchor = match r.next_anchor() {
        Some((f, s, h)) => json!({"file": f, "seq": s, "hash": h}),
        None => Value::Null,
    };
    let mut warnings = Vec::new();
    if r.unexpected > 0 {
        warnings.push(json!({"code": "unexpected_file", "count": r.unexpected}));
    }
    json!({
        "schema": SCHEMA,
        "notice": NOTICE,
        "generated_at": rep.generated_at,
        "generator": {"name": "pezate", "version": env!("CARGO_PKG_VERSION")},
        "host": {"host_id": rep.executor.host_id},
        "range": {"since": null, "until": null, "basis": "applied_at", "plans": "applied"},
        "verification": {
            "consistency": rep.consistency().as_str(),
            "anchored": r.anchored(),
            "chains": [executor],
            "restarts": [],
            "dropped_values": rep.executor.dropped,
        },
        "next_anchor": next_anchor,
        "plans": null,
        "warnings": warnings,
        "limits": LIMITS,
    })
}

/// The fixed sentence for an `incomplete` code.
fn incomplete_sentence(p: &Problem) -> String {
    let file = p.file.as_deref().map(pezate_render::ident);
    match (p.code, file) {
        ("executor_head_unavailable", _) => {
            "The executor did not answer, so the head it holds was not compared with the log.".into()
        }
        ("executor_peer_mismatch", _) => {
            "The executor's socket is not served by the executor's user, so its answer was not used.".into()
        }
        ("executor_head_invalid", _) => {
            "The executor's answer did not give its log head in the expected form, so it was not compared with the log.".into()
        }
        ("executor_genesis_unavailable", _) => {
            "The executor did not report the genesis of its first log file, so a log cut at the front would not show.".into()
        }
        ("front_missing", Some(f)) => {
            format!("The oldest log files are missing; nothing before {f} could be checked.")
        }
        ("log_missing", _) => "No executor log file was found.".into(),
        ("log_dir_missing", _) => "The executor log directory was not found.".into(),
        ("exec_user_unknown", _) => {
            "The executor's user is not in /etc/passwd, so the log was not read.".into()
        }
        ("admin_group_unknown", _) => {
            "The pezate-admin group is not in /etc/group, so the log was not read.".into()
        }
        (c, Some(f)) => format!("Executor log file {f} was not read ({c})."),
        (c, None) => format!("The executor log directory was not read ({c})."),
    }
}

const LIMIT_SENTENCES: &[&str] = &[
    "The chain uses an unkeyed hash: whoever can write the log can compute another consistent chain.",
    "Whoever controls pezate-exec or root can rewrite entries after the last anchor kept off this host.",
    "This check runs on the audited host; whoever controls the host can also replace this tool.",
    "Different keys do not show that different people approved.",
    "Times come from this host's clock.",
];

/// The human output: fixed English sentences and checked values only.
pub fn human(rep: &Report) -> String {
    let r = &rep.chain;
    let mut o = String::new();
    let _ = writeln!(o, "{NOTICE}");
    let consistency = rep.consistency();
    if consistency == Consistency::Broken {
        if let Some(p) = r.main_problem() {
            let at = match (&p.file, p.line) {
                (Some(f), Some(l)) => format!(" {} line {l}", pezate_render::ident(f)),
                (Some(f), None) => format!(" {}", pezate_render::ident(f)),
                _ => String::new(),
            };
            let _ = writeln!(
                o,
                "Audit log chain broken: executor{at} ({}). This output cannot be used as audit evidence.",
                p.code
            );
        }
    }
    let anchor_line = match &r.anchor {
        Some(a) if r.anchored() == "prev_head" => format!(
            "Matches the anchor at {} line {}; entries after that line are not anchored.",
            pezate_render::ident(&a.anchor.file),
            a.anchor.seq
        ),
        _ => "Not anchored outside this host.".to_string(),
    };
    match consistency {
        Consistency::Ok => {
            let _ = writeln!(o, "Chain is internally consistent. {anchor_line}");
        }
        Consistency::Incomplete => {
            if r.files.is_empty() {
                let _ = writeln!(
                    o,
                    "Chain check is incomplete; no log file could be checked. {anchor_line}"
                );
            } else {
                let _ = writeln!(
                    o,
                    "Chain check is incomplete; what was read is internally consistent. {anchor_line}"
                );
            }
            for p in &r.problems {
                let _ = writeln!(o, "  {}", incomplete_sentence(p));
            }
        }
        Consistency::Broken => {
            for p in r
                .problems
                .iter()
                .filter(|p| p.weight == Consistency::Incomplete)
            {
                let _ = writeln!(o, "  {}", incomplete_sentence(p));
            }
        }
    }
    if r.state_match == "not_checked" {
        let _ = writeln!(
            o,
            "  The executor's log head was not compared with the log: the check stopped before reaching its file."
        );
    }
    if let Some(h) = &rep.executor.host_id {
        let _ = writeln!(o, "Host: {}", pezate_render::ident(h));
    }
    for s in LIMIT_SENTENCES {
        let _ = writeln!(o, "{s}");
    }
    if r.unexpected > 0 {
        let _ = writeln!(
            o,
            "{} entries in the log directory are not log files and were not read.",
            r.unexpected
        );
    }
    let _ = writeln!(o, "Per-plan records are not listed by this version.");
    if consistency == Consistency::Incomplete {
        let why = if r.next_anchor().is_some() {
            "The check was incomplete (see above): the next anchor below is the last line that was read."
        } else {
            "The check was incomplete: no next anchor is given, because not every log file could be read."
        };
        let _ = writeln!(o, "{why}");
    }
    if let Some((f, s, h)) = r.next_anchor() {
        let _ = writeln!(
            o,
            "Next anchor: {}:{s}:{}",
            pezate_render::ident(f),
            pezate_render::ident(h)
        );
        let _ = writeln!(
            o,
            "Keep this value somewhere off this host, and pass it with --prev-head next time."
        );
    }
    o
}

#[cfg(test)]
mod tests;

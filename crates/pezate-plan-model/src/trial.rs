// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The `pezate-trial/1` record: what a trial run of a procedure's script
//! steps (Level-B) changed, kept beside the procedure and bound into the
//! approval.
//!
//! The record is a separate file. The stage-1 approval record names the
//! sha256 of its raw bytes (`trial_sha256`), and each second-stage step
//! reference of a script step names [`trial_step_hash`] of that step's item,
//! so both signers sign what the trial wrote, not only the script. This
//! module only parses, checks and hashes the record; running a trial is
//! done elsewhere.
//!
//! For each script step the record lists:
//!
//! - `written`: every path the trial wrote, with its state after the run
//!   (kind, content hash or link target, mode, uid, gid, link count, and
//!   whether it has an ACL or extended attributes);
//! - `before`: the same paths, in the same shape, as they were before the
//!   run;
//! - `rw_dirs`: the directories whose entries changed, with the names in
//!   them before and after;
//! - `opened`: the refused places this step is allowed to write, opened by
//!   the second-stage approval;
//! - the sha256 and version of the bash that ran the trial.
//!
//! The record is untrusted until its hash is checked against a signed
//! approval. Parsing is strict (unknown and duplicate keys refused, size
//! and depth limits, canonical bytes only), and every value is checked to
//! a narrow shape, so what is shown to a signer is only checked values.

use serde::{Deserialize, Serialize};

use crate::{
    canonical_of, hash_bytes, is_plan_id, is_sha256, parse_canonical, Error, Procedure, Step,
    MAX_PATH, MAX_SCRIPT_STEPS,
};

/// The schema name of every trial record.
pub const TRIAL_SCHEMA: &str = "pezate-trial/1";
/// Largest trial record accepted, in bytes: the same as a procedure.
///
/// A person reads the whole record before signing, so a larger one would
/// only make it easier to miss a line; it must also fit, escaped, beside
/// the procedure and the record in one answer of the executor. A step
/// that writes more is split into several steps or handed off.
pub const MAX_TRIAL_BYTES: usize = 1024 * 1024;
/// Most paths in one step's `written` (and so in its `before`).
pub const MAX_TRIAL_PATHS: usize = 1024;
/// Most directories in one step's `rw_dirs`.
pub const MAX_TRIAL_RW_DIRS: usize = 64;
/// Most names in one list of a directory in `rw_dirs`.
pub const MAX_TRIAL_DIR_ENTRIES: usize = 10_000;
/// Most refused places one step may open.
pub const MAX_TRIAL_OPENED: usize = 64;
/// Longest name in a directory listing, in bytes.
pub const MAX_TRIAL_NAME: usize = 255;
/// Longest bash version text, in bytes.
pub const MAX_BASH_VERSION: usize = 64;

/// What a path was, before or after the trial.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TrialKind {
    /// A regular file.
    File,
    /// A directory.
    Dir,
    /// A symbolic link.
    Symlink,
    /// Nothing at that path.
    Absent,
}

impl TrialKind {
    /// The record's spelling: `file`, `dir`, `symlink` or `absent`.
    pub fn as_str(self) -> &'static str {
        match self {
            TrialKind::File => "file",
            TrialKind::Dir => "dir",
            TrialKind::Symlink => "symlink",
            TrialKind::Absent => "absent",
        }
    }
}

/// The state of one path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrialEntry {
    /// The path (see [`is_trial_path`]).
    pub path: String,
    /// What it is.
    pub kind: TrialKind,
    /// The content's sha256: present exactly for a file whose content does
    /// not vary between runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// The link target: present exactly for a symbolic link.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// The permission bits (at most `0o7777`); 0 when absent.
    pub mode: u32,
    /// The owner; 0 when absent.
    pub uid: u32,
    /// The group; 0 when absent.
    pub gid: u32,
    /// The link count; 0 exactly when absent.
    pub nlink: u64,
    /// The path has an ACL beyond its mode bits.
    pub acl: bool,
    /// The path has extended attributes.
    pub xattr: bool,
    /// The content of the file differs from run to run (so no hash).
    pub varies: bool,
}

/// A directory whose entries the trial changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrialDir {
    /// The directory (see [`is_trial_path`]).
    pub path: String,
    /// The names in it before the run, sorted, once each.
    pub before: Vec<String>,
    /// The names in it after the run, sorted, once each.
    pub after: Vec<String>,
}

/// What the trial of one script step changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrialStep {
    /// Index of the script step in the procedure's `steps`.
    pub index: u32,
    /// Every path written, after the run, sorted by path, once each. Never
    /// empty.
    pub written: Vec<TrialEntry>,
    /// The same paths before the run, sorted by path.
    pub before: Vec<TrialEntry>,
    /// The directories whose entries changed, sorted by path, once each.
    pub rw_dirs: Vec<TrialDir>,
    /// The refused places this step may write, opened by the second stage,
    /// sorted, once each.
    pub opened: Vec<String>,
    /// sha256 of the bash that ran the trial.
    pub bash_sha256: String,
    /// Its version text.
    pub bash_version: String,
}

/// A trial record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Trial {
    /// Must be [`TRIAL_SCHEMA`].
    pub schema: String,
    /// The procedure that was tried.
    pub plan_id: String,
    /// Its hash ([`crate::hash`]).
    pub plan_hash: String,
    /// One item per script step, in index order. Never empty.
    pub steps: Vec<TrialStep>,
}

impl Trial {
    /// The item of step `index`, if the record has one.
    pub fn step(&self, index: usize) -> Option<&TrialStep> {
        self.steps.iter().find(|s| s.index as usize == index)
    }
}

/// A path in a trial record: absolute, characters `[A-Za-z0-9._/+-]`
/// only, at most [`MAX_PATH`] bytes, not `/`, no empty, `.` or `..`
/// component (so no `//` and no trailing `/`), and no component that
/// starts with `+` or `-` (those mean something at the start of a
/// systemd path setting).
pub fn is_trial_path(s: &str) -> bool {
    s.len() <= MAX_PATH
        && s.len() > 1
        && s.starts_with('/')
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'/' | b'+' | b'-'))
        && s[1..].split('/').all(|c| {
            !c.is_empty() && c != "." && c != ".." && !c.starts_with('+') && !c.starts_with('-')
        })
}

/// A name in a directory listing: 1 to [`MAX_TRIAL_NAME`] bytes of
/// `[A-Za-z0-9._+-]`, not `.` or `..`.
pub fn is_trial_name(s: &str) -> bool {
    (1..=MAX_TRIAL_NAME).contains(&s.len())
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'+' | b'-'))
}

/// A symbolic link target: 1 to [`MAX_PATH`] bytes of `[A-Za-z0-9._/+-]`,
/// absolute or relative, no empty component.
fn is_link_target(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_PATH
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'/' | b'+' | b'-'))
        && s.strip_prefix('/')
            .unwrap_or(s)
            .split('/')
            .all(|c| !c.is_empty())
}

/// A bash version text: 1 to [`MAX_BASH_VERSION`] bytes of
/// `[A-Za-z0-9._+()-]`.
fn is_bash_version(s: &str) -> bool {
    (1..=MAX_BASH_VERSION).contains(&s.len())
        && s.bytes().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'+' | b'(' | b')' | b'-')
        })
}

fn bad(code: &'static str, detail: &str) -> Error {
    Error::new(code, detail)
}

/// Strictly increasing: sorted and once each.
fn increasing<T: PartialOrd>(items: impl Iterator<Item = T>) -> bool {
    let v: Vec<T> = items.collect();
    v.windows(2).all(|w| w[0] < w[1])
}

fn check_entry(e: &TrialEntry) -> Result<(), Error> {
    if !is_trial_path(&e.path) {
        return Err(bad("bad_trial_path", "path not allowed in a trial record"));
    }
    if e.mode > 0o7777 {
        return Err(bad("bad_trial_entry", "mode over 0o7777"));
    }
    if let Some(t) = &e.target {
        if !is_link_target(t) {
            return Err(bad("bad_trial_entry", "bad link target"));
        }
    }
    if let Some(h) = &e.sha256 {
        if !is_sha256(h) {
            return Err(bad("bad_trial_entry", "bad sha256"));
        }
    }
    let ok = match e.kind {
        TrialKind::File => e.target.is_none() && e.sha256.is_some() != e.varies && e.nlink >= 1,
        TrialKind::Dir | TrialKind::Symlink => {
            e.sha256.is_none()
                && e.target.is_some() == (e.kind == TrialKind::Symlink)
                && !e.varies
                && e.nlink >= 1
        }
        TrialKind::Absent => {
            e.sha256.is_none()
                && e.target.is_none()
                && e.mode == 0
                && e.uid == 0
                && e.gid == 0
                && e.nlink == 0
                && !e.acl
                && !e.xattr
                && !e.varies
        }
    };
    if ok {
        Ok(())
    } else {
        Err(bad(
            "bad_trial_entry",
            "fields do not fit the kind of the path",
        ))
    }
}

fn check_dir(d: &TrialDir) -> Result<(), Error> {
    if !is_trial_path(&d.path) {
        return Err(bad("bad_trial_path", "path not allowed in a trial record"));
    }
    for list in [&d.before, &d.after] {
        if list.len() > MAX_TRIAL_DIR_ENTRIES {
            return Err(bad("too_large", "too many names in a directory"));
        }
        if !list.iter().all(|n| is_trial_name(n)) || !increasing(list.iter()) {
            return Err(bad(
                "bad_trial_dir",
                "names must be plain, sorted and once each",
            ));
        }
    }
    if d.before == d.after {
        return Err(bad("bad_trial_dir", "a listed directory must have changed"));
    }
    Ok(())
}

fn check_step(s: &TrialStep) -> Result<(), Error> {
    if s.written.is_empty() {
        return Err(bad("trial_written_empty", "a step wrote nothing"));
    }
    if s.written.len() > MAX_TRIAL_PATHS
        || s.rw_dirs.len() > MAX_TRIAL_RW_DIRS
        || s.opened.len() > MAX_TRIAL_OPENED
    {
        return Err(bad("too_large", "too many paths in a trial step"));
    }
    for e in s.written.iter().chain(&s.before) {
        check_entry(e)?;
    }
    if !increasing(s.written.iter().map(|e| &e.path))
        || !increasing(s.rw_dirs.iter().map(|d| &d.path))
        || !increasing(s.opened.iter())
    {
        return Err(bad(
            "bad_trial_order",
            "lists must be sorted by path, once each",
        ));
    }
    // `before` names exactly the paths of `written`, in the same order.
    if s.before.len() != s.written.len()
        || s.before
            .iter()
            .zip(&s.written)
            .any(|(b, w)| b.path != w.path)
    {
        return Err(bad(
            "bad_trial_before",
            "before must name exactly the written paths",
        ));
    }
    for d in &s.rw_dirs {
        check_dir(d)?;
    }
    if !s.opened.iter().all(|p| is_trial_path(p)) {
        return Err(bad("bad_trial_path", "path not allowed in a trial record"));
    }
    if !is_sha256(&s.bash_sha256) || !is_bash_version(&s.bash_version) {
        return Err(bad("bad_trial_bash", "bad bash hash or version"));
    }
    Ok(())
}

/// Check the shape of a trial record (what [`parse`] checks after the
/// syntax).
pub fn check(t: &Trial) -> Result<(), Error> {
    if t.schema != TRIAL_SCHEMA {
        return Err(bad("bad_trial_schema", "schema must be pezate-trial/1"));
    }
    if !is_plan_id(&t.plan_id) || !is_sha256(&t.plan_hash) {
        return Err(bad("bad_trial", "bad plan_id or plan_hash"));
    }
    if t.steps.is_empty() || t.steps.len() > MAX_SCRIPT_STEPS {
        return Err(bad("bad_trial", "one item per Level-B step"));
    }
    if !increasing(t.steps.iter().map(|s| s.index)) {
        return Err(bad("bad_trial_order", "steps must be in index order"));
    }
    for (i, s) in t.steps.iter().enumerate() {
        check_step(s).map_err(|e| e.at(i))?;
    }
    Ok(())
}

/// Parse a trial record strictly: at most [`MAX_TRIAL_BYTES`], the same
/// canonical-JSON rules as procedures, then [`check`].
pub fn parse(bytes: &[u8]) -> Result<Trial, Error> {
    let t: Trial = parse_canonical(bytes, MAX_TRIAL_BYTES)?;
    check(&t)?;
    Ok(t)
}

/// The canonical bytes of a trial record (what [`parse`] accepts back).
pub fn to_bytes(t: &Trial) -> Result<Vec<u8>, Error> {
    canonical_of(t)
}

/// sha256 of the raw bytes of a trial record file: the approval's
/// `trial_sha256`.
pub fn trial_sha256(raw: &[u8]) -> String {
    hash_bytes(raw)
}

/// The hash of one step's item: sha256 over the item's canonical JSON
/// (the same canonical rules as procedures), covering its index,
/// `written`, `before`, `rw_dirs`, `opened`, `bash_sha256` and
/// `bash_version`. The second-stage step reference of a script step names
/// it as `trial_step_hash`. This is the only function that computes it, so
/// every reader agrees.
pub fn trial_step_hash(step: &TrialStep) -> Result<String, Error> {
    Ok(hash_bytes(&canonical_of(step)?))
}

/// Check that a parsed trial record is for `proc`: the same `plan_id`, the
/// `plan_hash` of `proc`, and exactly one item for each script step (Level-B)
/// of `proc` and none for any other step.
pub fn check_procedure(t: &Trial, proc: &Procedure) -> Result<(), Error> {
    let plan_hash = crate::hash(proc)?;
    if t.plan_id != proc.plan_id || t.plan_hash != plan_hash {
        return Err(bad("trial_mismatch", "trial is for another procedure"));
    }
    let scripts: Vec<u32> = proc
        .steps
        .iter()
        .enumerate()
        .filter(|(_, s)| matches!(s, Step::LevelB(_)))
        .filter_map(|(i, _)| u32::try_from(i).ok())
        .collect();
    let items: Vec<u32> = t.steps.iter().map(|s| s.index).collect();
    if scripts != items {
        return Err(bad(
            "trial_mismatch",
            "trial items do not match the Level-B steps",
        ));
    }
    Ok(())
}

/// Whether `proc` has a script step (Level-B), so needs a trial record.
pub fn needs_trial(proc: &Procedure) -> bool {
    proc.steps.iter().any(|s| matches!(s, Step::LevelB(_)))
}

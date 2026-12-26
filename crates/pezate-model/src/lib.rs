// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The model interface and the recorded backend, shared by the planner
//! and the auditor.
//!
//! Only [`Recorded`] exists in this version. An OpenAI-compatible HTTP
//! backend (Chat Completions, for an
//! in-house AI server and external APIs) comes later: its HTTP and TLS
//! dependencies need a separate security review before they are added, and
//! it will implement the same [`Model`] trait, so nothing else changes.
//!
//! This crate holds no reader of untrusted input beyond the recordings it
//! replays: building prompts from advisories, reading feeds and checking
//! the model's answer stay in the programs that do them. The executor
//! never links it.

use std::ffi::OsStr;
use std::io::Read;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use rustix::fs::{self as rfs, FileType, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};

pub mod json;

/// Largest recording file accepted, in bytes.
pub const MAX_RECORDING: usize = 4 * 1024 * 1024;

/// One request to a model.
///
/// `system` and the fixed parts of `user` are the instruction part; the
/// facts sit inside `user` between the planner's `USER_PREFIX` and
/// `USER_SUFFIX`. Built only by the planner's `build_request` (and, later,
/// by the auditor's own builder).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Request {
    /// Model name, from the configuration.
    pub model: String,
    /// The system message: instructions and the procedure/v1 contract.
    pub system: String,
    /// The user message: a fixed frame around the facts.
    pub user: String,
    /// Largest answer asked for, in tokens.
    pub max_output_tokens: u32,
}

/// A model's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// The answer text. Untrusted.
    pub text: String,
    /// Input tokens the backend counted.
    pub input_tokens: u64,
    /// Output tokens the backend counted.
    pub output_tokens: u64,
}

/// Why a model call failed. `code` is stable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModelError {
    /// Stable code, such as `no_recording`.
    pub code: &'static str,
}

impl std::fmt::Display for ModelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code)
    }
}

impl std::error::Error for ModelError {}

/// A model backend.
///
/// Implementations return the text as received and the token counts the
/// backend reported; they never interpret or change the text. Checking it
/// is the caller's job (the planner's `accept`).
pub trait Model {
    /// Send one request and wait for the answer.
    fn complete(&mut self, req: &Request) -> Result<Response, ModelError>;
}

/// The key of a request: SHA-256 of its canonical JSON, as 64 lowercase hex
/// digits (no `sha256:` prefix, so it can name a file).
pub fn request_key(req: &Request) -> Result<String, ModelError> {
    let bytes =
        pezate_plan_model::canonical_of(req).map_err(|_| ModelError { code: "serialize" })?;
    let h = pezate_plan_model::hash_bytes(&bytes);
    Ok(h.trim_start_matches("sha256:").to_string())
}

/// The stored form of one answer: `<dir>/<request_key>.json`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Recording {
    text: String,
    input_tokens: u64,
    output_tokens: u64,
}

/// Answers read from a directory of recordings, keyed by [`request_key`].
///
/// A request whose recording is missing fails with `no_recording`; there is
/// no fallback to any other answer. Used for tests and for replaying past
/// runs; no network is used.
///
/// A recording decides what the model said, so it is opened the way the
/// planner opens the collector's feeds, with [`pezate_safe_open`]:
///
/// - the directory with `openat2` and `RESOLVE_NO_SYMLINKS |
///   RESOLVE_NO_MAGICLINKS`, from `/` for an absolute path and from the
///   working directory otherwise, so no link is followed in any
///   component; empty and `.` components are dropped and `..` is refused
///   (`bad_recording_dir`), so `openat2` and the component walk (taken
///   only when `openat2` answers `ENOSYS`) open the same directory;
/// - the file below that descriptor with `RESOLVE_BENEATH` as well, and
///   `O_NOFOLLOW | O_NONBLOCK`, so a link is refused and a FIFO cannot
///   block the open;
/// - then, on the descriptor (`fstat`, so nothing can be swapped between
///   the check and the read), the file must be a regular file
///   (`recording_not_file`), belong to the expected owner
///   (`recording_wrong_owner`, see [`Recorded::owner`]), not be writable
///   by group or others (`recording_writable`), and be at most
///   [`MAX_RECORDING`] bytes (`recording_too_large`), checked again while
///   reading through the same descriptor.
///
/// The directory itself is checked the same way on its descriptor,
/// before the file is opened: it must belong to the expected owner
/// (`recording_dir_wrong_owner`) and not be writable by group or others
/// (`recording_dir_writable`), so nobody else can put an answer in it or
/// swap one.
///
/// A link in the directory's path is `recording_link_in_path`; a missing
/// directory, like a missing file, is `no_recording`; any other failure
/// to open or read is `read_failed`. A file that is not one strict JSON
/// recording is `bad_recording`.
#[derive(Debug, Clone)]
pub struct Recorded {
    dir: PathBuf,
    owner: u32,
}

impl Recorded {
    /// Read recordings from `dir`, owned by this process's effective uid
    /// unless [`Recorded::owner`] says otherwise.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Recorded {
            dir: dir.into(),
            owner: rustix::process::geteuid().as_raw(),
        }
    }

    /// The uid the directory and every recording must belong to: the
    /// planner passes its own uid, the auditor `0` (root).
    #[must_use]
    pub fn owner(mut self, uid: u32) -> Self {
        self.owner = uid;
        self
    }

    /// Open, check and read `<dir>/<key>.json`.
    fn read(&self, key: &str) -> Result<Vec<u8>, ModelError> {
        let dfd = open_dir(&self.dir)?;
        let st = rfs::fstat(&dfd).map_err(|_| err("read_failed"))?;
        owned_and_closed(
            st.st_uid,
            st.st_mode,
            self.owner,
            "recording_dir_wrong_owner",
            "recording_dir_writable",
        )?;
        let fd = pezate_safe_open::openat2(
            &dfd,
            format!("{key}.json"),
            OFlags::RDONLY | OFlags::NOCTTY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
            BELOW,
        )
        .map_err(|e| match e {
            Errno::NOENT => err("no_recording"),
            Errno::LOOP => err("recording_not_file"),
            _ => err("read_failed"),
        })?;
        let st = rfs::fstat(&fd).map_err(|_| err("read_failed"))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            return Err(err("recording_not_file"));
        }
        owned_and_closed(
            st.st_uid,
            st.st_mode,
            self.owner,
            "recording_wrong_owner",
            "recording_writable",
        )?;
        let max = MAX_RECORDING as u64;
        if u64::try_from(st.st_size).map_or(true, |n| n > max) {
            return Err(err("recording_too_large"));
        }
        let mut buf = Vec::new();
        std::fs::File::from(fd)
            .take(max + 1)
            .read_to_end(&mut buf)
            .map_err(|_| err("read_failed"))?;
        if buf.len() > MAX_RECORDING {
            return Err(err("recording_too_large"));
        }
        Ok(buf)
    }
}

const NO_LINKS: ResolveFlags = ResolveFlags::NO_SYMLINKS.union(ResolveFlags::NO_MAGICLINKS);
const BELOW: ResolveFlags = NO_LINKS.union(ResolveFlags::BENEATH);

fn err(code: &'static str) -> ModelError {
    ModelError { code }
}

/// The owner is `owner` (else `wrong_owner`) and neither group nor others
/// may write (else `writable`).
fn owned_and_closed(
    uid: u32,
    mode: u32,
    owner: u32,
    wrong_owner: &'static str,
    writable: &'static str,
) -> Result<(), ModelError> {
    if uid != owner {
        return Err(err(wrong_owner));
    }
    if mode & 0o022 != 0 {
        return Err(err(writable));
    }
    Ok(())
}

/// Open the recordings directory without following a link anywhere in
/// its path (see [`Recorded`]).
fn open_dir(dir: &Path) -> Result<OwnedFd, ModelError> {
    let bytes = dir.as_os_str().as_bytes();
    let (start, rest) = match bytes.strip_prefix(b"/") {
        Some(rest) => ("/", rest),
        None => (".", bytes),
    };
    let mut parts: Vec<&[u8]> = Vec::new();
    for c in rest.split(|&b| b == b'/') {
        match c {
            b"" | b"." => {}
            b".." => return Err(err("bad_recording_dir")),
            c => parts.push(c),
        }
    }
    let rel = if parts.is_empty() {
        b".".to_vec()
    } else {
        parts.join(&b'/')
    };
    let base = rfs::open(
        start,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| err("read_failed"))?;
    pezate_safe_open::openat2(
        &base,
        OsStr::from_bytes(&rel),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        NO_LINKS,
    )
    .map_err(|e| match e {
        Errno::NOENT => err("no_recording"),
        Errno::LOOP | Errno::XDEV => err("recording_link_in_path"),
        _ => err("read_failed"),
    })
}

impl Model for Recorded {
    fn complete(&mut self, req: &Request) -> Result<Response, ModelError> {
        let bad = err("bad_recording");
        let buf = self.read(&request_key(req)?)?;
        let text = std::str::from_utf8(&buf).map_err(|_| bad)?;
        json::check(text, 2).map_err(|_| bad)?;
        let r: Recording = serde_json::from_str(text).map_err(|_| bad)?;
        Ok(Response {
            text: r.text,
            input_tokens: r.input_tokens,
            output_tokens: r.output_tokens,
        })
    }
}

#[cfg(test)]
mod tests;

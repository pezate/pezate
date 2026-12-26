// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The log file: open, verify, append.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use serde_json::Value;

use crate::{
    check_data, is_digest, is_event, is_timestamp, verify, Body, Error, Line, MAX_FILE, MAX_LINE,
};

/// An open, verified log file that can be appended to.
///
/// Created by [`Log::open`]. After any failed write or sync the log is
/// poisoned: the file may end with a partial line, so every later append is
/// refused (`poisoned`) and the file must be inspected before reuse.
#[derive(Debug)]
pub struct Log {
    file: File,
    next_seq: u64,
    head: String,
    len: u64,
    poisoned: bool,
    owner: u32,
    /// Size limit; [`MAX_FILE`] except in tests.
    pub(crate) max_file: u64,
}

impl Log {
    /// Open the log at `path`, creating it if it does not exist.
    ///
    /// `genesis_prev` is the first line's `prev`: the random value created
    /// at install time, or [`crate::rotate_genesis`] of the previous file.
    /// It must be `sha256:` and 64 lowercase hex digits (`bad_genesis`).
    ///
    /// `owner` is the uid the file must belong to: 0 in production, the
    /// test's own uid in tests. A file with another owner is refused
    /// (`bad_owner`); a new file belongs to the creating process, and that
    /// is checked the same way.
    ///
    /// A new file is created with `create_new` and mode 0600, and the
    /// directory is synced so the new entry is durable. An existing file is
    /// read in full and verified with [`verify`] against `genesis_prev`;
    /// any failure (including a truncated last line) refuses the open with
    /// the same code and line, so a tampered or damaged log is never
    /// extended.
    ///
    /// Refused: a path whose last component is a symlink (`symlink`),
    /// anything but a regular file (`not_regular_file`), a file writable by
    /// group or others (`bad_mode`), and a file replaced between the check
    /// and the open (`file_changed`, by comparing device and inode), and a
    /// file over [`MAX_FILE`] bytes (`file_too_large`, checked before
    /// reading).
    pub fn open(path: &Path, genesis_prev: &str, owner: u32) -> Result<Log, Error> {
        if !is_digest(genesis_prev) {
            return Err(Error::new("bad_genesis"));
        }
        let before = match fs::symlink_metadata(path) {
            Ok(m) => Some(m),
            Err(e) if e.kind() == ErrorKind::NotFound => None,
            Err(_) => return Err(Error::new("stat_failed")),
        };
        let (mut file, created) = match &before {
            Some(m) => {
                if m.file_type().is_symlink() {
                    return Err(Error::new("symlink"));
                }
                if !m.file_type().is_file() {
                    return Err(Error::new("not_regular_file"));
                }
                let f = OpenOptions::new()
                    .read(true)
                    .append(true)
                    .open(path)
                    .map_err(|_| Error::new("open_failed"))?;
                (f, false)
            }
            // O_CREAT | O_EXCL never follows a symlink, even a dangling one.
            None => {
                let f = OpenOptions::new()
                    .read(true)
                    .append(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(path)
                    .map_err(|e| match e.kind() {
                        ErrorKind::AlreadyExists => Error::new("file_changed"),
                        _ => Error::new("open_failed"),
                    })?;
                (f, true)
            }
        };
        let opened = file.metadata().map_err(|_| Error::new("stat_failed"))?;
        // For an existing file, compare with what was checked before the
        // open; for a new one, check that the name still points at it.
        let named = match before {
            Some(m) => m,
            None => fs::symlink_metadata(path).map_err(|_| Error::new("file_changed"))?,
        };
        if named.dev() != opened.dev() || named.ino() != opened.ino() {
            return Err(Error::new("file_changed"));
        }
        if !opened.file_type().is_file() {
            return Err(Error::new("not_regular_file"));
        }
        if opened.uid() != owner {
            return Err(Error::new("bad_owner"));
        }
        if opened.mode() & 0o022 != 0 {
            return Err(Error::new("bad_mode"));
        }
        if opened.len() > MAX_FILE {
            return Err(Error::new("file_too_large"));
        }
        if created {
            sync_parent(path)?;
        }
        let mut bytes = Vec::new();
        (&mut file)
            .take(MAX_FILE + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::new("read_failed"))?;
        if bytes.len() as u64 > MAX_FILE {
            return Err(Error::new("file_too_large"));
        }
        let summary = verify(&bytes, Some(genesis_prev))?;
        let next_seq = match summary.last_seq {
            None => 0,
            Some(s) => s.checked_add(1).ok_or(Error::new("seq_overflow"))?,
        };
        let head = summary
            .last_hash
            .unwrap_or_else(|| genesis_prev.to_string());
        Ok(Log {
            file,
            next_seq,
            head,
            len: bytes.len() as u64,
            poisoned: false,
            owner,
            max_file: MAX_FILE,
        })
    }

    /// Append one line and make it durable. Returns the new line's hash.
    ///
    /// `ts` must be `YYYY-MM-DDTHH:MM:SSZ` (`bad_ts`); it is the caller's
    /// clock and is not required to increase. `event` must match
    /// `[a-z][a-z0-9_]{0,63}` (`bad_event`). `data` must be an object
    /// (`data_not_object`) of at most [`crate::MAX_DATA`] canonical bytes
    /// (`data_too_large`), nested at most [`crate::MAX_DATA_DEPTH`] levels
    /// (`data_too_deep`), with integer numbers only (`data_float`). It is
    /// stored as given.
    ///
    /// The line is written with one `write_all` on the `O_APPEND` file, then
    /// `sync_data`. If the file length is not what this log last wrote, some
    /// other writer touched it and the append is refused (`file_changed`);
    /// if its owner changed, `bad_owner`. Both poison the log.
    ///
    /// A line that would make the file larger than [`MAX_FILE`] is refused
    /// with `rotate_needed`, without writing; the log stays usable, and the
    /// caller rotates ([`Log::rotate`]) and appends to the new file.
    pub fn append(&mut self, ts: &str, event: &str, data: Value) -> Result<String, Error> {
        if self.poisoned {
            return Err(Error::new("poisoned"));
        }
        if !is_timestamp(ts) {
            return Err(Error::new("bad_ts"));
        }
        if !is_event(event) {
            return Err(Error::new("bad_event"));
        }
        check_data(&data).map_err(Error::new)?;
        let seq = self.next_seq;
        let next_seq = seq.checked_add(1).ok_or(Error::new("seq_overflow"))?;
        let hash = Body {
            seq,
            ts,
            prev: &self.head,
            event,
            data: &data,
        }
        .hash()?;
        let line = Line {
            seq,
            ts: ts.to_string(),
            prev: self.head.clone(),
            event: event.to_string(),
            data,
            hash,
        };
        let mut bytes =
            pezate_plan_model::canonical_of(&line).map_err(|_| Error::new("serialize"))?;
        if bytes.len() > MAX_LINE {
            return Err(Error::new("line_too_long"));
        }
        bytes.push(b'\n');

        let now = self
            .file
            .metadata()
            .map_err(|_| Error::new("stat_failed"))?;
        if now.len() != self.len {
            self.poisoned = true;
            return Err(Error::new("file_changed"));
        }
        if now.uid() != self.owner {
            self.poisoned = true;
            return Err(Error::new("bad_owner"));
        }
        if self.len.saturating_add(bytes.len() as u64) > self.max_file {
            return Err(Error::new("rotate_needed"));
        }
        if self.file.write_all(&bytes).is_err() {
            self.poisoned = true;
            return Err(Error::new("write_failed"));
        }
        if self.file.sync_data().is_err() {
            self.poisoned = true;
            return Err(Error::new("sync_failed"));
        }
        self.len += bytes.len() as u64;
        self.next_seq = next_seq;
        self.head.clone_from(&line.hash);
        Ok(line.hash)
    }

    /// Start the next file of the chain at `new_path` and return it.
    ///
    /// The new file's genesis value is this log's head (its last hash), so
    /// `verify(new, Some(old_last_hash))` proves the new file continues this
    /// one; `seq` starts again at 0. The old file is synced, closed and left
    /// in place: archiving or renaming it is the caller's job.
    ///
    /// `new_path` is opened with [`Log::open`] and the same owner, so all
    /// its checks apply. If it already exists (a rotation interrupted by a
    /// crash), it is verified against this head and continued; a file whose
    /// genesis is not this head is refused (`genesis_mismatch`).
    ///
    /// Refused: a poisoned log (`poisoned`), an empty log (`empty_log`: there
    /// is nothing to rotate), and `new_path` naming this same file
    /// (`same_file`).
    ///
    /// Order of operations for the caller:
    /// 1. Record in its state file that it is rotating to `new_path` with
    ///    genesis [`Log::head`].
    /// 2. Call `rotate`.
    /// 3. Record `new_path` as the current file and the head as its genesis.
    /// 4. Archive the old file (rename, compress, ship).
    ///
    /// On restart after a crash between 1 and 3, `Log::open(new_path, head,
    /// owner)` (or `rotate` again) picks up where it stopped.
    pub fn rotate(self, new_path: &Path) -> Result<Log, Error> {
        if self.poisoned {
            return Err(Error::new("poisoned"));
        }
        if self.len == 0 {
            return Err(Error::new("empty_log"));
        }
        self.file
            .sync_all()
            .map_err(|_| Error::new("sync_failed"))?;
        let old = self
            .file
            .metadata()
            .map_err(|_| Error::new("stat_failed"))?;
        if let Ok(m) = fs::symlink_metadata(new_path) {
            if m.dev() == old.dev() && m.ino() == old.ino() {
                return Err(Error::new("same_file"));
            }
        }
        let new = Log::open(new_path, &self.head, self.owner)?;
        let opened = new.file.metadata().map_err(|_| Error::new("stat_failed"))?;
        if opened.dev() == old.dev() && opened.ino() == old.ino() {
            return Err(Error::new("same_file"));
        }
        Ok(new)
    }

    /// The `prev` the next line will carry: the last line's hash, or the
    /// genesis value for an empty log.
    pub fn head(&self) -> &str {
        &self.head
    }

    /// The `seq` the next line will carry.
    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// Length of the file in bytes, as written by this log. Callers use it
    /// to decide when to rotate.
    pub fn len(&self) -> u64 {
        self.len
    }

    /// Whether the file is empty.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Sync the directory holding `path`, so a newly created entry survives a
/// crash.
fn sync_parent(path: &Path) -> Result<(), Error> {
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|_| Error::new("sync_failed"))
}

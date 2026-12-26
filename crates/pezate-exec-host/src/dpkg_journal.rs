// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! dpkg's updates journal laid on top of the status file, for the state a
//! package was left in after an apply (`after_state`) and for nothing
//! else.
//!
//! dpkg records a change of a package's state in a numbered file of the
//! `updates/` directory of its admin directory before it merges it into
//! the status file. When dpkg is stopped part way, the status file can
//! still say `unpacked` while the journal already says
//! `half-configured`, which is what dpkg-query then shows. The executor
//! runs no program to ask dpkg (no dpkg-query): it reads the journal
//! itself, here.
//!
//! Only the part-way states ([`pezate_exec::Packages::partway`]) come
//! from this view. The installed versions, the holds and the inventory
//! hash, which every check, the diff backup, the automatic decisions and
//! the rollback read, still come from the status file alone, with the
//! rule that refuses while a journal record is left
//! (`dpkg_updates_pending` of the daemon).
//!
//! The journal is read with the same guards as the status file: opened
//! from the admin directory with `openat` and `O_NOFOLLOW`, regular files
//! only, owned like the status file and not writable by group or others,
//! with caps on each file's size, the total size, the number of entries
//! and the length of a name. A file whose name is not ASCII digits only
//! (dpkg's temporary file, for example) is not read; it is counted
//! ([`Overlay::skipped`]). Each file is parsed by the status file's
//! parser, and the files apply in the numeric order of their names
//! ([`pezate_pkgdb::JournalView`]). When anything cannot be read or
//! parsed, or a cap is exceeded, nothing is laid on top and no state is
//! given at all ([`AFTER_STATE_UNREAD`]): never a word read from the
//! status file alone, which may be older than the journal.
//!
//! Read for this: dpkg(1) (FILES, `--admindir`), dpkg-query(1) (FILES,
//! `--admindir`), dpkg's `spec/triggers.txt` ("Processing"), and the
//! Debian Policy Manual. No dpkg source was read. That a journal file
//! has the status file's record format is not stated in those documents
//! and is to be confirmed; when a file does not parse as one, no state
//! is given.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

use pezate_exec::HostError;
use pezate_pkgdb::{Db, JournalView};

/// The fixed code when the journal was not laid on top (a file could not
/// be read or parsed, or a cap was exceeded): no `after_state` is given.
pub const AFTER_STATE_UNREAD: &str = "after_state_unread";

/// The journal directory, in dpkg's admin directory.
pub const UPDATES_DIR: &str = "updates";
/// Most entries of the journal directory (`.` and `..` aside), whatever
/// their names.
pub const MAX_JOURNAL_ENTRIES: usize = 1024;
/// Longest name of a journal file read, in ASCII digits.
pub const MAX_JOURNAL_NAME_LEN: usize = 10;
/// Largest journal file, in bytes (1 MiB).
pub const MAX_JOURNAL_FILE: usize = 1024 * 1024;
/// Largest total of the journal files, in bytes (16 MiB; no larger than
/// the status file's cap, [`pezate_pkgdb::MAX_INPUT`]).
pub const MAX_JOURNAL_TOTAL: usize = 16 * 1024 * 1024;

const _: () = assert!(MAX_JOURNAL_TOTAL <= pezate_pkgdb::MAX_INPUT);
const _: () = assert!(MAX_JOURNAL_FILE <= MAX_JOURNAL_TOTAL);

/// The part-way states of the status file with the journal on top.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Overlay {
    /// Names with a part-way record, with the least finished state.
    pub partway: BTreeMap<String, pezate_exec::PartwayState>,
    /// Journal files read and laid on top.
    pub read: usize,
    /// Entries of the journal directory not read because their name is
    /// not digits only (or is too long).
    pub skipped: usize,
}

fn unread() -> HostError {
    HostError {
        code: AFTER_STATE_UNREAD,
    }
}

/// The part-way states of `status` (the parsed status file at
/// `status_path`) with the journal files of the `updates/` directory next
/// to it laid on top. The files must be owned by `owner` and not writable
/// by group or others, as the status file. A missing `updates/` holds no
/// record. Any other problem is [`AFTER_STATE_UNREAD`].
pub fn overlay(status: &Db, status_path: &Path, owner: u32) -> Result<Overlay, HostError> {
    let journal = read_journal(status_path, owner)?;
    let mut view = JournalView::new(status);
    for bytes in &journal.files {
        let db = pezate_pkgdb::parse_dpkg_status(bytes).map_err(|_| unread())?;
        view.lay(&db);
    }
    let mut partway = BTreeMap::new();
    for (name, state) in view.partway_by_name() {
        let word = pezate_exec::PartwayState::ALL
            .into_iter()
            .find(|s| s.as_str() == state.as_str())
            .ok_or_else(unread)?;
        partway.insert(name, word);
    }
    Ok(Overlay {
        partway,
        read: journal.files.len(),
        skipped: journal.skipped,
    })
}

/// The journal files' bytes, in numeric order of their names, and the
/// number of entries not read.
#[derive(Debug, Default)]
struct Journal {
    files: Vec<Vec<u8>>,
    skipped: usize,
}

/// A name of ASCII digits only, 1 to [`MAX_JOURNAL_NAME_LEN`] of them,
/// as its number.
fn journal_number(name: &[u8]) -> Option<u64> {
    if name.is_empty() || name.len() > MAX_JOURNAL_NAME_LEN {
        return None;
    }
    if !name.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(name).ok()?.parse().ok()
}

/// Owned by `owner`, not writable by group or others.
fn owned(st: &rustix::fs::Stat, owner: u32) -> bool {
    st.st_uid == owner && st.st_mode & 0o022 == 0
}

fn read_journal(status_path: &Path, owner: u32) -> Result<Journal, HostError> {
    use rustix::fs::{FileType, Mode, OFlags};
    use rustix::io::Errno;
    let admin = match status_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let admin = rustix::fs::open(admin, dir_flags, Mode::empty()).map_err(|_| unread())?;
    let updates = match rustix::fs::openat(&admin, UPDATES_DIR, dir_flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(Journal::default()),
        Err(_) => return Err(unread()),
    };
    let st = rustix::fs::fstat(&updates).map_err(|_| unread())?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory || !owned(&st, owner) {
        return Err(unread());
    }
    let mut numbered: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut entries = 0usize;
    let mut skipped = 0usize;
    let mut dir = rustix::fs::Dir::read_from(&updates).map_err(|_| unread())?;
    while let Some(e) = dir.read() {
        let e = e.map_err(|_| unread())?;
        let name = e.file_name().to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        entries += 1;
        if entries > MAX_JOURNAL_ENTRIES {
            return Err(unread());
        }
        match journal_number(name) {
            Some(n) => numbered.push((n, name.to_vec())),
            None => skipped += 1,
        }
    }
    numbered.sort();
    // Two names of one number ("1" and "01") have no order.
    if numbered.windows(2).any(|w| w[0].0 == w[1].0) {
        return Err(unread());
    }
    let mut files = Vec::with_capacity(numbered.len());
    let mut total = 0usize;
    for (_, name) in &numbered {
        let fd = rustix::fs::openat(
            &updates,
            name.as_slice(),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY,
            Mode::empty(),
        )
        .map_err(|_| unread())?;
        let st = rustix::fs::fstat(&fd).map_err(|_| unread())?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile || !owned(&st, owner) {
            return Err(unread());
        }
        let mut buf = Vec::new();
        std::fs::File::from(fd)
            .take(MAX_JOURNAL_FILE as u64 + 1)
            .read_to_end(&mut buf)
            .map_err(|_| unread())?;
        if buf.len() > MAX_JOURNAL_FILE {
            return Err(unread());
        }
        total = total.saturating_add(buf.len());
        if total > MAX_JOURNAL_TOTAL {
            return Err(unread());
        }
        files.push(buf);
    }
    Ok(Journal { files, skipped })
}

/// The executor's journal line when the journal was not laid on top
/// (`code` is [`AFTER_STATE_UNREAD`]), or when entries were skipped:
/// fixed words and numbers only, never a file name or any byte read.
pub fn journal_line(result: &Result<Overlay, HostError>) -> Option<String> {
    match result {
        Err(e) => Some(format!("<4>pezated-exec dpkg_updates code={}", e.code)),
        Ok(o) if o.skipped > 0 => Some(format!(
            "<5>pezated-exec dpkg_updates read={} skipped={}",
            o.read, o.skipped
        )),
        Ok(_) => None,
    }
}

#[cfg(test)]
#[path = "dpkg_journal_tests.rs"]
mod tests;

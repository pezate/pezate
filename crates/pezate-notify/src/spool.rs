// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Reading the executor's spool directory, `/run/pezate-exec/notify`.
//!
//! The notifier only reads: it never writes, renames or deletes there
//! (the executor prunes old files itself).
//!
//! The directory is opened with `O_NOFOLLOW | O_DIRECTORY` and checked on
//! the open descriptor: owned by the executor's uid (`spool_wrong_owner`)
//! and not writable by group or others (`spool_writable_by_others`; the
//! setgid 2750 of tmpfiles.d passes). A link is `spool_link`, anything
//! but a directory `spool_not_dir`, and a missing one [`Error::Missing`].
//!
//! Only names `<id>.json` count ([`spool_id`]); every other name (the
//! executor's `.<id>.json.tmp`, anything else) is ignored, and so are ids
//! from [`LOCAL_ID_BASE`] (the notifier's own; the executor never makes
//! one). Each file is opened relative to the directory with
//! `O_NOFOLLOW | O_NONBLOCK` and refused, with a code, when it is a link
//! (`link`), not a regular file (`not_regular_file`), not owned by the
//! executor (`wrong_owner`), has any mode bit beyond 0640 (`bad_mode`), is
//! larger than [`MAX_NOTIFY_BYTES`] (`too_large`), is gone
//! (`vanished`, pruned in between), cannot be read (`unreadable`), is not
//! a valid payload (the code of [`Notification::parse`], which checks the
//! type a second time), has an id other than its name's (`id_mismatch`),
//! or is of a kind the executor does not make (`not_plan_kind`: it makes
//! the kinds about a plan and `paused` only,
//! `pezate_plan_model::notify::Kind::from_executor`).

use std::io::Read;
use std::path::Path;

use pezate_plan_model::notify::{spool_id, Notification, LOCAL_ID_BASE, MAX_NOTIFY_BYTES};
use rustix::fd::OwnedFd;
use rustix::fs::{FileType, Mode, OFlags};
use rustix::io::Errno;

/// Most directory entries looked at; a larger directory is refused
/// (`spool_too_large`). The executor keeps at most 256 files.
pub const MAX_ENTRIES: usize = 65_536;

/// Why the directory could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// It does not exist.
    Missing,
    /// It was refused, with this code.
    Refused(&'static str),
}

/// An open, checked spool directory and the ids found in it, in order.
#[derive(Debug)]
pub struct Spool {
    dir: OwnedFd,
    owner: u32,
    /// The ids of the `<id>.json` names, ascending.
    pub ids: Vec<u64>,
}

fn file_type(mode: u32) -> FileType {
    FileType::from_raw_mode(mode)
}

/// Open the spool directory `path`, which must belong to uid `owner`, and
/// list its ids.
pub fn open(path: &Path, owner: u32) -> Result<Spool, Error> {
    let dir = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| match e {
        Errno::NOENT => Error::Missing,
        Errno::LOOP => Error::Refused("spool_link"),
        // `O_NOFOLLOW | O_DIRECTORY` on a link gives ENOTDIR on Linux.
        Errno::NOTDIR
            if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) =>
        {
            Error::Refused("spool_link")
        }
        Errno::NOTDIR => Error::Refused("spool_not_dir"),
        _ => Error::Refused("spool_unreadable"),
    })?;
    let st = rustix::fs::fstat(&dir).map_err(|_| Error::Refused("spool_unreadable"))?;
    if file_type(st.st_mode) != FileType::Directory {
        return Err(Error::Refused("spool_not_dir"));
    }
    if st.st_uid != owner {
        return Err(Error::Refused("spool_wrong_owner"));
    }
    if st.st_mode & 0o022 != 0 {
        return Err(Error::Refused("spool_writable_by_others"));
    }
    let entries =
        rustix::fs::Dir::read_from(&dir).map_err(|_| Error::Refused("spool_unreadable"))?;
    let mut ids = Vec::new();
    for (n, e) in entries.enumerate() {
        if n >= MAX_ENTRIES {
            return Err(Error::Refused("spool_too_large"));
        }
        let e = e.map_err(|_| Error::Refused("spool_unreadable"))?;
        if let Some(id) = e.file_name().to_str().ok().and_then(spool_id) {
            if id < LOCAL_ID_BASE {
                ids.push(id);
            }
        }
    }
    ids.sort_unstable();
    Ok(Spool { dir, owner, ids })
}

impl Spool {
    /// The same spool with another required file owner, to test the
    /// owner check without a second user.
    #[cfg(test)]
    pub(crate) fn with_owner(mut self, owner: u32) -> Spool {
        self.owner = owner;
        self
    }

    /// Read and check the file of `id` (see the module documentation).
    pub fn read(&self, id: u64) -> Result<Notification, &'static str> {
        let name = pezate_plan_model::notify::spool_name(id);
        let fd = rustix::fs::openat(
            &self.dir,
            name.as_str(),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| match e {
            Errno::LOOP => "link",
            Errno::NOENT => "vanished",
            _ => "unreadable",
        })?;
        let st = rustix::fs::fstat(&fd).map_err(|_| "unreadable")?;
        if file_type(st.st_mode) != FileType::RegularFile {
            return Err("not_regular_file");
        }
        if st.st_uid != self.owner {
            return Err("wrong_owner");
        }
        if st.st_mode & 0o7777 & !0o640 != 0 {
            return Err("bad_mode");
        }
        let max = MAX_NOTIFY_BYTES as u64;
        if !u64::try_from(st.st_size).is_ok_and(|s| s <= max) {
            return Err("too_large");
        }
        let mut buf = Vec::new();
        std::fs::File::from(fd)
            .take(max + 1)
            .read_to_end(&mut buf)
            .map_err(|_| "unreadable")?;
        if buf.len() as u64 > max {
            return Err("too_large");
        }
        let n = Notification::parse(&buf).map_err(|e| e.code)?;
        if n.id != id {
            return Err("id_mismatch");
        }
        // Only the kinds the executor makes: those about a plan, and
        // `paused`. The code word stays as it was.
        if !n.kind.from_executor() {
            return Err("not_plan_kind");
        }
        Ok(n)
    }
}

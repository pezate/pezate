// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Reading the byte ranges of an ELF candidate that [`crate::elf`]
//! parses, from the file the walk found.
//!
//! The file is opened again below the root by its path, with
//! `O_NOFOLLOW | O_NONBLOCK` and no link followed on the way (as the walk
//! opens it), and must be the same regular file the walk looked at: the
//! same device, inode, size and modification time. Only the ranges
//! [`elf::ranges_needed_in`] asks for are read, at most
//! [`elf::MAX_READ`] bytes per round and [`MAX_ROUNDS`] rounds, and every
//! byte read counts against a budget for the whole run.
//!
//! The bytes are looked at only in a child process ([`crate::elfchild`]):
//! the child says which ranges to read next and parses them; this side
//! reads, charges the budget and checks what the child says.

use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileExt;
use std::path::Path;

use rustix::fs::{self as rfs, FileType, StatExt};

use crate::elf::{self, ElfFacts};
use crate::elfchild::{self, ElfChild, Reply};
use crate::{open_below, Fact, FILE_FLAGS};

/// Rounds of [`elf::ranges_needed_in`]: the list stops growing after two
/// or three.
pub const MAX_ROUNDS: usize = 4;

/// The default budget of bytes read from ELF candidates in one run.
pub const DEFAULT_BUDGET: u64 = 8 * 1024 * 1024 * 1024;

/// The stable codes of [`ElfRead::Unread`].
pub mod codes {
    /// The file could not be opened again.
    pub const ELF_UNOPENED: &str = "elf_unopened";
    /// The file opened is not the one the walk looked at (another file,
    /// another size or time, or not a regular file).
    pub const ELF_CHANGED: &str = "elf_changed";
    /// Reading a range failed (the file may have shrunk).
    pub const ELF_READ_FAILED: &str = "elf_read_failed";
    /// The run's byte budget is spent; the file was not read.
    pub const ELF_BUDGET: &str = "elf_budget";
    /// The parser child could not be started, or it died or closed its
    /// output before it answered.
    pub const ELF_CHILD_FAILED: &str = "elf_child_failed";
    /// The parser child did not answer in time; it was killed.
    pub const ELF_CHILD_TIMEOUT: &str = "elf_child_timeout";
    /// The parser child answered with something other than one valid
    /// reply line.
    pub const ELF_CHILD_BAD_OUTPUT: &str = "elf_child_bad_output";

    /// Every code above.
    pub const ALL: &[&str] = &[
        ELF_UNOPENED,
        ELF_CHANGED,
        ELF_READ_FAILED,
        ELF_BUDGET,
        ELF_CHILD_FAILED,
        ELF_CHILD_TIMEOUT,
        ELF_CHILD_BAD_OUTPUT,
    ];
}

/// What became of one ELF candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElfRead {
    /// Parsed (possibly partially: see [`ElfFacts::truncated`]).
    Parsed(ElfFacts),
    /// The parser refused the file, with a code of
    /// [`elf::codes::REFUSALS`].
    Refused(&'static str),
    /// Not read, with a code of [`codes`].
    Unread(&'static str),
}

impl ElfRead {
    /// `parsed`, or the refusal or the reason it was not read.
    pub fn code(&self) -> &'static str {
        match self {
            ElfRead::Parsed(_) => "parsed",
            ElfRead::Refused(c) | ElfRead::Unread(c) => c,
        }
    }
}

/// Read and parse the ELF candidate `fact` below the root directory
/// `root` (an `O_PATH` descriptor is enough), with the parser in `child`.
/// `budget` is what the run may still read; the bytes read are taken from
/// it.
pub fn read_elf<Fd: AsFd>(
    root: Fd,
    fact: &Fact,
    budget: &mut u64,
    child: &mut ElfChild,
) -> ElfRead {
    let rel = fact.path.strip_prefix(b"/").unwrap_or(&fact.path);
    if rel.is_empty() {
        return ElfRead::Unread(codes::ELF_UNOPENED);
    }
    let fd: OwnedFd = match open_below(
        root.as_fd(),
        Path::new(std::ffi::OsStr::from_bytes(rel)),
        FILE_FLAGS,
    ) {
        Ok(fd) => fd,
        Err(_) => return ElfRead::Unread(codes::ELF_UNOPENED),
    };
    let Ok(st) = rfs::fstat(&fd) else {
        return ElfRead::Unread(codes::ELF_UNOPENED);
    };
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
        || (st.st_dev, st.st_ino) != (fact.dev, fact.ino)
        || u64::try_from(st.st_size).ok() != Some(fact.size)
        || st.mtime() != fact.mtime
    {
        return ElfRead::Unread(codes::ELF_CHANGED);
    }
    read_open(&std::fs::File::from(fd), fact.size, budget, child)
}

/// Read and parse `file`, an open regular file of `size` bytes, with the
/// parser in `child`. `budget` is as for [`read_elf`].
///
/// The first round reads the head ([`elf::ranges_needed`] of no bytes);
/// then the child either parses what it was sent or asks for more, at
/// most [`MAX_ROUNDS`] reads in all, the last one parsed as it is.
///
/// A file whose child died ([`codes::ELF_CHILD_FAILED`]) is tried once
/// more in a new child, with the bytes charged once: a child's
/// `RLIMIT_CPU` covers its whole life, so the files it served before may
/// have spent most of it. A second failure stands.
pub fn read_open(
    file: &std::fs::File,
    size: u64,
    budget: &mut u64,
    child: &mut ElfChild,
) -> ElfRead {
    let before = *budget;
    let first = read_once(file, size, budget, child);
    if first != ElfRead::Unread(codes::ELF_CHILD_FAILED) {
        return first;
    }
    child.stop();
    *budget = before;
    read_once(file, size, budget, child)
}

fn read_once(file: &std::fs::File, size: u64, budget: &mut u64, child: &mut ElfChild) -> ElfRead {
    child.begin_file();
    let mut want = elf::ranges_needed(&[], size);
    for round in 1..=MAX_ROUNDS {
        let total: u64 = want.iter().map(|(_, l)| *l).fold(0, u64::saturating_add);
        if total > *budget {
            return ElfRead::Unread(codes::ELF_BUDGET);
        }
        *budget -= total;
        let mut pieces = Vec::with_capacity(want.len());
        for (off, len) in &want {
            let Ok(n) = usize::try_from(*len) else {
                return ElfRead::Unread(codes::ELF_READ_FAILED);
            };
            let mut buf = vec![0u8; n];
            if file.read_exact_at(&mut buf, *off).is_err() {
                return ElfRead::Unread(codes::ELF_READ_FAILED);
            }
            pieces.push((*off, buf));
        }
        let last = round == MAX_ROUNDS;
        match child.exchange(elfchild::encode_request(size, last, &pieces)) {
            Err(code) => return ElfRead::Unread(code),
            Ok(Reply::Parsed(f)) => return ElfRead::Parsed(f),
            Ok(Reply::Refused(code)) => return ElfRead::Refused(code),
            Ok(Reply::Want(w)) if !last && w != want && elfchild::want_ok(&w, size) => want = w,
            Ok(Reply::Want(_)) => break,
        }
    }
    // More ranges after the last round, the same ranges again, or ranges
    // outside the caps: the child is not doing what it should.
    child.stop();
    ElfRead::Unread(codes::ELF_CHILD_BAD_OUTPUT)
}

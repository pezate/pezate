// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The discovery scanner: programs on the machine that no package
//! registry knows about.
//!
//! This crate holds the two pure parts of the scanner:
//!
//! - [`Registry::read`] reads dpkg's file registry (`info/*.list` and
//!   `diversions`) into a set of paths;
//! - [`scan`] walks the configured places ([`PlacePattern`]) below a root
//!   directory and records one [`Fact`] per executable regular file (and
//!   per symbolic link), with counts in [`Counts`].
//!
//! Both work below a root given as a path (`/` in production, a
//! temporary directory in tests), are read only, use no network, and
//! never panic on what they find: every problem is a stable code with a
//! count, and a cap that is reached stops only the part it applies to and
//! sets a "truncated" flag.
//!
//! # Opening without following links
//!
//! Every file and directory is opened through [`pezate_safe_open`] with
//! `RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_BENEATH` and
//! `O_NOFOLLOW`, one directory descriptor at a time. A symbolic link is
//! recorded as a link and never opened. FIFOs, sockets and devices are
//! counted and never opened. Regular files are opened with `O_NONBLOCK`,
//! and only their first four bytes are read.
//!
//! The one exception is the merged-`/usr` layout: `/bin`, `/sbin`, `/lib`
//! and the like are folded into `/usr/...` when the root holds exactly the
//! link `usr/<name>` there, with the same test the md5sums check uses
//! ([`pezate_pkgverify::is_merged_usr_link`]). The link is read, not
//! followed.
//!
//! # The run and its files
//!
//! [`run::run`] is one run of the `pezated-scan` binary: the
//! configuration, the registry, the walk, the ELF candidates read with
//! [`elfread::read_elf`] and parsed with [`elf::parse_pieces`], and the
//! three result files of [`output`], written with [`write::write_atomic`].
//! Between the walk and the files, [`ledger`] takes the programs a
//! trusted pip `RECORD` lists out of the unmanaged count, and
//! [`previous`] compares the facts with the run before (new, changed).
//!
//! # What is not here
//!
//! No hashing yet ([`Fact::sha256`] is always `None`) and no package
//! integrity check (`packages_changed` in the summary is empty). The
//! comparison with the previous run and the pip ledger are in the facts
//! file only: the summary and the status file keep their fields.

use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;

use rustix::fs::{Mode, OFlags, ResolveFlags};
use rustix::io::Errno;

pub mod deps;
pub mod elf;
pub mod elfchild;
pub mod elfread;
pub mod inflate;
pub mod ledger;
mod lines;
pub mod osvindex;
pub mod output;
mod place;
pub mod previous;
mod registry;
pub mod run;
pub mod semver;
mod walk;
pub mod write;

pub use ledger::{Ledger, PipLedger, PipLimits};
pub use place::{places_from_config, PlacePattern, EXTRA_PLACES};
pub use registry::{Registry, RegistryLimits};
pub use walk::{
    scan, Counts, Fact, Kind, Limits, PlaceReport, PlaceState, ScanReport, CONTAINER_DIRS,
};

/// The stable codes [`Registry::read`] counts in [`Registry::problems`].
pub mod codes {
    /// The admin directory or its `info` directory cannot be opened.
    pub const DPKG_INFO_UNREADABLE: &str = "dpkg_info_unreadable";
    /// The `info` directory is not owned by the expected owner, or is
    /// writable by group or others.
    pub const DPKG_INFO_UNTRUSTED: &str = "dpkg_info_untrusted";
    /// More `.list` files than [`crate::RegistryLimits::max_lists`]; the
    /// rest (in name order) are not read.
    pub const DPKG_TOO_MANY_LISTS: &str = "dpkg_too_many_lists";
    /// A `.list` file name that is not `<package>[:<arch>].list`.
    pub const DPKG_LIST_BAD_NAME: &str = "dpkg_list_bad_name";
    /// A `.list` or `diversions` file that is a link, not a regular file,
    /// owned by someone else or writable by group or others.
    pub const DPKG_LIST_UNTRUSTED: &str = "dpkg_list_untrusted";
    /// A `.list` or `diversions` file that cannot be opened or read.
    pub const DPKG_LIST_UNREADABLE: &str = "dpkg_list_unreadable";
    /// A `.list` or `diversions` file larger than its cap.
    pub const DPKG_LIST_TOO_LARGE: &str = "dpkg_list_too_large";
    /// An empty line, an empty or `.` component, or a trailing `/`.
    pub const DPKG_LINE_MALFORMED: &str = "dpkg_line_malformed";
    /// A line that does not start with `/`.
    pub const DPKG_PATH_RELATIVE: &str = "dpkg_path_relative";
    /// A line with a NUL byte.
    pub const DPKG_PATH_NUL: &str = "dpkg_path_nul";
    /// A line with a `..` component.
    pub const DPKG_PATH_DOTDOT: &str = "dpkg_path_dotdot";
    /// A line longer than [`crate::RegistryLimits::max_line`].
    pub const DPKG_LINE_TOO_LONG: &str = "dpkg_line_too_long";
    /// A path left out because the registry already holds
    /// [`crate::RegistryLimits::max_entries`] paths.
    pub const DPKG_TOO_MANY_ENTRIES: &str = "dpkg_too_many_entries";
    /// A `diversions` record that is cut short or whose package field is
    /// neither a package name nor `:`.
    pub const DPKG_DIVERSIONS_MALFORMED: &str = "dpkg_diversions_malformed";

    /// Every code above.
    pub const ALL: &[&str] = &[
        DPKG_INFO_UNREADABLE,
        DPKG_INFO_UNTRUSTED,
        DPKG_TOO_MANY_LISTS,
        DPKG_LIST_BAD_NAME,
        DPKG_LIST_UNTRUSTED,
        DPKG_LIST_UNREADABLE,
        DPKG_LIST_TOO_LARGE,
        DPKG_LINE_MALFORMED,
        DPKG_PATH_RELATIVE,
        DPKG_PATH_NUL,
        DPKG_PATH_DOTDOT,
        DPKG_LINE_TOO_LONG,
        DPKG_TOO_MANY_ENTRIES,
        DPKG_DIVERSIONS_MALFORMED,
    ];
}

/// The resolve flags of every open below a directory descriptor.
const BELOW: ResolveFlags = ResolveFlags::NO_SYMLINKS
    .union(ResolveFlags::NO_MAGICLINKS)
    .union(ResolveFlags::BENEATH);

/// Open `path` (relative) below `dir` without following any link, with
/// `flags | O_NOFOLLOW | O_CLOEXEC`. `openat2` first; the component walk
/// on `ENOSYS` (inside [`pezate_safe_open`]) and on `EPERM` (a sandbox
/// that refuses `openat2` that way), as the md5sums check does.
fn open_below<Fd: AsFd>(dir: Fd, path: &Path, flags: OFlags) -> Result<OwnedFd, Errno> {
    let dir = dir.as_fd();
    let flags = flags | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    match pezate_safe_open::openat2(dir, path, flags, Mode::empty(), BELOW) {
        Err(Errno::PERM) => pezate_safe_open::walk(dir, path, flags, Mode::empty(), BELOW),
        r => r,
    }
}

/// Flags for a directory that is read.
const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NONBLOCK);

/// Flags for a regular file that is read.
const FILE_FLAGS: OFlags = OFlags::RDONLY.union(OFlags::NONBLOCK).union(OFlags::NOCTTY);

/// The merged-`/usr` links found on a root: which of
/// [`pezate_pkgverify::MERGED_USR`] are links to `usr/<same name>`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MergedUsr {
    names: Vec<&'static str>,
}

impl MergedUsr {
    /// Look at the root directory `root` (the links are read, not
    /// followed).
    pub fn detect<Fd: AsFd>(root: Fd) -> MergedUsr {
        let root = root.as_fd();
        MergedUsr {
            names: pezate_pkgverify::MERGED_USR
                .iter()
                .copied()
                .filter(|n| pezate_pkgverify::is_merged_usr_link(root, n))
                .collect(),
        }
    }

    /// Whether `name` is folded into `/usr`.
    pub fn is_merged(&self, name: &[u8]) -> bool {
        self.names.iter().any(|n| n.as_bytes() == name)
    }

    /// The absolute `path` with a leading merged name (`/bin/x`, `/bin`)
    /// moved under `/usr` (`/usr/bin/x`, `/usr/bin`). Other paths are
    /// returned unchanged.
    pub fn normalize(&self, path: &[u8]) -> Vec<u8> {
        let Some(rest) = path.strip_prefix(b"/") else {
            return path.to_vec();
        };
        let first = rest.split(|b| *b == b'/').next().unwrap_or_default();
        if self.is_merged(first) {
            let mut out = Vec::with_capacity(path.len() + 4);
            out.extend_from_slice(b"/usr");
            out.extend_from_slice(path);
            out
        } else {
            path.to_vec()
        }
    }
}

/// Whether a file or directory with this owner and mode can be written by
/// someone other than `trusted_uid` (root, 0, in production): owned by
/// another user, or with the group or other write bit. The sticky bit
/// does not lift this: in a sticky directory others cannot replace a name
/// they do not own, but they can add new names next to it, and a file the
/// scanner did not create may have been put there by anyone.
fn writable_by_others(uid: u32, mode: u32, trusted_uid: u32) -> bool {
    uid != trusted_uid || mode & 0o022 != 0
}

/// `parent/name` as bytes, for absolute `parent`.
fn join(parent: &[u8], name: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(parent.len() + 1 + name.len());
    out.extend_from_slice(parent);
    if !parent.ends_with(b"/") {
        out.push(b'/');
    }
    out.extend_from_slice(name);
    out
}

#[cfg(test)]
mod tests_deps;
#[cfg(test)]
mod tests_elf;
#[cfg(test)]
mod tests_fuzz;
#[cfg(test)]
mod tests_ledger;
#[cfg(test)]
mod tests_registry;
#[cfg(test)]
mod tests_walk;

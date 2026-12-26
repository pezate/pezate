// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The configuration files of the affected packages: names, owners and a
//! coarse class of who can write them. Never their content.
//!
//! For each package in [`crate::Facts::advisories`], the list of its
//! configuration files is read from dpkg's administrative directory
//! (`<dpkg_info>/<name>:<arch>.conffiles`, else `<name>.conffiles`). The
//! format of that list is taken from deb-conffiles(5): one absolute path
//! per line, with an optional leading flag separated by whitespace (the
//! only flag is `remove-on-upgrade`), trailing whitespace trimmed. The
//! Debian Policy Manual (section 10.7, configuration files, and the
//! appendix on the `conffiles` control file) says what such a file is.
//! That the installed copy under the administrative directory keeps the
//! control file's format is an assumption from dpkg-query(1) and dpkg(1),
//! which name the `info` directory but do not describe its files.
//!
//! The package name joined into that file name is never the advisory
//! side's string: it is the name found in the parsed package database,
//! and only when it and its architectures have the form of Debian names
//! ([`deb_name_ok`], [`deb_arch_ok`]); other packages are skipped and
//! counted (`names_skipped`).
//!
//! The list must be a regular file owned by `info_owner` (root) and not
//! writable by group or others, opened without following a link.
//!
//! Each path is then looked at with `fstat` on an `O_PATH` descriptor of
//! every directory on the way and `fstatat(AT_SYMLINK_NOFOLLOW)` on the
//! last name: no link is followed, and no file is opened for reading, so
//! no byte of a configuration file is ever read (an `O_PATH` descriptor
//! cannot read). Whether a file was edited since the package installed it
//! would need its content (dpkg compares checksums), so it is not
//! measured.
//!
//! # What reaches the model
//!
//! The paths come from the host. A package (or whoever wrote the list)
//! chooses them, so they are treated as text that may try to instruct the
//! model. A path is kept only when it is under `/etc/`, at most
//! [`MAX_CONFIG_PATH`] bytes, and made of ASCII letters, digits and
//! `.` `_` `-` `+` `/` only, with no empty, `.` or `..` component and no
//! component that starts with `.` or `-`. Others are dropped and counted
//! (`dropped`); none of their bytes are kept. Lines that are not UTF-8
//! count the same way. Everything else sent is a count, a mode, a flag or
//! a fixed word: owner and group numbers are not sent, only whether both
//! are root's (`root_owned`).
//!
//! The entries are held to [`MAX_CONFIG_FILES_PER_PACKAGE`] per package
//! and [`MAX_CONFIG_FILES`] in all, in package order then path order;
//! the rest are counted (`omitted`). They never make the facts document
//! too large: entries are left out from the end (and counted) until it
//! fits within [`crate::MAX_FACTS_BYTES`].

use std::io::Read;
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;

use rustix::fs::{self as rfs, AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;
use serde::Serialize;

use crate::Facts;

/// Most configuration files listed for one package.
pub const MAX_CONFIG_FILES_PER_PACKAGE: usize = 8;
/// Most configuration files listed in all.
pub const MAX_CONFIG_FILES: usize = 64;
/// Longest path kept, in bytes.
pub const MAX_CONFIG_PATH: usize = 128;
/// Largest `conffiles` list read, in bytes. Over it the list is refused.
pub const MAX_CONFFILES_LIST: u64 = 64 * 1024;
/// Most lines of one list looked at.
const MAX_LIST_LINES: usize = 1024;

/// Where to look.
#[derive(Debug, Clone, Copy)]
pub struct ConfigScan<'a> {
    /// dpkg's `info` directory: `/var/lib/dpkg/info`.
    pub dpkg_info: &'a Path,
    /// What the paths in the lists are relative to: `/`.
    pub root: &'a Path,
    /// The uid that must own the lists: 0.
    pub info_owner: u32,
    /// The uid counted as root when telling who can write: 0. Tests set
    /// their own uid.
    pub root_uid: u32,
    /// The gid counted as root's group for [`ConfigFileFact::root_owned`]:
    /// 0. Tests set their own gid.
    pub root_gid: u32,
}

/// The configuration files part of the facts (`config_files`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConfigFiles {
    /// Affected packages that declare configuration files, in the order
    /// of [`Facts::advisories`]. Packages with none are left out.
    pub packages: Vec<PackageConfigFiles>,
    /// Paths refused by the character rule, the `/etc/` rule, the length
    /// limit, or an unknown flag. Left out when 0.
    #[serde(skip_serializing_if = "is_zero")]
    pub dropped: usize,
    /// Paths left out by the limits. Left out when 0.
    #[serde(skip_serializing_if = "is_zero")]
    pub omitted: usize,
    /// Packages whose list could not be read or was refused (owner, mode,
    /// link, size). Left out when 0.
    #[serde(skip_serializing_if = "is_zero")]
    pub lists_refused: usize,
    /// Affected packages not looked up: the name is not in the package
    /// database, or it or an architecture of it does not have the form
    /// of a Debian package or architecture name ([`deb_name_ok`]). Left
    /// out when 0.
    #[serde(skip_serializing_if = "is_zero")]
    pub names_skipped: usize,
}

/// One package's configuration files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PackageConfigFiles {
    /// The package, as in [`crate::AdvisoryFact::package`].
    pub package: String,
    /// Its files, sorted by path.
    pub files: Vec<ConfigFileFact>,
}

/// One configuration file: where it is, who owns it, who can write it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConfigFileFact {
    /// The absolute path, checked by the rule of the module.
    pub path: String,
    /// `file`, `link`, `dir`, `other`, `missing` or `unknown` (a link on
    /// the way, or not allowed to look).
    pub kind: &'static str,
    /// Whether the owner is root and the group is root's group (uid 0
    /// and gid 0), when looked at. The numbers themselves are never sent:
    /// they would tell the host's account layout. The group is part of it
    /// because a file such as `root:ssl-cert 0640` is open to the members
    /// of another group; whether that group can write is in `mode` and
    /// `writers`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_owned: Option<bool>,
    /// Permission bits in octal (`0644`), when looked at.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /// Who can change it: `root_only` (the file, or for a missing file
    /// its directory, and every directory above it belong to root and are
    /// not writable by group or others), `not_root_only`, or `unknown` (a
    /// link, whose target is not looked at, or it could not be looked at).
    pub writers: &'static str,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// The form of a binary package name, from Debian Policy 5.6.1
/// (Source) and 5.6.7 (Package): at least two characters, lowercase
/// ASCII letters, digits, `+`, `-` and `.`, starting with a letter or a
/// digit. So no `/`, and never `.` or `..`.
pub(crate) fn deb_name_ok(n: &str) -> bool {
    n.len() >= 2
        && n.len() <= 128
        && n.bytes()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && n.bytes().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'+' | b'-' | b'.')
        })
}

/// The form of an architecture name as it appears in a file name:
/// lowercase ASCII letters, digits and `-` (Debian Policy 5.6.8,
/// Architecture, names such as `amd64`, `armhf`, `all`).
pub(crate) fn deb_arch_ok(a: &str) -> bool {
    !a.is_empty()
        && a.len() <= 32
        && a.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// Whether a path is kept: the rule of the module.
pub(crate) fn path_ok(p: &str) -> bool {
    p.len() <= MAX_CONFIG_PATH
        && p.starts_with("/etc/")
        && p.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-' | b'+' | b'/'))
        && p[1..]
            .split('/')
            .all(|c| !c.is_empty() && !c.starts_with('.') && !c.starts_with('-'))
        && pezate_plan_model::check_path(p).is_ok()
}

/// The paths of one list: kept paths (sorted, unique) and the count
/// dropped. A `remove-on-upgrade` entry is about to go and is skipped.
pub(crate) fn parse_list(bytes: &[u8]) -> (Vec<String>, usize) {
    let mut kept = std::collections::BTreeSet::new();
    let mut dropped = 0usize;
    for line in bytes.split(|b| *b == b'\n').take(MAX_LIST_LINES) {
        let Ok(line) = std::str::from_utf8(line) else {
            dropped += 1;
            continue;
        };
        let line = line.trim_end();
        if line.is_empty() {
            continue;
        }
        let path = if line.starts_with('/') {
            line
        } else {
            match line.split_once(|c: char| c.is_ascii_whitespace()) {
                Some(("remove-on-upgrade", _)) => continue,
                _ => {
                    dropped += 1;
                    continue;
                }
            }
        };
        if path_ok(path) {
            kept.insert(path.to_string());
        } else {
            dropped += 1;
        }
    }
    (kept.into_iter().collect(), dropped)
}

enum List {
    Missing,
    Refused,
    Read(Vec<u8>),
}

fn read_list(path: &Path, owner: u32) -> List {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let fd = match rfs::open(path, flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return List::Missing,
        Err(_) => return List::Refused,
    };
    let Ok(st) = rfs::fstat(&fd) else {
        return List::Refused;
    };
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
        || st.st_uid != owner
        || st.st_mode & 0o022 != 0
    {
        return List::Refused;
    }
    let mut buf = Vec::new();
    let f = std::fs::File::from(fd);
    if f.take(MAX_CONFFILES_LIST + 1)
        .read_to_end(&mut buf)
        .is_err()
        || buf.len() as u64 > MAX_CONFFILES_LIST
    {
        return List::Refused;
    }
    List::Read(buf)
}

fn root_only(st: &rfs::Stat, root_uid: u32) -> bool {
    st.st_uid == root_uid && st.st_mode & 0o022 == 0
}

/// Look at one checked path under `root` without following any link.
fn look(root: &OwnedFd, path: &str, root_uid: u32, root_gid: u32) -> ConfigFileFact {
    let unknown = |kind| ConfigFileFact {
        path: path.to_string(),
        kind,
        root_owned: None,
        mode: None,
        writers: "unknown",
    };
    let dir_flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let Ok(st) = rfs::fstat(root) else {
        return unknown("unknown");
    };
    let mut above_root_only = root_only(&st, root_uid);
    let parts: Vec<&str> = path[1..].split('/').collect();
    let Some((last, dirs)) = parts.split_last() else {
        return unknown("unknown");
    };
    let mut cur: Option<OwnedFd> = None;
    for d in dirs {
        let at = cur.as_ref().map_or(root.as_fd(), |f| f.as_fd());
        let fd = match rfs::openat(at, *d, dir_flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return missing(path, above_root_only),
            Err(_) => return unknown("unknown"),
        };
        let Ok(st) = rfs::fstat(&fd) else {
            return unknown("unknown");
        };
        match FileType::from_raw_mode(st.st_mode) {
            FileType::Directory => {}
            // A link on the way is not followed.
            FileType::Symlink => return unknown("unknown"),
            _ => return missing(path, above_root_only),
        }
        above_root_only &= root_only(&st, root_uid);
        cur = Some(fd);
    }
    let at = cur.as_ref().map_or(root.as_fd(), |f| f.as_fd());
    let st = match rfs::statat(at, *last, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => st,
        Err(Errno::NOENT) => return missing(path, above_root_only),
        Err(_) => return unknown("unknown"),
    };
    let kind = match FileType::from_raw_mode(st.st_mode) {
        FileType::RegularFile => "file",
        FileType::Symlink => "link",
        FileType::Directory => "dir",
        _ => "other",
    };
    let writers = if !above_root_only {
        "not_root_only"
    } else if kind == "link" {
        "unknown"
    } else if root_only(&st, root_uid) {
        "root_only"
    } else {
        "not_root_only"
    };
    ConfigFileFact {
        path: path.to_string(),
        kind,
        root_owned: Some(st.st_uid == root_uid && st.st_gid == root_gid),
        mode: Some(format!("{:04o}", st.st_mode & 0o7777)),
        writers,
    }
}

fn missing(path: &str, above_root_only: bool) -> ConfigFileFact {
    ConfigFileFact {
        path: path.to_string(),
        kind: "missing",
        root_owned: None,
        mode: None,
        writers: if above_root_only {
            "root_only"
        } else {
            "not_root_only"
        },
    }
}

/// The configuration files of the affected packages of `facts`. `None`
/// when there is nothing to tell: no package declares any and nothing
/// was dropped or refused, so the facts document stays as it was.
pub fn gather_config_files(
    facts: &Facts,
    db: &pezate_pkgdb::Db,
    scan: &ConfigScan<'_>,
) -> Option<ConfigFiles> {
    let root = rfs::open(
        scan.root,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok();
    let mut out = ConfigFiles {
        packages: Vec::new(),
        dropped: 0,
        omitted: 0,
        lists_refused: 0,
        names_skipped: 0,
    };
    let mut total = 0usize;
    for a in &facts.advisories {
        // Only names of the package database, in the form of Debian
        // names, ever become a file name: the advisory side's name is
        // used only to find them.
        let arches: Vec<&str> = db
            .entries()
            .filter(|(n, _, _)| *n == a.package)
            .map(|(_, arch, _)| arch)
            .collect();
        let Some(name) = db
            .entries()
            .find(|(n, _, _)| *n == a.package)
            .map(|(n, _, _)| n)
            .filter(|n| deb_name_ok(n) && arches.iter().all(|a| deb_arch_ok(a)))
        else {
            out.names_skipped += 1;
            continue;
        };
        let mut names: Vec<String> = arches
            .iter()
            .map(|arch| format!("{name}:{arch}.conffiles"))
            .collect();
        names.push(format!("{name}.conffiles"));
        let mut paths = std::collections::BTreeSet::new();
        let mut refused = false;
        for n in names {
            match read_list(&scan.dpkg_info.join(n), scan.info_owner) {
                List::Missing => {}
                List::Refused => refused = true,
                List::Read(b) => {
                    let (kept, dropped) = parse_list(&b);
                    out.dropped += dropped;
                    paths.extend(kept);
                }
            }
        }
        if refused {
            out.lists_refused += 1;
        }
        let mut files = Vec::new();
        for p in paths {
            if files.len() >= MAX_CONFIG_FILES_PER_PACKAGE || total >= MAX_CONFIG_FILES {
                out.omitted += 1;
                continue;
            }
            let f = match &root {
                Some(r) => look(r, &p, scan.root_uid, scan.root_gid),
                None => ConfigFileFact {
                    path: p,
                    kind: "unknown",
                    root_owned: None,
                    mode: None,
                    writers: "unknown",
                },
            };
            files.push(f);
            total += 1;
        }
        if !files.is_empty() {
            out.packages.push(PackageConfigFiles {
                package: a.package.clone(),
                files,
            });
        }
    }
    let empty = out.packages.is_empty()
        && out.dropped == 0
        && out.omitted == 0
        && out.lists_refused == 0
        && out.names_skipped == 0;
    (!empty).then_some(out)
}

impl Facts {
    /// Put the configuration files of the affected packages into the
    /// facts ([`gather_config_files`]): names, owners and who can write
    /// them, never content. Entries are left out from the end (and
    /// counted in `omitted`) while the facts document would be larger
    /// than [`crate::MAX_FACTS_BYTES`], so they never cause
    /// `facts_too_large`. Data only: [`Facts::is_empty`] does not look at
    /// it.
    pub fn set_config_files(&mut self, db: &pezate_pkgdb::Db, scan: &ConfigScan<'_>) {
        self.config_files = gather_config_files(self, db, scan);
        while self.config_files.is_some() && !self.facts_fit() {
            let Some(c) = self.config_files.as_mut() else {
                break;
            };
            match c.packages.last_mut() {
                Some(p) => {
                    p.files.pop();
                    c.omitted += 1;
                    if p.files.is_empty() {
                        c.packages.pop();
                    }
                }
                // Only counts are left and still too large: the facts
                // were too large without them.
                None => {
                    self.config_files = None;
                    break;
                }
            }
        }
    }

    fn facts_fit(&self) -> bool {
        pezate_plan_model::canonical_of(self).is_ok_and(|d| d.len() <= crate::MAX_FACTS_BYTES)
    }
}

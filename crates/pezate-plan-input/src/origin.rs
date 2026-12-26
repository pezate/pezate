// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Facts about where an installed package came from, measured by the
//! executor while resolving (never taken from the planner).
//!
//! A distribution package rebuilt locally (a "custom package") must not be
//! overwritten by an Level-A upgrade without a person seeing it. The executor
//! looks up each installed `(name, arch, version)` the transaction changes
//! in the package lists of the configured official repositories, and
//! compares the installed files with dpkg's `md5sums`. The results are
//! carried in the resolved [`crate::Change`], so they are part of the
//! transaction hash: if they change after approval, the approval no longer
//! matches and the run is refused.
//!
//! The rules from facts to marks are in the executor's `marks` module. Version strings,
//! `Maintainer` and `Origin` are never used: anyone can write them.

use serde::{Deserialize, Serialize};

/// Most repositories listed in [`Origin::installed_in`] or
/// [`Origin::target_in`].
pub const MAX_REPOS: usize = 8;
/// Most paths in [`FilesCheck::first`].
pub const MAX_FIRST: usize = 5;
/// Longest repository name (an apt list file name prefix).
pub const MAX_REPO_NAME: usize = 255;
/// Most lines counted in [`FilesCheck::conffiles_unread`]: the executor
/// reads at most 8 MiB of the list, and a counted line takes at least two
/// bytes (one character and its newline).
pub const MAX_CONFFILES_UNREAD: u32 = 4 * 1024 * 1024;

/// Where the installed version was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OriginKind {
    /// In a verified list of an official repository.
    Archive,
    /// Not in any list now, but the executor saw it earlier in a verified
    /// official list (an old official build that left the archive).
    SeenBefore,
    /// Only in the lists of repositories that are not official.
    OtherRepository,
    /// In no list: only in the dpkg status (a local build, or an old
    /// official build that left the archive before pezate saw it). The
    /// two cannot be told apart on the host, so this is shown as a fact
    /// and is not marked; automatic approval does not pass it.
    NotInRepository,
    /// Could not be measured (no verified official list for this
    /// architecture, or the version is in no list while a list of a
    /// repository that is not official could not be read as verified).
    /// Marked, like a custom package.
    Unknown,
}

/// The installed version's origin.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Origin {
    /// The verdict.
    pub kind: OriginKind,
    /// Repositories (apt list name prefixes) whose verified list has the
    /// installed version, sorted, at most [`MAX_REPOS`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub installed_in: Vec<String>,
    /// Repositories whose verified list has the target version, sorted, at
    /// most [`MAX_REPOS`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub target_in: Vec<String>,
}

/// What comparing the installed files with `md5sums` found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FilesKind {
    /// Every file that could be read matches.
    Unchanged,
    /// Some file differs.
    Changed,
    /// Not measured (no `md5sums`, over the file or byte limit). Marked.
    Unknown,
}

/// The installed files against dpkg's `md5sums` (configuration files
/// excluded: dpkg asks about those itself).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilesCheck {
    /// The verdict.
    pub kind: FilesKind,
    /// Files whose content differs.
    pub changed: u32,
    /// Files that are gone (not marked: nothing is lost by writing them).
    pub missing: u32,
    /// Files the executor could not read, or that are no longer regular
    /// files (counted, not marked: marking them would show on every plan).
    pub unreadable: u32,
    /// Files opened by the component walk because `openat2` was not
    /// available (an old kernel, a sandbox that refuses it). Not
    /// serialized when zero, so hashes made before it are unchanged.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub walked: u32,
    /// The first changed paths (absolute), at most [`MAX_FIRST`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub first: Vec<String>,
    /// Configuration files (`conffiles`) the installed package declares,
    /// from dpkg's list only (the files are not read, and whether one was
    /// edited is not measured). The upgrade may ask about, or replace, an
    /// edited one. Shown, never marked, and it never changes what is
    /// applied. Not serialized when zero, so hashes of packages without
    /// configuration files are unchanged.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub conffiles: u32,
    /// The first of [`FilesCheck::conffiles`] (absolute, sorted): exactly
    /// the smaller of [`FilesCheck::conffiles`] and [`MAX_FIRST`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conffiles_first: Vec<String>,
    /// Lines of dpkg's list of configuration files that could not be
    /// read, at most [`MAX_CONFFILES_UNREAD`]. Counted and shown as a
    /// number, never as paths. Not serialized when zero, so messages and
    /// hashes made before it are unchanged.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub conffiles_unread: u32,
    /// dpkg's list of configuration files is there but could not be read
    /// (over the size limit, not trusted, or a read error), so
    /// [`FilesCheck::conffiles`] and [`FilesCheck::conffiles_unread`] are
    /// 0 without meaning "none". A missing list is not this: it means the
    /// package declares none. Shown, never marked. Not serialized when
    /// false, so messages and hashes made before it are unchanged.
    #[serde(default, skip_serializing_if = "is_false")]
    pub conffiles_unreadable: bool,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn repo_name_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_REPO_NAME
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'%' | b':' | b'+' | b'~')
        })
}

fn repos_ok(v: &[String]) -> bool {
    v.len() <= MAX_REPOS && v.iter().all(|s| repo_name_ok(s)) && v.windows(2).all(|w| w[0] < w[1])
}

/// Check the facts of a resolution an executor sent: bounded, only on
/// upgrades, and in the shapes the executor makes. A CLI refuses an answer
/// that fails this rather than show it.
pub fn check_facts(res: &crate::Resolution) -> Result<(), &'static str> {
    for c in &res.changes {
        if (c.origin.is_some() || c.files.is_some()) && c.from.is_none() {
            return Err("facts_on_new_package");
        }
        if let Some(o) = &c.origin {
            if !repos_ok(&o.installed_in) || !repos_ok(&o.target_in) {
                return Err("bad_package_facts");
            }
            let found = !o.installed_in.is_empty();
            let consistent = match o.kind {
                OriginKind::Archive | OriginKind::OtherRepository => found,
                OriginKind::SeenBefore | OriginKind::NotInRepository => !found,
                OriginKind::Unknown => true,
            };
            if !consistent {
                return Err("bad_package_facts");
            }
        }
        if let Some(f) = &c.files {
            let paths_ok = f.first.len() <= MAX_FIRST
                && f.first.len() as u64 <= u64::from(f.changed)
                && f.first
                    .iter()
                    .all(|p| p.starts_with('/') && p.len() <= pezate_plan_model::MAX_PATH);
            let path_ok = |p: &String| p.starts_with('/') && p.len() <= pezate_plan_model::MAX_PATH;
            let conffiles_ok = f.conffiles_first.len() as u64
                == u64::from(f.conffiles).min(MAX_FIRST as u64)
                && f.conffiles_first.iter().all(path_ok)
                && f.conffiles_first.windows(2).all(|w| w[0] < w[1])
                && f.conffiles_unread <= MAX_CONFFILES_UNREAD
                && (!f.conffiles_unreadable || (f.conffiles == 0 && f.conffiles_unread == 0));
            let consistent = match f.kind {
                FilesKind::Unchanged => f.changed == 0,
                FilesKind::Changed => f.changed > 0,
                FilesKind::Unknown => true,
            };
            if !paths_ok || !conffiles_ok || !consistent {
                return Err("bad_package_facts");
            }
        }
    }
    Ok(())
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The dpkg status database, `/var/lib/dpkg/status`, as far as the
//! helper needs it: which names are on hold, and which names it knows.
//!
//! dpkg(1) says the selection state (`install`, `hold`, `deinstall`,
//! `purge`) of each package is kept in this file; the `Status:` field's
//! first word is that selection (the parse is `pezate-pkgdb`'s, shared
//! with the executor). The file holds the description of every package,
//! so it is read with a size limit ([`MAX_STATUS`]) and never written
//! here: holds are changed through `apt-mark` only.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use pezate_rollback_host::bootfiles::ReadError;

/// Largest status file read: `pezate-pkgdb`'s own limit.
pub const MAX_STATUS: usize = pezate_pkgdb::MAX_INPUT;

/// What the helper reads of one status file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct View {
    /// The names on hold.
    pub held: BTreeSet<String>,
    /// The names installed, with how many architectures each is
    /// installed for.
    pub installed: BTreeMap<String, usize>,
    /// [`pezate_plan_model::hash_bytes`] of the bytes read.
    pub sha256: String,
}

impl View {
    /// Whether the database names `name` (installed, or on hold).
    pub fn knows(&self, name: &str) -> bool {
        self.installed.contains_key(name) || self.held.contains(name)
    }

    /// Whether `name` is installed for more than one architecture.
    pub fn multiarch(&self, name: &str) -> bool {
        self.installed.get(name).is_some_and(|n| *n > 1)
    }
}

/// Read `path` (absolute, owned by `owner`, not writable by group or
/// others, no link on the way), at most `max` bytes. `Err` is the detail
/// of `status_unreadable`.
pub fn read(path: &Path, owner: u32, max: usize) -> Result<View, &'static str> {
    let bytes = match crate::read_abs(path, owner, max) {
        Ok(Some(b)) => b,
        Ok(None) => return Err("missing"),
        Err(ReadError::TooLarge) => return Err("too_large"),
        Err(_) => return Err("unreadable"),
    };
    let db = pezate_pkgdb::parse_dpkg_status(&bytes).map_err(|_| "parse")?;
    let mut installed: BTreeMap<String, usize> = BTreeMap::new();
    for (name, _arch, _version) in db.entries() {
        *installed.entry(name.to_string()).or_default() += 1;
    }
    Ok(View {
        held: db.held().into_iter().collect(),
        installed,
        sha256: pezate_plan_model::hash_bytes(&bytes),
    })
}

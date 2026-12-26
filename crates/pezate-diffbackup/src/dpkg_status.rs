// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! dpkg's status file, read once under dpkg's front-end lock, strictly
//! (deb822 as in deb822(5); the fields of dpkg-query(1) and
//! deb-control(5)). Every stanza must have `Package` and `Status`; one
//! that is not `not-installed` must also have `Version` and
//! `Architecture`. A stanza of another shape refuses the whole file.

use std::collections::BTreeMap;

use pezate_apt_index::deb822::{self, Limits};

use crate::classify::Facts;

/// The largest status file read (64 MiB).
pub const MAX_STATUS: u64 = 64 * 1024 * 1024;

const LIMITS: Limits = Limits {
    max_stanzas: 200_000,
    max_fields: 64,
    max_line: 256 * 1024,
};

/// One package of the status file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installed {
    /// `Version`.
    pub version: String,
    /// `Status`, the three words as written.
    pub status: String,
    /// Source, priority and the two flags.
    pub facts: Facts,
}

impl Installed {
    /// Whether the status is `install ok installed` (or `hold ok
    /// installed`: on hold, still installed).
    pub fn installed(&self) -> bool {
        let w: Vec<&str> = self.status.split(' ').collect();
        matches!(w.as_slice(), ["install" | "hold", "ok", "installed"])
    }
}

/// The status file: (name, architecture) to the package.
pub type Status = BTreeMap<(String, String), Installed>;

/// The source name of a `Source` value (`name` or `name (version)`), or
/// `name` when there is none.
pub fn source_name(value: Option<&str>, name: &str) -> String {
    match value
        .and_then(|v| v.split(' ').next())
        .filter(|v| !v.is_empty())
    {
        Some(v) => v.to_string(),
        None => name.to_string(),
    }
}

/// Parse the status file.
pub fn parse(bytes: &[u8]) -> Result<Status, &'static str> {
    let text = std::str::from_utf8(bytes).map_err(|_| "not_utf8")?;
    let mut out = Status::new();
    deb822::for_each_stanza(
        text,
        LIMITS,
        |s| {
            let one = |n: &str| s.single(n);
            let name = one("Package")?.ok_or("no_package")?;
            let status = one("Status")?.ok_or("no_status")?;
            if status.ends_with(" not-installed") && one("Version")?.is_none() {
                return Ok(());
            }
            let version = one("Version")?.ok_or("no_version")?;
            let arch = one("Architecture")?.ok_or("no_architecture")?;
            if name.is_empty() || arch.is_empty() || version.is_empty() {
                return Err("empty_field");
            }
            let facts = Facts {
                source: source_name(one("Source")?, name),
                // Any value but `no` counts as `yes` (closing side).
                essential: !matches!(one("Essential")?, None | Some("no")),
                protected: !matches!(one("Protected")?, None | Some("no")),
                priority: one("Priority")?.map(str::to_string),
            };
            let key = (name.to_string(), arch.to_string());
            let p = Installed {
                version: version.to_string(),
                status: status.to_string(),
                facts,
            };
            if out.insert(key, p).is_some() {
                return Err("duplicate_package");
            }
            Ok(())
        },
        |w| w,
    )?;
    Ok(out)
}

/// The list of every package as recorded in the ledger: one line
/// `<name>:<arch> <version> <status>` per package, in name order.
pub fn render(s: &Status) -> String {
    let mut out = String::new();
    for ((n, a), p) in s {
        out.push_str(&format!("{n}:{a} {} {}\n", p.version, p.status));
    }
    out
}

/// The status file at `path`, owned by `owner`, read once; refused
/// (`dpkg_updates_pending`) while dpkg's `updates/` directory next to it
/// holds a record dpkg has not merged yet, since the file alone would
/// then be out of date (dpkg(1)).
pub fn read(path: &std::path::Path, owner: u32) -> Result<Status, &'static str> {
    use pezate_apt_index::fsread::{self, Problem};
    let parent = path.parent().ok_or("updates")?;
    match fsread::open_dir(&parent.join("updates"), owner, None) {
        Ok(fd) => {
            if !crate::store::names_of(&fd)
                .map_err(|_| "updates")?
                .is_empty()
            {
                return Err("dpkg_updates_pending");
            }
        }
        Err(Problem::Missing) => {}
        Err(p) => return Err(p.word()),
    }
    let raw = fsread::read_path(path, owner, MAX_STATUS).map_err(|p| p.word())?;
    parse(&raw)
}

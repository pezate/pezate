// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The places the scanner walks: absolute directory paths in which a `*`
//! may stand for one whole path component (`/home/*/bin`).

use crate::MergedUsr;

/// Places walked besides `[scan] paths`, as long as that list is not
/// empty: the per-user program directories.
pub const EXTRA_PLACES: &[&str] = &["/home/*/.local/bin", "/root/bin"];

/// Longest place, in bytes.
const MAX_PLACE: usize = 4096;
/// Most components of one place.
const MAX_COMPONENTS: usize = 64;

/// One component of a place.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum Comp {
    /// A name, matched exactly.
    Name(Vec<u8>),
    /// `*`: every entry of the directory (except `.` and `..`, and
    /// including names that start with a dot) that is a directory.
    Any,
}

/// A place to walk, parsed from the same form `[scan] paths` accepts.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PlacePattern {
    pub(crate) comps: Vec<Comp>,
}

impl PlacePattern {
    /// Parse a place: absolute, not `/` itself, no trailing `/`, no empty,
    /// `.` or `..` component, no NUL, and `*` only as a whole component
    /// (`?` and `[` are refused, as pezate-config refuses them). The error
    /// is the stable code `bad_scan_path`.
    pub fn parse(s: &str) -> Result<PlacePattern, &'static str> {
        const BAD: &str = "bad_scan_path";
        let b = s.as_bytes();
        if b.len() > MAX_PLACE || b.contains(&0) {
            return Err(BAD);
        }
        let Some(rest) = b.strip_prefix(b"/") else {
            return Err(BAD);
        };
        if rest.is_empty() {
            return Err(BAD);
        }
        let mut comps = Vec::new();
        for comp in rest.split(|c| *c == b'/') {
            if comp.is_empty() || comp == b"." || comp == b".." {
                return Err(BAD);
            }
            if comp == b"*" {
                comps.push(Comp::Any);
            } else if comp.iter().any(|c| matches!(c, b'*' | b'?' | b'[')) {
                return Err(BAD);
            } else {
                comps.push(Comp::Name(comp.to_vec()));
            }
        }
        if comps.len() > MAX_COMPONENTS {
            return Err(BAD);
        }
        Ok(PlacePattern { comps })
    }

    /// The place written out (`/home/*/bin`), as bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for c in &self.comps {
            out.push(b'/');
            match c {
                Comp::Name(n) => out.extend_from_slice(n),
                Comp::Any => out.push(b'*'),
            }
        }
        out
    }

    /// The same place with a leading merged-`/usr` name (`/bin`) moved
    /// under `/usr` (`/usr/bin`).
    pub(crate) fn normalized(&self, merged: &MergedUsr) -> PlacePattern {
        match self.comps.first() {
            Some(Comp::Name(n)) if merged.is_merged(n) => {
                let mut comps = Vec::with_capacity(self.comps.len() + 1);
                comps.push(Comp::Name(b"usr".to_vec()));
                comps.extend(self.comps.iter().cloned());
                PlacePattern { comps }
            }
            _ => self.clone(),
        }
    }
}

/// The places to walk for a validated `[scan]` table: its `paths` in
/// order, then [`EXTRA_PLACES`] not already listed. An empty `paths` list
/// turns the walk off, extras included. Entries that do not parse are
/// left out; pezate-config has already refused them.
pub fn places_from_config(scan: &pezate_config::Scan) -> Vec<PlacePattern> {
    if scan.paths.is_empty() {
        return Vec::new();
    }
    let mut out: Vec<PlacePattern> = Vec::new();
    let all = scan
        .paths
        .iter()
        .map(String::as_str)
        .chain(EXTRA_PLACES.iter().copied());
    for s in all {
        if let Ok(p) = PlacePattern::parse(s) {
            if !out.contains(&p) {
                out.push(p);
            }
        }
    }
    out
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The kept copies (`kept/`) and the removal of old copies, both done at
//! the start of a save, under the store lock and dpkg's front-end lock.
//!
//! # Keeping
//!
//! The copy `latest` names, when it is still open (saved, never restored
//! nor closed), was approved and applied by pezate if dpkg now has its
//! new versions. For each of its packages installed now at the record's
//! new version, the new `.deb` and the signed index bytes that named it
//! go to `kept/<n>/` (`pkg.deb`, `InRelease`, `Packages`), and the
//! package's older kept copy goes (see [`promote`] for a run that
//! stops part way). A closed record is never kept from:
//! its new `.deb` files were not applied by pezate. Kept copies of
//! packages no longer installed go; past [`crate::MAX_KEPT_BYTES`] the
//! oldest go first, and their names are returned (at most
//! [`crate::MAX_NAMES`]).
//!
//! # Removing
//!
//! A copy is removed when it is older than [`crate::RETAIN_SECS`], or not
//! `latest`, or not complete, unless a restore of it started and did not
//! end (kept for the restore by hand). `latest` itself stays until a new
//! save has replaced it (see [`remove_old`]'s `keep`).

use std::collections::BTreeSet;
use std::os::fd::OwnedFd;

use rustix::fs as rfs;

use crate::dpkg_status::Status;
use crate::ledger::{Kept, KeptIndex, Ledger, MAX_LEDGER};
use crate::store::{self, Store, KEPT_DIR, LATEST_FILE};
use crate::Fail;

/// The kept index file.
pub const KEPT_INDEX: &str = "index.json";
/// The record file in a plan's directory.
pub const LEDGER_FILE: &str = "ledger.json";

/// The plan id `latest` names, if any.
pub fn latest(s: &Store) -> Result<Option<String>, Fail> {
    let Some(b) = store::read_in(&s.fd, LATEST_FILE, s.owner, 128)? else {
        return Ok(None);
    };
    let id = std::str::from_utf8(&b)
        .ok()
        .map(|t| t.trim_end_matches('\n').to_string())
        .filter(|t| pezate_plan_model::is_plan_id(t))
        .ok_or(Fail::with("ledger_invalid", "latest"))?;
    Ok(Some(id))
}

/// The record of `plan_id`, `Ok(None)` when it has no directory or no
/// record.
pub fn read_ledger(s: &Store, plan_id: &str) -> Result<Option<Ledger>, Fail> {
    let Some(d) = store::open_dir_in(&s.fd, plan_id, s.owner)? else {
        return Ok(None);
    };
    match store::read_in(&d, LEDGER_FILE, s.owner, MAX_LEDGER)? {
        None => Ok(None),
        Some(b) => Ledger::parse(&b)
            .map(Some)
            .ok_or(Fail::with("ledger_invalid", "parse")),
    }
}

/// Open `kept/`, making it when missing, and read its index.
pub fn open(s: &Store) -> Result<(OwnedFd, KeptIndex), Fail> {
    let d = match store::open_dir_in(&s.fd, KEPT_DIR, s.owner)? {
        Some(d) => d,
        None => store::make_dir_in(&s.fd, KEPT_DIR, s.owner)?,
    };
    let idx = match store::read_in(&d, KEPT_INDEX, s.owner, MAX_LEDGER)? {
        None => KeptIndex::default(),
        Some(b) => KeptIndex::parse(&b).ok_or(Fail::with("ledger_invalid", "kept_index"))?,
    };
    Ok((d, idx))
}

fn installed_at(status: &Status, name: &str, arch: &str) -> Option<String> {
    status
        .get(&(name.to_string(), arch.to_string()))
        .filter(|p| p.installed())
        .map(|p| p.version.clone())
}

/// The temporary name a kept copy is put together under.
const NEW_PREFIX: &str = ".new-";

/// Remove what `kept/` holds that its index does not name: a copy put
/// together by a run that stopped before its index was written, or one
/// the index dropped before the run stopped. Then no number the index
/// will hand out is taken, whatever step a run stopped at.
fn remove_strays(kdir: &OwnedFd, idx: &mut KeptIndex) -> Result<(), Fail> {
    let names = store::names_of(kdir).map_err(|_| Fail::with("store_misplaced", "kept_list"))?;
    let named: BTreeSet<String> = idx.entries.iter().map(|k| k.dir.to_string()).collect();
    for n in names {
        let Ok(t) = n.into_string() else {
            return Err(Fail::with("store_misplaced", "kept_name"));
        };
        if t != KEPT_INDEX && !named.contains(&t) {
            store::remove_tree(kdir, &t)?;
        }
    }
    let past = idx.entries.iter().map(|k| k.dir.saturating_add(1)).max();
    idx.next_dir = idx.next_dir.max(past.unwrap_or(0));
    Ok(())
}

/// Keep from `latest` (see the module documentation); `now` dates the
/// new entries. Returns the names whose kept copy was dropped for the
/// limit.
///
/// A run may stop at any step and the next one starts over: a kept copy
/// is put together under a temporary name, with the new `.deb` linked
/// (not moved) from the copy `latest` names, and renamed to its number
/// only when complete; the index is written before any copy it no
/// longer names is removed; and what the index does not name is removed
/// first ([`remove_strays`]).
pub fn promote(s: &Store, status: &Status, max_bytes: u64, now: u64) -> Result<Vec<String>, Fail> {
    let (kdir, mut idx) = open(s)?;
    remove_strays(&kdir, &mut idx)?;
    let failed = |d| Fail::with("store_write_failed", d);
    let mut doomed: Vec<u32> = Vec::new();
    if let Some(id) = latest(s)? {
        if let Some(l) = read_ledger(s, &id)?.filter(Ledger::open) {
            let pdir = store::open_dir_in(&s.fd, &id, s.owner)?.ok_or(failed("plan_dir"))?;
            let next = store::open_dir_in(&pdir, "next", s.owner)?;
            let index = store::open_dir_in(&pdir, "index", s.owner)?;
            if let (Some(next), Some(index)) = (next, index) {
                for p in &l.packages {
                    if installed_at(status, &p.name, &p.arch).as_deref() != Some(p.to.as_str()) {
                        continue;
                    }
                    // Already kept by an earlier save that then stopped.
                    if idx.entries.iter().any(|k| {
                        k.name == p.name && k.arch == p.arch && k.deb_sha256 == p.next.sha256
                    }) {
                        continue;
                    }
                    let read = |n: u32| {
                        store::read_in(&index, &n.to_string(), s.owner, crate::MAX_PLAN_BYTES)
                    };
                    let (Some(ir), Some(pk)) = (
                        read(p.next.origin.inrelease_copy)?,
                        read(p.next.origin.packages_copy)?,
                    ) else {
                        continue;
                    };
                    let n = idx.next_dir;
                    idx.next_dir = n.checked_add(1).ok_or(failed("kept_number"))?;
                    let tmp = format!("{NEW_PREFIX}{n}");
                    let nd = store::make_dir_in(&kdir, &tmp, s.owner)?;
                    rfs::linkat(
                        &next,
                        format!("{}.deb", p.next.copy).as_str(),
                        &nd,
                        "pkg.deb",
                        rfs::AtFlags::empty(),
                    )
                    .map_err(|_| failed("kept_link"))?;
                    store::write_atomic(&nd, "InRelease", &ir, s.owner, s.group, store::FILE_MODE)?;
                    store::write_atomic(&nd, "Packages", &pk, s.owner, s.group, store::FILE_MODE)?;
                    drop(nd);
                    rfs::renameat(&kdir, tmp.as_str(), &kdir, n.to_string().as_str())
                        .map_err(|_| failed("kept_rename"))?;
                    rfs::fsync(&kdir).map_err(|_| failed("sync_dir"))?;
                    drop_entry(&mut idx, &p.name, &p.arch, &mut doomed);
                    idx.entries.push(Kept {
                        name: p.name.clone(),
                        arch: p.arch.clone(),
                        version: p.to.clone(),
                        dir: n,
                        deb_sha256: p.next.sha256.clone(),
                        deb_size: p.next.size,
                        inrelease_sha256: p.next.origin.inrelease_sha256.clone(),
                        packages_sha256: p.next.origin.packages_sha256.clone(),
                        packages_path: p.next.origin.packages_path.clone(),
                        bytes: p.next.size + ir.len() as u64 + pk.len() as u64,
                        at: now,
                    });
                }
            }
        }
    }
    // Packages no longer installed.
    let gone: Vec<(String, String)> = idx
        .entries
        .iter()
        .filter(|k| installed_at(status, &k.name, &k.arch).is_none())
        .map(|k| (k.name.clone(), k.arch.clone()))
        .collect();
    for (n, a) in gone {
        drop_entry(&mut idx, &n, &a, &mut doomed);
    }
    // The limit, oldest first.
    let mut dropped = Vec::new();
    idx.entries.sort_by_key(|k| (k.at, k.dir));
    while idx.entries.iter().map(|k| k.bytes).sum::<u64>() > max_bytes {
        let k = idx.entries.remove(0);
        doomed.push(k.dir);
        if dropped.len() < crate::MAX_NAMES {
            dropped.push(format!("{}:{}", k.name, k.arch));
        }
    }
    let b = serde_json::to_vec(&idx).map_err(|_| failed("kept_index"))?;
    store::write_atomic(&kdir, KEPT_INDEX, &b, s.owner, s.group, store::FILE_MODE)?;
    for d in doomed {
        store::remove_tree(&kdir, &d.to_string())?;
    }
    Ok(dropped)
}

/// Take the entries of (name, arch) out of the index; their directories
/// go to `doomed`, removed once the index is written.
fn drop_entry(idx: &mut KeptIndex, name: &str, arch: &str, doomed: &mut Vec<u32>) {
    idx.entries.retain(|k| {
        let hit = k.name == name && k.arch == arch;
        if hit {
            doomed.push(k.dir);
        }
        !hit
    });
}

/// The kept copy of exactly (name, arch, version), if any.
pub fn find<'a>(idx: &'a KeptIndex, name: &str, arch: &str, version: &str) -> Option<&'a Kept> {
    idx.entries
        .iter()
        .find(|k| k.name == name && k.arch == arch && k.version == version)
}

/// The note of a save that kept a copy whose record it could not read
/// ([`remove_old`]): a person looks at it.
pub const LEDGER_UNREADABLE_KEPT: &str = "ledger_unreadable_kept";

/// Remove old copies (see the module documentation). `keep` is the plan
/// id that stays whatever its age or place (the current `latest` while a
/// new copy is not complete); `None` applies the rules to every copy.
pub fn remove_old(
    s: &Store,
    keep: Option<&str>,
    now: u64,
    retain: u64,
) -> Result<Vec<String>, Fail> {
    let latest = latest(s)?;
    let names = store::names_of(&s.fd).map_err(|_| Fail::with("store_misplaced", "list"))?;
    let mut ids = BTreeSet::new();
    for n in names {
        if let Ok(t) = n.into_string() {
            if pezate_plan_model::is_plan_id(&t) {
                ids.insert(t);
            }
        }
    }
    let mut unreadable = Vec::new();
    for id in ids {
        if keep == Some(id.as_str()) {
            continue;
        }
        // A record that cannot be read may be one in the middle of a
        // restore: never removed, reported ([`LEDGER_UNREADABLE_KEPT`]).
        let l = match read_ledger(s, &id) {
            Ok(l) => l,
            Err(_) => {
                unreadable.push(id);
                continue;
            }
        };
        let started = l.as_ref().is_some_and(|l| {
            l.diff_restore_begun.is_some() && l.restored_at.is_none() && l.closed_at.is_none()
        });
        if started {
            continue;
        }
        let fresh_latest = latest.as_deref() == Some(id.as_str())
            && l.as_ref()
                .is_some_and(|l| l.open() && now.saturating_sub(l.created_secs) < retain);
        if !fresh_latest {
            store::remove_tree(&s.fd, &id)?;
        }
    }
    Ok(unreadable)
}

/// Replace `latest` with `plan_id`.
pub fn set_latest(s: &Store, plan_id: &str) -> Result<(), Fail> {
    store::write_atomic(
        &s.fd,
        LATEST_FILE,
        format!("{plan_id}\n").as_bytes(),
        s.owner,
        s.group,
        store::FILE_MODE,
    )
}

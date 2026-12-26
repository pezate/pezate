// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Finding a `.deb` whose bytes a signed index names, and copying it.
//!
//! 1. The signed stanzas of (name, version, architecture) from the scan;
//!    they must all name the same SHA-256.
//! 2. apt's cache (apt-get(8): `/var/cache/apt/archives/`, never its
//!    `partial/`): every file whose name starts with `<name>_` and ends
//!    in `.deb` is a candidate (the rest of the name is not relied on).
//!    It is opened without following a link and must be a regular file
//!    of root's or of apt's download user, not writable by group or
//!    others, of the stanza's size. It is read once while written to the
//!    store and hashed; the copy is kept only when that hash is the
//!    stanza's, else it is removed and the next candidate is tried.
//! 3. For the previous version only, when no signed stanza is left in the
//!    lists (or the cache has no match): the kept copy of that exact
//!    version, checked again through its own kept `InRelease` and
//!    `Packages` bytes with the keyring of now.
//!
//! The `InRelease` and `Packages` bytes the copy rests on are stored in
//! the plan's `index/` directory, once each.

use std::collections::BTreeMap;
use std::os::fd::{AsFd, OwnedFd};

use pezate_apt_index::lists::{Binding, Deb, ListsIndex};
use pezate_apt_index::packages::Key;
use rustix::fs::{self as rfs, AtFlags, FileType, Mode, OFlags, ResolveFlags};

use crate::index::ListsSource;
use crate::ledger::{DebCopy, IgnoredSignature, Kept, Origin};
use crate::store::{self, CopyFile, Store};

/// The index bytes stored so far for the plan.
#[derive(Debug, Default)]
pub struct IndexCopies {
    by_sha: BTreeMap<String, u32>,
    /// The next file number.
    pub next: u32,
    /// Bytes written.
    pub bytes: u64,
}

/// What a search needs.
pub struct Search<'a> {
    /// The store (for the free space).
    pub store: &'a Store,
    /// The plan's `index/`.
    pub index_dir: &'a OwnedFd,
    /// The scan.
    pub lists: &'a ListsIndex,
    /// For the chain check on kept bytes.
    pub source: &'a dyn ListsSource,
    /// apt's cache, open (`None` when it is not there or not safe).
    pub archives: Option<&'a OwnedFd>,
    /// The owners a cache file may have.
    pub cache_owners: &'a [u32],
    /// The free space that must stay.
    pub min_free: u64,
}

impl Search<'_> {
    fn space(&self) -> Result<(), &'static str> {
        match self.store.free_bytes() {
            Ok(f) if f >= self.min_free => Ok(()),
            _ => Err("store_full"),
        }
    }

    fn index_copy(&self, ix: &mut IndexCopies, bytes: &[u8]) -> Result<u32, &'static str> {
        let sha = pezate_apt_index::sha256_hex(bytes);
        if let Some(n) = ix.by_sha.get(&sha) {
            return Ok(*n);
        }
        let n = ix.next;
        store::write_atomic(
            self.index_dir,
            &n.to_string(),
            bytes,
            self.store.owner,
            self.store.group,
            store::FILE_MODE,
        )
        .map_err(|_| "store_write")?;
        self.space()?;
        ix.next += 1;
        ix.bytes += bytes.len() as u64;
        ix.by_sha.insert(sha, n);
        Ok(n)
    }

    /// The single SHA-256 and size the signed stanzas of `key` name.
    fn stanza(&self, key: &Key) -> Option<(String, u64)> {
        let hits: Vec<_> = self
            .lists
            .hits(key)
            .into_iter()
            .filter(|h| h.signed.is_some())
            .collect();
        let first = hits.first()?;
        hits.iter()
            .all(|h| h.info.sha256 == first.info.sha256 && h.info.size == first.info.size)
            .then(|| (first.info.sha256.clone(), first.info.size))
    }

    /// The origin of a copy whose bytes are `sha`/`size`, storing the
    /// index bytes.
    fn origin_of(
        &self,
        key: &Key,
        sha: &str,
        size: u64,
        ix: &mut IndexCopies,
    ) -> Result<Origin, &'static str> {
        let ev = self
            .lists
            .chain(
                key,
                Deb::Sha256 {
                    sha256: sha,
                    size: Some(size),
                },
            )
            .map_err(|_| "chain")?;
        let hit = self
            .lists
            .hits(key)
            .into_iter()
            .find(|h| h.signed.is_some() && h.list.file == ev.origin.packages_file)
            .ok_or("chain")?;
        let (ir, v, _) = hit.signed.ok_or("chain")?;
        let Binding::Bound { path, .. } = &hit.list.binding else {
            return Err("chain");
        };
        let ir_bytes = ir.bytes.as_deref().ok_or("index_bytes")?;
        let p_bytes = hit.list.bytes.as_deref().ok_or("index_bytes")?;
        Ok(Origin {
            inrelease_copy: self.index_copy(ix, ir_bytes)?,
            packages_copy: self.index_copy(ix, p_bytes)?,
            packages_path: path.clone(),
            inrelease_sha256: ir.sha256.clone(),
            body_sha256: v.body_sha256.clone(),
            primary_fingerprint: v.primary_fingerprint().to_string(),
            primary_fingerprints: v.primary_fingerprints(),
            ignored_signatures: IgnoredSignature::all(&v.ignored),
            packages_sha256: hit.list.sha256.clone(),
        })
    }

    fn try_cache(
        &self,
        key: &Key,
        sha: &str,
        size: u64,
        dir: &OwnedFd,
        name: &str,
    ) -> Result<bool, &'static str> {
        let Some(arch) = self.archives else {
            return Ok(false);
        };
        let names = pezate_apt_index::fsread::dir_names(arch, 100_000).map_err(|_| "cache")?;
        let prefix = format!("{}_", key.name);
        for n in names {
            if !n.starts_with(prefix.as_bytes()) || !n.ends_with(b".deb") {
                continue;
            }
            let Ok(fname) = std::str::from_utf8(&n) else {
                continue;
            };
            let Ok(fd) = pezate_safe_open::openat2(
                arch,
                fname,
                OFlags::RDONLY
                    | OFlags::NOFOLLOW
                    | OFlags::NONBLOCK
                    | OFlags::NOCTTY
                    | OFlags::CLOEXEC,
                Mode::empty(),
                ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
            ) else {
                continue;
            };
            let Ok(st) = rfs::fstat(&fd) else {
                continue;
            };
            if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
                || !self.cache_owners.contains(&st.st_uid)
                || st.st_mode & 0o022 != 0
                || u64::try_from(st.st_size).ok() != Some(size)
            {
                continue;
            }
            let mut out = CopyFile::create(dir.as_fd(), name, size).map_err(|_| "store_write")?;
            let mut f = std::fs::File::from(fd);
            let copied = out.copy_from(&mut f).and_then(|()| out.finish());
            match copied {
                Ok((got, len)) if got == sha && len == size => {
                    self.space()?;
                    return Ok(true);
                }
                _ => {
                    rfs::unlinkat(dir, name, AtFlags::empty()).map_err(|_| "store_write")?;
                }
            }
        }
        Ok(false)
    }

    fn try_kept(
        &self,
        key: &Key,
        kept: &Kept,
        kept_dir: &OwnedFd,
        dir: &OwnedFd,
        name: &str,
        ix: &mut IndexCopies,
    ) -> Result<Option<DebCopy>, &'static str> {
        let owner = self.store.owner;
        let Some(d) =
            store::open_dir_in(kept_dir, &kept.dir.to_string(), owner).map_err(|_| "kept")?
        else {
            return Ok(None);
        };
        let max = crate::MAX_PLAN_BYTES;
        let read = |n: &str| store::read_in(&d, n, owner, max).ok().flatten();
        let (Some(deb), Some(ir), Some(pk)) =
            (read("pkg.deb"), read("InRelease"), read("Packages"))
        else {
            return Ok(None);
        };
        let Ok(ev) = self
            .source
            .verify_kept(&ir, &pk, &kept.packages_path, key, Deb::Bytes(&deb))
        else {
            return Ok(None);
        };
        let mut out =
            CopyFile::create(dir.as_fd(), name, deb.len() as u64).map_err(|_| "store_write")?;
        out.copy_from(&mut deb.as_slice())?;
        let (sha, size) = out.finish()?;
        if sha != ev.info.sha256 {
            return Err("kept_changed");
        }
        self.space()?;
        Ok(Some(DebCopy {
            copy: 0,
            sha256: sha,
            size,
            origin: Origin {
                inrelease_copy: self.index_copy(ix, &ir)?,
                packages_copy: self.index_copy(ix, &pk)?,
                packages_path: kept.packages_path.clone(),
                inrelease_sha256: ev.origin.inrelease_sha256,
                body_sha256: ev.origin.body_sha256,
                primary_fingerprint: ev.origin.primary_fingerprint,
                primary_fingerprints: ev.origin.primary_fingerprints,
                ignored_signatures: IgnoredSignature::all(&ev.origin.ignored_signatures),
                packages_sha256: ev.origin.packages_sha256,
            },
        }))
    }

    /// Copy the `.deb` of `key` into `dir` as `<copy>.deb`. `kept` is
    /// the kept copy of this exact version and the `kept/` directory,
    /// when one may be used. `Ok(None)`: no copy whose bytes a signed
    /// index names. `Err`: the store failed (`store_full` among them).
    pub fn copy(
        &self,
        key: &Key,
        dir: &OwnedFd,
        copy: u32,
        kept: Option<(&Kept, &OwnedFd)>,
        ix: &mut IndexCopies,
    ) -> Result<Option<DebCopy>, &'static str> {
        let name = format!("{copy}.deb");
        if let Some((sha, size)) = self.stanza(key) {
            if self.try_cache(key, &sha, size, dir, &name)? {
                let origin = self.origin_of(key, &sha, size, ix)?;
                return Ok(Some(DebCopy {
                    copy,
                    sha256: sha,
                    size,
                    origin,
                }));
            }
        }
        if let Some((k, kdir)) = kept {
            if let Some(mut c) = self.try_kept(key, k, kdir, dir, &name, ix)? {
                c.copy = copy;
                return Ok(Some(c));
            }
        }
        Ok(None)
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The production [`Host`]. Every path is opened from `/` without
//! following a link in any component ([`pezate_safe_open::openat2`] with
//! `RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH`, through the boot readers of
//! [`pezate_exec_host::bootfiles`] where they fit).

use crate::host::Failed;
use std::cell::Cell;
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use rustix::fs::{self as rfs, AtFlags, FileType, FlockOperation, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;

use pezate_approval::Signer;
use pezate_config::Config;
use pezate_exec_host::bootfiles::{self, ReadError};
use pezate_exec_host::snapper::{self, Cleanup, RawSnapshot, SnapperSettings};

use crate::host::{Accounts, Facts, Host, Input, Kind, Lock, ReadFail, StoreFile, UnitFacts};
use crate::store::{MAX_MARKER, MAX_RESULT};

const RESOLVE: ResolveFlags = ResolveFlags::NO_SYMLINKS.union(ResolveFlags::BENEATH);

/// The machine itself.
pub struct RealHost {
    root: OwnedFd,
    lock: Option<OwnedFd>,
    group: Cell<Option<u32>>,
    /// [`pezate_exec_host::runner_host_id::RUNNER_HOST_ID_FILE`], and
    /// its owner, root; a test points them elsewhere.
    host_id_file: PathBuf,
    host_id_owner: u32,
}

impl RealHost {
    /// Open `/`.
    pub fn new() -> Option<RealHost> {
        Some(RealHost {
            root: bootfiles::open_root(Path::new("/")).ok()?,
            lock: None,
            group: Cell::new(None),
            host_id_file: PathBuf::from(pezate_exec_host::runner_host_id::RUNNER_HOST_ID_FILE),
            host_id_owner: pezate_exec_host::runner_host_id::OWNER,
        })
    }

    /// The same host, reading the host id from `path`, owned by `owner`
    /// (tests only: production reads root's file).
    #[cfg(test)]
    pub(crate) fn with_host_id_file(mut self, path: PathBuf, owner: u32) -> RealHost {
        self.host_id_file = path;
        self.host_id_owner = owner;
        self
    }

    /// Open the directory `rel` below `/` (no link anywhere), and check
    /// that root owns it and neither group nor others can write it.
    fn dir(&self, rel: &str) -> Result<OwnedFd, Failed> {
        let fd = pezate_safe_open::openat2(
            &self.root,
            rel,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            RESOLVE,
        )
        .map_err(|_| Failed)?;
        let st = rfs::fstat(&fd).map_err(|_| Failed)?;
        if st.st_uid != 0 || st.st_mode & 0o022 != 0 {
            return Err(Failed);
        }
        Ok(fd)
    }

    /// The directory, file name, mode and group of a store file.
    fn place(&self, f: StoreFile<'_>) -> Result<(String, String, u32, u32), Failed> {
        let ok = |id: &str| pezate_rollback::tombstone::is_approval_id(id);
        let store = crate::STORE_DIR.trim_start_matches('/');
        let group = self.group.get().ok_or(Failed)?;
        match f {
            StoreFile::Result { plan_id, step } if pezate_plan_model::is_plan_id(plan_id) => Ok((
                format!("{store}/{plan_id}"),
                format!("{step}.result"),
                0o640,
                group,
            )),
            StoreFile::Outer { approval_id } if ok(approval_id) => Ok((
                format!("{store}/approvals"),
                approval_id.to_string(),
                0o640,
                group,
            )),
            StoreFile::Inner { approval_id } if ok(approval_id) => Ok((
                crate::INNER_DIR.trim_start_matches('/').to_string(),
                approval_id.to_string(),
                0o600,
                0,
            )),
            _ => Err(Failed),
        }
    }

    /// Write `bytes` to a new temporary file in `dir`, durably, with its
    /// owner and mode; returns its name.
    fn temp(
        dir: &OwnedFd,
        name: &str,
        bytes: &[u8],
        mode: u32,
        group: u32,
    ) -> Result<String, Failed> {
        let tmp = format!(".{name}.tmp");
        let _ = rfs::unlinkat(dir, tmp.as_str(), AtFlags::empty());
        let fd = rfs::openat(
            dir,
            tmp.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|_| Failed)?;
        std::os::unix::fs::fchown(&fd, Some(0), Some(group)).map_err(|_| Failed)?;
        rfs::fchmod(&fd, Mode::from_raw_mode(mode)).map_err(|_| Failed)?;
        let mut f = std::fs::File::from(fd);
        f.write_all(bytes).map_err(|_| Failed)?;
        f.sync_all().map_err(|_| Failed)?;
        Ok(tmp)
    }
}

fn sync(dir: &OwnedFd) -> Result<(), Failed> {
    rfs::fsync(dir).map_err(|_| Failed)
}

fn rel(path: &str) -> Option<&str> {
    let r = path.strip_prefix('/')?;
    Some(if r.is_empty() { "." } else { r })
}

fn read_fail(e: ReadError) -> ReadFail {
    match e {
        ReadError::TooLarge => ReadFail::TooLarge,
        _ => ReadFail::Unreadable,
    }
}

/// Whether the path has a POSIX ACL, and whether it has any other
/// extended attribute (llistxattr(2), xattr(7), acl(5)).
fn xattrs(path: &str) -> Result<(bool, bool), Failed> {
    let mut buf = vec![0u8; 64 * 1024];
    let n = rfs::llistxattr(path, &mut buf).map_err(|_| Failed)?;
    let bytes = buf.get(..n).ok_or(Failed)?;
    let mut acl = false;
    let mut other = false;
    for name in bytes.split(|&b| b == 0).filter(|n| !n.is_empty()) {
        match name {
            b"system.posix_acl_access" | b"system.posix_acl_default" => acl = true,
            _ => other = true,
        }
    }
    Ok((acl, other))
}

impl Host for RealHost {
    fn uid(&self) -> Option<u32> {
        pezated_exec::env::my_uid().ok()
    }

    fn pid(&self) -> u32 {
        std::process::id()
    }

    fn proc_pids(&self) -> Option<Vec<u32>> {
        let mut out = Vec::new();
        for e in std::fs::read_dir("/proc").ok()? {
            let name = e.ok()?.file_name();
            if let Some(n) = name.to_str().and_then(|s| s.parse::<u32>().ok()) {
                out.push(n);
            }
        }
        out.sort_unstable();
        Some(out)
    }

    fn store_placement(&self) -> Result<(), &'static str> {
        pezate_exec_host::placement::measure_dir(Path::new("/"), crate::STORE_DIR, 0)
    }

    fn mountinfo(&self) -> Option<Vec<u8>> {
        pezate_exec_host::placement::read_mountinfo(Path::new("/"))
    }

    fn facts(&self, path: &str) -> Result<Facts, Failed> {
        let r = rel(path).ok_or(Failed)?;
        let (parent, name) = match r.rsplit_once('/') {
            Some((p, n)) => (p, n),
            None if r == "." => (".", "."),
            None => (".", r),
        };
        let dir = match pezate_safe_open::openat2(
            &self.root,
            parent,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            RESOLVE,
        ) {
            Ok(d) => d,
            Err(Errno::NOENT) => return Ok(Facts::absent()),
            Err(_) => return Err(Failed),
        };
        let st = match rfs::statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => st,
            Err(Errno::NOENT) => return Ok(Facts::absent()),
            Err(_) => return Err(Failed),
        };
        let kind = match FileType::from_raw_mode(st.st_mode) {
            FileType::RegularFile => Kind::File,
            FileType::Directory => Kind::Dir,
            FileType::Symlink => Kind::Symlink,
            _ => Kind::Other,
        };
        let mut sha256 = None;
        let mut target = None;
        match kind {
            Kind::File => {
                let fd = rfs::openat(
                    &dir,
                    name,
                    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|_| Failed)?;
                let again = rfs::fstat(&fd).map_err(|_| Failed)?;
                if again.st_ino != st.st_ino || again.st_dev != st.st_dev {
                    return Err(Failed);
                }
                let mut h = pezate_plan_model::StreamHash::new();
                let mut f = std::fs::File::from(fd);
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    let n = f.read(&mut buf).map_err(|_| Failed)?;
                    if n == 0 {
                        break;
                    }
                    h.update(buf.get(..n).ok_or(Failed)?);
                }
                sha256 = Some(h.finish());
            }
            Kind::Symlink => {
                let t = rfs::readlinkat(&dir, name, Vec::new()).map_err(|_| Failed)?;
                target = Some(t.into_string().map_err(|_| Failed)?);
            }
            _ => {}
        }
        let (acl, xattr) = xattrs(path)?;
        Ok(Facts {
            kind,
            mode: st.st_mode & 0o7777,
            uid: st.st_uid,
            gid: st.st_gid,
            nlink: st.st_nlink,
            dev: st.st_dev,
            sha256,
            target,
            acl,
            xattr,
        })
    }

    fn dir_names(&self, path: &str, max: usize) -> Result<Vec<String>, Failed> {
        let names = bootfiles::list_dir(&self.root, rel(path).ok_or(Failed)?)
            .map_err(|_| Failed)?
            .ok_or(Failed)?;
        if names.len() > max {
            return Err(Failed);
        }
        Ok(names)
    }

    fn lock(&mut self) -> Lock {
        let Ok(dir) = self.dir(crate::STORE_DIR.trim_start_matches('/')) else {
            return Lock::Failed;
        };
        let Ok(fd) = rfs::openat(
            &dir,
            "lock",
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        ) else {
            return Lock::Failed;
        };
        match rfs::fstat(&fd) {
            Ok(st)
                if FileType::from_raw_mode(st.st_mode) == FileType::RegularFile
                    && st.st_uid == 0 => {}
            _ => return Lock::Failed,
        }
        match rfs::flock(&fd, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => {
                self.lock = Some(fd);
                Lock::Held
            }
            Err(Errno::WOULDBLOCK) => Lock::Busy,
            Err(_) => Lock::Failed,
        }
    }

    fn tombstone(&self, plan_id: &str) -> Result<bool, &'static str> {
        let place = pezate_rollback::tombstone::Place {
            runner_dir: PathBuf::from(crate::STORE_DIR),
            mountinfo: PathBuf::from(pezate_exec_host::mountinfo::MOUNTINFO),
            root: PathBuf::from("/"),
            owner: 0,
            // Not used by the reader.
            group: self.group.get().unwrap_or(0),
        };
        pezate_rollback::tombstone::present(&place, plan_id)
    }

    fn config(&self) -> Result<Config, &'static str> {
        match pezate_exec_host::config_file::load("/etc/pezate", "pezate.toml", 0, 0) {
            Ok(c) => Ok(c),
            Err(e) if e.code == "not_found" => pezate_config::parse(b"").map_err(|e| e.code),
            Err(e) => Err(e.code),
        }
    }

    fn accounts(&self) -> Result<Accounts, &'static str> {
        use pezated_exec::env;
        let passwd =
            env::read_accounts(Path::new("/etc/passwd")).map_err(|_| "users_unreadable")?;
        let groups = env::read_accounts(Path::new("/etc/group")).map_err(|_| "users_unreadable")?;
        let (exec_uid, _) = env::user(&passwd, "pezate-exec").ok_or("user_missing")?;
        let exec_gid = env::group(&groups, "pezate-exec").ok_or("user_missing")?;
        if exec_uid == 0 {
            return Err("user_missing");
        }
        self.group.set(Some(exec_gid));
        Ok(Accounts { exec_uid, exec_gid })
    }

    fn host_id(&self) -> Result<String, &'static str> {
        pezate_exec_host::runner_host_id::read(&self.host_id_file, self.host_id_owner)
    }

    fn signers(&self, dir: &str) -> Result<Vec<Signer>, &'static str> {
        use pezate_exec_host::config_file::{list_trust_dir_in, CONFIG_DIR};
        let files = match list_trust_dir_in(CONFIG_DIR, dir, 0) {
            Ok(f) => f,
            Err(e) if e.code == "not_found" => Vec::new(),
            Err(e) => return Err(e.code),
        };
        files
            .iter()
            .map(|(name, bytes)| {
                let text = std::str::from_utf8(bytes).map_err(|_| "not_utf8")?;
                Signer::parse(name, text).map_err(|e| e.code())
            })
            .collect()
    }

    fn input(
        &self,
        plan_id: &str,
        what: Input,
        exec_uid: u32,
    ) -> Result<Option<Vec<u8>>, ReadFail> {
        if !pezate_plan_model::is_plan_id(plan_id) {
            return Err(ReadFail::Unreadable);
        }
        let dir = crate::INPUT_DIR.trim_start_matches('/');
        let path = format!("{dir}/{plan_id}/{}", what.name());
        bootfiles::read_file(&self.root, &path, exec_uid, what.max()).map_err(read_fail)
    }

    fn now(&self) -> Option<i64> {
        let d = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?;
        i64::try_from(d.as_secs()).ok()
    }

    fn snapshots(&mut self, config: &str, exec_uid: u32) -> Result<Vec<RawSnapshot>, &'static str> {
        let mut s = snapper::Snapper::connect(SnapperSettings {
            config: config.to_string(),
            mount: PathBuf::from("/"),
            // Not used: the runner takes no snapshot.
            min_free_bytes: 1,
            cleanup: Cleanup::None,
            expected_uid: exec_uid,
        })
        .map_err(|e| e.code)?;
        s.list_raw().map_err(|e| e.code)
    }

    fn unit(&mut self, _name: &str) -> Result<UnitFacts, Failed> {
        // No script step declares a unit yet (`checks::declared_units`),
        // so nothing asks; until the lookup over D-Bus exists, every unit
        // is unknown, the side that refuses.
        Err(Failed)
    }

    fn free_bytes(&self, path: &str) -> Option<u64> {
        let v = rfs::statvfs(path).ok()?;
        v.f_bavail.checked_mul(v.f_frsize)
    }

    fn read_store(&self, f: StoreFile<'_>) -> Result<Option<Vec<u8>>, Failed> {
        let max = match f {
            StoreFile::Result { .. } => MAX_RESULT,
            _ => MAX_MARKER,
        };
        let (dir, name, _, _) = self.place(f)?;
        match bootfiles::read_file(&self.root, &format!("{dir}/{name}"), 0, max) {
            Ok(b) => Ok(b),
            Err(_) => Err(Failed),
        }
    }

    fn create_store(&mut self, f: StoreFile<'_>, bytes: &[u8]) -> Result<bool, Failed> {
        let (dir, name, mode, group) = self.place(f)?;
        if let StoreFile::Result { plan_id, .. } = f {
            // The plan's directory, made once.
            let store = self.dir(crate::STORE_DIR.trim_start_matches('/'))?;
            match rfs::mkdirat(&store, plan_id, Mode::from_raw_mode(0o700)) {
                Ok(()) => {
                    let d = rfs::openat(
                        &store,
                        plan_id,
                        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                        Mode::empty(),
                    )
                    .map_err(|_| Failed)?;
                    std::os::unix::fs::fchown(&d, Some(0), Some(group)).map_err(|_| Failed)?;
                    rfs::fchmod(&d, Mode::from_raw_mode(0o750)).map_err(|_| Failed)?;
                    sync(&store)?;
                }
                Err(Errno::EXIST) => {}
                Err(_) => return Err(Failed),
            }
        }
        let d = self.dir(&dir)?;
        let tmp = Self::temp(&d, &name, bytes, mode, group)?;
        let done = rfs::renameat_with(
            &d,
            tmp.as_str(),
            &d,
            name.as_str(),
            rfs::RenameFlags::NOREPLACE,
        );
        let created = match done {
            Ok(()) => true,
            Err(Errno::EXIST) => {
                rfs::unlinkat(&d, tmp.as_str(), AtFlags::empty()).map_err(|_| Failed)?;
                false
            }
            Err(_) => return Err(Failed),
        };
        sync(&d)?;
        Ok(created)
    }

    fn replace_store(&mut self, f: StoreFile<'_>, bytes: &[u8]) -> Result<(), Failed> {
        let (dir, name, mode, group) = self.place(f)?;
        let d = self.dir(&dir)?;
        let tmp = Self::temp(&d, &name, bytes, mode, group)?;
        rfs::renameat(&d, tmp.as_str(), &d, name.as_str()).map_err(|_| Failed)?;
        sync(&d)
    }
}
